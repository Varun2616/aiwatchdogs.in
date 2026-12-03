//! Static ReDoS (Regular Expression Denial of Service) safety analyzer for project regexes.
//!
//! Guards P1 (`police-finances`) and any other manifest regex inputs against catastrophic
//! backtracking constructs before compilation or execution:
//! - Nested quantifiers, including `{m,n}` brace quantifiers (e.g. `(a+)+`, `(a{1,5}){1,5}`, `(a?){25}`)
//! - Alternation inside repeating groups (e.g. `(a|a)+`, `(ab|a){2,10}`)
//! - Exponential optional / variable-width repetition chains (e.g. `a?a?...a?aaa...`, `a{1,2}` x 20)
//! - Backreferences (`\1`..`\9`, `\g<...>`, `(?P=...)`)
//! - Chained broad wildcards, including parenthesized wildcards `(.)+(.)+`, negated classes `[^x]*...[^x]*`,
//!   negated shorthands `\D+...\D+`, and universal character classes (`[\s\S]`, `[\w\W]`, `[\d\D]`)
//! - Adjacent overlapping quantified character classes/groups and 3+ overlapping quantified atom chains
//! - Overly long (`> 200` chars) or deeply nested (`> 16` groups) patterns.

/// Maximum allowed regex length (in Unicode scalar values) for manifest patterns.
pub const MAX_PATTERN_LEN: usize = 200;

/// Maximum allowed optional/variable-width quantifiers in a single pattern.
const MAX_OPTIONAL_QUANTIFIERS: usize = 10;

/// Maximum allowed nested group depth.
const MAX_GROUP_DEPTH: usize = 16;

/// ASCII popcount at or above which a character class is treated as a broad wildcard.
const BROAD_CHARCLASS_POPCOUNT: u32 = 64;

const ASCII_ALL_MASK: u128 = u128::MAX;
const NON_ASCII_DIGIT: u8 = 1 << 0;
const NON_ASCII_WORD_NON_DIGIT: u8 = 1 << 1;
const NON_ASCII_SPACE: u8 = 1 << 2;
const NON_ASCII_OTHER: u8 = 1 << 3;
const NON_ASCII_ALL: u8 =
    NON_ASCII_DIGIT | NON_ASCII_WORD_NON_DIGIT | NON_ASCII_SPACE | NON_ASCII_OTHER;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct CharMask {
    ascii: u128,
    non_ascii: u8,
}

impl CharMask {
    const EMPTY: Self = Self {
        ascii: 0,
        non_ascii: 0,
    };
    const ALL: Self = Self {
        ascii: ASCII_ALL_MASK,
        non_ascii: NON_ASCII_ALL,
    };

    #[inline]
    fn is_empty(self) -> bool {
        self.ascii == 0 && self.non_ascii == 0
    }

    #[inline]
    fn intersects(self, other: Self) -> bool {
        (self.ascii & other.ascii) != 0 || (self.non_ascii & other.non_ascii) != 0
    }

    #[inline]
    fn union(self, other: Self) -> Self {
        Self {
            ascii: self.ascii | other.ascii,
            non_ascii: self.non_ascii | other.non_ascii,
        }
    }

    #[inline]
    fn complement(self) -> Self {
        Self {
            ascii: ASCII_ALL_MASK & !self.ascii,
            non_ascii: NON_ASCII_ALL & !self.non_ascii,
        }
    }
}

#[inline]
fn char_mask(ch: char) -> CharMask {
    let code = ch as u32;
    if code < 128 {
        CharMask {
            ascii: 1u128 << code,
            non_ascii: 0,
        }
    } else if ch.is_whitespace() {
        CharMask {
            ascii: 0,
            non_ascii: NON_ASCII_SPACE,
        }
    } else if ch.is_numeric() {
        CharMask {
            ascii: 0,
            non_ascii: NON_ASCII_DIGIT,
        }
    } else if ch.is_alphanumeric() || ch == '_' {
        CharMask {
            ascii: 0,
            non_ascii: NON_ASCII_WORD_NON_DIGIT,
        }
    } else {
        CharMask {
            ascii: 0,
            non_ascii: NON_ASCII_OTHER,
        }
    }
}

fn mask_from_ascii_bytes(bytes: &[u8]) -> u128 {
    let mut m = 0u128;
    for &b in bytes {
        if b < 128 {
            m |= 1u128 << b;
        }
    }
    m
}

fn digits_mask() -> CharMask {
    CharMask {
        ascii: mask_from_ascii_bytes(b"0123456789"),
        non_ascii: NON_ASCII_DIGIT,
    }
}

fn word_mask() -> CharMask {
    CharMask {
        ascii: mask_from_ascii_bytes(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
        ),
        non_ascii: NON_ASCII_DIGIT | NON_ASCII_WORD_NON_DIGIT,
    }
}

fn space_mask() -> CharMask {
    CharMask {
        ascii: mask_from_ascii_bytes(b" \t\n\r\x0c\x0b"),
        non_ascii: NON_ASCII_SPACE,
    }
}

fn dot_mask() -> CharMask {
    CharMask {
        ascii: ASCII_ALL_MASK & !(1u128 << (b'\n' as u32)),
        non_ascii: NON_ASCII_ALL,
    }
}

fn escape_mask(ch: char) -> Option<CharMask> {
    match ch {
        'd' => Some(digits_mask()),
        'D' => Some(digits_mask().complement()),
        'w' => Some(word_mask()),
        'W' => Some(word_mask().complement()),
        's' => Some(space_mask()),
        'S' => Some(space_mask().complement()),
        'n' => Some(char_mask('\n')),
        'r' => Some(char_mask('\r')),
        't' => Some(char_mask('\t')),
        'f' => Some(char_mask('\x0c')),
        'v' => Some(char_mask('\x0b')),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AtomInfo {
    sig: String,
    mask: CharMask,
    is_broad: bool,
    is_charclass_or_group: bool,
}

#[derive(Debug, Clone)]
struct GroupFrame {
    has_inner_q: bool,
    has_inner_alt: bool,
    has_broad_atom: bool,
    union_mask: CharMask,
    outer_prev: Option<AtomInfo>,
    outer_chain: usize,
}

struct ParsedQuantifier {
    next_pos: usize,
    is_quantifier: bool,
    can_repeat_gt1: bool,
    is_unbounded_or_large: bool,
    is_optional: bool,
}

fn parse_regex_quantifier(chars: &[char], pos: usize) -> ParsedQuantifier {
    let n = chars.len();
    if pos >= n {
        return ParsedQuantifier {
            next_pos: pos,
            is_quantifier: false,
            can_repeat_gt1: false,
            is_unbounded_or_large: false,
            is_optional: false,
        };
    }
    let ch = chars[pos];
    if ch == '*' || ch == '+' {
        let mut nxt = pos + 1;
        if nxt < n && (chars[nxt] == '?' || chars[nxt] == '+') {
            nxt += 1;
        }
        return ParsedQuantifier {
            next_pos: nxt,
            is_quantifier: true,
            can_repeat_gt1: true,
            is_unbounded_or_large: true,
            is_optional: ch == '*',
        };
    }
    if ch == '?' {
        let mut nxt = pos + 1;
        if nxt < n && (chars[nxt] == '?' || chars[nxt] == '+') {
            nxt += 1;
        }
        return ParsedQuantifier {
            next_pos: nxt,
            is_quantifier: true,
            can_repeat_gt1: false,
            is_unbounded_or_large: false,
            is_optional: true,
        };
    }
    if ch == '{' {
        // Parse {digits}, {digits,}, {digits,digits}, or {,digits}
        let mut j = pos + 1;
        let low_start = j;
        while j < n && chars[j].is_ascii_digit() {
            j += 1;
        }
        let low_end = j;
        let has_comma = j < n && chars[j] == ',';
        if has_comma {
            j += 1;
        }
        let high_start = j;
        while j < n && chars[j].is_ascii_digit() {
            j += 1;
        }
        let high_end = j;
        let has_low = low_end > low_start;
        let has_high = high_end > high_start;
        if j < n && chars[j] == '}' && (has_low || has_high) {
            let low: u64 = if has_low {
                let s: String = chars[low_start..low_end].iter().collect();
                s.parse::<u64>().unwrap_or(u64::MAX)
            } else {
                0
            };
            let mut nxt = j + 1;
            if nxt < n && (chars[nxt] == '?' || chars[nxt] == '+') {
                nxt += 1;
            }
            if has_comma {
                if !has_high {
                    return ParsedQuantifier {
                        next_pos: nxt,
                        is_quantifier: true,
                        can_repeat_gt1: true,
                        is_unbounded_or_large: true,
                        is_optional: low == 0,
                    };
                }
                let high_s: String = chars[high_start..high_end].iter().collect();
                let high = high_s.parse::<u64>().unwrap_or(u64::MAX);
                return ParsedQuantifier {
                    next_pos: nxt,
                    is_quantifier: true,
                    can_repeat_gt1: high >= 2,
                    is_unbounded_or_large: high > 10,
                    is_optional: low == 0 || low < high,
                };
            }
            return ParsedQuantifier {
                next_pos: nxt,
                is_quantifier: true,
                can_repeat_gt1: low >= 2,
                is_unbounded_or_large: low > 10,
                is_optional: false,
            };
        }
    }
    ParsedQuantifier {
        next_pos: pos,
        is_quantifier: false,
        can_repeat_gt1: false,
        is_unbounded_or_large: false,
        is_optional: false,
    }
}

fn read_charclass_token(body: &[char], pos: usize) -> (usize, CharMask, Option<u32>, Option<char>) {
    let n = body.len();
    if body[pos] == '\\' && pos + 1 < n {
        let nxt = body[pos + 1];
        if matches!(nxt, 'd' | 'D' | 'w' | 'W' | 's' | 'S') {
            return (
                pos + 2,
                escape_mask(nxt).unwrap_or(CharMask::EMPTY),
                None,
                Some(nxt),
            );
        }
        if let Some(m) = escape_mask(nxt) {
            let esc_ord = match nxt {
                'n' => '\n' as u32,
                'r' => '\r' as u32,
                't' => '\t' as u32,
                'f' => '\x0c' as u32,
                'v' => '\x0b' as u32,
                _ => nxt as u32,
            };
            return (pos + 2, m, Some(esc_ord), None);
        }
        return (pos + 2, char_mask(nxt), Some(nxt as u32), None);
    }
    (pos + 1, char_mask(body[pos]), Some(body[pos] as u32), None)
}

fn eval_charclass_mask(body: &[char], negated: bool) -> (CharMask, bool) {
    let mut mask = CharMask::EMPTY;
    let mut seen_s = false;
    let mut seen_big_s = false;
    let mut seen_w = false;
    let mut seen_big_w = false;
    let mut seen_d = false;
    let mut seen_big_d = false;

    let mut record_shorthand = |sh: Option<char>| match sh {
        Some('s') => seen_s = true,
        Some('S') => seen_big_s = true,
        Some('w') => seen_w = true,
        Some('W') => seen_big_w = true,
        Some('d') => seen_d = true,
        Some('D') => seen_big_d = true,
        _ => {}
    };

    let n = body.len();
    let mut idx = 0usize;
    let mut prev_single_ord: Option<u32> = None;

    while idx < n {
        if body[idx] == '-' && prev_single_ord.is_some() && idx + 1 < n {
            let Some(start_ord) = prev_single_ord else {
                idx += 1;
                continue;
            };
            let (end_pos, end_bits, end_ord, end_sh) = read_charclass_token(body, idx + 1);
            record_shorthand(end_sh);
            if let Some(hi_ord) = end_ord {
                if start_ord <= hi_ord {
                    let lo = start_ord;
                    let hi = hi_ord.min(127);
                    if lo <= hi {
                        let width = hi - lo + 1;
                        let range_bits = if width == 128 {
                            u128::MAX
                        } else {
                            ((1u128 << width) - 1) << lo
                        };
                        mask.ascii |= range_bits;
                    }
                    if hi_ord >= 128 {
                        mask.non_ascii |= NON_ASCII_ALL;
                    }
                } else {
                    mask = mask.union(char_mask('-')).union(end_bits);
                }
            } else {
                mask = mask.union(char_mask('-')).union(end_bits);
            }
            prev_single_ord = None;
            idx = end_pos;
            continue;
        }

        let (nxt_pos, bits, single_ord, sh) = read_charclass_token(body, idx);
        record_shorthand(sh);
        mask = mask.union(bits);
        prev_single_ord = single_ord;
        idx = nxt_pos;
    }

    if negated {
        mask = mask.complement();
    }

    let has_complementary_pair =
        (seen_s && seen_big_s) || (seen_w && seen_big_w) || (seen_d && seen_big_d);
    let is_broad =
        negated || has_complementary_pair || mask.ascii.count_ones() >= BROAD_CHARCLASS_POPCOUNT;
    (mask, is_broad)
}

/// Reject adjacent unbounded/large-quantified atoms with dangerous overlap.
///
/// Allows benign `\s+\D+` pairs while rejecting identical repeats (`\w+\w+`),
/// broad wildcard chains (`[\s\S]+[\w\W]+`, `(.)+(.)+`), overlapping bracket
/// character classes or groups (`[a-z]+[a-f]+`, `[a-z]+\w+`, `(a)+(a)+`),
/// overlapping word/digit escapes (`\w+\d+`), and chains of >= 3 overlapping atoms.
fn atoms_may_overlap(a: Option<&AtomInfo>, b: Option<&AtomInfo>, chain_len: usize) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    if a.sig.is_empty() || b.sig.is_empty() {
        return false;
    }
    if a.sig == b.sig {
        return true;
    }
    if !a.mask.intersects(b.mask) {
        return false;
    }
    if a.is_broad && b.is_broad {
        return true;
    }
    if a.is_charclass_or_group || b.is_charclass_or_group {
        return true;
    }
    if matches!(a.sig.as_str(), "esc:w" | "esc:d") && matches!(b.sig.as_str(), "esc:w" | "esc:d") {
        return true;
    }
    chain_len >= 2
}

fn starts_with_chars(chars: &[char], pos: usize, needle: &str) -> bool {
    for (i, expected) in (pos..).zip(needle.chars()) {
        if i >= chars.len() || chars[i] != expected {
            return false;
        }
    }
    true
}

fn find_char_from(chars: &[char], start: usize, target: char) -> Option<usize> {
    chars
        .iter()
        .enumerate()
        .skip(start)
        .find_map(|(idx, &c)| (c == target).then_some(idx))
}

/// Return `true` if `pattern` contains ReDoS-prone backtracking constructs or exceeds complexity bounds.
pub fn is_unsafe_regex(pattern: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let n = chars.len();
    if n > MAX_PATTERN_LEN {
        return true;
    }

    let mut i = 0usize;
    let mut in_charclass = false;
    let mut charclass_start = 0usize;
    let mut charclass_negated = false;

    let mut group_stack: Vec<GroupFrame> = Vec::new();
    let mut last_atom: Option<AtomInfo> = None;
    let mut prev_quant_atom: Option<AtomInfo> = None;
    let mut overlap_chain_len = 0usize;
    let mut broad_wildcard_count = 0usize;
    let mut optional_quant_count = 0usize;

    let record_atom_in_group = |stack: &mut [GroupFrame], atom: &AtomInfo| {
        if let Some(top) = stack.last_mut() {
            if atom.is_broad {
                top.has_broad_atom = true;
            }
            top.union_mask = top.union_mask.union(atom.mask);
        }
    };

    while i < n {
        let ch = chars[i];
        if in_charclass {
            if ch == '\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == '^' && i == charclass_start + 1 {
                charclass_negated = true;
                i += 1;
                continue;
            }
            let min_close_idx = charclass_start + if charclass_negated { 2 } else { 1 };
            if ch == ']' && i > min_close_idx {
                in_charclass = false;
                let cc_body = &chars[min_close_idx..i];
                let (cc_mask, cc_broad) = eval_charclass_mask(cc_body, charclass_negated);
                let cc_sig = if cc_broad {
                    "broad".to_string()
                } else {
                    let body_str: String = cc_body.iter().collect();
                    format!("cc:{body_str}")
                };
                let atom = AtomInfo {
                    sig: cc_sig,
                    mask: cc_mask,
                    is_broad: cc_broad,
                    is_charclass_or_group: true,
                };
                record_atom_in_group(&mut group_stack, &atom);
                last_atom = Some(atom);
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }

        if ch == '\\' {
            if last_atom.is_some() {
                prev_quant_atom = None;
                overlap_chain_len = 0;
            }
            if i + 1 < n {
                let nxt = chars[i + 1];
                if ('1'..='9').contains(&nxt) {
                    return true;
                }
                if nxt == 'g' && i + 2 < n && chars[i + 2] == '<' {
                    return true;
                }
                if matches!(nxt, 'b' | 'B' | 'A' | 'Z' | 'z') {
                    last_atom = None;
                    prev_quant_atom = None;
                    overlap_chain_len = 0;
                } else if matches!(nxt, 'D' | 'S' | 'W') {
                    let atom = AtomInfo {
                        sig: format!("esc:{nxt}"),
                        mask: escape_mask(nxt).unwrap_or(CharMask::ALL),
                        is_broad: true,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                } else if matches!(nxt, 'd' | 's' | 'w') {
                    let atom = AtomInfo {
                        sig: format!("esc:{nxt}"),
                        mask: escape_mask(nxt).unwrap_or(CharMask::EMPTY),
                        is_broad: false,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                } else {
                    let esc_mask = escape_mask(nxt).unwrap_or_else(|| char_mask(nxt));
                    let atom = AtomInfo {
                        sig: format!("lit:{nxt}"),
                        mask: esc_mask,
                        is_broad: false,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                }
                i += 2;
                continue;
            }
            last_atom = None;
            prev_quant_atom = None;
            overlap_chain_len = 0;
            i += 1;
            continue;
        }

        if ch == '[' {
            if last_atom.is_some() {
                prev_quant_atom = None;
                overlap_chain_len = 0;
            }
            in_charclass = true;
            charclass_start = i;
            charclass_negated = false;
            last_atom = None;
            i += 1;
            continue;
        }

        if ch == '(' {
            if last_atom.is_some() {
                prev_quant_atom = None;
                overlap_chain_len = 0;
            }
            if starts_with_chars(&chars, i, "(?P=") {
                return true;
            }
            if starts_with_chars(&chars, i, "(?#") {
                match find_char_from(&chars, i + 3, ')') {
                    Some(end_c) => {
                        i = end_c + 1;
                        continue;
                    }
                    None => return true,
                }
            }
            if group_stack.len() >= MAX_GROUP_DEPTH {
                return true;
            }
            group_stack.push(GroupFrame {
                has_inner_q: false,
                has_inner_alt: false,
                has_broad_atom: false,
                union_mask: CharMask::EMPTY,
                outer_prev: prev_quant_atom.take(),
                outer_chain: overlap_chain_len,
            });
            last_atom = None;
            overlap_chain_len = 0;
            if i + 1 < n && chars[i + 1] == '?' {
                if starts_with_chars(&chars, i, "(?P<") {
                    i = match find_char_from(&chars, i + 4, '>') {
                        Some(end_name) => end_name + 1,
                        None => i + 2,
                    };
                } else if starts_with_chars(&chars, i, "(?<=")
                    || starts_with_chars(&chars, i, "(?<!")
                {
                    i += 4;
                } else if starts_with_chars(&chars, i, "(?:")
                    || starts_with_chars(&chars, i, "(?=")
                    || starts_with_chars(&chars, i, "(?!")
                    || starts_with_chars(&chars, i, "(?>")
                {
                    i += 3;
                } else {
                    // Inline flags such as (?i:...) or (?im)
                    let mut j = i + 2;
                    while j < n && matches!(chars[j], 'a' | 'i' | 'L' | 'm' | 's' | 'u' | 'x' | '-')
                    {
                        j += 1;
                    }
                    if j < n && chars[j] == ':' {
                        j += 1;
                    }
                    i = j;
                }
            } else {
                i += 1;
            }
            continue;
        }

        if ch == ')' {
            let frame = group_stack.pop().unwrap_or(GroupFrame {
                has_inner_q: false,
                has_inner_alt: false,
                has_broad_atom: false,
                union_mask: CharMask::EMPTY,
                outer_prev: None,
                outer_chain: 0,
            });
            let q = parse_regex_quantifier(&chars, i + 1);
            if q.is_quantifier && q.can_repeat_gt1 && (frame.has_inner_q || frame.has_inner_alt) {
                return true;
            }
            if q.is_quantifier && q.is_optional {
                optional_quant_count += 1;
                if optional_quant_count >= MAX_OPTIONAL_QUANTIFIERS {
                    return true;
                }
            }
            let effective_mask = if frame.union_mask.is_empty() {
                CharMask::ALL
            } else {
                frame.union_mask
            };
            let grp_sig = if frame.has_broad_atom {
                "broad".to_string()
            } else {
                format!(
                    "grp:{:x}:{:x}",
                    frame.union_mask.ascii, frame.union_mask.non_ascii
                )
            };
            let grp_atom = AtomInfo {
                sig: grp_sig,
                mask: effective_mask,
                is_broad: frame.has_broad_atom,
                is_charclass_or_group: true,
            };
            if let Some(parent) = group_stack.last_mut() {
                if frame.has_inner_q || q.is_quantifier {
                    parent.has_inner_q = true;
                }
                if frame.has_inner_alt {
                    parent.has_inner_alt = true;
                }
                if frame.has_broad_atom {
                    parent.has_broad_atom = true;
                }
                parent.union_mask = parent.union_mask.union(grp_atom.mask);
            }
            if q.is_quantifier && q.is_unbounded_or_large {
                if frame.has_broad_atom {
                    broad_wildcard_count += 1;
                    if broad_wildcard_count >= 2 {
                        return true;
                    }
                }
                if atoms_may_overlap(
                    frame.outer_prev.as_ref(),
                    Some(&grp_atom),
                    frame.outer_chain,
                ) {
                    return true;
                }
                if frame
                    .outer_prev
                    .as_ref()
                    .is_some_and(|p| p.mask.intersects(grp_atom.mask))
                {
                    overlap_chain_len = frame.outer_chain + 1;
                } else {
                    overlap_chain_len = 1;
                }
                prev_quant_atom = Some(grp_atom);
            } else {
                prev_quant_atom = None;
                overlap_chain_len = 0;
            }
            last_atom = None;
            i = q.next_pos;
            continue;
        }

        if ch == '|' {
            if let Some(top) = group_stack.last_mut() {
                top.has_inner_alt = true;
            }
            last_atom = None;
            prev_quant_atom = None;
            overlap_chain_len = 0;
            i += 1;
            continue;
        }

        if ch == '.' {
            if last_atom.is_some() {
                prev_quant_atom = None;
                overlap_chain_len = 0;
            }
            let atom = AtomInfo {
                sig: "broad".to_string(),
                mask: dot_mask(),
                is_broad: true,
                is_charclass_or_group: false,
            };
            record_atom_in_group(&mut group_stack, &atom);
            last_atom = Some(atom);
            i += 1;
            continue;
        }

        let q = parse_regex_quantifier(&chars, i);
        if q.is_quantifier {
            if let Some(top) = group_stack.last_mut() {
                top.has_inner_q = true;
            }
            if q.is_optional {
                optional_quant_count += 1;
                if optional_quant_count >= MAX_OPTIONAL_QUANTIFIERS {
                    return true;
                }
            }
            if q.is_unbounded_or_large {
                if atoms_may_overlap(
                    prev_quant_atom.as_ref(),
                    last_atom.as_ref(),
                    overlap_chain_len,
                ) {
                    return true;
                }
                if last_atom.as_ref().is_some_and(|a| a.is_broad) {
                    broad_wildcard_count += 1;
                    if broad_wildcard_count >= 2 {
                        return true;
                    }
                }
                let intersects_prev = prev_quant_atom
                    .as_ref()
                    .zip(last_atom.as_ref())
                    .is_some_and(|(p, cur)| p.mask.intersects(cur.mask));
                if intersects_prev {
                    overlap_chain_len += 1;
                } else {
                    overlap_chain_len = usize::from(last_atom.is_some());
                }
                prev_quant_atom = last_atom.take();
            } else {
                prev_quant_atom = None;
                overlap_chain_len = 0;
                last_atom = None;
            }
            i = q.next_pos;
            continue;
        }

        if last_atom.is_some() {
            prev_quant_atom = None;
            overlap_chain_len = 0;
        }
        if ch == '^' || ch == '$' {
            last_atom = None;
            prev_quant_atom = None;
            overlap_chain_len = 0;
        } else {
            let atom = AtomInfo {
                sig: format!("lit:{ch}"),
                mask: char_mask(ch),
                is_broad: false,
                is_charclass_or_group: false,
            };
            record_atom_in_group(&mut group_stack, &atom);
            last_atom = Some(atom);
        }
        i += 1;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_known_redos_payloads() {
        let exp_opt = format!("{}{}", "a?".repeat(30), "a".repeat(30));
        let exp_brace = format!("{}{}!", "a{1,2}".repeat(20), "a".repeat(20));
        let too_long = "a".repeat(201);
        let deep_groups = format!("{}a{}", "(".repeat(17), ")".repeat(17));

        let unsafe_patterns = [
            "(a+)+",
            "(a+)+$",
            "(a*)*",
            "(a{1,5}){1,5}",
            "(a{1,50})+$",
            "(a+){2,}",
            "(a?){25}",
            "(a?){25}a{25}",
            "((a)+)+",
            "(?:[a-z]{2,})+",
            "(a|a)+",
            "(a|a)+$",
            "(a|aa)*",
            "(ab|a){2,10}",
            "(?:foo|bar){2,}",
            ".*a.*a.*",
            ".*a.*a.*a.*a.*X",
            ".+foo.+bar",
            "[^x]*a[^x]*b",
            r"\D+foo\D+bar",
            r"(a)\1",
            r"(\w+)\1",
            r"(?P<x>a)(?P=x)",
            r"(a)\g<1>",
            "a?a?a?a?a?a?a?a?a?a?aaaaaaaaaa",
            "(.)+(.)+(.)+(.)+X",
            "(?:.)+(?:.)+X",
            "(a)+(a)+(a)+X",
            r"[\s\S]+[\w\W]+[\d\D]+[\s\S]+!$",
            r"[a-z]+[a-z0-9]+[a-z0-9_]+!$",
            r"[a-z]+[a-f]+!$",
            r"[a-z]+\w+!$",
            r"[0-9]+\d+!$",
            r"\w+\w+",
            r"\w+\d+!$",
            r"\s+\D+\s+!$",
            exp_opt.as_str(),
            exp_brace.as_str(),
            too_long.as_str(),
            deep_groups.as_str(),
        ];

        for pat in unsafe_patterns {
            assert!(
                is_unsafe_regex(pat),
                "Expected ReDoS pattern to be rejected: {pat:?}"
            );
        }
    }

    #[test]
    fn allows_legitimate_p1_patterns() {
        let safe_patterns = [
            r"^\s*5\.\s*Delhi Police\s+\d",
            r"^1\.\s.*\.\.\s+\d+\s+\d+\s*$",
            r"^12,63,59,87\s+[\d,]+\s+[\d,]+\s+\(Voted\)\s+[\d,]+$",
            r"^2055\s+\D+\s\d",
            r"^(?:foo|bar)\s+\d+$",
            r"^[a-z+*]+\s+\d{1,4}$",
            r"4055-Capital Outlay on Police\s+[\d,]+$",
            r"^\S+ 2055\s+\d+\s+\d+\s+\d+\s+\d+\s*$",
            r"^Total - Major Head '4055'\s+\d",
        ];

        for pat in safe_patterns {
            assert!(
                !is_unsafe_regex(pat),
                "Legitimate pattern falsely rejected: {pat:?}"
            );
        }
    }
}
