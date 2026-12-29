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

/// Maximum explicit brace repetition count allowed in `{m}` / `{m,n}`.
const MAX_BRACE_REPEAT: u64 = 100;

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
    fn is_subset_of(self, other: Self) -> bool {
        !self.is_empty()
            && (self.ascii & other.ascii) == self.ascii
            && (self.non_ascii & other.non_ascii) == self.non_ascii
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

    #[inline]
    fn fold_ascii_case(self) -> Self {
        let lower_mask: u128 = ((1u128 << 26) - 1) << (b'a' as u32);
        let upper_mask: u128 = ((1u128 << 26) - 1) << (b'A' as u32);
        let lowers = self.ascii & lower_mask;
        let uppers = self.ascii & upper_mask;
        let shift = (b'a' - b'A') as u32;
        Self {
            ascii: self.ascii | (lowers >> shift) | (uppers << shift),
            non_ascii: self.non_ascii,
        }
    }
}

/// Map Unicode characters whose case-insensitive fold includes ASCII letters
/// (`U+017F` Latin small letter long s -> `'s'`, `U+212A` Kelvin sign -> `'k'`).
#[inline]
fn fold_unicode_case_partner(ch: char) -> Option<char> {
    match ch {
        '\u{017f}' => Some('s'),
        '\u{212a}' => Some('k'),
        _ => None,
    }
}

#[inline]
fn char_mask_with_case(ch: char, case_insensitive: bool) -> CharMask {
    let mut m = char_mask(ch);
    if case_insensitive {
        if let Some(partner) = fold_unicode_case_partner(ch) {
            m = m.union(char_mask(partner));
        }
        m = m.fold_ascii_case();
    }
    m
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

fn dot_mask(dotall: bool) -> CharMask {
    if dotall {
        CharMask::ALL
    } else {
        CharMask {
            ascii: ASCII_ALL_MASK & !(1u128 << (b'\n' as u32)),
            non_ascii: NON_ASCII_ALL,
        }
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
        'a' => Some(char_mask('\x07')),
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
    has_any_atom: bool,
    is_zero_width: bool,
    saved_ci: bool,
    saved_multiline: bool,
    saved_dotall: bool,
    union_mask: CharMask,
    outer_states: Vec<(AtomInfo, usize)>,
    alt_exit_states: Vec<(AtomInfo, usize)>,
}

const MAX_TRACKED_QUANT_STATES: usize = 32;

fn push_quant_state(states: &mut Vec<(AtomInfo, usize)>, atom: AtomInfo, chain: usize) -> bool {
    for (existing, existing_chain) in states.iter_mut() {
        if existing.sig == atom.sig
            && existing.mask == atom.mask
            && existing.is_broad == atom.is_broad
            && existing.is_charclass_or_group == atom.is_charclass_or_group
        {
            if chain > *existing_chain {
                *existing_chain = chain;
            }
            return true;
        }
    }
    if states.len() >= MAX_TRACKED_QUANT_STATES {
        return false;
    }
    states.push((atom, chain));
    true
}

fn merge_quant_states(dst: &mut Vec<(AtomInfo, usize)>, src: &[(AtomInfo, usize)]) -> bool {
    for (atom, chain) in src {
        if !push_quant_state(dst, atom.clone(), *chain) {
            return false;
        }
    }
    true
}

fn flush_unquantified_atom(
    prev_quant_states: &mut Vec<(AtomInfo, usize)>,
    last_atom: &mut Option<AtomInfo>,
) {
    if let Some(atom) = last_atom.take() {
        // Keep trailing quantified states whose mask intersects this unquantified separator
        // (catching `[a-z]+a[a-z]+!` and `\w+_\w+_\w+!`), while clearing disjoint separators
        // like `-` in `([a-z]+)-([a-z]+)` or ` ` in `\S+ \S+`.
        prev_quant_states.retain(|(p, _)| p.mask.intersects(atom.mask));
    }
}

struct ParsedQuantifier {
    next_pos: usize,
    is_quantifier: bool,
    can_repeat_gt1: bool,
    is_unbounded_or_large: bool,
    is_optional: bool,
    can_match_zero: bool,
    exceeds_repeat_cap: bool,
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
            can_match_zero: false,
            exceeds_repeat_cap: false,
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
            can_match_zero: ch == '*',
            exceeds_repeat_cap: false,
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
            can_match_zero: true,
            exceeds_repeat_cap: false,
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
                        can_match_zero: low == 0,
                        exceeds_repeat_cap: low > MAX_BRACE_REPEAT,
                    };
                }
                let high_s: String = chars[high_start..high_end].iter().collect();
                let high = high_s.parse::<u64>().unwrap_or(u64::MAX);
                return ParsedQuantifier {
                    next_pos: nxt,
                    is_quantifier: true,
                    can_repeat_gt1: high >= 2,
                    is_unbounded_or_large: (low < high && high >= 2) || high > 10,
                    is_optional: low == 0 || low < high,
                    can_match_zero: low == 0,
                    exceeds_repeat_cap: low > high
                        || low > MAX_BRACE_REPEAT
                        || high > MAX_BRACE_REPEAT,
                };
            }
            return ParsedQuantifier {
                next_pos: nxt,
                is_quantifier: true,
                can_repeat_gt1: low >= 2,
                is_unbounded_or_large: low > 10,
                is_optional: low == 0,
                can_match_zero: low == 0,
                exceeds_repeat_cap: low > MAX_BRACE_REPEAT,
            };
        }
    }
    ParsedQuantifier {
        next_pos: pos,
        is_quantifier: false,
        can_repeat_gt1: false,
        is_unbounded_or_large: false,
        is_optional: false,
        can_match_zero: false,
        exceeds_repeat_cap: false,
    }
}

fn parse_unicode_or_hex_escape(chars: &[char], pos: usize) -> Option<(usize, u32)> {
    let n = chars.len();
    let kind = chars[pos + 1];
    if kind == 'x' {
        if pos + 2 < n && chars[pos + 2] == '{' {
            let end = find_char_from(chars, pos + 3, '}')?;
            let hex: String = chars[pos + 3..end].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            return Some((end + 1, val));
        }
        if pos + 3 < n && chars[pos + 2].is_ascii_hexdigit() && chars[pos + 3].is_ascii_hexdigit() {
            let hex: String = chars[pos + 2..pos + 4].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            return Some((pos + 4, val));
        }
    } else if kind == 'u' {
        if pos + 2 < n && chars[pos + 2] == '{' {
            let end = find_char_from(chars, pos + 3, '}')?;
            let hex: String = chars[pos + 3..end].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            return Some((end + 1, val));
        }
        if pos + 5 < n && chars[pos + 2..pos + 6].iter().all(char::is_ascii_hexdigit) {
            let hex: String = chars[pos + 2..pos + 6].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            return Some((pos + 6, val));
        }
    } else if kind == 'U' {
        if pos + 2 < n && chars[pos + 2] == '{' {
            let end = find_char_from(chars, pos + 3, '}')?;
            let hex: String = chars[pos + 3..end].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            return Some((end + 1, val));
        }
        if pos + 9 < n && chars[pos + 2..pos + 10].iter().all(char::is_ascii_hexdigit) {
            let hex: String = chars[pos + 2..pos + 10].iter().collect();
            let val = u32::from_str_radix(&hex, 16).ok()?;
            return Some((pos + 10, val));
        }
    }
    None
}

fn parse_unicode_property_end(chars: &[char], pos: usize) -> Option<usize> {
    let n = chars.len();
    if pos + 2 >= n {
        return None;
    }
    if chars[pos + 2] == '{' {
        let end = find_char_from(chars, pos + 3, '}')?;
        return Some(end + 1);
    }
    if chars[pos + 2].is_ascii_alphabetic() {
        return Some(pos + 3);
    }
    None
}

fn parse_posix_class_at(body: &[char], pos: usize) -> Option<(usize, CharMask, bool)> {
    let n = body.len();
    if pos + 4 >= n || body[pos] != '[' || body[pos + 1] != ':' {
        return None;
    }
    let mut j = pos + 2;
    let neg = if j < n && body[j] == '^' {
        j += 1;
        true
    } else {
        false
    };
    let name_start = j;
    while j < n && body[j].is_ascii_alphabetic() {
        j += 1;
    }
    if j == name_start || j + 1 >= n || body[j] != ':' || body[j + 1] != ']' {
        return None;
    }
    let name: String = body[name_start..j].iter().collect();
    let mut m = match name.as_str() {
        "ascii" => CharMask {
            ascii: ASCII_ALL_MASK,
            non_ascii: 0,
        },
        "alnum" => CharMask {
            ascii: mask_from_ascii_bytes(
                b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            ),
            non_ascii: 0,
        },
        "alpha" => CharMask {
            ascii: mask_from_ascii_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
            non_ascii: 0,
        },
        "lower" => CharMask {
            ascii: mask_from_ascii_bytes(b"abcdefghijklmnopqrstuvwxyz"),
            non_ascii: 0,
        },
        "upper" => CharMask {
            ascii: mask_from_ascii_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            non_ascii: 0,
        },
        "digit" => CharMask {
            ascii: mask_from_ascii_bytes(b"0123456789"),
            non_ascii: 0,
        },
        "xdigit" => CharMask {
            ascii: mask_from_ascii_bytes(b"0123456789ABCDEFabcdef"),
            non_ascii: 0,
        },
        "word" => word_mask(),
        "space" => space_mask(),
        "blank" => CharMask {
            ascii: mask_from_ascii_bytes(b" \t"),
            non_ascii: 0,
        },
        "print" | "graph" => CharMask {
            ascii: ((1u128 << 95) - 1) << 32,
            non_ascii: 0,
        },
        "punct" => CharMask {
            ascii: mask_from_ascii_bytes(b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
            non_ascii: 0,
        },
        "cntrl" => CharMask {
            ascii: ((1u128 << 32) - 1) | (1u128 << 127),
            non_ascii: 0,
        },
        _ => return None,
    };
    if neg {
        m = m.complement();
    }
    let broad = neg || m.ascii.count_ones() >= BROAD_CHARCLASS_POPCOUNT;
    Some((j + 2, m, broad))
}

fn read_charclass_token(
    body: &[char],
    pos: usize,
    case_insensitive: bool,
) -> (usize, CharMask, Option<u32>, Option<char>, bool) {
    let n = body.len();
    if let Some((end_pos, m, broad)) = parse_posix_class_at(body, pos) {
        return (end_pos, m, None, None, broad);
    }
    if body[pos] == '\\' && pos + 1 < n {
        let nxt = body[pos + 1];
        if matches!(nxt, 'p' | 'P') {
            if let Some(end_pos) = parse_unicode_property_end(body, pos) {
                return (end_pos, CharMask::ALL, None, None, true);
            }
        }
        if let Some((end_pos, code)) = parse_unicode_or_hex_escape(body, pos) {
            let m = char::from_u32(code)
                .map(|c| char_mask_with_case(c, case_insensitive))
                .unwrap_or(CharMask::ALL);
            return (end_pos, m, Some(code), None, false);
        }
        if matches!(nxt, 'd' | 'D' | 'w' | 'W' | 's' | 'S') {
            return (
                pos + 2,
                escape_mask(nxt).unwrap_or(CharMask::EMPTY),
                None,
                Some(nxt),
                false,
            );
        }
        if let Some(m) = escape_mask(nxt) {
            let esc_ord = match nxt {
                'a' => '\x07' as u32,
                'n' => '\n' as u32,
                'r' => '\r' as u32,
                't' => '\t' as u32,
                'f' => '\x0c' as u32,
                'v' => '\x0b' as u32,
                _ => nxt as u32,
            };
            return (pos + 2, m, Some(esc_ord), None, false);
        }
        return (
            pos + 2,
            char_mask_with_case(nxt, case_insensitive),
            Some(nxt as u32),
            None,
            false,
        );
    }
    (
        pos + 1,
        char_mask_with_case(body[pos], case_insensitive),
        Some(body[pos] as u32),
        None,
        false,
    )
}

fn eval_charclass_mask(body: &[char], negated: bool, case_insensitive: bool) -> (CharMask, bool) {
    let mut mask = CharMask::EMPTY;
    let mut seen_s = false;
    let mut seen_big_s = false;
    let mut seen_w = false;
    let mut seen_big_w = false;
    let mut seen_d = false;
    let mut seen_big_d = false;
    let mut saw_broad_token = false;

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
            let (end_pos, end_bits, end_ord, end_sh, end_broad) =
                read_charclass_token(body, idx + 1, case_insensitive);
            record_shorthand(end_sh);
            saw_broad_token |= end_broad;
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
                        if case_insensitive {
                            if start_ord <= 0x017f && 0x017f <= hi_ord {
                                mask = mask.union(char_mask_with_case('\u{017f}', true));
                            }
                            if start_ord <= 0x212a && 0x212a <= hi_ord {
                                mask = mask.union(char_mask_with_case('\u{212a}', true));
                            }
                        }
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

        let (nxt_pos, bits, single_ord, sh, tok_broad) =
            read_charclass_token(body, idx, case_insensitive);
        record_shorthand(sh);
        saw_broad_token |= tok_broad;
        mask = mask.union(bits);
        prev_single_ord = single_ord;
        idx = nxt_pos;
    }

    if case_insensitive {
        mask = mask.fold_ascii_case();
    }
    if negated {
        mask = mask.complement();
    }

    let has_complementary_pair =
        (seen_s && seen_big_s) || (seen_w && seen_big_w) || (seen_d && seen_big_d);
    let is_broad = negated
        || saw_broad_token
        || has_complementary_pair
        || mask.ascii.count_ones() >= BROAD_CHARCLASS_POPCOUNT;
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
    if !a.mask.intersects(b.mask) {
        return false;
    }
    if a.sig == b.sig {
        return true;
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
    let is_benign_space_nondigit = matches!(
        (a.sig.as_str(), b.sig.as_str()),
        ("esc:s", "esc:D") | ("esc:D", "esc:s")
    );
    if !is_benign_space_nondigit && (a.mask.is_subset_of(b.mask) || b.mask.is_subset_of(a.mask)) {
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
    let mut case_insensitive = false;
    let mut multiline = false;
    let mut dotall = false;

    let mut group_stack: Vec<GroupFrame> = Vec::new();
    let mut last_atom: Option<AtomInfo> = None;
    let mut prev_quant_states: Vec<(AtomInfo, usize)> = Vec::new();
    let mut broad_wildcard_count = 0usize;
    let mut optional_quant_count = 0usize;

    let record_atom_in_group = |stack: &mut [GroupFrame], atom: &AtomInfo| {
        if let Some(top) = stack.last_mut() {
            top.has_any_atom = true;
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
            if ch == '[' && i + 1 < n && chars[i + 1] == ':' {
                if let Some((end_pos, _, _)) = parse_posix_class_at(&chars, i) {
                    i = end_pos;
                    continue;
                }
            }
            // Fail closed on Rust nested character classes (`[[...]]`, `[a-z--[...]]`, `[a-z&&[...]]`).
            if ch == '[' {
                return true;
            }
            let min_close_idx = charclass_start + if charclass_negated { 2 } else { 1 };
            if ch == ']' && i > min_close_idx {
                in_charclass = false;
                let cc_body = &chars[min_close_idx..i];
                let (cc_mask, cc_broad) =
                    eval_charclass_mask(cc_body, charclass_negated, case_insensitive);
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
            flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            if i + 1 < n {
                let nxt = chars[i + 1];
                if ('1'..='9').contains(&nxt) {
                    return true;
                }
                if (nxt == 'g' || nxt == 'k')
                    && i + 2 < n
                    && (matches!(chars[i + 2], '<' | '{' | '\'' | '-' | '+')
                        || chars[i + 2].is_ascii_digit())
                {
                    return true;
                }
                if matches!(nxt, 'p' | 'P') {
                    if let Some(end_pos) = parse_unicode_property_end(&chars, i) {
                        let atom = AtomInfo {
                            sig: "broad".to_string(),
                            mask: CharMask::ALL,
                            is_broad: true,
                            is_charclass_or_group: true,
                        };
                        record_atom_in_group(&mut group_stack, &atom);
                        last_atom = Some(atom);
                        i = end_pos;
                        continue;
                    }
                }
                if let Some((end_pos, code)) = parse_unicode_or_hex_escape(&chars, i) {
                    let (m, sig) = match char::from_u32(code) {
                        Some(c) => {
                            let norm_ch = if case_insensitive {
                                fold_unicode_case_partner(c)
                                    .unwrap_or_else(|| c.to_ascii_lowercase())
                            } else {
                                c
                            };
                            (
                                char_mask_with_case(c, case_insensitive),
                                format!("lit:{norm_ch}"),
                            )
                        }
                        None => (CharMask::ALL, format!("u:{code:x}")),
                    };
                    let atom = AtomInfo {
                        sig,
                        mask: m,
                        is_broad: false,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                    i = end_pos;
                    continue;
                }
                if matches!(nxt, 'A' | 'Z' | 'z') {
                    last_atom = None;
                    prev_quant_states.clear();
                } else if matches!(nxt, 'b' | 'B') {
                    // \b, \B, and Rust extended word boundaries (\b{start}, \b{end},
                    // \b{start-half}, \b{end-half}) are zero-width assertions that can match
                    // mid-string; preserve overlap state across them. Fail closed on any
                    // unrecognized \b{...} or \B{...} form (Python/JS treat `{` as literal).
                    last_atom = None;
                    if i + 2 < n && chars[i + 2] == '{' {
                        if nxt != 'b' {
                            return true;
                        }
                        let Some(end_brace) = find_char_from(&chars, i + 3, '}') else {
                            return true;
                        };
                        let name: String = chars[i + 3..end_brace].iter().collect();
                        if !matches!(name.as_str(), "start" | "end" | "start-half" | "end-half") {
                            return true;
                        }
                        i = end_brace + 1;
                        continue;
                    }
                } else if matches!(nxt, 'D' | 'S' | 'W') {
                    let mut m = escape_mask(nxt).unwrap_or(CharMask::ALL);
                    if case_insensitive {
                        m = m.fold_ascii_case();
                    }
                    let atom = AtomInfo {
                        sig: format!("esc:{nxt}"),
                        mask: m,
                        is_broad: true,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                } else if matches!(nxt, 'd' | 's' | 'w') {
                    let mut m = escape_mask(nxt).unwrap_or(CharMask::EMPTY);
                    if case_insensitive {
                        m = m.fold_ascii_case();
                    }
                    let atom = AtomInfo {
                        sig: format!("esc:{nxt}"),
                        mask: m,
                        is_broad: false,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                } else if let Some(ctrl_mask) = escape_mask(nxt) {
                    let ctrl_ch = match nxt {
                        'a' => '\x07',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'f' => '\x0c',
                        'v' => '\x0b',
                        _ => nxt,
                    };
                    let atom = AtomInfo {
                        sig: format!("lit:{ctrl_ch}"),
                        mask: ctrl_mask,
                        is_broad: false,
                        is_charclass_or_group: false,
                    };
                    record_atom_in_group(&mut group_stack, &atom);
                    last_atom = Some(atom);
                } else {
                    let esc_mask = char_mask_with_case(nxt, case_insensitive);
                    let norm_ch = if case_insensitive {
                        fold_unicode_case_partner(nxt).unwrap_or_else(|| nxt.to_ascii_lowercase())
                    } else {
                        nxt
                    };
                    let atom = AtomInfo {
                        sig: format!("lit:{norm_ch}"),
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
            prev_quant_states.clear();
            i += 1;
            continue;
        }

        if ch == '[' {
            flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            in_charclass = true;
            charclass_start = i;
            charclass_negated = false;
            last_atom = None;
            i += 1;
            continue;
        }

        if ch == '(' {
            flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            if starts_with_chars(&chars, i, "(?P=") {
                return true;
            }
            if starts_with_chars(&chars, i, "(?#") {
                return true;
            }
            if group_stack.len() >= MAX_GROUP_DEPTH {
                return true;
            }
            let saved_ci = case_insensitive;
            let saved_multiline = multiline;
            let saved_dotall = dotall;
            let mut is_zero_width = false;
            let mut next_i = i + 1;
            let mut is_standalone_flag_directive = false;

            if i + 1 < n && chars[i + 1] == '?' {
                if starts_with_chars(&chars, i, "(?P<") {
                    match find_char_from(&chars, i + 4, '>') {
                        Some(end_name) if end_name > i + 4 => next_i = end_name + 1,
                        _ => return true,
                    }
                } else if starts_with_chars(&chars, i, "(?<=")
                    || starts_with_chars(&chars, i, "(?<!")
                {
                    is_zero_width = true;
                    next_i = i + 4;
                } else if starts_with_chars(&chars, i, "(?<") {
                    match find_char_from(&chars, i + 3, '>') {
                        Some(end_name) if end_name > i + 3 => next_i = end_name + 1,
                        _ => return true,
                    }
                } else if starts_with_chars(&chars, i, "(?=") || starts_with_chars(&chars, i, "(?!")
                {
                    is_zero_width = true;
                    next_i = i + 3;
                } else if starts_with_chars(&chars, i, "(?:") || starts_with_chars(&chars, i, "(?>")
                {
                    next_i = i + 3;
                } else {
                    let mut j = i + 2;
                    let mut negating = false;
                    let mut enable_x = false;
                    let mut new_ci = case_insensitive;
                    let mut new_ml = multiline;
                    let mut new_ds = dotall;
                    while j < n
                        && matches!(
                            chars[j],
                            'a' | 'i' | 'L' | 'm' | 'R' | 's' | 'u' | 'U' | 'x' | '-'
                        )
                    {
                        match chars[j] {
                            '-' => negating = true,
                            'x' if !negating => enable_x = true,
                            'i' => new_ci = !negating,
                            'm' => new_ml = !negating,
                            's' => new_ds = !negating,
                            _ => {}
                        }
                        j += 1;
                    }
                    if enable_x {
                        return true;
                    }
                    case_insensitive = new_ci;
                    multiline = new_ml;
                    dotall = new_ds;
                    if j < n && chars[j] == ':' {
                        next_i = j + 1;
                    } else if j < n && chars[j] == ')' {
                        is_standalone_flag_directive = true;
                        next_i = j + 1;
                    } else {
                        return true;
                    }
                }
            }

            if is_standalone_flag_directive {
                last_atom = None;
                i = next_i;
                continue;
            }

            let outer_states = prev_quant_states.clone();
            group_stack.push(GroupFrame {
                has_inner_q: false,
                has_inner_alt: false,
                has_broad_atom: false,
                has_any_atom: false,
                is_zero_width,
                saved_ci,
                saved_multiline,
                saved_dotall,
                union_mask: CharMask::EMPTY,
                outer_states,
                alt_exit_states: Vec::new(),
            });
            last_atom = None;
            if is_zero_width {
                prev_quant_states.clear();
            }
            i = next_i;
            continue;
        }

        if ch == ')' {
            let Some(frame) = group_stack.pop() else {
                // Unmatched closing parenthesis: fail closed.
                return true;
            };
            flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            case_insensitive = frame.saved_ci;
            multiline = frame.saved_multiline;
            dotall = frame.saved_dotall;
            let q = parse_regex_quantifier(&chars, i + 1);
            if q.exceeds_repeat_cap {
                return true;
            }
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
                if frame.has_any_atom {
                    parent.has_any_atom = true;
                }
                if frame.has_inner_q || q.is_quantifier {
                    parent.has_inner_q = true;
                }
                if frame.has_inner_alt {
                    parent.has_inner_alt = true;
                }
                if frame.has_broad_atom {
                    parent.has_broad_atom = true;
                }
                if frame.has_any_atom {
                    parent.union_mask = parent.union_mask.union(grp_atom.mask);
                }
            }
            let mut group_exit_states = frame.alt_exit_states;
            if !merge_quant_states(&mut group_exit_states, &prev_quant_states) {
                return true;
            }
            if q.is_quantifier && q.is_unbounded_or_large {
                if frame.has_broad_atom {
                    broad_wildcard_count += 1;
                    if broad_wildcard_count >= 2 {
                        return true;
                    }
                }
                if frame
                    .outer_states
                    .iter()
                    .any(|(p, chain)| atoms_may_overlap(Some(p), Some(&grp_atom), *chain))
                {
                    return true;
                }
                let next_chain = frame
                    .outer_states
                    .iter()
                    .filter(|(p, _)| p.mask.intersects(grp_atom.mask))
                    .map(|(_, c)| c + 1)
                    .max()
                    .unwrap_or(1);
                if q.can_match_zero {
                    let mut combined = frame.outer_states;
                    if !push_quant_state(&mut combined, grp_atom, next_chain) {
                        return true;
                    }
                    prev_quant_states = combined;
                } else {
                    prev_quant_states = vec![(grp_atom, next_chain)];
                }
            } else if !frame.has_any_atom || frame.is_zero_width {
                prev_quant_states = frame.outer_states;
            } else if q.is_quantifier && q.is_optional {
                // Optional group `(...)?` / `(...){0}` / `(...){0,1}` can be either skipped
                // (`outer_states`) or taken (`group_exit_states`); track both exit state sets.
                let mut combined = frame.outer_states;
                if !merge_quant_states(&mut combined, &group_exit_states) {
                    return true;
                }
                prev_quant_states = combined;
            } else {
                // Propagate trailing quantified overlap states from unquantified, `{1}`, and
                // fixed-repeat `{2}`..`{10}` groups (inner quantifiers/alternations on
                // `can_repeat_gt1` were already rejected above).
                prev_quant_states = group_exit_states;
            }
            last_atom = None;
            i = q.next_pos;
            continue;
        }

        if ch == '|' {
            flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            if let Some(top) = group_stack.last_mut() {
                top.has_inner_alt = true;
                if !merge_quant_states(&mut top.alt_exit_states, &prev_quant_states) {
                    return true;
                }
                prev_quant_states = top.outer_states.clone();
            } else {
                prev_quant_states.clear();
            }
            last_atom = None;
            i += 1;
            continue;
        }

        if ch == '.' {
            flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            let atom = AtomInfo {
                sig: "broad".to_string(),
                mask: dot_mask(dotall),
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
            if q.exceeds_repeat_cap {
                return true;
            }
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
                if let Some(ref cur) = last_atom {
                    if prev_quant_states
                        .iter()
                        .any(|(p, chain)| atoms_may_overlap(Some(p), Some(cur), *chain))
                    {
                        return true;
                    }
                    if cur.is_broad {
                        broad_wildcard_count += 1;
                        if broad_wildcard_count >= 2 {
                            return true;
                        }
                    }
                    let next_chain = prev_quant_states
                        .iter()
                        .filter(|(p, _)| p.mask.intersects(cur.mask))
                        .map(|(_, c)| c + 1)
                        .max()
                        .unwrap_or(1);
                    if q.can_match_zero {
                        if !push_quant_state(&mut prev_quant_states, cur.clone(), next_chain) {
                            return true;
                        }
                    } else {
                        prev_quant_states = vec![(cur.clone(), next_chain)];
                    }
                } else if !q.can_match_zero {
                    prev_quant_states.clear();
                }
                last_atom = None;
            } else if q.is_optional {
                last_atom = None;
            } else {
                flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
            }
            i = q.next_pos;
            continue;
        }

        flush_unquantified_atom(&mut prev_quant_states, &mut last_atom);
        if ch == '^' || ch == '$' {
            last_atom = None;
            if !multiline {
                prev_quant_states.clear();
            }
        } else {
            let m = char_mask_with_case(ch, case_insensitive);
            let norm_ch = if case_insensitive {
                fold_unicode_case_partner(ch).unwrap_or_else(|| ch.to_ascii_lowercase())
            } else {
                ch
            };
            let atom = AtomInfo {
                sig: format!("lit:{norm_ch}"),
                mask: m,
                is_broad: false,
                is_charclass_or_group: false,
            };
            record_atom_in_group(&mut group_stack, &atom);
            last_atom = Some(atom);
        }
        i += 1;
    }

    in_charclass || !group_stack.is_empty()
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

    #[test]
    fn rejects_cp04_redos_bypass_vectors() {
        let bypass_vectors = [
            // Verbose mode (?x) bypasses
            r"(?x)(a+) +",
            r"(?x)(a|a) +",
            // Case-insensitive (?i) overlap bypasses
            r"(?i)[a-z]+[A-Z]+$",
            r"(?i)a+A+a+A+a+A+!",
            // Zero-width group & optional-atom separator bypasses
            r"[a-z]+(?:)[a-z]+!",
            r"[a-z]+(?i)[a-z]+!",
            r"\w+a?\w+a?\w+a?\w+!",
            // Unicode properties, POSIX classes, hex/unicode escapes
            r"\p{Any}+a\p{Any}+b",
            r"[[:ascii:]]+a[[:ascii:]]+b",
            r"[\u{0}-\u{7f}]+a[\u{0}-\u{7f}]+b",
            // Named backreference \k<name>
            r"(?P<grp>a)\k<grp>",
            // Unbounded large brace repetition
            r"a{101}",
            r"a{999999999}",
        ];
        for pat in bypass_vectors {
            assert!(
                is_unsafe_regex(pat),
                "CP-04 bypass vector must be rejected: {pat:?}"
            );
        }

        // Benign case-insensitive and small-repeat patterns remain allowed
        assert!(!is_unsafe_regex(r"(?i)^total\s+\d{1,6}$"));
        assert!(!is_unsafe_regex(r"^(?:Budget|Actual)\s+[\d,]{1,20}$"));
    }

    #[test]
    fn rejects_audit_redos_bypasses_and_fixes_control_escape_false_positives() {
        // Finding #7: Rust inline flags U/R and (?<name>...) named capture groups
        for pat in [
            r"(?Ux)(a+) +",
            r"(?Rx)(a+) +",
            r"(?Ui)[a-z]+[A-Z]+$",
            r"(?Ri)[a-z]+[A-Z]+$",
            r"[a-z]+(?<a>)[a-z]+!",
            r"(?Z)a+",
            r"(?<unclosed",
        ] {
            assert!(
                is_unsafe_regex(pat),
                "Finding #7 bypass must be rejected: {pat:?}"
            );
        }

        // Finding #8: Nested Rust character classes
        for pat in [
            r"[[\s\S]]+a[[\s\S]]+b",
            r"[[^x]]+a[[^x]]+b",
            r"[[a-z]]+[[a-z]]+!",
            r"[a-z--[b]]+[a-z--[c]]+!",
            r"[a-z&&[a-f]]+[a-z&&[a-f]]+!",
        ] {
            assert!(
                is_unsafe_regex(pat),
                "Finding #8 nested charclass bypass must be rejected: {pat:?}"
            );
        }
        // Safe POSIX class and escaped literal '[' inside charclass remain allowed
        assert!(!is_unsafe_regex(r"^[[:digit:]]+\s+[a\[b]+$"));

        // Finding #9: Unquantified groups and \b/\B assertions preserving overlap state
        for pat in [
            r"(\w+)(\w+)(\w+)(\w+)(\w+)!$",
            r"([a-z]+)([a-z]+)!$",
            r"[a-z]+([a-z]+)!$",
            r"([a-z]+)[a-z]+!$",
            r"((?:[a-z]+))(?:[a-z]+)!$",
            r"\w+\B\w+\B\w+\B\w+\B\w+!$",
            r"[a-z]+\B[a-z]+!",
            r"[\w ]+\b[\w ]+\b[\w ]+\b[\w ]+!",
            r"(foo|[a-z]+)[a-z]+!$",
            r"[a-z]+(foo|[a-z]+)!$",
        ] {
            assert!(
                is_unsafe_regex(pat),
                "Finding #9 group/boundary bypass must be rejected: {pat:?}"
            );
        }
        // Safe unquantified groups with disjoint/separated atoms remain allowed
        assert!(!is_unsafe_regex(r"^([a-z]+)-([a-z]+)$"));
        assert!(!is_unsafe_regex(r"^\b(\d+)\s+([a-z]+)\b$"));
        assert!(!is_unsafe_regex(r"^(?<head>\d+)\s+(?<tail>[a-z]+)$"));

        // Finding #10: Bounded {0,10}/{1,10} chains, (?#...) comments, \g{...}/\k{...} backrefs
        let bounded_a = format!("{}!$", "a{0,10}".repeat(9));
        let bounded_dot = format!("{}!$", ".{0,10}".repeat(9));
        for pat in [
            bounded_a.as_str(),
            bounded_dot.as_str(),
            r"a{1,10}a{1,10}!$",
            r".{1,10}x.{1,10}",
            r"(a+)(?#x)+$",
            r"(a)\g{1}",
            r"(?P<x>a)\k{x}",
            r"(a)\g'1'",
            r"(a)\g-1",
            r"(a)\g1",
        ] {
            assert!(
                is_unsafe_regex(pat),
                "Finding #10 bounded/comment/backref bypass must be rejected: {pat:?}"
            );
        }

        // Finding #11: Control-escape + literal false positives must NOT be rejected
        for safe in [
            r"\t+t+",
            r"\n+n+",
            r"\r+r+",
            r"\f+f+",
            r"\v+v+",
            r"(?i)\n+N+",
            r"(?i)\t+T+",
        ] {
            assert!(
                !is_unsafe_regex(safe),
                "Finding #11 safe disjoint control-escape pattern falsely rejected: {safe:?}"
            );
        }
        // True control-escape self-overlaps MUST still be rejected
        assert!(is_unsafe_regex(r"\n+\n+"));
        assert!(is_unsafe_regex(r"\t+\t+"));
    }

    #[test]
    fn stack01_vb_m53_i12_rejects_five_redos_bypasses_and_unclosed_group() {
        let bypasses = [
            // 1. {0} resets overlap state
            r"[a-z]+x{0}[a-z]+!",
            // 2. Optional group (...)? discards inner quantified exit state
            r"[0-9]+([a-z]+)?([a-z]+)?[a-z]+!",
            // 3. Alternation drops earlier/middle branch exit states
            r"([a-z]+|0+)([a-z]+|1+)!",
            r"[a-z]+(|0+)[a-z]+!",
            r"([0-9]+|[a-z]+|foo)[a-z]+!",
            // 4. In-class literal separator resets overlap chain
            r"[a-z]+a[a-z]+!",
            r"\w+_\w+!",
            // 5. (?m), (?s), and Unicode case-fold partners (ſ <-> s, K <-> k)
            r"(?m)[a-z\n]+^[a-z\n]+!",
            r"(?s)\n+.+\n+",
            r"(?i)[ſ]+[s]+!",
            r"(?i)[K]+[k]+!",
            // VB-I12: unclosed group must fail closed
            r"([a-z]+",
            r"[a-z]+)",
        ];
        for pat in bypasses {
            assert!(
                is_unsafe_regex(pat),
                "VB-M53/I12 ReDoS bypass must be rejected: {pat:?}"
            );
        }
        // Safe disjoint separator & non-dotall newline patterns remain allowed
        assert!(!is_unsafe_regex(r"^[a-z]+-[a-z]+$"));
        assert!(!is_unsafe_regex(r"^\n+.+\n+$"));
    }

    #[test]
    fn proj04_to_07_rejects_optional_quant_fixed_repeat_parser_desync_and_sig_overlap_bypasses() {
        let bypasses = [
            // PROJ-04: Optional unbounded/variable quantifiers (*, {0,n}) dropping prior states
            r"[a-z]+0*[a-z]+!",
            r"[a-z]+0{0,2}[a-z]+!",
            r"[a-z]+(?:0)*[a-z]+!",
            r"[a-z]+(?:0){0,3}[a-z]+!",
            r"a+0*a+0*a+0*a+0*a+0*a+0*a+0*a+0*a+0*a+!",
            // PROJ-05: Fixed-repeat groups {2}..{10} clearing prev_quant_states
            r"[a-z]+(a){2}[a-z]+!",
            r"\d+(\d){2}\d+!",
            r"a+(a){2}a+(a){2}a+(a){2}a+(a){2}a+(a){2}a+!",
            // PROJ-06: Braced \U{...}, Rust \b{start-half}/\b{end-half}, unbounded POSIX [:...:]
            r"[\U{00}-\U{7f}]+a[\U{00}-\U{7f}]+b",
            r"[a-z]+\U{61}[a-z]+!",
            r"[\w ]+\b{start-half}[\w ]+\b{start-half}[\w ]+\b{start-half}[\w ]+!",
            r"[a-z]+\b{end-half}[a-z]+!",
            r"[a-z]+\b{unclosed",
            // REV-R01: unrecognized \b{...} or any \B{...} must fail closed
            r"\b{(a+)+}",
            r"\B{(a+)+}",
            r"\B{start}a+",
            r"\b{}a+",
            r"[[:](a+)+a:]]",
            r"[[:bogus:]]+a[[:bogus:]]+b",
            // PROJ-07: Inconsistent AtomInfo.sig across equivalent escapes/case scopes and subsets
            r"\n+\x0a+!",
            r"\x61+a+!",
            r"(?i)\x61+\x41+!",
            r"(?i:a+)A+!",
            r"(?i)a+(?-i)A+!",
            r"\w+a+!",
            r"a+\w+!",
            r"\d+0+!",
            r"0+\d+!",
            r"\s+ +!",
            r" +\s+!",
            r"(?i:ſ+)S+!",
        ];
        for pat in bypasses {
            assert!(
                is_unsafe_regex(pat),
                "PROJ-04..07 ReDoS bypass must be rejected: {pat:?}"
            );
        }

        // Benign patterns with mandatory disjoint separators or documented \s+\D+ remain allowed.
        for safe in [
            r"^2055\s+\D+\s\d",
            r"^[a-z]+\s{1,4}[a-z]+$",
            r"^[a-z]+(a-){2}[a-z]+$",
            r"^\d+(?:-\d){2}$",
            r"^[[:digit:]]+\s+[a\[b]+$",
            r"^\b{start}\d+\b{end}\s+[a-z]+$",
        ] {
            assert!(
                !is_unsafe_regex(safe),
                "Legitimate pattern must remain allowed: {safe:?}"
            );
        }
    }
}
