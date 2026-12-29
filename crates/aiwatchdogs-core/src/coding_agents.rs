//! Which AI coding agent (Claude Code, Codex, Antigravity, ...) ran a contributor node.
//!
//! Self-reported at registration (`coding_agent` / `coding_agent_model`) and snapshotted
//! onto every finding and peer verification so the public record attributes compute accurately.

use std::env;
use std::sync::OnceLock;

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::safety::{scrub_pii, truncate_preserving_redaction_tokens};

const PLACEHOLDER_AGENTS: &[&str] = &[
    "your product name",
    "product name",
    "your agent",
    "your coding agent",
    "coding agent",
    "agent",
    "agent name",
    "rule engine",
    "deterministic python v1",
    "deterministic cpu v1",
    "unknown",
    "none",
    "null",
    "n/a",
    "n a",
    "na",
    "auto",
];

const PLACEHOLDER_MODELS: &[&str] = &[
    "your model",
    "model",
    "model name",
    "your model name",
    "coding agent model",
    "rule engine",
    "deterministic python v1",
    "deterministic cpu v1",
    "unknown",
    "none",
    "null",
    "n/a",
    "n a",
    "na",
    "auto",
];

fn canonical_agent_name(key: &str) -> Option<&'static str> {
    crowdsourcecompute::quorum::canonical_coding_agent_alias(key)
}

fn safe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^A-Za-z0-9_ .+()/-]+").expect("valid safe_re"))
}

fn invisible_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}\p{Mn}]+").expect("valid invisible_re"))
}

fn strip_invisible(raw: &str) -> String {
    let ws_norm: String = raw
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect();
    invisible_re().replace_all(&ws_norm, "").into_owned()
}

fn redaction_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[REDACTED_[A-Z_]+\]").expect("valid redaction_token_re"))
}

fn non_alnum_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^a-z0-9]+").expect("valid non_alnum_re"))
}

fn hyphen_collapse_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[-_]+").expect("valid hyphen_collapse_re"))
}

fn ws_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("valid ws_re"))
}

const MAX_RAW_NFKC_INPUT_CHARS: usize = 2048;

fn bounded_nfkd(raw: &str) -> String {
    let mut end = raw.len();
    for (count, (idx, _)) in raw.char_indices().enumerate() {
        if count >= MAX_RAW_NFKC_INPUT_CHARS {
            end = idx;
            break;
        }
    }
    raw[..end].nfkd().collect()
}

fn fold_non_ascii_confusable(ch: char) -> char {
    match ch {
        '\u{058A}'
        | '\u{1806}'
        | '\u{2010}'..='\u{2015}'
        | '\u{2043}'
        | '\u{2212}'
        | '\u{2E3A}'
        | '\u{2E3B}' => '-',
        c if c.is_ascii() => c,
        c => {
            let folded = crowdsourcecompute::quorum::fold_confusable_char(c);
            if c.is_uppercase() {
                folded.to_ascii_uppercase()
            } else {
                folded
            }
        }
    }
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s;
    while cur.starts_with('(') && cur.ends_with(')') && cur.len() >= 2 {
        let inner = &cur[1..cur.len() - 1];
        let mut depth = 0i32;
        let mut balanced = true;
        for c in inner.chars() {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth < 0 {
                    balanced = false;
                    break;
                }
            }
        }
        if balanced && depth == 0 {
            cur = inner.trim();
        } else {
            break;
        }
    }
    cur
}

fn canonical_key(raw: &str) -> String {
    let nfkd = bounded_nfkd(raw);
    let stripped = strip_invisible(&nfkd);
    let folded: String = stripped
        .chars()
        .map(crowdsourcecompute::quorum::fold_confusable_char)
        .collect();
    let lower = folded.to_lowercase();
    non_alnum_re().replace_all(&lower, " ").trim().to_string()
}

fn clean_unsafe_segment(part: &str, underscores_to_hyphens: bool) -> String {
    let mut cleaned = String::with_capacity(part.len());
    let mut last = 0usize;
    for m in safe_re().find_iter(part) {
        cleaned.push_str(&part[last..m.start()]);
        let prev = part[..m.start()].chars().next_back();
        let next = part[m.end()..].chars().next();
        let prev_alnum = prev.is_some_and(|c| c.is_ascii_alphanumeric());
        let next_alnum = next.is_some_and(|c| c.is_ascii_alphanumeric());
        let prev_sep = prev.is_some_and(|c| matches!(c, '-' | '_' | '.' | '/' | '+'));
        let next_sep = next.is_some_and(|c| matches!(c, '-' | '_' | '.' | '/' | '+'));
        if prev_alnum && next_alnum {
            cleaned.push('-');
        } else if (prev_alnum || prev_sep) && (next_alnum || next_sep) {
            // Adjacent to an existing safe delimiter (`-`, `_`, `.`, `/`, `+`), so token
            // separation is already preserved without inserting a duplicate separator.
        } else {
            cleaned.push(' ');
        }
        last = m.end();
    }
    cleaned.push_str(&part[last..]);
    if underscores_to_hyphens {
        hyphen_collapse_re().replace_all(&cleaned, "-").into_owned()
    } else {
        cleaned
    }
}

fn clean_preserving_redactions(text: &str, underscores_to_hyphens: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;

    for m in redaction_token_re().find_iter(text) {
        let part = &text[last..m.start()];
        out.push_str(&clean_unsafe_segment(part, underscores_to_hyphens));
        out.push_str(m.as_str());
        last = m.end();
    }

    let tail = &text[last..];
    out.push_str(&clean_unsafe_segment(tail, underscores_to_hyphens));

    ws_re().replace_all(&out, " ").trim().to_string()
}

fn email_preserving_strip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[^A-Za-z0-9._\-\s@+%]+").expect("valid email_preserving_strip_re")
    })
}

fn strip_preserving_redactions(text: &str, re: &Regex) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in redaction_token_re().find_iter(text) {
        let seg = &text[last..m.start()];
        out.push_str(&re.replace_all(seg, ""));
        out.push_str(m.as_str());
        last = m.end();
    }
    out.push_str(&re.replace_all(&text[last..], ""));
    out
}

fn scrub_and_clean_preserving_redactions(trimmed: &str, underscores_to_hyphens: bool) -> String {
    let mut cur = scrub_pii(trimmed);
    if cur.contains('@') {
        let email_pre = strip_preserving_redactions(&cur, email_preserving_strip_re());
        if email_pre != cur {
            let resc = scrub_pii(&email_pre);
            if resc != email_pre {
                cur = resc;
            }
        }
    }
    let stripped_pre = strip_preserving_redactions(&cur, safe_re());
    if stripped_pre != cur {
        let resc = scrub_pii(&stripped_pre);
        if resc != stripped_pre {
            cur = resc;
        }
    }
    cur = clean_preserving_redactions(&cur, underscores_to_hyphens);
    for _ in 0..2 {
        let resc = scrub_pii(&cur);
        let next = clean_preserving_redactions(&resc, underscores_to_hyphens);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Map common coding-agent spellings to canonical product names; preserve other names
/// PII-scrubbed, separator/punctuation-invariant, short (`<= 40` chars), and strictly idempotent.
///
/// Runs `scrub_pii` both before and after punctuation stripping (including an `@`-preserving
/// pass) so obfuscated emails, phones, Aadhaar, and PANs can never reassemble after stripping.
pub fn normalize_coding_agent(raw: &str) -> String {
    let nfkd = bounded_nfkd(raw);
    let stripped = strip_invisible(&nfkd);
    let folded: String = stripped.chars().map(fold_non_ascii_confusable).collect();
    let trimmed: String = folded.trim().chars().take(256).collect();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        return String::new();
    }
    let key = canonical_key(&trimmed);
    if key.is_empty() || PLACEHOLDER_AGENTS.contains(&key.as_str()) {
        return String::new();
    }
    if let Some(canon) = canonical_agent_name(&key) {
        return canon.to_string();
    }

    let mut out = trimmed.clone();
    for _ in 0..16 {
        let mut cleaned = scrub_and_clean_preserving_redactions(&out, false);
        if !redaction_token_re().is_match(&cleaned) {
            cleaned = strip_outer_parens(cleaned.trim_matches([' ', '-', '_', '.', '+', '/']))
                .trim_matches([' ', '-', '_', '.', '+', '/'])
                .to_string();
        } else {
            cleaned = cleaned.trim().to_string();
        }
        let mut next = truncate_preserving_redaction_tokens(&cleaned, 40);
        if !redaction_token_re().is_match(&next) {
            next = strip_outer_parens(next.trim_matches([' ', '-', '_', '.', '+', '/']))
                .trim_matches([' ', '-', '_', '.', '+', '/'])
                .to_string();
        } else {
            next = next.trim().to_string();
        }
        if next == out {
            break;
        }
        out = next;
    }
    if crate::safety::contains_pii(&out) {
        return String::new();
    }

    let post_key = canonical_key(&out);
    if post_key.is_empty() || PLACEHOLDER_AGENTS.contains(&post_key.as_str()) {
        return String::new();
    }
    if let Some(canon) = canonical_agent_name(&post_key) {
        return canon.to_string();
    }
    out
}

/// Canonicalize model IDs (`claude-opus-4-5` == `claude_opus_4_5`), PII-scrubbed before
/// and after character stripping, short (`<= 60` chars), and strictly idempotent.
pub fn normalize_coding_agent_model(raw: &str) -> String {
    let nfkd = bounded_nfkd(raw);
    let stripped = strip_invisible(&nfkd);
    let folded: String = stripped.chars().map(fold_non_ascii_confusable).collect();
    let trimmed: String = folded.trim().chars().take(256).collect();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        return String::new();
    }
    let key = canonical_key(&trimmed);
    if key.is_empty() || PLACEHOLDER_MODELS.contains(&key.as_str()) {
        return String::new();
    }

    let mut out = trimmed.clone();
    for _ in 0..16 {
        let mut cleaned = scrub_and_clean_preserving_redactions(&out, true);
        if !redaction_token_re().is_match(&cleaned) {
            cleaned = strip_outer_parens(cleaned.trim_matches([' ', '-', '.', '+', '/']))
                .trim_matches([' ', '-', '.', '+', '/'])
                .to_string();
        } else {
            cleaned = cleaned.trim().to_string();
        }
        let mut next = truncate_preserving_redaction_tokens(&cleaned, 60);
        if !redaction_token_re().is_match(&next) {
            next = strip_outer_parens(next.trim_matches([' ', '-', '.', '+', '/']))
                .trim_matches([' ', '-', '.', '+', '/'])
                .to_string();
        } else {
            next = next.trim().to_string();
        }
        if next == out {
            break;
        }
        out = next;
    }
    if crate::safety::contains_pii(&out) {
        return String::new();
    }

    let post_key = canonical_key(&out);
    if post_key.is_empty() || PLACEHOLDER_MODELS.contains(&post_key.as_str()) {
        return String::new();
    }
    out
}

/// Canonical independence key for a coding-agent harness.
///
/// Validates non-empty, non-placeholder, PII-scrubbed attribution via [`normalize_coding_agent`]
/// before delegating to `crowdsourcecompute::quorum::norm_harness_key`.
pub fn canonical_coding_agent_key(raw: &str) -> String {
    let normalized = normalize_coding_agent(raw);
    if normalized.is_empty() {
        return String::new();
    }
    crowdsourcecompute::quorum::norm_harness_key(&normalized)
}

/// Canonical independence key for a coding-agent model.
///
/// Validates non-empty, non-placeholder, PII-scrubbed attribution via
/// [`normalize_coding_agent_model`] before delegating to
/// `crowdsourcecompute::quorum::norm_model_key`.
pub fn canonical_coding_agent_model_key(raw: &str) -> String {
    let normalized = normalize_coding_agent_model(raw);
    if normalized.is_empty() {
        return String::new();
    }
    crowdsourcecompute::quorum::norm_model_key(&normalized)
}

fn env_truthy(name: &str) -> bool {
    let val = env::var(name)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    !val.is_empty() && !matches!(val.as_str(), "0" | "false" | "no" | "off")
}

fn env_nonempty(name: &str) -> bool {
    env::var(name).is_ok_and(|v| !v.trim().is_empty())
}

/// Best-effort detection of the active coding agent from non-secret environment variables.
pub fn detect_coding_agent() -> String {
    for explicit_key in ["AIWATCHDOGS_CODING_AGENT", "CSC_HARNESS"] {
        if let Ok(explicit_raw) = env::var(explicit_key) {
            let explicit = normalize_coding_agent(&explicit_raw);
            if !explicit.is_empty() {
                return explicit;
            }
        }
    }
    if env_truthy("CLAUDECODE") || env_nonempty("CLAUDE_CODE_ENTRYPOINT") {
        return "Claude Code".to_string();
    }
    if env_nonempty("CODEX_THREAD_ID")
        || env_nonempty("CODEX_SANDBOX")
        || env_truthy("CODEX_CI")
        || env_truthy("CODEX_MANAGED_BY_NPM")
        || env_nonempty("CODEX_SHELL")
    {
        return "Codex".to_string();
    }
    if env_truthy("ANTIGRAVITY_AGENT")
        || env_nonempty("ANTIGRAVITY_CLI_ALIAS")
        || env_nonempty("AGY_SESSION_ID")
        || env_nonempty("ANTIGRAVITY_CONVERSATION_ID")
    {
        return "Antigravity".to_string();
    }
    if env_truthy("GROK_AGENT") || env_truthy("GROK_BUILD") || env_nonempty("XAI_GROK_AGENT") {
        return "Grok Build".to_string();
    }
    if env_truthy("MUSE_CODE") || env_truthy("MUSE_AGENT") {
        return "Muse Code".to_string();
    }
    if env_truthy("GEMINI_CLI") {
        return "Gemini CLI".to_string();
    }
    if env_truthy("CURSOR_AGENT") || env_nonempty("CURSOR_TRACE_ID") || env_truthy("CURSOR_CLI") {
        return "Cursor".to_string();
    }
    if env_truthy("HERMES_AGENT") || env_nonempty("HERMES_SESSION_ID") {
        return "Hermes Agent".to_string();
    }
    if env_truthy("OPENCODE") || env_nonempty("OPENCODE_CLIENT") {
        return "OpenCode".to_string();
    }
    if env_truthy("WINDSURF_SESSION") || env_nonempty("CODEIUM_EDITOR") {
        return "Windsurf".to_string();
    }
    if env_truthy("CLINE_ACTIVE") || env_nonempty("CLINE_TASK_ID") {
        return "Cline".to_string();
    }
    if env_truthy("COPILOT_CLI") || env_truthy("GITHUB_COPILOT_CLI") {
        return "GitHub Copilot".to_string();
    }
    if env_nonempty("AMP_THREAD_ID") || env_truthy("AMP_CLI") {
        return "Amp".to_string();
    }
    if env_truthy("KIRO_AGENT") {
        return "Kiro".to_string();
    }
    if env_nonempty("AIDER_MODEL") {
        return "Aider".to_string();
    }
    String::new()
}

fn model_env_vars_for_agent(canonical_agent: &str) -> &'static [&'static str] {
    match canonical_agent {
        "Claude Code" => &["CLAUDE_MODEL", "ANTHROPIC_MODEL"],
        "Codex" => &["CODEX_MODEL", "OPENAI_MODEL"],
        "Gemini CLI" => &["GEMINI_MODEL"],
        "OpenCode" => &["OPENCODE_MODEL"],
        "Cursor" => &["CURSOR_MODEL"],
        "Aider" => &["AIDER_MODEL"],
        "Antigravity" => &["ANTIGRAVITY_MODEL", "AGY_MODEL"],
        "Grok Build" => &["GROK_MODEL", "XAI_MODEL"],
        "Muse Code" => &["MUSE_MODEL"],
        "Cline" => &["CLINE_MODEL"],
        "Windsurf" => &["WINDSURF_MODEL"],
        "GitHub Copilot" => &["COPILOT_MODEL"],
        "Amp" => &["AMP_MODEL"],
        "Kiro" => &["KIRO_MODEL"],
        "Hermes Agent" => &["HERMES_MODEL"],
        "Roo Code" => &["ROO_CODE_MODEL"],
        _ => &[],
    }
}

fn detect_coding_agent_model_with_lookup<F>(
    coding_agent: Option<&str>,
    detected_agent: &str,
    lookup: F,
) -> String
where
    F: Fn(&str) -> Option<String>,
{
    for explicit_key in ["AIWATCHDOGS_CODING_AGENT_MODEL", "CSC_MODEL"] {
        if let Some(raw) = lookup(explicit_key) {
            let candidate = normalize_coding_agent_model(&raw);
            if !candidate.is_empty() {
                return candidate;
            }
        }
    }

    let active_agent = coding_agent
        .map(normalize_coding_agent)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| normalize_coding_agent(detected_agent));
    if active_agent.is_empty() {
        return String::new();
    }

    for var_name in model_env_vars_for_agent(&active_agent) {
        if let Some(raw) = lookup(var_name) {
            let candidate = normalize_coding_agent_model(&raw);
            if !candidate.is_empty() {
                return candidate;
            }
        }
    }
    String::new()
}

/// Best-effort detection of a specific coding agent's model from non-secret environment variables.
///
/// Always honors `AIWATCHDOGS_CODING_AGENT_MODEL` first, then restricts automatic fallback
/// detection strictly to env vars belonging to the active coding agent so unrelated cloud
/// provider env vars (e.g., `ANTHROPIC_MODEL`, `OPENAI_MODEL`, `GEMINI_MODEL`) are never
/// misattributed across providers or harnesses.
pub fn detect_coding_agent_model_for(coding_agent: Option<&str>) -> String {
    let fallback_agent = if coding_agent
        .map(normalize_coding_agent)
        .is_some_and(|s| !s.is_empty())
    {
        String::new()
    } else {
        detect_coding_agent()
    };
    detect_coding_agent_model_with_lookup(coding_agent, &fallback_agent, |k| env::var(k).ok())
}

/// Best-effort detection of the active coding agent's model from non-secret environment variables,
/// scoped to [`detect_coding_agent`].
pub fn detect_coding_agent_model() -> String {
    detect_coding_agent_model_for(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_email_before_stripping_at_sign() {
        let agent_out = normalize_coding_agent("rahul.sharma@gmail.com");
        let model_out = normalize_coding_agent_model("rahul.sharma@gmail.com");
        assert!(!agent_out.contains("rahul.sharma"), "got {agent_out}");
        assert!(!agent_out.contains("gmail"), "got {agent_out}");
        assert!(!model_out.contains("rahul.sharma"), "got {model_out}");
        assert!(!model_out.contains("gmail"), "got {model_out}");
    }

    #[test]
    fn q4_q4b_canonicalization_and_strict_idempotency() {
        assert_eq!(normalize_coding_agent("Claude Code"), "Claude Code");
        assert_eq!(normalize_coding_agent("Claude_Code"), "Claude Code");
        assert_eq!(normalize_coding_agent("claude-code!"), "Claude Code");
        assert_eq!(normalize_coding_agent("Gemini CLI"), "Gemini CLI");
        assert_eq!(normalize_coding_agent("gemini"), "Gemini CLI");
        assert_eq!(normalize_coding_agent("Codex"), "Codex");
        assert_eq!(normalize_coding_agent("codex-cli"), "Codex");
        assert_eq!(normalize_coding_agent("devin"), "Devin");
        assert_eq!(normalize_coding_agent("<your agent>"), "");
        assert_eq!(normalize_coding_agent("unknown!"), "");

        assert_eq!(
            normalize_coding_agent_model("claude-opus-4-5"),
            normalize_coding_agent_model("claude_opus_4_5")
        );
        assert_eq!(
            normalize_coding_agent_model("claude-opus-4-5!"),
            "claude-opus-4-5"
        );

        let samples = [
            "Claude_Code",
            "claude-code!",
            "\u{ff23}\u{ff4c}\u{ff41}\u{ff55}\u{ff44}\u{ff45}\u{3000}\u{ff23}\u{ff4f}\u{ff44}\u{ff45}",
            "gemini",
            "codex-cli",
            "Some New Agent!",
            "rahul.sharma@gmail.com",
            "unknown!",
            "claude_opus_4_5",
            "Claude Opus",
            "roo_code",
            "agy",
        ];
        for s in samples {
            let a1 = normalize_coding_agent(s);
            assert_eq!(
                normalize_coding_agent(&a1),
                a1,
                "agent not idempotent for {s:?}"
            );
            let m1 = normalize_coding_agent_model(s);
            assert_eq!(
                normalize_coding_agent_model(&m1),
                m1,
                "model not idempotent for {s:?}"
            );
        }
    }

    #[test]
    fn d106_model_detection_is_scoped_to_active_coding_agent() {
        let env_map = |pairs: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |key: &str| -> Option<String> {
                owned.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
            }
        };

        // No active coding agent -> must NOT pick up cloud provider env vars
        let cloud_only = env_map(&[
            ("OPENAI_MODEL", "gpt-4o-mini"),
            ("ANTHROPIC_MODEL", "claude-sonnet-4"),
            ("GEMINI_MODEL", "gemini-2.5-flash"),
            ("CODEX_MODEL", "gpt-5.3-codex"),
        ]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(None, "", &cloud_only),
            "",
            "must not misattribute unrelated provider model when no coding agent is active"
        );

        // Active Claude Code -> ignores CODEX_MODEL and GEMINI_MODEL, uses CLAUDE_MODEL / ANTHROPIC_MODEL
        let claude_env = env_map(&[
            ("CODEX_MODEL", "gpt-5.3-codex"),
            ("GEMINI_MODEL", "gemini-2.5-pro"),
            ("ANTHROPIC_MODEL", "claude-sonnet-4-20250514"),
        ]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("claude-code"), "", &claude_env),
            "claude-sonnet-4-20250514"
        );
        assert_eq!(
            detect_coding_agent_model_with_lookup(None, "Claude Code", &claude_env),
            "claude-sonnet-4-20250514"
        );

        // Active Codex -> ignores ANTHROPIC_MODEL and GEMINI_MODEL, picks CODEX_MODEL
        let codex_env = env_map(&[
            ("ANTHROPIC_MODEL", "claude-opus-4-6"),
            ("GEMINI_MODEL", "gemini-2.5-pro"),
            ("CODEX_MODEL", "gpt-5.3-codex"),
        ]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Codex"), "", &codex_env),
            "gpt-5.3-codex"
        );

        // Active Gemini CLI -> ignores CODEX_MODEL and ANTHROPIC_MODEL
        let gemini_env = env_map(&[
            ("CODEX_MODEL", "gpt-5.3-codex"),
            ("ANTHROPIC_MODEL", "claude-opus-4-6"),
        ]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Gemini CLI"), "", &gemini_env),
            ""
        );

        // Active Antigravity, Grok Build, and Muse Code resolve their scoped model env vars
        let grok_env = env_map(&[
            ("OPENAI_MODEL", "gpt-5.4"),
            ("GROK_MODEL", "Composer"),
            ("MUSE_MODEL", "muse-ember-1.0"),
            ("ANTIGRAVITY_MODEL", "Gemini 4 Neon"),
        ]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Grok Build"), "", &grok_env),
            "Composer"
        );
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Muse Code"), "", &grok_env),
            "muse-ember-1.0"
        );
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Antigravity"), "", &grok_env),
            "Gemini 4 Neon"
        );
        let xai_env = env_map(&[("XAI_MODEL", "grok-4")]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Grok Build"), "", &xai_env),
            "grok-4"
        );

        // Explicit AIWATCHDOGS_CODING_AGENT_MODEL always wins regardless of active agent
        let explicit_env = env_map(&[
            ("AIWATCHDOGS_CODING_AGENT_MODEL", "custom-model-v2"),
            ("CODEX_MODEL", "gpt-5.3-codex"),
        ]);
        assert_eq!(
            detect_coding_agent_model_with_lookup(None, "", &explicit_env),
            "custom-model-v2"
        );
    }

    #[test]
    fn co07_pii_cannot_reassemble_after_punctuation_stripping() {
        for raw in [
            "2345*6789*0124",
            "98765!43210",
            "ABCDE#1234F",
            "rahul.sharma*@gmail.com",
        ] {
            let a = normalize_coding_agent(raw);
            let m = normalize_coding_agent_model(raw);
            for (kind, out) in [("agent", &a), ("model", &m)] {
                assert!(
                    out.contains("[REDACTED_"),
                    "CO-07 {kind} leaked PII on {raw:?} -> {out:?}"
                );
                assert!(!out.contains("234567890124"), "{out:?}");
                assert!(!out.contains("9876543210"), "{out:?}");
                assert!(!out.contains("ABCDE1234F"), "{out:?}");
                assert!(!out.contains("gmail"), "{out:?}");
            }
            assert_eq!(normalize_coding_agent(&a), a, "agent not idempotent: {a:?}");
            assert_eq!(
                normalize_coding_agent_model(&m),
                m,
                "model not idempotent: {m:?}"
            );
        }
    }

    #[test]
    fn audit17_homoglyph_and_invisible_join_control_normalized_and_rejected() {
        assert_eq!(normalize_coding_agent("unknown\u{200d}"), "");
        assert_eq!(normalize_coding_agent("unkn\u{043e}wn"), "");
        assert_eq!(normalize_coding_agent("Cl\u{0430}ude Code"), "Claude Code");
        assert_eq!(normalize_coding_agent("Claude\u{034f} Code"), "Claude Code");
        assert_eq!(normalize_coding_agent("Claude\u{fe0f} Code"), "Claude Code");
        assert_eq!(normalize_coding_agent_model("unknown\u{200d}"), "");
        assert_eq!(normalize_coding_agent_model("n\u{043e}ne"), "");

        // Non-alias custom names drop non-ASCII homoglyphs & invisible marks cleanly and stay idempotent
        let custom = normalize_coding_agent("My\u{200d}Agent\u{034f} \u{0430}1");
        assert!(custom.is_ascii(), "got {custom:?}");
        assert_eq!(normalize_coding_agent(&custom), custom);

        // Homoglyph Claude Code still resolves its scoped model env vars
        let claude_env = |key: &str| -> Option<String> {
            (key == "ANTHROPIC_MODEL").then(|| "claude-sonnet-4".to_string())
        };
        assert_eq!(
            detect_coding_agent_model_with_lookup(Some("Cl\u{0430}ude Code"), "", claude_env),
            "claude-sonnet-4"
        );
    }

    #[test]
    fn stack01_vb_h30_bracket_and_slash_obfuscated_emails_scrubbed_and_bounded_nfkc() {
        for raw in ["rahul.sharma[@]gmail.com", "rahul.sharma/@/gmail.com"] {
            let a = normalize_coding_agent(raw);
            let m = normalize_coding_agent_model(raw);
            for (kind, out) in [("agent", &a), ("model", &m)] {
                assert!(
                    out.contains("[REDACTED_EMAIL]"),
                    "VB-H30 {kind} leaked email on {raw:?} -> {out:?}"
                );
                assert!(!out.contains("gmail"), "{out:?}");
            }
        }
        // Huge input must complete cleanly and stay bounded
        let huge = format!("{}CustomAgent", " ".repeat(100_000));
        let _ = normalize_coding_agent(&huge);
    }

    #[test]
    fn wave2_vb2_awd_h15_post_truncation_pii_scrubbed_and_idempotent() {
        for raw in [
            "my-custom-agent-v1-build-refx-98765432101",
            "my-agent-prefix-padded-to-30x-ABCDE1234FX",
            "my-agent-prefix-padded-to-28x-2345678901249",
        ] {
            let a = normalize_coding_agent(raw);
            assert!(
                !crate::safety::contains_pii(&a),
                "VB2-AWD-H15 normalize_coding_agent leaked PII: {raw:?} -> {a:?}"
            );
            assert!(a.chars().count() <= 40, "exceeded 40 chars: {a:?}");
            assert_eq!(normalize_coding_agent(&a), a, "agent not idempotent: {a:?}");
        }

        for raw in [
            "my-custom-model-v1-build-reference-pad-padding-xx-98765432101",
            "my-custom-model-v1-build-reference-pad-padding-xx-ABCDE1234FX",
            "my-custom-model-v1-build-reference-pad-padding-x-2345678901249",
        ] {
            let m = normalize_coding_agent_model(raw);
            assert!(
                !crate::safety::contains_pii(&m),
                "VB2-AWD-H15 normalize_coding_agent_model leaked PII: {raw:?} -> {m:?}"
            );
            assert!(m.chars().count() <= 60, "exceeded 60 chars: {m:?}");
            assert_eq!(
                normalize_coding_agent_model(&m),
                m,
                "model not idempotent: {m:?}"
            );
        }
    }

    #[test]
    fn core01_canonicalization_punctuation_placeholders_and_homoglyph_folding() {
        // Punctuation/separator alias variants must collapse to the same canonical harness & key
        for (raw, expected_name, expected_key) in [
            ("Codex", "Codex", "codex"),
            ("Codex.CLI", "Codex", "codex"),
            ("Codex/CLI", "Codex", "codex"),
            ("Codex+", "Codex", "codex"),
            ("(Codex)", "Codex", "codex"),
            ("OpenAI.Codex", "Codex", "codex"),
            ("Antigravity", "Antigravity", "antigravity"),
            ("AGY+", "Antigravity", "antigravity"),
            ("(AGY)", "Antigravity", "antigravity"),
            ("Google.Antigravity", "Antigravity", "antigravity"),
            ("Antigravity.CLI", "Antigravity", "antigravity"),
            ("Antigravity/CLI", "Antigravity", "antigravity"),
            ("\u{0410}ntigravity", "Antigravity", "antigravity"),
            ("ClaudeCode+", "Claude Code", "claude-code"),
            ("Claude.Code", "Claude Code", "claude-code"),
            ("(Claude Code)", "Claude Code", "claude-code"),
            ("Cl\u{00e1}ude Code", "Claude Code", "claude-code"),
            ("Grok+", "Grok Build", "grok-build"),
            ("Grok.CLI", "Grok Build", "grok-build"),
            ("xAI.Grok", "Grok Build", "grok-build"),
        ] {
            assert_eq!(
                normalize_coding_agent(raw),
                expected_name,
                "CORE-01 alias mismatch for {raw:?}"
            );
            assert_eq!(
                canonical_coding_agent_key(raw),
                expected_key,
                "CORE-01 canonical key mismatch for {raw:?}"
            );
            assert_eq!(
                normalize_coding_agent(&normalize_coding_agent(raw)),
                expected_name,
                "CORE-01 non-idempotent for {raw:?}"
            );
        }

        // Placeholder variants with punctuation must be rejected
        for placeholder in [
            "unknown+",
            "none+",
            "(none)",
            "rule.engine",
            "n/a",
            "(n/a)",
            "n.a.",
            "auto+",
            "agent+",
        ] {
            assert_eq!(
                normalize_coding_agent(placeholder),
                "",
                "CORE-01 agent placeholder bypassed: {placeholder:?}"
            );
            assert_eq!(canonical_coding_agent_key(placeholder), "");
        }
        for placeholder in [
            "(none)",
            "none+",
            "model+",
            "unknown+",
            "rule.engine",
            "n/a",
            "(n/a)",
            "n.a.",
            "auto+",
        ] {
            assert_eq!(
                normalize_coding_agent_model(placeholder),
                "",
                "CORE-01 model placeholder bypassed: {placeholder:?}"
            );
            assert_eq!(canonical_coding_agent_model_key(placeholder), "");
        }

        // Cyrillic/Greek/accent homoglyphs must fold to ASCII letters instead of being deleted
        for model_variant in [
            "claude-opus-4-6",
            "cl\u{0430}ude-opus-4-6",
            "claude-\u{043e}pus-4-6",
            "cl\u{0430}ude-\u{043e}pus-4-6",
            "cl\u{03b1}ude-\u{03bf}pus-4-6",
            "cl\u{00e1}ude-opus-4-6",
            "claude_opus_4_6",
            "(claude-opus-4-6)",
            "claude-opus-4-6+",
        ] {
            assert_eq!(
                normalize_coding_agent_model(model_variant),
                "claude-opus-4-6",
                "CORE-01 model homoglyph/wrapper mismatch for {model_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_model_key(model_variant),
                "claude-opus-4-6",
                "CORE-01 canonical model key mismatch for {model_variant:?}"
            );
        }
        assert_eq!(
            normalize_coding_agent_model("\u{0421}laude-Opus-4-6"),
            "Claude-Opus-4-6"
        );
        assert_eq!(
            canonical_coding_agent_model_key("\u{0421}laude-Opus-4-6"),
            "claude-opus-4-6"
        );
        // Leading '+' padding cannot truncate away the model name
        let padded = format!("{}claude-opus-4-6", "+".repeat(50));
        assert_eq!(normalize_coding_agent_model(&padded), "claude-opus-4-6");
        assert_eq!(canonical_coding_agent_model_key(&padded), "claude-opus-4-6");

        // Non-alias custom agents fold homoglyphs cleanly rather than dropping characters
        assert_eq!(
            normalize_coding_agent("My\u{200d}Agent\u{034f} \u{0430}1"),
            "MyAgent a1"
        );
        assert_eq!(
            canonical_coding_agent_key("MyAgent \u{0430}1"),
            canonical_coding_agent_key("MyAgent a1")
        );
        // Balanced inner parens in real model names are preserved
        assert_eq!(
            normalize_coding_agent_model("gpt-4o (preview)"),
            "gpt-4o (preview)"
        );
    }

    #[test]
    fn rev_r05_unicode_dash_homoglyphs_fold_to_ascii_hyphen() {
        // Every Unicode hyphen/dash/minus lookalike must fold to ASCII '-' instead of being deleted
        for model_variant in [
            "claude\u{2010}opus-4-6",
            "claude-opus\u{2010}4-6",
            "claude-opus-4\u{2010}6",
            "claude\u{2011}opus\u{2012}4\u{2013}6",
            "claude\u{2014}opus\u{2015}4\u{2212}6",
            "claude\u{fe58}opus\u{fe63}4\u{ff0d}6",
        ] {
            assert_eq!(
                normalize_coding_agent_model(model_variant),
                "claude-opus-4-6",
                "REV-R05 model dash homoglyph mismatch for {model_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_model_key(model_variant),
                "claude-opus-4-6",
                "REV-R05 canonical model key mismatch for {model_variant:?}"
            );
            assert_eq!(
                normalize_coding_agent_model(&normalize_coding_agent_model(model_variant)),
                "claude-opus-4-6"
            );
        }

        // Non-alias custom harnesses also preserve separator parity with crowdsourcecompute
        for harness_variant in [
            "My\u{2010}Custom-Agent",
            "My-Custom\u{2013}Agent",
            "My\u{2014}Custom\u{2212}Agent",
            "My\u{2011}Custom\u{2015}Agent",
        ] {
            assert_eq!(
                normalize_coding_agent(harness_variant),
                "My-Custom-Agent",
                "REV-R05 harness dash homoglyph mismatch for {harness_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_key(harness_variant),
                "my-custom-agent",
                "REV-R05 canonical harness key mismatch for {harness_variant:?}"
            );
        }

        // Dash-separated PII continues to be scrubbed cleanly after folding
        for pii in [
            "2345\u{2010}6789\u{2010}0124",
            "98765\u{2013}43210",
            "2345:6789:0124",
            "ABCDE:1234F",
        ] {
            let a = normalize_coding_agent(pii);
            let m = normalize_coding_agent_model(pii);
            assert!(a.contains("[REDACTED_"), "agent leaked PII: {a:?}");
            assert!(m.contains("[REDACTED_"), "model leaked PII: {m:?}");
            assert!(!crate::safety::contains_pii(&a));
            assert!(!crate::safety::contains_pii(&m));
        }

        // Non-safe separator punctuation (`:`, `,`, `;`, `~`, `=`, `\u{2043}`, `\u{00b7}`,
        // `\u{058a}`, `\u{2e3a}`) must fold into token separators for exact parity with
        // `crowdsourcecompute::quorum::norm_model_key` / `norm_harness_key`.
        for model_variant in [
            "claude:opus-4-6",
            "claude,opus;4~6",
            "claude=opus-4-6",
            "claude\u{2043}opus-4-6",
            "claude\u{00b7}opus-4-6",
            "claude\u{058a}opus-4-6",
            "claude\u{2e3a}opus-4-6",
            "claude::opus-4-6",
        ] {
            assert_eq!(
                normalize_coding_agent_model(model_variant),
                "claude-opus-4-6",
                "CORE-01/REV-R05 separator mismatch for {model_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_model_key(model_variant),
                "claude-opus-4-6",
                "CORE-01/REV-R05 canonical model key mismatch for {model_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_model_key(model_variant),
                crowdsourcecompute::quorum::norm_model_key(model_variant),
                "crowdsourcecompute norm_model_key parity mismatch for {model_variant:?}"
            );
        }

        for harness_variant in [
            "My:Custom-Agent",
            "My,Custom;Agent",
            "My~Custom=Agent",
            "My\u{2043}Custom\u{00b7}Agent",
            "My\u{058a}Custom\u{2e3a}Agent",
        ] {
            assert_eq!(
                normalize_coding_agent(harness_variant),
                "My-Custom-Agent",
                "CORE-01/REV-R05 harness separator mismatch for {harness_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_key(harness_variant),
                "my-custom-agent",
                "CORE-01/REV-R05 canonical harness key mismatch for {harness_variant:?}"
            );
            assert_eq!(
                canonical_coding_agent_key(harness_variant),
                crowdsourcecompute::quorum::norm_harness_key(harness_variant),
                "crowdsourcecompute norm_harness_key parity mismatch for {harness_variant:?}"
            );
        }

        // Provider prefixes remain preserved while inner separator punctuation folds cleanly
        assert_eq!(
            normalize_coding_agent_model("anthropic/claude-opus-4-6"),
            "anthropic/claude-opus-4-6"
        );
        assert_eq!(
            normalize_coding_agent_model("anthropic/claude:opus-4-6"),
            "anthropic/claude-opus-4-6"
        );
        assert_eq!(
            canonical_coding_agent_model_key("anthropic/claude:opus-4-6"),
            "anthropic-claude-opus-4-6"
        );
        assert_eq!(canonical_coding_agent_key("AGY+"), "antigravity");
    }
}
