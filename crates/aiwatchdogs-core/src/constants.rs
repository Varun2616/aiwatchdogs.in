//! Canonical shared constants across CLI, Hub Desk, and CrowdsourceCompute protocol.
//!
//! Keeping reserved handles, generic AI agent handles, handle validation, and
//! exclude-releaser task release reasons in one module prevents divergence
//! between client auto-detection, desk registration, and protocol handlers.

use std::sync::{LazyLock, OnceLock};

use regex::Regex;

/// System/administrative handles that cannot be registered by contributors.
pub const RESERVED_HANDLES: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "system",
    "hub",
    "moderator",
    "editorial-review",
    "aiwatchdogs",
    "official",
    "support",
    "security",
    "staff",
    "owner",
    "operator",
    "desk",
    "api",
    "unknown",
    "anonymous",
];

/// Coding-agent / AI product / protocol names that belong in `coding_agent`,
/// never as a volunteer contributor handle.
pub const GENERIC_AGENT_HANDLES: &[&str] = &[
    "cursor",
    "codex",
    "codex-cli",
    "claude",
    "claude-code",
    "claudecode",
    "antigravity",
    "agy",
    "gemini",
    "gemini-cli",
    "copilot",
    "github-copilot",
    "windsurf",
    "opencode",
    "cline",
    "roo-code",
    "hermes",
    "hermes-agent",
    "muse-code",
    "kilo-code",
    "command-code",
    "pi-agent",
    "chatgpt",
    "openai",
    "anthropic",
    "google",
    "deepseek",
    "qwen",
    "perplexity",
    "aider",
    "devin",
    "kiro",
    "amp",
    "grok",
    "crowdsourcecompute",
    "crowdsourcecompute-cli",
    "rule-engine",
];

/// Strictly unambiguous AI coding-agent / LLM brand single tokens (never ordinary English
/// words or human names) used for Pattern B (`codex-2`, `codex-bot`) and Pattern C
/// (`piyush-codex`, `piyush-antigravity`) without false positives on real human usernames.
const STRICT_AI_AGENT_SINGLE_TOKENS: &[&str] = &[
    "claudecode",
    "codex",
    "antigravity",
    "opencode",
    "chatgpt",
    "openai",
    "anthropic",
    "deepseek",
    "qwen",
    "musecode",
    "kilocode",
    "roocode",
    "commandcode",
    "crowdsourcecompute",
];

/// Broader AI-product tokens checked ONLY under explicit auto-fallback prefixes (`civic-*`,
/// `agent-*`, `bot-*`, `ai-*`, `swarm-*`, `worker-*`, `node-*`) so auto-generated handles like
/// `civic-claude-code-ba4a`, `civic-gemini-53d9`, `civic-cursor-91a2`, `civic-devin-dead`
/// are rejected while real names (`john-hermes`, `magnum-opus`, `claude-dev`, `claude-42`,
/// `mike-cursor`, `basho-haiku`, `max-sonnet`, `dave-claude`, `john-gpt`) are allowed.
const FALLBACK_PREFIX_AI_TOKENS: &[&str] = &[
    "claude",
    "gemini",
    "cursor",
    "copilot",
    "windsurf",
    "cline",
    "hermes",
    "aider",
    "grok",
    "perplexity",
    "gpt",
    "devin",
    "kiro",
    "amp",
    "agy",
];

const UNAMBIGUOUS_AI_AGENT_PAIR_TOKENS: &[&str] = &[
    "claude-code",
    "claude-agent",
    "codex-cli",
    "openai-codex",
    "gemini-cli",
    "github-copilot",
    "hermes-agent",
    "muse-code",
    "kilo-code",
    "command-code",
    "roo-code",
    "rule-engine",
    "pi-agent",
    "zed-ai",
];

const AI_HANDLE_FALLBACK_PREFIXES: &[&str] =
    &["civic", "agent", "bot", "ai", "swarm", "worker", "node"];

const AI_HANDLE_GENERIC_SUFFIXES: &[&str] = &[
    "cli", "agent", "bot", "worker", "node", "user", "pro", "flash", "mini", "max", "code", "ai",
    "dev", "run", "runner", "swarm", "audit", "auditor", "reader", "verifier", "checker",
];

/// Canonical task release reasons for which the Hub excludes/cools down the releasing
/// handle from immediately reclaiming the same task (preventing spin-loops and burned retries).
pub const TASK_SKIP_REASONS_EXCLUDE_RELEASER: &[&str] = &[
    "released",
    "other",
    "content_not_found",
    "unreadable_source",
    "unevaluable_source",
    "digest_mismatch",
    "source_http_forbidden",
    "source_403", // older CLIs (read-claim / swarm-claim)
    "source_unavailable",
    "source_unreachable",
    "source_integrity_failed",
    "statement_seems_false",
    "invalid_unit",
    "policy_blocked",
    "reading_verification_failed",
    "ruleset_mismatch",
    "unsupported_task_type",
    "unsupported_methodology",
    "out_of_time",
    "network_error",
    "network_timeout",
    "execution_error",
    "protocol_other",
    "missing_prerequisite",
    "exhausted",
    "reduced",
];

/// Transient release reasons that apply a short per-handle cooldown (default 10m) rather than
/// a long exclusion so temporary `.gov.in`/network glitches never permanently lock out contributors.
pub const TASK_TRANSIENT_COOLDOWN_REASONS: &[&str] = &[
    "network_error",
    "network_timeout",
    "source_unavailable",
    "source_unreachable",
    "out_of_time",
    "other",
    "protocol_other",
    "released",
    "execution_error",
];

/// Objective, task-intrinsic broken-source release reasons that apply a 24h per-handle cooldown
/// and count toward pairwise-independent poison-pill auto-quarantine (3 independent contributors).
///
/// Client-specific, geo-dependent, or subjective reasons (`source_http_forbidden`, `source_403`,
/// `policy_blocked`, `statement_seems_false`, `execution_error`) are intentionally excluded so
/// foreign-IP `.gov.in` geo-blocks or misconfigured local runners can never quarantine valid tasks.
pub const TASK_POISON_PILL_RELEASE_REASONS: &[&str] = &[
    "content_not_found",
    "digest_mismatch",
    "source_integrity_failed",
    "unreadable_source",
    "unevaluable_source",
    "invalid_unit",
];

/// Capability, geo-block, policy, or ruleset skip reasons that apply a 24h per-handle cooldown
/// without poisoning or quarantining the task for other capable contributors.
pub const TASK_CAPABILITY_SKIP_REASONS: &[&str] = &[
    "source_http_forbidden",
    "source_403",
    "policy_blocked",
    "statement_seems_false",
    "ruleset_mismatch",
    "unsupported_task_type",
    "unsupported_methodology",
    "reading_verification_failed",
    "missing_prerequisite",
    "exhausted",
    "reduced",
];

/// Canonical task release reasons that do NOT exclude the releasing handle from
/// reclaiming the task later (transient interruptions or agent token/cost budget limits).
pub const TASK_RELEASE_REASONS_NON_EXCLUDING: &[&str] = &["interrupted", "budget_exhausted"];

/// Editorial statuses representing a settled human adjudication that automated quorum
/// reconciliation must not overwrite or demote.
pub const SETTLED_EDITORIAL_STATUSES: &[&str] = &[
    "editorially_verified",
    "restored",
    "retracted",
    "quarantined",
];

/// Finding lifecycle statuses counted as published / verified civic leads.
pub const PUBLISHED_FINDING_STATUSES: &[&str] = &[
    "verified",
    "rti_filed",
    "corrected",
    "official_response_logged",
];

/// Finding lifecycle statuses under active editorial hold, review, dispute, retraction, or quarantine
/// where RTI filing and public exposure must be gated.
pub const EDITORIAL_HOLD_STATUSES: &[&str] = &[
    "editorial_hold",
    "under_review",
    "under_editorial_review",
    "editorial_review",
    "retracted",
    "retracted_false_positive",
    "disputed",
    "quarantined",
];

/// Finding lifecycle statuses surfaced in the public graveyard / accountability log.
pub const GRAVEYARD_STATUSES: &[&str] = &[
    "retracted_false_positive",
    "retracted",
    "disputed",
    "under_review",
    "under_editorial_review",
    "editorial_review",
];

/// Compiled canonical handle syntax pattern: `\A[a-z0-9][a-z0-9_-]{1,31}\z`.
pub static HANDLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[a-z0-9][a-z0-9_-]{1,31}\z").expect("HANDLE_RE is a valid static regex")
});

fn handle_sep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[-_]+").expect("handle_sep_re is a valid static regex"))
}

/// Return `true` if `handle` (normalizing `_`/`-` variants and collapsed forms) is a reserved system handle.
pub fn is_reserved_handle(handle: &str) -> bool {
    let raw = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if raw.is_empty() {
        return false;
    }
    let norm = handle_sep_re().replace_all(&raw, "-");
    let collapsed = norm.replace('-', "");
    RESERVED_HANDLES.contains(&raw.as_str())
        || RESERVED_HANDLES.contains(&norm.as_ref())
        || RESERVED_HANDLES
            .iter()
            .any(|h| h.replace('-', "") == collapsed)
}

/// Canonical separator-stripped handle key (`piyush-bodaa` -> `piyushbodaa`) used to prevent
/// accidental duplicate profiles for the same human contributor across different AI agents.
pub fn canonical_handle_key(handle: &str) -> String {
    handle
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase()
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .collect()
}

fn is_numeric_or_hex_suffix(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 8
        && tok.bytes().all(|b| b.is_ascii_hexdigit())
        && tok.bytes().any(|b| b.is_ascii_digit())
}

fn is_strict_ai_token(tok: &str) -> bool {
    STRICT_AI_AGENT_SINGLE_TOKENS.contains(&tok)
}

fn is_fallback_prefix_ai_token(tok: &str) -> bool {
    STRICT_AI_AGENT_SINGLE_TOKENS.contains(&tok) || FALLBACK_PREFIX_AI_TOKENS.contains(&tok)
}

fn is_unambiguous_ai_pair(a: &str, b: &str) -> bool {
    let pair = format!("{a}-{b}");
    UNAMBIGUOUS_AI_AGENT_PAIR_TOKENS.contains(&pair.as_str())
}

/// Return `true` if `handle` is an AI-agent-derived compound handle (`civic-claude-code-ba4a`,
/// `civic-codex-a4cf5e`, `civic-gemini-53d9`, `piyush-codex`, `claude-code-2`, etc.).
/// One contributor must keep one personal/GitHub handle across all AI coding agents they run.
pub fn is_ai_agent_derived_handle(handle: &str) -> bool {
    let norm = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = norm.split(['-', '_']).filter(|s| !s.is_empty()).collect();
    if tokens.len() < 2 {
        return false;
    }

    // Pattern A: auto-fallback prefix (`civic-*`, `agent-*`, `bot-*`, `ai-*`, `swarm-*`, `worker-*`, `node-*`)
    // containing a coding-agent token or pair anywhere in the remaining segments.
    if AI_HANDLE_FALLBACK_PREFIXES.contains(&tokens[0]) {
        for i in 1..tokens.len() {
            if is_fallback_prefix_ai_token(tokens[i]) {
                return true;
            }
            if i + 1 < tokens.len() && is_unambiguous_ai_pair(tokens[i], tokens[i + 1]) {
                return true;
            }
        }
    }

    // Pattern B: leading unambiguous AI coding-agent pair (`claude-code-*`, `gemini-cli-*`) or
    // strict brand token (`codex-*`, `antigravity-*`) followed by digits/hex or agent role suffixes.
    let rest_after_lead = if is_unambiguous_ai_pair(tokens[0], tokens[1]) {
        Some(&tokens[2..])
    } else if is_strict_ai_token(tokens[0]) {
        Some(&tokens[1..])
    } else {
        None
    };
    if let Some(rest) = rest_after_lead {
        if !rest.is_empty()
            && rest.iter().all(|t| {
                is_numeric_or_hex_suffix(t)
                    || AI_HANDLE_GENERIC_SUFFIXES.contains(t)
                    || (t.len() == 2 && t.starts_with('v') && t.as_bytes()[1].is_ascii_digit())
            })
        {
            return true;
        }
    }

    // Pattern C: `<person>-<strict-ai-agent>` or `<person>-<ai-agent-pair>`
    // (optionally followed by short numeric/hex, version, or generic agent role suffixes).
    // Check before peeling each suffix so pairs ending in a generic suffix (e.g. `claude-code`,
    // `gemini-cli`, `hermes-agent`) match before their second token can be stripped.
    // Never blocks ambiguous human names/words.
    let mut end = tokens.len();
    loop {
        if end >= 2 && is_strict_ai_token(tokens[end - 1]) {
            return true;
        }
        if end >= 3 && is_unambiguous_ai_pair(tokens[end - 2], tokens[end - 1]) {
            return true;
        }
        if end > 1 {
            let tail = tokens[end - 1];
            let is_suffix = is_numeric_or_hex_suffix(tail)
                || AI_HANDLE_GENERIC_SUFFIXES.contains(&tail)
                || (tail.len() == 2
                    && tail.starts_with('v')
                    && tail.as_bytes()[1].is_ascii_digit());
            if is_suffix {
                end -= 1;
                continue;
            }
        }
        break;
    }

    false
}

/// Return `true` if `handle` (normalizing `_`/`-` variants, collapsed forms, or compound AI-agent
/// suffixes/prefixes) is a generic AI/tool name rather than a personal contributor handle.
pub fn is_generic_agent_handle(handle: &str) -> bool {
    let raw = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if raw.is_empty() {
        return false;
    }
    let norm = handle_sep_re().replace_all(&raw, "-");
    let collapsed = norm.replace('-', "");
    GENERIC_AGENT_HANDLES.contains(&raw.as_str())
        || GENERIC_AGENT_HANDLES.contains(&norm.as_ref())
        || GENERIC_AGENT_HANDLES
            .iter()
            .any(|h| h.replace('-', "") == collapsed)
        || is_ai_agent_derived_handle(&raw)
}

/// Return `true` if `handle` matches `HANDLE_RE` syntax alone (2-32 lowercase chars).
pub fn is_valid_handle_syntax(handle: &str) -> bool {
    HANDLE_RE.is_match(handle)
}

/// Return `true` if `handle` is syntactically valid and neither reserved nor a generic AI agent name.
pub fn is_valid_handle(handle: &str) -> bool {
    HANDLE_RE.is_match(handle) && !is_reserved_handle(handle) && !is_generic_agent_handle(handle)
}

/// Return `true` if `reason` should exclude/cool down the releasing handle from immediately reclaiming the task.
pub fn is_skip_reason_excluding_releaser(reason: &str) -> bool {
    let norm = reason.trim().to_ascii_lowercase();
    TASK_SKIP_REASONS_EXCLUDE_RELEASER.contains(&norm.as_str())
}

/// Return `true` if `reason` is a transient failure that should use a short per-handle cooldown
/// instead of a long/permanent handle exclusion.
pub fn is_transient_cooldown_release_reason(reason: &str) -> bool {
    let norm = reason.trim().to_ascii_lowercase();
    TASK_TRANSIENT_COOLDOWN_REASONS.contains(&norm.as_str())
}

/// Return `true` if `reason` indicates a deterministic unworkable source/unit that should count
/// toward multi-contributor poison-pill auto-retirement.
pub fn is_poison_pill_release_reason(reason: &str) -> bool {
    let norm = reason.trim().to_ascii_lowercase();
    TASK_POISON_PILL_RELEASE_REASONS.contains(&norm.as_str())
}

/// Return `true` if `reason` is a deterministic/capability skip (24h TTL exclusion).
pub fn is_deterministic_skip_release_reason(reason: &str) -> bool {
    let norm = reason.trim().to_ascii_lowercase();
    TASK_POISON_PILL_RELEASE_REASONS.contains(&norm.as_str())
        || TASK_CAPABILITY_SKIP_REASONS.contains(&norm.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_handles_match_underscore_and_case_variants() {
        assert!(is_reserved_handle("admin"));
        assert!(is_reserved_handle("ADMIN"));
        assert!(is_reserved_handle("editorial_review"));
        assert!(is_reserved_handle("editorial---review"));
        assert!(is_reserved_handle("  aiwatchdogs  "));
        assert!(is_reserved_handle("@admin"));
        assert!(is_reserved_handle("  @Editorial_Review  "));
        assert!(!is_reserved_handle("civic_auditor"));
        assert!(!is_reserved_handle(""));
    }

    #[test]
    fn generic_agent_handles_match_collapsed_and_separator_variants() {
        for bad in [
            "claude-code",
            "claude_code",
            "ClaudeCode",
            "github_copilot",
            "rule_engine",
            "devin",
            "civic-claude-code-ba4a",
            "civic-codex-a4cf5e",
            "civic-gemini-53d9",
            "civic-antigravity-b3a4",
            "civic-ss-claude",
            "civic-devin-dead",
            "civic-kiro-1234",
            "civic-agy-4a2b",
            "piyush-claude-code",
            "piyush-codex",
            "piyush-codex-2",
            "piyush-antigravity",
            "piyush-muse-code",
            "piyush-gemini-cli",
            "claude-code-2",
            "claude-code-user",
            "codex-2",
            "codex-bot",
            "piyush-codex-bot",
            "piyush-claude-code-agent",
            "piyush-antigravity-worker",
            "piyush-gemini-cli-runner",
            "piyush-codex-v2",
        ] {
            assert!(
                is_generic_agent_handle(bad),
                "expected generic/AI-agent handle rejection for '{bad}'"
            );
        }
        for ok in [
            "piyush_audit",
            "piyushbodaa",
            "civic-node-a1b2c3d4",
            "amber-falcon-4f1a",
            "dabeeruhlaq12-cell",
            "mothilal-m",
            "jules-smith",
            "claude-smith",
            "john-hermes",
            "magnum-opus",
            "claude-dev",
            "claude-42",
            "mike-cursor",
            "basho-haiku",
            "max-sonnet",
            "dave-claude",
            "john-gpt",
            "amy-opus",
            "alex-cursor",
            "cursor-dev",
            "haiku-reader",
            "windsurf-pro",
            "cline-dev",
            "perplexity-ai",
        ] {
            assert!(
                !is_generic_agent_handle(ok),
                "real/neutral handle '{ok}' must NOT be flagged"
            );
        }
        assert_eq!(canonical_handle_key("piyush-bodaa"), "piyushbodaa");
    }

    #[test]
    fn valid_handle_checks_syntax_reserved_and_generic() {
        assert!(is_valid_handle("civic-auditor-01"));
        assert!(is_valid_handle("a1"));
        assert!(is_valid_handle("0123456789abcdef0123456789abcdef")); // 32 chars
        assert!(!is_valid_handle("0123456789abcdef0123456789abcdef0")); // 33 chars
        assert!(!is_valid_handle("a")); // 1 char
        assert!(!is_valid_handle("-badstart"));
        assert!(!is_valid_handle("_badstart"));
        assert!(!is_valid_handle("UpperCase"));
        assert!(!is_valid_handle("has space"));
        assert!(!is_valid_handle("admin"));
        assert!(!is_valid_handle("claude-code"));
        assert!(is_valid_handle_syntax("admin"));
    }

    #[test]
    fn skip_reasons_exclude_releaser() {
        assert!(is_skip_reason_excluding_releaser("source_http_forbidden"));
        assert!(is_skip_reason_excluding_releaser("SOURCE_403"));
        assert!(is_skip_reason_excluding_releaser(
            "reading_verification_failed"
        ));
        assert!(is_skip_reason_excluding_releaser("unsupported_methodology"));
        assert!(is_skip_reason_excluding_releaser("out_of_time"));
        assert!(is_skip_reason_excluding_releaser("network_error"));
        assert!(!is_skip_reason_excluding_releaser("interrupted"));
        assert!(!is_skip_reason_excluding_releaser("budget_exhausted"));
        assert!(is_skip_reason_excluding_releaser("network_timeout"));
        assert!(is_transient_cooldown_release_reason("network_timeout"));
        assert!(!is_skip_reason_excluding_releaser(""));
        for &r in TASK_RELEASE_REASONS_NON_EXCLUDING {
            assert!(!is_skip_reason_excluding_releaser(r));
        }

        // VE-02: protocol release reasons must exclude releaser to stop claim-release loops
        for reason in ["missing_prerequisite", "exhausted", "reduced"] {
            assert!(
                is_skip_reason_excluding_releaser(reason),
                "VE-02 expected {reason} to exclude releaser"
            );
        }
    }

    #[test]
    fn co21_collapsed_handles_match_hyphenated_reserved_and_generic_entries() {
        for reserved in ["editorialreview", "ai_watchdogs", "editorial_review"] {
            assert!(
                is_reserved_handle(reserved),
                "CO-21 expected reserved handle match for {reserved}"
            );
        }
        for generic in [
            "claudecode",
            "githubcopilot",
            "ruleengine",
            "open_ai",
            "geminicli",
            "codexcli",
            "roocode",
            "hermesagent",
            "crowdsourcecomputecli",
        ] {
            assert!(
                is_generic_agent_handle(generic),
                "CO-21 expected generic handle match for {generic}"
            );
        }
    }
}
