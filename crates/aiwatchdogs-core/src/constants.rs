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
    "chatgpt",
    "openai",
    "anthropic",
    "google",
    "aider",
    "devin",
    "kiro",
    "amp",
    "grok",
    "crowdsourcecompute",
    "crowdsourcecompute-cli",
    "rule-engine",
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
    let raw = handle.trim().to_ascii_lowercase();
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

/// Return `true` if `handle` (normalizing `_`/`-` variants and collapsed forms) is a generic AI/tool name.
pub fn is_generic_agent_handle(handle: &str) -> bool {
    let raw = handle.trim().to_ascii_lowercase();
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
        assert!(!is_reserved_handle("civic_auditor"));
        assert!(!is_reserved_handle(""));
    }

    #[test]
    fn generic_agent_handles_match_collapsed_and_separator_variants() {
        assert!(is_generic_agent_handle("claude-code"));
        assert!(is_generic_agent_handle("claude_code"));
        assert!(is_generic_agent_handle("ClaudeCode"));
        assert!(is_generic_agent_handle("github_copilot"));
        assert!(is_generic_agent_handle("rule_engine"));
        assert!(is_generic_agent_handle("devin"));
        assert!(!is_generic_agent_handle("piyush_audit"));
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
        assert!(!is_skip_reason_excluding_releaser("network_timeout"));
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
