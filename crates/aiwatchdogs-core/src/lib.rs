//! Core domain models, safety guardrails (BNS Sec 356, DPDP Act 2023, SSRF, fail-closed crypto),
//! RTI Act 2005 draft generator, coding-agent attribution, token usage tracking, and deterministic
//! plain-language renderers for AI Watchdogs India.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

pub mod coding_agents;
pub mod constants;
pub mod evidence;
pub mod metrics;
pub mod models;
pub mod numbers;
pub mod parliament;
pub mod plain;
pub mod reporting;
pub mod road_exposure;
pub mod rti;
pub mod safety;
pub mod usage;

pub use coding_agents::{
    canonical_coding_agent_key, canonical_coding_agent_model_key, detect_coding_agent,
    detect_coding_agent_model, normalize_coding_agent, normalize_coding_agent_model,
};
pub use constants::{
    canonical_handle_key, is_ai_agent_derived_handle, is_deterministic_skip_release_reason,
    is_generic_agent_handle, is_poison_pill_release_reason, is_reserved_handle,
    is_skip_reason_excluding_releaser, is_transient_cooldown_release_reason, is_valid_handle,
    is_valid_handle_syntax, EDITORIAL_HOLD_STATUSES, GENERIC_AGENT_HANDLES, GRAVEYARD_STATUSES,
    HANDLE_RE, PUBLISHED_FINDING_STATUSES, RESERVED_HANDLES, SETTLED_EDITORIAL_STATUSES,
    TASK_CAPABILITY_SKIP_REASONS, TASK_POISON_PILL_RELEASE_REASONS,
    TASK_RELEASE_REASONS_NON_EXCLUDING, TASK_SKIP_REASONS_EXCLUDE_RELEASER,
    TASK_TRANSIENT_COOLDOWN_REASONS,
};
pub use models::{
    clamp_nonneg_finite, AuditLead, AuditLeadCandidate, Citation, EngineRunResult,
    EvidenceArtifact, FindingStatus, LegalLintResult, LoadedDataset, NeutralityResult, PeerVerdict,
    Severity, AUDIT_CONTEXT_FIELDS,
};
pub use plain::{plain_brief, render_plain_finding, PlainBrief, PlainExplanation};
pub use rti::{
    format_inr, generate_rti_draft, resolve_rti_jurisdiction,
    resolve_rti_jurisdiction_with_authority, RtiDraft, RtiJurisdiction, StateRtiInfo,
    CENTRAL_RTI_PORTAL_URL, MAX_RTI_WORDS, RTI_PORTAL_URL, STATE_RTI_REGISTRY,
};
pub use safety::{
    compute_client_ip_hash, compute_sha256, compute_token_digest, contains_pii,
    contains_pii_in_value, detect_pii_types, escape_like, finding_voter_key,
    finding_voter_key_single, is_public_ip, is_strict_production_env, lint_lead_neutrality,
    lint_neutrality, luhn_validate, sanitize_csv_cell, sanitize_external_neutrality_text,
    sanitize_markdown_inline, scan_forbidden_terms, scrub_pii, scrub_pii_in_value,
    scrub_pii_in_value_with_tags, scrub_pii_with_tags, seal_registration_token,
    seal_registration_token_with_key, truncate_preserving_redaction_tokens,
    unseal_registration_token, unseal_registration_token_with_key,
    validate_production_crypto_secrets, validate_production_crypto_secrets_opts,
    validate_safe_http_url, validate_safe_http_url_opts, validate_safe_single_line_text,
    validate_strict_single_line_text, verhoeff_generate, verhoeff_generate_check_digit,
    verhoeff_validate, verify_token_digest, DEPTH_EXCEEDED_TAG, MAX_VALUE_PII_DEPTH,
    MIN_CRYPTO_SECRET_LENGTH,
};
pub use usage::{
    layer_tokens, parse_nonneg_int, public_usage, summarise_tokens, tokens_used, TaskTokenRow,
    TokenSummary, UsageReport, DEFAULT_WORK_TYPE, MAX_DURATION_SECONDS, MAX_ITERATIONS, MAX_TOKENS,
    MAX_TOOL_CALLS, PEER_ESTIMATE_BASIS, WORK_TYPES,
};

const SOURCE_FINGERPRINT_ENTRIES: &[(&str, &str)] = &[
    ("Cargo.toml", include_str!("../Cargo.toml")),
    (
        "crowdsourcecompute:protocol_id",
        crowdsourcecompute::PROTOCOL_ID,
    ),
    ("evidence.rs", include_str!("evidence.rs")),
    ("models.rs", include_str!("models.rs")),
    ("numbers.rs", include_str!("numbers.rs")),
    ("parliament.rs", include_str!("parliament.rs")),
    ("road_exposure.rs", include_str!("road_exposure.rs")),
    ("reporting.rs", include_str!("reporting.rs")),
    ("safety.rs", include_str!("safety.rs")),
    ("plain/mod.rs", include_str!("plain/mod.rs")),
    ("plain/common.rs", include_str!("plain/common.rs")),
    ("plain/or1.rs", include_str!("plain/or1.rs")),
    ("plain/p1.rs", include_str!("plain/p1.rs")),
    ("plain/p5.rs", include_str!("plain/p5.rs")),
    ("plain/p6.rs", include_str!("plain/p6.rs")),
    ("plain/p7.rs", include_str!("plain/p7.rs")),
    ("plain/p8.rs", include_str!("plain/p8.rs")),
    ("plain/p9.rs", include_str!("plain/p9.rs")),
    ("plain/p10.rs", include_str!("plain/p10.rs")),
    ("plain/ub1.rs", include_str!("plain/ub1.rs")),
];

/// Deterministic SHA-256 fingerprint covering evidence pins, domain models, scalar/date parsers,
/// legal/PII safety guardrails, and plain-language renderers (`evidence.rs`, `models.rs`, `numbers.rs`,
/// `parliament.rs`, `road_exposure.rs`, `reporting.rs`, `safety.rs`, `plain/*.rs`). Excludes hub/review-only modules (`metrics.rs`).
pub fn source_fingerprint() -> &'static str {
    static FP: OnceLock<String> = OnceLock::new();
    FP.get_or_init(|| {
        let mut hasher = Sha256::new();
        for &(path, src) in SOURCE_FINGERPRINT_ENTRIES {
            hasher.update(path.as_bytes());
            hasher.update(b"\0");
            hasher.update(src.as_bytes());
            hasher.update(b"\0");
        }
        hex::encode(hasher.finalize())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_fingerprint_is_64_char_hex_and_deterministic() {
        let fp1 = source_fingerprint();
        let fp2 = source_fingerprint();
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
        assert!(fp1.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn source_fingerprint_includes_reporting_and_excludes_review_only_metrics() {
        let paths: Vec<&str> = SOURCE_FINGERPRINT_ENTRIES.iter().map(|&(p, _)| p).collect();
        assert!(
            paths.contains(&"reporting.rs"),
            "reporting.rs must be covered by core source_fingerprint"
        );
        assert!(
            !paths.contains(&"metrics.rs"),
            "review-only metrics.rs must not churn engine source_fingerprint"
        );

        for dependency in ["evidence.rs", "parliament.rs", "road_exposure.rs"] {
            assert!(
                paths.contains(&dependency),
                "missing engine dependency {dependency}"
            );
        }

        let mut without_reporting = Sha256::new();
        for &(path, src) in SOURCE_FINGERPRINT_ENTRIES {
            if path == "reporting.rs" {
                continue;
            }
            without_reporting.update(path.as_bytes());
            without_reporting.update(b"\0");
            without_reporting.update(src.as_bytes());
            without_reporting.update(b"\0");
        }
        assert_ne!(
            source_fingerprint(),
            hex::encode(without_reporting.finalize())
        );
    }
}
