//! Core domain models, safety guardrails (BNS Sec 356, DPDP Act 2023, SSRF, fail-closed crypto),
//! RTI Act 2005 draft generator, coding-agent attribution, token usage tracking, and deterministic
//! plain-language renderers for AI Watchdogs India.

pub mod coding_agents;
pub mod constants;
pub mod models;
pub mod plain;
pub mod rti;
pub mod safety;
pub mod usage;

pub use coding_agents::{
    detect_coding_agent, detect_coding_agent_model, normalize_coding_agent,
    normalize_coding_agent_model,
};
pub use constants::{
    is_generic_agent_handle, is_reserved_handle, is_skip_reason_excluding_releaser,
    is_valid_handle, is_valid_handle_syntax, GENERIC_AGENT_HANDLES, HANDLE_RE, RESERVED_HANDLES,
    TASK_SKIP_REASONS_EXCLUDE_RELEASER,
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
    lint_neutrality, luhn_validate, sanitize_csv_cell, sanitize_markdown_inline,
    scan_forbidden_terms, scrub_pii, scrub_pii_in_value, scrub_pii_in_value_with_tags,
    scrub_pii_with_tags, seal_registration_token, seal_registration_token_with_key,
    truncate_preserving_redaction_tokens, unseal_registration_token,
    unseal_registration_token_with_key, validate_production_crypto_secrets,
    validate_production_crypto_secrets_opts, validate_safe_http_url, validate_safe_http_url_opts,
    validate_safe_single_line_text, validate_strict_single_line_text, verhoeff_generate,
    verhoeff_generate_check_digit, verhoeff_validate, verify_token_digest,
    MIN_CRYPTO_SECRET_LENGTH,
};
pub use usage::{
    layer_tokens, parse_nonneg_int, public_usage, summarise_tokens, tokens_used, TaskTokenRow,
    TokenSummary, UsageReport, DEFAULT_WORK_TYPE, MAX_DURATION_SECONDS, MAX_ITERATIONS, MAX_TOKENS,
    MAX_TOOL_CALLS, PEER_ESTIMATE_BASIS, WORK_TYPES,
};
