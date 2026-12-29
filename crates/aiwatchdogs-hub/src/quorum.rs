//! Shared 2-of-2 pairwise cross-harness and cross-model peer-verification quorum rules
//! (1 author + 2 independent peer auditors = 3 AI agents in total).
//!
//! Independent peers are distinct AI agents (pairwise-distinct normalized `coding_agent` harness
//! AND `coding_agent_model`), allowing one human contributor handle to run multiple distinct AI
//! models/harnesses while keeping strict handle/GitHub/IP self-verification guards whenever
//! either participant lacks full harness+model attribution.

use aiwatchdogs_core::{canonical_coding_agent_key, canonical_coding_agent_model_key};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const DEFAULT_REQUIRED_QUORUM: usize = 2;
pub const TASK_PROGRESS_WEIGHT: f64 = 70.0;
pub const REVIEW_PROGRESS_WEIGHT: f64 = 30.0;

pub use aiwatchdogs_core::metrics::{CANONICAL_CHECKS, KNOWN_DISPUTE_VERDICTS};

pub const LEGACY_CHECK_TO_CANONICAL: &[(&str, &str)] = &[
    ("provenance_ok", "bytes_digest"),
    ("math_reproduced", "deterministic_reproduction"),
    ("rule_valid", "metric_tolerance"),
    ("legal_pii_ok", "neutrality_privacy"),
];

pub const IN_REVIEW_FINDING_STATUSES: &[&str] = &["peer_review", "raw_lead", "needs_adjudication"];

pub const RESOLVED_REVIEW_FINDING_STATUSES: &[&str] = &[
    "verified",
    "rti_filed",
    "corrected",
    "official_response_logged",
    "disputed",
    "retracted",
    "retracted_false_positive",
];

static UNSUPPORTED_ENGINE_NOTE_RE: OnceLock<Regex> = OnceLock::new();

pub fn unsupported_engine_note_re() -> &'static Regex {
    UNSUPPORTED_ENGINE_NOTE_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?:(?:error|valueerror|runtimeerror|failed|skipped|warning|verification\s+failed|auto[-_\s]?dispute)\s*:\s*)?(?:unknown\s+methodology(?:[_\s]+code)?\b|unsupported\s+methodology(?:[_\s]+code)?\b|(?:this\s+cli\s+build\s+has\s+)?no\s+engine\s+for\s+methodology\b)",
        )
        .expect("UNSUPPORTED_ENGINE_NOTE_RE must compile")
    })
}

pub fn is_unsupported_engine_note(notes: &str) -> bool {
    unsupported_engine_note_re().is_match(notes)
}

pub fn norm_attr(val: &str) -> String {
    val.trim().to_lowercase()
}

pub fn norm_harness(val: &str) -> String {
    canonical_coding_agent_key(val)
}

pub fn norm_model(val: &str) -> String {
    canonical_coding_agent_model_key(val)
}

/// Canonical participant key stored in `peer_verifications.contributor_id` and used for
/// per-agent cooldowns and DB uniqueness:
/// - When both normalized `coding_agent` and `coding_agent_model` are non-empty:
///   `"{norm_handle}|{norm_harness}|{norm_model}"`
/// - Otherwise (unattributed/legacy): `"{norm_handle}"`
pub fn participant_contributor_key(
    handle: &str,
    coding_agent: &str,
    coding_agent_model: &str,
) -> String {
    let h = norm_attr(handle);
    let nh = norm_harness(coding_agent);
    let nm = norm_model(coding_agent_model);
    if !h.is_empty() && !nh.is_empty() && !nm.is_empty() {
        format!("{h}|{nh}|{nm}")
    } else {
        h
    }
}

/// Extract the bare normalized contributor handle from either `verifier_handle` or a
/// legacy/composite `contributor_id` (`"handle|harness|model"`).
pub fn extract_participant_handle(verifier_handle: &str, contributor_id: &str) -> String {
    let vh = verifier_handle.trim();
    if !vh.is_empty() {
        return vh.to_string();
    }
    contributor_id
        .trim()
        .split('|')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn is_known_dispute_verdict(verdict: &str) -> bool {
    let v = verdict.trim().to_lowercase();
    KNOWN_DISPUTE_VERDICTS.contains(&v.as_str())
}

pub fn is_known_verdict(verdict: &str) -> bool {
    let v = verdict.trim().to_lowercase();
    v == "confirm" || KNOWN_DISPUTE_VERDICTS.contains(&v.as_str())
}

/// Return `true` when a counted independent dispute vote raises a substantive factual,
/// cryptographic, metric, or neutrality objection that MUST block silent
/// auto-verification (and auto-RTI drafting) until explicit editorial adjudication.
///
/// Under the standard 2-of-2 unanimous peer quorum (3 AI agents in total), ANY dispute or
/// `needs_review` vote escalates out of automatic verification; for legacy `required_quorum >= 3`
/// findings, only a soft `needs_review` vote with zero failed canonical checks remains eligible
/// for 3-of-4 peer tie-breaking.
pub fn is_substantive_dispute(verdict: &str, checks: &HashMap<String, String>) -> bool {
    let v = verdict.trim().to_lowercase();
    if !KNOWN_DISPUTE_VERDICTS.contains(&v.as_str()) {
        return false;
    }
    if matches!(
        v.as_str(),
        "dispute" | "reject_false_positive" | "flag_pii_or_legal"
    ) {
        return true;
    }
    CANONICAL_CHECKS
        .iter()
        .any(|k| checks.get(*k).map(String::as_str) == Some("fail"))
}

#[cfg(test)]
std::thread_local! {
    static TEST_REQUIRE_ATTRIBUTION_OVERRIDE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestAttributionOverrideGuard {
    prev: Option<bool>,
}

#[cfg(test)]
impl TestAttributionOverrideGuard {
    pub(crate) fn set(val: bool) -> Self {
        let prev = TEST_REQUIRE_ATTRIBUTION_OVERRIDE.with(|c| {
            let p = c.get();
            c.set(Some(val));
            p
        });
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for TestAttributionOverrideGuard {
    fn drop(&mut self) {
        TEST_REQUIRE_ATTRIBUTION_OVERRIDE.with(|c| c.set(self.prev));
    }
}

fn is_strict_production_or_postgres_required() -> bool {
    let require_pg = matches!(
        std::env::var("AIWATCHDOGS_REQUIRE_POSTGRES")
            .unwrap_or_default()
            .trim()
            .to_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    );
    aiwatchdogs_core::safety::is_production_env()
        || aiwatchdogs_core::safety::is_strict_production_env()
        || require_pg
}

/// Return `true` when strict harness/model attribution is enforced for peer reviews.
pub fn is_attribution_required() -> bool {
    #[cfg(test)]
    if let Some(override_val) = TEST_REQUIRE_ATTRIBUTION_OVERRIDE.with(|c| c.get()) {
        return override_val;
    }
    let strict_prod = is_strict_production_or_postgres_required();
    if let Ok(explicit) = std::env::var("AIWATCHDOGS_REQUIRE_ATTRIBUTION") {
        let low = explicit.trim().to_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(low.as_str(), "0" | "false" | "no" | "off") {
            if strict_prod {
                tracing::warn!(
                    "Ignoring AIWATCHDOGS_REQUIRE_ATTRIBUTION=0 in strict production environment; attribution remains mandatory."
                );
                return true;
            }
            return false;
        }
    }
    if strict_prod {
        return true;
    }
    let env_name = std::env::var("AIWATCHDOGS_ENV")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let has_pg_url = !std::env::var("DATABASE_URL")
        .unwrap_or_default()
        .trim()
        .is_empty()
        || !std::env::var("POSTGRES_URL")
            .unwrap_or_default()
            .trim()
            .is_empty();
    has_pg_url && !matches!(env_name.as_str(), "dev" | "development" | "test" | "local")
}

/// Return `true` when participants must carry either a registration IP hash or a verified GitHub ID.
pub fn is_strict_sybil_identity_required() -> bool {
    let strict_prod = is_strict_production_or_postgres_required();
    if let Ok(explicit) = std::env::var("AIWATCHDOGS_REQUIRE_IP_HASH_OR_GITHUB") {
        let low = explicit.trim().to_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(low.as_str(), "0" | "false" | "no" | "off") {
            if strict_prod {
                tracing::warn!(
                    "Ignoring AIWATCHDOGS_REQUIRE_IP_HASH_OR_GITHUB=0 in strict production environment; Sybil identity guard remains mandatory."
                );
                return true;
            }
            return false;
        }
    }
    is_attribution_required()
}

/// Exact integer check: `qualified / (qualified + disputes) >= 3/4` iff `4 * qualified >= 3 * (qualified + disputes)`.
/// Uses `u128` arithmetic so counts near `usize::MAX` can never saturate into a false positive (B-BUG-18).
pub fn meets_consensus_threshold(qualified: usize, disputes: usize) -> bool {
    let q = u128::from(qualified as u64);
    let d = u128::from(disputes as u64);
    let total = q + d;
    total > 0 && (q * 4) >= (total * 3)
}

/// Normalize a single check state; missing values ALWAYS become `"unrecorded"`.
pub fn normalize_check_state(
    raw: Option<&Value>,
    field_name: &str,
    strict: bool,
) -> Result<String, String> {
    let Some(val) = raw else {
        return Ok("unrecorded".to_string());
    };
    match val {
        Value::Null => Ok("unrecorded".to_string()),
        Value::Bool(b) => Ok(if *b { "pass" } else { "fail" }.to_string()),
        Value::String(s) => {
            let norm = s.trim().to_lowercase();
            match norm.as_str() {
                "pass" | "true" | "ok" | "passed" => Ok("pass".to_string()),
                "fail" | "false" | "failed" => Ok("fail".to_string()),
                "" | "unrecorded" | "unknown" | "none" | "null" | "n/a" | "na" => {
                    Ok("unrecorded".to_string())
                }
                _ if strict => Err(format!(
                    "checks.{field_name} must be 'pass', 'fail', or 'unrecorded'"
                )),
                _ => Ok("unrecorded".to_string()),
            }
        }
        _ if strict => Err(format!(
            "checks.{field_name} must be 'pass', 'fail', or 'unrecorded'"
        )),
        _ => Ok("unrecorded".to_string()),
    }
}

/// Normalize verification checks to the 4 canonical tri-state keys.
pub fn normalize_checks(
    raw: Option<&Value>,
    strict: bool,
) -> Result<HashMap<String, String>, String> {
    let mut result: HashMap<String, String> = CANONICAL_CHECKS
        .iter()
        .map(|k| ((*k).to_string(), "unrecorded".to_string()))
        .collect();
    let Some(val) = raw else {
        return Ok(result);
    };
    if val.is_null() {
        return Ok(result);
    }
    let Some(obj) = val.as_object() else {
        if strict {
            return Err("verification.checks must be an object".to_string());
        }
        return Ok(result);
    };
    for &(legacy, canon) in LEGACY_CHECK_TO_CANONICAL {
        if let Some(v) = obj.get(legacy) {
            let state = normalize_check_state(Some(v), legacy, strict)?;
            result.insert(canon.to_string(), state);
        }
    }
    for &canon in CANONICAL_CHECKS {
        if let Some(v) = obj.get(canon) {
            let state = normalize_check_state(Some(v), canon, strict)?;
            let existing = result
                .get(canon)
                .map(String::as_str)
                .unwrap_or("unrecorded");
            if state == "unrecorded" && existing != "unrecorded" {
                continue;
            }
            if existing != "unrecorded" && existing != state {
                if strict {
                    return Err(format!(
                        "checks.{canon} conflicts with legacy alias ('{existing}' vs '{state}')"
                    ));
                }
                // HUB-32: Fail closed to "fail" when legacy and canonical check keys contradict.
                result.insert(canon.to_string(), "fail".to_string());
                continue;
            }
            result.insert(canon.to_string(), state);
        }
    }
    Ok(result)
}

pub fn all_checks_passed(checks: &HashMap<String, String>) -> bool {
    CANONICAL_CHECKS
        .iter()
        .all(|k| checks.get(*k).map(String::as_str) == Some("pass"))
}

pub fn same_ip_sybil_conflict(
    cand_verified: bool,
    cand_gh_uid: &str,
    cand_ip_hash: &str,
    other_verified: bool,
    other_gh_uid: &str,
    other_ip_hash: &str,
    require_ip_hash_or_github: bool,
) -> bool {
    let c_uid = norm_attr(cand_gh_uid);
    let o_uid = norm_attr(other_gh_uid);
    let c_ip = norm_attr(cand_ip_hash);
    let o_ip = norm_attr(other_ip_hash);

    // Two distinct GitHub-verified contributors on the same office/campus NAT are genuinely independent.
    if cand_verified && other_verified && !c_uid.is_empty() && !o_uid.is_empty() && c_uid != o_uid {
        return false;
    }
    if require_ip_hash_or_github {
        let cand_has_id = !c_ip.is_empty() || (cand_verified && !c_uid.is_empty());
        let other_has_id = !o_ip.is_empty() || (other_verified && !o_uid.is_empty());
        if !cand_has_id || !other_has_id {
            return true;
        }
    }
    !(c_ip.is_empty() || o_ip.is_empty() || c_ip != o_ip)
}

#[derive(Debug, Clone, Default)]
pub struct ParticipantIdentity {
    pub source_label: String,
    pub handle: String,
    pub coding_agent: String,
    pub coding_agent_model: String,
    pub github_verified: bool,
    pub github_user_id: String,
    pub registered_ip_hash: String,
}

/// Validate pairwise AI-agent independence (`coding_agent` harness AND `coding_agent_model`)
/// across author + all existing reviewers & active leases on the same finding.
///
/// - When BOTH compared participants declare non-empty normalized `coding_agent` and
///   `coding_agent_model`, pairwise independence requires distinct harness AND distinct model
///   (same handle, same GitHub account, and same IP are allowed across distinct AI agents).
/// - Whenever EITHER compared participant lacks full `(coding_agent, coding_agent_model)`
///   attribution, strict handle, GitHub user ID, and same-IP Sybil separation are enforced so
///   unattributed or deterministic agents can never self-verify.
///
/// Returns `Some(conflict_message)` if violated, or `None` if eligible.
pub fn check_pairwise_verifier_independence(
    finding_id: &str,
    candidate: &ParticipantIdentity,
    author: &ParticipantIdentity,
    existing_participants: &[ParticipantIdentity],
    require_attribution_override: Option<bool>,
    require_sybil_id_override: Option<bool>,
) -> Option<String> {
    let cand_handle_raw = candidate.handle.trim();
    let cand_handle = norm_attr(cand_handle_raw);
    if cand_handle.is_empty() {
        return Some(format!(
            "Verifier handle is required to evaluate independence for finding '{finding_id}'."
        ));
    }
    let cand_harness_raw = candidate.coding_agent.trim();
    let cand_harness = norm_harness(cand_harness_raw);
    let cand_model_raw = candidate.coding_agent_model.trim();
    let cand_model = norm_model(cand_model_raw);
    let cand_has_full_attr = !cand_harness.is_empty() && !cand_model.is_empty();
    let cand_key = participant_contributor_key(cand_handle_raw, cand_harness_raw, cand_model_raw);
    let cand_gh_uid = norm_attr(&candidate.github_user_id);
    let cand_ip = norm_attr(&candidate.registered_ip_hash);

    let enforce_sybil_id =
        require_sybil_id_override.unwrap_or_else(is_strict_sybil_identity_required);
    let enforce_attr = require_attribution_override.unwrap_or_else(is_attribution_required);

    if enforce_attr {
        if cand_harness.is_empty() {
            return Some(format!(
                "Attribution required for finding '{finding_id}': verifier must declare a non-empty coding_agent harness."
            ));
        }
        if cand_model.is_empty() {
            return Some(format!(
                "Attribution required for finding '{finding_id}': verifier must declare a non-empty coding_agent_model."
            ));
        }
    }

    let check_unattributed_identity_conflict = |other: &ParticipantIdentity,
                                                is_author: bool|
     -> Option<String> {
        let o_handle = norm_attr(&other.handle);
        let o_gh_uid = norm_attr(&other.github_user_id);
        let o_ip = norm_attr(&other.registered_ip_hash);
        let cand_canon = aiwatchdogs_core::canonical_handle_key(&cand_handle);
        let o_canon = aiwatchdogs_core::canonical_handle_key(&o_handle);
        if (!cand_handle.is_empty() && cand_handle == o_handle)
            || (!cand_canon.is_empty() && cand_canon == o_canon)
        {
            if is_author {
                return Some(format!(
                    "Self-verification prohibited: unattributed agent '{cand_handle_raw}' cannot verify its own finding '{finding_id}'."
                ));
            }
            if other.source_label == "active_lease" {
                return Some(format!(
                    "Agent '{cand_handle_raw}' already holds an active verification lease for finding '{finding_id}'."
                ));
            }
            return Some(format!(
                "Duplicate verification prohibited: agent '{cand_handle_raw}' has already verified finding '{finding_id}'."
            ));
        }
        if !cand_gh_uid.is_empty() && !o_gh_uid.is_empty() && cand_gh_uid == o_gh_uid {
            if is_author {
                return Some(format!(
                    "Self-verification prohibited: agent '{cand_handle_raw}' shares a verified GitHub account with the unattributed author of finding '{finding_id}'."
                ));
            }
            return Some(format!(
                "Duplicate verification prohibited: agent '{cand_handle_raw}' shares a verified GitHub account with another unattributed reviewer on finding '{finding_id}'."
            ));
        }
        // Historical pre-IP-hashing accounts (joined before `registered_ip_hash` existed,
        // `o_ip == ""` and `!other.github_verified`) that declared a non-empty `coding_agent`
        // harness without a `coding_agent_model` would otherwise fail `other_has_id` and
        // permanently deadlock ALL downstream `-r2` / `peer_verify` work for every contributor.
        // When `candidate` IS a GitHub-verified, fully-attributed, distinct-handle (and distinct
        // canonical handle), distinct-harness peer and `other` has no recorded IP collision
        // (`o_ip.is_empty()`), enforce candidate identity + harness/model separation without
        // deadlocking on the historical account's missing IP hash. Completely unattributed
        // accounts (`o_harness == ""`), unverified candidates, same-handle/canonical-handle
        // accounts, same-harness accounts, and any non-empty same-IP pair STILL fail closed.
        let o_harness = norm_harness(&other.coding_agent);
        let legacy_pre_ip_partial_harness_exempt = o_ip.is_empty()
            && !other.github_verified
            && !o_harness.is_empty()
            && cand_has_full_attr
            && candidate.github_verified
            && !cand_gh_uid.is_empty()
            && cand_harness != o_harness
            && !cand_canon.is_empty()
            && cand_canon != o_canon;

        if !legacy_pre_ip_partial_harness_exempt
            && same_ip_sybil_conflict(
                candidate.github_verified,
                &cand_gh_uid,
                &cand_ip,
                other.github_verified,
                &o_gh_uid,
                &o_ip,
                enforce_sybil_id,
            )
        {
            return Some(format!(
                "Sybil independence guard: unattributed/unverified accounts from the same network cannot peer-verify finding '{finding_id}'. Declare distinct coding_agent and coding_agent_model or run `aiwatchdogs verify-github`."
            ));
        }
        None
    };

    let mut used_harnesses: HashSet<String> = HashSet::new();
    let mut used_models: HashSet<String> = HashSet::new();
    let a_harness = norm_harness(&author.coding_agent);
    let a_model = norm_model(&author.coding_agent_model);
    let author_has_full_attr = !a_harness.is_empty() && !a_model.is_empty();
    if !a_harness.is_empty() {
        used_harnesses.insert(a_harness);
    }
    if !a_model.is_empty() {
        used_models.insert(a_model);
    }
    if !(cand_has_full_attr && author_has_full_attr) {
        if let Some(err) = check_unattributed_identity_conflict(author, true) {
            return Some(err);
        }
    }

    for entry in existing_participants {
        let is_marker = matches!(
            entry.source_label.as_str(),
            "stale_peer_verification" | "excluded_peer_verification"
        );

        // HD-01 / HC-01 / HD-12: Stale pre-correction and excluded peer verification markers
        // enforce UNIQUE(finding_id, contributor_id) safety without participating in pairwise
        // diversity or Sybil checks (which would deadlock post-correction replacement reviewers).
        if is_marker {
            let marker_key = norm_attr(&entry.handle);
            if !marker_key.is_empty() {
                let marker_collides = if marker_key.contains('|') {
                    if cand_has_full_attr {
                        marker_key == cand_key
                    } else {
                        marker_key.split('|').next() == Some(cand_handle.as_str())
                    }
                } else {
                    marker_key == cand_key || marker_key == cand_handle
                };
                if marker_collides {
                    return Some(format!(
                        "Duplicate verification prohibited: agent '{cand_handle_raw}' ({cand_harness_raw}/{cand_model_raw}) already has a prior verification record for finding '{finding_id}'."
                    ));
                }
            }
            continue;
        }

        let nh = norm_harness(&entry.coding_agent);
        let nm = norm_model(&entry.coding_agent_model);
        let entry_has_full_attr = !nh.is_empty() && !nm.is_empty();
        if !(cand_has_full_attr && entry_has_full_attr) {
            if let Some(err) = check_unattributed_identity_conflict(entry, false) {
                return Some(err);
            }
        }
        if !nh.is_empty() {
            used_harnesses.insert(nh);
        }
        if !nm.is_empty() {
            used_models.insert(nm);
        }
    }

    if !used_harnesses.is_empty() {
        if cand_harness.is_empty() {
            return Some(format!(
                "Pairwise cross-harness independence required for finding '{finding_id}': the author or another reviewer/active lease declared a coding_agent harness, so verifier must declare a distinct non-empty coding_agent."
            ));
        }
        if used_harnesses.contains(&cand_harness) {
            return Some(format!(
                "Pairwise cross-harness independence required for finding '{finding_id}': verifier harness '{cand_harness_raw}' is already used by the author or another peer reviewer/active lease on this finding."
            ));
        }
    }

    if !used_models.is_empty() {
        if cand_model.is_empty() {
            return Some(format!(
                "Pairwise cross-model independence required for finding '{finding_id}': the author or another reviewer/active lease declared a coding_agent_model, so verifier must declare a distinct non-empty coding_agent_model."
            ));
        }
        if used_models.contains(&cand_model) {
            return Some(format!(
                "Pairwise cross-model independence required for finding '{finding_id}': verifier model '{cand_model_raw}' is already used by the author or another peer reviewer/active lease on this finding."
            ));
        }
    }

    None
}

#[derive(Debug, Clone, Default)]
pub struct PeerVoteInput {
    pub contributor_id: String,
    pub verifier_handle: String,
    pub coding_agent: String,
    pub coding_agent_model: String,
    pub github_verified: bool,
    pub github_user_id: String,
    pub registered_ip_hash: String,
    pub verdict: String,
    pub checks: Value,
    pub reproduced_metrics: Value,
    pub notes: String,
}

#[derive(Debug, Clone, Default)]
pub struct QuorumEvaluation {
    pub qualified_confirms: usize,
    pub dispute_count: usize,
    pub substantive_dispute_count: usize,
    pub has_substantive_dispute: bool,
    pub effective_votes: usize,
    pub raw_vote_count: usize,
    pub consensus: f64,
    pub meets_consensus: bool,
    pub has_pii_or_legal_flag: bool,
    pub all_fp: bool,
    pub voter_handles: HashSet<String>,
}

impl QuorumEvaluation {
    /// Return `true` iff this finding satisfies automatic peer-quorum verification:
    /// - For the standard 2-of-2 peer quorum (`required_quorum <= 2`, 3 AI agents in total:
    ///   1 author + 2 independent peer auditors on pairwise-distinct harnesses and models),
    ///   requires strict unanimous peer confirmation (`qualified_confirms >= required_quorum`
    ///   and `dispute_count == 0`, so any dispute or soft `needs_review` escalates for editorial
    ///   adjudication).
    /// - For legacy findings pinned to `required_quorum >= 3`, requires at least `required_quorum`
    ///   pairwise-independent confirms, >= 75% consensus, and NO unresolved substantive dispute.
    pub fn qualifies_for_auto_verification(&self, required_quorum: usize) -> bool {
        if required_quorum <= 2 {
            self.qualified_confirms >= required_quorum
                && self.dispute_count == 0
                && !self.has_substantive_dispute
        } else {
            self.qualified_confirms >= required_quorum
                && self.meets_consensus
                && !self.has_substantive_dispute
        }
    }
}

/// Compute pairwise-independent quorum counts over `peer_verifications` ordered `created_at ASC, id ASC`.
pub fn evaluate_pairwise_quorum(
    author: &ParticipantIdentity,
    votes: &[PeerVoteInput],
    require_github_verified: bool,
    require_attribution_override: Option<bool>,
    require_sybil_id_override: Option<bool>,
) -> QuorumEvaluation {
    let author_h_norm = norm_attr(&author.handle);
    let enforce_attr = require_attribution_override.unwrap_or_else(is_attribution_required);
    let enforce_sybil_id =
        require_sybil_id_override.unwrap_or_else(is_strict_sybil_identity_required);

    let mut accepted_participants: Vec<ParticipantIdentity> = Vec::new();
    let mut qualified_confirms = 0usize;
    let mut dispute_count = 0usize;
    let mut substantive_dispute_count = 0usize;
    let mut has_pii_or_legal_flag = false;
    let mut raw_vote_count = 0usize;
    let mut counted_verdicts: Vec<String> = Vec::new();
    let mut voter_handles: HashSet<String> = HashSet::new();
    if !author_h_norm.is_empty() {
        voter_handles.insert(author_h_norm);
    }

    for v in votes {
        if is_unsupported_engine_note(&v.notes) {
            continue;
        }
        let v_verdict = v.verdict.trim().to_lowercase();
        if !is_known_verdict(&v_verdict) {
            continue;
        }
        raw_vote_count += 1;
        let raw_handle = extract_participant_handle(&v.verifier_handle, &v.contributor_id);
        if raw_handle.is_empty() {
            continue;
        }
        let handle_norm = norm_attr(&raw_handle);

        if require_github_verified && !v.github_verified {
            continue;
        }

        let cand = ParticipantIdentity {
            source_label: "peer_verification".to_string(),
            handle: raw_handle,
            coding_agent: v.coding_agent.clone(),
            coding_agent_model: v.coding_agent_model.clone(),
            github_verified: v.github_verified,
            github_user_id: v.github_user_id.clone(),
            registered_ip_hash: v.registered_ip_hash.clone(),
        };

        if v_verdict == "confirm" {
            let v_checks = normalize_checks(Some(&v.checks), false).unwrap_or_default();
            let has_metrics = v
                .reproduced_metrics
                .as_object()
                .is_some_and(|m| !m.is_empty());
            if !(all_checks_passed(&v_checks) && has_metrics) {
                continue;
            }
            if check_pairwise_verifier_independence(
                "quorum",
                &cand,
                author,
                &accepted_participants,
                Some(enforce_attr),
                Some(enforce_sybil_id),
            )
            .is_some()
            {
                continue;
            }
            qualified_confirms += 1;
            if !handle_norm.is_empty() {
                voter_handles.insert(handle_norm);
            }
            accepted_participants.push(cand);
            counted_verdicts.push(v_verdict);
        } else if KNOWN_DISPUTE_VERDICTS.contains(&v_verdict.as_str()) {
            if check_pairwise_verifier_independence(
                "quorum",
                &cand,
                author,
                &accepted_participants,
                Some(enforce_attr),
                Some(enforce_sybil_id),
            )
            .is_some()
            {
                continue;
            }
            if !handle_norm.is_empty() {
                voter_handles.insert(handle_norm);
            }
            accepted_participants.push(cand);
            let v_checks = normalize_checks(Some(&v.checks), false).unwrap_or_default();
            if is_substantive_dispute(&v_verdict, &v_checks) {
                substantive_dispute_count += 1;
            }
            if v_verdict == "flag_pii_or_legal" {
                has_pii_or_legal_flag = true;
            }
            dispute_count += 1;
            counted_verdicts.push(v_verdict);
        }
    }

    let effective_votes = qualified_confirms + dispute_count;
    let consensus = if effective_votes > 0 {
        ((qualified_confirms as f64 / effective_votes as f64) * 1000.0).round() / 1000.0
    } else {
        0.0
    };
    let meets_consensus = meets_consensus_threshold(qualified_confirms, dispute_count);
    let all_fp = !counted_verdicts.is_empty()
        && counted_verdicts
            .iter()
            .all(|vd| vd == "reject_false_positive");

    QuorumEvaluation {
        qualified_confirms,
        dispute_count,
        substantive_dispute_count,
        has_substantive_dispute: substantive_dispute_count > 0,
        effective_votes,
        raw_vote_count,
        consensus,
        meets_consensus,
        has_pii_or_legal_flag,
        all_fp,
        voter_handles,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectProgress {
    pub progress_pct: f64,
    pub pct_complete: f64,
    pub task_pct_complete: f64,
    pub task_progress_pct: f64,
    pub review_progress_pct: f64,
    pub review_remaining_pct: f64,
    pub task_weight_pct: f64,
    pub review_weight_pct: f64,
    pub required_reviews: usize,
    pub per_review_pct: f64,
    pub reviews_required: usize,
    pub reviews_done: usize,
    pub reviews_remaining: usize,
    pub has_reviews_remaining: bool,
}

fn round_dp(v: f64, dp: i32) -> f64 {
    let factor = 10_f64.powi(dp);
    (v * factor).round() / factor
}

/// Weighted project progress (70% primary tasks + 30% independent reviews).
#[allow(clippy::too_many_arguments)]
pub fn compute_project_progress(
    total_tasks: usize,
    completed_tasks: usize,
    review_slots_required: usize,
    review_slots_done: usize,
    in_review_findings: usize,
    peer_checks_total: usize,
    peer_checks_done: usize,
    peer_checks_open: usize,
    required_reviews: usize,
) -> ProjectProgress {
    let safe_completed = completed_tasks.min(total_tasks);
    let eff_required_reviews = required_reviews.max(1);
    let per_review_pct = round_dp(REVIEW_PROGRESS_WEIGHT / eff_required_reviews as f64, 2);

    if total_tasks == 0 {
        return ProjectProgress {
            progress_pct: 0.0,
            pct_complete: 0.0,
            task_pct_complete: 0.0,
            task_progress_pct: 0.0,
            review_progress_pct: 0.0,
            review_remaining_pct: 0.0,
            task_weight_pct: TASK_PROGRESS_WEIGHT,
            review_weight_pct: REVIEW_PROGRESS_WEIGHT,
            required_reviews: eff_required_reviews,
            per_review_pct,
            reviews_required: 0,
            reviews_done: 0,
            reviews_remaining: 0,
            has_reviews_remaining: false,
        };
    }

    let task_ratio = safe_completed as f64 / total_tasks as f64;
    let raw_task_only_pct = task_ratio * 100.0;

    let mut eff_slots_required = review_slots_required;
    let mut eff_slots_done = review_slots_done;
    if eff_slots_required == 0 && peer_checks_total > 0 {
        eff_slots_required = peer_checks_total;
        eff_slots_done = peer_checks_done.min(eff_slots_required);
        if peer_checks_open > 0 && eff_slots_done >= eff_slots_required {
            eff_slots_done = eff_slots_required.saturating_sub(1);
        }
    } else if eff_slots_required == 0 && in_review_findings > 0 {
        eff_slots_required = in_review_findings.saturating_mul(eff_required_reviews);
        eff_slots_done = 0;
    }

    eff_slots_done = eff_slots_done.min(eff_slots_required);
    let mut eff_slots_remaining = eff_slots_required.saturating_sub(eff_slots_done);
    let has_reviews_remaining =
        eff_slots_remaining > 0 || in_review_findings > 0 || peer_checks_open > 0;
    if has_reviews_remaining && eff_slots_remaining == 0 && eff_slots_required > 0 {
        eff_slots_done = eff_slots_required.saturating_sub(1);
        eff_slots_remaining = 1;
    }

    let has_review_phase = eff_slots_required > 0 || has_reviews_remaining;
    let review_ratio = if eff_slots_required > 0 {
        eff_slots_done as f64 / eff_slots_required as f64
    } else if has_reviews_remaining {
        0.0
    } else {
        1.0
    };

    let (raw_task_pct, raw_review_pct, raw_review_remaining_pct) = if has_review_phase {
        (
            task_ratio * TASK_PROGRESS_WEIGHT,
            task_ratio * REVIEW_PROGRESS_WEIGHT * review_ratio,
            task_ratio * REVIEW_PROGRESS_WEIGHT * (1.0 - review_ratio),
        )
    } else {
        (raw_task_only_pct, 0.0, 0.0)
    };

    let raw_total_pct = raw_task_pct + raw_review_pct;
    let has_incomplete_work = (safe_completed < total_tasks) || has_reviews_remaining;

    let (progress_pct, pct_complete, task_progress_pct, review_progress_pct, review_remaining_pct) =
        if has_incomplete_work {
            let p1 = round_dp(raw_total_pct, 1).min(99.9);
            let p2 = round_dp(raw_total_pct, 2).min(99.9);
            let tp = round_dp(raw_task_pct, 2).min(p2);
            let rp = if has_review_phase {
                round_dp(p2 - tp, 2).max(0.0)
            } else {
                0.0
            };
            let rem = if has_reviews_remaining && safe_completed > 0 {
                if safe_completed >= total_tasks {
                    round_dp(100.0 - p2, 2).max(0.1)
                } else {
                    round_dp(raw_review_remaining_pct, 2).max(0.01)
                }
            } else {
                0.0
            };
            (p1, p2, tp, rp, rem)
        } else {
            (
                100.0,
                100.0,
                if has_review_phase {
                    TASK_PROGRESS_WEIGHT
                } else {
                    100.0
                },
                if has_review_phase {
                    REVIEW_PROGRESS_WEIGHT
                } else {
                    0.0
                },
                0.0,
            )
        };

    ProjectProgress {
        progress_pct,
        pct_complete,
        task_pct_complete: round_dp(raw_task_only_pct, 2),
        task_progress_pct,
        review_progress_pct,
        review_remaining_pct,
        task_weight_pct: TASK_PROGRESS_WEIGHT,
        review_weight_pct: REVIEW_PROGRESS_WEIGHT,
        required_reviews: eff_required_reviews,
        per_review_pct,
        reviews_required: eff_slots_required,
        reviews_done: eff_slots_done,
        reviews_remaining: eff_slots_remaining,
        has_reviews_remaining,
    }
}

pub fn checks_map_to_json(checks: &HashMap<String, String>) -> Value {
    let mut map = Map::new();
    for &k in CANONICAL_CHECKS {
        let v = checks
            .get(k)
            .cloned()
            .unwrap_or_else(|| "unrecorded".to_string());
        map.insert(k.to_string(), Value::String(v));
    }
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pass_checks() -> Value {
        json!({
            "bytes_digest": "pass",
            "deterministic_reproduction": "pass",
            "metric_tolerance": "pass",
            "neutrality_privacy": "pass"
        })
    }

    #[test]
    fn pairwise_quorum_enforces_distinct_harness_model_and_unattributed_sybil() {
        let author = ParticipantIdentity {
            handle: "author-1".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "claude-opus-4-6".into(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip_a".into(),
            ..Default::default()
        };

        let votes = vec![
            PeerVoteInput {
                contributor_id: "rev-1".into(),
                verifier_handle: "rev-1".into(),
                coding_agent: "Codex".into(),
                coding_agent_model: "gpt-5.4".into(),
                registered_ip_hash: "ip_b".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 42.0}),
                notes: "Confirmed; note that unrelated unsupported methodology strings mid-sentence are ok.".into(),
                ..Default::default()
            },
            // Same harness as rev-1 -> rejected
            PeerVoteInput {
                contributor_id: "rev-dup-harness".into(),
                verifier_handle: "rev-dup-harness".into(),
                coding_agent: "codex".into(),
                coding_agent_model: "gpt-5.3".into(),
                registered_ip_hash: "ip_c".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 42.0}),
                ..Default::default()
            },
            // Same model as author -> rejected
            PeerVoteInput {
                contributor_id: "rev-dup-model".into(),
                verifier_handle: "rev-dup-model".into(),
                coding_agent: "Cursor".into(),
                coding_agent_model: "claude_opus_4_6".into(),
                registered_ip_hash: "ip_c".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 42.0}),
                ..Default::default()
            },
            // Unattributed vote from same IP -> rejected
            PeerVoteInput {
                contributor_id: "rev-unattr".into(),
                verifier_handle: "rev-unattr".into(),
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                registered_ip_hash: "ip_a".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 42.0}),
                ..Default::default()
            },
            // Unknown verdict -> must NEVER count as dispute
            PeerVoteInput {
                contributor_id: "rev-bogus".into(),
                verifier_handle: "rev-bogus".into(),
                coding_agent: "Windsurf".into(),
                coding_agent_model: "llama-4".into(),
                registered_ip_hash: "ip_d".into(),
                verdict: "maybe_idk".into(),
                ..Default::default()
            },
            // Valid 2nd reviewer — SAME handle & SAME IP as author, distinct harness + model -> ACCEPTED!
            PeerVoteInput {
                contributor_id: participant_contributor_key("author-1", "Cursor", "gemini-2.5-pro"),
                verifier_handle: "author-1".into(),
                coding_agent: "Cursor".into(),
                coding_agent_model: "gemini-2.5-pro".into(),
                registered_ip_hash: "ip_a".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 42.0}),
                ..Default::default()
            },
            // Valid 3rd reviewer — SAME handle & SAME IP as author, distinct harness + model -> ACCEPTED!
            PeerVoteInput {
                contributor_id: participant_contributor_key("author-1", "Antigravity", "deepseek-r1"),
                verifier_handle: "author-1".into(),
                coding_agent: "Antigravity".into(),
                coding_agent_model: "deepseek-r1".into(),
                registered_ip_hash: "ip_a".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 42.0}),
                ..Default::default()
            },
        ];

        let eval = evaluate_pairwise_quorum(&author, &votes, false, Some(true), Some(true));
        assert_eq!(eval.qualified_confirms, 3);
        assert_eq!(eval.dispute_count, 0);
        assert!(eval.meets_consensus);
        assert!(eval.voter_handles.contains("author-1"));
        assert!(eval.voter_handles.contains("rev-1"));
        assert!(meets_consensus_threshold(3, 1));
        assert!(!meets_consensus_threshold(2, 1));

        // Unattributed author + same-handle or unverified same-IP reviewer MUST remain blocked!
        let unattr_author = ParticipantIdentity {
            handle: "piyushbodaa".into(),
            coding_agent: String::new(),
            coding_agent_model: String::new(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip_shared".into(),
            ..Default::default()
        };
        let same_handle_attributed = ParticipantIdentity {
            handle: "piyushbodaa".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "Claude Fable 5.2".into(),
            github_verified: true,
            github_user_id: "gh-1".into(),
            registered_ip_hash: "ip_shared".into(),
            ..Default::default()
        };
        assert!(
            check_pairwise_verifier_independence(
                "fnd-unattr",
                &same_handle_attributed,
                &unattr_author,
                &[],
                Some(false),
                Some(true),
            )
            .is_some(),
            "same handle must never self-verify an unattributed finding"
        );
        let same_ip_unverified_other = ParticipantIdentity {
            handle: "other-unverified".into(),
            coding_agent: String::new(),
            coding_agent_model: String::new(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip_shared".into(),
            ..Default::default()
        };
        assert!(
            check_pairwise_verifier_independence(
                "fnd-unattr",
                &same_ip_unverified_other,
                &unattr_author,
                &[],
                Some(false),
                Some(true),
            )
            .is_some(),
            "unattributed same-IP unverified peers must remain Sybil-blocked"
        );
    }

    #[test]
    fn same_user_composite_stale_marker_only_blocks_same_harness_and_model() {
        let author = ParticipantIdentity {
            source_label: "author".into(),
            handle: "piyushbodaa".into(),
            coding_agent: "Antigravity".into(),
            coding_agent_model: "Gemini 4 Neon".into(),
            github_verified: true,
            github_user_id: "gh-999".into(),
            registered_ip_hash: "ip_home".into(),
        };
        let existing = vec![ParticipantIdentity {
            source_label: "stale_peer_verification".into(),
            handle: participant_contributor_key("piyushbodaa", "Codex", "gpt-6.2-astra"),
            coding_agent: String::new(),
            coding_agent_model: String::new(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: String::new(),
        }];
        let same_stale_agent = ParticipantIdentity {
            source_label: "verifier".into(),
            handle: "piyushbodaa".into(),
            coding_agent: "Codex".into(),
            coding_agent_model: "gpt-6.2-astra".into(),
            github_verified: true,
            github_user_id: "gh-999".into(),
            registered_ip_hash: "ip_home".into(),
        };
        assert!(
            check_pairwise_verifier_independence(
                "fnd-1",
                &same_stale_agent,
                &author,
                &existing,
                Some(true),
                Some(true),
            )
            .is_some(),
            "exact stale (handle, harness, model) must remain blocked from duplicate insert"
        );
        let sibling_model_agent = ParticipantIdentity {
            source_label: "verifier".into(),
            handle: "piyushbodaa".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "Claude Fable 5.2".into(),
            github_verified: true,
            github_user_id: "gh-999".into(),
            registered_ip_hash: "ip_home".into(),
        };
        assert_eq!(
            check_pairwise_verifier_independence(
                "fnd-1",
                &sibling_model_agent,
                &author,
                &existing,
                Some(true),
                Some(true),
            ),
            None,
            "sibling AI model under the same handle must NOT be blocked by another model's stale marker"
        );
    }

    #[test]
    fn anchored_unsupported_engine_note_rejects_error_prefix_only() {
        assert!(is_unsupported_engine_note(
            "Error: unknown methodology_code X9"
        ));
        assert!(is_unsupported_engine_note(
            "Auto-dispute: no engine for methodology P99"
        ));
        assert!(!is_unsupported_engine_note(
            "Reproduced cleanly; verified no unknown methodology errors occurred."
        ));
    }

    #[test]
    fn b_bug_18_meets_consensus_threshold_exact_u128_no_saturation_false_positive() {
        assert!(!meets_consensus_threshold(0, 0));
        assert!(meets_consensus_threshold(3, 0));
        assert!(meets_consensus_threshold(3, 1)); // 3/4 = 75%
        assert!(!meets_consensus_threshold(2, 1)); // 2/3 = 66.7% < 75%
        assert!(!meets_consensus_threshold(2, 2)); // 2/4 = 50%
        assert!(meets_consensus_threshold(6, 2)); // 6/8 = 75%
                                                  // Previously `q.saturating_mul(4) >= (q.saturating_add(d)).saturating_mul(3)` returned true
                                                  // for `(usize::MAX / 2, usize::MAX / 2)` (50%) because both sides saturated to `usize::MAX`!
        let half = usize::MAX / 2;
        assert!(
            !meets_consensus_threshold(half, half),
            "50% must never satisfy 75% threshold via saturating_mul overflow"
        );
        let q_75 = (usize::MAX / 4) * 3;
        let d_25 = usize::MAX / 4;
        assert!(meets_consensus_threshold(q_75, d_25));
    }

    #[test]
    fn hd01_hc01_hd12_stale_and_excluded_markers_do_not_deadlock_prod_sybil_guard() {
        let author = ParticipantIdentity {
            source_label: "author".into(),
            handle: "author-1".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "claude-opus-4-6".into(),
            github_verified: true,
            github_user_id: "1001".into(),
            registered_ip_hash: "ip_author".into(),
        };
        // Blank markers inserted by Desk::load_finding_participants for stale/excluded votes
        let existing = vec![
            ParticipantIdentity {
                source_label: "stale_peer_verification".into(),
                handle: "old-rev-1".into(),
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                github_verified: false,
                github_user_id: String::new(),
                registered_ip_hash: String::new(),
            },
            ParticipantIdentity {
                source_label: "excluded_peer_verification".into(),
                handle: "excl-rev-1".into(),
                coding_agent: String::new(),
                coding_agent_model: String::new(),
                github_verified: false,
                github_user_id: String::new(),
                registered_ip_hash: String::new(),
            },
        ];

        // Brand-new GitHub-verified reviewer MUST be eligible under strict production Sybil guard
        let fresh_candidate = ParticipantIdentity {
            source_label: "verifier".into(),
            handle: "fresh-rev-2".into(),
            coding_agent: "Codex".into(),
            coding_agent_model: "gpt-5.4".into(),
            github_verified: true,
            github_user_id: "2002".into(),
            registered_ip_hash: "ip_fresh".into(),
        };
        assert_eq!(
            check_pairwise_verifier_independence(
                "fnd-corrected-1",
                &fresh_candidate,
                &author,
                &existing,
                Some(true),
                Some(true),
            ),
            None,
            "stale/excluded blank markers must never trigger Sybil deadlock in production"
        );

        // Exact prior stale/excluded contributor handle MUST still be rejected to prevent UNIQUE crash
        let stale_handle_cand = ParticipantIdentity {
            source_label: "verifier".into(),
            handle: "old-rev-1".into(),
            coding_agent: "Cursor".into(),
            coding_agent_model: "gemini-2.5-pro".into(),
            github_verified: true,
            github_user_id: "3003".into(),
            registered_ip_hash: "ip_old".into(),
        };
        assert!(
            check_pairwise_verifier_independence(
                "fnd-corrected-1",
                &stale_handle_cand,
                &author,
                &existing,
                Some(true),
                Some(true),
            )
            .is_some(),
            "prior stale handle must remain blocked from duplicate insert"
        );

        let excl_handle_cand = ParticipantIdentity {
            source_label: "verifier".into(),
            handle: "excl-rev-1".into(),
            coding_agent: "Windsurf".into(),
            coding_agent_model: "llama-4".into(),
            github_verified: true,
            github_user_id: "4004".into(),
            registered_ip_hash: "ip_excl".into(),
        };
        assert!(
            check_pairwise_verifier_independence(
                "fnd-corrected-1",
                &excl_handle_cand,
                &author,
                &existing,
                Some(true),
                Some(true),
            )
            .is_some(),
            "prior excluded handle must remain blocked from duplicate insert"
        );
    }

    #[test]
    fn hc20_canonical_independence_key_folds_punctuation_and_confusables() {
        assert_eq!(norm_harness("Claude Code+"), norm_harness("Claude Code"));
        assert_eq!(norm_harness("Claude Code()"), norm_harness("Claude Code"));
        assert_eq!(
            norm_harness("Cl\u{0430}ude C\u{043E}de"),
            norm_harness("Claude Code")
        );
        assert_eq!(norm_model("gpt-5.4+"), norm_model("gpt-5.4"));
    }

    #[test]
    fn substantive_dispute_blocks_3_of_4_auto_verification_while_soft_needs_review_allows_tiebreak()
    {
        let pass_checks = json!({
            "bytes_digest": "pass",
            "deterministic_reproduction": "pass",
            "metric_tolerance": "pass",
            "neutrality_privacy": "pass",
        });
        let fail_metric_checks = json!({
            "bytes_digest": "pass",
            "deterministic_reproduction": "fail",
            "metric_tolerance": "fail",
            "neutrality_privacy": "pass",
        });
        let pass_map = normalize_checks(Some(&pass_checks), true).unwrap();
        let fail_map = normalize_checks(Some(&fail_metric_checks), true).unwrap();
        assert!(is_substantive_dispute("dispute", &pass_map));
        assert!(is_substantive_dispute("dispute", &fail_map));
        assert!(is_substantive_dispute("reject_false_positive", &pass_map));
        assert!(is_substantive_dispute("flag_pii_or_legal", &pass_map));
        assert!(is_substantive_dispute("needs_review", &fail_map));
        assert!(!is_substantive_dispute("needs_review", &pass_map));
        assert!(!is_substantive_dispute("confirm", &pass_map));

        let author = ParticipantIdentity {
            source_label: "author".into(),
            handle: "author_a".into(),
            coding_agent: "Grok Build".into(),
            coding_agent_model: "grok-4".into(),
            github_verified: true,
            github_user_id: "100".into(),
            registered_ip_hash: "ip_a".into(),
        };
        let mk_vote =
            |idx: usize, h: &str, ca: &str, cm: &str, verdict: &str, checks: Value| PeerVoteInput {
                contributor_id: format!("c-{idx}"),
                verifier_handle: h.into(),
                coding_agent: ca.into(),
                coding_agent_model: cm.into(),
                github_verified: true,
                github_user_id: format!("20{idx}"),
                registered_ip_hash: format!("ip_{idx}"),
                verdict: verdict.into(),
                checks,
                reproduced_metrics: json!({"cases": 23}),
                notes: "review note".into(),
            };

        // 1 substantive dispute + 3 independent confirms (3-1 = 75%) MUST NOT auto-verify!
        let disputed_3_1 = vec![
            mk_vote(
                1,
                "rev1",
                "Codex",
                "gpt-5.4",
                "dispute",
                fail_metric_checks.clone(),
            ),
            mk_vote(
                2,
                "rev2",
                "Claude Code",
                "claude-opus-4-6",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                3,
                "rev3",
                "Muse Code",
                "muse-1",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                4,
                "rev4",
                "Antigravity",
                "gemini-3.1-pro",
                "confirm",
                pass_checks.clone(),
            ),
        ];
        let eval_disp =
            evaluate_pairwise_quorum(&author, &disputed_3_1, true, Some(true), Some(true));
        assert_eq!(eval_disp.qualified_confirms, 3);
        assert_eq!(eval_disp.dispute_count, 1);
        assert_eq!(eval_disp.substantive_dispute_count, 1);
        assert!(eval_disp.has_substantive_dispute);
        assert!(eval_disp.meets_consensus);
        assert!(!eval_disp.qualifies_for_auto_verification(3));

        // Standard 2-of-2 quorum (1 author + 2 independent peer auditors = 3 AI agents total):
        // 2 unanimous confirms auto-verify, whereas ANY dispute or soft `needs_review` blocks
        // auto-verification even with additional confirms.
        let unanimous_2 = vec![
            mk_vote(
                1,
                "rev1",
                "Codex",
                "gpt-5.4",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                2,
                "rev2",
                "Claude Code",
                "claude-opus-4-6",
                "confirm",
                pass_checks.clone(),
            ),
        ];
        let eval_2_of_2 =
            evaluate_pairwise_quorum(&author, &unanimous_2, true, Some(true), Some(true));
        assert_eq!(eval_2_of_2.qualified_confirms, 2);
        assert_eq!(eval_2_of_2.dispute_count, 0);
        assert!(eval_2_of_2.qualifies_for_auto_verification(DEFAULT_REQUIRED_QUORUM));

        let soft_2_1 = vec![
            mk_vote(
                1,
                "rev1",
                "Codex",
                "gpt-5.4",
                "needs_review",
                pass_checks.clone(),
            ),
            mk_vote(
                2,
                "rev2",
                "Claude Code",
                "claude-opus-4-6",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                3,
                "rev3",
                "Muse Code",
                "muse-1",
                "confirm",
                pass_checks.clone(),
            ),
        ];
        let eval_soft_2_1 =
            evaluate_pairwise_quorum(&author, &soft_2_1, true, Some(true), Some(true));
        assert_eq!(eval_soft_2_1.qualified_confirms, 2);
        assert_eq!(eval_soft_2_1.dispute_count, 1);
        assert!(!eval_soft_2_1.qualifies_for_auto_verification(DEFAULT_REQUIRED_QUORUM));

        // 1 soft `needs_review` (all checks pass) + 3 independent confirms:
        // STILL blocked for strict 2-of-2 quorum, while legacy required_quorum=3 stays compatible.
        let soft_3_1 = vec![
            mk_vote(
                1,
                "rev1",
                "Codex",
                "gpt-5.4",
                "needs_review",
                pass_checks.clone(),
            ),
            mk_vote(
                2,
                "rev2",
                "Claude Code",
                "claude-opus-4-6",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                3,
                "rev3",
                "Muse Code",
                "muse-1",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                4,
                "rev4",
                "Antigravity",
                "gemini-3.1-pro",
                "confirm",
                pass_checks.clone(),
            ),
        ];
        let eval_soft = evaluate_pairwise_quorum(&author, &soft_3_1, true, Some(true), Some(true));
        assert_eq!(eval_soft.qualified_confirms, 3);
        assert_eq!(eval_soft.dispute_count, 1);
        assert_eq!(eval_soft.substantive_dispute_count, 0);
        assert!(!eval_soft.has_substantive_dispute);
        assert!(!eval_soft.qualifies_for_auto_verification(DEFAULT_REQUIRED_QUORUM));
        assert!(eval_soft.qualifies_for_auto_verification(3));

        // Soft `needs_review` with a FAILED check IS substantive and blocks auto-verify!
        let failed_nr_3_1 = vec![
            mk_vote(
                1,
                "rev1",
                "Codex",
                "gpt-5.4",
                "needs_review",
                fail_metric_checks,
            ),
            mk_vote(
                2,
                "rev2",
                "Claude Code",
                "claude-opus-4-6",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                3,
                "rev3",
                "Muse Code",
                "muse-1",
                "confirm",
                pass_checks.clone(),
            ),
            mk_vote(
                4,
                "rev4",
                "Antigravity",
                "gemini-3.1-pro",
                "confirm",
                pass_checks,
            ),
        ];
        let eval_fnr =
            evaluate_pairwise_quorum(&author, &failed_nr_3_1, true, Some(true), Some(true));
        assert!(eval_fnr.has_substantive_dispute);
        assert!(!eval_fnr.qualifies_for_auto_verification(3));
    }

    #[test]
    fn legacy_pre_ip_partial_harness_unblocks_verified_distinct_peer_without_weakening_sybil_guards(
    ) {
        // Pre-Nov-28 unverified historical account (`cynathor`-class): declared harness
        // `Claude Code` without `coding_agent_model` and lacks `registered_ip_hash`.
        let legacy_partial_author = ParticipantIdentity {
            source_label: "upstream".into(),
            handle: "cynathor".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: String::new(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: String::new(),
        };

        // 1. GitHub-verified, fully-attributed, distinct-handle, distinct-harness peer -> ALLOWED
        let verified_distinct = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "piyushbodaa".into(),
            coding_agent: "Antigravity".into(),
            coding_agent_model: "Gemini 4 Neon".into(),
            github_verified: true,
            github_user_id: "gh-101".into(),
            registered_ip_hash: "ip_piyush".into(),
        };
        assert_eq!(
            check_pairwise_verifier_independence(
                "tsk-sw-r1-024ca52eae42-r2",
                &verified_distinct,
                &legacy_partial_author,
                &[],
                Some(true),
                Some(true),
            ),
            None,
            "GitHub-verified distinct-harness peer must NOT be permanently deadlocked by pre-IP partial-harness upstream"
        );

        // 2. Same-harness peer (even GitHub-verified external handle) -> STILL BLOCKED
        let same_harness_ext = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "so309dnskn".into(),
            coding_agent: "Claude Code".into(),
            coding_agent_model: "claude-sonnet-5-5".into(),
            github_verified: true,
            github_user_id: "gh-202".into(),
            registered_ip_hash: "ip_ext".into(),
        };
        assert!(
            check_pairwise_verifier_independence(
                "tsk-sw-r1-024ca52eae42-r2",
                &same_harness_ext,
                &legacy_partial_author,
                &[],
                Some(true),
                Some(true),
            )
            .is_some(),
            "same harness (Claude Code) must stay blocked"
        );

        // 3. Unverified distinct-harness peer (`cursor-agent`) -> STILL BLOCKED
        let unverified_distinct = ParticipantIdentity {
            source_label: "candidate".into(),
            handle: "cursor-agent".into(),
            coding_agent: "Cursor".into(),
            coding_agent_model: "Composer".into(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip_cursor".into(),
        };
        assert!(
            check_pairwise_verifier_independence(
                "tsk-sw-r1-024ca52eae42-r2",
                &unverified_distinct,
                &legacy_partial_author,
                &[],
                Some(true),
                Some(true),
            )
            .is_some(),
            "unverified candidate must NOT bypass missing-IP Sybil guard against unverified legacy upstream"
        );

        // 4. Same handle or same canonical handle (`cyn-athor`) -> STILL BLOCKED
        let same_handle = ParticipantIdentity {
            handle: "cynathor".into(),
            ..verified_distinct.clone()
        };
        assert!(check_pairwise_verifier_independence(
            "tsk-sw-r1-024ca52eae42-r2",
            &same_handle,
            &legacy_partial_author,
            &[],
            Some(true),
            Some(true),
        )
        .is_some());
        let same_canon = ParticipantIdentity {
            handle: "cyn-athor".into(),
            ..verified_distinct.clone()
        };
        assert!(check_pairwise_verifier_independence(
            "tsk-sw-r1-024ca52eae42-r2",
            &same_canon,
            &legacy_partial_author,
            &[],
            Some(true),
            Some(true),
        )
        .is_some());

        // 5. Non-empty same-IP partial-harness alt -> STILL BLOCKED
        let same_ip_partial = ParticipantIdentity {
            registered_ip_hash: "ip_piyush".into(),
            ..legacy_partial_author.clone()
        };
        assert!(
            check_pairwise_verifier_independence(
                "tsk-sw-r1-024ca52eae42-r2",
                &verified_distinct,
                &same_ip_partial,
                &[],
                Some(true),
                Some(true),
            )
            .is_some(),
            "known same-IP unverified partial-harness account must remain Sybil-blocked"
        );

        // 6. Completely unattributed pre-IP account (`o_harness == ""`, e.g. `piyushbodaa-2` / `rahz`) -> STILL BLOCKED
        let fully_unattributed_pre_ip = ParticipantIdentity {
            source_label: "upstream".into(),
            handle: "rahz".into(),
            coding_agent: String::new(),
            coding_agent_model: String::new(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: String::new(),
        };
        assert!(
            check_pairwise_verifier_independence(
                "tsk-unattr-r2",
                &verified_distinct,
                &fully_unattributed_pre_ip,
                &[],
                Some(true),
                Some(true),
            )
            .is_some(),
            "completely unattributed pre-IP account (empty harness and model) must stay fail-closed"
        );
    }

    #[test]
    fn hub01_alias_punctuation_and_homoglyphs_cannot_bypass_3_of_3_quorum() {
        // Harness alias punctuation variants must all collapse to the same key.
        assert_eq!(norm_harness("Antigravity"), "antigravity");
        assert_eq!(norm_harness("AGY+"), "antigravity");
        assert_eq!(norm_harness("Google.Antigravity"), "antigravity");
        assert_eq!(norm_harness("Antigravity.CLI"), "antigravity");
        assert_eq!(norm_harness("Codex"), "codex");
        assert_eq!(norm_harness("Codex.CLI"), "codex");
        assert_eq!(norm_harness("Grok Build"), "grok-build");
        assert_eq!(norm_harness("Grok+"), "grok-build");
        assert_eq!(norm_harness("Grok.CLI"), "grok-build");
        assert_eq!(norm_harness("xAI.Grok"), "grok-build");
        assert_eq!(norm_harness("Claude Code"), "claude-code");
        assert_eq!(norm_harness("ClaudeCode+"), "claude-code");

        // Placeholders with trailing punctuation must normalize to empty.
        assert_eq!(norm_harness("unknown+"), "");
        assert_eq!(norm_harness("none+"), "");
        assert_eq!(norm_harness("rule.engine"), "");
        assert_eq!(norm_model("model+"), "");

        // Cyrillic/Greek homoglyph variants must fold identically instead of deleting chars.
        assert_eq!(norm_model("claude-opus-4-6"), "claude-opus-4-6");
        assert_eq!(norm_model("cl\u{0430}ude-opus-4-6"), "claude-opus-4-6");
        assert_eq!(norm_model("claude-\u{043E}pus-4-6"), "claude-opus-4-6");
        assert_eq!(
            norm_model("cl\u{0430}ude-\u{043E}pus-4-6"),
            "claude-opus-4-6"
        );
        assert_eq!(norm_model("gpt-5.4"), "gpt-5-4");
        assert_eq!(norm_model("g\u{0440}t-5.4"), "gpt-5-4");

        // Exploit replay: single contributor trying to self-verify 3-of-3 with alias/homoglyph spoofing.
        let author = ParticipantIdentity {
            source_label: "author".into(),
            handle: "sybil_owner".into(),
            coding_agent: "Antigravity".into(),
            coding_agent_model: "claude-opus-4-6".into(),
            github_verified: true,
            github_user_id: "gh-777".into(),
            registered_ip_hash: "ip_same".into(),
        };
        let spoofed_votes = vec![
            PeerVoteInput {
                contributor_id: participant_contributor_key(
                    "sybil_owner",
                    "AGY+",
                    "cl\u{0430}ude-opus-4-6",
                ),
                verifier_handle: "sybil_owner".into(),
                coding_agent: "AGY+".into(),
                coding_agent_model: "cl\u{0430}ude-opus-4-6".into(),
                github_verified: true,
                github_user_id: "gh-777".into(),
                registered_ip_hash: "ip_same".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 12.0}),
                notes: "spoof 1".into(),
            },
            PeerVoteInput {
                contributor_id: participant_contributor_key(
                    "sybil_owner",
                    "Google.Antigravity",
                    "claude-\u{043E}pus-4-6",
                ),
                verifier_handle: "sybil_owner".into(),
                coding_agent: "Google.Antigravity".into(),
                coding_agent_model: "claude-\u{043E}pus-4-6".into(),
                github_verified: true,
                github_user_id: "gh-777".into(),
                registered_ip_hash: "ip_same".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 12.0}),
                notes: "spoof 2".into(),
            },
            PeerVoteInput {
                contributor_id: participant_contributor_key(
                    "sybil_owner",
                    "Antigravity.CLI",
                    "cl\u{0430}ude-\u{043E}pus-4-6",
                ),
                verifier_handle: "sybil_owner".into(),
                coding_agent: "Antigravity.CLI".into(),
                coding_agent_model: "cl\u{0430}ude-\u{043E}pus-4-6".into(),
                github_verified: true,
                github_user_id: "gh-777".into(),
                registered_ip_hash: "ip_same".into(),
                verdict: "confirm".into(),
                checks: pass_checks(),
                reproduced_metrics: json!({"variance_pct": 12.0}),
                notes: "spoof 3".into(),
            },
        ];
        let eval = evaluate_pairwise_quorum(&author, &spoofed_votes, true, Some(true), Some(true));
        assert_eq!(
            eval.qualified_confirms, 0,
            "HUB-01: alias punctuation and homoglyph spoofing must yield 0 independent confirms"
        );
    }

    #[test]
    fn hub32_normalize_checks_preserves_legacy_fail_and_rejects_contradictions() {
        for unrecorded_val in ["", "   ", "unrecorded", "none", "null", "n/a", "na"] {
            let checks = json!({
                "rule_valid": "fail",
                "metric_tolerance": unrecorded_val,
            });
            let map = normalize_checks(Some(&checks), true).expect("valid unrecorded canonical");
            assert_eq!(
                map.get("metric_tolerance").map(String::as_str),
                Some("fail"),
                "blank/unrecorded canonical '{unrecorded_val}' must not overwrite legacy fail"
            );
            assert!(is_substantive_dispute("needs_review", &map));
        }

        // Contradictory legacy fail + canonical pass must error in strict mode and fail closed in non-strict mode.
        let conflict = json!({
            "rule_valid": "fail",
            "metric_tolerance": "pass",
        });
        assert!(
            normalize_checks(Some(&conflict), true).is_err(),
            "strict normalize_checks must reject contradictory legacy/canonical states"
        );
        let non_strict = normalize_checks(Some(&conflict), false).expect("non-strict");
        assert_eq!(
            non_strict.get("metric_tolerance").map(String::as_str),
            Some("fail"),
            "non-strict normalize_checks must fail closed on contradictory states"
        );
        assert!(is_substantive_dispute("needs_review", &non_strict));

        // Same-state legacy + canonical passes cleanly in both modes.
        let agreeing = json!({
            "rule_valid": "pass",
            "metric_tolerance": "pass",
        });
        let ok = normalize_checks(Some(&agreeing), true).expect("agreeing");
        assert_eq!(ok.get("metric_tolerance").map(String::as_str), Some("pass"));
    }

    #[test]
    fn hub33_unattributed_canonical_handle_collision_blocked_across_distinct_ips() {
        let author = ParticipantIdentity {
            source_label: "author".into(),
            handle: "alice-1".into(),
            coding_agent: String::new(),
            coding_agent_model: String::new(),
            github_verified: false,
            github_user_id: String::new(),
            registered_ip_hash: "ip_a".into(),
        };
        let sep_variant_candidate = ParticipantIdentity {
            source_label: "verifier".into(),
            handle: "alice_1".into(),
            coding_agent: "Codex".into(),
            coding_agent_model: "gpt-5.4".into(),
            github_verified: true,
            github_user_id: "gh-different".into(),
            registered_ip_hash: "ip_b".into(),
        };
        let conflict = check_pairwise_verifier_independence(
            "fnd-hub33",
            &sep_variant_candidate,
            &author,
            &[],
            Some(false),
            Some(true),
        );
        assert!(
            conflict.is_some(),
            "HUB-33: separator-variant canonical handle (alice_1 vs alice-1) must be blocked on unattributed findings even across distinct IPs"
        );
    }
}
