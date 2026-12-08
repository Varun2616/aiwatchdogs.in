//! Shared Serde domain models for AI Watchdogs India.
//!
//! Wire formats are compatible with the Hub API, deterministic methodology
//! engines, CLI runners, and Web frontend.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

/// Top-level audit task fields that supplement its nested engine/loader context.
pub const AUDIT_CONTEXT_FIELDS: &[&str] = &[
    "retrieval_url",
    "dataset_url",
    "source_url",
    "canonical_url",
    "official_publisher",
    "source_landing_page",
    "mirror_name",
    "mirror_catalog_url",
    "jurisdiction",
    "fiscal_year",
    "fiscal_year_start",
    "fiscal_year_end",
    "artifact_title",
    "methodology_code",
    "max_rows",
    "filter_buyer",
    "expected_sha256",
    "secondary_expected_sha256",
    "secondary_sha256",
    "as_of_date",
];

/// Clamp a float to `>= 0.0` and finite (`NaN`, `inf`, `-inf`, and negative values become `0.0`).
#[inline]
pub fn clamp_nonneg_finite(value: f64) -> f64 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn deserialize_clamped_nonneg_f64<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    let val: Option<f64> = Option::deserialize(deserializer)?;
    Ok(val.map(clamp_nonneg_finite).unwrap_or(0.0))
}

fn default_engine_version() -> String {
    "3.1.0".to_string()
}

/// Outcome of the automated BNS Sec 356 neutrality and fairness linter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NeutralityResult {
    pub passed: bool,
    #[serde(default)]
    pub violations: Vec<String>,
}

/// Legacy Python-port compatibility alias for [`NeutralityResult`] (retained only for crate re-export compatibility).
#[doc(hidden)]
pub type LegalLintResult = NeutralityResult;

/// Severity level for an audit lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!("unknown severity: {other}")),
        }
    }
}

/// Source citation attached to an audit lead.
///
/// Supports both canonical fields (`source_url`, `source_sha256`, `locator`, `excerpt`, `role`, `page`)
/// and X1 reading-task alias fields (`source`, `quote`, `sha256`) via [`Citation::normalized`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Citation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<u32>,
    // X1 citation alias fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Preserves methodology-specific citation identifiers (`record_id`, `row_id`, `tender_id`, `para_id`, `ocid`, etc.).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Citation {
    /// Return a copy with X1 alias fields (`source`, `quote`, `sha256`) normalized
    /// into canonical fields (`source_url`, `excerpt`, `source_sha256`) and blank
    /// whitespace-only canonical strings trimmed/cleared to `None`.
    pub fn normalized(&self) -> Self {
        let mut out = self.clone();
        let clean_opt = |opt: Option<String>| -> Option<String> {
            opt.and_then(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_string())
            })
        };
        out.source_url = clean_opt(out.source_url);
        out.excerpt = clean_opt(out.excerpt);
        out.source_sha256 = clean_opt(out.source_sha256);
        out.locator = clean_opt(out.locator);
        out.role = clean_opt(out.role);

        if out.source_url.is_none() {
            out.source_url = clean_opt(out.source.take());
        }
        if out.excerpt.is_none() {
            out.excerpt = clean_opt(out.quote.take());
        }
        if out.source_sha256.is_none() {
            out.source_sha256 = clean_opt(out.sha256.take());
        }
        out.source = None;
        out.quote = None;
        out.sha256 = None;
        out
    }
}

/// A neutral, evidence-backed civic-audit lead produced by a deterministic engine or verified reading.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct AuditLead {
    pub title: String,
    pub summary: String,
    pub methodology_code: String,
    pub entity_name: String,
    pub jurisdiction: String,
    pub fiscal_year: String,
    #[serde(default, deserialize_with = "deserialize_clamped_nonneg_f64")]
    pub monetary_exposure_inr: f64,
    #[serde(default)]
    pub severity: Severity,
    pub rule_triggered: String,
    #[serde(default)]
    pub anomaly_metrics: Map<String, Value>,
    #[serde(default)]
    pub citations: Vec<Citation>,
    #[serde(default)]
    pub benign_explanations: Vec<String>,
    #[serde(default)]
    pub suggested_authority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_locator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editorial_interpretation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_brief: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fiscal_year_start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fiscal_year_end: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset_version: Option<String>,
}

impl AuditLead {
    /// Ensure `monetary_exposure_inr` is clamped to `>= 0.0` and finite, and normalize citations.
    pub fn sanitize(&mut self) {
        self.monetary_exposure_inr = clamp_nonneg_finite(self.monetary_exposure_inr);
        for cit in &mut self.citations {
            *cit = cit.normalized();
        }
    }
}

/// Legacy Python-port compatibility alias for [`AuditLead`] (retained only for crate re-export compatibility).
#[doc(hidden)]
pub type AuditLeadCandidate = AuditLead;

/// Provenance metadata for a downloaded public evidence artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EvidenceArtifact {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub content_type: String,
    pub byte_size: u64,
    #[serde(default)]
    pub retrieved_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

/// Normalized public dataset ingested from a local file or Tier-1 public URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LoadedDataset {
    #[serde(default)]
    pub records: Vec<Map<String, Value>>,
    #[serde(default)]
    pub raw_text: String,
    pub sha256: String,
    pub byte_size: u64,
    pub format: String,
    #[serde(default)]
    pub is_demo_sample: bool,
    pub source_ref: String,
    #[serde(default)]
    pub pii_redactions: Vec<String>,
    #[serde(default)]
    pub observed_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_digest_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_provenance: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub official_publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_landing_page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_locator: Option<String>,
    #[serde(default)]
    pub provenance: Map<String, Value>,
}

impl LoadedDataset {
    /// Populate `observed_sha256` and backfill any missing canonical provenance keys
    /// (including secondary provenance metadata when present) without clobbering existing entries.
    pub fn populate_observed_provenance(&mut self) {
        if self.observed_sha256.is_empty() {
            self.observed_sha256 = self.sha256.clone();
        }
        let p = &mut self.provenance;
        p.entry("official_publisher".to_string())
            .or_insert_with(|| {
                self.official_publisher
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null)
            });
        p.entry("source_landing_page".to_string())
            .or_insert_with(|| {
                self.source_landing_page
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null)
            });
        p.entry("mirror_name".to_string()).or_insert_with(|| {
            self.mirror_name
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null)
        });
        p.entry("retrieval_url".to_string()).or_insert_with(|| {
            Value::String(
                self.retrieval_url
                    .clone()
                    .unwrap_or_else(|| self.source_ref.clone()),
            )
        });
        if let Some(ref final_url) = self.final_url {
            p.entry("final_url".to_string())
                .or_insert_with(|| Value::String(final_url.clone()));
        }
        p.entry("observed_sha256".to_string())
            .or_insert_with(|| Value::String(self.observed_sha256.clone()));
        p.entry("expected_sha256".to_string()).or_insert_with(|| {
            self.expected_sha256
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null)
        });
        p.entry("digest_verified".to_string())
            .or_insert_with(|| self.digest_verified.map(Value::Bool).unwrap_or(Value::Null));
        p.entry("byte_size".to_string())
            .or_insert_with(|| Value::Number(self.byte_size.into()));
        p.entry("fetched_at".to_string()).or_insert_with(|| {
            self.fetched_at
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null)
        });
        p.entry("source_locator".to_string()).or_insert_with(|| {
            self.source_locator
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null)
        });
        if let Some(ref sec_sha) = self.secondary_sha256 {
            p.entry("secondary_sha256".to_string())
                .or_insert_with(|| Value::String(sec_sha.clone()));
        }
        if let Some(ref sec_exp) = self.secondary_expected_sha256 {
            p.entry("secondary_expected_sha256".to_string())
                .or_insert_with(|| Value::String(sec_exp.clone()));
        }
        if let Some(sec_ver) = self.secondary_digest_verified {
            p.entry("secondary_digest_verified".to_string())
                .or_insert_with(|| Value::Bool(sec_ver));
        }
        if let Some(ref sec_prov) = self.secondary_provenance {
            p.entry("secondary_provenance".to_string())
                .or_insert_with(|| sec_prov.clone());
        }
    }
}

/// Structured result from running one deterministic methodology engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EngineRunResult {
    pub methodology_code: String,
    #[serde(default = "default_engine_version")]
    pub engine_version: String,
    #[serde(default)]
    pub ruleset_version: String,
    pub script_hash: String,
    #[serde(default)]
    pub summary: String,
    pub records_scanned: usize,
    #[serde(default, deserialize_with = "deserialize_clamped_nonneg_f64")]
    pub monetary_audited_inr: f64,
    #[serde(default)]
    pub leads: Vec<AuditLead>,
    #[serde(default)]
    pub omitted_leads: usize,
    #[serde(default)]
    pub cleared_count: usize,
    #[serde(default)]
    pub unevaluable_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_date: Option<String>,
    #[serde(default)]
    pub fingerprint_manifest: Value,
    #[serde(default)]
    pub engine_meta: Map<String, Value>,
    #[serde(default)]
    pub amount_type: String,
}

impl EngineRunResult {
    /// Clamp monetary figures and sanitize all leads in place.
    pub fn sanitize(&mut self) {
        self.monetary_audited_inr = clamp_nonneg_finite(self.monetary_audited_inr);
        for lead in &mut self.leads {
            lead.sanitize();
        }
    }
}

/// Independent peer-verification verdict recorded against a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerVerdict {
    Confirm,
    Dispute,
    RejectFalsePositive,
    NeedsReview,
    FlagPiiOrLegal,
    SourceChanged,
}

impl PeerVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Dispute => "dispute",
            Self::RejectFalsePositive => "reject_false_positive",
            Self::NeedsReview => "needs_review",
            Self::FlagPiiOrLegal => "flag_pii_or_legal",
            Self::SourceChanged => "source_changed",
        }
    }
}

impl fmt::Display for PeerVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerVerdict {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "confirm" => Ok(Self::Confirm),
            "dispute" => Ok(Self::Dispute),
            "reject_false_positive" => Ok(Self::RejectFalsePositive),
            "needs_review" => Ok(Self::NeedsReview),
            "flag_pii_or_legal" => Ok(Self::FlagPiiOrLegal),
            "source_changed" => Ok(Self::SourceChanged),
            other => Err(format!("unknown peer verdict: {other}")),
        }
    }
}

/// Lifecycle status of a finding on the Hub desk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    RawLead,
    PeerReview,
    NeedsAdjudication,
    Verified,
    RtiFiled,
    OfficialResponseLogged,
    Cleared,
    ResolvedExplained,
    Disputed,
    Corrected,
    Retracted,
    RetractedFalsePositive,
    Quarantined,
    Unevaluable,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RawLead => "raw_lead",
            Self::PeerReview => "peer_review",
            Self::NeedsAdjudication => "needs_adjudication",
            Self::Verified => "verified",
            Self::RtiFiled => "rti_filed",
            Self::OfficialResponseLogged => "official_response_logged",
            Self::Cleared => "cleared",
            Self::ResolvedExplained => "resolved_explained",
            Self::Disputed => "disputed",
            Self::Corrected => "corrected",
            Self::Retracted => "retracted",
            Self::RetractedFalsePositive => "retracted_false_positive",
            Self::Quarantined => "quarantined",
            Self::Unevaluable => "unevaluable",
        }
    }
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FindingStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "raw_lead" => Ok(Self::RawLead),
            "peer_review" => Ok(Self::PeerReview),
            "needs_adjudication" => Ok(Self::NeedsAdjudication),
            "verified" => Ok(Self::Verified),
            "rti_filed" => Ok(Self::RtiFiled),
            "official_response_logged" => Ok(Self::OfficialResponseLogged),
            "cleared" => Ok(Self::Cleared),
            "resolved_explained" => Ok(Self::ResolvedExplained),
            "disputed" => Ok(Self::Disputed),
            "corrected" => Ok(Self::Corrected),
            "retracted" => Ok(Self::Retracted),
            "retracted_false_positive" => Ok(Self::RetractedFalsePositive),
            "quarantined" => Ok(Self::Quarantined),
            "unevaluable" => Ok(Self::Unevaluable),
            other => Err(format!("unknown finding status: {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn citation_normalizes_x1_aliases() {
        let raw = Citation {
            source: Some("https://cag.gov.in/report.pdf".into()),
            quote: Some("Page 12 excerpt".into()),
            sha256: Some("a".repeat(64)),
            page: Some(12),
            ..Default::default()
        };
        let norm = raw.normalized();
        assert_eq!(
            norm.source_url.as_deref(),
            Some("https://cag.gov.in/report.pdf")
        );
        assert_eq!(norm.excerpt.as_deref(), Some("Page 12 excerpt"));
        assert_eq!(norm.source_sha256.as_deref(), Some("a".repeat(64).as_str()));
        assert!(norm.source.is_none());
        assert!(norm.quote.is_none());
        assert!(norm.sha256.is_none());
    }

    #[test]
    fn audit_lead_clamps_negative_and_nonfinite_exposure() {
        let json = serde_json::json!({
            "title": "Sample Lead",
            "summary": "Neutral observation.",
            "methodology_code": "P1",
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "monetary_exposure_inr": -500.0,
            "severity": "high",
            "rule_triggered": "P1-RE-VS-BE>10%"
        });
        let mut lead: AuditLead = serde_json::from_value(json).expect("deserializes");
        assert_eq!(lead.monetary_exposure_inr, 0.0);
        lead.monetary_exposure_inr = f64::NAN;
        lead.sanitize();
        assert_eq!(lead.monetary_exposure_inr, 0.0);
        lead.monetary_exposure_inr = f64::INFINITY;
        lead.sanitize();
        assert_eq!(lead.monetary_exposure_inr, 0.0);

        // Negative zero (-0.0) must normalize to positive +0.0 (never serialize as -0.0)
        let clamped_neg_zero = clamp_nonneg_finite(-0.0);
        assert_eq!(clamped_neg_zero, 0.0);
        assert!(!clamped_neg_zero.is_sign_negative());
        let neg_zero_lead: AuditLead = serde_json::from_value(serde_json::json!({
            "title": "Sample Lead",
            "summary": "Neutral observation.",
            "methodology_code": "P1",
            "entity_name": "Goa Police",
            "jurisdiction": "State:Goa",
            "fiscal_year": "FY2024-25",
            "monetary_exposure_inr": -0.0,
            "severity": "low",
            "rule_triggered": "P1-RE-VS-BE>10%"
        }))
        .expect("deserializes -0.0");
        assert!(!neg_zero_lead.monetary_exposure_inr.is_sign_negative());
        assert!(!serde_json::to_string(&neg_zero_lead)
            .expect("serialize")
            .contains("-0.0"));
    }

    #[test]
    fn loaded_dataset_rejects_negative_byte_size_on_deserialize() {
        let bad = serde_json::json!({
            "sha256": "a".repeat(64),
            "byte_size": -1,
            "format": "csv",
            "source_ref": "https://data.gov.in/a.csv"
        });
        assert!(serde_json::from_value::<LoadedDataset>(bad).is_err());

        let ok = serde_json::json!({
            "sha256": "a".repeat(64),
            "byte_size": 0,
            "format": "csv",
            "source_ref": "https://data.gov.in/a.csv"
        });
        let mut ds: LoadedDataset = serde_json::from_value(ok).expect("valid");
        assert_eq!(ds.byte_size, 0);
        ds.populate_observed_provenance();
        assert_eq!(ds.observed_sha256, "a".repeat(64));
    }

    #[test]
    fn enums_roundtrip_snake_case() {
        for v in [
            PeerVerdict::Confirm,
            PeerVerdict::Dispute,
            PeerVerdict::RejectFalsePositive,
            PeerVerdict::NeedsReview,
            PeerVerdict::FlagPiiOrLegal,
            PeerVerdict::SourceChanged,
        ] {
            let s = serde_json::to_string(&v).expect("serialize");
            let back: PeerVerdict = serde_json::from_str(&s).expect("deserialize");
            assert_eq!(v, back);
            assert_eq!(PeerVerdict::from_str(v.as_str()).unwrap(), v);
        }

        for st in [
            FindingStatus::RawLead,
            FindingStatus::PeerReview,
            FindingStatus::NeedsAdjudication,
            FindingStatus::Verified,
            FindingStatus::RtiFiled,
            FindingStatus::OfficialResponseLogged,
            FindingStatus::Cleared,
            FindingStatus::ResolvedExplained,
            FindingStatus::Disputed,
            FindingStatus::Corrected,
            FindingStatus::Retracted,
            FindingStatus::RetractedFalsePositive,
            FindingStatus::Quarantined,
            FindingStatus::Unevaluable,
        ] {
            let s = serde_json::to_string(&st).expect("serialize");
            let back: FindingStatus = serde_json::from_str(&s).expect("deserialize");
            assert_eq!(st, back);
            assert_eq!(FindingStatus::from_str(st.as_str()).unwrap(), st);
        }

        // VE-07: EngineRunResult default engine_version matches registry ENGINE_VERSION ("3.1.0")
        let run: EngineRunResult = serde_json::from_value(serde_json::json!({
            "methodology_code": "M1",
            "script_hash": "0".repeat(64),
            "records_scanned": 0
        }))
        .expect("deserialize EngineRunResult");
        assert_eq!(run.engine_version, "3.1.0");
    }

    #[test]
    fn stack01_vb_l38_provenance_backfill_and_citation_whitespace_trimming() {
        let mut ds = LoadedDataset {
            sha256: "a".repeat(64),
            byte_size: 1024,
            source_ref: "https://example.gov.in/primary.pdf".into(),
            secondary_sha256: Some("b".repeat(64)),
            secondary_expected_sha256: Some("b".repeat(64)),
            secondary_digest_verified: Some(true),
            secondary_provenance: Some(serde_json::json!({"role": "secondary"})),
            ..Default::default()
        };
        ds.provenance
            .insert("custom_key".into(), serde_json::json!("keep_me"));
        ds.populate_observed_provenance();
        assert_eq!(ds.provenance["custom_key"], serde_json::json!("keep_me"));
        assert_eq!(
            ds.provenance["observed_sha256"],
            serde_json::json!("a".repeat(64))
        );
        assert_eq!(
            ds.provenance["secondary_sha256"],
            serde_json::json!("b".repeat(64))
        );
        assert_eq!(
            ds.provenance["secondary_digest_verified"],
            serde_json::json!(true)
        );
        assert_eq!(
            ds.provenance["secondary_provenance"],
            serde_json::json!({"role": "secondary"})
        );

        let blank_cit = Citation {
            source_url: Some("   ".into()),
            excerpt: Some("\t ".into()),
            source_sha256: Some("  ".into()),
            ..Default::default()
        };
        let norm = blank_cit.normalized();
        assert!(norm.source_url.is_none());
        assert!(norm.excerpt.is_none());
        assert!(norm.source_sha256.is_none());
    }
}
