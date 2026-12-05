//! All 19 deterministic civic-audit engines (M1–M8, P1, UB1, OR1, P5–P10, W1, R1)
//! plus swarm/reading verifiers and reproducible verification suite.

pub mod auditing_government_exams;
pub mod fiscal;
pub mod gigw_matrix;
pub mod gov_pages;
pub mod innocent_but_locked_up;
pub mod one_road_two_bills;
pub mod one_teacher_five_grades;
pub mod only_one_bid;
pub mod parliaments_to_do_list;
pub mod police;
pub mod procurement;
pub mod proximity;
pub mod reading_verifier;
pub mod registry;
pub mod reproduce_suite;
pub mod schemes;
pub mod sovereign_lies;
pub mod swarm_verifier;
pub mod union_budget;

use aiwatchdogs_core::models::AuditLead;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub type Record = Map<String, Value>;
pub type Context = Map<String, Value>;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("unknown methodology_code '{0}'")]
    UnknownMethodology(String),
    #[error("invalid engine context: {0}")]
    InvalidContext(String),
    #[error("reproduce verification failed: {0}")]
    ReproduceFailed(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineOutput {
    pub leads: Vec<AuditLead>,
    pub cleared_count: usize,
    pub unevaluable_count: usize,
    pub monetary_audited_inr: f64,
    pub omitted_leads: usize,
    pub amount_type: String,
    pub engine_meta: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationOutcome {
    pub accepted: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub checks: Map<String, Value>,
    pub sanitized: Value,
    pub meta: Map<String, Value>,
}

pub use gigw_matrix::{load_conformity_matrix, validate_website_report};
pub use gov_pages::{observe_html_pages, observe_site};
pub use reading_verifier::{
    is_no_qualifying_records_extraction, unit_to_inr_multiplier, verify_budget_extraction,
    verify_document_extraction,
};
pub use registry::{
    build_canonical_fingerprint_context, get_engine_script_hash, is_supported_methodology,
    list_engines, run_engine, EngineInfo,
};
pub use reproduce_suite::{run_reproduce_suite, ReproduceReport};
pub use swarm_verifier::{
    extract_allowed_domains, is_official_public_record_url, verify_cross_check_submission,
    verify_generalized_reading_agreement, verify_source_discovery,
};
