//! Lightweight deterministic verifiers shared by `aiwatchdogs-hub` and `aiwatchdogs-engines`:
//! - GIGW 3.0 / RTI Act 2005 website conformity matrix & W1 validator (`gigw_matrix`)
//! - R1 document extraction verifier (`reading_verifier`)
//! - 3-stage S1/R1/X1 swarm pipeline verifiers (`swarm_verifier`)
//!
//! Kept strictly free of HTTP connectors, PDF parsers (`lopdf`), HTML scrapers (`scraper`),
//! and archive crates (`zip`/`tar`) so `aiwatchdogs-hub` builds stay lean and fast.

pub mod gigw_matrix;
pub mod reading_verifier;
pub mod swarm_verifier;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationOutcome {
    pub accepted: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub checks: Map<String, Value>,
    pub sanitized: Value,
    pub meta: Map<String, Value>,
}

pub use gigw_matrix::{
    load_conformity_matrix, load_conformity_matrix_arc, validate_website_report,
};
pub use reading_verifier::{
    is_no_qualifying_records_extraction, unit_to_inr_multiplier, verify_budget_extraction,
    verify_document_extraction,
};
pub use swarm_verifier::{
    extract_allowed_domains, is_official_public_record_url, verify_cross_check_submission,
    verify_generalized_reading_agreement, verify_source_discovery,
};
