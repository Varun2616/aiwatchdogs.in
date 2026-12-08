# Methodology `P1` — Audit the Finances of India's Police Departments

## Objective
Audit **100 SHA-256-pinned police budget checks** across **26 unique official Union, State, and UT budget PDFs** covering **43 force/jurisdiction scopes** (17 State police forces and Puducherry, 5 Union Territory forces funded via the Ministry of Home Affairs, Delhi Police, Jammu and Kashmir Police, and Central Armed Police Forces / central agencies including CRPF, BSF, CISF, ITBP, SSB, Assam Rifles, NSG, SPG, IB, Central Police Organisations, and Union police infrastructure/modernisation/training heads), alongside **13 planned tasks** (11 States whose official budget portals are not yet machine-readable, Maharashtra's State-wide capital outlay on police under Major Head 4055, and treasury-level figures for Bengaluru City Police).

## Deterministic Engine (`P1`)
- **Implementation:** `crates/aiwatchdogs-engines/src/police.rs` (ruleset `P1-2026.12-v4`)
- **Statutory Anchors:** Constitution Articles 202–203 (Annual Financial Statement and Demands for Grants); General Financial Rules (GFR) 2017 Rule 62; List of Major and Minor Heads — Major Head **2055 (Police)** and **4055 (Capital Outlay on Police)**.
- **Input Pinning:** Every task pins an exact official budget PDF (`payload.retrieval_url` and `payload.expected_sha256`), while optional prior-edition BE-of-actual-year reference PDFs are pinned per line under `payload.context.budget_lines[*].references.be_of_actual_year.{source_url,sha256}` (`3` unique prior-edition PDFs, all indexed alongside the `23` primary PDFs in `documents.csv`), failing closed with `ConnectorError::DigestMismatch` on any byte drift.
- **Line & Column Verification:** `payload.context.budget_lines` specifies the exact PDF page, printed head pattern, column value positions (verified against visual page layout using `pdftotext -layout` with pure-Rust `lopdf` fallback), unit (`crore`, `lakh`, or `thousand`), and fiscal year.
- **Deterministic Comparisons:**
  1. Revised Estimate (RE) vs. Budget Estimate (BE) of the same year (`>= 10%` divergence).
  2. Next-year BE vs. current RE (`>= 15%` divergence).
  3. BE vs. previous-year Actuals (`>= 15%` divergence).
  4. Actuals vs. BE of the accounts year (`>= 10%` divergence, where cited from the prior edition).
  5. Exact RE == BE carry-forward check (reported separately at low severity).
- **Outcomes & Safeguards:** Divergences at or above threshold emit neutral leads citing the exact PDF page and printed line; figures within bounds record `cleared`; unreadable or missing lines record `unevaluable` (never guessed). Every lead passes BNS Section 356 neutrality (`lint_neutrality`) and DPDP Act 2023 PII scrubbing (`scrub_pii`) and lists concrete lawful benign explanations (pay revisions, dearness allowance, mid-year post sanctions, capital re-phasing, supplementary grants, and vacant-post savings).

## Files
- `../police-finances.json`: `100` active `P1` tasks + `13` planned tasks.
- `documents.csv`: all `26` unique SHA-256-pinned official budget PDFs (served at `/api/missions/police-finances/documents.csv`).
- `coverage.json`: structured task, document, jurisdiction, and fiscal-year counts (served at `/api/missions/police-finances/coverage.json`).
