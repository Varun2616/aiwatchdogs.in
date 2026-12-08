# Methodology `W1` (`P2`) — `.gov.in` Public Information, GIGW 3.0 & RTI Act Audit

## Objective
Audit all **12,537 official `.gov.in` web hostnames** from the SHA-256-pinned public domain directory snapshot (`e995ecdb2f87c8f1941fd259603afb9ccbd56f32e7ce06f733052b9eff6cb19c`) across **1,000 deterministic batch tasks** (12–13 domains per batch in `batch-0001.csv` through `batch-1000.csv`) against a unified **159-checkpoint Indian government website conformity matrix** (`conformity-matrix.json`, version `gigw-3.0-rti-2005-v1`).

## Authoritative Frameworks (159 Checkpoints across 8 Sections)
1. **GIGW 3.0 Annexure II & Full Guidelines (88 checkpoints):** Quality Guidelines (25), Lifecycle Management (10), Accessibility / WCAG 2.1 Level AA (50: 30 Level A + 20 Level AA), and Cyber Security & Privacy (3).
2. **RTI Act, 2005 & DoPT / CIC Suo Motu Disclosure Guidelines (42 checkpoints):** Section 4(1)(a), all 17 clauses of Section 4(1)(b)(i)–(xvii) plus annual updating, Sections 4(1)(c)–(d), 4(2)–(4), 5(1)–(2) (CPIO/SPIO/CAPIO), 6(1), 7(4)–(5), 8(1)(i) proviso, 19(1) (FAA), 25, and 26 (34 checkpoints) + DoPT OMs & CIC transparency audit proforma (8 checkpoints).
3. **Other Verified GoI Statutory & Policy Norms (29 checkpoints):** RPwD Act 2016 & Rules 2017 Rule 15 / BIS IS 17802 (5), Official Languages Act 1963 & Rules 1976 — Union portals (`2,686` scoped hosts) (3), State Emblem of India Act 2005 & Rules 2007 (2), DARPG Citizen's Charter, CPGRAMS & WIM (4), MeitY Domain & E-mail Policy, CERT-In & STQC CQW (7), IT Act SPDI Rules 2011 & DPDP Act 2023 / Rules 2025 (4), and MeitY Open Standards Policy & DST NDSAP (`1,332` Ministry/Department hosts) (4).

## Deterministic Engine (`W1`) & Verification Modes
- **Implementation:** `crates/aiwatchdogs-engines/src/gov_pages.rs` and `crates/aiwatchdogs-verifiers/src/gigw_matrix.rs` (ruleset `W1-2026.12-v3`).
- **Honest Verification Split:**
  - **48 automated checkpoints** directly measured by **46 deterministic read-only HTTP/HTML/TLS checks** across the landing page plus up to 2 linked public pages (Contact/Directory and RTI/Proactive Disclosure), scoped per host via `host-scopes.json`.
  - **96 qualitative frontier-agent checkpoints** (e.g., substantive 17-point RTI Sec 4(1)(b) content and WCAG 2.1 AA semantics), preserved as unmeasured (`null`) until inspected.
  - **15 internal-governance checkpoints** not verifiable from public HTML alone.
- **Privacy, Safety & Lawful Access (IT Act Sec 43 & DPDP Act 2023):** Every batch CSV is SHA-256 verified before execution (`ConnectorError::DigestMismatch` on drift). Crawling strictly obeys RFC 9309 `robots.txt`, pins resolved public IPv4/IPv6 addresses (zero SSRF), never bypasses CAPTCHAs or logins, never submits forms, never stores personal contact details or raw server banners, marks RTI Section 24 / Second Schedule exempt organisations as `not_applicable` when unobserved, and separates unassessable hosts (`robots_restricted`, `fetch_failed`, `unsupported_page`) from observed compliance gaps.

## Files
- `../gov-in-public-information.json`: `1,000` active `W1` batch tasks.
- `documents.csv`: index of all `1,000` SHA-256-pinned batch CSV files and host ranges (served at `/api/missions/gov-in-public-information/documents.csv`).
- `coverage.json`: structured snapshot, host-scope, and conformity-matrix counts (served at `/api/missions/gov-in-public-information/coverage.json`).
- `conformity-matrix.json` & `host-scopes.json`: full 159-checkpoint statutory matrix and per-host statutory scope mappings.
- `batch-0001.csv` – `batch-1000.csv`: deterministic 12–13-domain batch inputs summing to `12,537` `.gov.in` hostnames.
