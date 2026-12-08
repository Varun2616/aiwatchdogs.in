# Methodology `P9` — Auditing Government Exams

## Simple Hook
> **Did India's government exams happen on time and flawlessly — or get delayed, postponed, rescheduled, or cancelled after students sat them?**

## Objective
Audit **885 SHA-256-pinned Indian government examination conduct records** across the **past 3 years (`2023-11-28` to `2026-11-28`, exam years 2023–2026)** spanning the **Union Government** (`344` tasks) and **all 36 States & Union Territories** (`493` State + `48` UT tasks across all 28 States and 8 UTs), covering **601 unique examinations**, **134 conducting authorities**, and **852 unique live-verified byte-stable official documents**. Every task verifies an official scheduled examination notice against its subsequent conduct or disruption record — failing closed as `unevaluable` whenever downloaded bytes fail SHA-256 verification or lack required verbatim word-boundary documentary tokens.

## Flagship Anchor Case (Task #1: `p9-union-ugc-net-june-2024-0001`)
- **Examination:** UGC-NET (University Grants Commission National Eligibility Test) — June 2024 Cycle (OMR Pen & Paper -> Cancelled & Re-conducted in CBT)
- **Jurisdiction & Authority:** Union of India · National Testing Agency (NTA)
- **Original Schedule (`2024-06-18`):** NTA conducted UGC-NET June 2024 in OMR pen-and-paper mode across 1,205 centres in 317 cities on 18 June 2024 for 11,21,225 registered (9,08,580 appeared) candidates.
- **Documented Outcome (`2024-08-21`):** Following post-conduct cancellation of the 18 June 2024 offline exam, NTA notified fresh Computer-Based Test (CBT) dates between 21 August 2024 and 04 September 2024.
- **Classification:** `cancelled_after_conduct` (`students_took_exam_before_cancellation=true`)
- **Primary Record:** https://nta.ac.in/Download/Notice/Notice_20240618221029.pdf
- **Secondary Record:** https://nta.ac.in/Download/Notice/Notice_20240628232223.pdf

## 3-Year Audit Scorecard (`885` Exams · Nov 2023 – Nov 2026 · All 28 States + 8 UTs + Union)
- **Did Not Happen Flawlessly:** `623` (`70.4%`)
- **Happened Flawlessly (Cleared Benchmark):** `262` (`29.6%`)
- **Cohort-Deduplicated Documented Affected Candidates:** `24,00,597` (`2,400,597`) — deduplicated by `cohort_dedup_key` (fallback `exam_slug:exam_year`) taking `max(affected_candidates_count)` per exam cohort so overlapping notices for the same cycle (UGC-NET June 2024, SSC SI DP/CAPF 2024, SSC CGLE 2025 Tier-I) are never double-counted, and leaving unstated district counts (e.g., Uttar Dinajpur on `p9-state-west-bengal-neet-ug-wb-uttar-dinajpur-0267`, where LS USQ 2666 prints only West Bengal's statewide `1,16,104` total) as `null`. Across `by_disruption_type`, each multi-disruption cohort is attributed once to its highest-severity disruption category (`cancelled_after_conduct > cancelled_before_conduct > postponed > rescheduled > delayed > partial_reexam_or_glitch`, attributing `ugc-net:2024-june`'s deduplicated `1,121,225` cohort to `cancelled_after_conduct`) so category candidate totals sum strictly to `2,400,597` (`1,318,601` + `29,000` + `972,937` + `80,059`).
- **Disruption Breakdown:**
  - `cancelled_after_conduct` (Took Exam, Then Cancelled): `10`
  - `postponed`: `32`
  - `rescheduled`: `85`
  - `delayed`: `399`
  - `cancelled_before_conduct`: `36`
  - `partial_reexam_or_glitch` (Technical Glitch / Partial Re-Exam): `61`
  - `flawless_conduct` (Conducted Flawlessly — Cleared): `262`
- **Jurisdiction Tier Split:** Union of India: `344` · States (28/28): `493` · Union Territories (8/8): `48`
- **Year-over-Year Coverage (2023–2026):**
  - `2023`: `23` audited (`14` not flawless · `9` flawless · `0` took exam then cancelled)
  - `2024`: `350` audited (`250` not flawless · `100` flawless · `1` took exam then cancelled)
  - `2025`: `291` audited (`208` not flawless · `83` flawless · `5` took exam then cancelled)
  - `2026`: `221` audited (`151` not flawless · `70` flawless · `4` took exam then cancelled)
- **Deterministic Dry-Run (`as_of_date=2026-11-28`):** `623` leads · `262` cleared · `0` unevaluable (across all `885` tasks)
- **Verified Byte-Stable Source Domains (852 unique pinned URLs across 28 official domains):**
  - `ssc.gov.in`: `210` unique SHA-256-pinned documents
  - `nta.ac.in`: `121` unique SHA-256-pinned documents
  - `sansad.in`: `77` unique SHA-256-pinned documents
  - `hpsc.gov.in`: `70` unique SHA-256-pinned documents
  - `www.tnpsc.gov.in`: `64` unique SHA-256-pinned documents
  - `hssc.gov.in`: `46` unique SHA-256-pinned documents
  - `nssb.nagaland.gov.in`: `34` unique SHA-256-pinned documents
  - `www.ibps.in`: `32` unique SHA-256-pinned documents
  - `apssb.nic.in`: `27` unique SHA-256-pinned documents
  - `gpsc.goa.gov.in`: `22` unique SHA-256-pinned documents
  - `gpsc.gujarat.gov.in`: `19` unique SHA-256-pinned documents
  - `mpsc.mizoram.gov.in`: `15` unique SHA-256-pinned documents
  - `rpsc.rajasthan.gov.in`: `15` unique SHA-256-pinned documents
  - `www.upsc.gov.in`: `15` unique SHA-256-pinned documents
  - `apsc.nic.in`: `13` unique SHA-256-pinned documents
  - `appsc.gov.in`: `12` unique SHA-256-pinned documents
  - `ugcnet.nta.ac.in`: `11` unique SHA-256-pinned documents
  - `cdnbbsr.s3waas.gov.in`: `9` unique SHA-256-pinned documents
  - `www.cbse.gov.in`: `8` unique SHA-256-pinned documents
  - `bceceboard.bihar.gov.in`: `7` unique SHA-256-pinned documents
  - `websitenew.tgpsc.gov.in`: `6` unique SHA-256-pinned documents
  - `dsssb.delhi.gov.in`: `4` unique SHA-256-pinned documents
  - `spsc.sikkim.gov.in`: `4` unique SHA-256-pinned documents
  - `mppsc.mp.gov.in`: `3` unique SHA-256-pinned documents
  - `www.keralapsc.gov.in`: `3` unique SHA-256-pinned documents
  - `+3 additional official State/UT/Union domains`: `5` unique SHA-256-pinned documents

## Deterministic Rules (`P9`)
1. **Took Exam, Then Cancelled (`P9-CANCELLED-AFTER-CONDUCT`):** Candidates sat/attempted the scheduled examination and the authority subsequently cancelled it (`students_took_exam_before_cancellation=true`).
2. **Postponed (`P9-POSTPONED`):** Scheduled examination was deferred/postponed prior to conduct.
3. **Rescheduled (`P9-RESCHEDULED`):** Scheduled examination date, shift, or centre was revised via official notice.
4. **Delayed (`P9-DELAYED`):** Examination conduct, notification, or statutory cycle was materially delayed beyond announced schedule.
5. **Cancelled Before Conduct (`P9-CANCELLED-BEFORE-CONDUCT`):** Notified examination or recruitment test was cancelled/withdrawn before candidates sat.
6. **Technical Glitch / Partial Re-Exam (`P9-PARTIAL-REEXAM-OR-GLITCH`):** Technical/CBT fault, time-loss grace-mark anomaly, or centre/subject-level disruption requiring partial re-examination.
7. **Conducted Flawlessly (`Cleared`):** Audited and confirmed conducted as scheduled without documented disruption (`262` tasks), published with equal journalistic standing.

## Legal, Privacy & Verification Safeguards
- **Fail-Closed Verification:** Every primary and secondary URL is double-fetch byte-stability verified over HTTPS and SHA-256 pinned (`ConnectorError::DigestMismatch` on any byte change). `P9` confirms `>= 40` chars of machine-readable extracted text and 100% verbatim word-boundary token presence in the verified document bytes before emitting any lead or cleared verdict.
- **No Fabricated Candidate Counts or Delay Durations:** `affected_candidates_count` is populated exclusively when explicitly stated for the task's scope in the cited official document (with overlapping multi-notice cohorts deduplicated by `cohort_dedup_key`, taking `max(affected_candidates_count)` per cohort); unstated counts and unmeasured/preponed `delay_days` on disrupted exams are preserved as `null` rather than coerced to `0`, and pre-schedule/preponed notice publication dates are explicitly annotated in `notice_date`.
- **BNS Sec 356 Neutrality & DPDP Act 2023:** Zero forbidden accusatory terms and zero personal PII across `projects/auditing-government-exams.json`, `coverage.json`, `documents.csv`, and `METHODOLOGY.md`. Every lead emits mandatory lawful benign explanations (preventive integrity safeguards under the Public Examinations (Prevention of Unfair Means) Act 2024, election Model Code of Conduct, severe weather/disaster advisories, CBT vendor faults, and judicial orders).
