# Historical UB1 and P1 re-audit · 2 December 2026

**32 published UB1 findings across 30 tasks need financial or status corrections.** Fourteen retain a lead with revised figures, two fall below the reporting threshold, and sixteen become unevaluable. One previously unreported UB1 line now qualifies. All 271 published P1 findings reproduce their figures and printed citations. The two P1 tasks with missing publications are documented below. [Financial changes by finding ID](financial_changes.csv) · [Task rerun queue](tasks.csv)

Piyush confirmed gross spending and independently replayed FY2022–23 Demand 62 before merge. PR #58 merged on December 1 at 07:27 UTC. The public catalogue retrieved December 2 at 01:45–01:46 IST still contained 8,042 verified UB1 and 271 verified P1 records, all v1, with zero recorded corrections. Issue #47 remained open. The public issue timeline, PR discussion and upstream branches showed no subsequent historical rerun manifest. This report records local replays. Production correction and peer verification are pending. [Maintainer request](https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/58#issuecomment-7276239820) · [Issue #47](https://github.com/aiwatchdogsindia/aiwatchdogs.in/issues/47) · [Merged methodology](https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/45343313f442fb11b36411dba82e4065e3c94aa4/projects/union-budget-unspent-funds/METHODOLOGY.md)

## Demand 62 · National Ganga Plan

Amounts are ₹ crore. Percentages below use the published title precision. Each source statement prints the relevant rows on PDF page 2.

| FY / published record | Historical task (add `prj-` for the hub ID) | BE | Published → gross actual | Published → corrected shortfall | Below BE |
| --- | --- | ---: | ---: | ---: | ---: |
| [2023–24 · fnd-98d6040d5493](https://aiwatchdogs.in/api/findings/fnd-98d6040d5493) | `ub-2023-24-d062-l19-01` | 4,000.00 | 1,922.32 → 2,396.10 | 2,077.68 → **1,603.90** | 51.9% → **40.1%** |
| [2022–23 · fnd-0b4e68950b25](https://aiwatchdogs.in/api/findings/fnd-0b4e68950b25) | `ub-2022-23-d062-l20-01` | 2,800.00 | 2,047.98 → 2,183.68 | 752.02 → **616.32** | 26.9% → **22.0%** |
| [2024–25 · fnd-eeb343d3b288](https://aiwatchdogs.in/api/findings/fnd-eeb343d3b288) | `ub-2024-25-d062-l20-01` | 3,345.70 | 2,595.11 → 2,595.11 | 750.59 → **750.59** | 22.4% → **22.4%** |

For FY2023–24, v2 excludes actuals row 20.05 (Recoveries, −473.78). For FY2022–23 it excludes actuals row 19.05 (−135.70). For FY2024–25, estimates line 20.03 **Non EAP Component** pairs with actuals line 21.03 **Programme Component**. Each prints the common-year BE of 2,900.00. The number of estimates rows included falls from three to two. The crosswalk records 44 such one-to-one common-BE pairs across 36 tasks, including the page, URL and SHA-256 for each side. [2023–24 statement](https://www.indiabudget.gov.in/budget2023-24/doc/eb/sbe62.pdf#page=2) · [2024–25 statement](https://www.indiabudget.gov.in/budget2024-25/doc/eb/sbe62.pdf#page=2) · [2025–26 statement](https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe62.pdf#page=2) · [2026–27 statement](https://www.indiabudget.gov.in/doc/eb/sbe62.pdf#page=2) · [Rename crosswalk](renames.jsonl)

The other three Demand 62 candidates concern the National River Conservation Plan – Other Basins. FY2022–23 line 38.01 changes from 442.64 to 448.95 actual against BE 250.68. FY2023–24 line 34.01 changes from 346.15 to 411.57 against BE 300.00. FY2024–25 line 35.01 retains 589.19 against BE 592.11 (0.49% below). None yields a published shortfall to correct. [Old and new line readings](readings.jsonl)

## Other decisions from issue #47

- **Missing components.** National Coastal Mission `fnd-4fbb08a60f3d` previously showed 91.6% below BE. Estimates line 8.02 has no actuals counterpart. V2 leaves the comparison unevaluable and removes ₹195 crore from the task’s audited amount. SBM-Rural `fnd-e858388aa005` and all three published findings on `prj-ub-2017-18-d099-s01` reproduce. [Financial changes](financial_changes.csv) · [Task totals](tasks.csv)
- **Interest and coverage.** PMAY-Rural `fnd-fda1d2994d87` retains BE 50,487, actual 23,049.60 and a 54.3% shortfall. The comparison covers estimates lines 17.02 and 17.04. The printed ₹4,000 crore NABARD interest row sits outside the gross comparison. For MGNREGA, the builder now recognizes Demand 87 line 12 with FY2023–24 BE 60,000. That is new task coverage. Crosswalk it during the rebuild below. [PMAY public record](https://aiwatchdogs.in/api/findings/fnd-fda1d2994d87) · [Demand 87, pp. 2–3](https://www.indiabudget.gov.in/budget2024-25/doc/eb/sbe87.pdf#page=2)
- **A new lead within an existing task.** On `prj-ub-2023-24-d026-s03`, IIM support line 46.01 now shows BE 15.17, actual 12.18 and a 2.99 shortfall (19.71%). The same task loses an older lead on line 47.02. Compare individual line keys even when the task’s signal count stays constant. [Finding-level manifest](manifest.jsonl)

## Police finances

All 100 P1 tasks had no explicit lead limit. V1 and v2 each produced 277 signals and zero unevaluable comparisons. All 271 published task/line/rule/year matches reproduce their metrics, exposure and citation tuples (source SHA-256, page and printed text). All 271 public dossiers were checked for redaction markers. Four tasks reached exactly eight signals under each revision: Union CAPF Modernisation and Union Police Infrastructure, each in 2025–26 and 2026–27. Their 32 finding IDs appear as controls. **No published P1 record needs a cap or redaction correction in this snapshot.** The four-cell `Total 2055` example and the ten-signal example remain regression fixtures in the native Rust engine test suites. [Published comparison inputs](published.jsonl) · [UB1 Rust engine tests](../../crates/aiwatchdogs-engines/src/union_budget.rs) · [P1 Rust engine tests](../../crates/aiwatchdogs-engines/src/police.rs)

| P1 task | Published finding ID | Published / v1 / v2 count | Maintainer action |
| --- | --- | ---: | --- |
| `prj-metro-police-delhi-notes-2025-26` | `fnd-9f4b0590603b` | 1 / 2 / 2 | Check the original submission for Delhi Police capital, next BE 616.03 versus RE 447.37 crore (+37.70%). |
| `prj-metro-police-hyderabad-2026-27` | `fnd-5776cb8df3e7` | 1 / 6 / 6 | Check the five missing line/rule combinations. Two are equality signals. Three compare distinct amounts. |

Both gaps predate v2. The six missing signals have null finding IDs and their own comparison years, figures, units and pages. The public API cannot establish why they were absent. [Missing signals and evidence](manifest.jsonl)

## How the comparison was made

The public inventory covers both methodologies across all statuses returned by the public list endpoint. Pagination checked totals and unique IDs. Every published record mapped to a project task with matching primary and secondary pins. The frozen subset contains the 399 UB1 findings attached to selected tasks and all 271 P1 findings. The old side of a finding comparison comes from the public record. Replaying the PR’s first parent independently reproduced those 670 published financial results. [Inventory and ID-set checksums](inventory.json) · [Frozen public records](published.jsonl)

The screen covered all 10,000 UB1 task definitions. It selected the 84 tasks naming an excluded book entry, all multi-row cross-year comparisons that could exercise the new counterpart check, and the named issue controls. This yielded 453 distinct UB1 tasks. A single-row, non-book-entry counterpart bypasses the new matching test. A revised-estimate-only comparison can change its figures when its own listed rows include an exclusion. The screen targets published financial changes. Title-only changes and task-wide audited-total changes outside this selection require replaying the remaining historical UB1 tasks, while newly covered or regrouped lines (such as MGNREGA) require the full builder pass. Eleven R1 tasks in the same project use a different methodology.

The replay used the original historical tasks, 225 distinct SHA-256-verified PDF inputs, the pinned PDF reader, both revisions’ page scrubbers and their registered engines. P1 reads only its addressed pages and uses its configured static references. The fiscal year in the finding is part of the join key. The original task retains its wider fiscal year. This comparison reproduces the financial results and public citations and makes no peer votes.

| File | How to use it |
| --- | --- |
| [financial_changes.csv](financial_changes.csv) | All 32 published financial/status changes, with IDs, old and new BE/RE/actuals, shortfall and percentage. Empty cells indicate unavailable or inapplicable values. |
| [manifest.jsonl](manifest.jsonl) | One record per affected signal or named control. Includes public ID, task, fiscal year, rule, old/new metrics, exposure in rupees, reason, excluded rows and PDF page/pin/URL. `v2: null` means no reportable lead. `v2_reading` distinguishes a measured below-threshold result from an unevaluable one. |
| [tasks.csv](tasks.csv) | All 553 replays. Filter nonempty `follow_up` for 87 UB1 tasks and two P1 publication investigations. Seventy replayed UB1 tasks change their audited amount. The seven row-count changes and two title-only changes in the manifest retain their financial figures. |
| [readings.jsonl](readings.jsonl) | Changed UB1 line readings, including those without a published finding. Amounts are crore. A negative shortfall means actuals exceeded BE. |
| [renames.jsonl](renames.jsonl) | Each estimates/actuals locator contains row number, printed name, PDF page, SHA-256 and URL, in that order. An empty finding-ID list denotes a line without a public finding. |

## Reproduce the manifest & apply live corrections

> **Historical note:** The `v1` (`7599589db`) vs `v2` (`45343313f`) comparison below was captured against the pre-Rust Python revisions before the native Rust rewrite. Current UB1/P1 engine verification runs natively via `cargo test --release -p aiwatchdogs-engines` and `aiwatchdogs reproduce --project union-budget-unspent-funds`. To apply the 32 audited corrections in `financial_changes.csv` to a live native Rust Hub, run `python3 audits/2026-12-02-ub1-p1/apply_corrections.py` (dry-run by default; for live mutation, pass `--apply --i-understand` with `AIWATCHDOGS_ALLOW_DESTRUCTIVE=1` and `AIWATCHDOGS_ADMIN_SECRET` (>= 16 chars) set in the environment — supports `--delay-seconds` pacing and bounded HTTP 429 `Retry-After` retries across the Hub's 20 req / 600s `admin_auth` limit).

To replay the historical pre-Rust baseline from git history, check out those two historical commits in detached worktrees where `scripts/historical_reaudit.py` lived:

```sh
set -eu
cache="$PWD/data/reproduce-47"
report="audits/2026-12-02-ub1-p1"
mkdir -p "$cache"
git worktree add --detach "$cache/v1" 7599589db746e85a93ecd7ffd090bf9fc5960cd8
git worktree add --detach "$cache/v2" 45343313f442fb11b36411dba82e4065e3c94aa4
# Run scripts/historical_reaudit.py inside the historical v2 worktree, then diff against $report/*.
```

To check for completed reruns on a later date, use a **new cache**, run `--prepare`, then `--snapshot --output "$cache/live"`. Compare that inventory, its rulesets, corrections and task-level signal identities with the frozen baseline before queuing work. Reusing a cache intentionally reuses the saved public API pages. Note that the default `/api/findings` endpoint omits `quarantined` records (query `?status=quarantined` separately if quarantining during remediation), and `--snapshot` records any live findings whose task IDs are absent from the checked-in project files under `unmatched_task_findings`.

## Maintainer rerun plan

1. **Start with the two changed Ganga findings and the FY2024–25 rename control.** Save the public dossier, original payload, ruleset, citations and peer history for each. Compare both digests and the page-2 rows. A change of URL requires the original pinned bytes. Confirm v2 on the actual runner before releasing the next batch.
2. **Stage the 30 tasks in the financial changes CSV.** Deduplicate on hub task ID, retain every line in each payload, and reconcile by task + line + rule + comparison year. Link verified v2 replacements to the 14 old leads. Record the two measured sub-threshold outcomes and the sixteen specific unevaluable reasons against the historical records. Include the new line 46.01 in its parent task’s review. Use `apply_corrections.py` against `POST /api/admin/findings/{finding_id}/correction`, which records permanent correction history **and** updates `title`, `summary`, `anomaly_metrics`, `monetary_exposure_inr`, and RTI draft hold/regeneration in place when the `updated_*` fields are supplied (a bare correction notice without `updated_*` fields does not mutate financial figures).
3. **Reconcile the remainder of the task queue.** Filter nonempty `follow_up` in the task CSV and skip task IDs already completed above. Reconcile changes to scope, individual readings and audited totals. For the two P1 gaps, compare the original submission and editorial history, then recover any eligible missing signals. Retain existing IDs for matching signals. Keep the original audit fiscal-year input on multi-year P1 tasks. Check the two synthetic regressions and the four eight-signal controls when validating a runner upgrade.
4. **Validate UB1 coverage in staging.** Re-validate the checked-in manifest and deterministic outputs with `aiwatchdogs project validate projects/union-budget-unspent-funds.json` and `aiwatchdogs reproduce --project union-budget-unspent-funds`. Diff task sets by fiscal year, document pins and row locators, include MGNREGA (`ub-2024-25-d087-l8`, `ub-2025-26-d087-l8`), and reconcile the eleven R1 tasks separately. [Apply corrections script](apply_corrections.py) · [UB1 manifest](../../projects/union-budget-unspent-funds.json)
5. **Close the loop on #47.** Record the old finding ID, replacement or correction ID, old/new rulesets, pins, decision and peer status for each actionable row. Re-query public dossiers and mission totals after publication. Keep an unevaluable comparison out of both unspent and audited totals. Use this ledger on retries to avoid duplicate findings, exposure and peer work.
