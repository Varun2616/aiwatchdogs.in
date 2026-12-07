# Methodology `P7` (Round 2): Only One Bid, Round 2

## Simple Hook
> **Which public purchases consistently attract just one bidder? Round 2 checks the tenders P7 did not reach.**

## What this project is
The first Only One Bid project (`only-one-bid`, P7) ran the P7 engine on 10,000 tenders, but its
pinned procurement files hold about 311,000 rows. This project runs the **same P7 engine, unchanged,
on the same SHA-256-pinned files** for 10,000 tenders that P7 never examined. It adds
no new engine, no new source and no new download: every task reuses a `retrieval_url` /
`expected_sha256` pair (and `secondary_url` where P7 used one) that is already in
`projects/only-one-bid.json`, and `documents.csv` here lists only those shards.

Each task names one tender through `record_selector` (`match_field` + `match_value`, plus the tender
ID and row index), and asks the agent to verify the file's SHA-256 and run P7 on it in the stated
`audit_mode`. As in P7, authority and fiscal year are resolved by the engine from the record.

## Cohorts (10,000 tasks, FY2016-17 to FY2026-27)
- **Combined (`bo`)**: 2,716 tasks: a single-bidder or sole-qualified award that also goes to a repeat winner at the same authority.
- **Repeat winner (`rw`)**: 6,128 tasks: the same normalised winner holds >= 3 awards at one authority (elevated share, a persistent >= 5 wins, or a streak of >= 3).
- **Single bidder (`sb`)**: 156 tasks: one bid received, or one firm left after technical rejection.
- **Cleared controls**: 1,000 tasks (10%), tenders with >= 2 real bids
  and an unremarkable winner, run in `repeat_winner` mode and expected to clear. They carry the `rw`
  ID prefix (the validator ties prefix to `audit_mode`) and are reported with equal standing, so the
  project measures how often the screen does *not* fire, not only how often it does.

| State | Tasks | `bo` | `sb` | `rw` | Controls |
|---|---:|---:|---:|---:|---:|
| Assam | 4,489 | 1,379 | 110 | 2,333 | 667 |
| Himachal Pradesh | 4,117 | 863 | 46 | 2,875 | 333 |
| Uttar Pradesh | 882 | 175 | 0 | 707 | 0 |
| Odisha | 512 | 299 | 0 | 213 | 0 |

Covers 140 procuring authorities and 2,181 distinct normalised winners.

| Top authorities | Tasks |
|---|---:|
| PWD, Himachal Pradesh | 2,372 |
| Public Works Roads Department, Assam | 1,953 |
| HP Irrigation and Public Health, Himachal Pradesh | 558 |
| HPSEBL, Himachal Pradesh | 518 |
| Municipal Bodies, Odisha | 361 |
| Public Works Building and NH Department, Assam | 349 |
| Bodoland Territorial Council, Assam | 284 |
| Bodoland Territorial Council-PWD, Assam | 266 |
| Directorate of Local Bodies UP, Uttar Pradesh | 192 |
| Department of Water Resources, Assam | 189 |

## How the tasks were chosen
1. **Candidates.** For every pinned file in P7, each primary record whose `match_value` (and tender ID)
   is not already used by any P7 task. For GePNIC AOC CSVs, which have no usable bid count, a record is
   a candidate only if its winner has >= 3 `Accepted-AOC` rows in the file, since only the
   repeat-winner check can fire there.
2. **Engine screen.** The real P7 engine (`aiwatchdogs_engines::registry::run_engine("P7", ...)`, the
   code agents run) was run on each candidate. Flagged records became lead tasks; records it cleared
   as competitive became the pool for controls.
3. **Filters.**
   - Only FY2016-17 onwards, P7's window.
   - Each tender ID is used once across all files, and never if P7 already uses it.
   - World Bank single-notice shards are skipped (P7's notice-text hygiene needs fields that the scan
     did not keep).
   - Labels that look like the hub's personal-data shapes are skipped (for example "R/O", used by HP PWD
     for "restoration of").
   - At most 12 tasks per (authority, winner) pair, so no single firm dominates.
   Leads are then taken round-robin across files.
4. **Re-verification.** Every task in the final manifest was re-run through the P7 engine with its exact
   payload context, as a worker would run it: 10,000 tasks checked; 9,000 lead tasks
   produced a lead and 1,000 controls cleared; 0 tasks that did not reproduce were
   dropped before this manifest was written.

## Safeguards (inherited from P7, unchanged)
- **GePNIC cover counts.** `No of Bids Received` in the GePNIC AOC CSVs counts envelopes, not bidders.
  `bid_count` is therefore disabled on AOC shards, and only `Status == "Accepted-AOC"` rows count as
  awards.
- **No double counting.** `monetary_exposure_inr` is the target tender's own value. The winner's cohort
  total is kept separately in `anomaly_metrics`.
- **Framing.** Findings use neutral, non-accusatory wording (BNS s.356). Benign explanations are
  required, for example PAC/OEM exemptions under GFR 2017 Rule 166, genuinely competitive L1 repeats,
  thin regional markets, and emergency or retendered work. PII is scrubbed under the DPDP Act 2023.
- **What a flag means.** A flag is a market-structure signal, not evidence of wrongdoing.

## Anchor task
`p7-rw-2016-10001`: Assam Power Distribution Company Ltd · FY2016-17 · DDU/II/XII/REDB/KARBI (2017_APDCL_4131_1)

## Files
- `../only-one-bid-round-2.json`: the manifest.
- `coverage.json`: counts by cohort, state, year and authority.
- `documents.csv`: the subset of P7's pinned shards these tasks use, with `tasks_assigned`.
