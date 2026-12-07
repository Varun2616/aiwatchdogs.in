# Methodology `P7` (Round 3): Only One Bid, Round 3: the full state e-procurement registers

## Simple Hook
> **Which public purchases keep going to the same firm? Round 3 reads the full state tender registers.**

## What this project is
P7 (`only-one-bid`) and Round 2 (`only-one-bid-round-2`) read the CivicDataLab IDS-DRR mirrors of four
state GePNIC portals, but only the files P7 pinned (for Odisha, the flood-tender subset). The same
repositories, at the **same commits P7 already pins**, also hold the full award-of-contract (AOC)
registers. This project pins four of them and runs the **unchanged P7 engine** on 6,337
tenders that neither P7 nor Round 2 examined. These registers use the same GePNIC AOC CSV schema as
P7's AOC shards, so each task reuses P7's `gepnic_aoc_csv` context for its state (`field_map`,
`status_equals: "Accepted-AOC"`). Only `retrieval_url` and `expected_sha256` change.

| Shard | Portal | Size | SHA-256 | Tasks |
|---|---|---:|---|---:|
| `p7c-odisha-aoc-all` | tendersodisha.gov.in (AOC) | 48.7 MB | `c201b888d9082173…` | 3668 |
| `p7c-up-aoc-all` | etender.up.nic.in (AOC) | 22.5 MB | `e6c5d9995426c3fb…` | 1522 |
| `p7c-assam-aoc-all` | assamtenders.gov.in (AOC) | 18.7 MB | `4360d05d87ee6feb…` | 465 |
| `p7c-hp-aoc-all` | hptenders.gov.in (AOC) | 20.1 MB | `87c431843a522711…` | 682 |

All four are well under the loader's 100 MiB download cap, and each is served from an immutable commit URL.

## Cohorts (6,337 tasks, FY2017-18 to FY2026-27)
- **Combined (`bo`)**: 1,837 tasks. A process-gap or single-award signal coincides with a repeat
  winner at the same authority.
- **Repeat winner (`rw`)**: 4,500 tasks. The same normalised winner holds at least 3
  awards at one authority, through an elevated share, a persistent run of at least 5 wins, or a streak
  of at least 3.
- **No single-bidder cohort and no embedded controls.** GePNIC `No of Bids Received` counts envelopes,
  not bidders, so P7 disables `bid_count` on AOC shards. Without bid counts the engine cannot certify a
  tender as competitive: it returns `unevaluable`, never `cleared_competitive`. Clears and
  non-reproductions found by agents are reported with equal standing.

| State | Tasks | `bo` | `rw` |
|---|---:|---:|---:|
| Odisha | 3,668 | 1,097 | 2,571 |
| Uttar Pradesh | 1,522 | 373 | 1,149 |
| Himachal Pradesh | 682 | 150 | 532 |
| Assam | 465 | 217 | 248 |

The tasks cover 111 procuring authorities and 1,947 distinct normalised winners.

| Top authorities | Tasks |
|---|---:|
| Municipal Bodies, Odisha | 1,281 |
| CE RW I, Odisha | 679 |
| Orissa Lift Irrigation Corporation, Odisha | 638 |
| Director Cum Chief Engineer RED, Uttar Pradesh | 494 |
| PWD, Himachal Pradesh | 375 |
| U P Irrigation Department (Civil), Uttar Pradesh | 311 |
| U.P. State Construction and Infrastructure Development Corporation Ltd., Uttar Pradesh | 267 |
| Public Works Roads Department, Assam | 211 |
| EIC-CIVIL, Odisha | 184 |
| Rural Water Supply and Sanitation, Odisha | 160 |

## How the tasks were chosen
1. **Candidates.** Every primary record in the four registers whose winner has at least 3
   `Accepted-AOC` rows in the same file. Below that, only the repeat-winner check could fire and it
   cannot reach its threshold.
2. **Engine screen.** The real P7 engine (`registry::run_engine("P7", …)`, the code agents run) ran on
   each candidate, and only flagged records were kept.
3. **Filters.**
   - FY2016-17 onwards.
   - Each tender ID is used once across all files, and never if P7 or Round 2 already uses it (much of
     the Assam and HP registers overlaps the files those projects read).
   - Labels that resemble the hub's personal-data patterns are skipped.
   - At most 12 tasks per (authority, winner) pair, taken round-robin across the four files.
4. **Re-verification.** Every task in this manifest was re-run through P7 with its exact payload
   context, as a worker runs it. 6,337 tasks were checked and 6,337 produced a
   lead; 0 were dropped.

## Safeguards (inherited from P7, unchanged)
- **Award rows.** Only `Status == "Accepted-AOC"` rows count as awards. Bid counts are disabled on AOC
  shards (cover-count separation).
- **Exposure.** `monetary_exposure_inr` is the target tender's own value. Cohort totals are kept
  separately in `anomaly_metrics`.
- **Framing.** Wording stays neutral and non-accusatory (BNS s.356). Benign explanations are required,
  such as thin regional markets, genuine L1 repeats, and emergency or retendered work. PII is scrubbed
  under the DPDP Act 2023.
- **What a flag means.** A flag is a market-structure signal, not evidence of wrongdoing.

## Anchor task
`p7-rw-2017-20001`: PWD, Himachal Pradesh · FY2017-18 · AMP on Balhseena road (2017_PWD_16853_1)

## Files
- `../only-one-bid-round-3.json`: the manifest.
- `coverage.json`: counts by cohort, state, year and authority.
- `documents.csv`: the four pinned registers, with `tasks_assigned`.
