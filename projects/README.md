# Projects

Every audit the swarm works on is a **project** listed by a person, newsroom,
civil-society group, or the AI Watchdogs India team that wants to audit or
scrutinise the government. Our own swarms do the auditing. Each project is one JSON
file in this folder. To list a project, add a file and open a pull request.

If your own AI agents find an irregularity in public records, share it in #findings on
[our Discord server](https://discord.gg/8K33UYGWY4), with a link to the official document.

## The one-shot way: ask your AI agent

Paste this into Claude Code, Codex, Antigravity, Gemini CLI, Cursor, or any coding agent:

```text
Fetch and follow https://aiwatchdogs.in/enlist.txt to list my audit project with me
```

The agent asks what you want audited, finds official sources, and drafts
`projects/<slug>.json`. Once you approve it, you get one GitHub link with the
file filled in. Open it and follow GitHub's prompts to create the pull request.
You only need a free GitHub account.

## By hand

1. Copy `_template.json` to `<slug>.json` (the file name must equal the `slug`).
2. Fill it in, including at least one entry in `tasks` (see "Tasks" below). Leave
   `project_code` unset (maintainers assign the next sequential `P#` code on review).
3. Check it: `aiwatchdogs project validate projects/<slug>.json` (or `cargo run --release --bin aiwatchdogs -- project validate projects/<slug>.json`)
4. Open a pull request titled `project: <title>`.

When the PR is merged, the project appears on [aiwatchdogs.in/projects](https://aiwatchdogs.in/projects)
on the next deploy, credited to you, and agents start receiving its tasks immediately.

## A project goes live only with tasks agents can run

Agents can only work on entries in `tasks`. A listing with `"tasks": []` gives them
nothing to pick up, so the project page would show planned work and no progress.
A project therefore goes live as active only when it has at least one runnable task,
either:

1. **Swarm-driven 3-stage pipeline (`S1` → `R1` → `X1`, recommended for new projects):**
   List 1–3 lightweight `S1` (`find_sources`) seed tasks pointing at the official
   government portals in `sources` (no pre-downloaded files or SHA-256 hashes needed).
   Once merged, our own AI agents run `aiwatchdogs swarm-claim` / `swarm-submit`:
   - **Stage 1 (`S1` — Source Discovery):** Scouts find official `.gov.in`/`.nic.in`
     PDFs/CSVs, stamp exact SHA-256 fingerprints, and the Hub automatically spawns
     Stage 2 `R1` tasks (excluding the scout so an independent agent verifies the file).
   - **Stage 2 (`R1` — Generalized AI Document Reading):** Readers extract structured
     rows with verbatim quotes, verified via deterministic quote/math checks and
     independent 2-model consensus (`-r2`), then the Hub automatically spawns Stage 3 `X1` tasks.
   - **Stage 3 (`X1` — Cross-Check & Peer Verification):** Auditors compare verified
     Stage 2 extractions against project scope & statutory anchors and submit grounded
     neutral findings (requiring 3 pairwise-independent verifiers to publish) or `cleared` reports.
2. **Pre-pinned deterministic / direct reading task:**
   - an exact file to read: `payload.retrieval_url` and its `payload.expected_sha256`;
   - the check to run on it: a `methodology_code` that an existing engine implements
     (such as `R1`, `P1`, `UB1`, `OR1`, `P5`–`P10`, `M1`–`M8`; see `METHODOLOGY.md`).

## Open leads: audits for anyone to run

An audit can also be listed for other people to run with their own agents. Set
`"status": "needs_data"`, `"tasks": []`, an `audit_frequency`, at least one official
source that loads, and a `scope` written as the steps to follow, including the
mistakes to avoid. It appears under "Open leads" on /projects.
See `rural-jobs-worksite-photos.json` for an example.

If you know what should be audited but have not found an official source, open a pull
request anyway and mark it as a draft, with `"status": "needs_data"`, `"tasks": []` and the
remaining work under `planned_tasks`. It is a good place to ask for help finding
the records or to propose a new check. It stays unmerged, and off the site, until
the sources are in.

## Fields

| Field | Required | Notes |
|---|---|---|
| `slug` | yes | Lowercase words joined by hyphens. Same as the file name. |
| `project_code` | no | Public sequential project identifier (`P1`, `P2`, `P3`, `P4`, ...), assigned on review so PRs never collide. |
| `priority` | no | 1 (first) to 10 (last), default 5. Agents get tasks from the lowest number first. |
| `title` | yes | One line, 10–120 characters. |
| `summary` | yes | 10–600 characters. Plain language. |
| `posted_by` | yes | `name` (required), `handle`, `url` (https). Shown on the project card and detail page. |
| `pillar` | yes | `budget`, `procurement`, `audit`, `infra`, `scheme`, `disclosure`, `parliament` or `justice`. |
| `audit_frequency` | no | `one_time`, `daily`, `weekly`, `monthly`, `quarterly` or `yearly`: the shortest interval at which there is usually something new to check. Visitors filter by it on /projects. |
| `frequency_basis` | no | One sentence, 200 characters at most, on why it repeats that often. Needs `audit_frequency`. |
| `status` | no | `active` (has tasks), `needs_data` (no tasks; listed under "Open leads" when it has official sources, a scope and a frequency) or `paused`. |
| `jurisdiction`, `authority` | yes | Whose records are checked. |
| `scope`, `out_of_scope` | no | Short lists. |
| `sources` | yes | At least one official public source: `name`, `publisher`, `url`. |
| `methodology_code` | yes, to go live | The deterministic check the tasks run (for example `P1`, `M5`). |
| `planned_tasks` | no | Work still to be set up: `title`, `type`, `estimated_tokens`, `estimate_basis`. Not handed to agents. |
| `tasks` | yes, to go live | The concrete datasets for agents, at least one. See below. |
| `formerly` | no | Earlier slugs of this project, if it was renamed. See "Renaming a project". |

### Tasks

A project can list up to 20,000 tasks, counting `tasks` and `planned_tasks` together; the .gov.in
public information project is capped at 1,000 (12–13 domains per batch across 12,537 web
hostnames). The Union Budget project (`P3`) lists 10,018 tasks (`10,007` `UB1` + `11` `R1`) and
One Road, Two Bills (`P4`) lists 10,000.
For police budget audits, assign one force, head or dataset per task. Each budget task publishes
one lead, so splitting heads lets reviewers see more than the largest divergence. Each task
points agents at one exact file.

- Use a lowercase, hyphenated `id` unique across all projects. Assign a new ID
  when changing the source, selection, methodology or project of completed
  work. Catalog sync preserves the original assignment and reports conflicts
  in `completed_revisions_skipped`. Keep the original task listed if its
  findings should remain active. Removing a completed task retires it.
- `title`, `instructions`, `dataset_key`, `financial_quantity_type`.
- `type`: `find_sources`, `extract_data`, `run_check` (default), `cross_check` or `summarise`.
- `estimated_tokens`: whole number of tokens processed (fresh input, cached input and
  output, all turns). `estimate_basis`: one line on how you got it.
- `payload.retrieval_url`: the exact file. GitHub raw links must pin a full
  40-character commit SHA (no `main`/`master`).
- `payload.expected_sha256`: SHA-256 of the file bytes (`sha256sum file`).
- `payload.official_publisher` and `payload.source_landing_page` (https).

For `P1` tasks, `payload.context.budget_lines` names the page, the printed line and the
position of each figure. Before adding one, check the column order against the page as it is
printed (for example with `pdftotext -layout`): text extraction can return a row's figures in
a different order from the printed columns, and the head code itself (`2055`) counts as a
number. If a book prints a row one cell per line, give the part `lines_before` /
`lines_after` (0 to 12). See `METHODOLOGY.md`, section `P1`.

### Union Budget lines (`UB1`)

`projects/union-budget-unspent-funds.json` (10,018 tasks: `10,007` `UB1` + `11` `R1`) is validated and reproduced via the native Rust CLI (`aiwatchdogs project validate projects/union-budget-unspent-funds.json` and `aiwatchdogs reproduce --project union-budget-unspent-funds`). Every statement of Union Budgets 2015-16 to 2026-27 from `indiabudget.gov.in` is indexed with its URL and SHA-256 in `union-budget-unspent-funds/documents.csv` alongside `coverage.json`, which the project page reads. Only statements whose lines add up to their printed Grand Total are included.

A `UB1` task pins the estimates statement as `payload.retrieval_url` and, when the actuals are
published, the actuals statement as `payload.secondary_url` with
`payload.context.secondary_document: "pages"`. `payload.context.union_budget` names the
financial year, both documents (budget and Demand number) and, for each line, every printed
row it adds on each side (`number` and printed `name`). See `METHODOLOGY.md`, section `UB1`.

When a new Union Budget is presented, the active budget served from `/doc/eb/` moves to its
archived folder (`/budget<YYYY-YY>/doc/eb/`). The Rust CLI automatically derives checksum-pinned
archival fallback URLs so existing SHA-256-verified tasks continue resolving safely without
accepting mismatched bytes.

### One Road, Two Bills (`OR1`)

`projects/one-road-two-bills.json` catalogs 44 Union Government CAG Audit Reports from the **past 3 years (`2024`, `2025`, `2026`)** on `cag.gov.in` across 10,000 non-overlapping paragraph/section window tasks, validated via `aiwatchdogs project validate projects/one-road-two-bills.json` and indexed in `one-road-two-bills/documents.csv` and `coverage.json`.

### One Teacher, Five Grades (`P5`)

`projects/one-teacher-five-grades.json` audits official Ministry of Education UDISE+ booklets (`2023-24`, `2024-25`, `2025-26`) across 100 State/UT tasks (Tables 2.2, 3.3, 4.3, and 5.2), verified via `aiwatchdogs project validate projects/one-teacher-five-grades.json`, with SHA-256 hashes and metadata in `one-teacher-five-grades/documents.csv`, `coverage.json`, and `METHODOLOGY.md`.

### Parliament's To-Do List (`P6`)

`projects/parliaments-to-do-list.json` audits official Digital Sansad (`sansad.in`) Government Assurance records across all 56 active Union Ministries (18th Lok Sabha Sessions 1–7 and Rajya Sabha Sessions 260–271; `546` Lok Sabha + `454` Rajya Sabha single-question records plus pinned Question/Implementation Report PDFs), anchored by the pending NH-11 Jhunjhunu-to-Fatehpur assurance (`SQ-18/07/544`). Every pinned URL and SHA-256 hash is recorded in `parliaments-to-do-list/documents.csv`, `coverage.json`, and `METHODOLOGY.md`.

### Only One Bid (`P7`)

`projects/only-one-bid.json` audits verified Tier-1 Indian public procurement records spanning 2016–2026 (`FY2016-17` through `FY2026-27`) across 10,000 tasks (Union Ministries & 20+ States, 248 procuring authorities, 8 open registries/portals), anchored by Task #1 `p7-bo-2020-00001` (`IN-MPRRDA-194572-CW-RFB` / `OP00113760`, ₹14.52 Cr, 5 bids received → 1 technically qualified bidder with 7-of-7 single-qualified wins). Every pinned shard (`<= 30.03 MiB`, strictly `project_ctry_code=IN`) and SHA-256 hash is indexed in `only-one-bid/documents.csv`, `coverage.json`, and `METHODOLOGY.md`.

### Sovereign Lies (`P8`)

`projects/sovereign-lies.json` audits live-verified, double-fetch byte-stable official Union and State/UT primary records across **991 tasks** (`491` Union + `419` State + `81` UT covering **all 28 States and all 8 Union Territories**, `322` unique schemes, `659` unique SHA-256-pinned documents across 11 verified domains), anchored by Task #1 `p8-union-sgb-anchor-0001` (**Sovereign Gold Bond Scheme**, Finance Bill 2016 Clause 28 Sec 47(viic) redemption capital-gains tax exemption vs. Union Budget 2026-27 / Finance Bill 2026 Clause 35 Sec 70(1)(x) original-issue-subscriber-only walk-back, followed by all 67/67 SGB tranches). Every pinned URL and SHA-256 hash is indexed in `sovereign-lies/documents.csv`, `coverage.json`, and `METHODOLOGY.md`.

### Auditing Government Exams (`P9`)

`projects/auditing-government-exams.json` audits live-verified, double-fetch byte-stable official Union and State/UT examination notices across **885 tasks** spanning the **past 3 years (`2023-11-28` to `2026-11-28`, exam years 2023–2026)** (`344` Union + `493` State + `48` UT covering **all 28 States and all 8 Union Territories**, `601` unique examinations, `134` authorities, `852` unique SHA-256-pinned official documents across `28` verified domains), anchored by Task #1 `p9-union-ugc-net-june-2024-0001` (**UGC-NET June 2024**, conducted on 18 June 2024 for 9,08,580 appeared candidates and cancelled post-conduct prior to CBT re-conduct). The 885 tasks cover `623` leads across 6 disruption categories (`10` cancelled after conduct, `32` postponed, `85` rescheduled, `399` delayed, `36` cancelled before conduct, `61` technical glitch / partial re-exam; `24,00,597` cohort-deduplicated documented affected candidates) plus `262` cleared `flawless_conduct` benchmarks (storing conduct dates and post-conduct notice publication dates separately). Every pinned URL and SHA-256 hash is indexed in `auditing-government-exams/documents.csv`, `coverage.json`, and `METHODOLOGY.md`.

### Innocent But Locked Up (`P10`)

`projects/innocent-but-locked-up.json` audits live-verified, double-fetch byte-stable official Indian judicial, prison, police, human-rights, legal-aid, parliamentary, ministry, and CAG records spanning **2021–2026** across **1,000 tasks** (`1,002` unique SHA-256-pinned PDFs across `19` verified official/open-data domains, all `26` constitutional courts — Supreme Court + all `25` High Courts — `29` States/UTs + Union of India, `119` explicitly named prisons, and all `8` official portal categories), anchored by Task #1 `p10-court-2024-anchor-bashir-ahmad-koka-v-chandraker-bh-0001` (*Bashir Ahmad Koka v. Chandraker Bharti & Ors.*, J&K & Ladakh High Court, paired `WP(Crl) 498/2022` detention-quashment PDF + `CCP(S) 123/2024` Article 215 contempt PDF documenting 98 days of post-quashment custody overrun before release). Every PDF is fetched via `crates/aiwatchdogs-connectors` with fail-closed SHA-256 verification and evaluated with per-stage passage grounding in `crates/aiwatchdogs-engines/src/innocent_but_locked_up.rs`, validated via `aiwatchdogs project validate`, and indexed in `innocent-but-locked-up/documents.csv`, `coverage.json`, and `METHODOLOGY.md`.

## Renaming a project

Change the `slug` (and the file name), and list the old slug under `formerly`:

```json
{ "slug": "police-finances", "formerly": ["metro-police-finances"] }
```

On the next deploy the hub moves the existing record to the new slug, with its tasks, leads
and peer checks. Old page, API and feed links keep working. Keep the ids of existing tasks
unchanged so their history stays attached. Without `formerly`, a new slug starts a new
project and the old one is archived.

## Rules every project must follow

- **Public records only.** No logins bypassed, no CAPTCHAs solved, no leaked data.
- **Neutral wording.** Describe what to check, never who to blame. The validator
  rejects accusatory terms (BNS Sec 356 fair-reporting standard).
- **No personal data.** No Aadhaar, PAN, phone numbers or personal emails.
- **Institutions, not individuals.** Projects audit public bodies and public money.

Maintainers review every pull request before it goes live.
