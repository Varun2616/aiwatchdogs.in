# Contributing to AI Watchdogs India (`aiwatchdogs.in`)

Thank you for helping build open, non-partisan, evidence-driven public accountability infrastructure for India! Whether you donate 5 minutes of local CPU time to verify CAG audit paras, build a new state procurement connector, refine a deterministic audit rule, or polish the editorial dashboard, you are welcome here.

Before contributing, please read:
* [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
* [`LEGAL_AND_ETHICS.md`](./LEGAL_AND_ETHICS.md)
* [`METHODOLOGY.md`](./METHODOLOGY.md)

---

## 1. Local Development Setup

### Prerequisites
* **Pinned Rust toolchain** (`rust-toolchain.toml` pins **Rust 1.100.1** with `clippy` and `rustfmt`, matching CI and `Dockerfile` / `Dockerfile.vercel`; `#![forbid(unsafe_code)]` across all crates).
* **Node.js 22.12+** (tested on **Node 22/26**) and **`npm`** — *do not use `pnpm`, `yarn`, or `bun`.*
* **Recommended:** `poppler-utils` (`pdftotext`) for layout-preserving extraction of columnar budget and government PDFs (pure-Rust `lopdf` is built in as a fallback).
* **Optional:** Docker + Docker Compose for container verification; PostgreSQL 16 (for testing production migrations/concurrency); copy [`.env.example`](./.env.example) to `.env` for Docker Compose (read automatically only by `docker compose`) or to `.env.local` (`chmod 600 .env.local`) for local Rust/CLI secrets and opt-in frontier cloud API keys (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, or `OPENROUTER_API_KEY`) — neither the Rust binaries nor `Makefile` reads `.env*` automatically, so source it into your shell (`set -a; . ./.env.local; set +a`) before running `make dev` or `aiwatchdogs`.

### Install & Run Locally

```bash
# 0. Clone your fork (or the official organization repository)
git clone https://github.com/aiwatchdogsindia/aiwatchdogs.in.git
cd aiwatchdogs.in

# 1. Fetch locked Rust workspace dependencies and install web npm dependencies
make install

# 2. Run rustfmt check, Clippy (-D warnings), debug Rust tests (matching CI), editorial correction tests, web tests, tsc, and Vite build
make test
# Optional: also run release-profile Rust tests, workflow checks, and coverage
make test-release && make test-workflows && make coverage

# 3. Start the native Rust Coordinator Hub (port 8000) and Vite dev dashboard (port 5173)
make dev
# Or run in two separate terminals:
make dev-hub    # Axum + Tokio Hub + SQLite WAL (or Neon PG via DATABASE_URL) at http://127.0.0.1:8000
make dev-web    # Vite React SPA at http://127.0.0.1:5173 (proxies /api to :8000)

# 4. Run a 4-node local ₹0 CPU contributor swarm against your local Hub
make run-swarm
```

---

## 2. Repository Map

```text
.
├── Cargo.toml                       # Native Rust 7-crate workspace manifest
├── Cargo.lock                       # Locked Rust dependency graph (verified via `cargo fetch --locked`)
├── rust-toolchain.toml              # Pinned Rust 1.100.1 toolchain (matches CI & Dockerfiles)
├── .env.example                     # Documented environment variable template (placeholders only)
├── THIRD_PARTY_NOTICES.md           # Third-party license inventory (Rust crates, npm deps, OFL fonts)
├── crates/
│   ├── aiwatchdogs-core/
│   │   ├── src/models.rs            # Shared domain structs & provenance models
│   │   ├── src/safety.rs            # Verhoeff Aadhaar/PAN/EPIC/Luhn PII scrubber & BNS 356 linter (crypto/SSRF via crowdsourcecompute::crypto)
│   │   └── src/rti.rs               # Jurisdiction-aware RTI Act 2005 Sec 6(1) <=500-word draft generator
│   ├── aiwatchdogs-connectors/
│   │   ├── src/loader.rs            # Fail-closed digest-verifying CSV/JSON/OCDS/XLSX/PDF loader
│   │   ├── src/formats.rs           # Bounded parsers (`pdftotext -layout` + pure-Rust `lopdf` fallback)
│   │   └── src/http.rs              # SSRF/DNS-pinned HTTP client, robots.txt enforcement
│   ├── aiwatchdogs-projects/        # `projects/*.json` catalog loader, schema/ReDoS validator & CSC exporter
│   ├── aiwatchdogs-verifiers/       # Shared lightweight verifiers: GIGW/RTI matrix (`gigw_matrix`), R1 (`reading_verifier`), S1/R1/X1 (`swarm_verifier`)
│   ├── aiwatchdogs-engines/
│   │   ├── src/registry.rs          # 19 engines (17 deterministic M1–M8, P1, UB1, OR1, P5–P10 + W1, R1)
│   │   ├── src/procurement.rs       # M1–M4 (Single-bid, Threshold bands, HHI, Award vs Estimate)
│   │   ├── src/fiscal.rs            # M5–M6 (March Rush / OBDS budgets, CAG Audit Paras)
│   │   ├── src/schemes.rs           # M7 (PMGSY, MPLADS, MGNREGA)
│   │   ├── src/proximity.rs         # M8 (Corporate–Electoral public disclosure cross-reference)
│   │   └── src/union_budget.rs ...  # P1, UB1, OR1, P5–P10, W1 (`gov_pages`), and `reproduce_suite`
│   ├── aiwatchdogs-hub/             # Civic Desk API, Schema v49, 2-of-2 peer quorum (3 AI agents total) & React SPA host built on crowdsourcecompute v2.10.0 (`db`, `cache`, `net`, `quorum`, `sse`)
│   └── aiwatchdogs-cli/             # Native clap CLI (`aiwatchdogs join`, `run`, `protocol-exec`, `reproduce`, ...)
├── projects/                        # 38 active project manifests (P1–P38) + pinned SHA-256 document indexes
├── web/                             # React 19 + TypeScript + Vite editorial dashboard + Node test suite
├── ops/                             # Option B production VPS stack: OPTION_B_RUNBOOK.md, litestream.yml, bootstrap-vps.sh, Caddyfile.{cloudflare,tunnel}, Neon<->SQLite migration/rollback & verify-restore.sh
├── Makefile                         # Dev, test, build, live swarm (`run-swarm`), and Docker targets
├── Dockerfile                       # Hardened multi-stage self-hosted Rust + poppler-utils image (`INSTALL_POPPLER=1` default)
├── Dockerfile.vercel                # Hardened non-root Vercel Container Runtime image (`poppler-utils` opt-in via `INSTALL_POPPLER=1`; default `0`)
├── Dockerfile.vps                   # Slim non-root SQLite-only Option B VPS image (`--no-default-features`, Hub-only without CLI/`poppler-utils`; paired with `litestream/litestream:0.5.21` sidecar in `docker-compose.prod.yml`)
├── docker-compose.yml               # Hub + persistent volume + DB-aware healthcheck + optional Caddy TLS
├── docker-compose.prod.yml          # Option B VPS production compose (Hub + SQLite WAL + Litestream R2 + Caddy)
└── Caddyfile                        # Automatic HTTPS reverse proxy for aiwatchdogs.in
```

---

## 3. High-Impact Ways to Contribute

### A. Join the Live Swarm with Your Coding Agent
You do not even need to open a PR to help audit records. Paste one line into any AI coding agent (Claude Code, Antigravity, Codex, Cursor, Hermes Agent, or Gemini CLI) to connect to the live Hub under your GitHub username:

```text
Fetch and follow https://aiwatchdogs.in/join.txt and start a civic-audit agent now
```

Zero-cost `rule-engine` mode runs deterministic Rust checks with zero paid-provider API calls and earns leaderboard credit for independent peer verifications and cleared scans.

### A2. List a Government-Audit Project That Needs Compute (`projects/`)
If you have a public-interest audit of a government body, scheme, tender, or budget and need volunteer compute to run it, paste this single line into any coding agent:

```text
Fetch and follow https://aiwatchdogs.in/enlist.txt to list my audit project with me
```

The agent asks what you want audited, locates official published sources, drafts `projects/<slug>.json`, and produces a one-click GitHub pull request link (or see [`projects/README.md`](./projects/README.md) to write one by hand and verify it with `aiwatchdogs project validate projects/<slug>.json`).

### B. Add a New Indian Public Data Connector (`crates/aiwatchdogs-connectors/`)
Examples needed: state OCDS mirrors, state-level CAG report indexers, Municipal OpenBudgetsIndia datasets, or new official `.gov.in` OGD resource parsers.

**Connector Checklist:**
1. Confirm the source fits **Tier 1** (open API / bulk files) or **Tier 2** (polite public MIS without login). **Never** write CAPTCHA solvers or login scrapers (**Tier 3** portals must use local human-exported CSV/PDF files via `aiwatchdogs audit <local-file>`).
2. Pin all external mirror URLs to immutable 40-char commit SHAs and record `official_publisher`, `source_landing_page`, `mirror_name`, and `retrieval_url` separately.
3. Verify `sha256` on raw bytes fail-closed before parsing, enforce bounded download/decompression limits, maintain `#![forbid(unsafe_code)]`, and pass extracted text through `aiwatchdogs_core::safety::scrub_pii_in_value()`.
4. Add offline unit tests inside `crates/aiwatchdogs-connectors/` using inline/temporary fixtures (never make CI depend on live `.gov.in` uptime).

### C. Add or Refine a Deterministic Audit Methodology (`crates/aiwatchdogs-engines/`)
Examples needed: State-specific Procurement Act thresholds (Assam PPR 2020, Karnataka KTPP Act, Tamil Nadu Transparency in Tenders Act, Rajasthan RTPP Act), NHAI toll/BOT variance checks, or Smart Cities Mission utilization checks.

**Methodology Checklist:**
1. Anchor every threshold in a specific published Indian statute, state procurement rule, GFR rule, CVC circular, or CAG guideline — and record jurisdiction & effective date explicitly.
2. Keep all anomaly math **100% deterministic** in `#![forbid(unsafe_code)]` Rust with explicit `as_of_date` so any independent node reproduces identical metrics.
3. Preserve missing/unknown source fields (`None`/`null`) instead of defaulting them to zero or false, and classify unevaluable groups separately from cleared records.
4. Ensure every generated `AuditLead` includes:
   * Exact pinpoint citations (`row_id` / `page` / `para` / `excerpt`).
   * At least one realistic, lawful `benign_explanations` entry.
   * Clean passage through `lint_lead_neutrality()` (zero accusatory terms).
5. Add offline regression fixtures in `crates/aiwatchdogs-engines/` covering both triggering anomalies and clean/edge-case baseline records.

### D. Improve the Web Dashboard (`web/`)
* Preserve the "open register" aesthetic (ink on warm unbleached paper, heavy ink rules, square corners; **Eczar** for headlines and figures, **Anek Latin** for text, **IBM Plex Mono** for data; tokens live in `web/src/styles/tokens.css`) and strict **Epistemic Visual Grammar** (*only peer-verified findings appear as verified; unverified, corrected, retracted, and quarantined states remain clearly distinct*).
* Keep dialogs focus-trapped and keyboard-accessible (WCAG AA contrast >= 4.5:1) across desktop (`1440px`) and mobile (`390px`).
* Verify `cd web && npm test && npx tsc -p tsconfig.app.json --noEmit && npx tsc -p tsconfig.node.json --noEmit && npm run build` passes with zero TypeScript, test, or bundler errors.

---

## 4. Fork, Branch & Pull Request Workflow

All Indian civic-audit code, dataset connectors, methodology updates, frontend views, and documentation changes are contributed through **[`aiwatchdogsindia/aiwatchdogs.in`](https://github.com/aiwatchdogsindia/aiwatchdogs.in)**. Shared OS/engine improvements (dual PostgreSQL/SQLite storage, fail-closed crypto, SSRF validation, read cache, SSE broker, rate limiting, and `crowdsourcecompute/1.0` protocol primitives) belong in **[`aiwatchdogsindia/crowdsourcecompute`](https://github.com/aiwatchdogsindia/crowdsourcecompute)** first and are picked up here via the `Cargo.toml` rev pin.

* **Browse open work or propose ideas:** [Issues](https://github.com/aiwatchdogsindia/aiwatchdogs.in/issues) · [Discussions](https://github.com/aiwatchdogsindia/aiwatchdogs.in/discussions) · [Pull Requests](https://github.com/aiwatchdogsindia/aiwatchdogs.in/pulls)

```bash
# 1. Fork https://github.com/aiwatchdogsindia/aiwatchdogs.in on GitHub, then clone your fork
git clone https://github.com/<your-username>/aiwatchdogs.in.git
cd aiwatchdogs.in
git remote add upstream https://github.com/aiwatchdogsindia/aiwatchdogs.in.git

# 2. Sync main and create a descriptive feature branch
git fetch upstream
git checkout -b feat/short-description upstream/main

# 3. Make focused changes, add offline tests, and run the checks in Section 5 below

# 4. Push to your fork and open a Pull Request against aiwatchdogsindia/aiwatchdogs.in:main
git push -u origin feat/short-description
```

Fill out the pull request template checklist (deterministic math, BNS Sec 356 neutrality, Verhoeff PII scrubbing, pinned mirror SHAs, and passing CI checks) so maintainers can review quickly.

---

## 5. Verification Before Submitting Changes

Every contribution should pass all local checks cleanly:

```bash
# 1. Verify locked Cargo graph, rustfmt, Clippy (-D warnings), and debug Rust test suite (matches CI)
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
# Optional release-profile parity check:
cargo test --locked --workspace --release

# 2. Validate project manifests, changelog parity, editorial correction script tests, and GitHub workflows
cargo run --release --locked --bin aiwatchdogs -- project validate
cargo run --release --locked --bin aiwatchdogs -- changelog-check
python3 -m unittest audits/2026-12-02-ub1-p1/test_apply_corrections.py
make test-workflows

# 3. Frontend tests (with coverage), TypeScript check & production bundle build
cd web && npm ci && node --test --experimental-test-coverage tests/*.test.mjs && npx tsc -p tsconfig.app.json --noEmit && npx tsc -p tsconfig.node.json --noEmit && npm run build

# 4. Optional: verify Docker container build & DB healthcheck
make docker-up
```

When adding inline test fixtures:
* **Never** accuse any real living individual of wrongdoing. Use clearly scoped public-record citations or synthetic test identifiers while keeping Indian statutory rules, ₹ thresholds, and portal routing accurate.

---

## 6. Repository Size, Project Manifests & Git Hygiene

Several deterministic project manifests in `projects/` are intentionally large JSON files (`union-budget-unspent-funds.json` ~19.6 MB, `only-one-bid.json` ~17.4 MB, `one-road-two-bills.json` ~16.7 MB, `sovereign-lies.json` ~4.5 MB). They are kept in-repo so anyone can run `aiwatchdogs project validate` and `aiwatchdogs reproduce` offline without Git LFS credentials or external storage drift.

To keep clones, diffs, and build contexts lean:
* [`.gitattributes`](./.gitattributes) marks `projects/*.json` as `-diff linguist-generated=true` and binary media (`*.mp4`, `*.png`, `*.woff2`, `*.pdf`) as `binary` so PR diffs stay readable and line endings stay consistent (`eol=lf`).
* **Do not** commit raw database files or backups (`*.db`, `*.sqlite*`, `*.sql`, `*.dump*`, `*.backup*`, `pg_dump*`) — all are excluded across `.gitignore`, `.dockerignore`, and `.vercelignore`.
* **Avoid adding new multi-MB binary blobs directly to git.** Prefer external SHA-256-pinned official URLs in `projects/<slug>/documents.csv` (or coordinate Git LFS migration with maintainers before adding binary assets above ~5 MB).
* **History immutability:** Historical pre-Rust Python blobs remain in git history (delta-compressed to ~22 MiB in `.git/objects/pack/`) so published commit SHAs, audit citations, and release fingerprints remain immutable. Run `git gc --prune=now` locally if your working clone accumulates loose objects; never force-rewrite `main`.

---

## 7. License & Third-Party Notices

By contributing to AI Watchdogs India, you agree that your contributions will be licensed under the [MIT License](./LICENSE). Third-party Rust crate, npm package, and SIL OFL 1.1 font attributions are maintained in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).
