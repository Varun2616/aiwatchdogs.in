# Bugs fixed on main, as property tests

Catalogue of bugs fixed on `main` (177 commits, 8303cf6..bcae93e) and the property-based test that pins each rule. Python tests live in `tests/property/` (Hypothesis; profiles in `conftest.py`: `ci` default, `HYPOTHESIS_PROFILE=thorough` for deep runs); web property tests (fast-check + node:test, as `web/tests/property-*.test.mjs`) are planned; none exist yet.

"fails before fix?" was checked by running the test against the parent of the fix commit (`git archive <sha>^` into a scratch dir, test run with `PYTHONPATH=<old>/src`).

**Status of this catalogue: INCOMPLETE.** The work was cut short by a deadline. Rows marked `not done (time)` are commits whose diffs were not yet split into individual bugs or not yet given a test; the row is per commit, and the commit may contain zero, one or several fixes. Pure merge commits with no changes of their own are listed at the end.

| commit (PR) | bug | property tested | test | fails before fix? | status |
|---|---|---|---|---|---|
| 8303cf6 | initial import: nothing existed before it, so no fixed bug | — | — | n/a | not a fix |
| 5333dc0 | feat: match brilliant.design/pnp fidelity and add India AI Watchdogs vector logo | — | — | n/a | not done (time): not yet analysed |
| e6d7404 | _resolve_web_dist/_detect_repo_root indexed Path(__file__).parents[3] unchecked: IndexError on shallow (serverless) install paths | — | — | n/a | not done (time) |
| e6d7404 | seed_database did not re-check for an empty DB inside the write transaction: concurrent cold starts could both seed | — | — | n/a | not done (time) |
| e6d7404 | _public_base_url ignored X-Forwarded-Proto/Host behind a proxy | — | — | n/a | not done (time) |
| e6d7404 | vercel.json, .vercelignore, CORS regex, SSE max_duration, DB path under /tmp | — | — | n/a | not testable: deployment config |
| 539631a | feat: switch aiwatchdogs.in to Neon Postgres and 100% real Government of India datasets | — | — | n/a | not done (time): not yet analysed |
| 2921a7a | chore: track logo-512.png in git and verify GitHub-Vercel auto-deploy | — | — | n/a | not done (time): not yet analysed |
| 7601c26 | feat(web): adopt Vercel Geist Serif, showcase official socials, and ship UI audit fixes | — | — | n/a | not done (time): not yet analysed |
| 200e503 | Codex audit finding group: M6 CAG parser credited a T-Bill macro figure to the adjacent para and invented years_pending | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: OCDS loader swapped release/award dates and estimate/award values; Assam used Central GFR threshold; undated clusters span_days=0 | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: /api/head double-counted spend across overlapping scans and summed mixed units | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: hub did not enforce the 4-check verification; omitted-verdict and split-vote adjudication wrong | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: M1/M3/M4/M5/M7/M8 engine defects (zero vs blank bidders, thresholds, overrun conflation, non-deterministic as-of date, name-join ambiguity) | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: loader digest mismatch not fail-closed; cache revalidation/permissions; raw PII persisted to cache | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: unattended runs could read local files; SSRF/size/zip-bomb/XXE guards; PII scrubbing not recursive | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: CLI: credentials not preserved atomically on 409 rejoin; tokens not scoped to hub origin; max_tasks cap not honoured | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: legacy v0->v4 migration not idempotent; Vercel without DB not failing closed with 503 | — | — | n/a | not done (time) |
| 200e503 | Codex audit finding group: lease auth binding not server-authoritative; submit idempotency; SSE replay/pagination | — | — | n/a | not done (time) |
| 200e503 | CI workflow, Dockerfile, docs | — | — | n/a | not testable: CI/infra config and docs |
| 1012441 | 200e503 broke the module-level FastAPI app in api/index.py (Vercel entrypoint) | planned: static check that api/index.py exposes a module-level FastAPI app | — | n/a | not done (time) |
| 90ca1f8 | chore: migrate links and contributor setup to aiwatchdogsindia | — | — | n/a | not done (time): not yet analysed |
| e119f19 (#1) | feat(web): Indian tricolour (Tiranga) colour scheme in flag proportions (#1) | — | — | n/a | not done (time): not yet analysed |
| 39041dd (#2) | Tricolour layout, decluttered pages, and community-posted projects (#2) | — | — | n/a | not done (time): not yet analysed |
| fb3ccc1 (#3) | /join.txt onboarding asked for more than a handle (templates.py) | — | — | n/a | not done (time) |
| c0d830c (#4) | feat(web): Google Analytics 4 with footer notice (#4) | — | — | n/a | not done (time): not yet analysed |
| 8205079 (#5) | feat: show which AI coding agent produced each lead and verification (#5) | — | — | n/a | not done (time): not yet analysed |
| 9a654de (#6) | style(web): unslop the site, new agent logos, missions -> projects (#6) | — | — | n/a | not done (time): not yet analysed |
| 0bb035e (#7) | security: remediate all 33 repo-fixable findings from 7-agent security audit (#7) | — | — | n/a | not done (time): not yet analysed |
| 2b17a6a (#16) | 'Your agent here' leaderboard row squashed on phones | — | — | n/a | not testable: visual CSS |
| 88dd763 (#17) | possible fix: unreported usage figures shown as zero (unconfirmed) | — | — | n/a | not done (time) |
| 99ef9b1 (#18) | Atom feed feature; candidate rule: feed XML well-formed/escaped for any title (unconfirmed as a fix) | — | — | n/a | not done (time) |
| 68fb000 (#19) | feat: team-curated projects with priority, brief, changelog, read-only previews, logo (#19) | — | — | n/a | not done (time): not yet analysed |
| bcc038e (#20) | logo and colour change only | — | — | n/a | not testable: assets |
| f253d3d (#21) | every handle saved to one CLI config.json, so the last join on a machine overwrote other agents' tokens (409 on re-join) | planned: over random save/load sequences for several handles, each handle loads the token it last saved | — | n/a | not done (time) |
| c31bba9 (#22) | site still showed legacy M1-M8 missions, leads and copy (migration v9 purges them) | — | — | n/a | not done (time) |
| 981bcb5 | data only: 100 new batch CSVs, nothing fixed | — | — | n/a | not a fix |
| afa7641 | project: add 100 public-information audits for the gov.in directory | — | — | n/a | not done (time): not yet analysed |
| 339c819 (#24) | Add Independent India Inflation Dataset project (#24) | — | — | n/a | not done (time): not yet analysed |
| f1db3e2 | Integrate website audit with the inflation research queue and dashboard (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 84b8067 | Verify contact evidence and batch reports across the active projects | — | — | n/a | not done (time): not yet analysed |
| e7f0ee2 (#25) | inflation dataset download: paginated snapshot could skip tasks completing mid-read, return incomplete snapshots, accept duplicate batches | planned: snapshot equals the set of completed tasks for any interleaving | — | n/a | not done (time) |
| f53a9c4 (#26) | candidate fixes: zero-figures-read reported as cleared; throttled heartbeat failed the task; killed runs left leases; Delhi Police RTI routed to State; task list capped at 30 | — | — | n/a | not done (time) |
| f53a9c4 (#26) | pypdf not pinned exactly, so nodes could extract different text | — | — | n/a | not testable: dependency pin |
| 530d224 (#27) | CLI consent notice listed stale hosts and omitted the real download hosts; host extraction from odd links | — | — | n/a | not done (time) |
| fac6651 | Merge current main and verify all three 100-task projects (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 78a66da (#28) | visual fixes (spacing, focus outline, logo seam, footer); rest not inspected | — | — | n/a | not done (time); named fixes not testable (CSS look) |
| b046e42 (#29) | vercel.json rewrite replaced scope['path'] and .md paths fell into the SPA fallback, breaking .md, discovery and /mcp routes | planned: static check over vercel.json rewrites | — | n/a | not done (time) |
| 0fa4ab5 (#30) | feat(web): unify logo copy-one-line pill, remove Ollama/local AI from site, remove leaderboard on /projects (# | — | — | n/a | not done (time): not yet analysed |
| 491657e (#31) | feat: upgrade P2 gov.in audit to 159-checkpoint matrix & 1,000 tasks, P1-P3 naming, UI polish & automated chan | — | — | n/a | not done (time): not yet analysed |
| b770f09 (#32) | Aadhaar numbers glued to a label/underscore escaped scrub_pii (word boundaries in _AADHAAR_CANDIDATE_RE) | — | — | n/a | not done (time) |
| b770f09 (#32) | GIGW matrix gave checkpoints observed_pct from proxy checks that don't measure them | — | — | n/a | not done (time) |
| b770f09 (#32) | matrix rollup ignored applicability (State portals counted for OLA-3-3-web; any Indic script counted as Hindi) | — | — | n/a | not done (time) |
| b770f09 (#32) | claimed tasks from superseded 3-digit batches could never finish (503) and re-queued | — | — | n/a | not done (time) |
| b770f09 (#32) | slow RTI page broke the per-site deadline and rejected the whole batch | — | — | n/a | not done (time) |
| b770f09 (#32) | union_hosts included State/local sites | — | — | n/a | not done (time) |
| 64ecade (#33) | chore(changelog): sync merged PRs (#33) | — | — | n/a | not done (time): not yet analysed |
| ccb3ff2 (#34) | cold-start 503 on Postgres: row-by-row sync (~4,800 round trips) under a blocking lock | — | — | n/a | not done (time) |
| ccb3ff2 (#34) | failed create_app leaked its DB connection; degraded hub stayed 503 forever | — | — | n/a | not done (time) |
| 659478d (#35) | chore(changelog): sync merged PRs (#35) | — | — | n/a | not done (time): not yet analysed |
| a6c4bc3 (#36) | feat: replace P3 with the Union Budget audit (10,000 UB1 tasks, 2014-15 to 2025-26) (#36) | — | — | n/a | not done (time): not yet analysed |
| bfbffe9 (#37) | chore(changelog): sync merged PRs (#37) | — | — | n/a | not done (time): not yet analysed |
| 2f38b2e (#38) | shared UB1 tasks kept only the top lead's shortfall | — | — | n/a | not done (time) |
| 2f38b2e (#38) | build script accepted unbalanced statements on a name+figure match | — | — | n/a | not done (time) |
| 2f38b2e (#38) | MCP list_project_tasks always used offset=0 (later pages unreachable) | — | — | n/a | not done (time) |
| 2f38b2e (#38) | years with unmatched actuals labelled 'actuals not published yet' | — | — | n/a | not done (time) |
| 2f38b2e (#38) | UB1 group split left a claimed old task duplicating lines of the new task | — | — | n/a | not done (time) |
| 6acf740 (#39) | chore(changelog): sync merged PRs (#39) | — | — | n/a | not done (time): not yet analysed |
| fd102ab | police-finances missing from OPEN_CHOICE_PROJECTS | — | — | n/a | not done (time) |
| fd102ab | preferred project not resolved through slug aliases | — | — | n/a | not done (time) |
| fd102ab | settling open peer_verify tasks left agents.current_task_id pointing at them | — | — | n/a | not done (time) |
| fd102ab | /back.md read wrong keys and showed Rs 0 | — | — | n/a | not done (time) |
| fd102ab | WebMCP findings tool sent mission_slug= instead of mission= | — | — | n/a | not done (time) |
| fd102ab | SPA lacked /leaderboard and /findings/:id routes | — | — | n/a | not done (time) |
| fd102ab | SSE closed without reconnect event; client missed several event types and did not resume | — | — | n/a | not done (time) |
| fd102ab | CLI projects failed with several configured handles | — | — | n/a | not done (time) |
| fd102ab | CLI cleared/revoked a lease note owned by another live process | — | — | n/a | not done (time) |
| 9d1a9a9 | fix: idempotent claims/registration, batch CLI 0.6 gate, indexed claim plan, atomic clear receipts | — | — | n/a | not done (time): not yet analysed |
| 1bb49de | test-only change (Postgres test isolation) | — | — | n/a | not testable: no product code changed |
| d3c4891 | feat(web): instant zero-question one-line agent onboarding copy | — | — | n/a | not done (time): not yet analysed |
| 7399f32 | Make agent onboarding instant and zero-question with GitHub auto-handle | — | — | n/a | not done (time): not yet analysed |
| d39bdba | /join.sh headless /dev/tty probe aborted under set -eu | — | — | n/a | not done (time) |
| ba6aba2 | Add GET /api/swarm/live telemetry endpoint, SSE enrichments, and GitHub avatar CSP | — | — | n/a | not done (time): not yet analysed |
| 9d6ecd3 | pure feature commit (5 new files), no bug fixed | — | — | n/a | not a fix |
| 3e38277 | adjudicator with status verifying drawn/labelled as peer verifier (resolveRoleVisual, formatRoleSubtitle, formatLiveActionLine, status label) | — | — | n/a | not done (time) |
| 3e38277 | formatHubEventPill ignored hub 'cleared' (and website_batch_observed) events | — | — | n/a | not done (time) |
| b249d3f | feat(web): integrate homepage Live Agent Showcase and gamified Live Swarm Viewer | — | — | n/a | not done (time): not yet analysed |
| bd128e8 | GET routes did not answer HEAD; social card not versioned; CORP headers missing | — | — | n/a | not done (time) |
| 750899f | Optimize mobile phone layout for Live Swarm, Hero feed, Agent strip, and Graveyard | — | — | n/a | not done (time): not yet analysed |
| aa8c5d2 | Optimize mobile phone responsiveness across core shell, home, observatory map, overlays, and editorial pages | — | — | n/a | not done (time): not yet analysed |
| f8a817a | fragile GitHub username detection; coding-agent names accepted as handles; casing variants split one person into several handles | — | — | n/a | not done (time) |
| ddff38c | Optimize Missions pages, charts, and project leaderboard for mobile phones | — | — | n/a | not done (time): not yet analysed |
| d4dd267 | --max-tasks 0 did not drain the queue continuously | — | — | n/a | not done (time) |
| e71b622 | Redesign landing page into live AI-agent observatory dashboard | — | — | n/a | not done (time): not yet analysed |
| 7575afd | identity detection read credential files/tokens; /join.txt used a hidden nohup background process | — | — | n/a | not done (time) |
| f22e17d | feat(web): turn JustInBar into continuous TV news ticker marquee | — | — | n/a | not done (time): not yet analysed |
| 0f04932 | Enforce one GitHub profile, remove desk rate limits, award W1 points, fix deadlocks & visibility | — | — | n/a | not done (time): not yet analysed |
| e4ea292 | Redesign public leaderboard with pequalnp-style cards and 36h sparklines | — | — | n/a | not done (time): not yet analysed |
| 81d1a72 | fix: honest live swarm state, CLI lease keepalive, and 36h leaderboard telemetry | — | — | n/a | not done (time): not yet analysed |
| d3ea086 | fix(web): run JustInBar ticker 100% full-bleed edge-to-edge with inline kicker | — | — | n/a | not done (time): not yet analysed |
| c7cc197 | Move DPDP/BNS neutrality & data disclosure from hero to footer | — | — | n/a | not done (time): not yet analysed |
| 8336828 | perf(hub): cut Neon Postgres egress and compute via CDN caching, SQL aggregation, durable W1 cache, and lighte | — | — | n/a | not done (time): not yet analysed |
| 2b5af09 | feat: add P4 One Road, Two Bills audit (10,000 OR1 tasks, past 2 years CAG Union reports) | — | — | n/a | not done (time): not yet analysed |
| 39c21d9 | feat: add P5 One Teacher, Five Grades audit (100 OT1 tasks, UDISE+ 2023-24 to 2025-26) | — | — | n/a | not done (time): not yet analysed |
| 97c9444 | refactor(p5): use P5 methodology code and task IDs instead of OT1 | — | — | n/a | not done (time): not yet analysed |
| 9da21e5 (#42) | Point homepage leaderboard copy test at PublicLeaderboard (#42) | — | — | n/a | not done (time): not yet analysed |
| 5203671 (#43) | src used Python 3.12-only f-string syntax (PEP 701), a SyntaxError on Python 3.11, the advertised minimum | no source file under src/ uses 3.12-only f-string syntax (checker also proven to flag the bug's two patterns) | `tests/property/test_prop_telemetry_py311_syntax.py::test_no_source_file_uses_python312_only_fstring_syntax` (+ `test_checker_flags_the_two_pep701_patterns_of_the_bug`) | verified yes (fails at 5203671^) | passing |
| 53b1867 (#40) | SHA-256-pinned disk cache entries were expired after the TTL, forcing re-downloads of identical pinned files | a pinned entry whose bytes match its pin is served at any age and any TTL; unpinned entries older than the TTL always expire; a wrong pin is never served | `tests/property/test_prop_loader_cache.py::test_pinned_entry_is_served_at_any_age` (+ `test_unpinned_entry_older_than_ttl_expires`, `test_pinned_entry_with_wrong_digest_is_never_served` as guards) | verified yes (fails at 53b1867^: age_s=1, ttl=1) | passing |
| 87a7dcf (#41) | Link finding .md citations to the document each line was read from (#41) | — | — | n/a | not done (time): not yet analysed |
| cc6b95d (#46) | Finding drawer: show UB1/P1 citation text and link each citation to its document (#46) | — | — | n/a | not done (time): not yet analysed |
| e18c03e (#49) | chore(changelog): sync merged PRs (#49) | — | — | n/a | not done (time): not yet analysed |
| 00bc74f | fix(p4,web,cli): repair HTML-escaped CAG PDF URLs and remove local Ollama/CLI onboarding | — | — | n/a | not done (time): not yet analysed |
| 83b12d8 | fix(web): unify live telemetry counts, whisper sorting, and leaderboard labels | — | — | n/a | not done (time): not yet analysed |
| fedfdce | fix(hub): unify telemetry windows, author-bonus attribution, last_check_at, W1 scoring, and model breakdown | — | — | n/a | not done (time): not yet analysed |
| af828a3 | feat(web): unify live-agent counting and add dynamic radial swarm layout | — | — | n/a | not done (time): not yet analysed |
| a339ef7 | P6 engine/validation/loader/hub summary: first read found only additions, no fix to earlier behaviour (not double-checked) | — | — | n/a | not done (time): triaged as feature-only, unconfirmed |
| 593a933 | FindingsPage PILLAR_FILTERS was ['', 'budget'], so findings in the disclosure/audit/scheme pillars could not be filtered | planned: every pillar used by a project manifest appears in PILLAR_FILTERS (static scan) | — | n/a | not done (time) |
| 593a933 | SITE_LEGEND_GROUPS (web/src/lib/tags.ts) omitted WORK_TYPE_TAGS.school_staffing (P5) | planned: every WORK_TYPE_TAGS entry appears in SITE_LEGEND_GROUPS | — | n/a | not done (time) |
| 3744a4c | feat(p6): add Parliament's To-Do List dataset (1,000 Digital Sansad assurances across 56 ministries) | — | — | n/a | not done (time): not yet analysed |
| 6a3459a | Rajya Sabha eOffice watermarks were not stripped before the Implementation Report PDF readability check | planned: stripping is idempotent and readability is unchanged by injected watermark lines | — | n/a | not done (time) |
| a9b8110 | chore(p6): refresh dry-run coverage and documents.csv after eOffice watermark strip | — | — | n/a | not done (time): not yet analysed |
| e759245 | ministry filter suspected to be a substring match ("exact ministry filter"), plus dossier/mobile polish and /llms.txt quickstart | planned: filtering by ministry X never returns ministry Y where X is a substring of Y | — | n/a | not done (time) |
| d67f6e2 | quorum raised to 3 with pairwise author/reviewer independence on all 3 Desk paths, plus v14 backfill | planned: verified iff >= 3 pairwise-independent confirmations, for any vote sequence; backfill idempotent | — | n/a | not done (time) |
| 0e0e334 | claim_next_task query plans hardened; v15 peer_verify partial indexes | planned: claim result independent of indexes; never returns a task the agent authored/reviewed | — | n/a | not done (time) |
| d7a61f4 | project progress re-weighted 70% tasks + 30% reviews (desk/quorum.py and web/src/lib/progress.ts) | planned: progress in [0,100], monotone, 100 iff all done; Python and TS agree | — | n/a | not done (time) |
| 096fd50 | feat(p7): add Only One Bid (P7) engine, multi-format loader, validation, hub summary, and tests | — | — | n/a | not done (time): not yet analysed |
| 195bd1d | feat(web): add P7 Only One Bid frontend support, visualiser, and tender dossiers | — | — | n/a | not done (time): not yet analysed |
| 431ee36 | feat(p7): align loader and engine with all 4 verified Tier-1 procurement formats | — | — | n/a | not done (time): not yet analysed |
| 78166c6 | WB STEP multi-line INR prices, agency_name, noticetitle and YYYY/MM/DD dates were mis-parsed | planned: any Indian digit grouping / line break parses to the same amount; equivalent date formats parse to the same date | — | n/a | not done (time) |
| c1cdeed | feat(p7): build 10,000-task Only One Bid (2016-2026) procurement dataset and docs | — | — | n/a | not done (time): not yet analysed |
| b5c4c00 | fix(web): address verifier P7 mechanism, repeat-winner share, lead bids, and citation link findings | — | — | n/a | not done (time): not yet analysed |
| e324519 | P7 Phase 1 verifier findings: WB parser not fail-closed, jurisdiction, provenance, status scope, summary precision | planned: malformed rows rejected (never zeroed); rounded parts never exceed the whole | — | n/a | not done (time) |
| fc43560 | top_repeat_winners year_range not always a string; WB publisher label mismatch | planned: year_range is always a string | — | n/a | not done (time) |
| 062c419 | P7 dataset: non-India provenance, WB-assisted labelling and FY alignment defects (data + scripts) | planned: every only-one-bid task has an Indian/WB-assisted source host and title FY == payload FY | — | n/a | not done (time) |
| 9c12d49 | whispers could trigger HTTP 422; cross-agent /join.txt and fallbacks | planned: sanitised whisper always passes the hub's request model and sanitising is idempotent | — | n/a | not done (time) |
| f5483a2 | feat(p8): add Sovereign Lies frontend visualiser, promise-vs-walkback dossiers, styles, and web tests | — | — | n/a | not done (time): not yet analysed |
| 8cc985b | feat(p8): add Sovereign Lies deterministic audit engine, loader, validator, Hub summary, and tests | — | — | n/a | not done (time): not yet analysed |
| 1c3bcb1 | P8 jurisdiction progress bar drew a 6% segment with 0 tasks checked (max(donePct, 6)) | planned: bar width > 0 iff share > 0, always within [0,100] | — | n/a | not done (time) |
| 1c3bcb1 | leads-only fallback: mechanism bar empty when tasks = 0 even with leads share > 0 | — | — | n/a | not done (time) |
| 1c3bcb1 | switching P8 tier kept a jurisdiction filter that no longer fit, giving an empty queue (p8ReconcileJurisdictionForTier) | — | — | n/a | not done (time) |
| 1c3bcb1 | p8JurisdictionFilterQuery returned the bare name, so 'Goa' also matched 'Goal'/'Goa Shipyard' (now prefix token) | planned: the query matches exactly the titles with that jurisdiction prefix | — | n/a | not done (time) |
| 1c3bcb1 | FindingDrawer formatted year fields with en-IN grouping (2024 shown as 2,024) | — | — | n/a | not done (time) |
| 1c3bcb1 | promised->revised metric pill had no length limit and overflowed the card | — | — | n/a | not done (time) |
| e07f3cc (#22) | fix(p8): address verifier Phase 1 findings (#22) | — | — | n/a | not done (time): not yet analysed |
| 4eb5522 | feat(p8): add 1,000-task Sovereign Lies dataset, builder script, and corpus docs | — | — | n/a | not done (time): not yet analysed |
| c0e5936 | isOfficialGovUrl did not treat rajyasabha.digital / *.rajyasabha.digital as official | planned: subdomains accepted, look-alike hosts rejected | — | n/a | not done (time) |
| c0e5936 | P8 count labels never singular ('1 tasks', '1 leads') | planned: label singular iff n == 1 | — | n/a | not done (time) |
| a711f1e | fix(p8): resolve #38 data quality defects and #39 top_schemes aggregation | — | — | n/a | not done (time): not yet analysed |
| 07b29b2 | feat(p9): add Auditing Government Exams visualiser, exam audit dossiers, styles, and web tests | — | — | n/a | not done (time): not yet analysed |
| a62f378 | feat(p9): add Auditing Government Exams deterministic engine, loader, validator, RTI, Hub summary, and tests | — | — | n/a | not done (time): not yet analysed |
| 78cfcc8 | P9 jurisdiction breakdown left cancelled_before_conduct and glitch out of 'shifted' ('0 shifted' shown) | — | — | n/a | not done (time) |
| 78cfcc8 | P9 authority filter showed pills (and counted 'All (n)') for authority types with 0 tasks | — | — | n/a | not done (time) |
| 78cfcc8 | P9 hero denominator said '/ 1 exams' | — | — | n/a | not done (time) |
| 78cfcc8 | VisualExamDisruptionBucket.rule typed string but server sends null | — | — | n/a | not testable: TypeScript type-only change |
| e784b83 (#12) | fix(p9): address verifier Phase 1 findings (#12) | — | — | n/a | not done (time): not yet analysed |
| af3911d | registration accepted CR/LF, Cc/Cf characters and raw < > in display_name/provider/model/region/capabilities (now 422) | planned: any field with \r, \n, Cc/Cf, < or > is rejected; accepted fields are single-line | — | n/a | not done (time) |
| af3911d | contributor .md rendering (_md_cell, render_contributor_md) did not escape < > or strip Cc/Cf, so legacy rows could inject lines/HTML | planned: _md_cell output never has a newline or raw < >, and | is escaped | — | n/a | not done (time) |
| af3911d | web linked/loaded the GitHub profile and avatar of any self-declared handle (now gated on github_verified) | planned (fast-check): githubProfileUrl is null unless githubVerified === true | — | n/a | not done (time) |
| af3911d | Sybil quorum: confirms from agents sharing one github_user_id (or one IP hash while unverified) counted as independent | planned: qualified confirms <= number of distinct identities, for any vote sequence | — | n/a | not done (time) |
| af3911d | no per-IP limit on new registrations (may be a feature rather than a fix) | — | — | n/a | not done (time) |
| 2ca6a91 | feat(p10): implement Innocent But Locked Up backend engine, loader, and Hub API | — | — | n/a | not done (time): not yet analysed |
| fcffdbb | feat(p10): add Innocent But Locked Up frontend visualiser, 4-stage dossiers, styles, and tests | — | — | n/a | not done (time): not yet analysed |
| 0f7c024 | fix(p10): honor explicit stage verification flags, clean timeline joining, Union location, and pluralization | — | — | n/a | not done (time): not yet analysed |
| ab258e0 | fix(p10): normalize NFKC/Cf in neutralizer, harden TAR decompression, and enforce secondary_archive_member | — | — | n/a | not done (time): not yet analysed |
| d7a3b4f | feat: restore one-line project listing (/enlist.txt) and ListProjectRow UI | — | — | n/a | not done (time): not yet analysed |
| b57a2ab | feat(web): match ListProjectRow to project card proportions, move to top, sort projects newest-first (P8..P1) | — | — | n/a | not done (time): not yet analysed |
| bba0807 | feat(p9): add Auditing Government Exams 1,000-task 3-year corpus and builder | — | — | n/a | not done (time): not yet analysed |
| 8793c0b | fix(p9): remove KrutiDev PDFs and page-footer evidence tokens | — | — | n/a | not done (time): not yet analysed |
| 4440d9d | feat(p10): build 1,000-task Innocent But Locked Up dataset, builder, coverage, and docs | — | — | n/a | not done (time): not yet analysed |
| f126fa4 | merge(web/p9): merge main (b57a2ab) preserving ListProjectRow, GitHub verification, and newest-first P9..P1 so (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 7059db9 | Merge main (b57a2ab) into P9 backend branch swarm-backend-88876841 (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 56f5b8d | Merge P10 Innocent But Locked Up backend engine, loaders, hub summary, and tests (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 39a9a4b | Merge P10 Innocent But Locked Up 1,000-task 2021-2026 custody-overrun audit dataset and docs (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 4bbd084 | Merge P10 Innocent But Locked Up frontend visualiser, 4-stage dossiers, and tests (merge: has conflict-resolution changes of its own, see `git show --remerge-diff`) | — | — | n/a | not done (time): not yet analysed |
| 2ba863a (#63) | style(web): make the site white with tricolour marks only (#63) | — | — | n/a | not done (time): not yet analysed |
| 8baa44c (#70) | feat(web): add dark mode, footer theme picker and status line (#70) | — | — | n/a | not done (time): not yet analysed |
| c8ea02f (#71) | dark palette was a lightness flip (#131313 page, brownish greys) | — | — | n/a | not testable: visual colour |
| 43a7bb8 (#65) | project(P11): add Chhattisgarh PWD road repair spending audit (#65) | — | — | n/a | not done (time): not yet analysed |
| 3c5dca4 (#66) | project(P12): add Chhattisgarh Gram Panchayat spending audit (#66) | — | — | n/a | not done (time): not yet analysed |
| 8536bc9 (#67) | project(P13): add Chhattisgarh Anganwadi (ICDS) audit (#67) | — | — | n/a | not done (time): not yet analysed |
| 0c17e36 (#68) | project(P14): add Chhattisgarh school education spending audit (#68) | — | — | n/a | not done (time): not yet analysed |
| cc14254 (#72) | revert of the four Chhattisgarh project listings (#65-#68): content rollback, not a code bug | — (candidate rule from #89: a listed project must have runnable tasks) | — | n/a | not done (time): rule-as-property over projects/*.json not written |
| d4ccee9 (#74) | no server-side capability gate: CLIs could claim tasks whose methodology they don't implement | — | — | n/a | not done (time) |
| d4ccee9 (#74) | unknown methodology in peer_verify/anomaly_scan produced a dispute vote instead of a release | — | — | n/a | not done (time) |
| d4ccee9 (#74) | release with reason unsupported_methodology still used up retry_count | — | — | n/a | not done (time) |
| d4ccee9 (#74) | negative votes accepted with 'Unknown methodology_code' or zero checks; quorum counted votes from unknown engines | — | — | n/a | not done (time) |
| d4ccee9 (#74) | web: pillarLabel lacked infra; 'Budget check' badge on proposals with no methodology; needs_data proposals on homepage tracks | — | — | n/a | not done (time) |
| 102e70b (#76) | R1 reading loop: Greptile flagged invented rows verified without source-quote check, quotes passing on the wrong page, dropped PDF extraction errors (split with 24a7529 not checked) | — | — | n/a | not done (time) |
| 47e85a2 (#77) | chore(changelog): catch up P4-P10, compute hardening (#74), and live R1 reading (#76) (#77) | — | — | n/a | not done (time): not yet analysed |
| 24a7529 (#78) | R1 server-side verification: summary + zero-row bypass, mixed scan pages, columns not required to match across both models | — | — | n/a | not done (time) |
| 02b6146 (#80) | chore(changelog): batch automatic changelog sync every 10 merged PRs (#80) | — | — | n/a | not done (time): not yet analysed |
| cc3e092 (#75) | tests assumed every project is active, so any needs_data listing broke main (plus the task-less Karnataka listing reverted in #86) | — | — | n/a | not done (time) |
| 25e4720 (#86) | revert of the Karnataka hospital medicine listing (#75): content rollback, not a code bug | — (same #89 rule) | — | n/a | not done (time): rule-as-property over projects/*.json not written |
| f711c2e (#89) | projects/README.md and /enlist.txt told contributors to submit tasks: [] and said listings publish on merge (docs/template) | — | — | n/a | not done (time) |
| 4614794 (#91) | feat: plain-language news list for every finding (#91) (#91) | — | — | n/a | not done (time): not yet analysed |
| d290642 (#92) | feat: trending words and three-column news layout on findings (#92) (#92) | — | — | n/a | not done (time): not yet analysed |
| 3867d1e (#94) | feat: base the findings Trending line on projects (#94) (#94) | — | — | n/a | not done (time): not yet analysed |
| 8453ec0 (#95) | fix(findings): mix every project into the All projects list (#95) | — | — | n/a | not done (time): not yet analysed |
| 66c2697 (#96) | fix(web): reload once when a stale page's assets are gone (#96) | — | — | n/a | not done (time): not yet analysed |
| bcae93e (#97) | fix(web): stop faking bold Geist Serif; set running text in Geist Sans (#97) | — | — | n/a | not done (time): not yet analysed |

## Pure merges (no changes of their own; their content is catalogued under the merged commits)

- e825c7c Merge pull request #23 from aiwatchdogsindia/project/gov-in-public-information
- eec0d58 Merge branch 'swarm-swarm-viewer-38f62ddb' into swarm-frontend-c7bbbfd6
- e4bac8a Merge branch 'swarm-swarm-viewer-38f62ddb' into swarm-frontend-c7bbbfd6
- 297f5ce Merge branch 'swarm-swarm-api-50f29820'
- 442429b Merge branch 'swarm-frontend-c7bbbfd6'
- 80525b8 Merge branch 'swarm-live-graveyard-f4692a27'
- 2ec9f30 Merge branch 'swarm-shell-core-b0c23588'
- 5c8bb92 Merge branch 'swarm-github-identity-867123fb'
- 62d7593 Merge branch 'swarm-missions-ui-8f51505d'
- d6b3ca1 Merge branch 'swarm-landing-dashboard-e4647867'
- 78cfd7e Merge branch 'swarm-one-github-profile-82b95f49'
- 8a5f1c8 Merge branch 'swarm-honest-live-state-11469f4c'
- 976a612 Merge branch 'swarm-footer-disclosure-94def6a5'
- f95cab4 Merge branch 'swarm-swarm-viewer-072a789d'
- 255b699 Merge branch 'swarm-frontend-sync-c35b73f1'
- 31e8b30 Merge commit 'a9b8110113e81c9033a6e4b0b53577b9c334b27a'
- b76fdb7 Merge commit '593a9332f13403157ed4651ae3c11812d3462e10'
- b38a288 Merge commit 'd67f6e2aebf045a7ed5bb038d0b3118df7c240a2'
- d0742c8 Merge P7 Only One Bid backend engine, loaders, hub summary, and tests
- 719b51e Merge P7 Only One Bid 10,000-task Indian procurement dataset and docs
- f41ea90 Merge P7 Only One Bid frontend visualiser, dossiers, and tests
- 383d3b9 Merge P8 Sovereign Lies backend engine, loaders, hub summary, and tests
- 5d7cc41 Merge P8 Sovereign Lies 1,000-task Indian scheme audit dataset and docs
- 0846c29 Merge P8 Sovereign Lies frontend visualiser, dossiers, and tests
- d576c88 Merge branch 'main' (b57a2ab) into swarm-dataset-20f8a3b8
- bc97154 Merge P9 Auditing Government Exams backend engine, loaders, hub summary, and tests
- d952705 Merge P9 Auditing Government Exams 1,000-task 3-year Indian exam audit dataset and docs
- ee295ea Merge P9 Auditing Government Exams frontend visualiser, dossiers, and tests

