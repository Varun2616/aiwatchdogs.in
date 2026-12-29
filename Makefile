.PHONY: help install build dev dev-hub dev-web build-web fmt fmt-check test test-release coverage test-workflows validate reproduce run-swarm docker-up docker-prod docker-vps

HUB_URL ?= http://127.0.0.1:8000
DEPLOY_PROFILE ?= tunnel

help:
	@echo "AI Watchdogs India (aiwatchdogs.in) — Native Rust & Web Developer Targets"
	@echo ""
	@echo "  make install         Fetch locked Rust workspace crates (cargo fetch --locked) and web deps (npm ci)"
	@echo "  make build           Compile native Rust release binaries (aiwatchdogs-hub, aiwatchdogs) and web/dist"
	@echo "  make dev             Run native Rust Coordinator Hub (:8000) and Vite Dashboard (:5173) together"
	@echo "  make dev-hub         Run Axum + Tokio Coordinator Hub on http://127.0.0.1:8000 (SQLite WAL or DATABASE_URL Postgres)"
	@echo "  make dev-web         Run Vite React dev server on http://127.0.0.1:5173"
	@echo "  make build-web       Build production frontend bundle into web/dist"
	@echo "  make fmt             Format all Rust workspace crates with rustfmt"
	@echo "  make fmt-check       Check Rust formatting without modifying files (matches CI)"
	@echo "  make test            Run rustfmt check, Clippy (-D warnings), debug Rust tests (matching CI), ops/audit Python tests, web tests, tsc, and Vite build"
	@echo "  make test-release    Run Rust workspace tests in --release profile"
	@echo "  make coverage        Run Web Node test coverage and (when installed) Rust cargo-llvm-cov summary"
	@echo "  make test-workflows  Validate workflow/Compose YAML, Dockerfile policy checks, ops scripts/tests, and announce-live-prs.yml tests"
	@echo "  make validate        Validate all project manifests (projects/*.json) via native Rust CLI"
	@echo "  make reproduce       Execute deterministic engines & compute repeatable release verification hash"
	@echo "  make run-swarm       Run a live 4-node zero-cost CPU native Rust swarm (1 auditor + 3 verifiers) against HUB_URL"
	@echo "  make docker-up       Build and start local zero-Python native Rust Docker container on port 8000"
	@echo "  make docker-vps      Pull and start Option B VPS stack (docker-compose.prod.yml, DEPLOY_PROFILE=tunnel|tls)"
	@echo "  make docker-prod     Build and start legacy self-hosted Hub + Caddy automatic HTTPS (aiwatchdogs.in)"

install:
	cargo fetch --locked
	cd web && npm ci

build:
	cargo build --release --locked --workspace
	cd web && npm run build

dev-hub:
	cargo run --bin aiwatchdogs-hub -- --host 127.0.0.1 --port 8000

dev-web:
	cd web && npm run dev

dev:
	@echo "Starting native Rust Hub (http://127.0.0.1:8000) and Vite Dashboard (http://127.0.0.1:5173)..."
	@bash -c ' \
		set -m; \
		HUB_PID=""; WEB_PID=""; \
		kill_tree() { \
			local pid="$$1"; \
			[ -n "$$pid" ] || return 0; \
			kill -TERM -- "-$$pid" 2>/dev/null || true; \
			pkill -TERM -P "$$pid" 2>/dev/null || true; \
			kill -TERM "$$pid" 2>/dev/null || true; \
		}; \
		cleanup() { \
			kill_tree "$$HUB_PID"; \
			kill_tree "$$WEB_PID"; \
			wait "$$HUB_PID" "$$WEB_PID" 2>/dev/null || true; \
		}; \
		trap "cleanup; exit 130" INT; \
		trap "cleanup; exit 143" TERM; \
		trap "cleanup" EXIT; \
		cargo run --bin aiwatchdogs-hub -- --host 127.0.0.1 --port 8000 & HUB_PID=$$!; \
		(cd web && npm run dev) & WEB_PID=$$!; \
		wait'

build-web:
	cd web && npm run build

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# Matches CI debug profile (preserving overflow checks and debug_assert!) + --locked + rustfmt gate.
test:
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo clippy --locked -p aiwatchdogs-hub --no-default-features --all-targets -- -D warnings
	cargo test --locked --workspace
	cargo test --locked -p aiwatchdogs-hub --no-default-features --lib
	python3 -m unittest ops/test_migrations.py
	python3 -m unittest discover -s ops/tests -p 'test_*.py'
	python3 -m unittest audits/2026-12-02-ub1-p1/test_apply_corrections.py
	cd web && npm test && npx tsc -p tsconfig.app.json --noEmit && npx tsc -p tsconfig.node.json --noEmit && npm run build

test-release:
	cargo test --locked --workspace --release

coverage:
	cd web && node --test --experimental-test-coverage tests/*.test.mjs
	@if command -v cargo-llvm-cov >/dev/null 2>&1; then \
		cargo llvm-cov --locked --workspace --summary-only; \
	else \
		echo "cargo-llvm-cov not installed; install with 'cargo install --locked cargo-llvm-cov' to collect Rust coverage locally."; \
	fi

define DOCKERFILE_POLICY_PY
import re, shlex, sys

DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$$")

def logical_lines(text: str) -> list[str]:
    out, buf = [], ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            out.append(buf.strip())
            buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out

for df in ("Dockerfile", "Dockerfile.vercel", "Dockerfile.vps"):
    lines = logical_lines(open(df, encoding="utf-8").read())
    stages, stage_names = [], set()
    for line in lines:
        parts = shlex.split(line)
        if not parts:
            continue
        instr, rest = parts[0].upper(), parts[1:]
        if instr == "FROM":
            idx = 0
            while idx < len(rest) and rest[idx].startswith("--"):
                idx += 1
            if idx >= len(rest):
                raise SystemExit(f"ERROR: {df} malformed FROM: {line}")
            img = rest[idx]
            alias = rest[idx + 2] if (idx + 2 < len(rest) and rest[idx + 1].upper() == "AS") else None
            if ":latest" in img.lower():
                raise SystemExit(f"ERROR: {df} uses mutable :latest: {line}")
            if "python" in img.lower():
                raise SystemExit(f"ERROR: {df} uses prohibited Python base image: {line}")
            if img not in stage_names and not DIGEST_RE.match(img):
                raise SystemExit(f"ERROR: {df} FROM not pinned by @sha256 digest: {line}")
            if alias:
                stage_names.add(alias)
            stages.append({"image": img, "alias": alias, "final_user": None})
        elif instr == "COPY":
            args = [a for a in rest if not a.startswith("--")]
            if any(a == "datasets" or a.startswith("datasets/") or "/datasets/" in a for a in args[:-1]):
                raise SystemExit(f"ERROR: {df} copies prohibited datasets/ path: {line}")
        elif instr == "USER":
            if not stages or not rest:
                raise SystemExit(f"ERROR: {df} invalid USER: {line}")
            stages[-1]["final_user"] = rest[0]
    if not stages or stages[-1]["final_user"] != "aiwatchdogs":
        got = stages[-1]["final_user"] if stages else None
        raise SystemExit(f"ERROR: {df} final stage must end with USER aiwatchdogs (got {got!r})")
print("Dockerfile policy checks OK (Dockerfile, Dockerfile.vercel, Dockerfile.vps)")
endef
export DOCKERFILE_POLICY_PY

define ANNOUNCE_TEST_PY
import json, os, shutil, stat, subprocess, tempfile, yaml

wf = yaml.safe_load(open(".github/workflows/announce-live-prs.yml", encoding="utf-8"))
script = wf["jobs"]["announce"]["steps"][0]["run"]
tmp = tempfile.mkdtemp(prefix="announce-test-")
try:
    spath = os.path.join(tmp, "announce.sh")
    with open(spath, "w", encoding="utf-8") as fh:
        fh.write("#!/usr/bin/env bash\n" + script)
    subprocess.run(["bash", "-n", spath], check=True)
    if shutil.which("shellcheck"):
        subprocess.run(["shellcheck", "-s", "bash", spath], check=True)
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir)
    gh_path = os.path.join(bindir, "gh")
    with open(gh_path, "w", encoding="utf-8") as fh:
        fh.write(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, subprocess\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == 'api'\n"
            "if len(args) >= 4 and args[1] == '-X' and args[2] == 'POST' and '/statuses/' in args[3]:\n"
            "    ep = args[3]\n"
            "    target_sha = ep.rsplit('/statuses/', 1)[1]\n"
            "    if len(target_sha) != 40:\n"
            "        sys.stderr.write(f'HTTP 422: POST /statuses requires 40-char SHA, got {target_sha!r}\\n')\n"
            "        sys.exit(1)\n"
            "    fields = {}\n"
            "    i = 4\n"
            "    while i < len(args):\n"
            "        if args[i] == '-f' and i + 1 < len(args):\n"
            "            k, _, v = args[i + 1].partition('=')\n"
            "            fields[k] = v\n"
            "            i += 2\n"
            "        else:\n"
            "            i += 1\n"
            "    out_path = os.environ['MOCK_STATUS_POSTS']\n"
            "    records = json.load(open(out_path, encoding='utf-8')) if os.path.exists(out_path) else []\n"
            "    records.append({'sha': target_sha, **fields})\n"
            "    with open(out_path, 'w', encoding='utf-8') as out:\n"
            "        json.dump(records, out)\n"
            "    sys.stdout.write(json.dumps({'id': len(records), **fields}))\n"
            "    sys.exit(0)\n"
            "slurp = '--slurp' in args\n"
            "paginate = '--paginate' in args\n"
            "ep = None\n"
            "i = 1\n"
            "while i < len(args):\n"
            "    if args[i] in ('--paginate', '--slurp'):\n"
            "        i += 1\n"
            "    elif args[i] == '--jq':\n"
            "        i += 2\n"
            "    elif not args[i].startswith('-'):\n"
            "        ep = args[i]\n"
            "        break\n"
            "    else:\n"
            "        i += 1\n"
            "assert ep is not None, f'no endpoint in {args}'\n"
            "if '/statuses' in ep:\n"
            "    target_sha = ep.split('/commits/', 1)[1].split('/statuses', 1)[0]\n"
            "    pages_env = os.environ.get('MOCK_STATUSES_PAGES', '')\n"
            "    if pages_env:\n"
            "        pages = json.loads(pages_env)\n"
            "    else:\n"
            "        by_sha = json.loads(os.environ.get('MOCK_STATUSES_BY_SHA', '{}'))\n"
            "        pages = [list(by_sha.get(target_sha, json.loads(os.environ['MOCK_STATUSES'])))]\n"
            "    out_path = os.environ.get('MOCK_STATUS_POSTS', '')\n"
            "    if out_path and os.path.exists(out_path):\n"
            "        extra = []\n"
            "        for rec in json.load(open(out_path, encoding='utf-8')):\n"
            "            if rec['sha'] == target_sha:\n"
            "                extra.append({'context': rec.get('context'), 'state': rec.get('state'), 'created_at': '2026-12-03T10:10:00Z', 'id': 999, 'creator': {'login': 'github-actions[bot]'}})\n"
            "        if extra:\n"
            "            pages[-1].extend(extra)\n"
            "    if paginate and slurp:\n"
            "        raw = json.dumps(pages)\n"
            "    else:\n"
            "        raw = json.dumps([item for page in pages for item in page])\n"
            "elif '/compare/' in ep: raw = os.environ['MOCK_COMPARE']\n"
            "elif '/pulls' in ep: raw = os.environ['MOCK_PULLS']\n"
            "elif '/commits/' in ep:\n"
            "    short_ref = ep.rsplit('/commits/', 1)[1].lower()\n"
            "    resolved = json.loads(os.environ.get('MOCK_COMMITS', '{}')).get(short_ref, '')\n"
            "    if not resolved:\n"
            "        sys.stderr.write(f'HTTP 404: unknown commit {short_ref!r}\\n')\n"
            "        sys.exit(1)\n"
            "    raw = json.dumps({'sha': resolved})\n"
            "else: raise SystemExit(f'unexpected endpoint {ep}')\n"
            "if '--jq' in args:\n"
            "    q = args[args.index('--jq') + 1]\n"
            "    subprocess.run(['jq', '-r', q], input=raw, text=True, check=True)\n"
            "else:\n"
            "    sys.stdout.write(raw)\n"
        )
    os.chmod(gh_path, stat.S_IRWXU)
    curl_path = os.path.join(bindir, "curl")
    with open(curl_path, "w", encoding="utf-8") as fh:
        fh.write(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "if os.environ.get('MOCK_CURL_FAIL') == '1':\n"
            "    sys.stderr.write('simulated webhook failure\\n')\n"
            "    sys.exit(22)\n"
            "with open(os.environ['MOCK_CURL_ARGS'], 'w', encoding='utf-8') as af:\n"
            "    json.dump(sys.argv[1:], af)\n"
            "with open(os.environ['MOCK_CURL_OUT'], 'w', encoding='utf-8') as out:\n"
            "    out.write(sys.stdin.read())\n"
        )
    os.chmod(curl_path, stat.S_IRWXU)
    sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    sha2 = "b2c3d4e5f60718293a4b5c6d7e8f901234567890"
    valid_webhook = "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-"

    def run_case(name, extra_env, expect_rc=0, expect_posted=False, shared_posts_file=None):
        out_f = os.path.join(tmp, f"curl-{name}.json")
        args_f = os.path.join(tmp, f"curl-args-{name}.json")
        posts_f = shared_posts_file or os.path.join(tmp, f"status-posts-{name}.json")
        for fpath in (out_f, args_f):
            if os.path.exists(fpath):
                os.remove(fpath)
        if not shared_posts_file and os.path.exists(posts_f):
            os.remove(posts_f)
        env = dict(os.environ)
        env.update({
            "PATH": bindir + ":" + env.get("PATH", ""),
            "WEBHOOK": valid_webhook,
            "GH_TOKEN": "tok",
            "REPO": "aiwatchdogsindia/aiwatchdogs.in",
            "EVENT_NAME": "workflow_run",
            "WORKFLOW_RUN_SHA": sha,
            "STATUS_SHA": sha,
            "INPUT_SHA": "",
            "HEAD_SHA": sha,
            "GITHUB_RUN_ID": "101",
            "MOCK_CURL_OUT": out_f,
            "MOCK_CURL_ARGS": args_f,
            "MOCK_STATUS_POSTS": posts_f,
            "MOCK_STATUSES": json.dumps([
                {"context": "deploy/vps", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 1, "creator": {"login": "github-actions[bot]"}}
            ]),
            "MOCK_COMPARE": json.dumps({"status": "identical", "behind_by": 0}),
            "MOCK_PULLS": json.dumps([
                {"number": 42, "title": "feat: add audit check", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/42", "merged_at": "2026-12-03T09:59:00Z", "base": {"ref": "main"}, "user": {"login": "civicdev"}}
            ]),
        })
        env.update(extra_env)
        res = subprocess.run(["bash", spath], env=env, capture_output=True, text=True)
        assert res.returncode == expect_rc, f"{name}: rc={res.returncode} != {expect_rc} out={res.stdout} err={res.stderr}"
        posted = os.path.exists(out_f)
        assert posted == expect_posted, f"{name}: posted={posted} != {expect_posted} out={res.stdout} err={res.stderr}"
        if posted:
            cargs = json.load(open(args_f, encoding="utf-8"))
            assert "--max-time" in cargs and cargs[cargs.index("--max-time") + 1] == "15", cargs
        return json.loads(open(out_f, encoding="utf-8").read()) if posted else None

    # 1. Early no-op exit 0 (empty webhook) must NOT record discord/announced, allowing later retry.
    noop_posts = os.path.join(tmp, "noop-posts.json")
    run_case("empty_webhook", {"WEBHOOK": ""}, 0, False, shared_posts_file=noop_posts)
    assert not os.path.exists(noop_posts)
    run_case("retry_after_empty_webhook", {}, 0, True, shared_posts_file=noop_posts)

    # 2. Invalid webhook URL fails closed.
    run_case("invalid_webhook_url", {"WEBHOOK": "https://evil.example/hook"}, 1, False)

    # 3. Invalid SHA fails fast.
    run_case("invalid_sha", {"EVENT_NAME": "status", "STATUS_SHA": "not-a-sha!"}, 1, False)

    # 4. Stale deploy/vps success followed by failure is skipped without recording discord/announced.
    run_case("stale_success_then_fail", {"MOCK_STATUSES": json.dumps([
        {"context": "deploy/vps", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 1, "creator": {"login": "github-actions[bot]"}},
        {"context": "deploy/vps", "state": "failure", "created_at": "2026-12-07T10:05:00Z", "id": 2, "creator": {"login": "github-actions[bot]"}},
    ])}, 0, False)

    # 5. Failed Discord delivery must NOT write discord/announced, so redeploy retries cleanly.
    retry_posts = os.path.join(tmp, "retry-posts.json")
    run_case("failed_discord_delivery", {"MOCK_CURL_FAIL": "1"}, 22, False, shared_posts_file=retry_posts)
    assert not os.path.exists(retry_posts)
    run_case("redeploy_after_prior_failed_run", {}, 0, True, shared_posts_file=retry_posts)

    # 6. Redeploy of already-announced commit (discord/announced=success) is deduplicated.
    run_case("duplicate_after_prior_announced_status", {}, 0, False, shared_posts_file=retry_posts)

    # 7. Rapid merge: SHA1 announced while HEAD_SHA=SHA2 must NOT suppress SHA2!
    rapid_posts = os.path.join(tmp, "rapid-posts.json")
    run_case("rapid_merge_sha1", {
        "WORKFLOW_RUN_SHA": sha,
        "HEAD_SHA": sha2,
        "MOCK_COMPARE": json.dumps({"status": "behind", "behind_by": 1}),
    }, 0, True, shared_posts_file=rapid_posts)
    run_case("rapid_merge_sha2", {
        "WORKFLOW_RUN_SHA": sha2,
        "HEAD_SHA": sha2,
        "MOCK_COMPARE": json.dumps({"status": "identical", "behind_by": 0}),
    }, 0, True, shared_posts_file=rapid_posts)
    run_case("rapid_merge_sha1_redeploy_dedup", {
        "WORKFLOW_RUN_SHA": sha,
        "HEAD_SHA": sha2,
        "MOCK_COMPARE": json.dumps({"status": "behind", "behind_by": 1}),
    }, 0, False, shared_posts_file=rapid_posts)

    # 8. Commit too far behind main is skipped.
    run_case("too_far_behind", {"MOCK_COMPARE": json.dumps({"status": "behind", "behind_by": 11})}, 0, False)

    # 9. Changelog bot PR is skipped.
    run_case("changelog_bot_skip", {"MOCK_PULLS": json.dumps([
        {"number": 43, "title": "chore(changelog): sync", "html_url": "https://example/43", "merged_at": "2026-12-03T09:59:00Z", "base": {"ref": "main"}, "user": {"login": "github-actions[bot]"}},
    ])}, 0, False)

    # 10. Option B VPS workflow_run with pending -> success deploy/vps status succeeds and deduplicates cleanly.
    vps_posts = os.path.join(tmp, "vps-posts.json")
    vps_payload = run_case("vps_workflow_run_success", {
        "EVENT_NAME": "workflow_run",
        "WORKFLOW_RUN_SHA": sha,
        "MOCK_STATUSES": json.dumps([
            {"context": "deploy/vps", "state": "pending", "created_at": "2026-12-07T09:58:00Z", "id": 9, "creator": {"login": "github-actions[bot]"}},
            {"context": "deploy/vps", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 10, "creator": {"login": "github-actions[bot]"}},
        ]),
    }, 0, True, shared_posts_file=vps_posts)
    assert vps_payload["allowed_mentions"] == {"parse": []} and "#42 feat: add audit check" in vps_payload["content"], vps_payload
    run_case("vps_workflow_run_dedup", {
        "EVENT_NAME": "workflow_run",
        "WORKFLOW_RUN_SHA": sha,
        "MOCK_STATUSES": json.dumps([
            {"context": "deploy/vps", "state": "pending", "created_at": "2026-12-07T09:58:00Z", "id": 9, "creator": {"login": "github-actions[bot]"}},
            {"context": "deploy/vps", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 10, "creator": {"login": "github-actions[bot]"}},
        ]),
    }, 0, False, shared_posts_file=vps_posts)

    # 11. VB2-AWD-H03: Legacy Vercel=success alone (no deploy/vps), with deploy/vps=pending, or
    #     with deploy/vps=failure must NEVER announce on Discord (deploy/vps is strictly authoritative).
    run_case("vercel_only_never_announces", {
        "EVENT_NAME": "status",
        "MOCK_STATUSES": json.dumps([
            {"context": "Vercel", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 1, "creator": {"login": "vercel[bot]"}},
        ]),
    }, 0, False)
    run_case("vps_pending_blocks_vercel_success", {
        "EVENT_NAME": "status",
        "MOCK_STATUSES": json.dumps([
            {"context": "deploy/vps", "state": "pending", "created_at": "2026-12-07T09:59:00Z", "id": 1, "creator": {"login": "github-actions[bot]"}},
            {"context": "Vercel", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 2, "creator": {"login": "vercel[bot]"}},
        ]),
    }, 0, False)
    run_case("vps_failure_blocks_vercel_success", {
        "EVENT_NAME": "workflow_run",
        "MOCK_STATUSES": json.dumps([
            {"context": "Vercel", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 1, "creator": {"login": "vercel[bot]"}},
            {"context": "deploy/vps", "state": "failure", "created_at": "2026-12-07T10:01:00Z", "id": 2, "creator": {"login": "github-actions[bot]"}},
        ]),
    }, 0, False)
    run_case("spoofed_deploy_vps_creator_rejected", {
        "EVENT_NAME": "status",
        "MOCK_STATUSES": json.dumps([
            {"context": "deploy/vps", "state": "success", "created_at": "2026-12-07T10:00:00Z", "id": 1, "creator": {"login": "untrusted-user"}},
        ]),
    }, 0, False)

    # 12. Multi-page paginated /statuses response locates deploy/vps success on page 2.
    run_case("paginated_statuses_page2", {
        "EVENT_NAME": "workflow_run",
        "MOCK_STATUSES_PAGES": json.dumps([
            [{"context": "ci/check", "state": "success", "created_at": "2026-12-07T09:50:00Z", "id": 1, "creator": {"login": "github-actions[bot]"}}],
            [{"context": "deploy/vps", "state": "success", "created_at": "2026-12-07T10:05:00Z", "id": 2, "creator": {"login": "github-actions[bot]"}}],
        ]),
    }, 0, True)

    # 13. Valid deploy/vps status event posts payload with allowed_mentions=[] and records discord/announced on SHA.
    valid_posts = os.path.join(tmp, "valid-posts.json")
    payload = run_case("valid_announce", {"EVENT_NAME": "status"}, 0, True, shared_posts_file=valid_posts)
    assert payload["allowed_mentions"] == {"parse": []} and "#42 feat: add audit check" in payload["content"], payload
    status_posts = json.load(open(valid_posts, encoding="utf-8"))
    assert len(status_posts) == 1 and status_posts[0]["sha"] == sha and status_posts[0]["context"] == "discord/announced" and status_posts[0]["state"] == "success", status_posts
    # 14. OPS-07: workflow_dispatch with short SHA resolves to full 40-char lowercase SHA before POST /statuses.
    short_posts = os.path.join(tmp, "short-sha-posts.json")
    short_payload = run_case(
        "workflow_dispatch_short_sha",
        {
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_SHA": sha[:7].upper(),
            "MOCK_COMMITS": json.dumps({sha[:7]: sha}),
        },
        0,
        True,
        shared_posts_file=short_posts,
    )
    assert short_payload is not None and "#42 feat: add audit check" in short_payload["content"], short_payload
    short_status_posts = json.load(open(short_posts, encoding="utf-8"))
    assert len(short_status_posts) == 1 and short_status_posts[0]["sha"] == sha, short_status_posts
    # Also assert workflow `if:` no longer allows legacy Vercel status events.
    if_expr = str(wf["jobs"]["announce"]["if"])
    assert "Vercel" not in if_expr and "vercel[bot]" not in if_expr, if_expr
    print("announce-live-prs.yml tests OK (21/21 cases passed)")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
endef
export ANNOUNCE_TEST_PY

test-workflows:
	@python3 -c 'import glob, yaml; files = sorted(glob.glob(".github/workflows/*.yml") + [".github/dependabot.yml", "docker-compose.yml", "docker-compose.prod.yml", "ops/litestream.yml"]); [yaml.safe_load(open(f, encoding="utf-8")) for f in files]; print(f"YAML syntax OK ({len(files)} files)")'
	@python3 -c "$$DOCKERFILE_POLICY_PY"
	@bash -n ops/*.sh && echo "Ops shell syntax OK (ops/*.sh)"
	@python3 -m py_compile ops/migrate-neon-to-sqlite.py ops/rollback-sqlite-to-neon.py ops/test_migrations.py ops/tests/*.py && echo "Ops Python compile OK"
	@python3 -m unittest ops/test_migrations.py
	@python3 -m unittest discover -s ops/tests -p 'test_*.py' -v
	@python3 -c "$$ANNOUNCE_TEST_PY"
	@if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then \
		docker compose config -q && \
		docker compose --profile tls config -q && \
		docker compose -f docker-compose.yml -f docker-compose.prod.yml config -q && \
		docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tls config -q && \
		docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tunnel config -q && \
		echo "Docker Compose (default, --profile tls & Option B prod overlays) config OK"; \
	fi

validate:
	cargo run --release --locked --bin aiwatchdogs -- project validate

reproduce:
	cargo run --release --locked --bin aiwatchdogs -- reproduce

run-swarm:
	@echo "Running live 3-node zero-cost CPU native Rust contributor swarm against $(HUB_URL)..."
	@echo "(Audits real queued Government of India datasets and promotes leads via 2-of-2 peer quorum — 3 AI agents in total)"
	@set -e; \
		TMP_DIR=$$(mktemp -d); \
		RUN_SUFFIX=$$(od -An -tx1 -N3 /dev/urandom | tr -d ' \n'); \
		trap 'rm -rf "$$TMP_DIR"' EXIT; \
		echo "--> [Node 1/3] auditor-alpha-$${RUN_SUFFIX}: claiming real Government of India anomaly_scan tasks..."; \
		AIWATCHDOGS_API_TOKEN="" AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/auditor-alpha.json" \
			cargo run --release --locked --bin aiwatchdogs -- join --non-interactive --yes --hub "$(HUB_URL)" --handle "auditor-alpha-$${RUN_SUFFIX}" --coding-agent "Claude Code" --coding-agent-model "claude-sonnet-4-6" --provider rule-engine --mode investigate --max-tasks 2; \
		echo "--> [Node 2/3] verifier-beta-$${RUN_SUFFIX}: independent peer verification pass 1..."; \
		AIWATCHDOGS_API_TOKEN="" AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-beta.json" \
			cargo run --release --locked --bin aiwatchdogs -- join --non-interactive --yes --hub "$(HUB_URL)" --handle "verifier-beta-$${RUN_SUFFIX}" --coding-agent "Codex" --coding-agent-model "gpt-5.4" --provider rule-engine --mode verify --max-tasks 2; \
		echo "--> [Node 3/3] verifier-gamma-$${RUN_SUFFIX}: independent peer verification pass 2 (quorum promotion — 3 AI agents total)..."; \
		AIWATCHDOGS_API_TOKEN="" AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-gamma.json" \
			cargo run --release --locked --bin aiwatchdogs -- join --non-interactive --yes --hub "$(HUB_URL)" --handle "verifier-gamma-$${RUN_SUFFIX}" --coding-agent "Gemini CLI" --coding-agent-model "gemini-3-flash" --provider rule-engine --mode verify --max-tasks 2

docker-up:
	docker compose up --build

docker-vps:
	@ENV_ARGS="--env-file .env"; [ -f .env.release ] && ENV_ARGS="$$ENV_ARGS --env-file .env.release"; \
		docker compose $$ENV_ARGS -f docker-compose.yml -f docker-compose.prod.yml --profile $(DEPLOY_PROFILE) pull && \
		docker compose $$ENV_ARGS -f docker-compose.yml -f docker-compose.prod.yml --profile $(DEPLOY_PROFILE) up -d --remove-orphans --wait

docker-prod:
	docker compose --profile tls up --build -d
