.PHONY: help install build dev dev-hub dev-web build-web fmt fmt-check test test-release coverage test-workflows validate reproduce run-swarm docker-up docker-prod

HUB_URL ?= http://127.0.0.1:8000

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
	@echo "  make test            Run rustfmt check, Clippy (-D warnings), debug Rust tests (matching CI), editorial correction tests, web tests, tsc, and Vite build"
	@echo "  make test-release    Run Rust workspace tests in --release profile"
	@echo "  make coverage        Run Web Node test coverage and (when installed) Rust cargo-llvm-cov summary"
	@echo "  make test-workflows  Validate workflow/Compose YAML, Dockerfile policy checks, and announce-live-prs.yml tests"
	@echo "  make validate        Validate all project manifests (projects/*.json) via native Rust CLI"
	@echo "  make reproduce       Execute deterministic engines & compute repeatable release verification hash"
	@echo "  make run-swarm       Run a live 4-node zero-cost CPU native Rust swarm (1 auditor + 3 verifiers) against HUB_URL"
	@echo "  make docker-up       Build and start local zero-Python native Rust Docker container on port 8000"
	@echo "  make docker-prod     Build and start native Rust Hub + Caddy automatic HTTPS (aiwatchdogs.in)"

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
	@HUB_PID=""; WEB_PID=""; \
		cleanup() { \
			[ -n "$$HUB_PID" ] && kill "$$HUB_PID" 2>/dev/null || true; \
			[ -n "$$WEB_PID" ] && kill "$$WEB_PID" 2>/dev/null || true; \
		}; \
		trap 'cleanup; exit 130' INT; \
		trap 'cleanup; exit 143' TERM; \
		trap 'cleanup' EXIT; \
		cargo run --bin aiwatchdogs-hub -- --host 127.0.0.1 --port 8000 & HUB_PID=$$!; \
		(cd web && npm run dev) & WEB_PID=$$!; \
		wait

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
	cargo test --locked --workspace
	python3 -m unittest audits/2026-12-02-ub1-p1/test_apply_corrections.py
	cd web && npm test && npx tsc --noEmit && npm run build

test-release:
	cargo test --locked --workspace --release

coverage:
	cd web && node --test --experimental-test-coverage tests/*.test.mjs
	@if command -v cargo-llvm-cov >/dev/null 2>&1; then \
		cargo llvm-cov --locked --workspace --summary-only; \
	else \
		echo "cargo-llvm-cov not installed; install with 'cargo install --locked cargo-llvm-cov' to collect Rust coverage locally."; \
	fi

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
            "import os, sys, subprocess\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == 'api'\n"
            "ep = args[1]\n"
            "if '/statuses' in ep: raw = os.environ['MOCK_STATUSES']\n"
            "elif '/compare/' in ep: raw = os.environ['MOCK_COMPARE']\n"
            "elif '/actions/workflows/' in ep: raw = os.environ['MOCK_RUNS']\n"
            "elif '/pulls' in ep: raw = os.environ['MOCK_PULLS']\n"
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
            "import os, sys\n"
            "with open(os.environ['MOCK_CURL_OUT'], 'w', encoding='utf-8') as out:\n"
            "    out.write(sys.stdin.read())\n"
        )
    os.chmod(curl_path, stat.S_IRWXU)
    sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    def run_case(name, extra_env, expect_rc=0, expect_posted=False):
        out_f = os.path.join(tmp, f"curl-{name}.json")
        if os.path.exists(out_f):
            os.remove(out_f)
        env = dict(os.environ)
        env.update({
            "PATH": bindir + ":" + env.get("PATH", ""),
            "WEBHOOK": "https://discord.example/hook",
            "GH_TOKEN": "tok",
            "REPO": "aiwatchdogsindia/aiwatchdogs.in",
            "EVENT_NAME": "status",
            "STATUS_SHA": sha,
            "INPUT_SHA": "",
            "HEAD_SHA": sha,
            "GITHUB_RUN_ID": "101",
            "MOCK_CURL_OUT": out_f,
            "MOCK_STATUSES": json.dumps([
                {"context": "Vercel", "state": "success", "created_at": "2026-12-03T10:00:00Z", "id": 1, "creator": {"login": "vercel[bot]"}}
            ]),
            "MOCK_COMPARE": json.dumps({"status": "identical", "behind_by": 0}),
            "MOCK_RUNS": json.dumps({"workflow_runs": []}),
            "MOCK_PULLS": json.dumps([
                {"number": 42, "title": "feat: add audit check", "html_url": "https://github.com/aiwatchdogsindia/aiwatchdogs.in/pull/42", "merged_at": "2026-12-03T09:59:00Z", "base": {"ref": "main"}, "user": {"login": "civicdev"}}
            ]),
        })
        env.update(extra_env)
        res = subprocess.run(["bash", spath], env=env, capture_output=True, text=True)
        assert res.returncode == expect_rc, f"{name}: rc={res.returncode} != {expect_rc} out={res.stdout} err={res.stderr}"
        posted = os.path.exists(out_f)
        assert posted == expect_posted, f"{name}: posted={posted} != {expect_posted} out={res.stdout}"
        return json.loads(open(out_f, encoding="utf-8").read()) if posted else None

    run_case("empty_webhook", {"WEBHOOK": ""}, 0, False)
    run_case("invalid_sha", {"STATUS_SHA": "not-a-sha!"}, 1, False)
    run_case("stale_success_then_fail", {"MOCK_STATUSES": json.dumps([
        {"context": "Vercel", "state": "success", "created_at": "2026-12-03T10:00:00Z", "id": 1, "creator": {"login": "vercel[bot]"}},
        {"context": "Vercel", "state": "failure", "created_at": "2026-12-03T10:05:00Z", "id": 2, "creator": {"login": "vercel[bot]"}},
    ])}, 0, False)
    run_case("redeploy_after_prior_failed_run", {
        "MOCK_STATUSES": json.dumps([
            {"context": "Vercel", "state": "success", "created_at": "2026-12-03T10:00:00Z", "id": 1, "creator": {"login": "vercel[bot]"}},
            {"context": "Vercel", "state": "success", "created_at": "2026-12-03T10:05:00Z", "id": 2, "creator": {"login": "vercel[bot]"}},
        ]),
        "MOCK_RUNS": json.dumps({"workflow_runs": [{"id": 100, "conclusion": "failure"}]}),
    }, 0, True)
    run_case("duplicate_after_prior_succeeded_run", {
        "MOCK_STATUSES": json.dumps([
            {"context": "Vercel", "state": "success", "created_at": "2026-12-03T10:00:00Z", "id": 1, "creator": {"login": "vercel[bot]"}},
            {"context": "Vercel", "state": "success", "created_at": "2026-12-03T10:05:00Z", "id": 2, "creator": {"login": "vercel[bot]"}},
        ]),
        "MOCK_RUNS": json.dumps({"workflow_runs": [{"id": 100, "conclusion": "success"}]}),
    }, 0, False)
    run_case("current_run_id_ignored_in_dedupe", {
        "GITHUB_RUN_ID": "101",
        "MOCK_RUNS": json.dumps({"workflow_runs": [{"id": 101, "conclusion": "success"}]}),
    }, 0, True)
    run_case("too_far_behind", {"MOCK_COMPARE": json.dumps({"status": "behind", "behind_by": 11})}, 0, False)
    run_case("changelog_bot_skip", {"MOCK_PULLS": json.dumps([
        {"number": 43, "title": "chore(changelog): sync", "html_url": "https://example/43", "merged_at": "2026-12-03T09:59:00Z", "base": {"ref": "main"}, "user": {"login": "github-actions[bot]"}},
    ])}, 0, False)
    payload = run_case("valid_announce", {}, 0, True)
    assert payload["allowed_mentions"] == {"parse": []} and "#42 feat: add audit check" in payload["content"], payload
    print("announce-live-prs.yml tests OK (9/9 cases passed)")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
endef
export ANNOUNCE_TEST_PY

test-workflows:
	@python3 -c 'import glob, yaml; files = sorted(glob.glob(".github/workflows/*.yml") + [".github/dependabot.yml", "docker-compose.yml"]); [yaml.safe_load(open(f, encoding="utf-8")) for f in files]; print(f"YAML syntax OK ({len(files)} files)")'
	@bash -euo pipefail -c ' \
		for df in Dockerfile Dockerfile.vercel; do \
			if grep -En "^FROM[[:space:]]+.*:latest([[:space:]]|$$)" "$$df"; then echo "ERROR: $$df uses :latest" >&2; exit 1; fi; \
			if grep -Ein "^FROM[[:space:]]+.*python" "$$df"; then echo "ERROR: $$df uses python" >&2; exit 1; fi; \
			if grep -En "COPY[[:space:]]+datasets/" "$$df"; then echo "ERROR: $$df copies datasets/" >&2; exit 1; fi; \
			while IFS= read -r line; do \
				if ! printf "%s\n" "$$line" | grep -Eq "^FROM[[:space:]]+[^[:space:]]+@sha256:[0-9a-f]{64}([[:space:]]+AS[[:space:]]+[A-Za-z0-9._-]+)?$$"; then \
					echo "ERROR: $$df FROM not pinned by digest: $$line" >&2; exit 1; \
				fi; \
			done < <(grep -E "^FROM[[:space:]]+" "$$df"); \
			grep -Eq "^USER[[:space:]]+aiwatchdogs$$" "$$df" || { echo "ERROR: $$df missing USER aiwatchdogs" >&2; exit 1; }; \
		done; \
		echo "Dockerfile policy checks OK" \
	'
	@python3 -c "$$ANNOUNCE_TEST_PY"

validate:
	cargo run --release --locked --bin aiwatchdogs -- project validate

reproduce:
	cargo run --release --locked --bin aiwatchdogs -- reproduce

run-swarm:
	@echo "Running live 4-node zero-cost CPU native Rust contributor swarm against $(HUB_URL)..."
	@echo "(Audits real queued Government of India datasets and promotes leads via 3-of-3 peer quorum)"
	@set -e; \
		TMP_DIR=$$(mktemp -d); \
		RUN_SUFFIX=$$(od -An -tx1 -N3 /dev/urandom | tr -d ' \n'); \
		trap 'rm -rf "$$TMP_DIR"' EXIT; \
		echo "--> [Node 1/4] auditor-alpha-$${RUN_SUFFIX}: claiming real Government of India anomaly_scan tasks..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/auditor-alpha.json" \
			cargo run --release --bin aiwatchdogs -- run --hub "$(HUB_URL)" --handle "auditor-alpha-$${RUN_SUFFIX}" --coding-agent "Claude Code" --coding-agent-model "claude-sonnet-4-6" --provider rule-engine --mode investigate --max-tasks 2; \
		echo "--> [Node 2/4] verifier-beta-$${RUN_SUFFIX}: independent peer verification pass 1..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-beta.json" \
			cargo run --release --bin aiwatchdogs -- run --hub "$(HUB_URL)" --handle "verifier-beta-$${RUN_SUFFIX}" --coding-agent "Codex" --coding-agent-model "gpt-5.4" --provider rule-engine --mode verify --max-tasks 2; \
		echo "--> [Node 3/4] verifier-gamma-$${RUN_SUFFIX}: independent peer verification pass 2..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-gamma.json" \
			cargo run --release --bin aiwatchdogs -- run --hub "$(HUB_URL)" --handle "verifier-gamma-$${RUN_SUFFIX}" --coding-agent "Gemini CLI" --coding-agent-model "gemini-3-flash" --provider rule-engine --mode verify --max-tasks 2; \
		echo "--> [Node 4/4] verifier-delta-$${RUN_SUFFIX}: independent peer verification pass 3 (quorum promotion)..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-delta.json" \
			cargo run --release --bin aiwatchdogs -- run --hub "$(HUB_URL)" --handle "verifier-delta-$${RUN_SUFFIX}" --coding-agent "Cursor" --coding-agent-model "composer-2" --provider rule-engine --mode verify --max-tasks 2

docker-up:
	docker compose up --build

docker-prod:
	docker compose --profile tls up --build -d
