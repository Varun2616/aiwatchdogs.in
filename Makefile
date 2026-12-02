.PHONY: help install build dev dev-hub dev-web build-web test validate reproduce run-swarm docker-up docker-prod

HUB_URL ?= http://127.0.0.1:8000

help:
	@echo "AI Watchdogs India (aiwatchdogs.in) — Native Rust & Web Developer Targets"
	@echo ""
	@echo "  make install      Fetch locked Rust workspace crates (cargo fetch --locked) and web deps (npm ci)"
	@echo "  make build        Compile native Rust release binaries (aiwatchdogs-hub, aiwatchdogs) and web/dist"
	@echo "  make dev          Run native Rust Coordinator Hub (:8000) and Vite Dashboard (:5173) together"
	@echo "  make dev-hub      Run Axum + Tokio Coordinator Hub on http://127.0.0.1:8000 (SQLite WAL or DATABASE_URL Postgres)"
	@echo "  make dev-web      Run Vite React dev server on http://127.0.0.1:5173"
	@echo "  make build-web    Build production frontend bundle into web/dist"
	@echo "  make test         Run Rust release tests, Clippy (-D warnings), web tests, tsc, and Vite build"
	@echo "  make validate     Validate all project manifests (projects/*.json) via native Rust CLI"
	@echo "  make reproduce    Execute deterministic engines & compute repeatable release verification hash"
	@echo "  make run-swarm    Run a live 4-node zero-cost CPU native Rust swarm (1 auditor + 3 verifiers) against HUB_URL"
	@echo "  make docker-up    Build and start local zero-Python native Rust Docker container on port 8000"
	@echo "  make docker-prod  Build and start native Rust Hub + Caddy automatic HTTPS (aiwatchdogs.in)"

install:
	cargo fetch --locked
	cd web && npm ci

build:
	cargo build --release --workspace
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

test:
	cargo test --workspace --release && cargo clippy --workspace --all-targets -- -D warnings && cd web && npm test && npx tsc --noEmit && npm run build

validate:
	cargo run --release --bin aiwatchdogs -- project validate

reproduce:
	cargo run --release --bin aiwatchdogs -- reproduce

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
