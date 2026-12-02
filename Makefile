.PHONY: help install dev dev-hub dev-web build-web test run-swarm docker-up docker-prod

HUB_URL ?= http://127.0.0.1:8000

help:
	@echo "AI Watchdogs India (aiwatchdogs.in) — Developer Targets"
	@echo ""
	@echo "  make install      Install Python deps (uv sync --locked) and web deps (npm ci)"
	@echo "  make dev          Run Coordinator Hub (:8000) and Vite Dashboard (:5173) together"
	@echo "  make dev-hub      Run FastAPI Coordinator Hub on http://127.0.0.1:8000 (SQLite or DATABASE_URL Postgres)"
	@echo "  make dev-web      Run Vite React dev server on http://127.0.0.1:5173"
	@echo "  make build-web    Build production frontend bundle into web/dist"
	@echo "  make test         Run full Python pytest test suite via uv"
	@echo "  make run-swarm    Run a live 4-node zero-cost CPU swarm (1 auditor + 3 verifiers) against HUB_URL"
	@echo "  make docker-up    Build and start local Docker container on port 8000"
	@echo "  make docker-prod  Build and start Hub + Caddy automatic HTTPS (aiwatchdogs.in)"

install:
	uv sync --locked
	cd web && npm ci

dev-hub:
	uv run aiwatchdogs-hub

dev-web:
	cd web && npm run dev

dev:
	@echo "Starting Hub (http://127.0.0.1:8000) and Vite Dashboard (http://127.0.0.1:5173)..."
	@HUB_PID=""; WEB_PID=""; \
		cleanup() { \
			[ -n "$$HUB_PID" ] && kill "$$HUB_PID" 2>/dev/null || true; \
			[ -n "$$WEB_PID" ] && kill "$$WEB_PID" 2>/dev/null || true; \
		}; \
		trap 'cleanup; exit 130' INT; \
		trap 'cleanup; exit 143' TERM; \
		trap 'cleanup' EXIT; \
		uv run aiwatchdogs-hub & HUB_PID=$$!; \
		(cd web && npm run dev) & WEB_PID=$$!; \
		wait

build-web:
	cd web && npm run build

test:
	uv run pytest -v

run-swarm:
	@echo "Running live 4-node zero-cost CPU contributor swarm against $(HUB_URL)..."
	@echo "(Audits real queued Government of India datasets and promotes leads via 3-of-3 peer quorum)"
	@set -e; \
		TMP_DIR=$$(mktemp -d); \
		RUN_SUFFIX=$$(python3 -c 'import secrets; print(secrets.token_hex(3))'); \
		trap 'rm -rf "$$TMP_DIR"' EXIT; \
		echo "--> [Node 1/4] auditor-alpha-$${RUN_SUFFIX}: claiming real Government of India anomaly_scan tasks..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/auditor-alpha.json" \
			uv run aiwatchdogs run --hub "$(HUB_URL)" --handle "auditor-alpha-$${RUN_SUFFIX}" --coding-agent "Claude Code" --coding-agent-model "claude-sonnet-4-6" --provider rule-engine --mode investigate --max-tasks 2; \
		echo "--> [Node 2/4] verifier-beta-$${RUN_SUFFIX}: independent peer verification pass 1..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-beta.json" \
			uv run aiwatchdogs run --hub "$(HUB_URL)" --handle "verifier-beta-$${RUN_SUFFIX}" --coding-agent "Codex" --coding-agent-model "gpt-5.4" --provider rule-engine --mode verify --max-tasks 2; \
		echo "--> [Node 3/4] verifier-gamma-$${RUN_SUFFIX}: independent peer verification pass 2..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-gamma.json" \
			uv run aiwatchdogs run --hub "$(HUB_URL)" --handle "verifier-gamma-$${RUN_SUFFIX}" --coding-agent "Gemini CLI" --coding-agent-model "gemini-3-flash" --provider rule-engine --mode verify --max-tasks 2; \
		echo "--> [Node 4/4] verifier-delta-$${RUN_SUFFIX}: independent peer verification pass 3 (quorum promotion)..."; \
		AIWATCHDOGS_CONFIG_PATH="$$TMP_DIR/verifier-delta.json" \
			uv run aiwatchdogs run --hub "$(HUB_URL)" --handle "verifier-delta-$${RUN_SUFFIX}" --coding-agent "Cursor" --coding-agent-model "composer-2" --provider rule-engine --mode verify --max-tasks 2

docker-up:
	docker compose up --build

docker-prod:
	docker compose --profile tls up --build -d
