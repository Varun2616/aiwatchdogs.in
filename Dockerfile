# Stage 1: Build the React + TypeScript + Vite dashboard
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web-builder

WORKDIR /app/web

ARG VITE_GA_MEASUREMENT_ID=""
ARG VITE_MEDIA_BASE_URL=""
ENV VITE_GA_MEASUREMENT_ID=${VITE_GA_MEASUREMENT_ID} \
    VITE_MEDIA_BASE_URL=${VITE_MEDIA_BASE_URL}

COPY web/package.json web/package-lock.json ./
RUN npm ci

COPY web/index.html web/vite.config.ts web/tsconfig.json web/tsconfig.app.json web/tsconfig.node.json ./
COPY web/src/ ./src/
COPY web/public/ ./public/
RUN npm run build

# Stage 2: Build native Rust release binaries (aiwatchdogs-hub & aiwatchdogs) with cached dependencies
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS rust-builder

WORKDIR /app

ENV CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16

COPY Cargo.toml Cargo.lock ./
COPY crates/aiwatchdogs-core/Cargo.toml crates/aiwatchdogs-core/Cargo.toml
COPY crates/aiwatchdogs-connectors/Cargo.toml crates/aiwatchdogs-connectors/Cargo.toml
COPY crates/aiwatchdogs-projects/Cargo.toml crates/aiwatchdogs-projects/Cargo.toml
COPY crates/aiwatchdogs-verifiers/Cargo.toml crates/aiwatchdogs-verifiers/Cargo.toml
COPY crates/aiwatchdogs-engines/Cargo.toml crates/aiwatchdogs-engines/Cargo.toml
COPY crates/aiwatchdogs-hub/Cargo.toml crates/aiwatchdogs-hub/Cargo.toml
COPY crates/aiwatchdogs-cli/Cargo.toml crates/aiwatchdogs-cli/Cargo.toml

RUN mkdir -p \
        crates/aiwatchdogs-core/src \
        crates/aiwatchdogs-connectors/src \
        crates/aiwatchdogs-projects/src \
        crates/aiwatchdogs-verifiers/src \
        crates/aiwatchdogs-engines/src \
        crates/aiwatchdogs-hub/src \
        crates/aiwatchdogs-cli/src \
    && : > crates/aiwatchdogs-core/src/lib.rs \
    && : > crates/aiwatchdogs-connectors/src/lib.rs \
    && : > crates/aiwatchdogs-projects/src/lib.rs \
    && : > crates/aiwatchdogs-verifiers/src/lib.rs \
    && : > crates/aiwatchdogs-engines/src/lib.rs \
    && : > crates/aiwatchdogs-hub/src/lib.rs \
    && : > crates/aiwatchdogs-cli/src/lib.rs \
    && printf 'fn main() {}\n' > crates/aiwatchdogs-hub/src/main.rs \
    && printf 'fn main() {}\n' > crates/aiwatchdogs-cli/src/main.rs \
    && cargo build --release --locked --bin aiwatchdogs-hub --bin aiwatchdogs \
    && cargo clean --release \
        -p aiwatchdogs-core \
        -p aiwatchdogs-connectors \
        -p aiwatchdogs-projects \
        -p aiwatchdogs-verifiers \
        -p aiwatchdogs-engines \
        -p aiwatchdogs-hub \
        -p aiwatchdogs-cli \
    && rm -rf crates/*/src

# Embed W1 scope membership for workers without a runtime project directory.
COPY projects/gov-in-public-information/host-scopes.json projects/gov-in-public-information/batch-*.csv ./projects/gov-in-public-information/
COPY crates/ ./crates/
RUN find crates -name '*.rs' -exec touch {} + \
    && cargo build --release --locked --bin aiwatchdogs-hub --bin aiwatchdogs \
    && /app/target/release/aiwatchdogs-hub --version | grep -q "aiwatchdogs-hub" \
    && /app/target/release/aiwatchdogs --version | grep -q "aiwatchdogs"

# Stage 3: Minimal non-root, zero-Python runtime serving native Hub + built web/dist on port 8000
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

ARG INSTALL_POPPLER=1

RUN apt-get update \
    && PACKAGES="ca-certificates curl" \
    && if [ "${INSTALL_POPPLER}" = "1" ]; then PACKAGES="${PACKAGES} poppler-utils"; fi \
    && apt-get install -y --no-install-recommends ${PACKAGES} \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV AIWATCHDOGS_ENV=production \
    AIWATCHDOGS_CACHE_DIR=/tmp/aiwatchdogs-cache \
    AIWATCHDOGS_DB_PATH=/app/data/aiwatchdogs.db \
    AIWATCHDOGS_PROJECTS_DIR=/app/projects \
    AIWATCHDOGS_WEB_DIST=/app/web/dist \
    AIWATCHDOGS_HOST=0.0.0.0 \
    AIWATCHDOGS_PORT=8000 \
    RUST_LOG=info,aiwatchdogs_hub=info,sqlx=warn

COPY --from=rust-builder --chown=root:root /app/target/release/aiwatchdogs-hub /usr/local/bin/aiwatchdogs-hub
COPY --from=rust-builder --chown=root:root /app/target/release/aiwatchdogs /usr/local/bin/aiwatchdogs
COPY --chown=root:root projects/ /app/projects/
# Prebuild the compact catalog index so read-only containers avoid cold-parsing ~100 MB of JSON on every boot.
RUN /usr/local/bin/aiwatchdogs-hub --projects-dir /app/projects --write-catalog-index
COPY --from=web-builder --chown=root:root /app/web/dist /app/web/dist
COPY --chown=root:root web/src/lib/changelog.json /app/web/dist/changelog.json
COPY --chown=root:root LICENSE THIRD_PARTY_NOTICES.md /app/

RUN groupadd --gid 1000 aiwatchdogs \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin aiwatchdogs \
    && mkdir -p /app/data \
    && chown aiwatchdogs:aiwatchdogs /app/data \
    && chmod 0700 /app/data

USER aiwatchdogs

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=300s --retries=6 \
    CMD sh -c 'curl -fsS --max-time 3 "http://127.0.0.1:${AIWATCHDOGS_PORT:-8000}/health?live=1" | grep -Eq "\"db_ok\":true.*\"status\":\"ok\"|\"status\":\"ok\".*\"db_ok\":true"'

CMD ["aiwatchdogs-hub", "--host", "0.0.0.0", "--projects-dir", "/app/projects", "--web-dist", "/app/web/dist"]
