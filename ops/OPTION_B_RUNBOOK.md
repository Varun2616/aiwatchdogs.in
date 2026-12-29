# Option B Production Runbook — Cloudflare Free + Single India NVMe VPS (`$12–$14/mo`)

This runbook deploys `aiwatchdogs.in` on **Option B**:
- **Edge CDN, WAF, DNS, Tunnel & Caching:** Cloudflare Free (`$0/mo`)
- **Static Video Media & Continuous DB Backups:** Cloudflare R2 Free (`$0/mo`: 10 GB storage, 1M Class A ops, 10M Class B ops, `$0` egress)
- **Compute & Local SQLite WAL DB:** Single 2 GB NVMe VPS in Mumbai or Bengaluru (Vultr Mumbai/BLR `$12/mo` or DigitalOcean `blr1` `$12–$14/mo`, 2 TB outbound included)
- **CI/CD & Container Registry:** GitHub Actions + GHCR Free (public MIT repository, `$0/mo`)

Every security, legal, and civic-audit invariant stays intact: `AWD_CRYPTO` secrets, IPv6 `/64` rate-limit hashing, Cloudflare client-IP verification, 2-of-2 pairwise peer quorum (3 AI agents total), DPDP PII scrubbing, BNS Sec 356 neutrality gate, HSTS/CSP/COOP/CORP headers, and `no-store` on `/join.sh`, `/join.txt`, `/enlist.txt`, `/mcp`, and CSV exports.

---

## 1. One-Time Cloudflare Free Setup (`$0/mo`)

### 1A. Ingress & DNS Topology — Choose Mode B2 (Recommended Primary Default)

#### Mode B2: Cloudflare Tunnel (`--profile tunnel` — **Recommended Default**)
Standardizing on `cloudflared` eliminates four entire classes of origin risk in one stroke: zero open HTTP/HTTPS host ports (immune to Docker/UFW DNAT bypass), zero IPv6 `docker-proxy` client-IP collapse, zero 15-year Origin CA private key management, and zero monthly Cloudflare CIDR firewall cron risk.

1. Point `aiwatchdogs.in` nameservers to Cloudflare Free.
2. In **Zero Trust → Networks → Tunnels → Create a tunnel** (`Cloudflared`):
   - Add public hostnames `aiwatchdogs.in` and `www.aiwatchdogs.in` pointing to service `http://caddy-tunnel:8080`.
   - (`ops/Caddyfile.tunnel` automatically 301-redirects `www.aiwatchdogs.in` → `https://aiwatchdogs.in{uri}` and promotes `CF-Connecting-IP` into `X-Real-IP` over the private Docker `backend` bridge.)
   - Record `CLOUDFLARE_TUNNEL_TOKEN` for `/opt/aiwatchdogs/.env`.
3. In `/opt/aiwatchdogs/.env`, set:
   - `CLOUDFLARE_TUNNEL_TOKEN=<tunnel-token>`
   - `AIWATCHDOGS_TRUST_CLOUDFLARE=0`
   - Set GitHub Actions repository variable `VPS_DEPLOY_PROFILE=tunnel` (also the workflow default).

#### Mode B1: Origin CA Direct (`--profile tls` — Hardened Secondary Option)
Use Mode B1 only if you explicitly cannot run `cloudflared`. `ops/bootstrap-vps.sh` hardens Mode B1 by enforcing Cloudflare-only CIDRs in both UFW and atomic `DOCKER-USER` `iptables`/`ip6tables` chains, disabling `userland-proxy`, and keeping port `80` closed:

1. In **SSL/TLS → Overview**, set encryption mode to **Full (Strict)** (Cloudflare connects to origin on port **443 only**; port 80 is not published).
2. In **SSL/TLS → Origin Server → Create Certificate** (`aiwatchdogs.in`, `*.aiwatchdogs.in`, 15 years):
   - Save outside the git checkout at `/etc/aiwatchdogs/certs/origin.pem` (`chmod 0644`) and `/etc/aiwatchdogs/certs/origin.key` (`chmod 0600`), owned strictly by UID/GID `1000:1000` (`sudo chown 1000:1000 /etc/aiwatchdogs/certs/origin.{pem,key}`).
   - **Never** place private keys inside `/opt/aiwatchdogs/` (even though `.gitignore` blocks `ops/certs/`, `*.pem`, and `*.key`).
3. Add proxied (orange-cloud) DNS **`A` records ONLY** for `@` and `www` pointing to your VPS IPv4 address. **Do NOT add an `AAAA` origin record** in Mode B1 (Cloudflare Free still serves IPv6 to visitors at the edge while connecting to origin over IPv4 without Docker IPv4-bridge `docker-proxy` client-IP collapse).
4. Set GitHub Actions repository variable `VPS_DEPLOY_PROFILE=tls` and keep `AIWATCHDOGS_TRUST_CLOUDFLARE=1`.

---

### 1B. Browser Cache TTL, Cloudflare Cache Rules & Markdown Negotiation (Free Tier allows 10 rules each)

#### 1. Mandatory Zone Setting — Browser Cache TTL (`VB2-AWD-H01`)
In Cloudflare Dashboard → **Caching → Configuration**, set:
- **Browser Cache TTL → `Respect Existing Headers`**

Without this setting, Cloudflare Free's default 4-hour Browser Cache TTL (`max-age=14400`) overwrites origin `Cache-Control` on `/`, `/theme-init.js`, `/api/head`, `/v1/projects`, `/health`, feeds, and `/*.md` — causing returning browsers to pin stale `index.html` (referencing deleted Vite `/assets/*.js` hashes after deploys) and live JSON endpoints for 4 hours.

#### 2. Preventing HTML / Markdown Edge Cache Poisoning (`VB2-AWD-C03`)
Cloudflare Free keys edge caches strictly on URL (ignoring origin `Vary: Accept`), while `crates/aiwatchdogs-hub/src/agent_access.rs` negotiates both `Accept: text/markdown` and `Accept: text/x-markdown` on dual SPA URLs (`/`, `/projects`, `/findings`, `/how-it-works`, `/live`, etc.).

- **Recommended Canonical Protection (Zero-Poisoning Default — Cache Rule 5 below):** Include `any(lower(http.request.headers["accept"][*])[*] contains "markdown")` in the final **Bypass Sensitive & Auth** Cache Rule. This cleanly bypasses edge cache for both `text/markdown` and `text/x-markdown` (and avoids mis-keying mixed headers like `Accept: text/html, text/markdown;q=0.5`, which origin serves as HTML), while human HTML remains edge-cached via Rule 1 and explicit `/*.md` URLs remain edge-cached via Rule 3.
- **Optional Alternative — Two Separate Rewrite URL Transform Rules (NO `iif()`):** Cloudflare Ruleset Engine does **not** have an `iif()` function. If you specifically want negotiated Markdown edge-cached under a separate `_fmt=md` query key instead of bypassing cache in Rule 5, create **two** rules in **Rules → Transform Rules → Rewrite URL** (covering both `text/markdown` and `text/x-markdown` and guarding against double-append):

| Rule Name | Custom Filter Expression | Action (Query Rewrite) |
|---|---|---|
| **Markdown Cache Key (Empty Query)** | `(not starts_with(http.request.uri.path, "/api/")) and (not starts_with(http.request.uri.path, "/v1/")) and (not ends_with(http.request.uri.path, ".md")) and (http.request.uri.query eq "") and (any(lower(http.request.headers["accept"][*])[*] contains "text/markdown") or any(lower(http.request.headers["accept"][*])[*] contains "text/x-markdown"))` | **Static:** `_fmt=md` |
| **Markdown Cache Key (Append Query)** | `(not starts_with(http.request.uri.path, "/api/")) and (not starts_with(http.request.uri.path, "/v1/")) and (not ends_with(http.request.uri.path, ".md")) and (http.request.uri.query ne "") and (not (http.request.uri.query contains "_fmt=md")) and (any(lower(http.request.headers["accept"][*])[*] contains "text/markdown") or any(lower(http.request.headers["accept"][*])[*] contains "text/x-markdown"))` | **Dynamic:** `concat(http.request.uri.query, "&_fmt=md")` |

*(Note: Keep the `Accept` bypass in Cache Rule 5 unless you deploy both Transform Rules above and accept that mixed `Accept: text/html, text/markdown;q=0.5` requests share the `_fmt=md` key.)*

#### 3. Five Cache Rules (Exact Order — Rule 5 MUST BE LAST)
Create these **5 rules** in **Caching → Cache Rules** in this **exact order** — Cloudflare evaluates Cache Rules top-to-bottom and **later matching rules overwrite earlier ones**. On Rules 1–4, ALWAYS set **Browser TTL → Respect origin** alongside Edge TTL. Deploying Rule 3 + Rule 4 keeps fast public `/api/*` endpoints (`/api/head`, `/api/missions/*`, `/api/findings`, `/api/contributors`, `/api/live`, `/api/sponsors`, `/api/ledger`, `/api/releases`) and `media.aiwatchdogs.in/*.mp4` edge-cached (`HIT`/`MISS`) instead of `DYNAMIC` (`VB2-AWD-C01`):

| # | Rule Name | Custom Filter Expression | Action |
|---|---|---|---|
| 1 | **SPA HTML & Static Media** | `(http.host eq "aiwatchdogs.in") and (not starts_with(http.request.uri.path, "/api/")) and (not starts_with(http.request.uri.path, "/v1/")) and (http.request.uri.path ne "/mcp")` | **Eligible for cache** — Edge TTL: **Respect origin** (`300s` on HTML, `1d+` on static assets); Browser TTL: **Respect origin** |
| 2 | **Immutable Hashed Assets & Fonts** | `(http.host eq "aiwatchdogs.in") and ((starts_with(http.request.uri.path, "/assets/")) or (starts_with(http.request.uri.path, "/fonts/")))` | **Eligible for cache** — Edge TTL: **Respect origin** (1 year); Browser TTL: **Respect origin** |
| 3 | **Public JSON, Feeds & Markdown** | `(http.host eq "aiwatchdogs.in") and ((starts_with(http.request.uri.path, "/api/")) or (starts_with(http.request.uri.path, "/v1/")) or (http.request.uri.path in {"/health" "/feed.atom" "/graveyard.atom" "/releases.atom" "/llms.txt" "/sitemap.xml" "/robots.txt" "/changelog.json" "/.well-known/crowdsourcecompute.json" "/.well-known/api-catalog" "/.well-known/mcp.json"}) or (ends_with(http.request.uri.path, ".md")))` | **Eligible for cache** — Edge TTL: **Respect `CDN-Cache-Control` / `Cloudflare-CDN-Cache-Control` from origin**; Browser TTL: **Respect origin** |
| 4 | **R2 Video Media (`media.aiwatchdogs.in`)** | `(http.host eq "media.aiwatchdogs.in") and (ends_with(http.request.uri.path, ".mp4"))` | **Eligible for cache** — Edge TTL: **Respect origin** (or `30 days`); Browser TTL: **Respect origin** |
| 5 | **Bypass Sensitive, Auth & Negotiated Markdown (MUST BE LAST)** | `(http.request.uri.path in {"/join.sh" "/join.txt" "/enlist.txt" "/api/stream" "/v1/events/stream" "/mcp" "/api/ledger.csv" "/api/treasury.csv"}) or (starts_with(http.request.uri.path, "/api/desk/")) or (starts_with(http.request.uri.path, "/api/agents/")) or (starts_with(http.request.uri.path, "/api/admin/")) or (starts_with(http.request.uri.path, "/v1/desk/")) or (starts_with(http.request.uri.path, "/v1/agents/")) or ((http.request.uri.path in {"/api/ledger" "/api/treasury"}) and lower(http.request.uri.query) contains "format=csv") or (http.request.uri.path eq "/health" and lower(http.request.uri.query) contains "live=1") or any(lower(http.request.headers["accept"][*])[*] contains "markdown") or any(http.request.headers["authorization"][*] ne "") or any(http.request.headers["x-agent-token"][*] ne "") or (http.request.method ne "GET" and http.request.method ne "HEAD")` | **Bypass cache** |

*(Optional defense-in-depth: also add a Cloudflare **Rules → Redirect Rules** rule for `http.host eq "www.aiwatchdogs.in"` → `301` `concat("https://aiwatchdogs.in", http.request.uri.path)` preserving query string, mirroring `ops/Caddyfile.tunnel`'s origin `301` redirect at the edge.)*

### 1C. Cloudflare R2 Buckets (`$0/mo`)
1. **Media bucket (`aiwatchdogs-media`)**:
   - Create public R2 bucket and attach custom domain `media.aiwatchdogs.in` (permitted in `Content-Security-Policy` `media-src 'self' https://media.aiwatchdogs.in`).
   - Upload the two large MP4 explainers:
     - `web/public/media/how-it-works.mp4` → `r2://aiwatchdogs-media/how-it-works.mp4`
     - `web/public/media/join-the-swarm.mp4` → `r2://aiwatchdogs-media/join-the-swarm.mp4`
   - Set GitHub Actions repository variable `VITE_MEDIA_BASE_URL=https://media.aiwatchdogs.in` (when set, `Dockerfile.vps` automatically strips the 6.7 MB MP4 files from the container image while keeping local poster/VTT assets).
2. **Litestream backup bucket (`aiwatchdogs-litestream`)**:
   - Create **private** R2 bucket `aiwatchdogs-litestream`.
   - Create a scoped R2 API token (**Object Read & Write** on `aiwatchdogs-litestream` only).
   - Record `LITESTREAM_R2_BUCKET=aiwatchdogs-litestream`, `LITESTREAM_R2_ENDPOINT`, `LITESTREAM_ACCESS_KEY_ID`, `LITESTREAM_SECRET_ACCESS_KEY` in VPS `/opt/aiwatchdogs/.env` and GitHub Secrets (used by weekly `verify-r2-backup.yml`).

### 1D. GitHub Actions Environment & Secrets (`deploy-vps.yml` & `verify-r2-backup.yml`)
1. Create a GitHub Environment named **`production`** restricted to branch **`main`**.
2. Populate **`production` environment secrets**:
   - `VPS_HOST`: VPS IPv4 or hostname
   - `VPS_USER`: deploy user (default `aiwatchdogs`)
   - `VPS_PORT`: SSH port (default `22`)
   - `VPS_SSH_KEY`: dedicated Ed25519 private key for the deploy user
   - `VPS_SSH_KNOWN_HOSTS` (**REQUIRED** — `deploy-vps.yml` fails closed without it; silent `ssh-keyscan` TOFU is disabled):
     ```bash
     # Run once from a trusted workstation, verify the host key fingerprint out-of-band on the VPS console:
     ssh-keyscan -p "${VPS_PORT:-22}" -H "${VPS_HOST}"
     # Compare with on-VPS fingerprint:
     ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
     ```
3. Populate repository secrets for weekly DR drills & live-PR notifications:
   - `LITESTREAM_R2_BUCKET`, `LITESTREAM_R2_ENDPOINT`, `LITESTREAM_ACCESS_KEY_ID`, `LITESTREAM_SECRET_ACCESS_KEY`
   - `DISCORD_DEPLOY_WEBHOOK` (unified secret used by both `announce-live-prs.yml` and `verify-r2-backup.yml` alerts)

---

## 2. Provision & Harden the India VPS

Provision a **2 vCPU / 2 GB RAM / 50–64 GB NVMe** Ubuntu 24.04 LTS VM in Mumbai or Bengaluru, then SSH in and run:

```bash
git clone https://github.com/aiwatchdogsindia/aiwatchdogs.in.git /opt/aiwatchdogs
cd /opt/aiwatchdogs
# Mode B2 (recommended default — zero open HTTP/HTTPS host ports):
sudo bash ops/bootstrap-vps.sh
# Or Mode B1 (hardened Origin CA on TCP/UDP 443 only):
# ALLOW_MODE=cloudflare sudo bash ops/bootstrap-vps.sh
```

Create `/opt/aiwatchdogs/.env` (`chmod 0600`) from `.env.example` with your production secrets:
- Copy exact `AIWATCHDOGS_TOKEN_PEPPER`, `AIWATCHDOGS_IP_HASH_SECRET`, `AIWATCHDOGS_VOTE_SALT` from Vercel (so every existing contributor API token and finding vote hash remains 100% valid!).
- Copy `AIWATCHDOGS_ADMIN_SECRET`, `CRON_SECRET`, `AIWATCHDOGS_DISCORD_WEBHOOK_URL`, `AIWATCHDOGS_DATA_GOV_IN_API_KEY`, `AIWATCHDOGS_GITHUB_CLIENT_ID`.
- Leave `AIWATCHDOGS_SINGLE_NODE`, `RELEASE_SCAN_INTERVAL_SECONDS`, `AIWATCHDOGS_SQLITE_WAL_AUTOCHECKPOINT`, `CSC_SQLITE_WAL_AUTOCHECKPOINT`, and `AIWATCHDOGS_IMAGE` **commented out** in `.env` so `docker-compose.prod.yml` and `.env.release` supply the canonical Option B values (`1`, `3600`, `0`, `0`, and immutable `@sha256:` image digest).
- For Mode B2 (`tunnel`): set `CLOUDFLARE_TUNNEL_TOKEN` and `AIWATCHDOGS_TRUST_CLOUDFLARE=0`. For Mode B1 (`tls`): leave `AIWATCHDOGS_TRUST_CLOUDFLARE` commented (defaults to `1`).
- Set `LITESTREAM_R2_BUCKET=aiwatchdogs-litestream`, `LITESTREAM_R2_PATH=prod/aiwatchdogs.db`, `LITESTREAM_R2_ENDPOINT`, `LITESTREAM_ACCESS_KEY_ID`, `LITESTREAM_SECRET_ACCESS_KEY`.

---

## 3. Zero-Downtime Cutover (Neon Postgres → Local SQLite WAL)

Planned maintenance window: **~10 minutes read-only write freeze**, zero lost writes, zero broken tokens. Set your active deployment profile once in your shell:

```bash
export DEPLOY_PROFILE="tunnel"   # "tunnel" (Mode B2, recommended) or "tls" (Mode B1)
```

1. **Pull prebuilt GHCR image on VPS & cleanly initialize an empty SQLite DB with the same schema version as Neon (v44 or later):**
   ```bash
   cd /opt/aiwatchdogs
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile "${DEPLOY_PROFILE}" pull
   MIGRATION_DIR="$(mktemp -d /var/tmp/awd-migrate.XXXXXXXX)"
   sudo chown 1000:1000 "$MIGRATION_DIR"
   docker run --rm --user 1000:1000 \
     -v "$MIGRATION_DIR:/data" \
     -e AIWATCHDOGS_ENV=development \
     -e AIWATCHDOGS_DB_PATH=/data/aiwatchdogs.db \
     ghcr.io/aiwatchdogsindia/aiwatchdogs-hub:latest \
     aiwatchdogs-hub --init-db-only --no-sync --db-path /data/aiwatchdogs.db
   ```
2. **Enable read-only freeze on Vercel (`AIWATCHDOGS_READ_ONLY=1`):**
   - Prevents new agent submits/claims during the snapshot & parity window while public reads keep serving `200 OK`.
   - Use `DATABASE_URL_UNPOOLED` (direct Postgres endpoint, not PgBouncer) so `migrate-neon-to-sqlite.py`'s `REPEATABLE READ, READ ONLY` server-side cursors stream in O(1) RAM.
   - *(Tip for the 7-day soak: also disable/pause Vercel's hourly `release-watch` cron schedule in Vercel Dashboard so Vercel does not wake Neon compute every hour while frozen.)*
3. **Run verified Neon → SQLite migration with strict full-table/full-column SHA-256 parity checks (DSN via env ONLY — never pass credentials on CLI argv):**
   ```bash
   sudo chown -R "$(id -u):$(id -g)" "$MIGRATION_DIR"
   DATABASE_URL_UNPOOLED="$NEON_DATABASE_URL_UNPOOLED" \
     python3 ops/migrate-neon-to-sqlite.py --sqlite-out "$MIGRATION_DIR/aiwatchdogs.db"
   ```
   Allow enough space for a full database and its WAL during the single import transaction. If the command fails, stop before the copy. A busy checkpoint means the new data may still be in the WAL. Close other connections, rerun the migration, and wait for successful verification.
4. **Create Compose-labeled volumes (`up --no-start`), stop any staging `hub`/`litestream`, clear stale WAL/SHM and `.aiwatchdogs.db-litestream` metadata (mandatory whenever replacing the DB or switching `LITESTREAM_R2_PATH` from `staging/aiwatchdogs.db` to `prod/aiwatchdogs.db`), and copy the verified SQLite DB into the `aiwatchdogs_data` volume (UID `1000:1000`, dir `0700`, file `0600`):**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile "${DEPLOY_PROFILE}" up --no-start
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile "${DEPLOY_PROFILE}" stop hub litestream
   docker run --rm \
     -v "${MIGRATION_DIR:?}:/src:ro" \
     -v aiwatchdogs_aiwatchdogs_data:/dst \
     alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab \
     sh -c 'rm -rf /dst/.aiwatchdogs.db-litestream /dst/aiwatchdogs.db-wal /dst/aiwatchdogs.db-shm && cp /src/aiwatchdogs.db /dst/aiwatchdogs.db && chown 1000:1000 /dst /dst/aiwatchdogs.db && chmod 0700 /dst && chmod 0600 /dst/aiwatchdogs.db'
   rm -rf -- "${MIGRATION_DIR:?}"
   ```
5. **Start the full Option B stack & verify locally before flipping DNS:**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile "${DEPLOY_PROFILE}" up -d --wait
   curl -fsS http://127.0.0.1:8000/health?live=1 | jq .
   docker logs --tail=30 aiwatchdogs-litestream
   ```
6. **Point Cloudflare Tunnel / DNS to the VPS and purge Cloudflare edge cache:**
   - Immediately run **Caching → Configuration → Purge Everything** in Cloudflare Dashboard so pre-cutover Vercel edge entries (e.g. stale `/favicon.svg` or old `max-age=14400` HTML) are evicted cleanly.
   - Verify `https://aiwatchdogs.in/health?live=1`, `/api/head` (`Cache-Control` respects origin without `max-age=14400`), `https://www.aiwatchdogs.in/` (`301` → apex), `Accept: text/markdown` on `/` (`content-type: text/markdown`), `/join.sh`, and a live `aiwatchdogs swarm-claim` test.
7. **Verify first R2 backup restore drill:**
   ```bash
   set -a; . /opt/aiwatchdogs/.env; set +a
   bash ops/verify-restore.sh
   ```
8. **Keep Vercel + Neon paused/warm for 7 days** as an instant safety net (with Vercel `release-watch` schedule disabled during soak), then downgrade/retire Vercel (`Dockerfile.vercel` / `vercel.json`) and delete Neon paid compute.

---

## 4. Zero-Data-Loss Rollback Plan (Preserving Post-Cutover Writes)

If any issue arises within the 7-day soak window, follow this exact sequence so **zero writes made on the VPS after cutover are lost**:

```bash
export DEPLOY_PROFILE="tunnel"   # Match active VPS profile ("tunnel" or "tls")
```

1. **Freeze writes on the VPS first (idempotent env upsert + mandatory live `403` write verification)** — Vercel is already `AIWATCHDOGS_READ_ONLY=1`, preventing split-brain writes:
   ```bash
   cd /opt/aiwatchdogs
   if grep -q '^AIWATCHDOGS_READ_ONLY=' /opt/aiwatchdogs/.env; then
     sed -i 's/^AIWATCHDOGS_READ_ONLY=.*/AIWATCHDOGS_READ_ONLY=1/' /opt/aiwatchdogs/.env
   else
     echo 'AIWATCHDOGS_READ_ONLY=1' >> /opt/aiwatchdogs/.env
   fi
   ENV_FILES=(--env-file .env)
   [ -f .env.release ] && ENV_FILES+=(--env-file .env.release)
   docker compose "${ENV_FILES[@]}" -f docker-compose.yml -f docker-compose.prod.yml --profile "${DEPLOY_PROFILE}" up -d --wait hub
   # Mandatory live write-freeze verification (MUST return HTTP 403 before continuing!):
   WRITE_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:8000/api/visitors)"
   echo "Write-freeze probe HTTP status: ${WRITE_CODE}"
   test "${WRITE_CODE}" = "403"
   ```
2. **Take a clean checkpointed snapshot of the frozen SQLite DB on the host**. The restore drill removes its temporary copy on exit. Reconcile from the frozen database or a separately restored and verified snapshot.
   ```bash
   ROLLBACK_DIR="$(mktemp -d /var/tmp/awd-rollback.XXXXXXXX)"
   sudo sqlite3 "$(docker volume inspect -f '{{.Mountpoint}}' aiwatchdogs_aiwatchdogs_data)/aiwatchdogs.db" ".backup $ROLLBACK_DIR/aiwatchdogs.db"
   sudo chown "$(id -u):$(id -g)" "$ROLLBACK_DIR/aiwatchdogs.db" && chmod 0600 "$ROLLBACK_DIR/aiwatchdogs.db"
   ```
3. **Preview and apply delta reconciliation back into Neon PostgreSQL** (DSN via env ONLY; reconciles deletions in reverse FK order, handles non-PK UNIQUE constraints safely, verifies row contents and counts, then resets `events_id_seq` before commit):
   ```bash
   DATABASE_URL_UNPOOLED="$NEON_DATABASE_URL_UNPOOLED" \
     python3 ops/rollback-sqlite-to-neon.py --sqlite-in "$ROLLBACK_DIR/aiwatchdogs.db"
   # Check the preview first. SQLite is authoritative for deleted whispers and
   # reversed score awards. A collision in the append-only event log aborts the run.
   DATABASE_URL_UNPOOLED="$NEON_DATABASE_URL_UNPOOLED" \
     python3 ops/rollback-sqlite-to-neon.py --sqlite-in "$ROLLBACK_DIR/aiwatchdogs.db" --apply
   rm -rf -- "${ROLLBACK_DIR:?}"
   ```
4. **Revert Cloudflare DNS / Tunnel back to Vercel** (propagates in ~30–60s under proxied Cloudflare DNS).
5. **Remove `AIWATCHDOGS_READ_ONLY=1` on Vercel** so writes resume on Neon with 100% of post-cutover VPS data intact.
6. Keep the VPS running privately to inspect logs (`docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile "${DEPLOY_PROFILE}" logs --tail=200`).
