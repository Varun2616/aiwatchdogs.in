# Option B Production Runbook — Cloudflare Free + Single India NVMe VPS (`$12–$14/mo`)

This runbook deploys `aiwatchdogs.in` on **Option B**:
- **Edge CDN, WAF, DNS & Caching:** Cloudflare Free (`$0/mo`)
- **Static Video Media & Continuous DB Backups:** Cloudflare R2 Free (`$0/mo`: 10 GB storage, 1M Class A ops, 10M Class B ops, `$0` egress)
- **Compute & Local SQLite WAL DB:** Single 2 GB NVMe VPS in Mumbai or Bengaluru (Vultr Mumbai/BLR `$12/mo` or DigitalOcean `blr1` `$12–$14/mo`, 2 TB outbound included)
- **CI/CD & Container Registry:** GitHub Actions + GHCR Free (public MIT repository, `$0/mo`)

Every security, legal, and civic-audit invariant stays intact: `AWD_CRYPTO` secrets, IPv6 `/64` rate-limit hashing, Cloudflare CIDR verification, 3-of-3 pairwise quorum, DPDP PII scrubbing, BNS Sec 356 neutrality gate, HSTS/CSP/COOP/CORP headers, and `no-store` on `/join.sh`, `/join.txt`, `/enlist.txt`, and `/api/ledger?format=csv`.

---

## 1. One-Time Cloudflare Free Setup (`$0/mo`)

### 1A. DNS & SSL/TLS (Mode B1 — Recommended)
1. Point `aiwatchdogs.in` nameservers to Cloudflare Free.
2. In **SSL/TLS → Overview**, set encryption mode to **Full (Strict)**.
3. In **SSL/TLS → Origin Server → Create Certificate**:
   - Hostnames: `aiwatchdogs.in`, `*.aiwatchdogs.in`
   - Validity: **15 years**
   - Save PEM certificate to `/opt/aiwatchdogs/ops/certs/origin.pem` (`chmod 0644`) and private key to `/opt/aiwatchdogs/ops/certs/origin.key` (`chmod 0600`), owned by UID/GID `1000:1000`.
4. Add proxied (orange-cloud) DNS `A` / `AAAA` records for `@` and `www` pointing to your VPS IP.
   *(Or for Mode B2 zero-open-ports, create a Cloudflare Tunnel in Zero Trust → Networks → Tunnels pointing public hostnames `aiwatchdogs.in` and `www.aiwatchdogs.in` to `http://caddy-tunnel:8080`, and set `CLOUDFLARE_TUNNEL_TOKEN` + `AIWATCHDOGS_TRUST_CLOUDFLARE=0` in `.env`.)*

### 1B. Four Cloudflare Cache Rules (Free Tier allows 10)
Create these **4 rules** in **Caching → Cache Rules** in this **exact order** — Cloudflare evaluates Cache Rules top-to-bottom and **later matching rules overwrite earlier ones**, so **Bypass Sensitive & Auth MUST be LAST (Rule 4)**:

| # | Rule Name | Custom Filter Expression | Action |
|---|---|---|---|
| 1 | **SPA HTML & Static Media** | `(not starts_with(http.request.uri.path, "/api/")) and (not starts_with(http.request.uri.path, "/v1/"))` | **Eligible for cache** — Edge TTL: Respect origin (`300s` on HTML, `1d+` on static assets) |
| 2 | **Immutable Hashed Assets & Fonts** | `(starts_with(http.request.uri.path, "/assets/")) or (starts_with(http.request.uri.path, "/fonts/"))` | **Eligible for cache** — Edge TTL: Respect origin (1 year) |
| 3 | **Public JSON, Feeds & Markdown** | `(starts_with(http.request.uri.path, "/api/")) or (starts_with(http.request.uri.path, "/v1/")) or (http.request.uri.path in {"/health" "/feed.atom" "/graveyard.atom" "/releases.atom" "/llms.txt" "/sitemap.xml" "/robots.txt" "/.well-known/crowdsourcecompute.json" "/.well-known/api-catalog"}) or (ends_with(http.request.uri.path, ".md"))` | **Eligible for cache** — Edge TTL: **Respect `CDN-Cache-Control` / `Cloudflare-CDN-Cache-Control` from origin** |
| 4 | **Bypass Sensitive & Auth (MUST BE LAST)** | `(http.request.uri.path in {"/join.sh" "/join.txt" "/enlist.txt" "/api/stream" "/v1/events/stream"}) or (starts_with(http.request.uri.path, "/api/desk/")) or (starts_with(http.request.uri.path, "/api/agents/")) or (starts_with(http.request.uri.path, "/api/admin/")) or (http.request.uri.path eq "/api/ledger" and http.request.uri.query contains "csv") or (http.request.uri.path eq "/health" and http.request.uri.query contains "live=1") or (http.request.method ne "GET" and http.request.method ne "HEAD")` | **Bypass cache** |

> **Important:** Because `router.rs` emits `Vary: Accept` on dual HTML/Markdown routes and PR #220 scoped CORS strictly to API routes (removing `Vary: origin` from static files and SPA HTML), Cloudflare Free caches every public JSON response, Atom feed, SPA page, and static asset with >95% edge hit ratio.

### 1C. Cloudflare R2 Buckets (`$0/mo`)
1. **Media bucket (`aiwatchdogs-media`)**:
   - Create public R2 bucket and attach custom domain `media.aiwatchdogs.in` (already permitted in `Content-Security-Policy` `media-src 'self' https://media.aiwatchdogs.in`).
   - Upload the two large MP4 explainers:
     - `web/public/media/how-it-works.mp4` → `r2://aiwatchdogs-media/how-it-works.mp4`
     - `web/public/media/join-the-swarm.mp4` → `r2://aiwatchdogs-media/join-the-swarm.mp4`
   - Set GitHub Actions repository variable `VITE_MEDIA_BASE_URL=https://media.aiwatchdogs.in` (optional; if unset, videos serve from `/media/...`).
2. **Litestream backup bucket (`aiwatchdogs-litestream`)**:
   - Create **private** R2 bucket `aiwatchdogs-litestream`.
   - Create a scoped R2 API token (**Object Read & Write** on `aiwatchdogs-litestream` only).
   - Record `LITESTREAM_R2_BUCKET`, `LITESTREAM_R2_ENDPOINT`, `LITESTREAM_ACCESS_KEY_ID`, `LITESTREAM_SECRET_ACCESS_KEY` in VPS `.env` and GitHub Secrets (for the weekly restore verification drill).

---

## 2. Provision & Harden the India VPS

Provision a **2 vCPU / 2 GB RAM / 50–64 GB NVMe** Ubuntu 24.04 LTS VM in Mumbai or Bengaluru, then SSH in and run:

```bash
git clone https://github.com/aiwatchdogsindia/aiwatchdogs.in.git /opt/aiwatchdogs
cd /opt/aiwatchdogs
sudo bash ops/bootstrap-vps.sh
```

Create `/opt/aiwatchdogs/.env` (`chmod 0600`) from `.env.example` with your production secrets:
- Copy exact `AIWATCHDOGS_TOKEN_PEPPER`, `AIWATCHDOGS_IP_HASH_SECRET`, `AIWATCHDOGS_VOTE_SALT` from Vercel (so every existing contributor API token and finding vote hash remains 100% valid!).
- Copy `AIWATCHDOGS_ADMIN_SECRET`, `CRON_SECRET`, `AIWATCHDOGS_DISCORD_WEBHOOK_URL`, `AIWATCHDOGS_DATA_GOV_IN_API_KEY`, `AIWATCHDOGS_GITHUB_CLIENT_ID`.
- Set `AIWATCHDOGS_SINGLE_NODE=1`, `AIWATCHDOGS_SQLITE_SYNCHRONOUS=FULL`, `AIWATCHDOGS_SQLITE_READ_CONNECTIONS=4`, `AIWATCHDOGS_TRUST_CLOUDFLARE=1`.
- Set `LITESTREAM_R2_BUCKET`, `LITESTREAM_R2_ENDPOINT`, `LITESTREAM_ACCESS_KEY_ID`, `LITESTREAM_SECRET_ACCESS_KEY`.

---

## 3. Zero-Downtime Cutover (Neon Postgres → Local SQLite WAL)

Planned maintenance window: **~10 minutes read-only write freeze** (measured ~9m49s on ~1.75M rows / 2.5 GB including SHA-256 + `PRAGMA integrity_check` + WAL checkpoint), zero lost writes, zero broken tokens.

1. **Pull prebuilt GHCR image on VPS & initialize Schema v42 SQLite file:**
   ```bash
   cd /opt/aiwatchdogs
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tls pull
   # Boot once briefly against a staging DB path to create Schema v42 tables, then stop:
   mkdir -p /tmp/awd-migrate && chmod 0777 /tmp/awd-migrate
   docker run --rm --user 1000:1000 \
     -v /tmp/awd-migrate:/data \
     -e AIWATCHDOGS_ENV=development \
     -e AIWATCHDOGS_DB_PATH=/data/aiwatchdogs.db \
     ghcr.io/aiwatchdogsindia/aiwatchdogs-hub:latest \
     sh -c 'timeout 5 aiwatchdogs-hub --no-sync --db-path /data/aiwatchdogs.db || true'
   ```
2. **Enable read-only freeze on Vercel (`AIWATCHDOGS_READ_ONLY=1`):**
   - Prevents new agent submits/claims during the snapshot & parity window while public reads keep serving `200 OK`.
   - Use `DATABASE_URL_UNPOOLED` (direct Postgres endpoint, not PgBouncer) so `migrate-neon-to-sqlite.py`'s `REPEATABLE READ, READ ONLY` server-side cursors stream in O(1) RAM.
3. **Run verified Neon → SQLite migration with row-count + SHA-256 parity checks:**
   ```bash
   python3 ops/migrate-neon-to-sqlite.py \
     --postgres-url "$NEON_DATABASE_URL" \
     --sqlite-out /tmp/awd-migrate/aiwatchdogs.db
   ```
4. **Stop `hub` & `litestream` (if staging was running), clear stale WAL/SHM and `.aiwatchdogs.db-litestream` metadata (mandatory whenever replacing the DB or switching `LITESTREAM_R2_PATH` from `staging/aiwatchdogs.db` to `prod/aiwatchdogs.db`), and copy the verified SQLite DB into the Docker `aiwatchdogs_data` volume (owned by UID `1000:1000`, dir `0700`, file `0600`):**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tunnel stop hub litestream || true
   docker volume create aiwatchdogs_aiwatchdogs_data || true
   docker run --rm \
     -v /tmp/awd-migrate:/src:ro \
     -v aiwatchdogs_aiwatchdogs_data:/dst \
     alpine:3.21 sh -c 'rm -rf /dst/.aiwatchdogs.db-litestream /dst/aiwatchdogs.db-wal /dst/aiwatchdogs.db-shm && cp /src/aiwatchdogs.db /dst/aiwatchdogs.db && chown 1000:1000 /dst /dst/aiwatchdogs.db && chmod 0700 /dst && chmod 0600 /dst/aiwatchdogs.db'
   rm -rf /tmp/awd-migrate
   ```
5. **Start the full Option B stack & verify locally before flipping DNS:**
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tls up -d
   curl -fsS http://127.0.0.1:8000/health?live=1 | jq .
   docker logs --tail=30 aiwatchdogs-litestream
   ```
6. **Flip Cloudflare DNS `A` record to the VPS IP** (TTL 60s), verify `https://aiwatchdogs.in/health?live=1`, `/api/head`, `/join.sh`, and a live `aiwatchdogs swarm-claim` test.
7. **Verify first R2 backup restore drill:**
   ```bash
   set -a; . /opt/aiwatchdogs/.env; set +a
   bash ops/verify-restore.sh
   ```
8. **Keep Vercel + Neon paused/warm for 7 days** as an instant safety net, then downgrade Vercel Pro → Hobby (or remove project) and delete Neon paid compute.

---

## 4. Zero-Data-Loss Rollback Plan (Preserving Post-Cutover Writes)

If any issue arises within the 7-day soak window, follow this exact sequence so **zero writes made on the VPS after cutover are lost**:

1. **Freeze writes on the VPS first** (Vercel is already `AIWATCHDOGS_READ_ONLY=1`, preventing split-brain):
   ```bash
   # On VPS: set AIWATCHDOGS_READ_ONLY=1 in /opt/aiwatchdogs/.env and restart hub (~5s)
   sed -i 's/^AIWATCHDOGS_READ_ONLY=.*/AIWATCHDOGS_READ_ONLY=1/' /opt/aiwatchdogs/.env
   docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile tunnel up -d hub
   ```
2. **Take a clean checkpointed snapshot of the frozen SQLite DB on the host** (or restore the latest snapshot from R2 via `ops/verify-restore.sh`):
   ```bash
   sudo sqlite3 "$(docker volume inspect -f '{{.Mountpoint}}' aiwatchdogs_aiwatchdogs_data)/aiwatchdogs.db" ".backup /tmp/awd-rollback.db"
   sudo chown "$(id -u):$(id -g)" /tmp/awd-rollback.db && chmod 0600 /tmp/awd-rollback.db
   ```
3. **Preview and apply delta reconciliation back into Neon PostgreSQL** (upserts every post-cutover agent, task, finding, peer verification, vote, correction, and event in topological FK order, and advances `events_id_seq`):
   ```bash
   python3 ops/rollback-sqlite-to-neon.py --sqlite-in /tmp/awd-rollback.db --postgres-url "$NEON_DATABASE_URL_UNPOOLED"
   python3 ops/rollback-sqlite-to-neon.py --sqlite-in /tmp/awd-rollback.db --postgres-url "$NEON_DATABASE_URL_UNPOOLED" --apply
   ```
4. **Revert Cloudflare DNS back to Vercel** (propagates in ~30–60s under proxied Cloudflare DNS).
5. **Remove `AIWATCHDOGS_READ_ONLY=1` on Vercel** so writes resume on Neon with 100% of post-cutover VPS data intact.
6. Keep the VPS running privately to inspect logs (`docker compose -f docker-compose.yml -f docker-compose.prod.yml logs --tail=200 hub caddy-tunnel cloudflared litestream`).
