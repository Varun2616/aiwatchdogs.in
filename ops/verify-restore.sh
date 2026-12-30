#!/usr/bin/env bash
# ==============================================================================
# Litestream -> Cloudflare R2 Disaster Recovery Verification Drill
# ==============================================================================
# Restores the latest SQLite WAL backup from Cloudflare R2 into an isolated 0700
# temp directory using the digest-pinned Litestream image parsed directly from
# `docker-compose.prod.yml` (non-root, read-only container), and asserts:
#   1. SQLite `PRAGMA integrity_check` == "ok"
#   2. SQLite `PRAGMA foreign_key_check` == empty
#   3. `schema_migrations` version >= MIN_SCHEMA_VERSION (default 51)
#   4. Non-zero row counts on core tables (`missions`, `tasks`, `findings`, `agents`)
#   5. Backup freshness: latest activity timestamp within MAX_BACKUP_AGE_SECONDS (default 48h)
#
# Required environment variables:
#   LITESTREAM_R2_BUCKET
#   LITESTREAM_R2_ENDPOINT
#   LITESTREAM_ACCESS_KEY_ID
#   LITESTREAM_SECRET_ACCESS_KEY
# Optional:
#   LITESTREAM_R2_PATH         (default: prod/aiwatchdogs.db; e.g. staging/aiwatchdogs.db)
#   MIN_SCHEMA_VERSION         (default: 51)
#   MAX_BACKUP_AGE_SECONDS     (default: 172800 = 48h)
#   SAVE_COPY_AS               (name; after the checks pass, also keep this database in the bucket
#                               as kept-copies/<name>.db.zst, outside Litestream's 72h retention)
#   ALERT_DISCORD_WEBHOOK_URL  (alerted on ANY failure via ERR trap; must match Discord webhook URL)
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_PROD="${REPO_ROOT}/docker-compose.prod.yml"
MIN_SCHEMA_VERSION="${MIN_SCHEMA_VERSION:-51}"
MAX_BACKUP_AGE_SECONDS="${MAX_BACKUP_AGE_SECONDS:-172800}"
TMP_DIR="$(mktemp -d -t awd-restore-drill-XXXXXX)"
NOTIFIED_MARKER="${TMP_DIR}/.failure-notified"

notify_failure() {
  local reason="$1"
  # Atomic noclobber marker guarantees exactly-once alerting across parent & subshell ERR traps.
  if ! (set -C; : > "${NOTIFIED_MARKER}") 2>/dev/null; then
    return 0
  fi
  echo "ERROR: ${reason}" >&2
  if [ -n "${ALERT_DISCORD_WEBHOOK_URL:-}" ]; then
    if [[ "${ALERT_DISCORD_WEBHOOK_URL}" =~ ^https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9._-]+$ ]]; then
      local payload
      payload="$(jq -nc --arg content "🚨 AI Watchdogs R2 Litestream restore drill FAILED: ${reason}" '{content: $content, allowed_mentions: {parse: []}}')"
      curl -fsS --max-time 15 -H "Content-Type: application/json" -d "${payload}" "${ALERT_DISCORD_WEBHOOK_URL}" >/dev/null || true
    else
      echo "WARN: ALERT_DISCORD_WEBHOOK_URL does not match expected https://discord.com/api/webhooks/... format; skipping Discord alert." >&2
    fi
  fi
}

on_err() {
  local line_no="$1"
  local rc="$2"
  notify_failure "unexpected command error (exit ${rc}) at ops/verify-restore.sh:${line_no}"
}

cleanup() {
  rm -rf "${TMP_DIR}"
}
trap 'on_err "${LINENO}" "$?"' ERR
trap cleanup EXIT

for var in LITESTREAM_R2_BUCKET LITESTREAM_R2_ENDPOINT LITESTREAM_ACCESS_KEY_ID LITESTREAM_SECRET_ACCESS_KEY; do
  if [ -z "${!var:-}" ]; then
    notify_failure "missing required env var ${var}"
    exit 2
  fi
done

if [ -n "${SAVE_COPY_AS:-}" ] && ! [[ "${SAVE_COPY_AS}" =~ ^[a-z0-9][a-z0-9-]{2,63}$ ]]; then
  notify_failure "invalid SAVE_COPY_AS (use 3 to 64 lowercase letters, digits and hyphens)"
  exit 2
fi
if ! [[ "${MIN_SCHEMA_VERSION}" =~ ^[0-9]+$ ]]; then
  notify_failure "invalid MIN_SCHEMA_VERSION '${MIN_SCHEMA_VERSION}'"
  exit 2
fi
if ! [[ "${MAX_BACKUP_AGE_SECONDS}" =~ ^[0-9]+$ ]] || [ "${MAX_BACKUP_AGE_SECONDS}" -lt 60 ]; then
  notify_failure "invalid MAX_BACKUP_AGE_SECONDS '${MAX_BACKUP_AGE_SECONDS}'"
  exit 2
fi

# Parse digest-pinned Litestream image directly from docker-compose.prod.yml (single source of truth).
if [ -z "${LITESTREAM_IMAGE:-}" ]; then
  if [ ! -f "${COMPOSE_PROD}" ]; then
    notify_failure "cannot locate ${COMPOSE_PROD} to resolve pinned LITESTREAM_IMAGE"
    exit 1
  fi
  LITESTREAM_IMAGE="$(awk '
    /^  litestream:/ { in_svc = 1; next }
    in_svc && /^  [a-zA-Z0-9_-]+:/ { in_svc = 0 }
    in_svc && /^[[:space:]]+image:[[:space:]]+/ {
      sub(/^[[:space:]]+image:[[:space:]]+/, "", $0)
      gsub(/["'\'']/, "", $0)
      print $0
      exit
    }
  ' "${COMPOSE_PROD}")"
fi

if ! [[ "${LITESTREAM_IMAGE}" =~ ^litestream/litestream:[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
  notify_failure "LITESTREAM_IMAGE ('${LITESTREAM_IMAGE:-<empty>}') is not digest-pinned"
  exit 1
fi

chmod 0700 "${TMP_DIR}"

echo "==> Restoring latest R2 snapshot + WAL via ${LITESTREAM_IMAGE}"
if ! docker run --rm \
  --user "$(id -u):$(id -g)" \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  --read-only \
  --tmpfs /tmp:noexec,nosuid,size=64m \
  -e LITESTREAM_R2_BUCKET \
  -e LITESTREAM_R2_PATH="${LITESTREAM_R2_PATH:-prod/aiwatchdogs.db}" \
  -e LITESTREAM_R2_ENDPOINT \
  -e LITESTREAM_ACCESS_KEY_ID \
  -e LITESTREAM_SECRET_ACCESS_KEY \
  -v "${SCRIPT_DIR}/litestream.yml:/etc/litestream.yml:ro" \
  -v "${TMP_DIR}:/restore" \
  "${LITESTREAM_IMAGE}" \
  restore -config /etc/litestream.yml -o /restore/aiwatchdogs.db /app/data/aiwatchdogs.db; then
  notify_failure "litestream restore command exited non-zero"
  exit 1
fi

RESTORED_DB="${TMP_DIR}/aiwatchdogs.db"
if [ ! -s "${RESTORED_DB}" ]; then
  notify_failure "restored database file is missing or empty"
  exit 1
fi
chmod 0600 "${RESTORED_DB}"

echo "==> Running SQLite integrity_check and foreign_key_check"
INTEGRITY="$(sqlite3 "${RESTORED_DB}" "PRAGMA integrity_check;")"
if [ "${INTEGRITY}" != "ok" ]; then
  notify_failure "PRAGMA integrity_check returned: ${INTEGRITY}"
  exit 1
fi

FK_ERRS="$(sqlite3 "${RESTORED_DB}" "PRAGMA foreign_key_check;")"
if [ -n "${FK_ERRS}" ]; then
  notify_failure "PRAGMA foreign_key_check found violations"
  exit 1
fi

echo "==> Asserting schema version >= ${MIN_SCHEMA_VERSION}, non-zero core counts, and backup freshness (<= ${MAX_BACKUP_AGE_SECONDS}s)"
METRICS_RAW="$(sqlite3 -separator '|' "${RESTORED_DB}" "
SELECT
  COALESCE((SELECT MAX(version) FROM schema_migrations), 0),
  (SELECT COUNT(*) FROM missions),
  (SELECT COUNT(*) FROM tasks),
  (SELECT COUNT(*) FROM findings),
  (SELECT COUNT(*) FROM agents),
  COALESCE((SELECT MAX(created_at) FROM events), ''),
  COALESCE((SELECT MAX(updated_at) FROM tasks), ''),
  COALESCE((SELECT MAX(created_at) FROM findings), '');
")"

IFS='|' read -r SCHEMA_VER MISSIONS_CNT TASKS_CNT FINDINGS_CNT AGENTS_CNT MAX_EVENT_TS MAX_TASK_TS MAX_FINDING_TS <<< "${METRICS_RAW}"

if [ "${SCHEMA_VER:-0}" -lt "${MIN_SCHEMA_VERSION}" ]; then
  notify_failure "restored DB schema_version=${SCHEMA_VER:-0} < required ${MIN_SCHEMA_VERSION}"
  exit 1
fi

for pair in "missions:${MISSIONS_CNT:-0}" "tasks:${TASKS_CNT:-0}" "findings:${FINDINGS_CNT:-0}" "agents:${AGENTS_CNT:-0}"; do
  tbl="${pair%%:*}"
  cnt="${pair##*:}"
  if [ "${cnt}" -le 0 ]; then
    notify_failure "restored DB core table '${tbl}' is empty (count=${cnt})"
    exit 1
  fi
done

FRESHNESS_OUT="$(python3 - "${MAX_BACKUP_AGE_SECONDS}" "${MAX_EVENT_TS}" "${MAX_TASK_TS}" "${MAX_FINDING_TS}" <<'PY'
import datetime
import sys

max_age = int(sys.argv[1])
candidates = [s.strip() for s in sys.argv[2:] if s.strip()]
parsed = []
for raw in candidates:
    norm = raw.replace(" ", "T")
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(norm)
    except ValueError:
        continue
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    parsed.append((dt.astimezone(datetime.timezone.utc), raw))

if not parsed:
    print("ERROR: no parseable latest activity timestamp found in events/tasks/findings", file=sys.stderr)
    sys.exit(1)

latest_dt, latest_raw = max(parsed, key=lambda x: x[0])
now_utc = datetime.datetime.now(datetime.timezone.utc)
age_secs = int((now_utc - latest_dt).total_seconds())
# Allow modest clock skew between the VPS and the restore runner.
if age_secs < -300:
    print("ERROR: latest activity is over five minutes in the future", file=sys.stderr)
    sys.exit(1)
if age_secs > max_age:
    print(
        f"ERROR: backup is stale: latest timestamp {latest_raw} is {age_secs}s old (limit {max_age}s)",
        file=sys.stderr,
    )
    sys.exit(1)
print(f"latest_ts={latest_raw} age_s={age_secs}")
PY
)" || {
  notify_failure "backup freshness check failed (max_age=${MAX_BACKUP_AGE_SECONDS}s, events='${MAX_EVENT_TS}', tasks='${MAX_TASK_TS}', findings='${MAX_FINDING_TS}')"
  exit 1
}

SIZE_BYTES="$(stat -c '%s' "${RESTORED_DB}")"
SUMMARY="schema=${SCHEMA_VER} missions=${MISSIONS_CNT} tasks=${TASKS_CNT} findings=${FINDINGS_CNT} agents=${AGENTS_CNT} ${FRESHNESS_OUT}"
echo "Restore drill PASSED (${SIZE_BYTES} bytes): ${SUMMARY}"

if [ -n "${SAVE_COPY_AS:-}" ]; then
  export AWS_ACCESS_KEY_ID="${LITESTREAM_ACCESS_KEY_ID}"
  export AWS_SECRET_ACCESS_KEY="${LITESTREAM_SECRET_ACCESS_KEY}"
  export AWS_DEFAULT_REGION=auto
  # R2 does not accept the newer default checksums.
  export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
  export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
  KEY="kept-copies/${SAVE_COPY_AS}.db.zst"
  EXISTING="$(aws s3api list-objects-v2 --endpoint-url "${LITESTREAM_R2_ENDPOINT}" \
    --bucket "${LITESTREAM_R2_BUCKET}" --prefix "${KEY}" --query 'Contents[].Key' --output text)"
  if [ -n "${EXISTING}" ] && [ "${EXISTING}" != "None" ]; then
    notify_failure "a kept copy named ${SAVE_COPY_AS} already exists; it was not replaced"
    exit 1
  fi
  echo "==> Saving a kept copy as ${KEY}"
  SOURCE_SHA="$(sha256sum "${RESTORED_DB}" | awk '{print $1}')"
  zstd -q -T0 --rm "${RESTORED_DB}" -o "${TMP_DIR}/copy.db.zst"
  aws s3 cp --only-show-errors --endpoint-url "${LITESTREAM_R2_ENDPOINT}" \
    "${TMP_DIR}/copy.db.zst" "s3://${LITESTREAM_R2_BUCKET}/${KEY}"
  rm -f "${TMP_DIR}/copy.db.zst"
  # Read it back, so a copy counts as saved only when it unpacks to the same database.
  BACK_SHA="$(aws s3 cp --only-show-errors --endpoint-url "${LITESTREAM_R2_ENDPOINT}" \
    "s3://${LITESTREAM_R2_BUCKET}/${KEY}" - | zstd -dc | sha256sum | awk '{print $1}')"
  if [ "${SOURCE_SHA}" != "${BACK_SHA}" ]; then
    notify_failure "kept copy ${KEY} does not match the database it was made from"
    exit 1
  fi
  echo "Kept copy SAVED and read back: ${KEY} sha256=${SOURCE_SHA}"
fi
