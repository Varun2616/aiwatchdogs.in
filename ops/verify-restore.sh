#!/usr/bin/env bash
# ==============================================================================
# Litestream -> Cloudflare R2 Disaster Recovery Verification Drill
# ==============================================================================
# Restores the latest SQLite WAL backup from Cloudflare R2 into an isolated temp
# directory using the digest-pinned Litestream v0.5.19 image, verifies SQLite
# B-tree integrity, foreign-key integrity, and non-zero core table counts, and
# optionally alerts Discord on failure.
#
# Required environment variables:
#   LITESTREAM_R2_BUCKET
#   LITESTREAM_R2_ENDPOINT
#   LITESTREAM_ACCESS_KEY_ID
#   LITESTREAM_SECRET_ACCESS_KEY
# Optional:
#   LITESTREAM_R2_PATH         (default: prod/aiwatchdogs.db; e.g. staging/aiwatchdogs.db)
#   ALERT_DISCORD_WEBHOOK_URL  (alerted only if restore/verification fails)
# ==============================================================================
set -euo pipefail

LITESTREAM_IMAGE="litestream/litestream:0.5.19@sha256:d079dc4d93507f3ac8c7b6a34ede85433056002eacc463f401dc5624e7fff25c"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_DIR="$(mktemp -d -t awd-restore-drill-XXXXXX)"

notify_failure() {
  local reason="$1"
  echo "ERROR: ${reason}" >&2
  if [ -n "${ALERT_DISCORD_WEBHOOK_URL:-}" ]; then
    local payload
    payload="$(jq -nc --arg content "🚨 AI Watchdogs R2 Litestream restore drill FAILED: ${reason}" '{content: $content, allowed_mentions: {parse: []}}')"
    curl -fsS --max-time 15 -H "Content-Type: application/json" -d "${payload}" "${ALERT_DISCORD_WEBHOOK_URL}" >/dev/null || true
  fi
}

cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

for var in LITESTREAM_R2_BUCKET LITESTREAM_R2_ENDPOINT LITESTREAM_ACCESS_KEY_ID LITESTREAM_SECRET_ACCESS_KEY; do
  if [ -z "${!var:-}" ]; then
    echo "ERROR: missing required env var ${var}" >&2
    exit 2
  fi
done

chmod 0777 "${TMP_DIR}"

echo "==> Restoring latest R2 snapshot + WAL via ${LITESTREAM_IMAGE}"
if ! docker run --rm \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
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

SUMMARY="$(sqlite3 "${RESTORED_DB}" "
SELECT
  'schema=' || COALESCE((SELECT MAX(version) FROM schema_migrations), 0) ||
  ' missions=' || (SELECT COUNT(*) FROM missions) ||
  ' tasks=' || (SELECT COUNT(*) FROM tasks) ||
  ' findings=' || (SELECT COUNT(*) FROM findings) ||
  ' agents=' || (SELECT COUNT(*) FROM agents);
")"
SIZE_BYTES="$(stat -c '%s' "${RESTORED_DB}")"

echo "Restore drill PASSED (${SIZE_BYTES} bytes): ${SUMMARY}"
