import { api } from '../api/client';

/** Remembers that this browser has already been counted, so each browser counts once. */
const VISITED_KEY = 'aw.visited';
const VISITED_LOCK_NAME = 'aw.visitors.count';
const CLAIM_PREFIX = 'claiming:';
const CLAIM_TTL_MS = 15_000;

let pending: Promise<number | null> | null = null;

function isFreshClaim(val: string | null): boolean {
  if (!val) return false;
  if (!val.startsWith(CLAIM_PREFIX)) return true;
  const ts = Number(val.slice(CLAIM_PREFIX.length));
  return Number.isFinite(ts) && Date.now() - ts < CLAIM_TTL_MS;
}

async function runVisitorCountOnce(): Promise<number | null> {
  let firstVisit = false;
  let claimedHere = false;
  try {
    const existing = window.localStorage.getItem(VISITED_KEY);
    firstVisit = !isFreshClaim(existing);
    if (firstVisit) {
      // Pre-claim before POST so concurrent tabs do not double-count.
      window.localStorage.setItem(VISITED_KEY, `${CLAIM_PREFIX}${Date.now()}`);
      claimedHere = true;
    }
  } catch {
    firstVisit = false; // storage blocked: read only, never double-count
  }

  if (firstVisit) {
    try {
      const total = await api.recordVisit();
      try {
        window.localStorage.setItem(VISITED_KEY, new Date().toISOString());
      } catch {
        // ignore storage errors
      }
      return total;
    } catch (err) {
      // POST /api/visitors can return 403/429 (e.g. strict origin or rate-limit);
      // fall back to read-only GET so visitors still see the real count.
      const status = (err as { status?: number } | null)?.status;
      const msg = err instanceof Error ? err.message : '';
      if (status === 403 || status === 429 || /\b(403|429)\b|too many requests/i.test(msg)) {
        return await api.getVisitors();
      }
      if (claimedHere) {
        try {
          const cur = window.localStorage.getItem(VISITED_KEY);
          if (cur && cur.startsWith(CLAIM_PREFIX)) {
            window.localStorage.removeItem(VISITED_KEY);
          }
        } catch {
          // ignore storage errors
        }
      }
      throw err;
    }
  }
  return await api.getVisitors();
}

/**
 * Total visitors to the site. A browser's first visit adds one (POST); later visits only read.
 * Coordinates across concurrent tabs via navigator.locks (with localStorage pre-claim fallback)
 * and runs once per page load, however many components ask.
 */
export function loadVisitorCount(): Promise<number | null> {
  if (pending) return pending;
  pending = (async () => {
    try {
      const locks = typeof navigator !== 'undefined' ? navigator.locks : undefined;
      if (locks && typeof locks.request === 'function') {
        return await locks.request(VISITED_LOCK_NAME, () => runVisitorCountOnce());
      }
      return await runVisitorCountOnce();
    } catch {
      pending = null;
      return null;
    }
  })();
  return pending;
}
