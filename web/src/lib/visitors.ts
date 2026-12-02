import { api } from '../api/client';

/** Remembers that this browser has already been counted, so each browser counts once. */
const VISITED_KEY = 'aw.visited';

let pending: Promise<number | null> | null = null;

/**
 * Total visitors to the site. A browser's first visit adds one (POST); later visits only read.
 * Runs once per page load, however many components ask.
 */
export function loadVisitorCount(): Promise<number | null> {
  if (pending) return pending;
  pending = (async () => {
    let firstVisit = false;
    try {
      firstVisit = !window.localStorage.getItem(VISITED_KEY);
    } catch {
      firstVisit = false; // storage blocked: read only, never double-count
    }
    try {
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
          throw err;
        }
      }
      return await api.getVisitors();
    } catch {
      pending = null;
      return null;
    }
  })();
  return pending;
}
