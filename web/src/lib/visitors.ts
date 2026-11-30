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
      const total = firstVisit ? await api.recordVisit() : await api.getVisitors();
      if (firstVisit) {
        try {
          window.localStorage.setItem(VISITED_KEY, new Date().toISOString());
        } catch {
          // ignore storage errors
        }
      }
      return total;
    } catch {
      return null;
    }
  })();
  return pending;
}
