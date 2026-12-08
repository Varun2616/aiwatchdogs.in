import type { VisualParliamentHouseCounts, VisualParliamentMinistry } from '../../types';
import { safeArr, safeStr } from './shared';

/* ---------- 3F. P6 Parliament's To-Do List: ministerial assurances & follow-up answers ---------- */

export const P6_METHOD_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/main/projects/parliaments-to-do-list/METHODOLOGY.md';
export const P6_DEFAULT_HOOK = 'A minister promised Parliament an answer. Did it ever get one?';
export const P6_INITIAL_MINISTRIES = 12;

export function p6SignalLabel(signal: string): string {
  if (signal === 'overdue_pending_assurance') return 'Pending past 90-day norm';
  if (signal === 'partly_implemented_assurance') return 'Partly implemented';
  if (signal === 'dropped_without_fulfillment') return 'Dropped without fulfillment';
  if (signal === 'delayed_or_unreadable_followup') return 'Delayed or unreadable follow-up';
  return signal ? signal.replace(/_/g, ' ') : 'Assurance lead';
}

export function p6NormalizeRecordedStatuses(byStatus?: Record<string, number> | null): {
  pending: number;
  fulfilled: number;
  partly: number;
  dropped: number;
  other: number;
  total: number;
} {
  let pending = 0;
  let fulfilled = 0;
  let partly = 0;
  let dropped = 0;
  let other = 0;

  for (const [rawKey, rawVal] of Object.entries(byStatus || {})) {
    const parsed = Number(rawVal);
    if (!Number.isFinite(parsed) || parsed <= 0) continue;
    const n = parsed;
    const key = rawKey.trim().toLowerCase().replace(/[\s-]+/g, '_');
    // Match Hub `visuals.rs::classify_p6_status`: check partial, drop, and negative qualifiers
    // before positive "fulfil"/"implement" substrings.
    if (key.includes('partly') || key.includes('partial')) {
      partly += n;
    } else if (key.includes('drop')) {
      dropped += n;
    } else if (
      key.includes('not_fulfil') ||
      key.includes('unfulfil') ||
      key.includes('not_implement') ||
      key.includes('unimplement') ||
      key.includes('pend')
    ) {
      pending += n;
    } else if (key === 'fimp' || key.includes('fulfil') || key.includes('implement')) {
      fulfilled += n;
    } else {
      other += n;
    }
  }

  return {
    pending,
    fulfilled,
    partly,
    dropped,
    other,
    total: pending + fulfilled + partly + dropped + other,
  };
}

export function p6SummarizeHouses(
  byHouse?: Record<string, VisualParliamentHouseCounts | number> | null,
): { lokSabha: number; rajyaSabha: number } {
  let lokSabha = 0;
  let rajyaSabha = 0;
  for (const [rawKey, val] of Object.entries(byHouse || {})) {
    const rawCount =
      typeof val === 'number'
        ? val
        : val && typeof val === 'object'
          ? Number(val.tasks)
          : 0;
    const count = Number.isFinite(rawCount) && rawCount > 0 ? rawCount : 0;
    const k = rawKey.trim().toLowerCase().replace(/[\s_-]+/g, '');
    if (k === 'loksabha' || k === 'ls') lokSabha += count;
    else if (k === 'rajyasabha' || k === 'rs') rajyaSabha += count;
  }
  return { lokSabha, rajyaSabha };
}

export function p6FilterMinistries(
  ministries: VisualParliamentMinistry[],
  query: string,
  statusFilter: 'all' | 'pending' | 'fulfilled' = 'all',
): VisualParliamentMinistry[] {
  const q = safeStr(query).trim().toLowerCase();
  return safeArr<VisualParliamentMinistry>(ministries).filter((m) => {
    if (!m || typeof m !== 'object') return false;
    if (statusFilter === 'pending' && (m.pending_count ?? 0) <= 0) return false;
    if (statusFilter === 'fulfilled' && (m.fulfilled_count ?? 0) <= 0) return false;
    if (!q) return true;
    return (
      safeStr(m.ministry).toLowerCase().includes(q) ||
      safeStr(m.ministry_key).toLowerCase().includes(q)
    );
  });
}

/** Exact ministry prefix token matching every P6 task title (`"${ministry} · ..."`). */
export function p6MinistryFilterQuery(ministry: string): string {
  const clean = safeStr(ministry).trim();
  return clean ? `${clean} ·` : '';
}

export function p6ShortText(text?: string | null, maxLen = 155): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '—';
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1).trimEnd()}…` : clean;
}

export function p6HouseShort(house?: string | null): string {
  const h = (house || '').trim().toLowerCase();
  if (h === 'lok sabha' || h === 'ls') return 'LS';
  if (h === 'rajya sabha' || h === 'rs') return 'RS';
  return house || '—';
}
