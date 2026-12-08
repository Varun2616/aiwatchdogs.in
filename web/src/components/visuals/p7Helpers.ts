import type { VisualOnlyOneBidAuthority, VisualOnlyOneBidCohortCounts, VisualOnlyOneBidRepeatWinner } from '../../types';
import { formatProcurementSignal } from '../../utils';
import {
  safeArr,
  safeStr,
  fmtCount,
  calcPct,
} from './shared';

/* ---------- 3G. P7 Only One Bid: single-bidder tenders & repeat-winner procurement patterns (2016–2026) ---------- */

export const P7_METHOD_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/main/projects/only-one-bid/METHODOLOGY.md';
export const P7_DEFAULT_HOOK =
  'When a public tender draws only one bid — or the same contractor keeps winning — what do the official records show?';
export const P7_INITIAL_AUTHORITIES = 12;
export const P7_INITIAL_WINNERS = 10;

export type P7CohortKey = 'single_bidder' | 'repeat_winner' | 'both';

export interface P7NormalizedCohort {
  key: P7CohortKey;
  label: string;
  shortLabel: string;
  tasks: number;
  done: number;
  claimed: number;
  open: number;
  pct: number;
  leads: number;
  flagged_inr_cr: number;
}

export interface P7NormalizedSignal {
  key:
    | 'single_bidder_repeat_winner'
    | 'unexplained_single_bidder'
    | 'repeat_winner_concentration'
    | 'short_window_or_process_gap';
  label: string;
  shortLabel: string;
  chipClass: string;
  fillClass: string;
  count: number;
  sharePct: number;
}

export function p7CohortLabel(cohort: string): string {
  const k = (cohort || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (k === 'single_bidder' || k === 'sb') return 'Single Bidder';
  if (k === 'repeat_winner' || k === 'rw') return 'Repeat Winner';
  if (k === 'both' || k === 'bo' || k === 'single_bidder_repeat_winner') {
    return 'Both: Single Bid + Repeat Winner';
  }
  return cohort ? cohort.replace(/_/g, ' ') : 'Procurement Cohort';
}

export function p7SignalLabel(signal: string): string {
  return formatProcurementSignal(signal).label;
}

/** Exact procuring-authority prefix token matching every P7 task title (`"${authority} · FY..."`). */
export function p7AuthorityFilterQuery(authority?: string | null): string {
  const clean = (authority || '').trim();
  return clean ? `${clean} ·` : '';
}

/** Concise bid-count readout for a P7 top-lead row, preserving qualified-only and 0 vs null hygiene. */
export function p7FormatLeadBids(lead: {
  bids_received?: number | null;
  technically_qualified_bids?: number | null;
  effective_bids?: number | null;
}): string {
  if (
    lead.bids_received != null &&
    lead.technically_qualified_bids != null &&
    lead.bids_received !== lead.technically_qualified_bids
  ) {
    return `${fmtCount(lead.bids_received)} rec → ${fmtCount(lead.technically_qualified_bids)} qual`;
  }
  if (lead.effective_bids != null) {
    return `${fmtCount(lead.effective_bids)} ${lead.effective_bids === 1 ? 'bid' : 'bids'}`;
  }
  if (lead.bids_received != null) {
    return `${fmtCount(lead.bids_received)} ${lead.bids_received === 1 ? 'bid' : 'bids'}`;
  }
  if (lead.technically_qualified_bids != null) {
    return `${fmtCount(lead.technically_qualified_bids)} qualified ${
      lead.technically_qualified_bids === 1 ? 'bid' : 'bids'
    }`;
  }
  return 'Bids unrecorded';
}

/** Honest display helper for Repeat-Winner Authority Share cell (never fabricates "0.0% single-bid"). */
export function p7FormatRepeatWinnerShare(w: {
  winner_share_by_count_pct?: number | null;
  share_by_count_pct?: number | null;
  winner_share_by_value_pct?: number | null;
  share_by_value_pct?: number | null;
  winner_total_wins?: number | null;
  total_wins?: number | null;
  win_count?: number | null;
  winner_single_bid_wins?: number | null;
  single_bid_wins?: number | null;
  tasks?: number | null;
}): { primary: string; secondary: string | null; barPct: number | null } {
  const shareCount = w.winner_share_by_count_pct ?? w.share_by_count_pct ?? null;
  const shareVal = w.winner_share_by_value_pct ?? w.share_by_value_pct ?? null;
  const wins = w.winner_total_wins ?? w.total_wins ?? w.win_count ?? 0;
  const singleWins = w.winner_single_bid_wins ?? w.single_bid_wins ?? 0;
  const tasksLabel = w.tasks != null && w.tasks > 0 ? `${fmtCount(w.tasks)} tasks` : null;

  if (shareCount != null && Number.isFinite(Number(shareCount))) {
    const sc = Number(shareCount);
    const sv = shareVal != null && Number.isFinite(Number(shareVal)) ? Number(shareVal) : null;
    return {
      primary: `${sc.toFixed(1)}% count`,
      secondary: sv != null ? `${sv.toFixed(1)}% value` : tasksLabel,
      barPct: sc > 0 ? Math.min(100, Math.max(4, sc)) : 0,
    };
  }
  if (shareVal != null && Number.isFinite(Number(shareVal))) {
    const sv = Number(shareVal);
    return {
      primary: `${sv.toFixed(1)}% value`,
      secondary: tasksLabel,
      barPct: sv > 0 ? Math.min(100, Math.max(4, sv)) : 0,
    };
  }
  if (singleWins > 0 && wins > 0) {
    const ratioPct = calcPct(singleWins, wins);
    return {
      primary: `${fmtCount(singleWins)}/${fmtCount(wins)} single-bid`,
      secondary: tasksLabel,
      barPct: ratioPct > 0 ? Math.min(100, Math.max(4, ratioPct)) : 0,
    };
  }
  return {
    primary: '—',
    secondary: tasksLabel,
    barPct: null,
  };
}

/** Filter token for a 10-year row in P7 (`FY2021-22` when provided, else the year token). */
export function p7YearFilterQuery(year: string, fiscalYear?: string): string {
  const fy = (fiscalYear || '').trim();
  if (fy) return fy;
  return (year || '').trim();
}

/** Normalize Track A `year_range` (either `["2016", "2026"]` or `"2016–2026"`) into a display range. */
export function p7FormatYearRange(raw?: string | string[] | null): string {
  if (Array.isArray(raw)) {
    const clean = raw.map((x) => String(x || '').trim()).filter(Boolean);
    if (clean.length >= 2) return `${clean[0]}–${clean[clean.length - 1]}`;
    if (clean.length === 1) return clean[0];
    return '2016–2026';
  }
  if (typeof raw === 'string' && raw.trim()) {
    return raw.trim();
  }
  return '2016–2026';
}

export function p7NormalizeCohorts(
  byCohort?: Record<string, VisualOnlyOneBidCohortCounts | number> | null,
): {
  singleBidder: P7NormalizedCohort;
  repeatWinner: P7NormalizedCohort;
  both: P7NormalizedCohort;
  totalTasks: number;
  totalDone: number;
  totalClaimed: number;
  totalOpen: number;
} {
  const readBucket = (
    key: P7CohortKey,
    shortLabel: string,
    aliases: string[],
  ): P7NormalizedCohort => {
    let raw: VisualOnlyOneBidCohortCounts | number | undefined;
    for (const [k, v] of Object.entries(byCohort || {})) {
      const norm = k.trim().toLowerCase().replace(/[\s-]+/g, '_');
      if (aliases.includes(norm)) {
        raw = v;
        break;
      }
    }
    if (typeof raw === 'number') {
      const tasks = Number.isFinite(raw) && raw > 0 ? raw : 0;
      return {
        key,
        label: p7CohortLabel(key),
        shortLabel,
        tasks,
        done: 0,
        claimed: 0,
        open: tasks,
        pct: 0,
        leads: 0,
        flagged_inr_cr: 0,
      };
    }
    const obj = raw && typeof raw === 'object' ? raw : null;
    const finiteNonNeg = (v: unknown) => {
      const n = Number(v);
      return Number.isFinite(n) && n > 0 ? n : 0;
    };
    const tasks = finiteNonNeg(obj?.tasks);
    const done = finiteNonNeg(obj?.done);
    const claimed = finiteNonNeg(obj?.claimed);
    const open =
      obj?.open != null ? finiteNonNeg(obj.open) : Math.max(0, tasks - done - claimed);
    const pct =
      obj?.pct != null && Number.isFinite(Number(obj.pct))
        ? Math.min(100, Math.max(0, Number(obj.pct)))
        : calcPct(done, tasks);
    return {
      key,
      label: p7CohortLabel(key),
      shortLabel,
      tasks,
      done,
      claimed,
      open,
      pct,
      leads: finiteNonNeg(obj?.leads),
      flagged_inr_cr: finiteNonNeg(obj?.flagged_inr_cr),
    };
  };

  const singleBidder = readBucket('single_bidder', 'Single Bidder', ['single_bidder', 'sb']);
  const repeatWinner = readBucket('repeat_winner', 'Repeat Winner', ['repeat_winner', 'rw']);
  const both = readBucket('both', 'Both: Single Bid + Repeat', [
    'both',
    'bo',
    'single_bidder_repeat_winner',
  ]);

  return {
    singleBidder,
    repeatWinner,
    both,
    totalTasks: singleBidder.tasks + repeatWinner.tasks + both.tasks,
    totalDone: singleBidder.done + repeatWinner.done + both.done,
    totalClaimed: singleBidder.claimed + repeatWinner.claimed + both.claimed,
    totalOpen: singleBidder.open + repeatWinner.open + both.open,
  };
}

export function p7NormalizeSignals(bySignal?: Record<string, number> | null): {
  items: P7NormalizedSignal[];
  total: number;
} {
  const ordered: Array<{
    key: P7NormalizedSignal['key'];
    fillClass: string;
  }> = [
    { key: 'single_bidder_repeat_winner', fillClass: 'pv-p7-signal-fill--combined' },
    { key: 'unexplained_single_bidder', fillClass: 'pv-p7-signal-fill--single' },
    { key: 'repeat_winner_concentration', fillClass: 'pv-p7-signal-fill--repeat' },
    { key: 'short_window_or_process_gap', fillClass: 'pv-p7-signal-fill--process' },
  ];

  const counts = ordered.map(({ key }) => Math.max(0, Number(bySignal?.[key]) || 0));
  const total = counts.reduce((acc, n) => acc + n, 0);

  const items: P7NormalizedSignal[] = ordered.map(({ key, fillClass }, idx) => {
    const meta = formatProcurementSignal(key);
    const count = counts[idx];
    return {
      key,
      label: meta.label,
      shortLabel: meta.shortLabel,
      chipClass: meta.chipClass,
      fillClass,
      count,
      sharePct: calcPct(count, total),
    };
  });

  return { items, total };
}

export function p7FilterAuthorities(
  authorities: VisualOnlyOneBidAuthority[],
  query: string,
  cohortFilter: 'all' | P7CohortKey = 'all',
  jurisdictionFilter = 'all',
): VisualOnlyOneBidAuthority[] {
  const q = safeStr(query).trim().toLowerCase();
  const jur = safeStr(jurisdictionFilter).trim().toLowerCase();
  return safeArr<VisualOnlyOneBidAuthority>(authorities).filter((a) => {
    if (!a || typeof a !== 'object') return false;
    if (cohortFilter === 'single_bidder' && (a.single_bidder_tasks ?? 0) <= 0) return false;
    if (cohortFilter === 'repeat_winner' && (a.repeat_winner_tasks ?? 0) <= 0) return false;
    if (cohortFilter === 'both' && (a.both_tasks ?? 0) <= 0) return false;
    if (jur && jur !== 'all' && safeStr(a.jurisdiction).trim().toLowerCase() !== jur) return false;
    if (!q) return true;
    return (
      safeStr(a.authority).toLowerCase().includes(q) ||
      safeStr(a.authority_key).toLowerCase().includes(q) ||
      safeStr(a.jurisdiction).toLowerCase().includes(q) ||
      safeStr(a.portal).toLowerCase().includes(q)
    );
  });
}

export function p7FilterRepeatWinners(
  winners: VisualOnlyOneBidRepeatWinner[],
  query: string,
  jurisdictionFilter = 'all',
): VisualOnlyOneBidRepeatWinner[] {
  const q = safeStr(query).trim().toLowerCase();
  const jur = safeStr(jurisdictionFilter).trim().toLowerCase();
  return safeArr<VisualOnlyOneBidRepeatWinner>(winners).filter((w) => {
    if (!w || typeof w !== 'object') return false;
    if (jur && jur !== 'all' && safeStr(w.jurisdiction).trim().toLowerCase() !== jur) return false;
    if (!q) return true;
    return (
      safeStr(w.winner_name).toLowerCase().includes(q) ||
      safeStr(w.normalized_winner_key).toLowerCase().includes(q) ||
      safeStr(w.authority).toLowerCase().includes(q) ||
      safeStr(w.jurisdiction).toLowerCase().includes(q) ||
      safeStr(w.portal).toLowerCase().includes(q)
    );
  });
}

export function p7ShortText(text?: string | null, maxLen = 140): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '—';
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1).trimEnd()}…` : clean;
}
