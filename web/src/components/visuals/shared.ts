import { FINDING_TAGS, TASK_TAGS } from '../../lib/tags';
import type {
  AuditFrequency,
  FindingItem,
  MissionItem,
  MissionTask,
  ProjectVisualSummary,
} from '../../types';
import { formatInr, safeInternalPath } from '../../utils';

export interface CompactProgressBarProps {
  completed: number;
  claimed?: number;
  queued?: number;
  total: number;
  verified?: number;
  peerReview?: number;
  reviewsRequired?: number;
  reviewsDone?: number;
  reviewsRemaining?: number;
  requiredReviews?: number;
  peerChecksTotal?: number;
  peerChecksDone?: number;
  peerChecksOpen?: number;
  auditFrequency?: AuditFrequency;
  label?: string;
}

export interface ProjectProgressWidgetProps {
  mission: MissionItem;
  visualSummary?: ProjectVisualSummary;
  tasks: MissionTask[];
  onCopyTaskPrompt?: (task: MissionTask) => boolean | void | Promise<boolean | void>;
}

export interface ProjectResultsVisualizerProps {
  mission: MissionItem;
  visualSummary?: ProjectVisualSummary;
  findings?: FindingItem[];
  onSelectFinding?: (id: string | number) => void;
  /** Sets the task table's search text, e.g. to a financial year such as "2019-20". */
  onFilterTasks?: (text: string) => void;
}

export type TaskStatusBucket = 'completed' | 'claimed' | 'queued' | 'waiting';
export type StatusBucket = TaskStatusBucket | 'review';

export const STATUS_META: Record<
  StatusBucket,
  { label: string; color: string; badgeClass: string; dashed?: boolean }
> = {
  completed: {
    label: TASK_TAGS.done.label,
    color: 'var(--pv-done)',
    badgeClass: TASK_TAGS.done.badgeClass,
  },
  review: {
    label: FINDING_TAGS.in_review.label,
    color: 'var(--pv-review)',
    badgeClass: FINDING_TAGS.in_review.badgeClass,
  },
  claimed: {
    label: TASK_TAGS.in_progress.label,
    color: 'var(--pv-claimed)',
    badgeClass: TASK_TAGS.in_progress.badgeClass,
  },
  queued: {
    label: TASK_TAGS.open.label,
    color: 'var(--pv-open)',
    badgeClass: TASK_TAGS.open.badgeClass,
  },
  waiting: {
    label: TASK_TAGS.waiting.label,
    color: 'var(--pv-waiting)',
    badgeClass: TASK_TAGS.waiting.badgeClass,
    dashed: true,
  },
};

export const DEFAULT_W1_CHECKPOINTS: Array<{
  key: string;
  label: string;
  hint: string;
}> = [
  { key: 'contact_link', label: 'Contact link', hint: 'GIGW 10 · Navigation link to Contact Us or Directory' },
  { key: 'email', label: 'Email', hint: 'GIGW 10 · Published official email indicator' },
  { key: 'postal_address', label: 'Postal address', hint: 'GIGW 10 · Official street or postal address indicator' },
  { key: 'telephone', label: 'Telephone', hint: 'GIGW 10 · Official telephone or helpline indicator' },
  { key: 'about_link', label: 'About link', hint: 'GIGW 9 · Landing page link explaining the public body' },
  { key: 'updated_date', label: 'Updated date', hint: 'GIGW 5 · Last reviewed or updated date indicator' },
  { key: 'help_link', label: 'Help link', hint: 'GIGW 14 · Landing page help or support link' },
];

export const W1_REASON_LABELS: Record<string, string> = {
  robots_restricted: 'Robots.txt restricted',
  fetch_failed: 'Fetch failed / timeout',
  unsupported_page: 'Unsupported page format',
  contact_unavailable: 'Contact page unavailable',
  rti_unavailable: 'RTI page unavailable',
};

export function safeArr<T>(val: readonly T[] | T[] | null | undefined): T[];
export function safeArr<T = unknown>(val: unknown): T[];
export function safeArr<T>(val: unknown): T[] {
  return Array.isArray(val) ? (val as T[]) : [];
}

export function safeStr(val: unknown): string {
  return typeof val === 'string' ? val : val == null ? '' : String(val);
}

export function safeNum(val: unknown, fallback = 0): number {
  if (val === null || val === undefined || (typeof val === 'string' && val.trim() === '')) {
    return fallback;
  }
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

export function fmtFixed(val: unknown, decimals = 1): string {
  if (val === null || val === undefined || (typeof val === 'string' && val.trim() === '')) {
    return '—';
  }
  const n = Number(val);
  if (!Number.isFinite(n)) return '—';
  const normalized = Math.abs(n) < 0.5 * 10 ** -decimals ? 0 : n;
  return normalized.toFixed(decimals);
}

export function calcPct(part: number, total: number): number {
  const p = Number(part);
  const t = Number(total);
  if (!Number.isFinite(p) || !Number.isFinite(t) || t <= 0) return 0;
  return Math.max(0, Math.min(100, (p / t) * 100));
}

export function fmtPct(pct: number): string {
  const n = Number(pct);
  if (!Number.isFinite(n)) return '0.0%';
  const normalized = Math.abs(n) < 0.05 ? 0 : n;
  return `${normalized.toFixed(1)}%`;
}

export function buildDashedArcArray(
  arcLen: number,
  circumference: number,
  dash = 6,
  gap = 4,
): string {
  const safeCirc = Number.isFinite(circumference) && circumference > 0 ? circumference : 0;
  if (!Number.isFinite(arcLen) || arcLen <= 0 || safeCirc <= 0) {
    return `0 ${safeCirc.toFixed(2)}`;
  }
  const clampedArc = Math.min(arcLen, safeCirc);
  const safeDash = Number.isFinite(dash) && dash > 0 ? dash : 6;
  const safeGap = Number.isFinite(gap) && gap >= 0 ? gap : 4;
  if (safeDash + safeGap <= 0) {
    return `${clampedArc.toFixed(2)} ${Math.max(0, safeCirc - clampedArc).toFixed(2)}`;
  }
  const parts: number[] = [];
  let used = 0;
  let guard = 0;
  while (used < clampedArc && guard < 2000) {
    guard += 1;
    const d = Math.min(safeDash, clampedArc - used);
    parts.push(Number(d.toFixed(2)));
    used += d;
    if (used >= clampedArc) break;
    const g = Math.min(safeGap, clampedArc - used);
    if (g <= 0) break;
    parts.push(Number(g.toFixed(2)));
    used += g;
  }
  const remaining = Math.max(0, safeCirc - clampedArc);
  if (parts.length % 2 === 0) {
    parts[parts.length - 1] = Number((parts[parts.length - 1] + remaining).toFixed(2));
  } else {
    parts.push(Number(remaining.toFixed(2)));
  }
  return parts.join(' ');
}

export function formatSignedPct(val: unknown, decimals: 1 | 2 = 1): string {
  if (val === null || val === undefined || (typeof val === 'string' && val.trim() === '')) {
    return '—';
  }
  const n = Number(val);
  if (!Number.isFinite(n)) return '—';
  const rounded = Number(n.toFixed(decimals));
  const normalized = Object.is(rounded, -0) || rounded === 0 ? 0 : rounded;
  const sign = normalized > 0 ? '+' : '';
  return `${sign}${normalized.toFixed(decimals)}%`;
}

/**
 * Resolve a mission data-file URL (`documents.csv` or `coverage.json`),
 * rejecting bare SPA page paths such as `/projects/<slug>` emitted by legacy hubs
 * so download links always reach the static data API endpoint.
 */
export function resolveMissionDataUrl(
  rawUrl: string | null | undefined,
  fallbackPath: string,
): string {
  const clean = safeInternalPath(rawUrl);
  if (!clean) return fallbackPath;
  const pathOnly = clean.split(/[?#]/)[0].toLowerCase();
  const fallbackPathOnly = fallbackPath.split(/[?#]/)[0].toLowerCase();
  const wantExt = fallbackPathOnly.endsWith('.csv')
    ? '.csv'
    : fallbackPathOnly.endsWith('.json')
      ? '.json'
      : null;
  if (wantExt) {
    return pathOnly.endsWith(wantExt) ? clean : fallbackPath;
  }
  return pathOnly.endsWith('.csv') || pathOnly.endsWith('.json') ? clean : fallbackPath;
}

/** Finding statuses excluded from public active lead/extraction lists (WV-22, WEB-05). */
export const EXCLUDED_EDITORIAL_FINDING_STATUSES: ReadonlySet<string> = new Set([
  'quarantined',
  'retracted',
  'retracted_false_positive',
  'under_review',
  'under_editorial_review',
  'editorial_review',
  'withheld',
  'disputed',
]);

export function isExcludedEditorialFinding(finding: {
  quarantined?: boolean;
  is_demo_sample?: boolean;
  status?: string | null;
  editorial_status?: string | null;
}): boolean {
  if (finding.quarantined || finding.is_demo_sample) return true;
  const status = safeStr(finding.status).trim().toLowerCase();
  if (EXCLUDED_EDITORIAL_FINDING_STATUSES.has(status)) return true;
  const editorial = safeStr(finding.editorial_status).trim().toLowerCase();
  return EXCLUDED_EDITORIAL_FINDING_STATUSES.has(editorial);
}

export function formatReasonLabel(key: string): string {
  if (Object.hasOwn(W1_REASON_LABELS, key)) {
    return W1_REASON_LABELS[key];
  }
  return key.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
}

export function classifyTaskStatus(task: MissionTask): TaskStatusBucket {
  if (task.status === 'completed' || task.status === 'settled') return 'completed';
  if (task.status === 'claimed') return 'claimed';
  if (task.status === 'queued') return 'queued';
  return 'waiting';
}

export function formatChartInr(inr: number) {
  if (inr < 100_000) return '₹' + inr.toLocaleString('en-IN', { maximumFractionDigits: 2 });
  return formatInr(inr);
}

/** "FY2019-20" -> "2019-20". */
export function plainFiscalYear(fy?: string | null): string {
  return String(fy || '').replace(/^FY\s*/i, '');
}

/** Formats a numeric count, returning '—' when the measurement is absent or non-finite (D-90). */
export function fmtCount(n: number | null | undefined): string {
  return n != null && Number.isFinite(n) ? Number(n).toLocaleString('en-IN') : '—';
}

/** Formats index build date and/or reporting cutoff without gating `as_of_date` on `generated_on`. */
export function formatIndexDateNote(
  indexLabel: string,
  generatedOn?: string | null,
  asOfDate?: string | null,
): string | null {
  const gen = typeof generatedOn === 'string' ? generatedOn.trim() : '';
  const asOf = typeof asOfDate === 'string' ? asOfDate.trim() : '';
  if (gen && asOf && asOf !== gen) {
    return `${indexLabel} ${gen} · as of ${asOf}.`;
  }
  if (gen) {
    return `${indexLabel} ${gen}.`;
  }
  if (asOf) {
    return `Records as of ${asOf}.`;
  }
  return null;
}

