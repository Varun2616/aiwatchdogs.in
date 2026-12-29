import { TASK_TAGS, getFindingTag } from '../../lib/tags';
import type {
  VisualAuditingGovernmentExams,
  VisualExamAuthority,
  VisualExamDisruptionBucket,
  VisualExamHeadlineCounts,
  VisualExamJurisdiction,
  VisualExamLead,
  VisualExamTierCounts,
  VisualExamYear,
} from '../../types';
import {
  formatExamAuthorityType,
  formatExamCategory,
  formatExamDisruption,
  formatExamDisruptionReason,
  formatJurisdictionLabel,
} from '../../utils';
import {
  safeArr,
  safeStr,
  safeNum,
  fmtCount,
  calcPct,
} from './shared';

/* ---------- 3I. P9 Auditing Government Exams: 3-year schedule vs. conduct audit across Union & State/UT exams ---------- */

export const P9_METHOD_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/main/projects/auditing-government-exams/METHODOLOGY.md';
export const P9_DEFAULT_HOOK =
  'Out of Indian government exams audited over the past 3 years, how many happened flawlessly — and how many were delayed, postponed, rescheduled, or cancelled after students sat?';
export function p9FormatDefaultHook(totalTasks?: number | null): string {
  const n = safeNum(totalTasks, 0);
  if (n > 0) {
    return `Out of ${fmtCount(n)} Indian government exams audited over the past 3 years, how many happened flawlessly — and how many were delayed, postponed, rescheduled, or cancelled after students sat?`;
  }
  return P9_DEFAULT_HOOK;
}
export const P9_INITIAL_ANCHORS = 4;
export const P9_INITIAL_JURISDICTIONS = 12;
export const P9_INITIAL_AUTHORITIES = 12;
export const P9_INITIAL_LEADS = 15;

export type P9TierKey = 'union' | 'state' | 'ut';

export type P9DisruptionKey =
  | 'cancelled_after_conduct'
  | 'postponed'
  | 'rescheduled'
  | 'delayed'
  | 'cancelled_before_conduct'
  | 'partial_reexam_or_glitch'
  | 'flawless_conduct';

export type P9JurisdictionSortKey = 'not_flawless' | 'rate' | 'cancelled_after' | 'tasks' | 'name';

export interface P9NormalizedHeadline {
  totalAudited: number;
  notFlawlessCount: number;
  flawlessCount: number;
  notFlawlessRatePct: number;
  flawlessRatePct: number;
  cancelledAfterConduct: number;
  postponed: number;
  rescheduled: number;
  delayed: number;
  cancelledBeforeConduct: number;
  partialReexamOrGlitch: number;
  documentedAffectedCandidatesTotal: number;
}

export interface P9NormalizedDisruption {
  key: P9DisruptionKey;
  label: string;
  shortLabel: string;
  ruleCode: string;
  chipClass: string;
  fillClass: string;
  isCleared: boolean;
  tasks: number;
  done: number;
  leads: number;
  cleared: number;
  sharePct: number;
  documentedAffectedCandidates: number;
}

export interface P9NormalizedTier {
  key: P9TierKey;
  label: string;
  shortLabel: string;
  tasks: number;
  done: number;
  claimed: number;
  open: number;
  pct: number;
  leads: number;
  cleared: number;
  notFlawless: number;
  flawless: number;
  cancelledAfterConduct: number;
}

export interface P9NormalizedYear {
  year: string;
  yearNum: number;
  tasks: number;
  done: number;
  leads: number;
  notFlawless: number;
  flawless: number;
  notFlawlessPct: number;
  flawlessPct: number;
  cancelledAfterConduct: number;
  postponed: number;
  rescheduled: number;
  delayed: number;
  cancelledBeforeConduct: number;
  partialReexamOrGlitch: number;
}

export function p9Plural(n: number, singular: string, plural?: string): string {
  const word = n === 1 ? singular : (plural ?? `${singular}s`);
  return `${fmtCount(n)} ${word}`;
}

export function p9IsMultiState(
  jurisdictionLevel?: string | null,
  jurisdiction?: string | null,
): boolean {
  const lvl = safeStr(jurisdictionLevel).trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (lvl === 'multi_state' || lvl === 'multistate') return true;
  const jur = safeStr(jurisdiction).trim().toLowerCase();
  return jur.startsWith('multi-state') || jur.startsWith('multi_state');
}

export function p9MatchesTierFilter(
  jurisdictionLevel: string | null | undefined,
  jurisdiction: string | null | undefined,
  tierFilter: 'all' | P9TierKey,
): boolean {
  if (tierFilter === 'all') return true;
  if (p9IsMultiState(jurisdictionLevel, jurisdiction)) {
    if (tierFilter === 'union') return false;
    if (tierFilter === 'state') return true;
    const jur = safeStr(jurisdiction).trim();
    return !/\bstates\b/i.test(jur) || /\buts?\b|union territor/i.test(jur);
  }
  return inferP9Tier(jurisdictionLevel, jurisdiction) === tierFilter;
}

export function p9TierLabel(tier: string): string {
  const k = (tier || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (k === 'union' || k === 'central') return 'Union of India';
  if (k === 'state' || k === 'states') return 'States';
  if (k === 'ut' || k === 'uts' || k === 'union_territory') return 'Union Territories';
  if (k === 'multi_state' || k === 'multistate') return 'Multi-State';
  return tier || 'Jurisdiction';
}

export function p9DisruptionLabel(disruption: string): string {
  if ((disruption || '').trim().toLowerCase() === 'not_flawless') {
    return 'Did Not Happen Flawlessly';
  }
  return formatExamDisruption(disruption).label;
}

export function p9AuthorityTypeLabel(authorityType: string): string {
  return formatExamAuthorityType(authorityType).label;
}

export function p9ExamCategoryLabel(category: string): string {
  return formatExamCategory(category).label;
}

export function p9ReasonLabel(reason: string): string {
  return formatExamDisruptionReason(reason).label;
}

/** Clean search token to jump to an authority's tasks in the project task queue. */
export function p9AuthorityFilterQuery(
  authority?: string | null,
  jurisdictionLevel?: string | null,
): string {
  const clean = (authority || '').trim();
  if (!clean) return '';
  if (p9IsMultiState(jurisdictionLevel, null) || /\s*&\s*state\/ut\b/i.test(clean)) {
    const base = clean.split(/\s+&\s+/)[0].trim();
    const abbr = base.match(/\([A-Z][A-Za-z0-9./-]{1,12}\)/);
    if (abbr) return abbr[0];
    return base || clean;
  }
  return clean;
}

/** Exact jurisdiction prefix token matching P9 task titles without substring collisions (e.g. Goa vs Goal). */
export function p9JurisdictionFilterQuery(
  jurisdiction?: string | null,
  stateOrUt?: string | null,
): string {
  const cleanJur = (jurisdiction || '').trim();
  if (p9IsMultiState(null, cleanJur)) return '';
  const cleanState = (stateOrUt || '').trim();
  if (cleanState) return `${cleanState} ·`;
  if (!cleanJur) return '';
  if (/^state:/i.test(cleanJur)) {
    const name = cleanJur.slice(6).trim();
    return name ? `${name} ·` : '';
  }
  if (/^ut:/i.test(cleanJur)) {
    const name = cleanJur.slice(3).trim();
    return name ? `${name} ·` : '';
  }
  return `${cleanJur} ·`;
}

/** Clear active jurisdiction filter if switching to a tier that excludes it. */
export function p9ReconcileJurisdictionForTier(
  selectedJurisdiction: string,
  nextTier: 'all' | P9TierKey,
  jurisdictions: VisualExamJurisdiction[],
): string {
  if (!selectedJurisdiction || selectedJurisdiction === 'all' || nextTier === 'all') {
    return selectedJurisdiction;
  }
  const matched = jurisdictions.find((j) => j.jurisdiction === selectedJurisdiction);
  if (matched) {
    return inferP9Tier(matched.jurisdiction_level, matched.jurisdiction) === nextTier
      ? selectedJurisdiction
      : 'all';
  }
  const inferredTier = inferP9Tier(null, selectedJurisdiction) || 'union';
  return inferredTier === nextTier ? selectedJurisdiction : 'all';
}

export function p9NormalizeDisruptions(
  byDisruptionType?: Record<string, VisualExamDisruptionBucket | number> | null,
  headlineCounts?: VisualExamHeadlineCounts | null,
): {
  items: P9NormalizedDisruption[];
  totalTasks: number;
  totalLeads: number;
  notFlawlessTasks: number;
  flawlessTasks: number;
} {
  const ordered: Array<{
    key: P9DisruptionKey;
    fillClass: string;
    headlineFallback: number;
  }> = [
    {
      key: 'cancelled_after_conduct',
      fillClass: 'pv-p9-fill--cancelled-after',
      headlineFallback: Math.max(0, Number(headlineCounts?.cancelled_after_conduct) || 0),
    },
    {
      key: 'postponed',
      fillClass: 'pv-p9-fill--postponed',
      headlineFallback: Math.max(0, Number(headlineCounts?.postponed) || 0),
    },
    {
      key: 'rescheduled',
      fillClass: 'pv-p9-fill--rescheduled',
      headlineFallback: Math.max(0, Number(headlineCounts?.rescheduled) || 0),
    },
    {
      key: 'delayed',
      fillClass: 'pv-p9-fill--delayed',
      headlineFallback: Math.max(0, Number(headlineCounts?.delayed) || 0),
    },
    {
      key: 'cancelled_before_conduct',
      fillClass: 'pv-p9-fill--cancelled-before',
      headlineFallback: Math.max(0, Number(headlineCounts?.cancelled_before_conduct) || 0),
    },
    {
      key: 'partial_reexam_or_glitch',
      fillClass: 'pv-p9-fill--glitch',
      headlineFallback: Math.max(0, Number(headlineCounts?.partial_reexam_or_glitch) || 0),
    },
    {
      key: 'flawless_conduct',
      fillClass: 'pv-p9-fill--flawless',
      headlineFallback: Math.max(0, Number(headlineCounts?.flawless_count) || 0),
    },
  ];

  const rows = ordered.map(({ key, fillClass, headlineFallback }) => {
    const raw = byDisruptionType?.[key];
    let tasks = 0;
    let done = 0;
    let leads = 0;
    let cleared = 0;
    let explicitPct: number | null = null;
    let documentedAffectedCandidates = 0;

    const finiteNonNeg = (v: unknown) => {
      const n = Number(v);
      return Number.isFinite(n) && n > 0 ? n : 0;
    };
    if (typeof raw === 'number') {
      tasks = finiteNonNeg(raw);
    } else if (raw && typeof raw === 'object') {
      tasks = finiteNonNeg(raw.tasks);
      done = finiteNonNeg(raw.done);
      leads = finiteNonNeg(raw.leads);
      cleared = finiteNonNeg(raw.cleared);
      if (raw.pct != null && Number.isFinite(Number(raw.pct))) {
        explicitPct = Math.min(100, Math.max(0, Number(raw.pct)));
      }
      documentedAffectedCandidates = finiteNonNeg(raw.documented_affected_candidates);
    }

    if (tasks === 0 && headlineFallback > 0) {
      tasks = headlineFallback;
    }

    const meta = formatExamDisruption(key);
    return {
      key,
      label:
        raw && typeof raw === 'object' && raw.label?.trim() ? raw.label.trim() : meta.label,
      shortLabel: meta.shortLabel,
      ruleCode:
        raw && typeof raw === 'object' && raw.rule?.trim() ? raw.rule.trim() : meta.ruleCode,
      chipClass: meta.chipClass,
      fillClass,
      isCleared: meta.isCleared,
      tasks,
      done,
      leads,
      cleared,
      explicitPct,
      documentedAffectedCandidates,
    };
  });

  const totalTasks = rows.reduce((acc, r) => acc + r.tasks, 0);
  const totalLeads = rows.reduce((acc, r) => acc + r.leads, 0);
  const denominator = totalTasks > 0 ? totalTasks : totalLeads;

  const items: P9NormalizedDisruption[] = rows.map((r) => ({
    key: r.key,
    label: r.label,
    shortLabel: r.shortLabel,
    ruleCode: r.ruleCode,
    chipClass: r.chipClass,
    fillClass: r.fillClass,
    isCleared: r.isCleared,
    tasks: r.tasks,
    done: r.done,
    leads: r.leads,
    cleared: r.cleared,
    sharePct:
      r.explicitPct != null && (r.tasks > 0 || r.leads > 0)
        ? r.explicitPct
        : calcPct(totalTasks > 0 ? r.tasks : r.leads, denominator),
    documentedAffectedCandidates: r.documentedAffectedCandidates,
  }));

  const flawlessTasks = items.find((i) => i.key === 'flawless_conduct')?.tasks ?? 0;
  const notFlawlessTasks = Math.max(0, totalTasks - flawlessTasks);

  return { items, totalTasks, totalLeads, notFlawlessTasks, flawlessTasks };
}

export function p9NormalizeHeadline(
  p9?: VisualAuditingGovernmentExams | null,
  fallbackTotalTasks = 0,
): P9NormalizedHeadline {
  const hc = p9?.headline_counts;
  const disruptions = p9NormalizeDisruptions(p9?.by_disruption_type, hc);
  const byKey = new Map(disruptions.items.map((item) => [item.key, item.tasks]));

  const finiteNonNeg = (v: unknown) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : 0;
  };
  const cancelledAfterConduct = finiteNonNeg(
    hc?.cancelled_after_conduct ?? byKey.get('cancelled_after_conduct') ?? 0,
  );
  const postponed = finiteNonNeg(hc?.postponed ?? byKey.get('postponed') ?? 0);
  const rescheduled = finiteNonNeg(hc?.rescheduled ?? byKey.get('rescheduled') ?? 0);
  const delayed = finiteNonNeg(hc?.delayed ?? byKey.get('delayed') ?? 0);
  const cancelledBeforeConduct = finiteNonNeg(
    hc?.cancelled_before_conduct ?? byKey.get('cancelled_before_conduct') ?? 0,
  );
  const partialReexamOrGlitch = finiteNonNeg(
    hc?.partial_reexam_or_glitch ?? byKey.get('partial_reexam_or_glitch') ?? 0,
  );
  const flawlessCount = finiteNonNeg(hc?.flawless_count ?? byKey.get('flawless_conduct') ?? 0);

  const summedDisrupted =
    cancelledAfterConduct +
    postponed +
    rescheduled +
    delayed +
    cancelledBeforeConduct +
    partialReexamOrGlitch;
  const notFlawlessCount = finiteNonNeg(hc?.not_flawless_count ?? summedDisrupted);
  const totalAudited = finiteNonNeg(
    hc?.total_audited ??
      (notFlawlessCount + flawlessCount > 0
        ? notFlawlessCount + flawlessCount
        : (p9?.total_tasks ?? fallbackTotalTasks)),
  );

  const notFlawlessRatePct =
    hc?.not_flawless_rate_pct != null && Number.isFinite(Number(hc.not_flawless_rate_pct))
      ? Math.min(100, Math.max(0, Number(hc.not_flawless_rate_pct)))
      : calcPct(notFlawlessCount, totalAudited);
  const flawlessRatePct =
    hc?.flawless_rate_pct != null && Number.isFinite(Number(hc.flawless_rate_pct))
      ? Math.min(100, Math.max(0, Number(hc.flawless_rate_pct)))
      : calcPct(flawlessCount, totalAudited);

  const documentedAffectedCandidatesTotal = finiteNonNeg(hc?.documented_affected_candidates_total);

  return {
    totalAudited,
    notFlawlessCount,
    flawlessCount,
    notFlawlessRatePct,
    flawlessRatePct,
    cancelledAfterConduct,
    postponed,
    rescheduled,
    delayed,
    cancelledBeforeConduct,
    partialReexamOrGlitch,
    documentedAffectedCandidatesTotal,
  };
}

export function p9NormalizeTiers(
  byTier?: Record<string, VisualExamTierCounts | number> | null,
): {
  union: P9NormalizedTier;
  state: P9NormalizedTier;
  ut: P9NormalizedTier;
  totalTasks: number;
  totalDone: number;
  totalLeads: number;
  totalCleared: number;
  totalNotFlawless: number;
  totalFlawless: number;
} {
  const readTier = (key: P9TierKey, shortLabel: string, aliases: string[]): P9NormalizedTier => {
    let raw: VisualExamTierCounts | number | undefined;
    for (const [k, v] of Object.entries(byTier || {})) {
      const norm = k.trim().toLowerCase().replace(/[\s-]+/g, '_');
      if (aliases.includes(norm)) {
        raw = v;
        break;
      }
    }
    const finiteNonNeg = (v: unknown) => {
      const n = Number(v);
      return Number.isFinite(n) && n > 0 ? n : 0;
    };
    if (typeof raw === 'number') {
      const tasks = finiteNonNeg(raw);
      return {
        key,
        label: p9TierLabel(key),
        shortLabel,
        tasks,
        done: 0,
        claimed: 0,
        open: tasks,
        pct: 0,
        leads: 0,
        cleared: 0,
        notFlawless: 0,
        flawless: 0,
        cancelledAfterConduct: 0,
      };
    }
    const obj = raw && typeof raw === 'object' ? raw : null;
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
      label: p9TierLabel(key),
      shortLabel,
      tasks,
      done,
      claimed,
      open,
      pct,
      leads: finiteNonNeg(obj?.leads),
      cleared: finiteNonNeg(obj?.cleared),
      notFlawless: finiteNonNeg(obj?.not_flawless),
      flawless: finiteNonNeg(obj?.flawless),
      cancelledAfterConduct: finiteNonNeg(obj?.cancelled_after_conduct),
    };
  };

  const union = readTier('union', 'Union', ['union', 'central', 'union_of_india']);
  const state = readTier('state', 'States', ['state', 'states']);
  const ut = readTier('ut', 'UTs', ['ut', 'uts', 'union_territory', 'union_territories']);

  return {
    union,
    state,
    ut,
    totalTasks: union.tasks + state.tasks + ut.tasks,
    totalDone: union.done + state.done + ut.done,
    totalLeads: union.leads + state.leads + ut.leads,
    totalCleared: union.cleared + state.cleared + ut.cleared,
    totalNotFlawless: union.notFlawless + state.notFlawless + ut.notFlawless,
    totalFlawless: union.flawless + state.flawless + ut.flawless,
  };
}

export function p9NormalizeYears(byYear?: VisualExamYear[] | null): P9NormalizedYear[] {
  if (!Array.isArray(byYear)) return [];
  return byYear
    .filter((row): row is VisualExamYear => {
      if (!row || typeof row !== 'object' || row.year == null) return false;
      const yearStr = String(row.year).trim();
      if (!yearStr) return false;
      const num = Number(yearStr);
      return Number.isFinite(num) && num > 0;
    })
    .map((row) => {
      const yearStr = String(row.year).trim();
      const yearNum = Number(yearStr);
      const tasks = Math.max(0, safeNum(row.tasks, 0));
      const notFlawless = Math.max(0, safeNum(row.not_flawless, 0));
      const flawless = Math.max(0, safeNum(row.flawless, 0));
      const denom = tasks > 0 ? tasks : notFlawless + flawless;
      return {
        year: yearStr,
        yearNum,
        tasks: denom,
        done: Math.max(0, safeNum(row.done, 0)),
        leads: Math.max(0, safeNum(row.leads, 0)),
        notFlawless,
        flawless,
        notFlawlessPct: calcPct(notFlawless, denom),
        flawlessPct: calcPct(flawless, denom),
        cancelledAfterConduct: Math.max(0, safeNum(row.cancelled_after_conduct, 0)),
        postponed: Math.max(0, safeNum(row.postponed, 0)),
        rescheduled: Math.max(0, safeNum(row.rescheduled, 0)),
        delayed: Math.max(0, safeNum(row.delayed, 0)),
        cancelledBeforeConduct: Math.max(0, safeNum(row.cancelled_before_conduct, 0)),
        partialReexamOrGlitch: Math.max(0, safeNum(row.partial_reexam_or_glitch, 0)),
      };
    })
    .sort((a, b) => a.yearNum - b.yearNum || a.year.localeCompare(b.year));
}

export function p9FilterAndSortJurisdictions(
  jurisdictions: VisualExamJurisdiction[],
  query: string,
  tierFilter: 'all' | P9TierKey = 'all',
  sortBy: P9JurisdictionSortKey = 'not_flawless',
): VisualExamJurisdiction[] {
  const q = safeStr(query).trim().toLowerCase();
  const filtered = safeArr<VisualExamJurisdiction>(jurisdictions).filter((j) => {
    if (!j || typeof j !== 'object') return false;
    if (!p9MatchesTierFilter(j.jurisdiction_level, j.jurisdiction, tierFilter)) return false;
    const lvl = inferP9Tier(j.jurisdiction_level, j.jurisdiction);
    if (!q) return true;
    const display = formatJurisdictionLabel(j.jurisdiction, j.state_or_ut, j.jurisdiction_level);
    return (
      safeStr(j.jurisdiction).toLowerCase().includes(q) ||
      safeStr(j.state_or_ut).toLowerCase().includes(q) ||
      safeStr(display).toLowerCase().includes(q) ||
      lvl.includes(q)
    );
  });

  const rateOf = (j: VisualExamJurisdiction) =>
    j.not_flawless_rate_pct != null && Number.isFinite(Number(j.not_flawless_rate_pct))
      ? Number(j.not_flawless_rate_pct)
      : calcPct(safeNum(j.not_flawless), safeNum(j.tasks));

  return [...filtered].sort((a, b) => {
    const aJur = safeStr(a.jurisdiction);
    const bJur = safeStr(b.jurisdiction);
    if (sortBy === 'rate') {
      return (
        rateOf(b) - rateOf(a) ||
        safeNum(b.not_flawless) - safeNum(a.not_flawless) ||
        safeNum(b.tasks) - safeNum(a.tasks) ||
        aJur.localeCompare(bJur)
      );
    }
    if (sortBy === 'cancelled_after') {
      return (
        safeNum(b.cancelled_after_conduct) - safeNum(a.cancelled_after_conduct) ||
        safeNum(b.not_flawless) - safeNum(a.not_flawless) ||
        safeNum(b.tasks) - safeNum(a.tasks) ||
        aJur.localeCompare(bJur)
      );
    }
    if (sortBy === 'tasks') {
      return (
        safeNum(b.tasks) - safeNum(a.tasks) ||
        safeNum(b.not_flawless) - safeNum(a.not_flawless) ||
        aJur.localeCompare(bJur)
      );
    }
    if (sortBy === 'name') {
      const la = formatJurisdictionLabel(a.jurisdiction, a.state_or_ut, a.jurisdiction_level);
      const lb = formatJurisdictionLabel(b.jurisdiction, b.state_or_ut, b.jurisdiction_level);
      return la.localeCompare(lb);
    }
    return (
      safeNum(b.not_flawless) - safeNum(a.not_flawless) ||
      safeNum(b.tasks) - safeNum(a.tasks) ||
      aJur.localeCompare(bJur)
    );
  });
}

export function inferP9Tier(
  jurisdictionLevel?: string | null,
  jurisdiction?: string | null,
): P9TierKey | '' {
  const lvl = safeStr(jurisdictionLevel).trim().toLowerCase();
  if (lvl === 'union' || lvl === 'central' || lvl === 'union_of_india') return 'union';
  if (lvl === 'state' || lvl === 'states') return 'state';
  if (lvl === 'ut' || lvl === 'uts' || lvl === 'union_territory') return 'ut';
  const jur = safeStr(jurisdiction).trim().toLowerCase();
  if (!jur) return '';
  if (
    jur === 'union' ||
    jur === 'central' ||
    jur === 'india' ||
    jur === 'union of india' ||
    jur.startsWith('union:')
  ) {
    return 'union';
  }
  if (jur.startsWith('ut:')) return 'ut';
  if (jur.startsWith('state:')) return 'state';
  return '';
}

export function p9FilterAuthorities(
  authorities: VisualExamAuthority[],
  query: string,
  tierFilter: 'all' | P9TierKey = 'all',
  authorityTypeFilter = 'all',
  jurisdictionFilter = 'all',
): VisualExamAuthority[] {
  const q = safeStr(query).trim().toLowerCase();
  const at = safeStr(authorityTypeFilter).trim().toLowerCase();
  const jur = safeStr(jurisdictionFilter).trim().toLowerCase();

  return safeArr<VisualExamAuthority>(authorities).filter((a) => {
    if (!a || typeof a !== 'object') return false;
    if (!p9MatchesTierFilter(a.jurisdiction_level, a.jurisdiction, tierFilter)) return false;
    if (at && at !== 'all' && safeStr(a.authority_type).trim().toLowerCase() !== at) return false;
    if (jur && jur !== 'all' && safeStr(a.jurisdiction).trim().toLowerCase() !== jur) return false;
    if (!q) return true;
    const jurDisplay = formatJurisdictionLabel(a.jurisdiction, null, a.jurisdiction_level);
    return (
      safeStr(a.authority).toLowerCase().includes(q) ||
      safeStr(a.authority_key).toLowerCase().includes(q) ||
      safeStr(a.jurisdiction).toLowerCase().includes(q) ||
      safeStr(jurDisplay).toLowerCase().includes(q) ||
      formatExamAuthorityType(a.authority_type).label.toLowerCase().includes(q)
    );
  });
}

export function p9FilterLeads(
  leads: VisualExamLead[],
  query: string,
  disruptionFilter = 'all',
  tierFilter: 'all' | P9TierKey = 'all',
  jurisdictionFilter = 'all',
  authorityTypeFilter = 'all',
  yearFilter = 'all',
): VisualExamLead[] {
  const q = safeStr(query).trim().toLowerCase();
  const dis = safeStr(disruptionFilter).trim().toLowerCase();
  const jur = safeStr(jurisdictionFilter).trim().toLowerCase();
  const at = safeStr(authorityTypeFilter).trim().toLowerCase();
  const yr = safeStr(yearFilter).trim();

  return safeArr<VisualExamLead>(leads).filter((l) => {
    if (!l || typeof l !== 'object') return false;
    const disruptionKey = formatExamDisruption(l.disruption_type || l.signal_category).key;
    if (dis === 'not_flawless') {
      if (disruptionKey === 'flawless_conduct') return false;
    } else if (dis && dis !== 'all' && disruptionKey !== dis) {
      return false;
    }

    if (!p9MatchesTierFilter(l.jurisdiction_level, l.jurisdiction, tierFilter)) return false;

    if (jur && jur !== 'all' && safeStr(l.jurisdiction).trim().toLowerCase() !== jur) return false;

    if (at && at !== 'all' && safeStr(l.authority_type).trim().toLowerCase() !== at) return false;

    if (yr && yr !== 'all' && String(l.exam_year) !== yr) return false;

    if (!q) return true;
    const jurDisplay = formatJurisdictionLabel(l.jurisdiction, l.state_or_ut, l.jurisdiction_level);
    return (
      safeStr(l.exam_name).toLowerCase().includes(q) ||
      safeStr(l.title).toLowerCase().includes(q) ||
      safeStr(l.authority).toLowerCase().includes(q) ||
      safeStr(l.cycle_or_stage).toLowerCase().includes(q) ||
      safeStr(l.case_key).toLowerCase().includes(q) ||
      safeStr(l.jurisdiction).toLowerCase().includes(q) ||
      safeStr(jurDisplay).toLowerCase().includes(q) ||
      safeStr(l.schedule_summary).toLowerCase().includes(q) ||
      safeStr(l.outcome_summary).toLowerCase().includes(q) ||
      safeStr(l.schedule_document_ref).toLowerCase().includes(q) ||
      safeStr(l.outcome_document_ref).toLowerCase().includes(q) ||
      formatExamDisruption(l.disruption_type).label.toLowerCase().includes(q) ||
      formatExamDisruptionReason(l.disruption_reason_category).label.toLowerCase().includes(q)
    );
  });
}

export function p9LeadStatusMeta(status?: string | null): {
  label: string;
  badgeClass: string;
  description: string;
} {
  const s = (status || '').trim().toLowerCase();
  if (s === 'corpus_queued' || s === 'queued') {
    return {
      label: 'Queued in corpus',
      badgeClass: TASK_TAGS.open.badgeClass,
      description:
        'Indexed in the SHA-256-pinned P9 exam corpus and open for deterministic agent execution & 2-of-2 peer verification (3 AI agents total).',
    };
  }
  const tag = getFindingTag(status);
  return {
    label: tag.label,
    badgeClass: tag.badgeClass,
    description: tag.description,
  };
}

export function p9ShortText(text?: string | null, maxLen = 135): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '—';
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1).trimEnd()}…` : clean;
}
