import type {
  VisualSovereignLiesCategory,
  VisualSovereignLiesJurisdiction,
  VisualSovereignLiesLead,
  VisualSovereignLiesMechanismCounts,
  VisualSovereignLiesScheme,
  VisualSovereignLiesTierCounts,
} from '../../types';
import {
  formatJurisdictionLabel,
  formatRetroactiveImpact,
  formatSchemeCategory,
  formatWalkbackMechanism,
} from '../../utils';
import { safeArr, safeStr, calcPct } from './shared';

/* ---------- 3H. P8 Sovereign Lies: launch promises vs. subsequent revisions across Union & State/UT schemes ---------- */

export const P8_METHOD_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/main/projects/sovereign-lies/METHODOLOGY.md';
export const P8_DEFAULT_HOOK =
  'The government made a promise when it launched the scheme. Did it keep it?';
export const P8_INITIAL_JURISDICTIONS = 12;
export const P8_INITIAL_SCHEMES = 12;

export type P8TierKey = 'union' | 'state' | 'ut';

export type P8MechanismKey =
  | 'retroactive_tax_reversal'
  | 'midstream_benefit_cut'
  | 'premature_discontinuation'
  | 'eligibility_narrowing'
  | 'lockin_or_exit_restriction'
  | 'arrears_or_unfunded_promise'
  | 'grandfathered_or_honored';

export interface P8NormalizedTier {
  key: P8TierKey;
  label: string;
  shortLabel: string;
  tasks: number;
  done: number;
  claimed: number;
  open: number;
  pct: number;
  leads: number;
  cleared: number;
  flagged_inr_cr: number;
}

export interface P8NormalizedMechanism {
  key: P8MechanismKey;
  label: string;
  shortLabel: string;
  chipClass: string;
  fillClass: string;
  isCleared: boolean;
  tasks: number;
  leads: number;
  sharePct: number;
}

export interface P8NormalizedCategory {
  category: string;
  label: string;
  shortLabel: string;
  tasks: number;
  done: number;
  leads: number;
  cleared: number;
  flagged_inr_cr: number;
}

export interface P8NormalizedImpact {
  key: string;
  label: string;
  shortLabel: string;
  chipClass: string;
  count: number;
  sharePct: number;
}

export function p8IsMultiState(
  jurisdictionLevel?: string | null,
  jurisdiction?: string | null,
): boolean {
  const lvl = safeStr(jurisdictionLevel).trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (lvl === 'multi_state' || lvl === 'multistate') return true;
  const jur = safeStr(jurisdiction).trim().toLowerCase();
  return jur.startsWith('multi-state') || jur.startsWith('multi_state');
}

export function p8MatchesTierFilter(
  jurisdictionLevel: string | null | undefined,
  jurisdiction: string | null | undefined,
  tierFilter: 'all' | P8TierKey,
): boolean {
  if (tierFilter === 'all') return true;
  if (p8IsMultiState(jurisdictionLevel, jurisdiction)) {
    if (tierFilter === 'union') return false;
    if (tierFilter === 'state') return true;
    const jur = safeStr(jurisdiction).trim();
    return !/\bstates\b/i.test(jur) || /\buts?\b|union territor/i.test(jur);
  }
  return inferP8Tier(jurisdictionLevel, jurisdiction) === tierFilter;
}

export function p8TierLabel(tier: string): string {
  const k = (tier || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (k === 'union' || k === 'central') return 'Union of India';
  if (k === 'state' || k === 'states') return 'States';
  if (k === 'ut' || k === 'uts' || k === 'union_territory') return 'Union Territories';
  if (k === 'multi_state' || k === 'multistate') return 'Multi-State';
  return tier || 'Jurisdiction';
}

export function p8MechanismLabel(mechanism: string): string {
  return formatWalkbackMechanism(mechanism).label;
}

export function p8CategoryLabel(category: string): string {
  return formatSchemeCategory(category).label;
}

export function p8ImpactLabel(impact: string): string {
  return formatRetroactiveImpact(impact).label;
}

/** Clean search token to jump to a scheme's tasks in the project task queue. */
export function p8SchemeFilterQuery(
  schemeName?: string | null,
  jurisdictionLevel?: string | null,
): string {
  const clean = (schemeName || '').trim();
  if (!clean) return '';
  if (p8IsMultiState(jurisdictionLevel, null)) {
    const stripped = clean.replace(/^[^—–]{2,48}\s+[—–]\s+/, '').trim();
    return stripped || clean;
  }
  return clean;
}

/** Exact jurisdiction prefix token matching every P8 task title (`"${jur_short} · ..."`). */
export function p8JurisdictionFilterQuery(
  jurisdiction?: string | null,
  stateOrUt?: string | null,
): string {
  const cleanJur = (jurisdiction || '').trim();
  if (p8IsMultiState(null, cleanJur)) return '';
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
export function p8ReconcileJurisdictionForTier(
  selectedJurisdiction: string,
  nextTier: 'all' | P8TierKey,
  jurisdictions: VisualSovereignLiesJurisdiction[],
): string {
  if (!selectedJurisdiction || selectedJurisdiction === 'all' || nextTier === 'all') {
    return selectedJurisdiction;
  }
  const matched = jurisdictions.find((j) => j.jurisdiction === selectedJurisdiction);
  if (matched) {
    return inferP8Tier(matched.jurisdiction_level, matched.jurisdiction) === nextTier
      ? selectedJurisdiction
      : 'all';
  }
  const inferredTier = inferP8Tier(null, selectedJurisdiction) || 'union';
  return inferredTier === nextTier ? selectedJurisdiction : 'all';
}

export function p8NormalizeTiers(
  byTier?: Record<string, VisualSovereignLiesTierCounts | number> | null,
): {
  union: P8NormalizedTier;
  state: P8NormalizedTier;
  ut: P8NormalizedTier;
  totalTasks: number;
  totalDone: number;
  totalLeads: number;
  totalCleared: number;
} {
  const readTier = (
    key: P8TierKey,
    shortLabel: string,
    aliases: string[],
  ): P8NormalizedTier => {
    let raw: VisualSovereignLiesTierCounts | number | undefined;
    for (const [k, v] of Object.entries(byTier || {})) {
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
        label: p8TierLabel(key),
        shortLabel,
        tasks,
        done: 0,
        claimed: 0,
        open: tasks,
        pct: 0,
        leads: 0,
        cleared: 0,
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
      label: p8TierLabel(key),
      shortLabel,
      tasks,
      done,
      claimed,
      open,
      pct,
      leads: finiteNonNeg(obj?.leads),
      cleared: finiteNonNeg(obj?.cleared),
      flagged_inr_cr: finiteNonNeg(obj?.flagged_inr_cr),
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
  };
}

export function p8NormalizeMechanisms(
  byMechanism?: Record<string, VisualSovereignLiesMechanismCounts | number> | null,
  bySignal?: Record<string, number> | null,
): {
  items: P8NormalizedMechanism[];
  totalTasks: number;
  totalLeads: number;
} {
  const ordered: Array<{
    key: P8MechanismKey;
    ruleKey: string;
    fillClass: string;
  }> = [
    {
      key: 'retroactive_tax_reversal',
      ruleKey: 'P8-RETROACTIVE-TAX-REVERSAL',
      fillClass: 'pv-p8-mech-fill--retro-tax',
    },
    {
      key: 'midstream_benefit_cut',
      ruleKey: 'P8-MIDSTREAM-BENEFIT-CUT',
      fillClass: 'pv-p8-mech-fill--cut',
    },
    {
      key: 'premature_discontinuation',
      ruleKey: 'P8-PREMATURE-DISCONTINUATION',
      fillClass: 'pv-p8-mech-fill--discontinued',
    },
    {
      key: 'eligibility_narrowing',
      ruleKey: 'P8-ELIGIBILITY-NARROWING',
      fillClass: 'pv-p8-mech-fill--eligibility',
    },
    {
      key: 'lockin_or_exit_restriction',
      ruleKey: 'P8-LOCKIN-OR-EXIT-RESTRICTION',
      fillClass: 'pv-p8-mech-fill--lockin',
    },
    {
      key: 'arrears_or_unfunded_promise',
      ruleKey: 'P8-ARREARS-OR-UNFUNDED-PROMISE',
      fillClass: 'pv-p8-mech-fill--arrears',
    },
    {
      key: 'grandfathered_or_honored',
      ruleKey: 'CLEARED',
      fillClass: 'pv-p8-mech-fill--honored',
    },
  ];

  const rows = ordered.map(({ key, ruleKey, fillClass }) => {
    const rawMech = byMechanism?.[key];
    let tasks = 0;
    let leads = 0;
    if (typeof rawMech === 'number') {
      tasks = Number.isFinite(rawMech) && rawMech > 0 ? rawMech : 0;
    } else if (rawMech && typeof rawMech === 'object') {
      const tNum = Number(rawMech.tasks);
      const lNum = Number(rawMech.leads);
      tasks = Number.isFinite(tNum) && tNum > 0 ? tNum : 0;
      leads = Number.isFinite(lNum) && lNum > 0 ? lNum : 0;
    }
    if (leads === 0 && bySignal) {
      const sigVal = bySignal[key] ?? bySignal[ruleKey] ?? bySignal[ruleKey.toLowerCase()];
      if (sigVal != null) {
        leads = Math.max(0, Number(sigVal) || 0);
      }
    }
    const meta = formatWalkbackMechanism(key);
    return {
      key,
      label: meta.label,
      shortLabel: meta.shortLabel,
      chipClass: meta.chipClass,
      fillClass,
      isCleared: meta.isCleared,
      tasks,
      leads,
    };
  });

  const totalTasks = rows.reduce((acc, r) => acc + r.tasks, 0);
  const totalLeads = rows.reduce((acc, r) => acc + r.leads, 0);
  const denominator = totalTasks > 0 ? totalTasks : totalLeads;

  const items: P8NormalizedMechanism[] = rows.map((r) => ({
    ...r,
    sharePct: calcPct(totalTasks > 0 ? r.tasks : r.leads, denominator),
  }));

  return { items, totalTasks, totalLeads };
}

export function p8NormalizeCategories(
  byCategory?: VisualSovereignLiesCategory[] | null,
): P8NormalizedCategory[] {
  if (!Array.isArray(byCategory)) return [];
  return byCategory
    .map((c) => {
      const meta = formatSchemeCategory(c.category);
      return {
        category: meta.key,
        label: c.label?.trim() || meta.label,
        shortLabel: meta.shortLabel,
        tasks: Math.max(0, Number(c.tasks) || 0),
        done: Math.max(0, Number(c.done) || 0),
        leads: Math.max(0, Number(c.leads) || 0),
        cleared: Math.max(0, Number(c.cleared) || 0),
        flagged_inr_cr: Math.max(0, Number(c.flagged_inr_cr) || 0),
      };
    })
    .sort((a, b) => b.tasks - a.tasks || a.label.localeCompare(b.label));
}

export function p8NormalizeRetroactiveImpacts(
  byImpact?: Record<string, number> | null,
): {
  items: P8NormalizedImpact[];
  total: number;
} {
  const keys = [
    'retroactive_existing_holders',
    'mid_stream_active_scheme',
    'prospective_discontinuation',
    'eligibility_narrowing',
    'unfulfilled_arrears',
    'grandfathered_or_honored',
  ] as const;

  const counts = keys.map((k) => Math.max(0, Number(byImpact?.[k]) || 0));
  const total = counts.reduce((acc, n) => acc + n, 0);

  const items: P8NormalizedImpact[] = keys.map((k, idx) => {
    const meta = formatRetroactiveImpact(k);
    const count = counts[idx];
    return {
      key: k,
      label: meta.label,
      shortLabel: meta.shortLabel,
      chipClass: meta.chipClass,
      count,
      sharePct: calcPct(count, total),
    };
  });

  return { items, total };
}

export function p8FilterJurisdictions(
  jurisdictions: VisualSovereignLiesJurisdiction[],
  query: string,
  tierFilter: 'all' | P8TierKey = 'all',
): VisualSovereignLiesJurisdiction[] {
  const q = safeStr(query).trim().toLowerCase();
  return safeArr<VisualSovereignLiesJurisdiction>(jurisdictions).filter((j) => {
    if (!j || typeof j !== 'object') return false;
    if (!p8MatchesTierFilter(j.jurisdiction_level, j.jurisdiction, tierFilter)) return false;
    const lvl = inferP8Tier(j.jurisdiction_level, j.jurisdiction);
    if (!q) return true;
    const display = formatJurisdictionLabel(j.jurisdiction, j.state_or_ut, j.jurisdiction_level);
    return (
      safeStr(j.jurisdiction).toLowerCase().includes(q) ||
      safeStr(j.state_or_ut).toLowerCase().includes(q) ||
      safeStr(display).toLowerCase().includes(q) ||
      lvl.includes(q)
    );
  });
}

export function inferP8Tier(
  jurisdictionLevel?: string | null,
  jurisdiction?: string | null,
): P8TierKey | '' {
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

export function p8FilterSchemes(
  schemes: VisualSovereignLiesScheme[],
  query: string,
  tierFilter: 'all' | P8TierKey = 'all',
  categoryFilter = 'all',
  mechanismFilter = 'all',
  jurisdictionFilter = 'all',
): VisualSovereignLiesScheme[] {
  const q = safeStr(query).trim().toLowerCase();
  const rawCat = safeStr(categoryFilter).trim().toLowerCase();
  const cat = rawCat && rawCat !== 'all' ? formatSchemeCategory(rawCat).key : 'all';
  const mech = safeStr(mechanismFilter).trim().toLowerCase();
  const jur = safeStr(jurisdictionFilter).trim().toLowerCase();

  return safeArr<VisualSovereignLiesScheme>(schemes).filter((s) => {
    if (!s || typeof s !== 'object') return false;
    if (!p8MatchesTierFilter(s.jurisdiction_level, s.jurisdiction, tierFilter)) return false;
    if (cat && cat !== 'all' && formatSchemeCategory(s.scheme_category).key !== cat) {
      return false;
    }
    if (mech && mech !== 'all' && formatWalkbackMechanism(s.walkback_mechanism).key !== mech) {
      return false;
    }
    if (jur && jur !== 'all' && safeStr(s.jurisdiction).trim().toLowerCase() !== jur) {
      return false;
    }
    if (!q) return true;
    const jurDisplay = formatJurisdictionLabel(s.jurisdiction, s.state_or_ut, s.jurisdiction_level);
    return (
      safeStr(s.scheme_name).toLowerCase().includes(q) ||
      safeStr(s.scheme_slug).toLowerCase().includes(q) ||
      safeStr(s.jurisdiction).toLowerCase().includes(q) ||
      safeStr(jurDisplay).toLowerCase().includes(q) ||
      formatSchemeCategory(s.scheme_category).label.toLowerCase().includes(q) ||
      formatWalkbackMechanism(s.walkback_mechanism).label.toLowerCase().includes(q)
    );
  });
}

export function p8FilterLeads(
  leads: VisualSovereignLiesLead[],
  tierFilter: 'all' | P8TierKey = 'all',
  categoryFilter = 'all',
  mechanismFilter = 'all',
  jurisdictionFilter = 'all',
): VisualSovereignLiesLead[] {
  const rawCat = safeStr(categoryFilter).trim().toLowerCase();
  const cat = rawCat && rawCat !== 'all' ? formatSchemeCategory(rawCat).key : 'all';
  const mech = safeStr(mechanismFilter).trim().toLowerCase();
  const jur = safeStr(jurisdictionFilter).trim().toLowerCase();

  return safeArr<VisualSovereignLiesLead>(leads).filter((l) => {
    if (!l || typeof l !== 'object') return false;
    if (!p8MatchesTierFilter(l.jurisdiction_level, l.jurisdiction, tierFilter)) return false;
    if (cat && cat !== 'all' && formatSchemeCategory(l.scheme_category).key !== cat) {
      return false;
    }
    if (
      mech &&
      mech !== 'all' &&
      formatWalkbackMechanism(l.walkback_mechanism || l.signal_category).key !== mech
    ) {
      return false;
    }
    if (jur && jur !== 'all' && safeStr(l.jurisdiction).trim().toLowerCase() !== jur) {
      return false;
    }
    return true;
  });
}

export function p8ShortText(text?: string | null, maxLen = 140): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '—';
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1).trimEnd()}…` : clean;
}
