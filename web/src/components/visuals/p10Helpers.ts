import type {
  VisualInnocentButLockedUpCourt,
  VisualInnocentButLockedUpCourtTierCounts,
  VisualInnocentButLockedUpLead,
  VisualInnocentButLockedUpMechanismCounts,
  VisualInnocentButLockedUpPortal,
  VisualInnocentButLockedUpState,
  VisualInnocentButLockedUpYear,
} from '../../types';
import {
  formatAcquittalOrderType,
  formatChainStatus,
  formatCourtTier,
  formatCustodyOverrunMechanism,
  formatInr,
  formatPortalCategory,
} from '../../utils';
import { safeArr, safeStr, calcPct } from './shared';

/* ---------- 3I. P10 Innocent But Locked Up: post-acquittal custody overruns & contempt compliance ---------- */

export const P10_METHOD_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/main/projects/innocent-but-locked-up/METHODOLOGY.md';
export const P10_DEFAULT_HOOK =
  'The court declared them acquitted and ordered release. Why did the prison keep them locked up until contempt was filed?';
export const P10_INITIAL_STATES = 12;
export const P10_INITIAL_COURTS = 12;
export const P10_INITIAL_PRISONS = 10;

export type P10PortalCategoryKey =
  | 'court_portal'
  | 'prison_portal'
  | 'police_portal'
  | 'nhrc_shrc'
  | 'nalsa_slsa'
  | 'parliament'
  | 'govt_ministry'
  | 'cag_audit';

export type P10CourtTierKey =
  | 'supreme_court'
  | 'high_court'
  | 'district_court'
  | 'statutory_body';

export type P10ChainStatusKey =
  | 'full_4_stage_chain'
  | 'partial_3_stage'
  | 'institutional_record'
  | 'compliant_control';

export type P10OverrunMechanismKey =
  | 'post_acquittal_contempt_overrun'
  | 'bail_or_release_order_contempt'
  | 'warrant_or_faster_transmission_delay'
  | 'statutory_commission_detention_finding'
  | 'institutional_compliance_gap'
  | 'timely_release_or_compliant';

export interface P10NormalizedPortal {
  portal_category: P10PortalCategoryKey;
  label: string;
  shortLabel: string;
  chipClass: string;
  segClass: string;
  tasks: number;
  done: number;
  claimed: number;
  open: number;
  pct: number;
  leads: number;
  cleared: number;
  sharePct: number;
}

export interface P10NormalizedYear {
  year: number;
  tasks: number;
  done: number;
  claimed: number;
  open: number;
  pct: number;
  leads: number;
  cleared: number;
  full_4_stage: number;
  overrun_days: number;
}

export interface P10NormalizedCourtTier {
  key: P10CourtTierKey;
  label: string;
  shortLabel: string;
  chipClass: string;
  tasks: number;
  done: number;
  leads: number;
  cleared: number;
  sharePct: number;
}

export interface P10NormalizedMechanism {
  key: P10OverrunMechanismKey;
  label: string;
  shortLabel: string;
  chipClass: string;
  fillClass: string;
  isCleared: boolean;
  tasks: number;
  leads: number;
  sharePct: number;
}

export interface P10NormalizedChainStatus {
  key: P10ChainStatusKey;
  label: string;
  shortLabel: string;
  chipClass: string;
  count: number;
  sharePct: number;
}

export interface P10StageStep {
  stage: 1 | 2 | 3 | 4;
  kicker: string;
  title: string;
  verified: boolean;
  date: string | null;
  primary: string;
  secondary: string | null;
  badge: string | null;
  quote: string | null;
}

export function p10PortalLabel(portal: string): string {
  return formatPortalCategory(portal).label;
}

export function p10MechanismLabel(mechanism: string): string {
  return formatCustodyOverrunMechanism(mechanism).label;
}

export function p10CourtTierLabel(tier: string): string {
  return formatCourtTier(tier).label;
}

export function p10ChainStatusLabel(status: string): string {
  return formatChainStatus(status).label;
}

export function p10StateFilterQuery(
  stateUt?: string | null,
  jurisdiction?: string | null,
): string {
  const cleanState = (stateUt || '').trim();
  if (cleanState) return cleanState;
  const cleanJur = (jurisdiction || '').trim();
  if (!cleanJur) return '';
  if (/^state:/i.test(cleanJur)) return cleanJur.slice(6).trim();
  if (/^ut:/i.test(cleanJur)) return cleanJur.slice(3).trim();
  return cleanJur;
}

export function p10NormalizePortals(
  byPortal?:
    | VisualInnocentButLockedUpPortal[]
    | Record<string, VisualInnocentButLockedUpPortal | number>
    | null,
): {
  items: P10NormalizedPortal[];
  totalTasks: number;
  totalLeads: number;
} {
  const ordered: Array<{ key: P10PortalCategoryKey; segClass: string }> = [
    { key: 'court_portal', segClass: 'pv-p10-seg--court' },
    { key: 'prison_portal', segClass: 'pv-p10-seg--prison' },
    { key: 'police_portal', segClass: 'pv-p10-seg--police' },
    { key: 'nhrc_shrc', segClass: 'pv-p10-seg--nhrc' },
    { key: 'nalsa_slsa', segClass: 'pv-p10-seg--nalsa' },
    { key: 'parliament', segClass: 'pv-p10-seg--parliament' },
    { key: 'govt_ministry', segClass: 'pv-p10-seg--govt' },
    { key: 'cag_audit', segClass: 'pv-p10-seg--cag' },
  ];

  const lookup = new Map<string, VisualInnocentButLockedUpPortal | number>();
  if (Array.isArray(byPortal)) {
    for (const item of byPortal) {
      if (item && typeof item === 'object' && item.portal_category) {
        lookup.set(safeStr(item.portal_category).trim().toLowerCase().replace(/[\s-]+/g, '_'), item);
      }
    }
  } else if (byPortal && typeof byPortal === 'object') {
    for (const [k, v] of Object.entries(byPortal)) {
      lookup.set(safeStr(k).trim().toLowerCase().replace(/[\s-]+/g, '_'), v);
    }
  }

  const rows = ordered.map(({ key, segClass }) => {
    const raw = lookup.get(key);
    const meta = formatPortalCategory(key);
    if (typeof raw === 'number') {
      const tasks = Math.max(0, raw);
      return {
        portal_category: key,
        label: meta.label,
        shortLabel: meta.shortLabel,
        chipClass: meta.chipClass,
        segClass,
        tasks,
        done: 0,
        claimed: 0,
        open: tasks,
        pct: 0,
        leads: 0,
        cleared: 0,
      };
    }
    const obj = raw && typeof raw === 'object' ? raw : null;
    const tasks = Math.max(0, Number(obj?.tasks) || 0);
    const done = Math.max(0, Number(obj?.done) || 0);
    const claimed = Math.max(0, Number(obj?.claimed) || 0);
    const open =
      obj?.open != null ? Math.max(0, Number(obj.open) || 0) : Math.max(0, tasks - done - claimed);
    const pct =
      obj?.pct != null && Number.isFinite(Number(obj.pct))
        ? Math.max(0, Number(obj.pct))
        : calcPct(done, tasks);
    return {
      portal_category: key,
      label: obj?.label?.trim() || meta.label,
      shortLabel: meta.shortLabel,
      chipClass: meta.chipClass,
      segClass,
      tasks,
      done,
      claimed,
      open,
      pct,
      leads: Math.max(0, Number(obj?.leads) || 0),
      cleared: Math.max(0, Number(obj?.cleared) || 0),
    };
  });

  const totalTasks = rows.reduce((acc, r) => acc + r.tasks, 0);
  const totalLeads = rows.reduce((acc, r) => acc + r.leads, 0);
  const denominator = totalTasks > 0 ? totalTasks : totalLeads;

  const items: P10NormalizedPortal[] = rows
    .map((r) => ({
      ...r,
      sharePct: calcPct(totalTasks > 0 ? r.tasks : r.leads, denominator),
    }))
    .sort((a, b) => b.tasks - a.tasks || b.leads - a.leads);

  return { items, totalTasks, totalLeads };
}

export function p10NormalizeYears(
  byYear?: VisualInnocentButLockedUpYear[] | null,
): P10NormalizedYear[] {
  if (!Array.isArray(byYear)) return [];
  return byYear
    .map((y) => {
      const yr = Number(y.year);
      if (!Number.isFinite(yr) || yr < 2000) return null;
      const tasks = Math.max(0, Number(y.tasks) || 0);
      const done = Math.max(0, Number(y.done) || 0);
      const claimed = Math.max(0, Number(y.claimed) || 0);
      const open =
        y.open != null ? Math.max(0, Number(y.open) || 0) : Math.max(0, tasks - done - claimed);
      const pct =
        y.pct != null && Number.isFinite(Number(y.pct))
          ? Math.max(0, Number(y.pct))
          : calcPct(done, tasks);
      return {
        year: yr,
        tasks,
        done,
        claimed,
        open,
        pct,
        leads: Math.max(0, Number(y.leads) || 0),
        cleared: Math.max(0, Number(y.cleared) || 0),
        full_4_stage: Math.max(0, Number(y.full_4_stage) || 0),
        overrun_days: Math.max(0, Number(y.overrun_days) || 0),
      };
    })
    .filter((item): item is P10NormalizedYear => item !== null)
    .sort((a, b) => a.year - b.year);
}

export function p10NormalizeCourtTiers(
  byTier?: Record<string, VisualInnocentButLockedUpCourtTierCounts | number> | null,
): {
  items: P10NormalizedCourtTier[];
  totalTasks: number;
} {
  const keys: P10CourtTierKey[] = [
    'supreme_court',
    'high_court',
    'district_court',
    'statutory_body',
  ];
  const rows = keys.map((key) => {
    const raw = byTier?.[key];
    const meta = formatCourtTier(key);
    if (typeof raw === 'number') {
      return {
        key,
        label: meta.label,
        shortLabel: meta.shortLabel,
        chipClass: meta.chipClass,
        tasks: Math.max(0, raw),
        done: 0,
        leads: 0,
        cleared: 0,
      };
    }
    const obj = raw && typeof raw === 'object' ? raw : null;
    return {
      key,
      label: meta.label,
      shortLabel: meta.shortLabel,
      chipClass: meta.chipClass,
      tasks: Math.max(0, Number(obj?.tasks) || 0),
      done: Math.max(0, Number(obj?.done) || 0),
      leads: Math.max(0, Number(obj?.leads) || 0),
      cleared: Math.max(0, Number(obj?.cleared) || 0),
    };
  });
  const totalTasks = rows.reduce((acc, r) => acc + r.tasks, 0);
  const items: P10NormalizedCourtTier[] = rows.map((r) => ({
    ...r,
    sharePct: calcPct(r.tasks, totalTasks),
  }));
  return { items, totalTasks };
}

export function p10NormalizeMechanisms(
  byMechanism?: Record<string, VisualInnocentButLockedUpMechanismCounts | number> | null,
  bySignal?: Record<string, number> | null,
): {
  items: P10NormalizedMechanism[];
  totalTasks: number;
  totalLeads: number;
} {
  const ordered: Array<{
    key: P10OverrunMechanismKey;
    ruleKey: string;
    fillClass: string;
  }> = [
    {
      key: 'post_acquittal_contempt_overrun',
      ruleKey: 'P10-POST-ACQUITTAL-CONTEMPT-OVERRUN',
      fillClass: 'pv-p10-mech-fill--acquittal-contempt',
    },
    {
      key: 'bail_or_release_order_contempt',
      ruleKey: 'P10-RELEASE-ORDER-CONTEMPT-OVERRUN',
      fillClass: 'pv-p10-mech-fill--release-contempt',
    },
    {
      key: 'warrant_or_faster_transmission_delay',
      ruleKey: 'P10-WARRANT-TRANSMISSION-DELAY',
      fillClass: 'pv-p10-mech-fill--transmission',
    },
    {
      key: 'statutory_commission_detention_finding',
      ruleKey: 'P10-STATUTORY-UNLAWFUL-DETENTION',
      fillClass: 'pv-p10-mech-fill--commission',
    },
    {
      key: 'institutional_compliance_gap',
      ruleKey: 'P10-INSTITUTIONAL-COMPLIANCE-GAP',
      fillClass: 'pv-p10-mech-fill--compliance',
    },
    {
      key: 'timely_release_or_compliant',
      ruleKey: 'CLEARED',
      fillClass: 'pv-p10-mech-fill--compliant',
    },
  ];

  const rows = ordered.map(({ key, ruleKey, fillClass }) => {
    const rawMech = byMechanism?.[key];
    let tasks = 0;
    let leads = 0;
    if (typeof rawMech === 'number') {
      tasks = Math.max(0, rawMech);
    } else if (rawMech && typeof rawMech === 'object') {
      tasks = Math.max(0, Number(rawMech.tasks) || 0);
      leads = Math.max(0, Number(rawMech.leads) || 0);
    }
    if (leads === 0 && bySignal) {
      const sigVal = bySignal[key] ?? bySignal[ruleKey] ?? bySignal[ruleKey.toLowerCase()];
      if (sigVal != null) {
        leads = Math.max(0, Number(sigVal) || 0);
      }
    }
    const meta = formatCustodyOverrunMechanism(key);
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

  const items: P10NormalizedMechanism[] = rows.map((r) => ({
    ...r,
    sharePct: calcPct(totalTasks > 0 ? r.tasks : r.leads, denominator),
  }));

  return { items, totalTasks, totalLeads };
}

export function p10NormalizeChainStatuses(
  byChain?: Record<string, number> | null,
): {
  items: P10NormalizedChainStatus[];
  total: number;
} {
  const keys: P10ChainStatusKey[] = [
    'full_4_stage_chain',
    'partial_3_stage',
    'institutional_record',
    'compliant_control',
  ];
  const counts = keys.map((k) => Math.max(0, Number(byChain?.[k]) || 0));
  const total = counts.reduce((acc, n) => acc + n, 0);
  const items: P10NormalizedChainStatus[] = keys.map((k, idx) => {
    const meta = formatChainStatus(k);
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

export function p10NormalizeStateFilterKey(raw?: string | null): string {
  const stripped = p10StateFilterQuery(undefined, raw).trim().toLowerCase();
  if (
    stripped === 'union' ||
    stripped === 'union of india' ||
    stripped === 'central' ||
    stripped === 'all-india' ||
    stripped === 'all india'
  ) {
    return 'union of india';
  }
  return stripped;
}

export function p10FilterStates(
  states: VisualInnocentButLockedUpState[],
  query: string,
): VisualInnocentButLockedUpState[] {
  const q = safeStr(query).trim().toLowerCase();
  const list = safeArr<VisualInnocentButLockedUpState>(states);
  if (!q) return list;
  return list.filter(
    (s) =>
      s &&
      typeof s === 'object' &&
      (safeStr(s.state_ut).toLowerCase().includes(q) ||
        safeStr(s.jurisdiction).toLowerCase().includes(q)),
  );
}

export function p10FilterCourts(
  courts: VisualInnocentButLockedUpCourt[],
  query: string,
  tierFilter: 'all' | P10CourtTierKey = 'all',
  stateFilter = 'all',
): VisualInnocentButLockedUpCourt[] {
  const q = safeStr(query).trim().toLowerCase();
  const st = p10NormalizeStateFilterKey(stateFilter);
  return safeArr<VisualInnocentButLockedUpCourt>(courts).filter((c) => {
    if (!c || typeof c !== 'object') return false;
    const tier = safeStr(c.court_tier).trim().toLowerCase();
    if (tierFilter !== 'all' && tier !== tierFilter) return false;
    if (st && st !== 'all') {
      const courtState = p10NormalizeStateFilterKey(c.state_ut);
      if (st === 'union of india') {
        if (courtState && courtState !== 'union of india') return false;
      } else if (courtState !== st) {
        return false;
      }
    }
    if (!q) return true;
    return (
      safeStr(c.court_name).toLowerCase().includes(q) ||
      safeStr(c.state_ut || 'Union of India').toLowerCase().includes(q) ||
      formatCourtTier(c.court_tier).label.toLowerCase().includes(q)
    );
  });
}

export function p10FilterLeads(
  leads: VisualInnocentButLockedUpLead[],
  yearFilter: 'all' | number = 'all',
  stateFilter = 'all',
  portalFilter: 'all' | P10PortalCategoryKey = 'all',
  chainFilter: 'all' | P10ChainStatusKey = 'all',
  mechanismFilter: 'all' | P10OverrunMechanismKey = 'all',
  courtTierFilter: 'all' | P10CourtTierKey = 'all',
): VisualInnocentButLockedUpLead[] {
  const st = p10NormalizeStateFilterKey(stateFilter);
  return safeArr<VisualInnocentButLockedUpLead>(leads).filter((l) => {
    if (!l || typeof l !== 'object') return false;
    if (yearFilter !== 'all' && Number(l.year) !== yearFilter) return false;
    if (st && st !== 'all') {
      const leadState = p10NormalizeStateFilterKey(l.state_ut);
      const leadJur = p10NormalizeStateFilterKey(p10StateFilterQuery(l.state_ut, l.jurisdiction));
      if (st === 'union of india') {
        if (
          (leadState && leadState !== 'union of india') ||
          (leadJur && leadJur !== 'union of india')
        ) {
          return false;
        }
      } else if (leadState !== st && leadJur !== st) {
        return false;
      }
    }
    if (
      portalFilter !== 'all' &&
      safeStr(l.portal_category).trim().toLowerCase().replace(/[\s-]+/g, '_') !== portalFilter
    ) {
      return false;
    }
    if (chainFilter !== 'all') {
      const cStatus = formatChainStatus(l.chain_status, l.stages_verified_count).key;
      if (cStatus !== chainFilter) return false;
    }
    if (
      mechanismFilter !== 'all' &&
      formatCustodyOverrunMechanism(l.overrun_mechanism || l.signal_category).key !== mechanismFilter
    ) {
      return false;
    }
    if (
      courtTierFilter !== 'all' &&
      safeStr(l.court_tier).trim().toLowerCase().replace(/[\s-]+/g, '_') !== courtTierFilter
    ) {
      return false;
    }
    return true;
  });
}

export function p10BuildFourStageChain(rec: {
  overrun_mechanism?: string | null;
  chain_status?: string | null;
  stages_verified_count?: number | null;
  stage_1_acquittal_verified?: boolean;
  stage_2_continued_detention_verified?: boolean;
  stage_3_contempt_verified?: boolean;
  stage_4_release_verified?: boolean;
  acquittal_order_date?: string | null;
  acquittal_court?: string | null;
  acquittal_case_number?: string | null;
  acquittal_order_type?: string | null;
  acquittal_quote?: string | null;
  prison_name?: string | null;
  custody_authority?: string | null;
  non_release_reason?: string | null;
  overrun_days?: number | null;
  overrun_window?: string | null;
  contempt_case_number?: string | null;
  contempt_court?: string | null;
  contempt_filing_date?: string | null;
  contempt_order_date?: string | null;
  contempt_quote?: string | null;
  release_date?: string | null;
  release_verified?: boolean;
  compensation_inr?: number | null;
  judicial_direction_summary?: string | null;
}): P10StageStep[] {
  const isCompliant =
    formatCustodyOverrunMechanism(rec.overrun_mechanism).isCleared ||
    (rec.chain_status || '').trim().toLowerCase() === 'compliant_control';
  const isFull4Stage =
    !isCompliant &&
    ((rec.chain_status || '').trim().toLowerCase() === 'full_4_stage_chain' ||
      (rec.stages_verified_count != null && rec.stages_verified_count >= 4));

  const s1Verified =
    typeof rec.stage_1_acquittal_verified === 'boolean'
      ? rec.stage_1_acquittal_verified
      : isFull4Stage ||
        Boolean(rec.acquittal_order_date || rec.acquittal_case_number || rec.acquittal_quote);
  const s2Verified =
    typeof rec.stage_2_continued_detention_verified === 'boolean'
      ? rec.stage_2_continued_detention_verified
      : isCompliant && (rec.overrun_days == null || rec.overrun_days === 0)
        ? false
        : isFull4Stage || Boolean(rec.overrun_days != null && rec.overrun_days > 0);
  const s3Verified =
    typeof rec.stage_3_contempt_verified === 'boolean'
      ? rec.stage_3_contempt_verified
      : isFull4Stage ||
        Boolean(
          rec.contempt_case_number ||
            rec.contempt_court ||
            rec.contempt_filing_date ||
            rec.contempt_order_date ||
            rec.contempt_quote,
        );
  const s4Verified =
    typeof rec.stage_4_release_verified === 'boolean'
      ? rec.stage_4_release_verified
      : isFull4Stage || Boolean(rec.release_verified || rec.release_date);

  const overrunBadge =
    rec.overrun_days != null && rec.overrun_days > 0
      ? `+${rec.overrun_days.toLocaleString('en-IN')} ${rec.overrun_days === 1 ? 'day' : 'days'} overrun`
      : rec.overrun_days === 0
        ? '0 days overrun'
        : null;
  const compBadge =
    rec.compensation_inr != null && rec.compensation_inr > 0
      ? `${formatInr(rec.compensation_inr)} compensation`
      : null;

  return [
    {
      stage: 1,
      kicker: 'Stage 1',
      title: rec.acquittal_order_type
        ? formatAcquittalOrderType(rec.acquittal_order_type)
        : 'Acquitted / Release Ordered',
      verified: s1Verified,
      date: rec.acquittal_order_date || null,
      primary:
        [rec.acquittal_court, rec.acquittal_case_number].filter(Boolean).join(' · ') ||
        'Judicial acquittal or release order verified in primary record',
      secondary: null,
      badge: rec.acquittal_order_date ? rec.acquittal_order_date : null,
      quote: rec.acquittal_quote || null,
    },
    {
      stage: 2,
      kicker: 'Stage 2',
      title: 'Held in Prison',
      verified: s2Verified,
      date: rec.overrun_window || null,
      primary:
        [rec.prison_name, rec.custody_authority].filter(Boolean).join(' · ') ||
        'Continued custody after judicial release order',
      secondary: rec.non_release_reason || null,
      badge: overrunBadge,
      quote: null,
    },
    {
      stage: 3,
      kicker: 'Stage 3',
      title: 'Contempt Filed',
      verified: s3Verified,
      date: rec.contempt_order_date || rec.contempt_filing_date || null,
      primary:
        [rec.contempt_court, rec.contempt_case_number].filter(Boolean).join(' · ') ||
        (s3Verified ? 'Contempt / habeas corpus proceedings initiated' : 'No separate contempt docket recorded'),
      secondary:
        rec.contempt_filing_date && rec.contempt_order_date
          ? `Filed ${rec.contempt_filing_date} · Order ${rec.contempt_order_date}`
          : rec.contempt_filing_date
            ? `Filed ${rec.contempt_filing_date}`
            : rec.contempt_order_date
              ? `Order ${rec.contempt_order_date}`
              : null,
      badge: rec.contempt_case_number || null,
      quote: rec.contempt_quote || null,
    },
    {
      stage: 4,
      kicker: 'Stage 4',
      title: 'Released & Directions',
      verified: s4Verified,
      date: rec.release_date || null,
      primary: s4Verified
        ? rec.release_date
          ? `Release verified (${rec.release_date})`
          : 'Release verified in official record'
        : 'Release status pending documentary confirmation',
      secondary: rec.judicial_direction_summary || null,
      badge: compBadge,
      quote: null,
    },
  ];
}

export function p10ShortText(text?: string | null, maxLen = 135): string {
  const clean = (text || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '—';
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1).trimEnd()}…` : clean;
}
