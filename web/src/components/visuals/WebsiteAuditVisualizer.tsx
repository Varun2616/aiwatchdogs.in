import {
  ExternalLink,
  Globe,
  Layers,
  RotateCcw,
  Search,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../../api/client';
import { TASK_TAGS, WEBSITE_OUTCOME_TAGS, WORK_TYPE_TAGS } from '../../lib/tags';
import type {
  MissionItem,
  ProjectVisualSummary,
  VisualWebsiteAudit,
  VisualWebsiteCheckpoint,
  VisualWebsiteMatrixItem,
  VisualWebsiteSection,
  WebsiteVerificationMode,
} from '../../types';
import { safeExternalUrl, safeInternalPath } from '../../utils';
import {
  DEFAULT_W1_CHECKPOINTS,
  safeArr,
  safeStr,
  safeNum,
  calcPct,
  fmtPct,
  formatReasonLabel,
} from './shared';

/* ---------- 3B. W1 Website Audit: Exhaustive GIGW 3.0 + RTI Act 2005 + GoI Statutory Matrix ---------- */

type FrameworkFilter = 'all' | 'gigw' | 'rti' | 'statutory';
type ModeFilter = 'all' | WebsiteVerificationMode;

const W1_INITIAL_CHECKS = 10;
const MATRIX_INITIAL_ROWS = 15;

const VERIFICATION_MODE_META: Record<
  WebsiteVerificationMode,
  { label: string; shortLabel: string; badgeClass: string; hint: string }
> = {
  automated_http_html: {
    label: 'Automated',
    shortLabel: 'Automated',
    badgeClass: 'badge badge-verified',
    hint: 'Checked deterministically via read-only HTTP, TLS, and HTML DOM rules',
  },
  agent_inspection: {
    label: 'Frontier agent',
    shortLabel: 'Agent',
    badgeClass: 'badge badge-progress',
    hint: 'Evaluated by a frontier AI agent reading public pages and linked disclosures',
  },
  internal_governance: {
    label: 'Internal governance',
    shortLabel: 'Governance',
    badgeClass: 'badge badge-waiting',
    hint: 'Internal agency governance obligation; public disclosure indicators noted where observable',
  },
};

const AUTOMATION_COVERAGE_LABELS: Record<string, string> = {
  full: 'Full automated HTTP/HTML/TLS check',
  partial_public_indicator: 'Partial public indicator via automated check',
  none: 'Manual / qualitative or internal only',
};

const APPLICABILITY_LABELS: Record<string, string> = {
  all_gov_in_websites: 'All .gov.in websites',
  all_public_authorities_non_exempt:
    'All non-exempt public authorities (excluding RTI Sec 24 Second Schedule)',
  appropriate_government_central_and_state: 'Central & State governments',
  central_govt_and_union_bodies: 'Union & Central Government bodies',
  ministries_and_departments: 'Ministries & Departments',
  portals_collecting_citizen_data: 'Portals collecting citizen data',
};

function formatApplicabilityLabel(raw?: string | null): string {
  const key = (raw || '').trim();
  if (!key) return '';
  if (APPLICABILITY_LABELS[key]) return APPLICABILITY_LABELS[key];
  const spaced = key.replace(/_/g, ' ');
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function classifyFramework(framework?: string | null): Exclude<FrameworkFilter, 'all'> {
  const f = (framework || '').trim().toLowerCase();
  if (f.includes('gigw')) return 'gigw';
  if (f.includes('rti') || f.includes('dopt')) return 'rti';
  return 'statutory';
}

const W1_ACRONYMS = new Set([
  'hsts', 'tls', 'https', 'http', 'rti', 'pio', 'faa', 'gigw', 'wcag', 'pdf',
  'html', 'css', 'csp', 'rss', 'alt', 'aria', 'nic', 'gov', 'url', 'dns',
  'ssl', 'faq', 'stqc', 'ola', 'sec', 'id',
]);

function humanizeW1CheckKey(key: string): string {
  const fromDefault = DEFAULT_W1_CHECKPOINTS.find((c) => c.key === key);
  if (fromDefault) return fromDefault.label;
  return key
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((tok, idx) => {
      const lower = tok.toLowerCase();
      if (W1_ACRONYMS.has(lower)) return lower.toUpperCase();
      return idx === 0 ? lower.charAt(0).toUpperCase() + lower.slice(1) : lower;
    })
    .join(' ');
}

type W1CellSelection = {
  key: string;
  segment: 'observed' | 'not_observed' | 'unassessable' | 'not_applicable' | 'row';
};

export function WebsiteAuditVisualizer({
  mission,
  visualSummary,
}: {
  mission: MissionItem;
  visualSummary?: ProjectVisualSummary;
}) {
  const [cellState, setCellState] = useState<{
    pinned: W1CellSelection | null;
    hovered: W1CellSelection | null;
  }>({ pinned: null, hovered: null });
  const pinnedCell = cellState.pinned;
  const activeCell = cellState.pinned ?? cellState.hovered;

  const [reasonState, setReasonState] = useState<{
    pinned: string | null;
    hovered: string | null;
  }>({ pinned: null, hovered: null });
  const pinnedReason = reasonState.pinned;
  const activeReason = reasonState.pinned ?? reasonState.hovered;

  const setHoveredCell = (cell: W1CellSelection | null) => {
    setCellState((prev) =>
      prev.hovered?.key === cell?.key && prev.hovered?.segment === cell?.segment
        ? prev
        : { ...prev, hovered: cell },
    );
  };

  const clearCellSelection = () => {
    setCellState((prev) =>
      prev.pinned === null && prev.hovered === null ? prev : { pinned: null, hovered: null },
    );
  };

  const togglePinnedCell = (cell: W1CellSelection) => {
    setCellState((prev) => {
      const same = prev.pinned?.key === cell.key && prev.pinned?.segment === cell.segment;
      return same ? { pinned: null, hovered: null } : { ...prev, pinned: cell };
    });
  };

  const setHoveredReason = (key: string | null) => {
    setReasonState((prev) => (prev.hovered === key ? prev : { ...prev, hovered: key }));
  };

  const clearReasonSelection = () => {
    setReasonState((prev) =>
      prev.pinned === null && prev.hovered === null ? prev : { pinned: null, hovered: null },
    );
  };

  const togglePinnedReason = (key: string) => {
    setReasonState((prev) =>
      prev.pinned === key
        ? { pinned: null, hovered: null }
        : { ...prev, pinned: key },
    );
  };
  const [frameworkFilter, setFrameworkFilter] = useState<FrameworkFilter>('all');
  const [selectedSectionId, setSelectedSectionId] = useState<string>('all');
  const [modeFilter, setModeFilter] = useState<ModeFilter>('all');
  const [matrixQuery, setMatrixQuery] = useState('');
  const [showAllW1, setShowAllW1] = useState(false);
  const [showAllMatrix, setShowAllMatrix] = useState(false);
  const [fetchedMatrix, setFetchedMatrix] = useState<{
    endpoint: string;
    matrix_summary?: VisualWebsiteAudit['matrix_summary'];
    sections?: VisualWebsiteSection[];
    matrix?: VisualWebsiteMatrixItem[];
  } | null>(null);
  const [matrixLoading, setMatrixLoading] = useState(false);
  const [matrixError, setMatrixError] = useState<string | null>(null);
  const [matrixRetryTick, setMatrixRetryTick] = useState(0);

  const web = visualSummary?.website_audit;
  const inlineMatrixItems = useMemo(
    () => safeArr<VisualWebsiteMatrixItem>(web?.matrix),
    [web?.matrix],
  );
  const explicitMatrixEndpoint = safeInternalPath(web?.matrix_endpoint);
  const matrixEndpoint =
    explicitMatrixEndpoint ||
    (mission.slug ? `/api/missions/${encodeURIComponent(mission.slug)}/matrix` : null);

  useEffect(() => {
    if (inlineMatrixItems.length > 0 || !matrixEndpoint) return;
    const controller = new AbortController();
    let cancelled = false;
    setMatrixLoading(true);
    setMatrixError(null);
    api
      .getWebsiteMatrix(matrixEndpoint, { signal: controller.signal })
      .then((res) => {
        if (cancelled || controller.signal.aborted) return;
        setFetchedMatrix({
          endpoint: matrixEndpoint,
          matrix_summary: res.matrix_summary,
          sections: res.sections,
          matrix: res.matrix,
        });
      })
      .catch((err) => {
        if (cancelled || controller.signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setMatrixError(err instanceof Error ? err.message : 'Unable to load conformity matrix');
      })
      .finally(() => {
        if (!cancelled && !controller.signal.aborted) {
          setMatrixLoading(false);
        }
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [inlineMatrixItems.length, matrixEndpoint, matrixRetryTick]);

  const activeFetchedMatrix =
    fetchedMatrix && fetchedMatrix.endpoint === matrixEndpoint ? fetchedMatrix : null;

  const batchesDone = web?.batches_done ?? mission.completed_tasks ?? 0;
  const batchesTotal = web?.batches_total ?? mission.total_tasks ?? 1000;
  const hostsObserved = web?.hosts_observed ?? 0;
  const hostsUnassessable = web?.hosts_unassessable ?? 0;
  const hostsTotal = web?.hosts_total ?? hostsObserved + hostsUnassessable;
  const totalDirectoryHosts = web?.total_directory_hosts ?? 0;
  const hasObservations = batchesDone > 0 && hostsTotal > 0;

  const matrixSummary = web?.matrix_summary ?? activeFetchedMatrix?.matrix_summary;
  const rawSections = useMemo(() => {
    const inlineSecs = safeArr<VisualWebsiteSection>(web?.sections);
    return inlineSecs.length > 0
      ? inlineSecs
      : safeArr<VisualWebsiteSection>(activeFetchedMatrix?.sections);
  }, [web?.sections, activeFetchedMatrix?.sections]);
  const rawMatrixItems = useMemo(
    () =>
      inlineMatrixItems.length > 0
        ? inlineMatrixItems
        : safeArr<VisualWebsiteMatrixItem>(activeFetchedMatrix?.matrix),
    [inlineMatrixItems, activeFetchedMatrix?.matrix],
  );
  const hasRichMatrix = Boolean(matrixSummary && rawMatrixItems.length > 0);

  const foundTag = WEBSITE_OUTCOME_TAGS.found;
  const missingTag = WEBSITE_OUTCOME_TAGS.missing;
  const unreachableTag = WEBSITE_OUTCOME_TAGS.unreachable;

  const hintByKey = useMemo(
    () => Object.fromEntries(DEFAULT_W1_CHECKPOINTS.map((c) => [c.key, c.hint])),
    [],
  );

  // Build reverse metadata lookups from the conformity matrix & sections so Panel B's
  // framework/section filters, checkpoint IDs, and labels still work even when legacy
  // hub payloads omit check-level metadata (WV-06).
  const checkMetaFromMatrix = useMemo(() => {
    const map: Record<
      string,
      { section?: string; framework?: string; checkpointIds: string[]; description?: string }
    > = {};
    for (const sec of rawSections) {
      for (const k of safeArr<string>(sec.w1_check_keys)) {
        if (!map[k]) {
          map[k] = { section: sec.id, framework: sec.framework, checkpointIds: [] };
        } else {
          if (!map[k].section) map[k].section = sec.id;
          if (!map[k].framework && sec.framework) map[k].framework = sec.framework;
        }
      }
    }
    for (const item of rawMatrixItems) {
      for (const k of safeArr<string>(item.w1_check_keys)) {
        if (!map[k]) {
          map[k] = {
            section: item.section_id,
            framework: item.framework,
            checkpointIds: item.id ? [item.id] : [],
            description: item.title,
          };
        } else {
          if (!map[k].section && item.section_id) map[k].section = item.section_id;
          if (!map[k].framework && item.framework) map[k].framework = item.framework;
          if (item.id && !map[k].checkpointIds.includes(item.id)) {
            map[k].checkpointIds.push(item.id);
          }
          if (!map[k].description && item.title) map[k].description = item.title;
        }
      }
    }
    return map;
  }, [rawSections, rawMatrixItems]);

  const checkpoints = useMemo<VisualWebsiteCheckpoint[]>(() => {
    const rawCps = safeArr<VisualWebsiteCheckpoint>(web?.checkpoints);
    if (rawCps.length > 0) {
      return rawCps.map((cp) => {
        const meta = checkMetaFromMatrix[cp.key];
        const rawLabel = safeStr(cp.label).trim();
        const isRawKeyLabel =
          !rawLabel || rawLabel.toLowerCase() === cp.key.replace(/_/g, ' ').toLowerCase();
        return {
          ...cp,
          label: isRawKeyLabel ? humanizeW1CheckKey(cp.key) : rawLabel,
          section: cp.section || meta?.section,
          framework: cp.framework || meta?.framework,
          checkpoint_ids:
            cp.checkpoint_ids && cp.checkpoint_ids.length > 0
              ? cp.checkpoint_ids
              : meta && meta.checkpointIds.length > 0
                ? meta.checkpointIds
                : undefined,
          description: cp.description || hintByKey[cp.key] || meta?.description,
        };
      });
    }
    const matrixKeys: string[] = [];
    const seen = new Set<string>();
    for (const sec of rawSections) {
      for (const k of safeArr<string>(sec.w1_check_keys)) {
        if (!seen.has(k)) {
          seen.add(k);
          matrixKeys.push(k);
        }
      }
    }
    if (matrixKeys.length > 0) {
      return matrixKeys.map((key) => {
        const meta = checkMetaFromMatrix[key];
        return {
          key,
          label: humanizeW1CheckKey(key),
          section: meta?.section,
          framework: meta?.framework,
          checkpoint_ids:
            meta && meta.checkpointIds.length > 0 ? meta.checkpointIds : undefined,
          description: hintByKey[key] || meta?.description,
          observed: 0,
          not_observed: 0,
          unassessable: 0,
          not_applicable: 0,
          observed_pct: 0,
          not_observed_pct: 0,
          unassessable_pct: 0,
          not_applicable_pct: 0,
        };
      });
    }
    return DEFAULT_W1_CHECKPOINTS.map((c) => ({
      key: c.key,
      label: c.label,
      description: c.hint,
      observed: 0,
      not_observed: 0,
      unassessable: 0,
      not_applicable: 0,
      observed_pct: 0,
      not_observed_pct: 0,
      unassessable_pct: 0,
      not_applicable_pct: 0,
    }));
  }, [web?.checkpoints, rawSections, checkMetaFromMatrix, hintByKey]);

  // Live per-check applicable compliance % (excluding not_applicable) used to join onto
  // Panel A sections and Panel C automated rows whenever the static matrix returns null (WV-06, WV-07).
  const liveObsByKey = useMemo(() => {
    const out: Record<string, { obsPct: number; applicableCount: number }> = {};
    if (!hasObservations) return out;
    for (const cp of checkpoints) {
      const obsCount = safeNum(cp.observed);
      const notObsCount = safeNum(cp.not_observed);
      const unassCount = safeNum(cp.unassessable);
      const naCount = safeNum(cp.not_applicable);
      const applicableTotal = obsCount + notObsCount + unassCount;
      const rowTotal = applicableTotal + naCount;
      if (applicableTotal > 0) {
        out[cp.key] = {
          obsPct: calcPct(obsCount, applicableTotal),
          applicableCount: applicableTotal,
        };
      } else if (rowTotal === 0 && cp.observed_pct != null && Number.isFinite(Number(cp.observed_pct))) {
        out[cp.key] = {
          obsPct: safeNum(cp.observed_pct),
          applicableCount: 0,
        };
      }
    }
    return out;
  }, [checkpoints, hasObservations]);

  const sections = useMemo<VisualWebsiteSection[]>(() => {
    return rawSections.map((sec) => {
      if (sec.avg_observed_pct != null && Number.isFinite(Number(sec.avg_observed_pct))) {
        return sec;
      }
      const keys = safeArr<string>(sec.w1_check_keys);
      const vals = keys
        .map((k) => liveObsByKey[k]?.obsPct)
        .filter((v): v is number => v != null && Number.isFinite(v));
      if (vals.length === 0) return sec;
      const avg = vals.reduce((sum, v) => sum + v, 0) / vals.length;
      return { ...sec, avg_observed_pct: Math.round(avg * 100) / 100 };
    });
  }, [rawSections, liveObsByKey]);

  const matrixItems = useMemo<VisualWebsiteMatrixItem[]>(() => {
    return rawMatrixItems.map((item) => {
      if (item.observed_pct != null && Number.isFinite(Number(item.observed_pct))) {
        return item;
      }
      const keys = safeArr<string>(item.w1_check_keys);
      const entries = keys
        .map((k) => liveObsByKey[k])
        .filter((e): e is { obsPct: number; applicableCount: number } => Boolean(e));
      if (entries.length === 0) return item;
      const avg = entries.reduce((sum, e) => sum + e.obsPct, 0) / entries.length;
      const maxApplicable = Math.max(...entries.map((e) => e.applicableCount));
      return {
        ...item,
        observed_pct: Math.round(avg * 100) / 100,
        applicable_hosts_assessed:
          item.applicable_hosts_assessed != null
            ? item.applicable_hosts_assessed
            : maxApplicable > 0
              ? maxApplicable
              : item.applicable_hosts_assessed,
      };
    });
  }, [rawMatrixItems, liveObsByKey]);

  const sectionById = useMemo(
    () => Object.fromEntries(sections.map((s) => [s.id, s])),
    [sections],
  );

  const w1Sections = useMemo(() => {
    const present = new Set<string>();
    for (const cp of checkpoints) {
      if (cp.section) present.add(cp.section);
    }
    if (sections.length > 0) {
      return sections.filter((s) => present.has(s.id) || (s.w1_check_keys?.length ?? 0) > 0);
    }
    return Array.from(present).map((id) => ({
      id,
      name: id,
      short_name: id.replace(/_/g, ' '),
      framework: '',
      total_checkpoints: 0,
      automated_count: 0,
      agent_count: 0,
      internal_count: 0,
      w1_check_keys: [],
      avg_observed_pct: null,
    }));
  }, [checkpoints, sections]);

  const filteredCheckpoints = useMemo(() => {
    let list = checkpoints;
    if (selectedSectionId !== 'all') {
      const sec = sectionById[selectedSectionId];
      const secKeySet = sec?.w1_check_keys?.length ? new Set(sec.w1_check_keys) : null;
      list = list.filter(
        (cp) => cp.section === selectedSectionId || (secKeySet ? secKeySet.has(cp.key) : false),
      );
    } else if (frameworkFilter !== 'all') {
      list = list.filter((cp) => classifyFramework(cp.framework) === frameworkFilter);
    }
    return list;
  }, [checkpoints, selectedSectionId, sectionById, frameworkFilter]);

  const visibleCheckpoints =
    showAllW1 || selectedSectionId !== 'all' || frameworkFilter !== 'all'
      ? filteredCheckpoints
      : filteredCheckpoints.slice(0, W1_INITIAL_CHECKS);

  const filteredMatrix = useMemo<VisualWebsiteMatrixItem[]>(() => {
    const q = matrixQuery.trim().toLowerCase();
    return matrixItems.filter((item) => {
      if (frameworkFilter !== 'all' && classifyFramework(item.framework) !== frameworkFilter) {
        return false;
      }
      if (selectedSectionId !== 'all' && item.section_id !== selectedSectionId) {
        return false;
      }
      if (modeFilter !== 'all' && item.verification_mode !== modeFilter) {
        return false;
      }
      if (!q) return true;
      return (
        safeStr(item.id).toLowerCase().includes(q) ||
        safeStr(item.title).toLowerCase().includes(q) ||
        safeStr(item.requirement_text).toLowerCase().includes(q) ||
        safeStr(item.section_name).toLowerCase().includes(q) ||
        safeStr(item.citation).toLowerCase().includes(q) ||
        safeStr(item.wcag_reference).toLowerCase().includes(q) ||
        safeArr(item.risks_addressed).some((r) => safeStr(r).toLowerCase().includes(q)) ||
        safeArr(item.w1_check_keys).some((k) => safeStr(k).toLowerCase().includes(q))
      );
    });
  }, [matrixItems, frameworkFilter, selectedSectionId, modeFilter, matrixQuery]);

  const visibleMatrix = showAllMatrix ? filteredMatrix : filteredMatrix.slice(0, MATRIX_INITIAL_ROWS);
  const hasActiveMatrixFilters =
    frameworkFilter !== 'all' ||
    selectedSectionId !== 'all' ||
    modeFilter !== 'all' ||
    matrixQuery.trim().length > 0;

  const reasonEntries = useMemo(() => {
    if (!web?.reasons) return [];
    return Object.entries(web.reasons)
      .filter(([, count]) => count > 0)
      .sort((a, b) => b[1] - a[1]);
  }, [web?.reasons]);

  const hasAnyNotApplicable = useMemo(
    () => checkpoints.some((cp) => (cp.not_applicable ?? 0) > 0),
    [checkpoints],
  );

  const handleSelectSection = (secId: string) => {
    const nextSec = selectedSectionId === secId ? 'all' : secId;
    setSelectedSectionId(nextSec);
    if (nextSec !== 'all' && frameworkFilter !== 'all') {
      const sec = sectionById[nextSec];
      if (sec && classifyFramework(sec.framework) !== frameworkFilter) {
        setFrameworkFilter('all');
      }
    }
    setShowAllMatrix(false);
  };

  const handleSelectFramework = (fw: FrameworkFilter) => {
    setFrameworkFilter(fw);
    if (fw !== 'all' && selectedSectionId !== 'all') {
      const sec = sectionById[selectedSectionId];
      if (sec && classifyFramework(sec.framework) !== fw) {
        setSelectedSectionId('all');
      }
    }
    setShowAllMatrix(false);
  };

  const handleToggleMode = (mode: ModeFilter) => {
    setModeFilter((prev) => (prev === mode ? 'all' : mode));
    setShowAllMatrix(false);
  };

  const handleResetFilters = () => {
    setFrameworkFilter('all');
    setSelectedSectionId('all');
    setModeFilter('all');
    setMatrixQuery('');
    setShowAllMatrix(false);
  };

  const totalCheckpointsCount = matrixSummary?.total_checkpoints ?? checkpoints.length;

  return (
    <section className="card card-pad pv-results" aria-label="GIGW 3.0 and RTI conformity audit results">
      {/* HEADER */}
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <Globe size={12} aria-hidden="true" />
            {hasRichMatrix
              ? `GIGW 3.0 · RTI Act 2005 · GoI Statutory Conformity`
              : `GIGW 3.0 checkpoints · ${WORK_TYPE_TAGS.website_check.label}`}
          </span>
          <h2 className="pv-results-title">
            {hasRichMatrix
              ? `${totalCheckpointsCount.toLocaleString('en-IN')}-checkpoint .gov.in conformity matrix`
              : `${checkpoints.length}-checkpoint .gov.in disclosure profile`}
          </h2>
        </div>

        <div className="pv-summary-pills tabular">
          <span className="tag-mono">
            Batches {TASK_TAGS.done.label}: {batchesDone}/{batchesTotal} (
            {fmtPct(calcPct(batchesDone, batchesTotal))})
          </span>
          {totalDirectoryHosts > 0 ? (
            <span className="tag-mono">
              {totalDirectoryHosts.toLocaleString('en-IN')} .gov.in domains
            </span>
          ) : null}
          <span className={foundTag.badgeClass}>
            {hostsObserved.toLocaleString('en-IN')} hosts checked
          </span>
          {hostsUnassessable > 0 ? (
            <span className={unreachableTag.badgeClass}>
              {hostsUnassessable.toLocaleString('en-IN')} {unreachableTag.label}
            </span>
          ) : null}
        </div>
      </div>

      {/* FRAMEWORK & VERIFICATION MODE OVERVIEW STRIP */}
      {matrixSummary ? (
        <div className="pv-matrix-overview" aria-label="Conformity matrix overview by verification mode">
          <button
            type="button"
            className={`pv-overview-tile${modeFilter === 'all' && frameworkFilter === 'all' && selectedSectionId === 'all' ? ' is-active' : ''}`}
            onClick={handleResetFilters}
          >
            <span className="pv-overview-kicker">Unified checklist</span>
            <strong className="pv-overview-num tabular">
              {matrixSummary.total_checkpoints.toLocaleString('en-IN')}
            </strong>
            <span className="pv-overview-sub tabular">
              {matrixSummary.gigw_checkpoints} GIGW 3.0 · {matrixSummary.rti_checkpoints} RTI ·{' '}
              {matrixSummary.statutory_other_checkpoints} GoI Statutory
            </span>
          </button>

          <button
            type="button"
            className={`pv-overview-tile pv-overview-tile--auto${modeFilter === 'automated_http_html' ? ' is-active' : ''}`}
            onClick={() => handleToggleMode('automated_http_html')}
            aria-pressed={modeFilter === 'automated_http_html'}
          >
            <span className="pv-overview-kicker">
              <i className="pv-dot pv-dot--verified" /> Automated HTTP/HTML/TLS
            </span>
            <strong className="pv-overview-num tabular">
              {matrixSummary.automated_http_html.toLocaleString('en-IN')}
            </strong>
            <span className="pv-overview-sub tabular">
              Across {matrixSummary.w1_automated_checks_count} deterministic checks
            </span>
          </button>

          <button
            type="button"
            className={`pv-overview-tile pv-overview-tile--agent${modeFilter === 'agent_inspection' ? ' is-active' : ''}`}
            onClick={() => handleToggleMode('agent_inspection')}
            aria-pressed={modeFilter === 'agent_inspection'}
          >
            <span className="pv-overview-kicker">
              <i className="pv-dot pv-dot--claimed" /> Frontier agent inspection
            </span>
            <strong className="pv-overview-num tabular">
              {matrixSummary.agent_inspection.toLocaleString('en-IN')}
            </strong>
            <span className="pv-overview-sub">
              Qualitative disclosures, WCAG &amp; RTI Sec 4(1)(b)
            </span>
          </button>

          <button
            type="button"
            className={`pv-overview-tile pv-overview-tile--internal${modeFilter === 'internal_governance' ? ' is-active' : ''}`}
            onClick={() => handleToggleMode('internal_governance')}
            aria-pressed={modeFilter === 'internal_governance'}
          >
            <span className="pv-overview-kicker">
              <i className="pv-dot pv-dot--unassess" /> Internal governance
            </span>
            <strong className="pv-overview-num tabular">
              {matrixSummary.internal_governance.toLocaleString('en-IN')}
            </strong>
            <span className="pv-overview-sub">
              Agency processes (public indicators noted)
            </span>
          </button>
        </div>
      ) : null}

      {/* PANEL A: 8-SECTION CATEGORY BREAKDOWN */}
      {sections.length > 0 ? (
        <div className="pv-sections-block" aria-label="Conformity sections breakdown">
          <div className="pv-chart-subhead">
            <h3>
              <Layers size={14} aria-hidden="true" /> Coverage across {sections.length} conformity
              sections
            </h3>
            <span className="pv-chart-note">
              Click any section to filter checks and matrix rows
            </span>
          </div>

          <div className="pv-sections-grid">
            {sections.map((sec) => {
              const isSelected = selectedSectionId === sec.id;
              const isFwDimmed =
                frameworkFilter !== 'all' && classifyFramework(sec.framework) !== frameworkFilter;
              const total = Math.max(1, sec.total_checkpoints);
              const autoPct = calcPct(sec.automated_count, total);
              const agentPct = calcPct(sec.agent_count, total);
              const intPct = calcPct(sec.internal_count, total);

              return (
                <button
                  key={sec.id}
                  type="button"
                  className={`pv-section-card${isSelected ? ' is-selected' : ''}${isFwDimmed ? ' is-dimmed' : ''}`}
                  onClick={() => handleSelectSection(sec.id)}
                  aria-pressed={isSelected}
                >
                  <div className="pv-section-top">
                    <span className="pv-section-fw">{sec.framework}</span>
                    <span className="pv-section-count tabular">{sec.total_checkpoints}</span>
                  </div>
                  <div className="pv-section-name">{sec.name}</div>
                  <div
                    className="pv-section-bar"
                    aria-hidden="true"
                    title={`${sec.automated_count} automated, ${sec.agent_count} frontier agent, ${sec.internal_count} internal`}
                  >
                    {sec.automated_count > 0 ? (
                      <span
                        className="pv-section-seg pv-section-seg--auto"
                        style={{ width: `${autoPct}%` }}
                      />
                    ) : null}
                    {sec.agent_count > 0 ? (
                      <span
                        className="pv-section-seg pv-section-seg--agent"
                        style={{ width: `${agentPct}%` }}
                      />
                    ) : null}
                    {sec.internal_count > 0 ? (
                      <span
                        className="pv-section-seg pv-section-seg--internal"
                        style={{ width: `${intPct}%` }}
                      />
                    ) : null}
                  </div>
                  <div className="pv-section-foot tabular">
                    <span>
                      {sec.automated_count} auto · {sec.agent_count} agent
                      {sec.internal_count > 0 ? ` · ${sec.internal_count} gov` : ''}
                    </span>
                    <strong className={sec.avg_observed_pct != null ? 'pv-section-obs' : 'pv-section-pending'}>
                      {sec.avg_observed_pct != null ? `${fmtPct(sec.avg_observed_pct)} obs` : 'Pending'}
                    </strong>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* PANEL B: AUTOMATED W1 CHECKS STACKED BAR CHART */}
      <div className="pv-chart-card pv-w1-panel">
        <div className="pv-chart-subhead">
          <div className="pv-w1-subhead-title">
            <h3>
              Automated HTTP/HTML/TLS checks ({filteredCheckpoints.length}
              {filteredCheckpoints.length !== checkpoints.length ? ` of ${checkpoints.length}` : ''})
            </h3>
            <span className="pv-chart-note">
              Deterministic read-only checks run across every reachable .gov.in host in each batch
            </span>
          </div>

          <div className="pv-gigw-legend">
            <span>
              <i className="pv-dot pv-dot--verified" /> {foundTag.label}
            </span>
            <span>
              <i className="pv-dot pv-dot--not-obs" /> {missingTag.label}
            </span>
            <span>
              <i className="pv-dot pv-dot--unassess" /> {unreachableTag.label}
            </span>
            {hasAnyNotApplicable ? (
              <span>
                <i className="pv-dot pv-dot--review" /> Exempt / N/A
              </span>
            ) : null}
          </div>
        </div>

        {w1Sections.length > 1 ? (
          <div className="pv-w1-filters" role="group" aria-label="Filter automated checks by section">
            <button
              type="button"
              aria-pressed={selectedSectionId === 'all' && frameworkFilter === 'all'}
              className={`btn btn-xs ${selectedSectionId === 'all' && frameworkFilter === 'all' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                setSelectedSectionId('all');
                setFrameworkFilter('all');
              }}
            >
              All ({checkpoints.length})
            </button>
            {w1Sections.map((sec) => (
              <button
                key={sec.id}
                type="button"
                aria-pressed={selectedSectionId === sec.id}
                className={`btn btn-xs ${selectedSectionId === sec.id ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => handleSelectSection(sec.id)}
              >
                {sec.short_name || sec.name}
              </button>
            ))}
          </div>
        ) : null}

        {!hasObservations ? (
          <div className="pv-zero-banner" style={{ marginBottom: 12 }}>
            {batchesDone > 0 ? (
              <>
                <strong>
                  Batch observation summary unavailable in this snapshot ({batchesDone.toLocaleString('en-IN')} of{' '}
                  {batchesTotal.toLocaleString('en-IN')} batches completed).
                </strong>{' '}
                Per-checkpoint {foundTag.label} / {missingTag.label} / {unreachableTag.label} percentages
                across the {checkpoints.length} automated HTTP/HTML/TLS checks will appear once the full
                website audit summary is available.
              </>
            ) : (
              <>
                <strong>0 of {batchesTotal.toLocaleString('en-IN')} batches reported yet.</strong> Stacked{' '}
                {foundTag.label} / {missingTag.label} / {unreachableTag.label} percentages across all{' '}
                {checkpoints.length} automated HTTP/HTML/TLS checks fill in automatically as volunteers submit
                website batches. Hover any check below to see what the reader verifies.
              </>
            )}
          </div>
        ) : null}

        {visibleCheckpoints.length > 0 ? (
          <div className="pv-gigw-chart" onMouseLeave={() => setHoveredCell(null)}>
            {visibleCheckpoints.map((cp) => {
              const isRowHovered = activeCell?.key === cp.key;
              const obsCount = safeNum(cp.observed);
              const notObsCount = safeNum(cp.not_observed);
              const unassCount = safeNum(cp.unassessable);
              const naCount = safeNum(cp.not_applicable);
              const applicableTotal = obsCount + notObsCount + unassCount;
              const rowTotal = applicableTotal + naCount;
              // Stacked bar segment widths share the total-host denominator so segments sum to 100%.
              const barObsPct = rowTotal > 0 ? calcPct(obsCount, rowTotal) : safeNum(cp.observed_pct);
              const barNotObsPct =
                rowTotal > 0 ? calcPct(notObsCount, rowTotal) : safeNum(cp.not_observed_pct);
              const barUnassPct =
                rowTotal > 0 ? calcPct(unassCount, rowTotal) : safeNum(cp.unassessable_pct);
              const barNaPct =
                rowTotal > 0 ? calcPct(naCount, rowTotal) : safeNum(cp.not_applicable_pct);
              // Headline compliance % excludes exempt/not_applicable hosts (WV-07).
              const hasApplicable = applicableTotal > 0;
              const applicableObsPct = hasApplicable
                ? calcPct(obsCount, applicableTotal)
                : rowTotal === 0
                  ? safeNum(cp.observed_pct)
                  : null;
              const applicableNotObsPct = hasApplicable
                ? calcPct(notObsCount, applicableTotal)
                : rowTotal === 0
                  ? safeNum(cp.not_observed_pct)
                  : 0;
              const applicableUnassPct = hasApplicable
                ? calcPct(unassCount, applicableTotal)
                : rowTotal === 0
                  ? safeNum(cp.unassessable_pct)
                  : 0;
              const cpHint =
                cp.description || hintByKey[cp.key] || 'Checked on landing page and linked public pages';
              const cpIds = cp.checkpoint_ids && cp.checkpoint_ids.length > 0 ? cp.checkpoint_ids : null;

              return (
                <div
                  key={cp.key}
                  className={`pv-gigw-row${isRowHovered ? ' is-hovered' : ''}`}
                  onMouseEnter={() => {
                    if (!hasObservations) setHoveredCell({ key: cp.key, segment: 'row' });
                  }}
                >
                  {isRowHovered ? (
                    <div className="pv-tooltip pv-tooltip--bar" role="tooltip">
                      <div className="pv-tooltip-title">
                        {cp.label}
                        {cpIds ? ` (${cpIds.slice(0, 4).join(', ')}${cpIds.length > 4 ? '…' : ''})` : ''}
                      </div>
                      {hasObservations && rowTotal > 0 ? (
                        <div className="pv-tooltip-row tabular">
                          <span className={activeCell?.segment === 'observed' ? 'is-emph' : ''}>
                            {foundTag.label}: {obsCount.toLocaleString('en-IN')} (
                            {applicableObsPct != null ? fmtPct(applicableObsPct) : 'N/A'}
                            {naCount > 0 && hasApplicable ? ' of applicable' : ''})
                          </span>
                          <span>·</span>
                          <span className={activeCell?.segment === 'not_observed' ? 'is-emph' : ''}>
                            {missingTag.label}: {notObsCount.toLocaleString('en-IN')} (
                            {fmtPct(applicableNotObsPct)})
                          </span>
                          <span>·</span>
                          <span className={activeCell?.segment === 'unassessable' ? 'is-emph' : ''}>
                            {unreachableTag.label}: {unassCount.toLocaleString('en-IN')} (
                            {fmtPct(applicableUnassPct)})
                          </span>
                          {naCount > 0 ? (
                            <>
                              <span>·</span>
                              <span className={activeCell?.segment === 'not_applicable' ? 'is-emph' : ''}>
                                Exempt/N/A: {naCount.toLocaleString('en-IN')} ({fmtPct(barNaPct)} of all)
                              </span>
                            </>
                          ) : null}
                        </div>
                      ) : (
                        <div className="pv-tooltip-row">
                          {cpHint} · 0.0% {foundTag.label.toLowerCase()} so far
                        </div>
                      )}
                    </div>
                  ) : null}

                  <div className="pv-gigw-label" title={cpHint}>
                    <span>{cp.label}</span>
                    {cp.framework ? <span className="pv-gigw-sub">{cp.framework}</span> : null}
                  </div>

                  {hasObservations && rowTotal > 0 ? (
                    <div
                      className="pv-gigw-track"
                      role="group"
                      aria-label={`${cp.label}: ${applicableObsPct != null ? `${fmtPct(applicableObsPct)} ${foundTag.label}` : 'all exempt or N/A'}, ${fmtPct(applicableNotObsPct)} ${missingTag.label}, ${fmtPct(applicableUnassPct)} ${unreachableTag.label}${naCount > 0 ? `, ${fmtPct(barNaPct)} exempt or N/A of all hosts` : ''}`}
                    >
                      {obsCount > 0 ? (
                        <button
                          type="button"
                          aria-pressed={pinnedCell?.key === cp.key && pinnedCell.segment === 'observed'}
                          className={`pv-gigw-seg pv-gigw-seg--obs${activeCell?.key === cp.key && activeCell.segment === 'observed' ? ' is-active' : ''}`}
                          style={{ width: `${barObsPct}%` }}
                          onPointerEnter={(e) => {
                            if (e.pointerType === 'mouse') {
                              setHoveredCell({ key: cp.key, segment: 'observed' });
                            }
                          }}
                          onClick={() => togglePinnedCell({ key: cp.key, segment: 'observed' })}
                          onKeyDown={(e) => {
                            if (e.key === 'Escape') {
                              clearCellSelection();
                            }
                          }}
                          onFocus={() => setHoveredCell({ key: cp.key, segment: 'observed' })}
                          onBlur={() => setHoveredCell(null)}
                          aria-label={`${cp.label} ${foundTag.label}: ${obsCount} hosts (${applicableObsPct != null ? fmtPct(applicableObsPct) : 'N/A'}${naCount > 0 ? ' of applicable' : ''})`}
                        />
                      ) : null}
                      {notObsCount > 0 ? (
                        <button
                          type="button"
                          aria-pressed={
                            pinnedCell?.key === cp.key && pinnedCell.segment === 'not_observed'
                          }
                          className={`pv-gigw-seg pv-gigw-seg--notobs${activeCell?.key === cp.key && activeCell.segment === 'not_observed' ? ' is-active' : ''}`}
                          style={{ width: `${barNotObsPct}%` }}
                          onPointerEnter={(e) => {
                            if (e.pointerType === 'mouse') {
                              setHoveredCell({ key: cp.key, segment: 'not_observed' });
                            }
                          }}
                          onClick={() => togglePinnedCell({ key: cp.key, segment: 'not_observed' })}
                          onKeyDown={(e) => {
                            if (e.key === 'Escape') {
                              clearCellSelection();
                            }
                          }}
                          onFocus={() => setHoveredCell({ key: cp.key, segment: 'not_observed' })}
                          onBlur={() => setHoveredCell(null)}
                          aria-label={`${cp.label} ${missingTag.label}: ${notObsCount} hosts (${fmtPct(applicableNotObsPct)}${naCount > 0 ? ' of applicable' : ''})`}
                        />
                      ) : null}
                      {unassCount > 0 ? (
                        <button
                          type="button"
                          aria-pressed={
                            pinnedCell?.key === cp.key && pinnedCell.segment === 'unassessable'
                          }
                          className={`pv-gigw-seg pv-gigw-seg--unass${activeCell?.key === cp.key && activeCell.segment === 'unassessable' ? ' is-active' : ''}`}
                          style={{ width: `${barUnassPct}%` }}
                          onPointerEnter={(e) => {
                            if (e.pointerType === 'mouse') {
                              setHoveredCell({ key: cp.key, segment: 'unassessable' });
                            }
                          }}
                          onClick={() => togglePinnedCell({ key: cp.key, segment: 'unassessable' })}
                          onKeyDown={(e) => {
                            if (e.key === 'Escape') {
                              clearCellSelection();
                            }
                          }}
                          onFocus={() => setHoveredCell({ key: cp.key, segment: 'unassessable' })}
                          onBlur={() => setHoveredCell(null)}
                          aria-label={`${cp.label} ${unreachableTag.label}: ${unassCount} hosts (${fmtPct(applicableUnassPct)}${naCount > 0 ? ' of applicable' : ''})`}
                        />
                      ) : null}
                      {naCount > 0 ? (
                        <button
                          type="button"
                          aria-pressed={
                            pinnedCell?.key === cp.key && pinnedCell.segment === 'not_applicable'
                          }
                          className={`pv-gigw-seg pv-gigw-seg--na${activeCell?.key === cp.key && activeCell.segment === 'not_applicable' ? ' is-active' : ''}`}
                          style={{ width: `${barNaPct}%` }}
                          onPointerEnter={(e) => {
                            if (e.pointerType === 'mouse') {
                              setHoveredCell({ key: cp.key, segment: 'not_applicable' });
                            }
                          }}
                          onClick={() => togglePinnedCell({ key: cp.key, segment: 'not_applicable' })}
                          onKeyDown={(e) => {
                            if (e.key === 'Escape') {
                              clearCellSelection();
                            }
                          }}
                          onFocus={() => setHoveredCell({ key: cp.key, segment: 'not_applicable' })}
                          onBlur={() => setHoveredCell(null)}
                          aria-label={`${cp.label} exempt or not applicable: ${naCount} hosts (${fmtPct(barNaPct)} of all)`}
                        />
                      ) : null}
                    </div>
                  ) : (
                    <div
                      className="pv-gigw-track pv-gigw-track--skeleton"
                      tabIndex={0}
                      role="note"
                      aria-label={`${cp.label}: 0.0% ${foundTag.label}, waiting for first batch`}
                      onFocus={() => setHoveredCell({ key: cp.key, segment: 'row' })}
                      onBlur={() => setHoveredCell(null)}
                    >
                      <span className="pv-gigw-skeleton-hint">Awaiting first batch</span>
                    </div>
                  )}

                  <div
                    className="pv-gigw-val tabular"
                    title={
                      naCount > 0 && hasApplicable && applicableObsPct != null
                        ? `${fmtPct(applicableObsPct)} of ${applicableTotal.toLocaleString('en-IN')} applicable hosts (${naCount.toLocaleString('en-IN')} exempt/N/A excluded)`
                        : undefined
                    }
                  >
                    <strong>{applicableObsPct != null ? fmtPct(applicableObsPct) : 'N/A'}</strong>
                    <span>{applicableObsPct != null ? foundTag.label : 'Exempt/N/A'}</span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="pv-empty-box">
            No automated HTTP/HTML/TLS checks map directly to this filter — inspect the full conformity matrix
            below for frontier-agent and governance checkpoints.
          </div>
        )}

        {selectedSectionId === 'all' &&
        frameworkFilter === 'all' &&
        filteredCheckpoints.length > W1_INITIAL_CHECKS ? (
          <div className="pv-list-more">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setShowAllW1((v) => !v)}
            >
              {showAllW1
                ? `Show fewer automated checks`
                : `Show all ${filteredCheckpoints.length} automated checks`}
            </button>
          </div>
        ) : null}

        {/* Access-Limitation Summary Pills */}
        <div className="pv-reasons-bar" style={{ marginTop: 14 }}>
          <span className="kicker">Why sites were {unreachableTag.label.toLowerCase()}</span>
          {reasonEntries.length > 0 ? (
            <div className="pv-reason-pills" onMouseLeave={() => setHoveredReason(null)}>
              {reasonEntries.map(([key, count]) => {
                const shareOfHosts = calcPct(count, Math.max(1, hostsTotal));
                const isObservedSubpageReason =
                  key === 'contact_unavailable' || key === 'rti_unavailable';
                const showUnassShare = !isObservedSubpageReason && hostsUnassessable > 0;
                const shareOfUnass = showUnassShare
                  ? calcPct(count, hostsUnassessable)
                  : null;
                return (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={pinnedReason === key}
                    className={`pv-reason-pill tabular${activeReason === key ? ' is-active' : ''}`}
                    onPointerEnter={(e) => {
                      if (e.pointerType === 'mouse') setHoveredReason(key);
                    }}
                    onClick={() => togglePinnedReason(key)}
                    onKeyDown={(e) => {
                      if (e.key === 'Escape') {
                        clearReasonSelection();
                      }
                    }}
                    onFocus={() => setHoveredReason(key)}
                    onBlur={() => setHoveredReason(null)}
                  >
                    {activeReason === key ? (
                      <span className="pv-tooltip pv-tooltip--pill" role="tooltip">
                        {formatReasonLabel(key)}: {count.toLocaleString('en-IN')} hosts (
                        {fmtPct(shareOfHosts)} of total
                        {shareOfUnass != null
                          ? ` · ${fmtPct(shareOfUnass)} of ${unreachableTag.label.toLowerCase()}`
                          : ''}
                        )
                      </span>
                    ) : null}
                    <span>{formatReasonLabel(key)}</span>
                    <strong>{count.toLocaleString('en-IN')}</strong>
                  </button>
                );
              })}
            </div>
          ) : (
            <span className="pv-reasons-empty">
              No {unreachableTag.label.toLowerCase()} sites logged yet (robots.txt blocks, timeouts,
              and unavailable contact pages are tracked separately from {missingTag.label.toLowerCase()}{' '}
              items).
            </span>
          )}
        </div>
      </div>

      {/* PANEL C: EXHAUSTIVE SEARCHABLE & EXPANDABLE CONFORMITY MATRIX */}
      {matrixItems.length === 0 && matrixEndpoint && matrixLoading ? (
        <div className="state-banner" role="status" aria-live="polite" style={{ marginTop: 14 }}>
          Loading 159-checkpoint conformity matrix…
        </div>
      ) : matrixItems.length === 0 && matrixEndpoint && matrixError ? (
        <div className="state-banner" role="alert" style={{ marginTop: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
            <span>Could not load conformity matrix: {matrixError}</span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => setMatrixRetryTick((n) => n + 1)}
            >
              Retry
            </button>
          </div>
        </div>
      ) : null}
      {matrixItems.length > 0 ? (
        <div className="pv-chart-card pv-matrix-explorer" aria-label="Exhaustive conformity matrix explorer">
          <div className="pv-matrix-head">
            <div>
              <h3 className="pv-matrix-title">
                Exhaustive conformity checklist ({filteredMatrix.length.toLocaleString('en-IN')} of{' '}
                {matrixItems.length.toLocaleString('en-IN')})
              </h3>
              <p className="pv-matrix-sub">
                Every official GIGW 3.0 Annexure II &amp; Guidelines checkpoint, RTI Act 2005
                proactive disclosure clause, and GoI statutory/policy requirement checked across
                the .gov.in directory. Click any row for full requirement text, citations, mapped
                automated checks, and legal caveats.
              </p>
            </div>
            {matrixEndpoint ? (
              <a
                href={matrixEndpoint}
                className="inline-link pv-matrix-json-link"
              >
                Raw matrix JSON
              </a>
            ) : null}
          </div>

          {/* Framework tabs + Verification Mode pills + Section dropdown + Search */}
          <div className="pv-matrix-toolbar">
            <div className="pv-matrix-tabs" role="group" aria-label="Filter by legal framework">
              {(
                [
                  ['all', `All (${matrixSummary?.total_checkpoints ?? matrixItems.length})`],
                  ['gigw', `GIGW 3.0 (${matrixSummary?.gigw_checkpoints ?? 88})`],
                  ['rti', `RTI Act 2005 (${matrixSummary?.rti_checkpoints ?? 42})`],
                  ['statutory', `Statutory & Policy (${matrixSummary?.statutory_other_checkpoints ?? 29})`],
                ] as const
              ).map(([fwKey, fwLabel]) => (
                <button
                  key={fwKey}
                  type="button"
                  aria-pressed={frameworkFilter === fwKey}
                  className={`btn btn-xs ${frameworkFilter === fwKey ? 'btn-primary' : 'btn-ghost'}`}
                  onClick={() => handleSelectFramework(fwKey)}
                >
                  {fwLabel}
                </button>
              ))}
            </div>

            <div className="pv-matrix-controls">
              <div className="pv-matrix-search-wrap">
                <Search size={13} className="pv-matrix-search-icon" aria-hidden="true" />
                <input
                  type="search"
                  className="input-field pv-matrix-search"
                  placeholder="Search ID (GIGW-Q-01, RTI-4-1-b-xvi), WCAG, risk code, or requirement…"
                  aria-label="Search conformity checkpoints"
                  value={matrixQuery}
                  onChange={(e) => {
                    setMatrixQuery(e.target.value);
                    setShowAllMatrix(false);
                  }}
                />
              </div>

              <select
                className="select-field pv-matrix-select"
                aria-label="Filter by conformity section"
                value={selectedSectionId}
                onChange={(e) => {
                  const nextSec = e.target.value;
                  setSelectedSectionId(nextSec);
                  if (nextSec !== 'all' && frameworkFilter !== 'all') {
                    const sec = sectionById[nextSec];
                    if (sec && classifyFramework(sec.framework) !== frameworkFilter) {
                      setFrameworkFilter('all');
                    }
                  }
                  setShowAllMatrix(false);
                }}
              >
                <option value="all">All {sections.length} sections</option>
                {sections.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.total_checkpoints})
                  </option>
                ))}
              </select>

              <select
                className="select-field pv-matrix-select"
                aria-label="Filter by verification mode"
                value={modeFilter}
                onChange={(e) => {
                  setModeFilter(e.target.value as ModeFilter);
                  setShowAllMatrix(false);
                }}
              >
                <option value="all">All verification modes</option>
                <option value="automated_http_html">
                  Automated HTTP/HTML ({matrixSummary?.automated_http_html ?? ''})
                </option>
                <option value="agent_inspection">
                  Frontier agent ({matrixSummary?.agent_inspection ?? ''})
                </option>
                <option value="internal_governance">
                  Internal governance ({matrixSummary?.internal_governance ?? ''})
                </option>
              </select>

              {hasActiveMatrixFilters ? (
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={handleResetFilters}
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>Reset</span>
                </button>
              ) : null}
            </div>
          </div>

          {visibleMatrix.length > 0 ? (
            <div className="pv-matrix-list">
              {visibleMatrix.map((item) => {
                const modeMeta =
                  VERIFICATION_MODE_META[item.verification_mode] ??
                  VERIFICATION_MODE_META.agent_inspection;
                const safeSrc = safeExternalUrl(item.source_url);
                const covLabel =
                  AUTOMATION_COVERAGE_LABELS[item.automation_coverage] || item.automation_coverage;

                return (
                  <details key={item.id} className="pv-matrix-item">
                    <summary className="pv-matrix-summary">
                      <span className="pv-matrix-id font-mono">{item.id}</span>
                      <div className="pv-matrix-main">
                        <span className="pv-matrix-item-title">{item.title}</span>
                        <span className="pv-matrix-item-meta">
                          {item.section_name}
                          {item.citation ? ` · ${item.citation}` : ''}
                        </span>
                      </div>
                      <div className="pv-matrix-badges">
                        {item.wcag_level ? (
                          <span className="tag-mono pv-wcag-pill">WCAG {item.wcag_level}</span>
                        ) : null}
                        <span className={modeMeta.badgeClass} title={modeMeta.hint}>
                          {modeMeta.label}
                        </span>
                        <span className="pv-matrix-obs tabular">
                          {item.observed_pct != null
                            ? `${fmtPct(item.observed_pct)}`
                            : item.verification_mode === 'automated_http_html'
                              ? 'Pending'
                              : modeMeta.shortLabel}
                        </span>
                      </div>
                    </summary>

                    <div className="pv-matrix-detail">
                      <p className="pv-matrix-req">{item.requirement_text}</p>

                      <dl className="pv-matrix-dl">
                        <div>
                          <dt>Framework &amp; citation</dt>
                          <dd>
                            <span>
                              <strong>{item.framework}</strong>
                              {item.citation ? ` — ${item.citation}` : ''}
                            </span>
                            {safeSrc ? (
                              <a
                                href={safeSrc}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-link pv-matrix-source-link"
                              >
                                <span>Official source</span>
                                <ExternalLink size={11} aria-hidden="true" />
                              </a>
                            ) : null}
                          </dd>
                        </div>

                        {item.conformance_level || item.wcag_reference ? (
                          <div>
                            <dt>Conformance</dt>
                            <dd>
                              {[item.conformance_level, item.wcag_reference]
                                .filter(Boolean)
                                .join(' · ')}
                            </dd>
                          </div>
                        ) : null}

                        <div>
                          <dt>Verification coverage</dt>
                          <dd>
                            <span>{covLabel}</span>
                            {safeArr<string>(item.w1_check_keys).length > 0 ? (
                              <span className="pv-matrix-keys">
                                {safeArr<string>(item.w1_check_keys).map((k) => (
                                  <code key={k} className="tag-mono">
                                    {k}
                                  </code>
                                ))}
                              </span>
                            ) : null}
                          </dd>
                        </div>

                        {item.risks_addressed && item.risks_addressed.length > 0 ? (
                          <div>
                            <dt>GIGW risk codes</dt>
                            <dd className="pv-matrix-keys">
                              {item.risks_addressed.map((r) => (
                                <span key={r} className="tag-mono">
                                  {r}
                                </span>
                              ))}
                            </dd>
                          </div>
                        ) : null}

                        {item.public_disclosure_indicator ? (
                          <div>
                            <dt>Public indicator</dt>
                            <dd>{item.public_disclosure_indicator}</dd>
                          </div>
                        ) : null}

                        {item.applicability ? (
                          <div>
                            <dt>Applies to</dt>
                            <dd>
                              {formatApplicabilityLabel(item.applicability)}
                              {item.applicable_hosts_assessed != null &&
                              item.applicable_hosts_assessed > 0
                                ? ` (${item.applicable_hosts_assessed.toLocaleString('en-IN')} applicable ${item.applicable_hosts_assessed === 1 ? 'host' : 'hosts'} assessed)`
                                : ''}
                            </dd>
                          </div>
                        ) : null}

                        {item.caveats ? (
                          <div>
                            <dt>Guardrails &amp; caveats</dt>
                            <dd>{item.caveats}</dd>
                          </div>
                        ) : null}
                      </dl>
                    </div>
                  </details>
                );
              })}
            </div>
          ) : (
            <div className="pv-empty-box">
              No conformity checkpoints match your active filters. Try clearing your search or
              filters above.
            </div>
          )}

          {filteredMatrix.length > MATRIX_INITIAL_ROWS ? (
            <div className="pv-list-more">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowAllMatrix((v) => !v)}
              >
                {showAllMatrix
                  ? 'Show fewer checkpoints'
                  : `Show all ${filteredMatrix.length.toLocaleString('en-IN')} matching checkpoints`}
              </button>
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}


export default WebsiteAuditVisualizer;
