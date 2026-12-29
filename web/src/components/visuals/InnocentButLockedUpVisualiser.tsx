import {
  BarChart3,
  ExternalLink,
  RotateCcw,
  Search,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { FINDING_TAGS, getFindingTag, getWorkTypeTag } from '../../lib/tags';
import type {
  MissionItem,
  ProjectVisualSummary,
  VisualInnocentButLockedUpCourt,
  VisualInnocentButLockedUpLead,
  VisualInnocentButLockedUpState,
} from '../../types';
import {
  formatChainStatus,
  normalizeCustodyEvidence,
  formatCourtTier,
  formatCustodyOverrunMechanism,
  formatInr,
  formatInrCr,
  formatJurisdictionLabel,
  formatOverrunDays,
  formatPortalCategory,
  isVerifiedStatus,
  safeExternalUrl,
  safeInternalPath,
} from '../../utils';
import {
  safeArr,
  safeNum,
  fmtCount,
  calcPct,
  fmtPct,
  formatIndexDateNote,
  resolveMissionDataUrl,
} from './shared';
import {
  P10_METHOD_URL,
  P10_DEFAULT_HOOK,
  P10_INITIAL_STATES,
  P10_INITIAL_COURTS,
  P10_INITIAL_PRISONS,
  p10PortalLabel,
  p10MechanismLabel,
  p10CourtTierLabel,
  p10ChainStatusLabel,
  p10StateDisplayKey,
  p10StateFilterQuery,
  p10NormalizePortals,
  p10NormalizeYears,
  p10NormalizeCourtTiers,
  p10NormalizeMechanisms,
  p10NormalizeChainStatuses,
  p10NormalizeStateFilterKey,
  p10FilterPrisons,
  p10FilterStates,
  p10FilterCourts,
  p10FilterLeads,
  p10BuildFourStageChain,
  p10ShortText,
} from './p10Helpers';
import type {
  P10PortalCategoryKey,
  P10CourtTierKey,
  P10ChainStatusKey,
  P10OverrunMechanismKey,
} from './p10Helpers';

export function InnocentButLockedUpVisualiser({
  mission,
  visualSummary,
  onSelectFinding,
  onFilterTasks,
}: {
  mission: MissionItem;
  visualSummary?: ProjectVisualSummary;
  onSelectFinding?: (id: string | number) => void;
  onFilterTasks?: (text: string) => void;
}) {
  const p10 = visualSummary?.innocent_but_locked_up;
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);
  const slugPath = encodeURIComponent(mission.slug);

  const [selectedYear, setSelectedYear] = useState<'all' | number>('all');
  const [selectedState, setSelectedState] = useState('all');
  const [selectedPortal, setSelectedPortal] = useState<'all' | P10PortalCategoryKey>('all');
  const [selectedChain, setSelectedChain] = useState<'all' | P10ChainStatusKey>('all');
  const [selectedMechanism, setSelectedMechanism] = useState<'all' | P10OverrunMechanismKey>('all');
  const [selectedCourtTier, setSelectedCourtTier] = useState<'all' | P10CourtTierKey>('all');

  const [stateQuery, setStateQuery] = useState('');
  const [showAllStates, setShowAllStates] = useState(false);
  const [courtQuery, setCourtQuery] = useState('');
  const [showAllCourts, setShowAllCourts] = useState(false);
  const [showAllPrisons, setShowAllPrisons] = useState(false);

  const hook = p10?.hook?.trim() || P10_DEFAULT_HOOK;
  const totalTasks = Math.max(0, safeNum(p10?.total_tasks ?? mission.total_tasks));
  const uniqueDocs = Math.max(0, safeNum(p10?.unique_documents_covered));
  const statesCovered = Math.max(0, safeNum(p10?.states_and_uts_covered ?? p10?.states?.length));
  const courtsCovered = Math.max(0, safeNum(p10?.courts_covered ?? p10?.top_courts?.length));
  const prisonsNamed = Math.max(0, safeNum(p10?.prisons_named ?? p10?.top_prisons?.length));
  const full4StageTasks = Math.max(0, safeNum(p10?.full_4_stage_tasks));
  const contemptTasks = Math.max(0, safeNum(p10?.contempt_tasks));
  const verifiedReleaseTasks = Math.max(0, safeNum(p10?.verified_release_tasks));
  const clearedEmbedded = Math.max(0, safeNum(p10?.cleared_control_tasks_embedded));
  const totalOverrunDays = Math.max(0, safeNum(p10?.total_overrun_days_documented));
  const medianOverrunDays =
    p10?.median_overrun_days != null && Number.isFinite(Number(p10.median_overrun_days))
      ? Number(p10.median_overrun_days)
      : null;
  const maxOverrunDays =
    p10?.max_overrun_days != null && Number.isFinite(Number(p10.max_overrun_days))
      ? Number(p10.max_overrun_days)
      : null;
  const totalCompensationInr = Math.max(0, safeNum(p10?.total_compensation_ordered_inr));
  const flaggedCompensationInrCr = Math.max(0, safeNum(p10?.flagged_compensation_inr_cr));

  const leads = Math.max(0, safeNum(p10?.leads));
  const verified = Math.max(0, safeNum(p10?.verified ?? mission.verified_findings_count));
  const inReview = Math.max(0, safeNum(p10?.peer_review ?? mission.peer_review_count));
  const clearedTasks = Math.max(0, safeNum(p10?.cleared_tasks ?? mission.cleared_tasks_count));

  const states = safeArr<VisualInnocentButLockedUpState>(p10?.states);
  const topCourts = safeArr<VisualInnocentButLockedUpCourt>(p10?.top_courts);
  const isCourtsTruncated = courtsCovered > topCourts.length && topCourts.length > 0;
  const topPrisons = safeArr(p10?.top_prisons);
  const filteredPrisons = useMemo(
    () => p10FilterPrisons(topPrisons, selectedState),
    [topPrisons, selectedState],
  );
  const visiblePrisons = showAllPrisons
    ? filteredPrisons
    : filteredPrisons.slice(0, P10_INITIAL_PRISONS);
  const isPrisonsTruncated =
    selectedState === 'all'
      ? prisonsNamed > visiblePrisons.length && visiblePrisons.length > 0
      : filteredPrisons.length > visiblePrisons.length;
  const topLeads = useMemo(
    () => safeArr<VisualInnocentButLockedUpLead>(p10?.top_leads)
      .map((lead) => normalizeCustodyEvidence({ ...lead })),
    [p10?.top_leads],
  );
  const anchorCase = useMemo(
    () => p10?.anchor_case ? normalizeCustodyEvidence({ ...p10.anchor_case }) : null,
    [p10?.anchor_case],
  );
  const documentsUrl = resolveMissionDataUrl(
    safeInternalPath(p10?.documents_url),
    `/api/missions/${slugPath}/documents.csv`,
  );
  const coverageUrl = resolveMissionDataUrl(
    safeInternalPath(p10?.coverage_url),
    `/api/missions/${slugPath}/coverage.json`,
  );

  const portals = useMemo(
    () => p10NormalizePortals(p10?.by_portal_category),
    [p10?.by_portal_category],
  );
  const years = useMemo(() => p10NormalizeYears(p10?.by_year), [p10?.by_year]);
  const courtTiers = useMemo(
    () => p10NormalizeCourtTiers(p10?.by_court_tier),
    [p10?.by_court_tier],
  );
  const mechanisms = useMemo(
    () => p10NormalizeMechanisms(p10?.by_mechanism, p10?.by_signal),
    [p10?.by_mechanism, p10?.by_signal],
  );
  const chainStatuses = useMemo(
    () => p10NormalizeChainStatuses(p10?.by_chain_status),
    [p10?.by_chain_status],
  );

  const filteredStates = useMemo(
    () => p10FilterStates(states, stateQuery),
    [states, stateQuery],
  );
  const visibleStates =
    showAllStates || stateQuery.trim().length > 0
      ? filteredStates
      : filteredStates.slice(0, P10_INITIAL_STATES);

  const filteredCourts = useMemo(
    () => p10FilterCourts(topCourts, courtQuery, selectedCourtTier, selectedState),
    [topCourts, courtQuery, selectedCourtTier, selectedState],
  );
  const visibleCourts =
    showAllCourts || courtQuery.trim().length > 0
      ? filteredCourts
      : filteredCourts.slice(0, P10_INITIAL_COURTS);

  const filteredLeads = useMemo(
    () =>
      p10FilterLeads(
        topLeads,
        selectedYear,
        selectedState,
        selectedPortal,
        selectedChain,
        selectedMechanism,
        selectedCourtTier,
      ),
    [
      topLeads,
      selectedYear,
      selectedState,
      selectedPortal,
      selectedChain,
      selectedMechanism,
      selectedCourtTier,
    ],
  );

  const hasActiveFilters =
    selectedYear !== 'all' ||
    selectedState !== 'all' ||
    selectedPortal !== 'all' ||
    selectedChain !== 'all' ||
    selectedMechanism !== 'all' ||
    selectedCourtTier !== 'all';

  const resetAllFilters = () => {
    setSelectedYear('all');
    setSelectedState('all');
    setSelectedPortal('all');
    setSelectedChain('all');
    setSelectedMechanism('all');
    setSelectedCourtTier('all');
    setShowAllStates(false);
    setShowAllCourts(false);
    setShowAllPrisons(false);
  };

  const anchorStages = useMemo(
    () => (anchorCase ? p10BuildFourStageChain(anchorCase) : []),
    [anchorCase],
  );
  const anchorMechanism = anchorCase?.overrun_mechanism
    ? formatCustodyOverrunMechanism(anchorCase.overrun_mechanism)
    : null;
  const anchorPortal = anchorCase?.portal_category
    ? formatPortalCategory(anchorCase.portal_category)
    : null;
  const anchorTier = anchorCase?.court_tier ? formatCourtTier(anchorCase.court_tier) : null;
  const anchorChain = anchorCase
    ? formatChainStatus(anchorCase.chain_status, anchorCase.stages_verified_count)
    : null;
  const anchorVerifiedStages = anchorStages.filter((step) => step.verified).length;
  const anchorStatusAllows4Stage =
    anchorCase?.status == null || isVerifiedStatus(anchorCase.status);
  const anchorIsFull4Stage =
    anchorStatusAllows4Stage &&
    anchorChain?.key === 'full_4_stage_chain' &&
    anchorVerifiedStages === 4;
  const anchorChipLabel = anchorIsFull4Stage
    ? 'Flagship Anchor · 4-Stage Custody Chain'
    : anchorChain?.key === 'compliant_control'
      ? 'Flagship Anchor · Timely Release Record'
      : 'Flagship Anchor · Custody Record';
  const indexDateNote = formatIndexDateNote(
    'P10 custody audit index built',
    p10?.generated_on,
    p10?.as_of_date,
  );
  const anchorPrimaryUrl = safeExternalUrl(anchorCase?.source_url);
  const anchorSecondaryUrl = safeExternalUrl(anchorCase?.secondary_url);
  const anchorPortalUrl = safeExternalUrl(anchorCase?.portal_url);

  const maxYearTasks = years.reduce((m, y) => Math.max(m, y.tasks), 0);
  const yearRangeLabel = useMemo(() => {
    const raw = p10?.year_range;
    if (typeof raw === 'string' && raw.trim()) return raw.trim();
    if (Array.isArray(raw) && raw.length >= 2) {
      const nums = raw.map((v) => Number(v)).filter((v) => Number.isFinite(v));
      if (nums.length >= 2) {
        const minY = Math.min(...nums);
        const maxY = Math.max(...nums);
        return minY === maxY ? String(minY) : `${minY}–${maxY}`;
      }
    }
    if (years.length >= 2) {
      return `${years[0].year}–${years[years.length - 1].year}`;
    }
    if (years.length === 1) {
      return String(years[0].year);
    }
    return '2021–2026';
  }, [p10?.year_range, years]);

  return (
    <section
      className="card card-pad pv-results"
      aria-label="Innocent But Locked Up post-acquittal custody and contempt audit results"
    >
      {/* Header + Summary Pills */}
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <BarChart3 size={12} aria-hidden="true" />
            Project overview · {workTag.label}
          </span>
          <h2 className="pv-results-title">
            Innocent But Locked Up: Post-Acquittal Custody &amp; Contempt Ledger
          </h2>
          <p className="pv-p6-hook">{hook}</p>
          <p className="pv-ub-sub">
            Case totals include tasks awaiting review. Verified findings and leads under review are counted separately.
          </p>
        </div>

        <div className="pv-summary-pills tabular">
          <span className="tag-mono">
            {fmtCount(totalTasks)} {totalTasks === 1 ? 'case task' : 'case tasks'}
          </span>
          {full4StageTasks > 0 ? (
            <span className="p10-chain p10-chain--full">
              {fmtCount(full4StageTasks)} 4-stage {full4StageTasks === 1 ? 'chain' : 'chains'}
            </span>
          ) : null}
          {contemptTasks > 0 ? (
            <span className="tag-mono">
              {fmtCount(contemptTasks)} court action {contemptTasks === 1 ? 'record' : 'records'}
            </span>
          ) : null}
          {verifiedReleaseTasks > 0 ? (
            <span className="tag-mono">
              {fmtCount(verifiedReleaseTasks)} recorded {verifiedReleaseTasks === 1 ? 'release' : 'releases'}
            </span>
          ) : null}
          {courtsCovered > 0 ? (
            <span className="tag-mono">
              {fmtCount(courtsCovered)} {courtsCovered === 1 ? 'court' : 'courts'}
            </span>
          ) : null}
          {statesCovered > 0 ? (
            <span className="tag-mono">
              {fmtCount(statesCovered)} {statesCovered === 1 ? 'State / UT' : 'States & UTs'}
            </span>
          ) : null}
          <span className="tag-mono">
            {fmtCount(leads)} {leads === 1 ? 'overrun lead' : 'overrun leads'}
          </span>
          {verified > 0 ? (
            <span className={FINDING_TAGS.verified.badgeClass}>
              {fmtCount(verified)} {FINDING_TAGS.verified.label}
            </span>
          ) : null}
          {inReview > 0 ? (
            <span className={FINDING_TAGS.in_review.badgeClass}>
              {fmtCount(inReview)} {FINDING_TAGS.in_review.label}
            </span>
          ) : null}
          {clearedTasks > 0 ? (
            <span className={FINDING_TAGS.cleared.badgeClass}>
              {fmtCount(clearedTasks)} {FINDING_TAGS.cleared.label}
            </span>
          ) : null}
        </div>
      </div>

      {/* Headline KPIs */}
      <div className="pv-p10-overview">
        <div className="pv-p10-kpi-grid">
          <div className="pv-overview-tile pv-p10-kpi--tasks">
            <span className="pv-overview-kicker">Tasks in scope ({yearRangeLabel})</span>
            <span className="pv-overview-num tabular">{fmtCount(totalTasks)}</span>
            <span className="pv-overview-sub tabular">
              {uniqueDocs > 0 ? `${fmtCount(uniqueDocs)} official ${uniqueDocs === 1 ? 'doc' : 'docs'} · ` : ''}
              {courtsCovered > 0 ? `${fmtCount(courtsCovered)} ${courtsCovered === 1 ? 'court' : 'courts'} · ` : ''}
              {statesCovered > 0
                ? `${fmtCount(statesCovered)} ${statesCovered === 1 ? 'State/UT' : 'States/UTs'}`
                : 'Supreme Court, High Courts & official portals'}
            </span>
          </div>

          <div className="pv-overview-tile pv-p10-kpi--chain">
            <span className="pv-overview-kicker">4-stage chains and court actions</span>
            <span className="pv-overview-num tabular">{fmtCount(full4StageTasks)}</span>
            <span className="pv-overview-sub tabular">
              {fmtCount(contemptTasks)} court {contemptTasks === 1 ? 'action' : 'actions'} · {fmtCount(verifiedReleaseTasks)} recorded{' '}
              {verifiedReleaseTasks === 1 ? 'release' : 'releases'}
              {prisonsNamed > 0
                ? ` · ${fmtCount(prisonsNamed)} ${prisonsNamed === 1 ? 'prison' : 'prisons'} named`
                : ''}
            </span>
          </div>

          <div className="pv-overview-tile pv-p10-kpi--overrun">
            <span className="pv-overview-kicker">Overrun days in case records</span>
            <span className="pv-overview-num tabular">
              {totalOverrunDays > 0 ? fmtCount(totalOverrunDays) : '—'}
            </span>
            <span className="pv-overview-sub tabular">
              {medianOverrunDays != null && medianOverrunDays > 0
                ? `Median ${medianOverrunDays.toLocaleString('en-IN', { maximumFractionDigits: 1 })}d`
                : 'No positive duration recorded'}
              {maxOverrunDays != null && maxOverrunDays > 0
                ? ` · Max ${fmtCount(maxOverrunDays)}d`
                : ''}
            </span>
          </div>

          <div className="pv-overview-tile pv-p10-kpi--outcomes">
            <span className="pv-overview-kicker">Leads, cleared &amp; compensation</span>
            <span className="pv-overview-num tabular">{fmtCount(leads)}</span>
            <span className="pv-overview-sub tabular">
              {fmtCount(verified)} verified · {fmtCount(inReview)} in review · {fmtCount(clearedTasks)} cleared
              {clearedEmbedded > 0
                ? ` (${fmtCount(clearedEmbedded)} compliant ${clearedEmbedded === 1 ? 'control' : 'controls'})`
                : ''}
              {flaggedCompensationInrCr > 0
                ? ` · ${formatInrCr(flaggedCompensationInrCr)} live flagged comp.`
                : ''}
              {totalCompensationInr > 0
                ? ` · ${formatInr(totalCompensationInr)} corpus comp. indexed`
                : ''}
            </span>
          </div>
        </div>

        {/* Flagship Anchor Case Spotlight */}
        {anchorCase ? (
          <article
            className="pv-p10-anchor"
            aria-label={
              anchorIsFull4Stage
                ? 'Flagship 4-stage post-acquittal custody overrun anchor case'
                : 'Flagship custody audit anchor case'
            }
          >
            <div className="pv-p6-anchor-head">
              <div className="pv-p6-anchor-meta">
                <span className="p10-anchor-chip">{anchorChipLabel}</span>
                {anchorTier ? <span className={anchorTier.chipClass}>{anchorTier.shortLabel}</span> : null}
                {anchorPortal ? (
                  <span className={anchorPortal.chipClass}>{anchorPortal.shortLabel}</span>
                ) : null}
                {anchorCase.state_ut || anchorCase.jurisdiction ? (
                  <span className="tag-mono">
                    {anchorCase.state_ut || formatJurisdictionLabel(anchorCase.jurisdiction)}
                  </span>
                ) : null}
                {anchorCase.year ? (
                  <span className="tag-mono tabular">{String(anchorCase.year)}</span>
                ) : null}
                {anchorChain ? (
                  <span className={anchorChain.chipClass}>{anchorChain.shortLabel}</span>
                ) : null}
              </div>
              {anchorMechanism ? (
                <span className={anchorMechanism.chipClass}>{anchorMechanism.label}</span>
              ) : null}
            </div>

            <h3 className="pv-p6-anchor-title">{anchorCase.case_title}</h3>

            {/* 4-Stage Visual Custody Timeline */}
            <ol
              className="p10-timeline"
              aria-label="Four-stage custody timeline"
            >
              {anchorStages.map((step) => (
                <li
                  key={step.stage}
                  className={`p10-stage p10-stage--s${step.stage}${
                    step.verified ? ' p10-stage--verified' : ' p10-stage--unrecorded'
                  }`}
                >
                  <div className="p10-stage-head">
                    <span className="p10-stage-num font-mono" aria-hidden="true">
                      {step.stage}
                    </span>
                    <span className="p10-stage-title">{step.title}</span>
                  </div>
                  {step.badge ? (
                    <span className={`p10-stage-badge p10-stage-badge--s${step.stage} tabular`}>
                      {step.badge}
                    </span>
                  ) : null}
                  <p className="p10-stage-primary">{step.primary}</p>
                  {step.secondary ? (
                    <p className="p10-stage-sub">{p10ShortText(step.secondary, 130)}</p>
                  ) : null}
                  {step.quote ? (
                    <blockquote className="p10-stage-quote">
                      &ldquo;{p10ShortText(step.quote, 150)}&rdquo;
                    </blockquote>
                  ) : null}
                </li>
              ))}
            </ol>

            <div className="pv-p6-anchor-actions">
              {anchorCase.finding_id && onSelectFinding ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => onSelectFinding(anchorCase.finding_id!)}
                >
                  Inspect anchor dossier
                </button>
              ) : onFilterTasks && anchorCase.task_id ? (
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => onFilterTasks(anchorCase.task_id!)}
                >
                  Find anchor task in queue
                </button>
              ) : null}
              {anchorPrimaryUrl ? (
                <a
                  className="inline-link"
                  href={anchorPrimaryUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Primary official order <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
                </a>
              ) : null}
              {anchorSecondaryUrl ? (
                <a
                  className="inline-link"
                  href={anchorSecondaryUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Contempt / release record{' '}
                  <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
                </a>
              ) : null}
              {anchorPortalUrl &&
              anchorPortalUrl !== anchorPrimaryUrl &&
              anchorPortalUrl !== anchorSecondaryUrl ? (
                <a
                  className="inline-link"
                  href={anchorPortalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Official portal <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
                </a>
              ) : null}
              {anchorCase.source_sha256 ? (
                <span className="tag-mono font-mono" style={{ fontSize: 11 }}>
                  sha256:{anchorCase.source_sha256.slice(0, 10)}
                </span>
              ) : null}
            </div>
          </article>
        ) : (
          <div className="pv-empty-box">
            Flagship 4-stage post-acquittal custody anchor dossier loads automatically from the hub summary index.
          </div>
        )}

        {/* Interactive Source Portal Category Breakdown (8 Official Portals) */}
        {portals.totalTasks > 0 || portals.totalLeads > 0 ? (
          <div className="pv-p7-cohort-panel">
            <div className="pv-p7-cohort-head">
              <h3>Source portal categories (select any portal to filter explorer)</h3>
              <div className="pv-mini-legend">
                {(() => {
                  const activePortalsCount = portals.items.filter(
                    (p) => p.tasks > 0 || p.leads > 0,
                  ).length;
                  return (
                    <span className="pv-chart-note tabular">
                      {fmtCount(activePortalsCount)} active official portal{' '}
                      {activePortalsCount === 1 ? 'category' : 'categories'}
                    </span>
                  );
                })()}
                {selectedPortal !== 'all' ? (
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => setSelectedPortal('all')}
                  >
                    <RotateCcw size={11} aria-hidden="true" />
                    <span>All portals</span>
                  </button>
                ) : null}
              </div>
            </div>

            <div
              className="pv-p10-portal-bar"
              role="img"
              aria-label={`Portal distribution across ${fmtCount(portals.totalTasks)} tasks`}
            >
              {portals.items
                .filter((p) => p.sharePct > 0)
                .map((p) => (
                  <span
                    key={p.portal_category}
                    className={`pv-p10-seg ${p.segClass}`}
                    style={{ width: `${p.sharePct}%` }}
                    title={`${p.label}: ${fmtCount(p.tasks)} (${fmtPct(p.sharePct)})`}
                  />
                ))}
            </div>

            <div className="pv-p10-portal-grid" role="group" aria-label="Filter by official source portal category">
              {portals.items.map((p) => {
                const isSelected = selectedPortal === p.portal_category;
                return (
                  <button
                    key={p.portal_category}
                    type="button"
                    aria-pressed={isSelected}
                    className={`pv-p10-portal-btn${isSelected ? ' pv-p10-portal-btn--active' : ''}`}
                    onClick={() =>
                      setSelectedPortal((prev) =>
                        prev === p.portal_category ? 'all' : p.portal_category,
                      )
                    }
                  >
                    <span className="pv-p7-cohort-btn-top">
                      <span className={p.chipClass}>{p.shortLabel}</span>
                      <span className="pv-p7-cohort-share tabular">{fmtPct(p.sharePct)}</span>
                    </span>
                    <span className="pv-p10-portal-num tabular">
                      {fmtCount(p.tasks)} {p.tasks === 1 ? 'task' : 'tasks'}
                    </span>
                    <span className="pv-p7-cohort-sub tabular">
                      {fmtCount(p.done)} checked
                      {p.leads > 0 ? ` · ${fmtCount(p.leads)} ${p.leads === 1 ? 'lead' : 'leads'}` : ''}
                      {p.cleared > 0 ? ` · ${fmtCount(p.cleared)} cleared` : ''}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        ) : null}

        {/* Interactive 5-Year Timeline (2021–2026) + 4-Stage Chain & Mechanisms Filter Deck */}
        <div className="pv-p7-cohort-panel">
          {years.length > 0 ? (
            <div className="pv-p10-year-block">
              <div className="pv-p7-cohort-head">
                <h3>Audit window ({yearRangeLabel} — select a year to filter)</h3>
                {selectedYear !== 'all' ? (
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => setSelectedYear('all')}
                  >
                    <RotateCcw size={11} aria-hidden="true" />
                    <span>All years</span>
                  </button>
                ) : (
                  <span className="pv-chart-note">Official orders, releases &amp; audit disclosures</span>
                )}
              </div>

              <div className="pv-p10-year-grid" role="group" aria-label={`Filter by year (${yearRangeLabel})`}>
                {years.map((y) => {
                  const isSelected = selectedYear === y.year;
                  const relPct = maxYearTasks > 0 ? calcPct(y.tasks, maxYearTasks) : 0;
                  return (
                    <button
                      key={y.year}
                      type="button"
                      aria-pressed={isSelected}
                      className={`pv-p10-year-btn${isSelected ? ' pv-p10-year-btn--active' : ''}`}
                      onClick={() => setSelectedYear((prev) => (prev === y.year ? 'all' : y.year))}
                    >
                      <span className="pv-p10-year-top">
                        <strong className="font-mono tabular">{y.year}</strong>
                        <span className="pv-p7-cohort-share tabular">
                          {fmtCount(y.tasks)}
                        </span>
                      </span>
                      <span className="pv-p7-signal-track" aria-hidden="true">
                        <span
                          className="pv-p7-signal-fill pv-p10-year-fill"
                          style={{ width: `${relPct > 0 ? Math.max(4, relPct) : 0}%` }}
                        />
                      </span>
                      <span className="pv-p7-cohort-sub tabular">
                        {y.full_4_stage > 0 ? `${fmtCount(y.full_4_stage)} 4-stage` : `${fmtCount(y.done)} checked`}
                        {y.overrun_days > 0 ? ` · ${fmtCount(y.overrun_days)}d` : ''}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : null}

          <div className="pv-p7-cohort-head" style={{ marginTop: years.length > 0 ? 6 : 0 }}>
            <h3>Custody overrun mechanisms (6 deterministic categories — select to filter)</h3>
            <span className="pv-chart-note tabular">
              {mechanisms.totalTasks > 0
                ? `${fmtCount(mechanisms.totalTasks)} tasks across 5 overrun patterns + timely-release benchmarks`
                : 'Counts populate from the hub summary index'}
            </span>
          </div>

          <div className="pv-p10-mech-grid" role="group" aria-label="Filter by custody overrun mechanism">
            {mechanisms.items.map((m) => {
              const isSelected = selectedMechanism === m.key;
              return (
                <button
                  key={m.key}
                  type="button"
                  aria-pressed={isSelected}
                  className={`pv-p8-mech-btn${m.isCleared ? ' pv-p8-mech-btn--cleared' : ''}`}
                  onClick={() =>
                    setSelectedMechanism((prev) => (prev === m.key ? 'all' : m.key))
                  }
                >
                  <span className="pv-p7-signal-top">
                    <span className={m.chipClass}>{m.label}</span>
                    <span className="pv-p7-signal-count tabular">
                      <strong>{fmtCount(m.tasks)}</strong> {m.tasks === 1 ? 'task' : 'tasks'}
                      {m.leads > 0
                        ? ` · ${fmtCount(m.leads)} ${m.leads === 1 ? 'lead' : 'leads'}`
                        : ''}
                    </span>
                  </span>
                  <span className="pv-p7-signal-track" aria-hidden="true">
                    <span
                      className={`pv-p7-signal-fill ${m.fillClass}`}
                      style={{ width: `${m.sharePct > 0 ? Math.max(3, m.sharePct) : 0}%` }}
                    />
                  </span>
                </button>
              );
            })}
          </div>

          {/* 4-Stage Chain Completeness Filter Pills */}
          {chainStatuses.total > 0 ? (
            <div className="pv-p8-cat-pills" role="group" aria-label="Filter by 4-stage chain completeness">
              <span className="pv-p7-jur-label">4-stage chain completeness:</span>
              <button
                type="button"
                aria-pressed={selectedChain === 'all'}
                className={`btn btn-xs ${selectedChain === 'all' ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => setSelectedChain('all')}
              >
                All ({fmtCount(chainStatuses.total)})
              </button>
              {chainStatuses.items
                .filter((cs) => cs.count > 0)
                .map((cs) => {
                  const active = selectedChain === cs.key;
                  return (
                    <button
                      key={cs.key}
                      type="button"
                      aria-pressed={active}
                      className={`btn btn-xs ${active ? 'btn-primary' : 'btn-ghost'}`}
                      onClick={() =>
                        setSelectedChain((prev) => (prev === cs.key ? 'all' : cs.key))
                      }
                    >
                      {cs.shortLabel} ({fmtCount(cs.count)})
                    </button>
                  );
                })}
            </div>
          ) : null}

          {hasActiveFilters ? (
            <div className="pv-p8-active-filters">
              <span>
                Active filters:{' '}
                {[
                  selectedYear !== 'all' ? String(selectedYear) : null,
                  selectedState !== 'all' ? selectedState : null,
                  selectedPortal !== 'all' ? p10PortalLabel(selectedPortal) : null,
                  selectedChain !== 'all' ? p10ChainStatusLabel(selectedChain) : null,
                  selectedMechanism !== 'all' ? p10MechanismLabel(selectedMechanism) : null,
                  selectedCourtTier !== 'all' ? p10CourtTierLabel(selectedCourtTier) : null,
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
              <button type="button" className="btn btn-ghost btn-xs" onClick={resetAllFilters}>
                <RotateCcw size={11} aria-hidden="true" />
                <span>Reset all filters</span>
              </button>
            </div>
          ) : null}
        </div>
      </div>

      {/* Two-Column Split: States & UTs Breakdown + How to Read This */}
      <div className="pv-results-split">
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>States &amp; UTs covered ({fmtCount(states.length)})</h3>
            <span className="pv-chart-note">
              Click a State/UT to filter courts &amp; case dossiers below
            </span>
          </div>

          {states.length > 0 ? (
            <>
              <div className="pv-p6-ministry-controls">
                <div className="pv-p6-search-wrap">
                  <Search size={13} aria-hidden="true" className="pv-p6-search-icon" />
                  <input
                    type="search"
                    className="input-field pv-p6-search"
                    value={stateQuery}
                    onChange={(e) => setStateQuery(e.target.value)}
                    placeholder={`Filter ${fmtCount(states.length)} States & UTs (e.g. Uttar Pradesh, Delhi, Maharashtra)…`}
                    aria-label="Filter States and Union Territories"
                  />
                </div>
                {selectedState !== 'all' ? (
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => setSelectedState('all')}
                  >
                    <RotateCcw size={11} aria-hidden="true" />
                    <span>All States/UTs</span>
                  </button>
                ) : null}
              </div>

              {visibleStates.length > 0 ? (
                <div className="pv-ub-years-wrap">
                  <table className="pv-ub-table pv-ub-years pv-p6-ministries-table">
                    <caption className="pv-ub-caption">
                      Post-acquittal custody overrun and contempt compliance coverage across Indian States and Union Territories.
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">State / UT</th>
                        <th scope="col">Tasks &amp; progress</th>
                        <th scope="col" className="num">
                          Overruns / Leads
                        </th>
                        <th scope="col" className="num">
                          Queue
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleStates.map((st) => {
                        const display = st.state_ut || formatJurisdictionLabel(st.jurisdiction);
                        const rawStateKey = p10StateDisplayKey(st.state_ut, st.jurisdiction);
                        const stateKey =
                          p10NormalizeStateFilterKey(rawStateKey) === 'union of india'
                            ? 'Union of India'
                            : rawStateKey || 'Union of India';
                        const total = Math.max(0, safeNum(st.tasks));
                        const done = Math.max(0, safeNum(st.done));
                        const donePct = calcPct(done, total);
                        const isSelected =
                          selectedState !== 'all' &&
                          p10NormalizeStateFilterKey(selectedState) ===
                            p10NormalizeStateFilterKey(stateKey);
                        const queueToken = p10StateFilterQuery(st.state_ut, st.jurisdiction);

                        return (
                          <tr
                            key={`${stateKey}-${st.jurisdiction || ''}`}
                            className="pv-p6-ministry-row--interactive"
                            style={isSelected ? { background: 'var(--sunk)' } : undefined}
                            onClick={(e) => {
                              if (window.getSelection?.()?.toString()) return;
                              const target = e.target as HTMLElement | null;
                              if (target?.closest('a, button')) return;
                              setSelectedState((prev) => (prev === stateKey ? 'all' : stateKey));
                            }}
                          >
                            <th scope="row" className="pv-ub-year pv-p8-jur-name">
                              <button
                                type="button"
                                className="pv-ub-link"
                                aria-pressed={isSelected}
                                onClick={() =>
                                  setSelectedState((prev) => (prev === stateKey ? 'all' : stateKey))
                                }
                              >
                                {display}
                              </button>
                              {(st.full_4_stage ?? 0) > 0 ? (
                                <span className="pv-ub-sub tabular">
                                  {fmtCount(st.full_4_stage)} 4-stage{' '}
                                  {st.full_4_stage === 1 ? 'case' : 'cases'}
                                </span>
                              ) : null}
                            </th>
                            <td className="pv-ub-years-checked">
                              <span
                                className="pv-ub-bar"
                                role="img"
                                aria-label={`${display}: ${fmtCount(done)} of ${fmtCount(total)} tasks checked`}
                              >
                                {donePct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p10-seg--court"
                                    style={{ width: `${Math.max(donePct, 1.5)}%` }}
                                  />
                                ) : null}
                              </span>
                              <span className="pv-ub-sub tabular">
                                {fmtCount(total)} {total === 1 ? 'task' : 'tasks'} · {fmtCount(done)} checked ({fmtPct(donePct)})
                              </span>
                            </td>
                            <td className="num pv-ub-years-lines" data-label="Overruns / Leads">
                              <span className="pv-ub-cell-val">
                                {(st.total_overrun_days ?? 0) > 0
                                  ? `+${fmtCount(st.total_overrun_days)}d`
                                  : `${fmtCount(st.leads)} ${st.leads === 1 ? 'lead' : 'leads'}`}
                              </span>
                              <span className="pv-ub-sub">
                                {(st.compensation_inr ?? 0) > 0
                                  ? formatInr(st.compensation_inr)
                                  : (st.cleared ?? 0) > 0
                                    ? `${fmtCount(st.cleared)} cleared`
                                    : `${fmtCount(st.leads)} ${st.leads === 1 ? 'lead' : 'leads'}`}
                              </span>
                            </td>
                            <td className="num pv-ub-years-below" data-label="Queue">
                              {onFilterTasks ? (
                                <button
                                  type="button"
                                  className="pv-ub-link"
                                  onClick={() => onFilterTasks(queueToken)}
                                  aria-label={`Filter task queue for ${display}`}
                                >
                                  Tasks →
                                </button>
                              ) : (
                                <span className="pv-ub-sub">{fmtCount(total)}</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="pv-empty-box">
                  No States or UTs match &ldquo;{stateQuery}&rdquo;.
                </div>
              )}

              {stateQuery.trim().length === 0 && filteredStates.length > P10_INITIAL_STATES ? (
                <div className="pv-list-more">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setShowAllStates((v) => !v)}
                  >
                    {showAllStates
                      ? `Show top ${P10_INITIAL_STATES} States & UTs`
                      : `Show all ${fmtCount(filteredStates.length)} States & UTs`}
                  </button>
                </div>
              ) : null}
            </>
          ) : (
            <div className="pv-empty-box">
              State and UT custody coverage appears here once the hub loads the P10 summary index.
            </div>
          )}
        </div>

        <div className="pv-chart-card pv-ub-guide">
          <div className="pv-chart-subhead">
            <h3>How to read this</h3>
          </div>
          <p>
            Every task fetches and SHA-256-verifies official court orders, prison release records,
            police circulars, NHRC/SHRC proceedings, NALSA/SLSA release reports, Digital Sansad
            answers, or CAG audit chapters from <strong>{yearRangeLabel}</strong>. If a pinned file fails
            byte-digest verification or lacks required verbatim anchors, the check fails closed as{' '}
            {FINDING_TAGS.not_enough_data.label}.
          </p>
          <p>
            Full 4-stage cases document all four verifiable milestones in official primary records:
            <strong> [1] Acquitted / Release Order</strong> → <strong>[2] Held in Prison</strong> →{' '}
            <strong>[3] Contempt Filed</strong> → <strong>[4] Released</strong>. Timely-release
            and FASTER compliance benchmarks without custody overrun are published as{' '}
            {FINDING_TAGS.cleared.label} with equal standing.
          </p>
          <p>
            Every dossier uses strictly factual institutional audit framing under{' '}
            <strong>BNS Sec 356</strong>, scrubs personal identifiers under the{' '}
            <strong>DPDP Act 2023</strong>, records lawful procedural explanations (pending
            warrant verification, other active custody cases, or clerical docket transit), and
            requires two pairwise-independent peer verifications on different models and harnesses (three AI agents in total) before reaching{' '}
            {FINDING_TAGS.verified.label}.
          </p>
          <div className="pv-ub-links">
            <a className="inline-link" href={documentsUrl}>
              Official sources (CSV)
            </a>
            <a className="inline-link" href={coverageUrl}>
              Coverage (JSON)
            </a>
            <a className="inline-link" href={P10_METHOD_URL} target="_blank" rel="noopener noreferrer">
              Method <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
            </a>
          </div>
          {indexDateNote ? (
            <p className="pv-chart-note">{indexDateNote}</p>
          ) : null}
        </div>
      </div>

      {/* Interactive Courts & Named Prisons Explorer */}
      <div className="pv-chart-card pv-p7-section-card">
        <div className="pv-chart-subhead">
          <h3>
            Courts &amp; statutory bodies covered ({fmtCount(filteredCourts.length)}
            {filteredCourts.length !== topCourts.length
              ? ` of ${isCourtsTruncated ? 'top ' : ''}${fmtCount(topCourts.length)}`
              : isCourtsTruncated
                ? ` of ${fmtCount(courtsCovered)}`
                : ''}
            {isCourtsTruncated && filteredCourts.length !== topCourts.length
              ? ` · ${fmtCount(courtsCovered)} total`
              : ''}
            )
          </h3>
          <span className="pv-chart-note">
            Filter by court tier or State/UT — click any court to view its tasks in the queue
          </span>
        </div>

        {topCourts.length > 0 ? (
          <>
            <div className="pv-p6-ministry-controls">
              <div className="pv-p6-search-wrap">
                <Search size={13} aria-hidden="true" className="pv-p6-search-icon" />
                <input
                  type="search"
                  className="input-field pv-p6-search"
                  value={courtQuery}
                  onChange={(e) => setCourtQuery(e.target.value)}
                  placeholder={`Search ${fmtCount(topCourts.length)} courts & bodies (e.g. Supreme Court, Allahabad, Delhi, NHRC)…`}
                  aria-label="Search courts and statutory bodies"
                />
              </div>
              <div className="pv-p6-filter-pills" role="group" aria-label="Filter courts by tier">
                <button
                  type="button"
                  aria-pressed={selectedCourtTier === 'all'}
                  className={`btn btn-xs ${selectedCourtTier === 'all' ? 'btn-primary' : 'btn-ghost'}`}
                  onClick={() => setSelectedCourtTier('all')}
                >
                  All
                </button>
                {courtTiers.items
                  .filter((t) => t.tasks > 0 || topCourts.some((c) => c.court_tier === t.key))
                  .map((t) => (
                    <button
                      key={t.key}
                      type="button"
                      aria-pressed={selectedCourtTier === t.key}
                      className={`btn btn-xs ${selectedCourtTier === t.key ? 'btn-primary' : 'btn-ghost'}`}
                      onClick={() =>
                        setSelectedCourtTier((prev) => (prev === t.key ? 'all' : t.key))
                      }
                    >
                      {t.shortLabel}
                      {t.tasks > 0 ? ` (${fmtCount(t.tasks)})` : ''}
                    </button>
                  ))}
              </div>
            </div>

            {visibleCourts.length > 0 ? (
              <div className="table-wrap pv-ub-leads-wrap">
                <table className="ledger-table pv-ub-table pv-ub-leads-table">
                  <caption className="pv-ub-caption">
                    Indian courts and statutory bodies indexed in Project P10 ({yearRangeLabel}).
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Court / Statutory Body</th>
                      <th scope="col">Tier</th>
                      <th scope="col">State / UT</th>
                      <th scope="col" className="num">
                        4-Stage Chains
                      </th>
                      <th scope="col" className="num">
                        Tasks / Leads
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleCourts.map((c) => {
                      const tier = formatCourtTier(c.court_tier);
                      return (
                        <tr key={`${c.court_name}-${c.state_ut || ''}`}>
                          <td className="pv-ub-line pv-p8-scheme-col">
                            {onFilterTasks ? (
                              <button
                                type="button"
                                className="pv-ub-link"
                                onClick={() => onFilterTasks(c.court_name)}
                              >
                                {c.court_name}
                              </button>
                            ) : (
                              <span>{c.court_name}</span>
                            )}
                          </td>
                          <td data-label="Tier">
                            <span className={tier.chipClass}>{tier.shortLabel}</span>
                          </td>
                          <td data-label="State / UT">{c.state_ut || 'All-India / Union'}</td>
                          <td className="num tabular" data-label="4-Stage Chains">
                            {fmtCount(c.full_4_stage ?? 0)}
                          </td>
                          <td className="num tabular" data-label="Tasks / Leads">
                            <span className="pv-ub-cell-val">
                              {fmtCount(c.tasks)} {c.tasks === 1 ? 'task' : 'tasks'}
                            </span>
                            <span className="pv-ub-sub">
                              {fmtCount(c.leads)} {c.leads === 1 ? 'lead' : 'leads'}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="pv-empty-box">
                No courts or statutory bodies match the current filter combination.
                {isCourtsTruncated
                  ? ` Only the top ${fmtCount(topCourts.length)} of ${fmtCount(courtsCovered)} courts are loaded in this summary; search the task table below for all courts in this State/UT.`
                  : ''}
              </div>
            )}

            {courtQuery.trim().length === 0 && filteredCourts.length > P10_INITIAL_COURTS ? (
              <div className="pv-list-more">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setShowAllCourts((v) => !v)}
                >
                  {showAllCourts
                    ? `Show top ${P10_INITIAL_COURTS} courts`
                    : `Show all ${fmtCount(filteredCourts.length)} courts`}
                </button>
              </div>
            ) : null}
          </>
        ) : (
          <div className="pv-empty-box">
            Court-by-court coverage appears here once the hub loads the P10 corpus index.
          </div>
        )}

        {/* Named Prisons / Custody Facilities Strip */}
        {topPrisons.length > 0 ? (
          <div
            className="pv-p10-prisons-strip"
            role="group"
            aria-label="Named prisons and custody facilities"
          >
            <span className="pv-p7-jur-label">
              Named prisons &amp; custody facilities
              {selectedState !== 'all'
                ? ` in ${selectedState} (${fmtCount(visiblePrisons.length)}${
                    filteredPrisons.length > visiblePrisons.length
                      ? ` of ${fmtCount(filteredPrisons.length)}`
                      : ''
                  })`
                : isPrisonsTruncated
                  ? ` (top ${fmtCount(visiblePrisons.length)} of ${fmtCount(prisonsNamed)})`
                  : ''}
              :
            </span>
            {visiblePrisons.length > 0 ? (
              visiblePrisons.map((pr) => (
                <button
                  key={`${pr.prison_name}-${pr.state_ut || ''}`}
                  type="button"
                  className="btn btn-ghost btn-xs pv-p10-prison-pill"
                  onClick={() => onFilterTasks?.(pr.prison_name)}
                  disabled={!onFilterTasks}
                  title={
                    pr.state_ut
                      ? `${pr.prison_name} (${pr.state_ut}) — click to filter tasks`
                      : `${pr.prison_name} — click to filter tasks`
                  }
                >
                  <span>{pr.prison_name}</span>
                  {pr.state_ut ? <span className="pv-p10-prison-state">{pr.state_ut}</span> : null}
                  <span className="tabular font-mono">
                    {fmtCount(pr.tasks)}
                    {(pr.total_overrun_days ?? 0) > 0 ? ` · +${fmtCount(pr.total_overrun_days)}d` : ''}
                  </span>
                </button>
              ))
            ) : (
              <span className="pv-chart-note">
                No named prisons recorded in the top {fmtCount(topPrisons.length)} summary for {selectedState}.
              </span>
            )}
            {filteredPrisons.length > P10_INITIAL_PRISONS ? (
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => setShowAllPrisons((v) => !v)}
              >
                {showAllPrisons
                  ? `Show top ${P10_INITIAL_PRISONS} prisons`
                  : `Show all ${fmtCount(filteredPrisons.length)} prisons`}
              </button>
            ) : null}
          </div>
        ) : null}
      </div>

      {/* Reported Custody-Overrun Case Dossiers Table */}
      <div className="pv-ub-leads">
        <div className="pv-chart-subhead">
          <h3>
            Custody-overrun &amp; contempt case dossiers reported so far
            {hasActiveFilters && topLeads.length > 0
              ? ` (${fmtCount(filteredLeads.length)} matching filters)`
              : ''}
          </h3>
          {filteredLeads.length > 0 ? (
            <span className="pv-chart-note">
              4-stage documentary chain: Acquitted → Held in Prison → Contempt Filed → Released
            </span>
          ) : null}
        </div>
        {filteredLeads.length > 0 ? (
          <div className="table-wrap pv-ub-leads-wrap">
            <table className="ledger-table pv-ub-table pv-ub-leads-table">
              <caption className="pv-ub-caption">
                Verified and in-review post-acquittal custody overrun and contempt compliance dossiers.
                {onSelectFinding
                  ? ' Open any row to read the full 4-stage custody timeline, official citations, SHA-256 hashes, and RTI draft.'
                  : ''}
              </caption>
              <thead>
                <tr>
                  <th scope="col">Case &amp; Court / Authority</th>
                  <th scope="col">Year, State &amp; Portal</th>
                  <th scope="col">4-Stage Custody Chain</th>
                  <th scope="col">Mechanism &amp; Outcome</th>
                  <th scope="col">Audit Status</th>
                </tr>
              </thead>
              <tbody>
                {filteredLeads.map((lead) => {
                  const tag = getFindingTag(lead.status);
                  const mech = formatCustodyOverrunMechanism(
                    lead.overrun_mechanism || lead.signal_category,
                  );
                  const portal = formatPortalCategory(lead.portal_category);
                  const chain = formatChainStatus(lead.chain_status, lead.stages_verified_count);
                  const stages = p10BuildFourStageChain(lead);
                  const overrunText = formatOverrunDays(lead.overrun_days);

                  return (
                    <tr key={lead.finding_id}>
                      <td className="pv-ub-line pv-p8-lead-scheme">
                        {onSelectFinding ? (
                          <button
                            type="button"
                            className="pv-ub-link"
                            onClick={() => onSelectFinding(lead.finding_id)}
                          >
                            {lead.case_title || lead.title}
                          </button>
                        ) : (
                          <span>{lead.case_title || lead.title}</span>
                        )}
                        <span className="pv-ub-sub">
                          {lead.is_anchor_case ? (
                            <>
                              <span
                                className="p10-anchor-chip"
                                style={{ fontSize: 10.5, padding: '0 6px' }}
                              >
                                Anchor
                              </span>{' '}
                            </>
                          ) : null}
                          {[lead.acquittal_court || lead.entity_name, lead.prison_name]
                            .filter(Boolean)
                            .join(' · ')}
                        </span>
                      </td>
                      <td className="tabular pv-ub-lead-year" data-label="Year, State & portal">
                        <span>
                          {[
                            lead.year ? String(lead.year) : null,
                            lead.state_ut ||
                              (lead.jurisdiction ? formatJurisdictionLabel(lead.jurisdiction) : null),
                          ]
                            .filter(Boolean)
                            .join(' · ') || '—'}
                        </span>
                        <span className="pv-ub-sub">
                          <span
                            className={portal.chipClass}
                            style={{ fontSize: 10.5, padding: '0 6px' }}
                          >
                            {portal.shortLabel}
                          </span>
                        </span>
                      </td>
                      <td className="pv-p10-lead-chain" data-label="4-Stage custody chain">
                        <div className="p10-mini-chain" role="group" aria-label={chain.label}>
                          {stages.map((st) => (
                            <span
                              key={st.stage}
                              className={`p10-mini-node p10-mini-node--s${st.stage}${
                                st.verified ? ' is-done' : ''
                              }`}
                              title={`${st.kicker}: ${st.title}${st.date ? ` (${st.date})` : ''}`}
                            >
                              {st.stage}
                            </span>
                          ))}
                          <span className={chain.chipClass} style={{ fontSize: 10.5, padding: '0 6px' }}>
                            {chain.shortLabel}
                          </span>
                        </div>
                        <span className="pv-ub-sub tabular">
                          {[
                            lead.acquittal_order_date ? `Order ${lead.acquittal_order_date}` : null,
                            overrunText && lead.overrun_days != null && lead.overrun_days > 0
                              ? `+${overrunText}`
                              : null,
                            lead.release_date ? `Rel ${lead.release_date}` : null,
                          ]
                            .filter(Boolean)
                            .join(' · ') || 'Dates unconfirmed'}
                        </span>
                      </td>
                      <td data-label="Mechanism & outcome">
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                          <span className={mech.chipClass}>{mech.shortLabel}</span>
                          {lead.compensation_inr != null &&
                          Number.isFinite(Number(lead.compensation_inr)) &&
                          Number(lead.compensation_inr) > 0 ? (
                            <span className="tag-mono tabular">
                              {formatInr(Number(lead.compensation_inr))}
                            </span>
                          ) : null}
                        </div>
                        {lead.judicial_direction_summary || lead.contempt_case_number ? (
                          <span className="pv-ub-sub">
                            {p10ShortText(
                              lead.judicial_direction_summary || lead.contempt_case_number,
                              95,
                            )}
                          </span>
                        ) : null}
                      </td>
                      <td className="pv-ub-lead-status">
                        <span className={tag.badgeClass} title={tag.description}>
                          {tag.label}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="pv-empty-box">
            {hasActiveFilters && topLeads.length > 0
              ? 'No reported case dossiers match the active explorer filters. Reset filters above to view all dossiers.'
              : 'Post-acquittal custody overrun and contempt dossiers appear here as contributor agents verify tasks. Every record cites official court/portal documents, SHA-256 digests, verbatim excerpts, and lawful procedural context.'}
          </div>
        )}
      </div>
    </section>
  );
}

export default InnocentButLockedUpVisualiser;
