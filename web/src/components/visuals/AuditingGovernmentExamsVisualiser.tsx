import {
  BarChart3,
  ExternalLink,
  RotateCcw,
  Search,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { FINDING_TAGS, getWorkTypeTag } from '../../lib/tags';
import type {
  MissionItem,
  ProjectVisualSummary,
  VisualAuditingGovernmentExams,
  VisualExamAnchorCase,
  VisualExamAuthority,
  VisualExamJurisdiction,
  VisualExamLead,
} from '../../types';
import {
  formatCandidateCountCompact,
  formatExamAuthorityType,
  formatExamCategory,
  formatExamDelaySpan,
  formatExamDisruption,
  formatExamDisruptionReason,
  formatJurisdictionLabel,
  safeExternalUrl,
  safeInternalPath,
} from '../../utils';
import {
  safeArr,
  safeStr,
  safeNum,
  fmtCount,
  calcPct,
  fmtPct,
  resolveMissionDataUrl,
} from './shared';
import {
  P9_METHOD_URL,
  P9_INITIAL_ANCHORS,
  P9_INITIAL_JURISDICTIONS,
  P9_INITIAL_AUTHORITIES,
  P9_INITIAL_LEADS,
  p9FormatDefaultHook,
  inferP9Tier,
  p9IsMultiState,
  p9Plural,
  p9TierLabel,
  p9DisruptionLabel,
  p9AuthorityTypeLabel,
  p9AuthorityFilterQuery,
  p9JurisdictionFilterQuery,
  p9ReconcileJurisdictionForTier,
  p9NormalizeDisruptions,
  p9NormalizeHeadline,
  p9NormalizeTiers,
  p9NormalizeYears,
  p9FilterAndSortJurisdictions,
  p9FilterAuthorities,
  p9FilterLeads,
  p9LeadStatusMeta,
  p9ShortText,
} from './p9Helpers';
import type {
  P9TierKey,
  P9DisruptionKey,
  P9JurisdictionSortKey,
  P9NormalizedTier,
} from './p9Helpers';

export function resolveP9LeadsPreviewState(
  p9: VisualAuditingGovernmentExams | undefined,
  allLeadsCount: number,
  notFlawlessCount: number,
  isCorpusFallback: boolean,
): { isTruncated: boolean; totalCount: number } {
  if (allLeadsCount <= 0) {
    return { isTruncated: false, totalCount: 0 };
  }
  const sampleTotal =
    typeof p9?.sample_leads_total === 'number' && Number.isFinite(p9.sample_leads_total)
      ? Math.max(0, Math.round(p9.sample_leads_total))
      : null;
  if (isCorpusFallback) {
    const totalCount = Math.max(sampleTotal ?? 0, notFlawlessCount);
    const isTruncated = Boolean(p9?.preview_capped) || totalCount > allLeadsCount;
    return {
      isTruncated,
      totalCount: isTruncated ? Math.max(totalCount, allLeadsCount) : allLeadsCount,
    };
  }
  const isTruncated =
    typeof p9?.preview_capped === 'boolean'
      ? p9.preview_capped
      : sampleTotal !== null
        ? sampleTotal > allLeadsCount
        : false;
  const totalCount = isTruncated
    ? Math.max(sampleTotal ?? allLeadsCount, allLeadsCount)
    : allLeadsCount;
  return { isTruncated, totalCount };
}

export function AuditingGovernmentExamsVisualiser({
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
  const p9 = visualSummary?.auditing_government_exams;
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);
  const slugPath = encodeURIComponent(mission.slug);

  const [selectedDisruption, setSelectedDisruption] = useState<string>('all');
  const [selectedTier, setSelectedTier] = useState<'all' | P9TierKey>('all');
  const [selectedJurisdiction, setSelectedJurisdiction] = useState<string>('all');
  const [selectedAuthorityType, setSelectedAuthorityType] = useState<string>('all');
  const [selectedYear, setSelectedYear] = useState<string>('all');
  const [jurisdictionQuery, setJurisdictionQuery] = useState('');
  const [jurisdictionSort, setJurisdictionSort] = useState<P9JurisdictionSortKey>('not_flawless');
  const [showAllJurisdictions, setShowAllJurisdictions] = useState(false);
  const [authorityQuery, setAuthorityQuery] = useState('');
  const [showAllAuthorities, setShowAllAuthorities] = useState(false);
  const [showAllAnchors, setShowAllAnchors] = useState(false);
  const [ledgerQuery, setLedgerQuery] = useState('');
  const [showAllLeads, setShowAllLeads] = useState(false);

  const totalTasks = p9?.total_tasks ?? mission.total_tasks ?? 0;
  const hook = p9?.hook?.trim() || p9FormatDefaultHook(totalTasks);
  const rawWindowLabel = safeStr(p9?.audit_window?.label).trim();
  const auditWindowLabel =
    rawWindowLabel && rawWindowLabel.toLowerCase() !== 'audit window'
      ? rawWindowLabel
      : p9?.audit_window?.start_date && p9?.audit_window?.end_date
        ? `${p9.audit_window.start_date} – ${p9.audit_window.end_date}`
        : 'Nov 2023 – Nov 2026 (3 years)';
  const uniqueExamsCovered = p9?.unique_exams_covered ?? 0;
  const uniqueAuthoritiesCovered =
    p9?.unique_authorities_covered ?? p9?.top_authorities?.length ?? 0;
  const uniqueDocumentsCount = p9?.unique_documents_count ?? 0;
  const jurisdictions = safeArr<VisualExamJurisdiction>(p9?.jurisdictions);
  const statesAndUtsCovered =
    p9?.states_and_uts_covered ??
    jurisdictions.filter((j) => {
      const lvl = safeStr(j.jurisdiction_level).toLowerCase();
      return lvl !== 'union' && !p9IsMultiState(lvl, j.jurisdiction);
    }).length;

  const publishedLeads = p9?.published_leads ?? 0;
  const verified = p9?.verified ?? mission.verified_findings_count ?? 0;
  const inReview = p9?.peer_review ?? mission.peer_review_count ?? 0;
  const clearedTasks = p9?.cleared_tasks ?? mission.cleared_tasks_count ?? 0;
  const leadsSource = p9?.leads_source ?? (publishedLeads > 0 ? 'live' : 'corpus_fallback');
  const isCorpusFallback = leadsSource === 'corpus_fallback';

  const rawTopAuthorities = p9?.top_authorities;
  const topAuthorities = useMemo(
    () =>
      [...safeArr<VisualExamAuthority>(rawTopAuthorities)].sort(
        (a, b) =>
          safeNum(b.not_flawless) - safeNum(a.not_flawless) ||
          safeNum(b.tasks) - safeNum(a.tasks),
      ),
    [rawTopAuthorities],
  );
  const isAuthoritiesTruncated =
    uniqueAuthoritiesCovered > topAuthorities.length && topAuthorities.length > 0;
  const authorityTypes = safeArr(p9?.by_authority_type)
    .filter((at): at is NonNullable<typeof at> => Boolean(at && typeof at === 'object'))
    .map((at) => ({ ...at, tasks: safeNum(at.tasks) }));
  const activeAuthorityTypes = authorityTypes.filter((at) => at.tasks > 0);
  const examCategories = safeArr(p9?.by_exam_category);
  const reasonCategories = safeArr(p9?.by_reason_category);
  const anchorCases: VisualExamAnchorCase[] = safeArr<VisualExamAnchorCase>(p9?.anchor_cases);
  const allLeads = safeArr<VisualExamLead>(p9?.leads);
  const dryRun = p9?.dry_run_summary ?? null;

  const documentsUrl = resolveMissionDataUrl(
    safeInternalPath(p9?.documents_url),
    `/api/missions/${slugPath}/documents.csv`,
  );
  const coverageUrl = resolveMissionDataUrl(
    safeInternalPath(p9?.coverage_url),
    `/api/missions/${slugPath}/coverage.json`,
  );

  const headline = useMemo(() => p9NormalizeHeadline(p9, totalTasks), [p9, totalTasks]);
  const disruptions = useMemo(
    () => p9NormalizeDisruptions(p9?.by_disruption_type, p9?.headline_counts),
    [p9?.by_disruption_type, p9?.headline_counts],
  );
  const tiers = useMemo(
    () => p9NormalizeTiers(p9?.by_jurisdiction_level),
    [p9?.by_jurisdiction_level],
  );
  const years = useMemo(() => p9NormalizeYears(p9?.by_year), [p9?.by_year]);
  const yearRangeLabel =
    years.length >= 2
      ? `${years[0].year} – ${years[years.length - 1].year}`
      : years.length === 1
        ? years[0].year
        : '2023 – 2026';
  const yearRangeCompact = yearRangeLabel.replace(/\s*–\s*/, '–');
  const leadsPreviewState = resolveP9LeadsPreviewState(
    p9,
    allLeads.length,
    headline.notFlawlessCount,
    isCorpusFallback,
  );
  const isLeadsPreviewTruncated = leadsPreviewState.isTruncated;
  const leadsPreviewTotal = leadsPreviewState.totalCount;

  const filteredJurisdictions = useMemo(
    () =>
      p9FilterAndSortJurisdictions(jurisdictions, jurisdictionQuery, selectedTier, jurisdictionSort),
    [jurisdictions, jurisdictionQuery, selectedTier, jurisdictionSort],
  );
  const visibleJurisdictions = showAllJurisdictions
    ? filteredJurisdictions
    : filteredJurisdictions.slice(0, P9_INITIAL_JURISDICTIONS);

  const filteredAuthorities = useMemo(
    () =>
      p9FilterAuthorities(
        topAuthorities,
        authorityQuery,
        selectedTier,
        selectedAuthorityType,
        selectedJurisdiction,
      ),
    [
      topAuthorities,
      authorityQuery,
      selectedTier,
      selectedAuthorityType,
      selectedJurisdiction,
    ],
  );
  const visibleAuthorities = showAllAuthorities
    ? filteredAuthorities
    : filteredAuthorities.slice(0, P9_INITIAL_AUTHORITIES);

  const visibleAnchors = showAllAnchors
    ? anchorCases
    : anchorCases.slice(0, P9_INITIAL_ANCHORS);

  const filteredLeads = useMemo(
    () =>
      p9FilterLeads(
        allLeads,
        ledgerQuery,
        selectedDisruption,
        selectedTier,
        selectedJurisdiction,
        selectedAuthorityType,
        selectedYear,
      ),
    [
      allLeads,
      ledgerQuery,
      selectedDisruption,
      selectedTier,
      selectedJurisdiction,
      selectedAuthorityType,
      selectedYear,
    ],
  );
  const visibleLeads = showAllLeads
    ? filteredLeads
    : filteredLeads.slice(0, P9_INITIAL_LEADS);

  const hasActiveFilters =
    selectedDisruption !== 'all' ||
    selectedTier !== 'all' ||
    selectedJurisdiction !== 'all' ||
    selectedAuthorityType !== 'all' ||
    selectedYear !== 'all' ||
    ledgerQuery.trim().length > 0;

  const handleSelectTier = (nextTier: 'all' | P9TierKey) => {
    setSelectedTier(nextTier);
    setSelectedJurisdiction((prev) =>
      p9ReconcileJurisdictionForTier(prev, nextTier, jurisdictions),
    );
  };

  const resetAllFilters = () => {
    setSelectedDisruption('all');
    setSelectedTier('all');
    setSelectedJurisdiction('all');
    setSelectedAuthorityType('all');
    setSelectedYear('all');
    setLedgerQuery('');
    setShowAllLeads(false);
  };

  const tierDenominator = tiers.totalTasks || totalTasks;
  const unionPct = calcPct(tiers.union.tasks, tierDenominator);
  const statePct = calcPct(tiers.state.tasks, tierDenominator);
  const utPct = calcPct(tiers.ut.tasks, tierDenominator);

  const candidatesCompactTotal = formatCandidateCountCompact(
    headline.documentedAffectedCandidatesTotal,
  );

  const calloutCounters: Array<{
    key: P9DisruptionKey;
    label: string;
    sub: string;
    count: number;
    cardClass: string;
  }> = [
    {
      key: 'cancelled_after_conduct',
      label: 'Took Exam, Then Cancelled',
      sub: 'Students sat, then cancelled',
      count: headline.cancelledAfterConduct,
      cardClass: 'pv-p9-counter--cancelled-after',
    },
    {
      key: 'postponed',
      label: 'Postponed',
      sub: 'Deferred before conduct',
      count: headline.postponed,
      cardClass: 'pv-p9-counter--postponed',
    },
    {
      key: 'rescheduled',
      label: 'Rescheduled',
      sub: 'Moved to revised dates',
      count: headline.rescheduled,
      cardClass: 'pv-p9-counter--rescheduled',
    },
    {
      key: 'delayed',
      label: 'Delayed',
      sub: 'Cycle or schedule slip',
      count: headline.delayed,
      cardClass: 'pv-p9-counter--delayed',
    },
    {
      key: 'cancelled_before_conduct',
      label: 'Cancelled Before Conduct',
      sub: 'Withdrawn pre-exam',
      count: headline.cancelledBeforeConduct,
      cardClass: 'pv-p9-counter--cancelled-before',
    },
    {
      key: 'partial_reexam_or_glitch',
      label: 'Glitch / Partial Re-Exam',
      sub: 'CBT glitch or center re-test',
      count: headline.partialReexamOrGlitch,
      cardClass: 'pv-p9-counter--glitch',
    },
    {
      key: 'flawless_conduct',
      label: 'Conducted Flawlessly (Cleared)',
      sub: 'Held on schedule as notified',
      count: headline.flawlessCount,
      cardClass: 'pv-p9-counter--flawless',
    },
  ];

  const tierCards: Array<{
    bucket: P9NormalizedTier;
    pct: number;
    btnClass: string;
    desc: string;
  }> = [
    {
      bucket: tiers.union,
      pct: unionPct,
      btnClass: 'pv-p8-tier-btn--union',
      desc: 'NTA, UPSC, SSC, RRB, NBEMS, IBPS, Defence & IITs',
    },
    {
      bucket: tiers.state,
      pct: statePct,
      btnClass: 'pv-p8-tier-btn--state',
      desc: 'All 28 States — State PSCs, Police, Teacher & Entrance Boards',
    },
    {
      bucket: tiers.ut,
      pct: utPct,
      btnClass: 'pv-p8-tier-btn--ut',
      desc: 'All 8 Union Territories — DSSSB, JKPSC, JKSSB & UT Boards',
    },
  ];

  return (
    <section
      className="card card-pad pv-results"
      aria-label="Auditing Government Exams 3-year reliability scorecard"
    >
      {/* Header + Summary Pills */}
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <BarChart3 size={12} aria-hidden="true" />
            Live results · {workTag.label} · {auditWindowLabel}
          </span>
          <h2 className="pv-results-title">
            Auditing Government Exams: 3-Year Reliability Scorecard
          </h2>
          <p className="pv-p6-hook">{hook}</p>
        </div>

        <div className="pv-summary-pills tabular">
          <span className="tag-mono">{p9Plural(totalTasks, 'exam task')}</span>
          {uniqueExamsCovered > 0 ? (
            <span className="tag-mono">{p9Plural(uniqueExamsCovered, 'unique exam')}</span>
          ) : null}
          {uniqueAuthoritiesCovered > 0 ? (
            <span className="tag-mono">
              {p9Plural(uniqueAuthoritiesCovered, 'authority', 'authorities')}
            </span>
          ) : null}
          {statesAndUtsCovered > 0 ? (
            <span className="tag-mono">
              Union + {fmtCount(statesAndUtsCovered)} States &amp; UTs
            </span>
          ) : null}
          {uniqueDocumentsCount > 0 ? (
            <span className="tag-mono">{p9Plural(uniqueDocumentsCount, 'pinned document')}</span>
          ) : null}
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

      {/* 1. 3-YEAR EXAM RELIABILITY SCORECARD (HEADLINE HERO — SHARE OF SELECTED CHECKS) */}
      <div className="pv-p9-scorecard">
        <div className="pv-p9-hero-split">
          <button
            type="button"
            aria-pressed={selectedDisruption === 'not_flawless'}
            className="pv-p9-hero-tile pv-p9-hero-tile--disrupted"
            onClick={() =>
              setSelectedDisruption((prev) =>
                prev === 'not_flawless' ? 'all' : 'not_flawless',
              )
            }
          >
            <span className="pv-p9-hero-top">
              <span className="pv-overview-kicker">Did Not Happen Flawlessly (Selected Checks)</span>
              <span className="pv-p9-hero-rate pv-p9-hero-rate--disrupted tabular">
                {fmtPct(headline.notFlawlessRatePct)}
              </span>
            </span>
            <span className="pv-p9-hero-num tabular">
              {fmtCount(headline.notFlawlessCount)}
              <span className="pv-p9-hero-denom">
                {' '}
                / {p9Plural(headline.totalAudited, 'exam')} checked (selected)
              </span>
            </span>
            <span className="pv-overview-sub tabular">
              Share of selected checks in this audit cohort (not an exam-wide national disruption rate) — postponed, rescheduled, delayed, glitch/re-exam, or cancelled
              {candidatesCompactTotal
                ? ` · ${candidatesCompactTotal} affected candidates documented in official notices`
                : ''}
            </span>
          </button>

          <button
            type="button"
            aria-pressed={selectedDisruption === 'flawless_conduct'}
            className="pv-p9-hero-tile pv-p9-hero-tile--flawless"
            onClick={() =>
              setSelectedDisruption((prev) =>
                prev === 'flawless_conduct' ? 'all' : 'flawless_conduct',
              )
            }
          >
            <span className="pv-p9-hero-top">
              <span className="pv-overview-kicker">Happened Flawlessly · Cleared (Selected Checks)</span>
              <span className="pv-p9-hero-rate pv-p9-hero-rate--flawless tabular">
                {fmtPct(headline.flawlessRatePct)}
              </span>
            </span>
            <span className="pv-p9-hero-num tabular">
              {fmtCount(headline.flawlessCount)}
              <span className="pv-p9-hero-denom">
                {' '}
                / {p9Plural(headline.totalAudited, 'exam')} checked (selected)
              </span>
            </span>
            <span className="pv-overview-sub tabular">
              Selected benchmark cohort conducted on schedule without documented cancellation, postponement, or re-exam
            </span>
          </button>
        </div>

        {/* Full-Width Disrupted vs. Flawless Progress Bar (Selected Checks) */}
        {headline.totalAudited > 0 ? (
          <div className="pv-p9-reliability-wrap">
            <div
              className="pv-p9-reliability-bar"
              role="img"
              aria-label={`Across ${fmtCount(headline.totalAudited)} selected checks: ${fmtCount(headline.notFlawlessCount)} did not happen flawlessly (${fmtPct(headline.notFlawlessRatePct)} of selected checks) and ${fmtCount(headline.flawlessCount)} happened flawlessly (${fmtPct(headline.flawlessRatePct)} of selected checks).`}
            >
              {headline.notFlawlessRatePct > 0 ? (
                <span
                  className="pv-p9-rel-seg pv-p9-rel-seg--disrupted"
                  style={{ width: `${Math.min(100, headline.notFlawlessRatePct)}%` }}
                  title={`Did not happen flawlessly: ${fmtCount(headline.notFlawlessCount)} (${fmtPct(headline.notFlawlessRatePct)} of selected checks)`}
                />
              ) : null}
              {headline.flawlessRatePct > 0 ? (
                <span
                  className="pv-p9-rel-seg pv-p9-rel-seg--flawless"
                  style={{ width: `${Math.min(100, headline.flawlessRatePct)}%` }}
                  title={`Happened flawlessly (Cleared): ${fmtCount(headline.flawlessCount)} (${fmtPct(headline.flawlessRatePct)} of selected checks)`}
                />
              ) : null}
            </div>
            <div className="pv-p9-reliability-legend tabular">
              <span>
                <i className="pv-dot pv-p9-dot--disrupted" aria-hidden="true" /> Disrupted checks:{' '}
                <strong>{fmtCount(headline.notFlawlessCount)}</strong> (
                {fmtPct(headline.notFlawlessRatePct)} of selected checks)
              </span>
              <span>
                <i className="pv-dot pv-p9-dot--flawless" aria-hidden="true" /> Flawless checks (Cleared):{' '}
                <strong>{fmtCount(headline.flawlessCount)}</strong> (
                {fmtPct(headline.flawlessRatePct)} of selected checks)
              </span>
              {headline.documentedAffectedCandidatesTotal > 0 ? (
                <span className="pv-p9-candidates-note">
                  Documented candidates affected:{' '}
                  <strong>
                    {headline.documentedAffectedCandidatesTotal.toLocaleString('en-IN')}
                  </strong>{' '}
                  (officially cited notices only)
                </span>
              ) : null}
            </div>
          </div>
        ) : null}

        {/* 7 Dedicated First-Class Callout Counters (Click to Filter Ledger) */}
        <div
          className="pv-p9-counter-grid"
          role="group"
          aria-label="Filter exam audit ledger by disruption category"
        >
          {calloutCounters.map((c) => {
            const active = selectedDisruption === c.key;
            const pct = calcPct(c.count, headline.totalAudited);
            return (
              <button
                key={c.key}
                type="button"
                aria-pressed={active}
                className={`pv-p9-counter-btn ${c.cardClass}`}
                onClick={() =>
                  setSelectedDisruption((prev) => (prev === c.key ? 'all' : c.key))
                }
              >
                <span className="pv-p9-counter-label">{c.label}</span>
                <span className="pv-p9-counter-num tabular">{fmtCount(c.count)}</span>
                <span className="pv-p9-counter-sub tabular">
                  {fmtPct(pct)} · {c.sub}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 2. FLAGSHIP ANCHOR CASES STRIP */}
      {anchorCases.length > 0 ? (
        <div className="pv-chart-card pv-p7-section-card">
          <div className="pv-chart-subhead">
            <h3>Flagship Anchor Exam Cases ({fmtCount(anchorCases.length)})</h3>
            <span className="pv-chart-note">
              Major documented post-exam cancellations, last-minute postponements &amp; reschedules with SHA-256-pinned official notices
            </span>
          </div>

          <div className="pv-p9-anchor-grid">
            {visibleAnchors.map((ac) => {
              const disrupt = formatExamDisruption(ac.disruption_type);
              const reason = ac.disruption_reason_category
                ? formatExamDisruptionReason(ac.disruption_reason_category)
                : null;
              const jur = formatJurisdictionLabel(
                ac.jurisdiction,
                ac.state_or_ut,
                ac.jurisdiction_level,
              );
              const delayLabel = formatExamDelaySpan(ac.delay_days);
              const candCompact = formatCandidateCountCompact(ac.affected_candidates_count);
              const primaryUrl = safeExternalUrl(ac.source_url);
              const secondaryUrl = safeExternalUrl(ac.secondary_url);
              const isAcMultiState = p9IsMultiState(ac.jurisdiction_level, ac.jurisdiction);
              const acTier = inferP9Tier(ac.jurisdiction_level, ac.jurisdiction) || 'union';
              const tierCls = isAcMultiState
                ? 'p8-tier-chip--multi-state'
                : acTier === 'state'
                  ? 'p8-tier-chip--state'
                  : acTier === 'ut'
                    ? 'p8-tier-chip--ut'
                    : 'p8-tier-chip--union';

              return (
                <article key={ac.case_key} className="pv-p9-anchor-card">
                  <div className="pv-p6-anchor-head">
                    <div className="pv-p6-anchor-meta">
                      <span className={disrupt.chipClass}>{disrupt.shortLabel}</span>
                      {ac.students_took_exam_before_cancellation ? (
                        <span className="p9-sat-chip">Sat, then cancelled</span>
                      ) : null}
                      <span className={`p8-tier-chip ${tierCls}`}>{jur}</span>
                      {ac.exam_year != null && String(ac.exam_year).trim() !== '' ? (
                        <span className="tag-mono tabular">{String(ac.exam_year)}</span>
                      ) : null}
                      {reason && reason.key !== 'none_flawless' ? (
                        <span className={reason.chipClass}>{reason.shortLabel}</span>
                      ) : null}
                    </div>
                  </div>

                  <h4 className="pv-p9-anchor-title">
                    {ac.exam_name}
                    {ac.cycle_or_stage ? ` · ${ac.cycle_or_stage}` : ''}
                  </h4>
                  <p className="pv-p9-anchor-meta-line">
                    <strong>{ac.authority}</strong>
                    {ac.scheduled_date ? (
                      <>
                        {' · '}
                        <span className="font-mono tabular">
                          {ac.scheduled_date}
                          {ac.actual_or_event_date && ac.actual_or_event_date !== ac.scheduled_date
                            ? ` → ${ac.actual_or_event_date}`
                            : ''}
                          {!disrupt.isCleared && delayLabel && (ac.delay_days ?? 0) > 0
                            ? ` (+${delayLabel})`
                            : ''}
                        </span>
                      </>
                    ) : null}
                    {candCompact ? (
                      <>
                        {' · '}
                        <span
                          className="tabular"
                          title={ac.affected_candidates_basis || 'Officially documented candidates'}
                        >
                          {candCompact} candidates
                        </span>
                      </>
                    ) : null}
                  </p>

                  <div className="pv-p9-anchor-compare">
                    <div className="pv-p9-anchor-col pv-p9-anchor-col--schedule">
                      <span className="fc-p8-col-kicker">Original Schedule</span>
                      <p className="fc-p8-col-text">{p9ShortText(ac.schedule_summary, 115)}</p>
                    </div>
                    <div
                      className={`pv-p9-anchor-col ${
                        disrupt.isCleared
                          ? 'pv-p9-anchor-col--flawless'
                          : 'pv-p9-anchor-col--outcome'
                      }`}
                    >
                      <span className="fc-p8-col-kicker">
                        {disrupt.isCleared ? 'Conducted Flawlessly' : 'What Actually Happened'}
                      </span>
                      <p className="fc-p8-col-text">{p9ShortText(ac.outcome_summary, 115)}</p>
                    </div>
                  </div>

                  <div className="pv-p6-anchor-actions">
                    {ac.finding_id && onSelectFinding ? (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => onSelectFinding(ac.finding_id!)}
                      >
                        Inspect exam dossier
                      </button>
                    ) : onFilterTasks ? (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => onFilterTasks(ac.exam_name)}
                      >
                        Find in task queue
                      </button>
                    ) : null}
                    {primaryUrl ? (
                      <a
                        className="inline-link"
                        href={primaryUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Official notice{' '}
                        <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
                      </a>
                    ) : null}
                    {secondaryUrl && secondaryUrl !== primaryUrl ? (
                      <a
                        className="inline-link"
                        href={secondaryUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Secondary notice{' '}
                        <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
                      </a>
                    ) : null}
                  </div>
                </article>
              );
            })}
          </div>

          {anchorCases.length > P9_INITIAL_ANCHORS ? (
            <div className="pv-list-more">
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setShowAllAnchors((v) => !v)}
              >
                {showAllAnchors
                  ? `Show top ${P9_INITIAL_ANCHORS} anchor cases`
                  : `Show all ${fmtCount(anchorCases.length)} anchor cases`}
              </button>
            </div>
          ) : null}
        </div>
      ) : null}

      {/* 3. INTERACTIVE DISRUPTION DISTRIBUTION + YEAR-OVER-YEAR (2023–2026) */}
      <div className="pv-results-split">
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>Disruption Type Distribution (7 Canonical Categories)</h3>
            <span className="pv-chart-note">Click any bar to filter the exam ledger below</span>
          </div>

          <div className="pv-p8-mech-grid" role="group" aria-label="Disruption type distribution">
            {disruptions.items.map((d) => {
              const isSelected = selectedDisruption === d.key;
              const candCompact = formatCandidateCountCompact(d.documentedAffectedCandidates);
              return (
                <button
                  key={d.key}
                  type="button"
                  aria-pressed={isSelected}
                  className={`pv-p8-mech-btn${d.isCleared ? ' pv-p8-mech-btn--cleared' : ''}`}
                  onClick={() =>
                    setSelectedDisruption((prev) => (prev === d.key ? 'all' : d.key))
                  }
                >
                  <span className="pv-p7-signal-top">
                    <span className={d.chipClass}>{d.label}</span>
                    <span className="pv-p7-signal-count tabular">
                      <strong>{p9Plural(d.tasks, 'exam')}</strong> ({fmtPct(d.sharePct)})
                      {d.leads > 0 ? ` · ${p9Plural(d.leads, 'lead')}` : ''}
                    </span>
                  </span>
                  <span className="pv-p7-signal-track" aria-hidden="true">
                    <span
                      className={`pv-p7-signal-fill ${d.fillClass}`}
                      style={{ width: `${d.sharePct > 0 ? Math.max(3, d.sharePct) : 0}%` }}
                    />
                  </span>
                  {candCompact ? (
                    <span className="pv-ub-sub tabular">
                      {candCompact} documented affected candidates
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>

          {reasonCategories.length > 0 ? (
            <div className="pv-p8-impact-strip" role="group" aria-label="Documented disruption reason categories">
              <span className="pv-p7-jur-label">Documented reasons:</span>
              {reasonCategories
                .filter((rc) => rc.tasks > 0)
                .map((rc) => {
                  const meta = formatExamDisruptionReason(rc.reason_category);
                  return (
                    <span key={rc.reason_category} className={meta.chipClass}>
                      {rc.label || meta.shortLabel}:{' '}
                      <strong className="tabular">{fmtCount(rc.tasks)}</strong>
                    </span>
                  );
                })}
            </div>
          ) : null}

          {examCategories.length > 0 ? (
            <div className="pv-p8-impact-strip" role="group" aria-label="Audited exam categories">
              <span className="pv-p7-jur-label">Exam sectors:</span>
              {examCategories
                .filter((ec) => ec.tasks > 0)
                .map((ec) => {
                  const meta = formatExamCategory(ec.exam_category);
                  return (
                    <span key={ec.exam_category} className="tag-mono tabular">
                      {ec.label || meta.shortLabel}: <strong>{fmtCount(ec.tasks)}</strong> (
                      {fmtCount(ec.not_flawless)} disrupted)
                    </span>
                  );
                })}
            </div>
          ) : null}
        </div>

        {/* Year-over-Year Breakdown */}
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>Year-over-Year Breakdown ({yearRangeLabel})</h3>
            <span className="pv-chart-note">Click any year to filter the ledger</span>
          </div>

          {years.length > 0 ? (
            <div className="pv-p9-years-list" role="group" aria-label="Filter by exam year">
              {years.map((y) => {
                const active = selectedYear === y.year;
                return (
                  <button
                    key={y.year}
                    type="button"
                    aria-pressed={active}
                    className="pv-p9-year-card"
                    onClick={() =>
                      setSelectedYear((prev) => (prev === y.year ? 'all' : y.year))
                    }
                  >
                    <span className="pv-p9-year-top tabular">
                      <span className="pv-p9-year-label font-mono">{y.year}</span>
                      <span className="pv-p9-year-totals">
                        <strong>{fmtCount(y.notFlawless)}</strong> disrupted ({fmtPct(y.notFlawlessPct)})
                        {' · '}
                        <span style={{ color: 'var(--ep-verified-fg)' }}>
                          {fmtCount(y.flawless)} flawless
                        </span>
                        {' · '}
                        {p9Plural(y.tasks, 'exam')}
                      </span>
                    </span>

                    <span className="pv-p9-year-bar" aria-hidden="true">
                      {y.notFlawlessPct > 0 ? (
                        <span
                          className="pv-p9-rel-seg pv-p9-rel-seg--disrupted"
                          style={{ width: `${Math.min(100, y.notFlawlessPct)}%` }}
                        />
                      ) : null}
                      {y.flawlessPct > 0 ? (
                        <span
                          className="pv-p9-rel-seg pv-p9-rel-seg--flawless"
                          style={{ width: `${Math.min(100, y.flawlessPct)}%` }}
                        />
                      ) : null}
                    </span>

                    <span className="pv-p9-year-sub tabular">
                      <span>Sat &amp; cancelled: {fmtCount(y.cancelledAfterConduct)}</span>
                      <span>Postponed: {fmtCount(y.postponed)}</span>
                      <span>Rescheduled: {fmtCount(y.rescheduled)}</span>
                      <span>Delayed: {fmtCount(y.delayed)}</span>
                      {y.cancelledBeforeConduct > 0 ? (
                        <span>Pre-cancelled: {fmtCount(y.cancelledBeforeConduct)}</span>
                      ) : null}
                      {y.partialReexamOrGlitch > 0 ? (
                        <span>Glitch/Re-exam: {fmtCount(y.partialReexamOrGlitch)}</span>
                      ) : null}
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="pv-empty-box">
              Year-by-year exam reliability counts ({yearRangeCompact}) appear here once the hub loads the P9 summary index.
            </div>
          )}
        </div>
      </div>

      {/* 4. UNION vs. STATES vs. UTs COVERAGE TIER TOGGLE */}
      {tiers.totalTasks > 0 ? (
        <div className="pv-p7-cohort-panel">
          <div className="pv-p7-cohort-head">
            <h3>Jurisdiction Tier (Union vs. 28 States vs. 8 UTs — select to filter)</h3>
            <div className="pv-mini-legend">
              <span>
                <i className="pv-dot pv-p8-dot--union" aria-hidden="true" /> Union
              </span>
              <span>
                <i className="pv-dot pv-p8-dot--state" aria-hidden="true" /> States
              </span>
              <span>
                <i className="pv-dot pv-p8-dot--ut" aria-hidden="true" /> UTs
              </span>
              {selectedTier !== 'all' ? (
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => handleSelectTier('all')}
                >
                  <RotateCcw size={11} aria-hidden="true" />
                  <span>All tiers</span>
                </button>
              ) : null}
            </div>
          </div>

          <div
            className="pv-p8-tier-bar"
            role="img"
            aria-label={`Jurisdiction split across ${fmtCount(tiers.totalTasks)} exam tasks: ${fmtCount(tiers.union.tasks)} Union (${fmtPct(unionPct)}), ${fmtCount(tiers.state.tasks)} States (${fmtPct(statePct)}), ${fmtCount(tiers.ut.tasks)} Union Territories (${fmtPct(utPct)})`}
          >
            {unionPct > 0 ? (
              <span
                className="pv-p8-seg pv-p8-seg--union"
                style={{ width: `${unionPct}%` }}
                title={`Union of India: ${p9Plural(tiers.union.tasks, 'exam')} (${fmtPct(unionPct)})`}
              />
            ) : null}
            {statePct > 0 ? (
              <span
                className="pv-p8-seg pv-p8-seg--state"
                style={{ width: `${statePct}%` }}
                title={`States: ${p9Plural(tiers.state.tasks, 'exam')} (${fmtPct(statePct)})`}
              />
            ) : null}
            {utPct > 0 ? (
              <span
                className="pv-p8-seg pv-p8-seg--ut"
                style={{ width: `${utPct}%` }}
                title={`Union Territories: ${p9Plural(tiers.ut.tasks, 'exam')} (${fmtPct(utPct)})`}
              />
            ) : null}
          </div>

          <div className="pv-p8-tier-cards" role="group" aria-label="Filter by jurisdiction tier">
            {tierCards.map(({ bucket, pct, btnClass, desc }) => {
              const isSelected = selectedTier === bucket.key;
              return (
                <button
                  key={bucket.key}
                  type="button"
                  aria-pressed={isSelected}
                  className={`pv-p7-cohort-btn ${btnClass}`}
                  onClick={() =>
                    handleSelectTier(selectedTier === bucket.key ? 'all' : bucket.key)
                  }
                >
                  <span className="pv-p7-cohort-btn-top">
                    <span className="pv-p7-cohort-name">{bucket.label}</span>
                    <span className="pv-p7-cohort-share tabular">{fmtPct(pct)}</span>
                  </span>
                  <span className="pv-p7-cohort-num tabular">
                    {p9Plural(bucket.tasks, 'exam')}
                  </span>
                  <span className="pv-p7-cohort-sub tabular">
                    {fmtCount(bucket.notFlawless)} disrupted · {fmtCount(bucket.flawless)} flawless
                    {bucket.cancelledAfterConduct > 0
                      ? ` · ${fmtCount(bucket.cancelledAfterConduct)} sat & cancelled`
                      : ''}
                  </span>
                  <span className="pv-p7-cohort-sub">{desc}</span>
                </button>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* 5. ALL-INDIA 37-JURISDICTION BREAKDOWN + HOW TO READ THIS */}
      <div className="pv-results-split">
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>
              All-India Jurisdiction Breakdown ({fmtCount(filteredJurisdictions.length)}
              {filteredJurisdictions.length !== jurisdictions.length
                ? ` of ${fmtCount(jurisdictions.length)}`
                : ''}
              )
            </h3>
            <span className="pv-chart-note">
              Union of India + 28 States + 8 UTs — click any row to filter authorities &amp; ledger
            </span>
          </div>

          {jurisdictions.length > 0 ? (
            <>
              <div className="pv-p6-ministry-controls">
                <div className="pv-p6-search-wrap">
                  <Search size={13} aria-hidden="true" className="pv-p6-search-icon" />
                  <input
                    type="search"
                    className="input-field pv-p6-search"
                    value={jurisdictionQuery}
                    onChange={(e) => setJurisdictionQuery(e.target.value)}
                    placeholder={`Search ${fmtCount(jurisdictions.length)} jurisdictions (Union, States, UTs)…`}
                    aria-label="Search Union, State, and UT exam jurisdictions"
                  />
                </div>
                <select
                  className="select-field pv-p9-sort-select"
                  value={jurisdictionSort}
                  onChange={(e) => setJurisdictionSort(e.target.value as P9JurisdictionSortKey)}
                  aria-label="Sort jurisdictions"
                >
                  <option value="not_flawless">Sort: Most disrupted</option>
                  <option value="rate">Sort: Disruption rate %</option>
                  <option value="cancelled_after">Sort: Sat &amp; cancelled</option>
                  <option value="tasks">Sort: Total exams</option>
                  <option value="name">Sort: A–Z</option>
                </select>
                <div className="pv-p6-filter-pills" role="group" aria-label="Filter jurisdictions by tier">
                  {(['all', 'union', 'state', 'ut'] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      aria-pressed={selectedTier === t}
                      className={`btn btn-xs ${selectedTier === t ? 'btn-primary' : 'btn-ghost'}`}
                      onClick={() => handleSelectTier(t)}
                    >
                      {t === 'all' ? 'All' : t === 'union' ? 'Union' : t === 'state' ? 'States' : 'UTs'}
                    </button>
                  ))}
                </div>
              </div>

              {visibleJurisdictions.length > 0 ? (
                <div className="pv-ub-years-wrap">
                  <table className="pv-ub-table pv-ub-years pv-p6-ministries-table">
                    <caption className="pv-ub-caption">
                      Government exam reliability across Union of India, 28 States, and 8 Union Territories (Nov 2023 – Nov 2026).
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Jurisdiction</th>
                        <th scope="col">Disrupted vs. Flawless</th>
                        <th scope="col" className="num">
                          Breakdown
                        </th>
                        <th scope="col" className="num">
                          Queue
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleJurisdictions.map((j) => {
                        const display = formatJurisdictionLabel(
                          j.jurisdiction,
                          j.state_or_ut,
                          j.jurisdiction_level,
                        );
                        const isMultiState = p9IsMultiState(j.jurisdiction_level, j.jurisdiction);
                        const lvl = inferP9Tier(j.jurisdiction_level, j.jurisdiction) || 'union';
                        const total = Math.max(0, safeNum(j.tasks, 0));
                        const notFlawlessPct =
                          j.not_flawless_rate_pct != null && Number.isFinite(Number(j.not_flawless_rate_pct))
                            ? Math.min(100, Math.max(0, Number(j.not_flawless_rate_pct)))
                            : calcPct(j.not_flawless, total);
                        const flawlessPct = calcPct(j.flawless, total);
                        const isSelected = selectedJurisdiction === j.jurisdiction;
                        const queueToken = p9JurisdictionFilterQuery(
                          j.jurisdiction,
                          j.state_or_ut,
                        );
                        const tierClass = isMultiState
                          ? 'p8-tier-chip--multi-state'
                          : lvl === 'state'
                            ? 'p8-tier-chip--state'
                            : lvl === 'ut'
                              ? 'p8-tier-chip--ut'
                              : 'p8-tier-chip--union';
                        const tierBadgeLabel = isMultiState
                          ? 'Multi-State'
                          : lvl === 'state'
                            ? 'State'
                            : lvl === 'ut'
                              ? 'UT'
                              : 'Union';

                        return (
                          <tr
                            key={j.jurisdiction}
                            className="pv-p6-ministry-row--interactive"
                            style={isSelected ? { background: 'var(--sunk)' } : undefined}
                            onClick={(e) => {
                              const target = e.target as HTMLElement | null;
                              if (target?.closest('a, button')) return;
                              if (window.getSelection?.()?.toString()) return;
                              setSelectedJurisdiction((prev) =>
                                prev === j.jurisdiction ? 'all' : j.jurisdiction,
                              );
                            }}
                          >
                            <th scope="row" className="pv-ub-year pv-p8-jur-name">
                              <button
                                type="button"
                                className="pv-ub-link"
                                aria-pressed={isSelected}
                                onClick={() =>
                                  setSelectedJurisdiction((prev) =>
                                    prev === j.jurisdiction ? 'all' : j.jurisdiction,
                                  )
                                }
                              >
                                {display}
                              </button>
                              <span className="pv-ub-sub">
                                <span
                                  className={`p8-tier-chip ${tierClass}`}
                                  style={{ fontSize: 10.5, padding: '0 6px' }}
                                >
                                  {tierBadgeLabel}
                                </span>
                                {' · '}
                                {p9Plural(total, 'exam')}
                              </span>
                            </th>
                            <td className="pv-ub-years-checked">
                              <span
                                className="pv-ub-bar pv-p9-dual-bar"
                                role="img"
                                aria-label={`${display}: ${fmtCount(j.not_flawless)} disrupted (${fmtPct(notFlawlessPct)}), ${fmtCount(j.flawless)} flawless (${fmtPct(flawlessPct)})`}
                              >
                                {notFlawlessPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p9-rel-seg--disrupted"
                                    style={{ width: `${Math.min(100, notFlawlessPct)}%` }}
                                  />
                                ) : null}
                                {flawlessPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p9-rel-seg--flawless"
                                    style={{ width: `${Math.min(100, flawlessPct)}%` }}
                                  />
                                ) : null}
                              </span>
                              <span className="pv-ub-sub tabular">
                                <strong>{fmtCount(j.not_flawless)}</strong> disrupted (
                                {fmtPct(notFlawlessPct)}) · {fmtCount(j.flawless)} flawless
                              </span>
                            </td>
                            <td className="num pv-ub-years-lines" data-label="Breakdown">
                              <span className="pv-ub-cell-val tabular">
                                {j.cancelled_after_conduct > 0
                                  ? `${fmtCount(j.cancelled_after_conduct)} sat & cancelled`
                                  : j.not_flawless > 0
                                    ? `${fmtCount(j.not_flawless)} disrupted`
                                    : '0 disrupted'}
                              </span>
                              <span className="pv-ub-sub tabular">
                                {[
                                  j.postponed > 0 ? `${fmtCount(j.postponed)} postp.` : null,
                                  j.rescheduled > 0 ? `${fmtCount(j.rescheduled)} resch.` : null,
                                  j.delayed > 0 ? `${fmtCount(j.delayed)} delayed` : null,
                                  j.cancelled_before_conduct > 0
                                    ? `${fmtCount(j.cancelled_before_conduct)} pre-cancel`
                                    : null,
                                  j.partial_reexam_or_glitch > 0
                                    ? `${fmtCount(j.partial_reexam_or_glitch)} glitch`
                                    : null,
                                ]
                                  .filter(Boolean)
                                  .join(' · ') ||
                                  (j.not_flawless === 0
                                    ? 'No disruptions'
                                    : j.cancelled_after_conduct > 0
                                      ? 'Post-exam cancellation'
                                      : 'Other disruption')}
                              </span>
                            </td>
                            <td className="num pv-ub-years-below" data-label="Queue">
                              {onFilterTasks && queueToken ? (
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
                  No jurisdictions match &ldquo;{jurisdictionQuery || p9TierLabel(selectedTier)}&rdquo;.
                </div>
              )}

              {filteredJurisdictions.length > P9_INITIAL_JURISDICTIONS ? (
                <div className="pv-list-more">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setShowAllJurisdictions((v) => !v)}
                  >
                    {showAllJurisdictions
                      ? `Show top ${P9_INITIAL_JURISDICTIONS} jurisdictions`
                      : `Show all ${fmtCount(filteredJurisdictions.length)} jurisdictions`}
                  </button>
                </div>
              ) : null}
            </>
          ) : (
            <div className="pv-empty-box">
              All-India Union, State, and UT examination breakdown appears here once the hub loads the P9 index.
            </div>
          )}
        </div>

        <div className="pv-chart-card pv-ub-guide">
          <div className="pv-chart-subhead">
            <h3>How to read this audit</h3>
          </div>
          <p>
            Every task downloads and SHA-256-verifies official examination schedules, calendars, and
            subsequent public notices or parliamentary replies within the <strong>3-year window
            ({auditWindowLabel})</strong>. If any official file fails hash checks or lacks verbatim
            evidence tokens, the deterministic engine fails closed as{' '}
            {FINDING_TAGS.not_enough_data.label}.
          </p>
          <p>
            Examinations confirmed conducted on schedule without cancellation, postponement, or
            partial re-exam are published as {FINDING_TAGS.cleared.label} with equal standing alongside
            documented disruption leads.
          </p>
          <p>
            All dossiers strictly follow <strong>BNS Sec 356</strong> factual neutrality and{' '}
            <strong>DPDP Act 2023</strong> privacy rules — citing the{' '}
            <strong>Public Examinations (Prevention of Unfair Means) Act, 2024</strong> and lawful
            operational explanations (preventive integrity safeguards, Election Model Code of
            Conduct, weather/disaster safety, CBT vendor incidents, or judicial stays). Candidate
            counts are shown only when disclosed in cited official notices.
          </p>
          {dryRun ? (
            <div className="pv-p9-dryrun-box tabular">
              <strong>Deterministic Corpus Verification:</strong>{' '}
              {p9Plural(dryRun.evaluated_tasks, 'task')} evaluated ·{' '}
              {p9Plural(dryRun.flagged_leads, 'disruption lead')} ·{' '}
              {fmtCount(dryRun.cleared_flawless)} flawless cleared ·{' '}
              {fmtCount(dryRun.unevaluable)} unevaluable ·{' '}
              {p9Plural(dryRun.verified_documents, 'verified document')}
            </div>
          ) : null}
          <div className="pv-ub-links">
            <a className="inline-link" href={documentsUrl}>
              Exam sources (CSV)
            </a>
            <a className="inline-link" href={coverageUrl}>
              Coverage (JSON)
            </a>
            <a className="inline-link" href={P9_METHOD_URL} target="_blank" rel="noopener noreferrer">
              Method <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
            </a>
          </div>
          {p9?.generated_on ? (
            <p className="pv-chart-note">
              P9 exam corpus index built {p9.generated_on}
              {p9.as_of_date && p9.as_of_date !== p9.generated_on
                ? ` · as of ${p9.as_of_date}`
                : ''}
              .
            </p>
          ) : null}
        </div>
      </div>

      {/* 6. CONDUCTING AUTHORITY / AGENCY LEADERBOARD */}
      <div className="pv-chart-card pv-p7-section-card">
        <div className="pv-chart-subhead">
          <h3>
            Conducting Authority &amp; Agency Leaderboard ({fmtCount(filteredAuthorities.length)}
            {filteredAuthorities.length !== topAuthorities.length
              ? ` of ${isAuthoritiesTruncated ? 'top ' : ''}${fmtCount(topAuthorities.length)}`
              : isAuthoritiesTruncated
                ? ` of ${fmtCount(uniqueAuthoritiesCovered)}`
                : ''}
            {isAuthoritiesTruncated && filteredAuthorities.length !== topAuthorities.length
              ? ` · ${fmtCount(uniqueAuthoritiesCovered)} total`
              : ''}
            )
          </h3>
          <span className="pv-chart-note">
            NTA, UPSC, SSC, RRB, NBEMS, State PSCs &amp; Police Boards ranked by non-flawless exams
          </span>
        </div>

        {activeAuthorityTypes.length > 0 ? (
          <div
            className="pv-p8-cat-pills"
            style={{ marginBottom: 12 }}
            role="group"
            aria-label="Filter by conducting authority type"
          >
            <span className="pv-p7-jur-label">Authority type:</span>
            <button
              type="button"
              aria-pressed={selectedAuthorityType === 'all'}
              className={`btn btn-xs ${selectedAuthorityType === 'all' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => setSelectedAuthorityType('all')}
            >
              All ({fmtCount(activeAuthorityTypes.length)})
            </button>
            {activeAuthorityTypes.map((at) => {
              const active = selectedAuthorityType === at.authority_type;
              const meta = formatExamAuthorityType(at.authority_type);
              return (
                <button
                  key={at.authority_type}
                  type="button"
                  aria-pressed={active}
                  className={`btn btn-xs ${active ? 'btn-primary' : 'btn-ghost'}`}
                  onClick={() =>
                    setSelectedAuthorityType((prev) =>
                      prev === at.authority_type ? 'all' : at.authority_type,
                    )
                  }
                >
                  {meta.shortLabel} ({fmtCount(at.tasks)})
                </button>
              );
            })}
          </div>
        ) : null}

        {topAuthorities.length > 0 ? (
          <>
            <div className="pv-p6-ministry-controls">
              <div className="pv-p6-search-wrap">
                <Search size={13} aria-hidden="true" className="pv-p6-search-icon" />
                <input
                  type="search"
                  className="input-field pv-p6-search"
                  value={authorityQuery}
                  onChange={(e) => setAuthorityQuery(e.target.value)}
                  placeholder={`Search ${fmtCount(topAuthorities.length)} agencies (e.g. NTA, UPSC, SSC, RRB, UPPSC, BPSC)…`}
                  aria-label="Search conducting authorities and exam boards"
                />
              </div>
              {authorityQuery.trim().length > 0 || selectedAuthorityType !== 'all' ? (
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => {
                    setAuthorityQuery('');
                    setSelectedAuthorityType('all');
                  }}
                >
                  <RotateCcw size={11} aria-hidden="true" />
                  <span>Reset agency filter</span>
                </button>
              ) : null}
            </div>

            {visibleAuthorities.length > 0 ? (
              <div className="table-wrap pv-ub-leads-wrap">
                <table className="ledger-table pv-ub-table pv-ub-leads-table">
                  <caption className="pv-ub-caption">
                    Indian government exam conducting agencies ranked by non-flawless exam count over the past 3 years.
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Conducting Authority</th>
                      <th scope="col">Jurisdiction &amp; Type</th>
                      <th scope="col" className="num">
                        Disrupted / Total
                      </th>
                      <th scope="col" className="num">
                        Sat &amp; Cancelled
                      </th>
                      <th scope="col" className="num">
                        Postp. / Resch. / Delay
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleAuthorities.map((a) => {
                      const isMultiState = p9IsMultiState(a.jurisdiction_level, a.jurisdiction);
                      const jur = formatJurisdictionLabel(
                        a.jurisdiction,
                        null,
                        a.jurisdiction_level,
                      );
                      const filterQ = p9AuthorityFilterQuery(a.authority, a.jurisdiction_level);
                      const atMeta = formatExamAuthorityType(a.authority_type);
                      const rate =
                        a.not_flawless_rate_pct != null && Number.isFinite(a.not_flawless_rate_pct)
                          ? a.not_flawless_rate_pct
                          : calcPct(a.not_flawless, a.tasks);
                      return (
                        <tr key={`${a.authority_key}-${a.jurisdiction}`}>
                          <td className="pv-ub-line pv-p8-scheme-col">
                            {onFilterTasks && filterQ ? (
                              <button
                                type="button"
                                className="pv-ub-link"
                                onClick={() => onFilterTasks(filterQ)}
                              >
                                {a.authority}
                              </button>
                            ) : (
                              <span>{a.authority}</span>
                            )}
                            {a.documented_affected_candidates &&
                            a.documented_affected_candidates > 0 ? (
                              <span className="pv-ub-sub tabular">
                                {formatCandidateCountCompact(a.documented_affected_candidates)}{' '}
                                candidates documented
                              </span>
                            ) : null}
                          </td>
                          <td data-label="Jurisdiction & type">
                            {isMultiState ? (
                              <span
                                className="p8-tier-chip p8-tier-chip--multi-state"
                                style={{ fontSize: 10.5, padding: '0 6px' }}
                              >
                                {jur}
                              </span>
                            ) : (
                              <span>{jur}</span>
                            )}
                            <span className="pv-ub-sub">{atMeta.shortLabel}</span>
                          </td>
                          <td className="num tabular" data-label="Disrupted / Total">
                            <span className="pv-ub-cell-val">
                              <strong>{fmtCount(a.not_flawless)}</strong> / {fmtCount(a.tasks)} (
                              {fmtPct(rate)})
                            </span>
                            <span className="pv-ub-sub">
                              {fmtCount(a.flawless)} flawless
                              {a.leads > 0 ? ` · ${p9Plural(a.leads, 'lead')}` : ''}
                            </span>
                          </td>
                          <td className="num tabular" data-label="Sat & cancelled">
                            <span
                              className={
                                a.cancelled_after_conduct > 0
                                  ? 'p9-disrupt p9-disrupt--cancelled-after'
                                  : 'pv-ub-sub'
                              }
                            >
                              {fmtCount(a.cancelled_after_conduct)}
                            </span>
                          </td>
                          <td className="num tabular" data-label="Postp. / Resch. / Delay">
                            <span className="pv-ub-cell-val">
                              {fmtCount(a.postponed)} / {fmtCount(a.rescheduled)} /{' '}
                              {fmtCount(a.delayed)}
                            </span>
                            {a.cancelled_before_conduct > 0 || a.partial_reexam_or_glitch > 0 ? (
                              <span className="pv-ub-sub">
                                {[
                                  a.cancelled_before_conduct > 0
                                    ? `${fmtCount(a.cancelled_before_conduct)} pre-cancel`
                                    : null,
                                  a.partial_reexam_or_glitch > 0
                                    ? `${fmtCount(a.partial_reexam_or_glitch)} glitch`
                                    : null,
                                ]
                                  .filter(Boolean)
                                  .join(' · ')}
                              </span>
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="pv-empty-box">
                No conducting authorities match the active filter combination.
                {isAuthoritiesTruncated
                  ? ` Only the top ${fmtCount(topAuthorities.length)} of ${fmtCount(uniqueAuthoritiesCovered)} conducting agencies are loaded in this summary; search the task table below for all agencies.`
                  : ''}
              </div>
            )}

            {filteredAuthorities.length > P9_INITIAL_AUTHORITIES ? (
              <div className="pv-list-more">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setShowAllAuthorities((v) => !v)}
                >
                  {showAllAuthorities
                    ? `Show top ${P9_INITIAL_AUTHORITIES} agencies`
                    : `Show all ${fmtCount(filteredAuthorities.length)} agencies`}
                </button>
              </div>
            ) : null}
          </>
        ) : (
          <div className="pv-empty-box">
            Agency-by-agency exam reliability leaderboard appears here once the hub loads the P9 index.
          </div>
        )}
      </div>

      {/* 7. FILTERABLE EXAM AUDIT LEDGER (LIVE LEADS + CORPUS FALLBACK) */}
      <div className="pv-ub-leads">
        <div className="pv-chart-subhead">
          <h3>
            Exam Audit Ledger ({fmtCount(filteredLeads.length)}
            {filteredLeads.length !== allLeads.length ? ` of ${fmtCount(allLeads.length)}` : ''}
            {isLeadsPreviewTruncated
              ? ` · ${fmtCount(allLeads.length)}-row preview of ${fmtCount(leadsPreviewTotal)} ${isCorpusFallback ? 'disrupted' : 'published'}`
              : ''}
            )
          </h3>
          <span className="pv-chart-note">
            {isCorpusFallback
              ? 'Indexed corpus preview (awaiting live swarm execution) — original schedule vs. conduct notice'
              : 'Verified and in-review exam conduct dossiers with SHA-256 provenance'}
          </span>
        </div>

        {isCorpusFallback && allLeads.length > 0 ? (
          <div className="pv-p9-fallback-banner" role="status">
            <strong>Corpus preview ledger:</strong> Live volunteer submissions have not been logged
            for these tasks yet. Showing{' '}
            {isLeadsPreviewTruncated
              ? `a ${fmtCount(allLeads.length)}-row preview out of ${fmtCount(leadsPreviewTotal)} non-flawless exam records`
              : 'SHA-256-pinned non-flawless exam records'}{' '}
            from the indexed{' '}
            {totalTasks > 0 ? `${fmtCount(totalTasks)}-exam corpus` : 'audited exam corpus'} so
            citizens can inspect schedules, notices, and sources immediately (use the task table
            below to search all {totalTasks > 0 ? fmtCount(totalTasks) : 'indexed'} exams).
          </div>
        ) : null}

        {/* Multi-Axis Ledger Filter Bar */}
        <div className="pv-p9-ledger-controls">
          <div className="pv-p6-search-wrap">
            <Search size={13} aria-hidden="true" className="pv-p6-search-icon" />
            <input
              type="search"
              className="input-field pv-p6-search"
              value={ledgerQuery}
              onChange={(e) => setLedgerQuery(e.target.value)}
              placeholder="Search exam name, NTA/UPSC/SSC/PSC, State/UT, notice ref…"
              aria-label="Search exam audit ledger"
            />
          </div>

          <select
            className="select-field pv-p9-filter-select"
            value={selectedDisruption}
            onChange={(e) => setSelectedDisruption(e.target.value)}
            aria-label="Filter ledger by disruption type"
          >
            <option value="all">All outcomes</option>
            <option value="not_flawless">Did Not Happen Flawlessly</option>
            <option value="cancelled_after_conduct">Took Exam, Then Cancelled</option>
            <option value="postponed">Postponed</option>
            <option value="rescheduled">Rescheduled</option>
            <option value="delayed">Delayed</option>
            <option value="cancelled_before_conduct">Cancelled Before Conduct</option>
            <option value="partial_reexam_or_glitch">Technical Glitch / Partial Re-Exam</option>
            <option value="flawless_conduct">Conducted Flawlessly (Cleared)</option>
          </select>

          <select
            className="select-field pv-p9-filter-select"
            value={selectedYear}
            onChange={(e) => setSelectedYear(e.target.value)}
            aria-label="Filter ledger by exam year"
          >
            <option value="all">All years ({yearRangeCompact})</option>
            {(years.length > 0 ? years.map((y) => y.year) : ['2023', '2024', '2025', '2026']).map(
              (yr) => (
                <option key={yr} value={yr}>
                  {yr}
                </option>
              ),
            )}
          </select>

          <select
            className="select-field pv-p9-filter-select"
            value={selectedAuthorityType}
            onChange={(e) => setSelectedAuthorityType(e.target.value)}
            aria-label="Filter ledger by authority type"
          >
            <option value="all">All authority types</option>
            <option value="central_testing_agency">Central Testing Agency</option>
            <option value="union_psc_or_recruitment">Union PSC / SSC</option>
            <option value="railway_banking_psu">Railways, Banking &amp; PSU</option>
            <option value="defence_medical_technical">Defence, Medical &amp; Tech</option>
            <option value="state_psc">State PSC</option>
            <option value="state_police_or_subordinate">State Police &amp; Subordinate</option>
            <option value="state_teacher_or_entrance">State Teacher &amp; Entrance</option>
            <option value="ut_recruitment_or_board">UT Recruitment Board</option>
          </select>

          {hasActiveFilters ? (
            <button type="button" className="btn btn-ghost btn-xs" onClick={resetAllFilters}>
              <RotateCcw size={11} aria-hidden="true" />
              <span>Reset all</span>
            </button>
          ) : null}
        </div>

        {hasActiveFilters ? (
          <div className="pv-p8-active-filters" style={{ marginBottom: 10 }}>
            <span>
              Active filters:{' '}
              {[
                selectedDisruption !== 'all' ? p9DisruptionLabel(selectedDisruption) : null,
                selectedYear !== 'all' ? `Year ${selectedYear}` : null,
                selectedTier !== 'all' ? p9TierLabel(selectedTier) : null,
                selectedJurisdiction !== 'all'
                  ? formatJurisdictionLabel(selectedJurisdiction)
                  : null,
                selectedAuthorityType !== 'all'
                  ? p9AuthorityTypeLabel(selectedAuthorityType)
                  : null,
                ledgerQuery.trim() ? `“${ledgerQuery.trim()}”` : null,
              ]
                .filter(Boolean)
                .join(' · ')}
            </span>
            <button type="button" className="btn btn-ghost btn-xs" onClick={resetAllFilters}>
              <RotateCcw size={11} aria-hidden="true" />
              <span>Reset filters</span>
            </button>
          </div>
        ) : null}

        {visibleLeads.length > 0 ? (
          <>
            <div className="table-wrap pv-ub-leads-wrap">
              <table className="ledger-table pv-ub-table pv-ub-leads-table">
                <caption className="pv-ub-caption">
                  Government examination conduct ledger comparing original schedule against actual outcome with SHA-256-verified official notices.
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Exam &amp; Authority</th>
                    <th scope="col">Jurisdiction &amp; Timeline</th>
                    <th scope="col">Disruption &amp; Reason</th>
                    <th scope="col">Schedule vs. Outcome</th>
                    <th scope="col">Status &amp; Source</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleLeads.map((lead, idx) => {
                    const disrupt = formatExamDisruption(
                      lead.disruption_type || lead.signal_category,
                    );
                    const reason =
                      lead.disruption_reason_category &&
                      lead.disruption_reason_category !== 'none_flawless'
                        ? formatExamDisruptionReason(lead.disruption_reason_category)
                        : null;
                    const statusMeta = p9LeadStatusMeta(lead.status);
                    const jur = formatJurisdictionLabel(
                      lead.jurisdiction,
                      lead.state_or_ut,
                      lead.jurisdiction_level,
                    );
                    const candCompact = formatCandidateCountCompact(
                      lead.affected_candidates_count,
                    );
                    const leadUrl = safeExternalUrl(lead.source_url);
                    const leadSecUrl = safeExternalUrl(lead.secondary_url);
                    const rowKey = lead.finding_id || lead.task_id || lead.case_key || `lead-${idx}`;

                    return (
                      <tr key={`${String(rowKey)}-${idx}`}>
                        <td className="pv-ub-line pv-p8-lead-scheme">
                          {lead.finding_id && onSelectFinding ? (
                            <button
                              type="button"
                              className="pv-ub-link"
                              onClick={() => onSelectFinding(lead.finding_id!)}
                            >
                              {lead.exam_name}
                              {lead.cycle_or_stage ? ` · ${lead.cycle_or_stage}` : ''}
                            </button>
                          ) : onFilterTasks ? (
                            <button
                              type="button"
                              className="pv-ub-link"
                              onClick={() => onFilterTasks(lead.exam_name)}
                            >
                              {lead.exam_name}
                              {lead.cycle_or_stage ? ` · ${lead.cycle_or_stage}` : ''}
                            </button>
                          ) : (
                            <span>
                              {lead.exam_name}
                              {lead.cycle_or_stage ? ` · ${lead.cycle_or_stage}` : ''}
                            </span>
                          )}
                          <span className="pv-ub-sub">
                            {lead.is_anchor_case ? (
                              <>
                                <span
                                  className="p9-anchor-chip"
                                  style={{ fontSize: 10.5, padding: '0 6px' }}
                                >
                                  Anchor
                                </span>{' '}
                              </>
                            ) : null}
                            {lead.authority}
                          </span>
                        </td>
                        <td className="tabular pv-ub-lead-year" data-label="Jurisdiction & timeline">
                          <span>
                            {jur}
                            {lead.exam_year != null && String(lead.exam_year).trim() !== '' ? (
                              <>
                                {' · '}
                                <span className="font-mono">{String(lead.exam_year)}</span>
                              </>
                            ) : null}
                          </span>
                          <span className="pv-ub-sub">
                            {lead.scheduled_date || '—'}
                            {lead.actual_or_event_date &&
                            lead.actual_or_event_date !== lead.scheduled_date
                              ? ` → ${lead.actual_or_event_date}`
                              : ''}
                            {!disrupt.isCleared && lead.delay_days != null && lead.delay_days > 0
                              ? ` (+${fmtCount(lead.delay_days)}d)`
                              : ''}
                          </span>
                          {candCompact ? (
                            <span
                              className="pv-ub-sub"
                              title={lead.affected_candidates_basis || 'Documented candidates'}
                            >
                              {candCompact} candidates
                            </span>
                          ) : null}
                        </td>
                        <td data-label="Disruption & reason">
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                            <span className={disrupt.chipClass}>{disrupt.shortLabel}</span>
                            {lead.students_took_exam_before_cancellation ? (
                              <span className="p9-sat-chip">Sat, then cancelled</span>
                            ) : null}
                            {reason ? (
                              <span className={reason.chipClass}>{reason.shortLabel}</span>
                            ) : null}
                          </div>
                        </td>
                        <td className="pv-p8-lead-compare" data-label="Schedule vs. outcome">
                          <div className="pv-p6-excerpt">
                            <strong>Scheduled:</strong> {p9ShortText(lead.schedule_summary, 105)}
                          </div>
                          <div className="pv-p6-excerpt pv-p6-excerpt--followup">
                            <strong>{disrupt.isCleared ? 'Verified:' : 'Outcome:'}</strong>{' '}
                            {p9ShortText(lead.outcome_summary, 105)}
                          </div>
                        </td>
                        <td className="pv-ub-lead-status" data-label="Status & source">
                          <span className={statusMeta.badgeClass} title={statusMeta.description}>
                            {statusMeta.label}
                          </span>
                          {leadUrl || leadSecUrl ? (
                            <div className="pv-ub-sub" style={{ marginTop: 4 }}>
                              {leadUrl ? (
                                <a
                                  href={leadUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-link"
                                >
                                  Notice <ExternalLink size={10} aria-hidden="true" />
                                </a>
                              ) : null}
                              {leadUrl && leadSecUrl && leadSecUrl !== leadUrl ? ' · ' : null}
                              {leadSecUrl && leadSecUrl !== leadUrl ? (
                                <a
                                  href={leadSecUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-link"
                                >
                                  Notice 2 <ExternalLink size={10} aria-hidden="true" />
                                </a>
                              ) : null}
                            </div>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {filteredLeads.length > P9_INITIAL_LEADS ? (
              <div className="pv-list-more">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setShowAllLeads((v) => !v)}
                >
                  {showAllLeads
                    ? `Show first ${P9_INITIAL_LEADS} exams`
                    : `Show all ${fmtCount(filteredLeads.length)} matching exams`}
                </button>
              </div>
            ) : null}
          </>
        ) : (
          <div className="pv-empty-box">
            {selectedDisruption === 'flawless_conduct' && headline.flawlessCount > 0
              ? `${p9Plural(headline.flawlessCount, 'audited exam')} in the 3-year corpus passed as Conducted Flawlessly (Cleared). This ledger lists non-flawless disruption notices; reset filters above to view disruption records or browse the full task queue below.`
              : hasActiveFilters && allLeads.length > 0
                ? isLeadsPreviewTruncated
                  ? `No records in this ${fmtCount(allLeads.length)}-row preview slice match your active filter combination (${fmtCount(leadsPreviewTotal)} ${isCorpusFallback ? 'disrupted exams exist in the full corpus' : 'published findings exist'}). Reset filters above to view the preview rows or search the complete task queue below.`
                  : 'No audited exams match your active filter combination. Reset filters above to view all records.'
                : 'Audited Indian government exam records appear here once the hub loads the P9 corpus or contributor agents submit verified results.'}
          </div>
        )}
      </div>
    </section>
  );
}


export default AuditingGovernmentExamsVisualiser;
