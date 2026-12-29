import { ArrowLeft, ChevronLeft, ChevronRight, ExternalLink, Search, ShieldCheck } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import '../styles/finding-badges.css';
import '../styles/projects.css';
import { api } from '../api/client';
import { FindingCard } from '../components/FindingCard';
import { JoinOneLineButton } from '../components/JoinOneLineButton';
import { ListProjectRow } from '../components/ListProjectRow';
import { ProjectLeaderboard } from '../components/ProjectLeaderboard';
import {
  CompactProgressBar,
  ProjectProgressWidget,
  ProjectResultsVisualizer,
} from '../components/ProjectVisuals';
import { useToast } from '../components/Toast';
import { getProjectStatusTag, getTaskTag, getWorkTypeTag } from '../lib/tags';
import { Link, useRouter } from '../router';
import type {
  MissionItem,
  MissionTask,
  ProjectTaskPage,
  ProjectTaskStatusFilter,
  ProjectVisualSummary,
} from '../types';
import {
  METHODOLOGY_DESCRIPTIONS,
  buildCanonicalJoinPrompt,
  safeBuildProjectJoinPrompt,
  safeBuildTaskJoinPrompt,
  copyToClipboard,
  formatSeconds,
  formatTokens,
  isAutoListedMission,
  nextProjectCode,
  pillarLabel,
  projectCodeFor,
  safeExternalUrl,
  safeInternalPath,
  sortProjectsDescending,
  splitActiveAndProposalProjects,
} from '../utils';

const WEBSITE_METHOD = 'W1';
const UNION_BUDGET_METHOD = 'UB1';
const ONE_ROAD_METHOD = 'OR1';
const ONE_TEACHER_METHOD = 'P5';
const PARLIAMENT_METHOD = 'P6';
const ONLY_ONE_BID_METHOD = 'P7';
const SOVEREIGN_LIES_METHOD = 'P8';
const AUDITING_EXAMS_METHOD = 'P9';
const INNOCENT_BUT_LOCKED_UP_METHOD = 'P10';
const SANSAD_LS_ASSURANCES_URL = 'https://sansad.in/ls/business/government-assurances';
const SANSAD_RS_ASSURANCES_URL = 'https://sansad.in/rs/house-business/government-assurances';
const DOE_PROCUREMENT_MANUALS_URL = 'https://doe.gov.in/manuals';
const CVC_PROCUREMENT_GUIDELINES_URL = 'https://cvc.gov.in/';
const RBI_SGB_FAQ_URL = 'https://www.rbi.org.in/commonperson/English/Scripts/FAQs.aspx?Id=1658';
const INDIA_BUDGET_URL = 'https://www.indiabudget.gov.in/';
const INDIACODE_URL = 'https://www.indiacode.nic.in/';
const PIB_PORTAL_URL = 'https://pib.gov.in/';
const NTA_PORTAL_URL = 'https://nta.ac.in/';
const UPSC_PORTAL_URL = 'https://upsc.gov.in/';
const SSC_PORTAL_URL = 'https://ssc.gov.in/';
const SANSAD_PORTAL_URL = 'https://sansad.in/';
const SCI_PORTAL_URL = 'https://www.sci.gov.in/';
const EPRISONS_PORTAL_URL = 'https://eprisons.nic.in/';
const NHRC_PORTAL_URL = 'https://nhrc.nic.in/';
const NALSA_PORTAL_URL = 'https://nalsa.gov.in/';
const GIGW_ANNEXURE_II_URL =
  'https://guidelines.india.gov.in/annexure-ii-matrix-to-check-conformity/';
const GIGW_GUIDELINES_URL = 'https://guidelines.india.gov.in/guidelines/';
const RTI_ACT_PDF_URL =
  'https://rti.gov.in/Writereaddata/RTI%20Act,%202005%20(Amended)-English%20Version.PDF';

const TASK_INITIAL_SIZE = 6;
const TASK_TABLE_PAGE_SIZE = 25;
const FINDINGS_PAGE_SIZE = 6;
const MAX_TASK_SEARCH_LENGTH = 120;
export const MIN_SERVER_TASK_SEARCH_CHARS = 2;

/**
 * Normalize a server-paged task search query against the Hub's 2-character minimum
 * (`GET /api/missions/:slug/tasks?q=` rejects 1-char queries with HTTP 422).
 * Returns `null` when the user has typed only 1 character so callers hold off firing a request.
 */
export function normalizeServerTaskSearchQuery(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return '';
  if (Array.from(trimmed).length < MIN_SERVER_TASK_SEARCH_CHARS) return null;
  return trimmed;
}

function isPopulatedSummaryObject(val: unknown): boolean {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val) && Object.keys(val).length > 0);
}

function safeMissionAssetPath(
  safe: string | null,
  suffix: '.csv' | '.json',
): string | null {
  if (!safe) return null;
  const pathOnly = safe.split(/[?#]/, 1)[0].toLowerCase();
  return pathOnly.endsWith(suffix) ? safe : null;
}

/**
 * Determine whether `visualSummary` carries the methodology-specific measurement
 * sub-object required to render domain charts without fabricating zeros for missing data.
 */
export function hasMethodologyVisualSummary(
  methodologyCode: string | undefined,
  visualSummary: ProjectVisualSummary | undefined,
): boolean {
  const code = (visualSummary?.methodology_code || methodologyCode || '').toUpperCase();
  if (
    code === 'P1' ||
    code === 'S1' ||
    code === 'R1' ||
    code === 'X1' ||
    code === WEBSITE_METHOD ||
    !code
  ) {
    return true;
  }
  if (!visualSummary || visualSummary.has_summary_data === false) {
    return false;
  }
  switch (code) {
    case UNION_BUDGET_METHOD:
      return isPopulatedSummaryObject(visualSummary.union_budget);
    case ONE_ROAD_METHOD:
      return isPopulatedSummaryObject(visualSummary.one_road_two_bills);
    case ONE_TEACHER_METHOD:
      return isPopulatedSummaryObject(visualSummary.one_teacher_five_grades);
    case PARLIAMENT_METHOD:
      return isPopulatedSummaryObject(visualSummary.parliaments_to_do_list);
    case ONLY_ONE_BID_METHOD:
      return isPopulatedSummaryObject(visualSummary.only_one_bid);
    case SOVEREIGN_LIES_METHOD:
      return isPopulatedSummaryObject(visualSummary.sovereign_lies);
    case AUDITING_EXAMS_METHOD:
      return isPopulatedSummaryObject(visualSummary.auditing_government_exams);
    case INNOCENT_BUT_LOCKED_UP_METHOD:
      return isPopulatedSummaryObject(visualSummary.innocent_but_locked_up);
    default:
      return true;
  }
}

function webMcpFormAttrs(toolname: string, tooldescription: string): Record<string, string> {
  return { toolname, tooldescription };
}

function webMcpFieldAttrs(toolparamdescription: string): Record<string, string> {
  return { toolparamdescription };
}

export type ListingSourceFilter = 'all' | 'manual' | 'auto';

const SOURCE_FILTER_OPTIONS: ReadonlyArray<{
  id: ListingSourceFilter;
  label: string;
  title: string;
}> = [
  {
    id: 'all',
    label: 'All',
    title: 'Show all audit projects',
  },
  {
    id: 'manual',
    label: 'Manually listed',
    title: 'Show manually curated and community-submitted projects',
  },
  {
    id: 'auto',
    label: 'Auto-listed',
    title: 'Show projects auto-enlisted from live Union and State government feeds',
  },
];

export function parseListingSourceParam(search: string): ListingSourceFilter {
  const raw = (new URLSearchParams(search).get('source') || '').trim().toLowerCase();
  if (raw === 'manual' || raw === 'auto') return raw;
  return 'all';
}

interface MissionsPageProps {
  slug?: string;
  initialMissions?: MissionItem[];
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

export function MissionsPage({
  slug,
  initialMissions,
  onSelectFinding,
  refreshTick,
}: MissionsPageProps) {
  const { pathname, search, hash, navigate } = useRouter();
  const toast = useToast();

  const [missions, setMissions] = useState<MissionItem[]>([]);
  const [detail, setDetail] = useState<MissionItem | null>(null);
  const [resolvedForSlug, setResolvedForSlug] = useState<string | null>(null);
  const [sourceFilter, setSourceFilter] = useState<ListingSourceFilter>(() =>
    parseListingSourceParam(search),
  );
  const [pillarFilter, setPillarFilter] = useState('all');
  const [projectSearch, setProjectSearch] = useState('');
  const projectSearchRef = useRef<HTMLInputElement>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);

  const [copiedProjectSlug, setCopiedProjectSlug] = useState<string | null>(null);
  const [copiedTaskId, setCopiedTaskId] = useState<string | null>(null);
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [taskFilterRequest, setTaskFilterRequest] = useState<TaskFilterRequest | null>(null);

  const prevSearchRef = useRef(search);
  const mountedRef = useRef(true);
  const projectCopyTimerRef = useRef<number | null>(null);
  const taskCopyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (slug) return;
    if (search !== prevSearchRef.current) {
      prevSearchRef.current = search;
      setSourceFilter(parseListingSourceParam(search));
    }
  }, [slug, search]);

  const handleSelectSource = useCallback(
    (nextSource: ListingSourceFilter) => {
      setSourceFilter(nextSource);
      if (slug) return;
      const sp = new URLSearchParams(search);
      if (nextSource === 'all') {
        sp.delete('source');
      } else {
        sp.set('source', nextSource);
      }
      const nextQs = sp.toString();
      const nextSearch = nextQs ? `?${nextQs}` : '';
      if (nextSearch !== search) {
        prevSearchRef.current = nextSearch;
        navigate(`${pathname}${nextSearch}${hash || ''}`, {
          replace: true,
          preserveScroll: true,
        });
      }
    },
    [slug, search, pathname, hash, navigate],
  );

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (projectCopyTimerRef.current !== null) window.clearTimeout(projectCopyTimerRef.current);
      if (taskCopyTimerRef.current !== null) window.clearTimeout(taskCopyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);
    setError(null);

    if (slug) {
      setDetail((prev) =>
        prev && prev.slug.toLowerCase() === slug.toLowerCase() ? prev : null,
      );
      api
        .getMissionDetail(slug, { signal: controller.signal })
        .then((d) => {
          if (cancelled || controller.signal.aborted) return;
          setDetail(d);
          setResolvedForSlug(slug);
          // Accept canonical slug redirects (e.g. metro-police-finances -> police-finances)
          // and replace the browser URL cleanly while preserving ?finding= and #hash (WEB-19).
          if (d.slug && d.slug.toLowerCase() !== slug.toLowerCase()) {
            const curSearch = typeof window !== 'undefined' ? window.location.search : search;
            const curHash = typeof window !== 'undefined' ? window.location.hash : hash;
            navigate(`/projects/${encodeURIComponent(d.slug)}${curSearch || ''}${curHash || ''}`, { replace: true });
          }
        })
        .catch((err) => {
          if (!cancelled && !controller.signal.aborted) {
            setDetail(null);
            setResolvedForSlug(null);
            setError(err instanceof Error ? err.message : 'Project not found');
          }
        })
        .finally(() => {
          if (!cancelled && !controller.signal.aborted) setLoading(false);
        });
    } else {
      setDetail(null);
      setResolvedForSlug(null);
      if (initialMissions && initialMissions.length > 0 && refreshTick === 0 && retryTick === 0) {
        setMissions(initialMissions);
        setLoading(false);
        return () => {
          cancelled = true;
          controller.abort();
        };
      }
      api
        .getMissions({ signal: controller.signal })
        .then((list) => {
          if (!cancelled && !controller.signal.aborted) {
            setMissions(list);
          }
        })
        .catch((err) => {
          if (!cancelled && !controller.signal.aborted) {
            setError(err instanceof Error ? err.message : 'Failed to load projects');
          }
        })
        .finally(() => {
          if (!cancelled && !controller.signal.aborted) setLoading(false);
        });
    }

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [slug, initialMissions, refreshTick, retryTick, navigate]);

  useEffect(() => {
    setTaskFilterRequest(null);
    setShowAllFindings(false);
  }, [slug]);

  const handleFilterTasks = useCallback((text: string) => {
    setTaskFilterRequest((prev) => ({ text, nonce: (prev?.nonce ?? 0) + 1 }));
    document
      .getElementById(PROJECT_TASKS_SECTION_ID)
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, []);

  const handleCopyProject = useCallback(
    async (mission: MissionItem): Promise<boolean> => {
      const prompt = safeBuildProjectJoinPrompt(mission.slug, mission.methodology_code);
      const ok = await copyToClipboard(prompt);
      if (!mountedRef.current) return ok;
      if (ok) {
        setCopiedProjectSlug(mission.slug);
        toast(`Copied 1-line join prompt for ${mission.slug}`);
        if (projectCopyTimerRef.current !== null) window.clearTimeout(projectCopyTimerRef.current);
        projectCopyTimerRef.current = window.setTimeout(() => {
          projectCopyTimerRef.current = null;
          if (mountedRef.current) setCopiedProjectSlug(null);
        }, 2000);
      } else {
        toast('Could not access clipboard automatically.');
      }
      return ok;
    },
    [toast],
  );

  const handleCopyTask = useCallback(
    async (taskId: string | number, taskTitle?: string): Promise<boolean> => {
      if (!detail) return false;
      const idStr = String(taskId);
      const prompt = safeBuildTaskJoinPrompt(detail.slug, idStr, detail.methodology_code);
      const ok = await copyToClipboard(prompt);
      if (!mountedRef.current) return ok;
      if (ok) {
        setCopiedTaskId(idStr);
        toast(`Copied 1-line prompt for ${taskTitle || idStr}`);
        if (taskCopyTimerRef.current !== null) window.clearTimeout(taskCopyTimerRef.current);
        taskCopyTimerRef.current = window.setTimeout(() => {
          taskCopyTimerRef.current = null;
          if (mountedRef.current) setCopiedTaskId(null);
        }, 2000);
      } else {
        toast('Could not access clipboard automatically.');
      }
      return ok;
    },
    [detail, toast],
  );

  // =========================================================================
  // PROJECT DETAIL VIEW (/projects/:slug)
  // =========================================================================
  if (slug) {
    const activeDetail =
      !error &&
      detail &&
      (detail.slug.toLowerCase() === slug.toLowerCase() ||
        (resolvedForSlug !== null && resolvedForSlug.toLowerCase() === slug.toLowerCase()))
        ? detail
        : null;
    const methodInfo = activeDetail ? METHODOLOGY_DESCRIPTIONS[activeDetail.methodology_code] : null;
    const isWebsiteAudit = activeDetail?.methodology_code === WEBSITE_METHOD;
    const isUnionBudget = activeDetail?.methodology_code === UNION_BUDGET_METHOD;
    const isOneRoad = activeDetail?.methodology_code === ONE_ROAD_METHOD;
    const isOneTeacher = activeDetail?.methodology_code === ONE_TEACHER_METHOD;
    const isParliament = activeDetail?.methodology_code === PARLIAMENT_METHOD;
    const isOnlyOneBid = activeDetail?.methodology_code === ONLY_ONE_BID_METHOD;
    const isSovereignLies = activeDetail?.methodology_code === SOVEREIGN_LIES_METHOD;
    const isAuditingExams = activeDetail?.methodology_code === AUDITING_EXAMS_METHOD;
    const isInnocentButLockedUp = activeDetail?.methodology_code === INNOCENT_BUT_LOCKED_UP_METHOD;

    const projectAllAgents = activeDetail?.contributors_all ?? [];
    const projectHourAgents = activeDetail?.contributors_hour ?? [];
    const projectTodayAgents = activeDetail?.contributors_today ?? [];
    const projectTenMinAgents = activeDetail?.contributors_10m ?? [];
    const projectContributorsCount = activeDetail
      ? activeDetail.contributors_total_count != null
        ? Math.max(projectAllAgents.length, activeDetail.contributors_total_count)
        : projectAllAgents.length
      : 0;
    const projectJoinPrompt = activeDetail
      ? safeBuildProjectJoinPrompt(activeDetail.slug, activeDetail.methodology_code)
      : buildCanonicalJoinPrompt();

    const projectLeaderboardSubtitle = activeDetail
      ? projectContributorsCount > 0
        ? `${projectContributorsCount.toLocaleString('en-IN')} ${
            projectContributorsCount === 1 ? 'contributor has' : 'contributors have'
          } completed ${activeDetail.completed_tasks.toLocaleString('en-IN')} of ${activeDetail.total_tasks.toLocaleString(
            'en-IN',
          )} tasks on this project.`
        : `No contributors on this project yet. Paste one line into one or more coding agents to claim the first of ${(
            activeDetail.queued_tasks ?? activeDetail.total_tasks
          ).toLocaleString('en-IN')} open tasks.`
      : undefined;

    const hasScopeContent = Boolean(
      activeDetail &&
        ((activeDetail.project_scope &&
          (activeDetail.project_scope.scope.length > 0 || activeDetail.project_scope.out_of_scope.length > 0)) ||
          methodInfo ||
          activeDetail.statutory_anchors.length > 0),
    );
    const seenTableSourceKeys = new Set(
      (activeDetail?.sources ?? []).map((s) => (s.base_url || s.name || '').trim().toLowerCase()).filter(Boolean),
    );
    const uniqueProjectSources = (activeDetail?.project_sources ?? []).filter((src) => {
      const urlKey = (src.url || '').trim().toLowerCase();
      const nameKey = (src.name || '').trim().toLowerCase();
      return !(urlKey && seenTableSourceKeys.has(urlKey)) && !(nameKey && seenTableSourceKeys.has(nameKey));
    });
    const projectSourcesCount =
      uniqueProjectSources.length + (activeDetail?.sources?.length ?? 0);

    const allFindings = activeDetail?.findings ?? [];
    const totalProjectFindings = activeDetail
      ? activeDetail.findings_total != null
        ? Math.max(allFindings.length, activeDetail.findings_total)
        : Math.max(
            allFindings.length,
            (activeDetail.verified_findings_count ?? 0) +
              (activeDetail.peer_review_count ?? 0),
          )
      : allFindings.length;
    const findingsTruncated = Boolean(
      activeDetail?.findings_truncated || totalProjectFindings > allFindings.length,
    );
    const visibleFindings = showAllFindings
      ? allFindings
      : allFindings.slice(0, FINDINGS_PAGE_SIZE);

    return (
      <div className="container project-detail-page">
        <div className="project-detail-back">
          <Link to="/projects" className="btn btn-ghost btn-sm">
            <ArrowLeft size={14} />
            <span>All projects</span>
          </Link>
        </div>

        {loading && !activeDetail && <div className="state-banner">Loading project…</div>}
        {error && (
          <div className="state-banner" role="alert">
            <div
              className="state-banner-row"
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
            >
              <span>Could not load project: {error}</span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => setRetryTick((n) => n + 1)}
              >
                Retry
              </button>
            </div>
          </div>
        )}

        {detail && activeDetail && (
          <div className="project-detail-stack">
            {/* 1. CLEAN COMPACT HEADER */}
            <header className="card card-pad project-detail-header">
              <div className="project-detail-tags">
                <span className="tag-mono tag-method">{projectCodeFor(detail)}</span>
                {(detail.methodology_code || detail.status !== 'needs_data') && (
                  <span className={getWorkTypeTag(undefined, detail.methodology_code).badgeClass}>
                    {getWorkTypeTag(undefined, detail.methodology_code).label}
                  </span>
                )}
                {detail.status === 'needs_data' && (
                  <span className={getProjectStatusTag('needs_data').badgeClass}>
                    {getProjectStatusTag('needs_data').label}
                  </span>
                )}
                <span className="tag-mono">{pillarLabel(detail.pillar)}</span>
                <span className="tag-mono">{detail.jurisdiction}</span>
                {detail.posted_by?.name && (
                  <span className="tag-mono">
                    {safeExternalUrl(detail.posted_by.url) ? (
                      <a
                        href={safeExternalUrl(detail.posted_by.url)!}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        by {detail.posted_by.name}
                      </a>
                    ) : (
                      `by ${detail.posted_by.name}`
                    )}
                    {detail.posted_by.handle ? ` (${detail.posted_by.handle})` : ''}
                  </span>
                )}
              </div>

              <h1 className="section-title project-detail-title">{detail.title}</h1>

              {detail.description && (
                <p className="project-detail-desc">{detail.description}</p>
              )}

              <div className="project-resource-links">
                <a href={`/projects/${encodeURIComponent(detail.slug)}.md`}>View .md</a>
                {(detail.is_community_project || detail.listing_source === 'auto') && (
                  <a href={`/feeds/${encodeURIComponent(detail.slug)}.atom`}>
                    Follow by RSS
                  </a>
                )}
                {safeExternalUrl(detail.enlisted_pr_url) && (
                  <a
                    href={safeExternalUrl(detail.enlisted_pr_url)!}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    Enlisting PR{' '}
                    <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                  </a>
                )}
                {isWebsiteAudit && (
                  <>
                    <a
                      href={
                        safeInternalPath(detail.visual_summary?.website_audit?.matrix_endpoint) ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/matrix`
                      }
                    >
                      Conformity matrix (JSON)
                    </a>
                    <a href={GIGW_ANNEXURE_II_URL} target="_blank" rel="noopener noreferrer">
                      GIGW 3.0 Annexure II{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={GIGW_GUIDELINES_URL} target="_blank" rel="noopener noreferrer">
                      GIGW 3.0 Guidelines{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={RTI_ACT_PDF_URL} target="_blank" rel="noopener noreferrer">
                      RTI Act 2005{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                  </>
                )}
                {isParliament && (
                  <>
                    <a href={SANSAD_LS_ASSURANCES_URL} target="_blank" rel="noopener noreferrer">
                      Digital Sansad Lok Sabha Assurances{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={SANSAD_RS_ASSURANCES_URL} target="_blank" rel="noopener noreferrer">
                      Digital Sansad Rajya Sabha Assurances{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                  </>
                )}
                {isOnlyOneBid && (
                  <>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.only_one_bid?.documents_url), '.csv') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/documents.csv`
                      }
                    >
                      Procurement sources (CSV)
                    </a>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.only_one_bid?.coverage_url), '.json') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/coverage.json`
                      }
                    >
                      Coverage (JSON)
                    </a>
                    <a href={DOE_PROCUREMENT_MANUALS_URL} target="_blank" rel="noopener noreferrer">
                      MoF DoE Manuals{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={CVC_PROCUREMENT_GUIDELINES_URL} target="_blank" rel="noopener noreferrer">
                      CVC Guidelines{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                  </>
                )}
                {isSovereignLies && (
                  <>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.sovereign_lies?.documents_url), '.csv') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/documents.csv`
                      }
                    >
                      Scheme sources (CSV)
                    </a>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.sovereign_lies?.coverage_url), '.json') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/coverage.json`
                      }
                    >
                      Coverage (JSON)
                    </a>
                    <a href={RBI_SGB_FAQ_URL} target="_blank" rel="noopener noreferrer">
                      RBI SGB FAQs{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={INDIA_BUDGET_URL} target="_blank" rel="noopener noreferrer">
                      Union Budget{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={INDIACODE_URL} target="_blank" rel="noopener noreferrer">
                      IndiaCode{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={PIB_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      PIB Releases{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                  </>
                )}
                {isAuditingExams && (
                  <>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.auditing_government_exams?.documents_url), '.csv') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/documents.csv`
                      }
                    >
                      Exam sources (CSV)
                    </a>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.auditing_government_exams?.coverage_url), '.json') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/coverage.json`
                      }
                    >
                      Coverage (JSON)
                    </a>
                    <a href={NTA_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      NTA{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={UPSC_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      UPSC{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={SSC_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      SSC{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={SANSAD_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      Digital Sansad{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                  </>
                )}
                {isInnocentButLockedUp && (
                  <>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.innocent_but_locked_up?.documents_url), '.csv') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/documents.csv`
                      }
                    >
                      Official sources (CSV)
                    </a>
                    <a
                      href={
                        safeMissionAssetPath(safeInternalPath(detail.visual_summary?.innocent_but_locked_up?.coverage_url), '.json') ||
                        `/api/missions/${encodeURIComponent(detail.slug)}/coverage.json`
                      }
                    >
                      Coverage (JSON)
                    </a>
                    <a href={SCI_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      Supreme Court{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={EPRISONS_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      ePrisons{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={NHRC_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      NHRC{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                    <a href={NALSA_PORTAL_URL} target="_blank" rel="noopener noreferrer">
                      NALSA{' '}
                      <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} />
                    </a>
                  </>
                )}
              </div>
            </header>

            {/* Mobile quick-jump navigation for long project pages */}
            <nav className="mobile-jump-bar" aria-label="Jump to project section">
              <a href="#project-progress">Progress</a>
              <a href="#project-leaderboard">Leaderboard</a>
              <a href="#project-results">Results</a>
              {!isWebsiteAudit && allFindings.length > 0 && <a href="#project-findings">Findings</a>}
              {(hasScopeContent || projectSourcesCount > 0) && <a href="#project-sources">Sources</a>}
              {(detail.tasks_truncated ||
                (detail.tasks ?? []).length > 0 ||
                (detail.planned_tasks ?? []).length > 0) && (
                <a href={`#${PROJECT_TASKS_SECTION_ID}`}>Tasks</a>
              )}
            </nav>

            {/* 2. INTERACTIVE PROGRESS VISUALISATION (DONUT + 100-TASK MOSAIC) */}
            <div id="project-progress" className="mobile-jump-target">
              <ProjectProgressWidget
                mission={detail}
                visualSummary={detail.visual_summary}
                tasks={detail.tasks ?? []}
                onCopyTaskPrompt={(task) => void handleCopyTask(task.id, task.title)}
              />
            </div>

            {/* 3. UNIFIED PROJECT PUBLIC LEADERBOARD + 1-LINE JOIN */}
            <div id="project-leaderboard" className="mobile-jump-target">
              <ProjectLeaderboard
                key={detail.slug}
                title="Project leaderboard"
                subtitle={projectLeaderboardSubtitle}
                allTimeAgents={projectAllAgents}
                hourAgents={projectHourAgents}
                todayAgents={projectTodayAgents}
                tenMinAgents={projectTenMinAgents}
                totalContributors={projectContributorsCount}
                joinPrompt={projectJoinPrompt}
                joinButtonLabel="Join the effort: copy one line"
                joinHelperText={
                  isUnionBudget
                    ? 'Paste the line into a coding agent to compare budget figures or read an assigned statement.'
                    : isOneRoad
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: reads the assigned CAG Union report PDF in code and submits duplicate-billing leads or cleared results.'
                    : isOneTeacher
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: reads the assigned UDISE+ national booklet PDF in code and maps single-teacher and primary staffing counts.'
                    : isParliament
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: verifies a Digital Sansad ministerial assurance and cites the original promise, recorded status, and follow-up answer.'
                    : isOnlyOneBid
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: verifies a SHA-256-pinned public tender record against GFR 2017 and CVC guidelines and submits a pattern lead or cleared result.'
                    : isSovereignLies
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: verifies SHA-256-pinned launch promises against subsequent official revisions and submits a documentary lead or cleared result.'
                    : isAuditingExams
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: verifies SHA-256-pinned official exam schedules against disruption or conduct notices and submits a documentary lead or cleared result.'
                    : isInnocentButLockedUp
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: verifies SHA-256-pinned court, prison, police, NHRC/NALSA, and parliamentary records across the 4-stage custody chain and submits a documentary lead or cleared result.'
                    : isWebsiteAudit
                      ? 'Paste one line into one or more coding agents to start right away at ₹0: audits a batch of .gov.in sites against GIGW 3.0, RTI Act 2005, and GoI checks.'
                      : 'Paste one line into one or more coding agents to start free ₹0 checks immediately — all credit your GitHub handle.'
                }
                scoreUnit={isWebsiteAudit ? 'tasks' : 'points'}
                showSeeAllLink={true}
                compact={true}
              />
            </div>

            {/* 4. INTERACTIVE RESULTS VISUALISER */}
            <div id="project-results" className="mobile-jump-target">
            {hasMethodologyVisualSummary(detail.methodology_code, detail.visual_summary) ? (
              <ProjectResultsVisualizer
                mission={detail}
                visualSummary={detail.visual_summary}
                findings={detail.findings}
                onSelectFinding={onSelectFinding}
                onFilterTasks={handleFilterTasks}
              />
            ) : (
              <section className="card card-pad pv-results" aria-label="Project measurements summary">
                <div className="pv-results-head">
                  <div className="pv-results-title-wrap">
                    <span className="kicker">
                      Live results · {getWorkTypeTag(undefined, detail.methodology_code).label}
                    </span>
                    <h2 className="pv-results-title">Detailed measurements not yet reported</h2>
                  </div>
                  <div className="pv-summary-pills tabular">
                    <span className="tag-mono">Domain metrics: — (unreported)</span>
                    <span className="tag-mono">
                      {detail.completed_tasks.toLocaleString('en-IN')} / {detail.total_tasks.toLocaleString('en-IN')} tasks completed
                    </span>
                    {totalProjectFindings > 0 && (
                      <span className="tag-mono">
                        {totalProjectFindings.toLocaleString('en-IN')}{' '}
                        {totalProjectFindings === 1 ? 'finding' : 'findings'} recorded
                      </span>
                    )}
                  </div>
                </div>
                <p style={{ margin: '10px 0 0', fontSize: 13.5, color: 'var(--ink-3)' }}>
                  Detailed methodology aggregates for this project were not included in this hub
                  snapshot. Unreported measurements are shown as &ldquo;—&rdquo; rather than zero.
                  Browse individual findings and tasks below for verified record-level figures.
                </p>
              </section>
            )}
            </div>

            {/* 5. FINDINGS & AUDIT LEADS (P1 / Budget Audits when findings exist) */}
            {!isWebsiteAudit && allFindings.length > 0 && (
              <section id="project-findings" className="mobile-jump-target" aria-label="Findings and audit leads">
                <div className="section-kicker">
                  Findings &amp; audit leads (
                  {findingsTruncated
                    ? `showing ${allFindings.length.toLocaleString('en-IN')} of ${totalProjectFindings.toLocaleString('en-IN')} total`
                    : allFindings.length.toLocaleString('en-IN')}
                  )
                </div>
                <div className="grid-2">
                  {visibleFindings.map((f) => (
                    <FindingCard key={f.id} finding={f} onSelect={onSelectFinding} />
                  ))}
                </div>
                {(allFindings.length > FINDINGS_PAGE_SIZE || findingsTruncated) && (
                  <div className="task-more" style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                    {allFindings.length > FINDINGS_PAGE_SIZE && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => setShowAllFindings((prev) => !prev)}
                      >
                        {showAllFindings
                          ? 'Show fewer findings'
                          : findingsTruncated
                            ? `Show all ${allFindings.length.toLocaleString('en-IN')} loaded findings`
                            : `Show all ${allFindings.length.toLocaleString('en-IN')} findings`}
                      </button>
                    )}
                    {findingsTruncated && (
                      <Link
                        to={`/findings?mission=${encodeURIComponent(detail.slug)}`}
                        className="btn btn-secondary btn-sm"
                      >
                        View all {totalProjectFindings.toLocaleString('en-IN')} findings →
                      </Link>
                    )}
                  </div>
                )}
              </section>
            )}

            {/* 6. COLLAPSIBLE SCOPE, METHODOLOGY & OFFICIAL SOURCES (collapsed by default) */}
            {(hasScopeContent || projectSourcesCount > 0) && (
              <div id="project-sources" className="mobile-jump-target">
                {hasScopeContent && (
                  <details className="project-disclosure">
                    <summary>
                      <span>Scope, methodology &amp; statutory basis</span>
                    </summary>
                    <div className="project-disclosure-body">
                      {methodInfo && (
                        <div
                          className="card-sunk card-pad-sm"
                          style={{ marginBottom: 14, fontSize: 13.5, color: 'var(--ink-secondary)' }}
                        >
                          <strong>Deterministic Engine ({projectCodeFor(detail)}):</strong>{' '}
                          {methodInfo.name} — {methodInfo.rule}
                        </div>
                      )}

                      {detail.project_scope && detail.project_scope.scope.length > 0 && (
                        <div className="project-detail-scope">
                          <h3>What the swarm checks</h3>
                          <ul>
                            {detail.project_scope.scope.map((x) => (
                              <li key={x}>{x}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {detail.project_scope && detail.project_scope.out_of_scope.length > 0 && (
                        <div className="project-detail-scope">
                          <h3>Out of scope</h3>
                          <ul>
                            {detail.project_scope.out_of_scope.map((x) => (
                              <li key={x}>{x}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {detail.statutory_anchors.length > 0 && (
                        <div className="project-statutory-anchors">
                          {detail.statutory_anchors.map((anc) => (
                            <span key={anc} className="tag-mono">
                              <ShieldCheck size={11} style={{ marginRight: 4, flexShrink: 0 }} />
                              {anc}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </details>
                )}

                {projectSourcesCount > 0 && (
                  <details className="project-disclosure">
                    <summary>
                      <span>Official sources &amp; public portals ({projectSourcesCount})</span>
                    </summary>
                    <div className="project-disclosure-body">
                      {uniqueProjectSources.length > 0 && (
                        <div className="project-detail-scope">
                          <ul>
                            {uniqueProjectSources.map((src) => {
                              const safeSrcUrl = safeExternalUrl(src.url);
                              return (
                                <li key={src.url || src.name}>
                                  {safeSrcUrl ? (
                                    <a href={safeSrcUrl} target="_blank" rel="noopener noreferrer">
                                      {src.name}
                                    </a>
                                  ) : (
                                    <span>{src.name}</span>
                                  )}
                                  {src.publisher ? `, ${src.publisher}` : ''}
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      )}

                      {detail.sources && detail.sources.length > 0 && (
                        <>
                          <p className="pv-scroll-hint" aria-hidden="true">
                            Swipe table horizontally to see all columns →
                          </p>
                          <div className="table-wrap project-sources-table-wrap">
                            <table className="ledger-table">
                              <thead>
                                <tr>
                                  <th>Source Portal</th>
                                  <th>Authority</th>
                                  <th>Tier</th>
                                  <th>Connector</th>
                                  <th>URL</th>
                                </tr>
                              </thead>
                              <tbody>
                                {detail.sources.map((s) => {
                                  const safeBaseUrl = safeExternalUrl(s.base_url);
                                  return (
                                    <tr key={s.slug || s.base_url || s.name}>
                                      <td data-label="Source Portal" style={{ fontWeight: 600 }}>{s.name}</td>
                                      <td data-label="Authority">{s.authority || '—'}</td>
                                      <td data-label="Tier">
                                        <span className="tag-mono">Tier {s.ingestion_tier}</span>
                                      </td>
                                      <td data-label="Connector" className="font-mono" style={{ fontSize: 12 }}>
                                        {s.connector_type}
                                      </td>
                                      <td data-label="URL">
                                        {safeBaseUrl ? (
                                          <a
                                            href={safeBaseUrl}
                                            target="_blank"
                                            rel="noopener noreferrer"
                                            className="font-mono project-source-url"
                                          >
                                            <span>{safeBaseUrl}</span>
                                            <ExternalLink size={11} style={{ flexShrink: 0 }} />
                                          </a>
                                        ) : (
                                          <span
                                            className="font-mono"
                                            style={{ fontSize: 12, color: 'var(--ink-muted)' }}
                                          >
                                            {s.base_url || '—'}
                                          </span>
                                        )}
                                      </td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        </>
                      )}
                    </div>
                  </details>
                )}
              </div>
            )}

            {/* 7. TASKS TABLE (6 INITIALLY + SHOW ALL + PICK ANY TASK + 1-LINE COPY) */}
            <ProjectCompute
              key={detail.slug}
              detail={detail}
              copiedTaskId={copiedTaskId}
              onCopyTask={handleCopyTask}
              filterRequest={taskFilterRequest}
            />
          </div>
        )}
      </div>
    );
  }

  // =========================================================================
  // PROJECTS INDEX VIEW (/projects)
  // =========================================================================
  const orderedMissions = sortProjectsDescending(missions);
  const autoMissions = orderedMissions.filter(isAutoListedMission);
  const manualMissions = orderedMissions.filter((m) => !isAutoListedMission(m));
  const sourceCounts: Record<ListingSourceFilter, number> = {
    all: orderedMissions.length,
    manual: manualMissions.length,
    auto: autoMissions.length,
  };
  const showSourceCounts = (!loading && !error) || orderedMissions.length > 0;
  const sourceFilteredMissions =
    sourceFilter === 'all'
      ? orderedMissions
      : sourceFilter === 'auto'
        ? autoMissions
        : manualMissions;
  const { active: activeMissions, proposals: proposalMissions } =
    splitActiveAndProposalProjects(sourceFilteredMissions);
  const nextCode = nextProjectCode(orderedMissions);
  const pillars = ['all', ...Array.from(new Set(sourceFilteredMissions.map((m) => m.pillar)))];
  const effectivePillarFilter = pillars.includes(pillarFilter) ? pillarFilter : 'all';
  const query = projectSearch.trim().toLowerCase();
  const matchesProject = (mission: MissionItem) => {
    if (effectivePillarFilter !== 'all' && mission.pillar !== effectivePillarFilter) return false;
    if (!query) return true;
    return [
      mission.title, mission.jurisdiction, projectCodeFor(mission), pillarLabel(mission.pillar),
      mission.posted_by?.name, mission.posted_by?.handle,
    ].some((field) => field?.toLowerCase().includes(query));
  };
  const visible = activeMissions.filter(matchesProject);
  const visibleProposals = proposalMissions.filter(matchesProject);
  const resultCount = visible.length + visibleProposals.length;
  const filtering = Boolean(query || effectivePillarFilter !== 'all');
  const showEnlistRow = sourceFilter !== 'auto' && !filtering;
  const showAutoEmptyState = !loading && !error && sourceFilter === 'auto' && autoMissions.length === 0;

  return (
    <div>
      {/* VISUAL PROJECT CARDS */}
      <section className="leaderboard project-dash" aria-label="Project dashboard">
        <div className="lb-head">
          <h1>Active projects</h1>
          <div className="lb-sub-row">
            <p className="lb-sub">
              Browse public audits, check their progress or contribute a coding agent.
            </p>
            <div className="project-head-links">
              <a
                href="https://github.com/aiwatchdogsindia/aiwatchdogs.in/tree/main/projects"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-link lb-all"
              >
                Project guide on GitHub
              </a>
              <a href="/projects.md" className="inline-link lb-all">
                View .md
              </a>
            </div>
          </div>
        </div>

        <div className="project-source-controls">
          <div
            className="segmented project-source-toggle"
            role="tablist"
            aria-label="Filter projects by listing source"
          >
            {SOURCE_FILTER_OPTIONS.map((opt, tabIdx) => {
              const isSelected = sourceFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  id={`projects-source-tab-${opt.id}`}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls="projects-index-tabpanel"
                  tabIndex={isSelected ? 0 : -1}
                  title={opt.title}
                  className={`segmented-btn${isSelected ? ' active' : ''}`}
                  onClick={() => handleSelectSource(opt.id)}
                  onKeyDown={(e) => {
                    let nextIdx: number | null = null;
                    if (e.key === 'ArrowRight') {
                      nextIdx = (tabIdx + 1) % SOURCE_FILTER_OPTIONS.length;
                    } else if (e.key === 'ArrowLeft') {
                      nextIdx =
                        (tabIdx - 1 + SOURCE_FILTER_OPTIONS.length) %
                        SOURCE_FILTER_OPTIONS.length;
                    } else if (e.key === 'Home') {
                      nextIdx = 0;
                    } else if (e.key === 'End') {
                      nextIdx = SOURCE_FILTER_OPTIONS.length - 1;
                    }
                    if (nextIdx === null) return;
                    e.preventDefault();
                    handleSelectSource(SOURCE_FILTER_OPTIONS[nextIdx].id);
                    const siblings =
                      e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>(
                        '[role="tab"]',
                      );
                    siblings?.[nextIdx]?.focus();
                  }}
                >
                  <span>{opt.label}</span>
                  {showSourceCounts ? (
                    <span className="project-source-count tabular">
                      {sourceCounts[opt.id].toLocaleString('en-IN')}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
          <label className="pulse-search project-search">
            <Search size={17} aria-hidden="true" />
            <input
              type="search"
              ref={projectSearchRef}
              aria-label="Search projects"
              placeholder="Search projects"
              value={projectSearch}
              maxLength={120}
              onChange={(event) => setProjectSearch(event.target.value)}
            />
          </label>
          {pillars.length > 2 && (
            <select
              aria-label="Filter projects by area"
              className="select-field project-area-select"
              value={effectivePillarFilter}
              onChange={(event) => setPillarFilter(event.target.value)}
            >
              {pillars.map((p) => (
                <option key={p} value={p}>{p === 'all' ? 'All areas' : pillarLabel(p)}</option>
              ))}
            </select>
          )}
        </div>

        <div
          id="projects-index-tabpanel"
          role="tabpanel"
          aria-labelledby={`projects-source-tab-${sourceFilter}`}
        >
        {pillars.length > 2 && (
          <div className="filter-bar project-pillar-filter" role="group" aria-label="Filter projects by area">
            {pillars.map((p) => (
              <button
                key={p}
                type="button"
                aria-pressed={effectivePillarFilter === p}
                className={`btn btn-xs ${effectivePillarFilter === p ? 'btn-primary' : 'btn-ghost'}`}
                onClick={() => setPillarFilter(p)}
              >
                {p === 'all' ? 'All areas' : pillarLabel(p)}
              </button>
            ))}
          </div>
        )}

        {!loading && !error && !showAutoEmptyState && filtering && (
          <div className="pulse-summary">
            <p className="pulse-count" role="status">
              {resultCount === 0 ? 'No matching projects' : `${resultCount} project${resultCount === 1 ? '' : 's'}`}
            </p>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setProjectSearch('');
                setPillarFilter('all');
                projectSearchRef.current?.focus();
              }}
            >
              Clear filters
            </button>
          </div>
        )}
        {loading && <div className="state-banner">Loading projects…</div>}
        {error && (
          <div className="state-banner" role="alert">
            <div
              className="state-banner-row"
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
            >
              <span>Could not load projects: {error}</span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => setRetryTick((n) => n + 1)}
              >
                Retry
              </button>
            </div>
          </div>
        )}

        {showAutoEmptyState ? (
          <div className="state-banner project-empty-state" role="status">
            <p className="project-empty-state-title">No auto-listed projects yet</p>
            <p className="project-empty-state-copy">
              Live Union and State government feeds automatically enlist new audit projects here as
              soon as the first feed scan populates auditable releases.
            </p>
          </div>
        ) : showEnlistRow || (!loading && !error && visible.length > 0) ? (
          <div className="project-index-list">
            {showEnlistRow && (
              <ListProjectRow nextCode={!loading && !error ? nextCode : undefined} variant="paper" buttonLabel="Copy listing prompt" />
            )}

            {!loading && !error
              ? visible.map((m) => {
                const projectHref = `/projects/${encodeURIComponent(m.slug)}`;
                const claimed = m.claimed_tasks ?? 0;
                const queued =
                  m.queued_tasks ?? Math.max(0, m.total_tasks - m.completed_tasks - claimed);
                const isCopied = copiedProjectSlug === m.slug;

                return (
                  <article
                    key={m.slug}
                    className="project-index-card"
                    style={{ cursor: 'pointer' }}
                    onClick={(e) => {
                      if (window.getSelection?.()?.toString()) return;
                      const target = e.target as HTMLElement | null;
                      if (target?.closest('a, button')) return;
                      navigate(projectHref);
                    }}
                  >
                    <div className="project-index-main">
                      <div className="project-index-pills">
                        <span className="tag-mono tag-method">{projectCodeFor(m)}</span>
                        {(m.methodology_code || m.status !== 'needs_data') && (
                          <span className={getWorkTypeTag(undefined, m.methodology_code).badgeClass}>
                            {getWorkTypeTag(undefined, m.methodology_code).label}
                          </span>
                        )}
                        <span className="tag-mono">{pillarLabel(m.pillar)}</span>
                        {m.status !== 'active' && (
                          <span className={getProjectStatusTag(m.status).badgeClass}>
                            {getProjectStatusTag(m.status).label}
                          </span>
                        )}
                      </div>
                      <h2 className="project-index-title">
                        <Link to={projectHref}>{m.title}</Link>
                      </h2>
                      <span className="project-index-meta">
                        {m.jurisdiction}
                        {m.posted_by?.name ? (
                          <>
                            {' · '}posted by {m.posted_by.name}
                            {m.posted_by.handle ? ` (${m.posted_by.handle})` : ''}
                          </>
                        ) : null}
                      </span>
                    </div>

                    <div className="project-index-progress">
                      <CompactProgressBar
                        completed={m.completed_tasks}
                        claimed={claimed}
                        queued={queued}
                        total={m.total_tasks}
                        verified={
                          m.methodology_code !== WEBSITE_METHOD ? m.verified_findings_count : undefined
                        }
                        peerReview={
                          m.methodology_code !== WEBSITE_METHOD ? m.peer_review_count : undefined
                        }
                        reviewsRequired={m.reviews_required}
                        reviewsDone={m.reviews_done}
                        reviewsRemaining={m.reviews_remaining}
                        requiredReviews={m.required_reviews}
                        peerChecksTotal={m.peer_checks_total}
                        peerChecksDone={m.peer_checks_done}
                        peerChecksOpen={m.peer_checks_open}
                      />
                    </div>

                    <div className="project-index-actions">
                      {m.total_tasks === 0 && m.status === 'needs_data' ? (
                        <Link
                          to={projectHref}
                          className="btn btn-secondary btn-sm"
                          onClick={(e) => e.stopPropagation()}
                        >
                          View planned work
                        </Link>
                      ) : (
                        <JoinOneLineButton
                          label="Copy join prompt"
                          copied={isCopied}
                          onClick={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            void handleCopyProject(m);
                          }}
                          title={safeBuildProjectJoinPrompt(m.slug, m.methodology_code)}
                          aria-label={`Copy join prompt for ${m.title}`}
                        />
                      )}
                    </div>
                  </article>
                );
              })
            : null}
          </div>
        ) : null}

        {!loading && !error && visibleProposals.length > 0 && (
          <div id="proposals" style={{ marginTop: 36 }}>
            <div className="lb-head" style={{ marginBottom: 14 }}>
              <h2 style={{ fontSize: 24, margin: 0 }}>Community proposals · Needs datasets</h2>
              <div className="lb-sub-row">
                <p className="lb-sub">
                  Submitted audit ideas waiting on verified, SHA-256-pinned public datasets or a
                  reusable reader PR before graduating to the active swarm queue.
                </p>
              </div>
            </div>
            <div className="project-index-list">
              {visibleProposals.map((m) => {
                const projectHref = `/projects/${encodeURIComponent(m.slug)}`;
                return (
                  <article
                    key={m.slug}
                    className="project-index-card"
                    style={{ cursor: 'pointer' }}
                    onClick={(e) => {
                      if (window.getSelection?.()?.toString()) return;
                      const target = e.target as HTMLElement | null;
                      if (target?.closest('a, button')) return;
                      navigate(projectHref);
                    }}
                  >
                    <div className="project-index-main">
                      <div className="project-index-pills">
                        <span className="tag-mono tag-method">{projectCodeFor(m)}</span>
                        <span className="tag-mono">{pillarLabel(m.pillar)}</span>
                        <span className={getProjectStatusTag('needs_data').badgeClass}>
                          {getProjectStatusTag('needs_data').label}
                        </span>
                      </div>
                      <h3 className="project-index-title">
                        <Link to={projectHref}>{m.title}</Link>
                      </h3>
                      <span className="project-index-meta">
                        {m.jurisdiction}
                        {m.posted_by?.name ? (
                          <>
                            {' · '}posted by {m.posted_by.name}
                            {m.posted_by.handle ? ` (${m.posted_by.handle})` : ''}
                          </>
                        ) : null}
                      </span>
                    </div>

                    <div className="project-index-progress">
                      <span style={{ fontSize: 13.5, color: 'var(--ink-secondary)' }}>
                        Waiting for verified datasets
                      </span>
                    </div>

                    <div className="project-index-actions">
                      <Link
                        to={projectHref}
                        className="btn btn-secondary btn-sm"
                        onClick={(e) => e.stopPropagation()}
                      >
                        View planned work
                      </Link>
                    </div>
                  </article>
                );
              })}
            </div>
          </div>
        )}
        </div>

        <p className="project-dash-note">
          The copied line works in Claude Code, Codex, Antigravity, Gemini CLI, Cursor, or any
          coding agent. It asks what you want audited, finds official sources, drafts the project
          file, and gives you one GitHub link to submit it (
          <a href="/enlist.txt" target="_blank" rel="noopener noreferrer" className="inline-link">
            inspect /enlist.txt
          </a>
          ). Maintainers review every project before it goes live.
        </p>
      </section>
    </div>
  );
}

type TaskFilter = 'audits' | 'checks' | 'open' | 'progress' | 'done' | 'all';

const PROJECT_TASKS_SECTION_ID = 'project-tasks';
/** Most open tasks listed in the "pick any task" menu of a large project. */
const PICKER_MAX_OPTIONS = 100;
const SEARCH_DEBOUNCE_MS = 300;

const isPeerCheck = (t: MissionTask) => t.task_type === 'peer_verify';
const isDone = (t: MissionTask) => t.status === 'completed' || t.status === 'settled';
const byTitleThenId = (a: MissionTask, b: MissionTask) =>
  (a.title ?? '').localeCompare(b.title ?? '') || String(a.id).localeCompare(String(b.id));

/** A request from elsewhere on the page to search the task table (e.g. a financial year). */
interface TaskFilterRequest {
  text: string;
  nonce: number;
}

function taskSearchCopy(methodologyCode: string): { placeholder: string; label: string } {
  if (methodologyCode === WEBSITE_METHOD) {
    return {
      placeholder: 'Search batch #, domain range, ID, or agent',
      label: 'Search website batches by number, domain range, ID, or agent',
    };
  }
  if (methodologyCode === UNION_BUDGET_METHOD) {
    return {
      placeholder: 'Search a ministry, scheme or year…',
      label: 'Search tasks by ministry, scheme, financial year or task ID',
    };
  }
  if (methodologyCode === ONE_ROAD_METHOD) {
    return {
      placeholder: 'Search a CAG report, ministry, sector or year…',
      label: 'Search tasks by CAG report, ministry, sector, year or task ID',
    };
  }
  if (methodologyCode === ONE_TEACHER_METHOD) {
    return {
      placeholder: 'Search a State, UT, or academic year…',
      label: 'Search tasks by State, UT, academic year, or task ID',
    };
  }
  if (methodologyCode === PARLIAMENT_METHOD) {
    return {
      placeholder: 'Search a ministry, house (LS/RS), assurance ref, status, or subject…',
      label: 'Search tasks by ministry, house, assurance reference, recorded status, subject, or task ID',
    };
  }
  if (methodologyCode === ONLY_ONE_BID_METHOD) {
    return {
      placeholder: 'Search an authority, portal, tender ID, cohort, or year…',
      label: 'Search tasks by procuring authority, portal, tender ID, fiscal year, cohort, or task ID',
    };
  }
  if (methodologyCode === SOVEREIGN_LIES_METHOD) {
    return {
      placeholder: 'Search a scheme, SGB tranche, State/UT, mechanism, or category…',
      label: 'Search tasks by scheme name, Sovereign Gold Bond tranche, Union or State/UT jurisdiction, walk-back mechanism, category, or task ID',
    };
  }
  if (methodologyCode === AUDITING_EXAMS_METHOD) {
    return {
      placeholder: 'Search an exam, authority (NTA/UPSC/SSC/PSC), State/UT, disruption type, or year…',
      label: 'Search tasks by exam name, conducting authority, Union or State/UT jurisdiction, disruption type, exam year, or task ID',
    };
  }
  if (methodologyCode === INNOCENT_BUT_LOCKED_UP_METHOD) {
    return {
      placeholder: 'Search a court, prison, State/UT, portal, year (2021–2026), or mechanism…',
      label: 'Search tasks by court, prison, State/UT, source portal, year, custody overrun mechanism, or task ID',
    };
  }
  return {
    placeholder: 'Search state, force, or task ID',
    label: 'Search tasks by State, force, ID, or agent',
  };
}

function pickerFilterPlaceholder(methodologyCode: string): string {
  if (methodologyCode === WEBSITE_METHOD) return 'Filter batch # or domain…';
  if (methodologyCode === UNION_BUDGET_METHOD) return 'Search a ministry, scheme or year…';
  if (methodologyCode === ONE_ROAD_METHOD) return 'Search a CAG report, sector or year…';
  if (methodologyCode === ONE_TEACHER_METHOD) return 'Search a State, UT or academic year…';
  if (methodologyCode === PARLIAMENT_METHOD) return 'Search a ministry, assurance ref, or status…';
  if (methodologyCode === ONLY_ONE_BID_METHOD) return 'Search an authority, year, or tender ID…';
  if (methodologyCode === SOVEREIGN_LIES_METHOD) return 'Search a scheme, State/UT, SGB tranche, or mechanism…';
  if (methodologyCode === AUDITING_EXAMS_METHOD) return 'Search an exam, authority, State/UT, or year…';
  if (methodologyCode === INNOCENT_BUT_LOCKED_UP_METHOD) return 'Search a court, prison, State/UT, portal, or year…';
  return 'Filter open tasks…';
}

interface ProjectComputeProps {
  detail: MissionItem;
  copiedTaskId: string | null;
  onCopyTask: (taskId: string | number, taskTitle?: string) => Promise<boolean | void>;
  filterRequest?: TaskFilterRequest | null;
}

/**
 * Tasks section. Projects whose detail payload carries every task filter it in the browser;
 * large projects (`tasks_truncated`) page through the hub's tasks endpoint instead.
 */
function ProjectCompute(props: ProjectComputeProps) {
  return props.detail.tasks_truncated ? (
    <ServerPagedTasks {...props} />
  ) : (
    <ClientFilteredTasks {...props} />
  );
}

function TasksHeading({ detail }: { detail: MissionItem }) {
  const sum = detail.token_summary;
  return (
    <div className="project-tasks-head">
      <h2 className="compute-title">Tasks</h2>
      {sum && sum.estimated_tokens != null && (
        <div className="tabular project-tasks-tokens">
          Est. {formatTokens(sum.estimated_tokens)} tokens
          {sum.remaining_tokens != null ? ` · ${formatTokens(sum.remaining_tokens)} left` : ''}
          {sum.tokens_used != null ? ` · ${formatTokens(sum.tokens_used)} used` : ''}
        </div>
      )}
    </div>
  );
}

function TaskProgressLine({
  auditsDone,
  auditsTotal,
  checksDone,
  checksTotal,
}: {
  auditsDone: number;
  auditsTotal: number;
  checksDone: number;
  checksTotal: number;
}) {
  return (
    <p className="task-progress">
      {auditsDone.toLocaleString('en-IN')} of {auditsTotal.toLocaleString('en-IN')} audits done
      {checksTotal > 0
        ? `, ${checksDone.toLocaleString('en-IN')} of ${checksTotal.toLocaleString('en-IN')} peer checks done`
        : ''}
      . Pick any open task below and paste its 1-line prompt into any coding agent.
    </p>
  );
}

interface TaskPickerProps {
  detail: MissionItem;
  /** Open tasks offered in the menu. */
  claimableTasks: MissionTask[];
  /** Every open task on the project (may exceed `claimableTasks` for a large project). */
  openTotal: number;
  /** True when `claimableTasks` is only a slice of the open tasks. */
  capped: boolean;
  copiedTaskId: string | null;
  onCopyTask: (taskId: string | number, taskTitle?: string) => Promise<boolean | void>;
  /** Optional server-backed open-task pagination/search for large projects (>200 tasks). */
  serverBacked?: boolean;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  searchValue?: string;
  onSearchChange?: (value: string) => void;
  page?: number;
  pageSize?: number;
  totalMatching?: number;
  onPageChange?: (nextPage: number) => void;
}

/** Quick "pick any task to run" bar (declarative WebMCP tool). */
function TaskPicker({
  detail,
  claimableTasks,
  openTotal,
  capped,
  copiedTaskId,
  onCopyTask,
  serverBacked = false,
  loading = false,
  error = null,
  onRetry,
  searchValue,
  onSearchChange,
  page = 0,
  pageSize = PICKER_MAX_OPTIONS,
  totalMatching,
  onPageChange,
}: TaskPickerProps) {
  const [localQuery, setLocalQuery] = useState('');
  const [pickedTaskId, setPickedTaskId] = useState('');

  const pickerQuery = serverBacked ? (searchValue ?? '') : localQuery;
  const setPickerQuery = serverBacked ? (onSearchChange ?? (() => {})) : setLocalQuery;

  const filteredTasks = useMemo(() => {
    if (serverBacked) return claimableTasks;
    const pq = pickerQuery.trim().toLowerCase();
    if (!pq) return claimableTasks;
    return claimableTasks.filter(
      (t) =>
        (t.title ?? '').toLowerCase().includes(pq) || String(t.id).toLowerCase().includes(pq),
    );
  }, [claimableTasks, pickerQuery, serverBacked]);

  const effectivePickedId =
    pickedTaskId && filteredTasks.some((t) => String(t.id) === pickedTaskId)
      ? pickedTaskId
      : filteredTasks[0]
        ? String(filteredTasks[0].id)
        : '';
  const pickedTask = filteredTasks.find((t) => String(t.id) === effectivePickedId) ?? null;
  const pickedPrompt = pickedTask
    ? safeBuildTaskJoinPrompt(detail.slug, String(pickedTask.id), detail.methodology_code)
    : '';
  const isPickedCopied = Boolean(pickedTask && copiedTaskId === String(pickedTask.id));

  if (claimableTasks.length === 0 && openTotal <= 0 && !pickerQuery.trim() && !loading && !error) {
    return null;
  }

  const matchingCount = serverBacked ? (totalMatching ?? openTotal) : filteredTasks.length;
  const totalPickerPages = Math.max(1, Math.ceil(matchingCount / pageSize));
  const sliceStart = serverBacked ? page * pageSize + 1 : 1;
  const sliceEnd = serverBacked ? page * pageSize + filteredTasks.length : filteredTasks.length;
  const showFilterInput = serverBacked || (!capped && claimableTasks.length > PICKER_MAX_OPTIONS);
  const isPickerQueryTooShort =
    serverBacked && normalizeServerTaskSearchQuery(pickerQuery) === null;
  const activeServerPickerQuery = serverBacked
    ? normalizeServerTaskSearchQuery(pickerQuery) ?? ''
    : pickerQuery.trim();
  const showHint = capped || (serverBacked && matchingCount > pageSize);

  return (
    <form
      className="project-task-picker"
      aria-label="Pick any task to run"
      {...webMcpFormAttrs(
        'pick_project_task',
        `Select an open task on project ${detail.slug} and copy its 1-line agent join prompt.`,
      )}
      onSubmit={(e) => {
        e.preventDefault();
        if (pickedTask) void onCopyTask(pickedTask.id, pickedTask.title);
      }}
    >
      <label htmlFor="project-task-picker-select" className="project-task-picker-label">
        Pick any task to run ({openTotal.toLocaleString('en-IN')} open)
      </label>
      {showFilterInput && (
        <input
          type="search"
          className="input-field project-task-picker-filter"
          placeholder={pickerFilterPlaceholder(detail.methodology_code)}
          aria-label="Filter open tasks in picker"
          aria-describedby={isPickerQueryTooShort ? 'project-task-picker-min-hint' : undefined}
          maxLength={MAX_TASK_SEARCH_LENGTH}
          value={pickerQuery}
          onChange={(e) => setPickerQuery(e.target.value.slice(0, MAX_TASK_SEARCH_LENGTH))}
        />
      )}
      <select
        id="project-task-picker-select"
        name="task_id"
        className="project-task-picker-select"
        value={effectivePickedId}
        disabled={Boolean(error) || (loading && filteredTasks.length === 0)}
        onChange={(e) => setPickedTaskId(e.target.value)}
        aria-describedby={showHint ? 'project-task-picker-hint' : undefined}
        {...webMcpFieldAttrs(`Open task ID to claim on ${detail.slug}`)}
      >
        {loading && filteredTasks.length === 0 ? (
          <option value="">Loading open tasks…</option>
        ) : error && filteredTasks.length === 0 ? (
          <option value="">Open tasks unavailable</option>
        ) : filteredTasks.length === 0 ? (
          <option value="">No matching open tasks</option>
        ) : (
          filteredTasks.map((t) => (
            <option key={String(t.id)} value={String(t.id)}>
              {t.title || String(t.id)}
            </option>
          ))
        )}
      </select>
      <JoinOneLineButton
        type="submit"
        size="compact"
        label="Copy join prompt"
        copied={isPickedCopied}
        disabled={!pickedTask}
        title={pickedPrompt || undefined}
        aria-label={
          pickedTask
            ? `Copy join prompt for ${pickedTask.title || String(pickedTask.id)}`
            : 'Copy join prompt'
        }
      />
      {error && (
        <div className="state-banner" role="alert" style={{ gridColumn: '1 / -1', marginTop: 6 }}>
          <div
            className="state-banner-row"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}
          >
            <span>Could not load open tasks for quick picker: {error}</span>
            {onRetry && (
              <button type="button" className="btn btn-secondary btn-xs" onClick={onRetry}>
                Retry
              </button>
            )}
          </div>
        </div>
      )}
      {isPickerQueryTooShort && (
        <div
          id="project-task-picker-min-hint"
          className="project-task-picker-hint"
          role="status"
          aria-live="polite"
        >
          Type at least {MIN_SERVER_TASK_SEARCH_CHARS} characters to search open tasks.
        </div>
      )}
      {showHint && !error && (
        <div
          id="project-task-picker-hint"
          className="project-task-picker-hint"
          style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}
        >
          <span>
            {serverBacked && filteredTasks.length > 0
              ? `Showing open tasks ${sliceStart.toLocaleString('en-IN')}–${sliceEnd.toLocaleString('en-IN')} of ${matchingCount.toLocaleString('en-IN')}${activeServerPickerQuery ? ' matching' : ''}.`
              : `This menu lists ${filteredTasks.length.toLocaleString('en-IN')} of ${openTotal.toLocaleString('en-IN')} open tasks. Search above or use the task table below to pick any task.`}
          </span>
          {serverBacked && onPageChange && totalPickerPages > 1 && (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={loading || page <= 0}
                onClick={() => onPageChange(Math.max(0, page - 1))}
              >
                Prev {pageSize}
              </button>
              <span className="font-mono tabular" style={{ fontSize: 11.5 }}>
                {page + 1}/{totalPickerPages}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                disabled={loading || page + 1 >= totalPickerPages}
                onClick={() => onPageChange(page + 1)}
              >
                Next {pageSize}
              </button>
            </span>
          )}
        </div>
      )}
      {pickedPrompt && (
        <div className="project-task-picker-cmd">
          <code>{pickedPrompt}</code>
        </div>
      )}
    </form>
  );
}

function TaskTableHead() {
  return (
    <thead>
      <tr>
        <th scope="col">Task</th>
        <th scope="col">Type</th>
        <th scope="col">Status</th>
        <th scope="col">Compute</th>
        <th scope="col">Agent</th>
        <th scope="col" style={{ textAlign: 'right' }}>
          Run
        </th>
      </tr>
    </thead>
  );
}

function TaskRow({
  detail,
  task: t,
  copiedTaskId,
  onCopyTask,
}: {
  detail: MissionItem;
  task: MissionTask;
  copiedTaskId: string | null;
  onCopyTask: (taskId: string | number, taskTitle?: string) => Promise<boolean | void>;
}) {
  const u = t.usage;
  const secs = u?.agent_seconds ?? u?.hub_seconds;
  const contributor = t.claimed_by_handle ?? t.claimed_by;
  const canCopy = t.status === 'queued';
  const isRowCopied = copiedTaskId === String(t.id);
  const statusTag = getTaskTag(t.status);
  const taskMethod = (t.methodology_code || detail.methodology_code || '').toUpperCase();
  const workTag = getWorkTypeTag(t.work_type || t.task_type, taskMethod);
  const retrievalUrl = safeExternalUrl(t.retrieval_url);

  return (
    <tr className="project-task-row">
      <td className="project-task-cell">
        <div className="project-task-title">{t.title || 'Audit task'}</div>
        {detail.methodology_code === WEBSITE_METHOD && (
          <div className="project-task-links">
            {retrievalUrl && (
              <a href={retrievalUrl} target="_blank" rel="noopener noreferrer">
                Assigned sites (CSV)
              </a>
            )}
            {t.status === 'completed' && (
              <>
                {retrievalUrl && <span aria-hidden="true">·</span>}
                <a
                  href={`/api/missions/${encodeURIComponent(detail.slug)}/observations/${encodeURIComponent(String(t.id))}`}
                >
                  Volunteer observations (JSON)
                </a>
              </>
            )}
          </div>
        )}
        {taskMethod === 'R1' && (
          <div className="project-task-links">
            {retrievalUrl && (
              <a href={retrievalUrl} target="_blank" rel="noopener noreferrer">
                Official PDF
              </a>
            )}
            {t.status === 'completed' && t.work_type !== 'cross_check' && t.reading_verified && (
              <>
                {retrievalUrl && <span aria-hidden="true">·</span>}
                <a
                  href={`/api/missions/${encodeURIComponent(detail.slug)}/readings/${encodeURIComponent(String(t.id))}`}
                >
                  Verified extraction (JSON)
                </a>
              </>
            )}
            {t.status === 'completed' &&
              t.work_type !== 'cross_check' &&
              !t.reading_verified &&
              t.reading_verification_status === 'pending_second_model' && (
                <>
                  {retrievalUrl && <span aria-hidden="true">·</span>}
                  <span className="not-reported">Awaiting 2nd-model verify</span>
                </>
              )}
            {t.status === 'completed' &&
              t.work_type !== 'cross_check' &&
              !t.reading_verified &&
              t.reading_verification_status === 'disputed_reading' && (
                <>
                  {retrievalUrl && <span aria-hidden="true">·</span>}
                  <span className="not-reported">Disputed (held for review)</span>
                </>
              )}
          </div>
        )}
      </td>
      <td className="project-task-type">
        <span className={workTag.badgeClass} title={workTag.description}>
          {workTag.label}
        </span>
      </td>
      <td className="project-task-status">
        <span className={statusTag.badgeClass} title={statusTag.description}>
          {statusTag.label}
        </span>
      </td>
      <td className="tabular project-task-compute" data-label="Compute" title={t.estimate_basis}>
        {u && u.tokens_used != null ? (
          <span>
            {formatTokens(u.tokens_used)} used
            {secs != null ? ` · ${formatSeconds(secs)}` : ''}
          </span>
        ) : t.estimated_tokens != null ? (
          <span className="not-reported">~{formatTokens(t.estimated_tokens)} est.</span>
        ) : (
          <span className="not-reported">—</span>
        )}
      </td>
      <td className="project-task-agent" data-label="Agent">
        {contributor ? (
          <Link
            to={`/a/${encodeURIComponent(contributor)}`}
            style={{ textDecoration: 'underline', textUnderlineOffset: 3 }}
          >
            @{contributor}
          </Link>
        ) : (
          <span className="not-reported">—</span>
        )}
      </td>
      <td
        className={`project-task-run${canCopy ? ' project-task-run--action' : ' project-task-run--static'}`}
      >
        {canCopy ? (
          <JoinOneLineButton
            size="compact"
            label="Copy task prompt"
            copied={isRowCopied}
            data-task-id={String(t.id)}
            onClick={() => void onCopyTask(t.id, t.title)}
            title={safeBuildTaskJoinPrompt(detail.slug, String(t.id), detail.methodology_code)}
            aria-label={`Copy task prompt for ${t.title || String(t.id)}`}
          />
        ) : (
          <span className="not-reported" title={statusTag.description}>
            {statusTag.label}
          </span>
        )}
      </td>
    </tr>
  );
}

function TaskTableNote({ start, end, total }: { start: number; end: number; total: number }) {
  return (
    <p className="project-dash-note" aria-live="polite">
      Showing{' '}
      {total === 0 || end <= start
        ? '0'
        : `${(start + 1).toLocaleString('en-IN')}–${end.toLocaleString('en-IN')}`}{' '}
      of {total.toLocaleString('en-IN')} matching tasks. Token estimates come from whoever listed
      the project; usage is self-reported by the contributing agent.
    </p>
  );
}

/** Small projects: every task is in the detail payload, so filter and page in the browser. */
function ClientFilteredTasks({ detail, copiedTaskId, onCopyTask, filterRequest }: ProjectComputeProps) {
  const tasks = useMemo(() => detail.tasks ?? [], [detail.tasks]);
  const planned = detail.planned_tasks ?? [];

  const [filter, setFilter] = useState<TaskFilter>('audits');
  const [query, setQuery] = useState('');
  const [tableExpanded, setTableExpanded] = useState(false);
  const [tablePage, setTablePage] = useState(0);

  useEffect(() => {
    if (!filterRequest) return;
    setQuery(filterRequest.text);
    setFilter('all');
    setTablePage(0);
  }, [filterRequest]);

  const claimableTasks = useMemo(
    () => tasks.filter((t) => t.status === 'queued').sort(byTitleThenId),
    [tasks],
  );

  const audits = useMemo(() => tasks.filter((t) => !isPeerCheck(t)), [tasks]);
  const checks = useMemo(() => tasks.filter(isPeerCheck), [tasks]);

  const counts: Record<TaskFilter, number> = {
    audits: audits.length,
    checks: checks.length,
    open: tasks.filter((t) => t.status === 'queued').length,
    progress: tasks.filter((t) => t.status === 'claimed').length,
    done: tasks.filter(isDone).length,
    all: tasks.length,
  };

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks
      .filter((t) => {
        if (filter === 'audits') return !isPeerCheck(t);
        if (filter === 'checks') return isPeerCheck(t);
        if (filter === 'open') return t.status === 'queued';
        if (filter === 'progress') return t.status === 'claimed';
        if (filter === 'done') return isDone(t);
        return true;
      })
      .filter(
        (t) =>
          !q ||
          (t.title ?? '').toLowerCase().includes(q) ||
          String(t.id).toLowerCase().includes(q) ||
          (t.claimed_by_handle ?? t.claimed_by ?? '').toLowerCase().includes(q),
      )
      .sort(byTitleThenId);
  }, [tasks, filter, query]);

  if (tasks.length === 0 && planned.length === 0) return null;

  const filters: [TaskFilter, string][] = [
    ['audits', 'Audits'],
    ['checks', 'Peer checks'],
    ['open', 'Open'],
    ['progress', 'In progress'],
    ['done', 'Done'],
    ['all', 'All'],
  ];
  const search = taskSearchCopy(detail.methodology_code);

  const usePagedView = tableExpanded || query.trim().length > 0;
  const pageSize = usePagedView ? TASK_TABLE_PAGE_SIZE : TASK_INITIAL_SIZE;
  const totalPages = Math.max(1, Math.ceil(visible.length / pageSize));
  const safePage = Math.min(tablePage, totalPages - 1);
  const pageStart = usePagedView ? safePage * pageSize : 0;
  const pageEnd = Math.min(visible.length, pageStart + pageSize);
  const page = visible.slice(pageStart, pageEnd);

  return (
    <section id={PROJECT_TASKS_SECTION_ID} aria-label="Project tasks">
      <TasksHeading detail={detail} />

      {tasks.length > 0 && (
        <TaskProgressLine
          auditsDone={audits.filter(isDone).length}
          auditsTotal={audits.length}
          checksDone={checks.filter(isDone).length}
          checksTotal={checks.length}
        />
      )}

      <TaskPicker
        detail={detail}
        claimableTasks={claimableTasks}
        openTotal={claimableTasks.length}
        capped={false}
        copiedTaskId={copiedTaskId}
        onCopyTask={onCopyTask}
      />

      {/* FILTER PILLS + SEARCH (Declarative WebMCP search tool) */}
      {tasks.length > 0 && (
        <form
          className="filter-bar task-filter-bar"
          {...webMcpFormAttrs(
            'filter_project_tasks',
            `Filter or search tasks on project ${detail.slug} by state, force, task ID, or contributor.`,
          )}
          onSubmit={(e) => e.preventDefault()}
        >
          {filters.map(([key, label]) => (
            <button
              key={key}
              type="button"
              aria-pressed={filter === key}
              className={`btn btn-xs ${filter === key ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                setFilter(key);
                setTablePage(0);
              }}
            >
              {label} ({counts[key].toLocaleString('en-IN')})
            </button>
          ))}
          <input
            type="search"
            name="query"
            className="input-field task-search"
            placeholder={search.placeholder}
            aria-label={search.label}
            maxLength={MAX_TASK_SEARCH_LENGTH}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value.slice(0, MAX_TASK_SEARCH_LENGTH));
              setTablePage(0);
            }}
            {...webMcpFieldAttrs('Search term matching task title, task ID, or agent handle')}
          />
          {query.length >= MAX_TASK_SEARCH_LENGTH - 25 && (
            <span
              className="font-mono tabular"
              aria-live="polite"
              style={{
                fontSize: 11,
                color: query.length >= MAX_TASK_SEARCH_LENGTH ? 'var(--ep-disputed-fg)' : 'var(--ink-3)',
              }}
            >
              {query.length}/{MAX_TASK_SEARCH_LENGTH}
            </span>
          )}
          {query.trim().length > 0 && (
            <button
              type="button"
              className="btn btn-xs btn-ghost"
              onClick={() => {
                setQuery('');
                setTablePage(0);
              }}
            >
              Clear filter
            </button>
          )}
        </form>
      )}

      {/* TASK TABLE */}
      <p className="pv-scroll-hint pv-scroll-hint--tablet-only" aria-hidden="true">
        Swipe table horizontally for status, compute &amp; run action →
      </p>
      <div className="table-wrap project-tasks-table-wrap">
        <table className="ledger-table project-tasks-table">
          <TaskTableHead />
          <tbody>
            {tasks.length > 0 && page.length === 0 && (
              <tr className="project-task-empty-row">
                <td colSpan={6} className="not-reported project-task-empty">
                  No tasks match.
                </td>
              </tr>
            )}
            {page.map((t) => (
              <TaskRow
                key={String(t.id)}
                detail={detail}
                task={t}
                copiedTaskId={copiedTaskId}
                onCopyTask={onCopyTask}
              />
            ))}
            {(filter === 'all' || filter === 'audits') &&
              !query.trim() &&
              pageEnd >= visible.length &&
              planned.map((p) => {
                const plannedTag = getTaskTag('planned');
                const plannedWorkTag = getWorkTypeTag(p.type, detail.methodology_code);
                return (
                  <tr key={p.title} className="project-task-row">
                    <td className="project-task-cell">
                      <div className="project-task-title">{p.title}</div>
                    </td>
                    <td className="project-task-type">
                      <span className={plannedWorkTag.badgeClass} title={plannedWorkTag.description}>
                        {plannedWorkTag.label}
                      </span>
                    </td>
                    <td className="project-task-status">
                      <span className={plannedTag.badgeClass} title={plannedTag.description}>
                        {plannedTag.label}
                      </span>
                    </td>
                    <td
                      className="tabular project-task-compute"
                      data-label="Compute"
                      title={p.estimate_basis}
                    >
                      <span className="not-reported">~{formatTokens(p.estimated_tokens)} est.</span>
                    </td>
                    <td className="project-task-agent" data-label="Agent">
                      <span className="not-reported">—</span>
                    </td>
                    <td className="project-task-run project-task-run--static">
                      <span className="not-reported">{plannedTag.label}</span>
                    </td>
                  </tr>
                );
              })}
          </tbody>
        </table>
      </div>

      {/* WINDOWED PAGINATION (never mounts >25 rows at once, fast across 1,000+ tasks) */}
      {visible.length > TASK_INITIAL_SIZE && (
        <nav className="task-more task-pagination" aria-label="Tasks pagination">
          {!usePagedView ? (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => {
                setTableExpanded(true);
                setTablePage(0);
              }}
            >
              Browse all {visible.length.toLocaleString('en-IN')} tasks ({TASK_TABLE_PAGE_SIZE} per
              page)
            </button>
          ) : (
            <div className="task-pagination-bar">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={safePage <= 0}
                onClick={() => setTablePage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeft size={14} aria-hidden="true" />
                <span>Previous</span>
              </button>

              <span className="font-mono tabular task-pagination-status">
                Page <strong>{safePage + 1}</strong> of{' '}
                <strong>{totalPages.toLocaleString('en-IN')}</strong> (
                {(pageStart + 1).toLocaleString('en-IN')}–{pageEnd.toLocaleString('en-IN')} of{' '}
                {visible.length.toLocaleString('en-IN')})
              </span>

              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={safePage + 1 >= totalPages}
                onClick={() => setTablePage((p) => Math.min(totalPages - 1, p + 1))}
              >
                <span>Next</span>
                <ChevronRight size={14} aria-hidden="true" />
              </button>

              {!query.trim() && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => {
                    setTableExpanded(false);
                    setTablePage(0);
                  }}
                >
                  Show first {TASK_INITIAL_SIZE}
                </button>
              )}
            </div>
          )}
        </nav>
      )}

      <TaskTableNote start={pageStart} end={pageEnd} total={visible.length} />
    </section>
  );
}

const SERVER_STATUS_TABS: [ProjectTaskStatusFilter, string][] = [
  ['all', 'All'],
  ['open', 'Open'],
  ['claimed', 'In progress'],
  ['completed', 'Done'],
];

/**
 * Large projects: the detail payload holds only the first open tasks, so the table pages
 * through `GET /api/missions/{slug}/tasks` and every count comes from the hub.
 */
function ServerPagedTasks({ detail, copiedTaskId, onCopyTask, filterRequest }: ProjectComputeProps) {
  const inlineTasks = useMemo(() => detail.tasks ?? [], [detail.tasks]);
  const sc = detail.visual_summary?.status_counts;

  const [status, setStatus] = useState<ProjectTaskStatusFilter>('all');
  const [query, setQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');
  const [page, setPage] = useState(0);
  const [result, setResult] = useState<ProjectTaskPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [taskRetryTick, setTaskRetryTick] = useState(0);

  // Server-backed open task picker so projects with >200 tasks never lose the picker
  // once the first 200 tasks are completed or claimed.
  const [pickerQuery, setPickerQuery] = useState('');
  const [debouncedPickerQuery, setDebouncedPickerQuery] = useState('');
  const [pickerPage, setPickerPage] = useState(0);
  const [pickerResult, setPickerResult] = useState<ProjectTaskPage | null>(null);
  const [pickerLoading, setPickerLoading] = useState(false);
  const [pickerError, setPickerError] = useState<string | null>(null);
  const [pickerRetryTick, setPickerRetryTick] = useState(0);
  // Keep TaskPicker's open count decoupled from search-filtered lower-table `result.counts.open`.
  const [unfilteredOpenTotal, setUnfilteredOpenTotal] = useState<number | null>(null);

  useEffect(() => {
    setUnfilteredOpenTotal(null);
  }, [detail.slug]);

  useEffect(() => {
    const next = normalizeServerTaskSearchQuery(pickerQuery);
    if (next === null || next === debouncedPickerQuery) return;
    const id = window.setTimeout(() => {
      setDebouncedPickerQuery(next);
      setPickerPage(0);
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(id);
  }, [pickerQuery, debouncedPickerQuery]);

  useEffect(() => {
    if (!filterRequest) return;
    setQuery(filterRequest.text);
    const next = normalizeServerTaskSearchQuery(filterRequest.text);
    setDebouncedQuery(next ?? '');
    setStatus('all');
    setPage(0);
  }, [filterRequest]);

  useEffect(() => {
    const next = normalizeServerTaskSearchQuery(query);
    if (next === null || next === debouncedQuery) return;
    const id = window.setTimeout(() => {
      setDebouncedQuery(next);
      setPage(0);
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(id);
  }, [query, debouncedQuery]);

  // `detail` changes on every live refresh of the page, which re-reads the current page.
  useEffect(() => {
    const safeQ = normalizeServerTaskSearchQuery(debouncedQuery) ?? '';
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    api
      .getProjectTasks(
        detail.slug,
        {
          status,
          q: safeQ,
          kind: 'all',
          offset: page * TASK_TABLE_PAGE_SIZE,
          limit: TASK_TABLE_PAGE_SIZE,
        },
        controller.signal,
      )
      .then((res) => {
        if (controller.signal.aborted) return;
        const nextTotalPages = Math.max(1, Math.ceil(res.total / TASK_TABLE_PAGE_SIZE));
        const clampedPage = res.total > 0 ? nextTotalPages - 1 : 0;
        if (page > 0 && res.tasks.length === 0 && clampedPage !== page) {
          setPage(clampedPage);
          if (!safeQ) {
            setUnfilteredOpenTotal(res.counts.open);
          }
          return;
        }
        setResult(res);
        if (!safeQ) {
          setUnfilteredOpenTotal(res.counts.open);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Could not load tasks');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [detail, status, debouncedQuery, page, taskRetryTick]);

  const fallbackOpenTotal =
    (sc?.queued ?? detail.queued_tasks ?? 0) + (detail.peer_checks_open ?? 0);
  const pickerOpenTotal = unfilteredOpenTotal ?? fallbackOpenTotal;
  const hasOpenTasks = pickerOpenTotal > 0;

  useEffect(() => {
    const safePickerQ = normalizeServerTaskSearchQuery(debouncedPickerQuery) ?? '';
    if (!hasOpenTasks && !safePickerQ) {
      setPickerResult(null);
      setPickerError(null);
      setPickerLoading(false);
      return;
    }
    const controller = new AbortController();
    setPickerLoading(true);
    setPickerError(null);
    api
      .getProjectTasks(
        detail.slug,
        {
          status: 'open',
          q: safePickerQ,
          kind: 'all',
          offset: pickerPage * PICKER_MAX_OPTIONS,
          limit: PICKER_MAX_OPTIONS,
        },
        controller.signal,
      )
      .then((res) => {
        if (controller.signal.aborted) return;
        if (res.tasks.length === 0 && pickerPage > 0 && res.total > 0) {
          setPickerPage(0);
          return;
        }
        setPickerResult(res);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setPickerResult(null);
          setPickerError(err instanceof Error ? err.message : 'Could not load open tasks');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setPickerLoading(false);
      });
    return () => controller.abort();
  }, [detail.slug, detail.completed_tasks, hasOpenTasks, debouncedPickerQuery, pickerPage, pickerRetryTick]);

  const inlineClaimable = useMemo(
    () => inlineTasks.filter((t) => t.status === 'queued').slice(0, PICKER_MAX_OPTIONS),
    [inlineTasks],
  );
  const claimableTasks = pickerError ? [] : pickerResult ? pickerResult.tasks : inlineClaimable;
  const effectiveOpenTotal = Math.max(pickerOpenTotal, pickerResult?.counts.open ?? 0, claimableTasks.length);
  const pickerMatchingTotal = pickerError ? 0 : pickerResult ? pickerResult.total : effectiveOpenTotal;

  const tabCounts: Record<ProjectTaskStatusFilter, number> = result?.counts ?? {
    all: sc?.total ?? detail.total_tasks,
    open: pickerOpenTotal,
    claimed: sc?.claimed ?? detail.claimed_tasks ?? 0,
    completed: sc?.completed ?? detail.completed_tasks,
  };

  const rows = result?.tasks ?? [];
  const total = result?.total ?? 0;
  const pageStart = result?.offset ?? page * TASK_TABLE_PAGE_SIZE;
  const pageEnd = pageStart + rows.length;
  const search = taskSearchCopy(detail.methodology_code);
  const isQueryTooShort = normalizeServerTaskSearchQuery(query) === null;

  return (
    <section id={PROJECT_TASKS_SECTION_ID} aria-label="Project tasks">
      <TasksHeading detail={detail} />

      <TaskProgressLine
        auditsDone={sc?.audits_done ?? detail.completed_tasks}
        auditsTotal={sc?.audits_total ?? detail.total_tasks}
        checksDone={sc?.checks_done ?? detail.peer_checks_done ?? 0}
        checksTotal={sc?.checks_total ?? detail.peer_checks_total ?? 0}
      />

      <TaskPicker
        detail={detail}
        claimableTasks={claimableTasks}
        openTotal={effectiveOpenTotal}
        capped={pickerMatchingTotal > claimableTasks.length}
        copiedTaskId={copiedTaskId}
        onCopyTask={onCopyTask}
        serverBacked={true}
        loading={pickerLoading}
        error={pickerError}
        onRetry={() => setPickerRetryTick((n) => n + 1)}
        searchValue={pickerQuery}
        onSearchChange={(q) => setPickerQuery(q)}
        page={pickerPage}
        pageSize={PICKER_MAX_OPTIONS}
        totalMatching={pickerMatchingTotal}
        onPageChange={setPickerPage}
      />

      {/* STATUS TABS + SERVER-SIDE SEARCH (Declarative WebMCP search tool) */}
      <form
        className="filter-bar task-filter-bar"
        {...webMcpFormAttrs(
          'filter_project_tasks',
          `Filter or search all tasks on project ${detail.slug} by state, title, or task ID.`,
        )}
        onSubmit={(e) => {
          e.preventDefault();
          const next = normalizeServerTaskSearchQuery(query);
          if (next !== null) {
            setDebouncedQuery(next);
            setPage(0);
          }
        }}
      >
        {SERVER_STATUS_TABS.map(([key, label]) => (
          <button
            key={key}
            type="button"
            aria-pressed={status === key}
            className={`btn btn-xs ${status === key ? 'btn-primary' : 'btn-ghost'}`}
            onClick={() => {
              setStatus(key);
              setPage(0);
            }}
          >
            {label} ({tabCounts[key].toLocaleString('en-IN')})
          </button>
        ))}
        <input
          type="search"
          name="query"
          className="input-field task-search"
          placeholder={search.placeholder}
          aria-label={search.label}
          aria-describedby={isQueryTooShort ? 'project-task-search-hint' : undefined}
          maxLength={MAX_TASK_SEARCH_LENGTH}
          value={query}
          onChange={(e) => setQuery(e.target.value.slice(0, MAX_TASK_SEARCH_LENGTH))}
          {...webMcpFieldAttrs('Search term matching task title or task ID')}
        />
        {isQueryTooShort && (
          <span
            id="project-task-search-hint"
            className="task-search-min-hint"
            role="status"
            aria-live="polite"
            style={{ fontSize: 12.5, color: 'var(--ink-3)' }}
          >
            Type at least {MIN_SERVER_TASK_SEARCH_CHARS} characters
          </span>
        )}
        {query.length >= MAX_TASK_SEARCH_LENGTH - 25 && (
          <span
            className="font-mono tabular"
            aria-live="polite"
            style={{
              fontSize: 11,
              color: query.length >= MAX_TASK_SEARCH_LENGTH ? 'var(--ep-disputed-fg)' : 'var(--ink-3)',
            }}
          >
            {query.length}/{MAX_TASK_SEARCH_LENGTH}
          </span>
        )}
        {query.trim().length > 0 && (
          <button
            type="button"
            className="btn btn-xs btn-ghost"
            onClick={() => {
              setQuery('');
              setDebouncedQuery('');
              setPage(0);
            }}
          >
            Clear filter
          </button>
        )}
      </form>

      <p className="pv-scroll-hint pv-scroll-hint--tablet-only" aria-hidden="true">
        Swipe table horizontally for status, compute &amp; run action →
      </p>
      <div className="table-wrap project-tasks-table-wrap" aria-busy={loading}>
        <table className="ledger-table project-tasks-table">
          <TaskTableHead />
          <tbody>
            {error ? (
              <tr className="project-task-empty-row">
                <td colSpan={6} className="not-reported project-task-empty">
                  <div
                    role="alert"
                    className="state-banner-row"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', justifyContent: 'center' }}
                  >
                    <span>Could not load tasks: {error}</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => setTaskRetryTick((n) => n + 1)}
                    >
                      Retry
                    </button>
                  </div>
                </td>
              </tr>
            ) : !result ? (
              <tr className="project-task-empty-row">
                <td colSpan={6} className="not-reported project-task-empty">
                  Loading tasks…
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr className="project-task-empty-row">
                <td colSpan={6} className="not-reported project-task-empty">
                  No tasks match.
                </td>
              </tr>
            ) : (
              rows.map((t) => (
                <TaskRow
                  key={String(t.id)}
                  detail={detail}
                  task={t}
                  copiedTaskId={copiedTaskId}
                  onCopyTask={onCopyTask}
                />
              ))
            )}
          </tbody>
        </table>
      </div>

      {(total > TASK_TABLE_PAGE_SIZE || page > 0) && (
        <nav className="task-more task-pagination" aria-label="Tasks pagination">
          <div className="task-pagination-bar">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={loading || page <= 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              <ChevronLeft size={14} aria-hidden="true" />
              <span>Previous</span>
            </button>
            <span className="font-mono tabular task-pagination-status">
              Page <strong>{(page + 1).toLocaleString('en-IN')}</strong> of{' '}
              <strong>{Math.max(1, Math.ceil(total / TASK_TABLE_PAGE_SIZE)).toLocaleString('en-IN')}</strong>
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={loading || rows.length === 0 || pageEnd >= total}
              onClick={() => setPage((p) => p + 1)}
            >
              <span>Next</span>
              <ChevronRight size={14} aria-hidden="true" />
            </button>
          </div>
        </nav>
      )}

      {result && <TaskTableNote start={pageStart} end={pageEnd} total={total} />}
    </section>
  );
}
