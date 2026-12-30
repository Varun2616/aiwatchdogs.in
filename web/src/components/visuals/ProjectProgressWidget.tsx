import { Check, Copy } from 'lucide-react';
import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import { FREQUENCY_LABELS, isRecurringAudit } from '../../lib/schedule';
import { TASK_TAGS, WORK_TYPE_TAGS, getTaskTag } from '../../lib/tags';
import { computeProjectProgress, formatPerReviewPct, formatProgressPct } from '../../lib/progress';
import type { MissionTask } from '../../types';
import {
  STATUS_META,
  calcPct,
  fmtCount,
  fmtPct,
  safeNum,
  buildDashedArcArray,
  classifyTaskStatus,
} from './shared';
import type { ProjectProgressWidgetProps, StatusBucket } from './shared';

/* ============================================================================
   2. PROJECT PROGRESS WIDGET (Top-of-project Donut + Interactive Task Mosaic)
   ============================================================================ */

const MOSAIC_PAGE_SIZE = 100;

export function ProjectProgressWidget({
  mission,
  visualSummary,
  tasks,
  onCopyTaskPrompt,
}: ProjectProgressWidgetProps) {
  const [bucketState, setBucketState] = useState<{
    pinned: StatusBucket | null;
    hovered: StatusBucket | null;
  }>({ pinned: null, hovered: null });
  const pinnedBucket = bucketState.pinned;
  const activeBucket = bucketState.hovered ?? bucketState.pinned;
  const [hoveredTileIdx, setHoveredTileIdx] = useState<number | null>(null);
  const [copiedTaskId, setCopiedTaskId] = useState<string | null>(null);
  const [mosaicPage, setMosaicPage] = useState(0);
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const activeSlugRef = useRef(mission.slug);
  activeSlugRef.current = mission.slug;
  const donutTooltipId = useId();
  const mosaicTooltipId = useId();

  const setHoveredBucket = (key: StatusBucket | null) => {
    setBucketState((prev) => (prev.hovered === key ? prev : { ...prev, hovered: key }));
  };

  const clearBucketSelection = () => {
    setBucketState((prev) =>
      prev.pinned === null && prev.hovered === null ? prev : { pinned: null, hovered: null },
    );
  };

  const togglePinnedBucket = (key: StatusBucket) => {
    setBucketState((prev) =>
      prev.pinned === key
        ? { pinned: null, hovered: null }
        : { ...prev, pinned: key },
    );
  };

  useEffect(() => {
    setMosaicPage(0);
    setHoveredTileIdx(null);
    setCopiedTaskId(null);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    setBucketState({ pinned: null, hovered: null });
  }, [mission.slug]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  // A large project's detail payload carries only its first open tasks, so the mosaic shows
  // those and every count comes from the hub's SQL status counts instead of `tasks`.
  const truncated = Boolean(mission.tasks_truncated);

  // Primary audit tasks for the mosaic grid (excluding peer_verify/verify_lead unless only peer checks exist)
  const { mosaicTasks, showingOpenOnly } = useMemo(() => {
    const primary = tasks.filter(
      (t) => t.task_type !== 'peer_verify' && t.task_type !== 'verify_lead',
    );
    const pool = primary.length > 0 ? primary : tasks;
    if (!truncated) return { mosaicTasks: pool, showingOpenOnly: false };
    const open = pool.filter((t) => t.status === 'queued');
    if (open.length > 0) {
      return { mosaicTasks: open.slice(0, MOSAIC_PAGE_SIZE * 2), showingOpenOnly: true };
    }
    return { mosaicTasks: pool.slice(0, MOSAIC_PAGE_SIZE * 2), showingOpenOnly: false };
  }, [tasks, truncated]);

  const counts = useMemo(() => {
    const sc = visualSummary?.status_counts;
    let base: {
      completed: number;
      claimed: number;
      queued: number;
      waiting: number;
      planned: number;
      total: number;
      auditsDone: number;
      auditsTotal: number;
      checksDone: number;
      checksTotal: number;
      checksOpen: number;
    };

    if (sc && safeNum(sc.total, 0) > 0) {
      const scTotal = Math.max(0, safeNum(sc.total, 0));
      const scCompleted = Math.max(0, safeNum(sc.completed, 0));
      const scClaimed = Math.max(0, safeNum(sc.claimed, 0));
      const scQueued = Math.max(0, safeNum(sc.queued, 0));
      const scPlanned = Math.max(0, safeNum(sc.planned, 0));
      const scAuditsDone = Math.max(0, safeNum(sc.audits_done, scCompleted));
      const scAuditsTotal = Math.max(0, safeNum(sc.audits_total, scTotal));
      const scChecksDone = Math.max(0, safeNum(sc.checks_done, 0));
      const scChecksTotal = Math.max(0, safeNum(sc.checks_total, 0));
      const checksOpen =
        mission.peer_checks_open != null && Number.isFinite(Number(mission.peer_checks_open))
          ? Math.max(0, Number(mission.peer_checks_open))
          : Math.max(0, scChecksTotal - scChecksDone);
      const primaryRemainder = Math.max(
        0,
        scTotal - scCompleted - scClaimed - scQueued,
      );
      const rawWaiting = Math.max(0, safeNum(sc.waiting, 0));
      const isPeerVerifyWaitingLeak =
        rawWaiting > 0 &&
        rawWaiting > primaryRemainder &&
        (checksOpen > 0 || safeNum(sc.reviews_remaining ?? mission.reviews_remaining, 0) > 0);
      const primaryWaiting = isPeerVerifyWaitingLeak
        ? 0
        : Math.min(rawWaiting, primaryRemainder);
      base = {
        completed: scCompleted,
        claimed: scClaimed,
        queued: scQueued,
        waiting: primaryWaiting,
        planned: scPlanned,
        total: scTotal,
        auditsDone: scAuditsDone,
        auditsTotal: scAuditsTotal,
        checksDone: scChecksDone,
        checksTotal: scChecksTotal,
        checksOpen,
      };
    } else if (!truncated && mosaicTasks.length > 0) {
      let completedCount = 0;
      let claimedCount = 0;
      let queuedCount = 0;
      let waitingCount = 0;
      for (const t of mosaicTasks) {
        const b = classifyTaskStatus(t);
        if (b === 'completed') completedCount += 1;
        else if (b === 'claimed') claimedCount += 1;
        else if (b === 'queued') queuedCount += 1;
        else waitingCount += 1;
      }
      const totalCount = mosaicTasks.length;
      const peerChecks = tasks.filter(
        (t) => t.task_type === 'peer_verify' || t.task_type === 'verify_lead',
      );
      const peerDone = peerChecks.filter(
        (t) => t.status === 'completed' || t.status === 'settled',
      ).length;
      const peerOpen = peerChecks.filter(
        (t) => t.status === 'queued' || t.status === 'claimed',
      ).length;
      base = {
        completed: completedCount,
        claimed: claimedCount,
        queued: queuedCount,
        waiting: waitingCount,
        planned: mission.planned_tasks?.length ?? 0,
        total: totalCount,
        auditsDone: completedCount,
        auditsTotal: totalCount,
        checksDone: peerDone,
        checksTotal: peerChecks.length,
        checksOpen: peerOpen,
      };
    } else {
      const totalCount = Math.max(0, mission.total_tasks || 0);
      const completedCount = Math.min(totalCount, mission.completed_tasks || 0);
      const claimedCount = Math.min(totalCount - completedCount, Math.max(0, mission.claimed_tasks ?? 0));
      const queuedCount = Math.max(0, totalCount - completedCount - claimedCount);
      base = {
        completed: completedCount,
        claimed: claimedCount,
        queued: queuedCount,
        waiting: 0,
        planned: mission.planned_tasks?.length ?? 0,
        total: totalCount,
        auditsDone: completedCount,
        auditsTotal: totalCount,
        checksDone: mission.peer_checks_done ?? 0,
        checksTotal: mission.peer_checks_total ?? 0,
        checksOpen: mission.peer_checks_open ?? 0,
      };
    }

    const progress = computeProjectProgress({
      completed: base.completed,
      total: base.total,
      verified: mission.verified_findings_count,
      peerReview: mission.peer_review_count,
      reviewsRequired: sc?.reviews_required ?? mission.reviews_required,
      reviewsDone: sc?.reviews_done ?? mission.reviews_done,
      reviewsRemaining: sc?.reviews_remaining ?? mission.reviews_remaining,
      requiredReviews: sc?.required_reviews ?? mission.required_reviews,
      peerChecksTotal: base.checksTotal,
      peerChecksDone: base.checksDone,
      peerChecksOpen: base.checksOpen,
    });

    return {
      ...base,
      pctComplete: progress.pctComplete,
      progress,
    };
  }, [visualSummary, truncated, mosaicTasks, tasks, mission]);

  const segments = useMemo(() => {
    const order: StatusBucket[] = ['completed', 'review', 'claimed', 'queued', 'waiting'];
    const raw: Array<{ key: StatusBucket; count: number; pct: number }> = order.map((key) => {
      if (key === 'completed') {
        return { key, count: counts.completed, pct: counts.progress.pctComplete };
      }
      if (key === 'review') {
        return {
          key,
          count: counts.progress.reviewsRemaining,
          pct: counts.progress.reviewRemainingPct,
        };
      }
      const count = counts[key];
      return { key, count, pct: calcPct(count, counts.total) };
    });

    const radius = 74;
    const circumference = 2 * Math.PI * radius;
    const activeTotalPct = raw.reduce((sum, s) => sum + (s.pct > 0 ? s.pct : 0), 0);
    let cumulative = 0;

    return raw.map((seg) => {
      const normalizedShare = activeTotalPct > 0 ? seg.pct / activeTotalPct : 0;
      const arcLength = counts.total > 0 && seg.pct > 0 ? normalizedShare * circumference : 0;
      const dashOffset = -cumulative;
      cumulative += arcLength;
      return {
        ...seg,
        ...STATUS_META[seg.key],
        arcLength,
        dashOffset,
        circumference,
      };
    });
  }, [counts]);

  const activeSeg = activeBucket
    ? segments.find((s) => s.key === activeBucket) ?? null
    : null;
  const recurring = isRecurringAudit(mission);
  const recurringCaughtUp = recurring && !counts.progress.hasIncompleteWork;
  const freqLabel =
    mission.audit_frequency && mission.audit_frequency !== 'one_time'
      ? FREQUENCY_LABELS[mission.audit_frequency]
      : '';
  const freqWord = freqLabel.toLowerCase();
  const displayOverallPct = formatProgressPct(
    counts.progress.progressPct,
    counts.progress.hasIncompleteWork,
  );
  const perReviewLabel = formatPerReviewPct(counts.progress.perReviewPct);
  const visibleSegmentCount = segments.filter((s) => s.pct > 0).length;

  const mosaicPageCount = Math.max(1, Math.ceil(mosaicTasks.length / MOSAIC_PAGE_SIZE));
  const safeMosaicPage = Math.min(mosaicPage, mosaicPageCount - 1);
  const mosaicStart = mosaicTasks.length > 120 ? safeMosaicPage * MOSAIC_PAGE_SIZE : 0;
  const mosaicEnd =
    mosaicTasks.length > 120
      ? Math.min(mosaicTasks.length, mosaicStart + MOSAIC_PAGE_SIZE)
      : mosaicTasks.length;
  const visibleMosaicTasks = useMemo(
    () => mosaicTasks.slice(mosaicStart, mosaicEnd),
    [mosaicTasks, mosaicStart, mosaicEnd],
  );

  const hoveredTile = hoveredTileIdx !== null ? mosaicTasks[hoveredTileIdx] ?? null : null;
  const hoveredTileBucket = hoveredTile ? classifyTaskStatus(hoveredTile) : null;
  const hoveredTileTag = hoveredTile
    ? getTaskTag(hoveredTile.status, hoveredTileBucket === 'waiting')
    : null;
  // Each tile's share of the whole project, not of the tiles on screen.
  const projectTaskTotal = truncated ? counts.auditsTotal || counts.total : mosaicTasks.length;
  const tileWeightPct = projectTaskTotal > 0 ? 100 / projectTaskTotal : 0;

  const visibleMosaicPageIndices = useMemo(() => {
    if (mosaicPageCount <= 9) {
      return Array.from({ length: mosaicPageCount }, (_, i) => i);
    }
    const pages = new Set<number>([0, mosaicPageCount - 1]);
    for (let i = safeMosaicPage - 2; i <= safeMosaicPage + 2; i += 1) {
      if (i >= 0 && i < mosaicPageCount) pages.add(i);
    }
    return Array.from(pages).sort((a, b) => a - b);
  }, [mosaicPageCount, safeMosaicPage]);

  const handleTileClick = (task: MissionTask, bucket: StatusBucket, globalIdx: number) => {
    setHoveredTileIdx((prev) => (bucket !== 'queued' && prev === globalIdx ? null : globalIdx));
    if (bucket !== 'queued' || !onCopyTaskPrompt) return;
    const slugAtClick = mission.slug;
    const idStr = String(task.id);
    const markCopied = () => {
      if (!mountedRef.current || activeSlugRef.current !== slugAtClick) return;
      setCopiedTaskId(idStr);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        if (!mountedRef.current) return;
        setCopiedTaskId(null);
        copyTimerRef.current = null;
      }, 2000);
    };
    const result = onCopyTaskPrompt(task);
    if (result && typeof (result as PromiseLike<boolean | void>).then === 'function') {
      Promise.resolve(result).then((ok) => {
        if (ok !== false) markCopied();
      });
    } else if (result !== false) {
      markCopied();
    }
  };

  return (
    <section
      className="card card-pad pv-progress-widget"
      aria-label="Project progress overview"
    >
      <div className="pv-progress-grid">
        {/* LEFT: Interactive SVG Donut */}
        <div className="pv-donut-panel">
          <div className="pv-panel-head">
            <span className="kicker">{recurring ? 'Work so far' : 'Completion breakdown'}</span>
            <span className="pv-count-pill tabular">
              {recurringCaughtUp
                ? `${counts.completed.toLocaleString('en-IN')} checked`
                : `${counts.completed.toLocaleString('en-IN')} / ${counts.total.toLocaleString('en-IN')}`}
            </span>
          </div>

          <div
            className="pv-donut-stage"
            onMouseLeave={() => setHoveredBucket(null)}
          >
            {activeSeg ? (
              <div id={donutTooltipId} className="pv-tooltip pv-tooltip--donut" role="tooltip">
                <strong>
                  {recurringCaughtUp && activeSeg.key === 'completed' ? 'Checked so far' : activeSeg.label}:
                </strong>{' '}
                <span className="tabular">
                  {activeSeg.key === 'review'
                    ? `${counts.progress.reviewsRemaining.toLocaleString('en-IN')} / ${counts.progress.reviewsRequired.toLocaleString('en-IN')} left (${fmtPct(activeSeg.pct)} · ${perReviewLabel} per review)`
                    : recurringCaughtUp && activeSeg.key === 'completed'
                      ? `${counts.completed.toLocaleString('en-IN')} ${counts.completed === 1 ? 'check' : 'checks'} completed so far (repeats ${freqWord})`
                      : activeSeg.key === 'completed' && counts.progress.hasReviewPhase
                        ? `${counts.completed.toLocaleString('en-IN')}/${counts.total.toLocaleString('en-IN')} tasks (${fmtPct(counts.progress.taskProgressPct)}) + ${counts.progress.reviewsDone.toLocaleString('en-IN')}/${counts.progress.reviewsRequired.toLocaleString('en-IN')} reviews (${fmtPct(counts.progress.reviewProgressPct)})`
                        : `${activeSeg.count.toLocaleString('en-IN')} / ${counts.total.toLocaleString('en-IN')} (${fmtPct(activeSeg.pct)})`}
                </span>
              </div>
            ) : null}

            <svg
              className="pv-donut-svg"
              viewBox="0 0 196 196"
              width="196"
              height="196"
              role="group"
              aria-label={
                recurringCaughtUp
                  ? `Project progress chart: Up to date — ongoing ${freqWord} audit (${counts.completed} checks completed so far)`
                  : `Project progress chart: ${displayOverallPct} ${recurring ? 'of tasks so far' : TASK_TAGS.done.label} (${counts.completed} of ${counts.total} tasks${counts.progress.hasReviewPhase ? `, ${counts.progress.reviewsDone} of ${counts.progress.reviewsRequired} independent reviews` : ''})`
              }
            >
              <circle
                cx="98"
                cy="98"
                r="74"
                fill="none"
                stroke="var(--sunk)"
                strokeWidth="22"
              />
              <g transform="rotate(-90 98 98)">
                {segments.map((seg) => {
                  if (seg.pct <= 0) return null;
                  const isActive = activeBucket === seg.key;
                  const isDimmed = activeBucket !== null && !isActive;
                  const strokeGap = visibleSegmentCount > 1 ? 1.5 : 0;
                  const visibleArc = Math.max(1.5, seg.arcLength - strokeGap);
                  const dashArray =
                    recurringCaughtUp && seg.key === 'completed'
                      ? buildDashedArcArray(seg.circumference * 0.88, seg.circumference, 14, 7)
                      : seg.dashed
                        ? buildDashedArcArray(visibleArc, seg.circumference)
                        : `${visibleArc.toFixed(2)} ${Math.max(0, seg.circumference - visibleArc).toFixed(2)}`;
                  return (
                    <circle
                      key={seg.key}
                      cx="98"
                      cy="98"
                      r="74"
                      fill="none"
                      stroke={seg.color}
                      strokeWidth={isActive ? 26 : 22}
                      strokeDasharray={dashArray}
                      strokeDashoffset={seg.dashOffset}
                      className={`pv-donut-arc${isActive ? ' is-active' : ''}${isDimmed ? ' is-dimmed' : ''}`}
                      tabIndex={0}
                      role="button"
                      aria-pressed={pinnedBucket === seg.key}
                      aria-describedby={activeSeg?.key === seg.key ? donutTooltipId : undefined}
                      aria-label={
                        seg.key === 'review'
                          ? `${seg.label}: ${counts.progress.reviewsRemaining} of ${counts.progress.reviewsRequired} independent reviews remaining (${fmtPct(seg.pct)})`
                          : recurringCaughtUp && seg.key === 'completed'
                            ? `Checked so far: ${seg.count} checks completed in ongoing ${freqWord} audit`
                            : `${seg.label}: ${seg.count} of ${counts.total} (${fmtPct(seg.pct)})`
                      }
                      onPointerEnter={(e) => {
                        if (e.pointerType === 'mouse') setHoveredBucket(seg.key);
                      }}
                      onClick={() => togglePinnedBucket(seg.key)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          togglePinnedBucket(seg.key);
                        } else if (e.key === 'Escape') {
                          clearBucketSelection();
                        }
                      }}
                      onFocus={() => setHoveredBucket(seg.key)}
                      onBlur={() => setHoveredBucket(null)}
                    />
                  );
                })}
              </g>
            </svg>

            <div className="pv-donut-center" aria-live="polite">
              {recurringCaughtUp && (!activeSeg || activeSeg.key === 'completed') ? (
                <>
                  <span className="pv-donut-pct pv-donut-pct--ongoing">
                    {activeSeg ? counts.completed.toLocaleString('en-IN') : 'Up to date'}
                  </span>
                  <span className="pv-donut-lbl">
                    {activeSeg ? 'Checked so far' : freqLabel ? `${freqLabel} audit` : 'Ongoing audit'}
                  </span>
                </>
              ) : (
                <>
                  <span className="pv-donut-pct tabular">
                    {activeSeg
                      ? activeSeg.key === 'completed'
                        ? displayOverallPct
                        : fmtPct(activeSeg.pct)
                      : displayOverallPct}
                  </span>
                  <span className="pv-donut-lbl">
                    {activeSeg ? activeSeg.label : recurring ? 'So far' : TASK_TAGS.done.label}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="pv-donut-caption" aria-live="polite">
            <span className="pv-donut-sub tabular">
              {activeSeg
                ? activeSeg.key === 'review'
                  ? `${counts.progress.reviewsRemaining.toLocaleString('en-IN')} / ${counts.progress.reviewsRequired.toLocaleString('en-IN')} left`
                  : recurringCaughtUp && activeSeg.key === 'completed'
                    ? `${counts.completed.toLocaleString('en-IN')} ${counts.completed === 1 ? 'check' : 'checks'} completed so far`
                    : `${activeSeg.count.toLocaleString('en-IN')} / ${counts.total.toLocaleString('en-IN')}`
                : recurringCaughtUp
                  ? `${counts.completed.toLocaleString('en-IN')} ${counts.completed === 1 ? 'check' : 'checks'} done so far · repeats ${freqWord}`
                  : `${counts.completed.toLocaleString('en-IN')} / ${counts.total.toLocaleString('en-IN')} ${recurring ? 'tasks so far' : 'tasks'}`}
            </span>
            {!activeSeg && counts.progress.hasReviewPhase ? (
              <span className="pv-donut-sub pv-donut-sub--reviews tabular">
                {counts.progress.reviewsDone.toLocaleString('en-IN')}/
                {counts.progress.reviewsRequired.toLocaleString('en-IN')} reviews
              </span>
            ) : null}
          </div>

          <div className="pv-legend-list" role="group" aria-label="Task status breakdown">
            {segments
              .filter(
                (s) =>
                  (s.key !== 'waiting' || s.count > 0) &&
                  (s.key !== 'review' || s.pct > 0 || counts.progress.hasReviewsRemaining),
              )
              .map((seg) => {
                const isActive = activeBucket === seg.key;
                return (
                  <button
                    key={seg.key}
                    type="button"
                    aria-pressed={pinnedBucket === seg.key}
                    aria-describedby={activeSeg?.key === seg.key ? donutTooltipId : undefined}
                    className={`pv-legend-item${isActive ? ' is-active' : ''}`}
                    onPointerEnter={(e) => {
                      if (e.pointerType === 'mouse') setHoveredBucket(seg.key);
                    }}
                    onPointerLeave={(e) => {
                      if (e.pointerType === 'mouse') setHoveredBucket(null);
                    }}
                    onClick={() => togglePinnedBucket(seg.key)}
                    onKeyDown={(e) => {
                      if (e.key === 'Escape') {
                        clearBucketSelection();
                      }
                    }}
                    onFocus={() => setHoveredBucket(seg.key)}
                    onBlur={() => setHoveredBucket(null)}
                  >
                    <span
                      className={`pv-swatch pv-swatch--${seg.key}`}
                      aria-hidden="true"
                    />
                    <span className="pv-legend-name">
                      {seg.key === 'review'
                        ? 'Reviews left'
                        : recurringCaughtUp && seg.key === 'completed'
                          ? 'Checked so far'
                          : seg.label}
                    </span>
                    <span className="pv-legend-val tabular">
                      {seg.key === 'review'
                        ? `${counts.progress.reviewsRemaining.toLocaleString('en-IN')} · ${fmtPct(seg.pct)}`
                        : recurringCaughtUp
                          ? seg.count.toLocaleString('en-IN')
                          : `${seg.count.toLocaleString('en-IN')} · ${seg.key === 'completed' ? displayOverallPct : fmtPct(seg.pct)}`}
                    </span>
                  </button>
                );
              })}
          </div>

          {recurring ? (
            <p className="pv-weight-note">
              Repeats {freqWord} as new public records arrive — ongoing audits stay open for future updates.
            </p>
          ) : null}

          {counts.progress.hasReviewPhase ? (
            <p className="pv-weight-note tabular">
              {counts.progress.taskWeightPct}% tasks + {counts.progress.reviewWeightPct}% reviews (
              {perReviewLabel} × {counts.progress.requiredReviews} independent reviews)
            </p>
          ) : null}
        </div>

        {/* RIGHT: Interactive Task Mosaic Grid */}
        <div className="pv-mosaic-panel">
          <div className="pv-panel-head">
            <div>
              <span className="kicker">
                {truncated
                  ? showingOpenOnly
                    ? `Task mosaic · first ${mosaicTasks.length.toLocaleString('en-IN')} open tasks`
                    : `Task mosaic · first ${mosaicTasks.length.toLocaleString('en-IN')} tasks`
                  : 'Task progress mosaic'}
              </span>
              <p className="pv-mosaic-hint">
                {truncated
                  ? `${counts.total.toLocaleString('en-IN')} tasks in all; the table below searches every one. `
                  : ''}
                Inspect any tile for details
                {onCopyTaskPrompt ? ' · select an open tile to copy its 1-line prompt' : ''}.
              </p>
            </div>
            <div className="pv-mosaic-badges">
              {copiedTaskId ? (
                <span className="pv-copied-pill" role="status" aria-live="polite">
                  <Check size={12} />
                  Copied 1-line prompt!
                </span>
              ) : null}
              {counts.checksTotal > 0 ? (
                <span className={`${WORK_TYPE_TAGS.peer_check.badgeClass} tabular`}>
                  {WORK_TYPE_TAGS.peer_check.label}: {fmtCount(counts.checksDone)}/{fmtCount(counts.checksTotal)}
                </span>
              ) : null}
              {counts.planned > 0 ? (
                <span className={`${TASK_TAGS.planned.badgeClass} tabular`}>
                  +{fmtCount(counts.planned)} {TASK_TAGS.planned.label}
                </span>
              ) : null}
            </div>
          </div>

          {mosaicTasks.length > 0 ? (
            <div
              className="pv-mosaic-wrap"
              onMouseLeave={() => setHoveredTileIdx(null)}
            >
              {mosaicTasks.length > 120 ? (
                <div className="pv-mosaic-pager" role="navigation" aria-label="Task mosaic blocks">
                  <span className="pv-mosaic-pager-label tabular">
                    {showingOpenOnly ? 'Open tasks' : 'Tasks'} {(mosaicStart + 1).toLocaleString('en-IN')}–
                    {mosaicEnd.toLocaleString('en-IN')} of{' '}
                    {mosaicTasks.length.toLocaleString('en-IN')}
                    {truncated ? ' shown' : ''}
                  </span>
                  <div className="pv-mosaic-blocks">
                    {visibleMosaicPageIndices.map((pageIdx, pos) => {
                      const prevIdx = pos > 0 ? visibleMosaicPageIndices[pos - 1] : null;
                      const showGap = prevIdx !== null && pageIdx - prevIdx > 1;
                      const from = pageIdx * MOSAIC_PAGE_SIZE + 1;
                      const to = Math.min(mosaicTasks.length, (pageIdx + 1) * MOSAIC_PAGE_SIZE);
                      const isCurrent = pageIdx === safeMosaicPage;
                      return (
                        <span key={pageIdx} style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          {showGap ? (
                            <span className="pv-mosaic-pager-gap" aria-hidden="true">
                              …
                            </span>
                          ) : null}
                          <button
                            type="button"
                            className={`pv-mosaic-block-btn tabular${isCurrent ? ' is-active' : ''}`}
                            aria-current={isCurrent ? 'page' : undefined}
                            onClick={() => {
                              setMosaicPage(pageIdx);
                              setHoveredTileIdx(null);
                            }}
                          >
                            {fmtCount(from)}–{fmtCount(to)}
                          </button>
                        </span>
                      );
                    })}
                  </div>
                </div>
              ) : null}

              <div
                className="pv-mosaic-grid"
                role="group"
                aria-label={
                  truncated
                    ? showingOpenOnly
                      ? `First ${mosaicTasks.length} open tasks of ${counts.total}`
                      : `First ${mosaicTasks.length} tasks of ${counts.total}`
                    : `${mosaicTasks.length} project tasks`
                }
              >
                {visibleMosaicTasks.map((task, localIdx) => {
                  const globalIdx = mosaicStart + localIdx;
                  const bucket = classifyTaskStatus(task);
                  const taskTag = getTaskTag(task.status, bucket === 'waiting');
                  const isOpen = bucket === 'queued';
                  const isCopied = copiedTaskId === String(task.id);
                  const isHovered = hoveredTileIdx === globalIdx;
                  const isBucketFiltered =
                    activeBucket !== null && activeBucket !== 'review' && activeBucket !== bucket;
                  const contributor = task.claimed_by_handle || task.claimed_by;

                  return (
                    <button
                      key={task.id}
                      type="button"
                      className={`pv-tile pv-tile--${bucket}${isHovered ? ' is-hovered' : ''}${isBucketFiltered ? ' is-dimmed' : ''}${isCopied ? ' is-copied' : ''}`}
                      onMouseEnter={() => setHoveredTileIdx(globalIdx)}
                      onFocus={() => setHoveredTileIdx(globalIdx)}
                      onKeyDown={(e) => {
                        if (e.key === 'Escape') setHoveredTileIdx(null);
                      }}
                      onClick={() => handleTileClick(task, bucket, globalIdx)}
                      aria-describedby={isHovered ? mosaicTooltipId : undefined}
                      aria-label={`${task.title || `Task ${globalIdx + 1}`}: ${taskTag.label}${recurring ? '' : `, ${fmtPct(tileWeightPct)} of project`}${contributor ? `, by @${contributor}` : ''}${isOpen && onCopyTaskPrompt ? '. Select to copy 1-line prompt' : ''}`}
                    >
                      {isCopied ? <Check size={11} aria-hidden="true" /> : null}
                    </button>
                  );
                })}
              </div>

              {/* Floating hover tooltip + persistent inspector */}
              {hoveredTile && hoveredTileBucket && hoveredTileTag ? (
                <div id={mosaicTooltipId} className="pv-tooltip pv-tooltip--mosaic" role="tooltip">
                  <div className="pv-tooltip-title">
                    {hoveredTile.title || `Task ${String(hoveredTile.id)}`}
                  </div>
                  <div className="pv-tooltip-row tabular">
                    <strong>{hoveredTileTag.label}</strong>
                    <span>·</span>
                    <span>
                      {recurring
                        ? `Check ${((hoveredTileIdx ?? 0) + 1).toLocaleString('en-IN')} of ${projectTaskTotal.toLocaleString('en-IN')}`
                        : `1 / ${projectTaskTotal.toLocaleString('en-IN')} (${fmtPct(tileWeightPct)})`}
                    </span>
                    {hoveredTile.claimed_by_handle || hoveredTile.claimed_by ? (
                      <>
                        <span>·</span>
                        <span>@{hoveredTile.claimed_by_handle || hoveredTile.claimed_by}</span>
                      </>
                    ) : null}
                  </div>
                  {hoveredTileBucket === 'queued' && onCopyTaskPrompt ? (
                    <div className="pv-tooltip-hint">Select tile to copy 1-line prompt</div>
                  ) : null}
                </div>
              ) : null}

              <div
                className={`pv-mosaic-inspector${hoveredTile ? ' is-active' : ''}`}
                role="status"
                aria-live="polite"
              >
                {hoveredTile && hoveredTileBucket && hoveredTileTag ? (
                  <>
                    <div className="pv-inspector-top">
                      <span
                        className={`pv-swatch pv-swatch--${hoveredTileBucket}`}
                        aria-hidden="true"
                      />
                      <span className="pv-inspector-title">
                        {hoveredTile.title || `Task ${String(hoveredTile.id)}`}
                      </span>
                    </div>
                    <div className="pv-inspector-meta tabular">
                      <span className={hoveredTileTag.badgeClass}>{hoveredTileTag.label}</span>
                      <span>
                        {recurring
                          ? `Check ${((hoveredTileIdx ?? 0) + 1).toLocaleString('en-IN')} of ${projectTaskTotal.toLocaleString('en-IN')} · ongoing ${freqWord} audit`
                          : `1 / ${projectTaskTotal.toLocaleString('en-IN')} · ${fmtPct(tileWeightPct)} of project`}
                      </span>
                      {hoveredTile.claimed_by_handle || hoveredTile.claimed_by ? (
                        <span className="pv-inspector-actor">
                          @{hoveredTile.claimed_by_handle || hoveredTile.claimed_by}
                        </span>
                      ) : null}
                      {hoveredTileBucket === 'queued' && onCopyTaskPrompt ? (
                        <span className="pv-inspector-cta">
                          <Copy size={11} aria-hidden="true" />
                          Select tile to copy 1-line prompt
                        </span>
                      ) : null}
                    </div>
                  </>
                ) : recurringCaughtUp ? (
                  <div className="pv-inspector-idle tabular">
                    <span>
                      <strong>{counts.completed.toLocaleString('en-IN')}</strong>{' '}
                      {counts.completed === 1 ? 'check' : 'checks'} completed so far
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>Ongoing {freqWord} audit — new tasks arrive as records update</span>
                  </div>
                ) : (
                  <div className="pv-inspector-idle tabular">
                    <span>
                      <strong>{counts.queued.toLocaleString('en-IN')}</strong> {TASK_TAGS.open.label} (
                      {fmtPct(calcPct(counts.queued, counts.total))})
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      <strong>{counts.completed.toLocaleString('en-IN')}</strong> {TASK_TAGS.done.label} (
                      {fmtPct(counts.progress.taskPctComplete)})
                    </span>
                    {counts.claimed > 0 ? (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>
                          <strong>{counts.claimed.toLocaleString('en-IN')}</strong>{' '}
                          {TASK_TAGS.in_progress.label} ({fmtPct(calcPct(counts.claimed, counts.total))})
                        </span>
                      </>
                    ) : null}
                    {counts.waiting > 0 ? (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>
                          <strong>{counts.waiting.toLocaleString('en-IN')}</strong>{' '}
                          {TASK_TAGS.waiting.label} ({fmtPct(calcPct(counts.waiting, counts.total))})
                        </span>
                      </>
                    ) : null}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="pv-empty-box">
              No queued tasks yet. Once datasets are published, every task tile appears here.
            </div>
          )}
        </div>
      </div>
    </section>
  );
}


export default ProjectProgressWidget;
