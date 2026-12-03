import { useState } from 'react';
import { FINDING_TAGS, TASK_TAGS } from '../../lib/tags';
import { computeProjectProgress, formatPerReviewPct, formatProgressPct } from '../../lib/progress';
import { calcPct, fmtPct } from './shared';
import type { CompactProgressBarProps } from './shared';

/* ============================================================================
   1. COMPACT PROGRESS BAR (For /projects index cards)
   ============================================================================ */

export function CompactProgressBar({
  completed,
  claimed = 0,
  queued,
  total,
  verified,
  peerReview,
  reviewsRequired,
  reviewsDone,
  reviewsRemaining,
  requiredReviews,
  peerChecksTotal,
  peerChecksDone,
  peerChecksOpen,
  label,
}: CompactProgressBarProps) {
  const [hovered, setHovered] = useState<'ring' | 'completed' | 'review' | 'claimed' | 'queued' | null>(null);

  const safeTotal = Math.max(0, total);
  const safeDone = Math.max(0, Math.min(safeTotal, completed));
  const safeClaimed = Math.max(0, Math.min(safeTotal - safeDone, claimed));
  const safeQueued =
    queued != null
      ? Math.max(0, Math.min(safeTotal - safeDone - safeClaimed, queued))
      : Math.max(0, safeTotal - safeDone - safeClaimed);
  const remainder = Math.max(0, safeTotal - safeDone - safeClaimed - safeQueued);
  const openCount = safeQueued + remainder;

  const progress = computeProjectProgress({
    completed: safeDone,
    total: safeTotal,
    verified,
    peerReview,
    reviewsRequired,
    reviewsDone,
    reviewsRemaining,
    requiredReviews,
    peerChecksTotal,
    peerChecksDone,
    peerChecksOpen,
  });

  const donePct = progress.pctComplete;
  const reviewRemainingPct = progress.reviewRemainingPct;
  const claimedPct = calcPct(safeClaimed, safeTotal);
  const openPct = calcPct(openCount, safeTotal);
  const displayPct = formatProgressPct(progress.progressPct, progress.hasIncompleteWork);
  const perReviewLabel = formatPerReviewPct(progress.perReviewPct);

  const ringRadius = 10;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const visualDoneRingPct =
    progress.hasIncompleteWork && donePct > 95 ? 95 : donePct;
  const visualCompletedPlusReviewPct = Math.min(
    100,
    donePct + reviewRemainingPct,
  );
  const ringOffset = ringCircumference * (1 - visualDoneRingPct / 100);
  const reviewRingOffset = ringCircumference * (1 - visualCompletedPlusReviewPct / 100);

  if (safeTotal === 0) {
    return (
      <div className="pv-compact pv-compact--empty">
        <span className="pv-compact-empty-label">{label || 'Waiting for datasets'}</span>
      </div>
    );
  }

  const tooltipContent = (() => {
    if (hovered === 'completed') {
      if (progress.hasReviewPhase) {
        return `Tasks ${safeDone.toLocaleString('en-IN')}/${safeTotal.toLocaleString('en-IN')} (${fmtPct(progress.taskProgressPct)} of ${progress.taskWeightPct}%) + Reviews ${progress.reviewsDone.toLocaleString('en-IN')}/${progress.reviewsRequired.toLocaleString('en-IN')} (${fmtPct(progress.reviewProgressPct)} of ${progress.reviewWeightPct}%) · ${displayPct}`;
      }
      return `${safeDone.toLocaleString('en-IN')} / ${safeTotal.toLocaleString('en-IN')} · ${displayPct} ${TASK_TAGS.done.label}`;
    }
    if (hovered === 'review') {
      return `${progress.reviewsRemaining.toLocaleString('en-IN')} / ${progress.reviewsRequired.toLocaleString('en-IN')} independent reviews left · ${fmtPct(reviewRemainingPct)} (${perReviewLabel} × ${progress.requiredReviews} reviews)`;
    }
    if (hovered === 'claimed') {
      return `${safeClaimed.toLocaleString('en-IN')} / ${safeTotal.toLocaleString('en-IN')} · ${fmtPct(claimedPct)} ${TASK_TAGS.in_progress.label}`;
    }
    if (hovered === 'queued') {
      return `${openCount.toLocaleString('en-IN')} / ${safeTotal.toLocaleString('en-IN')} · ${fmtPct(openPct)} ${TASK_TAGS.open.label}`;
    }
    if (hovered === 'ring') {
      const parts: string[] = [];
      if (progress.hasReviewPhase) {
        parts.push(
          `Tasks ${safeDone.toLocaleString('en-IN')}/${safeTotal.toLocaleString('en-IN')} (${fmtPct(progress.taskProgressPct)}/${progress.taskWeightPct}%)`,
        );
        parts.push(
          `Reviews ${progress.reviewsDone.toLocaleString('en-IN')}/${progress.reviewsRequired.toLocaleString('en-IN')} (${fmtPct(progress.reviewProgressPct)}/${progress.reviewWeightPct}%, ${perReviewLabel} each)`,
        );
        if (progress.reviewsRemaining > 0) {
          parts.push(`${progress.reviewsRemaining.toLocaleString('en-IN')} reviews left`);
        }
      } else {
        parts.push(
          `${safeDone.toLocaleString('en-IN')} / ${safeTotal.toLocaleString('en-IN')} · ${displayPct} ${TASK_TAGS.done.label}`,
        );
      }
      if (safeClaimed > 0) {
        parts.push(
          `${safeClaimed.toLocaleString('en-IN')} ${TASK_TAGS.in_progress.label} (${fmtPct(claimedPct)})`,
        );
      }
      if (openCount > 0) {
        parts.push(`${openCount.toLocaleString('en-IN')} ${TASK_TAGS.open.label} (${fmtPct(openPct)})`);
      }
      return parts.join(' · ');
    }
    return null;
  })();

  const tooltipAlign =
    hovered === 'ring' || hovered === 'completed'
      ? 'left'
      : (hovered === 'review' && donePct > 55) || (hovered === 'queued' && openPct > 45)
        ? 'right'
        : 'center';

  return (
    <div className="pv-compact" onMouseLeave={() => setHovered(null)}>
      {tooltipContent ? (
        <div
          className={`pv-tooltip pv-tooltip--compact pv-tooltip--${tooltipAlign}`}
          role="tooltip"
        >
          {tooltipContent}
        </div>
      ) : null}

      <div className="pv-compact-top">
        <span
          className="pv-compact-ring-pill"
          tabIndex={0}
          role="note"
          aria-label={
            progress.hasReviewPhase
              ? `${displayPct} ${TASK_TAGS.done.label} (${safeDone} of ${safeTotal} tasks, ${progress.reviewsDone} of ${progress.reviewsRequired} independent reviews)`
              : `${displayPct} ${TASK_TAGS.done.label} (${safeDone} of ${safeTotal})`
          }
          onMouseEnter={() => setHovered('ring')}
          onFocus={() => setHovered('ring')}
          onBlur={() => setHovered(null)}
        >
          <svg
            className="pv-mini-ring"
            width="24"
            height="24"
            viewBox="0 0 26 26"
            aria-hidden="true"
          >
            <circle
              cx="13"
              cy="13"
              r={ringRadius}
              fill="none"
              stroke="var(--rule)"
              strokeWidth="3"
            />
            {reviewRemainingPct > 0 ? (
              <circle
                cx="13"
                cy="13"
                r={ringRadius}
                fill="none"
                stroke="var(--pv-review)"
                strokeWidth="3"
                strokeDasharray={ringCircumference}
                strokeDashoffset={reviewRingOffset}
                transform="rotate(-90 13 13)"
              />
            ) : null}
            {donePct > 0 ? (
              <circle
                cx="13"
                cy="13"
                r={ringRadius}
                fill="none"
                stroke="var(--pv-done)"
                strokeWidth="3"
                strokeLinecap={reviewRemainingPct > 0 ? 'butt' : 'round'}
                strokeDasharray={ringCircumference}
                strokeDashoffset={ringOffset}
                transform="rotate(-90 13 13)"
              />
            ) : null}
          </svg>
          <span className="pv-compact-pct tabular">{displayPct}</span>
        </span>

        <span className="pv-compact-meta tabular">
          {label ? (
            label
          ) : (
            <>
              <strong>{safeDone.toLocaleString('en-IN')}</strong>/{safeTotal.toLocaleString('en-IN')} tasks
            </>
          )}
        </span>

        {verified != null && verified > 0 ? (
          <span className="pv-compact-stat pv-compact-stat--verified tabular">
            {verified.toLocaleString('en-IN')} {FINDING_TAGS.verified.label}
          </span>
        ) : null}
        {peerReview != null && peerReview > 0 ? (
          <span className="pv-compact-stat pv-compact-stat--review tabular">
            {peerReview.toLocaleString('en-IN')} {FINDING_TAGS.in_review.label}
          </span>
        ) : null}
      </div>

      <div
        className="pv-compact-track"
        role="group"
        aria-label={`Progress breakdown: ${displayPct} ${TASK_TAGS.done.label}${reviewRemainingPct > 0 ? `, ${fmtPct(reviewRemainingPct)} ${FINDING_TAGS.in_review.label}` : ''}${claimedPct > 0 ? `, ${fmtPct(claimedPct)} ${TASK_TAGS.in_progress.label}` : ''}${openPct > 0 ? `, ${fmtPct(openPct)} ${TASK_TAGS.open.label}` : ''}`}
      >
        {donePct > 0 ? (
          <span
            className={`pv-compact-seg pv-compact-seg--done${hovered === 'completed' ? ' is-active' : ''}`}
            style={{ flex: `${Math.max(donePct, 1)} 1 0%`, minWidth: '5px' }}
            tabIndex={0}
            role="note"
            aria-label={`${displayPct} ${TASK_TAGS.done.label} (${safeDone} of ${safeTotal} tasks${progress.hasReviewPhase ? `, ${progress.reviewsDone} of ${progress.reviewsRequired} independent reviews` : ''})`}
            onMouseEnter={() => setHovered('completed')}
            onFocus={() => setHovered('completed')}
            onBlur={() => setHovered(null)}
          />
        ) : null}
        {reviewRemainingPct > 0 ? (
          <span
            className={`pv-compact-seg pv-compact-seg--review${hovered === 'review' ? ' is-active' : ''}`}
            style={{ flex: `${Math.max(reviewRemainingPct, 0.5)} 1 0%`, minWidth: '6px' }}
            tabIndex={0}
            role="note"
            aria-label={`${progress.reviewsRemaining} of ${progress.reviewsRequired} independent reviews remaining (${fmtPct(reviewRemainingPct)})`}
            onMouseEnter={() => setHovered('review')}
            onFocus={() => setHovered('review')}
            onBlur={() => setHovered(null)}
          />
        ) : null}
        {safeClaimed > 0 ? (
          <span
            className={`pv-compact-seg pv-compact-seg--claimed${hovered === 'claimed' ? ' is-active' : ''}`}
            style={{ flex: `${Math.max(claimedPct, 1)} 1 0%`, minWidth: '5px' }}
            tabIndex={0}
            role="note"
            aria-label={`${safeClaimed} of ${safeTotal}, ${fmtPct(claimedPct)} ${TASK_TAGS.in_progress.label}`}
            onMouseEnter={() => setHovered('claimed')}
            onFocus={() => setHovered('claimed')}
            onBlur={() => setHovered(null)}
          />
        ) : null}
        {openCount > 0 ? (
          <span
            className={`pv-compact-seg pv-compact-seg--open${hovered === 'queued' ? ' is-active' : ''}`}
            style={{ flex: `${Math.max(openPct, 1)} 1 0%`, minWidth: '5px' }}
            tabIndex={0}
            role="note"
            aria-label={`${openCount} of ${safeTotal}, ${fmtPct(openPct)} ${TASK_TAGS.open.label}`}
            onMouseEnter={() => setHovered('queued')}
            onFocus={() => setHovered('queued')}
            onBlur={() => setHovered(null)}
          />
        ) : null}
      </div>
    </div>
  );
}

