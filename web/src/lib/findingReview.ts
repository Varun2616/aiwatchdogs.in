import type { FindingItem, PeerVerification, RtiDraft } from '../types';

// Older responses may have the individual checks but no aggregate. They
// cannot establish independence, so use this fallback only for the count.
export function countCurrentConfirms(reviews: PeerVerification[] = []): number {
  return reviews.filter((vote) =>
    vote.verdict === 'confirm' &&
    !vote.stale &&
    !vote.superseded_by_correction_id &&
    !vote.review_kind?.toLowerCase().includes('editorial') &&
    !Object.values(vote.checks ?? {}).includes('fail'),
  ).length;
}

export function countEditorialReviews(reviews: PeerVerification[] = []): number {
  return reviews.filter((vote) => {
    const kind = (vote.review_kind || '').toLowerCase();
    return kind.includes('editorial') || kind.includes('adjudic');
  }).length;
}

export function findingReview(finding?: Partial<FindingItem> | null) {
  const summary = finding?.reproduction_summary;
  const confirmCount = summary?.computational_confirm_count ?? finding?.confirm_count ??
    countCurrentConfirms(finding?.verifications);
  const required = summary?.required_quorum ?? finding?.required_quorum ?? 2;
  const stale = Boolean(summary?.quorum_stale ?? finding?.quorum_stale);
  const corrected = finding?.status === 'corrected' || finding?.editorial_status === 'corrected';
  const pendingCorrection = corrected && (stale || confirmCount < required);
  return { confirmCount, required, stale, pendingCorrection };
}

export type RtiHoldKind = 'editorial' | 'disputed' | null;

// Mirror the finding and draft holds checked by the hub before generation,
// distinguishing editorial/quarantine holds from peer-disputed records.
export function rtiHoldKind(
  finding: Pick<FindingItem, 'status' | 'editorial_status' | 'quarantined'> | null,
  draft?: Pick<RtiDraft, 'status' | 'editorial_hold' | 'filing_blocked'> | null,
): RtiHoldKind {
  const status = finding?.status?.trim().toLowerCase() ?? '';
  const editorial = finding?.editorial_status?.trim().toLowerCase() ?? '';
  const draftStatus = draft?.status?.trim().toLowerCase() ?? '';
  const editorialHeld = Boolean(
    finding?.quarantined ||
    ['retracted', 'retracted_false_positive', 'under_review',
      'under_editorial_review', 'editorial_review', 'quarantined', 'withheld'].includes(status) ||
    ['under_review', 'retracted', 'quarantined', 'withheld'].includes(editorial) ||
    draft?.editorial_hold || draft?.filing_blocked ||
    ['editorial_hold', 'quarantined', 'withheld'].includes(draftStatus),
  );
  if (editorialHeld) return 'editorial';
  if (status === 'disputed') return 'disputed';
  return null;
}

export function isRtiHeld(
  finding: Pick<FindingItem, 'status' | 'editorial_status' | 'quarantined'> | null,
  draft?: Pick<RtiDraft, 'status' | 'editorial_hold' | 'filing_blocked'> | null,
): boolean {
  return rtiHoldKind(finding, draft) !== null;
}
