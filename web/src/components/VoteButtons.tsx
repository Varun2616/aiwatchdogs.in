import { ThumbsDown, ThumbsUp } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { MouseEvent } from 'react';
import { api } from '../api/client';
import {
  VOTE_EVENT,
  getMyVote,
  getVoterId,
  latestTally,
  rememberTally,
  setMyVote,
  type VoteEventDetail,
  type VoteTally,
  type VoteValue,
} from '../lib/votes';

interface VoteButtonsProps {
  findingId: string | number;
  upvotes?: number;
  downvotes?: number;
  /** Withheld findings cannot be voted on. */
  disabled?: boolean;
}

function tallyFrom(up?: number, down?: number): VoteTally {
  const u = Math.max(0, Number(up ?? 0) || 0);
  const d = Math.max(0, Number(down ?? 0) || 0);
  return { upvotes: u, downvotes: d, vote_score: u - d };
}

/**
 * Up / down vote buttons with the net score between them. Clicking the vote you already gave
 * clears it. Every copy of the buttons for the same finding on the page stays in step.
 */
export function VoteButtons({ findingId, upvotes, downvotes, disabled = false }: VoteButtonsProps) {
  const id = String(findingId);
  const [tally, setTally] = useState<VoteTally>(() => latestTally(id) ?? tallyFrom(upvotes, downvotes));
  const [mine, setMine] = useState<VoteValue>(() => getMyVote(id));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setTally(latestTally(id) ?? tallyFrom(upvotes, downvotes));
  }, [id, upvotes, downvotes]);

  useEffect(() => {
    setMine(getMyVote(id));
    const onVote = (e: Event) => {
      const detail = (e as CustomEvent<VoteEventDetail>).detail;
      if (!detail || detail.finding_id !== id) return;
      setTally({ upvotes: detail.upvotes, downvotes: detail.downvotes, vote_score: detail.vote_score });
      setMine(detail.your_vote);
    };
    window.addEventListener(VOTE_EVENT, onVote);
    return () => window.removeEventListener(VOTE_EVENT, onVote);
  }, [id]);

  const cast = async (e: MouseEvent<HTMLButtonElement>, pressed: 1 | -1) => {
    // The buttons sit inside clickable cards: do not open the dossier.
    e.preventDefault();
    e.stopPropagation();
    if (busy || disabled) return;
    const next: VoteValue = mine === pressed ? 0 : pressed;
    const before = { tally, mine };
    // Show the change at once, then settle on the hub's totals.
    const up = tally.upvotes + (next === 1 ? 1 : 0) - (mine === 1 ? 1 : 0);
    const down = tally.downvotes + (next === -1 ? 1 : 0) - (mine === -1 ? 1 : 0);
    setTally(tallyFrom(up, down));
    setMine(next);
    setBusy(true);
    setError(null);
    try {
      const res = await api.voteOnFinding(id, next, getVoterId());
      setMyVote(id, res.your_vote);
      rememberTally(id, { upvotes: res.upvotes, downvotes: res.downvotes, vote_score: res.vote_score });
      const detail: VoteEventDetail = { finding_id: id, ...res };
      window.dispatchEvent(new CustomEvent<VoteEventDetail>(VOTE_EVENT, { detail }));
    } catch (err) {
      setTally(before.tally);
      setMine(before.mine);
      setError(err instanceof Error ? err.message : 'Vote not saved');
    } finally {
      setBusy(false);
    }
  };

  const { upvotes: u, downvotes: d, vote_score: score } = tally;
  const summary = `${u.toLocaleString('en-IN')} up · ${d.toLocaleString('en-IN')} down`;
  const title = error ? `Vote not saved: ${error}` : disabled ? 'Withheld findings cannot be voted on' : summary;

  return (
    <span
      className={`vote-buttons${busy ? ' is-busy' : ''}${error ? ' has-error' : ''}`}
      title={title}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
    >
      <button
        type="button"
        className={`vote-btn vote-up${mine === 1 ? ' is-active' : ''}`}
        aria-pressed={mine === 1}
        aria-label={mine === 1 ? 'Remove your upvote' : 'Upvote this finding'}
        title={mine === 1 ? 'Remove your upvote' : 'Useful: upvote'}
        disabled={disabled}
        onClick={(e) => void cast(e, 1)}
      >
        <ThumbsUp size={13} aria-hidden="true" />
      </button>
      <span className="vote-score tabular" aria-label={`Score ${score}: ${summary}`}>
        {score.toLocaleString('en-IN')}
      </span>
      <button
        type="button"
        className={`vote-btn vote-down${mine === -1 ? ' is-active' : ''}`}
        aria-pressed={mine === -1}
        aria-label={mine === -1 ? 'Remove your downvote' : 'Downvote this finding'}
        title={mine === -1 ? 'Remove your downvote' : 'Not useful: downvote'}
        disabled={disabled}
        onClick={(e) => void cast(e, -1)}
      >
        <ThumbsDown size={13} aria-hidden="true" />
      </button>
    </span>
  );
}
