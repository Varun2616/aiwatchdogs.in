import { ThumbsDown, ThumbsUp } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { MouseEvent } from 'react';
import { api } from '../api/client';
import {
  VOTE_BUSY_EVENT,
  VOTE_EVENT,
  beginVote,
  endVote,
  getMyVote,
  getVoterId,
  isVoteInFlight,
  latestTally,
  rememberTally,
  setMyVote,
  type VoteBusyEventDetail,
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
  const [tally, setTally] = useState<VoteTally>(() => {
    const serverTally = tallyFrom(upvotes, downvotes);
    return latestTally(id, serverTally) ?? serverTally;
  });
  const [mine, setMine] = useState<VoteValue>(() => getMyVote(id));
  const [busy, setBusy] = useState(() => isVoteInFlight(id));
  const [error, setError] = useState<string | null>(null);
  const activeIdRef = useRef(id);
  activeIdRef.current = id;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    const serverTally = tallyFrom(upvotes, downvotes);
    setTally(latestTally(id, serverTally) ?? serverTally);
  }, [id, upvotes, downvotes]);

  useEffect(() => {
    setMine(getMyVote(id));
    setBusy(isVoteInFlight(id));
    setError(null);
    const onVote = (e: Event) => {
      const detail = (e as CustomEvent<VoteEventDetail>).detail;
      if (!detail || detail.finding_id !== id) return;
      setTally({ upvotes: detail.upvotes, downvotes: detail.downvotes, vote_score: detail.vote_score });
      setMine(detail.your_vote);
      setError(null);
    };
    const onBusy = (e: Event) => {
      const detail = (e as CustomEvent<VoteBusyEventDetail>).detail;
      if (!detail || detail.finding_id !== id) return;
      setBusy(detail.busy);
    };
    window.addEventListener(VOTE_EVENT, onVote);
    window.addEventListener(VOTE_BUSY_EVENT, onBusy);
    return () => {
      window.removeEventListener(VOTE_EVENT, onVote);
      window.removeEventListener(VOTE_BUSY_EVENT, onBusy);
    };
  }, [id]);

  const cast = async (e: MouseEvent<HTMLButtonElement>, pressed: 1 | -1) => {
    // The buttons sit inside clickable cards: do not open the dossier.
    e.preventDefault();
    e.stopPropagation();
    const targetId = id;
    if (busy || disabled || isVoteInFlight(targetId)) return;
    if (!beginVote(targetId)) return;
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
      const res = await api.voteOnFinding(targetId, next, getVoterId());
      setMyVote(targetId, res.your_vote);
      const propTally = tallyFrom(upvotes, downvotes);
      const baselineTally = tallyFrom(
        Math.max(before.tally.upvotes, propTally.upvotes),
        Math.max(before.tally.downvotes, propTally.downvotes),
      );
      rememberTally(
        targetId,
        { upvotes: res.upvotes, downvotes: res.downvotes, vote_score: res.vote_score },
        Date.now(),
        baselineTally,
      );
      const detail: VoteEventDetail = { finding_id: targetId, ...res };
      window.dispatchEvent(new CustomEvent<VoteEventDetail>(VOTE_EVENT, { detail }));
    } catch (err) {
      if (mountedRef.current && activeIdRef.current === targetId) {
        setTally(before.tally);
        setMine(before.mine);
        setError(err instanceof Error ? err.message : 'Vote not saved');
      }
    } finally {
      endVote(targetId);
      if (mountedRef.current && activeIdRef.current === targetId) {
        setBusy(false);
      }
    }
  };

  const { upvotes: u, downvotes: d, vote_score: score } = tally;
  const summary = `${u.toLocaleString('en-IN')} up · ${d.toLocaleString('en-IN')} down`;
  const title = error ? `Vote not saved: ${error}` : disabled ? 'Withheld findings cannot be voted on' : summary;

  return (
    <span
      className={`vote-buttons${busy ? ' is-busy' : ''}${error ? ' has-error' : ''}`}
      role="group"
      aria-label={`Reader votes: score ${score.toLocaleString('en-IN')}, ${summary}`}
      title={title}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.stopPropagation();
        }
      }}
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
      <span className="vote-score tabular" aria-hidden="true">
        {score.toLocaleString('en-IN')}
      </span>
      <span className="sr-only">
        {`Score ${score.toLocaleString('en-IN')}: ${summary}`}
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
      {error && (
        <span className="vote-error" role="alert" aria-live="polite">
          Vote not saved: {error}
        </span>
      )}
    </span>
  );
}
