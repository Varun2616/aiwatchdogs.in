/**
 * Reader votes on findings. Visitors have no account: each browser makes a random id once and
 * sends it with every vote, so the hub keeps one vote per browser per finding. This browser's own
 * votes are remembered locally so the buttons show them after a reload.
 */

const VOTER_ID_KEY = 'aw.voter_id';
const MY_VOTES_KEY = 'aw.votes';
export const VOTE_EVENT = 'aw:finding-vote';

export type VoteValue = -1 | 0 | 1;

export interface VoteTally {
  upvotes: number;
  downvotes: number;
  vote_score: number;
}

export interface VoteEventDetail extends VoteTally {
  finding_id: string;
  your_vote: VoteValue;
}

let memoryVoterId: string | null = null;

function randomId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** This browser's random voter id, made on first use. */
export function getVoterId(): string {
  try {
    const stored = window.localStorage.getItem(VOTER_ID_KEY);
    if (stored && /^[A-Za-z0-9_-]{8,128}$/.test(stored)) return stored;
    const fresh = randomId();
    window.localStorage.setItem(VOTER_ID_KEY, fresh);
    return fresh;
  } catch {
    // Storage blocked: keep one id for this page load.
    memoryVoterId = memoryVoterId || randomId();
    return memoryVoterId;
  }
}

function readMyVotes(): Record<string, VoteValue> {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(MY_VOTES_KEY) || '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** The vote this browser gave a finding: 1, -1, or 0 for none. */
export function getMyVote(findingId: string | number): VoteValue {
  const v = readMyVotes()[String(findingId)];
  return v === 1 || v === -1 ? v : 0;
}

export function setMyVote(findingId: string | number, vote: VoteValue): void {
  try {
    const votes = readMyVotes();
    if (vote === 0) delete votes[String(findingId)];
    else votes[String(findingId)] = vote;
    window.localStorage.setItem(MY_VOTES_KEY, JSON.stringify(votes));
  } catch {
    // Storage blocked: the vote still counts on the hub, the buttons just forget it on reload.
  }
}

// Totals the hub returned for votes cast on this page load. Finding lists and dossiers can be
// served from a shared cache for up to a minute, so these win over older totals in a response.
const sessionTallies = new Map<string, VoteTally>();

export function rememberTally(findingId: string | number, tally: VoteTally): void {
  sessionTallies.set(String(findingId), tally);
}

export function latestTally(findingId: string | number): VoteTally | undefined {
  return sessionTallies.get(String(findingId));
}
