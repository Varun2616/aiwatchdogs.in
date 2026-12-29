/**
 * Reader votes on findings. Visitors have no account: each browser makes a random id once and
 * sends it with every vote, so the hub keeps one vote per browser per finding. This browser's own
 * votes are remembered locally so the buttons show them after a reload.
 */

const VOTER_ID_KEY = 'aw.voter_id';
const MY_VOTES_KEY = 'aw.votes';
export const VOTE_EVENT = 'aw:finding-vote';
export const VOTE_BUSY_EVENT = 'aw:finding-vote-busy';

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

export interface VoteBusyEventDetail {
  finding_id: string;
  busy: boolean;
}

let memoryVoterId: string | null = null;
const memoryMyVotes: Record<string, VoteValue> = {};
export const VOTE_TALLY_TTL_MS = 60_000;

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
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { ...parsed, ...memoryMyVotes };
    }
  } catch {
    // Storage blocked: fall back to the in-memory session map.
  }
  return { ...memoryMyVotes };
}

/** The vote this browser gave a finding: 1, -1, or 0 for none. */
export function getMyVote(findingId: string | number): VoteValue {
  const v = readMyVotes()[String(findingId)];
  return v === 1 || v === -1 ? v : 0;
}

export function setMyVote(findingId: string | number, vote: VoteValue): void {
  const key = String(findingId);
  memoryMyVotes[key] = vote;
  try {
    const merged = readMyVotes();
    const persisted: Record<string, VoteValue> = {};
    for (const [k, v] of Object.entries(merged)) {
      if (v === 1 || v === -1) persisted[k] = v;
    }
    window.localStorage.setItem(MY_VOTES_KEY, JSON.stringify(persisted));
  } catch {
    // Storage blocked: the vote is still tracked in memory for this session and counted on the hub.
  }
}

interface RememberedVoteTally {
  tally: VoteTally;
  recordedAt: number;
  highWaterUp: number;
  highWaterDown: number;
}

// Totals the hub returned for votes cast on this page load. Finding lists and dossiers can be
// served from a shared cache for up to a minute, so these temporarily win over older totals until
// the cache window expires or strictly newer server totals beyond the pre-vote baseline arrive.
const sessionTallies = new Map<string, RememberedVoteTally>();

export function rememberTally(
  findingId: string | number,
  tally: VoteTally,
  nowMs: number = Date.now(),
  baselineTally?: VoteTally,
): void {
  const key = String(findingId);
  const existing = sessionTallies.get(key);
  const carryForward = existing && nowMs - existing.recordedAt < VOTE_TALLY_TTL_MS ? existing : undefined;
  sessionTallies.set(key, {
    tally,
    recordedAt: nowMs,
    highWaterUp: Math.max(tally.upvotes, baselineTally?.upvotes ?? 0, carryForward?.highWaterUp ?? 0),
    highWaterDown: Math.max(tally.downvotes, baselineTally?.downvotes ?? 0, carryForward?.highWaterDown ?? 0),
  });
}

export function latestTally(
  findingId: string | number,
  serverTally?: VoteTally,
  nowMs: number = Date.now(),
): VoteTally | undefined {
  const key = String(findingId);
  const entry = sessionTallies.get(key);
  if (!entry) return undefined;
  if (nowMs - entry.recordedAt >= VOTE_TALLY_TTL_MS) {
    sessionTallies.delete(key);
    return undefined;
  }
  if (
    serverTally &&
    (serverTally.upvotes > entry.highWaterUp || serverTally.downvotes > entry.highWaterDown)
  ) {
    sessionTallies.delete(key);
    return undefined;
  }
  return entry.tally;
}

export function clearSessionTally(findingId?: string | number): void {
  if (findingId === undefined) {
    sessionTallies.clear();
  } else {
    sessionTallies.delete(String(findingId));
  }
}

// Per-finding in-flight vote lock so duplicate VoteButtons instances (e.g. card + drawer)
// cannot fire concurrent conflicting requests for the same finding.
const inFlightVotes = new Set<string>();

function notifyVoteBusy(findingId: string, busy: boolean): void {
  if (typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return;
  try {
    window.dispatchEvent(
      new CustomEvent<VoteBusyEventDetail>(VOTE_BUSY_EVENT, {
        detail: { finding_id: findingId, busy },
      }),
    );
  } catch {
    // Ignore environments without CustomEvent
  }
}

export function isVoteInFlight(findingId: string | number): boolean {
  return inFlightVotes.has(String(findingId));
}

export function beginVote(findingId: string | number): boolean {
  const key = String(findingId);
  if (inFlightVotes.has(key)) return false;
  inFlightVotes.add(key);
  notifyVoteBusy(key, true);
  return true;
}

export function endVote(findingId: string | number): void {
  const key = String(findingId);
  if (!inFlightVotes.delete(key)) return;
  notifyVoteBusy(key, false);
}
