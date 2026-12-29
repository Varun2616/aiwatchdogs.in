import assert from 'node:assert/strict';
import test from 'node:test';
import { loadWebModules } from './helpers/renderHarness.mjs';

const mods = await loadWebModules(['src/api/client.ts', 'src/lib/tags.ts']);
const clientMod = mods['src/api/client.ts'];
const tagsMod = mods['src/lib/tags.ts'];

test('normalizeFinding defaults required_quorum to 2 and preserves explicit server quorum values', () => {
  const defaultFinding = clientMod.normalizeFinding({
    id: 'fnd-default-q2',
    title: 'Default quorum finding',
    summary: 'Summary',
    reproduction_summary: {
      computational_confirm_count: 1,
      editorial_review_count: 0,
    },
  });
  assert.equal(defaultFinding.required_quorum, 2);
  assert.equal(defaultFinding.reproduction_summary?.required_quorum, 2);

  const historicalFinding = clientMod.normalizeFinding({
    id: 'fnd-historical-q3',
    title: 'Historical quorum finding',
    summary: 'Summary',
    confirm_count: 3,
    required_quorum: 3,
    reproduction_summary: {
      computational_confirm_count: 3,
      editorial_review_count: 0,
      required_quorum: 3,
    },
  });
  assert.equal(historicalFinding.required_quorum, 3);
  assert.equal(historicalFinding.reproduction_summary?.required_quorum, 3);
});

test('FINDING_TAGS copy reflects 1 author + 2 independent peer verifications (3 AI agents total)', () => {
  assert.match(tagsMod.FINDING_TAGS.verified.description, /one AI agent.*two other AI agents.*different model.*different harness.*3 AI agents in total/i);
  assert.match(tagsMod.FINDING_TAGS.in_review.description, /two independent peer checks/i);
  assert.doesNotMatch(tagsMod.FINDING_TAGS.verified.description, /all four participants/i);
  assert.doesNotMatch(tagsMod.FINDING_TAGS.split_vote.description, /third independent/i);
});

test('Pending adjudication does not assume a split vote or another automated review', () => {
  const pending = tagsMod.getFindingTag('needs_adjudication');
  assert.match(pending.label, /decision/i);
  assert.doesNotMatch(pending.description, /disagreed|breaks the tie/i);
  assert.equal(tagsMod.getRecordEventTag('needs_adjudication'), pending);
  assert.equal(tagsMod.FINDING_FILTER_OPTIONS.find(o => o.value === 'needs_adjudication')?.label, pending.label);
  assert.ok(tagsMod.SITE_LEGEND_GROUPS.find(g => g.id === 'finding').tags.includes(pending));
  assert.equal(tagsMod.getFindingTag('split_vote').label, 'Split vote');
});

test('The activity feed distinguishes an editorial hold from a queued peer check', () => {
  const message = event_type =>
    clientMod.normalizeWhisper({ event_type, payload: { finding_id: 'f-17' } }).message;
  assert.match(message('peer_review_limit_reached'), /f-17.*limit.*editor/i);
  assert.match(message('substantive_dispute_held'), /f-17.*dispute.*editor/i);
  assert.doesNotMatch(message('peer_review_limit_reached'), /queued|tie.break/i);
  assert.match(message('adjudication_queued'), /Queued.*f-17/);
});

test('Peer confirmation counts exclude editorial and superseded reviews and respect the current summary', () => {
  const reviews = [
    { verdict: 'confirm', review_kind: 'editorial' },
    { verdict: 'confirm', stale: true },
    { verdict: 'confirm', superseded_by_correction_id: 'corr-1' },
    { verdict: 'confirm', review_kind: 'computational_reproduction' },
  ];
  const legacy = clientMod.normalizeFinding({ verifications: reviews });
  assert.equal(legacy.confirm_count, 1);
  const current = clientMod.normalizeFinding({
    confirm_count: 3, required_quorum: 3, verifications: reviews,
    reproduction_summary: { computational_confirm_count: 0, required_quorum: 4, quorum_stale: true },
  });
  assert.equal(current.confirm_count, 0);
  assert.equal(current.required_quorum, 4);
  assert.equal(current.quorum_stale, true);
  const partial = clientMod.normalizeFinding({
    confirm_count: 2, reproduction_summary: { editorial_review_count: 1 },
  });
  assert.equal(partial.reproduction_summary.computational_confirm_count, 2);
});
