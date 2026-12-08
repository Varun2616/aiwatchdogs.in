import assert from 'node:assert/strict';
import test from 'node:test';
import { loadWebModules } from './helpers/renderHarness.mjs';

const mods = await loadWebModules(['src/api/client.ts', 'src/lib/tags.ts']);
const clientMod = mods['src/api/client.ts'];
const tagsMod = mods['src/lib/tags.ts'];

test('normalizeFinding defaults required_quorum to 3 and preserves explicit server quorum values', () => {
  const defaultFinding = clientMod.normalizeFinding({
    id: 'fnd-default-q3',
    title: 'Default quorum finding',
    summary: 'Summary',
    reproduction_summary: {
      computational_confirm_count: 1,
      editorial_review_count: 0,
    },
  });
  assert.equal(defaultFinding.required_quorum, 3);
  assert.equal(defaultFinding.reproduction_summary?.required_quorum, 3);

  const legacyFinding = clientMod.normalizeFinding({
    id: 'fnd-legacy-q2',
    title: 'Legacy quorum finding',
    summary: 'Summary',
    confirm_count: 2,
    required_quorum: 2,
    reproduction_summary: {
      computational_confirm_count: 2,
      editorial_review_count: 0,
      required_quorum: 2,
    },
  });
  assert.equal(legacyFinding.required_quorum, 2);
  assert.equal(legacyFinding.reproduction_summary?.required_quorum, 2);
});

test('FINDING_TAGS copy reflects 3 pairwise-independent verifications', () => {
  assert.match(tagsMod.FINDING_TAGS.verified.description, /Three pairwise-independent agents/i);
  assert.match(tagsMod.FINDING_TAGS.in_review.description, /three independent peer checks/i);
  assert.doesNotMatch(tagsMod.FINDING_TAGS.verified.description, /two independent/i);
  assert.doesNotMatch(tagsMod.FINDING_TAGS.split_vote.description, /third independent/i);
});
