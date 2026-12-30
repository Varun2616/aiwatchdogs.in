import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadWebModules, webDir } from './helpers/renderHarness.mjs';

const mods = await loadWebModules(['src/utils.ts', 'src/lib/tags.ts'], { env: { DEV: false } });
const utils = mods['src/utils.ts'];
const tags = mods['src/lib/tags.ts'];

test('pillarLabel formats infra cleanly and never shows raw lowercase infra', () => {
  assert.equal(utils.pillarLabel('infra'), 'Infrastructure & Works');
  assert.equal(utils.pillarLabel('infrastructure'), 'Infrastructure & Works');
  assert.equal(utils.pillarLabel('budget'), 'Union & State Budgets');
  assert.equal(utils.pillarLabel('scheme'), 'Welfare & Social Audits');
});

test('getWorkTypeTag returns Proposal instead of Budget check for dataset-less proposals', () => {
  assert.equal(tags.getWorkTypeTag('proposal').label, 'Proposal');
  assert.equal(tags.getWorkTypeTag('needs_data', '').label, 'Proposal');
});

test('splitActiveAndProposalProjects keeps needs_data 0-task proposals separate and below active audits', () => {
  const mixed = [
    { slug: 'police-finances', project_code: 'P1', status: 'active', total_tasks: 100 },
    { slug: 'innocent-but-locked-up', project_code: 'P10', status: 'active', total_tasks: 1000 },
    { slug: 'cg-road-proposal', project_code: 'P11', status: 'needs_data', total_tasks: 0 },
    { slug: 'cg-icds-proposal', status: 'needs_data', total_tasks: 0 },
  ];

  const { active, proposals } = utils.splitActiveAndProposalProjects(mixed);
  assert.deepEqual(active.map((m) => m.slug), ['innocent-but-locked-up', 'police-finances']);
  assert.deepEqual(proposals.map((m) => m.slug), ['cg-icds-proposal', 'cg-road-proposal']);

  // Even plain sortProjectsDescending puts needs_data proposals after active projects.
  const sorted = utils.sortProjectsDescending(mixed);
  assert.deepEqual(sorted.map((m) => m.slug), [
    'innocent-but-locked-up',
    'police-finances',
    'cg-icds-proposal',
    'cg-road-proposal',
  ]);
});

test('HomePage omits the Projects ledger and MissionsPage renders separate intake lane without bogus Budget check badge', () => {
  const homeSrc = fs.readFileSync(path.join(webDir, 'src/pages/HomePage.tsx'), 'utf8');
  assert.doesNotMatch(homeSrc, /id="projects-card"/);

  const missionsSrc = fs.readFileSync(path.join(webDir, 'src/pages/MissionsPage.tsx'), 'utf8');
  assert.match(missionsSrc, /splitActiveAndProposalProjects/);
  assert.match(missionsSrc, /id="proposals"/);
  assert.match(missionsSrc, /Open leads/);
  // Project cards no longer show a work-type badge at all, so no bogus "Budget check" can appear.
  const cardSrc = missionsSrc.slice(missionsSrc.indexOf('const renderProject'), missionsSrc.indexOf('const resultCount'));
  assert.ok(cardSrc.length > 0, 'renderProject must exist');
  assert.doesNotMatch(cardSrc, /getWorkTypeTag/);
  assert.doesNotMatch(cardSrc, /projectCodeFor/);
  assert.match(missionsSrc, /Verified extraction \(JSON\)/);
});

test('R1 document reading tasks display AI document read work badge', () => {
  const tag = tags.getWorkTypeTag('extract_data', 'R1');
  assert.equal(tag.label, 'AI document read');
  assert.equal(tag.id, 'ai_document_read');
});
