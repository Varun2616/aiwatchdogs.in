import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(webDir, p), 'utf8');

test('Audit records drop votes and Most upvoted, lead with verified findings, and fold cleared runs', () => {
  const src = read('src/pages/FindingsPage.tsx');
  assert.doesNotMatch(src, /VoteButtons/);
  assert.doesNotMatch(src, /Most upvoted/);
  assert.match(src, /Latest verified findings/);
  assert.match(src, /status: 'verified', sort: 'latest'/);
  assert.match(src, /export function groupClearedRuns/);
  assert.match(src, /records checked, nothing flagged/);
});

test('Projects page is titled Projects and groups finished one-time audits as Completed', () => {
  const src = read('src/pages/MissionsPage.tsx');
  assert.match(src, /<h1>Projects<\/h1>/);
  assert.match(src, /export function isCompletedOneTime/);
  assert.match(src, /Completed\s*<\/h2>/);
});

test('Withdrawn page says what its total counts', () => {
  const src = read('src/pages/GraveyardPage.tsx');
  assert.match(src, /export function countSummary/);
  assert.match(src, /taken down for another check/);
});
