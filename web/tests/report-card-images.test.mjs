import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, statSync } from 'node:fs';

const reports = JSON.parse(readFileSync(new URL('../src/lib/reports.json', import.meta.url), 'utf8'));

test('Every photo cover has a small WebP card copy for the homepage and findings list', () => {
  for (const report of reports) {
    if (!/\.(jpe?g|png)$/i.test(report.cover)) continue;
    const card = report.cover.replace(/\.(jpe?g|png)$/i, '.card.webp');
    const path = new URL(`../public/reports/${report.slug}/${card}`, import.meta.url);
    assert.ok(existsSync(path), `missing public/reports/${report.slug}/${card}`);
    assert.ok(statSync(path).size < 220 * 1024, `${card} for ${report.slug} should stay under 220 KB`);
  }
});

test('Report previews serve the WebP card copy and keep the original photo as the fallback', () => {
  const source = readFileSync(new URL('../src/components/ReportPreview.tsx', import.meta.url), 'utf8');
  assert.match(source, /<source type="image\/webp" srcSet=\{reportFile\(report, cardImage\)\}/);
  assert.match(source, /src=\{reportFile\(report, report\.cover\)\}/);
});
