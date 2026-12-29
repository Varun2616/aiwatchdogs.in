import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import { assertRenderedA11y, loadWebModules, renderHtml, webDir } from './helpers/renderHarness.mjs';

const modules = await loadWebModules(['src/lib/reports.ts', 'src/pages/ReportsPage.tsx', 'src/App.tsx']);
const { reports, reportForPath, isRecordsView } = modules['src/lib/reports.ts'];
const ReportsPage = modules['src/pages/ReportsPage.tsx'].default;
const { resolveRouteMeta } = modules['src/App.tsx'];

test('Manual articles have shareable routes without displacing record IDs and filters', () => {
  for (const query of ['', '?ref=home', '?utm_source=reader']) assert.equal(isRecordsView(query), false);
  for (const query of ['?view=records', '?mission=test', '?date=2026-12-28', '?page=2', '?status=verified', '?finding=fnd-123', '?q=city']) {
    assert.equal(isRecordsView(query), true);
  }
  assert.equal(reportForPath('/findings/fnd-123'), undefined);
  assert.match(resolveRouteMeta('/findings/fnd-123').title, /Finding #fnd-123/);
  const index = renderHtml(React.createElement(ReportsPage));
  assert.equal(new Set(reports.map(r => r.slug)).size, reports.length);
  for (const report of reports) {
    const url = '/findings/' + report.slug;
    assert.match(report.slug, /^[a-z][a-z0-9-]+$/);
    assert.ok(index.includes('href="' + url + '"'));
    assert.ok(resolveRouteMeta(url).title.includes(report.title));
    assert.equal(resolveRouteMeta(url).markdownHref, url + '.md');
    const article = renderHtml(React.createElement(ReportsPage, { report }));
    assertRenderedA11y(article, report.slug);
    for (const [, file] of article.matchAll(/(?:src|href)="(\/reports\/[^"]+)"/g)) {
      assert.ok(fs.existsSync(path.join(webDir, 'public', file)), file);
    }
    assert.ok(article.includes('/reports/' + report.slug + '/' + report.pdf));
  }
});

test('The Georai article includes six image pairs, all 45 record links and the deduplicated amount', () => {
  const report = reportForPath('/findings/georai-mgnrega-photos');
  const html = renderHtml(React.createElement(ReportsPage, { report }));
  assert.equal((html.match(/class="report-pair"/g) || []).length, 6);
  assert.equal(new Set([...html.matchAll(/sno=(\d+)/g)].map(m => m[1])).size, 45);
  assert.ok(html.includes('₹69,65,572.24'));
  assert.ok(html.includes('cannot establish a financial loss'));
});
