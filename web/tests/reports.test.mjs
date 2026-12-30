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
      const { pathname } = new URL(file, 'https://aiwatchdogs.in');
      assert.ok(fs.existsSync(path.join(webDir, 'public', pathname)), file);
    }
    assert.ok(article.includes('/reports/' + report.slug + '/' + report.pdf));
  }
});

test('The 29 December photo review links all six shelters and the PDF without an empty social byline', () => {
  const report = reportForPath('/findings/public-works-photos-29-dec-2026');
  const html = renderHtml(React.createElement(ReportsPage, { report }));
  assert.doesNotMatch(html, /On X/);
  assert.equal(new Set([...html.matchAll(/sno=(\d+)/g)].map(m => m[1])).size, 6);
  assert.ok(html.includes('₹8,77,342') && html.includes('₹2,80,56,166'));
  const index = renderHtml(React.createElement(ReportsPage));
  assert.ok(index.includes(`href="/reports/${report.slug}/report.pdf"`));
  for (const page of [2, 5, 11]) {
    assert.ok(html.includes(`href="/reports/${report.slug}/report.pdf#page=${page}"`));
  }
});

test('The 30 December photo review links its rural jobs records and the PDF pages it cites', () => {
  const report = reportForPath('/findings/proof-of-work-photos-30-dec-2026');
  const html = renderHtml(React.createElement(ReportsPage, { report }));
  assert.equal(new Set([...html.matchAll(/sno=(\d+)/g)].map(m => m[1])).size, 16);
  for (const work of [216155, 311115, 151561, 151563, 151565, 291131, 291503, 291641, 232793]) {
    assert.ok(html.includes(String(work)), `work ${work}`);
  }
  assert.ok(html.includes('cannot establish that work was missing'));
  for (const page of [5, 6]) assert.ok(html.includes(`report.pdf#page=${page}"`));
});

test('The Georai article includes six image pairs, all 45 record links and the deduplicated amount', () => {
  const report = reportForPath('/findings/georai-mgnrega-photos');
  const html = renderHtml(React.createElement(ReportsPage, { report }));
  assert.equal((html.match(/class="report-pair"/g) || []).length, 6);
  assert.equal(new Set([...html.matchAll(/sno=(\d+)/g)].map(m => m[1])).size, 45);
  assert.ok(html.includes('₹69,65,572.24'));
  assert.ok(html.includes('cannot establish a financial loss'));
});

test('Reports are newest first and dated to the original post in India', () => {
  const dates = reports.map(r => r.date);
  assert.deepEqual(dates, [...dates].sort().reverse());
  for (const report of reports) {
    const html = renderHtml(React.createElement(ReportsPage, { report }));
    const pdf = path.join(webDir, 'public', 'reports', report.slug, report.pdf);
    assert.equal(fs.readFileSync(pdf).subarray(0, 5).toString(), '%PDF-');
    if (!report.posts?.length) continue;
    for (const post of report.posts) assert.ok(html.includes('href="' + post + '"'), post);
    const id = BigInt(report.posts[0].split('/status/')[1].split('/')[0]);
    const timestamp = Number(id >> 22n) + 1288834974657;
    const date = new Date(timestamp).toLocaleDateString('sv-SE', { timeZone: 'Asia/Kolkata' });
    assert.equal(report.date, date, report.slug);
    assert.ok(report.checked >= report.date, report.slug);
  }
});

test('Map comparisons include links for all matching source records', () => {
  for (const [slug, count] of [['sujanpur-mgnrega-photo-reuse', 59], ['zaffargadh-mgnrega-soak-pits', 17]]) {
    const report = reportForPath('/findings/' + slug);
    const html = renderHtml(React.createElement(ReportsPage, { report }));
    assert.equal(new Set([...html.matchAll(/sno=(\d+)/g)].map(m => m[1])).size, count);
    assert.ok(html.includes('/reports/' + slug + '/works.csv'));
  }
});
