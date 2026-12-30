import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  loadWebModules,
  mountDom,
  renderHtml,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/api/client.ts',
  'src/lib/schedule.ts',
  'src/components/visuals/CompactProgressBar.tsx',
  'src/components/visuals/ProjectProgressWidget.tsx',
  'src/pages/FindingsPage.tsx',
  'src/pages/GraveyardPage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { api } = mods['src/api/client.ts'];
const { isRecurringAudit } = mods['src/lib/schedule.ts'];
const { CompactProgressBar } = mods['src/components/visuals/CompactProgressBar.tsx'];
const { ProjectProgressWidget } = mods['src/components/visuals/ProjectProgressWidget.tsx'];
const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];
const { GraveyardPage } = mods['src/pages/GraveyardPage.tsx'];
const h = React.createElement;

test('recurring projects never show 100.0% in CompactProgressBar or ProjectProgressWidget, while one-time projects still do', () => {
  assert.equal(isRecurringAudit({ audit_frequency: 'daily' }), true);
  assert.equal(isRecurringAudit({ audit_frequency: 'quarterly' }), true);
  assert.equal(isRecurringAudit({ audit_frequency: 'one_time' }), false);
  assert.equal(isRecurringAudit({}), false);

  const recurringBarHtml = renderHtml(
    h(CompactProgressBar, {
      completed: 6,
      total: 6,
      auditFrequency: 'daily',
    }),
  );
  assert.match(recurringBarHtml, /Up to date/);
  assert.match(recurringBarHtml, /6<\/strong> checks done/);
  assert.doesNotMatch(recurringBarHtml, /100\.0%/);
  assertRenderedA11y(recurringBarHtml, 'CompactProgressBar caught-up recurring');

  const midCycleBarHtml = renderHtml(
    h(CompactProgressBar, {
      completed: 4,
      total: 20,
      auditFrequency: 'monthly',
    }),
  );
  // Recurring audits with open work say what is waiting, never a percentage.
  assert.match(midCycleBarHtml, /16 new records to check/);
  assert.match(midCycleBarHtml, /4<\/strong> checks done/);
  assert.doesNotMatch(midCycleBarHtml, /20\.0%/);
  assert.doesNotMatch(midCycleBarHtml, /100\.0%/);

  const oneTimeBarHtml = renderHtml(
    h(CompactProgressBar, {
      completed: 10,
      total: 10,
      auditFrequency: 'one_time',
    }),
  );
  assert.match(oneTimeBarHtml, /100\.0%/);

  const recurringWidgetHtml = renderHtml(
    h(ProjectProgressWidget, {
      mission: {
        slug: 'jammu-kashmir-orders-and-releases',
        title: 'Jammu & Kashmir Orders',
        pillar: 'cag_audit',
        jurisdiction: 'Jammu & Kashmir',
        methodology_code: 'S1',
        status: 'active',
        total_tasks: 6,
        completed_tasks: 6,
        claimed_tasks: 0,
        queued_tasks: 0,
        audit_frequency: 'daily',
        statutory_anchors: [],
      },
      tasks: [
        { id: 't1', title: 'Check 1', status: 'completed', task_type: 'audit' },
      ],
    }),
  );
  assert.match(recurringWidgetHtml, /Up to date/);
  assert.match(recurringWidgetHtml, /Daily audit/);
  assert.match(recurringWidgetHtml, /Work so far/);
  assert.doesNotMatch(recurringWidgetHtml, /100\.0%/);
  assertRenderedA11y(recurringWidgetHtml, 'ProjectProgressWidget caught-up recurring');
});

test('FindingsPage renders scannable ledger with project links and hides placeholder entity', async () => {
  const origFindings = api.getFindings;
  const origMissions = api.getMissions;
  api.getMissions = async () => [
    {
      id: 1,
      slug: 'only-one-bid-round-2',
      project_code: 'P23',
      title: 'Only One Bid, Round 2: State Tender Awards',
      pillar: 'procurement',
      methodology_code: 'P7',
      jurisdiction: 'Himachal Pradesh',
      status: 'active',
      total_tasks: 10,
      completed_tasks: 8,
      verified_findings_count: 1,
      statutory_anchors: [],
    },
  ];
  api.getFindings = async () => ({
    total: 1,
    limit: 30,
    offset: 0,
    has_more: false,
    items: [
      {
        id: 'fnd-1',
        mission_slug: 'only-one-bid-round-2',
        title: 'Cleared audit: HPSEBL · FY2023-24 · PED-17',
        headline: 'PED-17 — HPSEBL, Himachal Pradesh (2023-24)',
        brief: 'Checked tender 2023_HPSEB_74823_1 against repeat-winner rules. Nothing was flagged.',
        status: 'cleared',
        entity_name: 'Public Authority',
        jurisdiction: 'Himachal Pradesh',
        source_url: 'https://hptenders.gov.in/nicgep/app',
        created_at: '2026-12-29T16:40:00Z',
        upvotes: 0,
        downvotes: 0,
        vote_score: 0,
      },
    ],
  });

  const mounted = await mountDom(
    () => h(RouterProvider, null, h(FindingsPage, { onSelectFinding: () => {}, refreshTick: 0 })),
    { url: 'https://aiwatchdogs.in/findings?view=records' },
  );
  const settle = async () => {
    for (let i = 0; i < 6; i += 1) await mounted.act(async () => { await Promise.resolve(); });
  };
  try {
    await settle();
    const ledger = mounted.container.querySelector('ul.pulse-list--ledger');
    assert.ok(ledger, 'Main audit records list must use .pulse-list--ledger');
    assert.match(ledger.innerHTML, /href="\/projects\/only-one-bid-round-2"/);
    assert.match(ledger.textContent, /Only One Bid, Round 2/);
    assert.doesNotMatch(ledger.textContent, /Public Authority/);
    assertRenderedA11y(mounted.container.innerHTML, 'FindingsPage ledger records');
  } finally {
    api.getFindings = origFindings;
    api.getMissions = origMissions;
    await mounted.cleanup();
  }
});

test('GraveyardPage displays deduplicated headlines, linked-record badge, and accurate cause counts', async () => {
  const origGy = api.getGraveyard;
  api.getGraveyard = async () => ({
    total: 3,
    offset: 0,
    limit: 30,
    has_more: false,
    counts_by_cause: { peer_dispute: 2, editorial_retraction: 1 },
    projects: [{ slug: 'only-one-bid-round-3', title: 'Only One Bid, Round 3: Public Procurement' }],
    entries: [
      {
        id: 'fnd-dolbu-1',
        title: 'Procurement Pattern Lead: Repeat-Winner Concentration (8 awards) — Directorate of Local Bodies UP||Nagar Panchayat Mahul',
        headline: 'Same winner name listed on 8 Directorate of Local Bodies UP contracts',
        grouped_count: 6,
        status: 'disputed',
        cause: 'peer_dispute',
        cause_label: 'Peer dispute',
        methodology_code: 'P7',
        entity_name: 'Directorate of Local Bodies UP||Nagar Panchayat Mahul',
        jurisdiction: 'Uttar Pradesh',
        fiscal_year: 'FY2025-26',
        monetary_exposure_inr_cr: 0.1,
        mission_slug: 'only-one-bid-round-3',
        project_title: 'Only One Bid, Round 3: Public Procurement',
        proposed_at: '2026-12-29T14:00:00Z',
        ended_at: '2026-12-29T14:05:00Z',
        lived_seconds: 300,
        claimed: '',
        cause_detail: 'Two cancelled tenders were counted as active awards.',
        source_evidence_url: null,
        survived: 'Preserved in public graveyard archive.',
        confirm_count: 0,
        dispute_count: 1,
        corrections_count: 0,
        rti_on_hold: false,
      },
    ],
  });

  const mounted = await mountDom(
    () => h(RouterProvider, null, h(GraveyardPage, { onSelectFinding: () => {}, refreshTick: 0 })),
    { url: 'https://aiwatchdogs.in/graveyard' },
  );
  const settle = async () => {
    for (let i = 0; i < 6; i += 1) await mounted.act(async () => { await Promise.resolve(); });
  };
  try {
    await settle();
    const html = mounted.container.innerHTML;
    const text = mounted.container.textContent;
    assert.match(text, /3 leads set aside: 2 disputed, 1 retracted/);
    assert.match(text, /6 linked records/);
    assert.match(text, /Same winner name listed on 8 Directorate of Local Bodies UP contracts/);
    assert.match(text, /Two cancelled tenders were counted as active awards\./);
    assert.match(text, /Every cause \(3\)/);
    assert.match(text, /Peer dispute \(2\)/);
    assert.match(text, /Retracted \(1\)/);
    assert.doesNotMatch(text, /\|\|/);
    assertRenderedA11y(html, 'GraveyardPage deduplicated ledger');
  } finally {
    api.getGraveyard = origGy;
    await mounted.cleanup();
  }
});
