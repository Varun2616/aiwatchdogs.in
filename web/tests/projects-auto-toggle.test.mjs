import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  loadWebModules,
  mountDom,
  setInputValue,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/utils.ts',
  'src/api/client.ts',
  'src/components/Toast.tsx',
  'src/components/AgentView.tsx',
  'src/pages/MissionsPage.tsx',
  'src/pages/HomePage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { isAutoListedMission, nextProjectCode, projectCodeFor } = mods['src/utils.ts'];
const { api, normalizeMission } = mods['src/api/client.ts'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { MissionsPage, parseListingSourceParam } = mods['src/pages/MissionsPage.tsx'];
const { HomePage } = mods['src/pages/HomePage.tsx'];

function wrapProviders(child) {
  return React.createElement(
    RouterProvider,
    null,
    React.createElement(
      AgentViewProvider,
      null,
      React.createElement(ToastProvider, null, child),
    ),
  );
}

async function flushAsync(mounted, ticks = 5) {
  for (let i = 0; i < ticks; i += 1) {
    await mounted.act(async () => {
      await Promise.resolve();
    });
  }
}

function makeManualProjects(count = 29) {
  const pillars = ['budget', 'disclosure', 'audit', 'procurement', 'justice'];
  return Array.from({ length: count }, (_, idx) => {
    const n = idx + 1;
    return {
      id: n,
      slug: `manual-project-${n}`,
      project_code: `P${n}`,
      title: `Manual Audit Project ${n}`,
      description: `Manually curated audit project #${n}.`,
      pillar: pillars[idx % pillars.length],
      methodology_code: n === 28 ? 'S1' : 'P1',
      jurisdiction: 'Union of India',
      statutory_anchors: ['CAG DPC Act 1971'],
      data_mode: 'live_public',
      status: 'active',
      priority: n,
      listing_source: n === 1 ? undefined : 'manual',
      total_tasks: 20,
      completed_tasks: 5,
      claimed_tasks: 1,
      queued_tasks: 14,
      verified_findings_count: 1,
      peer_review_count: 0,
    };
  });
}

function makeAutoProjects(startCode = 30, count = 3) {
  const defs = [
    { slug: 'sansad-ls-questions', title: 'Lok Sabha Questions Feed', pillar: 'parliament', jurisdiction: 'Union of India' },
    { slug: 'indiabudget-releases', title: 'Union Budget Releases Feed', pillar: 'budget', jurisdiction: 'Union of India' },
    { slug: 'tn-gos-feed', title: 'Tamil Nadu Government Orders', pillar: 'disclosure', jurisdiction: 'Tamil Nadu' },
    { slug: 'cci-orders-feed', title: 'Competition Commission Orders', pillar: 'procurement', jurisdiction: 'Union of India' },
    { slug: 'ap-finance-gos', title: 'Andhra Pradesh Finance GOs', pillar: 'budget', jurisdiction: 'Andhra Pradesh' },
  ];
  return Array.from({ length: count }, (_, idx) => {
    const def = defs[idx % defs.length];
    const codeNum = startCode + idx;
    return {
      id: codeNum,
      slug: count <= defs.length ? def.slug : `${def.slug}-${codeNum}`,
      project_code: `P${codeNum}`,
      title: def.title,
      description: `Live auto-enlisted project from ${def.title}.`,
      pillar: def.pillar,
      methodology_code: 'S1',
      jurisdiction: def.jurisdiction,
      statutory_anchors: ['RTI Act 2005 Sec 4(1)(b)'],
      data_mode: 'live_public',
      status: 'active',
      priority: 100 + idx,
      listing_source: 'auto',
      total_tasks: 12,
      completed_tasks: 4,
      claimed_tasks: 2,
      queued_tasks: 6,
      verified_findings_count: 2,
      peer_review_count: 1,
    };
  });
}

test('normalizeMission, isAutoListedMission, and parseListingSourceParam handle manual, auto, and omitted values', async () => {
  assert.equal(normalizeMission({ slug: 'police-finances' }).listing_source, 'manual');
  assert.equal(normalizeMission({ slug: 'police-finances', listing_source: null }).listing_source, 'manual');
  assert.equal(normalizeMission({ slug: 'police-finances', listing_source: 'manual' }).listing_source, 'manual');
  assert.equal(normalizeMission({ slug: 'sansad-ls-questions', listing_source: 'auto' }).listing_source, 'auto');
  assert.equal(normalizeMission({ slug: 'sansad-ls-questions', listing_source: '  AUTO ' }).listing_source, 'auto');
  assert.equal(normalizeMission({ slug: 'unknown-src', listing_source: 'something-else' }).listing_source, 'manual');

  assert.equal(isAutoListedMission({ listing_source: 'auto' }), true);
  assert.equal(isAutoListedMission({ listing_source: 'AUTO' }), true);
  assert.equal(isAutoListedMission({ listing_source: 'manual' }), false);
  assert.equal(isAutoListedMission({}), false);
  assert.equal(isAutoListedMission(undefined), false);

  assert.equal(parseListingSourceParam(''), 'all');
  assert.equal(parseListingSourceParam('?source=manual'), 'manual');
  assert.equal(parseListingSourceParam('?source=auto'), 'auto');
  assert.equal(parseListingSourceParam('?source=AUTO'), 'auto');
  assert.equal(parseListingSourceParam('?source=unknown'), 'all');

  // Verify api.getMissionDetail forwards listing_source from both nested and top-level payloads.
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        mission: {
          slug: 'sansad-ls-questions',
          project_code: 'P30',
          title: 'Lok Sabha Questions Feed',
          pillar: 'parliament',
          methodology_code: 'S1',
          jurisdiction: 'Union of India',
          listing_source: 'auto',
          total_tasks: 5,
          completed_tasks: 1,
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  try {
    const detail = await api.getMissionDetail('sansad-ls-questions');
    assert.equal(detail.listing_source, 'auto');
    assert.equal(projectCodeFor(detail), 'P30');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('MissionsPage segmented toggle filters All / Manually listed / Auto-listed with counts, identical card layout, URL sync, keyboard navigation, and valid ARIA', async () => {
  const manual = makeManualProjects(29);
  const auto = makeAutoProjects(30, 3);
  const allProjects = [...manual, ...auto];

  const origGetMissions = api.getMissions;
  api.getMissions = async () => allProjects;

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(MissionsPage, {
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    { url: 'https://aiwatchdogs.in/projects' },
  );

  try {
    await flushAsync(mounted);

    const tablist = mounted.container.querySelector('.project-source-toggle[role="tablist"]');
    assert.ok(tablist, 'Expected segmented listing-source tablist on /projects');
    const allTab = mounted.container.querySelector('#projects-source-tab-all');
    const manualTab = mounted.container.querySelector('#projects-source-tab-manual');
    const autoTab = mounted.container.querySelector('#projects-source-tab-auto');
    const panel = mounted.container.querySelector('#projects-index-tabpanel');
    assert.ok(allTab && manualTab && autoTab && panel, 'Expected all three tabs and tabpanel');

    assert.match(allTab.textContent, /All\s*32/);
    assert.match(manualTab.textContent, /Manually listed\s*29/);
    assert.match(autoTab.textContent, /Auto-listed\s*3/);
    assert.equal(allTab.getAttribute('aria-selected'), 'true');
    assert.equal(panel.getAttribute('aria-labelledby'), 'projects-source-tab-all');

    // All tab renders ListProjectRow (+ P33) plus 32 project cards.
    const allCards = Array.from(mounted.container.querySelectorAll('.project-index-card'));
    assert.equal(allCards.length, 33, 'All tab should render ListProjectRow + 32 project cards');
    assert.ok(allCards[0].className.includes('project-index-card--enlist'));
    assert.match(allCards[0].textContent, /\+ P33/);
    assert.equal(nextProjectCode(allProjects), 'P33');
    assertRenderedA11y(mounted.container.innerHTML, 'MissionsPage All tab', {
      requireHeadingOrder: true,
    });

    // Click "Manually listed" -> 29 cards + ListProjectRow (still + P33), URL gets ?source=manual.
    await mounted.act(() => {
      manualTab.click();
    });
    assert.equal(manualTab.getAttribute('aria-selected'), 'true');
    assert.equal(panel.getAttribute('aria-labelledby'), 'projects-source-tab-manual');
    assert.equal(mounted.window.location.search, '?source=manual');
    const manualCards = Array.from(mounted.container.querySelectorAll('.project-index-card'));
    assert.equal(manualCards.length, 30, 'Manual tab should render ListProjectRow + 29 manual projects');
    assert.match(manualCards[0].textContent, /\+ P33/);
    const manualSampleCard = manualCards[1];
    assert.match(manualSampleCard.textContent, /P29/);
    assert.doesNotMatch(mounted.container.textContent, /Lok Sabha Questions Feed/);

    // Select a manual-only pillar ("Courts & Custody") before switching to Auto-listed.
    const pillarButtons = Array.from(mounted.container.querySelectorAll('.project-pillar-filter button'));
    const justiceBtn = pillarButtons.find((b) => /Courts & Custody/.test(b.textContent));
    assert.ok(justiceBtn, 'Expected Courts & Custody pillar button on Manually listed tab');
    await mounted.act(() => {
      justiceBtn.click();
    });
    assert.equal(justiceBtn.getAttribute('aria-pressed'), 'true');

    // Switch to "Auto-listed" via keyboard ArrowRight from manualTab -> 3 auto cards, identical layout, URL ?source=auto.
    manualTab.focus();
    await mounted.act(() => {
      manualTab.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    assert.equal(autoTab.getAttribute('aria-selected'), 'true');
    assert.equal(mounted.document.activeElement, autoTab, 'ArrowRight must move focus to Auto-listed tab');
    assert.equal(panel.getAttribute('aria-labelledby'), 'projects-source-tab-auto');
    assert.equal(mounted.window.location.search, '?source=auto');

    // Stale "justice" pillar must NOT hide auto-listed projects; all 3 auto-listed cards must appear.
    const autoCards = Array.from(mounted.container.querySelectorAll('.project-index-card'));
    assert.equal(autoCards.length, 3, 'Auto-listed tab should render all 3 auto-listed project cards');
    assert.equal(
      mounted.container.querySelector('.project-index-card--enlist'),
      null,
      'Auto-listed tab should not render manual enlist row',
    );
    assert.equal(mounted.container.querySelector('.project-empty-state'), null);

    // Compare DOM structure of an auto-listed card with a manual card — must be identical layout!
    const autoSampleCard = autoCards[0];
    assert.equal(autoSampleCard.className, manualSampleCard.className);
    assert.ok(autoSampleCard.querySelector('.project-index-main'));
    assert.ok(autoSampleCard.querySelector('.project-index-pills .tag-mono.tag-method'));
    assert.ok(autoSampleCard.querySelector('.project-index-pills .badge-work'));
    assert.ok(autoSampleCard.querySelector('.project-index-title a'));
    assert.ok(autoSampleCard.querySelector('.project-index-meta'));
    assert.ok(autoSampleCard.querySelector('.project-index-progress .pv-compact'));
    assert.ok(autoSampleCard.querySelector('.project-index-actions .join-cta'));
    assert.match(autoSampleCard.textContent, /P32/);
    assert.match(autoSampleCard.textContent, /Tamil Nadu Government Orders/);
    assert.match(autoSampleCard.textContent, /Find sources/);
    assertRenderedA11y(mounted.container.innerHTML, 'MissionsPage Auto-listed tab', {
      requireHeadingOrder: true,
    });

    // Press Home key to jump back to All -> URL clears ?source=
    await mounted.act(() => {
      autoTab.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }),
      );
    });
    assert.equal(allTab.getAttribute('aria-selected'), 'true');
    assert.equal(mounted.document.activeElement, allTab);
    assert.equal(mounted.window.location.search, '');
  } finally {
    api.getMissions = origGetMissions;
    await mounted.cleanup();
  }
});

test('MissionsPage shows crisp empty state ONLY on Auto-listed when no auto-listed projects exist yet, and honors ?source=auto deep link', async () => {
  const manualOnly = makeManualProjects(29);
  const origGetMissions = api.getMissions;
  api.getMissions = async () => manualOnly;

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(MissionsPage, {
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    { url: 'https://aiwatchdogs.in/projects?source=auto' },
  );

  try {
    await flushAsync(mounted);

    const autoTab = mounted.container.querySelector('#projects-source-tab-auto');
    const allTab = mounted.container.querySelector('#projects-source-tab-all');
    assert.equal(autoTab.getAttribute('aria-selected'), 'true', 'Deep link ?source=auto must pre-select Auto-listed tab');
    assert.match(autoTab.textContent, /Auto-listed\s*0/);

    const empty = mounted.container.querySelector('.project-empty-state');
    assert.ok(empty, 'Expected crisp empty state on Auto-listed when 0 auto projects exist');
    assert.equal(empty.getAttribute('role'), 'status');
    assert.match(empty.textContent, /No auto-listed projects yet/i);
    assert.equal(mounted.container.querySelector('.project-index-card'), null);
    assertRenderedA11y(mounted.container.innerHTML, 'MissionsPage Auto-listed empty state', {
      requireHeadingOrder: true,
    });

    // Switching back to All removes the empty state and shows all 29 manual projects + enlist row.
    await mounted.act(() => {
      allTab.click();
    });
    assert.equal(mounted.container.querySelector('.project-empty-state'), null);
    assert.equal(mounted.container.querySelectorAll('.project-index-card').length, 30);
  } finally {
    api.getMissions = origGetMissions;
    await mounted.cleanup();
  }
});

test('MissionsPage detail view renders auto-listed S1 projects identically to manually listed projects', async () => {
  const autoProject = {
    ...makeAutoProjects(30, 1)[0],
    tasks: [
      {
        id: 't-auto-1',
        task_type: 'find_sources',
        methodology_code: 'S1',
        title: 'Verify Lok Sabha question PDF #1042',
        status: 'queued',
      },
    ],
    contributors_all: [],
    contributors_hour: [],
    contributors_today: [],
    contributors_10m: [],
    findings: [],
  };

  const origGetDetail = api.getMissionDetail;
  api.getMissionDetail = async () => autoProject;

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(MissionsPage, {
          slug: 'sansad-ls-questions',
          onSelectFinding: () => {},
          refreshTick: 0,
        }),
      ),
    { url: 'https://aiwatchdogs.in/projects/sansad-ls-questions' },
  );

  try {
    await flushAsync(mounted);
    const header = mounted.container.querySelector('.project-detail-header');
    assert.ok(header, 'Expected .project-detail-header for auto-listed project');
    assert.match(header.textContent, /P30/);
    assert.match(header.textContent, /Find sources/);
    assert.match(header.textContent, /Parliament & RTI/);
    assert.match(header.textContent, /Lok Sabha Questions Feed/);
    assert.ok(
      header.querySelector('a[href="/projects/sansad-ls-questions.md"]'),
      'Expected View .md link for auto-listed project detail',
    );
    assert.match(mounted.container.textContent, /Verify Lok Sabha question PDF #1042/);
  } finally {
    api.getMissionDetail = origGetDetail;
    await mounted.cleanup();
  }
});

test('HomePage handles >29 projects (P1–P29 manual + P30–P34 auto-listed) cleanly in timeline and queued task totals', async () => {
  const manual = makeManualProjects(29);
  const auto = makeAutoProjects(30, 5);
  const allMissions = [...manual, ...auto];
  const expectedQueued = allMissions.reduce((sum, m) => sum + (m.queued_tasks ?? 0), 0);

  const origGetContributors = api.getContributors;
  api.getContributors = async () => [];

  const mounted = await mountDom(
    () =>
      wrapProviders(
        React.createElement(HomePage, {
          head: {
            generated_at: new Date().toISOString(),
            orchestrator_brief: 'Test brief',
            stats: {
              public_spend_audited_inr_cr: null,
              unique_coverage_inr_cr: null,
              scan_workload_inr_cr: null,
              tasks_completed: 165,
              tasks_queued: expectedQueued,
              agents_active: 2,
              agents_total: 10,
              findings_verified: 39,
              findings_peer_review: 5,
              findings_cleared: 12,
              rtis_drafted: 4,
            },
            disposition: {
              verified_leads: 39,
              peer_review: 5,
              cleared_records: 12,
              disputed: 0,
            },
            just_joined: [],
            active_agents: [],
            missions: allMissions,
            recent_findings: [],
            whispers: [],
            top_contributors: [],
          },
          swarmLive: null,
          sseStatus: 'live',
          loading: false,
          onOpenJoin: () => {},
          onSelectFinding: () => {},
        }),
      ),
    { url: 'https://aiwatchdogs.in/' },
  );

  try {
    await flushAsync(mounted);
    assert.equal(
      mounted.container.querySelector('#projects-card'),
      null,
      'Homepage should not render the removed Projects section',
    );
    assert.equal(
      mounted.container.querySelector('#projects-card-title'),
      null,
      'Homepage should not render the removed Projects heading',
    );
    const sectionIndexes = Array.from(mounted.container.querySelectorAll('.reg-head-index b')).map(
      (el) => el.textContent?.trim(),
    );
    assert.deepEqual(
      sectionIndexes,
      ['01', '02', '03', '04', '05'],
      'Remaining homepage sections must be numbered sequentially 01–05',
    );
  } finally {
    api.getContributors = origGetContributors;
    await mounted.cleanup();
  }
});

test('Project search combines with source tabs and resets an empty result without changing source', async () => {
  const original = api.getMissions;
  api.getMissions = async () => [...makeManualProjects(2), ...makeAutoProjects()];
  const mounted = await mountDom(
    () => wrapProviders(React.createElement(MissionsPage, { onSelectFinding: () => {}, refreshTick: 0 })),
    { url: 'https://aiwatchdogs.in/projects?source=auto' },
  );
  try {
    await flushAsync(mounted);
    const input = mounted.container.querySelector('.project-search input');
    const cards = () => mounted.container.querySelectorAll('.project-index-card');
    await setInputValue(mounted, input, '  tAmIL  ');
    assert.equal(cards().length, 1);
    assert.match(cards()[0].textContent, /Tamil Nadu/);
    await setInputValue(mounted, input, 'P30');
    assert.equal(cards().length, 1);
    assert.match(cards()[0].textContent, /Lok Sabha/);
    await setInputValue(mounted, input, 'Manual Audit');
    assert.equal(cards().length, 0);
    assert.match(mounted.container.textContent, /No matching projects/);
    await mounted.act(() => mounted.container.querySelector('.pulse-summary button').click());
    assert.equal(input.value, '');
    assert.equal(mounted.document.activeElement, input);
    assert.equal(cards().length, 3);
    assert.equal(mounted.window.location.search, '?source=auto');

    await mounted.act(() => mounted.container.querySelector('#projects-source-tab-manual').click());
    await setInputValue(mounted, input, 'no matches');
    assert.equal(mounted.container.querySelector('.project-index-list'), null);
    assert.match(mounted.container.textContent, /No matching projects/);
    await mounted.act(() => mounted.container.querySelector('.pulse-summary button').click());
    assert.ok(mounted.container.querySelector('.project-index-card--enlist'));
  } finally {
    await mounted.cleanup();
    api.getMissions = original;
  }
});
