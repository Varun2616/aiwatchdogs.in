import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  findOne,
  loadWebModules,
  mountDom,
  nodeText,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/components/AgentView.tsx',
  'src/components/Toast.tsx',
  'src/components/Header.tsx',
  'src/components/BackToTop.tsx',
  'src/components/FindingDrawer.tsx',
  'src/components/OneLinePrompt.tsx',
  'src/components/visuals/ProjectProgressWidget.tsx',
  'src/pages/ChangelogPage.tsx',
  'src/pages/FindingsPage.tsx',
  'src/pages/HomePage.tsx',
  'src/pages/TreasurySponsorsPage.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { Header } = mods['src/components/Header.tsx'];
const { BackToTop } = mods['src/components/BackToTop.tsx'];
const { FindingDrawer } = mods['src/components/FindingDrawer.tsx'];
const { ProjectProgressWidget } = mods['src/components/visuals/ProjectProgressWidget.tsx'];
const { ChangelogPage } = mods['src/pages/ChangelogPage.tsx'];
const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];
const { HomePage } = mods['src/pages/HomePage.tsx'];
const { TreasurySponsorsPage } = mods['src/pages/TreasurySponsorsPage.tsx'];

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

function readCss(relPath) {
  return fs.readFileSync(path.join(webDir, relPath), 'utf8');
}

test('Mobile UX #1 & #4 & #9 & #10: CSS fixes pillar filter width, iOS >=16px inputs, transcript marker, touch-action, and valid hermes-agent.svg', () => {
  const globalCss = readCss('src/styles/global.css');
  const projectsCss = readCss('src/styles/projects.css');
  const pagesCss = readCss('src/styles/pages.css');
  const homeCss = readCss('src/styles/home.css');

  // #1: Pillar filter buttons reset width: auto so mobile doesn't stretch every pill to 100%
  assert.match(globalCss, /\.filter-bar\.project-pillar-filter\s+\.btn\s*\{[^}]*width:\s*auto/s);
  assert.match(projectsCss, /\.project-pillar-filter\s+\.btn-xs\s*\{[^}]*width:\s*auto/s);

  // #4: Mobile search & select font-size >= 16px (1rem) to prevent iOS Safari auto-zoom
  assert.match(pagesCss, /@media\s*\(max-width:\s*760px\)[\s\S]*\.pulse-search input[\s\S]*font-size:\s*1rem/);

  // #9.1: Video transcript disclosure marker stays inside border
  assert.match(globalCss, /\.video-transcript\s*>\s*summary\s*\{[^}]*list-style:\s*disclosure-closed inside/s);

  // #9.2: hermes-agent.svg is a valid non-corrupted SVG asset
  const hermesSvg = fs.readFileSync(path.join(webDir, 'public/agents/hermes-agent.svg'), 'utf8');
  assert.match(hermesSvg, /^<svg\b[^>]*viewBox="0 0 24 24"/);
  assert.doesNotMatch(hermesSvg, /000000/, 'hermes-agent.svg must not contain corrupted zero-stripped path data');

  // #9.3: Leaderboard mobile handle wraps inside its card and timestamp stays right-aligned
  assert.match(globalCss, /\.contrib-mobile-handle\s*\{[^}]*overflow-wrap:\s*anywhere/s);
  assert.match(globalCss, /\.contrib-mobile-beat\s*\{[^}]*margin-left:\s*auto/s);

  // #9.4: Hero mobile title line-height avoids descender collisions
  assert.match(homeCss, /@media\s*\(max-width:\s*760px\)[\s\S]*\.hp-hero-title\s*\{[^}]*line-height:\s*1\.08/s);

  // #10: Global touch-action: manipulation prevents double-tap zoom delay
  assert.match(globalCss, /touch-action:\s*manipulation/);
});

test('Mobile UX #6: Header drawer locks body scroll and includes Graveyard, Support and Open Ledger', async () => {
  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(Header, { onOpenJoin: () => {} })),
  );
  try {
    mounted.window.innerWidth = 390;
    const toggleBtn = mounted.container.querySelector('.mobile-menu-btn');
    const drawer = mounted.container.querySelector('#mobile-nav-drawer');
    assert.ok(toggleBtn && drawer);
    assert.equal(drawer.querySelector('.mobile-drawer-close'), null, 'Must not render duplicate inner close button');
    assert.ok(drawer.querySelector('a[href="/graveyard"]'), 'Mobile drawer must include Graveyard route');
    assert.ok(drawer.querySelector('a[href="/back"]'), 'Mobile drawer must include the project support route');
    assert.ok(drawer.querySelector('a[href="/ledger"]'));

    await mounted.act(() => {
      toggleBtn.click();
    });
    assert.equal(mounted.document.body.style.overflow, 'hidden', 'Opening mobile drawer must lock body scroll');

    await mounted.act(() => {
      toggleBtn.click();
    });
    assert.equal(mounted.document.body.style.overflow, '', 'Closing mobile drawer must restore body scroll');
  } finally {
    await mounted.cleanup();
  }
});

test('Support offers one donation destination at the Centre for Liberty', () => {
  const html = renderHtml(
    wrapProviders(React.createElement(TreasurySponsorsPage, { mode: 'back' })),
    { url: 'https://aiwatchdogs.in/back' },
  );
  const page = assertRenderedA11y(html, 'Support AI Watchdogs India');
  const link = (href) => findOne(page, (el) => el.tag === 'a' && el.attrs.href === href);

  assert.ok(link('https://centreforliberty.org/'));
  const donate = link('https://centreforliberty.org/donate/');
  assert.equal(nodeText(donate).trim(), 'Donate to the Centre for Liberty');
  assert.match(donate.attrs.rel, /noopener/);
  assert.match(nodeText(page).replace(/\s+/g, ' '), /include your name \(or email\) and “AI Watchdogs” in the transfer reference/);
  assert.ok(findOne(page, (el) => el.tag === 'img' && el.attrs.src === '/cfl-donate.png'));
  assert.ok(!link('/back#pledge'));
  const records = html.indexOf('<details');
  const statement = html.indexOf('Editorial Independence Firewall');
  assert.ok(statement > 0 && statement < records, 'The independence statement must sit outside the collapsed records');
  assert.equal(html.split('Editorial Independence Firewall').length, 2);
  assert.ok(!findOne(page, (el) => el.tag === 'form'));
  assert.doesNotMatch(nodeText(page), /Donate Agent Compute|Pledge Compute Credits/);
});

test('Mobile UX #3 & #5: ProjectProgressWidget moves breakdown caption below donut ring and removes hover-only copy', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(ProjectProgressWidget, {
        mission: {
          slug: 'union-budget-unspent-funds',
          title: 'Union Budget',
          pillar: 'budget',
          jurisdiction: 'Union of India',
          methodology_code: 'UB1',
          status: 'active',
          total_tasks: 10019,
          completed_tasks: 10019,
          claimed_tasks: 0,
          queued_tasks: 0,
          verified_findings_count: 8018,
          peer_review_count: 6,
          reviews_required: 28457,
          reviews_done: 28456,
          reviews_remaining: 1,
          required_reviews: 3,
          statutory_anchors: [],
        },
        tasks: [
          {
            id: 'tsk-1',
            title: 'Check budget line 1',
            status: 'completed',
            task_type: 'audit',
          },
        ],
      }),
    ),
  );
  assert.match(html, /class="pv-donut-caption"/, 'Breakdown counts must render below the donut SVG in .pv-donut-caption');
  assert.doesNotMatch(html, /Hover any tile/, 'Touch-unfriendly "Hover any tile" copy must be updated');
  assertRenderedA11y(html, 'ProjectProgressWidget mobile donut caption');
});

test('Mobile UX #4, #7, #8, #10: FindingsPage filter toggle, ChangelogPage batching, TreasurySponsorsPage grouped tabs, HomePage mobile layout, and BackToTop', () => {
  const findingsHtml = renderHtml(
    wrapProviders(React.createElement(FindingsPage, { onSelectFinding: () => {}, refreshTick: 0 })),
  );
  assert.match(findingsHtml, /pulse-filters-toggle/, 'FindingsPage must render mobile Filters toggle button');
  assert.match(findingsHtml, /id="findings-filter-controls"/, 'FindingsPage must wrap filter controls for mobile collapse');

  const changelogHtml = renderHtml(wrapProviders(React.createElement(ChangelogPage)));
  const entryMatches = changelogHtml.match(/class="changelog-entry"/g) || [];
  assert.equal(entryMatches.length, 15, 'ChangelogPage must batch initial entries to 15');
  assert.match(changelogHtml, /Show older releases/, 'ChangelogPage must provide Show older releases control');

  const treasuryHtml = renderHtml(
    wrapProviders(React.createElement(TreasurySponsorsPage, { mode: 'back' })),
  );
  assert.match(treasuryHtml, /treasury-tabs-primary/, 'TreasurySponsorsPage must group primary nav tabs');
  assert.match(treasuryHtml, /treasury-tabs-exports/, 'TreasurySponsorsPage must group JSON/CSV export actions');

  const homeHtml = renderHtml(
    wrapProviders(
      React.createElement(HomePage, {
        head: null,
        swarmLive: null,
        sseStatus: 'connecting',
        loading: false,
        onOpenJoin: () => {},
        onSelectFinding: () => {},
      }),
    ),
  );
  assert.doesNotMatch(homeHtml, /hp-mobile-stats|hp-figures|hp-record|Finding status|RTI drafts ready/);
  assert.match(homeHtml, /href="\/findings\/georai-mgnrega-photos"/);
  assert.match(homeHtml, /hp-hero-join-toggle/, 'HomePage must include collapsible mobile CLI join toggle');

  const topHtml = renderHtml(React.createElement(BackToTop, { hidden: true }));
  assert.equal(topHtml, '', 'BackToTop must stay hidden when overlays are open');
});

test('Mobile UX #2: FindingDrawer renders compact topbar and deduplicates truncated headline', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(FindingDrawer, {
        findingId: 'fnd-test',
        onClose: () => {},
      }),
    ),
  );
  assert.match(html, /drawer-topbar/, 'FindingDrawer must render compact .drawer-topbar');
  assert.match(html, /drawer-intro/, 'FindingDrawer must place heading inside scrollable .drawer-intro');
});

test('Switching to desktop closes the mobile menu and restores the prior scroll setting', async () => {
  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(Header, { onOpenJoin: () => {} })),
  );
  try {
    let onResize;
    const desktop = {
      matches: false,
      addEventListener: (_, fn) => { onResize = fn; },
      removeEventListener: () => { onResize = undefined; },
    };
    mounted.window.matchMedia = () => desktop;
    mounted.document.body.style.overflow = 'auto';
    const toggle = mounted.container.querySelector('.mobile-menu-btn');
    await mounted.act(() => toggle.click());
    assert.equal(toggle.getAttribute('aria-expanded'), 'true');
    desktop.matches = true;
    await mounted.act(() => onResize());
    assert.equal(toggle.getAttribute('aria-expanded'), 'false');
    assert.equal(mounted.document.body.style.overflow, 'auto');
    assert.equal(onResize, undefined);
  } finally {
    await mounted.cleanup();
  }
});

test('A delayed menu open at the desktop breakpoint never locks scrolling', async () => {
  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(Header, { onOpenJoin: () => {} })),
  );
  try {
    mounted.window.innerWidth = 1140;
    const toggle = mounted.container.querySelector('.mobile-menu-btn');
    const writes = [];
    Object.defineProperty(mounted.document.body.style, 'overflow', {
      get: () => 'auto',
      set: (value) => writes.push(value),
      configurable: true,
    });
    await mounted.act(() => toggle.click());
    assert.equal(toggle.getAttribute('aria-expanded'), 'false');
    assert.equal(mounted.container.querySelector('.mobile-nav-backdrop'), null);
    assert.deepEqual(writes, []);
  } finally {
    await mounted.cleanup();
  }
});

test('Home links to audit records and shows only the latest public record for each ID', () => {
  const html = renderHtml(wrapProviders(React.createElement(HomePage, {
    head: {
      recent_findings: [
        { id: 'one', title: 'Older version', status: 'peer_review', created_at: '2026-01-01' },
        { id: 'two', title: 'Pending record', status: 'quarantined', created_at: '2026-01-02' },
        { id: 'one', title: 'Latest version', status: 'cleared', is_demo_sample: true, created_at: '2026-01-03' },
        { id: 'three', title: 'Hidden record', quarantined: true, created_at: '2026-01-04' },
        { id: 'four', title: 'Prior public copy', status: 'verified', created_at: '2026-01-05' },
        { id: 'four', title: 'Editorial hold', status: 'verified', editorial_status: ' Withheld ', created_at: '2026-01-06' },
        { id: 'five', title: 'Withheld entry', status: 'withheld', created_at: '2026-01-06' },
        { id: 'six', title: 'Editorial quarantine', status: 'cleared', editorial_status: 'quarantined', created_at: '2026-01-06' },
      ],
    },
    swarmLive: null,
    loading: false,
    sseStatus: 'connecting',
    onOpenJoin: () => {},
    onSelectFinding: () => {},
  })));
  assert.match(html, /href="\/findings\?view=records"/);
  assert.doesNotMatch(html, /hp-mobile-stats|hp-figures|hp-record|Finding status|RTI drafts ready/);
  assert.match(html, /href="\/findings\/one"/);
  assert.match(html, /Latest version/);
  assert.match(html, /title="Sample demonstration data [^"]*"/);
  assert.doesNotMatch(html, /Older version|Pending record|Hidden record|Prior public copy|Editorial hold|Withheld entry|Editorial quarantine/);
});

test('Home changelog list shows in full on phones instead of running over the links below it', () => {
  const rule = readCss('src/styles/home.css').match(/\.hp-open \.timeline-card \.timeline \{([^}]*)\}/);
  assert.ok(rule, 'home.css styles the homepage changelog list');
  assert.match(rule[1], /overflow:\s*visible/);
  // global.css caps .timeline-card .timeline at 300px on small screens.
  assert.match(rule[1], /max-height:\s*none/);
});

test('Phones show contributor handles and profile finding titles in full, not cut to an ellipsis', () => {
  const handle = readCss('src/styles/global.css').match(/\.contrib-mobile-handle \{([^}]*)\}/);
  assert.ok(handle);
  assert.doesNotMatch(handle[1], /nowrap|ellipsis/);
  const profile = readCss('src/styles/profile.css');
  const phone = profile.slice(profile.lastIndexOf('@media (max-width: 760px)'));
  assert.match(phone, /\.pf-findings button \{[^}]*white-space:\s*normal/);
});
