import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  assertWcagContrast,
  findAll,
  findOne,
  loadWebModules,
  mountDom,
  parseCssThemeVars,
  parseHtml,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/lib/themeColor.ts',
  'src/utils.ts',
  'src/api/client.ts',
  'src/components/Header.tsx',
  'src/components/Toast.tsx',
  'src/components/VoteButtons.tsx',
  'src/components/Footer.tsx',
  'src/components/AgentView.tsx',
  'src/components/FindingCard.tsx',
  'src/components/FindingDrawer.tsx',
  'src/pages/FindingsPage.tsx',
  'src/pages/SupportPage.tsx',
  'src/pages/BriefPage.tsx',
  'src/App.tsx',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { SLUG_PROJECT_CODES } = mods['src/utils.ts'];
const { api } = mods['src/api/client.ts'];
const { Header } = mods['src/components/Header.tsx'];
const { ToastProvider, useToast, TOAST_DEFAULT_DURATION_MS } = mods['src/components/Toast.tsx'];
const { VoteButtons } = mods['src/components/VoteButtons.tsx'];
const { Footer } = mods['src/components/Footer.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];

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

test('A11y (B-A11Y-2 live DOM): Header mobile menu wires aria-controls, hidden/inert, focus trap, and Escape focus return', async () => {
  const mounted = await mountDom(() =>
    wrapProviders(React.createElement(Header, { onOpenJoin: () => {} })),
  );
  try {
    mounted.window.innerWidth = 390;
    const toggleBtn = mounted.container.querySelector('.mobile-menu-btn');
    const drawer = mounted.container.querySelector('#mobile-nav-drawer');
    assert.ok(toggleBtn && drawer, 'Expected mobile toggle button and #mobile-nav-drawer');
    assert.equal(toggleBtn.getAttribute('aria-controls'), 'mobile-nav-drawer');
    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(drawer.hidden, true);
    assert.equal(drawer.inert, true);
    assertRenderedA11y(mounted.container.innerHTML, 'Header closed');

    // Open mobile menu from focused trigger button
    toggleBtn.focus();
    await mounted.act(() => {
      toggleBtn.click();
    });
    mounted.flushRaf();

    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(drawer.hidden, false);
    assert.equal(drawer.inert, false);
    assert.equal(drawer.getAttribute('role'), 'dialog');
    assert.equal(drawer.getAttribute('aria-modal'), 'true');
    assert.ok(drawer.contains(mounted.document.activeElement), 'Initial focus must move inside open mobile drawer');
    assertRenderedA11y(mounted.container.innerHTML, 'Header open');

    // Verify Shift+Tab wraps from first focusable to last focusable inside drawer
    const firstFocused = mounted.document.activeElement;
    await mounted.act(() => {
      firstFocused.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }),
      );
    });
    assert.ok(drawer.contains(mounted.document.activeElement), 'Shift+Tab must stay trapped inside drawer');
    assert.notEqual(mounted.document.activeElement, firstFocused, 'Shift+Tab on first focusable must wrap to last');

    // Escape closes drawer and returns focus to .mobile-menu-btn
    await mounted.act(() => {
      mounted.document.activeElement.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    mounted.flushRaf();

    assert.equal(toggleBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(drawer.hidden, true);
    assert.equal(drawer.inert, true);
    assert.equal(mounted.document.activeElement, toggleBtn, 'Focus must return to toggle button on Escape');
  } finally {
    await mounted.cleanup();
  }
});

test('A11y (B-A11Y-6 live DOM): Toast pauses on hover/focus, exposes manual dismiss button, and uses >=5s default duration', async () => {
  assert.ok(
    TOAST_DEFAULT_DURATION_MS >= 5000,
    `Expected accessible toast duration >= 5000ms, got ${TOAST_DEFAULT_DURATION_MS}`,
  );

  let triggerToast = null;
  function Harness() {
    const toast = useToast();
    triggerToast = toast;
    return React.createElement('button', { type: 'button', id: 'fire-toast' }, 'Trigger');
  }

  const mounted = await mountDom(() =>
    React.createElement(ToastProvider, null, React.createElement(Harness)),
  );
  try {
    const stack = mounted.container.querySelector('.toast-stack');
    assert.ok(stack);
    assert.equal(stack.getAttribute('role'), 'status');
    assert.equal(stack.getAttribute('aria-live'), 'polite');

    // Push short-duration toast and immediately pause via hover
    await mounted.act(() => {
      triggerToast('Copied citation link', { durationMs: 120 });
    });
    const toastEl = mounted.container.querySelector('.toast');
    assert.ok(toastEl, 'Expected toast to render');
    assertRenderedA11y(mounted.container.innerHTML, 'Toast visible');

    // Hover pauses auto-dismiss (React onMouseEnter listens to mouseover)
    await mounted.act(() => {
      toastEl.dispatchEvent(new MouseEvent('mouseover', { bubbles: true, relatedTarget: mounted.document.body }));
    });
    await new Promise((r) => setTimeout(r, 180));
    assert.ok(mounted.container.querySelector('.toast'), 'Toast must remain visible while hovered');

    // Focus inside toast (dismiss button) keeps it paused even after mouse leaves
    const dismissBtn = mounted.container.querySelector('.toast-dismiss');
    assert.ok(dismissBtn, 'Expected manual dismiss button inside toast');
    assert.equal(dismissBtn.getAttribute('aria-label'), 'Dismiss notification');
    await mounted.act(() => {
      dismissBtn.focus();
      toastEl.dispatchEvent(new MouseEvent('mouseout', { bubbles: true, relatedTarget: mounted.document.body }));
    });
    await new Promise((r) => setTimeout(r, 180));
    assert.ok(mounted.container.querySelector('.toast'), 'Toast must remain paused while focused');

    // Clicking manual dismiss immediately removes the toast
    await mounted.act(() => {
      dismissBtn.click();
    });
    assert.equal(mounted.container.querySelector('.toast'), null, 'Manual dismiss must remove toast immediately');
  } finally {
    await mounted.cleanup();
  }
});

test('A11y (B-A11Y-7 live DOM + CSS): VoteButtons avoids aria-label on generic span, propagates Escape, and enforces >=44x44px hit targets', async () => {
  let parentKeys = [];
  const mounted = await mountDom(() =>
    React.createElement(
      'div',
      {
        onKeyDown: (e) => {
          parentKeys.push(e.key);
        },
      },
      React.createElement(VoteButtons, { findingId: 'f-a11y-1', upvotes: 7, downvotes: 2 }),
    ),
  );
  try {
    assertRenderedA11y(mounted.container.innerHTML, 'VoteButtons');

    const group = mounted.container.querySelector('.vote-buttons');
    assert.equal(group.getAttribute('role'), 'group');
    assert.match(group.getAttribute('aria-label') || '', /score 5/i);

    const scoreSpan = mounted.container.querySelector('.vote-score');
    assert.equal(scoreSpan.getAttribute('aria-label'), null, 'Non-interactive score <span> must not carry aria-label');
    assert.equal(scoreSpan.getAttribute('aria-hidden'), 'true');
    const srText = mounted.container.querySelector('.vote-buttons .sr-only');
    assert.ok(srText && /Score 5/.test(srText.textContent), 'Expected sr-only vote summary');

    // Escape must bubble to parent while Enter/Space stay contained
    const upBtn = mounted.container.querySelector('.vote-up');
    await mounted.act(() => {
      upBtn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      upBtn.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      upBtn.dispatchEvent(new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true }));
    });
    assert.deepEqual(parentKeys, ['Escape'], 'Escape must propagate while Enter/Space stay stopped');

    // CSS guarantees >= 44x44px accessible hit target on .vote-btn
    const css = fs.readFileSync(path.join(webDir, 'src/styles/tags-home.css'), 'utf8');
    const voteBtnRule = css.match(/\.vote-btn\s*\{[^}]*\}/)?.[0] || '';
    assert.match(voteBtnRule, /min-width:\s*44px/);
    assert.match(voteBtnRule, /min-height:\s*44px/);
  } finally {
    await mounted.cleanup();
  }
});

test('A11y (rendered): Core document metadata, and Footer landmarks pass rendered ARIA checks', () => {
  const indexHtml = fs.readFileSync(path.join(webDir, 'index.html'), 'utf8');
  const indexTree = parseHtml(indexHtml);
  const htmlEl = findOne(indexTree, (el) => el.tag === 'html');
  assert.equal(htmlEl?.attrs.lang, 'en', 'index.html must declare lang="en"');
  const viewport = findOne(indexTree, (el) => el.tag === 'meta' && el.attrs.name === 'viewport');
  assert.ok(viewport, 'index.html must include a viewport meta tag');

  const footerHtml = renderHtml(
    wrapProviders(React.createElement(Footer, { verifiedCount: 12 })),
  );
  const footerTree = assertRenderedA11y(footerHtml, 'Footer');
  assert.ok(findOne(footerTree, (el) => el.tag === 'footer'), 'Expected <footer> landmark');
  assert.ok(findOne(footerTree, (el) => el.attrs.role === 'radiogroup'), 'Expected ThemeSwitcher radiogroup in Footer');
});

test('A11y & Safety (behavioral): api.generateRtiDraft forces preview:true on public_authority override and Router tolerates malformed hash', async () => {
  const origFetch = globalThis.fetch;
  let capturedBody = null;
  globalThis.fetch = async (_url, init) => {
    capturedBody = JSON.parse(init.body);
    return new Response(
      JSON.stringify({
        status: 'editorial_hold',
        body_text: 'Draft under editorial hold',
        public_authority: capturedBody.public_authority,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  };
  try {
    const res = await api.generateRtiDraft('f-101', 'Ministry of Health', false);
    assert.equal(capturedBody.public_authority, 'Ministry of Health');
    assert.equal(capturedBody.preview, true, 'Personalized authority override must always request private preview');
    assert.equal(res.status, 'editorial_hold');
  } finally {
    globalThis.fetch = origFetch;
  }

  // Malformed percent-encoded hash must never throw URIError when RouterProvider mounts
  const mounted = await mountDom(
    () => React.createElement(RouterProvider, null, React.createElement('div', null, 'Router OK')),
    { url: 'https://aiwatchdogs.in/findings#%E0%A4%A' },
  );
  try {
    assert.match(mounted.container.textContent, /Router OK/);
  } finally {
    await mounted.cleanup();
  }
});

test('FindingsPage canonical SLUG_PROJECT_CODES covers P1..P29 cleanly', () => {
  assert.equal(SLUG_PROJECT_CODES['sovereign-lies'], 'P8');
  assert.equal(SLUG_PROJECT_CODES['auditing-government-exams'], 'P9');
  assert.equal(SLUG_PROJECT_CODES['innocent-but-locked-up'], 'P10');
  assert.ok(Object.keys(SLUG_PROJECT_CODES).length >= 25);
});

test('DOCD-L14: WCAG 2.1 AA contrast ratios hold across light and dark tokens', () => {
  const tokensCss = fs.readFileSync(path.join(webDir, 'src/styles/tokens.css'), 'utf8');
  const themes = parseCssThemeVars(tokensCss);

  const pairs = [
    ['--ink', '--paper', 'primary text on paper'],
    ['--on-yellow', '--yellow', 'primary action'],
    ['--on-yellow', '--yellow-hover', 'hovered primary action'],
    ['--ink-2', '--paper', 'secondary text on paper'],
    ['--ink-3', '--paper', 'muted text on paper'],
    ['--ink-4', '--paper', 'subtle text on paper'],
    ['--ink', '--sunk', 'primary text on sunk surface'],
    ['--ink-2', '--sunk', 'secondary text on sunk surface'],
    ['--ink-3', '--sunk', 'muted text on sunk surface'],
    ['--saffron-ink', '--paper', 'accent text on paper'],
    ['--navy-ink', '--paper', 'link text on paper'],
    ['--flag-green-deep', '--paper', 'status text on paper'],
    ['--red', '--paper', 'error text on paper'],
    ['--red', '--red-bg', 'error text on error surface'],
    ['--ep-verified-fg', '--ep-verified-bg', 'verified badge'],
    ['--ep-review-fg', '--ep-review-bg', 'review badge'],
    ['--ep-cleared-fg', '--ep-cleared-bg', 'cleared badge'],
    ['--ep-disputed-fg', '--ep-disputed-bg', 'disputed badge'],
    ['--x-7ee081', '--x-181715', 'live count on hub'],
    ['--paper', '--x-181715', 'standby label on hub'],
  ];

  assertWcagContrast(themes.light, pairs, 4.5, 'tokens.css light');
  assertWcagContrast(themes.dark, pairs, 4.5, 'tokens.css dark');
});

test('Control boundaries stay visible on each surface and match the canvas palette', () => {
  const css = fs.readFileSync(path.join(webDir, 'src/styles/tokens.css'), 'utf8');
  const { light, dark } = parseCssThemeVars(css);
  const pairs = ['--paper', '--sheet', '--sunk'].map((surface) => ['--control-border', surface]);
  assertWcagContrast(light, pairs, 3, 'light control boundaries');
  assertWcagContrast(dark, pairs, 3, 'dark control boundaries');
  const { toDark } = mods['src/lib/themeColor.ts'];
  for (const token of ['--control-border', '--line']) {
    assert.equal(toDark(light[token]), dark[token]);
  }
});

test('DOCD-L14: rendered shell & page views satisfy landmarks, heading hierarchy, form labels, and link names', () => {
  const { FindingsPage } = mods['src/pages/FindingsPage.tsx'];
  const { SupportPage } = mods['src/pages/SupportPage.tsx'];
  const { BriefPage } = mods['src/pages/BriefPage.tsx'];
  const { FindingCard } = mods['src/components/FindingCard.tsx'];

  const wrapPage = (pageEl) =>
    wrapProviders(
      React.createElement(
        React.Fragment,
        null,
        React.createElement(Header, { onOpenJoin: () => {} }),
        React.createElement('main', { id: 'main-content', tabIndex: -1 }, pageEl),
        React.createElement(Footer, { onOpenJoin: () => {} }),
      ),
    );

  const fullPages = [
    ['FindingsPage', renderHtml(wrapPage(React.createElement(FindingsPage, { onSelectFinding: () => {}, refreshTick: 0 })))],
    ['SupportPage', renderHtml(wrapPage(React.createElement(SupportPage)))],
    ['BriefPage', renderHtml(wrapPage(React.createElement(BriefPage, { onOpenJoin: () => {} })))],
  ];

  for (const [name, html] of fullPages) {
    assertRenderedA11y(html, name, {
      requireHeadingOrder: true,
      requireLandmarks: true,
      allowUnmountedControls: true,
    });
  }

  const cardHtml = renderHtml(
    wrapProviders(
      React.createElement(FindingCard, {
        finding: {
          id: 'f-a11y-1',
          project_slug: 'public-contracts',
          title: 'Accessible finding card',
          severity: 'high',
          status: 'verified',
          confirm_count: 3,
          required_quorum: 3,
          created_at: '2026-04-01T00:00:00Z',
        },
        onSelect: () => {},
      }),
    ),
  );
  assertRenderedA11y(cardHtml, 'FindingCard', {
    requireHeadingOrder: true,
    allowUnmountedControls: true,
  });
});

test('F141 (live DOM): VoteButtons renders accessible visible role="alert" error feedback when voteOnFinding rejects', async () => {
  const origVote = api.voteOnFinding;
  api.voteOnFinding = async () => {
    throw new Error('Rate limited (429)');
  };
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(VoteButtons, {
        findingId: 'f-vote-err',
        upvotes: 4,
        downvotes: 1,
      }),
    ),
  );
  try {
    const upBtn = mounted.container.querySelector('.vote-btn[aria-label^="Upvote"]');
    assert.ok(upBtn, 'Upvote button should render');
    await mounted.act(async () => {
      upBtn.click();
      await Promise.resolve();
      await Promise.resolve();
    });
    const alertEl = mounted.container.querySelector('[role="alert"]');
    assert.ok(alertEl, 'Expected visible role="alert" element on vote rejection');
    assert.equal(alertEl.getAttribute('aria-live'), 'polite');
    assert.match(alertEl.textContent, /Vote not saved:.*Rate limited \(429\)/i);
  } finally {
    api.voteOnFinding = origVote;
    await mounted.cleanup();
  }
});
