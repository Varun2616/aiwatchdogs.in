import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import React from 'react';
import {
  assertRenderedA11y,
  findAll,
  loadWebModules,
  renderHtml,
  webDir,
} from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/utils.ts',
  'src/router.tsx',
  'src/components/AgentView.tsx',
  'src/components/Toast.tsx',
  'src/components/Footer.tsx',
  'src/pages/BriefPage.tsx',
]);

const utilsMod = mods['src/utils.ts'];
const { RouterProvider } = mods['src/router.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { Footer } = mods['src/components/Footer.tsx'];
const { BriefPage } = mods['src/pages/BriefPage.tsx'];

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

test('isOfficialGovUrl accepts P11-P21 official CDN and agency domains and rejects spoofed/HTTP hosts', () => {
  const valid = [
    'https://d1jmc0u14z2tmp.cloudfront.net/uploads/download_audit_report/2025/report.pdf',
    'https://nhsrcindia.org/sites/default/files/report.pdf',
    'https://www.nhsrcindia.org/report.pdf',
    'https://niua.in/intranet/sites/default/files/study.pdf',
    'https://sbmurban.org/storage/app/media/report.pdf',
    'https://www.cert-in.org.in/',
    'https://www.mahalegislature.org.in/',
    'https://arunachalbudget.in/',
    'https://mls.org.in/',
  ];
  for (const url of valid) {
    assert.equal(utilsMod.isOfficialGovUrl(url), true, `Expected official host: ${url}`);
  }
  const invalid = [
    'http://d1jmc0u14z2tmp.cloudfront.net/uploads/report.pdf',
    'https://evil.cloudfront.net/fake.pdf',
    'https://evil-nhsrcindia.org/fake.pdf',
    'https://example.com/report.pdf',
  ];
  for (const url of invalid) {
    assert.equal(utilsMod.isOfficialGovUrl(url), false, `Expected non-official host: ${url}`);
  }
});

test('Rendered Footer and BriefPage omit dead /mcp links, and dead files remain removed', () => {
  const footerHtml = renderHtml(
    wrapProviders(React.createElement(Footer, { onOpenJoin: () => {} })),
  );
  const footerTree = assertRenderedA11y(footerHtml, 'Footer');
  const footerMcpLinks = findAll(footerTree, (el) => el.tag === 'a' && el.attrs.href === '/mcp');
  assert.equal(footerMcpLinks.length, 0, 'Footer must not render dead /mcp links');

  const briefHtml = renderHtml(
    wrapProviders(React.createElement(BriefPage, { onOpenJoin: () => {} })),
  );
  const briefTree = assertRenderedA11y(briefHtml, 'BriefPage');
  const briefMcpLinks = findAll(briefTree, (el) => el.tag === 'a' && el.attrs.href === '/mcp');
  assert.equal(briefMcpLinks.length, 0, 'BriefPage must not render dead /mcp links');

  assert.equal(fs.existsSync(path.join(webDir, 'src/components/ObservatoryMap.tsx')), false);
  assert.equal(fs.existsSync(path.join(webDir, 'src/hooks/useSwarmStream.ts')), false);
});
