import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

function readWeb(relPath) {
  return fs.readFileSync(path.join(webDir, relPath), 'utf8');
}

test('A11y: LiveSwarmViewer roster tablist wires aria-controls and role=tabpanel with aria-labelledby', () => {
  const src = readWeb('src/components/LiveSwarmViewer.tsx');
  assert.match(src, /role="tablist"/, 'Expected role="tablist" on roster filter container');
  assert.match(src, /role="tab"/, 'Expected role="tab" on roster filter buttons');
  assert.match(
    src,
    /aria-controls="lsv-roster-tabpanel"/,
    'Expected every roster tab button to declare aria-controls="lsv-roster-tabpanel"',
  );
  assert.match(
    src,
    /id=\{`lsv-roster-tab-\$\{tab\.id\}`\}/,
    'Expected deterministic tab ids for aria-labelledby pairing',
  );
  assert.match(
    src,
    /id="lsv-roster-tabpanel"[\s\S]{0,120}role="tabpanel"[\s\S]{0,120}aria-labelledby=\{`lsv-roster-tab-\$\{rosterFilter\}`\}/,
    'Expected tabpanel container paired to active tab id via aria-labelledby',
  );
});

test('A11y: Core document landmarks, skip-to-content, and dialog accessibility attributes exist', () => {
  const indexHtml = readWeb('index.html');
  assert.match(indexHtml, /<html[^>]+lang="en"/, 'index.html must set lang="en"');
  assert.match(indexHtml, /<meta\s+name="viewport"/, 'index.html must include a viewport meta tag');

  const appSrc = readWeb('src/App.tsx');
  assert.match(appSrc, /<main\b/, 'App shell must render a <main> landmark');

  const drawerSrc = readWeb('src/components/FindingDrawer.tsx');
  assert.match(drawerSrc, /role="dialog"/, 'FindingDrawer must declare role="dialog"');
  assert.match(drawerSrc, /aria-modal="true"/, 'FindingDrawer must declare aria-modal="true"');
  assert.match(drawerSrc, /aria-label="Target Public Authority"/, 'RTI authority input must have an accessible name');

  const modalSrc = readWeb('src/components/JoinModal.tsx');
  assert.match(modalSrc, /role="dialog"/, 'JoinModal must declare role="dialog"');
  assert.match(modalSrc, /aria-modal="true"/, 'JoinModal must declare aria-modal="true"');
});

test('A11y & Safety: Citizen RTI addressee override always requests private preview and handles editorial_hold', () => {
  const clientSrc = readWeb('src/api/client.ts');
  assert.match(
    clientSrc,
    /body\.public_authority\s*=\s*trimmed;[\s\S]{0,240}body\.preview\s*=\s*true;/,
    'generateRtiDraft must always set preview: true when public_authority override is provided',
  );

  const drawerSrc = readWeb('src/components/FindingDrawer.tsx');
  assert.match(
    drawerSrc,
    /shouldSendOverride\s*\?\s*\{\s*preview:\s*true\s*\}\s*:\s*undefined/,
    'FindingDrawer must pass { preview: true } when sending a personalized authority override',
  );
  assert.match(
    drawerSrc,
    /rtiDraft\?\.status\s*===\s*'editorial_hold'/,
    'FindingDrawer must surface editorial_hold status clearly before citizen filing',
  );
});

test('Router: malformed percent-encoded hash never throws uncaught URIError', () => {
  const routerSrc = readWeb('src/router.tsx');
  assert.match(
    routerSrc,
    /try\s*\{[\s\S]{0,120}decodeURIComponent\(hash\.replace\(\/\^#\/,\s*''\)\)/,
    'scrollToHashWhenMounted must guard decodeURIComponent in try/catch',
  );
});

test('FindingsPage: project fallback codes derive from canonical SLUG_PROJECT_CODES single source of truth', () => {
  const findingsSrc = readWeb('src/pages/FindingsPage.tsx');
  assert.match(
    findingsSrc,
    /SLUG_PROJECT_CODES/,
    'FindingsPage must import SLUG_PROJECT_CODES from ../utils rather than duplicating project codes',
  );
  assert.match(
    findingsSrc,
    /Object\.entries\(\s*SLUG_PROJECT_CODES,?\s*\)/,
    'FindingsPage fallback TOPICS must derive from Object.entries(SLUG_PROJECT_CODES)',
  );
});
