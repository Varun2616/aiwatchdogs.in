import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-fixes-test-'));
const utilsOut = path.join(tmpDir, 'utils.mjs');
const lbOut = path.join(tmpDir, 'PublicLeaderboard.mjs');

const uiStubPlugin = {
  name: 'stub-ui-deps',
  setup(build) {
    build.onLoad({ filter: /\.css$/ }, () => ({ contents: '', loader: 'js' }));
    build.onResolve({ filter: /^(react|react\/jsx-runtime|lucide-react)$/ }, (args) => ({
      path: args.path,
      namespace: 'ui-stub',
    }));
    build.onLoad({ filter: /.*/, namespace: 'ui-stub' }, () => ({
      contents: `
        const noop = () => null;
        export default {};
        export const jsx = noop;
        export const jsxs = noop;
        export const Fragment = noop;
        export const createContext = () => ({ Provider: noop });
        export const useContext = () => ({});
        export const useCallback = (fn) => fn;
        export const useEffect = noop;
        export const useMemo = (fn) => fn();
        export const useRef = (v) => ({ current: v });
        export const useState = (v) => [typeof v === 'function' ? v() : v, noop];
        export const ExternalLink = noop;
        export const ArrowRight = noop;
        export const ChevronDown = noop;
        export const ChevronUp = noop;
        export const Sparkles = noop;
        export const X = noop;
        export const Check = noop;
        export const Copy = noop;
        export const Activity = noop;
        export const ArrowUpRight = noop;
        export const Radio = noop;
        export const Users = noop;
      `,
      loader: 'js',
    }));
  },
};

await esbuild.build({
  entryPoints: [path.join(webDir, 'src/utils.ts')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  outfile: utilsOut,
});

await esbuild.build({
  entryPoints: [path.join(webDir, 'src/components/PublicLeaderboard.tsx')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  outfile: lbOut,
  plugins: [uiStubPlugin],
});

const utilsMod = await import(pathToFileURL(utilsOut).href);
const lbMod = await import(pathToFileURL(lbOut).href);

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

test('PublicLeaderboard resolveDefaultSelection never lands on an empty Points · This hour state', () => {
  // Active swarm contributors doing Stage 1/2 checks (checks_1h > 0, score_1h === 0)
  const checksOnly = [
    { handle: 'ahaan-civic', score: 0, score_1h: 0, checks_1h: 25, checks_total: 25 },
    { handle: 'varun2616', score: 357295, score_1h: 0, checks_1h: 1, checks_total: 14065 },
  ];
  const selChecks = lbMod.resolveDefaultSelection(checksOnly, 'points');
  assert.deepEqual(selChecks, { metric: 'checks', windowMode: '1h', resolvedHour: true });

  // Contributors with settled points in the last hour -> Points · This hour
  const withHourPts = [
    { handle: 'kheersagarpatel', score: 120300, score_1h: 40, checks_1h: 2, checks_total: 8008 },
  ];
  const selPts = lbMod.resolveDefaultSelection(withHourPts, 'points');
  assert.deepEqual(selPts, { metric: 'points', windowMode: '1h', resolvedHour: true });

  // Quiet hour (0 points, 0 checks in 1h) -> Points · All time
  const quietHour = [
    { handle: 'varun2616', score: 357295, score_1h: 0, checks_1h: 0, checks_total: 14065 },
  ];
  const selAll = lbMod.resolveDefaultSelection(quietHour, 'points');
  assert.deepEqual(selAll, { metric: 'points', windowMode: 'all', resolvedHour: false });
});

test('FindingsPage filters by mission slug (P11-P21 safe), MissionsPage gates reading links, dead files/MCP links removed', () => {
  const findingsSrc = fs.readFileSync(path.join(webDir, 'src/pages/FindingsPage.tsx'), 'utf8');
  assert.match(findingsSrc, /mission:\s*topic\s*\|\|\s*undefined/);
  assert.match(findingsSrc, /key=\{p\.slug\}/);

  const missionsSrc = fs.readFileSync(path.join(webDir, 'src/pages/MissionsPage.tsx'), 'utf8');
  assert.match(missionsSrc, /t\.work_type !== 'cross_check' && t\.reading_verified/);

  const footerSrc = fs.readFileSync(path.join(webDir, 'src/components/Footer.tsx'), 'utf8');
  assert.doesNotMatch(footerSrc, /href="\/mcp"/);

  const briefSrc = fs.readFileSync(path.join(webDir, 'src/pages/BriefPage.tsx'), 'utf8');
  assert.doesNotMatch(briefSrc, /href="\/mcp"/);

  assert.equal(fs.existsSync(path.join(webDir, 'src/components/ObservatoryMap.tsx')), false);
});

test.after(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
