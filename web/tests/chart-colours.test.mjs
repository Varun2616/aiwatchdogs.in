import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { contrastRatio, loadWebModules, parseCssThemeVars, webDir } from './helpers/renderHarness.mjs';

const read = (file) => readFileSync(path.join(webDir, file), 'utf8');
const mods = await loadWebModules(['src/components/LiveSwarmViewer.tsx', 'src/lib/theme.ts']);
const { ROLE_VISUALS } = mods['src/components/LiveSwarmViewer.tsx'];
const { themed } = mods['src/lib/theme.ts'];

function oklab(hex) {
  const [r, g, b] = hex.match(/[0-9a-f]{2}/gi).map((part) => {
    const c = parseInt(part, 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  return [
    0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s,
    1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s,
    0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s,
  ];
}

function assertDistinct(colours, label) {
  const entries = Object.entries(colours);
  entries.forEach(([a, ca], i) => {
    for (const [b, cb] of entries.slice(i + 1)) {
      const other = oklab(cb);
      const distance = Math.hypot(...oklab(ca).map((v, k) => v - other[k]));
      assert.ok(distance >= 0.09, `${label}: ${a} ${ca} and ${b} ${cb} look alike (${distance.toFixed(3)})`);
    }
  });
}

test('Categories within a project chart have distinct colours in both themes', () => {
  const tokens = parseCssThemeVars(read('src/styles/tokens.css'));
  const css = read('src/styles/projects.css').replace(/\/\*[\s\S]*?\*\//g, '');
  const rootVars = parseCssThemeVars(css).light;
  const groups = {
    'pv-p6-seg': 5,
    'pv-p7-seg': 3,
    'pv-p7-signal-fill': 4,
    'pv-p8-seg': 3,
    'pv-p8-dot': 3,
    'pv-p8-mech-fill': 7,
    'pv-p9-rel-seg': 2,
    'pv-p9-fill': 7,
    'pv-p10-seg': 8,
    'pv-p10-mech-fill': 6,
  };
  for (const theme of ['light', 'dark']) {
    const vars = { ...tokens.light, ...rootVars, ...(theme === 'dark' ? tokens.dark : {}) };
    const resolve = (value) => {
      const ref = value.match(/^var\((--[\w-]+)\)$/);
      return ref ? resolve(vars[ref[1]]) : value;
    };
    for (const [group, count] of Object.entries(groups)) {
      const colours = {};
      for (const [, selector, body] of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
        const name = selector.match(new RegExp(`\\.${group}--([\\w-]+)\\s*(?:,|$)`))?.[1];
        const value = body.match(/background:\s*([^;]+);/)?.[1];
        if (name && value) colours[name] = resolve(value.trim());
      }
      assert.equal(Object.keys(colours).length, count, `${group} categories`);
      assertDistinct(colours, `${theme} ${group}`);
    }
    assertDistinct(
      { done: resolve('var(--pv-done)'), claimed: resolve('var(--pv-claimed)'), open: resolve('var(--pv-open)') },
      `${theme} project progress`,
    );
  }
});

test('Live viewer legend roles have distinct colours in both themes', () => {
  for (const theme of ['light', 'dark']) {
    const legend = ['auditor', 'peer_verifier', 'adjudicator', 'live_ready'];
    assertDistinct(
      Object.fromEntries(legend.map((role) => [role, themed(ROLE_VISUALS[role].color, theme)])),
      `${theme} live viewer`,
    );
  }
});

test('The custody chain stages stay distinct and readable, and the scrim stays dark', () => {
  const tokens = parseCssThemeVars(read('src/styles/tokens.css'));
  for (const theme of ['light', 'dark']) {
    const vars = { ...tokens.light, ...tokens[theme] };
    const stages = Object.fromEntries([1, 2, 3, 4].map((n) => [n, vars[`--stage-${n}`]]));
    assertDistinct(stages, `${theme} custody chain`);
    for (const colour of Object.values(stages)) {
      assert.ok(contrastRatio(colour, vars['--paper']) >= 4.5, `${theme} stage ${colour}`);
    }
    const [r, g, b] = vars['--scrim'].match(/\d+/g).map(Number);
    assert.ok(Math.max(r, g, b) <= 16, `${theme} scrim must be dark`);
  }
});
