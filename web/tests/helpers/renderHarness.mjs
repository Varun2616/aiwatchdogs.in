/**
 * Shared test harness for compiling real TypeScript/TSX modules against real React 19
 * (zero React/hook stubbing!), rendering static markup, validating rendered ARIA/HTML
 * invariants, and mounting live interactive components into MiniDOM via `createRoot`.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createMiniDom } from './miniDom.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const webDir = path.resolve(__dirname, '../..');
const srcDir = path.join(webDir, 'src');

if (typeof process.setSourceMapsEnabled === 'function') {
  process.setSourceMapsEnabled(true);
}

const REAL_PACKAGES = new Set([
  'react',
  'react/jsx-runtime',
  'react/jsx-dev-runtime',
  'react-dom',
  'react-dom/client',
  'react-dom/server',
  'lucide-react',
  'vite',
  '@vitejs/plugin-react',
]);

const testCacheRoot = path.join(webDir, '.test-cache');
fs.mkdirSync(testCacheRoot, { recursive: true });
const emptyCssFile = path.join(testCacheRoot, '_empty-css.mjs');
if (!fs.existsSync(emptyCssFile)) {
  fs.writeFileSync(emptyCssFile, 'export {};\n');
}
const emptyCssUrl = pathToFileURL(emptyCssFile).href;

const moduleCache = new Map();
const builtEnvStamps = new Map();
let freshCounter = 0;

function collectSourceFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (entry.isFile() && /\.(ts|tsx|json)$/.test(entry.name) && !entry.name.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

function resolveLocalTsFile(resolveDir, spec) {
  const base = path.resolve(resolveDir, spec);
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    path.join(base, 'index.ts'),
    path.join(base, 'index.tsx'),
  ];
  for (const cand of candidates) {
    if (/\.(ts|tsx)$/.test(cand) && !cand.endsWith('.d.ts') && fs.existsSync(cand) && fs.statSync(cand).isFile()) {
      return cand;
    }
  }
  return null;
}

function computeSourceStamp(envJson) {
  const files = collectSourceFiles(srcDir);
  const viteCfg = path.join(webDir, 'vite.config.ts');
  if (fs.existsSync(viteCfg)) files.push(viteCfg);
  files.sort();
  const h = crypto.createHash('sha1');
  h.update('v2|');
  h.update(envJson);
  for (const f of files) {
    const st = fs.statSync(f);
    h.update(`|${path.relative(webDir, f)}:${st.size}:${Math.trunc(st.mtimeMs)}`);
  }
  return { stamp: h.digest('hex'), files };
}

async function ensureCompiledTree(env = {}) {
  const envObj = env ?? {};
  const envJson = JSON.stringify(envObj);
  const envKey =
    envJson === '{}'
      ? 'default'
      : `env-${crypto.createHash('sha1').update(envJson).digest('hex').slice(0, 12)}`;
  const { stamp, files } = computeSourceStamp(envJson);
  const outdir = path.join(testCacheRoot, envKey);
  const stampFile = path.join(outdir, '.stamp');

  if (builtEnvStamps.get(envKey) === stamp && fs.existsSync(stampFile)) {
    return outdir;
  }
  try {
    if (fs.readFileSync(stampFile, 'utf8').trim() === stamp) {
      builtEnvStamps.set(envKey, stamp);
      return outdir;
    }
  } catch {
    // not compiled yet
  }

  // POSIX atomic mkdir lock so parallel `node --test` workers share one clean compiled tree.
  const lockDir = path.join(testCacheRoot, `.lock-${envKey}`);
  const deadline = Date.now() + 20_000;
  let acquired = false;
  while (!acquired) {
    try {
      fs.mkdirSync(lockDir);
      acquired = true;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        if (fs.readFileSync(stampFile, 'utf8').trim() === stamp) {
          builtEnvStamps.set(envKey, stamp);
          return outdir;
        }
        const st = fs.statSync(lockDir);
        if (Date.now() - st.mtimeMs > 15_000) {
          fs.rmSync(lockDir, { recursive: true, force: true });
          continue;
        }
      } catch {
        // lock vanished, retry immediately
      }
      if (Date.now() > deadline) {
        fs.rmSync(lockDir, { recursive: true, force: true });
        continue;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
  }

  try {
    try {
      if (fs.readFileSync(stampFile, 'utf8').trim() === stamp) {
        builtEnvStamps.set(envKey, stamp);
        return outdir;
      }
    } catch {
      // rebuild needed
    }

    const entryPoints = files.filter((f) => /\.(ts|tsx)$/.test(f));
    const oneToOnePlugin = {
      name: 'aw-test-harness-1to1',
      setup(build) {
        build.onResolve({ filter: /\.css$/ }, () => ({
          path: emptyCssUrl,
          external: true,
        }));
        build.onResolve({ filter: /^node:/ }, (args) => ({
          path: args.path,
          external: true,
        }));
        build.onResolve({ filter: /^[^./]/ }, (args) => {
          if (REAL_PACKAGES.has(args.path)) {
            return { path: import.meta.resolve(args.path), external: true };
          }
          return null;
        });
        build.onResolve({ filter: /^\./ }, (args) => {
          if (args.kind === 'entry-point' || !args.importer) return null;
          if (/\.json$/i.test(args.path)) return null;
          const resolved = resolveLocalTsFile(args.resolveDir, args.path);
          if (!resolved) return null;
          let rel = path
            .relative(path.dirname(args.importer), resolved)
            .split(path.sep)
            .join('/')
            .replace(/\.(ts|tsx)$/, '.mjs');
          if (!rel.startsWith('.')) rel = `./${rel}`;
          return { path: rel, external: true };
        });
      },
    };

    fs.mkdirSync(outdir, { recursive: true });
    await esbuild.build({
      entryPoints,
      outbase: webDir,
      outdir,
      bundle: true,
      format: 'esm',
      platform: 'node',
      jsx: 'automatic',
      sourcemap: 'inline',
      define: { 'import.meta.env': envJson },
      outExtension: { '.js': '.mjs' },
      plugins: [oneToOnePlugin],
    });
    fs.writeFileSync(stampFile, `${stamp}\n`);
    builtEnvStamps.set(envKey, stamp);
    return outdir;
  } finally {
    fs.rmSync(lockDir, { recursive: true, force: true });
  }
}

/**
 * Compiles `web/src/**` 1:1 into gitignored `web/.test-cache/` with inline sourcemaps
 * (retained past worker exit) so shared singletons (`RouterContext`, `ToastContext`,
 * `theme`, `dialogStack`) stay identical across modules AND `node --test --experimental-test-coverage`
 * accurately measures real `web/src/` files without chunk duplication.
 */
export async function loadWebModules(relPaths, { env = {} } = {}) {
  const outdir = await ensureCompiledTree(env);
  const result = {};
  for (const rel of relPaths) {
    const outFile = path.join(outdir, rel.replace(/\.(ts|tsx)$/, '.mjs'));
    result[rel] = await import(pathToFileURL(outFile).href);
  }
  return result;
}

/**
 * Compiles and loads a single TS/TSX source file under `web/` using real React 19 & lucide-react.
 */
export async function loadWebModule(relPath, { fresh = false, env = {} } = {}) {
  const cacheKey = `${relPath}::${JSON.stringify(env ?? {})}`;
  if (!fresh && moduleCache.has(cacheKey)) return moduleCache.get(cacheKey);
  const outdir = await ensureCompiledTree(env);
  const outFile = path.join(outdir, relPath.replace(/\.(ts|tsx)$/, '.mjs'));
  const url = pathToFileURL(outFile).href + (fresh ? `?fresh=${++freshCounter}` : '');
  const mod = await import(url);
  if (!fresh) moduleCache.set(cacheKey, mod);
  return mod;
}

/**
 * Renders a React element with REAL React 19 `renderToStaticMarkup` and returns the HTML string.
 * Installs a temporary MiniDOM `window`/`document` when none is active so browser-aware hooks
 * like `RouterProvider` and `useTheme` render faithfully.
 */
export function renderHtml(element, { url = 'https://aiwatchdogs.in/' } = {}) {
  const needsDom = typeof globalThis.window === 'undefined';
  const dom = needsDom ? createMiniDom(url) : null;
  if (dom) dom.install();
  try {
    return renderToStaticMarkup(element);
  } finally {
    if (dom) dom.uninstall();
  }
}

/**
 * Lightweight HTML tag/tree parser for real rendered markup inspection (attributes, nesting, ARIA).
 */
const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

function decodeEntities(str) {
  return str
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

export function parseHtml(html) {
  const root = { tag: '#root', attrs: {}, children: [], text: '', parent: null };
  const stack = [root];
  const tokenRe = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9:-]+)\s*>|<([a-zA-Z0-9:-]+)((?:\s+[^<>]*?)?)\s*(\/?)>|([^<]+)/g;
  let match;
  while ((match = tokenRe.exec(html)) !== null) {
    const [, closeTag, openTag, attrStr, selfClose, textChunk] = match;
    if (textChunk !== undefined) {
      stack[stack.length - 1].children.push({ tag: '#text', text: decodeEntities(textChunk), attrs: {}, children: [] });
      continue;
    }
    if (closeTag) {
      const lower = closeTag.toLowerCase();
      for (let i = stack.length - 1; i >= 1; i--) {
        if (stack[i].tag === lower) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    if (openTag) {
      const lower = openTag.toLowerCase();
      const attrs = {};
      if (attrStr) {
        const attrRe = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
        let am;
        while ((am = attrRe.exec(attrStr)) !== null) {
          const name = am[1].toLowerCase();
          const val = am[2] ?? am[3] ?? am[4] ?? '';
          attrs[name] = decodeEntities(val);
        }
      }
      const node = { tag: lower, attrs, children: [], parent: stack[stack.length - 1] };
      stack[stack.length - 1].children.push(node);
      if (!selfClose && !VOID_TAGS.has(lower)) {
        stack.push(node);
      }
    }
  }
  return root;
}

export function nodeText(node, { includeAriaHidden = false } = {}) {
  if (!node) return '';
  if (node.tag === '#text') return node.text;
  if (!includeAriaHidden && node.attrs?.['aria-hidden'] === 'true') return '';
  return node.children.map((c) => nodeText(c, { includeAriaHidden })).join('');
}

export function findAll(root, predicate) {
  const out = [];
  const walk = (n) => {
    if (n.tag !== '#root' && n.tag !== '#text' && predicate(n)) out.push(n);
    for (const c of n.children || []) walk(c);
  };
  walk(root);
  return out;
}

export function findOne(root, predicate) {
  return findAll(root, predicate)[0] ?? null;
}

const GENERIC_NON_INTERACTIVE = new Set(['span', 'div', 'p']);
const INTERACTIVE_TAGS = new Set(['a', 'button', 'input', 'select', 'textarea']);

/**
 * Structural WCAG / ARIA 1.2 validator for rendered HTML output:
 * - Every `<img>` has an `alt` attribute (empty `alt=""` permitted for decorative images).
 * - Zero prohibited `aria-label` on generic `<span>`/`<div>` without an explicit ARIA role.
 * - Zero nested interactive elements (`<button>`/`<a>` nested inside `<button>`/`<a>`).
 * - Every `aria-labelledby` / `aria-describedby` references an existing `id` in the tree.
 * - Every `aria-controls` on an expanded control (`aria-expanded="true"`) or selected tab
 *   (`aria-selected="true"`) references an existing `id` in the tree.
 * - Every `role="dialog"` has an accessible name (`aria-label` or `aria-labelledby`).
 * - Every `<button>` has an explicit `type` and accessible name (text, `aria-label`, or `aria-labelledby`).
 */
export function assertRenderedA11y(
  html,
  context = 'component',
  {
    allowUnmountedControls = false,
    requireHeadingOrder = false,
    requireLandmarks = false,
  } = {},
) {
  const tree = parseHtml(html);
  const allEls = findAll(tree, () => true);
  const ids = new Set();
  for (const el of allEls) {
    if (!el.attrs.id) continue;
    assert.ok(
      !ids.has(el.attrs.id),
      `[${context}] Duplicate id="${el.attrs.id}" found in rendered markup`,
    );
    ids.add(el.attrs.id);
  }
  const labelForIds = new Set(
    allEls.filter((el) => el.tag === 'label' && el.attrs.for).map((el) => el.attrs.for),
  );
  const hasAncestorTag = (el, tagName) => {
    let anc = el.parent;
    while (anc && anc.tag !== '#root') {
      if (anc.tag === tagName) return true;
      anc = anc.parent;
    }
    return false;
  };

  for (const el of allEls) {
    if (el.tag === 'img') {
      assert.ok('alt' in el.attrs, `[${context}] <img> missing alt attribute: src=${el.attrs.src}`);
    }

    if (
      GENERIC_NON_INTERACTIVE.has(el.tag) &&
      !el.attrs.role &&
      el.attrs.tabindex === undefined &&
      ('aria-label' in el.attrs)
    ) {
      assert.fail(
        `[${context}] Prohibited aria-label="${el.attrs['aria-label']}" on non-interactive <${el.tag} class="${el.attrs.class || ''}"> without an ARIA role`,
      );
    }

    if (el.tag === 'button') {
      assert.ok(
        el.attrs.type === 'button' || el.attrs.type === 'submit' || el.attrs.type === 'reset',
        `[${context}] <button class="${el.attrs.class || ''}"> missing explicit type attribute`,
      );
      const accessibleName = (el.attrs['aria-label'] || nodeText(el)).trim();
      assert.ok(
        accessibleName.length > 0 || Boolean(el.attrs['aria-labelledby']),
        `[${context}] <button class="${el.attrs.class || ''}"> lacks an accessible name`,
      );
    }

    if (el.attrs.role === 'dialog') {
      assert.ok(
        Boolean(el.attrs['aria-label'] || el.attrs['aria-labelledby']),
        `[${context}] role="dialog" missing aria-label or aria-labelledby`,
      );
    }

    if (el.attrs['aria-labelledby']) {
      for (const refId of el.attrs['aria-labelledby'].split(/\s+/).filter(Boolean)) {
        assert.ok(
          ids.has(refId),
          `[${context}] aria-labelledby="${refId}" on <${el.tag}> does not match any rendered id`,
        );
      }
    }

    if (el.attrs['aria-describedby']) {
      for (const refId of el.attrs['aria-describedby'].split(/\s+/).filter(Boolean)) {
        assert.ok(
          ids.has(refId),
          `[${context}] aria-describedby="${refId}" on <${el.tag}> does not match any rendered id`,
        );
      }
    }

    if (
      !allowUnmountedControls &&
      el.attrs['aria-controls'] &&
      (el.attrs['aria-expanded'] === 'true' || el.attrs['aria-selected'] === 'true')
    ) {
      for (const refId of el.attrs['aria-controls'].split(/\s+/).filter(Boolean)) {
        assert.ok(
          ids.has(refId),
          `[${context}] aria-controls="${refId}" on active/expanded <${el.tag}> does not match any rendered id`,
        );
      }
    }

    if (el.tag === 'a') {
      const imgWithAlt = findOne(el, (child) => child.tag === 'img' && Boolean((child.attrs.alt || '').trim()));
      const linkName = (el.attrs['aria-label'] || el.attrs.title || nodeText(el)).trim();
      assert.ok(
        linkName.length > 0 || Boolean(el.attrs['aria-labelledby']) || Boolean(imgWithAlt),
        `[${context}] <a href="${el.attrs.href || ''}"> lacks an accessible name`,
      );
    }

    if (
      (el.tag === 'input' &&
        !['hidden', 'submit', 'button', 'reset'].includes((el.attrs.type || 'text').toLowerCase())) ||
      el.tag === 'select' ||
      el.tag === 'textarea'
    ) {
      const hasLabel =
        Boolean((el.attrs['aria-label'] || '').trim()) ||
        Boolean(el.attrs['aria-labelledby']) ||
        Boolean(el.attrs.id && labelForIds.has(el.attrs.id)) ||
        hasAncestorTag(el, 'label');
      assert.ok(
        hasLabel,
        `[${context}] <${el.tag} id="${el.attrs.id || ''}" name="${el.attrs.name || ''}"> lacks an accessible label`,
      );
    }

    if (INTERACTIVE_TAGS.has(el.tag)) {
      let anc = el.parent;
      while (anc && anc.tag !== '#root') {
        if (INTERACTIVE_TAGS.has(anc.tag)) {
          assert.fail(
            `[${context}] Nested interactive element <${el.tag}> inside <${anc.tag} class="${anc.attrs.class || ''}">`,
          );
        }
        anc = anc.parent;
      }
    }
  }

  if (requireHeadingOrder) {
    const headings = allEls.filter((el) => /^h[1-6]$/.test(el.tag));
    const h1Count = headings.filter((el) => el.tag === 'h1').length;
    assert.ok(h1Count <= 1, `[${context}] Expected at most 1 <h1>, got ${h1Count}`);
    let prevLevel = 0;
    for (const h of headings) {
      const level = Number(h.tag.slice(1));
      if (prevLevel > 0) {
        assert.ok(
          level <= prevLevel + 1,
          `[${context}] Heading level skipped from <h${prevLevel}> to <h${level}>`,
        );
      }
      prevLevel = level;
    }
  }

  if (requireLandmarks) {
    const mains = allEls.filter((el) => el.tag === 'main' || el.attrs.role === 'main');
    assert.equal(mains.length, 1, `[${context}] Expected exactly 1 <main> landmark, got ${mains.length}`);
  }

  return tree;
}

/**
 * Mounts a real React 19 component tree into MiniDOM using `react-dom/client` `createRoot` + `act`.
 */
export async function mountDom(renderFn, { url = 'https://aiwatchdogs.in/' } = {}) {
  const dom = createMiniDom(url);
  dom.install();
  const { createRoot } = await import('react-dom/client');
  const container = dom.document.createElement('div');
  dom.document.body.appendChild(container);
  const root = createRoot(container);

  const act = async (fn) => {
    await React.act(async () => {
      await fn();
    });
  };

  await act(() => {
    root.render(renderFn());
  });
  dom.flushRaf();

  const cleanup = async () => {
    await act(() => {
      root.unmount();
    });
    dom.uninstall();
  };

  return {
    container,
    document: dom.document,
    window: dom.window,
    flushRaf: dom.flushRaf,
    setPrefersDark: dom.setPrefersDark,
    act,
    rerender: async (nextRenderFn) => {
      await act(() => {
        root.render(nextRenderFn());
      });
      dom.flushRaf();
    },
    cleanup,
  };
}

export function resolveCssColor(rawValue, vars = {}, fallbackVars = {}, depth = 0) {
  if (depth > 10) throw new Error(`Cyclic CSS var() resolution for "${rawValue}"`);
  const val = String(rawValue || '').trim();
  const varMatch = val.match(/^var\(\s*(--[a-z0-9-]+)(?:\s*,\s*(.+))?\s*\)$/i);
  if (varMatch) {
    const varName = varMatch[1];
    const resolved = vars[varName] ?? fallbackVars[varName] ?? varMatch[2];
    if (!resolved) throw new Error(`Unresolved CSS var: ${varName}`);
    return resolveCssColor(resolved, vars, fallbackVars, depth + 1);
  }
  return val;
}

function parseColorRgba(color) {
  const clean = String(color || '').trim();
  const hexMatch = clean.match(/^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i);
  if (hexMatch) {
    const h = hexMatch[1];
    if (h.length === 3 || h.length === 4) {
      const r = parseInt(h[0] + h[0], 16) / 255;
      const g = parseInt(h[1] + h[1], 16) / 255;
      const b = parseInt(h[2] + h[2], 16) / 255;
      const a = h.length === 4 ? parseInt(h[3] + h[3], 16) / 255 : 1;
      return [r, g, b, a];
    }
    const r = parseInt(h.slice(0, 2), 16) / 255;
    const g = parseInt(h.slice(2, 4), 16) / 255;
    const b = parseInt(h.slice(4, 6), 16) / 255;
    const a = h.length === 8 ? parseInt(h.slice(6, 8), 16) / 255 : 1;
    return [r, g, b, a];
  }
  const rgbMatch = clean.match(
    /^rgba?\(\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)(?:\s*[,/]\s*([0-9.]+%?))?\s*\)$/i,
  );
  if (rgbMatch) {
    const parseCh = (v) => (v.endsWith('%') ? parseFloat(v) / 100 : parseFloat(v) / 255);
    const parseAlpha = (v) => {
      if (v === undefined) return 1;
      return v.endsWith('%') ? parseFloat(v) / 100 : parseFloat(v);
    };
    return [
      Math.max(0, Math.min(1, parseCh(rgbMatch[1]))),
      Math.max(0, Math.min(1, parseCh(rgbMatch[2]))),
      Math.max(0, Math.min(1, parseCh(rgbMatch[3]))),
      Math.max(0, Math.min(1, parseAlpha(rgbMatch[4]))),
    ];
  }
  throw new Error(`Unsupported color format for contrast check: ${color}`);
}

function compositeRgba(fg, bg) {
  const [fr, fgC, fb, fa] = fg;
  const [br, bgC, bb] = bg;
  if (fa >= 1) return [fr, fgC, fb];
  return [
    fr * fa + br * (1 - fa),
    fgC * fa + bgC * (1 - fa),
    fb * fa + bb * (1 - fa),
  ];
}

function luminanceRgb([r, g, b]) {
  const [lr, lg, lb] = [r, g, b].map((c) =>
    c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4,
  );
  return 0.2126 * lr + 0.7152 * lg + 0.0722 * lb;
}

export function relativeLuminance(color) {
  const [r, g, b] = parseColorRgba(color);
  return luminanceRgb([r, g, b]);
}

export function contrastRatio(fgColor, bgColor) {
  const bg = parseColorRgba(bgColor);
  const fg = compositeRgba(parseColorRgba(fgColor), bg);
  const l1 = luminanceRgb(fg);
  const l2 = luminanceRgb([bg[0], bg[1], bg[2]]);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

export function parseCssThemeVars(cssText) {
  const cleanCss = String(cssText || '').replace(/\/\*[\s\S]*?\*\//g, '');
  const extractBlock = (selectorRe) => {
    const vars = {};
    let m;
    while ((m = selectorRe.exec(cleanCss)) !== null) {
      let depth = 0;
      let i = m.index + m[0].length - 1;
      let body = '';
      for (; i < cleanCss.length; i++) {
        const ch = cleanCss[i];
        if (ch === '{') depth++;
        else if (ch === '}') {
          depth--;
          if (depth === 0) break;
        }
        if (depth >= 1 && !(depth === 1 && ch === '{')) body += ch;
      }
      for (const decl of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
        vars[decl[1].trim()] = decl[2].trim();
      }
    }
    return vars;
  };
  return {
    light: extractBlock(/(?:^|\n)\s*:root\s*\{/g),
    dark: extractBlock(/:root\[data-theme="dark"\]\s*\{/g),
  };
}

export function assertWcagContrast(
  vars,
  pairs,
  minRatio = 4.5,
  context = 'theme',
  fallbackVars = {},
) {
  const results = [];
  for (const [fgVar, bgVar, label = `${fgVar} on ${bgVar}`] of pairs) {
    const fgRaw = fgVar.startsWith('--') ? vars[fgVar] ?? fallbackVars[fgVar] : fgVar;
    const bgRaw = bgVar.startsWith('--') ? vars[bgVar] ?? fallbackVars[bgVar] : bgVar;
    assert.ok(
      fgRaw && bgRaw,
      `[${context}] Missing CSS vars for ${label}: ${fgVar}=${fgRaw}, ${bgVar}=${bgRaw}`,
    );
    const fg = resolveCssColor(fgRaw, vars, fallbackVars);
    const bg = resolveCssColor(bgRaw, vars, fallbackVars);
    const ratio = contrastRatio(fg, bg);
    assert.ok(
      ratio >= minRatio,
      `[${context}] WCAG AA contrast failed for ${label} (${fg} on ${bg}): ${ratio.toFixed(2)}:1 < ${minRatio}:1`,
    );
    results.push({ label, ratio });
  }
  return results;
}
