/**
 * Shared test harness for compiling real TypeScript/TSX modules against real React 19
 * (zero React/hook stubbing!), rendering static markup, validating rendered ARIA/HTML
 * invariants, and mounting live interactive components into MiniDOM via `createRoot`.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createMiniDom } from './miniDom.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const webDir = path.resolve(__dirname, '../..');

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

const harnessPlugin = {
  name: 'aw-test-harness',
  setup(build) {
    build.onLoad({ filter: /\.css$/ }, () => ({ contents: '', loader: 'js' }));
    build.onResolve({ filter: /^[^./]/ }, (args) => {
      if (REAL_PACKAGES.has(args.path)) {
        return { path: import.meta.resolve(args.path), external: true };
      }
      return null;
    });
  },
};

const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-web-harness-'));
const moduleCache = new Map();
let bundleCounter = 0;

process.on('exit', () => {
  try {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  } catch {
    // ignore cleanup error on exit
  }
});

/**
 * Compiles one or more TS/TSX source files together with `splitting: true` so they share
 * identical singleton module instances (RouterContext, ToastContext, theme store, dialogStack)
 * while resolving real `react`, `react-dom`, and `lucide-react` packages.
 */
export async function loadWebModules(relPaths) {
  const outdir = path.join(cacheDir, `bundle-${++bundleCounter}`);
  fs.mkdirSync(outdir, { recursive: true });
  const entryPoints = {};
  for (const rel of relPaths) {
    const key = rel.replace(/[^A-Za-z0-9_-]/g, '_');
    entryPoints[key] = path.join(webDir, rel);
  }
  await esbuild.build({
    entryPoints,
    bundle: true,
    splitting: true,
    format: 'esm',
    platform: 'node',
    jsx: 'automatic',
    define: { 'import.meta.env': '{}' },
    outdir,
    outExtension: { '.js': '.mjs' },
    plugins: [harnessPlugin],
  });
  const result = {};
  for (const rel of relPaths) {
    const key = rel.replace(/[^A-Za-z0-9_-]/g, '_');
    result[rel] = await import(pathToFileURL(path.join(outdir, `${key}.mjs`)).href);
  }
  return result;
}

/**
 * Compiles a single TS/TSX source file under `web/` using real React 19 & lucide-react.
 */
export async function loadWebModule(relPath, { fresh = false } = {}) {
  if (!fresh && moduleCache.has(relPath)) return moduleCache.get(relPath);
  const loaded = await loadWebModules([relPath]);
  const mod = loaded[relPath];
  if (!fresh) moduleCache.set(relPath, mod);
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

export function nodeText(node) {
  if (!node) return '';
  if (node.tag === '#text') return node.text;
  return node.children.map(nodeText).join('');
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
    allowGenericSpanAriaLabel = false,
    requireHeadingOrder = false,
    requireLandmarks = false,
  } = {},
) {
  const tree = parseHtml(html);
  const allEls = findAll(tree, () => true);
  const ids = new Set(allEls.map((el) => el.attrs.id).filter(Boolean));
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
      !allowGenericSpanAriaLabel &&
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

function parseHexColor(hex) {
  const clean = String(hex || '').trim().replace(/^#/, '');
  if (!/^[0-9a-f]{3}$|^[0-9a-f]{6}$/i.test(clean)) {
    throw new Error(`Unsupported color format for contrast check: ${hex}`);
  }
  const full = clean.length === 3 ? clean.replace(/(.)/g, '$1$1') : clean;
  return [
    parseInt(full.slice(0, 2), 16) / 255,
    parseInt(full.slice(2, 4), 16) / 255,
    parseInt(full.slice(4, 6), 16) / 255,
  ];
}

export function relativeLuminance(hex) {
  const [r, g, b] = parseHexColor(hex).map((c) =>
    c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4,
  );
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatio(fgHex, bgHex) {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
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

export function assertWcagContrast(vars, pairs, minRatio = 4.5, context = 'theme') {
  const results = [];
  for (const [fgVar, bgVar, label = `${fgVar} on ${bgVar}`] of pairs) {
    const fg = vars[fgVar];
    const bg = vars[bgVar];
    assert.ok(fg && bg, `[${context}] Missing CSS vars for ${label}: ${fgVar}=${fg}, ${bgVar}=${bg}`);
    const ratio = contrastRatio(fg, bg);
    assert.ok(
      ratio >= minRatio,
      `[${context}] WCAG AA contrast failed for ${label} (${fg} on ${bg}): ${ratio.toFixed(2)}:1 < ${minRatio}:1`,
    );
    results.push({ label, ratio });
  }
  return results;
}
