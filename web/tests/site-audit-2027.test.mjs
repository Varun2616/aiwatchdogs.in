import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { loadWebModules, mountDom } from './helpers/renderHarness.mjs';

const mods = await loadWebModules(['src/App.tsx', 'src/api/client.ts']);
const { App } = mods['src/App.tsx'];

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

async function open(path, replies) {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = new URL(typeof input === 'string' ? input : input.url, 'https://aiwatchdogs.in');
    return replies[url.pathname] ? replies[url.pathname]() : json({});
  };
  const mounted = await mountDom(() => React.createElement(App), {
    url: `https://aiwatchdogs.in${path}`,
  });
  await mounted.act(async () => {
    await new Promise((r) => setTimeout(r, 120));
  });
  return {
    text: mounted.container.textContent || '',
    title: mounted.document.title,
    close: async () => {
      globalThis.fetch = origFetch;
      await mounted.cleanup();
    },
  };
}

const missing = () => json({ detail: 'Not found' }, 404);

for (const [name, path, api] of [
  ['project', '/projects/no-such-project', '/api/missions/no-such-project'],
  ['finding', '/findings/fnd-nothing', '/api/findings/fnd-nothing'],
]) {
  test(`A mistyped ${name} address shows the not-found page`, async () => {
    const page = await open(path, { [api]: missing });
    try {
      assert.match(page.text, /We couldn’t find that page/);
      assert.match(page.title, /^Page Not Found/);
    } finally {
      await page.close();
    }
  });
}

test('A project page says how many findings are hidden and when it was last checked', async () => {
  const page = await open('/projects/demo', {
    '/api/missions/demo': () =>
      json({
        slug: 'demo',
        title: 'Demo audit',
        methodology_code: 'P1',
        audit_frequency: 'daily',
        frequency_basis: 'New papers come out daily.',
        last_checked_at: '2026-11-26T16:22:02Z',
        unpublished_findings_count: 1234,
        findings: [],
        tasks: [],
      }),
  });
  try {
    assert.match(page.text, /1,234 earlier findings from this project are not currently published/);
    assert.match(page.text, /Last check finished: 26 Nov 2026/);
  } finally {
    await page.close();
  }
});
