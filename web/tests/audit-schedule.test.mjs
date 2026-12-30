import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { assertRenderedA11y, loadWebModules, mountDom } from './helpers/renderHarness.mjs';

const mods = await loadWebModules([
  'src/router.tsx',
  'src/api/client.ts',
  'src/lib/schedule.ts',
  'src/components/Toast.tsx',
  'src/components/AgentView.tsx',
  'src/pages/MissionsPage.tsx',
]);
const { RouterProvider } = mods['src/router.tsx'];
const { api, normalizeMission } = mods['src/api/client.ts'];
const { matchesSchedule, parseScheduleParam } = mods['src/lib/schedule.ts'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { MissionsPage } = mods['src/pages/MissionsPage.tsx'];
const h = React.createElement;

const project = (n, audit_frequency, extra = {}) =>
  normalizeMission({
    id: n,
    slug: `project-${n}`,
    project_code: `P${n}`,
    title: `Audit project ${n}`,
    pillar: 'budget',
    methodology_code: 'P1',
    jurisdiction: 'Union of India',
    status: 'active',
    total_tasks: 10,
    completed_tasks: 5,
    audit_frequency,
    ...extra,
  });

test('schedule values are checked before use', () => {
  assert.equal(project(1, 'weekly').audit_frequency, 'weekly');
  assert.equal(project(1, 'toString').audit_frequency, undefined);
  assert.equal(parseScheduleParam('?schedule=recurring'), 'recurring');
  assert.equal(parseScheduleParam('?schedule=one_time'), 'one_time');
  assert.equal(parseScheduleParam('?schedule=hourly'), 'all');
  assert.equal(matchesSchedule({ audit_frequency: 'one_time' }, 'recurring'), false);
  assert.equal(matchesSchedule({}, 'recurring'), false);
  assert.equal(matchesSchedule({}, 'all'), true);
});

test('projects filter by schedule, keep the choice in the URL, and list open leads first', async () => {
  const orig = api.getMissions;
  api.getMissions = async () => [
    project(1, 'one_time'),
    project(2, 'daily'),
    project(3, 'monthly'),
    project(4, undefined),
    project(5, 'daily', { project_code: '', status: 'needs_data', methodology_code: '', total_tasks: 0, completed_tasks: 0 }),
  ];
  const mounted = await mountDom(
    () =>
      h(RouterProvider, null, h(AgentViewProvider, null, h(ToastProvider, null,
        h(MissionsPage, { onSelectFinding: () => {}, refreshTick: 0 })))),
    { url: 'https://aiwatchdogs.in/projects' },
  );
  const { container } = mounted;
  const settle = async () => {
    for (let i = 0; i < 5; i += 1) await mounted.act(async () => { await Promise.resolve(); });
  };
  const titles = () =>
    Array.from(container.querySelectorAll('.project-index-title a')).map((a) => a.textContent);
  const button = (label) =>
    Array.from(container.querySelectorAll('.project-schedule-controls button')).find((b) =>
      b.textContent.startsWith(label));
  const click = async (label) => {
    await mounted.act(() => button(label).click());
    await settle();
  };
  try {
    await settle();
    assert.equal(titles().length, 5);
    assert.equal(titles()[0], 'Audit project 5');
    assert.match(container.querySelector('#proposals').textContent, /Open leads/);
    assert.equal(button('Daily'), undefined);

    await click('Recurring');
    assert.equal(mounted.window.location.search, '?schedule=recurring');
    assert.equal(titles().length, 3);
    await click('Daily');
    assert.equal(mounted.window.location.search, '?schedule=daily');
    assert.deepEqual(titles().sort(), ['Audit project 2', 'Audit project 5']);
    assert.equal(button('Recurring').getAttribute('aria-pressed'), 'true');
    assert.doesNotMatch(container.innerHTML, /copy audit prompt/i);
    assertRenderedA11y(container.innerHTML, 'Projects filtered by schedule', { requireHeadingOrder: true });

    await click('One-time');
    assert.deepEqual(titles(), ['Audit project 1']);
    assert.equal(button('Daily'), undefined);
  } finally {
    api.getMissions = orig;
    await mounted.cleanup();
  }
});
