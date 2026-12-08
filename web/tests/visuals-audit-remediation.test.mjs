import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import React from 'react';
import {
  loadWebModules,
  mountDom,
  renderHtml,
} from './helpers/renderHarness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, '..');

const mods = await loadWebModules([
  'src/router.tsx',
  'src/components/AgentView.tsx',
  'src/components/Toast.tsx',
  'src/components/ProjectVisuals.tsx',
  'src/components/visuals/shared.ts',
  'src/components/visuals/ProjectProgressWidget.tsx',
  'src/components/visuals/BudgetAuditVisualizer.tsx',
  'src/components/visuals/WebsiteAuditVisualizer.tsx',
  'src/components/visuals/UnionBudgetVisualizer.tsx',
  'src/components/visuals/OneRoadTwoBillsVisualizer.tsx',
  'src/components/visuals/OneTeacherFiveGradesVisualizer.tsx',
  'src/components/visuals/ParliamentsToDoListVisualizer.tsx',
  'src/components/visuals/OnlyOneBidVisualiser.tsx',
  'src/components/visuals/SovereignLiesVisualiser.tsx',
  'src/components/visuals/AuditingGovernmentExamsVisualiser.tsx',
  'src/components/visuals/InnocentButLockedUpVisualiser.tsx',
  'src/components/visuals/SourceDiscoveryVisualizer.tsx',
  'src/components/visuals/p6Helpers.ts',
  'src/components/visuals/p8Helpers.ts',
  'src/components/visuals/p9Helpers.ts',
  'src/components/visuals/p10Helpers.ts',
]);

const { RouterProvider } = mods['src/router.tsx'];
const { AgentViewProvider } = mods['src/components/AgentView.tsx'];
const { ToastProvider } = mods['src/components/Toast.tsx'];
const {
  formatSignedPct,
  resolveMissionDataUrl,
  isExcludedEditorialFinding,
} = mods['src/components/visuals/shared.ts'];
const { ProjectProgressWidget } = mods['src/components/visuals/ProjectProgressWidget.tsx'];
const { BudgetAuditVisualizer } = mods['src/components/visuals/BudgetAuditVisualizer.tsx'];
const { WebsiteAuditVisualizer } = mods['src/components/visuals/WebsiteAuditVisualizer.tsx'];
const { UnionBudgetVisualizer } = mods['src/components/visuals/UnionBudgetVisualizer.tsx'];
const { OneRoadTwoBillsVisualizer } = mods['src/components/visuals/OneRoadTwoBillsVisualizer.tsx'];
const { OneTeacherFiveGradesVisualizer } =
  mods['src/components/visuals/OneTeacherFiveGradesVisualizer.tsx'];
const { ParliamentsToDoListVisualizer } =
  mods['src/components/visuals/ParliamentsToDoListVisualizer.tsx'];
const { OnlyOneBidVisualiser } = mods['src/components/visuals/OnlyOneBidVisualiser.tsx'];
const { SovereignLiesVisualiser } = mods['src/components/visuals/SovereignLiesVisualiser.tsx'];
const { AuditingGovernmentExamsVisualiser } =
  mods['src/components/visuals/AuditingGovernmentExamsVisualiser.tsx'];
const { InnocentButLockedUpVisualiser } =
  mods['src/components/visuals/InnocentButLockedUpVisualiser.tsx'];
const { SourceDiscoveryVisualizer } =
  mods['src/components/visuals/SourceDiscoveryVisualizer.tsx'];
const { p6NormalizeRecordedStatuses } = mods['src/components/visuals/p6Helpers.ts'];
const { p8FilterLeads, p8FilterSchemes } = mods['src/components/visuals/p8Helpers.ts'];
const { p9FilterLeads, p9FilterAuthorities } = mods['src/components/visuals/p9Helpers.ts'];

function wrapProviders(child) {
  return React.createElement(
    React.StrictMode,
    null,
    React.createElement(
      RouterProvider,
      null,
      React.createElement(
        AgentViewProvider,
        null,
        React.createElement(ToastProvider, null, child),
      ),
    ),
  );
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

/* ============================================================================
   WV-01: Mission CSV/JSON download links reject legacy `/projects/{slug}` paths
   ============================================================================ */

test('WV-01: resolveMissionDataUrl rejects bare /projects/<slug> page paths and preserves valid CSV/JSON endpoints', () => {
  const csvFallback = '/api/missions/union-budget-unspent-funds/documents.csv';
  const jsonFallback = '/api/missions/union-budget-unspent-funds/coverage.json';

  assert.equal(resolveMissionDataUrl('/projects/union-budget-unspent-funds', csvFallback), csvFallback);
  assert.equal(resolveMissionDataUrl('/projects/union-budget-unspent-funds', jsonFallback), jsonFallback);
  assert.equal(resolveMissionDataUrl('/missions/union-budget-unspent-funds', csvFallback), csvFallback);
  assert.equal(resolveMissionDataUrl('//evil.example/documents.csv', csvFallback), csvFallback);
  assert.equal(resolveMissionDataUrl('javascript:alert(1)', csvFallback), csvFallback);
  assert.equal(resolveMissionDataUrl(undefined, csvFallback), csvFallback);
  // Mismatched extension falls back to the requested data file type
  assert.equal(resolveMissionDataUrl('/api/missions/foo/coverage.json', csvFallback), csvFallback);
  assert.equal(resolveMissionDataUrl('/api/missions/foo/documents.csv', jsonFallback), jsonFallback);
  // Valid data endpoints are preserved
  assert.equal(
    resolveMissionDataUrl('/api/missions/union-budget-unspent-funds/documents.csv', csvFallback),
    '/api/missions/union-budget-unspent-funds/documents.csv',
  );
  assert.equal(
    resolveMissionDataUrl('/api/missions/union-budget-unspent-funds/coverage.json?v=2', jsonFallback),
    '/api/missions/union-budget-unspent-funds/coverage.json?v=2',
  );
});

test('WV-01: all 8 project visualizers emit /api/missions/<slug>/documents.csv & /coverage.json even when hub sends legacy /projects/<slug>', () => {
  const cases = [
    ['union-budget-unspent-funds', 'UB1', 'union_budget', UnionBudgetVisualizer],
    ['one-road-two-bills', 'OR1', 'one_road_two_bills', OneRoadTwoBillsVisualizer],
    ['one-teacher-five-grades', 'P5', 'one_teacher_five_grades', OneTeacherFiveGradesVisualizer],
    ['parliaments-to-do-list', 'P6', 'parliaments_to_do_list', ParliamentsToDoListVisualizer],
    ['only-one-bid', 'P7', 'only_one_bid', OnlyOneBidVisualiser],
    ['sovereign-lies', 'P8', 'sovereign_lies', SovereignLiesVisualiser],
    ['auditing-government-exams', 'P9', 'auditing_government_exams', AuditingGovernmentExamsVisualiser],
    ['innocent-but-locked-up', 'P10', 'innocent_but_locked_up', InnocentButLockedUpVisualiser],
  ];

  for (const [slug, code, key, Component] of cases) {
    const html = renderHtml(
      wrapProviders(
        React.createElement(Component, {
          mission: { slug, title: slug, methodology_code: code, total_tasks: 10 },
          visualSummary: {
            methodology_code: code,
            [key]: {
              documents_url: `/projects/${slug}`,
              coverage_url: `/projects/${slug}`,
            },
          },
        }),
      ),
    );
    assert.ok(
      html.includes(`href="/api/missions/${slug}/documents.csv"`),
      `${code} must fall back to /api/missions/${slug}/documents.csv`,
    );
    assert.ok(
      html.includes(`href="/api/missions/${slug}/coverage.json"`),
      `${code} must fall back to /api/missions/${slug}/coverage.json`,
    );
    assert.ok(
      !html.includes(`href="/projects/${slug}"`),
      `${code} must not link download buttons to /projects/${slug}`,
    );
  }
});

/* ============================================================================
   WV-03, WV-19, WV-21: ProjectProgressWidget donut, mosaic captions & A11y
   ============================================================================ */

test('WV-03: ProjectProgressWidget avoids double-counting peer_verify waiting leak on donut and uses task % in idle mosaic inspector', () => {
  const mission = {
    slug: 'union-budget-unspent-funds',
    title: 'Union Budget',
    methodology_code: 'UB1',
    total_tasks: 100,
    completed_tasks: 100,
    peer_checks_total: 300,
    peer_checks_done: 0,
    peer_checks_open: 300,
    reviews_required: 300,
    reviews_done: 0,
    reviews_remaining: 300,
    required_reviews: 3,
  };
  const tasks = [
    { id: 't-1', title: 'Task 1', status: 'completed', task_type: 'audit' },
  ];
  const html = renderHtml(
    wrapProviders(
      React.createElement(ProjectProgressWidget, {
        mission,
        tasks,
        visualSummary: {
          status_counts: {
            completed: 100,
            claimed: 0,
            queued: 0,
            waiting: 300, // legacy Hub bug: pv_open placed in waiting
            planned: 0,
            total: 100,
            audits_done: 100,
            audits_total: 100,
            checks_done: 0,
            checks_total: 300,
            reviews_required: 300,
            reviews_done: 0,
            reviews_remaining: 300,
            required_reviews: 3,
          },
        },
      }),
    ),
  );

  // Must NOT show a Waiting slice or 300 / 100 Waiting
  assert.doesNotMatch(html, /Waiting: 300 of 100/);
  assert.doesNotMatch(html, /pv-swatch--waiting/);
  // Must show Done 70.0% overall on donut & 30.0% review left
  assert.match(html, /70\.0%/);
  assert.match(html, /30\.0%/);
  // Idle mosaic inspector must show unweighted task completion (100.0%) next to Open (0.0%)
  assert.match(html, /<strong>100<\/strong> Done \(100\.0%\)/);
  assert.match(html, /<strong>0<\/strong> Open \(0\.0%\)/);
});

test('WV-03: ProjectProgressWidget still renders genuine primary waiting tasks when within primary remainder', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(ProjectProgressWidget, {
        mission: {
          slug: 'sample-wait',
          title: 'Sample',
          total_tasks: 100,
          completed_tasks: 60,
        },
        tasks: [{ id: 't-1', title: 'Waiting task', status: 'waiting', task_type: 'audit' }],
        visualSummary: {
          status_counts: {
            completed: 60,
            claimed: 10,
            queued: 20,
            waiting: 10,
            planned: 0,
            total: 100,
            audits_done: 60,
            audits_total: 100,
            checks_done: 0,
            checks_total: 0,
          },
        },
      }),
    ),
  );
  assert.match(html, /Waiting: 10 of 100 \(10\.0%\)/);
  assert.match(html, /pv-swatch--waiting/);
});

test('WV-21: ProjectProgressWidget labels truncated mosaic accurately when initial tasks are completed', () => {
  const completedTasks = Array.from({ length: 130 }, (_, idx) => ({
    id: `t-${idx + 1}`,
    title: `Completed Task ${idx + 1}`,
    status: 'completed',
    task_type: 'audit',
  }));
  const htmlCompleted = renderHtml(
    wrapProviders(
      React.createElement(ProjectProgressWidget, {
        mission: {
          slug: 'large-proj',
          title: 'Large',
          total_tasks: 1000,
          completed_tasks: 500,
          tasks_truncated: true,
        },
        tasks: completedTasks,
      }),
    ),
  );
  assert.match(htmlCompleted, /Task mosaic · first 130 tasks/);
  assert.match(htmlCompleted, /Tasks 1–100 of 130 shown/);
  assert.match(htmlCompleted, /aria-label="First 130 tasks of 1000"/);
  assert.doesNotMatch(htmlCompleted, /first 130 open tasks/i);
  assert.doesNotMatch(htmlCompleted, /Open tasks 1–100/);

  const openTasks = Array.from({ length: 130 }, (_, idx) => ({
    id: `q-${idx + 1}`,
    title: `Open Task ${idx + 1}`,
    status: 'queued',
    task_type: 'audit',
  }));
  const htmlOpen = renderHtml(
    wrapProviders(
      React.createElement(ProjectProgressWidget, {
        mission: {
          slug: 'large-proj',
          title: 'Large',
          total_tasks: 1000,
          completed_tasks: 0,
          tasks_truncated: true,
        },
        tasks: openTasks,
      }),
    ),
  );
  assert.match(htmlOpen, /Task mosaic · first 130 open tasks/);
  assert.match(htmlOpen, /Open tasks 1–100 of 130 shown/);
});

test('WV-19: ProjectProgressWidget separates focus/hover from pinned click state and supports Enter/Space keyboard toggle on SVG circle', async () => {
  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(ProjectProgressWidget, {
        mission: {
          slug: 'a11y-donut',
          title: 'A11y Donut',
          total_tasks: 10,
          completed_tasks: 6,
        },
        tasks: [
          { id: '1', title: 'T1', status: 'completed', task_type: 'audit' },
          { id: '2', title: 'T2', status: 'queued', task_type: 'audit' },
        ],
      }),
    ),
  );
  try {
    const circle = mounted.container.querySelector('.pv-donut-arc');
    assert.ok(circle, 'Interactive SVG donut circle must exist');
    assert.equal(circle.getAttribute('role'), 'button');
    assert.equal(circle.getAttribute('aria-pressed'), 'false');

    // Simulate touch tap / desktop hover-then-click: focus precedes click
    await mounted.act(() => {
      circle.focus();
    });
    assert.ok(mounted.container.querySelector('.pv-tooltip--donut'), 'Focus shows tooltip preview');
    assert.equal(circle.getAttribute('aria-pressed'), 'false', 'Focus does not pin');

    await mounted.act(() => {
      circle.click();
    });
    assert.equal(circle.getAttribute('aria-pressed'), 'true', 'First click after focus pins instead of toggling off');
    assert.ok(mounted.container.querySelector('.pv-tooltip--donut'), 'Tooltip stays open after click');

    // Blur does not close pinned tooltip
    await mounted.act(() => {
      circle.blur();
    });
    assert.ok(mounted.container.querySelector('.pv-tooltip--donut'), 'Tooltip stays pinned after blur');

    // Keyboard Enter unpins, then Space pins again
    await mounted.act(() => {
      circle.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    });
    assert.equal(circle.getAttribute('aria-pressed'), 'false', 'Enter toggles pinned state off');
    assert.equal(mounted.container.querySelector('.pv-tooltip--donut'), null);

    await mounted.act(() => {
      circle.dispatchEvent(new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true }));
    });
    assert.equal(circle.getAttribute('aria-pressed'), 'true', 'Space activates SVG role="button"');
    assert.ok(mounted.container.querySelector('.pv-tooltip--donut'));

    await mounted.act(() => {
      circle.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    });
    assert.equal(circle.getAttribute('aria-pressed'), 'false', 'Escape dismisses pinned tooltip');
  } finally {
    await mounted.cleanup();
  }
});

/* ============================================================================
   WV-04: UnionBudgetVisualizer legacy `re_only` & Wave 3 `revised` handling
   ============================================================================ */

test('WV-04: UnionBudgetVisualizer handles both legacy compares="re_only" and compares="revised" without showing "0 with actuals"', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(UnionBudgetVisualizer, {
        mission: {
          slug: 'union-budget-unspent-funds',
          title: 'Union Budget',
          methodology_code: 'UB1',
        },
        visualSummary: {
          union_budget: {
            lines: 19215,
            statements: 1163,
            financial_years: ['2015-16', '2025-26'],
            leads: 1,
            below_estimate_cr: 500,
            years: [
              {
                year: '2015-16',
                tasks: 729,
                done: 100,
                claimed: 0,
                open: 629,
                pct: 13.7,
                lines: 1200,
                with_actuals: 0,
                budget_estimate_cr: 10000,
                leads: 0,
                below_estimate_cr: 0,
                compares: 're_only',
              },
              {
                year: '2025-26',
                tasks: 875,
                done: 50,
                claimed: 0,
                open: 825,
                pct: 5.7,
                lines: 1400,
                with_actuals: 0,
                budget_estimate_cr: 12000,
                leads: 1,
                below_estimate_cr: 500,
                compares: 'revised',
                actuals_reason: 'not_published',
              },
            ],
            top_leads: [
              {
                finding_id: 'ub-re-1',
                entity_name: 'Ministry of Example',
                title: 'Scheme X',
                fiscal_year: 'FY2025-26',
                budget_estimate_cr: 2000,
                revised_estimate_cr: 1500,
                actual_cr: null,
                below_estimate_cr: 500,
                below_estimate_pct: null,
                revised_cut_pct: 25.0,
                compare: 're_only',
                status: 'peer_review',
              },
            ],
          },
        },
      }),
    ),
  );
  assert.doesNotMatch(html, /0 with actuals/);
  assert.match(html, /Revised vs budget; actuals unavailable or unmatched/);
  assert.match(html, /Revised vs budget; actuals not published yet/);
  assert.match(html, /25\.0% \(RE vs BE\)/);
});

/* ============================================================================
   WV-05 & WV-24: formatSignedPct safety & OneTeacherFiveGradesVisualizer
   ============================================================================ */

test('WV-24: formatSignedPct guards non-finite, null, undefined, and string inputs cleanly', () => {
  assert.equal(formatSignedPct(24.56), '+24.6%');
  assert.equal(formatSignedPct(-10.2), '-10.2%');
  assert.equal(formatSignedPct(0), '0.0%');
  assert.equal(formatSignedPct('15.5'), '+15.5%');
  assert.equal(formatSignedPct(NaN), '—');
  assert.equal(formatSignedPct(Infinity), '—');
  assert.equal(formatSignedPct(-Infinity), '—');
  assert.equal(formatSignedPct(null), '—');
  assert.equal(formatSignedPct(undefined), '—');
  assert.equal(formatSignedPct(''), '—');
  assert.equal(formatSignedPct('not-a-number'), '—');
});

test('WV-05 & WV-24: OneTeacherFiveGradesVisualizer uses dynamic baseline scope/year, sorts top_states by share DESC, and clamps bars', () => {
  const html = renderHtml(
    wrapProviders(
      React.createElement(OneTeacherFiveGradesVisualizer, {
        mission: {
          slug: 'one-teacher-five-grades',
          title: 'One Teacher, Five Grades',
          methodology_code: 'P5',
        },
        visualSummary: {
          one_teacher_five_grades: {
            academic_years: ['2023-24', '2024-25'],
            states_covered: 36,
            leads: 3,
            national_baseline: {
              single_teacher_schools: 12000,
              single_teacher_enrolments: 450000,
            },
            years: [
              {
                year: '2023-24',
                tasks: 36,
                done: 0,
                claimed: 0,
                open: 36,
                pct: 0,
                leads: 0,
                all_india_single_teacher_schools: 0,
                all_india_single_teacher_enrolments: 0,
              },
            ],
            top_states: [
              {
                finding_id: 'f-low',
                state_name: 'Bihar',
                academic_year: '2024-25',
                status: 'peer_review',
                signal_category: 'gov_primary_understaffed',
                single_teacher_schools: 500,
                total_schools: 10000,
                single_teacher_share_pct: 5.0,
                single_teacher_enrolments: 90000,
                students_per_single_teacher: 40,
                gov_primary_schools: 5000,
                gov_primary_teachers_per_school: 1.8,
              },
              {
                finding_id: 'f-zero',
                state_name: 'Kerala',
                academic_year: '2024-25',
                status: 'peer_review',
                signal_category: 'gov_primary_understaffed',
                single_teacher_schools: 0,
                total_schools: 5000,
                single_teacher_share_pct: 0,
                single_teacher_enrolments: 0,
                students_per_single_teacher: 0,
                gov_primary_schools: 2000,
                gov_primary_teachers_per_school: 1.9,
              },
              {
                finding_id: 'f-high',
                state_name: 'Jharkhand',
                academic_year: '2024-25',
                status: 'verified',
                signal_category: 'high_single_teacher_concentration',
                single_teacher_schools: 8000,
                total_schools: 32000,
                single_teacher_share_pct: 25.0,
                single_teacher_enrolments: 200000,
                students_per_single_teacher: 25,
                gov_primary_schools: 15000,
                gov_primary_teachers_per_school: 1.5,
              },
            ],
          },
        },
      }),
    ),
  );

  // Dynamic year + flagged-states scope (never hardcoded 2025-26 All-India for partial subset)
  assert.doesNotMatch(html, /2025-26 All-India/);
  assert.match(html, /12,000 single-teacher schools \(2024-25 flagged states\)/);
  // 0-value year cell renders em-dash rather than "0 schools"
  assert.doesNotMatch(html, /0 schools/);
  // Sorted DESC by single_teacher_share_pct: Jharkhand -> Bihar -> Kerala
  const jhIdx = html.indexOf('Jharkhand');
  const brIdx = html.indexOf('Bihar');
  const klIdx = html.indexOf('Kerala');
  assert.ok(jhIdx > 0 && brIdx > jhIdx && klIdx > brIdx, 'top_states must be sorted by share DESC');
  // Zero share renders 0% bar width (not 4%)
  assert.match(html, /style="width:0%"/);
});

/* ============================================================================
   WV-06, WV-07, WV-19, WV-20: WebsiteAuditVisualizer
   ============================================================================ */

test('WV-06, WV-07, WV-19, WV-20: WebsiteAuditVisualizer enriches metadata, joins live matrix %, excludes N/A from % Found, fixes reason pills & focus/click race, and syncs section/framework filters', async () => {
  const origFetch = globalThis.fetch;
  const fetchedUrls = [];
  globalThis.fetch = async (url) => {
    fetchedUrls.push(String(url));
    const payload = {
      summary: {
        total_checkpoints: 2,
        gigw_checkpoints: 1,
        rti_checkpoints: 1,
        statutory_other_checkpoints: 0,
        automated_http_html: 2,
        agent_inspection: 0,
        internal_governance: 0,
        w1_automated_checks_count: 2,
      },
      sections: [
        {
          id: 'quality',
          name: 'GIGW 3.0 · Quality Guidelines',
          short_name: 'Quality',
          framework: 'GIGW 3.0',
          total_checkpoints: 1,
          automated_count: 1,
          agent_count: 0,
          internal_count: 0,
          w1_check_keys: ['hsts_header'],
          avg_observed_pct: null, // static matrix returns null
        },
        {
          id: 'dopt_rti',
          name: 'RTI Act 2005 · DoPT Proactive Disclosure',
          short_name: 'RTI / DoPT',
          framework: 'RTI Act 2005',
          total_checkpoints: 1,
          automated_count: 1,
          agent_count: 0,
          internal_count: 0,
          w1_check_keys: ['rti_link'],
          avg_observed_pct: null,
        },
      ],
      checkpoints: [
        {
          id: 'GIGW-Q-01',
          section_id: 'quality',
          section_name: 'GIGW 3.0 · Quality Guidelines',
          framework: 'GIGW 3.0',
          title: 'HSTS strict transport header',
          requirement_text: 'Serve Strict-Transport-Security header.',
          verification_mode: 'automated_http_html',
          automation_coverage: 'full',
          w1_check_keys: ['hsts_header'],
          observed_pct: null,
        },
        {
          id: 'RTI-4-1-b-i',
          section_id: 'dopt_rti',
          section_name: 'RTI Act 2005 · DoPT Proactive Disclosure',
          framework: 'RTI Act 2005',
          title: 'Prominent RTI disclosure link',
          requirement_text: 'Provide RTI proactive disclosure link.',
          verification_mode: 'automated_http_html',
          automation_coverage: 'full',
          w1_check_keys: ['rti_link'],
          observed_pct: null,
        },
      ],
    };
    return {
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(payload),
      json: async () => payload,
    };
  };

  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(WebsiteAuditVisualizer, {
        mission: { slug: 'gov-in-public-information', title: 'Gov.in', methodology_code: 'W1' },
        visualSummary: {
          website_audit: {
            batches_done: 10,
            batches_total: 1000,
            hosts_observed: 96,
            hosts_unassessable: 4,
            hosts_total: 100,
            matrix_endpoint: '/api/missions/gov-in-public-information/matrix',
            // Legacy Hub omits section, framework, checkpoint_ids, and emits raw lowercase labels
            checkpoints: [
              {
                key: 'hsts_header',
                label: 'hsts header',
                observed: 80,
                not_observed: 20,
                unassessable: 0,
                not_applicable: 0,
                observed_pct: 80,
                not_observed_pct: 20,
                unassessable_pct: 0,
              },
              {
                key: 'rti_link',
                label: 'rti link',
                observed: 30,
                not_observed: 0,
                unassessable: 0,
                not_applicable: 70, // 70% exempt/N/A; 100% of applicable passed!
                observed_pct: 100,
                not_observed_pct: 0,
                unassessable_pct: 0,
                not_applicable_pct: 70,
              },
            ],
            reasons: {
              contact_unavailable: 12,
              robots_restricted: 4,
            },
          },
        },
      }),
    ),
  );

  try {
    await mounted.act(async () => {
      await flushMicrotasks(10);
    });

    const text = mounted.container.textContent || '';
    // WV-06: raw labels humanized & live observed_pct joined onto Panel A sections & Panel C rows
    assert.match(text, /HSTS header/);
    assert.match(text, /RTI link/);
    assert.match(text, /80\.0% obs/);
    assert.match(text, /100\.0% obs/);
    assert.doesNotMatch(text, /Pending/);

    // WV-07: headline % Found for rti_link is 100.0% (NOT deflated to 30.0% by 70 N/A hosts!)
    const rows = Array.from(mounted.container.querySelectorAll('.pv-gigw-row'));
    const rtiRow = rows.find((r) => (r.textContent || '').includes('RTI link'));
    assert.ok(rtiRow, 'RTI link row must render');
    assert.match(rtiRow.querySelector('.pv-gigw-val')?.textContent || '', /100\.0%/);
    // Bar segment widths still sum to 100% (30% obs + 70% N/A)
    const obsSeg = rtiRow.querySelector('.pv-gigw-seg--obs');
    const naSeg = rtiRow.querySelector('.pv-gigw-seg--na');
    assert.ok(obsSeg && naSeg);
    assert.equal(obsSeg.style.width, '30%');
    assert.equal(naSeg.style.width, '70%');

    // WV-19: focus then click on stacked bar segment pins tooltip instead of toggling off
    await mounted.act(() => {
      obsSeg.focus();
    });
    await mounted.act(() => {
      obsSeg.click();
    });
    assert.equal(obsSeg.getAttribute('aria-pressed'), 'true');
    assert.ok(rtiRow.querySelector('.pv-tooltip--bar'));
    // Second click unpins & hides tooltip cleanly under <StrictMode>
    await mounted.act(() => {
      obsSeg.click();
    });
    assert.equal(obsSeg.getAttribute('aria-pressed'), 'false');
    assert.equal(rtiRow.querySelector('.pv-tooltip--bar'), null);

    // WV-07 & WV-19: reason pills are native <button>s and contact_unavailable is not divided by hosts_unassessable
    const reasonButtons = Array.from(mounted.container.querySelectorAll('.pv-reason-pill'));
    assert.equal(reasonButtons.length, 2, 'Reason pills must render');
    for (const btn of reasonButtons) {
      assert.equal(btn.tagName.toLowerCase(), 'button', 'Reason pill must be a native <button>');
    }
    const contactBtn = reasonButtons.find((b) => (b.textContent || '').includes('Contact page unavailable'));
    assert.ok(contactBtn);
    await mounted.act(() => {
      contactBtn.focus();
    });
    await mounted.act(() => {
      contactBtn.click();
    });
    assert.equal(contactBtn.getAttribute('aria-pressed'), 'true');
    assert.equal(
      contactBtn.querySelector('[role="tooltip"]'),
      null,
      'VF-H08: role="tooltip" must be a sibling of <button>, never nested inside it',
    );
    const tipId = contactBtn.getAttribute('aria-describedby');
    assert.ok(tipId, 'Active reason button must reference sibling tooltip via aria-describedby');
    const pillTipEl = contactBtn.parentElement?.querySelector('.pv-tooltip--pill');
    assert.equal(pillTipEl?.id, tipId);
    const pillTip = pillTipEl?.textContent || '';
    assert.match(pillTip, /12\.0% of total/);
    assert.doesNotMatch(pillTip, /of unreachable/i);
    // Second click unpins & hides reason tooltip cleanly under <StrictMode>
    await mounted.act(() => {
      contactBtn.click();
    });
    assert.equal(contactBtn.getAttribute('aria-pressed'), 'false');
    assert.equal(contactBtn.parentElement?.querySelector('.pv-tooltip--pill'), null);

    // WV-06 & WV-20: click RTI Act 2005 framework tab -> filters Panel B to RTI link only;
    // then click dimmed GIGW 3.0 section card -> reconciles frameworkFilter so Panel C is NOT 0 of 2!
    const fwButtons = Array.from(mounted.container.querySelectorAll('.pv-matrix-tabs button'));
    const rtiTab = fwButtons.find((b) => (b.textContent || '').includes('RTI Act 2005'));
    assert.ok(rtiTab);
    await mounted.act(() => {
      rtiTab.click();
    });
    const rowsAfterRti = Array.from(mounted.container.querySelectorAll('.pv-gigw-row'));
    assert.equal(rowsAfterRti.length, 1, 'RTI Act 2005 tab filters Panel B to RTI checks via matrix metadata');
    assert.match(rowsAfterRti[0].textContent || '', /RTI link/);

    const sectionCards = Array.from(mounted.container.querySelectorAll('.pv-section-card'));
    const gigwCard = sectionCards.find((b) => (b.textContent || '').includes('Quality Guidelines'));
    assert.ok(gigwCard);
    await mounted.act(() => {
      gigwCard.click();
    });
    const matrixTitle = mounted.container.querySelector('.pv-matrix-title')?.textContent || '';
    assert.match(matrixTitle, /1 of 2/, 'Selecting GIGW section while RTI tab was active must reconcile frameworkFilter');
  } finally {
    globalThis.fetch = origFetch;
    await mounted.cleanup();
  }
});

test('WV-06: WebsiteAuditVisualizer fetches /api/missions/<slug>/matrix at 0 batches even when visualSummary is absent', async () => {
  const origFetch = globalThis.fetch;
  let requestedUrl = null;
  globalThis.fetch = async (url) => {
    requestedUrl = String(url);
    const payload = {
      summary: {
        total_checkpoints: 1,
        gigw_checkpoints: 1,
        rti_checkpoints: 0,
        statutory_other_checkpoints: 0,
        automated_http_html: 1,
        agent_inspection: 0,
        internal_governance: 0,
        w1_automated_checks_count: 1,
      },
      sections: [
        {
          id: 'quality',
          name: 'GIGW 3.0 · Quality Guidelines',
          short_name: 'Quality',
          framework: 'GIGW 3.0',
          total_checkpoints: 1,
          automated_count: 1,
          agent_count: 0,
          internal_count: 0,
          w1_check_keys: ['hsts_header'],
          avg_observed_pct: null,
        },
      ],
      checkpoints: [
        {
          id: 'GIGW-Q-01',
          section_id: 'quality',
          section_name: 'GIGW 3.0 · Quality Guidelines',
          framework: 'GIGW 3.0',
          title: 'Zero-batch Matrix Row',
          requirement_text: 'Requirement text',
          verification_mode: 'automated_http_html',
          automation_coverage: 'full',
          w1_check_keys: ['hsts_header'],
          observed_pct: null,
        },
      ],
    };
    return {
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      text: async () => JSON.stringify(payload),
      json: async () => payload,
    };
  };

  const mounted = await mountDom(() =>
    wrapProviders(
      React.createElement(WebsiteAuditVisualizer, {
        mission: {
          slug: 'gov-in-public-information',
          title: 'Gov.in',
          methodology_code: 'W1',
          total_tasks: 1000,
          completed_tasks: 0,
        },
        visualSummary: undefined,
      }),
    ),
  );
  try {
    await mounted.act(async () => {
      await flushMicrotasks(8);
    });
    assert.equal(requestedUrl, '/api/missions/gov-in-public-information/matrix');
    const text = mounted.container.textContent || '';
    assert.match(text, /0 of 1,000 batches reported yet/);
    assert.match(text, /Zero-batch Matrix Row/);
  } finally {
    globalThis.fetch = origFetch;
    await mounted.cleanup();
  }
});

/* ============================================================================
   WV-09: ProjectVisuals M5 dispatch & BudgetAuditVisualizer exposure/FY/bars
   ============================================================================ */

test('WV-09: ProjectVisuals routes both P1 and M5 to BudgetAuditVisualizer', () => {
  const src = fs.readFileSync(path.join(webDir, 'src/components/ProjectVisuals.tsx'), 'utf8');
  assert.match(src, /code === 'P1' \|\| code === 'M5'/);
});

test('WV-09: BudgetAuditVisualizer never labels unverified exposure or audited volume as verified, filters inactive fallback findings, deduplicates FY prefix, and avoids mixing null-pct bars under 20% threshold', () => {
  // Case 1: legacy combined total_exposure_inr_cr with both verified & peer_review
  const htmlLegacy = renderHtml(
    wrapProviders(
      React.createElement(BudgetAuditVisualizer, {
        mission: { slug: 'police-finances', title: 'Police Finances', methodology_code: 'P1' },
        visualSummary: {
          budget_audit: {
            verified_count: 1,
            peer_review_count: 5,
            cleared_count: 2,
            disputed_count: 0,
            total_exposure_inr_cr: 500,
            top_divergences: [
              {
                finding_id: 'div-1',
                entity_name: 'Maharashtra Police',
                title: 'Variance item',
                pct_difference: 45,
                monetary_exposure_inr_cr: 120,
                status: 'verified',
                severity: 'high',
                fiscal_year: 'FY2024-27',
                rule_triggered: 'P1-VARIANCE',
              },
              {
                finding_id: 'div-2',
                entity_name: 'Assam Police',
                title: 'Amount-only item',
                pct_difference: null,
                monetary_exposure_inr_cr: 380,
                status: 'peer_review',
                severity: 'medium',
                fiscal_year: '2024-25',
                rule_triggered: 'P1-EXPOSURE',
              },
            ],
            groups: [],
          },
        },
      }),
    ),
  );
  assert.match(htmlLegacy, /₹500 Cr reported exposure \(1 verified\)/);
  assert.doesNotMatch(htmlLegacy, /₹500 Cr verified/);
  assert.match(htmlLegacy, /FY 2024-27/);
  assert.doesNotMatch(htmlLegacy, /FY FY2024-27/);
  // Only the row with pct_difference renders the 20% threshold line
  const thresholdMatches = htmlLegacy.match(/pv-div-threshold/g) || [];
  assert.equal(thresholdMatches.length, 1, 'Null-pct row must not render under 20% pct threshold');

  // Case 2: Wave 3 separated verified_exposure_inr_cr
  const htmlSplit = renderHtml(
    wrapProviders(
      React.createElement(BudgetAuditVisualizer, {
        mission: { slug: 'police-finances', title: 'Police Finances', methodology_code: 'M5' },
        visualSummary: {
          budget_audit: {
            verified_count: 1,
            peer_review_count: 5,
            cleared_count: 0,
            disputed_count: 0,
            verified_exposure_inr_cr: 10,
            total_exposure_inr_cr: 500,
            top_divergences: [],
            groups: [],
          },
        },
      }),
    ),
  );
  assert.match(htmlSplit, /₹10 Cr verified/);
  assert.match(htmlSplit, /₹500 Cr reported exposure total/);

  // Case 3: Missing budget summary falls back to audited volume (never "verified") & filters inactive findings
  const htmlFallback = renderHtml(
    wrapProviders(
      React.createElement(BudgetAuditVisualizer, {
        mission: {
          slug: 'police-finances',
          title: 'Police Finances',
          methodology_code: 'P1',
          verified_findings_count: 2,
          unique_coverage_inr_cr: 800,
        },
        visualSummary: undefined,
        findings: [
          { id: '1', title: 'Active Lead', entity_name: 'Active Force', status: 'verified', anomaly_metrics: { pct_difference: 30 }, monetary_exposure_inr: 1e8 },
          { id: '2', title: 'Cleared Lead', entity_name: 'Cleared Force', status: 'cleared' },
          { id: '3', title: 'Retracted Lead', entity_name: 'Retracted Force', status: 'retracted_false_positive' },
          { id: '4', title: 'Editorial Hold', entity_name: 'Hold Force', status: 'editorial_review' },
          { id: '5', title: 'Disputed Lead', entity_name: 'Disputed Force', status: 'disputed' },
        ],
      }),
    ),
  );
  assert.match(htmlFallback, /₹800 Cr audited/);
  assert.doesNotMatch(htmlFallback, /₹800 Cr verified/);
  assert.match(htmlFallback, /Active Force/);
  assert.doesNotMatch(htmlFallback, /Cleared Force|Retracted Force|Hold Force|Disputed Force/);
});

/* ============================================================================
   WV-11, WV-13, WV-17, WV-18, WV-22, WV-23: P6–P10 & SourceDiscoveryVisualizer
   ============================================================================ */

test('WV-18, WV-11, WV-13, WV-23: P6 status normalization, ministry sort, empty anchor quotes, truncation disclosure, and aria-pressed', () => {
  const norm = p6NormalizeRecordedStatuses({
    pending: 10,
    partially_implemented: 5,
    partly_fulfilled: 3,
    not_fulfilled: 2,
    dropped_without_fulfillment: 4,
    fulfilled: 12,
    archived_unclassified: 1,
  });
  assert.deepEqual(norm, {
    pending: 12,
    fulfilled: 12,
    partly: 8,
    dropped: 4,
    other: 1,
    total: 37,
  });

  const html = renderHtml(
    wrapProviders(
      React.createElement(ParliamentsToDoListVisualizer, {
        mission: { slug: 'parliaments-to-do-list', title: 'P6', methodology_code: 'P6' },
        visualSummary: {
          parliaments_to_do_list: {
            total_tasks: 500,
            ministries_covered: 56,
            anchor_case: {
              house: 'Lok Sabha',
              assurance_ref: 'SQ-18/07/544',
              ministry: 'Road Transport',
              subject: 'Highway upgrade',
              recorded_status: 'PENDING',
              original_promise: '',
              followup_answer: '',
            },
            ministries: [
              { ministry: 'Road Transport', ministry_key: 'road', tasks: 25, done: 0, claimed: 0, open: 25, leads: 0, pending_count: 13, fulfilled_count: 12 },
              { ministry: 'Tourism', ministry_key: 'tourism', tasks: 22, done: 0, claimed: 0, open: 22, leads: 0, pending_count: 20, fulfilled_count: 2 },
            ],
          },
        },
      }),
    ),
  );
  // Sorted by pending_count DESC inside ministry table: Tourism (20) before Road Transport (13)
  const ministryTableHtml = html.slice(html.indexOf('pv-p6-ministries-table'));
  assert.ok(
    ministryTableHtml.indexOf('Tourism') > 0 &&
      ministryTableHtml.indexOf('Tourism') < ministryTableHtml.indexOf('Road Transport'),
  );
  // Empty original_promise renders em-dash rather than empty smart quotes
  assert.doesNotMatch(html, /“”|&ldquo;&rdquo;/);
  // Truncation disclosed (top 2 of 56)
  assert.match(html, /top 2 of 56/);
  // Filter pills carry aria-pressed
  assert.match(html, /aria-pressed="true"/);
});

test('WV-13 & WV-23: P7 discloses truncation & adds aria-pressed; P8/P9 tier filters exclude empty jurisdiction_level & infer from jurisdiction prefix', () => {
  // P8 tier filter
  const p8Leads = [
    { finding_id: '1', jurisdiction_level: '', jurisdiction: '', scheme_category: 'tax' },
    { finding_id: '2', jurisdiction_level: '', jurisdiction: 'state:Maharashtra', scheme_category: 'tax' },
    { finding_id: '3', jurisdiction_level: 'union', jurisdiction: 'Union', scheme_category: 'tax' },
  ];
  assert.deepEqual(
    p8FilterLeads(p8Leads, 'union').map((l) => l.finding_id),
    ['3'],
    'Empty jurisdiction_level must not leak into union tier',
  );
  assert.deepEqual(
    p8FilterLeads(p8Leads, 'state').map((l) => l.finding_id),
    ['2'],
    'state: prefix infers state tier while empty record is excluded',
  );
  assert.equal(p8FilterSchemes([{ scheme_slug: 's1', scheme_name: 'S1', jurisdiction_level: '', jurisdiction: '' }], '', 'ut').length, 0);

  // P9 tier filter
  const p9Leads = [
    { case_key: '1', jurisdiction_level: '', jurisdiction: '', disruption_type: 'postponed' },
    { case_key: '2', jurisdiction_level: '', jurisdiction: 'ut:Delhi', disruption_type: 'postponed' },
    { case_key: '3', jurisdiction_level: 'state', jurisdiction: 'state:Bihar', disruption_type: 'postponed' },
  ];
  assert.deepEqual(
    p9FilterLeads(p9Leads, '', 'all', 'state').map((l) => l.case_key),
    ['3'],
    'Empty jurisdiction_level must not leak into P9 state tier',
  );
  assert.deepEqual(
    p9FilterLeads(p9Leads, '', 'all', 'ut').map((l) => l.case_key),
    ['2'],
  );
  assert.equal(p9FilterAuthorities([{ authority_key: 'a1', authority: 'A1', jurisdiction_level: '', jurisdiction: '' }], '', 'union').length, 0);

  // P7 jurisdiction pills have aria-pressed and truncated authorities disclosed
  const p7Html = renderHtml(
    wrapProviders(
      React.createElement(OnlyOneBidVisualiser, {
        mission: { slug: 'only-one-bid', title: 'P7', methodology_code: 'P7' },
        visualSummary: {
          only_one_bid: {
            authorities_covered: 248,
            distinct_repeat_winners: 40,
            jurisdictions: [{ jurisdiction: 'Assam', tasks: 100 }],
            top_authorities: [{ authority: 'PWD Assam', authority_key: 'pwd-assam', jurisdiction: 'Assam', tasks: 50, done: 0, claimed: 0, leads: 0 }],
            top_repeat_winners: [{ winner_name: 'ABC Infra', authority: 'PWD Assam', winner_total_wins: 5 }],
          },
        },
      }),
    ),
  );
  assert.match(p7Html, /top 1 of 248/);
  assert.match(p7Html, /top 1 of 40/);
  assert.match(p7Html, /aria-pressed="true"[^>]*>All \(1\)/);
});

test('WV-13 & WV-17: P8/P9/P10 disclose Top-N truncation; P9 replaces generic "Audit Window" & sorts agencies by not_flawless DESC', () => {
  const p8Html = renderHtml(
    wrapProviders(
      React.createElement(SovereignLiesVisualiser, {
        mission: { slug: 'sovereign-lies', title: 'P8', methodology_code: 'P8' },
        visualSummary: {
          sovereign_lies: {
            unique_schemes_covered: 322,
            top_schemes: [
              {
                scheme_slug: 'sgb',
                scheme_name: 'Sovereign Gold Bond',
                jurisdiction: 'Union',
                jurisdiction_level: 'union',
                scheme_category: 'sovereign_debt',
                walkback_mechanism: 'retroactive_tax_removal',
                retroactive_impact: 'retroactive_existing_holders',
                tasks: 12,
                leads: 2,
              },
            ],
          },
        },
      }),
    ),
  );
  assert.match(p8Html, /Tracked schemes \(1 of 322\)/);

  const p9Html = renderHtml(
    wrapProviders(
      React.createElement(AuditingGovernmentExamsVisualiser, {
        mission: { slug: 'auditing-government-exams', title: 'P9', methodology_code: 'P9' },
        visualSummary: {
          auditing_government_exams: {
            audit_window: { label: 'Audit Window' },
            unique_authorities_covered: 142,
            top_authorities: [
              { authority: 'NTA', authority_key: 'nta', jurisdiction: 'Union', jurisdiction_level: 'union', authority_type: 'national_testing_agency', tasks: 95, not_flawless: 30, flawless: 65, leads: 0, cancelled_after_conduct: 1, postponed: 10, rescheduled: 10, delayed: 9 },
              { authority: 'HPSC', authority_key: 'hpsc', jurisdiction: 'state:Haryana', jurisdiction_level: 'state', authority_type: 'state_psc', tasks: 70, not_flawless: 56, flawless: 14, leads: 0, cancelled_after_conduct: 0, postponed: 20, rescheduled: 20, delayed: 16 },
            ],
          },
        },
      }),
    ),
  );
  assert.doesNotMatch(p9Html, /\(Audit Window\)/);
  assert.match(p9Html, /Nov 2023 – Nov 2026 \(3 years\)/);
  assert.match(p9Html, /Conducting Authority &amp; Agency Leaderboard \(2 of 142\)/);
  const p9Tbody = p9Html.slice(p9Html.indexOf('<tbody>'));
  assert.ok(
    p9Tbody.indexOf('HPSC') > 0 && p9Tbody.indexOf('HPSC') < p9Tbody.indexOf('NTA'),
    'P9 agencies must be ranked by not_flawless DESC (HPSC 56 before NTA 30)',
  );

  const p10Html = renderHtml(
    wrapProviders(
      React.createElement(InnocentButLockedUpVisualiser, {
        mission: { slug: 'innocent-but-locked-up', title: 'P10', methodology_code: 'P10' },
        visualSummary: {
          innocent_but_locked_up: {
            courts_covered: 48,
            prisons_named: 275,
            median_overrun_days: 88.5,
            top_courts: [
              { court_name: 'Supreme Court of India', court_tier: 'supreme_court', state_ut: 'Union', tasks: 20, leads: 3, full_4_stage: 2 },
            ],
            top_prisons: [
              { prison_name: 'Tihar Central Jail', state_ut: 'Delhi', tasks: 10, total_overrun_days: 120 },
            ],
          },
        },
      }),
    ),
  );
  assert.match(p10Html, /Courts &amp; statutory bodies covered \(1 of 48\)/);
  assert.match(p10Html, /top 1 of 275/);
  assert.match(p10Html, /Median 88\.5d/);
});

test('WV-22: SourceDiscoveryVisualizer excludes quarantined, retracted, retracted_false_positive, under_editorial_review, and editorial_review findings', () => {
  assert.equal(isExcludedEditorialFinding({ status: 'retracted' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'retracted_false_positive' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'editorial_review' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'under_editorial_review' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'quarantined' }), true);
  assert.equal(isExcludedEditorialFinding({ quarantined: true, status: 'verified' }), true);
  assert.equal(isExcludedEditorialFinding({ status: 'verified' }), false);
  assert.equal(isExcludedEditorialFinding({ status: 'official_response_logged' }), false);
  assert.equal(isExcludedEditorialFinding({ status: 'cleared' }), false);

  const html = renderHtml(
    wrapProviders(
      React.createElement(SourceDiscoveryVisualizer, {
        mission: { slug: 'sample-s1', title: 'Sample S1', methodology_code: 'S1' },
        findings: [
          { id: '1', title: 'Verified Source', status: 'verified' },
          { id: '2', title: 'Official Reply Logged', status: 'official_response_logged' },
          { id: '3', title: 'Retracted Item', status: 'retracted' },
          { id: '4', title: 'False Positive Item', status: 'retracted_false_positive' },
          { id: '5', title: 'Under Editorial Review', status: 'under_editorial_review' },
          { id: '6', title: 'Editorial Hold Item', status: 'editorial_review' },
          { id: '7', title: 'Quarantined Item', status: 'quarantined' },
        ],
      }),
    ),
  );
  assert.match(html, /Verified Source/);
  assert.match(html, /Official Reply Logged/);
  assert.doesNotMatch(
    html,
    /Retracted Item|False Positive Item|Under Editorial Review|Editorial Hold Item|Quarantined Item/,
  );
});
