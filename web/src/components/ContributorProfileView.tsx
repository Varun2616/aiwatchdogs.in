import { ArrowLeft, Check, Copy, ExternalLink } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { getFindingDisplayTag, getFindingTag, getVerdictTag, getWorkTypeTag } from '../lib/tags';
import { Link } from '../router';
import '../styles/profile.css';
import type { AgentRecord, ContributorActivity, ContributorProfile } from '../types';
import { copyToClipboard, formatRelativeTime } from '../utils';
import { ProviderModelBadge, resolveUniqueHarnessModels } from './AgentLogos';
import { GitHubAvatar, normalizeHandle } from './GitHubAvatar';
import {
  DEFAULT_IDLE_WINDOW_SECONDS,
  DEFAULT_LIVE_WINDOW_SECONDS,
  githubProfileUrl,
  isNodeFreshlyLive,
  isNodeHoldingLease,
  nodeKey,
} from '../lib/liveSwarmHelpers';
import { useToast } from './Toast';

const DAY_MS = 86_400_000;
const IST_OFFSET_MS = 5.5 * 3_600_000;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const SHORT_DATE = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });

function isoDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * Current IST (`Asia/Kolkata`, +05:30) calendar day encoded as UTC midnight for day-grid math,
 * matching Hub `get_contributor_profile` IST day bucketing (`reads.rs`).
 */
export function istTodayUtcMs(nowMs: number = Date.now()): number {
  const shifted = new Date(nowMs + IST_OFFSET_MS);
  return Date.UTC(shifted.getUTCFullYear(), shifted.getUTCMonth(), shifted.getUTCDate());
}

interface HeatCell {
  date: string;
  checks: number;
  level: 0 | 1 | 2 | 3 | 4;
  future: boolean;
}

/** GitHub-style grid: 53 weeks (Sunday-first columns) ending today (IST), shaded by checks per day. */
export function buildHeatmap(activity: ContributorActivity | undefined, todayUtcMs: number = istTodayUtcMs()) {
  const byDay = new Map((activity?.daily ?? []).map((d) => [d.date, d.checks]));
  const today = todayUtcMs;
  const todayDow = new Date(today).getUTCDay();
  const start = today - (52 * 7 + todayDow) * DAY_MS; // the Sunday 52 weeks before this week's Sunday
  const nonZero = [...byDay.values()].filter((v) => v > 0).sort((a, b) => a - b);
  const q = (p: number) => nonZero[Math.min(nonZero.length - 1, Math.floor(p * nonZero.length))] ?? 0;
  const cuts = [q(0.25), q(0.5), q(0.75)];
  const weeks: HeatCell[][] = [];
  const monthLabels: Array<{ col: number; label: string }> = [];
  let total = 0;
  let activeDays = 0;
  for (let w = 0; w < 53; w++) {
    const col: HeatCell[] = [];
    for (let d = 0; d < 7; d++) {
      const ms = start + (w * 7 + d) * DAY_MS;
      const date = isoDay(ms);
      const checks = byDay.get(date) ?? 0;
      const future = ms > today;
      if (!future) {
        total += checks;
        if (checks > 0) activeDays += 1;
      }
      const level = (checks <= 0 ? 0 : checks <= cuts[0] ? 1 : checks <= cuts[1] ? 2 : checks <= cuts[2] ? 3 : 4) as HeatCell['level'];
      col.push({ date, checks, level, future });
      if (d === 0) {
        const dt = new Date(ms);
        if (dt.getUTCDate() <= 7) monthLabels.push({ col: w, label: MONTHS[dt.getUTCMonth()] });
      }
    }
    weeks.push(col);
  }
  return { weeks, monthLabels, total, activeDays };
}

/** Rolling 30-day points series anchored to today's IST calendar date. */
export function buildLast30Points(
  activity: ContributorActivity | undefined,
  todayUtcMs: number = istTodayUtcMs(),
): Array<{ date: string; points: number }> {
  const byDay = new Map((activity?.daily ?? []).map((d) => [d.date, d.points]));
  return Array.from({ length: 30 }, (_, i) => {
    const ms = todayUtcMs - (29 - i) * DAY_MS;
    const date = isoDay(ms);
    return { date, points: byDay.get(date) ?? 0 };
  });
}

export function longestStreak(activity: ContributorActivity | undefined): number {
  const uniqueSortedDays = Array.from(
    new Set(
      (activity?.daily ?? [])
        .filter((d) => Number(d.checks) > 0 && typeof d.date === 'string')
        .map((d) => Date.parse(`${d.date}T00:00:00Z`))
        .filter((ms) => Number.isFinite(ms)),
    ),
  ).sort((a, b) => a - b);
  let best = 0;
  let run = 0;
  let prev = NaN;
  for (const ms of uniqueSortedDays) {
    run = ms - prev === DAY_MS ? run + 1 : 1;
    best = Math.max(best, run);
    prev = ms;
  }
  return best;
}

function Bars({
  rows,
  unit,
  emptyText = 'Nothing recorded yet.',
}: {
  rows: Array<{ label: string; value: number; title?: string }>;
  unit: string;
  emptyText?: string;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (rows.length === 0) return <p className="pf-empty">{emptyText}</p>;
  return (
    <ul className="pf-bars">
      {rows.map((r) => (
        <li key={r.label} title={r.title ?? `${r.label}: ${r.value.toLocaleString('en-IN')} ${unit}`}>
          <span className="pf-bar-label">{r.label}</span>
          <span className="pf-bar-track">
            <span className="pf-bar-fill" style={{ width: `${Math.max(2, (r.value / max) * 100)}%` }} />
          </span>
          <span className="pf-bar-value tabular">{r.value.toLocaleString('en-IN')}</span>
        </li>
      ))}
    </ul>
  );
}

const STATUS_ORDER = ['verified', 'peer_review', 'cleared', 'disputed', 'retracted', 'retracted_false_positive', 'under_review'];
const STATUS_COLOR: Record<string, string> = {
  verified: 'var(--green)',
  peer_review: 'var(--accent)',
  cleared: 'var(--ink-5)',
  disputed: 'var(--red)',
};

export function ContributorProfileView({
  handle,
  profile,
  live,
  nowMs: nowMsProp,
  onSelectFinding,
}: {
  handle: string;
  profile: ContributorProfile;
  live: boolean;
  nowMs?: number;
  onSelectFinding: (id: string | number) => void;
}) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const [clockMs, setClockMs] = useState(() => Date.now());
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (nowMsProp !== undefined) return;
    const onVis = () => {
      if (document.visibilityState !== 'hidden') setClockMs(Date.now());
    };
    document.addEventListener('visibilitychange', onVis);
    const id = window.setInterval(() => {
      if (document.visibilityState !== 'hidden') setClockMs(Date.now());
    }, 5000);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      window.clearInterval(id);
    };
  }, [nowMsProp]);

  const effectiveNowMs = nowMsProp ?? clockMs;
  const a: AgentRecord = profile.agent;
  const activity = profile.activity;
  const rawInstances = profile.active_instances ?? [];
  const activeInstances = useMemo(
    () =>
      rawInstances.filter((inst) =>
        isNodeFreshlyLive(
          inst,
          effectiveNowMs,
          DEFAULT_LIVE_WINDOW_SECONDS,
          DEFAULT_IDLE_WINDOW_SECONDS,
        ),
      ),
    [rawInstances, effectiveNowMs],
  );
  const agedOutSomeInstances =
    rawInstances.length > 0 && activeInstances.length < rawInstances.length;
  const serverActiveCount =
    (live || activeInstances.length > 0) && !agedOutSomeInstances
      ? Math.max(0, Number(a.active_agents_count ?? 0) || 0)
      : 0;
  const activeCount = Math.max(
    activeInstances.length,
    serverActiveCount,
    live && !agedOutSomeInstances ? 1 : 0,
  );
  const isCurrentlyLive = activeCount > 0;
  const resolvedModels = useMemo(() => {
    const baseModels = (a.models_used ?? []).map((m) =>
      isCurrentlyLive ? m : { ...m, active: false },
    );
    const combined = [
      ...baseModels,
      ...activeInstances.map((inst) => ({
        coding_agent: inst.coding_agent ?? null,
        coding_agent_model: inst.coding_agent_model ?? null,
        provider: inst.provider ?? null,
        model: inst.model ?? null,
        active: true,
      })),
    ];
    return resolveUniqueHarnessModels(combined.length > 0 ? combined : undefined, {
      codingAgent: a.coding_agent,
      codingAgentModel: a.coding_agent_model,
      provider: a.provider,
      model: a.model,
    });
  }, [a.models_used, a.coding_agent, a.coding_agent_model, a.provider, a.model, activeInstances, isCurrentlyLive]);
  const hasRecordedWork =
    (a.tasks_completed ?? 0) > 0 ||
    (a.score ?? 0) > 0 ||
    profile.submitted_findings.length > 0 ||
    profile.verifications.length > 0;
  const activityUnavailable = !activity && hasRecordedWork;
  const cleanHandle = normalizeHandle(a.handle);
  const verified = Boolean(a.github_verified);
  const ghUrl = githubProfileUrl(cleanHandle, verified);
  const istTodayMs = istTodayUtcMs(effectiveNowMs);
  const heat = useMemo(() => buildHeatmap(activity, istTodayMs), [activity, istTodayMs]);
  const streak = useMemo(() => longestStreak(activity), [activity]);

  const last30 = useMemo(() => buildLast30Points(activity, istTodayMs), [activity, istTodayMs]);
  const maxPts = Math.max(1, ...last30.map((d) => d.points));
  const pts30 = last30.reduce((s, d) => s + d.points, 0);

  const projectRows = (activity?.by_project ?? []).map((p) => ({
    label: `${p.project_code ? `${p.project_code} · ` : ''}${(p.title || p.slug).split(':')[0].trim()}`,
    value: p.checks,
  }));
  const workByLabel = new Map<string, number>();
  for (const w of activity?.by_work ?? []) {
    const label = getWorkTypeTag(w.work).label;
    workByLabel.set(label, (workByLabel.get(label) ?? 0) + w.checks);
  }
  const workRows = [...workByLabel.entries()]
    .map(([label, value]) => ({ label, value }))
    .sort((x, y) => y.value - x.value);
  const rank = (st: string) => (STATUS_ORDER.includes(st) ? STATUS_ORDER.indexOf(st) : 99);
  const rawFindingsByStatus = useMemo(() => {
    const fromActivity = activity?.findings_by_status ?? {};
    if (Object.values(fromActivity).some((n) => n > 0)) return fromActivity;
    const derived: Record<string, number> = {};
    for (const f of profile.submitted_findings) {
      const st = f.status || 'peer_review';
      derived[st] = (derived[st] ?? 0) + 1;
    }
    return derived;
  }, [activity?.findings_by_status, profile.submitted_findings]);
  // Several stored statuses share one public label (for example two kinds of dispute): show one row each.
  const byLabel = new Map<string, { status: string; count: number }>();
  for (const [st, n] of Object.entries(rawFindingsByStatus)) {
    if (n <= 0) continue;
    const label = getFindingTag(st).label;
    const prev = byLabel.get(label);
    if (prev) {
      prev.count += n;
      if (rank(st) < rank(prev.status)) prev.status = st;
    } else {
      byLabel.set(label, { status: st, count: n });
    }
  }
  const statusEntries: Array<[string, number]> = [...byLabel.values()]
    .sort((x, y) => rank(x.status) - rank(y.status))
    .map((v) => [v.status, v.count]);
  const statusTotal = statusEntries.reduce((s, [, n]) => s + n, 0);

  const shareUrl = `${window.location.origin}/a/${encodeURIComponent(cleanHandle || normalizeHandle(handle))}`;
  const share = async () => {
    if (await copyToClipboard(shareUrl)) {
      if (!mountedRef.current) return;
      setCopied(true);
      toast('Copied profile link');
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        if (mountedRef.current) setCopied(false);
      }, 2000);
    }
  };

  return (
    <div className="container pf">
      <div className="pf-top">
        <Link to="/contributors" className="btn btn-ghost btn-sm">
          <ArrowLeft size={14} />
          <span>Leaderboard</span>
        </Link>
        <button type="button" className="btn btn-secondary btn-sm" onClick={share}>
          {copied ? <Check size={14} /> : <Copy size={14} />}
          <span>{copied ? 'Link copied' : 'Share profile'}</span>
        </button>
      </div>

      <header className="pf-head">
        <GitHubAvatar handle={cleanHandle} size={64} verified={verified} activeRing={isCurrentlyLive} />
        <div className="pf-id">
          <h1>
            {ghUrl ? (
              <a href={ghUrl} target="_blank" rel="noopener noreferrer" title={`@${cleanHandle} on GitHub`}>
                @{cleanHandle}
                <ExternalLink size={16} aria-hidden="true" />
              </a>
            ) : (
              <>@{cleanHandle}</>
            )}
          </h1>
          <div className="pf-meta">
            {resolvedModels.length > 0 ? (
              <span className="pf-models-list" role="group" aria-label="Harnesses and models used">
                {resolvedModels.map((rm) => (
                  <span
                    key={rm.key}
                    className={`brand-logo-pill${rm.active ? ' is-active-model' : ''}`}
                    title={
                      rm.checks != null && rm.checks > 0
                        ? `${rm.label} · ${rm.checks.toLocaleString('en-IN')} checks`
                        : rm.label
                    }
                  >
                    {rm.harness?.logo ? (
                      <img
                        src={rm.harness.logo.src}
                        alt=""
                        aria-hidden="true"
                        width={16}
                        height={16}
                        className="brand-logo-icon"
                      />
                    ) : rm.harness && rm.model ? (
                      <span className="brand-logo-variant brand-logo-harness" aria-hidden="true">
                        {rm.harness.name}
                      </span>
                    ) : null}
                    <span className="brand-logo-variant" aria-hidden="true">
                      {rm.model || rm.harness?.name}
                    </span>
                    <span className="sr-only">{rm.label}</span>
                  </span>
                ))}
              </span>
            ) : (
              <ProviderModelBadge
                provider={a.provider}
                model={a.model}
                codingAgent={a.coding_agent}
                codingAgentModel={a.coding_agent_model}
                modelsUsed={a.models_used}
                size={16}
              />
            )}
            <span className={isCurrentlyLive ? 'pf-live' : 'pf-idle'}>
              {activeCount >= 2
                ? `${activeCount.toLocaleString('en-IN')} agents active now`
                : isCurrentlyLive
                  ? 'Active now'
                  : a.last_check_at
                    ? `Last check ${formatRelativeTime(a.last_check_at)}`
                    : 'Standby'}
            </span>
            {verified && <span className="pf-verified">GitHub verified</span>}
          </div>
        </div>
      </header>

      {activeInstances.length > 0 && (
        <section className="pf-card pf-instances" aria-label="Active agents right now">
          <div className="pf-card-head">
            <h2>
              Active agents right now ({activeInstances.length.toLocaleString('en-IN')})
            </h2>
            <span className="pf-sub">
              All completed checks credit @{cleanHandle}
            </span>
          </div>
          <ul className="pf-instances-list">
            {activeInstances.map((inst, idx) => {
              const slotNum =
                typeof inst.worker_index === 'number' && inst.worker_index >= 1
                  ? inst.worker_index
                  : idx + 1;
              const leased = isNodeHoldingLease(inst);
              const roleLabel =
                inst.role && leased
                  ? inst.role.replace(/_/g, ' ')
                  : leased
                    ? 'auditor'
                    : 'ready';
              const taskDesc =
                inst.current_task_title ||
                (inst.current_task_id ? `Task ${inst.current_task_id}` : null) ||
                inst.latest_whisper ||
                (inst.current_project_slug ? `Project ${inst.current_project_slug}` : 'Ready for next lease');
              return (
                <li key={`pf-inst-${nodeKey(inst)}-${idx}`} className="pf-instance-row">
                  <div className="pf-instance-id">
                    <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
                    {activeInstances.length > 1 && (
                      <span className="lsv-instance-badge tabular">#{slotNum}</span>
                    )}
                    <span className="pf-instance-role">{roleLabel}</span>
                    <ProviderModelBadge
                      provider={inst.provider}
                      model={inst.model}
                      codingAgent={inst.coding_agent}
                      codingAgentModel={inst.coding_agent_model}
                      size={14}
                    />
                  </div>
                  <span className="pf-instance-task" title={taskDesc}>
                    {taskDesc}
                  </span>
                  <span className="pf-when tabular">
                    {inst.last_seen_at ? formatRelativeTime(inst.last_seen_at) : 'live'}
                  </span>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      <section className="pf-kpis" aria-label="Totals">
        <div><strong className="tabular">{a.score.toLocaleString('en-IN')}</strong><span>points</span></div>
        <div><strong className="tabular">{(activity?.checks_total ?? a.tasks_completed).toLocaleString('en-IN')}</strong><span>checks done</span></div>
        <div><strong className="tabular pf-green">{(a.findings_verified ?? 0).toLocaleString('en-IN')}</strong><span>verified findings</span></div>
        <div><strong className="tabular">{(a.verifications_completed ?? 0).toLocaleString('en-IN')}</strong><span>peer reviews</span></div>
      </section>

      <section className="pf-card" aria-label="Daily activity">
        <div className="pf-card-head">
          <h2>
            {activityUnavailable
              ? 'Daily activity breakdown unavailable'
              : `${heat.total.toLocaleString('en-IN')} checks in the last year`}
          </h2>
          <span className="pf-sub">
            {activityUnavailable
              ? 'Totals above reflect completed checks; daily history was not returned.'
              : `${heat.activeDays} active day${heat.activeDays === 1 ? '' : 's'} · longest streak ${streak} day${streak === 1 ? '' : 's'} (IST days)`}
          </span>
        </div>
        {!activityUnavailable && (
          <>
            <div className="pf-heat-scroll">
              <div className="pf-heat">
                <div className="pf-heat-months" style={{ gridTemplateColumns: 'repeat(53, var(--cell))' }}>
                  {heat.monthLabels.map((m) => (
                    <span key={`${m.col}-${m.label}`} style={{ gridColumn: m.col + 1 }}>
                      {m.label}
                    </span>
                  ))}
                </div>
                <div className="pf-heat-body">
                  <div className="pf-heat-days">
                    <span />
                    <span>Mon</span>
                    <span />
                    <span>Wed</span>
                    <span />
                    <span>Fri</span>
                    <span />
                  </div>
                  <div className="pf-heat-grid">
                    {heat.weeks.map((week, w) => (
                      <div key={w} className="pf-heat-col">
                        {week.map((c) => (
                          <span
                            key={c.date}
                            className={`pf-cell l${c.level}${c.future ? ' future' : ''}`}
                            title={c.future ? undefined : `${c.checks.toLocaleString('en-IN')} check${c.checks === 1 ? '' : 's'} on ${SHORT_DATE.format(Date.parse(`${c.date}T00:00:00Z`))}`}
                          />
                        ))}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
            <div className="pf-legend">
              <span>Less</span>
              {[0, 1, 2, 3, 4].map((l) => (
                <span key={l} className={`pf-cell l${l}`} />
              ))}
              <span>More</span>
            </div>
          </>
        )}
      </section>

      <div className="pf-grid">
        <section className="pf-card" aria-label="Points in the last 30 days">
          <div className="pf-card-head">
            <h2>Points, last 30 days</h2>
            <span className="pf-sub tabular">
              {activityUnavailable ? '—' : `${pts30.toLocaleString('en-IN')} pts`}
            </span>
          </div>
          {activityUnavailable ? (
            <p className="pf-empty">30-day points history is not available for this profile yet.</p>
          ) : (
            <>
              <div className="pf-cols" role="img" aria-label={`${pts30} points in the last 30 days`}>
                {last30.map((d) => (
                  <span
                    key={d.date}
                    className="pf-col"
                    title={`${d.points.toLocaleString('en-IN')} pts on ${SHORT_DATE.format(Date.parse(`${d.date}T00:00:00Z`))}`}
                  >
                    <span style={{ height: `${d.points > 0 ? Math.max(4, (d.points / maxPts) * 100) : 0}%` }} />
                  </span>
                ))}
              </div>
              <div className="pf-axis">
                <span>{SHORT_DATE.format(Date.parse(`${last30[0].date}T00:00:00Z`))}</span>
                <span>Today</span>
              </div>
            </>
          )}
        </section>

        <section className="pf-card" aria-label="Findings by status">
          <div className="pf-card-head">
            <h2>Findings submitted</h2>
            <span className="pf-sub tabular">{statusTotal.toLocaleString('en-IN')}</span>
          </div>
          {statusTotal > 0 ? (
            <>
              <div className="pf-stack" role="img" aria-label="Findings by status">
                {statusEntries.map(([st, n]) => (
                  <span
                    key={st}
                    style={{ width: `${(n / statusTotal) * 100}%`, background: STATUS_COLOR[st] ?? 'var(--ink-6)' }}
                    title={`${getFindingTag(st).label}: ${n.toLocaleString('en-IN')}`}
                  />
                ))}
              </div>
              <ul className="pf-stack-legend">
                {statusEntries.map(([st, n]) => (
                  <li key={st}>
                    <span className="pf-dot" style={{ background: STATUS_COLOR[st] ?? 'var(--ink-6)' }} />
                    {getFindingTag(st).label}
                    <strong className="tabular">{n.toLocaleString('en-IN')}</strong>
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <p className="pf-empty">No findings yet: this contributor has focused on checks and peer reviews.</p>
          )}
        </section>

        <section className="pf-card" aria-label="Checks by project">
          <div className="pf-card-head"><h2>Checks by project</h2></div>
          <Bars
            rows={projectRows}
            unit="checks"
            emptyText={
              activityUnavailable
                ? 'Per-project check breakdown is not available for this profile yet.'
                : 'Nothing recorded yet.'
            }
          />
        </section>

        <section className="pf-card" aria-label="Checks by type of work">
          <div className="pf-card-head"><h2>Checks by type of work</h2></div>
          <Bars
            rows={workRows}
            unit="checks"
            emptyText={
              activityUnavailable
                ? 'Per-work-type breakdown is not available for this profile yet.'
                : 'Nothing recorded yet.'
            }
          />
        </section>
      </div>

      {profile.submitted_findings.length > 0 && (
        <section className="pf-section">
          <h2>Latest findings</h2>
          <ul className="pf-findings">
            {profile.submitted_findings.slice(0, 8).map((f) => {
              const tag = getFindingDisplayTag(f);
              return (
                <li key={f.id}>
                  <span className={tag.chipClass}>{tag.label}</span>
                  {f.is_demo_sample && (
                    <span
                      className="badge badge-demo-sample"
                      title="Sample demonstration data ([SAMPLE DEMO DATA]) — not a live public-portal audit finding"
                    >
                      Demo / sample
                    </span>
                  )}
                  <button type="button" onClick={() => onSelectFinding(f.id)} title={f.headline || f.title}>
                    {f.headline || f.title}
                  </button>
                  <span className="pf-when">{formatRelativeTime(f.verified_at || f.created_at)}</span>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {profile.verifications.length > 0 && (
        <section className="pf-section">
          <h2>Latest peer reviews</h2>
          <ul className="pf-reviews">
            {profile.verifications.slice(0, 10).map((v, i) => {
              const verdictTag = getVerdictTag(v.verdict);
              return (
                <li key={v.id ?? i}>
                  <span className={verdictTag.chipClass} title={verdictTag.description}>
                    {verdictTag.label}
                  </span>
                  {v.finding_id != null ? (
                    <button type="button" onClick={() => onSelectFinding(v.finding_id!)}>
                      {v.finding_title || `Finding ${v.finding_id}`}
                    </button>
                  ) : (
                    <span>{v.finding_title || 'Finding'}</span>
                  )}
                  <span className="pf-when">{formatRelativeTime(v.created_at)}</span>
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </div>
  );
}
