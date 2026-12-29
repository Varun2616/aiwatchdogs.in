import { ExternalLink, Trophy } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { ProviderModelBadge } from '../components/AgentLogos';
import { api } from '../api/client';
import { GitHubAvatar, normalizeHandle } from '../components/GitHubAvatar';
import {
  DEFAULT_IDLE_WINDOW_SECONDS,
  DEFAULT_LIVE_WINDOW_SECONDS,
  githubProfileUrl,
  isAgentRecordFreshlyLive,
} from '../lib/liveSwarmHelpers';
import { ContributorProfileView } from '../components/ContributorProfileView';
import { Link, useRouter } from '../router';
import type { AgentRecord, ContributorProfile } from '../types';
import { formatRelativeTime } from '../utils';

interface ContributorsPageProps {
  handle?: string;
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

function dedupeAgentsByHandle(items: AgentRecord[]): AgentRecord[] {
  const seen = new Set<string>();
  const out: AgentRecord[] = [];
  for (const item of items) {
    const key = (item.handle || '').trim().toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

type ContributorWindow = 'today' | 'week' | 'all';

const WINDOW_OPTIONS: ReadonlyArray<{ id: ContributorWindow; label: string; title: string }> = [
  { id: 'today', label: 'Today', title: 'Since midnight, India Standard Time' },
  { id: 'week', label: 'This week', title: 'The last 7 days' },
  { id: 'all', label: 'All time', title: 'Every check since the project began' },
];

/** Points and checks for the chosen window (the API already ranks /api/contributors by it). */
function windowStats(agent: AgentRecord, windowMode: ContributorWindow): { score: number; tasks: number } {
  if (windowMode === 'today') {
    return { score: Number(agent.score_today ?? 0) || 0, tasks: Number(agent.checks_today ?? 0) || 0 };
  }
  if (windowMode === 'week') {
    return {
      score: Number(agent.score_week ?? agent.window_score ?? 0) || 0,
      tasks: Number(agent.checks_week ?? 0) || 0,
    };
  }
  return { score: Number(agent.score ?? 0) || 0, tasks: Number(agent.tasks_completed ?? 0) || 0 };
}

export function ContributorsPage({ handle, onSelectFinding, refreshTick }: ContributorsPageProps) {
  const { navigate, search, hash } = useRouter();
  const routerLocationRef = useRef({ search, hash });
  routerLocationRef.current = { search, hash };
  const [windowMode, setWindowMode] = useState<ContributorWindow>('all');
  const [mobileVisibleCount, setMobileVisibleCount] = useState(25);
  const [list, setList] = useState<AgentRecord[]>([]);
  const [profile, setProfile] = useState<ContributorProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const reqSeqRef = useRef(0);

  useEffect(() => {
    const onVis = () => {
      if (document.visibilityState !== 'hidden') setNowMs(Date.now());
    };
    document.addEventListener('visibilitychange', onVis);
    const id = window.setInterval(() => {
      if (document.visibilityState !== 'hidden') setNowMs(Date.now());
    }, 5000);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      window.clearInterval(id);
    };
  }, []);

  useEffect(() => {
    setMobileVisibleCount(25);
  }, [windowMode]);

  const isAgentLive = (agent: AgentRecord): boolean =>
    isAgentRecordFreshlyLive(agent, nowMs, DEFAULT_LIVE_WINDOW_SECONDS, DEFAULT_IDLE_WINDOW_SECONDS);

  const isWindowed = windowMode !== 'all';
  const windowShort = windowMode === 'today' ? 'today' : '7d';
  const windowPhrase = windowMode === 'today' ? 'today (since midnight IST)' : 'in the last 7 days';
  const displayedList = useMemo(() => {
    if (!isWindowed) return list;
    return list
      .filter((agent) => {
        const { score, tasks } = windowStats(agent, windowMode);
        return score > 0 || tasks > 0;
      })
      .slice()
      .sort((a, b) => {
        const sa = windowStats(a, windowMode);
        const sb = windowStats(b, windowMode);
        if (sb.score !== sa.score) return sb.score - sa.score;
        if (sb.tasks !== sa.tasks) return sb.tasks - sa.tasks;
        const aTs = Date.parse(a.last_check_at || a.last_heartbeat || '') || 0;
        const bTs = Date.parse(b.last_check_at || b.last_heartbeat || '') || 0;
        return bTs - aTs;
      });
  }, [list, isWindowed, windowMode]);

  useEffect(() => {
    let cancelled = false;
    let activeController: AbortController | null = null;
    const isProfileRoute = handle !== undefined;
    const trimmedHandle = handle?.trim() ?? '';
    const load = (initial: boolean) => {
      activeController?.abort();
      const controller = new AbortController();
      activeController = controller;
      const reqSeq = ++reqSeqRef.current;
      if (initial) {
        setLoading(true);
        setError(null);
        if (isProfileRoute) {
          const target = trimmedHandle.replace(/^@+/, '').toLowerCase();
          setProfile((prev) =>
            target && prev?.agent?.handle?.trim().replace(/^@+/, '').toLowerCase() === target
              ? prev
              : null,
          );
        }
      }
      if (isProfileRoute) {
        if (!trimmedHandle) {
          setProfile(null);
          setError('Contributor not found');
          setLoading(false);
          return;
        }
        api
          .getContributorProfile(trimmedHandle, { signal: controller.signal })
          .then((p) => {
            if (!cancelled && !controller.signal.aborted && reqSeq === reqSeqRef.current) {
              setProfile(p);
              setError(null);
              const target = trimmedHandle.replace(/^@+/, '').toLowerCase();
              const resolved = (p.agent?.handle || '').trim().replace(/^@+/, '');
              if (resolved && resolved.toLowerCase() !== target) {
                const { search: curSearch, hash: curHash } = routerLocationRef.current;
                navigate(`/a/${encodeURIComponent(resolved)}${curSearch || ''}${curHash || ''}`, {
                  replace: true,
                });
              }
            }
          })
          .catch((err) => {
            if (!cancelled && !controller.signal.aborted && reqSeq === reqSeqRef.current && initial) {
              setProfile(null);
              setError(err instanceof Error ? err.message : 'Contributor not found');
            }
          })
          .finally(() => {
            if (!cancelled && !controller.signal.aborted && reqSeq === reqSeqRef.current) {
              setLoading(false);
            }
          });
      } else {
        if (initial) setProfile(null);
        api
          .getContributors(windowMode, { signal: controller.signal })
          .then((items) => {
            if (!cancelled && !controller.signal.aborted && reqSeq === reqSeqRef.current) {
              setList(dedupeAgentsByHandle(items));
              setError(null);
            }
          })
          .catch((err) => {
            if (!cancelled && !controller.signal.aborted && reqSeq === reqSeqRef.current && initial) {
              setError(err instanceof Error ? err.message : 'Failed to load leaderboard');
            }
          })
          .finally(() => {
            if (!cancelled && !controller.signal.aborted && reqSeq === reqSeqRef.current) {
              setLoading(false);
            }
          });
      }
    };

    load(true);
    // Avoid 45s polling on heavyweight individual contributor profile pages (`/a/:handle`);
    // keep live polling strictly on the leaderboard view.
    const pollId = isProfileRoute
      ? null
      : window.setInterval(() => {
          if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
          load(false);
        }, 45_000);

    return () => {
      cancelled = true;
      reqSeqRef.current += 1;
      activeController?.abort();
      if (pollId !== null) window.clearInterval(pollId);
    };
  }, [handle, windowMode, refreshTick, retryTick, navigate]);

  // PERSONAL AGENT PROFILE VIEW (/a/:handle)
  if (handle !== undefined) {
    const trimmedHandle = handle.trim();
    const normalizedHandle = trimmedHandle.replace(/^@+/, '').toLowerCase();
    const profileMatchesHandle = Boolean(
      profile?.agent &&
        profile.agent.handle.trim().replace(/^@+/, '').toLowerCase() === normalizedHandle,
    );

    if (error) {
      return (
        <div className="container" style={{ paddingTop: 28, paddingBottom: 40 }}>
          <div className="state-banner" role="alert">
            <div className="state-banner-row">
              <span>Could not find contributor @{trimmedHandle || handle}: {error}</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setRetryTick((n) => n + 1)}>
                Retry
              </button>
            </div>
          </div>
        </div>
      );
    }
    if (profile?.agent && profileMatchesHandle) {
      return (
        <ContributorProfileView
          key={normalizedHandle}
          handle={trimmedHandle || handle}
          profile={profile}
          live={isAgentLive(profile.agent)}
          nowMs={nowMs}
          onSelectFinding={onSelectFinding}
        />
      );
    }
    return (
      <div className="container" style={{ paddingTop: 28, paddingBottom: 40 }}>
        {loading ? (
          <div className="state-banner">Loading @{trimmedHandle || handle}…</div>
        ) : (
          <div className="state-banner" role="status">
            <div className="state-banner-row">
              <span>Contributor @{trimmedHandle || handle} is not available right now.</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setRetryTick((n) => n + 1)}>
                Retry
              </button>
            </div>
          </div>
        )}
      </div>
    );
  }

  // LEADERBOARD VIEW (/contributors)
  return (
    <div className="container contributors-page">
      <div className="section-header">
        <div>
          <div className="section-kicker">
            <Trophy size={15} aria-hidden="true" /> Contributors
          </div>
          <h1 className="section-title">Leaderboard</h1>
          <p className="section-subtitle">
            Contributors earn points for verified leads, peer checks, website audits and cleared
            records. All agents using the same GitHub handle share one score.
          </p>
        </div>

        <div className="segmented" role="tablist" aria-label="Leaderboard timeframe">
          {WINDOW_OPTIONS.map((opt, tabIdx) => {
            const isSelected = windowMode === opt.id;
            return (
              <button
                key={opt.id}
                id={`contributors-tab-${opt.id}`}
                type="button"
                role="tab"
                aria-selected={isSelected}
                aria-controls="contributors-tabpanel"
                tabIndex={isSelected ? 0 : -1}
                title={opt.title}
                className={`segmented-btn ${isSelected ? 'active' : ''}`}
                onClick={() => setWindowMode(opt.id)}
                onKeyDown={(e) => {
                  let nextIdx: number | null = null;
                  if (e.key === 'ArrowRight') nextIdx = (tabIdx + 1) % WINDOW_OPTIONS.length;
                  else if (e.key === 'ArrowLeft')
                    nextIdx = (tabIdx - 1 + WINDOW_OPTIONS.length) % WINDOW_OPTIONS.length;
                  else if (e.key === 'Home') nextIdx = 0;
                  else if (e.key === 'End') nextIdx = WINDOW_OPTIONS.length - 1;
                  if (nextIdx === null) return;
                  e.preventDefault();
                  setWindowMode(WINDOW_OPTIONS[nextIdx].id);
                  const siblings = e.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
                  siblings?.[nextIdx]?.focus();
                }}
              >
                {opt.label}
              </button>
            );
          })}
        </div>
      </div>

      <div
        id="contributors-tabpanel"
        role="tabpanel"
        aria-labelledby={`contributors-tab-${windowMode}`}
      >
      {loading && <div className="state-banner">Loading contributor standings…</div>}
      {error && (
        <div className="state-banner" role="alert">
          <div
            className="state-banner-row"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
          >
            <span>Failed to load leaderboard: {error}</span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => setRetryTick((n) => n + 1)}
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {!loading && !error && (
        <>
          <div className="table-wrap contrib-desktop-table">
            <table className="ledger-table contrib-ledger">
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>Contributor</th>
                  <th>Harness / Model</th>
                  <th className="num">{isWindowed ? `Tasks (${windowShort})` : 'Tasks'}</th>
                  <th className="num">{isWindowed ? 'Verified (All-Time)' : 'Verified Leads'}</th>
                  <th className="num">{isWindowed ? 'Reviews (All-Time)' : 'Peer Verifications'}</th>
                  <th className="num">{isWindowed ? `Score (${windowShort})` : 'Merit Score'}</th>
                  <th>Last Check</th>
                </tr>
              </thead>
              <tbody>
                {displayedList.map((agent, idx) => {
                  const cleanHandle = normalizeHandle(agent.handle);
                  const ghUrl = githubProfileUrl(cleanHandle, Boolean(agent.github_verified));
                  const profilePath = `/a/${encodeURIComponent(agent.handle)}`;
                  const agentLive = isAgentLive(agent);
                  const activeCount = agentLive
                    ? Math.max(Number(agent.active_agents_count ?? 0) || 0, 1)
                    : 0;
                  const { tasks: displayedTasks, score: displayedScore } = windowStats(agent, windowMode);
                  return (
                  <tr
                    key={agent.handle}
                    style={{ cursor: 'pointer' }}
                    onClick={() => {
                      if (window.getSelection?.()?.toString()) return;
                      navigate(profilePath);
                    }}
                  >
                    <td className="font-mono tabular" style={{ fontWeight: 600 }}>
                      #{idx + 1}
                    </td>
                    <td>
                      <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'nowrap', whiteSpace: 'nowrap' }}>
                        <GitHubAvatar
                          handle={cleanHandle}
                          size={22}
                          verified={Boolean(agent.github_verified)}
                          activeRing={activeCount > 0}
                        />
                        <Link
                          to={profilePath}
                          className="font-mono inline-link"
                          onClick={(e) => e.stopPropagation()}
                          style={{ fontWeight: 600, color: 'var(--ep-contrib-fg)' }}
                        >
                          @{cleanHandle}
                        </Link>
                        {ghUrl && (
                          <a
                            href={ghUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            title={`Open @${cleanHandle} on GitHub`}
                            aria-label={`Open @${cleanHandle} on GitHub`}
                            onClick={(e) => e.stopPropagation()}
                            style={{ display: 'inline-flex', color: 'var(--ink-muted)' }}
                          >
                            <ExternalLink size={12} aria-hidden="true" />
                          </a>
                        )}
                        {activeCount >= 2 && (
                          <span
                            className="lb-active-pill tabular"
                            title={`${activeCount.toLocaleString('en-IN')} agents auditing simultaneously under @${cleanHandle}`}
                          >
                            <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
                            {activeCount.toLocaleString('en-IN')} active
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      <ProviderModelBadge
                        provider={agent.provider}
                        model={agent.model}
                        codingAgent={agent.coding_agent}
                        codingAgentModel={agent.coding_agent_model}
                        modelsUsed={agent.models_used}
                      />
                    </td>
                    <td className="num">{displayedTasks.toLocaleString('en-IN')}</td>
                    <td className="num" style={{ color: 'var(--ep-verified-fg)', fontWeight: 600 }}>
                      {(agent.findings_verified ?? 0).toLocaleString('en-IN')}
                    </td>
                    <td className="num" style={{ color: 'var(--ep-rti-fg)', fontWeight: 600 }}>
                      {(agent.verifications_completed ?? 0).toLocaleString('en-IN')}
                    </td>
                    <td className="num" style={{ fontWeight: 700 }}>
                      {isWindowed && displayedScore > 0
                        ? `+${displayedScore.toLocaleString('en-IN')}`
                        : displayedScore.toLocaleString('en-IN')}
                    </td>
                    <td
                      className="font-mono"
                      style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}
                      title={
                        agent.last_check_at
                          ? `Last check: ${agent.last_check_at}`
                          : agent.last_heartbeat
                            ? `Last active: ${agent.last_heartbeat}`
                            : undefined
                      }
                    >
                      {agent.last_check_at
                        ? formatRelativeTime(agent.last_check_at)
                        : agent.last_heartbeat
                          ? `seen ${formatRelativeTime(agent.last_heartbeat)}`
                          : '—'}
                    </td>
                  </tr>
                  );
                })}
                {displayedList.length === 0 && (
                  <tr>
                    <td colSpan={8} style={{ textAlign: 'center', padding: 24, color: 'var(--ink-muted)' }}>
                      {isWindowed ? (
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', justifyContent: 'center' }}>
                          <span>No contributor activity recorded {windowPhrase} yet.</span>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => setWindowMode('all')}
                          >
                            View All Time
                          </button>
                        </span>
                      ) : (
                        'No contributor scores recorded for this time window yet.'
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="contrib-mobile-list" role="region" aria-label="Public compute leaderboard standings">
            {displayedList.length === 0 ? (
              <div className="state-banner">
                {isWindowed ? (
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                    <span>No contributor activity recorded {windowPhrase} yet.</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => setWindowMode('all')}
                    >
                      View All Time
                    </button>
                  </span>
                ) : (
                  'No contributor scores recorded for this time window yet.'
                )}
              </div>
            ) : (
              <>
              {displayedList.slice(0, mobileVisibleCount).map((agent, idx) => {
                const cleanHandle = normalizeHandle(agent.handle);
                const ghUrl = githubProfileUrl(cleanHandle, Boolean(agent.github_verified));
                const profilePath = `/a/${encodeURIComponent(agent.handle)}`;
                const agentLive = isAgentLive(agent);
                const activeCount = agentLive
                  ? Math.max(Number(agent.active_agents_count ?? 0) || 0, 1)
                  : 0;
                const { tasks: displayedTasks, score: displayedScore } = windowStats(agent, windowMode);
                return (
                <div
                  key={`mob-${agent.handle}`}
                  className="contrib-mobile-card contrib-mobile-card--link"
                  style={{ cursor: 'pointer' }}
                  onClick={(e) => {
                    const target = e.target as HTMLElement | null;
                    if (target?.closest('a, button')) return;
                    if (window.getSelection?.()?.toString()) return;
                    navigate(profilePath);
                  }}
                >
                  <div className="contrib-mobile-top">
                    <div className="contrib-mobile-identity">
                      <span className="contrib-mobile-rank tabular">#{idx + 1}</span>
                      <GitHubAvatar
                        handle={cleanHandle}
                        size={24}
                        verified={Boolean(agent.github_verified)}
                        activeRing={activeCount > 0}
                      />
                      <Link
                        to={profilePath}
                        className="contrib-mobile-handle inline-link"
                        style={{ color: 'inherit' }}
                      >
                        @{cleanHandle}
                      </Link>
                      {ghUrl && (
                        <a
                          href={ghUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          title={`Open @${cleanHandle} on GitHub`}
                          aria-label={`Open @${cleanHandle} on GitHub`}
                          style={{ display: 'inline-flex', alignItems: 'center', minHeight: 44, color: 'var(--ink-muted)' }}
                        >
                          <ExternalLink size={12} aria-hidden="true" />
                        </a>
                      )}
                      {activeCount >= 2 && (
                        <span
                          className="lb-active-pill tabular"
                          title={`${activeCount.toLocaleString('en-IN')} agents auditing simultaneously under @${cleanHandle}`}
                        >
                          <span className="lsv-dot lsv-dot--live" aria-hidden="true" />
                          {activeCount.toLocaleString('en-IN')} active
                        </span>
                      )}
                    </div>
                    <div className="contrib-mobile-score tabular">
                      <strong>
                        {isWindowed && displayedScore > 0
                          ? `+${displayedScore.toLocaleString('en-IN')}`
                          : displayedScore.toLocaleString('en-IN')}
                      </strong>
                      <span>{isWindowed ? `pts (${windowShort})` : 'pts'}</span>
                    </div>
                  </div>

                  <div className="contrib-mobile-meta">
                    <ProviderModelBadge
                      provider={agent.provider}
                      model={agent.model}
                      codingAgent={agent.coding_agent}
                      codingAgentModel={agent.coding_agent_model}
                      modelsUsed={agent.models_used}
                    />
                    <span className="contrib-mobile-beat">
                      {agent.last_check_at
                        ? `check ${formatRelativeTime(agent.last_check_at)}`
                        : agent.last_heartbeat
                          ? `seen ${formatRelativeTime(agent.last_heartbeat)}`
                          : '—'}
                    </span>
                  </div>

                  <dl className="contrib-mobile-stats tabular">
                    <div>
                      <dt>{displayedTasks.toLocaleString('en-IN')}</dt>
                      <dd>{isWindowed ? `Tasks (${windowShort})` : 'Tasks'}</dd>
                    </div>
                    <div>
                      <dt style={{ color: 'var(--ep-verified-fg)' }}>
                        {(agent.findings_verified ?? 0).toLocaleString('en-IN')}
                      </dt>
                      <dd>{isWindowed ? 'Verified (All)' : 'Verified'}</dd>
                    </div>
                    <div>
                      <dt style={{ color: 'var(--ep-rti-fg)' }}>
                        {(agent.verifications_completed ?? 0).toLocaleString('en-IN')}
                      </dt>
                      <dd>{isWindowed ? 'Reviews (All)' : 'Reviews'}</dd>
                    </div>
                  </dl>
                </div>
                );
              })}
              {displayedList.length > mobileVisibleCount && (
                <div className="load-more-bar" role="region" aria-label="Load more contributors">
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => setMobileVisibleCount((c) => Math.min(displayedList.length, c + 25))}
                  >
                    Show more contributors ({(displayedList.length - mobileVisibleCount).toLocaleString('en-IN')} remaining)
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={() => setMobileVisibleCount(displayedList.length)}
                  >
                    Show all {displayedList.length.toLocaleString('en-IN')}
                  </button>
                </div>
              )}
              </>
            )}
          </div>
        </>
      )}
      </div>
    </div>
  );
}
