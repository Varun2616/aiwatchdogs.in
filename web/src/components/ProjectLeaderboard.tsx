import { useMemo } from 'react';
import type { AgentRecord } from '../types';
import { PublicLeaderboard } from './PublicLeaderboard';

export interface ProjectLeaderboardProps {
  title?: string;
  subtitle?: string;
  allTimeAgents: AgentRecord[];
  hourAgents: AgentRecord[];
  todayAgents?: AgentRecord[];
  tenMinAgents?: AgentRecord[];
  totalContributors?: number;
  totalChecks?: number;
  joinPrompt: string;
  joinButtonLabel?: string;
  joinHelperText?: string;
  scoreUnit?: 'points' | 'tasks';
  showSeeAllLink?: boolean;
  compact?: boolean;
}

export function ProjectLeaderboard({
  title = 'Leaderboard',
  subtitle,
  allTimeAgents,
  hourAgents,
  todayAgents = [],
  tenMinAgents = [],
  totalContributors,
  totalChecks,
  joinPrompt,
  joinButtonLabel = 'Join the effort: copy one line',
  joinHelperText = 'Paste one line into one or more coding agents to start free ₹0 checks — all credit your GitHub handle.',
  scoreUnit = 'points',
  showSeeAllLink = true,
  compact = false,
}: ProjectLeaderboardProps) {
  const mergedContributors = useMemo(() => {
    const indexByHandle = (list: AgentRecord[]) => {
      const map = new Map<string, AgentRecord>();
      for (const agent of list) {
        const key = (agent.handle || '').trim().toLowerCase();
        if (key && !map.has(key)) {
          map.set(key, agent);
        }
      }
      return map;
    };
    const hourByHandle = indexByHandle(hourAgents);
    const todayByHandle = indexByHandle(todayAgents);
    const tenMinByHandle = indexByHandle(tenMinAgents);

    const seen = new Set<string>();
    const out: AgentRecord[] = [];

    const mergeRecord = (base: AgentRecord, isAllTime: boolean) => {
      const key = (base.handle || '').trim().toLowerCase();
      if (!key || seen.has(key)) return;
      seen.add(key);
      const hr = hourByHandle.get(key);
      const td = todayByHandle.get(key);
      const m10 = tenMinByHandle.get(key);
      const activeCountCandidates = [
        base.active_agents_count,
        hr?.active_agents_count,
        td?.active_agents_count,
        m10?.active_agents_count,
      ].filter((n): n is number => typeof n === 'number' && Number.isFinite(n));
      // Windowed slices (`hour`/`today`/`10m`) populate `score` and `tasks_completed` with that
      // window's totals (reads.rs:5958,5976,5988). For contributors outside the top-25 all-time
      // slice, never fabricate all-time totals from windowed fields (WEB-03).
      const hasAllTimeData = isAllTime;
      out.push({
        ...base,
        score: hasAllTimeData ? base.score : 0,
        tasks_completed: hasAllTimeData ? base.tasks_completed : 0,
        windowed_only: hasAllTimeData ? undefined : true,
        active_agents_count:
          activeCountCandidates.length > 0 ? Math.max(...activeCountCandidates) : undefined,
        models_used:
          base.models_used ?? hr?.models_used ?? td?.models_used ?? m10?.models_used,
        score_10m: base.score_10m ?? m10?.score_10m ?? m10?.window_score ?? m10?.score ?? hr?.score_10m,
        score_1h:
          base.score_1h ??
          base.hourly_score ??
          hr?.score_1h ??
          hr?.hourly_score ??
          hr?.window_score ??
          hr?.score ??
          0,
        checks_10m: base.checks_10m ?? m10?.checks_10m ?? m10?.tasks_completed ?? hr?.checks_10m,
        checks_1h: base.checks_1h ?? hr?.checks_1h ?? hr?.tasks_completed ?? 0,
        score_today:
          base.score_today ?? td?.score_today ?? td?.window_score ?? td?.score ?? hr?.score_today,
        checks_today:
          base.checks_today ?? td?.checks_today ?? td?.tasks_completed ?? hr?.checks_today,
        checks_total: hasAllTimeData ? (base.checks_total ?? base.tasks_completed) : 0,
        hourly_points_36h:
          base.hourly_points_36h ?? hr?.hourly_points_36h ?? td?.hourly_points_36h,
        hourly_checks_36h:
          base.hourly_checks_36h ?? hr?.hourly_checks_36h ?? td?.hourly_checks_36h,
      });
    };

    for (const agent of allTimeAgents) mergeRecord(agent, true);
    for (const hr of hourAgents) mergeRecord(hr, false);
    for (const td of todayAgents) mergeRecord(td, false);
    for (const m10 of tenMinAgents) mergeRecord(m10, false);

    return out;
  }, [allTimeAgents, hourAgents, todayAgents, tenMinAgents]);

  const allTimeCount = useMemo(
    () => mergedContributors.filter((a) => !a.windowed_only).length,
    [mergedContributors],
  );

  const totalTasks = useMemo(
    () =>
      mergedContributors.reduce(
        (sum, a) =>
          a.windowed_only
            ? sum
            : sum + Math.max(0, Number(a.checks_total ?? a.tasks_completed ?? 0) || 0),
        0,
      ),
    [mergedContributors],
  );

  const isChecksSubset =
    totalChecks == null &&
    totalContributors != null &&
    totalContributors > allTimeCount;

  return (
    <PublicLeaderboard
      title={title}
      subtitle={subtitle}
      contributors={mergedContributors}
      totalContributors={totalContributors ?? mergedContributors.length}
      totalChecks={totalChecks ?? totalTasks}
      totalChecksPartial={isChecksSubset}
      maxRows={compact ? 5 : 10}
      defaultMetric={scoreUnit === 'tasks' ? 'checks' : 'points'}
      showSeeAllLink={showSeeAllLink}
      joinPrompt={joinPrompt}
      joinButtonLabel={joinButtonLabel}
      joinHelperText={joinHelperText}
      compact={compact}
      className={`project-leaderboard${compact ? ' project-leaderboard--compact' : ''}`}
      ariaLabel={title}
    />
  );
}
