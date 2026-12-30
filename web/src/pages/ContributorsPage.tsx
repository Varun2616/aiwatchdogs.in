import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { ContributorProfileView } from '../components/ContributorProfileView';
import {
  DEFAULT_IDLE_WINDOW_SECONDS,
  DEFAULT_LIVE_WINDOW_SECONDS,
  isAgentRecordFreshlyLive,
} from '../lib/liveSwarmHelpers';
import { useRouter } from '../router';
import type { ContributorProfile } from '../types';

interface ContributorsPageProps {
  handle: string;
  onSelectFinding: (id: string | number) => void;
  refreshTick: number;
}

const normalize = (handle: string) => handle.trim().replace(/^@+/, '').toLowerCase();

/** Public record of one contributor (/a/:handle), linked from the findings they worked on. */
export function ContributorsPage({ handle, onSelectFinding, refreshTick }: ContributorsPageProps) {
  const { navigate, search, hash } = useRouter();
  const routerLocationRef = useRef({ search, hash });
  routerLocationRef.current = { search, hash };
  const [profile, setProfile] = useState<ContributorProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const trimmedHandle = handle.trim();
  const target = normalize(handle);

  useEffect(() => {
    const refreshClock = () => {
      if (document.visibilityState !== 'hidden') setNowMs(Date.now());
    };
    document.addEventListener('visibilitychange', refreshClock);
    const id = window.setInterval(refreshClock, 5000);
    return () => {
      document.removeEventListener('visibilitychange', refreshClock);
      window.clearInterval(id);
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    setProfile((prev) => (prev?.agent && normalize(prev.agent.handle) === target ? prev : null));
    api
      .getContributorProfile(trimmedHandle, { signal: controller.signal })
      .then((p) => {
        if (controller.signal.aborted) return;
        setProfile(p);
        const resolved = (p.agent?.handle || '').trim().replace(/^@+/, '');
        if (resolved && resolved.toLowerCase() !== target) {
          const { search: curSearch, hash: curHash } = routerLocationRef.current;
          navigate(`/a/${encodeURIComponent(resolved)}${curSearch || ''}${curHash || ''}`, {
            replace: true,
          });
        }
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setProfile(null);
        setError(err instanceof Error ? err.message : 'Contributor not found');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [trimmedHandle, target, refreshTick, retryTick, navigate]);

  if (!error && profile?.agent && normalize(profile.agent.handle) === target) {
    return (
      <ContributorProfileView
        key={target}
        handle={trimmedHandle}
        profile={profile}
        live={isAgentRecordFreshlyLive(
          profile.agent,
          nowMs,
          DEFAULT_LIVE_WINDOW_SECONDS,
          DEFAULT_IDLE_WINDOW_SECONDS,
        )}
        nowMs={nowMs}
        onSelectFinding={onSelectFinding}
      />
    );
  }

  return (
    <div className="container" style={{ paddingTop: 28, paddingBottom: 40 }}>
      {loading && !error ? (
        <div className="state-banner">Loading @{trimmedHandle}…</div>
      ) : (
        <div className="state-banner" role="alert">
          <div className="state-banner-row">
            <span>
              {error
                ? `Could not find contributor @${trimmedHandle}: ${error}`
                : `Contributor @${trimmedHandle} is not available right now.`}
            </span>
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
    </div>
  );
}
