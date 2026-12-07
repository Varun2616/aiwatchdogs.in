import { useEffect, useState } from 'react';

type Status = 'checking' | 'ok' | 'degraded' | 'unreachable';

const LABEL: Record<Status, string> = {
  checking: 'Checking status',
  ok: 'All systems normal.',
  degraded: 'Hub degraded.',
  unreachable: 'Hub unreachable.',
};

const RECHECK_MS = 60_000;
const HEALTHY_RECHECK_MS = 180_000;
const VISIBILITY_MIN_GAP_MS = 60_000;
const HEALTH_TIMEOUT_MS = 10_000;

/**
 * Footer status line. Reads the hub's own `/health` endpoint (the same one
 * uptime monitors use) and links to it, so the line never claims more than
 * the hub reports.
 */
export function SystemStatus() {
  const [status, setStatus] = useState<Status>('checking');

  useEffect(() => {
    let cancelled = false;
    let seq = 0;
    let appliedSeq = 0;
    let timer: number | null = null;
    let lastCheckAt = 0;
    let lastStatus: Status = 'checking';
    const activeControllers = new Set<AbortController>();

    const clearScheduled = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
    };

    const scheduleNext = (nextStatus: Status) => {
      clearScheduled();
      if (cancelled || document.visibilityState === 'hidden') return;
      const delay = nextStatus === 'ok' ? HEALTHY_RECHECK_MS : RECHECK_MS;
      timer = window.setTimeout(() => {
        timer = null;
        void check();
      }, delay);
    };

    const check = async () => {
      if (cancelled || document.visibilityState === 'hidden') return;
      clearScheduled();
      lastCheckAt = Date.now();
      const controller = new AbortController();
      activeControllers.add(controller);
      const reqId = ++seq;
      let timedOut = false;
      const timeoutId = window.setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, HEALTH_TIMEOUT_MS);
      let outcome: Status = lastStatus;
      try {
        const res = await fetch('/health', {
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        });
        const body = (await res.json()) as { status?: string };
        outcome = res.ok && body.status === 'ok' ? 'ok' : 'degraded';
        if (!cancelled && reqId > appliedSeq) {
          appliedSeq = reqId;
          lastStatus = outcome;
          setStatus(outcome);
        }
      } catch (err) {
        if (err instanceof Error && err.name === 'AbortError' && !timedOut) return;
        outcome = 'unreachable';
        if (!cancelled && reqId > appliedSeq) {
          appliedSeq = reqId;
          lastStatus = outcome;
          setStatus(outcome);
        }
      } finally {
        window.clearTimeout(timeoutId);
        activeControllers.delete(controller);
        if (!cancelled && reqId === seq) {
          scheduleNext(outcome);
        }
      }
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        clearScheduled();
      } else if (Date.now() - lastCheckAt >= VISIBILITY_MIN_GAP_MS) {
        void check();
      } else {
        scheduleNext(lastStatus);
      }
    };

    void check();
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      cancelled = true;
      seq += 1;
      clearScheduled();
      for (const controller of activeControllers) {
        controller.abort();
      }
      activeControllers.clear();
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, []);

  return (
    <a
      href="/health"
      target="_blank"
      rel="noopener noreferrer"
      className={`system-status system-status--${status}`}
      title="Live hub health check (/health)"
    >
      <span className="system-status-dot" aria-hidden="true" />
      <span role="status">{LABEL[status]}</span>
    </a>
  );
}
