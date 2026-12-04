import { useEffect, useState } from 'react';

type Status = 'checking' | 'ok' | 'degraded' | 'unreachable';

const LABEL: Record<Status, string> = {
  checking: 'Checking status',
  ok: 'All systems normal.',
  degraded: 'Hub degraded.',
  unreachable: 'Hub unreachable.',
};

const RECHECK_MS = 60_000;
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
    const activeControllers = new Set<AbortController>();

    const clearScheduled = () => {
      if (timer !== null) {
        window.clearTimeout(timer);
        timer = null;
      }
    };

    const scheduleNext = () => {
      clearScheduled();
      if (cancelled || document.visibilityState === 'hidden') return;
      timer = window.setTimeout(() => {
        timer = null;
        void check();
      }, RECHECK_MS);
    };

    const check = async () => {
      if (cancelled || document.visibilityState === 'hidden') return;
      clearScheduled();
      const controller = new AbortController();
      activeControllers.add(controller);
      const reqId = ++seq;
      let timedOut = false;
      const timeoutId = window.setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, HEALTH_TIMEOUT_MS);
      try {
        const res = await fetch('/health', {
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        });
        const body = (await res.json()) as { status?: string };
        if (!cancelled && reqId > appliedSeq) {
          appliedSeq = reqId;
          setStatus(res.ok && body.status === 'ok' ? 'ok' : 'degraded');
        }
      } catch (err) {
        if (err instanceof Error && err.name === 'AbortError' && !timedOut) return;
        if (!cancelled && reqId > appliedSeq) {
          appliedSeq = reqId;
          setStatus('unreachable');
        }
      } finally {
        window.clearTimeout(timeoutId);
        activeControllers.delete(controller);
        if (!cancelled && reqId === seq) {
          scheduleNext();
        }
      }
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        clearScheduled();
      } else {
        void check();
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
