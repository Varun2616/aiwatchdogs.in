/**
 * Optional Server-Sent Events (SSE) client for self-hosted / stateful hub deployments.
 * Stateless deployments (such as Vercel) disable SSE and use adaptive HTTP polling on
 * `/api/swarm/live`; Vite tree-shakes `useSwarmStream` out of the production bundle when unused.
 */
import { useEffect, useRef, useState } from 'react';
import type { SseStatus, WhisperItem } from '../types';

export type { SseStatus };

export interface SseEventPacket {
  id?: number;
  type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export const SSE_EVENTS = [
  'connected',
  'agent_joined',
  'task_claimed',
  'task_released',
  'whisper',
  'finding_submitted',
  'scan_cleared',
  'cleared',
  'website_batch_observed',
  'verification_recorded',
  'finding_verified',
  'finding_flagged_for_review',
  'adjudication_queued',
  'task_escalated',
  'finding_corrected',
  'finding_quarantined',
  'rti_drafted',
  'source_discovery_verified',
  'document_reading_verified',
  'reading_routed_second_model',
  'sponsor_added',
];

function parseSseJsonPayload(raw: string | undefined | null): Record<string, unknown> {
  if (!raw) return {};
  try {
    const val: unknown = JSON.parse(raw);
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      return val as Record<string, unknown>;
    }
    return val == null ? {} : { message: String(val) };
  } catch {
    return { message: raw };
  }
}

const MAX_IMMEDIATE_FAILURES = 3;
// Only truly unsupported endpoints (405/501) disable the stream permanently.
// Transient 404/429/503 (e.g. deploys, rate limits, or capacity caps) back off to a cooldown retry.
const PERMANENT_DISABLE_STATUSES = new Set([405, 501]);
const COOLDOWN_STATUSES = new Set([404, 429, 503]);
const COOLDOWN_BASE_MS = 60_000;
const COOLDOWN_MAX_MS = 300_000;

export function useSwarmStream(
  onEvent?: (evt: SseEventPacket) => void,
  options: { enabled?: boolean; sinceId?: number } = {},
) {
  const { enabled = true, sinceId } = options;
  const [status, setStatus] = useState<SseStatus>(enabled ? 'connecting' : 'offline');
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const callbackRef = useRef(onEvent);
  callbackRef.current = onEvent;
  const lastEventIdRef = useRef<number>(sinceId ?? 0);

  useEffect(() => {
    if (sinceId && sinceId > lastEventIdRef.current) {
      lastEventIdRef.current = sinceId;
    }
  }, [sinceId]);

  useEffect(() => {
    if (!enabled) {
      setStatus('offline');
      return;
    }
    if (typeof EventSource === 'undefined') {
      setStatus('offline');
      return;
    }

    let es: EventSource | null = null;
    let closed = false;
    let permanentlyDisabled = false;
    let retryTimer: number | null = null;
    let probeAbort: AbortController | null = null;
    let attempts = 0;
    let immediateFailures = 0;
    let cooldownSteps = 0;
    let cooldownUntilMs = 0;

    const clearRetryTimer = () => {
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
    };

    const closeEventSource = () => {
      if (es) {
        es.close();
        es = null;
      }
    };

    const scheduleReconnect = () => {
      if (closed || permanentlyDisabled || document.visibilityState === 'hidden') return;
      attempts += 1;
      setStatus(attempts > 3 ? 'offline' : 'reconnecting');
      const capMs = Math.min(60000, 1500 * Math.pow(2, Math.min(attempts, 6)));
      const delay = Math.max(500, Math.floor(Math.random() * capMs));
      clearRetryTimer();
      retryTimer = window.setTimeout(connect, delay);
    };

    const scheduleCooldownRetry = (hintDelayMs?: number) => {
      if (closed || permanentlyDisabled) return;
      cooldownSteps += 1;
      immediateFailures = 0;
      setStatus('offline');
      clearRetryTimer();
      const backoffMs = Math.min(
        COOLDOWN_MAX_MS,
        COOLDOWN_BASE_MS * Math.pow(2, Math.min(cooldownSteps - 1, 3)),
      );
      const baseMs = hintDelayMs && hintDelayMs > 0 ? Math.min(COOLDOWN_MAX_MS, Math.max(5000, hintDelayMs)) : backoffMs;
      const jitter = Math.floor(Math.random() * Math.min(15_000, baseMs * 0.25));
      const delayMs = baseMs + jitter;
      cooldownUntilMs = Date.now() + delayMs;
      if (document.visibilityState === 'hidden') return;
      retryTimer = window.setTimeout(connect, delayMs);
    };

    const probeStreamAvailability = async (
      url: string,
    ): Promise<{ outcome: 'permanent' | 'cooldown' | 'retry' | 'aborted'; retryAfterMs?: number }> => {
      if (typeof fetch !== 'function') return { outcome: 'retry' };
      probeAbort?.abort();
      const controller = new AbortController();
      probeAbort = controller;
      let abortedAfterHeaders = false;
      try {
        const res = await fetch(url, {
          method: 'GET',
          headers: { Accept: 'text/event-stream' },
          signal: controller.signal,
        });
        if (closed || controller.signal.aborted) {
          return { outcome: 'aborted' };
        }
        const retryAfterRaw = res.headers.get('Retry-After');
        const retryAfterSec = retryAfterRaw && /^\d+$/.test(retryAfterRaw.trim()) ? Number(retryAfterRaw.trim()) : 0;
        const retryAfterMs = retryAfterSec > 0 ? retryAfterSec * 1000 : undefined;
        let outcome: 'permanent' | 'cooldown' | 'retry' = 'retry';
        if (PERMANENT_DISABLE_STATUSES.has(res.status)) {
          outcome = 'permanent';
        } else if (COOLDOWN_STATUSES.has(res.status)) {
          outcome = 'cooldown';
        }
        abortedAfterHeaders = true;
        controller.abort();
        try {
          await res.body?.cancel();
        } catch {
          // ignore body cancel error after abort
        }
        return { outcome, retryAfterMs };
      } catch {
        if (!abortedAfterHeaders && (closed || controller.signal.aborted)) {
          return { outcome: 'aborted' };
        }
        return { outcome: 'retry' };
      } finally {
        if (probeAbort === controller) probeAbort = null;
      }
    };

    const connect = () => {
      clearRetryTimer();
      closeEventSource();
      if (closed || permanentlyDisabled || document.visibilityState === 'hidden') return;
      setStatus(attempts === 0 ? 'connecting' : 'reconnecting');
      const qs = lastEventIdRef.current > 0 ? `?since_id=${lastEventIdRef.current}` : '';
      const streamUrl = `/api/stream${qs}`;
      const currentEs = new EventSource(streamUrl);
      es = currentEs;
      let openedThisAttempt = false;

      currentEs.onopen = () => {
        if (closed || es !== currentEs) return;
        openedThisAttempt = true;
        attempts = 0;
        immediateFailures = 0;
        cooldownSteps = 0;
        cooldownUntilMs = 0;
        setStatus('live');
      };

      const handleEvent = (type: string) => (ev: MessageEvent) => {
        if (closed || es !== currentEs) return;
        openedThisAttempt = true;
        immediateFailures = 0;
        cooldownSteps = 0;
        cooldownUntilMs = 0;
        setStatus('live');
        const parsed = parseSseJsonPayload(ev.data);
        const rawCursor =
          ev.lastEventId ||
          parsed.last_event_id ||
          parsed.event_id ||
          parsed.seq_id ||
          parsed.id;
        const cursorId = rawCursor != null && /^\d+$/.test(String(rawCursor)) ? Number(rawCursor) : undefined;
        if (cursorId != null && cursorId > lastEventIdRef.current) {
          lastEventIdRef.current = cursorId;
        }
        const rawEventId = parsed.id ?? parsed.event_id ?? parsed.seq_id ?? cursorId;
        const eventId = rawEventId != null && /^\d+$/.test(String(rawEventId)) ? Number(rawEventId) : undefined;
        const ts = String(parsed.timestamp || new Date().toISOString());
        setLastEventAt(ts);
        callbackRef.current?.({ id: eventId, type, timestamp: ts, data: parsed });
      };

      for (const evtName of SSE_EVENTS) {
        currentEs.addEventListener(evtName, handleEvent(evtName));
      }
      currentEs.addEventListener('reconnect', (ev: MessageEvent) => {
        if (closed || es !== currentEs) return;
        openedThisAttempt = true;
        immediateFailures = 0;
        const parsed = parseSseJsonPayload(ev.data);
        const rawId = ev.lastEventId || parsed.last_event_id;
        if (rawId != null && /^\d+$/.test(String(rawId))) {
          const numId = Number(rawId);
          if (numId > lastEventIdRef.current) lastEventIdRef.current = numId;
        }
        closeEventSource();
        if (closed || permanentlyDisabled || document.visibilityState === 'hidden') return;
        attempts = 0;
        clearRetryTimer();
        retryTimer = window.setTimeout(connect, 250);
      });
      currentEs.onmessage = handleEvent('whisper');

      currentEs.onerror = () => {
        if (es === currentEs) {
          closeEventSource();
        } else {
          currentEs.close();
          return;
        }
        if (closed || permanentlyDisabled || document.visibilityState === 'hidden') return;

        if (!openedThisAttempt) {
          immediateFailures += 1;
          if (immediateFailures >= MAX_IMMEDIATE_FAILURES) {
            scheduleCooldownRetry();
            return;
          }
          if (immediateFailures === 1) {
            setStatus('reconnecting');
            void probeStreamAvailability(streamUrl).then(({ outcome, retryAfterMs }) => {
              if (closed || outcome === 'aborted' || document.visibilityState === 'hidden') return;
              if (outcome === 'permanent') {
                permanentlyDisabled = true;
                clearRetryTimer();
                setStatus('offline');
                return;
              }
              if (outcome === 'cooldown') {
                scheduleCooldownRetry(retryAfterMs);
                return;
              }
              scheduleReconnect();
            });
            return;
          }
        }

        scheduleReconnect();
      };
    };

    const handleVisibility = () => {
      if (document.visibilityState === 'hidden') {
        probeAbort?.abort();
        probeAbort = null;
        clearRetryTimer();
        closeEventSource();
      } else if (!closed && !permanentlyDisabled && !es) {
        clearRetryTimer();
        const remainingCooldownMs = cooldownUntilMs - Date.now();
        if (remainingCooldownMs > 0) {
          setStatus('offline');
          retryTimer = window.setTimeout(connect, remainingCooldownMs);
        } else {
          connect();
        }
      }
    };

    document.addEventListener('visibilitychange', handleVisibility);
    connect();

    return () => {
      closed = true;
      probeAbort?.abort();
      probeAbort = null;
      document.removeEventListener('visibilitychange', handleVisibility);
      clearRetryTimer();
      closeEventSource();
    };
  }, [enabled]);

  return { status, lastEventAt };
}

export function sseEventToWhisper(evt: SseEventPacket): WhisperItem | null {
  const d = evt.data;
  if (evt.type === 'connected') return null;

  const handle = String(
    d.agent_handle || d.handle || d.verifier_handle || d.submitted_by || d.name || 'hub',
  );
  let msg = String(d.message || d.whisper || '');

  if (!msg) {
    switch (evt.type) {
      case 'agent_joined': {
        const via = d.coding_agent
          ? `${String(d.coding_agent)}${d.coding_agent_model ? ` · ${String(d.coding_agent_model)}` : ''}`
          : `${String(d.provider || 'agent')}/${String(d.model || 'v1')}`;
        msg = `Joined swarm (${via})`;
        break;
      }
      case 'task_claimed': {
        const title = d.task_title ? String(d.task_title) : String(d.task_id || d.task_type || 'audit');
        const roleLabel = d.role === 'peer_verifier' ? 'peer-verifying' : d.role === 'adjudicator' ? 'adjudicating' : 'auditing';
        msg = `Claimed task — ${roleLabel} ${title}${d.mission_slug ? ` on ${String(d.mission_slug)}` : ''}`;
        break;
      }
      case 'task_released':
        msg = `Released task ${String(d.task_id || '')} (${String(d.reason || 'released')})`;
        break;
      case 'finding_submitted':
        msg = `Submitted audit lead for peer review: "${String(d.title || d.finding_id || 'New lead')}"`;
        break;
      case 'scan_cleared':
      case 'cleared':
        msg = `Cleared audit check on ${String(d.mission_slug || 'project')}`;
        break;
      case 'website_batch_observed':
        msg = `Observed ${String(d.hosts || 'assigned')} .gov.in public sites`;
        break;
      case 'source_discovery_verified': {
        const docs = d.artifacts_registered ?? d.documents_found ?? d.count;
        const proj = d.mission_slug ? ` on ${String(d.mission_slug)}` : '';
        msg = `Verified official source discovery${docs != null ? ` (${String(docs)} source${Number(docs) === 1 ? '' : 's'})` : ''}${proj}`;
        break;
      }
      case 'document_reading_verified': {
        const rows = d.rows_extracted ?? d.rows_count ?? d.count;
        const proj = d.mission_slug ? ` on ${String(d.mission_slug)}` : '';
        msg = `Verified AI document reading${rows != null ? ` (${String(rows)} row${Number(rows) === 1 ? '' : 's'})` : ''}${proj}`;
        break;
      }
      case 'reading_routed_second_model':
        msg = `Routed document reading ${String(d.task_id || d.reading_id || '')} to an independent second model`.trim();
        break;
      case 'finding_flagged_for_review':
        msg = `Flagged finding #${String(d.finding_id || '')} for additional review`;
        break;
      case 'sponsor_added':
        msg = `Logged community sponsor pledge${d.name ? ` from ${String(d.name)}` : ''}`;
        break;
      case 'adjudication_queued':
        msg = `Queued independent tie-breaker adjudication for finding #${String(d.finding_id || '')}`;
        break;
      case 'task_escalated':
        msg = `Task ${String(d.task_id || '')} parked after repeated retries`;
        break;
      case 'verification_recorded':
        msg = `Recorded peer verdict (${String(d.verdict || 'unrecorded')}) on finding #${String(d.finding_id || '')}`;
        break;
      case 'finding_verified':
        msg = `Quorum reached — promoted "${String(d.title || d.finding_id || 'Finding')}" to Peer-Verified ledger`;
        break;
      case 'finding_corrected':
        msg = `Editorial correction recorded on finding #${String(d.finding_id || '')}`;
        break;
      case 'finding_quarantined':
        msg = `Finding #${String(d.finding_id || '')} placed in privacy/legal review quarantine`;
        break;
      case 'rti_drafted':
        msg = `Generated RTI Act 2005 Sec 6(1) draft (${String(d.word_count || '≤500')} words)`;
        break;
      default:
        return null;
    }
  }

  return {
    id: evt.id != null ? evt.id : `sse-${evt.timestamp}-${Math.random().toString(36).slice(2, 7)}`,
    event_id: evt.id,
    agent_handle: handle,
    event_type: evt.type,
    message: msg,
    mission_slug: (d.mission_slug as string) || null,
    finding_id: (d.finding_id as string | number) || null,
    created_at: evt.timestamp,
  };
}
