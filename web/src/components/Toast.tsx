import { Check, X } from 'lucide-react';
import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useTheme } from '../lib/theme';

export const TOAST_DEFAULT_DURATION_MS = 5000;
const TOAST_MIN_RESUME_MS = 1200;

export interface ToastOptions {
  durationMs?: number;
}

interface ToastItem {
  id: number;
  message: string;
}

interface ToastTimerState {
  timerId: number | null;
  remainingMs: number;
  startedAt: number | null;
  hovered: boolean;
  focused: boolean;
}

type PushToast = (message: string, options?: ToastOptions) => void;

const ToastContext = createContext<PushToast>(() => {});

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const theme = useTheme();
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<number, ToastTimerState>>(new Map());
  const nextIdRef = useRef(1);

  const clearEntryTimer = useCallback((entry: ToastTimerState) => {
    if (entry.timerId !== null) {
      window.clearTimeout(entry.timerId);
      entry.timerId = null;
    }
  }, []);

  const dismissToast = useCallback(
    (id: number) => {
      const entry = timersRef.current.get(id);
      if (entry) {
        clearEntryTimer(entry);
        timersRef.current.delete(id);
      }
      setToasts((prev) => prev.filter((t) => t.id !== id));
    },
    [clearEntryTimer],
  );

  const scheduleToast = useCallback(
    (id: number) => {
      const entry = timersRef.current.get(id);
      if (!entry || entry.hovered || entry.focused) return;
      clearEntryTimer(entry);
      entry.startedAt = Date.now();
      entry.timerId = window.setTimeout(() => {
        timersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, entry.remainingMs);
    },
    [clearEntryTimer],
  );

  const pauseToast = useCallback(
    (id: number, source: 'hover' | 'focus') => {
      const entry = timersRef.current.get(id);
      if (!entry) return;
      if (source === 'hover') entry.hovered = true;
      else entry.focused = true;
      if (entry.startedAt !== null) {
        const elapsed = Date.now() - entry.startedAt;
        entry.remainingMs = Math.max(TOAST_MIN_RESUME_MS, entry.remainingMs - elapsed);
        entry.startedAt = null;
      }
      clearEntryTimer(entry);
    },
    [clearEntryTimer],
  );

  const resumeToast = useCallback(
    (id: number, source: 'hover' | 'focus') => {
      const entry = timersRef.current.get(id);
      if (!entry) return;
      if (source === 'hover') entry.hovered = false;
      else entry.focused = false;
      if (!entry.hovered && !entry.focused) {
        scheduleToast(id);
      }
    },
    [scheduleToast],
  );

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      for (const entry of timers.values()) {
        if (entry.timerId !== null) {
          window.clearTimeout(entry.timerId);
        }
      }
      timers.clear();
    };
  }, []);

  const pushToast = useCallback<PushToast>(
    (message, options) => {
      const id = nextIdRef.current++;
      const durationMs =
        options?.durationMs != null && options.durationMs > 0
          ? options.durationMs
          : TOAST_DEFAULT_DURATION_MS;
      timersRef.current.set(id, {
        timerId: null,
        remainingMs: durationMs,
        startedAt: null,
        hovered: false,
        focused: false,
      });
      setToasts((prev) => {
        const evicted = prev.length >= 3 ? prev.slice(0, prev.length - 2) : [];
        for (const old of evicted) {
          const oldEntry = timersRef.current.get(old.id);
          if (oldEntry) {
            clearEntryTimer(oldEntry);
            timersRef.current.delete(old.id);
          }
        }
        return [...prev.slice(-2), { id, message }];
      });
      scheduleToast(id);
    },
    [clearEntryTimer, scheduleToast],
  );

  return (
    <ToastContext.Provider value={pushToast}>
      {children}
      <div className="toast-stack" role="status" aria-live="polite" aria-atomic="true">
        {toasts.map((t) => (
          <div
            key={t.id}
            className="toast"
            onMouseEnter={() => pauseToast(t.id, 'hover')}
            onMouseLeave={() => resumeToast(t.id, 'hover')}
            onFocus={() => pauseToast(t.id, 'focus')}
            onBlur={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                resumeToast(t.id, 'focus');
              }
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.stopPropagation();
                dismissToast(t.id);
              }
            }}
          >
            <Check
              size={14}
              color={theme === 'dark' ? '#138808' : '#5FD35A'}
              className="toast-icon"
              aria-hidden="true"
            />
            <span className="toast-message">{t.message}</span>
            <button
              type="button"
              className="toast-dismiss"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(t.id)}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
