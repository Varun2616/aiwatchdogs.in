import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api, type FindingsCalendar as CalendarData } from '../api/client';

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

/** Today's date in India Standard Time, as YYYY-MM-DD. */
export function todayIst(): string {
  return new Date(Date.now() + 5.5 * 3600 * 1000).toISOString().slice(0, 10);
}

/** True iff day is a valid Gregorian YYYY-MM-DD calendar date (rejects e.g. 2026-02-30, 2026-99-99). */
export function isValidCalendarDate(day: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const [y, m, d] = day.split('-').map(Number);
  if (m < 1 || m > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

/** "30 Nov 2026" for a YYYY-MM-DD date. */
export function formatDay(day: string): string {
  if (!isValidCalendarDate(day)) return day;
  const [y, m, d] = day.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString('en-IN', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

function monthLabel(month: string): string {
  const [y, m] = month.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, 1)).toLocaleDateString('en-IN', {
    month: 'long',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

function shiftMonth(month: string, delta: number): string {
  const [y, m] = month.split('-').map(Number);
  const d = new Date(Date.UTC(y, m - 1 + delta, 1));
  const nextYear = Math.max(1, d.getUTCFullYear());
  const nextMonth = d.getUTCFullYear() < 1 ? 1 : d.getUTCMonth() + 1;
  return `${String(nextYear).padStart(4, '0')}-${String(nextMonth).padStart(2, '0')}`;
}

/** Cells for a Monday-first month grid: null for the padding before the 1st. */
function monthCells(month: string): Array<string | null> {
  const [y, m] = month.split('-').map(Number);
  const first = new Date(Date.UTC(y, m - 1, 1));
  const lead = (first.getUTCDay() + 6) % 7; // Monday = 0
  const daysInMonth = new Date(Date.UTC(y, m, 0)).getUTCDate();
  const cells: Array<string | null> = Array.from({ length: lead }, () => null);
  for (let d = 1; d <= daysInMonth; d += 1) cells.push(`${month}-${String(d).padStart(2, '0')}`);
  return cells;
}

/**
 * A month calendar of findings: each day shows how many findings agents made that day (India
 * Standard Time), shaded by volume. Picking a day filters the Findings list to it.
 */
export function FindingsCalendar({
  selected,
  mission,
  onSelect,
}: {
  selected: string;
  mission?: string;
  onSelect: (day: string) => void;
}) {
  const [month, setMonth] = useState(() =>
    (isValidCalendarDate(selected) ? selected : todayIst()).slice(0, 7),
  );
  const [loaded, setLoaded] = useState<{ mission: string; data: CalendarData } | null>(null);
  const [firstMonth, setFirstMonth] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const missionKey = mission ?? '';

  useEffect(() => {
    if (isValidCalendarDate(selected)) setMonth(selected.slice(0, 7));
  }, [selected]);

  useEffect(() => {
    setFirstMonth(null);
  }, [missionKey]);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setError(false);
    setLoaded((prev) =>
      prev && prev.mission === missionKey && prev.data.month === month ? prev : null,
    );
    api
      .getFindingsCalendar(month, mission, { signal: controller.signal })
      .then((res) => {
        if (!cancelled && !controller.signal.aborted) {
          setLoaded({ mission: missionKey, data: res });
          if (res.first_date) setFirstMonth(res.first_date.slice(0, 7));
        }
      })
      .catch(() => {
        if (!cancelled && !controller.signal.aborted) setError(true);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [month, mission, missionKey]);

  const data =
    loaded && loaded.mission === missionKey && loaded.data.month === month ? loaded.data : null;
  const counts = useMemo(() => new Map((data?.days ?? []).map((d) => [d.date, d.count])), [data]);
  const max = Math.max(1, ...counts.values());
  const today = todayIst();
  const thisMonth = today.slice(0, 7);
  const effectiveFirstMonth = data?.first_date?.slice(0, 7) ?? firstMonth;
  const canGoBack = effectiveFirstMonth != null && month > effectiveFirstMonth;
  const canGoForward = month < thisMonth;

  return (
    <section className="findings-calendar" aria-label="Findings by day">
      <div className="findings-calendar-head">
        <button
          type="button"
          className="findings-calendar-nav"
          onClick={() => setMonth(shiftMonth(month, -1))}
          disabled={!canGoBack}
          aria-label="Previous month"
        >
          <ChevronLeft size={16} aria-hidden="true" />
        </button>
        <strong className="findings-calendar-month">{monthLabel(month)}</strong>
        <button
          type="button"
          className="findings-calendar-nav"
          onClick={() => setMonth(shiftMonth(month, 1))}
          disabled={!canGoForward}
          aria-label="Next month"
        >
          <ChevronRight size={16} aria-hidden="true" />
        </button>
      </div>
      <div className="findings-calendar-grid" role="group" aria-label={`Days in ${monthLabel(month)}`}>
        {WEEKDAYS.map((w) => (
          <span key={w} className="findings-calendar-weekday" aria-hidden="true">
            {w}
          </span>
        ))}
        {monthCells(month).map((day, i) => {
          if (!day) return <span key={`pad-${i}`} className="findings-calendar-pad" />;
          const n = counts.get(day) ?? 0;
          const level = n === 0 ? 0 : Math.min(4, Math.ceil((n / max) * 4));
          const label = `${formatDay(day)}: ${n.toLocaleString('en-IN')} finding${n === 1 ? '' : 's'}`;
          return (
            <button
              key={day}
              type="button"
              className={`findings-calendar-day level-${level}${day === selected ? ' is-selected' : ''}${
                day === today ? ' is-today' : ''
              }`}
              disabled={n === 0 && day !== selected}
              onClick={() => onSelect(day === selected ? '' : day)}
              title={label}
              aria-label={label}
              aria-pressed={day === selected}
            >
              <span className="findings-calendar-date">{Number(day.slice(8))}</span>
              {n > 0 && <span className="findings-calendar-count">{n.toLocaleString('en-IN')}</span>}
            </button>
          );
        })}
      </div>
      <p className="findings-calendar-note">
        {error
          ? 'Could not load the calendar.'
          : data
            ? `${data.total.toLocaleString('en-IN')} finding${data.total === 1 ? '' : 's'} in ${monthLabel(month)}. Pick a day to see what agents found.`
            : 'Loading…'}
      </p>
    </section>
  );
}
