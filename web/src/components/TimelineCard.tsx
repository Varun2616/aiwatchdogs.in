import type { ReactNode } from 'react';
import { Link } from '../router';

/** Dot colour: ink by default, green for done, saffron for in progress, hollow for open, red for disputed. */
export type TimelineTone = 'default' | 'done' | 'active' | 'open' | 'alert';

export interface TimelineItem {
  key: string;
  meta: ReactNode;
  title: string;
  /** Link target; when absent, `onClick` makes the title a button, else it is plain text. */
  to?: string;
  onClick?: () => void;
  tone?: TimelineTone;
}

export interface TimelineCardProps {
  id?: string;
  heading: string;
  /** Where the corner arrow goes. */
  moreTo?: string;
  moreLabel?: string;
  items: readonly TimelineItem[];
  /** Shown instead of the timeline when there are no items. */
  empty?: ReactNode;
  /** Tricolour tint: saffron, white or green. */
  accent?: 'saffron' | 'white' | 'green';
}

/** Compact card: a heading with an arrow, then items on a vertical timeline (meta row, then title). */
export function TimelineCard({ id, heading, moreTo, moreLabel, items, empty, accent }: TimelineCardProps) {
  const titleId = `${id || heading.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-title`;
  return (
    <section
      className={`timeline-card${accent ? ` timeline-card--${accent}` : ''}`}
      aria-labelledby={titleId}
    >
      <header className="timeline-card-head">
        <h2 id={titleId}>{heading}</h2>
        {moreTo ? (
          <Link
            to={moreTo}
            className="timeline-card-open"
            aria-label={moreLabel || `Open ${heading}`}
          >
            <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
              <path d="M5 11L11 5M6 5h5v5" fill="none" stroke="currentColor" strokeWidth="1.6" />
            </svg>
          </Link>
        ) : null}
      </header>

      {items.length === 0 ? (
        <p className="timeline-card-empty">{empty}</p>
      ) : (
        <ol className="timeline">
          {items.map((item, idx) => {
            const titleText =
              (item.title || (item as { label?: string }).label || '').trim();
            return (
              <li key={item.key || String(idx)} className="timeline-item">
                <span className={`timeline-dot timeline-dot--${item.tone ?? 'default'}`} aria-hidden="true" />
                <div className="timeline-meta">{item.meta}</div>
                {item.to && titleText ? (
                  <Link to={item.to} className="timeline-title" title={titleText}>
                    {titleText}
                  </Link>
                ) : item.onClick ? (
                  <button
                    type="button"
                    className="timeline-title timeline-title--button"
                    onClick={item.onClick}
                    title={titleText}
                  >
                    {titleText}
                  </button>
                ) : (
                  <span className="timeline-title" title={titleText}>
                    {titleText}
                  </span>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
