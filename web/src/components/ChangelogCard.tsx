import { CHANGELOG_RECENT_ENTRIES, type ChangelogEntry } from '../lib/changelogRecent';
import { TimelineCard, type TimelineItem } from './TimelineCard';

const SHORT_DATE = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  timeZone: 'Asia/Kolkata',
});

/** One-word kind of release, read from its title. */
export function changelogKind(title: string): string {
  const t = title.trim();
  if (/^enlist\b|^P\d+\s+—|new .*projects?\b/i.test(t)) return 'New project';
  if (/\btests?\b|invariant/i.test(t)) return 'Tests';
  if (/faster|\bcache\b|fewer polls|startup|dead code/i.test(t)) return 'Performance';
  if (/^ui\b|dark mode|laid out|easier-to-read|opens in white|homepage|\bmap\b/i.test(t)) return 'Design';
  if (/^fix\b|harden|redact|^strip\b|^restore\b|no more|http \d{3}|exploit|closes/i.test(t)) return 'Fix';
  return 'Update';
}

/** Anchor id of an entry on /changelog. */
export function changelogAnchor(entry: ChangelogEntry): string {
  return entry.pr ? `pr-${entry.pr}` : `commit-${entry.commit || entry.mergedAt}`;
}

function shortDate(iso: string): string {
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? '' : SHORT_DATE.format(parsed);
}

/** Homepage card: the latest releases on a vertical timeline. */
export function ChangelogCard({ limit = 5 }: { limit?: number }) {
  const items: TimelineItem[] = CHANGELOG_RECENT_ENTRIES.slice(0, limit).map((entry) => {
    const anchor = changelogAnchor(entry);
    return {
      key: anchor,
      meta: (
        <>
          {changelogKind(entry.title)}
          {' · '}
          <time dateTime={entry.mergedAt}>{shortDate(entry.mergedAt)}</time>
        </>
      ),
      title: entry.title,
      to: `/changelog#${anchor}`,
    };
  });
  if (items.length === 0) return null;
  return (
    <TimelineCard
      id="changelog-card"
      heading="Changelog"
      moreTo="/changelog"
      moreLabel="Open the full changelog"
      items={items}
      accent="green"
    />
  );
}
