import { useEffect, useRef, useState } from 'react';
import { changelogAnchor } from '../components/ChangelogCard';
import { CHANGELOG_ENTRIES } from '../lib/changelog';
import { useRouter } from '../router';
import { formatDateTimeIst, safeDecodeURIComponent, safeExternalUrl } from '../utils';

const REPO = 'https://github.com/aiwatchdogsindia/aiwatchdogs.in';
const CHANGELOG_BATCH_SIZE = 15;

function decodeHashAnchor(rawHash: string): string {
  const stripped = (rawHash || '').replace(/^#/, '');
  return stripped ? safeDecodeURIComponent(stripped) : '';
}

export function ChangelogPage() {
  const { hash } = useRouter();
  const [visibleCount, setVisibleCount] = useState(() => {
    const hashId = decodeHashAnchor(
      hash || (typeof window !== 'undefined' ? window.location.hash : ''),
    );
    if (hashId) {
      const idx = CHANGELOG_ENTRIES.findIndex((entry) => changelogAnchor(entry) === hashId);
      if (idx >= CHANGELOG_BATCH_SIZE) {
        return Math.min(CHANGELOG_ENTRIES.length, idx + 5);
      }
    }
    return CHANGELOG_BATCH_SIZE;
  });
  const scrolledHashRef = useRef<string | null>(null);

  // The page loads lazily, so a link to /changelog#pr-N can arrive before the entry exists.
  // Track the last scrolled anchor so clicking "Show older releases" / "Show all" never
  // yanks the viewport back to the initial hash anchor (WEB-13).
  useEffect(() => {
    const id = decodeHashAnchor(hash);
    if (!id) {
      scrolledHashRef.current = null;
      return;
    }
    if (scrolledHashRef.current === id) return;
    const idx = CHANGELOG_ENTRIES.findIndex((entry) => changelogAnchor(entry) === id);
    if (idx === -1) return;
    if (idx >= visibleCount) {
      setVisibleCount(Math.min(CHANGELOG_ENTRIES.length, idx + 5));
      return;
    }
    scrolledHashRef.current = id;
    document.getElementById(id)?.scrollIntoView({ block: 'start' });
  }, [hash, visibleCount]);

  const visibleEntries = CHANGELOG_ENTRIES.slice(0, visibleCount);
  const remaining = Math.max(0, CHANGELOG_ENTRIES.length - visibleEntries.length);

  return (
    <div className="how changelog-page">
      <header className="how-intro">
        <div className="how-eyebrow">Public release history</div>
        <h1>Changelog</h1>
        <p>
          Every release of AI Watchdogs India, linked to its GitHub pull request or commit with
          exact date and time (IST). For changes to findings, follow the{' '}
          <a href="/feed.atom">RSS feed</a>.
        </p>
      </header>

      <ol className="changelog-list" aria-label="Pull request changelog">
        {visibleEntries.map((entry) => {
          const key = changelogAnchor(entry);
          const refHref = entry.pr
            ? safeExternalUrl(entry.prUrl) || `${REPO}/pull/${entry.pr}`
            : entry.commit
              ? safeExternalUrl(entry.commitUrl) || `${REPO}/commit/${entry.commit}`
              : null;
          const refLabel = entry.pr
            ? `PR #${entry.pr}`
            : entry.commit
              ? `Commit · ${entry.commit}`
              : 'Launch';

          return (
            <li key={key} id={key} className="changelog-entry">
              <article>
                <div className="changelog-entry-meta">
                  {refHref ? (
                    <a
                      href={refHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className={`changelog-pr-badge font-mono${entry.pr ? '' : ' changelog-pr-badge--milestone'}`}
                    >
                      {refLabel}
                    </a>
                  ) : (
                    <span className="changelog-pr-badge changelog-pr-badge--milestone font-mono">
                      {refLabel}
                    </span>
                  )}
                  <time dateTime={entry.mergedAt} className="changelog-time tabular">
                    {formatDateTimeIst(entry.mergedAt)}
                  </time>
                </div>

                <h2 className="changelog-entry-title">{entry.title}</h2>

                <ul className="text-list changelog-items">
                  {entry.items.map((text) => (
                    <li key={text}>{text}</li>
                  ))}
                </ul>
              </article>
            </li>
          );
        })}
      </ol>

      {remaining > 0 && (
        <div className="load-more-bar" role="region" aria-label="Load older changelog entries">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setVisibleCount((c) => Math.min(CHANGELOG_ENTRIES.length, c + CHANGELOG_BATCH_SIZE))}
          >
            Show older releases ({remaining.toLocaleString('en-IN')} remaining)
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => setVisibleCount(CHANGELOG_ENTRIES.length)}
          >
            Show all {CHANGELOG_ENTRIES.length.toLocaleString('en-IN')}
          </button>
        </div>
      )}
    </div>
  );
}
