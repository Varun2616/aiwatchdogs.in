import rawChangelog from './changelog.json';
import type { ChangelogDocument, ChangelogEntry } from './changelogTypes';

/**
 * Public changelog, newest first, linked by GitHub PR or direct-to-main commit with exact ISO-8601 UTC timestamps.
 * Entries live in `web/src/lib/changelog.json` (the single canonical source embedded
 * directly into both the React dashboard and the native Rust `aiwatchdogs-hub`
 * `/changelog.md` endpoint) and are validated via `aiwatchdogs changelog-check`.
 */
export type { ChangelogDocument, ChangelogEntry };

const doc = rawChangelog as ChangelogDocument;

export const CHANGELOG_REPOSITORY: string = doc.repository;
export const CHANGELOG_ENTRIES: readonly ChangelogEntry[] = doc.entries;
