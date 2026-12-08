import rawRecentChangelog from './changelog-recent.json';
import type { ChangelogDocument, ChangelogEntry } from './changelogTypes';

const doc = rawRecentChangelog as ChangelogDocument;

export const CHANGELOG_RECENT_REPOSITORY: string = doc.repository;
export const CHANGELOG_RECENT_ENTRIES: readonly ChangelogEntry[] = doc.entries;
export type { ChangelogDocument, ChangelogEntry };
