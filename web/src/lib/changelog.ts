import rawChangelog from './changelog.json';

/**
 * Public changelog, newest first, linked by GitHub PR or direct-to-main commit with exact ISO-8601 UTC timestamps.
 * Entries live in `web/src/lib/changelog.json` (the single canonical source embedded
 * directly into both the React dashboard and the native Rust `aiwatchdogs-hub`
 * `/changelog.md` endpoint) and are validated via `aiwatchdogs changelog-check`.
 */
export interface ChangelogEntry {
  /** GitHub pull request number (omitted for direct-to-main release commits). */
  pr?: number;
  /** Canonical GitHub pull request URL. */
  prUrl?: string;
  /** Short commit SHA for direct-to-main release commits. */
  commit?: string;
  /** Canonical GitHub commit URL for direct-to-main release commits. */
  commitUrl?: string;
  /** Exact ISO-8601 UTC timestamp when the PR merged (or commit landed). */
  mergedAt: string;
  /** Concise plain-English release heading. */
  title: string;
  /** Plain-English summary items of what changed. */
  items: readonly string[];
}

export interface ChangelogDocument {
  schemaVersion: number;
  repository: string;
  entries: readonly ChangelogEntry[];
}

const doc = rawChangelog as ChangelogDocument;

export const CHANGELOG_REPOSITORY: string = doc.repository;
export const CHANGELOG_ENTRIES: readonly ChangelogEntry[] = doc.entries;
