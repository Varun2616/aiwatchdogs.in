/**
 * Shared changelog types so lightweight Homepage consumers (`changelogRecent.ts`)
 * do not statically import the full `changelog.json` bundle.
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
