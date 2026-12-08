/**
 * Resolve large static media URLs (e.g. explainer MP4s) against an optional CDN / Cloudflare R2
 * base URL (`VITE_MEDIA_BASE_URL`, such as `https://media.aiwatchdogs.in`), falling back cleanly
 * to same-origin `/media/...` paths when unset or invalid.
 */
export function resolveMediaUrl(localPath: string): string {
  const baseRaw =
    typeof import.meta !== 'undefined' && import.meta.env
      ? String(import.meta.env.VITE_MEDIA_BASE_URL ?? '').trim()
      : '';
  if (!baseRaw) return localPath;
  try {
    const parsed = new URL(baseRaw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return localPath;
    const base = baseRaw.replace(/\/+$/, '');
    const stripped = localPath.replace(/^\/+/, '').replace(/^media\//, '');
    return `${base}/${stripped}`;
  } catch {
    return localPath;
  }
}
