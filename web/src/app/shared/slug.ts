/** URL slug of a vendor name. Identical to feed.slug in the pipeline and slug() in scripts/prerender.mjs; keep the three in step. */
export function slug(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}
