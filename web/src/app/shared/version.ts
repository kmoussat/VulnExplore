import { Cpe } from '../data/models';

type Token = number | string;

function tokens(v: string): Token[] {
  return (v.replace(/\\(.)/g, '$1').toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((t) => (/^\d+$/.test(t) ? Number(t) : t));
}

/**
 * Tolerant version comparison for the mix of schemes found in NVD (1.2.3, 15.2(4)M, 9.8p1, 2.0rc1).
 * Numbers compare numerically, words alphabetically; a numeric number beats a word, and when one version
 * has extra trailing parts, extra numbers mean newer while an extra word means a pre-release (older).
 * This is a heuristic: unusual schemes may order wrongly, which is why matches are shown with their evidence.
 * Returns negative, 0 or positive.
 */
export function compareVersions(a: string, b: string): number {
  const x = tokens(a);
  const y = tokens(b);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) {
    const p = x[i];
    const q = y[i];
    if (p === q) continue;
    if (typeof p === 'number' && typeof q === 'number') return p - q;
    if (typeof p === 'number') return 1;
    if (typeof q === 'number') return -1;
    return p < q ? -1 : 1;
  }
  if (x.length === y.length) return 0;
  const longerIsX = x.length > y.length;
  const extra = (longerIsX ? x : y)[n];
  const longerIsNewer = typeof extra === 'number';
  return longerIsX === longerIsNewer ? 1 : -1;
}

/** Does `version` fall inside the version bounds of this CPE match? Bounds absent on a side are open. */
export function inRange(version: string, m: Cpe): boolean {
  if (m.si && compareVersions(version, m.si) < 0) return false;
  if (m.sx && compareVersions(version, m.sx) <= 0) return false;
  if (m.ei && compareVersions(version, m.ei) > 0) return false;
  if (m.ee && compareVersions(version, m.ee) >= 0) return false;
  return true;
}

export function hasRange(m: Cpe): boolean {
  return !!(m.si || m.sx || m.ei || m.ee);
}
