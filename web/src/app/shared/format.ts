import { Cpe } from '../data/models';
import { tr } from '../i18n/tr';

/** Probability as a percentage; extremes shown as bounds so near-100% scores stay distinguishable from 100%. */
export function fmtScore(v: number | null): string {
  if (v === null) return tr('No score');
  const pct = v * 100;
  if (pct >= 99.95 && pct < 100) return '>99.9%';
  if (pct > 0 && pct < 0.1) return '<0.1%';
  return pct.toFixed(1) + '%';
}

export function sevLabel(sev: string | null): string {
  return sev ? tr(sev.charAt(0).toUpperCase() + sev.slice(1)) : tr('Unrated');
}

/** Only http(s) links are rendered as links; anything else (javascript:, data:, ftp:) is shown as text or dropped. */
export function isSafeUrl(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

const unescapeCpe = (s: string) => s.replace(/\\(.)/g, '$1');

export interface ParsedCpe {
  part: string;
  vendor: string;
  product: string;
  version: string;
}

/** Split a CPE 2.3 name into its main fields (escapes removed). Null when it is not a CPE 2.3 name. */
export function parseCpe(c: string): ParsedCpe | null {
  const f = c.split(/(?<!\\):/);
  if (f.length < 6 || f[0] !== 'cpe' || f[1] !== '2.3') return null;
  return { part: f[2], vendor: unescapeCpe(f[3]), product: unescapeCpe(f[4]), version: unescapeCpe(f[5]) };
}

export interface ProductRow {
  vendor: string;
  product: string;
  versions: string;
  part: string;
}

/** Turn a CPE 2.3 match into a readable row. Returns null when the string is not a CPE 2.3 name. */
export function cpeToRow(m: Cpe): ProductRow | null {
  const p = parseCpe(m.c);
  if (!p) return null;
  const partNames: Record<string, string> = { a: tr('Application'), o: tr('Operating system'), h: tr('Hardware') };
  const version = p.version;
  const start = m.si ? tr('from {0}', [m.si]) : m.sx ? tr('after {0}', [m.sx]) : '';
  const end = m.ee ? tr('before {0}', [m.ee]) : m.ei ? tr('up to and including {0}', [m.ei]) : '';
  let versions = [start, end].filter(Boolean).join(' ');
  if (!versions) versions = version === '*' ? tr('All versions') : version === '-' ? tr('Not applicable') : version;
  return { vendor: p.vendor, product: p.product, versions, part: partNames[p.part] ?? p.part };
}

/** True for ids shaped like CVE-YYYY-NNNN+ (used to reject junk in the URL before any lookup). */
export function isCveId(id: string): boolean {
  return /^CVE-\d{4}-\d{4,}$/.test(id);
}
