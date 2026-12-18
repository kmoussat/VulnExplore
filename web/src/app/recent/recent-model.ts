import { V3_GROUPS } from '../cvss/v3';
import { tr } from '../i18n/tr';
import { AffectedItem, Cvss, Estimate, FreshRecord, Inferred } from '../data/models';

export type ScoreState = FreshRecord['state'];

export interface RecentRow {
  cve: string;
  rec: FreshRecord;
  /** day published (UTC), YYYY-MM-DD */
  day: string;
  v3: Cvss | null;
  v4: Cvss | null;
  v3Sort: number;
  v4Sort: number;
  state: ScoreState;
  /** model estimate; only ever set for unscored CVEs, and never mixed into the official score columns */
  est: Estimate | null;
  /** inferred CWE and/or affected products; never replaces what NVD or the CNA published */
  inf: Inferred | null;
}

/** The score to show for a CVSS major version: NVD's own (Primary) first, then the first from any other source. */
export function pickScore(cvss: Cvss[], versions: string[]): Cvss | null {
  const list = cvss.filter((c) => versions.includes(c.v));
  return list.find((c) => c.type === 'Primary') ?? list[0] ?? null;
}

export function toRecentRow(cve: string, rec: FreshRecord, est: Estimate | null = null, inf: Inferred | null = null): RecentRow {
  const v3 = pickScore(rec.cvss, ['3.1', '3.0']);
  const v4 = pickScore(rec.cvss, ['4.0']);
  return { cve, rec, day: rec.published.slice(0, 10), v3, v4, v3Sort: v3?.score ?? -1, v4Sort: v4?.score ?? -1, state: rec.state, est: rec.state === 'none' ? est : null, inf };
}

export const STATE_LABEL: Record<ScoreState, string> = {
  nvd: 'Scored by NVD',
  cna: 'Scored by the CNA only',
  none: 'Not scored yet',
};

export type StateFilter = 'all' | ScoreState;

export function isStateFilter(v: string | null): v is StateFilter {
  return v === 'all' || v === 'nvd' || v === 'cna' || v === 'none';
}

export function filterRecent(rows: RecentRow[], query: string, state: StateFilter): RecentRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => {
    if (state !== 'all' && r.state !== state) return false;
    if (!q) return true;
    return r.cve.toLowerCase().includes(q) || r.rec.desc.toLowerCase().includes(q) || r.rec.cwes.some((c) => c.toLowerCase().includes(q)) || r.rec.products.some((p) => p.toLowerCase().includes(q));
  });
}

export function countStates(rows: RecentRow[]): Record<ScoreState, number> {
  const out: Record<ScoreState, number> = { nvd: 0, cna: 0, none: 0 };
  for (const r of rows) out[r.state]++;
  return out;
}

const metricDefs = () => V3_GROUPS.flatMap((g) => g.metrics);

/** Readable name and value of a CVSS 3 base metric, for example AV/N -> "Attack vector", "Network". */
export function metricText(key: string, value: string): { name: string; label: string } {
  const d = metricDefs().find((m) => m.key === key);
  return { name: tr(d?.name ?? key), label: tr(d?.options.find((o) => o.value === value)?.label ?? value) };
}

export const metricOrder = (): string[] => metricDefs().map((d) => d.key);

export function bandLabel(band: string): string {
  return tr(band.charAt(0).toUpperCase() + band.slice(1));
}

export function pct(p: number): string {
  return `${Math.round(p * 100)}%`;
}

const OP_TEXT = (op: AffectedItem['op']): string => ({ lt: tr('before'), le: tr('up to and including'), ge: tr('from'), gt: tr('after'), eq: tr('version') })[op];

/** "before 3.8.0": the version phrase of one extracted bound. */
export function versionPhrase(i: AffectedItem): string {
  return `${OP_TEXT(i.op)} ${i.version}`;
}

/** Group bounds by product for display: one row per product with all its version phrases. */
export function groupAffected(items: AffectedItem[]): { vendor: string; product: string; versions: string[] }[] {
  const map = new Map<string, { vendor: string; product: string; versions: string[] }>();
  for (const i of items) {
    const key = `${i.vendor}:${i.product}`;
    const g = map.get(key) ?? { vendor: i.vendor, product: i.product, versions: [] };
    const p = versionPhrase(i);
    if (!g.versions.includes(p)) g.versions.push(p);
    map.set(key, g);
  }
  return [...map.values()];
}
