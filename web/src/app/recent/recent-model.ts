import { V3_GROUPS } from '../cvss/v3';
import { Cvss, Estimate, FreshRecord } from '../data/models';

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
}

/** The score to show for a CVSS major version: NVD's own (Primary) first, then the first from any other source. */
export function pickScore(cvss: Cvss[], versions: string[]): Cvss | null {
  const list = cvss.filter((c) => versions.includes(c.v));
  return list.find((c) => c.type === 'Primary') ?? list[0] ?? null;
}

export function toRecentRow(cve: string, rec: FreshRecord, est: Estimate | null = null): RecentRow {
  const v3 = pickScore(rec.cvss, ['3.1', '3.0']);
  const v4 = pickScore(rec.cvss, ['4.0']);
  return { cve, rec, day: rec.published.slice(0, 10), v3, v4, v3Sort: v3?.score ?? -1, v4Sort: v4?.score ?? -1, state: rec.state, est: rec.state === 'none' ? est : null };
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

const METRIC_DEFS = V3_GROUPS.flatMap((g) => g.metrics);

/** Readable name and value of a CVSS 3 base metric, for example AV/N -> "Attack vector", "Network". */
export function metricText(key: string, value: string): { name: string; label: string } {
  const d = METRIC_DEFS.find((m) => m.key === key);
  return { name: d?.name ?? key, label: d?.options.find((o) => o.value === value)?.label ?? value };
}

export const METRIC_ORDER = METRIC_DEFS.map((d) => d.key);

export function bandLabel(band: string): string {
  return band.charAt(0).toUpperCase() + band.slice(1);
}

export function pct(p: number): string {
  return `${Math.round(p * 100)}%`;
}
