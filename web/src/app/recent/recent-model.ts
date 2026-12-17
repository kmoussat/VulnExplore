import { Cvss, FreshRecord } from '../data/models';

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
}

/** The score to show for a CVSS major version: NVD's own (Primary) first, then the first from any other source. */
export function pickScore(cvss: Cvss[], versions: string[]): Cvss | null {
  const list = cvss.filter((c) => versions.includes(c.v));
  return list.find((c) => c.type === 'Primary') ?? list[0] ?? null;
}

export function toRecentRow(cve: string, rec: FreshRecord): RecentRow {
  const v3 = pickScore(rec.cvss, ['3.1', '3.0']);
  const v4 = pickScore(rec.cvss, ['4.0']);
  return { cve, rec, day: rec.published.slice(0, 10), v3, v4, v3Sort: v3?.score ?? -1, v4Sort: v4?.score ?? -1, state: rec.state };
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
