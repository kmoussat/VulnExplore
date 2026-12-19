import { KevRow } from '../data/models';
import { Risk, riskOf } from '../risk/risk';
import { dueInfo, today } from '../shared/dates';
import { ResultRow } from './results';

export interface PatchRow {
  row: KevRow;
  risk: Risk;
  items: string[];
  status: ResultRow['status'];
}

export interface Overview {
  total: number;
  affected: number;
  possible: number;
  ransomware: number;
  exploit: number;
  dueSoon: number;
  /** your products, by how many known exploited CVEs match them */
  exposure: { item: string; count: number }[];
  /** when the matching CVEs were added to the catalog */
  years: { year: number; count: number }[];
  /** share of matches used in ransomware, against the whole catalog (0..1) */
  share: { mine: number; catalog: number };
  /** the ten matches to look at first */
  patchFirst: PatchRow[];
}

/** Summary numbers for the stack check. Framework-free. */
export function overview(results: ResultRow[], all: KevRow[], now: string = today()): Overview {
  const rows = results.map((r) => r.match.row);
  const exposure = new Map<string, number>();
  for (const r of results) for (const i of r.items) exposure.set(i, (exposure.get(i) ?? 0) + 1);
  const years = new Map<number, number>();
  for (const r of rows) {
    const y = Number(r.added.slice(0, 4));
    if (Number.isInteger(y)) years.set(y, (years.get(y) ?? 0) + 1);
  }
  const ys = [...years.keys()];
  const yearList = ys.length ? Array.from({ length: Math.max(...ys) - Math.min(...ys) + 1 }, (_, i) => ({ year: Math.min(...ys) + i, count: years.get(Math.min(...ys) + i) ?? 0 })) : [];
  const ransom = rows.filter((r) => r.ransomwareKnown).length;
  const patchFirst = results
    .map((r) => ({ row: r.match.row, risk: riskOf(r.match.row, now), items: r.items, status: r.status }))
    // a match that affects the version you listed outranks one that only might; then the more urgent; then the likelier exploited
    .sort((a, b) => Number(b.status === 'affected') - Number(a.status === 'affected') || b.risk.points - a.risk.points || (b.row.epss ?? 0) - (a.row.epss ?? 0) || a.row.cve.localeCompare(b.row.cve))
    .slice(0, 10);
  return {
    total: results.length,
    affected: results.filter((r) => r.status === 'affected').length,
    possible: results.filter((r) => r.status === 'possible').length,
    ransomware: ransom,
    exploit: rows.filter((r) => r.exploitCode).length,
    dueSoon: rows.filter((r) => { const d = dueInfo(r.due, now); return (d.state === 'upcoming' || d.state === 'today') && (d.days ?? 99) <= 30; }).length,
    exposure: [...exposure.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 8).map(([item, count]) => ({ item, count })),
    years: yearList,
    share: { mine: rows.length ? ransom / rows.length : 0, catalog: all.length ? all.filter((r) => r.ransomwareKnown).length / all.length : 0 },
    patchFirst,
  };
}
