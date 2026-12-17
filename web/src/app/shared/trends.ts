import { KevRow } from '../data/models';
import { daysBetween } from './dates';

export interface Bucket {
  label: string;
  value: number;
}

export interface Trends {
  total: number;
  /** latest "added" date in the data; "last N days" figures are measured up to it so they do not drift with the viewer's clock */
  asOf: string;
  last30: number;
  last90: number;
  months: Bucket[];
  vendors: Bucket[];
  ransomware: { known: number; unknown: number };
  epss: Bucket[];
  severity: Bucket[];
}

function monthsBack(asOf: string, n: number): string[] {
  let [y, m] = asOf.split('-').map(Number);
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    out.unshift(`${y}-${String(m).padStart(2, '0')}`);
    if (--m === 0) {
      m = 12;
      y--;
    }
  }
  return out;
}

export function computeTrends(rows: KevRow[], monthCount = 24, topVendors = 10): Trends {
  const asOf = rows.reduce((m, r) => (r.added > m ? r.added : m), '');
  const empty: Trends = {
    total: 0, asOf, last30: 0, last90: 0, months: [], vendors: [], ransomware: { known: 0, unknown: 0 },
    epss: [], severity: [],
  };
  if (!rows.length) return empty;

  const perMonth = new Map<string, number>();
  const perVendor = new Map<string, number>();
  const epssBuckets = [0, 0, 0, 0, 0, 0]; // none, <1%, 1-10%, 10-50%, 50-90%, >=90%
  const sev = new Map<string, number>();
  let known = 0;
  let last30 = 0;
  let last90 = 0;
  for (const r of rows) {
    perMonth.set(r.added.slice(0, 7), (perMonth.get(r.added.slice(0, 7)) ?? 0) + 1);
    perVendor.set(r.vendor, (perVendor.get(r.vendor) ?? 0) + 1);
    if (r.ransomwareKnown) known++;
    const age = daysBetween(r.added, asOf);
    if (age <= 30) last30++;
    if (age <= 90) last90++;
    const e = r.epss;
    epssBuckets[e === null ? 0 : e < 0.01 ? 1 : e < 0.1 ? 2 : e < 0.5 ? 3 : e < 0.9 ? 4 : 5]++;
    const s = r.cvssBest?.sev ?? 'unrated';
    sev.set(s, (sev.get(s) ?? 0) + 1);
  }
  const labels = ['No EPSS score', 'Under 1%', '1% to 10%', '10% to 50%', '50% to 90%', '90% or more'];
  return {
    total: rows.length,
    asOf,
    last30,
    last90,
    months: monthsBack(asOf, monthCount).map((m) => ({ label: m, value: perMonth.get(m) ?? 0 })),
    vendors: [...perVendor.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, topVendors).map(([label, value]) => ({ label, value })),
    ransomware: { known, unknown: rows.length - known },
    epss: labels.map((label, i) => ({ label, value: epssBuckets[i] })).filter((b) => b.value > 0 || b.label !== 'No EPSS score'),
    severity: ['critical', 'high', 'medium', 'low', 'none', 'unrated'].map((s) => ({ label: s.charAt(0).toUpperCase() + s.slice(1), value: sev.get(s) ?? 0 })).filter((b) => b.value > 0),
  };
}
