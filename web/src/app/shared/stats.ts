import { KevRow } from '../data/models';

export function median(values: number[]): number | null {
  if (!values.length) return null;
  const v = [...values].sort((a, b) => a - b);
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
}

const DAY = 86400000;

/** Whole days from CVE publication to the day CISA added it to the catalog (null when NVD's publication date is unknown or later). */
export function daysToKev(r: KevRow): number | null {
  const pub = r.nvd?.published?.slice(0, 10);
  if (!pub) return null;
  const d = Math.round((Date.parse(r.added) - Date.parse(pub)) / DAY);
  return Number.isFinite(d) && d >= 0 ? d : null;
}

export interface GroupSummary {
  count: number;
  ransomware: number;
  likely: number;
  firstAdded: string;
  lastAdded: string;
  medianDaysToKev: number | null;
  /** product -> count, most frequent first */
  products: { name: string; count: number }[];
}

/** Numbers for a set of known exploited CVEs (a vendor, a weakness type). Framework-free. */
export function summarize(rows: KevRow[]): GroupSummary {
  const prod = new Map<string, number>();
  for (const r of rows) prod.set(r.product, (prod.get(r.product) ?? 0) + 1);
  const added = rows.map((r) => r.added).sort();
  const days = rows.map(daysToKev).filter((d): d is number => d !== null);
  return {
    count: rows.length,
    ransomware: rows.filter((r) => r.ransomwareKnown).length,
    likely: rows.filter((r) => (r.epss ?? 0) >= 0.1).length,
    firstAdded: added[0] ?? '',
    lastAdded: added[added.length - 1] ?? '',
    medianDaysToKev: median(days),
    products: [...prod.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([name, count]) => ({ name, count })),
  };
}

/** Entries added per calendar year, oldest first, for a set of rows (years with none are filled in between). */
export function perYear(rows: KevRow[]): { year: number; count: number }[] {
  const m = new Map<number, number>();
  for (const r of rows) {
    const y = Number(r.added.slice(0, 4));
    if (Number.isInteger(y) && y > 1990) m.set(y, (m.get(y) ?? 0) + 1);
  }
  if (!m.size) return [];
  const years = [...m.keys()];
  const lo = Math.min(...years), hi = Math.max(...years);
  return Array.from({ length: hi - lo + 1 }, (_, i) => ({ year: lo + i, count: m.get(lo + i) ?? 0 }));
}

/** The most common real weakness ids in a set of rows. */
export function topCwes(rows: KevRow[], n = 6): { id: string; count: number }[] {
  const m = new Map<string, number>();
  for (const r of rows) for (const c of new Set(r.allCwes)) if (/^CWE-\d+$/.test(c)) m.set(c, (m.get(c) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n).map(([id, count]) => ({ id, count }));
}

export interface VendorRow {
  vendor: string;
  slug: string;
  count: number;
  ransomware: number;
  exploit: number;
  last: string;
}

/** One row per vendor (names that give the same slug are merged; the most common spelling is shown). */
export function vendorTable(rows: KevRow[], slugOf: (v: string) => string): VendorRow[] {
  const m = new Map<string, { names: Map<string, number>; r: VendorRow }>();
  for (const r of rows) {
    const sl = slugOf(r.vendor);
    const e = m.get(sl) ?? { names: new Map(), r: { vendor: r.vendor, slug: sl, count: 0, ransomware: 0, exploit: 0, last: '' } };
    e.names.set(r.vendor, (e.names.get(r.vendor) ?? 0) + 1);
    e.r.count++;
    if (r.ransomwareKnown) e.r.ransomware++;
    if (r.exploitCode) e.r.exploit++;
    if (r.added > e.r.last) e.r.last = r.added;
    m.set(sl, e);
  }
  return [...m.values()].map((e) => ({ ...e.r, vendor: [...e.names.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0] }));
}
