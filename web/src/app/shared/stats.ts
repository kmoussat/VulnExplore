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
