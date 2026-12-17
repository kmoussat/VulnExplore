import { Cpe, KevRow } from '../data/models';
import { parseCpe } from '../shared/format';
import { compareVersions, hasRange, inRange } from '../shared/version';

export interface InventoryItem {
  id: string;
  vendor: string; // may be empty: match the product from any vendor
  product: string;
  version: string; // may be empty: version unknown
}

export type MatchStatus = 'affected' | 'possible';

export interface Match {
  row: KevRow;
  item: InventoryItem;
  status: MatchStatus;
  /** the NVD configuration that produced the match, for display */
  evidence: Cpe;
}

/**
 * Comparison key for vendor and product names. NVD spells "Palo Alto Networks" as `paloaltonetworks` and
 * PAN-OS as `pan-os`, while people type spaces or hyphens, so spaces, hyphens, underscores and punctuation are ignored.
 */
export function norm(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '');
}

interface Entry {
  row: KevRow;
  cpe: Cpe;
  vendor: string;
  version: string;
}

export interface ProductIndex {
  byProduct: Map<string, Entry[]>;
  /** distinct vendor/product pairs for autocomplete */
  products: { vendor: string; product: string }[];
}

/** Index every vulnerable CPE of every CVE by product name. */
export function buildIndex(rows: KevRow[]): ProductIndex {
  const byProduct = new Map<string, Entry[]>();
  const seen = new Set<string>();
  const products: { vendor: string; product: string }[] = [];
  for (const row of rows) {
    for (const cpe of row.nvd?.cpes ?? []) {
      const p = parseCpe(cpe.c);
      if (!p) continue;
      const key = norm(p.product);
      const list = byProduct.get(key) ?? [];
      list.push({ row, cpe, vendor: norm(p.vendor), version: p.version });
      byProduct.set(key, list);
      const pairKey = p.vendor + '\u0000' + p.product;
      if (!seen.has(pairKey)) {
        seen.add(pairKey);
        products.push({ vendor: p.vendor, product: p.product });
      }
    }
  }
  products.sort((a, b) => a.product.localeCompare(b.product) || a.vendor.localeCompare(b.vendor));
  return { byProduct, products };
}

/**
 * Vulnerabilities (from the KEV set) that affect an inventory item.
 * - version given: needs a CPE whose bounds contain it, or an exact version, or a wildcard with no bounds;
 *   a version of "-" (not applicable) never matches a specific version.
 * - version empty: any CPE for the product matches, reported as "possible" because we cannot tell.
 * One match per CVE per item (the first supporting CPE).
 */
export function matchItem(item: InventoryItem, index: ProductIndex): Match[] {
  const product = norm(item.product);
  const vendor = norm(item.vendor);
  if (!product) return [];
  const out = new Map<string, Match>();
  for (const e of index.byProduct.get(product) ?? []) {
    if (vendor && e.vendor !== vendor) continue;
    if (out.has(e.row.cve)) continue;
    let status: MatchStatus | null = null;
    if (!item.version.trim()) {
      status = 'possible';
    } else if (hasRange(e.cpe)) {
      status = inRange(item.version, e.cpe) ? 'affected' : null;
    } else if (e.version === '*') {
      status = 'affected';
    } else if (e.version !== '-' && compareVersions(item.version, e.version) === 0) {
      status = 'affected';
    }
    if (status) out.set(e.row.cve, { row: e.row, item, status, evidence: e.cpe });
  }
  return [...out.values()];
}

/** Rank for "what to fix first": ransomware use, then EPSS, then CVSS, then newest KEV addition. */
export function rankMatches(matches: Match[]): Match[] {
  return [...matches].sort(
    (a, b) =>
      Number(b.row.ransomwareKnown) - Number(a.row.ransomwareKnown) ||
      b.row.epssSort - a.row.epssSort ||
      b.row.cvssSort - a.row.cvssSort ||
      b.row.added.localeCompare(a.row.added),
  );
}
