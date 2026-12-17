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

export type MatchVia = 'exact' | 'similar';

export interface Match {
  row: KevRow;
  item: InventoryItem;
  status: MatchStatus;
  /** the NVD configuration that produced the match, for display */
  evidence: Cpe;
  /** true when the item had no vendor, so only the product name was compared (weaker evidence) */
  nameOnly: boolean;
  /** 'similar' when the product name matched only after dropping a generic suffix (log4j-core -> log4j) */
  via: MatchVia;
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

/** Package names often add a module word that NVD's product name lacks (log4j-core, struts2-core, jackson-databind). */
const GENERIC = new Set(['core', 'api', 'lib', 'library', 'libs', 'server', 'client', 'common', 'commons', 'impl', 'parent', 'all', 'bom', 'cli', 'sdk', 'web', 'webapp', 'runtime', 'engine']);

/** The exact key first, then progressively simpler ones. */
export function candidateKeys(product: string): { key: string; via: MatchVia }[] {
  const tokens = product.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const out: { key: string; via: MatchVia }[] = [];
  const seen = new Set<string>();
  const add = (t: string[], via: MatchVia) => {
    const key = t.join('');
    if (key && !seen.has(key)) {
      seen.add(key);
      out.push({ key, via });
    }
  };
  add(tokens, 'exact');
  const t = [...tokens];
  while (t.length > 1 && GENERIC.has(t[t.length - 1])) {
    t.pop();
    add(t, 'similar');
  }
  // struts2 -> struts (a trailing major-version digit on the last remaining token)
  const last = t[t.length - 1];
  if (last && /^[a-z]{3,}\d{1,2}$/.test(last)) add([...t.slice(0, -1), last.replace(/\d+$/, '')], 'similar');
  return out;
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
  const vendor = norm(item.vendor);
  if (!norm(item.product)) return [];
  const out = new Map<string, Match>();
  for (const { key, via } of candidateKeys(item.product)) {
   for (const e of index.byProduct.get(key) ?? []) {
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
    if (status) out.set(e.row.cve, { row: e.row, item, status, evidence: e.cpe, nameOnly: !vendor, via });
   }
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
