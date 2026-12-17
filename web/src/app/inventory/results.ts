import { InventoryItem, Match, ProductIndex, matchItem, rankMatches } from './match';

export interface ResultRow {
  match: Match;
  /** every inventory item that this CVE matched (usually one) */
  items: string[];
  status: 'affected' | 'possible';
  /** every contributing item had no vendor, so only the product name was compared */
  nameOnly: boolean;
  /** every contributing match needed a simplified product name (log4j-core -> log4j) */
  similar: boolean;
}

export function itemLabel(vendor: string, product: string, version: string): string {
  return [vendor, product, version].filter(Boolean).join(' ');
}

/** Matches every inventory item and folds the results into one row per CVE, most urgent first. Framework-free. */
export function checkInventory(inventory: InventoryItem[], index: ProductIndex): ResultRow[] {
  const byCve = new Map<string, ResultRow>();
  const ranked = rankMatches(inventory.flatMap((item) => matchItem(item, index)));
  for (const m of ranked) {
    const label = itemLabel(m.item.vendor, m.item.product, m.item.version);
    const existing = byCve.get(m.row.cve);
    if (!existing) {
      byCve.set(m.row.cve, { match: m, items: [label], status: m.status, nameOnly: m.nameOnly, similar: m.via === 'similar' });
    } else {
      if (!existing.items.includes(label)) existing.items.push(label);
      if (m.status === 'affected') existing.status = 'affected';
      if (!m.nameOnly) existing.nameOnly = false;
      if (m.via === 'exact') existing.similar = false;
    }
  }
  return [...byCve.values()];
}
