import { Injectable, inject, signal } from '@angular/core';
import { tr } from '../i18n/tr';
import { InventoryItem } from './match';
import { INVENTORY_STORE } from './store';

const LEGACY_KEY = 've-inventory-v1'; // earlier versions kept a hand-entered list in localStorage
export const MAX_ITEMS = 20_000;
const MAX_LEN = 100;

function clean(s: unknown): string | null {
  return typeof s === 'string' && s.length <= MAX_LEN ? s.trim() : null;
}

/** Accepts only well-formed items; anything else in storage (old versions, tampering) is dropped. */
export function sanitize(raw: unknown): InventoryItem[] {
  if (!Array.isArray(raw)) return [];
  const out: InventoryItem[] = [];
  for (const r of raw.slice(0, MAX_ITEMS)) {
    if (!r || typeof r !== 'object') continue;
    const o = r as Record<string, unknown>;
    const id = clean(o['id']);
    const vendor = clean(o['vendor']);
    const product = clean(o['product']);
    const version = clean(o['version']);
    if (id && vendor !== null && product && version !== null) out.push({ id, vendor, product, version });
  }
  return out;
}

function newId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

const keyOf = (i: { vendor: string; product: string; version: string }) => `${i.vendor}\u0000${i.product}\u0000${i.version}`.toLowerCase();

export interface AddResult {
  added: number;
  duplicates: number;
  rejected: number;
  limited: number;
}

/**
 * The user's product list. It lives only in this browser (IndexedDB) and is never sent anywhere.
 * The signal is the source of truth for the UI; writes to the store are queued in order and failures are surfaced.
 */
@Injectable({ providedIn: 'root' })
export class InventoryService {
  private readonly store = inject(INVENTORY_STORE);
  readonly items = signal<InventoryItem[]>([]);
  readonly loaded = signal(false);
  readonly persistFailed = signal(false);
  private queue: Promise<void> = Promise.resolve();

  async load(): Promise<void> {
    if (this.loaded()) return;
    try {
      let stored = sanitize(await this.store.load());
      if (stored.length === 0) stored = await this.migrateLegacy();
      this.items.set(stored);
    } catch {
      this.persistFailed.set(true); // storage unavailable: work in memory and say so
    } finally {
      this.loaded.set(true);
    }
  }

  /** One-time move of the old localStorage list into the new store. */
  private async migrateLegacy(): Promise<InventoryItem[]> {
    try {
      const text = localStorage.getItem(LEGACY_KEY);
      if (!text) return [];
      const items = sanitize(JSON.parse(text));
      if (items.length) await this.store.putMany(items);
      localStorage.removeItem(LEGACY_KEY);
      return items;
    } catch {
      return [];
    }
  }

  /** Resolves when every queued write has finished (used by tests and before navigating away). */
  flush(): Promise<void> {
    return this.queue;
  }

  private persist(op: () => Promise<void>): void {
    this.queue = this.queue.then(op).then(
      () => this.persistFailed.set(false),
      () => this.persistFailed.set(true),
    );
  }

  /** Returns an error message, or null when the item was added (or was already present). */
  add(vendor: string, product: string, version: string): string | null {
    const p = product.trim();
    if (!p) return tr('Enter a product name.');
    if ([vendor.trim(), p, version.trim()].some((s) => s.length > MAX_LEN)) return `Keep each field under ${MAX_LEN} characters.`;
    if (this.items().length >= MAX_ITEMS) return `The list is limited to ${MAX_ITEMS} products.`;
    this.addMany([{ vendor, product: p, version }]);
    return null;
  }

  /** Adds items (skipping duplicates). With `replace`, the current list is discarded first. */
  addMany(items: { vendor: string; product: string; version: string }[], replace = false): AddResult {
    const base = replace ? [] : this.items();
    const seen = new Set(base.map(keyOf));
    const fresh: InventoryItem[] = [];
    const result: AddResult = { added: 0, duplicates: 0, rejected: 0, limited: 0 };
    for (const raw of items) {
      const item = { vendor: raw.vendor.trim(), product: raw.product.trim(), version: raw.version.trim() };
      if (!item.product || [item.vendor, item.product, item.version].some((s) => s.length > MAX_LEN)) {
        result.rejected++;
        continue;
      }
      if (seen.has(keyOf(item))) {
        result.duplicates++;
        continue;
      }
      if (base.length + fresh.length >= MAX_ITEMS) {
        result.limited++;
        continue;
      }
      seen.add(keyOf(item));
      fresh.push({ id: newId(), ...item });
    }
    result.added = fresh.length;
    this.items.set([...base, ...fresh]);
    if (replace) this.persist(() => this.store.clear());
    if (fresh.length) this.persist(() => this.store.putMany(fresh));
    return result;
  }

  remove(id: string): void {
    this.items.set(this.items().filter((i) => i.id !== id));
    this.persist(() => this.store.remove(id));
  }

  clear(): void {
    this.items.set([]);
    this.persist(() => this.store.clear());
  }
}
