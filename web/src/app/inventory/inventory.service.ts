import { Injectable, signal } from '@angular/core';
import { InventoryItem } from './match';

const KEY = 've-inventory-v1';
export const MAX_ITEMS = 200;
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

function load(): InventoryItem[] {
  try {
    const text = localStorage.getItem(KEY);
    return text ? sanitize(JSON.parse(text)) : [];
  } catch {
    return [];
  }
}

function newId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

/**
 * The user's product list. It lives only in this browser (localStorage) and is never sent anywhere.
 * localStorage is enough for hand-entered products; importing large SBOMs will need IndexedDB (ADR 0007).
 */
@Injectable({ providedIn: 'root' })
export class InventoryService {
  readonly items = signal<InventoryItem[]>(load());
  readonly persistFailed = signal(false);

  /** Returns an error message, or null when the item was added (or was already present). */
  add(vendor: string, product: string, version: string): string | null {
    const v = vendor.trim();
    const p = product.trim();
    const ver = version.trim();
    if (!p) return 'Enter a product name.';
    if ([v, p, ver].some((s) => s.length > MAX_LEN)) return `Keep each field under ${MAX_LEN} characters.`;
    if (this.items().length >= MAX_ITEMS) return `The list is limited to ${MAX_ITEMS} products.`;
    const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
    if (this.items().some((i) => same(i.vendor, v) && same(i.product, p) && same(i.version, ver))) return null;
    this.set([...this.items(), { id: newId(), vendor: v, product: p, version: ver }]);
    return null;
  }

  remove(id: string): void {
    this.set(this.items().filter((i) => i.id !== id));
  }

  clear(): void {
    this.set([]);
  }

  private set(items: InventoryItem[]): void {
    this.items.set(items);
    try {
      localStorage.setItem(KEY, JSON.stringify(items));
      this.persistFailed.set(false);
    } catch {
      this.persistFailed.set(true); // keep working in memory; tell the user it will not be remembered
    }
  }
}
