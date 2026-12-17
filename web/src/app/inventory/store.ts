import { InjectionToken } from '@angular/core';
import { InventoryItem } from './match';

/** Where the user's product list is kept. Everything stays in the browser. */
export interface InventoryStore {
  load(): Promise<unknown[]>;
  putMany(items: InventoryItem[]): Promise<void>;
  remove(id: string): Promise<void>;
  clear(): Promise<void>;
}

export class MemoryInventoryStore implements InventoryStore {
  private readonly m = new Map<string, InventoryItem>();
  async load(): Promise<unknown[]> {
    return [...this.m.values()];
  }
  async putMany(items: InventoryItem[]): Promise<void> {
    for (const i of items) this.m.set(i.id, i);
  }
  async remove(id: string): Promise<void> {
    this.m.delete(id);
  }
  async clear(): Promise<void> {
    this.m.clear();
  }
}

const DB = 'vulnexplore';
const STORE = 'inventory';

function done(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

/** IndexedDB holds thousands of entries (SBOM imports), which localStorage's ~5 MB limit cannot. */
export class IdbInventoryStore implements InventoryStore {
  private db?: Promise<IDBDatabase>;

  private open(): Promise<IDBDatabase> {
    return (this.db ??= new Promise((resolve, reject) => {
      const req = indexedDB.open(DB, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: 'id' });
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      req.onblocked = () => reject(new Error('IndexedDB is blocked by another tab'));
    }));
  }

  async load(): Promise<unknown[]> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const req = db.transaction(STORE, 'readonly').objectStore(STORE).getAll();
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async putMany(items: InventoryItem[]): Promise<void> {
    const db = await this.open();
    const tx = db.transaction(STORE, 'readwrite');
    const store = tx.objectStore(STORE);
    for (const i of items) store.put(i);
    return done(tx);
  }

  async remove(id: string): Promise<void> {
    const db = await this.open();
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).delete(id);
    return done(tx);
  }

  async clear(): Promise<void> {
    const db = await this.open();
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).clear();
    return done(tx);
  }
}

export const INVENTORY_STORE = new InjectionToken<InventoryStore>('inventory-store', {
  providedIn: 'root',
  factory: () => (typeof indexedDB === 'undefined' ? new MemoryInventoryStore() : new IdbInventoryStore()),
});
