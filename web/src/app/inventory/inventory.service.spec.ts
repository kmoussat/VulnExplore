import { TestBed } from '@angular/core/testing';
import { InventoryService, MAX_ITEMS, sanitize } from './inventory.service';
import { INVENTORY_STORE, InventoryStore, MemoryInventoryStore } from './store';

function setup(store: InventoryStore = new MemoryInventoryStore()) {
  localStorage.clear();
  TestBed.resetTestingModule();
  TestBed.configureTestingModule({ providers: [{ provide: INVENTORY_STORE, useValue: store }] });
  return { svc: TestBed.inject(InventoryService), store };
}

describe('InventoryService', () => {
  it('adds, persists and removes items', async () => {
    const { svc, store } = setup();
    await svc.load();
    expect(svc.add('Fortinet', 'FortiOS', '6.0.3')).toBeNull();
    await svc.flush();
    expect((await store.load()).length).toBe(1);
    svc.remove(svc.items()[0].id);
    await svc.flush();
    expect(svc.items().length).toBe(0);
    expect((await store.load()).length).toBe(0);
  });

  it('reloads what was saved', async () => {
    const store = new MemoryInventoryStore();
    const a = setup(store).svc;
    await a.load();
    a.add('', 'nginx', '1.2');
    await a.flush();
    const b = setup(store).svc;
    await b.load();
    expect(b.items().map((i) => i.product)).toEqual(['nginx']);
    expect(b.loaded()).toBe(true);
  });

  it('requires a product, ignores duplicates case-insensitively, and enforces field limits', async () => {
    const { svc } = setup();
    await svc.load();
    expect(svc.add('x', '  ', '1')).toContain('product');
    svc.add('Fortinet', 'FortiOS', '6.0');
    svc.add('fortinet', 'fortios', '6.0');
    expect(svc.items().length).toBe(1);
    expect(svc.add('', 'x'.repeat(101), '')).toContain('under');
  });

  it('addMany reports what it added, skipped and rejected', async () => {
    const { svc } = setup();
    await svc.load();
    svc.add('', 'a', '1');
    const r = svc.addMany([{ vendor: '', product: 'a', version: '1' }, { vendor: '', product: 'b', version: '' }, { vendor: '', product: '', version: '' }, { vendor: '', product: 'x'.repeat(200), version: '' }]);
    expect(r).toEqual({ added: 1, duplicates: 1, rejected: 2, limited: 0 });
    expect(svc.items().map((i) => i.product)).toEqual(['a', 'b']);
  });

  it('replace discards the old list in the store as well', async () => {
    const { svc, store } = setup();
    await svc.load();
    svc.add('', 'old', '');
    svc.addMany([{ vendor: '', product: 'new', version: '' }], true);
    await svc.flush();
    expect(svc.items().map((i) => i.product)).toEqual(['new']);
    expect(((await store.load()) as { product: string }[]).map((i) => i.product)).toEqual(['new']);
  });

  it('caps the list size', async () => {
    const { svc } = setup();
    await svc.load();
    const r = svc.addMany(Array.from({ length: MAX_ITEMS + 5 }, (_, i) => ({ vendor: '', product: `p${i}`, version: '' })));
    expect(svc.items().length).toBe(MAX_ITEMS);
    expect(r.limited).toBe(5);
    expect(svc.add('', 'one-more', '')).toContain('limited');
  });

  it('migrates a list saved by the earlier localStorage version, once', async () => {
    const { svc, store } = setup();
    localStorage.setItem('ve-inventory-v1', JSON.stringify([{ id: 'a', vendor: 'v', product: 'p', version: '1' }]));
    await svc.load();
    expect(svc.items().map((i) => i.product)).toEqual(['p']);
    expect(localStorage.getItem('ve-inventory-v1')).toBeNull();
    expect((await store.load()).length).toBe(1);
  });

  it('survives corrupt or hostile stored data', async () => {
    expect(sanitize('x')).toEqual([]);
    expect(sanitize([null, 5, { id: 1, product: 'p' }, { id: 'a', vendor: '', product: '', version: '' }, { id: 'ok', vendor: 'v', product: 'p', version: '' }]).map((i) => i.id)).toEqual(['ok']);
    expect(sanitize([{ id: 'a', vendor: 'v', product: 'x'.repeat(5000), version: '' }])).toEqual([]);
    const { svc } = setup();
    localStorage.setItem('ve-inventory-v1', '{not json');
    await svc.load();
    expect(svc.items()).toEqual([]);
  });

  it('keeps working in memory and says so when the store fails', async () => {
    const failing: InventoryStore = { load: async () => [], putMany: async () => { throw new Error('quota'); }, remove: async () => {}, clear: async () => {} };
    const { svc } = setup(failing);
    await svc.load();
    svc.add('', 'p', '');
    await svc.flush();
    expect(svc.items().length).toBe(1);
    expect(svc.persistFailed()).toBe(true);
  });

  it('reports a store that cannot even be read', async () => {
    const broken: InventoryStore = { load: async () => { throw new Error('blocked'); }, putMany: async () => {}, remove: async () => {}, clear: async () => {} };
    const { svc } = setup(broken);
    await svc.load();
    expect(svc.loaded()).toBe(true);
    expect(svc.persistFailed()).toBe(true);
  });
});
