import { TestBed } from '@angular/core/testing';
import { InventoryService, MAX_ITEMS, sanitize } from './inventory.service';

describe('InventoryService', () => {
  beforeEach(() => {
    localStorage.clear();
    TestBed.resetTestingModule();
  });

  it('adds, persists and removes items', () => {
    const s = TestBed.inject(InventoryService);
    expect(s.add('Fortinet', 'FortiOS', '6.0.3')).toBeNull();
    expect(s.items().length).toBe(1);
    expect(JSON.parse(localStorage.getItem('ve-inventory-v1')!)[0].product).toBe('FortiOS');
    const id = s.items()[0].id;
    s.remove(id);
    expect(s.items().length).toBe(0);
    expect(JSON.parse(localStorage.getItem('ve-inventory-v1')!)).toEqual([]);
  });

  it('reloads what was saved', () => {
    TestBed.inject(InventoryService).add('', 'nginx', '1.2');
    TestBed.resetTestingModule();
    expect(TestBed.inject(InventoryService).items().map((i) => i.product)).toEqual(['nginx']);
  });

  it('requires a product, ignores duplicates case-insensitively, and enforces limits', () => {
    const s = TestBed.inject(InventoryService);
    expect(s.add('x', '  ', '1')).toContain('product');
    s.add('Fortinet', 'FortiOS', '6.0');
    s.add('fortinet', 'fortios', '6.0');
    expect(s.items().length).toBe(1);
    expect(s.add('', 'x'.repeat(101), '')).toContain('under');
    for (let i = 0; i < MAX_ITEMS + 5; i++) s.add('', `p${i}`, '');
    expect(s.items().length).toBe(MAX_ITEMS);
    expect(s.add('', 'one-more', '')).toContain('limited');
  });

  it('clears everything', () => {
    const s = TestBed.inject(InventoryService);
    s.add('', 'a', '');
    s.clear();
    expect(s.items()).toEqual([]);
  });

  it('survives corrupt or hostile stored data', () => {
    localStorage.setItem('ve-inventory-v1', '{not json');
    expect(TestBed.inject(InventoryService).items()).toEqual([]);
    expect(sanitize('x')).toEqual([]);
    expect(sanitize([null, 5, { id: 1, product: 'p' }, { id: 'a', vendor: '', product: '', version: '' }, { id: 'ok', vendor: 'v', product: 'p', version: '' }]).map((i) => i.id)).toEqual(['ok']);
    expect(sanitize([{ id: 'a', vendor: 'v', product: 'x'.repeat(5000), version: '' }])).toEqual([]);
  });

  it('keeps working in memory when storage is unavailable', () => {
    const s = TestBed.inject(InventoryService);
    const spy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('quota');
    });
    s.add('', 'p', '');
    expect(s.items().length).toBe(1);
    expect(s.persistFailed()).toBe(true);
    spy.mockRestore();
  });
});
