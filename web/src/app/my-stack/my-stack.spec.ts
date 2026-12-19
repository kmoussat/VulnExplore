import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { MyStack } from './my-stack';
import { DataService } from '../data/data.service';
import { InventoryService } from '../inventory/inventory.service';
import { INVENTORY_STORE, MemoryInventoryStore } from '../inventory/store';
import { KevRow } from '../data/models';

const row = (cve: string, c: string, over: Partial<KevRow> & { range?: Record<string, string> } = {}): KevRow => {
  const { range, ...rest } = over;
  return {
    cve, vendor: 'v', product: 'p', name: `${cve} name`, desc: '', added: '2024-01-01', due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [],
    epss: 0.5, percentile: 0.5, epssSort: 0.5, ransomwareKnown: false,
    nvd: { published: '', modified: '', status: null, desc: '', cvss: [], best: null, cwes: [], ssvc: null, cpes: [{ c, ...range }], cpes_total: 1, refs: [] },
    cvssBest: null, cvssSort: -1, allCwes: [], allRefs: [], ...rest,
  } as KevRow;
};

const cpe = (v: string, p: string, ver = '*') => `cpe:2.3:a:${v}:${p}:${ver}:*:*:*:*:*:*:*`;

async function setup(items: [string, string, string][] = []) {
  localStorage.clear();
  TestBed.configureTestingModule({ providers: [provideRouter([]), { provide: INVENTORY_STORE, useValue: new MemoryInventoryStore() }] });
  const data = TestBed.inject(DataService);
  data.rows.set([
    row('CVE-1', cpe('fortinet', 'fortios'), { range: { ee: '6.0.5' }, epssSort: 0.2 }),
    row('CVE-2', cpe('fortinet', 'fortios'), { range: { si: '7.0.0' }, ransomwareKnown: true, epssSort: 0.1 }),
    row('CVE-3', cpe('other', 'thing', '1.0')),
  ]);
  data.state.set({ status: 'ready' });
  const inv = TestBed.inject(InventoryService);
  await inv.load();
  for (const [v, p, ver] of items) inv.add(v, p, ver);
  const f = TestBed.createComponent(MyStack);
  f.detectChanges();
  await f.whenStable();
  f.detectChanges();
  return { f, el: f.nativeElement as HTMLElement, inv };
}

describe('MyStack', () => {
  it('shows an empty state and the privacy promise with no products', async () => {
    const { el } = await setup();
    expect(el.textContent).toContain('nothing is uploaded');
    expect(el.textContent).toContain('Your list is empty');
    expect(el.querySelector('table')).toBeNull();
  });

  it('lists only the vulnerabilities that affect the listed version, with counts', async () => {
    const { el } = await setup([['fortinet', 'fortios', '6.0.3']]);
    const cves = Array.from(el.querySelectorAll('table:not(app-stack-overview table) tbody tr td:first-child')).map((c) => c.textContent?.trim());
    expect(cves).toEqual(['CVE-1']);
    expect(el.textContent).toContain('1 found');
    expect(el.textContent).toContain('Affects your version');
  });

  it('without a version shows every CVE for the product as possible, ransomware first', async () => {
    const { el } = await setup([['fortinet', 'fortios', '']]);
    const cves = Array.from(el.querySelectorAll('table:not(app-stack-overview table) tbody tr td:first-child')).map((c) => c.textContent?.trim());
    expect(cves).toEqual(['CVE-2', 'CVE-1']);
    expect(el.textContent).toContain('Version not given');
  });

  it('reports when nothing matches and always carries the no-guarantee note', async () => {
    const { el } = await setup([['', 'unknownproduct', '1.0']]);
    expect(el.textContent).toContain('No known exploited vulnerability matches');
    expect(el.textContent).toContain('does not mean a product is safe');
  });

  it('adding through the form updates the results and clears the product fields', async () => {
    const { f, el, inv } = await setup();
    const set = (id: string, value: string) => {
      const input = el.querySelector(`#${id}`) as HTMLInputElement;
      input.value = value;
      input.dispatchEvent(new Event('input'));
      f.detectChanges(); // a browser runs change detection after every keystroke
    };
    set('ve-vendor', 'Fortinet');
    set('ve-product', 'FortiOS');
    set('ve-version', '6.0.3');
    (el.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    f.detectChanges();
    expect(inv.items().length).toBe(1);
    expect(el.querySelector('table:not(app-stack-overview table) tbody tr td:first-child')?.textContent?.trim()).toBe('CVE-1');
    expect((el.querySelector('#ve-product') as HTMLInputElement).value).toBe('');
  });

  it('shows a validation error for a missing product and does not add', async () => {
    const { f, el, inv } = await setup();
    (el.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit', { cancelable: true }));
    f.detectChanges();
    expect(inv.items().length).toBe(0);
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('product');
  });

  it('suggests vendors and products from the data and narrows products by vendor', async () => {
    const { f, el } = await setup();
    const opts = (id: string) => Array.from(el.querySelectorAll(`#${id} option`)).map((o) => (o as HTMLOptionElement).value);
    expect(opts('ve-vendors')).toEqual(['fortinet', 'other']);
    expect(opts('ve-products').sort()).toEqual(['fortios', 'thing']);
    const v = el.querySelector('#ve-vendor') as HTMLInputElement;
    v.value = 'other';
    v.dispatchEvent(new Event('input'));
    f.detectChanges();
    expect(opts('ve-products')).toEqual(['thing']);
  });

  it('removing a product removes its results', async () => {
    const { f, el, inv } = await setup([['fortinet', 'fortios', '6.0.3']]);
    inv.remove(inv.items()[0].id);
    f.detectChanges();
    expect(el.querySelector('table')).toBeNull();
  });

  it('exports the results as CSV with the match evidence', async () => {
    const { el } = await setup([['fortinet', 'fortios', '6.0.3']]);
    let blob: Blob | undefined;
    globalThis.URL.createObjectURL = vi.fn((b: Blob) => ((blob = b), 'blob:x')) as unknown as typeof URL.createObjectURL;
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    (Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.includes('Export')) as HTMLButtonElement).click();
    const text = await blob!.text();
    expect(text).toContain('CVE-1');
    expect(text).toContain('Affects listed version');
    expect(text).toContain('before 6.0.5');
    expect(text.split('\r\n').filter(Boolean).length).toBe(2);
  });
});
