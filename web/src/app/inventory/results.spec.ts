import { KevRow } from '../data/models';
import { InventoryItem, buildIndex } from './match';
import { checkInventory } from './results';

const row = (cve: string, c: string, over: Partial<KevRow> & { range?: Record<string, string> } = {}): KevRow => {
  const { range, ...rest } = over;
  return {
    cve, vendor: 'v', product: 'p', name: cve, desc: '', added: '2024-01-01', due: null, ransomware: 'unknown', forensic_triage: null, cwes: [], refs: [],
    epss: 0.5, percentile: 0.5, epssSort: 0.5, ransomwareKnown: false,
    nvd: { published: '', modified: '', status: null, desc: '', cvss: [], best: null, cwes: [], ssvc: null, cpes: [{ c, ...range }], cpes_total: 1, refs: [] },
    cvssBest: null, cvssSort: -1, allCwes: [], allRefs: [], ...rest,
  } as KevRow;
};
const cpe = (v: string, p: string) => `cpe:2.3:a:${v}:${p}:*:*:*:*:*:*:*:*`;
const item = (product: string, version = '', vendor = ''): InventoryItem => ({ id: product + version, vendor, product, version });

describe('checkInventory', () => {
  const index = buildIndex([row('CVE-1', cpe('acme', 'widget'), { range: { ee: '2.0' }, epssSort: 0.2 }), row('CVE-2', cpe('acme', 'widget'), { ransomwareKnown: true, epssSort: 0.1 })]);

  it('folds several items into one row per CVE and upgrades the status to affected', () => {
    const rows = checkInventory([item('widget', '1.0', 'acme'), item('widget', '', 'acme')], index);
    expect(rows.map((r) => r.match.row.cve)).toEqual(['CVE-2', 'CVE-1']); // ransomware first
    const one = rows.find((r) => r.match.row.cve === 'CVE-1')!;
    expect(one.items).toEqual(['acme widget 1.0', 'acme widget']);
    expect(one.status).toBe('affected');
    expect(one.nameOnly).toBe(false);
  });

  it('is empty for an empty inventory', () => {
    expect(checkInventory([], index)).toEqual([]);
  });

  it('keeps similar/nameOnly only while every contributing match is weak', () => {
    const idx = buildIndex([row('CVE-9', cpe('apache', 'log4j'))]);
    const r = checkInventory([item('log4j-core', '2.14.1')], idx)[0];
    expect(r.similar).toBe(true);
    expect(r.nameOnly).toBe(true);
    const strong = checkInventory([item('log4j-core', '2.14.1'), item('log4j', '2.14.1', 'apache')], idx)[0];
    expect(strong.similar).toBe(false);
    expect(strong.nameOnly).toBe(false);
  });
});
