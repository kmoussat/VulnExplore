import { TestBed } from '@angular/core/testing';
import { DataService } from './data.service';

const manifest = {
  schema: 1,
  generated_at: '2026-12-17T12:00:00Z',
  epss_years: [2021, 2024],
  nvd_years: [2024],
  sources: {
    kev: { catalog_version: '2026.12.16', date_released: 'x', count: 3, license: 'CC0-1.0' },
    epss: { model_version: 'v1', score_date: '2026-12-17T12:00:00Z', count: 2, attribution: 'a' },
  },
};
const item = (name: string, ransomware = 'unknown') => ({
  vendor: 'V', product: 'P', name, desc: 'd', added: '2024-01-01', due: null, ransomware, forensic_triage: null, cwes: [], refs: [],
});
const kev = { items: { 'CVE-2024-0001': item('a', 'known'), 'CVE-2021-0002': item('b'), 'CVE-2019-0003': item('c') } };

function mockFetch(routes: Record<string, unknown>, calls: string[] = []) {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    const key = Object.keys(routes).find((k) => url.endsWith(k));
    if (!key) return new Response('nope', { status: 404 });
    return new Response(JSON.stringify(routes[key]), { status: 200 });
  }) as typeof fetch;
  return calls;
}

describe('DataService', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('joins KEV with EPSS, fetching only the year shards it needs', async () => {
    const calls = mockFetch({
      'manifest.json': manifest,
      'kev.json': kev,
      'epss/2024.json': { 'CVE-2024-0001': [0.5, 0.9] },
      'epss/2021.json': { 'CVE-2021-0002': [0.01, 0.2] },
    });
    const svc = TestBed.inject(DataService);
    await svc.load();
    expect(svc.state().status).toBe('ready');
    const rows = svc.rows();
    expect(rows.length).toBe(3);
    const a = rows.find((r) => r.cve === 'CVE-2024-0001')!;
    expect(a.epss).toBe(0.5);
    expect(a.percentile).toBe(0.9);
    expect(a.ransomwareKnown).toBe(true);
    const c = rows.find((r) => r.cve === 'CVE-2019-0003')!;
    expect(c.epss).toBeNull();
    expect(c.epssSort).toBe(-1);
    // 2019 is not in manifest.epss_years, so it is never requested
    expect(calls.some((u) => u.includes('epss/2019'))).toBe(false);
    expect(calls.filter((u) => u.includes('epss/')).length).toBe(2);
  });

  it('enriches rows with NVD data and picks the headline CVSS', async () => {
    mockFetch({
      'manifest.json': manifest,
      'kev.json': kev,
      'epss/2024.json': {}, 'epss/2021.json': {},
      'nvd/2024.json': {
        'CVE-2024-0001': {
          published: '2024-01-01T00:00:00.000', modified: '2024-02-01T00:00:00.000', status: 'Analyzed', desc: 'NVD text',
          cvss: [{ v: '3.1', src: 's', type: 'Secondary', score: 9.1, sev: 'critical', vec: 'x' }, { v: '3.1', src: 'nvd@nist.gov', type: 'Primary', score: 9.8, sev: 'critical', vec: 'y' }],
          best: 1, cwes: ['CWE-22'], ssvc: null, cpes_total: 0, refs: [{ u: 'https://a.example/' }],
        },
      },
    });
    const svc = TestBed.inject(DataService);
    await svc.load();
    const a = svc.rows().find((r) => r.cve === 'CVE-2024-0001')!;
    expect(a.cvssBest?.score).toBe(9.8);
    expect(a.cvssSort).toBe(9.8);
    expect(a.allCwes).toEqual(['CWE-22']);
    expect(a.allRefs.map((r) => r.u)).toEqual(['https://a.example/']);
    const b = svc.rows().find((r) => r.cve === 'CVE-2021-0002')!;
    expect(b.nvd).toBeNull();
    expect(b.cvssSort).toBe(-1);
  });

  it('degrades to KEV + EPSS when an NVD shard fails to load', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    mockFetch({ 'manifest.json': manifest, 'kev.json': kev, 'epss/2024.json': {}, 'epss/2021.json': {} }); // nvd/2024.json -> 404
    const svc = TestBed.inject(DataService);
    await svc.load();
    expect(svc.state().status).toBe('ready');
    expect(svc.rows().length).toBe(3);
    expect(svc.rows().every((r) => r.nvd === null)).toBe(true);
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it('works without any NVD data in the manifest', async () => {
    const { nvd_years, ...noNvd } = manifest;
    void nvd_years;
    mockFetch({ 'manifest.json': noNvd, 'kev.json': kev, 'epss/2024.json': {}, 'epss/2021.json': {} });
    const svc = TestBed.inject(DataService);
    await svc.load();
    expect(svc.state().status).toBe('ready');
    expect(svc.rows().every((r) => r.nvd === null)).toBe(true);
  });

  it('reports an error when the data is missing', async () => {
    mockFetch({});
    const svc = TestBed.inject(DataService);
    await svc.load();
    const s = svc.state();
    expect(s.status).toBe('error');
    expect(s.status === 'error' && s.message).toContain('manifest.json');
  });

  it('rejects an unsupported schema version', async () => {
    mockFetch({ 'manifest.json': { ...manifest, schema: 2 } });
    const svc = TestBed.inject(DataService);
    await svc.load();
    const s = svc.state();
    expect(s.status === 'error' && s.message).toContain('schema');
  });
});
