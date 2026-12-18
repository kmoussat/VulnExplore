import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { Vendor } from './vendor/vendor';
import { Cwe } from './cwe/cwe';
import { Compare } from './compare/compare';
import { Status } from './status/status';
import { Scoreboard } from './scoreboard/scoreboard';
import { DataService } from './data/data.service';
import { FreshService } from './data/fresh.service';
import { KevRow, Manifest } from './data/models';
import { slug } from './shared/slug';
import { median, summarize } from './shared/stats';
import { stackReport } from './inventory/report';
import { ResultRow } from './inventory/results';
import { InstallService } from './shared/install.service';

const nvd = (published: string) => ({ published, modified: published, status: 'Analyzed', desc: 'NVD text for <b>x</b>', cvss: [{ v: '3.1', src: 'nvd', type: 'Primary', score: 9.8, sev: 'critical', vec: 'CVSS:3.1/AV:N' }], best: 0, cwes: ['CWE-79'], ssvc: null, cpes: [], cpes_total: 0, refs: [] });
const row = (cve: string, vendor: string, product: string, over: Partial<KevRow> = {}): KevRow => ({
  cve, vendor, product, name: `Flaw ${cve}`, desc: 'd', added: '2026-01-10', due: '2026-02-01', ransomware: 'unknown', forensic_triage: null, cwes: ['CWE-79'], refs: [],
  nvd: nvd('2026-01-05T00:00:00.000') as never, cvssBest: { v: '3.1', src: 'nvd', type: 'Primary', score: 9.8, sev: 'critical', vec: null }, cvssSort: 9.8, allCwes: ['CWE-79'], allRefs: [], epss: 0.5, percentile: 0.9, epssSort: 0.5, ransomwareKnown: false, ...over,
});
const ROWS = [row('CVE-2026-0001', 'Acme & Co', 'Widget', { ransomwareKnown: true }), row('CVE-2026-0002', 'ACME & co.', 'Gadget', { added: '2026-02-01' }), row('CVE-2026-0003', 'Other', 'Thing', { allCwes: ['CWE-89'] })];

function mount<T>(component: new () => T, inputs: Record<string, string> = {}, manifest: Partial<Manifest> | null = null, rows = ROWS) {
  globalThis.fetch = (async () => new Response('no', { status: 404 })) as typeof fetch;
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const data = TestBed.inject(DataService);
  data.rows.set(rows);
  data.state.set({ status: 'ready' });
  if (manifest) data.manifest.set(manifest as Manifest);
  const f = TestBed.createComponent(component as never);
  for (const [k, v] of Object.entries(inputs)) f.componentRef.setInput(k, v);
  f.detectChanges();
  return { f, el: f.nativeElement as HTMLElement };
}

describe('shared helpers', () => {
  it('slug matches the pipeline and the prerender script', () => {
    expect(slug('Palo Alto Networks')).toBe('palo-alto-networks');
    expect(slug('  ACME & co. ')).toBe('acme-co');
    expect(slug('!!!')).toBe('unknown');
    expect(slug('../etc/passwd')).toBe('etc-passwd');
  });
  it('median and summaries', () => {
    expect(median([])).toBeNull();
    expect(median([3, 1, 2])).toBe(2);
    expect(median([1, 2, 3, 4])).toBe(2.5);
    const s = summarize(ROWS);
    expect(s).toMatchObject({ count: 3, ransomware: 1, likely: 3, firstAdded: '2026-01-10', lastAdded: '2026-02-01', medianDaysToKev: 5 });
    expect(s.products[0]).toEqual({ name: 'Gadget', count: 1 });
  });
});

describe('Vendor page', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('lists the vendor, merging spellings that give the same slug, newest first', () => {
    const { el } = mount(Vendor, { id: 'acme-co' });
    expect(el.querySelector('h1')?.textContent).toBe('ACME & co.');
    const cves = Array.from(el.querySelectorAll('tbody .ve-cve')).map((a) => a.textContent);
    expect(cves).toEqual(['CVE-2026-0002', 'CVE-2026-0001']);
    expect(el.textContent).toContain('median days from CVE to catalog');
    expect(el.querySelector('a[href^="/exploited"]')).toBeTruthy();
  });
  it('shows a feed link only when the data set has that feed', () => {
    expect(mount(Vendor, { id: 'acme-co' }).el.querySelector('a[href="data/v1/feeds/vendor/acme-co.xml"]')).toBeNull();
    TestBed.resetTestingModule();
    const m = { files: { 'feeds/vendor/acme-co.xml': { bytes: 1, sha256: 'x' } } };
    expect(mount(Vendor, { id: 'acme-co' }, m).el.querySelector('a[href="data/v1/feeds/vendor/acme-co.xml"]')).toBeTruthy();
  });
  it('an unknown or hostile slug shows not found and nothing else', () => {
    const { el } = mount(Vendor, { id: '<script>alert(1)</script>' });
    expect(el.textContent).toContain('Vendor not found');
    expect(el.querySelector('script')).toBeNull();
  });
});

describe('CWE page', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('names the weakness, counts the CVEs and lists them', () => {
    const { el } = mount(Cwe, { id: 'CWE-79' });
    expect(el.querySelector('h1')?.textContent).toBe('CWE-79 Cross-site Scripting');
    expect(el.querySelectorAll('tbody .ve-cve').length).toBe(2);
    expect(el.querySelector('a[href="https://cwe.mitre.org/data/definitions/79.html"]')).toBeTruthy();
  });
  it('rejects ids that are not weaknesses', () => {
    const { el } = mount(Cwe, { id: 'CWE-<b>' });
    expect(el.textContent).toContain('is not a weakness id');
    expect(el.querySelector('b')).toBeNull();
  });
  it('says so when the catalog has none for a valid id', () => {
    expect(mount(Cwe, { id: 'CWE-1234' }).el.textContent).toContain('No known exploited vulnerability');
  });
});

describe('Compare page', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('shows two CVEs side by side and marks the rows that differ', () => {
    const { f, el } = mount(Compare);
    (f.componentInstance as unknown as { submit(a: string, b: string): void }).submit('cve-2026-0001', 'CVE-2026-0003');
    f.detectChanges();
    const text = el.textContent ?? '';
    expect(text).toContain('Acme & Co Widget');
    expect(text).toContain('Other Thing');
    expect(el.querySelectorAll('tr.ve-diff').length).toBeGreaterThan(0);
    const same = Array.from(el.querySelectorAll('tbody tr')).find((r) => r.textContent?.includes('Added to the catalog'))!;
    expect(same.classList.contains('ve-diff')).toBe(false);
  });
  it('rejects text that is not a CVE id', () => {
    const { f, el } = mount(Compare);
    (f.componentInstance as unknown as { submit(a: string, b: string): void }).submit('<img src=x>', 'CVE-2026-0003');
    f.detectChanges();
    expect(el.textContent).toContain('is not a CVE id');
    expect(el.querySelector('img')).toBeNull();
  });
});

describe('Status page', () => {
  afterEach(() => TestBed.resetTestingModule());
  const manifest: Partial<Manifest> = {
    schema: 1, generated_at: new Date().toISOString(), epss_years: [], fresh_days: ['2026-12-10', '2026-12-17'],
    files: { 'a.json': { bytes: 1_000_000, sha256: 'x' }, 'b.json': { bytes: 500_000, sha256: 'y' } },
    sources: {
      kev: { catalog_version: '2026.12.17', date_released: '2026-12-17', count: 1853, license: 'CC0-1.0' }, epss: { model_version: 'v1', score_date: 'd', count: 400000, attribution: 'a' },
      fresh: { count: 5400, states: { nvd: 380, cna: 4500, none: 520 }, notice: 'n', copyright: 'c' },
    },
  };
  it('summarises each source and the size of the data set', () => {
    const { el } = mount(Status, {}, manifest);
    const text = el.textContent ?? '';
    expect(text).toContain('1853 CVEs');
    expect(text).toContain('Catalog 2026.12.17');
    expect(text).toContain('520 not scored');
    expect(text).toContain('2026-12-10 to 2026-12-17');
    expect(text).toContain('2 data files, 1.5 MB');
    expect(el.querySelector('.alert-success')).toBeTruthy();
  });
  it('warns when the data is old', () => {
    const old = { ...manifest, generated_at: new Date(Date.now() - 5 * 86400000).toISOString() };
    expect(mount(Status, {}, old).el.querySelector('.alert-warning')).toBeTruthy();
  });
});

describe('Scoreboard page', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('says there is no track record until enough estimates are graded', () => {
    globalThis.fetch = (async (i: RequestInfo | URL) => String(i).endsWith('estimates/index.json')
      ? new Response(JSON.stringify({ model: { version: 'm', min_conf: 0.6, evaluation: { coverage: 0.56, band_accuracy: 0.73, within_one_band: 0.97 } }, notice: 'n', generated_at: 'x', days: [] }), { status: 200 })
      : new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(Scoreboard);
    return TestBed.inject(FreshService).loadInfo().then(() => {
      f.detectChanges();
      const text = (f.nativeElement as HTMLElement).textContent ?? '';
      expect(text).toContain('73%');
      expect(text).toContain('97%');
      expect(text).toContain('No track record yet');
    });
  });
  it('shows the track record when the data has one', () => {
    globalThis.fetch = (async (i: RequestInfo | URL) => String(i).endsWith('estimates/index.json')
      ? new Response(JSON.stringify({ model: { version: 'm', min_conf: 0.6 }, notice: 'n', generated_at: 'x', days: [], track_record: { graded: 80, pending: 5, band_correct: 0.66, within_one: 0.95, mean_score_error: 1.1 } }), { status: 200 })
      : new Response('no', { status: 404 })) as typeof fetch;
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const f = TestBed.createComponent(Scoreboard);
    return TestBed.inject(FreshService).loadInfo().then(() => {
      f.detectChanges();
      const text = (f.nativeElement as HTMLElement).textContent ?? '';
      expect(text).toContain('Of 80 published estimates');
      expect(text).toContain('66%');
      expect(text).toContain('5 more are waiting');
    });
  });
});

describe('Markdown stack report', () => {
  const result = (r: KevRow, status: 'affected' | 'possible', items: string[]): ResultRow => ({ match: { row: r, item: { id: '1', vendor: '', product: '', version: '' }, status, evidence: { c: '' }, nameOnly: false, via: 'exact' }, items, status, nameOnly: false, similar: false });
  it('lists affected and possible matches and escapes hostile text', () => {
    const evil = row('CVE-2026-0009', 'V', 'P', { name: 'a | b\n# injected heading\n<script>x</script>' });
    const md = stackReport([result(ROWS[0], 'affected', ['Acme Widget 1.0']), result(evil, 'possible', ['Evil|Product'])], ['Acme Widget 1.0', 'Evil|Product'], '2026-12-18', 'https://s.example');
    expect(md).toContain('# Known exploited vulnerabilities in my stack (2026-12-18)');
    expect(md).toContain('Affect the version listed: **1**');
    expect(md).toContain('[CVE-2026-0001](https://s.example/cve/CVE-2026-0001)');
    expect(md).toContain('a \\| b # injected heading <script>x</script>');
    expect(md).not.toMatch(/^# injected heading/m);
    expect(md).toContain('Evil\\|Product');
  });
  it('handles an empty result', () => {
    const md = stackReport([], [], '2026-12-18', 'https://s.example');
    expect(md).toContain('No known exploited vulnerability matches');
    expect(md).toContain('Checked 0 products');
  });
});

describe('InstallService', () => {
  afterEach(() => TestBed.resetTestingModule());
  it('keeps the browser prompt for our own button and follows the network state', async () => {
    const svc = TestBed.inject(InstallService);
    expect(svc.canInstall()).toBe(false);
    const e = new Event('beforeinstallprompt', { cancelable: true }) as Event & { prompt: () => Promise<void>; userChoice: Promise<{ outcome: string }> };
    const prompt = vi.fn(async () => undefined);
    e.prompt = prompt;
    e.userChoice = Promise.resolve({ outcome: 'accepted' });
    window.dispatchEvent(e);
    expect(e.defaultPrevented).toBe(true);
    expect(svc.canInstall()).toBe(true);
    await svc.prompt();
    expect(prompt).toHaveBeenCalledTimes(1);
    expect(svc.canInstall()).toBe(false);
    window.dispatchEvent(new Event('offline'));
    expect(svc.online()).toBe(false);
    window.dispatchEvent(new Event('online'));
    expect(svc.online()).toBe(true);
  });
});
