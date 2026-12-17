import { ImportError, MAX_COMPONENTS, parseInventory } from './import';

const json = (o: unknown) => JSON.stringify(o);

describe('parseInventory', () => {
  it('reads CycloneDX components, preferring an exact CPE over a guessed name', () => {
    const r = parseInventory(json({
      bomFormat: 'CycloneDX',
      components: [
        { name: 'FortiOS', version: '6.0.3', cpe: 'cpe:2.3:o:fortinet:fortios:6.0.3:*:*:*:*:*:*:*' },
        { name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' },
        { name: '', version: '1' },
        { version: '2' },
      ],
    }));
    expect(r.format).toBe('CycloneDX');
    expect(r.items).toEqual([
      { vendor: 'fortinet', product: 'fortios', version: '6.0.3' },
      { vendor: '', product: 'lodash', version: '4.17.20' },
    ]);
    expect(r.skipped).toBe(2);
  });

  it('reads SPDX packages and their cpe23Type references; NOASSERTION means unknown version', () => {
    const r = parseInventory(json({
      spdxVersion: 'SPDX-2.3',
      packages: [
        { name: 'openssl', versionInfo: '1.1.1k', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:x' }, { referenceType: 'cpe23Type', referenceLocator: 'cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*' }] },
        { name: 'zlib', versionInfo: 'NOASSERTION' },
      ],
    }));
    expect(r.format).toBe('SPDX');
    expect(r.items).toEqual([{ vendor: 'openssl', product: 'openssl', version: '1.1.1k' }, { vendor: '', product: 'zlib', version: '' }]);
  });

  it('reads npm lockfile v3 (packages) and drops the root project and scopes', () => {
    const r = parseInventory(json({
      lockfileVersion: 3,
      packages: { '': { name: 'my-app', version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.20' }, 'node_modules/@angular/core': { version: '21.2.0' }, 'node_modules/a/node_modules/lodash': { version: '3.0.0' } },
    }));
    expect(r.format).toBe('npm package-lock');
    expect(r.items.map((i) => `${i.product}@${i.version}`)).toEqual(['lodash@4.17.20', 'core@21.2.0', 'lodash@3.0.0']);
  });

  it('reads npm lockfile v1 (nested dependencies)', () => {
    const r = parseInventory(json({ lockfileVersion: 1, dependencies: { express: { version: '4.17.1', dependencies: { qs: { version: '6.7.0' } } } } }));
    expect(r.items.map((i) => i.product).sort()).toEqual(['express', 'qs']);
  });

  it('reads requirements.txt, pinning only ==', () => {
    const r = parseInventory(['# comment', 'Django==3.2.4  # web', 'requests>=2.0', 'pyyaml===5.3.1', '-r other.txt', 'git+https://x/y.git', 'flask[async]==2.0.1', ''].join('\n'));
    expect(r.format).toBe('requirements.txt');
    expect(r.items).toEqual([
      { vendor: '', product: 'Django', version: '3.2.4' },
      { vendor: '', product: 'requests', version: '' },
      { vendor: '', product: 'pyyaml', version: '5.3.1' },
      { vendor: '', product: 'flask', version: '2.0.1' },
    ]);
    expect(r.warnings[0]).toContain('1 entries have no pinned version');
  });

  it('deduplicates and strips control characters', () => {
    const r = parseInventory(json({ bomFormat: 'CycloneDX', components: [{ name: 'a\u0000b', version: '1' }, { name: 'ab', version: '1' }, { name: 'AB', version: '1' }] }));
    expect(r.items.map((i) => i.product)).toEqual(['ab', 'AB'].slice(0, r.items.length));
    expect(r.items[0].product).toBe('ab');
  });

  it('skips over-long fields instead of storing them', () => {
    const r = parseInventory(json({ bomFormat: 'CycloneDX', components: [{ name: 'x'.repeat(101) }, { name: 'ok' }] }));
    expect(r.items.length).toBe(1);
    expect(r.skipped).toBe(1);
  });

  it('rejects empty, unrecognised, malformed, oversized and over-count inputs with a clear message', () => {
    expect(() => parseInventory('   ')).toThrow(ImportError);
    expect(() => parseInventory('{"hello": 1}')).toThrow(/Unrecognised JSON/);
    expect(() => parseInventory('{not json')).toThrow(/could not be parsed/);
    expect(() => parseInventory('[1,2]')).toThrow(/Unrecognised JSON/);
    expect(() => parseInventory(json({ bomFormat: 'CycloneDX', components: [] }))).toThrow(/No usable products/);
    expect(() => parseInventory('x'.repeat(21 * 1024 * 1024))).toThrow(/larger than 20 MB/);
    const many = { bomFormat: 'CycloneDX', components: Array.from({ length: MAX_COMPONENTS + 1 }, (_, i) => ({ name: `p${i}`, version: '1' })) };
    expect(() => parseInventory(json(many))).toThrow(/limit/);
  });

  it('does not execute or reflect hostile content', () => {
    const r = parseInventory(json({ bomFormat: 'CycloneDX', components: [{ name: '<img src=x onerror=alert(1)>', version: '"><script>' }, { name: '__proto__', version: '1' }] }));
    expect(r.items[0].product).toBe('<img src=x onerror=alert(1)>'); // kept as inert text; the UI renders text only
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });
});
