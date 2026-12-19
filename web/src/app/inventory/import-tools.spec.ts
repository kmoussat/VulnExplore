import { parseInventory } from './import';

describe('inventories from command output', () => {
  it('reads npm ls output', () => {
    const r = parseInventory(`my-app@1.0.0 /home/me/app
├── express@4.18.2
├─┬ jest@29.7.0
│ └── @jest/core@29.7.0
└── lodash@4.17.21 deduped
`);
    expect(r.format).toBe('npm ls');
    const names = r.items.map((i) => `${i.product}@${i.version}`).sort();
    expect(names).toEqual(expect.arrayContaining(['express@4.18.2', 'jest@29.7.0', '@jest/core@29.7.0', 'lodash@4.17.21']));
  });

  it('reads apt list output, keeping the upstream version', () => {
    const r = parseInventory(`Listing... Done
openssl/jammy-security,now 3.0.2-0ubuntu1.15 amd64 [installed]
curl/jammy-updates,now 7.81.0-1ubuntu1.16 amd64 [installed]
libc6/jammy,now 2:2.35-0ubuntu3.8 amd64 [installed,automatic]
`);
    expect(r.format).toBe('apt list');
    expect(r.items.map((i) => `${i.product} ${i.version}`)).toEqual(['openssl 3.0.2', 'curl 7.81.0', 'libc6 2.35']);
  });

  it('reads brew list --versions output', () => {
    const r = parseInventory('git 2.43.0\nopenssl@3 3.2.0 3.1.4\nwget 1.21.4\n');
    expect(r.format).toBe('brew list');
    expect(r.items.map((i) => `${i.product} ${i.version}`)).toEqual(['git 2.43.0', 'openssl@3 3.2.0', 'wget 1.21.4']);
  });

  it('reads a list of CPE names, with vendor and product', () => {
    const r = parseInventory('cpe:2.3:a:fortinet:fortios:6.0.3:*:*:*:*:*:*:*\ncpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*\ncpe:2.3:o:linux:linux_kernel:5.10:*:*:*:*:*:*:*\n');
    expect(r.format).toBe('CPE list');
    expect(r.items).toEqual([{ vendor: 'fortinet', product: 'fortios', version: '6.0.3' }, { vendor: 'apache', product: 'log4j', version: '' }, { vendor: 'linux', product: 'linux_kernel', version: '5.10' }]);
  });

  it('still reads requirements.txt, and does not mistake it for brew or apt', () => {
    expect(parseInventory('requests==2.31.0\nflask==3.0.0\n').format).toBe('requirements.txt');
    expect(parseInventory('django>=4.2\nnumpy\n').format).toBe('requirements.txt');
  });

  it('treats hostile text as plain data and rejects text with nothing usable', () => {
    const r = parseInventory('<script>alert(1)</script>@1.0.0\nfoo bar baz qux\n');
    expect(JSON.stringify(r.items)).not.toContain('\u0000');
    expect(() => parseInventory('???\n!!!\n')).toThrow();
  });
});
