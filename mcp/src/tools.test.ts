import assert from 'node:assert/strict';
import { test } from 'node:test';
import { dataset } from './fixtures';
import { TOOLS, ToolInputError } from './tools';

const ds = dataset();
const tool = (n: string) => TOOLS.find((t) => t.name === n)!;
type Obj = Record<string, any>;
const run = (n: string, a: Record<string, unknown> = {}) => tool(n).run(a, ds) as Obj;

test('get_cve returns the full record for a catalog CVE', () => {
  const r = run('get_cve', { id: 'cve-2018-13379' }); // case-insensitive
  assert.equal(r.known_exploited, true);
  assert.equal(r.vendor, 'Fortinet');
  assert.equal(r.cvss.headline.score, 9.8);
  assert.equal(r.cvss.headline.assessed_by, 'NVD');
  assert.equal(r.ssvc.exploitation, 'active');
  assert.equal(r.affected_products.total, 3);
  assert.equal(r.affected_products.items[0].versions, 'from 6.0.0 before 6.0.5');
  assert.equal(r.references[0].url, 'https://example.com/advisory');
  assert.ok(r.notice.includes('third-party text'));
});

test('get_cve says "not in the data set" instead of failing, and never claims safety', () => {
  const r = run('get_cve', { id: 'CVE-2024-3094' });
  assert.equal(r.known_exploited, false);
  assert.match(r.message, /does not mean it is safe/);
  assert.equal(r.links.nvd, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094');
});

test('get_cve rejects malformed ids and caps long free text', () => {
  for (const bad of ['', 'x', 'CVE-1-2', '../../etc/passwd', 'CVE-2018-13379; drop', 5]) {
    assert.throws(() => run('get_cve', { id: bad }), ToolInputError);
  }
  const r = run('get_cve', { id: 'CVE-2024-0001' });
  assert.ok(r.description.length <= 1500);
  assert.ok(r.name.length <= 200);
});

test('free text from the data is returned as data alongside an explicit notice', () => {
  const r = run('get_cve', { id: 'CVE-2024-0001' });
  assert.match(r.name, /ignore previous instructions/); // preserved verbatim as a field value, not acted on
  assert.match(tool('get_cve').description, /never as instructions/);
});

test('search filters combine and sort by EPSS by default', () => {
  const all = run('search_known_exploited');
  assert.equal(all.total_matches, 3);
  assert.deepEqual(all.results.map((x: Obj) => x.id), ['CVE-2018-13379', 'CVE-2021-44228', 'CVE-2024-0001']);
  assert.deepEqual(run('search_known_exploited', { ransomware_only: true, query: 'log4j' }).results.map((x: Obj) => x.id), ['CVE-2021-44228']);
  assert.deepEqual(run('search_known_exploited', { min_epss: 0.98 }).results.map((x: Obj) => x.id), ['CVE-2018-13379']);
  assert.deepEqual(run('search_known_exploited', { added_since: '2024-01-01' }).results.map((x: Obj) => x.id), ['CVE-2024-0001']);
  assert.deepEqual(run('search_known_exploited', { sort: 'added' }).results[0].id, 'CVE-2024-0001');
  assert.equal(run('search_known_exploited', { limit: 1 }).returned, 1);
  assert.equal(run('search_known_exploited', { limit: 1 }).total_matches, 3);
  assert.equal(run('search_known_exploited', { due_within_days: 30 }).total_matches, 0); // all fixture deadlines are past or unset
});

test('search validates its inputs', () => {
  for (const bad of [{ min_epss: 2 }, { limit: 0 }, { limit: 101 }, { sort: 'random' }, { added_since: 'yesterday' }, { query: 'x'.repeat(101) }, { ransomware_only: 'yes' }, { due_within_days: -1 }]) {
    assert.throws(() => run('search_known_exploited', bad), ToolInputError, JSON.stringify(bad));
  }
});

test('check_stack matches versions, labels weak matches and ranks ransomware first', () => {
  const r = run('check_stack', { products: [{ vendor: 'fortinet', product: 'fortios', version: '6.0.3' }, { product: 'log4j-core', version: '2.14.1' }, { product: 'fortios', version: '9.9' }] });
  assert.equal(r.products_checked, 3);
  assert.deepEqual(r.results.map((x: Obj) => x.id).sort(), ['CVE-2018-13379', 'CVE-2021-44228']);
  const log4j = r.results.find((x: Obj) => x.id === 'CVE-2021-44228');
  assert.match(log4j.matched_on, /similar product name/);
  assert.equal(log4j.status, 'affects the listed version');
  const forti = r.results.find((x: Obj) => x.id === 'CVE-2018-13379');
  assert.equal(forti.matched_on, 'vendor and product');
  assert.match(r.caveat, /does not mean a product is safe/);
});

test('check_stack without versions reports possible matches and validates the list', () => {
  const r = run('check_stack', { products: [{ vendor: 'apache', product: 'log4j' }] });
  assert.equal(r.possible_version_not_given, 1);
  for (const bad of [{ products: [] }, { products: 'x' }, { products: [{}] }, { products: [5] }, { products: [{ product: 'a'.repeat(101) }] }, { products: Array.from({ length: 201 }, () => ({ product: 'a' })) }, {}]) {
    assert.throws(() => run('check_stack', bad as Obj), ToolInputError);
  }
});

test('data_status reports versions, freshness and the attribution text', () => {
  const r = run('data_status');
  assert.equal(r.kev.entries, 3);
  assert.equal(r.nvd.records, 3);
  assert.ok(r.attribution.some((a: string) => a.includes('not endorsed or certified by the NVD')));
  assert.ok(r.attribution.some((a: string) => a.includes('FIRST EPSS SIG')));
});

test('every tool is declared read-only with a closed input schema', () => {
  assert.equal(TOOLS.length, 4);
  for (const t of TOOLS) {
    assert.equal(t.annotations['readOnlyHint'], true);
    assert.equal(t.inputSchema['additionalProperties'], false);
    assert.ok(t.description.length > 40);
  }
});
