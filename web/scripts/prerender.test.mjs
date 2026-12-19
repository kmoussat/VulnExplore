import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { updateServiceWorkerHash, badgeSvg, withShellSocial, datasetJsonLd, esc, facts, llmsTxt, normalizeSite, renderPage, run, sitemap, slug, withJsonLd } from './prerender.mjs';

const TEMPLATE = `<!doctype html><html><head><title>VulnExplore</title>
<meta name="description" content="x" />
</head><body><app-root></app-root></body></html>`;
const kevItem = (over = {}) => ({ vendor: 'Acme', product: 'Widget', name: 'Widget flaw', desc: 'kev text', added: '2024-01-01', ransomware: 'known', ...over });
const nvd = { best: 0, cvss: [{ score: 9.8, sev: 'critical' }], desc: 'NVD text' };

test('escapes every HTML-significant character', () => {
  assert.equal(esc(`<a href="x" onclick='y'>&`), '&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;');
});

test('hostile third-party text can never become markup or script', () => {
  const evil = `</title><script>alert(1)</script><img src=x onerror=alert(1)>`;
  const html = renderPage(TEMPLATE, facts('CVE-2024-0001', kevItem({ name: evil, vendor: evil, desc: evil }), [0.5, 0.9], { ...nvd, desc: evil }), 'https://s.example');
  assert.ok(!html.includes('<script'), 'no script tag');
  assert.ok(!/<img/i.test(html), 'no img tag');
  assert.equal(html.split('<title>').length, 2);
  assert.ok(html.includes('&lt;script&gt;'));
});

test('the page carries a specific title, description, canonical URL and preview tags', () => {
  const html = renderPage(TEMPLATE, facts('CVE-2024-0001', kevItem(), [0.99999, 1], nvd), 'https://s.example');
  assert.match(html, /<title>CVE-2024-0001: Widget flaw \| VulnExplore<\/title>/);
  assert.match(html, /<meta name="description" content="Acme Widget\. Known exploited vulnerability \(CISA KEV, added 2024-01-01\)\. CVSS 9\.8 critical, EPSS &gt;99\.9%, used in ransomware campaigns\./);
  assert.match(html, /<link rel="canonical" href="https:\/\/s\.example\/cve\/CVE-2024-0001" \/>/);
  assert.match(html, /og:image" content="https:\/\/s\.example\/icons\/og-image\.png"/);
  assert.match(html, /<app-root>[\s\S]*<h1>CVE-2024-0001<\/h1>[\s\S]*<\/app-root>/);
});

test('without a site URL there are no absolute URLs (no canonical, no og:url, no og:image)', () => {
  const html = renderPage(TEMPLATE, facts('CVE-2024-0001', kevItem(), null, null), null);
  assert.ok(!html.includes('canonical'));
  assert.ok(!html.includes('og:url'));
  assert.ok(!html.includes('og:image'));
  assert.ok(html.includes('kev text')); // falls back to the KEV description when NVD data is missing
});

test('the description stays short', () => {
  const html = renderPage(TEMPLATE, facts('CVE-2024-0001', kevItem({ desc: 'x'.repeat(5000) }), null, null), null);
  const m = html.match(/<meta name="description" content="([^"]*)"/);
  assert.ok(m[1].length <= 220);
});

test('a changed template fails loudly instead of producing broken pages', () => {
  assert.throws(() => renderPage('<html><head><title>x</title></head><body></body></html>', facts('CVE-2024-0001', kevItem(), null, null), null), /template changed/);
  assert.throws(() => renderPage(TEMPLATE.replace('<app-root></app-root>', '<app-root></app-root><app-root></app-root>'), facts('CVE-2024-0001', kevItem(), null, null), null), /exactly one/);
});

test('SITE_URL must be a plain https URL', () => {
  assert.equal(normalizeSite('https://s.example/'), 'https://s.example');
  assert.equal(normalizeSite(''), null);
  for (const bad of ['http://s.example', 'https://u:p@s.example', 'https://s.example/?x=1', 'javascript:alert(1)']) assert.throws(() => normalizeSite(bad));
});

test('sitemap lists the app pages and every CVE', () => {
  const xml = sitemap('https://s.example', ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.ok(xml.includes('<loc>https://s.example/cve/CVE-2024-0002</loc>'));
  assert.ok(xml.includes('<loc>https://s.example/trends</loc>'));
});

test('run() writes one page per CVE, robots.txt and the sitemap, and skips cleanly without data', () => {
  const dist = mkdtempSync(path.join(tmpdir(), 'prer-'));
  writeFileSync(path.join(dist, 'index.html'), TEMPLATE);
  assert.deepEqual(run(dist, undefined), { pages: 0 }); // no data yet
  const data = path.join(dist, 'data', 'v1');
  mkdirSync(path.join(data, 'epss'), { recursive: true });
  mkdirSync(path.join(data, 'nvd'), { recursive: true });
  writeFileSync(path.join(data, 'manifest.json'), JSON.stringify({ epss_years: [2024], nvd_years: [2024] }));
  writeFileSync(path.join(data, 'kev.json'), JSON.stringify({ items: { 'CVE-2024-0001': kevItem(), '../../evil': kevItem() } }));
  writeFileSync(path.join(data, 'epss', '2024.json'), JSON.stringify({ 'CVE-2024-0001': [0.5, 0.9] }));
  writeFileSync(path.join(data, 'nvd', '2024.json'), JSON.stringify({ 'CVE-2024-0001': nvd }));
  assert.deepEqual(run(dist, 'https://s.example'), { pages: 1 }); // the malformed id is not turned into a path
  assert.ok(existsSync(path.join(dist, 'cve', 'CVE-2024-0001', 'index.html')));
  assert.ok(!existsSync(path.join(dist, 'evil')));
  assert.match(readFileSync(path.join(dist, 'robots.txt'), 'utf8'), /Sitemap: https:\/\/s\.example\/sitemap\.xml/);
  assert.ok(existsSync(path.join(dist, 'sitemap.xml')));
});

test('slug matches the pipeline rule', () => {
  assert.equal(slug('Palo Alto Networks'), 'palo-alto-networks');
  assert.equal(slug('  ACME & co. '), 'acme-co');
  assert.equal(slug('!!!'), 'unknown');
  assert.equal(slug('../etc/passwd'), 'etc-passwd');
});

test('the sitemap lists fixed pages, vendors, weaknesses and CVEs, with dates, and escapes everything', () => {
  const xml = sitemap('https://s.example', ['CVE-2024-0001'], { lastmod: '2026-12-18', vendors: ['acme', 'a&b'], products: ['acme/widget', 'a&b/x'], cwes: ['CWE-79'], cveDates: { 'CVE-2024-0001': '2026-01-02' } });
  for (const loc of ['/', '/exploited', '/recent', '/my-stack', '/trends', '/scoreboard', '/status', '/about', '/check', '/changelog', '/accessibility', '/compare']) assert.ok(xml.includes(`<loc>https://s.example${loc}</loc>`), loc);
  assert.ok(xml.includes('<loc>https://s.example/vendor/acme</loc><lastmod>2026-12-18</lastmod>'));
  assert.ok(xml.includes('<loc>https://s.example/vendor/a&amp;b</loc>'));
  assert.ok(xml.includes('<loc>https://s.example/product/acme/widget</loc><lastmod>2026-12-18</lastmod>'));
  assert.ok(xml.includes('<loc>https://s.example/product/a&amp;b/x</loc>'));
  assert.ok(!xml.includes('/watchlist'));
  assert.ok(xml.includes('<loc>https://s.example/cwe/CWE-79</loc>'));
  assert.ok(xml.includes('<loc>https://s.example/cve/CVE-2024-0001</loc><lastmod>2026-01-02</lastmod>'));
});

test('the sitemap works with no dates at all', () => {
  assert.ok(!sitemap('https://s.example', ['CVE-2024-0001']).includes('lastmod'));
});

test('llms.txt names the site, its pages and its data, with absolute URLs', () => {
  const t = llmsTxt('https://s.example', { kev: 1850 });
  assert.match(t, /^# VulnExplore/);
  assert.ok(t.includes('https://s.example/exploited'));
  assert.ok(t.includes('1850 CVEs'));
  assert.ok(t.includes('Model estimates are labelled'));
});

test('the dataset description is valid JSON-LD that cannot close the script element', () => {
  const ld = datasetJsonLd('https://s.example', { generated_at: '2026-12-18T00:00:00Z' });
  assert.equal(ld['@type'], 'Dataset');
  assert.equal(ld.distribution[0].contentUrl, 'https://s.example/data/v1/manifest.json');
  const html = withJsonLd(TEMPLATE, { ...ld, description: '</script><img src=x onerror=alert(1)>' });
  assert.equal(html.split('</script>').length, 2, 'only the closing tag we wrote');
  const body = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1];
  assert.equal(JSON.parse(body).description, '</script><img src=x onerror=alert(1)>');
  assert.throws(() => withJsonLd('<html></html>', ld), /exactly one/);
});

test('the app shell gets default preview tags and a canonical home URL, escaped', () => {
  const html = withShellSocial(TEMPLATE, 'https://s.example');
  assert.match(html, /og:title" content="VulnExplore: which known exploited vulnerabilities matter to you"/);
  assert.match(html, /og:image" content="https:\/\/s\.example\/icons\/og-image\.png"/);
  assert.match(html, /<link rel="canonical" href="https:\/\/s\.example\/" \/>/);
  assert.match(html, /twitter:card" content="summary_large_image"/);
  assert.throws(() => withShellSocial('<html></html>', 'https://s.example'), /exactly one/);
});

test('a page with its own preview image points at it and says what it shows', () => {
  const html = renderPage(TEMPLATE, facts('CVE-2024-0001', kevItem(), [0.5, 0.9], nvd), 'https://s.example', { ogImage: true });
  assert.match(html, /og:image" content="https:\/\/s\.example\/og\/CVE-2024-0001\.png"/);
  assert.match(html, /og:image:width" content="800"/);
  assert.match(html, /og:image:alt" content="CVE-2024-0001: Widget flaw\. Acme Widget"/);
  assert.ok(!html.includes('/icons/og-image.png'));
});

test('badges are small valid SVG with escaped ASCII text and room for the words', () => {
  const svg = badgeSvg({ id: 'CVE-2024-0001', ransomware: 'known', epss: '97.4%' });
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="\d+" height="20" role="img"/);
  assert.ok(svg.includes('VulnExplore'));
  assert.ok(svg.includes('KEV, ransomware, EPSS 97.4%'));
  assert.ok(svg.length < 1500);
  assert.equal(svg.split('<svg').length, 2);
  const evil = badgeSvg({ id: '"><script>alert(1)</script>\u4e2d', ransomware: 'unknown', epss: '<b>1</b>' });
  assert.ok(!evil.includes('<script'));
  assert.ok(!evil.includes('<b>'));
  assert.ok(!/[^\x00-\x7f]/.test(evil));
  assert.ok(!badgeSvg({ id: 'CVE-2024-0001', ransomware: 'unknown', epss: null }).includes('EPSS'));
  const wide = Number(/width="(\d+)"/.exec(badgeSvg({ id: 'x', ransomware: 'known', epss: '99.9%' }))[1]);
  const narrow = Number(/width="(\d+)"/.exec(badgeSvg({ id: 'x', ransomware: 'unknown', epss: null }))[1]);
  assert.ok(wide > narrow);
});

test('after the app shell is edited, the service worker hash of index.html is updated and nothing else changes', () => {
  const dist = mkdtempSync(path.join(tmpdir(), 'ngsw-'));
  writeFileSync(path.join(dist, 'ngsw.json'), JSON.stringify({ index: '/index.html', hashTable: { '/index.html': 'old', '/main.js': 'keep' } }));
  assert.equal(updateServiceWorkerHash(dist, 'index.html', '<html>new</html>'), true);
  const doc = JSON.parse(readFileSync(path.join(dist, 'ngsw.json'), 'utf8'));
  assert.match(doc.hashTable['/index.html'], /^[0-9a-f]{40}$/);
  assert.notEqual(doc.hashTable['/index.html'], 'old');
  assert.equal(doc.hashTable['/main.js'], 'keep');
  assert.equal(doc.index, '/index.html');
  // a file the service worker does not track, or no service worker at all, is left alone
  assert.equal(updateServiceWorkerHash(dist, 'other.html', 'x'), false);
  assert.equal(updateServiceWorkerHash(mkdtempSync(path.join(tmpdir(), 'nosw-')), 'index.html', 'x'), false);
});

test('run() with a site URL keeps ngsw.json consistent with the rewritten index.html', () => {
  const dist = mkdtempSync(path.join(tmpdir(), 'run-'));
  mkdirSync(path.join(dist, 'data', 'v1', 'epss'), { recursive: true });
  const w = (f, o) => writeFileSync(path.join(dist, f), JSON.stringify(o));
  w('data/v1/kev.json', { items: { 'CVE-2024-0001': { vendor: 'Acme', product: 'W', name: 'n', desc: 'd', added: '2024-01-01', ransomware: 'unknown', cwes: [] } } });
  w('data/v1/manifest.json', { epss_years: [], nvd_years: [], generated_at: '2026-12-18T00:00:00Z' });
  writeFileSync(path.join(dist, 'index.html'), TEMPLATE);
  w('ngsw.json', { index: '/index.html', hashTable: { '/index.html': 'stale' } });
  run(dist, 'https://s.example');
  const html = readFileSync(path.join(dist, 'index.html'), 'utf8');
  const hash = JSON.parse(readFileSync(path.join(dist, 'ngsw.json'), 'utf8')).hashTable['/index.html'];
  assert.equal(hash, nodeCrypto.createHash('sha1').update(html).digest('hex'));
});
