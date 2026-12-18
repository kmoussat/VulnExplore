import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { test } from 'node:test';
import { Resvg } from '@resvg/resvg-js';
import { fontsPresent, latin, ogSvg, recompress, renderPng, wrap } from './og.mjs';

const base = { id: 'CVE-2018-13379', vendor: 'Fortinet', product: 'FortiOS', name: 'Path traversal', added: '2021-11-03', ransomware: 'known', cvssScore: 9.8, cvssSev: 'critical', epss: 0.99999 };

test('the bundled fonts are present', () => assert.equal(fontsPresent(), true));

test('renders a valid 800x420 PNG that is deterministic', () => {
  const a = renderPng(ogSvg(base)), b = renderPng(ogSvg(base));
  assert.deepEqual([...a.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
  assert.equal(a.readUInt32BE(16), 800);
  assert.equal(a.readUInt32BE(20), 420);
  assert.ok(a.equals(b), 'same input, same bytes');
  assert.ok(a.length < 60000, `size ${a.length}`);
});

test('recompressing keeps every pixel', () => {
  const svg = ogSvg(base);
  const plain = Buffer.from(new Resvg(svg, { fitTo: { mode: 'width', value: 800 }, font: { fontFiles: [], loadSystemFonts: false } }).render().asPng());
  const re = recompress(plain);
  const pixels = (png) => {
    let off = 8; const idat = [];
    while (off < png.length) { const len = png.readUInt32BE(off); if (png.toString('latin1', off + 4, off + 8) === 'IDAT') idat.push(png.subarray(off + 8, off + 8 + len)); off += 12 + len; }
    return zlib.inflateSync(Buffer.concat(idat));
  };
  assert.ok(pixels(plain).equals(pixels(re)));
  assert.ok(re.length <= plain.length);
});

test('hostile or non-Latin text cannot break the SVG or escape it', () => {
  const evil = `</text><script>alert(1)</script><rect onload="x"/> & ' " ‮中文`;
  const svg = ogSvg({ ...base, id: 'CVE-2024-0001', vendor: evil, product: evil, name: evil, added: evil });
  assert.ok(!svg.includes('<script'), 'no script element');
  assert.ok(!svg.includes('<rect onload'), 'no injected element');
  assert.ok(!/[‮中]/.test(svg), 'no bidi override or CJK left');
  assert.equal(svg.split('<svg').length, 2);
  assert.ok(renderPng(svg).length > 1000);
});

test('missing scores and EPSS leave those parts out', () => {
  const svg = ogSvg({ ...base, cvssScore: null, cvssSev: null, epss: null, ransomware: 'unknown' });
  assert.ok(!svg.includes('CVSS'));
  assert.ok(!svg.includes('EPSS'));
  assert.ok(!svg.includes('ransomware'));
});

test('long names are wrapped to two lines and cut with an ellipsis', () => {
  const lines = wrap(latin('word '.repeat(80)), 40, 1040, 2);
  assert.equal(lines.length, 2);
  assert.ok(lines[1].endsWith('…'));
  assert.deepEqual(wrap('short', 40, 1040, 2), ['short']);
  assert.ok(wrap('x'.repeat(300), 40, 1040, 2)[0].length <= 60);
});

test('chips fit inside the margins', () => {
  const svg = ogSvg({ ...base, cvssSev: 'critical' });
  for (const m of svg.matchAll(/<rect x="(\d+)" y="368" width="(\d+)"/g)) assert.ok(Number(m[1]) + Number(m[2]) <= 1120, `chip ends at ${Number(m[1]) + Number(m[2])}`);
});
