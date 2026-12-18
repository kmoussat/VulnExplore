/**
 * Link-preview images (1200x630 PNG), one per known exploited CVE, drawn from the same facts as the pre-rendered page.
 * Built as SVG with fixed fonts (scripts/fonts, Roboto, Apache-2.0) and rasterised with resvg, so the result does not depend on the
 * machine's fonts. All text comes from third-party data: it is cut to length, stripped of characters outside Latin text (the fonts
 * have no other glyphs) and XML-escaped.
 */
import { readFileSync } from 'node:fs';
import zlib from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Resvg } from '@resvg/resvg-js';

const here = path.dirname(fileURLToPath(import.meta.url));
/** Output width. 1200 is the usual recommendation, but 800 is accepted by every major link-preview consumer and halves the size. */
export const WIDTH = 800;
export const FONT_FILES = ['Roboto-Regular.ttf', 'Roboto-Bold.ttf'].map((f) => path.join(here, 'fonts', f));

const X = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
/** Latin letters, digits and common punctuation only; anything else becomes a space. */
export const latin = (s) => String(s ?? '').replace(/[^ -~ -ɏ–—‘’“”…]/g, ' ').replace(/\s+/g, ' ').trim();

/** Greedy word wrap by estimated text width (average glyph about 0.52 em). Returns at most `maxLines` lines; the last one ends in an ellipsis when cut. */
export function wrap(text, fontSize, maxWidth, maxLines) {
  const per = fontSize * 0.52;
  const maxChars = Math.max(8, Math.floor(maxWidth / per));
  const words = text.split(' ').filter(Boolean);
  const lines = [];
  let cur = '';
  for (const w of words) {
    const next = cur ? `${cur} ${w}` : w;
    if (next.length <= maxChars) cur = next;
    else {
      if (cur) lines.push(cur);
      cur = w.length > maxChars ? w.slice(0, maxChars - 1) + '…' : w;
    }
  }
  if (cur) lines.push(cur);
  if (lines.length > maxLines) {
    const kept = lines.slice(0, maxLines);
    kept[maxLines - 1] = kept[maxLines - 1].replace(/[\s,.;:]*$/, '').slice(0, maxChars - 1) + '…';
    return kept;
  }
  return lines;
}

const SEV_FILL = { critical: '#8a1c12', high: '#a84300', medium: '#8a6a00', low: '#5d4037' };

/** facts: { id, vendor, product, name, added, ransomware, cvssScore, cvssSev, epss } (epss in 0..1 or null) */
export function ogSvg(f) {
  const id = latin(f.id).slice(0, 24);
  const prod = latin(`${f.vendor} ${f.product}`).slice(0, 80);
  const nameLines = wrap(latin(f.name), 40, 1040, 2);
  const chips = [];
  chips.push({ text: 'CISA KEV: known exploited', fill: '#3e2723' });
  if (f.ransomware === 'known') chips.push({ text: 'Used in ransomware', fill: '#8a1c12' });
  if (f.cvssScore !== null && f.cvssScore !== undefined) chips.push({ text: `CVSS ${Number(f.cvssScore).toFixed(1)} ${latin(f.cvssSev ?? '')}`.trim(), fill: SEV_FILL[String(f.cvssSev ?? '').toLowerCase()] ?? '#5d4037' });
  let x = 80;
  const chipSvg = chips.map((c) => {
    const w = Math.round(c.text.length * 14 + 36);
    const out = `<g><rect x="${x}" y="368" width="${w}" height="52" rx="26" fill="${c.fill}"/><text x="${x + w / 2}" y="403" text-anchor="middle" font-size="24" font-weight="700" fill="#fff8ec">${X(c.text)}</text></g>`;
    x += w + 16;
    return out;
  }).join('');
  const epss = typeof f.epss === 'number' ? Math.max(0, Math.min(1, f.epss)) : null;
  const pct = epss === null ? null : epss >= 0.9995 && epss < 1 ? '>99.9%' : epss > 0 && epss < 0.001 ? '<0.1%' : `${(epss * 100).toFixed(1)}%`;
  const bar = epss === null ? '' : `<text x="80" y="492" font-size="26" fill="#5d4037">Chance of exploitation in the next 30 days (EPSS): <tspan font-weight="700" fill="#3e2723">${X(pct)}</tspan></text>
  <rect x="80" y="512" width="1040" height="22" rx="11" fill="#e8dccf"/><rect x="80" y="512" width="${Math.max(22, Math.round(1040 * epss))}" height="22" rx="11" fill="#a84300"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <rect width="1200" height="630" fill="#fff8ec"/><rect width="1200" height="18" fill="#f2b705"/>
  <rect x="80" y="52" width="56" height="56" rx="10" fill="#f2b705"/><path d="M95 72 L108 94 L121 72" stroke="#3e2723" stroke-width="8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="152" y="92" font-size="38" font-weight="700" fill="#3e2723">VulnExplore</text>
  <text x="1120" y="92" text-anchor="end" font-size="26" fill="#5d4037">Added ${X(latin(f.added))}</text>
  <text x="80" y="200" font-size="76" font-weight="700" fill="#a84300">${X(id)}</text>
  <text x="80" y="246" font-size="32" fill="#5d4037">${X(prod)}</text>
  ${nameLines.map((l, i) => `<text x="80" y="${304 + i * 46}" font-size="40" font-weight="700" fill="#3e2723">${X(l)}</text>`).join('\n  ')}
  ${chipSvg}
  ${bar}
</svg>`;
}

/** Re-deflates the image data of a PNG at the highest level: same pixels, smaller file (the encoder in resvg favours speed). */
export function recompress(png) {
  const sig = png.subarray(0, 8);
  const chunks = [];
  let off = 8;
  const idat = [];
  while (off < png.length) {
    const len = png.readUInt32BE(off);
    const type = png.toString('latin1', off + 4, off + 8);
    const data = png.subarray(off + 8, off + 8 + len);
    if (type === 'IDAT') idat.push(data);
    else chunks.push({ type, data });
    off += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const packed = zlib.deflateSync(raw, { level: 9, memLevel: 9 });
  const mk = (type, data) => {
    const b = Buffer.alloc(12 + data.length);
    b.writeUInt32BE(data.length, 0);
    b.write(type, 4, 'latin1');
    data.copy(b, 8);
    b.writeUInt32BE(zlib.crc32(b.subarray(4, 8 + data.length)) >>> 0, 8 + data.length);
    return b;
  };
  const out = [sig];
  for (const c of chunks) {
    if (c.type === 'IEND') out.push(mk('IDAT', packed));
    out.push(mk(c.type, c.data));
  }
  return Buffer.concat(out);
}

/** Rasterise an SVG to PNG bytes with the bundled fonts only (no system fonts, so output is the same everywhere). */
export function renderPng(svg) {
  const r = new Resvg(svg, { font: { fontFiles: FONT_FILES, loadSystemFonts: false, defaultFontFamily: 'Roboto' }, fitTo: { mode: 'width', value: WIDTH } });
  return recompress(Buffer.from(r.render().asPng()));
}

export function fontsPresent() {
  try {
    for (const f of FONT_FILES) readFileSync(f).subarray(0, 4);
    return true;
  } catch {
    return false;
  }
}
