#!/usr/bin/env node
/**
 * Post-build step: writes a static page for every known-exploited CVE (dist/.../cve/<id>/index.html), plus robots.txt and,
 * when SITE_URL is set, sitemap.xml and canonical/Open Graph URLs.
 *
 * Each page is the app's index.html with a specific <title>, description, social-preview tags and a short static summary
 * inside <app-root>. Angular replaces that summary when it boots, so users get the normal app; link previews and search
 * engines get real content. All text comes from third-party data and is HTML-escaped; no script is ever added.
 *
 * Usage: node scripts/prerender.mjs [distDir]      (env SITE_URL=https://example.com enables absolute URLs)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

export function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

const clean = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').replace(/\s+/g, ' ').trim();
const clip = (s, n) => (s.length > n ? s.slice(0, n - 1).trimEnd() + '…' : s);

export function normalizeSite(url) {
  if (!url) return null;
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) throw new Error(`SITE_URL must be a plain https URL, got ${url}`);
  return url.replace(/\/+$/, '');
}

function pct(v) {
  if (v === null || v === undefined) return null;
  const p = v * 100;
  return p >= 99.95 && p < 100 ? '>99.9%' : p > 0 && p < 0.1 ? '<0.1%' : p.toFixed(1) + '%';
}

/** The facts shown on a page, from the published files. */
export function facts(id, kevItem, epss, nvd) {
  const best = nvd && nvd.best !== null && nvd.best !== undefined ? nvd.cvss[nvd.best] : null;
  return {
    id,
    name: clean(kevItem.name),
    product: clean(`${kevItem.vendor} ${kevItem.product}`),
    description: clean(nvd?.desc || kevItem.desc),
    added: kevItem.added,
    ransomware: kevItem.ransomware,
    cvss: best ? `CVSS ${Number(best.score).toFixed(1)} ${clean(best.sev ?? '')}`.trim() : null,
    epss: epss ? pct(epss[0]) : null,
  };
}

export function renderPage(template, f, site) {
  for (const marker of ['<title>', '<meta name="description"', '<app-root></app-root>', '</head>']) {
    if (template.split(marker).length !== 2) throw new Error(`index.html must contain exactly one ${marker}; the template changed, update scripts/prerender.mjs`);
  }
  const title = `${f.id}: ${f.name} | VulnExplore`;
  const signals = [f.cvss, f.epss ? `EPSS ${f.epss}` : null, f.ransomware === 'known' ? 'used in ransomware campaigns' : null].filter(Boolean).join(', ');
  const summary = clip(`${f.product}. Known exploited vulnerability (CISA KEV, added ${f.added})${signals ? '. ' + signals : ''}. ${f.description}`, 200);
  const url = site ? `${site}/cve/${f.id}` : null;
  const social = [
    `<meta property="og:type" content="article" />`,
    `<meta property="og:site_name" content="VulnExplore" />`,
    `<meta property="og:title" content="${esc(title)}" />`,
    `<meta property="og:description" content="${esc(summary)}" />`,
    url ? `<meta property="og:url" content="${esc(url)}" />` : '',
    site ? `<meta property="og:image" content="${esc(site)}/icons/icon-512x512.png" />` : '',
    `<meta name="twitter:card" content="summary" />`,
    url ? `<link rel="canonical" href="${esc(url)}" />` : '',
  ].filter(Boolean).join('\n    ');
  const body = `<app-root>
      <main style="font-family:system-ui,sans-serif;max-width:48rem;margin:2rem auto;padding:0 1rem">
        <p><a href="/">VulnExplore</a></p>
        <h1>${esc(f.id)}</h1>
        <p>${esc(f.name)}</p>
        <ul>
          <li>Product: ${esc(f.product)}</li>
          <li>Known exploited (CISA KEV), added ${esc(f.added)}; ransomware use: ${esc(f.ransomware)}</li>
          ${f.cvss ? `<li>${esc(f.cvss)}</li>` : ''}
          ${f.epss ? `<li>EPSS ${esc(f.epss)}</li>` : ''}
        </ul>
        <p>${esc(clip(f.description, 600))}</p>
        <p><a href="https://nvd.nist.gov/vuln/detail/${esc(f.id)}">NVD record</a></p>
      </main>
    </app-root>`;
  return template
    .replace(/<title>[\s\S]*?<\/title>/, () => `<title>${esc(title)}</title>`)
    .replace(/<meta name="description"[^>]*>/, () => `<meta name="description" content="${esc(summary)}" />`)
    .replace('</head>', () => `  ${social}\n  </head>`)
    .replace('<app-root></app-root>', () => body);
}

export function sitemap(site, ids) {
  const urls = [`${site}/`, `${site}/my-stack`, `${site}/trends`, `${site}/about`, ...ids.map((id) => `${site}/cve/${id}`)];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map((u) => `  <url><loc>${esc(u)}</loc></url>`).join('\n')}\n</urlset>\n`;
}

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

export function run(dist, siteEnv) {
  const dataDir = path.join(dist, 'data', 'v1');
  if (!existsSync(path.join(dataDir, 'kev.json'))) {
    console.log(`prerender: no data in ${dataDir}; skipping (run the pipeline first to get static CVE pages)`);
    return { pages: 0 };
  }
  const site = normalizeSite(siteEnv);
  const template = readFileSync(path.join(dist, 'index.html'), 'utf8');
  const kev = readJson(path.join(dataDir, 'kev.json')).items;
  const manifest = readJson(path.join(dataDir, 'manifest.json'));
  const epss = {};
  for (const y of manifest.epss_years) Object.assign(epss, readJson(path.join(dataDir, 'epss', `${y}.json`)));
  const nvd = {};
  for (const y of manifest.nvd_years ?? []) Object.assign(nvd, readJson(path.join(dataDir, 'nvd', `${y}.json`)));
  const ids = Object.keys(kev).filter((id) => CVE_RE.test(id)).sort();
  for (const id of ids) {
    const dir = path.join(dist, 'cve', id);
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, 'index.html'), renderPage(template, facts(id, kev[id], epss[id], nvd[id]), site));
  }
  writeFileSync(path.join(dist, 'robots.txt'), `User-agent: *\nAllow: /\n${site ? `Sitemap: ${site}/sitemap.xml\n` : ''}`);
  if (site) writeFileSync(path.join(dist, 'sitemap.xml'), sitemap(site, ids));
  console.log(`prerender: ${ids.length} CVE pages, robots.txt${site ? ', sitemap.xml' : ' (no SITE_URL: no sitemap or canonical URLs)'}`);
  return { pages: ids.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  run(path.resolve(process.argv[2] ?? path.join(here, '..', 'dist', 'web', 'browser')), process.env.SITE_URL);
}
