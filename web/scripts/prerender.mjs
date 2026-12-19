#!/usr/bin/env node
/**
 * Post-build step: writes a static page for every known-exploited CVE (dist/.../cve/<id>/index.html), plus robots.txt and,
 * when SITE_URL is set, sitemap.xml and canonical/Open Graph URLs.
 *
 * Each page is the app's index.html with a specific <title>, description, social-preview tags and a short static summary
 * inside <app-root>. Angular replaces that summary when it boots, so users get the normal app; link previews and search
 * engines get real content. All text comes from third-party data and is HTML-escaped; no script is ever added.
 *
 * Usage: node scripts/prerender.mjs [distDir]      (env SITE_URL=https://example.com enables absolute URLs and the per-CVE preview
 * images, about 1,850 PNGs / 57 MB / 2 minutes; OG_IMAGES=off skips the images)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

// Link-preview images need resvg and the bundled fonts; if either is missing the pages simply use the default image.
const og = process.env.OG_IMAGES === 'off' ? null : await import('./og.mjs').then((m) => (m.fontsPresent() ? m : null)).catch(() => null);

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
    // raw values for the preview image
    vendor: clean(kevItem.vendor),
    productOnly: clean(kevItem.product),
    cvssScore: best ? Number(best.score) : null,
    cvssSev: best ? clean(best.sev ?? '') : null,
    epssRaw: epss ? epss[0] : null,
  };
}

export function renderPage(template, f, site, opts = {}) {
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
    site && opts.ogImage ? `<meta property="og:image" content="${esc(site)}/og/${esc(f.id)}.png" />\n    <meta property="og:image:width" content="800" />\n    <meta property="og:image:height" content="420" />\n    <meta property="og:image:alt" content="${esc(`${f.id}: ${clip(f.name, 80)}. ${f.product}`)}" />` : site ? `<meta property="og:image" content="${esc(site)}/icons/og-image.png" />` : '',
    `<meta name="twitter:card" content="${site ? 'summary_large_image' : 'summary'}" />`,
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

/**
 * A small status badge for a README or a ticket: "VulnExplore | KEV, EPSS 97.4%". Plain SVG, no scripts, text is escaped and limited to
 * ASCII. Widths are estimated from the character count (Verdana-like, 11 px), so there is room to spare rather than clipping.
 */
export function badgeSvg(f) {
  const ascii = (t) => String(t).replace(/[^\x20-\x7e]/g, '?');
  const parts = ['KEV'];
  if (f.ransomware === 'known') parts.push('ransomware');
  if (f.epss) parts.push(`EPSS ${ascii(f.epss)}`);
  const left = 'VulnExplore';
  const right = parts.join(', ');
  const wl = Math.round(left.length * 6.6 + 14), wr = Math.round(right.length * 6.6 + 14), w = wl + wr;
  const label = `${left}: ${right} (${ascii(f.id)})`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(label)}"><title>${esc(label)}</title>` +
    `<rect width="${wl}" height="20" fill="#3e2723"/><rect x="${wl}" width="${wr}" height="20" fill="#a84300"/>` +
    `<g fill="#fff8ec" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle"><text x="${wl / 2}" y="14">${esc(left)}</text><text x="${wl + wr / 2}" y="14">${esc(right)}</text></g></svg>\n`;
}

/**
 * The service worker (ngsw.json) records a SHA-1 of every app file at build time and refuses to serve a file whose hash differs: it drops
 * into a degraded mode and the app stops working offline. This step edits index.html after the build, so the recorded hash must be updated too.
 * Returns true when a hash was updated.
 */
export function updateServiceWorkerHash(dist, file, content) {
  const f = path.join(dist, 'ngsw.json');
  if (!existsSync(f)) return false;
  const doc = JSON.parse(readFileSync(f, 'utf8'));
  const key = '/' + file;
  if (!doc.hashTable || !(key in doc.hashTable)) return false;
  doc.hashTable[key] = createHash('sha1').update(content).digest('hex');
  writeFileSync(f, JSON.stringify(doc));
  return true;
}

/** URL slug of a vendor name. Identical to feed.slug in the pipeline and shared/slug.ts in the app; keep the three in step. */
export function slug(text) {
  return String(text).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

export const STATIC_ROUTES = ['/', '/exploited', '/recent', '/my-stack', '/trends', '/scoreboard', '/status', '/about', '/check', '/changelog', '/accessibility', '/compare'];

/**
 * sitemap.xml: the fixed pages, one page per vendor and per weakness type, and one per known exploited CVE.
 * `extra` = { lastmod, vendors: [slug], products: ['vendor-slug/product-slug'], cwes: [id], cveDates: {id: 'YYYY-MM-DD'} }; every date is optional.
 */
export function sitemap(site, ids, extra = {}) {
  const { lastmod = null, vendors = [], products = [], cwes = [], cveDates = {} } = extra;
  const entry = (loc, date) => `  <url><loc>${esc(loc)}</loc>${date ? `<lastmod>${esc(date)}</lastmod>` : ''}</url>`;
  const lines = [
    ...STATIC_ROUTES.map((r) => entry(`${site}${r === '/' ? '/' : r}`, lastmod)),
    ...vendors.map((v) => entry(`${site}/vendor/${v}`, lastmod)),
    ...products.map((v) => entry(`${site}/product/${v}`, lastmod)),
    ...cwes.map((c) => entry(`${site}/cwe/${c}`, lastmod)),
    ...ids.map((id) => entry(`${site}/cve/${id}`, cveDates[id] ?? lastmod)),
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${lines.join('\n')}\n</urlset>\n`;
}

/** A short plain-text description of the site and its data for crawlers and language-model tools (the llms.txt convention). */
export function llmsTxt(site, counts) {
  return `# VulnExplore

> An open-source reading aid for vulnerabilities: CISA's Known Exploited Vulnerabilities catalog, FIRST's EPSS forecast and NVD data side by side, plus the newest CVEs (scored or not) and your own product list, checked in your browser. No accounts, no trackers.

## Pages
- [Known exploited vulnerabilities](${site}/exploited): ${counts.kev} CVEs with EPSS, CVSS, ransomware use and federal deadlines
- [Recent CVEs](${site}/recent): the last 7 days of CVEs, including the ones with no severity score yet
- [My stack](${site}/my-stack): check a product list or SBOM against the catalog (runs locally)
- [About and methodology](${site}/about): sources, licences, what the numbers mean and where they fall short

## Data
- Static JSON files under ${site}/data/v1/ (manifest.json lists every file with its hash); JSON Schemas under ${site}/schema/v1/
- Atom feeds: ${site}/data/v1/feed.xml (new known exploited CVEs), ${site}/data/v1/feeds/unscored.xml (new CVEs with no score), one per vendor under ${site}/data/v1/feeds/vendor/
- Source code and documentation: https://github.com/kmoussat/VulnExplore

## Sources and licences
CISA KEV (CC0), FIRST EPSS (free, attribution), NVD (public domain), CVE Program data (MITRE terms of use). Model estimates are labelled as estimates and are never official scores.
`;
}

/** schema.org Dataset description, injected into the app shell so search engines can understand what the data files are. */
export function datasetJsonLd(site, manifest) {
  return {
    '@context': 'https://schema.org',
    '@type': 'Dataset',
    name: 'VulnExplore vulnerability data',
    description: 'Known exploited vulnerabilities (CISA KEV) joined with EPSS and NVD data, and the newest CVEs, as static JSON files.',
    url: `${site}/about`,
    license: 'https://creativecommons.org/publicdomain/zero/1.0/',
    isAccessibleForFree: true,
    dateModified: manifest.generated_at,
    creator: { '@type': 'Organization', name: 'VulnExplore contributors', url: 'https://github.com/kmoussat/VulnExplore' },
    distribution: [{ '@type': 'DataDownload', encodingFormat: 'application/json', contentUrl: `${site}/data/v1/manifest.json` }],
  };
}

/** Default link-preview tags for the app shell (every page without its own pre-rendered copy), when the site URL is known. */
export function withShellSocial(template, site) {
  if (template.split('</head>').length !== 2) throw new Error('index.html must contain exactly one </head>');
  const title = 'VulnExplore: which known exploited vulnerabilities matter to you';
  const desc = 'CISA known exploited vulnerabilities, EPSS and NVD side by side, plus the newest CVEs (scored or not) and your own product list. Open source, no accounts.';
  const tags = [
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="VulnExplore" />`,
    `<meta property="og:title" content="${esc(title)}" />`,
    `<meta property="og:description" content="${esc(desc)}" />`,
    `<meta property="og:url" content="${esc(site)}/" />`,
    `<meta property="og:image" content="${esc(site)}/icons/og-image.png" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
    `<link rel="canonical" href="${esc(site)}/" />`,
  ].join('\n    ');
  return template.replace('</head>', () => `  ${tags}\n  </head>`);
}

/** Add the Dataset description to a copy of the app shell. JSON-LD is data, not script: the strict CSP does not apply to it. */
export function withJsonLd(template, ld) {
  if (template.split('</head>').length !== 2) throw new Error('index.html must contain exactly one </head>');
  const json = JSON.stringify(ld).replace(/</g, '\\u003c');
  return template.replace('</head>', () => `  <script type="application/ld+json">${json}</script>\n  </head>`);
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
  let images = 0;
  for (const id of ids) {
    const dir = path.join(dist, 'cve', id);
    mkdirSync(dir, { recursive: true });
    const f = facts(id, kev[id], epss[id], nvd[id]);
    writeFileSync(path.join(dir, 'index.html'), renderPage(template, f, site, { ogImage: !!(site && og) }));
    mkdirSync(path.join(dist, 'badges'), { recursive: true });
    writeFileSync(path.join(dist, 'badges', `${id}.svg`), badgeSvg({ id, ransomware: f.ransomware, epss: f.epss }));
    if (site && og) {
      mkdirSync(path.join(dist, 'og'), { recursive: true });
      writeFileSync(path.join(dist, 'og', `${id}.png`), og.renderPng(og.ogSvg({ id, vendor: f.vendor, product: f.productOnly, name: f.name, added: f.added, ransomware: f.ransomware, cvssScore: f.cvssScore, cvssSev: f.cvssSev, epss: f.epssRaw })));
      images++;
    }
  }
  writeFileSync(path.join(dist, 'robots.txt'), `User-agent: *\nAllow: /\n${site ? `Sitemap: ${site}/sitemap.xml\n` : ''}`);
  if (site) {
    const vendors = [...new Set(ids.map((id) => slug(kev[id].vendor)))].sort();
    const products = [...new Set(ids.map((id) => `${slug(kev[id].vendor)}/${slug(kev[id].product)}`))].sort();
    const cwes = [...new Set(ids.flatMap((id) => [...(kev[id].cwes ?? []), ...(nvd[id]?.cwes ?? [])]).filter((c) => /^CWE-\d{1,5}$/.test(c)))].sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)));
    const lastmod = String(manifest.generated_at ?? '').slice(0, 10) || null;
    const cveDates = Object.fromEntries(ids.map((id) => [id, (nvd[id]?.modified ?? '').slice(0, 10) || kev[id].added]));
    writeFileSync(path.join(dist, 'sitemap.xml'), sitemap(site, ids, { lastmod, vendors, products, cwes, cveDates }));
    writeFileSync(path.join(dist, 'llms.txt'), llmsTxt(site, { kev: ids.length }));
    const shell = withJsonLd(withShellSocial(template, site), datasetJsonLd(site, manifest));
    writeFileSync(path.join(dist, 'index.html'), shell);
    updateServiceWorkerHash(dist, 'index.html', shell);
  }
  console.log(`prerender: ${ids.length} CVE pages and badges, robots.txt${site ? `, sitemap.xml, llms.txt, JSON-LD, ${images} preview images` : ' (no SITE_URL: no sitemap or canonical URLs)'}`);
  return { pages: ids.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  run(path.resolve(process.argv[2] ?? path.join(here, '..', 'dist', 'web', 'browser')), process.env.SITE_URL);
}
