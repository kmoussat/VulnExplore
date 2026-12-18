#!/usr/bin/env node
/**
 * Collects every English source string the interface can show and writes web/i18n/keys.json (sorted).
 * Sources: `'text' | t` in templates, `tr('text')` and `msg('text')` in TypeScript, and the data tables whose labels are shown
 * through the `t` pipe (CVSS metric definitions, palettes, CWE names, state labels, a few fixed words).
 * Usage: node extract.mjs <web dir> [--check]   (--check exits 1 when keys.json is out of date)
 */
import fs from 'node:fs';
import path from 'node:path';

const web = path.resolve(process.argv[2] ?? '../../web');
const CHECK = process.argv.includes('--check');
const app = path.join(web, 'src', 'app');
const keys = new Set();
const unq = (s) => s.replace(/\\(.)/g, '$1');

function walk(d, out = []) {
  for (const f of fs.readdirSync(d)) {
    const p = path.join(d, f);
    if (fs.statSync(p).isDirectory()) walk(p, out);
    else if (/\.(html|ts)$/.test(p) && !/\.spec\.ts$/.test(p)) out.push(p);
  }
  return out;
}

for (const f of walk(app)) {
  const s = fs.readFileSync(f, 'utf8');
  if (f.endsWith('.html') || f.endsWith('.ts')) for (const m of s.matchAll(/'((?:[^'\\\n]|\\.)*)'\s*\|\s*t\b/g)) keys.add(unq(m[1]));
  if (f.endsWith('.ts')) {
    for (const m of s.matchAll(/\b(?:tr|msg)\(\s*'((?:[^'\\\n]|\\.)*)'/g)) keys.add(unq(m[1]));
    for (const m of s.matchAll(/\b(?:tr|msg)\(\s*"((?:[^"\\\n]|\\.)*)"/g)) keys.add(unq(m[1]));
  }
}

const read = (rel) => fs.readFileSync(path.join(app, rel), 'utf8');
// CVSS 3 definitions: name, help, label, title fields
for (const m of read('cvss/v3.ts').matchAll(/\b(?:name|help|label|title): '((?:[^'\\]|\\.)*)'/g)) keys.add(unq(m[1]));
// CVSS 4: def('KEY', 'Name', 'Help', 'spec' or `spec`) with ${NOT_DEFINED}
{
  const s = read('cvss/v4.ts');
  const bases = [];
  for (const m of s.matchAll(/def\(\s*'[A-Z]+'\s*,\s*'((?:[^'\\]|\\.)*)'\s*,\s*'((?:[^'\\]|\\.)*)'\s*,\s*(?:'([^']*)'|`([^`]*)`)\s*\)/g)) {
    const [, name, help, q, bt] = m;
    keys.add(unq(name)); keys.add(unq(help));
    const spec = (q ?? bt).replace('${NOT_DEFINED}', 'X=Not defined');
    for (const part of spec.split(',')) keys.add(part.split('=')[1]);
    bases.push(unq(name));
  }
  // the modified-metric definitions are built from the base ones
  for (const name of bases.slice(0, 11)) keys.add('Modified ' + name.toLowerCase());
  keys.add('Override the base value for your environment.');
  keys.add('Safety'); keys.add('Not defined');
}
for (const m of read('preferences.ts').matchAll(/\b(?:name|blurb): '((?:[^'\\]|\\.)*)'/g)) keys.add(unq(m[1]));
for (const m of read('settings/settings.ts').matchAll(/label: '((?:[^'\\]|\\.)*)'/g)) keys.add(unq(m[1]));
for (const m of read('shared/cwe-names.ts').matchAll(/'CWE-\d+': '((?:[^'\\]|\\.)*)'/g)) keys.add(unq(m[1]));
{
  const s = read('recent/recent-model.ts');
  const block = s.match(/STATE_LABEL[^{]*\{([^}]*)\}/);
  for (const m of (block?.[1] ?? '').matchAll(/: '((?:[^'\\]|\\.)*)'/g)) keys.add(unq(m[1]));
}
// words that are composed at run time
for (const w of ['None', 'Low', 'Medium', 'High', 'Critical', 'Unrated', 'system', 'light', 'dark', 'known', 'unknown', 'Primary', 'Affects listed version', 'Version not given']) keys.add(w);

const sorted = [...keys].filter((k) => k && /\p{L}/u.test(k)).sort((a, b) => a.localeCompare(b, 'en'));
const out = path.join(web, 'i18n', 'keys.json');
const text = JSON.stringify(sorted, null, 1) + '\n';
if (CHECK) {
  const cur = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
  if (cur !== text) {
    console.error(`i18n/keys.json is out of date (${sorted.length} strings in the code). Run: node tools/i18n/extract.mjs web`);
    process.exit(1);
  }
  console.log(`i18n/keys.json is up to date (${sorted.length} strings)`);
} else {
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, text);
  console.log(`${sorted.length} strings -> ${path.relative(process.cwd(), out)}`);
}
