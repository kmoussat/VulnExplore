#!/usr/bin/env node
/**
 * Checks every catalog in web/public/i18n/<code>.json against web/i18n/keys.json and writes web/public/i18n/index.json.
 * A catalog may be partial (missing keys fall back to English). It must not be wrong: unknown keys, changed {0} placeholders,
 * markup that is not in the source, or over-long messages fail the check.
 * Usage: node validate.mjs <web dir> [--write-index] [--prune] [--only <code>]
 */
import fs from 'node:fs';
import path from 'node:path';

const web = path.resolve(process.argv[2] ?? '../../web');
const keys = JSON.parse(fs.readFileSync(path.join(web, 'i18n', 'keys.json'), 'utf8'));
const dir = path.join(web, 'public', 'i18n');
const META = JSON.parse(fs.readFileSync(path.join(web, 'i18n', 'languages.json'), 'utf8'));
const placeholders = (s) => (s.match(/\{\d+\}/g) ?? []).sort().join(',');
let problems = 0;
const index = [];
const only = process.argv.includes('--only') ? process.argv[process.argv.indexOf('--only') + 1] : null;
for (const f of fs.readdirSync(dir).filter((x) => /^[a-zA-Z-]+\.json$/.test(x) && x !== 'index.json' && (!only || x === only + '.json')).sort()) {
  const code = f.replace('.json', '');
  let cat = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
  if (process.argv.includes('--prune')) {
    // drop entries whose English source no longer exists (a string was removed or reworded)
    const kept = Object.fromEntries(Object.entries(cat).filter(([k]) => keys.includes(k)));
    if (Object.keys(kept).length !== Object.keys(cat).length) {
      console.log(`   pruned ${Object.keys(cat).length - Object.keys(kept).length} stale entries from ${f}`);
      fs.writeFileSync(path.join(dir, f), JSON.stringify(kept, null, 1) + '\n');
      cat = kept;
    }
  }
  const meta = META[code];
  const bad = [];
  if (!meta) bad.push('not listed in web/i18n/languages.json');
  let done = 0;
  for (const [k, v] of Object.entries(cat)) {
    if (typeof v !== 'string') { bad.push(`${k}: value is not text`); continue; }
    if (!keys.includes(k)) { bad.push(`unknown key: ${k.slice(0, 60)}`); continue; }
    if (placeholders(k) !== placeholders(v)) bad.push(`placeholders differ: ${k.slice(0, 50)} -> ${v.slice(0, 50)}`);
    if (/[<>]/.test(v) && !/[<>]/.test(k)) bad.push(`markup added: ${v.slice(0, 50)}`);
    if (v.length > Math.max(200, k.length * 4)) bad.push(`suspiciously long: ${v.slice(0, 50)}`);
    if (!v.trim()) bad.push(`empty: ${k.slice(0, 50)}`);
    done++;
  }
  const coverage = done / keys.length;
  console.log(`${code.padEnd(8)} ${String(done).padStart(5)} / ${keys.length}  (${(coverage * 100).toFixed(0)}%)  ${bad.length ? bad.length + ' problem(s)' : 'ok'}`);
  for (const b of bad.slice(0, 8)) console.log('   ', b);
  problems += bad.length;
  if (meta) index.push({ code, name: meta.name, native: meta.native, dir: meta.dir, coverage: Math.round(coverage * 100) / 100 });
}
if (process.argv.includes('--write-index')) {
  fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index.sort((a, b) => a.name.localeCompare(b.name)), null, 1) + '\n');
  console.log(`index.json: ${index.length} languages`);
}
process.exit(problems ? 1 : 0);
