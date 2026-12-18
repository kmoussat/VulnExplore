#!/usr/bin/env node
/**
 * One-off, repeatable codemod: wraps the visible English text of Angular templates in the `t` pipe.
 *   text            ->  {{ 'text' | t }}
 *   text {{ a }} b  ->  {{ 'text {0} b' | t: [(a)] }}
 *   placeholder="x" ->  [placeholder]="'x' | t"   (also aria-label, title, alt)
 * Skips code, kbd, pre, style, script, text without letters, and anything already wrapped, so it is safe to run again.
 * Usage: node wrap-templates.mjs <web/src/app> [--write]
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { parseTemplate } = await import(path.resolve(process.argv[2], '../../node_modules/@angular/compiler/fesm2022/compiler.mjs'));
const root = path.resolve(process.argv[2]);
const WRITE = process.argv.includes('--write');
const SKIP_ELEMENTS = new Set(['code', 'kbd', 'pre', 'style', 'script', 'svg']);
const ATTRS = { placeholder: '[placeholder]', 'aria-label': '[attr.aria-label]', title: '[attr.title]', alt: '[attr.alt]' };
const ENTITIES = { '&nbsp;': ' ', '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'", '&apos;': "'", '&mdash;': '—', '&ndash;': '–', '&hellip;': '…', '&rarr;': '→', '&times;': '×', '&middot;': '·' };
const decode = (s) => s.replace(/&[a-z]+;|&#\d+;/gi, (m) => ENTITIES[m] ?? m);
const hasLetter = (s) => /\p{L}/u.test(s);
const q = (s) => `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
const kind = (n) => n.constructor.name.replace(/\$\d+$/, '');
const norm = (s) => s.replace(/\s+/g, ' ').trim();

function files(d, out = []) {
  for (const f of fs.readdirSync(d)) {
    const p = path.join(d, f);
    if (fs.statSync(p).isDirectory()) files(p, out);
    else if (p.endsWith('.html')) out.push(p);
  }
  return out;
}

function collect(src, file) {
  const { nodes, errors } = parseTemplate(src, file, { preserveWhitespaces: true });
  if (errors?.length) throw new Error(`${file}: ${errors[0].msg}`);
  const edits = [];
  const visit = (list) => {
    for (const n of list ?? []) {
      const k = kind(n);
      if (k === 'Element') {
        if (SKIP_ELEMENTS.has(n.name)) continue;
        for (const a of n.attributes ?? []) {
          if (ATTRS[a.name] && hasLetter(a.value) && !/^\s*\{\{/.test(a.value)) {
            edits.push({ start: a.sourceSpan.start.offset, end: a.sourceSpan.end.offset, text: `${ATTRS[a.name]}="${q(norm(decode(a.value)))} | t"` });
          }
        }
        visit(n.children);
      } else if (k === 'Text') {
        const raw = src.slice(n.sourceSpan.start.offset, n.sourceSpan.end.offset);
        const key = norm(decode(raw));
        if (!hasLetter(key)) continue;
        const lead = raw.match(/^\s*/)[0], trail = raw.match(/\s*$/)[0];
        edits.push({ start: n.sourceSpan.start.offset, end: n.sourceSpan.end.offset, text: `${lead}{{ ${q(key)} | t }}${trail}` });
      } else if (k === 'BoundText') {
        const raw = src.slice(n.sourceSpan.start.offset, n.sourceSpan.end.offset);
        if (/\|\s*t\b/.test(raw)) continue; // already wrapped
        const args = [];
        const msgText = raw.replace(/\{\{([\s\S]*?)\}\}/g, (_, e) => { args.push(`(${e.trim()})`); return `{${args.length - 1}}`; });
        const key = norm(decode(msgText));
        if (!hasLetter(key.replace(/\{\d+\}/g, ''))) continue;
        const lead = raw.match(/^\s*/)[0], trail = raw.match(/\s*$/)[0];
        edits.push({ start: n.sourceSpan.start.offset, end: n.sourceSpan.end.offset, text: `${lead}{{ ${q(key)} | t: [${args.join(', ')}] }}${trail}` });
      } else {
        for (const prop of ['children', 'branches', 'cases', 'groups', 'empty', 'placeholder', 'loading', 'error', 'defaultCase']) {
          const v = n[prop];
          if (v) visit(Array.isArray(v) ? v : [v]);
        }
      }
    }
  };
  visit(nodes);
  return edits;
}

let total = 0;
for (const f of files(root)) {
  const src = fs.readFileSync(f, 'utf8');
  const edits = collect(src, f).sort((a, b) => b.start - a.start);
  if (!edits.length) continue;
  let out = src;
  for (const e of edits) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  total += edits.length;
  console.log(`${path.relative(root, f)}: ${edits.length} strings`);
  if (WRITE) {
    fs.writeFileSync(f, out);
    // make the pipe available to the component that owns this template
    const ts = f.replace(/\.html$/, '.ts');
    if (fs.existsSync(ts)) {
      let t = fs.readFileSync(ts, 'utf8');
      if (!/\bTPipe\b/.test(t)) {
        const rel = path.relative(path.dirname(ts), path.join(root, 'i18n', 't.pipe')).replace(/\\/g, '/');
        t = t.replace(/(\nimport [^\n]+\n)(?!import)/, `$1import { TPipe } from '${rel.startsWith('.') ? rel : './' + rel}';\n`);
        t = /imports:\s*\[/.test(t) ? t.replace(/imports:\s*\[/, 'imports: [TPipe, ') : t.replace(/@Component\(\{/, '@Component({\n  imports: [TPipe],');
        fs.writeFileSync(ts, t);
      }
    }
  }
}
console.log(`${total} strings ${WRITE ? 'wrapped' : 'would be wrapped (dry run; add --write)'}`);
