#!/usr/bin/env node
/**
 * Turns docs/CHANGELOG.md into public/changelog.json for the Changelog page.
 * Format: "## YYYY-MM-DD" headings (newest first) each followed by "- text" bullets. Anything else is ignored; a malformed heading date,
 * dates out of order or a day without bullets stops the build, so the page cannot ship in a broken state.
 * Usage: node scripts/changelog.mjs [changelog.md] [out.json]
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export function parseChangelog(md) {
  const days = [];
  for (const raw of md.split(/\r?\n/)) {
    const line = raw.trim();
    const h = /^##\s+(.*)$/.exec(line);
    if (h) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(h[1]) || Number.isNaN(Date.parse(h[1]))) throw new Error(`changelog: bad date heading "${h[1]}"`);
      days.push({ date: h[1], items: [] });
    } else if (line.startsWith('- ') && days.length) {
      days.at(-1).items.push(line.slice(2).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 400));
    }
  }
  for (let i = 0; i < days.length; i++) {
    if (!days[i].items.length) throw new Error(`changelog: ${days[i].date} has no entries`);
    if (i && days[i].date >= days[i - 1].date) throw new Error(`changelog: ${days[i].date} must be older than ${days[i - 1].date}`);
  }
  return days;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const src = path.resolve(process.argv[2] ?? path.join(here, '..', '..', 'docs', 'CHANGELOG.md'));
  const out = path.resolve(process.argv[3] ?? path.join(here, '..', 'public', 'changelog.json'));
  if (!existsSync(src)) {
    console.log(`changelog: ${src} not found; skipping`);
  } else {
    const days = parseChangelog(readFileSync(src, 'utf8'));
    writeFileSync(out, JSON.stringify({ days }));
    console.log(`changelog: ${days.length} days, ${days.reduce((n, d) => n + d.items.length, 0)} entries`);
  }
}
