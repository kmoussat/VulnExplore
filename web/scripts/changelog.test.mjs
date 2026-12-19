import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseChangelog } from './changelog.mjs';

test('reads days and bullets, ignoring everything else', () => {
  const d = parseChangelog('# Changelog\n\nintro text\n\n## 2026-12-19\n- one\n- two\nnot a bullet\n\n## 2026-12-18\n- three\n');
  assert.deepEqual(d, [{ date: '2026-12-19', items: ['one', 'two'] }, { date: '2026-12-18', items: ['three'] }]);
});

test('refuses bad dates, empty days and wrong order', () => {
  assert.throws(() => parseChangelog('## yesterday\n- x'), /bad date/);
  assert.throws(() => parseChangelog('## 2026-13-45\n- x'), /bad date/);
  assert.throws(() => parseChangelog('## 2026-12-19\n## 2026-12-18\n- x'), /no entries/);
  assert.throws(() => parseChangelog('## 2026-12-18\n- a\n## 2026-12-19\n- b'), /must be older/);
});

test('bullets are flattened and clipped; markup stays text', () => {
  const d = parseChangelog('## 2026-12-19\n- <script>x</script>\u0000 ' + 'a'.repeat(600));
  assert.ok(d[0].items[0].startsWith('<script>x</script>'));
  assert.equal(d[0].items[0].length, 400);
  assert.ok(!d[0].items[0].includes('\u0000'));
});

test('the real changelog parses', async () => {
  const { readFileSync } = await import('node:fs');
  const d = parseChangelog(readFileSync(new URL('../../docs/CHANGELOG.md', import.meta.url), 'utf8'));
  assert.ok(d.length >= 3);
});
