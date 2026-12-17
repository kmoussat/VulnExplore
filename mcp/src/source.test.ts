import assert from 'node:assert/strict';
import { test } from 'node:test';
import { writeDataDir } from './fixtures';
import { FsSource, HttpSource, sourceFrom } from './source';

test('FsSource reads files and refuses paths that escape the data directory', async () => {
  const dir = await writeDataDir();
  const s = new FsSource(dir);
  assert.equal(((await s.read('manifest.json')) as any).schema, 1);
  for (const bad of ['../etc/passwd', '/etc/passwd', 'a/../../b', 'x y', 'epss/..%2f..', '']) await assert.rejects(() => s.read(bad), /unsafe/);
});

test('HttpSource accepts only plain https origins and fetches under its base path', async () => {
  for (const bad of ['http://x.example', 'ftp://x.example', 'https://u:p@x.example', 'https://x.example/?a=1', 'https://x.example/#f']) assert.throws(() => new HttpSource(bad));
  const calls: string[] = [];
  const fake = (async (url: string) => (calls.push(url), new Response(JSON.stringify({ ok: 1 }), { status: 200 }))) as unknown as typeof fetch;
  const s = new HttpSource('https://x.example/data/v1/', fake);
  assert.deepEqual(await s.read('kev.json'), { ok: 1 });
  assert.deepEqual(calls, ['https://x.example/data/v1/kev.json']);
  await assert.rejects(() => s.read('../secret'), /unsafe/);
});

test('HttpSource reports HTTP errors', async () => {
  const s = new HttpSource('https://x.example', (async () => new Response('no', { status: 404 })) as unknown as typeof fetch);
  await assert.rejects(() => s.read('kev.json'), /HTTP 404/);
});

test('sourceFrom picks the right kind', () => {
  assert.ok(sourceFrom('https://x.example') instanceof HttpSource);
  assert.ok(sourceFrom('/tmp/data') instanceof FsSource);
  assert.throws(() => sourceFrom('http://insecure.example'), /https/);
});
