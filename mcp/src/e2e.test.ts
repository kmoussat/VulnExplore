import assert from 'node:assert/strict';
import { ChildProcessWithoutNullStreams, spawn } from 'node:child_process';
import { after, before, test } from 'node:test';
import { writeDataDir } from './fixtures';

let dir: string;
let proc: ChildProcessWithoutNullStreams;
let buf = '';
const waiting = new Map<number, (m: any) => void>();
let nextId = 1;

function send(obj: unknown) {
  proc.stdin.write(JSON.stringify(obj) + '\n');
}
function call(method: string, params?: unknown): Promise<any> {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    waiting.set(id, resolve);
    setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 10_000).unref();
    send({ jsonrpc: '2.0', id, method, params });
  });
}

before(async () => {
  dir = await writeDataDir();
  proc = spawn(process.execPath, ['dist/server.mjs', '--data', dir], { stdio: ['pipe', 'pipe', 'pipe'] });
  proc.stdout.on('data', (d: Buffer) => {
    buf += d.toString();
    let i;
    while ((i = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      const msg = JSON.parse(line); // every stdout line must be valid JSON: stdout is protocol-only
      if (typeof msg.id === 'number') waiting.get(msg.id)?.(msg);
      else lines.push(msg);
    }
  });
});
const lines: any[] = [];
after(() => {
  proc.stdin.end();
  proc.kill();
});

test('initialize negotiates the version and advertises tools only', async () => {
  const r = await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
  assert.equal(r.result.protocolVersion, '2025-06-18');
  assert.deepEqual(Object.keys(r.result.capabilities), ['tools']);
  assert.equal(r.result.serverInfo.name, 'vulnexplore');
  assert.match(r.result.instructions, /third-party text/);
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const old = await call('initialize', { protocolVersion: '2024-11-05' });
  assert.equal(old.result.protocolVersion, '2024-11-05');
  const future = await call('initialize', { protocolVersion: '2099-01-01' });
  assert.equal(future.result.protocolVersion, '2025-06-18'); // answers with a version it supports
});

test('tools/list exposes the four read-only tools', async () => {
  const r = await call('tools/list');
  assert.deepEqual(r.result.tools.map((t: any) => t.name).sort(), ['check_stack', 'data_status', 'get_cve', 'search_known_exploited']);
});

test('tools/call works end to end against data read from disk', async () => {
  const r = await call('tools/call', { name: 'get_cve', arguments: { id: 'CVE-2021-44228' } });
  assert.equal(r.result.isError, false);
  const text = JSON.parse(r.result.content[0].text);
  assert.equal(text.vendor, 'Apache');
  assert.deepEqual(r.result.structuredContent.id, 'CVE-2021-44228');
  const s = await call('tools/call', { name: 'check_stack', arguments: { products: [{ vendor: 'fortinet', product: 'fortios', version: '6.0.3' }] } });
  assert.equal(JSON.parse(s.result.content[0].text).total_matches, 1);
});

test('tool input errors are tool results with isError, not protocol errors', async () => {
  const r = await call('tools/call', { name: 'get_cve', arguments: { id: 'nope' } });
  assert.equal(r.error, undefined);
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /not a CVE id/);
});

test('protocol errors: unknown method, unknown tool, bad arguments, ping', async () => {
  assert.equal((await call('resources/list')).error.code, -32601);
  assert.equal((await call('tools/call', { name: 'rm_rf' })).error.code, -32602);
  assert.equal((await call('tools/call', { name: 'get_cve', arguments: [1] })).error.code, -32602);
  assert.deepEqual((await call('ping')).result, {});
});

test('malformed input never crashes the server or pollutes stdout', async () => {
  proc.stdin.write('this is not json\n');
  proc.stdin.write('[]\n');
  proc.stdin.write('{"jsonrpc":"1.0","id":9001,"method":"ping"}\n');
  proc.stdin.write('\n');
  const r = await call('ping'); // still alive and answering
  assert.deepEqual(r.result, {});
  const errors = lines.filter((m) => m.error);
  assert.ok(errors.some((m) => m.error.code === -32700));
  assert.ok(errors.some((m) => m.error.code === -32600));
});

test('missing data directory yields a clear tool error and the server keeps running', async () => {
  const p = spawn(process.execPath, ['dist/server.mjs', '--data', dir + '-missing'], { stdio: ['pipe', 'pipe', 'pipe'] });
  const out: string[] = [];
  p.stdout.on('data', (d: Buffer) => out.push(d.toString()));
  p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'data_status', arguments: {} } }) + '\n');
  await new Promise((r) => setTimeout(r, 1500));
  p.stdin.end();
  await new Promise((r) => p.on('close', r));
  const msg = JSON.parse(out.join('').split('\n')[0]);
  assert.equal(msg.result.isError, true);
  assert.match(msg.result.content[0].text, /could not be loaded/);
});

test('refuses to start without a data location', async () => {
  const p = spawn(process.execPath, ['dist/server.mjs'], { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, VULNEXPLORE_DATA: '' } });
  const code = await new Promise((r) => p.on('close', r));
  assert.equal(code, 2);
});
