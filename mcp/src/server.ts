#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { DatasetCache } from './dataset';
import { handleLine } from './rpc';
import { sourceFrom } from './source';

function usage(): never {
  process.stderr.write(
    'vulnexplore-mcp: read-only MCP server (stdio)\n' +
      'Usage: vulnexplore-mcp --data <directory | https URL of data/v1>\n' +
      '       (or set VULNEXPLORE_DATA). Example: --data ~/Documents/Development/VulnExplore/web/public/data/v1\n',
  );
  process.exit(2);
}

const argv = process.argv.slice(2);
const i = argv.indexOf('--data');
const spec = (i !== -1 ? argv[i + 1] : undefined) ?? process.env['VULNEXPLORE_DATA'];
if (!spec || argv.includes('--help') || argv.includes('-h')) usage();

let source;
try {
  source = sourceFrom(spec);
} catch (e) {
  process.stderr.write(`vulnexplore-mcp: ${(e as Error).message}\n`);
  process.exit(2);
}
const data = new DatasetCache(source);
data.get().catch((e: Error) => process.stderr.write(`vulnexplore-mcp: data not loadable yet: ${e.message}\n`)); // warm up; each call reports its own error

// stdout carries protocol messages only; everything else goes to stderr.
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
const pending = new Set<Promise<void>>();
rl.on('line', (line) => {
  if (!line.trim()) return;
  const p = handleLine(line, data).then((out) => {
    if (out !== null) process.stdout.write(out + '\n');
  });
  pending.add(p);
  void p.finally(() => pending.delete(p));
});
rl.on('close', () => void Promise.all(pending).then(() => process.exit(0)));
