import { readFile } from 'node:fs/promises';
import path from 'node:path';

/** Where the published data files come from: a local directory or an https origin serving /data/v1. */
export interface DataSource {
  readonly description: string;
  read(relative: string): Promise<unknown>;
}

const SAFE_PATH = /^[A-Za-z0-9_./-]+$/;
const MAX_BYTES = 100 * 1024 * 1024;

function checkRelative(rel: string): string {
  if (!SAFE_PATH.test(rel) || rel.includes('..') || rel.startsWith('/')) throw new Error(`refusing unsafe data path: ${rel}`);
  return rel;
}

export class FsSource implements DataSource {
  readonly description: string;
  constructor(private readonly root: string) {
    this.description = `local directory ${path.basename(root) || root}`;
  }
  async read(relative: string): Promise<unknown> {
    const file = path.join(this.root, checkRelative(relative));
    return JSON.parse(await readFile(file, 'utf8'));
  }
}

export class HttpSource implements DataSource {
  readonly description: string;
  private readonly base: string;
  constructor(base: string, private readonly fetchImpl: typeof fetch = fetch) {
    const u = new URL(base);
    if (u.protocol !== 'https:') throw new Error('data URL must be https');
    if (u.username || u.password || u.search || u.hash) throw new Error('data URL must be a plain https address');
    this.base = u.toString().replace(/\/$/, '');
    this.description = `${u.origin} (https)`;
  }
  async read(relative: string): Promise<unknown> {
    const url = `${this.base}/${checkRelative(relative)}`;
    const res = await this.fetchImpl(url, { signal: AbortSignal.timeout(30_000), headers: { accept: 'application/json' }, redirect: 'error' });
    if (!res.ok) throw new Error(`${relative}: HTTP ${res.status}`);
    const len = Number(res.headers.get('content-length') ?? 0);
    if (len > MAX_BYTES) throw new Error(`${relative}: too large`);
    const text = await res.text();
    if (text.length > MAX_BYTES) throw new Error(`${relative}: too large`);
    return JSON.parse(text);
  }
}

/** Accepts an https URL or a directory path (the data/v1 folder produced by the pipeline). */
export function sourceFrom(spec: string): DataSource {
  return /^https?:\/\//i.test(spec) ? new HttpSource(spec) : new FsSource(path.resolve(spec));
}
