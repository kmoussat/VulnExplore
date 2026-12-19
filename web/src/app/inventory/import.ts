import { parseCpe } from '../shared/format';
import { tr } from '../i18n/tr';

/**
 * Parsers for software inventories: CycloneDX JSON, SPDX JSON, npm package-lock.json and pinned requirements.txt.
 * Files are untrusted input: parsed with JSON.parse only (nothing is executed), size- and count-limited, and every
 * string is stripped of control characters and length-limited before it reaches the inventory.
 */
export interface ImportedItem {
  vendor: string;
  product: string;
  version: string;
}

export interface ImportResult {
  format: 'CycloneDX' | 'SPDX' | 'npm package-lock' | 'requirements.txt' | 'npm ls' | 'apt list' | 'brew list' | 'CPE list';
  items: ImportedItem[];
  /** entries that could not be used (no name, over-long fields, unpinned version ranges are NOT counted here) */
  skipped: number;
  warnings: string[];
}

export class ImportError extends Error {}

export const MAX_FILE_BYTES = 20 * 1024 * 1024;
export const MAX_COMPONENTS = 20_000;
const MAX_LEN = 100;

// Built from a string so the source file holds no raw control or line-separator characters.
const CONTROL = new RegExp('[\\u0000-\\u001f\\u007f\\u2028\\u2029]', 'g');

function str(v: unknown): string {
  return typeof v === 'string' ? v.replace(CONTROL, '').trim() : '';
}

function unique(items: ImportedItem[]): ImportedItem[] {
  const seen = new Set<string>();
  return items.filter((i) => {
    const k = `${i.vendor}\u0000${i.product}\u0000${i.version}`.toLowerCase();
    return seen.has(k) ? false : (seen.add(k), true);
  });
}

/** Normalise one candidate; null when unusable. */
function make(vendor: unknown, product: unknown, version: unknown): ImportedItem | null {
  const v = str(vendor);
  const p = str(product);
  const ver = str(version);
  if (!p || [v, p, ver].some((s) => s.length > MAX_LEN)) return null;
  return { vendor: v, product: p, version: ver === 'NOASSERTION' || ver === 'NONE' ? '' : ver };
}

function finish(format: ImportResult['format'], candidates: (ImportedItem | null)[], warnings: string[] = []): ImportResult {
  const good = candidates.filter((c): c is ImportedItem => c !== null);
  const items = unique(good);
  if (items.length === 0) throw new ImportError(`No usable products were found in this ${format} file.`);
  if (items.length > MAX_COMPONENTS) throw new ImportError(`This file lists ${items.length} distinct products; the limit is ${MAX_COMPONENTS}.`);
  return { format, items, skipped: candidates.length - good.length, warnings };
}

/** A CPE 2.3 name gives an exact vendor and product, which is far better than guessing from a package name. */
function fromCpe(cpe: unknown, version: unknown): ImportedItem | null {
  const p = typeof cpe === 'string' ? parseCpe(cpe) : null;
  if (!p) return null;
  return make(p.vendor, p.product, str(version) || (p.version !== '*' && p.version !== '-' ? p.version : ''));
}

function cycloneDx(doc: Record<string, unknown>): ImportResult {
  const comps = Array.isArray(doc['components']) ? (doc['components'] as Record<string, unknown>[]) : [];
  if (comps.length > MAX_COMPONENTS * 2) throw new ImportError(tr('This file has too many components.'));
  const out = comps.map((c) => (c && typeof c === 'object' ? fromCpe(c['cpe'], c['version']) ?? make('', c['name'], c['version']) : null));
  return finish('CycloneDX', out);
}

function spdx(doc: Record<string, unknown>): ImportResult {
  const pkgs = Array.isArray(doc['packages']) ? (doc['packages'] as Record<string, unknown>[]) : [];
  if (pkgs.length > MAX_COMPONENTS * 2) throw new ImportError(tr('This file has too many packages.'));
  const out = pkgs.map((p) => {
    if (!p || typeof p !== 'object') return null;
    const refs = Array.isArray(p['externalRefs']) ? (p['externalRefs'] as Record<string, unknown>[]) : [];
    const cpeRef = refs.find((r) => r && r['referenceType'] === 'cpe23Type');
    return fromCpe(cpeRef?.['referenceLocator'], p['versionInfo']) ?? make('', p['name'], p['versionInfo']);
  });
  return finish('SPDX', out);
}

/** "node_modules/@scope/name" or "a/node_modules/b" -> the package name after the last node_modules/. */
function npmNameFromPath(path: string): string {
  const i = path.lastIndexOf('node_modules/');
  return i === -1 ? '' : path.slice(i + 'node_modules/'.length);
}

function npmProduct(name: string): ImportedItem | null {
  // NVD names npm packages by their bare name; a scope (@angular/core) is dropped and left for matching to ignore.
  const bare = name.startsWith('@') ? name.slice(name.indexOf('/') + 1) : name;
  return { vendor: '', product: bare, version: '' };
}

function npmLock(doc: Record<string, unknown>): ImportResult {
  const out: (ImportedItem | null)[] = [];
  const packages = doc['packages'];
  if (packages && typeof packages === 'object') {
    for (const [path, v] of Object.entries(packages as Record<string, Record<string, unknown>>)) {
      if (path === '' || !v || typeof v !== 'object') continue; // "" is the project itself
      const name = str(v['name']) || npmNameFromPath(path);
      const p = name ? npmProduct(name) : null;
      out.push(p ? make('', p.product, v['version']) : null);
    }
  } else if (doc['dependencies'] && typeof doc['dependencies'] === 'object') {
    const walk = (deps: Record<string, Record<string, unknown>>, depth: number) => {
      if (depth > 50) return;
      for (const [name, v] of Object.entries(deps)) {
        if (!v || typeof v !== 'object') continue;
        const p = npmProduct(name);
        out.push(p ? make('', p.product, v['version']) : null);
        if (v['dependencies'] && typeof v['dependencies'] === 'object') walk(v['dependencies'] as Record<string, Record<string, unknown>>, depth + 1);
        if (out.length > MAX_COMPONENTS * 2) throw new ImportError(tr('This file has too many packages.'));
      }
    };
    walk(doc['dependencies'] as Record<string, Record<string, unknown>>, 0);
  }
  return finish('npm package-lock', out);
}

function requirements(text: string): ImportResult {
  const out: (ImportedItem | null)[] = [];
  let unpinned = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#') || line.startsWith('-') || /^(https?|git\+|file:)/i.test(line)) continue;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:===?|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)?/.exec(line);
    if (!m) {
      out.push(null);
      continue;
    }
    const pinned = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*===?\s*[A-Za-z0-9]/.test(line);
    if (!pinned) unpinned++;
    out.push(make('', m[1], pinned ? m[2] : ''));
  }
  const warnings = unpinned ? [`${unpinned} entries have no pinned version (==), so every vulnerability for that package name is shown as possible.`] : [];
  return finish('requirements.txt', out, warnings);
}

const lines = (text: string): string[] => text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
const mostly = (ls: string[], re: RegExp, share = 0.6): boolean => {
  const sample = ls.slice(0, 60);
  return sample.length > 0 && sample.filter((l) => re.test(l)).length / sample.length >= share;
};

/** One CPE 2.3 name per line (as exported by many scanners): vendor, product and version are read from the name. */
const CPE_LINE = /^cpe:2\.3:[aoh]:/i;
function cpeList(ls: string[]): ImportResult {
  const out = ls.map((l) => {
    const p = parseCpe(l);
    return p ? make(p.vendor, p.product, p.version === '*' || p.version === '-' ? '' : p.version) : null;
  });
  return finish('CPE list', out);
}

/** `npm ls` / `npm ls --all` output: tree lines ending in name@version. */
const NPM_LS = /^[\s│|]*[├└+`\\]?[─\-]*[┬─\-]*\s*((?:@[\w.-]+\/)?[\w.-]+)@(\d[^\s]*)/;
function npmLs(ls: string[]): ImportResult {
  const out: (ImportedItem | null)[] = [];
  for (const l of ls) {
    const m = NPM_LS.exec(l);
    if (m) out.push(make('', m[1], m[2].replace(/[,;]$/, '')));
  }
  return finish('npm ls', out);
}

/** `apt list --installed` output: `name/suite version arch [installed]`. The "Listing..." header is ignored. */
const APT = /^([a-z0-9][a-z0-9+.-]*)\/[^\s]+\s+(\S+)\s+\S+/;
function aptList(ls: string[]): ImportResult {
  const out: (ImportedItem | null)[] = [];
  for (const l of ls) {
    if (/^Listing/i.test(l) || /^WARNING/i.test(l)) continue;
    const m = APT.exec(l);
    // Debian versions carry an epoch ("1:") and a packaging suffix ("-3ubuntu1"): keep the upstream part
    out.push(m ? make('', m[1], m[2].replace(/^\d+:/, '').replace(/[-~].*$/, '').replace(/\+(dfsg|ds|git|really).*$/i, '')) : null);
  }
  return finish('apt list', out);
}

/** `brew list --versions` output: `name 1.2.3` (several versions allowed; the first is used). */
const BREW = /^([A-Za-z0-9@][A-Za-z0-9@._+-]*)\s+(\d[\w.+_-]*)(?:\s+\d[\w.+_-]*)*$/;
function brewList(ls: string[]): ImportResult {
  const out: (ImportedItem | null)[] = [];
  for (const l of ls) {
    const m = BREW.exec(l);
    out.push(m ? make('', m[1], m[2]) : null);
  }
  return finish('brew list', out);
}

export function parseInventory(text: string): ImportResult {
  if (text.length > MAX_FILE_BYTES) throw new ImportError('This file is larger than 20 MB.');
  const trimmed = text.replace(/^\ufeff/, '').trim();
  if (!trimmed) throw new ImportError(tr('The file is empty.'));
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let doc: unknown;
    try {
      doc = JSON.parse(trimmed);
    } catch {
      throw new ImportError('This looks like JSON but could not be parsed.');
    }
    if (doc && typeof doc === 'object' && !Array.isArray(doc)) {
      const d = doc as Record<string, unknown>;
      if (d['bomFormat'] === 'CycloneDX') return cycloneDx(d);
      if (typeof d['spdxVersion'] === 'string') return spdx(d);
      if (d['lockfileVersion'] !== undefined || (d['packages'] && !d['spdxVersion']) || d['dependencies']) return npmLock(d);
    }
    throw new ImportError('Unrecognised JSON. Supported: CycloneDX, SPDX and npm package-lock.json.');
  }
  const ls = lines(trimmed);
  if (mostly(ls, CPE_LINE)) return cpeList(ls);
  if (mostly(ls.filter((l) => /@\d/.test(l) || /^[\w.-]+@/.test(l)), NPM_LS, 0.8) && ls.some((l) => NPM_LS.test(l)) && ls.filter((l) => NPM_LS.test(l)).length >= Math.max(1, ls.length * 0.5)) return npmLs(ls);
  if (mostly(ls.filter((l) => !/^Listing/i.test(l)), APT)) return aptList(ls);
  if (!/==/.test(trimmed) && mostly(ls, BREW, 0.8)) return brewList(ls);
  return requirements(trimmed);
}
