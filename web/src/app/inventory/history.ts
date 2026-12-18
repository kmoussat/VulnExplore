/** Which CVEs matched the stack at the last visit, kept in this browser, so the page can say what changed. */
const KEY = 've-stack-snapshot-v1';

export interface Snapshot {
  at: string;
  ids: string[];
}

export function loadSnapshot(): Snapshot | null {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? 'null') as Snapshot | null;
    return raw && typeof raw.at === 'string' && Array.isArray(raw.ids) && raw.ids.every((x) => typeof x === 'string') ? { at: raw.at.slice(0, 10), ids: raw.ids.slice(0, 5000) } : null;
  } catch {
    return null;
  }
}

export function saveSnapshot(s: Snapshot): void {
  try {
    localStorage.setItem(KEY, JSON.stringify({ at: s.at, ids: s.ids.slice(0, 5000) }));
  } catch {
    /* ignored */
  }
}

export function diffSnapshot(prev: Snapshot | null, ids: string[]): { appeared: string[]; gone: string[] } | null {
  if (!prev) return null;
  const before = new Set(prev.ids);
  const now = new Set(ids);
  return { appeared: ids.filter((i) => !before.has(i)).sort(), gone: prev.ids.filter((i) => !now.has(i)).sort() };
}
