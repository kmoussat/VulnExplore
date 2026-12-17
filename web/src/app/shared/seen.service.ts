import { Injectable, signal } from '@angular/core';

const LOCAL = 've-seen-v1'; // newest KEV "added" date the user has been shown, across visits
const SESSION = 've-seen-session-v1'; // baseline for this tab, so a reload keeps the "new" markers

function get(store: () => Storage, key: string): string | null {
  try {
    const v = store().getItem(key);
    return v && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null;
  } catch {
    return null;
  }
}
function put(store: () => Storage, key: string, value: string): void {
  try {
    store().setItem(key, value);
  } catch {
    /* storage blocked: the markers just do not persist */
  }
}

/** Remembers what the user has already seen, in this browser only, to flag CVEs added since the last visit. */
@Injectable({ providedIn: 'root' })
export class SeenService {
  /** Entries added after this date are new. Null on a first visit (nothing is flagged). */
  readonly baseline = signal<string | null>(get(() => sessionStorage, SESSION) ?? get(() => localStorage, LOCAL));

  constructor() {
    const b = this.baseline();
    if (b) put(() => sessionStorage, SESSION, b);
  }

  isNew(added: string): boolean {
    const b = this.baseline();
    return b !== null && added > b;
  }

  /** Call once the data is loaded: remembers the newest date for the next visit (the in-tab baseline is unchanged). */
  record(maxAdded: string): void {
    const stored = get(() => localStorage, LOCAL);
    if (!stored || maxAdded > stored) put(() => localStorage, LOCAL, maxAdded);
    if (this.baseline() === null) put(() => sessionStorage, SESSION, ''); // first visit: no baseline this session
  }

  /** "Mark all as seen": nothing is new any more, now and on the next visit. */
  markAllSeen(maxAdded: string): void {
    this.baseline.set(maxAdded);
    put(() => sessionStorage, SESSION, maxAdded);
    put(() => localStorage, LOCAL, maxAdded);
  }
}
