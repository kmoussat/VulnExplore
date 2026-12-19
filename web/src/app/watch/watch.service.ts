import { Injectable, signal } from '@angular/core';
import { KevRow } from '../data/models';
import { RecentRow } from '../recent/recent-model';

export interface WatchState {
  kev: boolean;
  /** who scored it: NVD, only a CNA, nobody, or unknown (not in the loaded data) */
  score: 'nvd' | 'cna' | 'none' | 'unknown';
  exploit: boolean;
  cwe: boolean;
}

export interface Watched {
  id: string;
  /** when the visitor started watching, YYYY-MM-DD */
  since: string;
  /** what it looked like when last seen */
  state: WatchState;
}

const KEY = 've-watch-v1';
export const MAX_WATCHED = 200;
const CVE = /^CVE-\d{4}-\d{4,}$/;

/** What the loaded data says about one CVE right now. Pure. */
export function currentState(kev: KevRow | undefined, recent: RecentRow | undefined): WatchState {
  if (kev) {
    const best = kev.cvssBest;
    return { kev: true, score: best ? (best.type === 'Primary' ? 'nvd' : 'cna') : 'none', exploit: !!kev.exploitCode, cwe: kev.allCwes.some((c) => /^CWE-\d+$/.test(c)) };
  }
  if (recent) return { kev: false, score: recent.state, exploit: false, cwe: recent.rec.cwes.some((c) => /^CWE-\d+$/.test(c)) || !!recent.inf?.cwe };
  return { kev: false, score: 'unknown', exploit: false, cwe: false };
}

/** English sentences (translated when shown) for what changed between two states. Unknown current data never counts as a change. */
export function changesBetween(prev: WatchState, cur: WatchState): string[] {
  const out: string[] = [];
  if (!prev.kev && cur.kev) out.push('Added to the CISA known exploited catalog');
  if (cur.score !== 'unknown' && prev.score !== 'nvd' && cur.score === 'nvd') out.push('Now scored by NVD');
  else if (cur.score === 'cna' && (prev.score === 'none' || prev.score === 'unknown')) out.push('Now scored by its CNA');
  if (!prev.exploit && cur.exploit) out.push('Public exploit code appeared');
  if (!prev.cwe && cur.cwe) out.push('A weakness type (CWE) was listed');
  return out;
}

function clean(v: unknown): Watched | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as { id?: unknown; since?: unknown; state?: Record<string, unknown> };
  if (typeof o.id !== 'string' || !CVE.test(o.id) || typeof o.since !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(o.since) || !o.state || typeof o.state !== 'object') return null;
  const s = o.state;
  const score = s['score'] === 'nvd' || s['score'] === 'cna' || s['score'] === 'none' ? s['score'] : 'unknown';
  return { id: o.id, since: o.since, state: { kev: s['kev'] === true, score, exploit: s['exploit'] === true, cwe: s['cwe'] === true } };
}

function load(): Watched[] {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? '[]');
    return Array.isArray(raw) ? raw.map(clean).filter((w): w is Watched => w !== null).slice(0, MAX_WATCHED) : [];
  } catch {
    return [];
  }
}

/** CVEs the visitor follows, kept in this browser only. */
@Injectable({ providedIn: 'root' })
export class WatchService {
  readonly items = signal<Watched[]>(load());

  private persist(): void {
    try {
      localStorage.setItem(KEY, JSON.stringify(this.items()));
    } catch {
      /* storage blocked: the list lasts for this session */
    }
  }

  has(id: string): boolean {
    return this.items().some((w) => w.id === id);
  }

  add(id: string, state: WatchState, now: string): boolean {
    if (!CVE.test(id) || this.has(id) || this.items().length >= MAX_WATCHED) return false;
    this.items.set([...this.items(), { id, since: now, state }]);
    this.persist();
    return true;
  }

  remove(id: string): void {
    this.items.set(this.items().filter((w) => w.id !== id));
    this.persist();
  }

  /** Records the current state as seen, so the "changed" notes go away until something new happens. */
  markSeen(id: string, state: WatchState): void {
    this.items.set(this.items().map((w) => (w.id === id ? { ...w, state } : w)));
    this.persist();
  }
}
