import { Injectable, signal } from '@angular/core';
import { KevRow } from '../data/models';
import { ResultRow } from '../inventory/results';
import { tr } from '../i18n/tr';

const KEY_ON = 've-alerts-v1';
const KEY_SEEN = 've-alerts-seen-v1';

export type AlertSupport = 'unsupported' | 'denied' | 'default' | 'granted';

export function support(): AlertSupport {
  if (typeof Notification === 'undefined') return 'unsupported';
  return Notification.permission;
}

/** The catalog entries added after `since` that match the stack, most recent first. `since` null means a first run: nothing is "new". Pure. */
export function newMatches(results: ResultRow[], since: string | null): KevRow[] {
  if (!since) return [];
  return results.map((r) => r.match.row).filter((r) => r.added > since).sort((a, b) => b.added.localeCompare(a.added) || a.cve.localeCompare(b.cve));
}

export function alertText(rows: KevRow[]): { title: string; body: string } {
  const first = rows.slice(0, 3).map((r) => `${r.cve} (${r.vendor} ${r.product})`).join('; ');
  return {
    title: tr('{0} new known exploited vulnerabilities affect your stack', [rows.length]),
    body: rows.length > 3 ? tr('{0}; and {1} more', [first, rows.length - 3]) : first,
  };
}

/**
 * Optional browser notifications, opt-in. There is no server, so a notification can only appear while the site is open: each time it loads,
 * the stack is checked against what was added since the last check. This is stated wherever the option is offered.
 */
@Injectable({ providedIn: 'root' })
export class AlertService {
  readonly enabled = signal(this.read(KEY_ON) === '1');
  readonly permission = signal<AlertSupport>(support());

  private read(k: string): string | null {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  }

  private write(k: string, v: string | null): void {
    try {
      if (v === null) localStorage.removeItem(k);
      else localStorage.setItem(k, v);
    } catch {
      /* ignored */
    }
  }

  async enable(): Promise<void> {
    if (typeof Notification === 'undefined') return;
    const p = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    this.permission.set(p);
    if (p === 'granted') {
      this.enabled.set(true);
      this.write(KEY_ON, '1');
    }
  }

  disable(): void {
    this.enabled.set(false);
    this.write(KEY_ON, null);
  }

  /** Checks once. `maxAdded` is the newest catalog date in the loaded data; it becomes the baseline for the next check. Returns what was shown. */
  check(results: ResultRow[], maxAdded: string): KevRow[] {
    if (!this.enabled() || this.permission() !== 'granted' || !maxAdded) return [];
    const since = this.read(KEY_SEEN);
    const fresh = newMatches(results, since);
    this.write(KEY_SEEN, maxAdded);
    if (!fresh.length) return [];
    const t = alertText(fresh);
    try {
      new Notification(t.title, { body: t.body, tag: 'vulnexplore-stack', icon: 'icons/icon-192x192.png' });
    } catch {
      /* some browsers only allow notifications from a service worker; the in-page list still shows the new matches */
    }
    return fresh;
  }
}
