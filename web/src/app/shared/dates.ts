import { tr } from '../i18n/tr';
/** Today's date in the user's time zone as YYYY-MM-DD (a function so tests can fake the clock). */
export function today(): string {
  return new Date().toLocaleDateString('en-CA');
}

const DAY = 86_400_000;

/** Whole days from `from` to `to` (both YYYY-MM-DD); positive when `to` is later. */
export function daysBetween(from: string, to: string): number {
  const [fy, fm, fd] = from.split('-').map(Number);
  const [ty, tm, td] = to.split('-').map(Number);
  return Math.round((Date.UTC(ty, tm - 1, td) - Date.UTC(fy, fm - 1, fd)) / DAY);
}

export type DueState = 'none' | 'upcoming' | 'today' | 'past';

export interface DueInfo {
  state: DueState;
  /** days until the deadline (negative when past) */
  days: number | null;
  label: string;
}

/**
 * KEV's due date is the US federal remediation deadline set when CISA adds an entry (BOD 22-01 / 26-04), typically
 * a few weeks out. Most of the catalog is long past it, so only upcoming deadlines are highlighted in the table.
 */
export function dueInfo(due: string | null, now: string = today()): DueInfo {
  if (!due) return { state: 'none', days: null, label: tr('No deadline set') };
  const days = daysBetween(now, due);
  if (days > 1) return { state: 'upcoming', days, label: tr('Due in {0} days', [days]) };
  if (days === 1) return { state: 'upcoming', days, label: tr('Due tomorrow') };
  if (days === 0) return { state: 'today', days, label: tr('Due today') };
  return { state: 'past', days, label: days === -1 ? tr('Past federal deadline (yesterday)') : tr('Past federal deadline ({0} days ago)', [-days]) };
}

/** "just now", "5 hours ago", "3 days ago" for an ISO timestamp; null when the timestamp is unusable. */
export function ageLabel(iso: string, now: number = Date.now()): string | null {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  const minutes = Math.floor((now - t) / 60_000);
  if (minutes < 0) return tr('just now'); // clock skew: never show a negative age
  if (minutes < 2) return tr('just now');
  if (minutes < 120) return tr('{0} minutes ago', [minutes]);
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return tr('{0} hours ago', [hours]);
  return tr('{0} days ago', [Math.floor(hours / 24)]);
}

/** The daily job tolerates one missed run; older than this the data is flagged as possibly stale. */
export const STALE_AFTER_HOURS = 48;

export function isStale(iso: string, now: number = Date.now()): boolean {
  const t = Date.parse(iso);
  return Number.isFinite(t) && now - t > STALE_AFTER_HOURS * 3_600_000;
}
