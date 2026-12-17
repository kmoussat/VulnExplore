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
  if (!due) return { state: 'none', days: null, label: 'No deadline set' };
  const days = daysBetween(now, due);
  if (days > 1) return { state: 'upcoming', days, label: `Due in ${days} days` };
  if (days === 1) return { state: 'upcoming', days, label: 'Due tomorrow' };
  if (days === 0) return { state: 'today', days, label: 'Due today' };
  return { state: 'past', days, label: days === -1 ? 'Past federal deadline (yesterday)' : `Past federal deadline (${-days} days ago)` };
}
