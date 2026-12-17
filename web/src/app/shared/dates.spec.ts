import { ageLabel, daysBetween, dueInfo, isStale, today } from './dates';

describe('dates', () => {
  it('counts whole days across month, year and leap-day boundaries', () => {
    expect(daysBetween('2026-12-17', '2026-12-18')).toBe(1);
    expect(daysBetween('2026-12-31', '2027-01-01')).toBe(1);
    expect(daysBetween('2028-02-28', '2028-03-01')).toBe(2);
    expect(daysBetween('2026-12-17', '2026-12-10')).toBe(-7);
    expect(daysBetween('2026-03-28', '2026-03-30')).toBe(2); // across a DST change in many zones
  });

  it('classifies the federal deadline', () => {
    const now = '2026-12-17';
    expect(dueInfo(null, now).state).toBe('none');
    expect(dueInfo('2026-12-20', now)).toEqual({ state: 'upcoming', days: 3, label: 'Due in 3 days' });
    expect(dueInfo('2026-12-18', now).label).toBe('Due tomorrow');
    expect(dueInfo('2026-12-17', now)).toEqual({ state: 'today', days: 0, label: 'Due today' });
    expect(dueInfo('2026-12-16', now).label).toBe('Past federal deadline (yesterday)');
    expect(dueInfo('2022-05-03', now).state).toBe('past');
  });

  it("today() is an ISO date in the user's zone", () => {
    expect(today()).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it('describes data age in plain words and never shows a negative age', () => {
    const now = Date.parse('2026-12-17T12:00:00Z');
    expect(ageLabel('2026-12-17T11:59:30Z', now)).toBe('just now');
    expect(ageLabel('2026-12-17T11:30:00Z', now)).toBe('30 minutes ago');
    expect(ageLabel('2026-12-17T07:00:00Z', now)).toBe('5 hours ago');
    expect(ageLabel('2026-12-14T12:00:00Z', now)).toBe('3 days ago');
    expect(ageLabel('2026-12-18T12:00:00Z', now)).toBe('just now'); // clock skew
    expect(ageLabel('garbage', now)).toBeNull();
  });

  it('flags data older than 48 hours as stale', () => {
    const now = Date.parse('2026-12-17T12:00:00Z');
    expect(isStale('2026-12-16T13:00:00Z', now)).toBe(false);
    expect(isStale('2026-12-15T11:00:00Z', now)).toBe(true);
    expect(isStale('garbage', now)).toBe(false);
  });
});
