import { daysBetween, dueInfo, today } from './dates';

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
});
