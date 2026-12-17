import { TestBed } from '@angular/core/testing';
import { SeenService } from './seen.service';

describe('SeenService', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    TestBed.resetTestingModule();
  });

  it('flags nothing on a first visit, then flags later additions on the next visit', () => {
    let s = TestBed.inject(SeenService);
    expect(s.baseline()).toBeNull();
    expect(s.isNew('2026-12-16')).toBe(false);
    s.record('2026-12-10');
    // a new tab/visit: session storage is gone, local storage remembers
    sessionStorage.clear();
    TestBed.resetTestingModule();
    s = TestBed.inject(SeenService);
    expect(s.baseline()).toBe('2026-12-10');
    expect(s.isNew('2026-12-11')).toBe(true);
    expect(s.isNew('2026-12-10')).toBe(false);
  });

  it('keeps the same baseline when the tab is reloaded', () => {
    let s = TestBed.inject(SeenService);
    s.record('2026-12-10');
    sessionStorage.clear();
    TestBed.resetTestingModule();
    s = TestBed.inject(SeenService);
    s.record('2026-12-16'); // data loaded: remember the newest date for next time
    TestBed.resetTestingModule(); // reload in the same tab
    s = TestBed.inject(SeenService);
    expect(s.baseline()).toBe('2026-12-10'); // still the start-of-visit baseline, so the new rows stay marked
    expect(s.isNew('2026-12-16')).toBe(true);
  });

  it('never moves the remembered date backwards', () => {
    const s = TestBed.inject(SeenService);
    s.record('2026-12-16');
    s.record('2026-12-01');
    expect(localStorage.getItem('ve-seen-v1')).toBe('2026-12-16');
  });

  it('markAllSeen clears the new markers now and next visit', () => {
    const s = TestBed.inject(SeenService);
    s.record('2026-12-10');
    sessionStorage.clear();
    TestBed.resetTestingModule();
    const t = TestBed.inject(SeenService);
    expect(t.isNew('2026-12-12')).toBe(true);
    t.markAllSeen('2026-12-16');
    expect(t.isNew('2026-12-12')).toBe(false);
    expect(localStorage.getItem('ve-seen-v1')).toBe('2026-12-16');
  });

  it('ignores junk in storage', () => {
    localStorage.setItem('ve-seen-v1', '<script>');
    expect(TestBed.inject(SeenService).baseline()).toBeNull();
  });
});
