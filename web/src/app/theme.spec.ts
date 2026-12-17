import { TestBed } from '@angular/core/testing';
import { ThemeService, applyTheme } from './theme';

describe('ThemeService', () => {
  beforeEach(() => {
    localStorage.clear();
    document.body.removeAttribute('cds-theme');
    TestBed.resetTestingModule();
  });

  it('cycles system, light, dark, system and applies the Clarity attribute', () => {
    const t = TestBed.inject(ThemeService);
    expect(t.mode()).toBe('system');
    t.cycle();
    expect(t.mode()).toBe('light');
    expect(document.body.hasAttribute('cds-theme')).toBe(false);
    t.cycle();
    expect(t.mode()).toBe('dark');
    expect(document.body.getAttribute('cds-theme')).toBe('dark');
    t.cycle();
    expect(t.mode()).toBe('system');
  });

  it('persists an explicit choice and forgets it for system', () => {
    const t = TestBed.inject(ThemeService);
    t.set('dark');
    expect(localStorage.getItem('ve-theme')).toBe('dark');
    t.set('system');
    expect(localStorage.getItem('ve-theme')).toBeNull();
  });

  it('restores a stored choice and ignores junk values', () => {
    localStorage.setItem('ve-theme', 'dark');
    expect(TestBed.inject(ThemeService).mode()).toBe('dark');
    TestBed.resetTestingModule();
    localStorage.setItem('ve-theme', '<script>');
    expect(TestBed.inject(ThemeService).mode()).toBe('system');
  });

  it('applyTheme sets and clears the attribute', () => {
    applyTheme('dark');
    expect(document.body.getAttribute('cds-theme')).toBe('dark');
    applyTheme('light');
    expect(document.body.hasAttribute('cds-theme')).toBe(false);
  });
});
