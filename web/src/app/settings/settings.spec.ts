import { TestBed } from '@angular/core/testing';
import { Settings } from './settings';
import { I18nService } from '../i18n/i18n.service';
import { PALETTES, PreferencesService, applyPreferences, asDensity, asPalette, asSize } from '../preferences';

describe('preferences', () => {
  afterEach(() => {
    TestBed.resetTestingModule();
    localStorage.clear();
    document.body.removeAttribute('data-ve-palette');
    document.body.removeAttribute('data-ve-density');
    document.documentElement.style.fontSize = '';
  });

  it('rejects values it does not know', () => {
    expect(asPalette('neon')).toBe('warm');
    expect(asPalette('earth')).toBe('earth');
    expect(asSize('300')).toBe(100);
    expect(asSize('125')).toBe(125);
    expect(asDensity('weird')).toBe('comfortable');
  });

  it('applies and stores palette, size and density, and removes them when back at the default', () => {
    const p = TestBed.inject(PreferencesService);
    p.setPalette('ruby');
    p.setDensity('compact');
    p.setSize(125);
    expect(document.body.getAttribute('data-ve-palette')).toBe('ruby');
    expect(document.body.getAttribute('data-ve-density')).toBe('compact');
    expect(document.documentElement.style.fontSize).toMatch(/px$/);
    expect(localStorage.getItem('ve-palette')).toBe('ruby');
    p.reset();
    expect(document.body.hasAttribute('data-ve-palette')).toBe(false);
    expect(document.body.hasAttribute('data-ve-density')).toBe(false);
    expect(document.documentElement.style.fontSize).toBe('');
    expect(localStorage.getItem('ve-palette')).toBeNull();
  });

  it('a hostile stored value cannot reach the page', () => {
    localStorage.setItem('ve-palette', '"><script>');
    expect(TestBed.inject(PreferencesService).palette()).toBe('warm');
    applyPreferences({ palette: asPalette('"><script>'), size: 100, density: 'comfortable' });
    expect(document.body.hasAttribute('data-ve-palette')).toBe(false);
  });

  it('every palette has swatches and a name', () => {
    for (const p of PALETTES) {
      expect(p.swatch.length).toBe(3);
      expect(p.name.length).toBeGreaterThan(2);
    }
  });
});

describe('Settings page', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('lists the languages and changes the palette and size', async () => {
    TestBed.configureTestingModule({});
    const i18n = TestBed.inject(I18nService);
    i18n.locales.set([{ code: 'en', name: 'English', native: 'English', dir: 'ltr' }, { code: 'fr', name: 'French', native: 'Français', dir: 'ltr' }]);
    const f = TestBed.createComponent(Settings);
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(Array.from(el.querySelectorAll('#ve-locale option')).map((o) => o.textContent?.trim())).toEqual(['English (English)', 'Français (French)']);
    (el.querySelector('#ve-pal-earth') as HTMLInputElement).click();
    (el.querySelector('#ve-size-125') as HTMLInputElement).click();
    f.detectChanges();
    expect(TestBed.inject(PreferencesService).palette()).toBe('earth');
    expect(TestBed.inject(PreferencesService).size()).toBe(125);
    expect((el.querySelector('#ve-pal-earth') as HTMLInputElement).checked).toBe(true);
    for (const l of Array.from(el.querySelectorAll('label'))) expect(l.getAttribute('for') ?? l.querySelector('input'), l.textContent).toBeTruthy();
    TestBed.inject(PreferencesService).reset();
  });
});
