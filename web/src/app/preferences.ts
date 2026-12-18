import { Injectable, signal } from '@angular/core';

export type Palette = 'warm' | 'earth' | 'ruby' | 'contrast';
export type TextSize = 100 | 112 | 125 | 150;
export type Density = 'comfortable' | 'compact';

export const PALETTES: { id: Palette; name: string; blurb: string; swatch: string[] }[] = [
  { id: 'warm', name: 'Warm', blurb: 'Yellow, orange and brown (the default)', swatch: ['#3e2723', '#a84300', '#f2b705'] },
  { id: 'earth', name: 'Earth', blurb: 'Olive, moss and bark', swatch: ['#252e19', '#46661a', '#b7cc3f'] },
  { id: 'ruby', name: 'Ruby', blurb: 'Deep red and rose', swatch: ['#3b1219', '#a3182f', '#ef8a99'] },
  { id: 'contrast', name: 'High contrast', blurb: 'Black, white and yellow, links underlined', swatch: ['#000000', '#ffffff', '#ffd800'] },
];
export const TEXT_SIZES: TextSize[] = [100, 112, 125, 150];

const KEYS = { palette: 've-palette', size: 've-text-size', density: 've-density' } as const;

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null; // storage can be blocked (private mode, strict settings)
  }
}
function write(key: string, value: string | null): void {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    /* the choice still applies for this session */
  }
}

export const asPalette = (v: unknown): Palette => (PALETTES.some((p) => p.id === v) ? (v as Palette) : 'warm');
export const asSize = (v: unknown): TextSize => (TEXT_SIZES.includes(Number(v) as TextSize) ? (Number(v) as TextSize) : 100);
export const asDensity = (v: unknown): Density => (v === 'compact' ? 'compact' : 'comfortable');

let baseFontPx: number | null = null;

/** Applies the saved palette, text size and density. Safe to call before Angular boots. */
export function applyPreferences(p: { palette: Palette; size: TextSize; density: Density }): void {
  const body = document.body;
  if (p.palette === 'warm') body.removeAttribute('data-ve-palette');
  else body.setAttribute('data-ve-palette', p.palette);
  if (p.density === 'compact') body.setAttribute('data-ve-density', 'compact');
  else body.removeAttribute('data-ve-density');
  const root = document.documentElement;
  if (baseFontPx === null) {
    root.style.fontSize = '';
    baseFontPx = parseFloat(getComputedStyle(root).fontSize) || 20;
  }
  root.style.fontSize = p.size === 100 ? '' : `${(baseFontPx * p.size) / 100}px`;
}

export function initPreferences(): void {
  applyPreferences({ palette: asPalette(read(KEYS.palette)), size: asSize(read(KEYS.size)), density: asDensity(read(KEYS.density)) });
}

@Injectable({ providedIn: 'root' })
export class PreferencesService {
  readonly palette = signal<Palette>(asPalette(read(KEYS.palette)));
  readonly size = signal<TextSize>(asSize(read(KEYS.size)));
  readonly density = signal<Density>(asDensity(read(KEYS.density)));

  private apply(): void {
    applyPreferences({ palette: this.palette(), size: this.size(), density: this.density() });
  }

  setPalette(v: Palette): void {
    this.palette.set(asPalette(v));
    write(KEYS.palette, this.palette() === 'warm' ? null : this.palette());
    this.apply();
  }

  setSize(v: TextSize): void {
    this.size.set(asSize(v));
    write(KEYS.size, this.size() === 100 ? null : String(this.size()));
    this.apply();
  }

  setDensity(v: Density): void {
    this.density.set(asDensity(v));
    write(KEYS.density, this.density() === 'comfortable' ? null : this.density());
    this.apply();
  }

  reset(): void {
    this.setPalette('warm');
    this.setSize(100);
    this.setDensity('comfortable');
  }
}
