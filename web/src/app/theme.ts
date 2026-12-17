import { Injectable, signal } from '@angular/core';

export type ThemeMode = 'system' | 'light' | 'dark';
const KEY = 've-theme';

function stored(): ThemeMode {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system'; // storage can be blocked (private mode, strict settings)
  }
}

export function prefersDark(): boolean {
  return typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;
}

/** Sets Clarity's theme attribute and the browser's colour scheme. Safe to call before Angular boots. */
export function applyTheme(mode: ThemeMode): void {
  const dark = mode === 'dark' || (mode === 'system' && prefersDark());
  const body = document.body;
  if (dark) body.setAttribute('cds-theme', 'dark');
  else body.removeAttribute('cds-theme');
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
}

export function initTheme(): void {
  applyTheme(stored());
}

@Injectable({ providedIn: 'root' })
export class ThemeService {
  readonly mode = signal<ThemeMode>(stored());

  constructor() {
    if (typeof matchMedia === 'function') {
      matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => {
        if (this.mode() === 'system') applyTheme('system');
      });
    }
  }

  set(mode: ThemeMode): void {
    this.mode.set(mode);
    try {
      if (mode === 'system') localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, mode);
    } catch {
      /* the choice still applies for this session */
    }
    applyTheme(mode);
  }

  /** system -> light -> dark -> system */
  cycle(): void {
    const next: Record<ThemeMode, ThemeMode> = { system: 'light', light: 'dark', dark: 'system' };
    this.set(next[this.mode()]);
  }
}
