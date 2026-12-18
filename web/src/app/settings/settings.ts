import { Component, inject } from '@angular/core';
import { I18nService } from '../i18n/i18n.service';
import { TPipe } from '../i18n/t.pipe';
import { Density, PALETTES, PreferencesService, TEXT_SIZES, TextSize } from '../preferences';
import { ThemeMode, ThemeService } from '../theme';

@Component({
  selector: 'app-settings',
  imports: [TPipe],
  templateUrl: './settings.html',
  styleUrl: './settings.scss',
})
export class Settings {
  protected readonly prefs = inject(PreferencesService);
  protected readonly theme = inject(ThemeService);
  protected readonly i18n = inject(I18nService);
  // getters, not fields: a field initialised from an imported constant can see `undefined` in the bundled test build (see the notes in ADR 0011)
  protected get palettes() {
    return PALETTES;
  }
  protected get sizes() {
    return TEXT_SIZES;
  }
  protected readonly modes: { id: ThemeMode; label: string }[] = [
    { id: 'system', label: 'Follow my device' },
    { id: 'light', label: 'Light' },
    { id: 'dark', label: 'Dark' },
  ];

  protected setLocale(e: Event): void {
    void this.i18n.setLocale((e.target as HTMLSelectElement).value);
  }

  protected setSize(v: number): void {
    this.prefs.setSize(v as TextSize);
  }

  protected setDensity(v: string): void {
    this.prefs.setDensity(v as Density);
  }
}
