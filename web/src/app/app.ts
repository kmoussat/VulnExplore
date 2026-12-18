import { Component, HostListener, computed, effect, inject, untracked } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { CalculatorService } from './cvss/calculator.service';
import { CvssCalculator } from './cvss/calculator';
import { DataService } from './data/data.service';
import { ageLabel, isStale } from './shared/dates';
import { SearchService } from './search/search.service';
import { I18nService } from './i18n/i18n.service';
import { TPipe } from './i18n/t.pipe';
import { AlertService } from './alerts/alert.service';
import { InventoryService } from './inventory/inventory.service';
import { buildIndex } from './inventory/match';
import { checkInventory } from './inventory/results';
import { Palette } from './palette/palette';
import { PaletteState } from './palette/palette-state';
import { Tour, TourService } from './tour/tour';
import { InstallService } from './shared/install.service';
import { UpdateService } from './shared/update.service';
import { ThemeService } from './theme';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, CvssCalculator, TPipe, Palette, Tour],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App {
  protected readonly data = inject(DataService);
  protected readonly theme = inject(ThemeService);
  protected readonly update = inject(UpdateService);
  protected readonly calc = inject(CalculatorService);
  protected readonly search = inject(SearchService);
  protected readonly install = inject(InstallService);
  private readonly i18n = inject(I18nService);
  protected readonly online = this.install.online;

  protected readonly paletteState = inject(PaletteState);
  private readonly tourService = inject(TourService);
  private readonly alerts = inject(AlertService);
  private readonly inventory = inject(InventoryService);
  private alertsChecked = false;

  constructor() {
    void this.i18n.init();
    setTimeout(() => this.tourService.maybeStart(), 2500);
    // Opt-in notifications: once per page load, when the data and the stack are both available
    if (this.alerts.enabled()) {
      void this.data.load();
      void this.inventory.load();
    }
    effect(() => {
      const ready = this.data.state().status === 'ready';
      const items = this.inventory.items();
      if (!ready || this.alertsChecked || !this.alerts.enabled() || !items.length) return;
      untracked(() => {
        this.alertsChecked = true;
        const rows = this.data.rows();
        const maxAdded = rows.reduce((m, r) => (r.added > m ? r.added : m), '');
        this.alerts.check(checkInventory(items, buildIndex(rows)), maxAdded);
      });
    });
  }

  /** The skip link: move focus to the content (a plain "#main" link would reload the app's start page because of the base URL). */
  protected skip(e: Event): void {
    e.preventDefault();
    const main = document.getElementById('main');
    main?.focus();
    main?.scrollIntoView();
  }

  protected readonly generatedAt = computed(() => this.data.manifest()?.generated_at ?? null);
  protected readonly age = computed(() => {
    const g = this.generatedAt();
    return g ? ageLabel(g) : null;
  });
  protected readonly stale = computed(() => {
    const g = this.generatedAt();
    return g ? isStale(g) : false;
  });

  /** Keyboard shortcuts (listed on the About page): / searches, c opens the calculator. Ignored while typing or with a modifier key. */
  @HostListener('document:keydown', ['$event'])
  protected onKey(e: KeyboardEvent): void {
    if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) return;
    const t = e.target as HTMLElement | null;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
    if (e.key === '/') {
      e.preventDefault();
      document.getElementById('ve-global-search')?.focus();
    } else if (e.key === 'c' && !this.calc.isOpen()) {
      e.preventDefault();
      this.calc.open();
    }
  }
}
