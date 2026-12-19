import { Component, ElementRef, HostListener, computed, effect, inject, signal, viewChild } from '@angular/core';
import { Router } from '@angular/router';
import { CalculatorService } from '../cvss/calculator.service';
import { DataService } from '../data/data.service';
import { I18nService } from '../i18n/i18n.service';
import { TPipe } from '../i18n/t.pipe';
import { tr } from '../i18n/tr';
import { PreferencesService } from '../preferences';
import { PaletteState } from './palette-state';
import { ThemeService } from '../theme';
import { isCveId } from '../shared/format';
import { slug } from '../shared/slug';

export interface PaletteItem {
  id: string;
  label: string;
  hint?: string;
  /** words that also match, in any language */
  keywords?: string;
  run: () => void;
}

/** Score of an item for a query (0 = no match). Prefix of a word beats a plain substring beats scattered letters. Pure and framework-free. */
export function score(query: string, item: { label: string; hint?: string; keywords?: string }): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const hay = `${item.label} ${item.hint ?? ''} ${item.keywords ?? ''}`.toLowerCase();
  const label = item.label.toLowerCase();
  if (label === q) return 100;
  if (label.startsWith(q)) return 80;
  if (label.split(/[\s\-_/]+/).some((w) => w.startsWith(q))) return 60;
  if (hay.includes(q)) return 40;
  // every query word appears somewhere
  const words = q.split(/\s+/).filter(Boolean);
  if (words.length > 1 && words.every((w) => hay.includes(w))) return 30;
  // scattered letters, in order (a forgiving last resort for short queries)
  let i = 0;
  for (const ch of label) if (ch === q[i]) i++;
  return i === q.length && q.length >= 2 ? 10 : 0;
}

export function rank<T extends { label: string; hint?: string; keywords?: string }>(items: T[], query: string, limit = 12): T[] {
  return items
    .map((it, i) => ({ it, s: score(query, it), i }))
    .filter((x) => x.s > 0)
    .sort((a, b) => b.s - a.s || a.i - b.i)
    .slice(0, limit)
    .map((x) => x.it);
}

@Component({
  selector: 'app-palette',
  imports: [TPipe],
  templateUrl: './palette.html',
  styleUrl: './palette.scss',
})
export class Palette {
  private readonly state = inject(PaletteState);
  protected readonly isOpen = this.state.isOpen;
  protected readonly query = signal('');
  protected readonly active = signal(0);
  private readonly input = viewChild<ElementRef<HTMLInputElement>>('q');
  private opener: HTMLElement | null = null;

  private readonly router = inject(Router);
  private readonly data = inject(DataService);
  private readonly calc = inject(CalculatorService);
  private readonly theme = inject(ThemeService);
  private readonly prefs = inject(PreferencesService);
  private readonly i18n = inject(I18nService);

  private go(path: string[], queryParams?: Record<string, string>): () => void {
    return () => void this.router.navigate(path, { queryParams });
  }

  protected readonly all = computed<PaletteItem[]>(() => {
    this.i18n.version(); // labels follow the language
    const pages: [string, string, string][] = [
      [tr('Home'), '/', 'welcome start'],
      [tr('Known exploited vulnerabilities'), '/exploited', 'kev table exploited'],
      [tr('Recent CVEs'), '/recent', 'new unscored week'],
      [tr('My stack'), '/my-stack', 'inventory sbom products'],
      [tr('Trends'), '/trends', 'charts'],
      [tr('Vendors'), '/vendors', 'suppliers'],
      [tr('Weekly digest'), '/digest', 'summary report print'],
      [tr('Compare CVEs'), '/compare', 'side by side'],
      [tr('Quick version check'), '/check', 'product version affected'],
      [tr('Watchlist'), '/watchlist', 'starred followed cves'],
      [tr('Changelog'), '/changelog', 'what changed releases'],
      [tr('Accessibility statement'), '/accessibility', 'a11y wcag'],
      [tr('Data status'), '/status', 'freshness sources'],
      [tr('Estimate scoreboard'), '/scoreboard', 'model accuracy'],
      [tr('About and methodology'), '/about', 'help sources licence privacy'],
      [tr('Settings'), '/settings', 'language theme palette text size'],
    ];
    const items: PaletteItem[] = pages.map(([label, path, kw]) => ({ id: 'page:' + path, label, hint: tr('Page'), keywords: kw, run: this.go([path]) }));
    items.push(
      { id: 'act:calc', label: tr('CVSS calculator'), hint: tr('Action'), keywords: 'score vector', run: () => this.calc.open() },
      { id: 'act:theme', label: tr('Switch light and dark'), hint: tr('Action'), keywords: 'theme appearance mode', run: () => this.theme.cycle() },
      { id: 'act:compact', label: tr('Toggle compact tables'), hint: tr('Action'), keywords: 'density', run: () => this.prefs.setDensity(this.prefs.density() === 'compact' ? 'comfortable' : 'compact') },
    );
    for (const l of this.i18n.locales()) items.push({ id: 'lang:' + l.code, label: `${tr('Language')}: ${l.native}`, hint: l.name, keywords: l.code, run: () => void this.i18n.setLocale(l.code) });
    for (const p of ['warm', 'earth', 'ruby', 'contrast'] as const) items.push({ id: 'pal:' + p, label: `${tr('Palette')}: ${tr(p === 'contrast' ? 'High contrast' : p.charAt(0).toUpperCase() + p.slice(1))}`, hint: tr('Action'), keywords: 'colour color theme', run: () => this.prefs.setPalette(p) });
    return items;
  });

  protected readonly vendors = computed(() => {
    const seen = new Map<string, string>();
    for (const r of this.data.rows()) if (!seen.has(slug(r.vendor))) seen.set(slug(r.vendor), r.vendor);
    return [...seen.entries()];
  });

  protected readonly results = computed<PaletteItem[]>(() => {
    const q = this.query().trim().slice(0, 100);
    const dynamic: PaletteItem[] = [];
    const id = q.toUpperCase().replace(/\s+/g, '');
    if (isCveId(id)) dynamic.push({ id: 'cve', label: `${tr('Open')} ${id}`, hint: tr('CVE'), run: () => this.openCve(id) });
    const cwe = /^cwe-?(\d{1,5})$/i.exec(q.replace(/\s+/g, ''));
    if (cwe) dynamic.push({ id: 'cwe', label: `${tr('Open')} CWE-${cwe[1]}`, hint: tr('Weakness type'), run: this.go(['/cwe', `CWE-${cwe[1]}`]) });
    if (q.length >= 2) {
      const vendorItems: PaletteItem[] = this.vendors().map(([sl, name]) => ({ id: 'v:' + sl, label: name, hint: tr('Vendor'), run: this.go(['/vendor', sl]) }));
      dynamic.push(...rank(vendorItems, q, 5));
      dynamic.push({ id: 'search', label: tr('Search the exploited table for "{0}"', [q]), hint: tr('Search'), run: this.go(['/exploited'], { q }) });
    }
    return [...dynamic, ...rank(this.all(), q, 12)].slice(0, 14);
  });

  constructor() {
    effect(() => {
      if (this.isOpen()) queueMicrotask(() => this.input()?.nativeElement.focus());
    });
    effect(() => {
      this.query();
      this.active.set(0);
    });
  }

  @HostListener('document:keydown', ['$event'])
  protected onKey(e: KeyboardEvent): void {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !e.altKey) {
      e.preventDefault();
      this.toggle();
    }
  }

  toggle(): void {
    if (this.isOpen()) return this.close();
    this.opener = document.activeElement as HTMLElement | null;
    this.query.set('');
    this.isOpen.set(true);
    void this.data.load(); // for vendor suggestions
  }

  protected close(): void {
    this.isOpen.set(false);
    this.opener?.focus?.();
  }

  protected setQuery(e: Event): void {
    this.query.set((e.target as HTMLInputElement).value.slice(0, 100));
  }

  protected onInputKey(e: KeyboardEvent): void {
    const n = this.results().length;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      this.active.set(n ? (this.active() + 1) % n : 0);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      this.active.set(n ? (this.active() - 1 + n) % n : 0);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      this.choose(this.results()[this.active()]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      this.close();
    }
  }

  protected choose(item: PaletteItem | undefined): void {
    if (!item) return;
    this.isOpen.set(false);
    item.run();
  }

  private openCve(id: string): void {
    const kev = this.data.rows().some((r) => r.cve === id);
    void this.router.navigate([kev ? '/cve' : '/recent', id]);
  }
}
