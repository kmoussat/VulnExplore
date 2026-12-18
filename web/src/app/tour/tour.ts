import { Component, Injectable, signal } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

const KEY = 've-tour-v1';
export const TOUR_STEPS = [
  { title: 'Find anything fast', body: 'Press / to search a CVE id, a vendor or a weakness type, or Ctrl+K (Cmd+K on a Mac) for pages and actions.' },
  { title: 'Three ways in', body: 'Exploited shows what is being attacked now. Recent shows the newest CVEs, including the ones nobody has scored yet. My stack checks your own products.' },
  { title: 'Make it yours', body: 'Settings has language, colours, text size and table density. Saved views remember your favourite filters. Nothing leaves your browser.' },
] as const;

/** First-visit tips: three short steps, dismissible, remembered in this browser. */
@Injectable({ providedIn: 'root' })
export class TourService {
  readonly step = signal<number | null>(null);

  private done(): boolean {
    try {
      return localStorage.getItem(KEY) === 'done';
    } catch {
      return true; // storage blocked: do not nag on every page
    }
  }

  /** Starts the tour for a first-time visitor. */
  maybeStart(): void {
    if (this.step() === null && !this.done()) this.step.set(0);
  }

  restart(): void {
    try {
      localStorage.removeItem(KEY);
    } catch {
      /* the tour just runs once more for this session */
    }
    this.step.set(0);
  }

  next(): void {
    const s = this.step();
    if (s === null) return;
    if (s + 1 >= TOUR_STEPS.length) this.finish();
    else this.step.set(s + 1);
  }

  finish(): void {
    this.step.set(null);
    try {
      localStorage.setItem(KEY, 'done');
    } catch {
      /* ignored */
    }
  }
}

@Component({
  selector: 'app-tour',
  imports: [TPipe],
  template: `
    @if (tour.step() !== null) {
      <div class="ve-tour" role="dialog" [attr.aria-label]="'Tips' | t" aria-live="polite">
        <p class="ve-tour-n">{{ 'Tip {0} of {1}' | t: [(tour.step()! + 1), (steps.length)] }}</p>
        <h2 class="ve-tour-h">{{ steps[tour.step()!].title | t }}</h2>
        <p>{{ steps[tour.step()!].body | t }}</p>
        <p class="ve-tour-btns">
          <button type="button" class="btn btn-sm btn-primary" (click)="tour.next()">{{ tour.step()! + 1 >= steps.length ? ('Got it' | t) : ('Next' | t) }}</button>
          <button type="button" class="btn btn-sm btn-link" (click)="tour.finish()">{{ 'Skip the tips' | t }}</button>
        </p>
      </div>
    }
  `,
  styles: `
    .ve-tour { position: fixed; z-index: 800; inset-block-end: 1rem; inset-inline-end: 1rem; width: min(22rem, calc(100vw - 2rem)); padding: 0.75rem 1rem; background: var(--cds-alias-object-app-background); border: 2px solid var(--ve-accent); border-radius: 6px; box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3); }
    .ve-tour-n { margin: 0; color: var(--ve-text-muted); font-size: 0.7rem; }
    .ve-tour-h { margin: 0.1rem 0 0.4rem; font-size: 1rem; }
    .ve-tour-btns { margin: 0.5rem 0 0; display: flex; gap: 0.5rem; align-items: center; }
  `,
})
export class Tour {
  protected readonly steps = TOUR_STEPS;
  constructor(protected readonly tour: TourService) {}
}
