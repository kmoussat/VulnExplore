import { Component, input } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

/** A grey placeholder shaped like the page that is loading. The shapes are hidden from screen readers, which get a status message instead. */
@Component({
  selector: 'app-skeleton',
  imports: [TPipe],
  template: `
    <div class="ve-sk" aria-hidden="true">
      <div class="ve-sk-line ve-sk-title"></div>
      <div class="ve-sk-line"></div>
      <div class="ve-sk-line ve-sk-short"></div>
      <div class="ve-sk-boxes"><div class="ve-sk-box"></div><div class="ve-sk-box"></div><div class="ve-sk-box"></div></div>
      @for (n of rows(); track n) { <div class="ve-sk-line ve-sk-row"></div> }
    </div>
    <p class="ve-sr-only" role="status">{{ 'Loading data...' | t }}</p>
  `,
  styles: `
    :host { display: block; }
    .ve-sk-line { height: 0.9rem; margin: 0.6rem 0; border-radius: 4px; background: linear-gradient(90deg, var(--cds-alias-object-border-color) 25%, var(--cds-alias-object-container-background, transparent) 50%, var(--cds-alias-object-border-color) 75%); background-size: 200% 100%; animation: ve-sk 1.4s ease-in-out infinite; max-width: 52rem; }
    .ve-sk-title { height: 2rem; width: 55%; }
    .ve-sk-short { width: 40%; }
    .ve-sk-boxes { display: flex; gap: 1rem; margin: 1rem 0; }
    .ve-sk-box { flex: 1 1 8rem; max-width: 14rem; height: 4rem; border-radius: 4px; border: 1px solid var(--cds-alias-object-border-color); border-inline-start: 0.35rem solid var(--ve-yellow-500); }
    .ve-sk-row { max-width: none; height: 1.6rem; }
    .ve-sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
    @keyframes ve-sk { from { background-position: 200% 0; } to { background-position: -200% 0; } }
    @media (prefers-reduced-motion: reduce) { .ve-sk-line { animation: none; } }
  `,
})
export class Skeleton {
  readonly lines = input(4);
  protected rows(): number[] {
    return Array.from({ length: Math.max(0, Math.min(10, this.lines())) }, (_, i) => i);
  }
}
