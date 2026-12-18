import { Component, computed, inject, input, signal } from '@angular/core';
import { Router } from '@angular/router';
import { TPipe } from '../i18n/t.pipe';
import { SavedView, SavedViewsService } from './saved-views';

@Component({
  selector: 'app-saved-views',
  imports: [TPipe],
  template: `
    <details class="ve-sv" [open]="open()" (toggle)="open.set($any($event.target).open)">
      <summary>{{ 'Saved views' | t }} ({{ mine().length }})</summary>
      <form class="ve-sv-form" (submit)="$event.preventDefault(); save(n.value); n.value = ''">
        <label for="ve-sv-name" class="clr-control-label">{{ 'Name for the current filters' | t }}</label>
        <input #n id="ve-sv-name" class="clr-input" maxlength="60" autocomplete="off" />
        <button type="submit" class="btn btn-sm btn-outline">{{ 'Save this view' | t }}</button>
        <span class="ve-sv-msg" role="status">{{ message() }}</span>
      </form>
      @if (mine().length) {
        <ul class="ve-sv-list">
          @for (v of mine(); track v.name) {
            <li>
              <button type="button" class="btn btn-sm btn-link" (click)="apply(v)">{{ v.name }}</button>
              <button type="button" class="btn btn-sm btn-link" (click)="views.remove(v)" [attr.aria-label]="'Delete the view {0}' | t: [(v.name)]">{{ 'Delete' | t }}</button>
            </li>
          }
        </ul>
      } @else {
        <p class="ve-sv-none">{{ 'No saved views yet. Set some filters, give them a name and save.' | t }}</p>
      }
    </details>
  `,
  styles: `
    :host { display: block; margin: 0 0 0.75rem; }
    .ve-sv summary { cursor: pointer; font-weight: 600; }
    .ve-sv-form { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 0.5rem; margin: 0.5rem 0; }
    .ve-sv-list { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 0 1rem; }
    .ve-sv-none, .ve-sv-msg { color: var(--ve-text-muted); font-size: 0.8rem; }
  `,
})
export class SavedViewsBar {
  readonly page = input.required<SavedView['page']>();
  protected readonly views = inject(SavedViewsService);
  private readonly router = inject(Router);
  protected readonly open = signal(false);
  protected readonly message = signal('');
  protected readonly mine = computed(() => this.views.views().filter((v) => v.page === this.page()));

  protected save(name: string): void {
    const q = this.router.parseUrl(this.router.url).queryParams;
    const ok = this.views.save(name, this.page(), q);
    this.message.set(ok ? '' : 'Give the view a name (at most 20 views).');
  }

  protected apply(v: SavedView): void {
    // replace every filter with the saved ones (parameters not in the view are cleared)
    const cleared: Record<string, string | null> = { q: null, vendor: null, ransom: null, likely: null, new: null, due: null, exploit: null, state: null };
    this.views.apply(v);
    void this.router.navigate([v.page === 'exploited' ? '/exploited' : '/recent'], { queryParams: { ...cleared, ...v.query } });
  }
}
