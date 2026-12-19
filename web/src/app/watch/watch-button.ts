import { Component, computed, inject, input } from '@angular/core';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { Icon } from '../icons/icon';
import { TPipe } from '../i18n/t.pipe';
import { today } from '../shared/dates';
import { WatchService, currentState } from './watch.service';

/** Star toggle: follow a CVE and see on the Watchlist page when something about it changes. */
@Component({
  selector: 'app-watch-button',
  imports: [Icon, TPipe],
  template: `
    <button type="button" class="btn btn-sm btn-outline ve-watch" [class.on]="on()" [attr.aria-pressed]="on()" (click)="toggle()">
      <app-icon name="star" /> {{ on() ? ('Watching' | t) : ('Watch this CVE' | t) }}
    </button>
  `,
  styles: `
    .ve-watch.on { background: var(--ve-accent-fill); color: var(--ve-on-accent); }
  `,
})
export class WatchButton {
  readonly cve = input.required<string>();
  private readonly watch = inject(WatchService);
  private readonly data = inject(DataService);
  private readonly fresh = inject(FreshService);
  protected readonly on = computed(() => this.watch.items().some((w) => w.id === this.cve()));

  protected toggle(): void {
    const id = this.cve();
    if (this.watch.has(id)) this.watch.remove(id);
    else this.watch.add(id, currentState(this.data.rows().find((r) => r.cve === id), this.fresh.find(id)), today());
  }
}
