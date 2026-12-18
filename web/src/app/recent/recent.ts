import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { tr } from '../i18n/tr';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { sevLabel } from '../shared/format';
import { STATE_LABEL, ScoreState, StateFilter, bandLabel, countStates, filterRecent, isStateFilter, pct } from './recent-model';
import { TPipe } from '../i18n/t.pipe';

@Component({
  selector: 'app-recent',
  imports: [TPipe, ClrDatagridModule, RouterLink],
  templateUrl: './recent.html',
  styleUrl: './recent.scss',
})
export class Recent implements OnInit {
  protected readonly fresh = inject(FreshService);
  protected readonly data = inject(DataService);
  private readonly router = inject(Router);
  protected readonly SortDesc = ClrDatagridSortOrder.DESC;
  protected readonly sevLabel = sevLabel;
  protected stateLabel(s: ScoreState): string {
    return tr(STATE_LABEL[s]);
  }
  protected readonly bandLabel = bandLabel;
  protected readonly pct = pct;

  private readonly params = inject(ActivatedRoute).snapshot.queryParamMap;
  protected readonly query = signal((this.params.get('q') ?? '').slice(0, 200));
  protected readonly state = signal<StateFilter>(isStateFilter(this.params.get('state')) ? (this.params.get('state') as StateFilter) : 'all');

  protected readonly estimated = computed(() => this.fresh.rows().filter((r) => r.est).length);
  protected readonly counts = computed(() => countStates(this.fresh.rows()));
  protected readonly filtered = computed(() => filterRecent(this.fresh.rows(), this.query(), this.state()));
  protected readonly kevIds = computed(() => new Set(this.data.rows().map((r) => r.cve)));
  protected readonly fromDay = computed(() => this.fresh.loadedDays().at(-1) ?? '');
  protected readonly toDay = computed(() => this.fresh.loadedDays()[0] ?? '');

  ngOnInit(): void {
    void this.fresh.load();
    void this.data.load(); // only to mark entries that are also in the known-exploited catalog
  }

  protected errorMessage(): string {
    const s = this.fresh.state();
    return s.status === 'error' ? s.message : '';
  }

  protected setQuery(e: Event): void {
    this.query.set((e.target as HTMLInputElement).value.slice(0, 200));
    this.syncUrl();
  }

  protected setState(e: Event): void {
    const v = (e.target as HTMLSelectElement).value;
    this.state.set(isStateFilter(v) ? v : 'all');
    this.syncUrl();
  }

  private syncUrl(): void {
    const q = this.query().trim();
    void this.router.navigate([], {
      queryParams: { q: q || null, state: this.state() === 'all' ? null : this.state() },
      replaceUrl: true,
    });
  }
}
