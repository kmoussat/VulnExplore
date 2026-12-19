import { Component, OnInit, computed, effect, inject, signal, untracked } from '@angular/core';
import { tr } from '../i18n/tr';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { Icon } from '../icons/icon';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { fmtScore, sevLabel } from '../shared/format';
import { narrowSignal } from '../shared/narrow';
import { CardItem, CardList } from '../cards/card-list';
import { Drawer, DrawerData } from '../drawer/drawer';
import { SavedViewsBar } from '../saved-views/saved-views-bar';
import { SavedViewsService } from '../saved-views/saved-views';
import { RecentRow } from './recent-model';
import { STATE_LABEL, ScoreState, StateFilter, bandLabel, countStates, filterRecent, isStateFilter, pct } from './recent-model';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  selector: 'app-recent',
  imports: [Skeleton, TPipe, ClrDatagridModule, RouterLink, CardList, Drawer, SavedViewsBar, Icon],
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
  protected readonly narrow = narrowSignal();
  protected readonly drawerRow = signal<RecentRow | null>(null);
  private trigger: HTMLElement | null = null;

  private score(c: { score: number; sev: string | null } | null): string {
    return c ? `${c.score.toFixed(1)} ${sevLabel(c.sev)}` : tr('None');
  }

  protected readonly cards = computed<CardItem[]>(() =>
    this.filtered().map((r) => ({
      id: r.cve, link: ['/recent', r.cve], subtitle: r.day, title: r.rec.desc.slice(0, 140),
      badges: [{ text: tr(STATE_LABEL[r.state]), kind: r.state === 'none' ? ('danger' as const) : ('plain' as const) }, ...(r.est ? [{ text: tr('Estimated {0}, {1} sure', [bandLabel(r.est.band), pct(r.est.conf)]), kind: 'warning' as const }] : [])],
      facts: [[tr('CVSS 3'), this.score(r.v3)], [tr('CVSS 4'), this.score(r.v4)]] as [string, string][],
    })),
  );

  protected readonly drawer = computed<DrawerData | null>(() => {
    const r = this.drawerRow();
    if (!r) return null;
    return {
      id: r.cve, title: r.rec.desc.slice(0, 120), subtitle: r.day, link: ['/recent', r.cve], description: r.rec.desc.slice(0, 600),
      badges: [{ text: tr(STATE_LABEL[r.state]), kind: r.state === 'none' ? 'danger' : 'plain' }],
      facts: [[tr('Published'), r.day], [tr('CVSS 3'), this.score(r.v3)], [tr('CVSS 4'), this.score(r.v4)], [tr('Weakness types'), r.rec.cwes.join(', ') || tr('None listed')]],
    };
  });

  protected preview(r: RecentRow, e: Event): void {
    this.trigger = e.currentTarget as HTMLElement;
    this.drawerRow.set(r);
  }

  protected closePreview(): void {
    this.drawerRow.set(null);
    this.trigger?.focus?.();
  }

  protected readonly counts = computed(() => countStates(this.fresh.rows()));
  protected readonly filtered = computed(() => filterRecent(this.fresh.rows(), this.query(), this.state()));
  protected readonly kevIds = computed(() => new Set(this.data.rows().map((r) => r.cve)));
  protected readonly fromDay = computed(() => this.fresh.loadedDays().at(-1) ?? '');
  protected readonly toDay = computed(() => this.fresh.loadedDays()[0] ?? '');

  private readonly views = inject(SavedViewsService);

  constructor() {
    effect(() => {
      const a = this.views.applied();
      if (!a || a.page !== 'recent') return;
      untracked(() => {
        this.query.set((a.query['q'] ?? '').slice(0, 200));
        this.state.set(isStateFilter(a.query['state'] ?? null) ? (a.query['state'] as StateFilter) : 'all');
      });
    });
  }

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
