import { Component, OnInit, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { Icon } from '../icons/icon';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';
import { today } from '../shared/dates';
import { WatchService, Watched, changesBetween, currentState } from '../watch/watch.service';

@Component({
  selector: 'app-watchlist',
  imports: [RouterLink, TPipe, Icon, Skeleton],
  templateUrl: './watchlist.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Watchlist implements OnInit {
  protected readonly watch = inject(WatchService);
  protected readonly data = inject(DataService);
  protected readonly fresh = inject(FreshService);

  protected readonly rows = computed(() =>
    this.watch.items().map((w) => {
      const kev = this.data.rows().find((r) => r.cve === w.id);
      const recent = this.fresh.find(w.id);
      const cur = currentState(kev, recent);
      return { w, kev, recent, cur, changes: changesBetween(w.state, cur), title: kev?.name ?? recent?.rec.desc.slice(0, 120) ?? '' };
    }),
  );
  protected readonly changed = computed(() => this.rows().filter((r) => r.changes.length).length);

  ngOnInit(): void {
    void this.data.load();
    // the recent window is only needed for CVEs that are not in the catalog; load it all so a watched CVE is found
    void this.fresh.load().then(() => this.fresh.loadAll());
  }

  protected seen(r: { w: Watched; cur: ReturnType<typeof currentState> }): void {
    this.watch.markSeen(r.w.id, r.cur);
  }

  protected readonly today = today;
}
