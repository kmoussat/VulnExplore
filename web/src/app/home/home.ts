import { Component, OnInit, computed, inject } from '@angular/core';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { KevRow } from '../data/models';
import { dueInfo, today } from '../shared/dates';
import { SeenService } from '../shared/seen.service';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

/** Query parameters the exploited table understands: an old link such as /?q=fortinet must still land there. */
const TABLE_PARAMS = ['q', 'vendor', 'ransom', 'likely', 'new', 'due', 'exploit'];
const DIGEST_ROWS = 5;
const SOON_DAYS = 7;

@Component({
  selector: 'app-home',
  imports: [Skeleton, TPipe, RouterLink],
  templateUrl: './home.html',
  styleUrl: './home.scss',
})
export class Home implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly fresh = inject(FreshService);
  protected readonly seen = inject(SeenService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  private readonly now = today();

  protected readonly rows = this.data.rows;

  protected readonly stats = computed(() => {
    const r = this.rows();
    const days = this.fresh.index();
    const week = days.slice(0, 7);
    return {
      kev: r.length,
      ransomware: r.filter((x) => x.ransomwareKnown).length,
      recent: week.reduce((n, d) => n + d.count, 0),
      unscored: week.reduce((n, d) => n + d.unscored, 0),
      hasRecent: days.length > 0,
    };
  });

  /** KEV entries added since the visitor's last visit, newest first. Empty on a first visit. */
  protected readonly newSince = computed(() => {
    const all = this.rows().filter((r) => this.seen.isNew(r.added));
    return { total: all.length, shown: all.sort((a, b) => b.added.localeCompare(a.added) || b.cve.localeCompare(a.cve)).slice(0, DIGEST_ROWS) };
  });

  /** Federal remediation deadlines in the next week, soonest first. */
  protected readonly dueSoon = computed(() => {
    const all = this.rows()
      .map((r) => ({ r, d: dueInfo(r.due, this.now) }))
      .filter((x) => (x.d.state === 'upcoming' || x.d.state === 'today') && (x.d.days ?? 99) <= SOON_DAYS)
      .sort((a, b) => (a.d.days ?? 0) - (b.d.days ?? 0) || a.r.cve.localeCompare(b.r.cve));
    return { total: all.length, shown: all.slice(0, DIGEST_ROWS) };
  });

  /** The most recently added known exploited CVEs, for a first visit when there is no "since" yet. */
  protected readonly latest = computed(() => [...this.rows()].sort((a, b) => b.added.localeCompare(a.added) || b.cve.localeCompare(a.cve)).slice(0, DIGEST_ROWS));

  ngOnInit(): void {
    const q = this.route.snapshot.queryParamMap;
    if (TABLE_PARAMS.some((k) => q.has(k))) {
      const queryParams: Record<string, string> = {};
      for (const k of TABLE_PARAMS) if (q.has(k)) queryParams[k] = q.get(k) ?? '';
      void this.router.navigate(['/exploited'], { queryParams, replaceUrl: true });
      return;
    }
    void this.data.load();
    void this.fresh.loadIndex();
  }

  protected readonly maxAdded = computed(() => this.rows().reduce((m, r) => (r.added > m ? r.added : m), ''));

  protected kevName(r: KevRow): string {
    return r.name || `${r.vendor} ${r.product}`;
  }
}
