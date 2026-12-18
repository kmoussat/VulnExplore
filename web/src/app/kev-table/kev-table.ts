import { Component, OnInit, computed, effect, inject, signal, untracked } from '@angular/core';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { KevRow } from '../data/models';
import { downloadText, toCsv } from '../shared/csv';
import { dueInfo, today } from '../shared/dates';
import { fmtScore, sevLabel } from '../shared/format';
import { SeenService } from '../shared/seen.service';
import { TPipe } from '../i18n/t.pipe';

/** Federal deadlines within this many days count as "upcoming" for the filter. */
export const DUE_SOON_DAYS = 30;

@Component({
  selector: 'app-kev-table',
  imports: [TPipe, ClrDatagridModule, RouterLink],
  templateUrl: './kev-table.html',
  styleUrl: './kev-table.scss',
})
export class KevTable implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly seen = inject(SeenService);
  private readonly router = inject(Router);
  protected readonly SortDesc = ClrDatagridSortOrder.DESC;

  // Filters start from the URL (?q=&ransom=1&likely=1&new=1&due=1) so a filtered view can be shared or bookmarked.
  private readonly params = inject(ActivatedRoute).snapshot.queryParamMap;
  protected readonly query = signal((this.params.get('q') ?? '').slice(0, 200));
  protected readonly vendor = signal((this.params.get('vendor') ?? '').slice(0, 100));
  protected readonly onlyRansomware = signal(this.params.get('ransom') === '1');
  protected readonly onlyLikely = signal(this.params.get('likely') === '1');
  protected readonly onlyNew = signal(this.params.get('new') === '1');
  protected readonly onlyDue = signal(this.params.get('due') === '1');

  /** EPSS at or above this is "likely to be exploited soon" for the quick filter (10%, a common but arbitrary cut). */
  protected readonly likelyThreshold = 0.1;
  private readonly now = today();

  protected readonly maxAdded = computed(() => this.data.rows().reduce((m, r) => (r.added > m ? r.added : m), ''));

  protected isDueSoon(r: KevRow): boolean {
    const d = dueInfo(r.due, this.now);
    return (d.state === 'upcoming' || d.state === 'today') && (d.days ?? 0) <= DUE_SOON_DAYS;
  }

  protected readonly filtered = computed(() => {
    const q = this.query().trim().toLowerCase();
    return this.data.rows().filter((r) => {
      const v = this.vendor().trim().toLowerCase();
      if (v && r.vendor.toLowerCase() !== v) return false;
      if (this.onlyRansomware() && !r.ransomwareKnown) return false;
      if (this.onlyLikely() && (r.epss ?? 0) < this.likelyThreshold) return false;
      if (this.onlyNew() && !this.seen.isNew(r.added)) return false;
      if (this.onlyDue() && !this.isDueSoon(r)) return false;
      if (!q) return true;
      return (
        r.cve.toLowerCase().includes(q) ||
        r.vendor.toLowerCase().includes(q) ||
        r.product.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.allCwes.some((c) => c.toLowerCase().includes(q))
      );
    });
  });

  protected readonly vendors = computed(() => [...new Set(this.data.rows().map((r) => r.vendor))].sort((a, b) => a.localeCompare(b)));

  protected readonly stats = computed(() => {
    const rows = this.data.rows();
    return {
      total: rows.length,
      likely: rows.filter((r) => (r.epss ?? 0) >= this.likelyThreshold).length,
      ransomware: rows.filter((r) => r.ransomwareKnown).length,
      newCount: rows.filter((r) => this.seen.isNew(r.added)).length,
      dueSoon: rows.filter((r) => this.isDueSoon(r)).length,
    };
  });

  constructor() {
    // keep the address bar in step with the filters (default values are left out)
    effect(() => {
      const queryParams = {
        q: this.query().trim() || null,
        vendor: this.vendor().trim() || null,
        ransom: this.onlyRansomware() ? '1' : null,
        likely: this.onlyLikely() ? '1' : null,
        new: this.onlyNew() ? '1' : null,
        due: this.onlyDue() ? '1' : null,
      };
      untracked(() => void this.router.navigate([], { queryParams, queryParamsHandling: 'merge', replaceUrl: true }));
    });
    // once data is shown, remember the newest entry so the next visit can flag what was added since
    effect(() => {
      const max = this.maxAdded();
      if (this.data.state().status === 'ready' && max) untracked(() => this.seen.record(max));
    });
  }

  ngOnInit(): void {
    void this.data.load();
  }

  protected readonly fmtScore = fmtScore;
  protected readonly sevLabel = sevLabel;

  /** Only upcoming deadlines are worth a label in the table; most of the catalog is long past its deadline. */
  protected dueLabel(r: KevRow): string {
    const d = dueInfo(r.due, this.now);
    return d.state === 'upcoming' || d.state === 'today' ? d.label : '';
  }

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }

  protected setQuery(event: Event): void {
    this.query.set((event.target as HTMLInputElement).value);
  }

  protected setVendor(event: Event): void {
    this.vendor.set((event.target as HTMLInputElement).value);
  }

  protected toggle(flag: 'ransom' | 'likely' | 'new' | 'due', event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    const target = { ransom: this.onlyRansomware, likely: this.onlyLikely, new: this.onlyNew, due: this.onlyDue }[flag];
    target.set(checked);
  }

  protected markAllSeen(): void {
    this.seen.markAllSeen(this.maxAdded());
    this.onlyNew.set(false);
  }

  protected exportCsv(): void {
    const rows = this.filtered();
    const header = ['CVE', 'Vendor', 'Product', 'Vulnerability', 'Added', 'Federal due date', 'Ransomware use', 'CVSS score', 'CVSS severity', 'EPSS', 'EPSS percentile', 'CWE', 'NVD URL'];
    const body = rows.map((r) => [
      r.cve, r.vendor, r.product, r.name, r.added, r.due ?? '', r.ransomware, r.cvssBest?.score ?? '', r.cvssBest?.sev ?? '',
      r.epss ?? '', r.percentile ?? '', r.allCwes.join('; '), `https://nvd.nist.gov/vuln/detail/${r.cve}`,
    ]);
    downloadText(`vulnexplore-known-exploited-${today()}.csv`, toCsv(header, body));
  }
}
