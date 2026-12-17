import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { ClrDatagridModule, ClrDatagridSortOrder } from '@clr/angular';
import { DataService } from '../data/data.service';

@Component({
  selector: 'app-kev-table',
  imports: [ClrDatagridModule],
  templateUrl: './kev-table.html',
  styleUrl: './kev-table.scss',
})
export class KevTable implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly SortDesc = ClrDatagridSortOrder.DESC;

  protected readonly query = signal('');
  protected readonly onlyRansomware = signal(false);
  protected readonly onlyLikely = signal(false);

  /** EPSS at or above this is "likely to be exploited soon" for the quick filter (10%, a common but arbitrary cut). */
  protected readonly likelyThreshold = 0.1;

  protected readonly filtered = computed(() => {
    const q = this.query().trim().toLowerCase();
    return this.data.rows().filter((r) => {
      if (this.onlyRansomware() && !r.ransomwareKnown) return false;
      if (this.onlyLikely() && (r.epss ?? 0) < this.likelyThreshold) return false;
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

  protected readonly stats = computed(() => {
    const rows = this.data.rows();
    return {
      total: rows.length,
      likely: rows.filter((r) => (r.epss ?? 0) >= this.likelyThreshold).length,
      ransomware: rows.filter((r) => r.ransomwareKnown).length,
    };
  });

  ngOnInit(): void {
    void this.data.load();
  }

  /** EPSS as a percentage; extremes are shown as bounds so near-100% scores stay distinguishable from 100%. */
  protected fmtScore(v: number | null): string {
    if (v === null) return 'No score';
    const pct = v * 100;
    if (pct >= 99.95 && pct < 100) return '>99.9%';
    if (pct > 0 && pct < 0.1) return '<0.1%';
    return pct.toFixed(1) + '%';
  }

  protected sevLabel(sev: string | null): string {
    return sev ? sev.charAt(0).toUpperCase() + sev.slice(1) : 'Unrated';
  }

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }

  protected setQuery(event: Event): void {
    this.query.set((event.target as HTMLInputElement).value);
  }

  protected toggle(flag: 'ransom' | 'likely', event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    (flag === 'ransom' ? this.onlyRansomware : this.onlyLikely).set(checked);
  }
}
