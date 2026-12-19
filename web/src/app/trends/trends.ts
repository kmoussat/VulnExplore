import { Component, OnInit, computed, inject } from '@angular/core';
import { DataService } from '../data/data.service';
import { Bucket, computeTrends } from '../shared/trends';
import { TPipe } from '../i18n/t.pipe';
import { RouterLink } from '@angular/router';
import { AreaChart, Treemap } from '../charts/charts';
import { cweLabel } from '../shared/cwe-names';
import { slug } from '../shared/slug';
import { topCwes, vendorTable } from '../shared/stats';
import { tr } from '../i18n/tr';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  imports: [Skeleton, TPipe, RouterLink, AreaChart, Treemap],
  selector: 'app-trends',
  templateUrl: './trends.html',
  styleUrl: './trends.scss',
})
export class Trends implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly t = computed(() => computeTrends(this.data.rows()));
  protected readonly monthLabels = computed(() => this.t().months.map((m) => m.label));
  protected readonly areaSeries = computed(() => {
    const labels = this.monthLabels();
    const ransom = new Map<string, number>();
    for (const r of this.data.rows()) if (r.ransomwareKnown) ransom.set(r.added.slice(0, 7), (ransom.get(r.added.slice(0, 7)) ?? 0) + 1);
    return [
      { name: tr('Added to the catalog'), values: this.t().months.map((m) => m.value) },
      { name: tr('Of them used in ransomware'), values: labels.map((l) => ransom.get(l) ?? 0) },
    ];
  });
  protected readonly vendorTiles = computed(() => vendorTable(this.data.rows(), slug).map((v) => ({ id: v.slug, label: v.vendor, value: v.count })).sort((a, b) => b.value - a.value).slice(0, 24));
  protected readonly vendorLink = (id: string): string[] => ['/vendor', id];
  protected readonly cweRank = computed(() => topCwes(this.data.rows(), 10));
  protected readonly cweMax = computed(() => Math.max(1, ...this.cweRank().map((c) => c.count)));
  protected readonly cweLabel = cweLabel;
  protected readonly maxMonth = computed(() => Math.max(1, ...this.t().months.map((m) => m.value)));

  ngOnInit(): void {
    void this.data.load();
  }

  protected pct(value: number, of: number): number {
    return of > 0 ? (value / of) * 100 : 0;
  }

  protected maxOf(b: Bucket[]): number {
    return Math.max(1, ...b.map((x) => x.value));
  }

  protected share(value: number, total: number): string {
    return total ? `${((value / total) * 100).toFixed(1)}%` : '0%';
  }

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }
}
