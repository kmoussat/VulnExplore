import { Component, OnInit, computed, inject } from '@angular/core';
import { DataService } from '../data/data.service';
import { Bucket, computeTrends } from '../shared/trends';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  imports: [Skeleton, TPipe],
  selector: 'app-trends',
  templateUrl: './trends.html',
  styleUrl: './trends.scss',
})
export class Trends implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly t = computed(() => computeTrends(this.data.rows()));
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
