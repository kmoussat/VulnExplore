import { Component, OnInit, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { ageLabel, isStale } from '../shared/dates';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  selector: 'app-status',
  imports: [Skeleton, TPipe, RouterLink],
  templateUrl: './status.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Status implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly fresh = inject(FreshService);

  protected readonly m = this.data.manifest;
  protected readonly age = computed(() => (this.m() ? ageLabel(this.m()!.generated_at) : ''));
  protected readonly stale = computed(() => (this.m() ? isStale(this.m()!.generated_at) : false));
  protected readonly files = computed(() => {
    const f = this.m()?.files ?? {};
    const sizes = Object.values(f).map((x) => x.bytes);
    return { count: sizes.length, bytes: sizes.reduce((a, b) => a + b, 0) };
  });
  protected readonly window = computed(() => {
    const d = this.m()?.fresh_days ?? [];
    return d.length ? { from: [...d].sort()[0], to: [...d].sort().at(-1)! } : null;
  });

  ngOnInit(): void {
    void this.data.load();
    void this.fresh.loadInfo();
  }

  protected mb(bytes: number): string {
    return (bytes / 1e6).toFixed(1) + ' MB';
  }
}
