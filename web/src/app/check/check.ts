import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { Icon } from '../icons/icon';
import { TPipe } from '../i18n/t.pipe';
import { buildIndex } from '../inventory/match';
import { checkInventory } from '../inventory/results';
import { RiskMeter } from '../risk/risk-meter';
import { riskOf } from '../risk/risk';
import { Skeleton } from '../skeleton/skeleton';

const clip = (s: string | null, n: number) => (s ?? '').replace(/[\u0000-\u001f\u007f]/g, '').slice(0, n);

/** Quick check of one product and version against the known exploited catalog, without building a stack list. Nothing is stored. */
@Component({
  selector: 'app-check',
  imports: [RouterLink, TPipe, Icon, RiskMeter, Skeleton],
  templateUrl: './check.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Check implements OnInit {
  protected readonly data = inject(DataService);
  private readonly router = inject(Router);
  private readonly q = inject(ActivatedRoute).snapshot.queryParamMap;
  protected readonly vendor = signal(clip(this.q.get('vendor'), 100));
  protected readonly product = signal(clip(this.q.get('product'), 100));
  protected readonly version = signal(clip(this.q.get('version'), 100));

  protected readonly index = computed(() => buildIndex(this.data.rows()));
  protected readonly products = computed(() => [...new Set(this.index().products.map((p) => p.product))].slice(0, 3000));
  protected readonly asked = computed(() => this.product().trim().length > 0);
  protected readonly results = computed(() => {
    if (!this.asked()) return [];
    return checkInventory([{ id: 'check', vendor: this.vendor().trim(), product: this.product().trim(), version: this.version().trim() }], this.index())
      .map((r) => ({ r, risk: riskOf(r.match.row) }));
  });
  protected readonly affected = computed(() => this.results().filter((x) => x.r.status === 'affected').length);

  ngOnInit(): void {
    void this.data.load();
  }

  protected submit(v: string, p: string, ver: string): void {
    this.vendor.set(clip(v, 100));
    this.product.set(clip(p, 100));
    this.version.set(clip(ver, 100));
    void this.router.navigate([], { queryParams: { vendor: this.vendor() || null, product: this.product() || null, version: this.version() || null }, replaceUrl: true });
  }
}
