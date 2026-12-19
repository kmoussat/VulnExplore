import { Component, OnInit, computed, effect, inject, input, signal } from '@angular/core';
import { Title } from '@angular/platform-browser';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { KevRow } from '../data/models';
import { Icon } from '../icons/icon';
import { TPipe } from '../i18n/t.pipe';
import { fmtScore, cpeToRow, sevLabel } from '../shared/format';
import { slug } from '../shared/slug';
import { summarize } from '../shared/stats';
import { Skeleton } from '../skeleton/skeleton';

export interface VersionRange {
  vendor: string;
  product: string;
  versions: string;
  cves: number;
}

/** The affected version ranges NVD lists for the rows of one product, with how many CVEs name each. Pure. */
export function versionRanges(rows: KevRow[]): VersionRange[] {
  const m = new Map<string, VersionRange>();
  for (const r of rows) {
    const seen = new Set<string>();
    for (const c of r.nvd?.cpes ?? []) {
      const p = cpeToRow(c);
      if (!p || p.part !== 'Application') continue;
      const key = `${p.vendor}\u0000${p.product}\u0000${p.versions}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const e = m.get(key) ?? { vendor: p.vendor, product: p.product, versions: p.versions, cves: 0 };
      e.cves++;
      m.set(key, e);
    }
  }
  return [...m.values()].sort((a, b) => b.cves - a.cves || a.versions.localeCompare(b.versions));
}

@Component({
  selector: 'app-product',
  imports: [RouterLink, TPipe, Icon, Skeleton],
  templateUrl: './product.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Product implements OnInit {
  readonly vendorSlug = input<string>('', { alias: 'vendor' });
  readonly productSlug = input<string>('', { alias: 'product' });
  protected readonly data = inject(DataService);
  private readonly title = inject(Title);
  protected readonly fmtScore = fmtScore;
  protected readonly sevLabel = sevLabel;
  protected readonly shown = signal(30);

  protected readonly rows = computed(() => this.data.rows().filter((r) => slug(r.vendor) === this.vendorSlug() && slug(r.product) === this.productSlug()).sort((a, b) => b.added.localeCompare(a.added) || b.cve.localeCompare(a.cve)));
  protected readonly name = computed(() => (this.rows()[0] ? `${this.rows()[0].vendor} ${this.rows()[0].product}` : ''));
  protected readonly summary = computed(() => summarize(this.rows()));
  protected readonly ranges = computed(() => versionRanges(this.rows()));
  protected readonly vendorName = computed(() => this.rows()[0]?.vendor ?? '');

  constructor() {
    effect(() => this.title.setTitle(`${this.name() || 'Product not found'} | VulnExplore`));
  }

  ngOnInit(): void {
    void this.data.load();
  }
}
