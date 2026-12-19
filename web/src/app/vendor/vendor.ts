import { Component, OnInit, computed, effect, inject, input, signal } from '@angular/core';
import { Title } from '@angular/platform-browser';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { KevRow } from '../data/models';
import { fmtScore, sevLabel } from '../shared/format';
import { slug } from '../shared/slug';
import { ColumnToggle, ColumnDef } from '../columns/column-toggle';
import { perYear, summarize, topCwes } from '../shared/stats';
import { cweLabel } from '../shared/cwe-names';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

const PAGE = 100;

@Component({
  selector: 'app-vendor',
  imports: [Skeleton, TPipe, RouterLink, ColumnToggle],
  templateUrl: './vendor.html',
  styleUrl: './vendor.scss',
})
export class Vendor implements OnInit {
  protected readonly productSlug = slug;
  readonly id = input<string>('');
  protected readonly data = inject(DataService);
  private readonly title = inject(Title);
  protected readonly fmtScore = fmtScore;
  protected readonly sevLabel = sevLabel;
  protected readonly shown = signal(PAGE);
  protected readonly hiddenCols = signal<Set<string>>(new Set());
  protected readonly cols: ColumnDef[] = [{ id: 'product', label: 'Product' }, { id: 'name', label: 'Vulnerability' }, { id: 'added', label: 'Added' }, { id: 'ransom', label: 'Ransomware' }, { id: 'cvss', label: 'CVSS' }, { id: 'epss', label: 'EPSS' }];

  /** The slug is only ever compared with slugs computed from the data, so a hostile value cannot reach any URL or markup. */
  protected readonly rows = computed<KevRow[]>(() =>
    this.data.rows().filter((r) => slug(r.vendor) === this.id()).sort((a, b) => b.added.localeCompare(a.added) || b.cve.localeCompare(a.cve)),
  );
  protected readonly name = computed(() => this.rows()[0]?.vendor ?? '');
  protected readonly summary = computed(() => summarize(this.rows()));
  protected readonly years = computed(() => perYear(this.rows()));
  protected readonly maxYear = computed(() => Math.max(1, ...this.years().map((y) => y.count)));
  protected readonly cwes = computed(() => topCwes(this.rows()));
  protected readonly cweLabel = cweLabel;
  protected readonly visible = computed(() => this.rows().slice(0, this.shown()));
  protected readonly hasFeed = computed(() => !!this.data.manifest()?.files?.[`feeds/vendor/${this.id()}.xml`]);

  constructor() {
    effect(() => this.title.setTitle(`${this.name() || 'Vendor not found'} | VulnExplore`));
  }

  ngOnInit(): void {
    void this.data.load();
  }

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }
}
