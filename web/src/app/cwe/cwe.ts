import { Component, OnInit, computed, effect, inject, input, signal } from '@angular/core';
import { tr } from '../i18n/tr';
import { Title } from '@angular/platform-browser';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { fmtScore, sevLabel } from '../shared/format';
import { cweLabel, CWE_NAMES } from '../shared/cwe-names';
import { summarize } from '../shared/stats';
import { ColumnToggle, ColumnDef } from '../columns/column-toggle';
import { cweExplain } from '../shared/cwe-explain';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  selector: 'app-cwe',
  imports: [Skeleton, TPipe, RouterLink, ColumnToggle],
  templateUrl: './cwe.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Cwe implements OnInit {
  readonly id = input<string>('');
  protected readonly data = inject(DataService);
  private readonly title = inject(Title);
  protected readonly fmtScore = fmtScore;
  protected readonly sevLabel = sevLabel;
  protected readonly shown = signal(100);
  protected readonly hiddenCols = signal<Set<string>>(new Set());
  protected readonly cols: ColumnDef[] = [{ id: 'vendor', label: 'Vendor' }, { id: 'product', label: 'Product' }, { id: 'added', label: 'Added' }, { id: 'ransom', label: 'Ransomware' }, { id: 'cvss', label: 'CVSS' }, { id: 'epss', label: 'EPSS' }];

  protected readonly valid = computed(() => /^CWE-\d{1,5}$/.test(this.id()));
  protected readonly label = computed(() => (this.valid() ? cweLabel(this.id()) : tr('Not found')));
  protected readonly known = computed(() => this.valid() && this.id() in CWE_NAMES);
  protected readonly rows = computed(() =>
    this.valid() ? this.data.rows().filter((r) => r.allCwes.includes(this.id())).sort((a, b) => b.added.localeCompare(a.added) || b.cve.localeCompare(a.cve)) : [],
  );
  protected readonly explain = computed(() => (this.valid() ? cweExplain(this.id()) : null));
  protected readonly summary = computed(() => summarize(this.rows()));
  protected readonly visible = computed(() => this.rows().slice(0, this.shown()));
  protected readonly topVendors = computed(() => {
    const m = new Map<string, number>();
    for (const r of this.rows()) m.set(r.vendor, (m.get(r.vendor) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 8);
  });
  protected readonly mitreUrl = computed(() => `https://cwe.mitre.org/data/definitions/${this.id().slice(4)}.html`);

  constructor() {
    effect(() => this.title.setTitle(`${this.label()} | VulnExplore`));
  }

  ngOnInit(): void {
    void this.data.load();
  }

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }
}
