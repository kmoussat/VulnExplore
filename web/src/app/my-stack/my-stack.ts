import { Component, OnInit, computed, effect, inject, signal, untracked } from '@angular/core';
import { tr } from '../i18n/tr';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { InventoryService } from '../inventory/inventory.service';
import { ImportError, MAX_FILE_BYTES, parseInventory } from '../inventory/import';
import { buildIndex, norm } from '../inventory/match';
import { ResultRow, checkInventory, itemLabel } from '../inventory/results';
import { downloadText, toCsv } from '../shared/csv';
import { stackReport } from '../inventory/report';
import { AlertService } from '../alerts/alert.service';
import { StackOverview } from '../stack-overview/stack-overview';
import { diffSnapshot, loadSnapshot, saveSnapshot } from '../inventory/history';
import { SeenService } from '../shared/seen.service';
import { today } from '../shared/dates';
import { cpeToRow, fmtScore, sevLabel } from '../shared/format';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  selector: 'app-my-stack',
  imports: [Skeleton, TPipe, RouterLink, StackOverview],
  templateUrl: './my-stack.html',
  styleUrl: './my-stack.scss',
})
export class MyStack implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly inventory = inject(InventoryService);
  protected readonly fmtScore = fmtScore;
  protected readonly sevLabel = sevLabel;

  protected readonly vendor = signal('');
  protected readonly product = signal('');
  protected readonly version = signal('');
  protected readonly formError = signal('');
  protected readonly importMessage = signal<{ ok: boolean; text: string; warnings: string[] } | null>(null);
  protected readonly replaceOnImport = signal(false);
  protected readonly showAllItems = signal(false);
  protected readonly visibleItems = computed(() => (this.showAllItems() ? this.inventory.items() : this.inventory.items().slice(0, 50)));

  private readonly index = computed(() => buildIndex(this.data.rows()));

  protected readonly vendorOptions = computed(() => [...new Set(this.index().products.map((p) => p.vendor))].sort());
  /** Product suggestions narrow to the typed vendor when there is one. */
  protected readonly productOptions = computed(() => {
    const v = norm(this.vendor());
    const all = this.index().products;
    return [...new Set((v ? all.filter((p) => norm(p.vendor) === v) : all).map((p) => p.product))];
  });

  protected readonly seen = inject(SeenService);

  protected readonly alerts = inject(AlertService);
  private readonly previous = loadSnapshot();
  /** what changed in the match list since the last visit (null on the first visit) */
  protected readonly changes = computed(() => diffSnapshot(this.previous, this.results().map((r) => r.match.row.cve)));
  protected readonly previousAt = this.previous?.at ?? '';

  protected readonly newCount = computed(() => this.results().filter((r) => this.seen.isNew(r.match.row.added)).length);

  protected readonly results = computed<ResultRow[]>(() => checkInventory(this.inventory.items(), this.index()));

  protected readonly counts = computed(() => {
    const r = this.results();
    return { total: r.length, affected: r.filter((x) => x.status === 'affected').length, possible: r.filter((x) => x.status === 'possible').length };
  });

  constructor() {
    // remember today's matches for the next visit, once the data and the list are really there
    effect(() => {
      const ready = this.data.state().status === 'ready';
      const items = this.inventory.items();
      const ids = this.results().map((r) => r.match.row.cve);
      if (!ready || !items.length) return;
      untracked(() => saveSnapshot({ at: today(), ids }));
    });
  }

  ngOnInit(): void {
    void this.data.load();
    void this.inventory.load();
  }

  protected async onFile(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = ''; // allow choosing the same file again
    if (!file) return;
    try {
      if (file.size > MAX_FILE_BYTES) throw new ImportError('This file is larger than 20 MB.');
      const parsed = parseInventory(await file.text());
      const r = this.inventory.addMany(parsed.items, this.replaceOnImport());
      const parts = [`${r.added} added`];
      if (r.duplicates) parts.push(`${r.duplicates} already in your list`);
      if (parsed.skipped + r.rejected) parts.push(`${parsed.skipped + r.rejected} skipped (unusable name or too long)`);
      if (r.limited) parts.push(`${r.limited} not added (list limit reached)`);
      this.importMessage.set({ ok: true, text: `Read ${parsed.items.length} products from a ${parsed.format} file: ${parts.join(', ')}.`, warnings: parsed.warnings });
    } catch (e) {
      this.importMessage.set({ ok: false, text: e instanceof ImportError ? e.message : tr('The file could not be read.'), warnings: [] });
    }
  }

  protected readonly itemLabel = itemLabel;

  protected versions(r: ResultRow): string {
    return cpeToRow(r.match.evidence)?.versions ?? '';
  }

  protected onInput(field: 'vendor' | 'product' | 'version', event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    (field === 'vendor' ? this.vendor : field === 'product' ? this.product : this.version).set(value);
  }

  protected add(event: Event): void {
    event.preventDefault();
    const error = this.inventory.add(this.vendor(), this.product(), this.version());
    this.formError.set(error ?? '');
    if (!error) {
      this.product.set('');
      this.version.set('');
    }
  }

  protected exportCsv(): void {
    const header = ['CVE', 'Vulnerability', 'Your products', 'Match', 'Affected versions (NVD)', 'Ransomware use', 'CVSS score', 'CVSS severity', 'EPSS', 'Federal due date', 'Matched on', 'NVD URL'];
    const body = this.results().map((r) => [
      r.match.row.cve, r.match.row.name, r.items.join('; '), r.status === 'affected' ? 'Affects listed version' : 'Version not given',
      this.versions(r), r.match.row.ransomware, r.match.row.cvssBest?.score ?? '', r.match.row.cvssBest?.sev ?? '', r.match.row.epss ?? '',
      r.match.row.due ?? '', r.similar ? 'similar product name' : r.nameOnly ? 'product name only' : 'vendor and product', `https://nvd.nist.gov/vuln/detail/${r.match.row.cve}`,
    ]);
    downloadText(`vulnexplore-my-stack-${today()}.csv`, toCsv(header, body));
  }

  protected exportReport(): void {
    const labels = this.inventory.items().map((i) => itemLabel(i.vendor, i.product, i.version));
    downloadText(`vulnexplore-my-stack-${today()}.md`, stackReport(this.results(), labels, today(), location.origin), 'text/markdown;charset=utf-8');
  }

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }
}
