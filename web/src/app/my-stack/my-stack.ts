import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { InventoryService } from '../inventory/inventory.service';
import { ImportError, MAX_FILE_BYTES, parseInventory } from '../inventory/import';
import { Match, buildIndex, matchItem, norm, rankMatches } from '../inventory/match';
import { downloadText, toCsv } from '../shared/csv';
import { today } from '../shared/dates';
import { cpeToRow, fmtScore, sevLabel } from '../shared/format';

export interface ResultRow {
  match: Match;
  /** every inventory item that this CVE matched (usually one) */
  items: string[];
  status: 'affected' | 'possible';
  /** every contributing item had no vendor, so only the product name was compared */
  nameOnly: boolean;
  /** every contributing match needed a simplified product name (log4j-core -> log4j) */
  similar: boolean;
}

@Component({
  selector: 'app-my-stack',
  imports: [RouterLink],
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

  protected readonly results = computed<ResultRow[]>(() => {
    const index = this.index();
    const byCve = new Map<string, ResultRow>();
    const ranked = rankMatches(this.inventory.items().flatMap((item) => matchItem(item, index)));
    for (const m of ranked) {
      const label = this.itemLabel(m.item.vendor, m.item.product, m.item.version);
      const existing = byCve.get(m.row.cve);
      if (!existing) {
        byCve.set(m.row.cve, { match: m, items: [label], status: m.status, nameOnly: m.nameOnly, similar: m.via === 'similar' });
      } else {
        if (!existing.items.includes(label)) existing.items.push(label);
        if (m.status === 'affected') existing.status = 'affected';
        if (!m.nameOnly) existing.nameOnly = false;
        if (m.via === 'exact') existing.similar = false;
      }
    }
    return [...byCve.values()];
  });

  protected readonly counts = computed(() => {
    const r = this.results();
    return { total: r.length, affected: r.filter((x) => x.status === 'affected').length, possible: r.filter((x) => x.status === 'possible').length };
  });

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
      this.importMessage.set({ ok: false, text: e instanceof ImportError ? e.message : 'The file could not be read.', warnings: [] });
    }
  }

  protected itemLabel(vendor: string, product: string, version: string): string {
    return [vendor, product, version].filter(Boolean).join(' ');
  }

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

  protected errorMessage(): string {
    const s = this.data.state();
    return s.status === 'error' ? s.message : '';
  }
}
