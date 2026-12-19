import { Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { Icon } from '../icons/icon';
import { TPipe } from '../i18n/t.pipe';
import { overview } from '../inventory/overview';
import { ResultRow } from '../inventory/results';
import { RiskMeter } from '../risk/risk-meter';
import { SourceNote } from '../source-note/source-note';
import { fmtScore } from '../shared/format';

/** The stack check as a dashboard: totals, where the exposure is, and which matches to deal with first. */
@Component({
  selector: 'app-stack-overview',
  imports: [RouterLink, TPipe, Icon, RiskMeter, SourceNote],
  templateUrl: './stack-overview.html',
  styleUrl: './stack-overview.scss',
})
export class StackOverview {
  readonly results = input.required<ResultRow[]>();
  private readonly data = inject(DataService);
  protected readonly o = computed(() => overview(this.results(), this.data.rows()));
  protected readonly maxExposure = computed(() => Math.max(1, ...this.o().exposure.map((e) => e.count)));
  protected readonly maxYear = computed(() => Math.max(1, ...this.o().years.map((y) => y.count)));
  protected readonly fmtScore = fmtScore;
  protected pct(v: number): string {
    return `${Math.round(v * 100)}%`;
  }
}
