import { Component, OnInit, computed, effect, inject, input } from '@angular/core';
import { tr } from '../i18n/tr';
import { Title } from '@angular/platform-browser';
import { RouterLink } from '@angular/router';
import { MtBox } from '../translate/mt-box';
import { WatchButton } from '../watch/watch-button';
import { CalculatorService } from '../cvss/calculator.service';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { isCveId, isSafeUrl, sevLabel } from '../shared/format';
import { cweLabel } from '../shared/cwe-names';
import { metricOrder, STATE_LABEL, ScoreState, bandLabel, groupAffected, metricText, pct } from './recent-model';
import { TPipe } from '../i18n/t.pipe';
import { Skeleton } from '../skeleton/skeleton';

@Component({
  selector: 'app-recent-detail',
  imports: [Skeleton, TPipe, RouterLink, MtBox, WatchButton],
  templateUrl: './recent-detail.html',
  styleUrl: './recent-detail.scss',
})
export class RecentDetail implements OnInit {
  readonly id = input<string>('');
  protected readonly fresh = inject(FreshService);
  protected readonly data = inject(DataService);
  protected readonly calc = inject(CalculatorService);
  private readonly title = inject(Title);
  protected readonly sevLabel = sevLabel;
  protected stateLabel(s: ScoreState): string {
    return tr(STATE_LABEL[s]);
  }
  protected readonly bandLabel = bandLabel;
  protected readonly pct = pct;
  protected readonly cweLabel = cweLabel;
  protected readonly groupAffected = groupAffected;
  protected readonly metricText = metricText;
  protected get metricOrder(): string[] {
    return metricOrder();
  }

  protected readonly valid = computed(() => isCveId(this.id()));
  protected readonly row = computed(() => this.fresh.find(this.id()));
  protected readonly inKev = computed(() => this.data.rows().some((r) => r.cve === this.id()));
  /** The CVE may be in the window but on a day that is not loaded yet. */
  protected readonly pending = computed(() => this.fresh.state().status === 'ready' && !this.row() && this.fresh.moreDays() > 0);
  protected readonly safeRefs = computed(() => (this.row()?.rec.refs ?? []).filter(isSafeUrl));

  constructor() {
    effect(() => this.title.setTitle(`${this.valid() ? this.id() : 'Not found'} | VulnExplore`));
  }

  ngOnInit(): void {
    void this.fresh.load().then(() => (this.row() ? undefined : this.fresh.loadAll()));
    void this.data.load();
  }

  protected bandEntries(e: { bands: Record<string, number> }): [string, number][] {
    return Object.entries(e.bands).sort((a, b) => b[1] - a[1]);
  }

  protected inferredNotice(): string {
    return this.fresh.inferredInfo()?.notice ?? '';
  }

  protected errorMessage(): string {
    const s = this.fresh.state();
    return s.status === 'error' ? s.message : '';
  }

  protected cweUrl(cwe: string): string | null {
    const m = /^CWE-(\d+)$/.exec(cwe);
    return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null;
  }
}
