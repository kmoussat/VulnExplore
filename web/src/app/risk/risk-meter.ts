import { Component, computed, input } from '@angular/core';
import { Icon, IconName } from '../icons/icon';
import { TPipe } from '../i18n/t.pipe';
import { LEVEL_FROM, LEVEL_LABEL, MAX_POINTS, Risk } from './risk';

const ICON: Record<string, IconName> = { kev: 'exploited', ransomware: 'ransomware', exploit: 'exploit', epss: 'chart', cvss: 'warning', deadline: 'deadline', recent: 'fresh' };

/** The urgency of a known exploited CVE as a meter, with every reason and its points. */
@Component({
  selector: 'app-risk-meter',
  imports: [TPipe, Icon],
  templateUrl: './risk-meter.html',
  styleUrl: './risk-meter.scss',
})
export class RiskMeter {
  readonly risk = input.required<Risk>();
  /** compact: the number and the level only (for lists) */
  readonly compact = input(false);
  protected readonly label = computed(() => LEVEL_LABEL[this.risk().level]);
  protected readonly pct = computed(() => (this.risk().points / MAX_POINTS) * 100);
  protected readonly ticks = [LEVEL_FROM.elevated, LEVEL_FROM.high, LEVEL_FROM['act-now']];
  protected iconOf(key: string): IconName {
    return ICON[key] ?? 'info';
  }
}
