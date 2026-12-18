import { Component, computed, effect, inject, signal, untracked } from '@angular/core';
import { tr } from '../i18n/tr';
import { ClrModalModule } from '@clr/angular';
import { copyText } from '../shared/ticket';
import { CalculatorService } from './calculator.service';
import { Severity } from './common';
import { V3_DEFAULT, V3_GROUPS, V3Metrics, V3Version, formatV3, parseV3, scoreV3, severityV3 } from './v3';
import { V4_DEFAULT, V4_GROUPS, V4Metrics, formatV4, nomenclatureV4, parseV4, scoreV4, severityV4 } from './v4';
import { TPipe } from '../i18n/t.pipe';

type Mode = '3' | '4';

@Component({
  selector: 'app-cvss-calculator',
  imports: [TPipe, ClrModalModule],
  templateUrl: './calculator.html',
  styleUrl: './calculator.scss',
})
export class CvssCalculator {
  protected readonly svc = inject(CalculatorService);

  protected readonly mode = signal<Mode>('4');
  protected readonly v3 = signal<V3Metrics>({ ...V3_DEFAULT });
  protected readonly v3Version = signal<V3Version>('3.1');
  protected readonly v4 = signal<V4Metrics>({ ...V4_DEFAULT });
  protected readonly vectorText = signal(formatV4(V4_DEFAULT));
  protected readonly error = signal('');
  protected readonly copied = signal('');

  protected get v3Groups() {
    return V3_GROUPS;
  }
  protected get v4Groups() {
    return V4_GROUPS;
  }

  protected readonly score = computed(() => (this.mode() === '3' ? scoreV3(this.v3(), this.v3Version()) : scoreV4(this.v4())));
  protected readonly severity = computed<Severity>(() => (this.mode() === '3' ? severityV3(this.score()) : severityV4(this.score())));
  protected readonly vector = computed(() => (this.mode() === '3' ? formatV3(this.v3(), this.v3Version()) : formatV4(this.v4())));
  protected readonly kind = computed(() => (this.mode() === '3' ? `CVSS v${this.v3Version()} base score` : `${nomenclatureV4(this.v4())} score (CVSS v4.0)`));

  constructor() {
    // Load a vector handed over by the page that opened the dialog.
    effect(() => {
      if (!this.svc.isOpen()) return;
      const pending = this.svc.pending();
      if (pending) {
        untracked(() => {
          this.vectorText.set(pending);
          this.applyText(pending);
          this.svc.pending.set(null);
        });
      }
    });
  }

  protected setMode(mode: Mode): void {
    this.mode.set(mode);
    this.error.set('');
    this.vectorText.set(this.vector());
  }

  protected value(key: string): string {
    return this.mode() === '3' ? this.v3()[key as keyof V3Metrics] : (this.v4()[key] ?? 'X');
  }

  protected choose(key: string, value: string): void {
    if (this.mode() === '3') {
      this.v3.update((m) => ({ ...m, [key]: value }));
    } else {
      this.v4.update((m) => {
        const next = { ...m };
        if (value === 'X') delete next[key];
        else next[key] = value;
        return next;
      });
    }
    this.error.set('');
    this.vectorText.set(this.vector());
  }

  protected onVectorInput(e: Event): void {
    const text = (e.target as HTMLInputElement).value.slice(0, 500);
    this.vectorText.set(text);
    if (text.trim()) this.applyText(text);
    else this.error.set('');
  }

  /** Load a pasted vector: the version prefix picks the 3.x or 4.0 mode; an invalid vector leaves the calculator unchanged. */
  private applyText(text: string): void {
    const t = text.trim();
    if (t.startsWith('CVSS:4.0')) {
      const p = parseV4(t);
      if (!p.ok) return void this.error.set(p.error);
      this.v4.set(p.value);
      this.mode.set('4');
    } else {
      const p = parseV3(t);
      if (!p.ok) return void this.error.set(p.error);
      this.v3.set(p.value.metrics);
      this.v3Version.set(p.value.version);
      this.mode.set('3');
    }
    this.error.set('');
  }

  protected reset(): void {
    this.v3.set({ ...V3_DEFAULT });
    this.v4.set({ ...V4_DEFAULT });
    this.error.set('');
    this.vectorText.set(this.vector());
  }

  protected async copyVector(): Promise<void> {
    const ok = await copyText(this.vector());
    this.copied.set(ok ? tr('Vector copied.') : tr('Could not copy. Select the vector text instead.'));
    setTimeout(() => this.copied.set(''), 3000);
  }

  protected labelFor(sev: Severity): string {
    return tr(sev === 'none' ? 'None' : sev.charAt(0).toUpperCase() + sev.slice(1));
  }
}
