import { Component, computed, effect, inject, input, signal, untracked } from '@angular/core';
import { I18nService } from '../i18n/i18n.service';
import { TPipe } from '../i18n/t.pipe';
import { MT_LANGUAGES, TranslateService, externalLinks, mtCode } from './translate.service';

type Phase = 'idle' | 'checking' | 'working' | 'done' | 'error';

/**
 * Shows an English text from the data and offers to translate it, on the device when the browser can. The original is always shown;
 * a translation is added below it and labelled as machine translation.
 */
@Component({
  selector: 'app-mt-box',
  imports: [TPipe],
  templateUrl: './mt-box.html',
  styleUrl: './mt-box.scss',
})
export class MtBox {
  readonly text = input.required<string>();
  /** a CSS class for the paragraphs, so the host page's typography applies */
  readonly textClass = input<string>('ve-text');

  protected readonly i18n = inject(I18nService);
  protected readonly mt = inject(TranslateService);
  protected readonly phase = signal<Phase>('idle');
  protected readonly result = signal('');
  protected readonly chosen = signal<string | null>(null);
  protected readonly note = signal('');

  /** The interface language when it is not English, else whatever the visitor picked. */
  protected readonly target = computed(() => {
    const ui = this.i18n.locale();
    return ui !== 'en' ? mtCode(ui) : this.chosen();
  });
  protected readonly options = computed(() => {
    const names = (() => {
      try {
        return new Intl.DisplayNames([this.i18n.locale()], { type: 'language' });
      } catch {
        return null;
      }
    })();
    return MT_LANGUAGES.map((c) => ({ code: c, name: names?.of(c) ?? c })).sort((a, b) => a.name.localeCompare(b.name));
  });
  protected readonly links = computed(() => (this.target() ? externalLinks(this.text(), this.target()!) : null));

  constructor() {
    // a new text or a new language invalidates an earlier translation
    effect(() => {
      this.text();
      this.target();
      untracked(() => {
        this.phase.set('idle');
        this.result.set('');
        this.note.set('');
      });
    });
  }

  protected pick(e: Event): void {
    const v = (e.target as HTMLSelectElement).value;
    this.chosen.set(v || null);
  }

  protected async run(): Promise<void> {
    const target = this.target();
    if (!target) return;
    this.phase.set('checking');
    const a = await this.mt.availability(target);
    if (a === 'unsupported' || a === 'unavailable') {
      this.phase.set('error');
      this.note.set(a === 'unsupported' ? 'unsupported' : 'unavailable');
      return;
    }
    this.phase.set('working');
    try {
      this.result.set(await this.mt.translate(this.text(), target));
      this.phase.set('done');
    } catch {
      this.phase.set('error');
      this.note.set('failed');
    }
  }
}
