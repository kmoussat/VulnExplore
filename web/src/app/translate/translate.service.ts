import { Injectable, signal } from '@angular/core';

/** The browser's built-in Translator API (Chrome 138+). It translates on the device: the text is not sent to any server. */
interface TranslatorInstance {
  translate(text: string): Promise<string>;
  destroy?(): void;
}
interface TranslatorStatic {
  availability(o: { sourceLanguage: string; targetLanguage: string }): Promise<'unavailable' | 'downloadable' | 'downloading' | 'available'>;
  create(o: { sourceLanguage: string; targetLanguage: string; monitor?: (m: EventTarget) => void }): Promise<TranslatorInstance>;
}

export type Availability = 'unsupported' | 'unavailable' | 'downloadable' | 'downloading' | 'available';

/**
 * Languages the on-device translator supports, by BCP-47 code. This is the list Chrome documents; availability() is still asked before use,
 * because a language pair can be unavailable on a particular device.
 */
export const MT_LANGUAGES = ['ar', 'bg', 'bn', 'cs', 'da', 'de', 'el', 'es', 'fi', 'fr', 'he', 'hi', 'hr', 'hu', 'id', 'it', 'ja', 'kn', 'ko', 'lt', 'mr', 'nl', 'no', 'pl', 'pt', 'ro', 'ru', 'sk', 'sl', 'sv', 'ta', 'te', 'th', 'tr', 'uk', 'vi', 'zh', 'zh-Hant'] as const;

/** Maps an interface language code to the translator's code. */
export function mtCode(locale: string): string {
  return locale === 'zh-Hans' ? 'zh' : locale;
}

export const MAX_CHARS = 4000;

function api(): TranslatorStatic | null {
  const t = (globalThis as { Translator?: TranslatorStatic }).Translator;
  return t && typeof t.availability === 'function' && typeof t.create === 'function' ? t : null;
}

/** Links to web translators, for browsers without the built-in one. Opening them sends the text to that service, so they are plain links the user clicks. */
export function externalLinks(text: string, target: string): { google: string; deepl: string } {
  const clipped = text.slice(0, 1500);
  return {
    google: `https://translate.google.com/?sl=en&tl=${encodeURIComponent(target)}&text=${encodeURIComponent(clipped)}&op=translate`,
    deepl: `https://www.deepl.com/translator#en/${encodeURIComponent(target.split('-')[0])}/${encodeURIComponent(clipped)}`,
  };
}

@Injectable({ providedIn: 'root' })
export class TranslateService {
  readonly progress = signal<number | null>(null);
  private readonly cache = new Map<string, string>();
  private readonly instances = new Map<string, Promise<TranslatorInstance>>();

  get supported(): boolean {
    return api() !== null;
  }

  async availability(target: string): Promise<Availability> {
    const t = api();
    if (!t) return 'unsupported';
    try {
      return await t.availability({ sourceLanguage: 'en', targetLanguage: mtCode(target) });
    } catch {
      return 'unavailable';
    }
  }

  /**
   * Translates English text. Must be called from a click handler the first time for a language (the model download needs a user gesture).
   * Results are cached, so the same text is never translated twice. Rejects with an Error whose message is safe to show.
   */
  async translate(text: string, target: string): Promise<string> {
    const t = api();
    if (!t) throw new Error('unsupported');
    if (text.length > MAX_CHARS) text = text.slice(0, MAX_CHARS);
    const code = mtCode(target);
    const key = `${code}\u0000${text}`;
    const hit = this.cache.get(key);
    if (hit !== undefined) return hit;
    let inst = this.instances.get(code);
    if (!inst) {
      inst = t.create({
        sourceLanguage: 'en',
        targetLanguage: code,
        monitor: (m) => m.addEventListener('downloadprogress', (e) => this.progress.set(Math.round(((e as unknown as { loaded: number }).loaded ?? 0) * 100))),
      });
      this.instances.set(code, inst);
      inst.catch(() => this.instances.delete(code)); // a failed creation must not be remembered
    }
    try {
      const out = await (await inst).translate(text);
      this.cache.set(key, out);
      return out;
    } finally {
      this.progress.set(null);
    }
  }
}
