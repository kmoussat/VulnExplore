import { Injectable, computed, signal } from '@angular/core';
import { setActiveTranslator } from './tr';

export interface LocaleInfo {
  code: string;
  /** English name, for the picker's tooltip */
  name: string;
  /** the language's own name, shown in the picker */
  native: string;
  dir: 'ltr' | 'rtl';
  /** share of the interface strings that have a human-reviewable translation (0..1); the rest falls back to English */
  coverage?: number;
}

const KEY = 've-locale';
const ENGLISH: LocaleInfo = { code: 'en', name: 'English', native: 'English', dir: 'ltr', coverage: 1 };
const MAX_MESSAGES = 5000;
const MAX_MESSAGE_LENGTH = 2000;

function read(): string | null {
  try {
    return localStorage.getItem(KEY);
  } catch {
    return null;
  }
}

/** Picks the best catalog for the browser's language list: exact match, then the base language, with Chinese script variants handled. */
export function pickLocale(requested: readonly string[], available: readonly string[]): string {
  const have = new Set(available);
  for (const raw of requested) {
    const tag = raw.replace('_', '-');
    const lower = tag.toLowerCase();
    if (lower.startsWith('zh')) {
      const traditional = /(^|-)(hant|tw|hk|mo)(-|$)/i.test(tag);
      const c = traditional ? 'zh-Hant' : 'zh-Hans';
      if (have.has(c)) return c;
      continue;
    }
    if (have.has(tag)) return tag;
    const base = lower.split('-')[0];
    if (have.has(base)) return base;
  }
  return 'en';
}

/** Fills {0}, {1}... into a message. Values are inserted as text; nothing here can produce markup. */
export function format(message: string, params?: readonly unknown[]): string {
  if (!params?.length) return message;
  return message.replace(/\{(\d+)\}/g, (_, i: string) => String(params[Number(i)] ?? ''));
}

/** Accepts only a plain object of short strings, so a damaged or tampered catalog cannot break the interface. */
export function validateCatalog(doc: unknown): Record<string, string> | null {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
  const out: Record<string, string> = {};
  const entries = Object.entries(doc as Record<string, unknown>);
  if (entries.length > MAX_MESSAGES) return null;
  for (const [k, v] of entries) {
    if (typeof v !== 'string' || v.length > MAX_MESSAGE_LENGTH || k.length > MAX_MESSAGE_LENGTH) return null;
    out[k] = v;
  }
  return out;
}

@Injectable({ providedIn: 'root' })
export class I18nService {
  constructor() {
    setActiveTranslator(this);
  }


  readonly locales = signal<LocaleInfo[]>([ENGLISH]);
  readonly locale = signal<string>('en');
  /** bumped whenever the catalog changes, so the impure `t` pipe re-renders */
  readonly version = signal(0);
  readonly loading = signal(false);
  readonly dir = computed(() => this.locales().find((l) => l.code === this.locale())?.dir ?? 'ltr');
  private messages: Record<string, string> = {};

  /** Loads the list of available languages, then the saved or detected one. Never throws: the interface stays in English on any failure. */
  async init(): Promise<void> {
    try {
      const res = await fetch(new URL('i18n/index.json', document.baseURI).toString());
      if (res.ok) {
        const list = (await res.json()) as LocaleInfo[];
        const clean = Array.isArray(list)
          ? list.filter((l) => l && typeof l.code === 'string' && /^[a-zA-Z]{2,3}(-[A-Za-z0-9]{2,8})?$/.test(l.code) && typeof l.native === 'string' && typeof l.name === 'string')
              .map((l) => ({ code: l.code, name: l.name, native: l.native, dir: l.dir === 'rtl' ? ('rtl' as const) : ('ltr' as const), coverage: typeof l.coverage === 'number' ? l.coverage : undefined }))
          : [];
        this.locales.set([ENGLISH, ...clean.filter((l) => l.code !== 'en')]);
      }
    } catch (err) {
      console.warn('Language list unavailable:', err);
    }
    const codes = this.locales().map((l) => l.code);
    const saved = read();
    const want = saved && codes.includes(saved) ? saved : pickLocale(typeof navigator === 'undefined' ? [] : [...(navigator.languages ?? [navigator.language])], codes);
    await this.setLocale(want, false);
  }

  async setLocale(code: string, remember = true): Promise<void> {
    if (!this.locales().some((l) => l.code === code)) code = 'en';
    this.loading.set(true);
    try {
      if (code === 'en') {
        this.messages = {};
      } else {
        const res = await fetch(new URL(`i18n/${code}.json`, document.baseURI).toString());
        const cat = res.ok ? validateCatalog(await res.json()) : null;
        if (!cat) throw new Error(`catalog ${code} unavailable or invalid`);
        this.messages = cat;
      }
    } catch (err) {
      console.warn('Could not load the language, staying on English:', err);
      code = 'en';
      this.messages = {};
    } finally {
      this.loading.set(false);
    }
    this.locale.set(code);
    this.version.update((v) => v + 1);
    document.documentElement.lang = code;
    document.documentElement.dir = this.dir();
    if (remember) {
      try {
        if (code === 'en') localStorage.removeItem(KEY);
        else localStorage.setItem(KEY, code);
      } catch {
        /* the choice still applies for this session */
      }
    }
  }

  /** The message for an English source string, or the string itself when there is no translation. */
  t(key: string, params?: readonly unknown[]): string {
    return format(this.messages[key] ?? key, params);
  }
}
