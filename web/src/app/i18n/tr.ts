import { format } from './i18n.service';

/** The one translator the plain TypeScript helpers use (set by I18nService). Without it (unit tests) text stays English. */
let active: { t(key: string, params?: readonly unknown[]): string } | null = null;

export function setActiveTranslator(t: typeof active): void {
  active = t;
}

/** Translates an English source string. Use a string literal as the first argument: the extraction script finds `tr('...')`. */
export function tr(key: string, params?: readonly unknown[]): string {
  return active ? active.t(key, params) : format(key, params);
}
