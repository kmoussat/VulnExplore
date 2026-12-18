import { Pipe, PipeTransform, inject } from '@angular/core';
import { I18nService } from './i18n.service';

/**
 * {{ 'Search' | t }} or {{ 'Showing {0} of {1}' | t: [shown, total] }}. The text is the English source string; the catalog maps it to the
 * current language. The pipe is impure on purpose: it must re-run when the language changes, and a lookup in a Map-like object is cheap.
 */
@Pipe({ name: 't', pure: false })
export class TPipe implements PipeTransform {
  private readonly i18n = inject(I18nService);
  transform(key: string | null | undefined, params?: readonly unknown[]): string {
    this.i18n.version(); // read the signal so a language change marks this view dirty
    return key ? this.i18n.t(key, params) : '';
  }
}

/** Marks a string for extraction without translating it now: `msg('Attack vector')`. Translate it later with `| t` or I18nService.t(). */
export const msg = (s: string): string => s;
