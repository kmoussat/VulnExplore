import { TestBed } from '@angular/core/testing';
import { I18nService, format, pickLocale, validateCatalog } from './i18n.service';
import { tr } from './tr';

const catalog = { Search: 'Rechercher', 'Showing {0} of {1}': '{1} au total, {0} affichés', 'No score': 'Pas de score' };

function mockFetch(routes: Record<string, unknown>) {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const u = String(input);
    const k = Object.keys(routes).find((x) => u.endsWith(x));
    return k ? new Response(JSON.stringify(routes[k]), { status: 200 }) : new Response('no', { status: 404 });
  }) as typeof fetch;
}

describe('pickLocale', () => {
  const have = ['fr', 'pt', 'zh-Hans', 'zh-Hant', 'ar'];
  it('prefers an exact match, then the base language', () => {
    expect(pickLocale(['fr'], have)).toBe('fr');
    expect(pickLocale(['fr-CA'], have)).toBe('fr');
    expect(pickLocale(['pt-BR'], have)).toBe('pt');
    expect(pickLocale(['de', 'fr-CH'], have)).toBe('fr');
  });
  it('tells the two Chinese scripts apart', () => {
    expect(pickLocale(['zh-CN'], have)).toBe('zh-Hans');
    expect(pickLocale(['zh-TW'], have)).toBe('zh-Hant');
    expect(pickLocale(['zh-HK'], have)).toBe('zh-Hant');
    expect(pickLocale(['zh-Hant-TW'], have)).toBe('zh-Hant');
    expect(pickLocale(['zh'], have)).toBe('zh-Hans');
  });
  it('falls back to English', () => {
    expect(pickLocale(['xx', 'yy-ZZ'], have)).toBe('en');
    expect(pickLocale([], have)).toBe('en');
    expect(pickLocale(['zh-CN'], ['fr'])).toBe('en');
  });
});

describe('format and validateCatalog', () => {
  it('fills placeholders as text', () => {
    expect(format('Showing {0} of {1}', [3, 10])).toBe('Showing 3 of 10');
    expect(format('{1} then {0}', ['a', 'b'])).toBe('b then a');
    expect(format('{0} and {2}', ['a'])).toBe('a and ');
    expect(format('no placeholders', [1])).toBe('no placeholders');
    expect(format('<b>{0}</b>', ['<script>'])).toBe('<b><script></b>'); // plain text: the template binds it with {{ }}, never as HTML
  });
  it('accepts only a plain object of short strings', () => {
    expect(validateCatalog(catalog)).toEqual(catalog);
    for (const bad of [null, 5, 'x', [], { a: 1 }, { a: { b: 'c' } }, { a: 'x'.repeat(2001) }]) expect(validateCatalog(bad)).toBeNull();
  });
});

describe('I18nService', () => {
  afterEach(() => {
    TestBed.resetTestingModule();
    localStorage.clear();
    document.documentElement.removeAttribute('dir');
    document.documentElement.lang = 'en';
  });

  const list = [{ code: 'fr', name: 'French', native: 'Français', dir: 'ltr', coverage: 1 }, { code: 'ar', name: 'Arabic', native: 'العربية', dir: 'rtl', coverage: 1 }];

  it('stays in English and keeps text unchanged when no language list exists', async () => {
    mockFetch({});
    const i = TestBed.inject(I18nService);
    await i.init();
    expect(i.locale()).toBe('en');
    expect(i.t('Search')).toBe('Search');
    expect(i.locales().length).toBe(1);
  });

  it('loads a language, translates, and sets lang and direction on the page', async () => {
    mockFetch({ 'i18n/index.json': list, 'i18n/fr.json': catalog, 'i18n/ar.json': { Search: 'بحث' } });
    const i = TestBed.inject(I18nService);
    await i.init();
    await i.setLocale('fr');
    expect(i.locale()).toBe('fr');
    expect(i.t('Search')).toBe('Rechercher');
    expect(i.t('Showing {0} of {1}', [3, 10])).toBe('10 au total, 3 affichés');
    expect(i.t('Missing key')).toBe('Missing key');
    expect(tr('No score')).toBe('Pas de score');
    expect(document.documentElement.lang).toBe('fr');
    expect(document.documentElement.dir).toBe('ltr');
    await i.setLocale('ar');
    expect(document.documentElement.dir).toBe('rtl');
    await i.setLocale('en');
    expect(i.t('Search')).toBe('Search');
    expect(document.documentElement.dir).toBe('ltr');
  });

  it('remembers the choice and uses it next time, ahead of the browser language', async () => {
    mockFetch({ 'i18n/index.json': list, 'i18n/fr.json': catalog, 'i18n/ar.json': { Search: 'بحث' } });
    const a = TestBed.inject(I18nService);
    await a.init();
    await a.setLocale('ar');
    expect(localStorage.getItem('ve-locale')).toBe('ar');
    TestBed.resetTestingModule();
    const b = TestBed.inject(I18nService);
    await b.init();
    expect(b.locale()).toBe('ar');
    await b.setLocale('en');
    expect(localStorage.getItem('ve-locale')).toBeNull();
  });

  it('a damaged or missing catalog leaves the interface in English instead of breaking it', async () => {
    mockFetch({ 'i18n/index.json': list, 'i18n/fr.json': { Search: 42 } });
    const i = TestBed.inject(I18nService);
    await i.init();
    await i.setLocale('fr');
    expect(i.locale()).toBe('en');
    expect(i.t('Search')).toBe('Search');
    await i.setLocale('ar'); // listed but the file is missing (404)
    expect(i.locale()).toBe('en');
  });

  it('ignores language entries that are malformed and refuses unknown codes', async () => {
    mockFetch({ 'i18n/index.json': [...list, { code: '../evil', name: 'x', native: 'x', dir: 'ltr' }, { code: 'de' }, 'nope', null] });
    const i = TestBed.inject(I18nService);
    await i.init();
    expect(i.locales().map((l) => l.code)).toEqual(['en', 'fr', 'ar']);
    await i.setLocale('../evil');
    expect(i.locale()).toBe('en');
  });
});
