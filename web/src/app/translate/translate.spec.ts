import { TestBed } from '@angular/core/testing';
import { MtBox } from './mt-box';
import { MAX_CHARS, MT_LANGUAGES, TranslateService, externalLinks, mtCode } from './translate.service';
import { I18nService } from '../i18n/i18n.service';

type G = { Translator?: unknown };
const g = globalThis as G;

function mockTranslator(over: { availability?: string; fail?: boolean } = {}) {
  const calls = { create: 0, translate: [] as string[], availability: [] as string[] };
  g.Translator = {
    availability: async (o: { targetLanguage: string }) => { calls.availability.push(o.targetLanguage); return over.availability ?? 'available'; },
    create: async () => { calls.create++; return { translate: async (t: string) => { if (over.fail) throw new Error('boom'); calls.translate.push(t); return `[fr] ${t}`; } }; },
  };
  return calls;
}

describe('TranslateService', () => {
  afterEach(() => { delete g.Translator; TestBed.resetTestingModule(); });

  it('reports unsupported when the browser has no translator', async () => {
    const s = TestBed.inject(TranslateService);
    expect(s.supported).toBe(false);
    expect(await s.availability('fr')).toBe('unsupported');
    await expect(s.translate('hello world', 'fr')).rejects.toThrow('unsupported');
  });

  it('translates on the device, caches the result and reuses the translator', async () => {
    const calls = mockTranslator();
    const s = TestBed.inject(TranslateService);
    expect(await s.translate('hello world', 'fr')).toBe('[fr] hello world');
    expect(await s.translate('hello world', 'fr')).toBe('[fr] hello world');
    await s.translate('another text', 'fr');
    expect(calls.create).toBe(1);
    expect(calls.translate).toEqual(['hello world', 'another text']);
  });

  it('maps interface codes to translator codes and clips very long text', async () => {
    const calls = mockTranslator();
    const s = TestBed.inject(TranslateService);
    expect(mtCode('zh-Hans')).toBe('zh');
    expect(mtCode('zh-Hant')).toBe('zh-Hant');
    await s.availability('zh-Hans');
    expect(calls.availability).toEqual(['zh']);
    await s.translate('x'.repeat(MAX_CHARS + 500), 'fr');
    expect(calls.translate[0].length).toBe(MAX_CHARS);
  });

  it('a failed translator creation is not remembered', async () => {
    let n = 0;
    g.Translator = { availability: async () => 'available', create: async () => { n++; if (n === 1) throw new Error('no'); return { translate: async (t: string) => `ok ${t}` }; } };
    const s = TestBed.inject(TranslateService);
    await expect(s.translate('first try text', 'fr')).rejects.toThrow();
    expect(await s.translate('first try text', 'fr')).toBe('ok first try text');
  });

  it('the language list covers the interface languages that have a translator', () => {
    for (const c of ['fr', 'es', 'de', 'ja', 'ko', 'ar', 'hi', 'ru', 'zh', 'zh-Hant']) expect(MT_LANGUAGES).toContain(c);
  });

  it('web-translator links encode the text so it cannot change the link', () => {
    const l = externalLinks('a&b=c #x "q" <script>', 'fr');
    expect(l.google.startsWith('https://translate.google.com/?sl=en&tl=fr&text=')).toBe(true);
    expect(l.deepl.startsWith('https://www.deepl.com/translator#en/fr/')).toBe(true);
    for (const u of [l.google, l.deepl]) {
      expect(u).not.toContain('<script>');
      expect(new URL(u).host).toMatch(/^(translate\.google\.com|www\.deepl\.com)$/);
    }
    expect(externalLinks('x'.repeat(5000), 'fr').google.length).toBeLessThan(2500);
  });
});

describe('MtBox', () => {
  afterEach(() => { delete g.Translator; TestBed.resetTestingModule(); });
  const mount = (text: string, locale = 'fr') => {
    TestBed.configureTestingModule({});
    TestBed.inject(I18nService).locale.set(locale);
    const f = TestBed.createComponent(MtBox);
    f.componentRef.setInput('text', text);
    f.detectChanges();
    return { f, el: f.nativeElement as HTMLElement };
  };
  const click = async (f: ReturnType<typeof mount>['f'], el: HTMLElement) => {
    (Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.includes('Translate on this device')) as HTMLButtonElement).click();
    for (let i = 0; i < 6; i++) { await f.whenStable(); f.detectChanges(); }
  };

  it('shows the original and does nothing until the visitor asks', () => {
    const calls = mockTranslator();
    const { el } = mount('A flaw in the parser allows remote code execution.');
    expect(el.textContent).toContain('A flaw in the parser allows remote code execution.');
    expect(el.textContent).toContain('Translate on this device');
    expect(calls.translate).toEqual([]);
  });

  it('adds a labelled translation below the original', async () => {
    mockTranslator();
    const { f, el } = mount('A flaw in the parser allows remote code execution.');
    await click(f, el);
    expect(el.textContent).toContain('[fr] A flaw in the parser');
    expect(el.textContent).toContain('Machine translation, made on your device');
    expect(el.querySelector('.ve-mt-result')?.getAttribute('lang')).toBe('fr');
    expect(el.textContent).toContain('A flaw in the parser allows remote code execution.');
  });

  it('hostile text stays text, in the original and in the translation', async () => {
    g.Translator = { availability: async () => 'available', create: async () => ({ translate: async () => '<img src=x onerror=alert(1)> traduit' }) };
    const { f, el } = mount('<script>alert(1)</script> flaw in the parser');
    await click(f, el);
    expect(el.querySelector('img')).toBeNull();
    expect(el.querySelector('script')).toBeNull();
    expect(el.textContent).toContain('<img src=x onerror=alert(1)> traduit');
  });

  it('without an on-device translator it offers web translators as links the visitor clicks', async () => {
    const { f, el } = mount('A flaw in the parser allows remote code execution.');
    await click(f, el);
    expect(el.textContent).toContain('This browser cannot translate on the device');
    expect(el.querySelector('a[href^="https://translate.google.com/"]')).toBeTruthy();
    expect(el.querySelector('a[href^="https://www.deepl.com/"]')).toBeTruthy();
    for (const a of Array.from(el.querySelectorAll('a'))) expect(a.getAttribute('rel')).toContain('noopener');
  });

  it('a failing translation shows an error and a retry', async () => {
    mockTranslator({ fail: true });
    const { f, el } = mount('A flaw in the parser allows remote code execution.');
    await click(f, el);
    expect(el.querySelector('[role=alert]')?.textContent).toContain('did not work');
    expect(Array.from(el.querySelectorAll('button')).some((b) => b.textContent?.includes('Try again'))).toBe(true);
  });

  it('in English the visitor picks the target language first', () => {
    mockTranslator();
    const { el } = mount('A flaw in the parser allows remote code execution.', 'en');
    expect(el.textContent).toContain('Translate this text into');
    expect(el.querySelectorAll('select option').length).toBeGreaterThan(30);
    expect(el.textContent).not.toContain('Translate on this device');
  });

  it('very short text gets no translation controls', () => {
    const { el } = mount('n/a');
    expect(el.querySelector('.ve-mt')).toBeNull();
  });
});
