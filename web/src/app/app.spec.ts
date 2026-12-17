import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { App } from './app';
import { DataService } from './data/data.service';
import { UpdateService } from './shared/update.service';

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({ imports: [App], providers: [provideRouter([])] }).compileComponents();
  });

  it('renders the brand and the required data attributions', () => {
    const f = TestBed.createComponent(App);
    f.detectChanges();
    const text = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('VulnExplore');
    expect(text).toContain('CISA Known Exploited Vulnerabilities');
    expect(text).toContain('FIRST EPSS SIG');
  });

  it('has a theme toggle and a home link in the header', () => {
    const f = TestBed.createComponent(App);
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.querySelector('.ve-theme-btn')?.textContent).toContain('system');
    expect(el.querySelector('a.ve-brand')?.getAttribute('href')).toBe('/');
    (el.querySelector('.ve-theme-btn') as HTMLButtonElement).click();
    f.detectChanges();
    expect(el.querySelector('.ve-theme-btn')?.textContent).toContain('light');
  });

  it('shows data versions once the manifest is loaded', () => {
    TestBed.inject(DataService).manifest.set({
      schema: 1, generated_at: 'x', epss_years: [],
      sources: {
        kev: { catalog_version: '2026.12.16', date_released: 'x', count: 1, license: 'CC0-1.0' },
        epss: { model_version: 'v9', score_date: '2026-12-17', count: 1, attribution: 'a' },
      },
    });
    const f = TestBed.createComponent(App);
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).textContent).toContain('2026.12.16');
    expect((f.nativeElement as HTMLElement).textContent).toContain('v9');
  });

  function withManifest(generatedAt: string) {
    TestBed.inject(DataService).manifest.set({
      schema: 1, generated_at: generatedAt, epss_years: [],
      sources: { kev: { catalog_version: 'v', date_released: 'x', count: 1, license: 'CC0-1.0' }, epss: { model_version: 'm', score_date: 's', count: 1, attribution: 'a' } },
    });
    const f = TestBed.createComponent(App);
    f.detectChanges();
    return f.nativeElement as HTMLElement;
  }

  it('shows how old the data is in the footer, with no warning when it is fresh', () => {
    const el = withManifest(new Date(Date.now() - 3 * 3_600_000).toISOString());
    expect(el.textContent).toContain('Data generated 3 hours ago');
    expect(el.querySelector('.alert-warning')).toBeNull();
  });

  it('warns when the data is more than 48 hours old', () => {
    const el = withManifest(new Date(Date.now() - 5 * 86_400_000).toISOString());
    expect(el.querySelector('.alert-warning')?.textContent).toContain('generated 5 days ago');
  });

  it('offers a reload when a new app version is ready', () => {
    const f = TestBed.createComponent(App);
    TestBed.inject(UpdateService).ready.set(true);
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('A new version of VulnExplore is ready');
    expect(el.querySelector('.ve-banner button')?.textContent).toContain('Reload to update');
  });
});
