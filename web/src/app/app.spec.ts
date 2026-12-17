import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { App } from './app';
import { DataService } from './data/data.service';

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
});
