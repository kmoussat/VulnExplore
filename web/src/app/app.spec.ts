import { TestBed } from '@angular/core/testing';
import { App } from './app';
import { provideRouter } from '@angular/router';

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({ imports: [App], providers: [provideRouter([])] }).compileComponents();
  });

  it('creates the app', () => {
    expect(TestBed.createComponent(App).componentInstance).toBeTruthy();
  });

  it('renders the product name', () => {
    const f = TestBed.createComponent(App);
    f.detectChanges();
    expect((f.nativeElement as HTMLElement).querySelector('h1')?.textContent).toContain('VulnExplore');
  });
});
