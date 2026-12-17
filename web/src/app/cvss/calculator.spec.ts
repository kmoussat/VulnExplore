import { TestBed } from '@angular/core/testing';
import { CvssCalculator } from './calculator';
import { CalculatorService } from './calculator.service';

// jsdom has no ResizeObserver, which Clarity's modal constructs.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

function open(vector?: string) {
  TestBed.configureTestingModule({});
  const svc = TestBed.inject(CalculatorService);
  const f = TestBed.createComponent(CvssCalculator);
  svc.open(vector);
  f.detectChanges();
  return { f, svc, el: document.body as HTMLElement, cmp: f.componentInstance as unknown as Record<string, (...a: unknown[]) => unknown> };
}
const q = <T extends Element>(sel: string) => document.querySelector(sel) as T;
const text = () => document.body.textContent ?? '';

describe('CvssCalculator', () => {
  afterEach(() => {
    TestBed.resetTestingModule();
    document.body.innerHTML = '';
  });

  it('starts on CVSS 4.0 with the default vector and its score', () => {
    const { f } = open();
    expect(text()).toContain('9.3');
    expect(text()).toContain('CVSS-B score (CVSS v4.0)');
    expect((q<HTMLInputElement>('#ve-calc-vector')).value).toBe('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
    f.destroy();
  });

  it('changing a metric updates the score and the vector', () => {
    const { f } = open();
    q<HTMLInputElement>('#ve-m-AVP').click();
    f.detectChanges();
    expect(q<HTMLInputElement>('#ve-calc-vector').value).toContain('AV:P');
    expect(text()).not.toContain('9.3');
    q<HTMLInputElement>('#ve-m-EP').click();
    f.detectChanges();
    expect(q<HTMLInputElement>('#ve-calc-vector').value).toContain('/E:P');
    expect(text()).toContain('CVSS-BT score');
    q<HTMLInputElement>('#ve-m-EX').click();
    f.detectChanges();
    expect(q<HTMLInputElement>('#ve-calc-vector').value).not.toContain('E:');
    f.destroy();
  });

  it('loads a vector handed over by the page that opened it, switching to 3.1', () => {
    const { f } = open('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
    f.detectChanges();
    expect(text()).toContain('10.0');
    expect(text()).toContain('CVSS v3.1 base score');
    expect(q<HTMLInputElement>('#ve-calc-vector').value).toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
    f.destroy();
  });

  it('keeps the 3.0 version of a pasted 3.0 vector', () => {
    const { f } = open('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    f.detectChanges();
    expect(text()).toContain('CVSS v3.0 base score');
    expect(text()).toContain('9.8');
    f.destroy();
  });

  it('a pasted invalid vector shows the reason and leaves the score unchanged', () => {
    const { f } = open();
    const input = q<HTMLInputElement>('#ve-calc-vector');
    input.value = 'CVSS:4.0/AV:N';
    input.dispatchEvent(new Event('input'));
    f.detectChanges();
    expect(q('#ve-calc-error').textContent).toContain('Missing base metrics');
    expect(text()).toContain('9.3');
    expect(input.getAttribute('aria-invalid')).toBe('true');
    f.destroy();
  });

  it('hostile text in the vector box is never rendered as markup', () => {
    const { f } = open();
    const input = q<HTMLInputElement>('#ve-calc-vector');
    input.value = 'CVSS:4.0/<img src=x onerror=alert(1)>';
    input.dispatchEvent(new Event('input'));
    f.detectChanges();
    expect(document.querySelector('img')).toBeNull();
    expect(q('#ve-calc-error').textContent).toContain('not a metric:value pair');
    f.destroy();
  });

  it('every metric is a labelled radio group', () => {
    const { f } = open();
    for (const fs of Array.from(document.querySelectorAll('fieldset.ve-calc-metric'))) {
      expect(fs.querySelector('legend')?.textContent?.trim()).toBeTruthy();
      for (const r of Array.from(fs.querySelectorAll('input[type=radio]'))) {
        const id = r.getAttribute('id')!;
        expect(document.querySelector(`label[for="${id}"]`), id).toBeTruthy();
      }
    }
    f.destroy();
  });
});
