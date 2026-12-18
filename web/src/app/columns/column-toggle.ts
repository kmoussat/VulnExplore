import { Component, input, model } from '@angular/core';
import { TPipe } from '../i18n/t.pipe';

export interface ColumnDef {
  id: string;
  /** English source text; translated when shown */
  label: string;
}

/** Choose which columns of a plain table are shown. The page owns the set of hidden ids and reads it in its template. */
@Component({
  selector: 'app-column-toggle',
  imports: [TPipe],
  template: `
    <details class="ve-cols-d">
      <summary>{{ 'Columns' | t }}</summary>
      <div class="ve-cols-list">
        @for (c of columns(); track c.id) {
          <div class="clr-checkbox-wrapper">
            <input type="checkbox" class="clr-checkbox" [id]="'ve-col-' + c.id" [checked]="!hidden().has(c.id)" (change)="toggle(c.id, $any($event.target).checked)" />
            <label [for]="'ve-col-' + c.id" class="clr-control-label">{{ c.label | t }}</label>
          </div>
        }
      </div>
    </details>
  `,
  styles: `
    :host { display: block; margin: 0.25rem 0 0.5rem; }
    summary { cursor: pointer; font-weight: 600; }
    .ve-cols-list { display: flex; flex-wrap: wrap; gap: 0.25rem 1.25rem; padding-top: 0.25rem; }
  `,
})
export class ColumnToggle {
  readonly columns = input.required<ColumnDef[]>();
  readonly hidden = model.required<Set<string>>();

  protected toggle(id: string, shown: boolean): void {
    const next = new Set(this.hidden());
    if (shown) next.delete(id);
    else next.add(id);
    this.hidden.set(next);
  }
}
