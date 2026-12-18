import { Component, ElementRef, effect, input, output, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { TPipe } from '../i18n/t.pipe';

export interface DrawerData {
  id: string;
  title: string;
  subtitle: string;
  facts: [string, string][];
  description: string;
  link: string[];
  badges: { text: string; kind: 'danger' | 'warning' | 'plain' }[];
}

/** A side panel that previews one row without leaving the table. Escape closes it and focus goes back to where it came from. */
@Component({
  selector: 'app-drawer',
  imports: [RouterLink, TPipe],
  template: `
    @if (data(); as d) {
      <div class="ve-dr-backdrop" (click)="closed.emit()"></div>
      <div #panel class="ve-dr" role="dialog" aria-modal="true" [attr.aria-label]="'Preview of {0}' | t: [(d.id)]" tabindex="-1" (keydown.escape)="closed.emit()">
        <button type="button" class="btn btn-sm btn-link ve-dr-close" (click)="closed.emit()">{{ 'Close' | t }}</button>
        <h2 class="ve-dr-h">{{ d.id }}</h2>
        <p class="ve-dr-sub">{{ d.subtitle }}</p>
        <p class="ve-dr-title">{{ d.title }}</p>
        <p class="ve-dr-badges">@for (b of d.badges; track b.text) { <span class="label" [class.label-danger]="b.kind === 'danger'" [class.label-warning]="b.kind === 'warning'">{{ b.text }}</span> }</p>
        <dl class="ve-dr-facts">@for (f of d.facts; track f[0]) { <dt>{{ f[0] }}</dt><dd>{{ f[1] }}</dd> }</dl>
        @if (d.description) { <p class="ve-dr-desc">{{ d.description }}</p> }
        <p><a class="btn btn-sm btn-primary" [routerLink]="d.link" (click)="closed.emit()">{{ 'Open the full page' | t }}</a></p>
      </div>
    }
  `,
  styleUrl: './drawer.scss',
})
export class Drawer {
  readonly data = input<DrawerData | null>(null);
  readonly closed = output<void>();
  private readonly panel = viewChild<ElementRef<HTMLElement>>('panel');

  constructor() {
    effect(() => {
      if (this.data()) queueMicrotask(() => this.panel()?.nativeElement.focus());
    });
  }
}
