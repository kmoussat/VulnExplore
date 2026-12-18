import { Component, computed, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { TPipe } from '../i18n/t.pipe';

export interface CardItem {
  id: string;
  link: string[];
  /** second line: vendor and product, or a short description */
  subtitle: string;
  title: string;
  /** short facts: [label, value] */
  facts: [string, string][];
  badges: { text: string; kind: 'danger' | 'warning' | 'plain' }[];
}

/** The mobile view of a long table: one card per row. The data is the same rows the table would show, already filtered and sorted. */
@Component({
  selector: 'app-card-list',
  imports: [RouterLink, TPipe],
  template: `
    <ul class="ve-cards" [attr.aria-label]="label()">
      @for (c of visible(); track c.id) {
        <li class="ve-card-item">
          <a class="ve-cve" [routerLink]="c.link">{{ c.id }}</a>
          <p class="ve-card-sub">{{ c.subtitle }}</p>
          <p class="ve-card-title">{{ c.title }}</p>
          <p class="ve-card-badges">
            @for (b of c.badges; track b.text) { <span class="label" [class.label-danger]="b.kind === 'danger'" [class.label-warning]="b.kind === 'warning'">{{ b.text }}</span> }
          </p>
          <dl class="ve-card-facts">
            @for (f of c.facts; track f[0]) { <dt>{{ f[0] }}</dt><dd>{{ f[1] }}</dd> }
          </dl>
        </li>
      } @empty {
        <li class="ve-card-empty">{{ 'No results match these filters.' | t }}</li>
      }
    </ul>
    @if (items().length > visible().length) {
      <p><button type="button" class="btn btn-sm btn-outline" (click)="shown.set(shown() + 25)">{{ 'Show 25 more ({0} left)' | t: [(items().length - visible().length)] }}</button></p>
    }
  `,
  styleUrl: './card-list.scss',
})
export class CardList {
  readonly items = input.required<CardItem[]>();
  readonly label = input('');
  protected readonly shown = signal(25);
  protected readonly visible = computed(() => this.items().slice(0, this.shown()));
}
