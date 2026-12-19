import { Component, computed, input } from '@angular/core';

/**
 * A small set of line icons, drawn on a 24-pixel grid with the current text colour. They are decoration: always aria-hidden, and every use
 * sits next to a text label. Paths are original geometry (no icon font, no third-party artwork).
 */
export const ICON_PATHS = {
  exploited: 'M12 3c.6 3 4 5 4 9a4 4 0 0 1-8 0c0-2 1-3 2-4 0 2 1 2 2 2-.4-2-.6-4 0-7z',
  ransomware: 'M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3M12 14.5v2.5',
  exploit: 'M9 8l-4 4 4 4M15 8l4 4-4 4M13.5 6l-3 12',
  deadline: 'M4 6h16v14H4zM8 3v4M16 3v4M4 10h16M12 13v3l2 1',
  fresh: 'M12 3l2 5.2 5.2 2-5.2 2L12 17.5 10 12.2 4.8 10.2l5.2-2z',
  estimate: 'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 11v5M12 8h.01',
  watch: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  star: 'M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z',
  share: 'M5 12v8h14v-8M12 15V3M8 7l4-4 4 4',
  settings: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5',
  info: 'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 11v6M12 7.5h.01',
  warning: 'M12 3l10 18H2zM12 10v5M12 18h.01',
  check: 'M5 12l5 5 9-10',
  chart: 'M4 4v16h16M8 16v-4M12 16V8M16 16v-6',
  print: 'M7 8V3h10v5M6 17H4v-7h16v7h-2M7 14h10v7H7z',
  shield: 'M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z',
  package: 'M12 3l8 4v10l-8 4-8-4V7zM4 7l8 4 8-4M12 11v10',
  link: 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1',
} as const;

export type IconName = keyof typeof ICON_PATHS;

@Component({
  selector: 'app-icon',
  template: `<svg class="ve-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path [attr.d]="d()" /></svg>`,
  styles: `
    :host { display: inline-flex; vertical-align: -0.15em; line-height: 1; }
    .ve-icon { width: 1.1em; height: 1.1em; }
  `,
})
export class Icon {
  readonly name = input.required<IconName>();
  protected readonly d = computed(() => ICON_PATHS[this.name()] ?? '');
}
