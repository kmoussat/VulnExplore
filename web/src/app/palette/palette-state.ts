import { Injectable, signal } from '@angular/core';

/** Whether the quick-actions dialog is open; the header's search button on narrow screens opens it too. */
@Injectable({ providedIn: 'root' })
export class PaletteState {
  readonly isOpen = signal(false);
}
