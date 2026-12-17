import { Injectable, signal } from '@angular/core';

/** Opens the CVSS calculator dialog from anywhere in the app, optionally loading a vector. */
@Injectable({ providedIn: 'root' })
export class CalculatorService {
  readonly isOpen = signal(false);
  /** vector to load the next time the dialog opens (consumed by the dialog) */
  readonly pending = signal<string | null>(null);

  open(vector?: string | null): void {
    this.pending.set(vector ?? null);
    this.isOpen.set(true);
  }

  close(): void {
    this.isOpen.set(false);
  }
}
