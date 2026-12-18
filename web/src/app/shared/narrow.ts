import { signal } from '@angular/core';

/** True while the window is narrower than `maxPx`. Updates when the window is resized; always false where matchMedia is missing (tests). */
export function narrowSignal(maxPx = 640) {
  const s = signal(false);
  if (typeof matchMedia === 'function') {
    const mq = matchMedia(`(max-width: ${maxPx}px)`);
    s.set(mq.matches);
    mq.addEventListener?.('change', (e) => s.set(e.matches));
  }
  return s;
}
