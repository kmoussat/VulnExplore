import { Injectable, signal } from '@angular/core';

interface InstallEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

/** Offers the browser's own "install this app" prompt, when the browser says the site can be installed. */
@Injectable({ providedIn: 'root' })
export class InstallService {
  private event: InstallEvent | null = null;
  readonly canInstall = signal(false);
  /** false while the browser reports no network connection */
  readonly online = signal(typeof navigator === 'undefined' ? true : navigator.onLine);

  constructor() {
    if (typeof window === 'undefined') return;
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault(); // keep the prompt for our own button instead of the browser's automatic banner
      this.event = e as InstallEvent;
      this.canInstall.set(true);
    });
    window.addEventListener('appinstalled', () => {
      this.event = null;
      this.canInstall.set(false);
    });
    window.addEventListener('online', () => this.online.set(true));
    window.addEventListener('offline', () => this.online.set(false));
  }

  async prompt(): Promise<void> {
    const e = this.event;
    if (!e) return;
    this.event = null;
    this.canInstall.set(false);
    await e.prompt();
    await e.userChoice;
  }
}
