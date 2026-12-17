import { Injectable, inject, signal } from '@angular/core';
import { SwUpdate, VersionReadyEvent } from '@angular/service-worker';
import { filter } from 'rxjs';

/** Tells the user when a newer version of the app has been downloaded, and reloads into it on request. */
@Injectable({ providedIn: 'root' })
export class UpdateService {
  private readonly sw = inject(SwUpdate, { optional: true });
  readonly ready = signal(false);

  constructor() {
    const sw = this.sw;
    if (!sw?.isEnabled) return; // development builds and unsupported browsers have no service worker
    sw.versionUpdates.pipe(filter((e): e is VersionReadyEvent => e.type === 'VERSION_READY')).subscribe(() => this.ready.set(true));
    // long-lived tabs and installed apps: look for a new version hourly
    setInterval(() => void sw.checkForUpdate().catch(() => undefined), 3_600_000);
  }

  async reload(): Promise<void> {
    try {
      await this.sw?.activateUpdate();
    } catch {
      /* a failed activation is no reason to stay on the old version: reloading fetches the new files anyway */
    }
    location.reload();
  }
}
