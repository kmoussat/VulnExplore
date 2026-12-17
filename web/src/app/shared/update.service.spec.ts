import { TestBed } from '@angular/core/testing';
import { SwUpdate } from '@angular/service-worker';
import { Subject } from 'rxjs';
import { UpdateService } from './update.service';

function make(sw: unknown) {
  TestBed.resetTestingModule();
  TestBed.configureTestingModule({ providers: sw === undefined ? [] : [{ provide: SwUpdate, useValue: sw }] });
  return TestBed.inject(UpdateService);
}

describe('UpdateService', () => {
  it('stays quiet when there is no service worker', () => {
    expect(make(undefined).ready()).toBe(false);
    expect(make({ isEnabled: false, versionUpdates: new Subject() }).ready()).toBe(false);
  });

  it('becomes ready only on VERSION_READY, ignoring other events', () => {
    const updates = new Subject<unknown>();
    const svc = make({ isEnabled: true, versionUpdates: updates, checkForUpdate: vi.fn(async () => true), activateUpdate: vi.fn(async () => true) });
    updates.next({ type: 'VERSION_DETECTED' });
    expect(svc.ready()).toBe(false);
    updates.next({ type: 'VERSION_READY' });
    expect(svc.ready()).toBe(true);
  });

  it('activates the new version before reloading, and reloads even if activation fails', async () => {
    const reload = vi.fn();
    vi.stubGlobal('location', { ...window.location, reload });
    const activate = vi.fn(async () => { throw new Error('boom'); });
    const svc = make({ isEnabled: true, versionUpdates: new Subject(), checkForUpdate: vi.fn(), activateUpdate: activate });
    await svc.reload();
    expect(activate).toHaveBeenCalled();
    expect(reload).toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});
