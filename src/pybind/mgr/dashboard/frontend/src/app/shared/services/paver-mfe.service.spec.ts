import { TestBed } from '@angular/core/testing';

import { of, throwError } from 'rxjs';

import { SettingsService } from '~/app/shared/api/settings.service';
import { configureTestBed } from '~/testing/unit-test-helper';
import { MfeLoaderService } from './mfe-loader.service';
import { PaverMfeService } from './paver-mfe.service';

describe('PaverMfeService', () => {
  const PAVER_MANIFEST_VERSION = '1.39.0';
  const MANIFEST_PATH = `ai/${PAVER_MANIFEST_VERSION}/mf-manifest.json`;

  let service: PaverMfeService;
  let loader: { mount: jest.Mock };
  let settings: { getValues: jest.Mock };
  let handle: { unmount: jest.Mock; updateProps: jest.Mock };
  let container: HTMLElement;

  const mountArgs = () => loader.mount.mock.calls[0][0];

  configureTestBed({
    providers: [
      PaverMfeService,
      { provide: MfeLoaderService, useValue: { mount: jest.fn() } },
      { provide: SettingsService, useValue: { getValues: jest.fn() } }
    ]
  });

  beforeEach(() => {
    handle = { unmount: jest.fn(), updateProps: jest.fn() };
    loader = (TestBed.inject(MfeLoaderService) as unknown) as { mount: jest.Mock };
    loader.mount.mockReset();
    loader.mount.mockResolvedValue(handle);
    settings = (TestBed.inject(SettingsService) as unknown) as { getValues: jest.Mock };
    settings.getValues.mockReset();
    settings.getValues.mockReturnValue(of({ PAVER_MANIFEST_VERSION: PAVER_MANIFEST_VERSION }));
    service = TestBed.inject(PaverMfeService);
    container = document.createElement('div');
    document.body.appendChild(container);
  });

  afterEach(() => {
    service.unmount();
    container.remove();
  });

  describe('panel state', () => {
    it('starts closed and can be opened, closed and toggled', () => {
      expect(service.panelOpen$.value).toBe(false);
      service.openPanel();
      expect(service.panelOpen$.value).toBe(true);
      service.closePanel();
      expect(service.panelOpen$.value).toBe(false);
      service.togglePanel();
      expect(service.panelOpen$.value).toBe(true);
      service.togglePanel();
      expect(service.panelOpen$.value).toBe(false);
    });
  });

  describe('mount', () => {
    it('loads the Paver bootstrap module through the generic loader', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      const args = mountArgs();
      expect(args.manifestUrl).toBe(`${window.location.origin}/cai/api/${MANIFEST_PATH}`);
      expect(args.remoteName).toBe('ai');
      expect(args.module).toBe('bootstrap');
    });

    it('reads the version from the PAVER_MANIFEST_VERSION setting', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      expect(settings.getValues).toHaveBeenCalledWith('PAVER_MANIFEST_VERSION');
    });

    it('throws a clear error when PAVER_MANIFEST_VERSION is not set', async () => {
      settings.getValues.mockReturnValue(of({ PAVER_MANIFEST_VERSION: '' }));

      await expect(service.mount(container, jest.fn(), jest.fn())).rejects.toThrow(
        'PAVER_MANIFEST_VERSION is not set'
      );

      expect(loader.mount).not.toHaveBeenCalled();
      expect(container.querySelector('.cai-scope')).toBeNull();
    });

    it('does not load the MFE or leave anything behind when the setting cannot be fetched', async () => {
      settings.getValues.mockReturnValue(throwError(new Error('settings failed')));

      await expect(service.mount(container, jest.fn(), jest.fn())).rejects.toThrow(
        'settings failed'
      );

      expect(loader.mount).not.toHaveBeenCalled();
      expect(container.querySelector('.cai-scope')).toBeNull();
      expect(document.head.querySelectorAll('style').length).toBe(0);
    });

    it('mounts into an isolated scope element inside the container', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      const scope = container.querySelector('.cai-scope');
      expect(scope).toBeTruthy();
      expect(mountArgs().container).toBe(scope);
    });

    it('passes the API base through props without touching window globals', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      expect(mountArgs().props.apiBaseUrl).toBe(`${window.location.origin}/cai/api/`);
      expect((window as any).API_BASE_URL).toBeUndefined();
    });

    it('does not send a prompt when no query is given', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      expect(mountArgs().props.promptRequest).toBeUndefined();
    });

    it('sends the initial query as the first prompt request', async () => {
      await service.mount(container, jest.fn(), jest.fn(), 'why is it down?');

      expect(mountArgs().props.promptRequest).toEqual({ id: 1, prompt: 'why is it down?' });
    });

    it('runs the MFE callbacks inside the Angular zone', async () => {
      const onToggle = jest.fn();
      const onClose = jest.fn();
      await service.mount(container, onToggle, onClose);

      mountArgs().props.onToggleFullScreen();
      mountArgs().props.onClose();

      expect(onToggle).toHaveBeenCalledTimes(1);
      expect(onClose).toHaveBeenCalledTimes(1);
    });

    it('resolves the identity from the whoami endpoint', async () => {
      const fetchMock = jest.fn().mockResolvedValue({ ok: true, json: async () => ({ id: 'a' }) });
      (global as any).fetch = fetchMock;
      await service.mount(container, jest.fn(), jest.fn());

      await expect(mountArgs().props.identityFn()).resolves.toEqual({ id: 'a' });
      expect(fetchMock).toHaveBeenCalledWith(
        '/cai/api/whoami',
        expect.objectContaining({ credentials: 'same-origin' })
      );
    });

    it('rejects the identity when whoami fails', async () => {
      (global as any).fetch = jest.fn().mockResolvedValue({ ok: false, status: 503 });
      await service.mount(container, jest.fn(), jest.fn());

      await expect(mountArgs().props.identityFn()).rejects.toThrow('HTTP 503');
    });

    it('cleans up the scope and rethrows when loading fails', async () => {
      loader.mount.mockRejectedValue(new Error('boom'));

      await expect(service.mount(container, jest.fn(), jest.fn())).rejects.toThrow('boom');

      expect(container.querySelector('.cai-scope')).toBeNull();
      expect(document.head.querySelectorAll('style').length).toBe(0);
    });
  });

  describe('unmount', () => {
    it('unmounts the MFE and removes everything it added', async () => {
      await service.mount(container, jest.fn(), jest.fn());
      const styles = document.head.querySelectorAll('style').length;
      expect(styles).toBeGreaterThan(0);

      service.unmount();

      expect(handle.unmount).toHaveBeenCalledTimes(1);
      expect(container.querySelector('.cai-scope')).toBeNull();
      expect(document.head.querySelectorAll('style').length).toBe(0);
    });

    it('is safe to call when nothing is mounted', () => {
      expect(() => service.unmount()).not.toThrow();
    });
  });

  describe('updating the mounted MFE', () => {
    it('does nothing while nothing is mounted', () => {
      service.setFullScreen(true);
      service.sendContext('hello');

      expect(handle.updateProps).not.toHaveBeenCalled();
    });

    it('forwards the full screen state', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      service.setFullScreen(true);

      expect(handle.updateProps).toHaveBeenCalledWith({ isFullScreen: true });
    });

    it('sends each context with an increasing id', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      service.sendContext('one');
      service.sendContext('two');

      expect(handle.updateProps).toHaveBeenNthCalledWith(1, {
        promptRequest: { id: 1, prompt: 'one' }
      });
      expect(handle.updateProps).toHaveBeenNthCalledWith(2, {
        promptRequest: { id: 2, prompt: 'two' }
      });
    });

    it('re-sends the last prompt with later updates so it is not replayed stale', async () => {
      await service.mount(container, jest.fn(), jest.fn());
      service.sendContext('one');

      service.setFullScreen(true);

      expect(handle.updateProps).toHaveBeenLastCalledWith({
        isFullScreen: true,
        promptRequest: { id: 1, prompt: 'one' }
      });
    });
  });

  describe('stylesheet isolation', () => {
    const addLink = (href: string): HTMLLinkElement => {
      const link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = href;
      document.head.appendChild(link);
      return link;
    };
    const flushObserver = () => new Promise((resolve) => setTimeout(resolve));

    it('disables Paver stylesheets so they cannot style the dashboard', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      const link = addLink('/cai/api/ai/1.28.0/static/main.css');
      await flushObserver();

      expect(link.media).toBe('not all');
      link.remove();
    });

    it('leaves other stylesheets alone', async () => {
      await service.mount(container, jest.fn(), jest.fn());

      const link = addLink('/styles.css');
      await flushObserver();

      expect(link.media).not.toBe('not all');
      link.remove();
    });

    it('removes intercepted stylesheets on unmount', async () => {
      await service.mount(container, jest.fn(), jest.fn());
      const link = addLink('/cai/api/ai/1.28.0/static/main.css');
      await flushObserver();

      service.unmount();

      expect(document.head.contains(link)).toBe(false);
    });

    it('stops observing <head> after unmount', async () => {
      await service.mount(container, jest.fn(), jest.fn());
      service.unmount();

      const link = addLink('/cai/api/ai/1.28.0/static/main.css');
      await flushObserver();

      expect(link.media).not.toBe('not all');
      link.remove();
    });

    it('does not leak a <style> when unmount races an in-flight link load', async () => {
      const stylesBefore = document.head.querySelectorAll('style').length;
      await service.mount(container, jest.fn(), jest.fn());

      // Intercept the link but do NOT fire load yet.
      const link = addLink('/cai/api/ai/1.28.0/static/main.css');
      await flushObserver();
      expect(link.media).toBe('not all');

      // Unmount before the stylesheet finishes loading.
      service.unmount();
      link.dispatchEvent(new Event('load'));
      await flushObserver();

      // No extra <style> nodes should have been added.
      expect(document.head.querySelectorAll('style').length).toBe(stylesBefore);
      link.remove();
    });
  });
});
