import { NgZone } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import * as federation from '@module-federation/runtime';

import { configureTestBed } from '~/testing/unit-test-helper';
import { MfeLoaderService } from './mfe-loader.service';

jest.mock('@module-federation/runtime', () => ({
  init: jest.fn(),
  getInstance: jest.fn(),
  loadRemote: jest.fn(),
  registerRemotes: jest.fn()
}));

describe('MfeLoaderService', () => {
  const options = {
    manifestUrl: 'http://localhost/remote/mf-manifest.json',
    remoteName: 'remote',
    module: 'bootstrap'
  };

  let service: MfeLoaderService;
  const mocked = federation as jest.Mocked<typeof federation>;

  configureTestBed({ providers: [MfeLoaderService] });

  beforeEach(() => {
    jest.resetAllMocks();
    // A fresh instance per test so the registered-remotes state does not leak.
    service = new MfeLoaderService(TestBed.inject(NgZone));
  });

  describe('load', () => {
    it('initialises the federation runtime and loads the exposed module', async () => {
      const exposed = { mount: jest.fn() };
      mocked.getInstance.mockReturnValue(null);
      mocked.loadRemote.mockResolvedValue(exposed);

      await expect(service.load(options)).resolves.toBe(exposed);

      expect(mocked.init).toHaveBeenCalledWith({
        name: 'ceph-dashboard',
        remotes: [{ name: 'remote', entry: options.manifestUrl }]
      });
      expect(mocked.registerRemotes).not.toHaveBeenCalled();
      expect(mocked.loadRemote).toHaveBeenCalledWith('remote/bootstrap');
    });

    it('registers the remote only once', async () => {
      mocked.getInstance.mockReturnValue(null);
      mocked.loadRemote.mockResolvedValue({});

      await service.load(options);
      await service.load(options);

      expect(mocked.init).toHaveBeenCalledTimes(1);
      expect(mocked.registerRemotes).not.toHaveBeenCalled();
      expect(mocked.loadRemote).toHaveBeenCalledTimes(2);
    });

    it('does not call init() again when a runtime instance already exists', async () => {
      mocked.getInstance.mockReturnValue({} as any);
      mocked.loadRemote.mockResolvedValue({});

      await service.load(options);

      expect(mocked.init).not.toHaveBeenCalled();
      expect(mocked.registerRemotes).toHaveBeenCalledWith([
        { name: 'remote', entry: options.manifestUrl }
      ]);
    });

    it('rejects when the remote module cannot be loaded', async () => {
      mocked.getInstance.mockReturnValue(null);
      mocked.loadRemote.mockResolvedValue(null);

      await expect(service.load(options)).rejects.toThrow("'remote/bootstrap'");
    });

    it('propagates loader failures', async () => {
      mocked.getInstance.mockReturnValue(null);
      mocked.loadRemote.mockRejectedValue(new Error('network'));

      await expect(service.load(options)).rejects.toThrow('network');
    });
  });

  describe('mount', () => {
    it('mounts the loaded module into the container with the given props', async () => {
      const handle = { unmount: jest.fn(), updateProps: jest.fn() };
      const mount = jest.fn().mockReturnValue(handle);
      mocked.getInstance.mockReturnValue(null);
      mocked.loadRemote.mockResolvedValue({ mount });
      const container = document.createElement('div');
      const props = { theme: 'g100' };

      const result = await service.mount({ ...options, container, props });

      expect(mount).toHaveBeenCalledWith(container, props);
      expect(result).toBe(handle);
    });
  });
});
