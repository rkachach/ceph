import { Injectable, NgZone } from '@angular/core';
import { getInstance, init, loadRemote, registerRemotes } from '@module-federation/runtime';

/** Handle returned by a remote's `mount()` entry point. */
export interface MfeHandle<P = Record<string, unknown>> {
  unmount: () => void;
  updateProps: (props: Partial<P>) => void;
}

/** Contract a remote module has to fulfil to be mounted by `MfeLoaderService.mount()`. */
export interface MfeModule<P = Record<string, unknown>> {
  mount: (container: HTMLElement, props: P) => MfeHandle<P>;
}

export interface MfeLoadOptions {
  /** URL of the remote's Module Federation manifest (mf-manifest.json). */
  manifestUrl: string;
  /** Name under which the remote is registered (the `name` of the remote's federation config). */
  remoteName: string;
  /** Name of the exposed module, without the leading `./` (e.g. `bootstrap`). */
  module: string;
}

export interface MfeMountOptions<P> extends MfeLoadOptions {
  container: HTMLElement;
  props: P;
}

/**
 * Generic Module Federation host helper: registers a remote on first use,
 * loads one of its exposed modules and (optionally) mounts it into a DOM node.
 * It knows nothing about any particular remote.
 */
@Injectable({ providedIn: 'root' })
export class MfeLoaderService {
  static readonly HOST_NAME = 'ceph-dashboard';

  private registeredRemotes = new Set<string>();

  constructor(private ngZone: NgZone) {}

  /** Register the remote (once) and load the given exposed module. */
  async load<T>({ manifestUrl, remoteName, module }: MfeLoadOptions): Promise<T> {
    return this.ngZone.runOutsideAngular(async () => {
      this.register(remoteName, manifestUrl);
      const loaded = await loadRemote<T>(`${remoteName}/${module}`);
      if (!loaded) {
        throw new Error(`Unable to load micro frontend module '${remoteName}/${module}'`);
      }
      return loaded;
    });
  }

  /** Load the module and call its `mount(container, props)` entry point. */
  async mount<P>({ container, props, ...loadOptions }: MfeMountOptions<P>): Promise<MfeHandle<P>> {
    const mfe = await this.load<MfeModule<P>>(loadOptions);
    return this.ngZone.runOutsideAngular(() => mfe.mount(container, props));
  }

  private register(remoteName: string, entry: string): void {
    if (this.registeredRemotes.has(remoteName)) {
      return;
    }
    // init() must only be called once per host: calling it again re-injects
    // the remoteEntry <script> tag. Further remotes are added to the existing
    // instance instead.
    const instance = getInstance();
    if (instance) {
      registerRemotes([{ name: remoteName, entry }]);
    } else {
      init({ name: MfeLoaderService.HOST_NAME, remotes: [{ name: remoteName, entry }] });
    }
    this.registeredRemotes.add(remoteName);
  }
}
