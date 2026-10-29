import { Injectable, NgZone } from '@angular/core';
import { BehaviorSubject, Subject } from 'rxjs';

import { SettingsService } from '~/app/shared/api/settings.service';
import { MfeHandle, MfeLoaderService } from './mfe-loader.service';

// All Paver MFE requests go through the Ceph backend proxy
// (controllers/paver.py), which adds the IBM bearer token server-side.
const PAVER_API_BASE = '/cai/api/';
// The Paver version is stored as the PAVER_MANIFEST_VERSION dashboard setting.
// The manifest URL is built as: /cai/api/ai/<version>/mf-manifest.json
const PAVER_MANIFEST_VERSION_SETTING = 'PAVER_MANIFEST_VERSION';
const PAVER_MANIFEST_FILENAME = 'mf-manifest.json';
const PAVER_REMOTE_NAME = 'ai';
// Exposed by apps/ai as './bootstrap'.
const PAVER_REMOTE_MODULE = 'bootstrap';
const PAVER_SCOPE_CLASS = 'cai-scope';
const PAVER_STYLESHEET_PREFIX = '/cai/';

// Power mode ships with the left-nav views (History, Files, Shortcuts, Skills)
// and the account Memories settings switched off. Re-enable them so the
// maximised panel shows the full Paver layout. Kept as a module constant so the
// MFE's memoised config is not recomputed on every updateProps().
const PAVER_HOST_CONFIGS = {
  businessContent: {
    features: {
      skillsCommand: true,
      filesView: true,
      accountMemoryScopes: true
    }
  },
  componentSlots: {
    showHistoryView: true,
    showFilesView: true,
    showShortcutsView: true
  }
};

export interface PaverPromptRequest {
  id: number;
  prompt: string;
}

export interface PaverMountProps {
  theme: string;
  themeClassName: string;
  isPowerEnabled: boolean;
  hostConfigs: typeof PAVER_HOST_CONFIGS;
  apiBaseUrl: string;
  identityFn: () => Promise<unknown>;
  isFullScreen: boolean;
  onToggleFullScreen: () => void;
  onClose: () => void;
  promptRequest?: PaverPromptRequest;
}

@Injectable({ providedIn: 'root' })
export class PaverMfeService {
  readonly panelOpen$ = new BehaviorSubject<boolean>(false);
  // Emits a query string whenever any component wants to open the Paver panel
  // with pre-filled context.
  readonly openWithContext$ = new Subject<string>();

  private mounted: MfeHandle<Partial<PaverMountProps>> | null = null;
  private scope: HTMLElement | null = null;
  private headObserver: MutationObserver | null = null;
  // MFE stylesheet nodes moved out of <head> into the scope; removed on unmount.
  private mfeHeadNodes: Node[] = [];
  // Incremented on every unmount. Captured by each link's load callback so
  // that callbacks firing after unmount can detect they are stale and skip
  // appending a <style> that would never be cleaned up.
  private mountGeneration = 0;
  // Last prompt handed to the MFE. updateProps() re-renders with the original
  // mount options, so it must be re-sent or the MFE would replay a stale prompt.
  private promptRequest: PaverPromptRequest | null = null;
  private promptCounter = 0;

  constructor(
    private ngZone: NgZone,
    private mfeLoader: MfeLoaderService,
    private settingsService: SettingsService
  ) {}

  togglePanel(): void {
    this.panelOpen$.next(!this.panelOpen$.value);
  }

  openPanel(): void {
    this.panelOpen$.next(true);
  }

  closePanel(): void {
    this.panelOpen$.next(false);
  }

  async mount(
    container: HTMLElement,
    onToggleFullScreen: () => void,
    onClose: () => void,
    query?: string
  ): Promise<void> {
    // Fetched before anything is created, so a failure leaves nothing to clean up.
    const manifestPath = await this.fetchManifestPath(); // e.g. ai/1.39.0/mf-manifest.json
    await this.ngZone.runOutsideAngular(async () => {
      this.scope = this.createScope(container);
      this.observeStylesheets();
      this.promptRequest = query ? this.nextPrompt(query) : null;

      try {
        // Any <link> tags the loader injects into <head> are caught by the
        // observer set up above.
        this.mounted = await this.mfeLoader.mount<Partial<PaverMountProps>>({
          manifestUrl: window.location.origin + PAVER_API_BASE + manifestPath,
          remoteName: PAVER_REMOTE_NAME,
          module: PAVER_REMOTE_MODULE,
          container: this.scope,
          // Mount Paver as an embedded panel (Power mode): the MFE renders its own
          // header with Settings and Maximize/Minimize, and uses an internal memory
          // history so navigation never touches the browser URL bar.
          props: {
            theme: 'g100',
            themeClassName: 'cai-container',
            isPowerEnabled: true,
            hostConfigs: PAVER_HOST_CONFIGS,
            apiBaseUrl: window.location.origin + PAVER_API_BASE,
            identityFn: () => this.fetchIdentity(),
            isFullScreen: false,
            onToggleFullScreen: () => this.ngZone.run(onToggleFullScreen),
            onClose: () => this.ngZone.run(onClose),
            ...(this.promptRequest && { promptRequest: this.promptRequest })
          }
        });
      } catch (error) {
        this.unmount();
        throw error;
      }
    });
  }

  unmount(): void {
    this.mountGeneration++;
    this.headObserver?.disconnect();
    this.headObserver = null;
    for (const node of this.mfeHeadNodes) {
      node.parentNode?.removeChild(node);
    }
    this.mfeHeadNodes = [];
    this.mounted?.unmount();
    this.mounted = null;
    this.scope?.remove();
    this.scope = null;
    this.promptRequest = null;
  }

  // Tell the MFE whether the host panel is maximised, so it can swap the
  // Maximize / Minimize icon.
  setFullScreen(isFullScreen: boolean): void {
    this.updateProps({ isFullScreen });
  }

  // Send a context string to the Paver chat. The MFE's Power prompt injector
  // picks up a new promptRequest and submits it to the chat.
  sendContext(query: string): void {
    this.promptRequest = this.nextPrompt(query);
    this.updateProps({});
  }

  private async fetchManifestPath(): Promise<string> {
    const settings = await this.settingsService
      .getValues(PAVER_MANIFEST_VERSION_SETTING)
      .toPromise();
    const version = settings[PAVER_MANIFEST_VERSION_SETTING];
    if (!version) {
      throw new Error(
        'Paver is not configured: PAVER_MANIFEST_VERSION is not set. ' +
          'Run: ceph dashboard set-paver-manifest-version <version>'
      );
    }
    return `ai/${version}/${PAVER_MANIFEST_FILENAME}`;
  }

  private nextPrompt(prompt: string): PaverPromptRequest {
    return { id: ++this.promptCounter, prompt };
  }

  private updateProps(props: Partial<PaverMountProps>): void {
    const mounted = this.mounted;
    if (!mounted) return;
    this.ngZone.runOutsideAngular(() =>
      mounted.updateProps({
        ...props,
        ...(this.promptRequest && { promptRequest: this.promptRequest })
      })
    );
  }

  private async fetchIdentity(): Promise<unknown> {
    const res = await fetch(`${PAVER_API_BASE}whoami`, {
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' }
    });
    if (!res.ok) {
      throw new Error(`whoami failed: HTTP ${res.status}`);
    }
    return res.json();
  }

  // Outer isolation wrapper - prevents Paver's CSS reset from bleeding into
  // the Ceph Dashboard shell.
  //  - min-width/min-height:0 allow the flex child to shrink inside the
  //    side-panel grid row instead of overflowing it.
  //  - background:transparent lets the panel's own background show through.
  //  - box-sizing:border-box is restored so width/height:100% behave as
  //    expected after all:initial resets it to content-box.
  private createScope(container: HTMLElement): HTMLElement {
    const scope = document.createElement('div');
    scope.style.cssText = `
      all: initial;
      display: flex;
      flex-direction: column;
      box-sizing: border-box;
      width: 100%;
      height: 100%;
      min-width: 0;
      min-height: 0;
      font-size: 14px;
      background: transparent;
      overflow: hidden;
    `;
    scope.classList.add(PAVER_SCOPE_CLASS);
    container.appendChild(scope);

    // Paver's main content area (`main#paver-main-content`) is taller than
    // the visible panel, which pushes the chat input below the fold. Cap it
    // to the viewport minus the Dashboard header (3rem) and the Paver header
    // (3rem). A scoped stylesheet rule on the stable element id is used
    // rather than an inline patch, so it survives React re-creating the
    // element and Paver's hashed CSS-module class names.
    const heightFix = document.createElement('style');
    document.head.appendChild(heightFix);
    this.mfeHeadNodes.push(heightFix);
    try {
      // @scope is not supported by jsdom; the assignment throws in unit tests
      // but works in real browsers. The style node is already tracked for
      // cleanup, so the try/catch only guards the CSS assignment.
      heightFix.textContent = `@scope (.${PAVER_SCOPE_CLASS}) { #paver-main-content { height: calc(100vh - 6rem); } }`;
    } catch {
      // Silently skip in environments that don't support @scope (e.g. jsdom).
    }

    return scope;
  }

  // Stylesheets are global wherever their <link> lives, so to keep Paver's
  // CSS (incl. its :root tokens) off the Ceph shell, each /cai/ link is:
  //  1. disabled as soon as it is added to <head> (media="not all" — the
  //     `load` event still fires, so the chunk loader keeps working), then
  //  2. re-emitted on load as a <style> wrapped in @scope (.cai-scope), with
  //     :root/html/body rewritten to :scope (the scope div itself).
  // @font-face / @keyframes are not valid inside @scope, so they stay global.
  //
  // Known limitation: elements Paver portals onto <body> (e.g. the "/"
  // command menu) sit outside .cai-scope and so are not styled by these rules.
  private observeStylesheets(): void {
    this.headObserver = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        mutation.addedNodes.forEach((node) => this.interceptMfeLink(node));
      }
    });
    this.headObserver.observe(document.head, { childList: true });
  }

  private interceptMfeLink(node: Node): void {
    if (!(node instanceof HTMLLinkElement)) return;
    if (node.rel !== 'stylesheet' || !this.isMfeStylesheet(node)) return;

    const link = node;
    link.media = 'not all';
    this.mfeHeadNodes.push(link);

    // Capture the generation at interception time. If unmount() fires before
    // the link finishes loading, mountGeneration is incremented and the callback
    // below detects the mismatch, skipping the appendChild that would otherwise
    // leak a <style> node with no corresponding cleanup path.
    const generation = this.mountGeneration;
    link.addEventListener(
      'load',
      () => {
        if (this.mountGeneration !== generation || !link.sheet) return;
        const style = document.createElement('style');
        style.textContent = this.scopeSheet(link.sheet);
        document.head.appendChild(style);
        this.mfeHeadNodes.push(style);
      },
      { once: true }
    );
  }

  private isMfeStylesheet(link: HTMLLinkElement): boolean {
    try {
      return new URL(link.href).pathname.startsWith(PAVER_STYLESHEET_PREFIX);
    } catch {
      return false;
    }
  }

  private isScopable(rule: CSSRule): boolean {
    return (
      rule instanceof CSSStyleRule ||
      rule instanceof CSSMediaRule ||
      rule instanceof CSSSupportsRule ||
      (typeof CSSContainerRule !== 'undefined' && rule instanceof CSSContainerRule)
    );
  }

  private scopeSheet(sheet: CSSStyleSheet): string {
    const rules = Array.from(sheet.cssRules);
    const scoped = rules
      .filter((r) => this.isScopable(r))
      .map((r) => r.cssText)
      .join('\n');
    const global = rules
      .filter((r) => !this.isScopable(r))
      .map((r) => r.cssText)
      .join('\n');
    return (
      global +
      `\n@scope (.${PAVER_SCOPE_CLASS}) {\n${scoped.replace(
        /(?<![\w.#"'=-])(:root|html|body)(?![\w-])/g,
        ':scope'
      )}\n}`
    );
  }
}
