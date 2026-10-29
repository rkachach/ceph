import { Component, ElementRef, OnDestroy, OnInit, ViewChild } from '@angular/core';

import { Subscription } from 'rxjs';

import { EMPTY_STATE_IMAGE } from '~/app/shared/enum/icons.enum';
import { PaverMfeService } from '~/app/shared/services/paver-mfe.service';

@Component({
  selector: 'cd-paver-panel',
  templateUrl: './paver-panel.component.html',
  styleUrls: ['./paver-panel.component.scss'],
  standalone: false
})
export class PaverPanelComponent implements OnInit, OnDestroy {
  open = false;
  wide = false;
  loading = false;
  loadError = false;
  readonly errorImage = EMPTY_STATE_IMAGE.error;

  @ViewChild('panelContent', { static: true }) panelContent: ElementRef<HTMLDivElement>;

  private subs = new Subscription();
  private mounted = false;
  private pendingQuery?: string;

  constructor(private paverMfeService: PaverMfeService) {}

  ngOnInit(): void {
    this.subs.add(
      this.paverMfeService.panelOpen$.subscribe((open) => {
        this.open = open;
        if (open) {
          this.mountOnce();
        } else {
          this.resetSize();
        }
      })
    );
    // Any component can ask for the panel to be opened with a pre-filled prompt.
    this.subs.add(
      this.paverMfeService.openWithContext$.subscribe((query) => {
        if (this.mounted) {
          this.paverMfeService.sendContext(query);
        } else {
          // Mounting (or waiting for the mount in progress) delivers the prompt.
          this.pendingQuery = query;
          this.mountOnce();
        }
        this.paverMfeService.openPanel();
      })
    );
  }

  close(): void {
    this.paverMfeService.closePanel();
  }

  toggleSize(): void {
    this.wide = !this.wide;
    this.paverMfeService.setFullScreen(this.wide);
  }

  ngOnDestroy(): void {
    this.subs.unsubscribe();
    this.paverMfeService.unmount();
    this.paverMfeService.closePanel();
  }

  private mountOnce(): void {
    if (this.mounted || this.loading) {
      return;
    }
    this.loading = true;
    this.loadError = false;
    const query = this.pendingQuery;
    this.pendingQuery = undefined;
    this.paverMfeService
      .mount(
        this.panelContent.nativeElement,
        () => this.toggleSize(),
        () => this.close(),
        query
      )
      .then(() => {
        this.mounted = true;
        // A prompt that arrived while the MFE was still loading.
        if (this.pendingQuery) {
          this.paverMfeService.sendContext(this.pendingQuery);
          this.pendingQuery = undefined;
        }
      })
      .catch(() => {
        this.mounted = false;
        this.loadError = true;
      })
      .finally(() => (this.loading = false));
  }

  private resetSize(): void {
    if (this.wide) {
      this.wide = false;
      this.paverMfeService.setFullScreen(false);
    }
  }
}
