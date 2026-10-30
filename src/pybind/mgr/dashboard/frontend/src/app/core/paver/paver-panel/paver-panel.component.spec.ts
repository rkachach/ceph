import { ComponentFixture, TestBed } from '@angular/core/testing';
import { HttpClientTestingModule } from '@angular/common/http/testing';

import { LoadingModule } from 'carbon-components-angular';

import { SharedModule } from '~/app/shared/shared.module';
import { PaverMfeService } from '~/app/shared/services/paver-mfe.service';
import { configureTestBed } from '~/testing/unit-test-helper';
import { PaverPanelComponent } from './paver-panel.component';

describe('PaverPanelComponent', () => {
  let component: PaverPanelComponent;
  let fixture: ComponentFixture<PaverPanelComponent>;
  let service: PaverMfeService;
  let resolveMount: () => void;
  let mountSpy: jest.SpyInstance;

  configureTestBed({
    declarations: [PaverPanelComponent],
    imports: [SharedModule, LoadingModule, HttpClientTestingModule]
  });

  beforeEach(() => {
    service = TestBed.inject(PaverMfeService);
    mountSpy = jest.spyOn(service, 'mount').mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          resolveMount = resolve;
        })
    );
    jest.spyOn(service, 'unmount').mockImplementation();
    jest.spyOn(service, 'setFullScreen').mockImplementation();
    jest.spyOn(service, 'sendContext').mockImplementation();
    fixture = TestBed.createComponent(PaverPanelComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  afterEach(() => {
    fixture.destroy();
    jest.restoreAllMocks();
  });

  const settle = async () => {
    resolveMount();
    await fixture.whenStable();
    fixture.detectChanges();
  };

  it('does not load the MFE until the panel is opened', () => {
    expect(mountSpy).not.toHaveBeenCalled();
    expect(component.open).toBe(false);
  });

  it('mounts into its own content element when opened, showing a loading overlay meanwhile', async () => {
    service.openPanel();
    fixture.detectChanges();

    expect(mountSpy).toHaveBeenCalledTimes(1);
    expect(mountSpy.mock.calls[0][0]).toBe(component.panelContent.nativeElement);
    expect(fixture.nativeElement.querySelector('.paver-loading-overlay')).toBeTruthy();

    await settle();

    expect(fixture.nativeElement.querySelector('.paver-loading-overlay')).toBeNull();
  });

  it('mounts only once across open/close cycles', async () => {
    service.openPanel();
    await settle();
    service.closePanel();
    service.openPanel();

    expect(mountSpy).toHaveBeenCalledTimes(1);
  });

  it('allows retrying after a failed mount', async () => {
    mountSpy.mockRejectedValueOnce(new Error('network'));
    service.openPanel();
    await new Promise((resolve) => setTimeout(resolve));
    service.closePanel();

    service.openPanel();

    expect(mountSpy).toHaveBeenCalledTimes(2);
  });

  it('shows the setup-incomplete empty state when the MFE fails to load', async () => {
    mountSpy.mockRejectedValueOnce(new Error('PAVER_MANIFEST_VERSION is not set'));
    service.openPanel();
    await new Promise((resolve) => setTimeout(resolve));
    fixture.detectChanges();

    const error = fixture.nativeElement.querySelector('.paver-load-error');
    expect(error).toBeTruthy();
    expect(error.querySelector('img').getAttribute('src')).toBe('assets/error-empty-state.png');
    expect(error.textContent).toContain('Paver setup is incomplete');
    expect(error.textContent).toContain('Contact your Ceph administrator');
    expect(fixture.nativeElement.querySelector('.paver-loading-overlay')).toBeNull();
  });
  it('passes the context of openWithContext$ as the initial prompt and opens the panel', () => {
    service.openWithContext$.next('why?');

    expect(service.panelOpen$.value).toBe(true);
    expect(mountSpy.mock.calls[0][3]).toBe('why?');
  });

  it('sends context to an already mounted MFE', async () => {
    service.openPanel();
    await settle();
    service.closePanel();

    service.openWithContext$.next('again');

    expect(service.sendContext).toHaveBeenCalledWith('again');
    expect(service.panelOpen$.value).toBe(true);
  });

  it('delivers a prompt that arrives while the MFE is still loading', async () => {
    service.openPanel();
    service.openWithContext$.next('early');
    expect(mountSpy).toHaveBeenCalledTimes(1);

    await settle();

    expect(service.sendContext).toHaveBeenCalledWith('early');
  });

  it('toggles between regular and full size and tells the MFE', () => {
    component.toggleSize();
    expect(component.wide).toBe(true);
    expect(service.setFullScreen).toHaveBeenLastCalledWith(true);

    component.toggleSize();
    expect(component.wide).toBe(false);
    expect(service.setFullScreen).toHaveBeenLastCalledWith(false);
  });

  it('resets to regular size when closed', () => {
    service.openPanel();
    component.toggleSize();

    service.closePanel();

    expect(component.wide).toBe(false);
    expect(service.setFullScreen).toHaveBeenLastCalledWith(false);
  });

  it('hands the MFE callbacks that toggle the size and close the panel', () => {
    service.openPanel();
    const [, onToggle, onClose] = mountSpy.mock.calls[0];

    onToggle();
    expect(component.wide).toBe(true);

    onClose();
    expect(service.panelOpen$.value).toBe(false);
  });

  it('unmounts the MFE when destroyed', () => {
    fixture.destroy();

    expect(service.unmount).toHaveBeenCalled();
  });
});
