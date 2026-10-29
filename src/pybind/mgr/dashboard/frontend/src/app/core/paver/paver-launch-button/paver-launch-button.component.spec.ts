import { ComponentFixture, TestBed } from '@angular/core/testing';
import { HttpClientTestingModule } from '@angular/common/http/testing';

import { IconModule, IconService } from 'carbon-components-angular';
import AiLaunchIcon from '@carbon/icons/es/ai-launch/20';

import { PaverMfeService } from '~/app/shared/services/paver-mfe.service';
import { configureTestBed } from '~/testing/unit-test-helper';
import { PaverLaunchButtonComponent } from './paver-launch-button.component';

describe('PaverLaunchButtonComponent', () => {
  let fixture: ComponentFixture<PaverLaunchButtonComponent>;
  let service: PaverMfeService;

  configureTestBed({
    declarations: [PaverLaunchButtonComponent],
    imports: [IconModule, HttpClientTestingModule],
    providers: [IconService]
  });

  beforeEach(() => {
    TestBed.inject(IconService).registerAll([AiLaunchIcon]);
    service = TestBed.inject(PaverMfeService);
    fixture = TestBed.createComponent(PaverLaunchButtonComponent);
    fixture.detectChanges();
  });

  const button = (): HTMLElement => fixture.nativeElement.querySelector('[role="button"]');

  it('should create', () => {
    expect(fixture.componentInstance).toBeTruthy();
    expect(button()).toBeTruthy();
  });

  it('toggles the panel on click', () => {
    button().click();
    expect(service.panelOpen$.value).toBe(true);

    button().click();
    expect(service.panelOpen$.value).toBe(false);
  });

  it('toggles the panel on enter', () => {
    button().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    expect(service.panelOpen$.value).toBe(true);
  });

  it('marks the button active while the panel is open', () => {
    expect(button().classList).not.toContain('paver-btn--active');

    service.openPanel();
    fixture.detectChanges();

    expect(button().classList).toContain('paver-btn--active');
  });
});
