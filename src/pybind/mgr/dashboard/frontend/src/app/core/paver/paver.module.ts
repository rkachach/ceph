import { CommonModule } from '@angular/common';
import { NgModule } from '@angular/core';

import { IconModule, IconService, LoadingModule } from 'carbon-components-angular';
import AiLaunchIcon from '@carbon/icons/es/ai-launch/20';

import { SharedModule } from '~/app/shared/shared.module';
import { PaverLaunchButtonComponent } from './paver-launch-button/paver-launch-button.component';
import { PaverPanelComponent } from './paver-panel/paver-panel.component';

@NgModule({
  imports: [CommonModule, SharedModule, IconModule, LoadingModule],
  declarations: [PaverLaunchButtonComponent, PaverPanelComponent],
  exports: [PaverLaunchButtonComponent, PaverPanelComponent]
})
export class PaverModule {
  constructor(private iconService: IconService) {
    this.iconService.registerAll([AiLaunchIcon]);
  }
}
