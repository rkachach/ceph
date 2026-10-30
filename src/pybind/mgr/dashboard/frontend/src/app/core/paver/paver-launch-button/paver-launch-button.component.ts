import { Component } from '@angular/core';

import { PaverMfeService } from '~/app/shared/services/paver-mfe.service';

@Component({
  selector: 'cd-paver-launch-button',
  templateUrl: './paver-launch-button.component.html',
  styleUrls: ['./paver-launch-button.component.scss'],
  standalone: false
})
export class PaverLaunchButtonComponent {
  constructor(public paverMfeService: PaverMfeService) {}

  toggle(): void {
    this.paverMfeService.togglePanel();
  }
}
