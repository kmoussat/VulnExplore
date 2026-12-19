import { Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { TPipe } from '../i18n/t.pipe';

@Component({
  selector: 'app-accessibility',
  imports: [RouterLink, TPipe],
  templateUrl: './accessibility.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Accessibility {
  protected get repo(): string {
    return 'https://github.com/kmoussat/VulnExplore';
  }
}
