import { Component, OnInit, inject } from '@angular/core';
import { DataService } from '../data/data.service';
import { TPipe } from '../i18n/t.pipe';

export const REPO_URL = 'https://github.com/kmoussat/VulnExplore';

@Component({
  imports: [TPipe],
  selector: 'app-about',
  templateUrl: './about.html',
  styleUrl: './about.scss',
})
export class About implements OnInit {
  protected readonly data = inject(DataService);
  protected get repo(): string {
    return REPO_URL;
  }

  ngOnInit(): void {
    void this.data.load();
  }
}
