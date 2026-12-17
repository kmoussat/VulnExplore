import { Component, OnInit, inject } from '@angular/core';
import { DataService } from '../data/data.service';

export const REPO_URL = 'https://github.com/kmoussat/VulnExplore';

@Component({
  selector: 'app-about',
  templateUrl: './about.html',
  styleUrl: './about.scss',
})
export class About implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly repo = REPO_URL;

  ngOnInit(): void {
    void this.data.load();
  }
}
