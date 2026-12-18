import { Component, OnInit, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { FreshService } from '../data/fresh.service';
import { TPipe } from '../i18n/t.pipe';

@Component({
  selector: 'app-scoreboard',
  imports: [TPipe, RouterLink],
  templateUrl: './scoreboard.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Scoreboard implements OnInit {
  protected readonly fresh = inject(FreshService);
  protected readonly info = this.fresh.estimateInfo;
  protected readonly inferred = this.fresh.inferredInfo;
  protected readonly track = computed(() => this.info()?.track_record ?? null);
  protected readonly loaded = computed(() => this.fresh.state().status);

  ngOnInit(): void {
    void this.fresh.loadInfo();
  }

  protected pct(p: number | undefined | null): string {
    return p === undefined || p === null ? 'n/a' : `${Math.round(p * 100)}%`;
  }
}
