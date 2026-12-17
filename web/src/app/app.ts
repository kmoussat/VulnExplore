import { Component, computed, inject } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { CalculatorService } from './cvss/calculator.service';
import { CvssCalculator } from './cvss/calculator';
import { DataService } from './data/data.service';
import { ageLabel, isStale } from './shared/dates';
import { UpdateService } from './shared/update.service';
import { ThemeService } from './theme';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, CvssCalculator],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App {
  protected readonly data = inject(DataService);
  protected readonly theme = inject(ThemeService);
  protected readonly update = inject(UpdateService);
  protected readonly calc = inject(CalculatorService);

  protected readonly generatedAt = computed(() => this.data.manifest()?.generated_at ?? null);
  protected readonly age = computed(() => {
    const g = this.generatedAt();
    return g ? ageLabel(g) : null;
  });
  protected readonly stale = computed(() => {
    const g = this.generatedAt();
    return g ? isStale(g) : false;
  });
}
