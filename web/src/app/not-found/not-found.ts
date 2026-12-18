import { Component, inject } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { SearchService } from '../search/search.service';

@Component({
  selector: 'app-not-found',
  imports: [RouterLink],
  template: `
    <h1>Page not found</h1>
    <p>There is nothing at <code>{{ path }}</code>. Try a search, or start from one of these pages.</p>
    <form class="ve-nf-form" role="search" aria-label="Find a page" (submit)="$event.preventDefault(); go(q.value)">
      <label for="ve-nf-q" class="clr-control-label">Search a CVE id, vendor, product or CWE</label>
      <div class="ve-nf-row">
        <input #q id="ve-nf-q" class="clr-input" type="search" autocomplete="off" placeholder="CVE-2024-3094, fortinet, CWE-79" />
        <button type="submit" class="btn btn-primary">Search</button>
      </div>
    </form>
    <ul class="ve-plain">
      <li><a routerLink="/">Home</a></li>
      <li><a routerLink="/exploited">Known exploited vulnerabilities</a></li>
      <li><a routerLink="/recent">Recent CVEs</a></li>
      <li><a routerLink="/my-stack">My stack</a></li>
    </ul>
  `,
  styles: `
    :host { display: block; }
    .ve-nf-row { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
    .ve-nf-row .clr-input { width: 22rem; max-width: 100%; }
    .ve-nf-form { margin: 1rem 0; }
  `,
})
export class NotFound {
  private readonly search = inject(SearchService);
  /** The path is shown as text only; it is the visitor's own URL, but it is never rendered as markup. */
  protected readonly path = inject(Router).url.split(/[?#]/)[0].slice(0, 120);

  protected go(query: string): void {
    void this.search.go(query);
  }
}
