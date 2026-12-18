import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { DataService } from '../data/data.service';
import { isCveId } from '../shared/format';

export type Destination = { path: string[]; queryParams?: Record<string, string> };

/** Where a search text should lead. Pure, so it can be tested without a router. */
export function destination(text: string, isKev: (id: string) => boolean): Destination | null {
  const t = text.trim().slice(0, 200);
  if (!t) return null;
  const id = t.toUpperCase().replace(/\s+/g, '');
  if (isCveId(id)) return { path: [isKev(id) ? '/cve' : '/recent', id] };
  const cwe = /^CWE-?(\d{1,5})$/i.exec(t.replace(/\s+/g, ''));
  if (cwe) return { path: ['/cwe', `CWE-${cwe[1]}`] };
  return { path: ['/exploited'], queryParams: { q: t } };
}

@Injectable({ providedIn: 'root' })
export class SearchService {
  private readonly router = inject(Router);
  private readonly data = inject(DataService);

  async go(text: string): Promise<void> {
    if (!text.trim()) return;
    await this.data.load();
    const rows = this.data.rows();
    const dest = destination(text, (id) => rows.some((r) => r.cve === id));
    if (dest) await this.router.navigate(dest.path, { queryParams: dest.queryParams });
  }
}
