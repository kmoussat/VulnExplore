import { Component, OnInit, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { KevRow } from '../data/models';
import { TPipe } from '../i18n/t.pipe';
import { dueInfo, today } from '../shared/dates';
import { downloadText } from '../shared/csv';
import { fmtScore, sevLabel } from '../shared/format';
import { Skeleton } from '../skeleton/skeleton';

const WEEK = 7;

export interface DigestData {
  from: string;
  to: string;
  added: KevRow[];
  deadlines: { row: KevRow; days: number }[];
  ransomware: number;
  recent: { total: number; unscored: number };
}

/** What changed in the last week, from the published data. Framework-free. */
export function buildDigest(rows: KevRow[], days: { date: string; count: number; unscored: number }[], now: string = today()): DigestData {
  const from = new Date(Date.parse(now) - WEEK * 86400000).toISOString().slice(0, 10);
  const added = rows.filter((r) => r.added > from && r.added <= now).sort((a, b) => (b.epss ?? -1) - (a.epss ?? -1) || b.added.localeCompare(a.added));
  const deadlines = rows
    .map((row) => ({ row, d: dueInfo(row.due, now) }))
    .filter((x) => (x.d.state === 'upcoming' || x.d.state === 'today') && (x.d.days ?? 99) <= 14)
    .map((x) => ({ row: x.row, days: x.d.days ?? 0 }))
    .sort((a, b) => a.days - b.days || a.row.cve.localeCompare(b.row.cve));
  const week = days.filter((d) => d.date > from && d.date <= now);
  return {
    from, to: now, added, deadlines, ransomware: added.filter((r) => r.ransomwareKnown).length,
    recent: { total: week.reduce((n, d) => n + d.count, 0), unscored: week.reduce((n, d) => n + d.unscored, 0) },
  };
}

/** The digest as Markdown, for a wiki, ticket or email. Text from the data is flattened to one line. */
export function digestMarkdown(d: DigestData, origin: string): string {
  const one = (s: string) => s.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().replace(/\|/g, '\\|');
  const L: string[] = [`# Vulnerability digest, ${d.from} to ${d.to}`, ''];
  L.push(`- Added to the CISA known exploited catalog: **${d.added.length}** (${d.ransomware} used in ransomware)`);
  L.push(`- Federal deadlines in the next 14 days: **${d.deadlines.length}**`);
  if (d.recent.total) L.push(`- New CVEs published: **${d.recent.total}**, of which **${d.recent.unscored}** have no severity score yet`);
  L.push('');
  if (d.added.length) {
    L.push('## Newly added (highest exploitation probability first)', '', '| CVE | Product | Vulnerability | EPSS | Ransomware |', '|---|---|---|---|---|');
    for (const r of d.added.slice(0, 25)) L.push(`| [${r.cve}](${origin}/cve/${r.cve}) | ${one(`${r.vendor} ${r.product}`)} | ${one(r.name)} | ${fmtScore(r.epss)} | ${r.ransomwareKnown ? 'known' : 'not known'} |`);
    L.push('');
  }
  if (d.deadlines.length) {
    L.push('## Deadlines coming up', '', '| CVE | Product | Due | In |', '|---|---|---|---|');
    for (const x of d.deadlines.slice(0, 25)) L.push(`| [${x.row.cve}](${origin}/cve/${x.row.cve}) | ${one(`${x.row.vendor} ${x.row.product}`)} | ${x.row.due} | ${x.days} days |`);
    L.push('');
  }
  L.push(`Source: VulnExplore (${origin}); CISA KEV, FIRST EPSS, NIST NVD.`);
  return L.join('\n') + '\n';
}

@Component({
  selector: 'app-digest',
  imports: [Skeleton, RouterLink, TPipe],
  templateUrl: './digest.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Digest implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly fresh = inject(FreshService);
  protected readonly d = computed(() => buildDigest(this.data.rows(), this.fresh.index()));
  protected readonly fmtScore = fmtScore;
  protected readonly sevLabel = sevLabel;

  ngOnInit(): void {
    void this.data.load();
    void this.fresh.loadIndex();
  }

  protected print(): void {
    window.print();
  }

  protected download(): void {
    downloadText(`vulnexplore-digest-${this.d().to}.md`, digestMarkdown(this.d(), location.origin), 'text/markdown;charset=utf-8');
  }
}
