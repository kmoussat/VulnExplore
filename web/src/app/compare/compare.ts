import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { tr } from '../i18n/tr';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DataService } from '../data/data.service';
import { FreshService } from '../data/fresh.service';
import { fmtScore, isCveId, sevLabel } from '../shared/format';
import { dueInfo } from '../shared/dates';
import { cweLabel } from '../shared/cwe-names';
import { TPipe } from '../i18n/t.pipe';

interface Side {
  id: string;
  kind: 'kev' | 'recent' | 'missing';
  title: string;
  product: string;
  published: string;
  added: string;
  due: string;
  ransomware: string;
  v3: string;
  v4: string;
  epss: string;
  cwes: string[];
  description: string;
  link: string[];
}

const none = () => tr('None');

@Component({
  selector: 'app-compare',
  imports: [TPipe, RouterLink],
  templateUrl: './compare.html',
  styleUrl: '../vendor/vendor.scss',
})
export class Compare implements OnInit {
  protected readonly data = inject(DataService);
  protected readonly fresh = inject(FreshService);
  private readonly router = inject(Router);
  private readonly params = inject(ActivatedRoute).snapshot.queryParamMap;

  protected readonly a = signal((this.params.get('a') ?? '').toUpperCase().slice(0, 30));
  protected readonly b = signal((this.params.get('b') ?? '').toUpperCase().slice(0, 30));

  private side(id: string): Side | null {
    if (!isCveId(id)) return null;
    const k = this.data.rows().find((r) => r.cve === id);
    if (k) {
      const c3 = k.nvd?.cvss.find((c) => c.v.startsWith('3'));
      const c4 = k.nvd?.cvss.find((c) => c.v === '4.0');
      return {
        id, kind: 'kev', title: k.name, product: `${k.vendor} ${k.product}`, published: k.nvd?.published.slice(0, 10) ?? 'Unknown', added: k.added, due: k.due ? `${k.due} (${dueInfo(k.due).label.toLowerCase()})` : 'Not set',
        ransomware: k.ransomware, v3: c3 ? `${c3.score.toFixed(1)} ${sevLabel(c3.sev)}` : none(), v4: c4 ? `${c4.score.toFixed(1)} ${sevLabel(c4.sev)}` : none(),
        epss: fmtScore(k.epss), cwes: k.allCwes, description: k.nvd?.desc || k.desc, link: ['/cve', id],
      };
    }
    const r = this.fresh.find(id);
    if (r) {
      return {
        id, kind: 'recent', title: tr('Recent CVE (not in the exploited catalog)'), product: r.rec.products.join(', ') || tr('Not listed yet'), published: r.day, added: tr('Not in the catalog'), due: tr('Not applicable'),
        ransomware: tr('Not applicable'), v3: r.v3 ? `${r.v3.score.toFixed(1)} ${sevLabel(r.v3.sev)}` : none(), v4: r.v4 ? `${r.v4.score.toFixed(1)} ${sevLabel(r.v4.sev)}` : none(),
        epss: tr('Not loaded'), cwes: r.rec.cwes, description: r.rec.desc, link: ['/recent', id],
      };
    }
    return { id, kind: 'missing', title: tr('Not found in the loaded data'), product: '', published: '', added: '', due: '', ransomware: '', v3: '', v4: '', epss: '', cwes: [], description: '', link: [] };
  }

  protected readonly left = computed(() => this.side(this.a()));
  protected readonly right = computed(() => this.side(this.b()));
  protected readonly cweLabel = cweLabel;
  protected readonly rows = computed(() => {
    const l = this.left(), r = this.right();
    if (!l || !r) return [];
    const f = (label: string, get: (s: Side) => string) => ({ label, l: get(l), r: get(r), same: get(l) === get(r) });
    return [
      f(tr('Product'), (s) => s.product), f(tr('Published'), (s) => s.published), f(tr('Added to the catalog'), (s) => s.added), f(tr('Federal deadline'), (s) => s.due),
      f(tr('Ransomware use'), (s) => s.ransomware), f(tr('CVSS 3'), (s) => s.v3), f(tr('CVSS 4'), (s) => s.v4), f(tr('EPSS (30-day probability)'), (s) => s.epss),
      f(tr('Weakness types'), (s) => (s.cwes.length ? s.cwes.map(cweLabel).join('; ') : tr('None listed'))),
    ];
  });

  ngOnInit(): void {
    void this.data.load();
    void this.fresh.load();
  }

  protected submit(a: string, b: string): void {
    this.a.set(a.trim().toUpperCase().slice(0, 30));
    this.b.set(b.trim().toUpperCase().slice(0, 30));
    void this.router.navigate([], { queryParams: { a: this.a() || null, b: this.b() || null }, replaceUrl: true });
  }
}
