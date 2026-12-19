import { Component, computed, inject, input } from '@angular/core';
import { DataService } from '../data/data.service';
import { TPipe } from '../i18n/t.pipe';

export type SourceKind = 'cvss' | 'epss' | 'kev' | 'ssvc' | 'exploit' | 'risk' | 'estimate';

/**
 * "How we know": one click shows where a number comes from, when it was last read, and what it cannot tell you. The text is fixed; only
 * the version and date are filled in from the data manifest.
 */
@Component({
  selector: 'app-source-note',
  imports: [TPipe],
  template: `
    <details class="ve-sn">
      <summary>{{ 'How we know' | t }}</summary>
      <p>{{ body() | t: params() }}</p>
      <p class="ve-sn-cav">{{ caveat() | t }}</p>
    </details>
  `,
  styles: `
    :host { display: block; margin-top: 0.4rem; }
    summary { cursor: pointer; font-size: 0.7rem; color: var(--ve-text-muted); }
    p { margin: 0.3rem 0 0; font-size: 0.75rem; }
    .ve-sn-cav { color: var(--ve-text-muted); }
  `,
})
export class SourceNote {
  readonly kind = input.required<SourceKind>();
  private readonly data = inject(DataService);
  private readonly m = this.data.manifest;

  protected readonly body = computed(() => {
    switch (this.kind()) {
      case 'cvss': return 'Severity scores come from NVD (the US national vulnerability database) and from the organisation that reported the CVE. NVD data read {0}.';
      case 'epss': return 'EPSS is a model by FIRST (model {0}, scores of {1}) that estimates the chance a CVE sees exploitation activity in the next 30 days.';
      case 'kev': return 'The catalog is CISA\'s Known Exploited Vulnerabilities list (version {0}). A CVE is added when CISA has evidence of exploitation in the wild.';
      case 'ssvc': return 'SSVC decision points are CISA\'s own assessment, published as part of the NVD record.';
      case 'exploit': return 'Public exploit code is read from the Exploit-DB list and the Metasploit module list. This site only links to them.';
      case 'risk': return 'Urgency adds fixed points for each signal shown here: catalog listing, ransomware use, public exploit code, EPSS, critical CVSS, a close deadline and recent addition.';
      case 'estimate': return 'An estimate is made by a statistical model from the text of the CVE. It is never an official score.';
    }
  });
  protected readonly params = computed<(string | number)[]>(() => {
    const m = this.m();
    switch (this.kind()) {
      case 'cvss': return [m?.sources.nvd?.timestamp?.slice(0, 10) ?? '?'];
      case 'epss': return [m?.sources.epss.model_version ?? '?', m?.sources.epss.score_date?.slice(0, 10) ?? '?'];
      case 'kev': return [m?.sources.kev.catalog_version ?? '?'];
      default: return [];
    }
  });
  protected readonly caveat = computed(() => {
    switch (this.kind()) {
      case 'cvss': return 'Severity is not the same as risk to you: it ignores whether your systems are exposed.';
      case 'epss': return 'It is a probability across all systems, not a statement about yours, and it can change daily.';
      case 'kev': return 'Not being listed does not mean a CVE is safe: the catalog only holds what CISA has evidence for.';
      case 'ssvc': return 'Not every CVE has been assessed.';
      case 'exploit': return 'Code existing does not mean your systems were attacked; missing code does not mean it is safe.';
      case 'risk': return 'It is a reading aid for ordering a list, not a score and not a prediction.';
      case 'estimate': return 'It can be wrong, and it is replaced as soon as an official score exists.';
    }
  });
}
