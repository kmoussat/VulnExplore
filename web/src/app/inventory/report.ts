import { ResultRow } from './results';
import { fmtScore, sevLabel } from '../shared/format';

const one = (s: string) => s.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
const cell = (s: string) => one(s).replace(/\|/g, '\\|');

/**
 * Markdown report of what the stack check found, for pasting into a ticket, wiki or email. Text from the data is flattened to one
 * line and pipe characters are escaped so a hostile value cannot break the table or add Markdown structure.
 */
export function stackReport(results: ResultRow[], items: string[], date: string, origin: string): string {
  const affected = results.filter((r) => r.status === 'affected');
  const possible = results.filter((r) => r.status === 'possible');
  const lines: string[] = [];
  lines.push(`# Known exploited vulnerabilities in my stack (${date})`, '');
  lines.push(`Checked ${items.length} product${items.length === 1 ? '' : 's'} against the CISA Known Exploited Vulnerabilities catalog, using NVD product data.`, '');
  lines.push(`- Affect the version listed: **${affected.length}**`, `- Possibly affect it (no version given): **${possible.length}**`, '');
  lines.push('Products checked: ' + (items.length ? items.map(one).join('; ') : 'none'), '');
  const table = (title: string, rows: ResultRow[]) => {
    if (!rows.length) return;
    lines.push(`## ${title}`, '', '| CVE | Vulnerability | Your product | Ransomware | CVSS | EPSS | Federal due |', '|---|---|---|---|---|---|---|');
    for (const r of rows) {
      const x = r.match.row;
      const cvss = x.cvssBest ? `${x.cvssBest.score.toFixed(1)} ${sevLabel(x.cvssBest.sev)}` : 'none';
      lines.push(`| [${x.cve}](${origin}/cve/${x.cve}) | ${cell(x.name)} | ${cell(r.items.join('; '))} | ${x.ransomwareKnown ? 'known' : 'not known'} | ${cvss} | ${fmtScore(x.epss)} | ${x.due ?? 'not set'} |`);
    }
    lines.push('');
  };
  table('Affect the version you listed', affected);
  table('Possibly affected (version not given)', possible);
  if (!results.length) lines.push('No known exploited vulnerability matches the products listed.', '');
  lines.push('No match does not mean a product is safe: NVD may name it differently, the catalog only lists exploited vulnerabilities, and version matching is a best effort.', '');
  lines.push(`Source: VulnExplore (${origin}), data from CISA KEV, FIRST EPSS and NIST NVD.`);
  return lines.join('\n') + '\n';
}
