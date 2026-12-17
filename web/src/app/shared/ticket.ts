import { KevRow } from '../data/models';
import { dueInfo } from './dates';
import { cpeToRow, fmtScore, sevLabel } from './format';

// eslint-disable-next-line no-control-regex
const CONTROL = new RegExp('[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]', 'g');
const one = (s: string) => s.replace(CONTROL, '').replace(/\s+/g, ' ').trim();

/** Plain-text summary for pasting into a ticket, email or chat. `origin` is where the full page lives. */
export function ticketText(r: KevRow, origin: string): string {
  const lines: string[] = [];
  lines.push(`${r.cve}: ${one(r.name)}`);
  lines.push(`Product: ${one(`${r.vendor} ${r.product}`)}`);
  lines.push(`Known exploited (CISA KEV): added ${r.added}; federal due date ${r.due ?? 'not set'} (${dueInfo(r.due).label.toLowerCase()}); ransomware use: ${r.ransomware}`);
  const c = r.cvssBest;
  const sev = c ? `CVSS ${c.score.toFixed(1)} ${sevLabel(c.sev).toLowerCase()} (v${c.v}, ${c.type === 'Primary' ? 'NVD' : one(c.src)})` : 'CVSS: no score published';
  lines.push(`Severity: ${sev}; EPSS ${fmtScore(r.epss)}${r.percentile !== null ? ` (percentile ${fmtScore(r.percentile)})` : ''}`);
  if (r.allCwes.length) lines.push(`Weakness: ${r.allCwes.join(', ')}`);
  const products = (r.nvd?.cpes ?? []).map(cpeToRow).filter((p): p is NonNullable<typeof p> => p !== null);
  if (products.length) {
    const shown = products.slice(0, 5).map((p) => `${p.vendor} ${p.product} ${p.versions}`);
    const total = r.nvd?.cpes_total ?? products.length;
    lines.push(`Affected (NVD): ${shown.join('; ')}${total > shown.length ? `; and ${total - shown.length} more` : ''}`);
  }
  if (r.action) lines.push(`CISA required action: ${one(r.action)}`);
  lines.push(`Details: ${origin}/cve/${r.cve}`);
  lines.push(`NVD: https://nvd.nist.gov/vuln/detail/${r.cve}`);
  lines.push('Sources: CISA KEV, FIRST EPSS, NIST NVD (via VulnExplore).');
  return lines.join('\n');
}

/** Copies text; falls back to a temporary textarea when the async clipboard API is unavailable or blocked. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the legacy path */
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}
