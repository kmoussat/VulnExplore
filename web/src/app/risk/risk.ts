import { KevRow } from '../data/models';
import { dueInfo, daysBetween, today } from '../shared/dates';

/**
 * "Urgency": a reading aid that adds up the signals the site already shows, so a long list can be put in an order. It is NOT a CVSS score,
 * NOT a prediction and NOT specific to anyone's systems. Every point comes from a listed reason, and the weights are fixed and public (docs/adr/0013).
 * Every row of the known exploited catalog starts at 40: CISA lists it because it is exploited.
 */
export type RiskLevel = 'act-now' | 'high' | 'elevated' | 'standard';

export interface RiskReason {
  /** stable id, used by tests and for icons */
  key: 'kev' | 'ransomware' | 'exploit' | 'epss' | 'cvss' | 'deadline' | 'recent';
  points: number;
  /** English source text with {0} placeholders; translate with the `t` pipe */
  text: string;
  params: (string | number)[];
}

export interface Risk {
  points: number;
  level: RiskLevel;
  reasons: RiskReason[];
}

export const LEVEL_FROM: Record<RiskLevel, number> = { 'act-now': 80, high: 65, elevated: 50, standard: 0 };
export const LEVEL_LABEL: Record<RiskLevel, string> = { 'act-now': 'Act now', high: 'High', elevated: 'Elevated', standard: 'Standard' };
export const MAX_POINTS = 100;

export function levelOf(points: number): RiskLevel {
  return points >= LEVEL_FROM['act-now'] ? 'act-now' : points >= LEVEL_FROM.high ? 'high' : points >= LEVEL_FROM.elevated ? 'elevated' : 'standard';
}

export function riskOf(r: KevRow, now: string = today()): Risk {
  const reasons: RiskReason[] = [{ key: 'kev', points: 40, text: 'Listed by CISA as exploited in the wild', params: [] }];
  if (r.ransomwareKnown) reasons.push({ key: 'ransomware', points: 20, text: 'Used in ransomware campaigns', params: [] });
  if (r.exploitCode) reasons.push({ key: 'exploit', points: 10, text: 'Public exploit code exists', params: [] });
  const e = r.epss ?? 0;
  const ep = e >= 0.9 ? 15 : e >= 0.5 ? 10 : e >= 0.1 ? 5 : 0;
  if (ep) reasons.push({ key: 'epss', points: ep, text: 'EPSS says {0} chance of exploitation in the next 30 days', params: [`${Math.round(e * 100)}%`] });
  if ((r.cvssBest?.score ?? 0) >= 9) reasons.push({ key: 'cvss', points: 5, text: 'Critical severity (CVSS {0})', params: [r.cvssBest!.score.toFixed(1)] });
  const due = dueInfo(r.due, now);
  if ((due.state === 'upcoming' || due.state === 'today') && (due.days ?? 99) <= 14) reasons.push({ key: 'deadline', points: 5, text: 'The federal deadline is within 14 days', params: [] });
  const age = daysBetween(r.added, now);
  if (age >= 0 && age <= 30) reasons.push({ key: 'recent', points: 5, text: 'Added to the catalog in the last 30 days', params: [] });
  const points = Math.min(MAX_POINTS, reasons.reduce((n, x) => n + x.points, 0));
  return { points, level: levelOf(points), reasons };
}
