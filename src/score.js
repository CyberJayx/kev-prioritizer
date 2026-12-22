import { indexKEV } from './parse.js';

/**
 * Explained 0–100 priority score. Every point is a named factor so a
 * reviewer can challenge the ranking line by line:
 *   KEV presence 35 · known ransomware use 15 · KEV due-date pressure 15
 *   EPSS-like sample field 15 · internet-facing 10 · asset criticality 10
 */
export const WEIGHTS = Object.freeze({
  kev: 35, ransomware: 15, dueDate: 15, epss: 15, exposure: 10, criticality: 10,
});
export const CRITICALITY_POINTS = Object.freeze({ critical: 10, high: 7, medium: 4, low: 1 });
export const SLA_DAYS = Object.freeze({ P1: 3, P2: 7, P3: 14, P4: 30 });

const DAY = 86_400_000;
const isoDate = (d) => d.toISOString().slice(0, 10);

export function priorityBand(score) {
  if (score >= 80) return 'P1';
  if (score >= 60) return 'P2';
  if (score >= 40) return 'P3';
  return 'P4';
}

/** Due-date points: overdue scales to full marks at 30+ days; due ≤7d earns partial. */
export function dueDatePoints(dueDate, now) {
  if (!dueDate) return { points: 0, daysOverdue: null, note: 'no KEV due date' };
  const due = new Date(`${dueDate}T00:00:00Z`);
  if (Number.isNaN(due.getTime())) return { points: 0, daysOverdue: null, note: 'unparseable KEV due date' };
  const diffDays = Math.floor((now.getTime() - due.getTime()) / DAY); // >0 = overdue
  if (diffDays > 0) {
    const points = Math.round(WEIGHTS.dueDate * Math.min(1, diffDays / 30) * 10) / 10;
    return { points, daysOverdue: diffDays, note: `KEV due date ${dueDate} is ${diffDays}d overdue` };
  }
  if (diffDays >= -7) return { points: 5, daysOverdue: diffDays, note: `KEV due date ${dueDate} within 7 days` };
  return { points: 0, daysOverdue: diffDays, note: `KEV due date ${dueDate} is in the future` };
}

export function scoreItem(item, kevEntry, now = new Date()) {
  const factors = [];
  const add = (factor, points, note) => factors.push({ factor, points, max: WEIGHTS[factor], note });

  add('kev', kevEntry ? WEIGHTS.kev : 0,
    kevEntry ? `${item.cve} is in the KEV catalog (added ${kevEntry.dateAdded ?? 'unknown date'})`
             : `${item.cve} is not in the supplied KEV catalog`);

  const ransomware = String(kevEntry?.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known';
  add('ransomware', ransomware ? WEIGHTS.ransomware : 0,
    ransomware ? 'KEV flags known ransomware campaign use' : 'no known ransomware campaign use flagged');

  const due = dueDatePoints(kevEntry?.dueDate, now);
  add('dueDate', due.points, due.note);

  const epssPoints = item.epss === null || item.epss === undefined
    ? 0 : Math.round(item.epss * WEIGHTS.epss * 10) / 10;
  add('epss', epssPoints,
    item.epss === null || item.epss === undefined
      ? 'no EPSS-like sample value supplied'
      : `EPSS-like sample value ${item.epss} × ${WEIGHTS.epss}`);

  add('exposure', item.internetFacing ? WEIGHTS.exposure : 0,
    item.internetFacing ? 'asset is internet-facing' : 'asset is not internet-facing');

  add('criticality', CRITICALITY_POINTS[item.criticality] ?? 0,
    `asset criticality: ${item.criticality}`);

  const score = Math.round(factors.reduce((sum, f) => sum + f.points, 0) * 10) / 10;
  const band = priorityBand(score);

  // SLA: band window from today, pulled earlier by a future KEV due date;
  // already-overdue KEV items are due immediately.
  let sla = new Date(now.getTime() + SLA_DAYS[band] * DAY);
  let slaBasis = `${band} window (${SLA_DAYS[band]}d from ${isoDate(now)})`;
  if (kevEntry?.dueDate && due.daysOverdue !== null) {
    if (due.daysOverdue > 0) { sla = new Date(now); slaBasis = 'KEV due date already overdue — remediate immediately'; }
    else {
      const kevDue = new Date(`${kevEntry.dueDate}T00:00:00Z`);
      if (kevDue < sla) { sla = kevDue; slaBasis = `KEV due date ${kevEntry.dueDate} is earlier than the ${band} window`; }
    }
  }

  return {
    ...item,
    inKEV: Boolean(kevEntry),
    kev: kevEntry ? {
      dateAdded: kevEntry.dateAdded ?? null,
      dueDate: kevEntry.dueDate ?? null,
      knownRansomwareCampaignUse: kevEntry.knownRansomwareCampaignUse ?? 'Unknown',
      vendorProject: kevEntry.vendorProject ?? '',
      vulnerabilityName: kevEntry.vulnerabilityName ?? '',
      requiredAction: kevEntry.requiredAction ?? '',
    } : null,
    daysOverdue: due.daysOverdue,
    score,
    band,
    slaDate: isoDate(sla),
    slaBasis,
    factors,
    explanation: factors.filter((f) => f.points > 0).map((f) => `+${f.points} ${f.note}`).join('; ')
      || 'no scoring factors triggered',
  };
}

/**
 * Rank an inventory against a KEV catalog.
 * Duplicate asset+CVE rows are de-duplicated (first occurrence kept).
 * Ties break deterministically: score, then days overdue, then assetId, then CVE.
 */
export function prioritize(items, kevCatalog, { now = new Date() } = {}) {
  const kev = kevCatalog instanceof Map ? kevCatalog : indexKEV(kevCatalog);
  const seen = new Set();
  const unique = items.filter((it) => {
    const key = `${it.assetId}|${it.cve}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const queue = unique
    .map((it) => scoreItem(it, kev.get(it.cve), now))
    .sort((a, b) =>
      b.score - a.score ||
      (b.daysOverdue ?? -Infinity) - (a.daysOverdue ?? -Infinity) ||
      a.assetId.localeCompare(b.assetId) ||
      a.cve.localeCompare(b.cve))
    .map((entry, i) => ({ rank: i + 1, ...entry }));

  const summary = {
    total: queue.length,
    inKEV: queue.filter((q) => q.inKEV).length,
    ransomwareLinked: queue.filter((q) => q.kev?.knownRansomwareCampaignUse === 'Known').length,
    overdue: queue.filter((q) => (q.daysOverdue ?? 0) > 0).length,
    internetFacingKEV: queue.filter((q) => q.inKEV && q.internetFacing).length,
    byBand: Object.fromEntries(['P1', 'P2', 'P3', 'P4'].map((b) => [b, queue.filter((q) => q.band === b).length])),
    generatedAt: now.toISOString(),
  };
  return { queue, summary };
}
