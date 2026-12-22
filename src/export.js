export function queueToJSON(result) {
  return JSON.stringify({
    tool: 'KEVStrike (kev-prioritizer)',
    generatedAt: result.summary.generatedAt,
    dataHonesty: 'Scores derive from the KEV catalog supplied to the run. The bundled catalog is a labelled sample subset, not live CISA data.',
    summary: result.summary,
    queue: result.queue,
  }, null, 2);
}

const CSV_COLUMNS = [
  'rank', 'band', 'score', 'assetId', 'hostname', 'cve', 'product',
  'internetFacing', 'criticality', 'epss', 'cvss', 'inKEV',
  'kevDueDate', 'daysOverdue', 'knownRansomwareCampaignUse', 'slaDate', 'explanation',
];

function csvCell(value) {
  let s = value === null || value === undefined ? '' : String(value);
  // Neutralise spreadsheet formula injection from untrusted inventory fields.
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function queueToCSV(result) {
  const lines = [CSV_COLUMNS.join(',')];
  for (const q of result.queue) {
    const row = {
      ...q,
      kevDueDate: q.kev?.dueDate ?? '',
      knownRansomwareCampaignUse: q.kev?.knownRansomwareCampaignUse ?? '',
    };
    lines.push(CSV_COLUMNS.map((c) => csvCell(row[c])).join(','));
  }
  return lines.join('\n') + '\n';
}
