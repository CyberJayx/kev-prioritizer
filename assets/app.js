/**
 * KEVStrike UI. All data (sample or imported) is rendered with
 * textContent / createElement only — never via HTML-string sinks — so imported
 * inventory/KEV files cannot inject markup into the page.
 */
import {
  SAMPLE_KEV, SAMPLE_INVENTORY, parseInventory, indexKEV,
  prioritize, queueToJSON, queueToCSV,
} from '../src/index.js';

const $ = (id) => document.getElementById(id);
let inventory = [...SAMPLE_INVENTORY];
let kevCatalog = SAMPLE_KEV;
let kevLabel = 'bundled SAMPLE KEV subset (not live data)';
let result = null;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function renderStats() {
  const s = result.summary;
  const stats = [
    [s.total, 'findings ranked'],
    [s.inKEV, 'in KEV catalog'],
    [s.ransomwareLinked, 'ransomware-linked'],
    [s.overdue, 'past KEV due date'],
    [s.internetFacingKEV, 'internet-facing + KEV'],
    [s.byBand.P1, 'P1 (act first)'],
  ];
  const grid = $('stat-grid');
  grid.replaceChildren(...stats.map(([n, label]) => {
    const card = el('div', undefined, 'stat');
    card.append(el('div', String(n), 'n'), el('div', label, 'l'));
    return card;
  }));
}

function renderTable() {
  const band = $('filter-band').value;
  const text = $('filter-text').value.trim().toLowerCase();
  const kevOnly = $('filter-kev').checked;
  const rows = result.queue.filter((q) =>
    (!band || q.band === band) &&
    (!kevOnly || q.inKEV) &&
    (!text || `${q.cve} ${q.assetId} ${q.hostname} ${q.product}`.toLowerCase().includes(text)));

  const table = $('queue-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const h of ['#', 'Band', 'Score', 'Finding', 'Exposure', 'SLA date', 'Why']) {
    headRow.append(el('th', h));
  }
  thead.append(headRow);

  const tbody = el('tbody');
  if (!rows.length) {
    const tr = el('tr');
    const td = el('td', 'No findings match the current filters.');
    td.colSpan = 7;
    tr.append(td);
    tbody.append(tr);
  }
  for (const q of rows) {
    const tr = el('tr');
    tr.append(el('td', String(q.rank)));
    const bandCell = el('td');
    bandCell.append(el('span', q.band, `band band-${q.band}`));
    tr.append(bandCell);

    const scoreCell = el('td', `${q.score}/100`);
    const bar = el('div', undefined, 'scorebar');
    const fill = el('div');
    fill.style.width = `${Math.min(100, q.score)}%`;
    bar.append(fill);
    scoreCell.append(bar);
    tr.append(scoreCell);

    const finding = el('td');
    finding.append(el('strong', q.cve));
    if (q.inKEV) finding.append(el('span', 'KEV', 'tag'));
    if (q.kev?.knownRansomwareCampaignUse === 'Known') finding.append(el('span', 'ransomware', 'tag ransom'));
    finding.append(el('div', `${q.assetId}${q.hostname ? ` · ${q.hostname}` : ''}`, 'muted'));
    if (q.product) finding.append(el('div', q.product, 'muted'));
    tr.append(finding);

    tr.append(el('td', `${q.internetFacing ? 'internet-facing' : 'internal'} · ${q.criticality}` +
      (q.epss !== null ? ` · EPSS-like ${q.epss}` : '')));

    const sla = el('td', q.slaDate);
    sla.append(el('div', q.slaBasis, 'muted'));
    tr.append(sla);

    const why = el('td');
    const details = el('details');
    details.append(el('summary', 'Why'));
    const list = el('ul');
    for (const f of q.factors) list.append(el('li', `+${f.points}/${f.max} ${f.factor} — ${f.note}`));
    details.append(list);
    why.append(details);
    tr.append(why);

    tbody.append(tr);
  }
  table.replaceChildren(thead, tbody);
}

function run(statusText) {
  result = prioritize(inventory, kevCatalog, { now: new Date() });
  renderStats();
  renderTable();
  if (statusText) $('status').textContent = statusText;
}

function download(filename, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function importFile(file, kind) {
  const text = await file.text();
  try {
    if (kind === 'inventory') {
      const { items, errors } = parseInventory(text);
      if (!items.length) throw new Error(`no valid rows (${errors.join('; ') || 'empty file'})`);
      inventory = items;
      run(`Imported ${items.length} inventory rows from ${file.name}` +
        (errors.length ? `; rejected: ${errors.join('; ')}` : '') +
        `. Scoring against ${kevLabel}.`);
    } else {
      const parsed = JSON.parse(text);
      const map = indexKEV(parsed); // validates shape
      kevCatalog = parsed;
      kevLabel = `imported KEV catalog ${file.name} (${map.size} records)`;
      run(`Imported KEV catalog ${file.name} (${map.size} records). Re-scored ${inventory.length} findings.`);
    }
  } catch (err) {
    $('status').textContent = `Import failed: ${err.message}`;
  }
}

$('import-inventory').addEventListener('change', (e) => e.target.files[0] && importFile(e.target.files[0], 'inventory'));
$('import-kev').addEventListener('change', (e) => e.target.files[0] && importFile(e.target.files[0], 'kev'));
$('reset').addEventListener('click', () => {
  inventory = [...SAMPLE_INVENTORY];
  kevCatalog = SAMPLE_KEV;
  kevLabel = 'bundled SAMPLE KEV subset (not live data)';
  run('Reset to bundled sample inventory and SAMPLE KEV subset (not live data).');
});
$('export-json').addEventListener('click', () => download('kevstrike-queue.json', queueToJSON(result), 'application/json'));
$('export-csv').addEventListener('click', () => download('kevstrike-queue.csv', queueToCSV(result), 'text/csv'));
for (const id of ['filter-band', 'filter-text', 'filter-kev']) {
  $(id).addEventListener('input', renderTable);
}

run(`Scoring ${inventory.length} sample findings against the ${kevLabel}.`);
