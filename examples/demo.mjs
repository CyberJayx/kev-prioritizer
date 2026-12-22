/**
 * KEVStrike demo — runs fully offline on the bundled SAMPLE data.
 * The KEV subset and EPSS values below are illustrative, not live feeds.
 * Usage: node examples/demo.mjs [--csv]
 */
import { readFileSync } from 'node:fs';
import { parseInventory, prioritize, queueToCSV, SAMPLE_KEV_META } from '../src/index.js';

const now = new Date('2026-12-21T09:00:00Z'); // fixed for reproducible output
const inventoryText = readFileSync(new URL('../data/sample-inventory.json', import.meta.url), 'utf8');
const kevText = readFileSync(new URL('../data/kev-sample.json', import.meta.url), 'utf8');
const { items, errors } = parseInventory(inventoryText);
const kevCatalog = JSON.parse(kevText);
const result = prioritize(items, kevCatalog, { now });

if (process.argv.includes('--csv')) {
  process.stdout.write(queueToCSV(result));
  process.exit(0);
}

console.log('KEVStrike — KEV-driven remediation queue (demo)');
console.log(`Data honesty: ${SAMPLE_KEV_META.label}`);
console.log(`As of ${now.toISOString().slice(0, 10)} · ${result.summary.total} findings · ` +
  `${result.summary.inKEV} in KEV · ${result.summary.ransomwareLinked} ransomware-linked · ` +
  `${result.summary.overdue} past KEV due date · bands ${JSON.stringify(result.summary.byBand)}`);
if (errors.length) console.log(`Inventory rows rejected: ${errors.join('; ')}`);
console.log('');
for (const q of result.queue) {
  console.log(`#${q.rank} [${q.band}] score ${q.score}/100 — ${q.cve} on ${q.assetId} (${q.product})`);
  console.log(`    SLA ${q.slaDate} (${q.slaBasis})`);
  console.log(`    Why: ${q.explanation}`);
}
console.log('');
console.log('Export: node examples/demo.mjs --csv  |  queueToJSON(result) from src/index.js');
console.log(`Live feed path (not fetched here): ${SAMPLE_KEV_META.liveFeedUrl}`);
