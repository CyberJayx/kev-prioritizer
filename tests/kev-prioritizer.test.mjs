import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  SAMPLE_KEV, SAMPLE_KEV_META, SAMPLE_INVENTORY,
  parseInventory, parseInventoryJSON, parseInventoryCSV, parseCSV, indexKEV,
  prioritize, scoreItem, priorityBand, dueDatePoints, queueToJSON, queueToCSV,
} from '../src/index.js';

const NOW = new Date('2026-12-21T09:00:00Z');
const base = { assetId: 'a1', hostname: 'h1', cve: 'CVE-2024-3400', product: 'PAN-OS', internetFacing: true, criticality: 'critical', epss: 1, cvss: 10 };

test('sample KEV is honestly labelled and schema-shaped', () => {
  assert.match(SAMPLE_KEV_META.label, /SAMPLE/);
  assert.match(SAMPLE_KEV_META.label, /not live data/);
  for (const r of SAMPLE_KEV) {
    assert.match(r.cveID, /^CVE-\d{4}-\d{4,}$/);
    assert.ok(r.dueDate && r.dateAdded && r.knownRansomwareCampaignUse);
  }
});

test('bundled data files match the in-code sample', () => {
  const kev = JSON.parse(readFileSync(new URL('../data/kev-sample.json', import.meta.url), 'utf8'));
  assert.equal(kev.vulnerabilities.length, SAMPLE_KEV.length);
  assert.match(kev._honesty, /not live data/);
  const inv = parseInventory(readFileSync(new URL('../data/sample-inventory.csv', import.meta.url), 'utf8'));
  assert.equal(inv.items.length, SAMPLE_INVENTORY.length);
  assert.deepEqual(inv.errors, []);
});

test('max-risk KEV item scores near 100 and lands P1', () => {
  const kev = indexKEV(SAMPLE_KEV).get('CVE-2023-34362');
  const s = scoreItem({ ...base, cve: 'CVE-2023-34362' }, kev, NOW);
  assert.equal(s.score, 100); // 35+15+15+15+10+10
  assert.equal(s.band, 'P1');
  assert.equal(s.slaDate, '2026-12-21'); // overdue => immediate
});

test('non-KEV low item scores low and lands P4', () => {
  const s = scoreItem({ ...base, cve: 'CVE-2023-00001', internetFacing: false, criticality: 'low', epss: 0.01 }, undefined, NOW);
  assert.ok(s.score < 5);
  assert.equal(s.band, 'P4');
  assert.equal(s.slaDate, '2027-01-20'); // +30d
});

test('every point is explained by a named factor', () => {
  const { queue } = prioritize(SAMPLE_INVENTORY, SAMPLE_KEV, { now: NOW });
  for (const q of queue) {
    assert.equal(q.factors.length, 6);
    assert.equal(Math.round(q.factors.reduce((a, f) => a + f.points, 0) * 10) / 10, q.score);
    assert.ok(q.explanation.length > 0);
  }
});

test('queue is ranked descending with sequential ranks', () => {
  const { queue, summary } = prioritize(SAMPLE_INVENTORY, SAMPLE_KEV, { now: NOW });
  assert.deepEqual(queue.map((q) => q.rank), queue.map((_, i) => i + 1));
  for (let i = 1; i < queue.length; i++) assert.ok(queue[i - 1].score >= queue[i].score);
  assert.equal(summary.total, SAMPLE_INVENTORY.length);
  assert.equal(summary.inKEV, 6);
  assert.equal(summary.overdue, 6);
});

test('internet-facing edge KEV outranks internal equivalent', () => {
  const kev = SAMPLE_KEV;
  const mk = (id, exposed) => ({ ...base, assetId: id, internetFacing: exposed, epss: 0.5, criticality: 'high' });
  const { queue } = prioritize([mk('internal', false), mk('edge', true)], kev, { now: NOW });
  assert.equal(queue[0].assetId, 'edge');
  assert.equal(queue[0].score - queue[1].score, 10);
});

test('ransomware flag adds exactly its weight', () => {
  const entry = { cveID: 'CVE-2024-3400', dateAdded: '2024-04-12', dueDate: '2024-04-19', knownRansomwareCampaignUse: 'Unknown' };
  const a = scoreItem(base, entry, NOW);
  const b = scoreItem(base, { ...entry, knownRansomwareCampaignUse: 'Known' }, NOW);
  assert.equal(b.score - a.score, 15);
});

test('due-date pressure scales and caps', () => {
  assert.equal(dueDatePoints('2026-11-01', NOW).points, 15); // >30d overdue
  assert.equal(dueDatePoints('2026-12-06', NOW).points, 7.5); // 15d overdue
  assert.equal(dueDatePoints('2026-12-25', NOW).points, 5); // due within 7d
  assert.equal(dueDatePoints('2027-06-01', NOW).points, 0);
  assert.equal(dueDatePoints(null, NOW).points, 0);
});

test('future KEV due date earlier than band window pulls SLA in', () => {
  const entry = { cveID: 'CVE-2024-3400', dateAdded: '2026-12-20', dueDate: '2026-12-23', knownRansomwareCampaignUse: 'Unknown' };
  const s = scoreItem({ ...base, epss: 0, internetFacing: false, criticality: 'low' }, entry, NOW);
  assert.equal(s.slaDate, '2026-12-23');
  assert.match(s.slaBasis, /KEV due date/);
});

test('priority bands at boundaries', () => {
  assert.equal(priorityBand(80), 'P1'); assert.equal(priorityBand(79.9), 'P2');
  assert.equal(priorityBand(60), 'P2'); assert.equal(priorityBand(40), 'P3');
  assert.equal(priorityBand(39.9), 'P4');
});

test('JSON inventory: array, wrapped, aliases, case-normalised CVE', () => {
  const { items, errors } = parseInventoryJSON({ inventory: [
    { asset_id: 'x1', cveID: 'cve-2024-3400', internet_facing: 'yes', criticality: 'HIGH', epss: '0.5' },
  ] });
  assert.deepEqual(errors, []);
  assert.equal(items[0].cve, 'CVE-2024-3400');
  assert.equal(items[0].internetFacing, true);
  assert.equal(items[0].criticality, 'high');
});

test('invalid rows are collected, valid rows kept', () => {
  const { items, errors } = parseInventoryJSON([
    { assetId: 'ok', cve: 'CVE-2024-3400' },
    { assetId: '', cve: 'CVE-2024-3400' },
    { assetId: 'bad', cve: 'not-a-cve' },
    { assetId: 'bad2', cve: 'CVE-2024-3400', epss: 2 },
    { assetId: 'bad3', cve: 'CVE-2024-3400', criticality: 'urgent' },
  ]);
  assert.equal(items.length, 1);
  assert.equal(errors.length, 4);
});

test('CSV inventory with quoted commas and escaped quotes', () => {
  const csv = 'assetId,hostname,cve,product,internetFacing,criticality,epss,cvss\n' +
    'a1,h1,CVE-2024-3400,"Firewall, ""edge"" unit",true,critical,0.9,10\n';
  const { items, errors } = parseInventoryCSV(csv);
  assert.deepEqual(errors, []);
  assert.equal(items[0].product, 'Firewall, "edge" unit');
  assert.deepEqual(parseCSV('a,b\r\n1,2\r\n'), [['a', 'b'], ['1', '2']]);
});

test('parseInventory auto-detects JSON vs CSV and rejects junk shapes', () => {
  assert.equal(parseInventory('[{"assetId":"a","cve":"CVE-2024-3400"}]').items.length, 1);
  assert.throws(() => parseInventoryJSON('{"nope":1}'), TypeError);
  assert.throws(() => parseInventoryCSV('only,header\n'), TypeError);
  assert.throws(() => indexKEV({ nope: [] }), TypeError);
});

test('indexKEV accepts live-feed shape {vulnerabilities:[...]}', () => {
  const map = indexKEV({ title: 'CISA KEV', vulnerabilities: SAMPLE_KEV });
  assert.equal(map.size, SAMPLE_KEV.length);
  assert.ok(map.has('CVE-2021-44228'));
});

test('duplicate asset+CVE rows are de-duplicated', () => {
  const { queue } = prioritize([base, { ...base }, { ...base, assetId: 'a2' }], SAMPLE_KEV, { now: NOW });
  assert.equal(queue.length, 2);
});

test('missing EPSS scores zero for that factor, not NaN', () => {
  const s = scoreItem({ ...base, epss: null }, undefined, NOW);
  assert.ok(Number.isFinite(s.score));
  assert.match(s.factors.find((f) => f.factor === 'epss').note, /no EPSS/);
});

test('JSON export carries honesty note, summary and queue', () => {
  const parsed = JSON.parse(queueToJSON(prioritize(SAMPLE_INVENTORY, SAMPLE_KEV, { now: NOW })));
  assert.match(parsed.dataHonesty, /sample subset, not live/);
  assert.equal(parsed.queue.length, SAMPLE_INVENTORY.length);
  assert.ok(parsed.summary.byBand.P1 >= 1);
});

test('CSV export escapes fields and neutralises formula injection', () => {
  const evil = [{ ...base, assetId: '=cmd', product: 'a,"b"', cve: 'CVE-2024-3400' }];
  const csv = queueToCSV(prioritize(evil, SAMPLE_KEV, { now: NOW }));
  assert.match(csv, /^rank,band,score,/);
  assert.ok(csv.includes("'=cmd"));
  assert.ok(csv.includes('"a,""b"""'));
});
