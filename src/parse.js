const CRITICALITIES = new Set(['critical', 'high', 'medium', 'low']);
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;

function toBool(v) {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string') return ['true', 'yes', '1', 'y'].includes(v.trim().toLowerCase());
  return Boolean(v);
}
function toNum(v) {
  if (v === '' || v === null || v === undefined) return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** Normalise one raw inventory row. Returns {item} or {error}. */
export function normaliseRow(raw, index = 0) {
  if (!raw || typeof raw !== 'object') return { error: `row ${index}: not an object` };
  const assetId = String(raw.assetId ?? raw.asset_id ?? raw.asset ?? '').trim();
  const cve = String(raw.cve ?? raw.cveID ?? raw.cveId ?? '').trim().toUpperCase();
  if (!assetId) return { error: `row ${index}: missing assetId` };
  if (!CVE_RE.test(cve)) return { error: `row ${index} (${assetId}): invalid CVE id "${cve}"` };
  const criticality = String(raw.criticality ?? 'medium').trim().toLowerCase();
  if (!CRITICALITIES.has(criticality)) {
    return { error: `row ${index} (${assetId}): criticality must be critical|high|medium|low` };
  }
  let epss = toNum(raw.epss);
  if (epss !== null && (epss < 0 || epss > 1)) return { error: `row ${index} (${assetId}): epss must be 0..1` };
  let cvss = toNum(raw.cvss);
  if (cvss !== null && (cvss < 0 || cvss > 10)) return { error: `row ${index} (${assetId}): cvss must be 0..10` };
  return {
    item: {
      assetId,
      hostname: String(raw.hostname ?? raw.host ?? '').trim(),
      cve,
      product: String(raw.product ?? '').trim(),
      internetFacing: toBool(raw.internetFacing ?? raw.internet_facing ?? raw.exposed),
      criticality,
      epss,
      cvss,
    },
  };
}

/** Parse inventory from a JSON string, a parsed array, or {inventory:[...]} / {assets:[...]}. */
export function parseInventoryJSON(input) {
  const data = typeof input === 'string' ? JSON.parse(input) : input;
  const rows = Array.isArray(data) ? data : (data?.inventory ?? data?.assets);
  if (!Array.isArray(rows)) throw new TypeError('Inventory JSON must be an array or {inventory:[...]}');
  return collect(rows);
}

/** Minimal RFC-4180-style CSV parser (quoted fields, escaped quotes, CRLF). */
export function parseCSV(text) {
  const rows = [];
  let row = [], field = '', inQuotes = false;
  const s = String(text).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQuotes) {
      if (ch === '"' && s[i + 1] === '"') { field += '"'; i++; }
      else if (ch === '"') inQuotes = false;
      else field += ch;
    } else if (ch === '"') inQuotes = true;
    else if (ch === ',') { row.push(field); field = ''; }
    else if (ch === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
    else field += ch;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((c) => c.trim() !== ''));
}

export function parseInventoryCSV(text) {
  const rows = parseCSV(text);
  if (rows.length < 2) throw new TypeError('Inventory CSV needs a header row and at least one data row');
  const headers = rows[0].map((h) => h.trim());
  const objects = rows.slice(1).map((cells) =>
    Object.fromEntries(headers.map((h, i) => [h, (cells[i] ?? '').trim()])));
  return collect(objects);
}

/** Auto-detect JSON vs CSV by first non-space character. */
export function parseInventory(text) {
  const t = String(text).trim();
  return (t.startsWith('{') || t.startsWith('[')) ? parseInventoryJSON(t) : parseInventoryCSV(t);
}

function collect(rows) {
  const items = [], errors = [];
  rows.forEach((raw, i) => {
    const r = normaliseRow(raw, i);
    if (r.error) errors.push(r.error); else items.push(r.item);
  });
  return { items, errors };
}

/**
 * Normalise a KEV catalog in either the live-feed shape
 * ({vulnerabilities:[...]}) or a plain array. Returns a Map keyed by CVE ID.
 */
export function indexKEV(catalog) {
  const rows = Array.isArray(catalog) ? catalog : catalog?.vulnerabilities;
  if (!Array.isArray(rows)) throw new TypeError('KEV catalog must be an array or {vulnerabilities:[...]}');
  const map = new Map();
  for (const r of rows) {
    const id = String(r.cveID ?? r.cve ?? '').trim().toUpperCase();
    if (CVE_RE.test(id)) map.set(id, { ...r, cveID: id });
  }
  return map;
}
