# KEVStrike — CISA KEV Vulnerability Prioritizer

**kev-prioritizer** · by Cyberjay · zero-dependency Node ≥20 (ESM) + static UI

Patch what attackers are already exploiting — first. KEVStrike ingests an
asset/vulnerability inventory (JSON or CSV), matches it against a CISA Known
Exploited Vulnerabilities (KEV) catalog, and produces a ranked remediation
queue where **every point of every score is explained**, with a priority band
(P1–P4) and an SLA date per finding.

Recent KEV additions have skewed heavily toward edge devices and
authentication-bypass flaws in VPNs, firewalls and file-transfer appliances —
exactly the assets defenders can least afford to leave at the back of a
CVSS-sorted queue. KEVStrike's weighting reflects that: known exploitation,
ransomware use, due-date pressure and internet exposure outrank raw severity.

> **Sample-data honesty:** the bundled KEV catalog (`data/kev-sample.json`) is
> an 8-record **sample subset modelled on the KEV schema — it is not live CISA
> data** and must not drive operational decisions. The inventory and its
> EPSS-like values are synthetic/illustrative. See
> [Live KEV feed integration](#live-kev-feed-integration) for the real path.

## Quick start

```bash
node examples/demo.mjs          # ranked queue on the bundled sample data
node examples/demo.mjs --csv    # same queue as CSV
npm test                        # 20 tests, node --test, zero dependencies
python3 -m http.server 8080     # then open http://localhost:8080 (static UI)
```

The UI imports your own inventory (JSON/CSV) and KEV catalog (JSON), filters
by band/search/KEV-only, expands a per-factor “Why” for every row, and exports
the queue as JSON or CSV. Files are parsed locally in the tab — nothing is
uploaded, there is no CDN and no tracking.

## Demo output (real, captured from `node examples/demo.mjs`)

```text
KEVStrike — KEV-driven remediation queue (demo)
Data honesty: SAMPLE — illustrative subset modelled on the CISA KEV schema; not live data
As of 2026-12-21 · 8 findings · 6 in KEV · 4 ransomware-linked · 6 past KEV due date · bands {"P1":5,"P2":1,"P3":0,"P4":2}

#1 [P1] score 96.6/100 — CVE-2023-34362 on file-xfer-01 (Progress MOVEit Transfer)
    SLA 2026-12-21 (KEV due date already overdue — remediate immediately)
    Why: +35 CVE-2023-34362 is in the KEV catalog (added 2023-06-02); +15 KEV flags known ransomware campaign use; +15 KEV due date 2023-06-23 is 1277d overdue; +14.6 EPSS-like sample value 0.97 × 15; +10 asset is internet-facing; +7 asset criticality: high
#2 [P1] score 93.3/100 — CVE-2022-26134 on wiki-01 (Atlassian Confluence)
    SLA 2026-12-21 (KEV due date already overdue — remediate immediately)
    Why: +35 CVE-2022-26134 is in the KEV catalog (added 2022-06-02); +15 KEV flags known ransomware campaign use; +15 KEV due date 2022-06-06 is 1659d overdue; +14.3 EPSS-like sample value 0.95 × 15; +10 asset is internet-facing; +4 asset criticality: medium
#3 [P1] score 86.7/100 — CVE-2021-44228 on app-log-01 (Apache Log4j2)
    SLA 2026-12-21 (KEV due date already overdue — remediate immediately)
    Why: +35 CVE-2021-44228 is in the KEV catalog (added 2021-12-10); +15 KEV flags known ransomware campaign use; +15 KEV due date 2021-12-24 is 1823d overdue; +14.7 EPSS-like sample value 0.98 × 15; +7 asset criticality: high
#4 [P1] score 84.4/100 — CVE-2024-3400 on edge-fw-01 (Palo Alto PAN-OS)
    SLA 2026-12-21 (KEV due date already overdue — remediate immediately)
    Why: +35 CVE-2024-3400 is in the KEV catalog (added 2024-04-12); +15 KEV due date 2024-04-19 is 976d overdue; +14.4 EPSS-like sample value 0.96 × 15; +10 asset is internet-facing; +10 asset criticality: critical
#5 [P1] score 84.1/100 — CVE-2024-21887 on edge-vpn-01 (Ivanti Connect Secure)
    SLA 2026-12-21 (KEV due date already overdue — remediate immediately)
    Why: +35 CVE-2024-21887 is in the KEV catalog (added 2024-01-10); +15 KEV due date 2024-01-22 is 1064d overdue; +14.1 EPSS-like sample value 0.94 × 15; +10 asset is internet-facing; +10 asset criticality: critical
#6 [P2] score 76.8/100 — CVE-2021-34527 on ws-print-114 (Windows Print Spooler)
    SLA 2026-12-21 (KEV due date already overdue — remediate immediately)
    Why: +35 CVE-2021-34527 is in the KEV catalog (added 2021-11-03); +15 KEV flags known ransomware campaign use; +15 KEV due date 2022-05-03 is 1693d overdue; +10.8 EPSS-like sample value 0.72 × 15; +1 asset criticality: low
#7 [P4] score 10.6/100 — CVE-2024-99999 on db-01 (Example Database (fictional CVE))
    SLA 2027-01-20 (P4 window (30d from 2026-12-21))
    Why: +0.6 EPSS-like sample value 0.04 × 15; +10 asset criticality: critical
#8 [P4] score 1.2/100 — CVE-2023-00001 on ws-221 (Example Office Suite (fictional CVE))
    SLA 2027-01-20 (P4 window (30d from 2026-12-21))
    Why: +0.2 EPSS-like sample value 0.01 × 15; +1 asset criticality: low

Export: node examples/demo.mjs --csv  |  queueToJSON(result) from src/index.js
Live feed path (not fetched here): https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
```

## How scoring works (0–100, fully explained)

| Factor | Max | Rule |
| --- | ---: | --- |
| KEV presence | 35 | CVE is in the supplied KEV catalog |
| Known ransomware use | 15 | KEV `knownRansomwareCampaignUse = Known` |
| KEV due-date pressure | 15 | Scales with days overdue, full marks at 30+ days; 5 if due within 7 days |
| EPSS-like signal | 15 | Inventory `epss` field (0–1) × 15 — sample field, see limitations |
| Exposure | 10 | Asset is internet-facing |
| Asset criticality | 10 | critical 10 · high 7 · medium 4 · low 1 |

Bands and SLA windows: **P1** ≥80 → 3 days · **P2** ≥60 → 7 days ·
**P3** ≥40 → 14 days · **P4** <40 → 30 days. An earlier KEV due date pulls
the SLA in; an already-overdue KEV item is due immediately. Ties break
deterministically (score → days overdue → asset → CVE), and duplicate
asset+CVE rows are de-duplicated. Invalid inventory rows are reported, not
silently dropped.

## Input formats

Inventory JSON — array, or `{inventory:[...]}` / `{assets:[...]}`:

```json
[{ "assetId": "edge-vpn-01", "hostname": "vpn-gw-01.example.internal",
   "cve": "CVE-2024-21887", "product": "Ivanti Connect Secure",
   "internetFacing": true, "criticality": "critical", "epss": 0.94, "cvss": 9.1 }]
```

Inventory CSV uses the same field names as headers (quoted fields supported;
see `data/sample-inventory.csv`). Aliases `asset_id`, `cveID`, `internet_facing`
are accepted. `criticality` must be `critical|high|medium|low`; `epss` 0–1;
`cvss` 0–10 (carried for context, deliberately not scored — exploitation
evidence outranks theoretical severity here).

KEV catalog JSON — the live-feed shape `{vulnerabilities:[...]}` or a plain
array of KEV records (`cveID`, `dateAdded`, `dueDate`,
`knownRansomwareCampaignUse`, …).

## Library use

```js
import { parseInventory, prioritize, queueToJSON, queueToCSV } from './src/index.js';

const { items, errors } = parseInventory(inventoryText);   // JSON or CSV, auto-detected
const result = prioritize(items, kevCatalog, { now: new Date() });
console.log(result.summary);        // totals, KEV/ransomware/overdue counts, bands
console.log(queueToCSV(result));    // or queueToJSON(result)
```

## Live KEV feed integration

The engine already accepts the live catalog shape — integration is a fetch,
a validation step and a refresh cadence, none of which this offline demo
performs or claims to perform:

1. Download the official feed server-side or on a schedule (CI cron / task
   scheduler), rather than from the browser:
   `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
   (catalog page: https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
2. Validate before trusting: check `catalogVersion` / `dateReleased`, record
   count sanity, and that every record has `cveID`, `dateAdded`, `dueDate`.
   `indexKEV()` in `src/parse.js` rejects malformed shapes and skips
   unparseable CVE IDs.
3. Cache the last good copy; on fetch failure, score against the cache and
   surface its age — never silently fall back to the bundled sample.
4. Pass the parsed feed straight to `prioritize(items, feed)` or import the
   downloaded JSON in the UI. For live EPSS, join FIRST EPSS scores
   (https://www.first.org/epss/) onto inventory rows by CVE before scoring;
   the bundled `epss` values are illustrative only.

## Framework mapping

| Framework | Mapping |
| --- | --- |
| NIST CSF 2.0 | **ID.RA-01** vulnerabilities in assets are identified, validated and recorded · **ID.RA-05** risks are prioritized using threat/likelihood/impact information · **ID.IM-01/02** improvements from evaluations are incorporated into remediation planning |
| CIS Controls v8 | **2.1** maintain an inventory of software assets · **7.1** establish a vulnerability management process · **7.2** establish a remediation process (SLA bands) · **7.4** perform automated operating-system patch management (queue feeds it) |
| MITRE ATT&CK (defensive) | Prioritizes patching against **T1190 Exploit Public-Facing Application** and edge/auth-bypass initial access; ransomware flag reflects observed criminal reuse |
| CISA BOD 22-01 | KEV due dates are honoured in SLA calculation; this tool is a prioritization aid, not a BOD 22-01 compliance determination |

## Limitations

- Bundled KEV subset (8 records) and EPSS-like values are samples; absence
  from the sample does **not** mean a CVE is absent from the real KEV catalog,
  and absence from KEV does not mean a vulnerability is safe.
- Weights are an opinionated, documented starting point — tune them to your
  risk appetite and validate against your own incident/patch history.
- No compensating-control awareness (WAF rules, segmentation, EDR coverage),
  no exploit-code maturity beyond the KEV/EPSS signals, and no asset
  discovery: output quality is bounded by inventory accuracy, especially
  exposure and criticality labels.
- SLA bands are illustrative internal targets, not regulatory deadlines.
- Defensive use only: this tool ranks remediation; it contains no exploit
  code and performs no scanning.

## Project layout

```
src/        parse.js · score.js · export.js · kev-sample.js · index.js
data/       kev-sample.json · sample-inventory.json · sample-inventory.csv
examples/   demo.mjs (offline, reproducible fixed date)
tests/      kev-prioritizer.test.mjs (20 tests)
index.html  assets/app.js · assets/style.css (textContent-only rendering)
```

## License

MIT — see [LICENSE](LICENSE). Built by Cyberjay as part of a blue-team
portfolio. Security notes in [SECURITY.md](SECURITY.md).
