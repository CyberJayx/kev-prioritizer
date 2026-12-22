/**
 * Bundled SAMPLE subset modelled on the CISA Known Exploited Vulnerabilities
 * (KEV) catalog schema. This is NOT live data and is NOT the full catalog.
 * It exists so the demo and tests run offline. Verify every record against
 * the live feed before any operational use — see README "Live KEV feed".
 */
export const SAMPLE_KEV_META = Object.freeze({
  label: 'SAMPLE — illustrative subset modelled on the CISA KEV schema; not live data',
  liveFeedUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  catalogPage: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
});

export const SAMPLE_KEV = Object.freeze([
  { cveID: 'CVE-2021-44228', vendorProject: 'Apache', product: 'Log4j2', vulnerabilityName: 'Apache Log4j2 Remote Code Execution Vulnerability (Log4Shell)', dateAdded: '2021-12-10', dueDate: '2021-12-24', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2022-26134', vendorProject: 'Atlassian', product: 'Confluence Server/Data Center', vulnerabilityName: 'Atlassian Confluence Server and Data Center Remote Code Execution Vulnerability', dateAdded: '2022-06-02', dueDate: '2022-06-06', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2023-34362', vendorProject: 'Progress', product: 'MOVEit Transfer', vulnerabilityName: 'Progress MOVEit Transfer SQL Injection Vulnerability', dateAdded: '2023-06-02', dueDate: '2023-06-23', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2023-4966', vendorProject: 'Citrix', product: 'NetScaler ADC/Gateway', vulnerabilityName: 'Citrix NetScaler ADC and NetScaler Gateway Buffer Overflow Vulnerability (Citrix Bleed)', dateAdded: '2023-10-18', dueDate: '2023-11-08', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2024-21887', vendorProject: 'Ivanti', product: 'Connect Secure / Policy Secure', vulnerabilityName: 'Ivanti Connect Secure and Policy Secure Command Injection Vulnerability', dateAdded: '2024-01-10', dueDate: '2024-01-22', knownRansomwareCampaignUse: 'Unknown', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2024-3400', vendorProject: 'Palo Alto Networks', product: 'PAN-OS', vulnerabilityName: 'Palo Alto Networks PAN-OS Command Injection Vulnerability', dateAdded: '2024-04-12', dueDate: '2024-04-19', knownRansomwareCampaignUse: 'Unknown', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2024-47575', vendorProject: 'Fortinet', product: 'FortiManager', vulnerabilityName: 'Fortinet FortiManager Missing Authentication Vulnerability', dateAdded: '2024-10-09', dueDate: '2024-10-30', knownRansomwareCampaignUse: 'Unknown', requiredAction: 'Apply vendor updates per vendor instructions.' },
  { cveID: 'CVE-2021-34527', vendorProject: 'Microsoft', product: 'Windows Print Spooler', vulnerabilityName: 'Microsoft Windows Print Spooler Remote Code Execution Vulnerability (PrintNightmare)', dateAdded: '2021-11-03', dueDate: '2022-05-03', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply vendor updates per vendor instructions.' },
]);

/** Synthetic inventory. EPSS values are sample/illustrative, not live EPSS. */
export const SAMPLE_INVENTORY = Object.freeze([
  { assetId: 'edge-vpn-01', hostname: 'vpn-gw-01.example.internal', cve: 'CVE-2024-21887', product: 'Ivanti Connect Secure', internetFacing: true, criticality: 'critical', epss: 0.94, cvss: 9.1 },
  { assetId: 'edge-fw-01', hostname: 'fw-01.example.internal', cve: 'CVE-2024-3400', product: 'Palo Alto PAN-OS', internetFacing: true, criticality: 'critical', epss: 0.96, cvss: 10.0 },
  { assetId: 'file-xfer-01', hostname: 'moveit-01.example.internal', cve: 'CVE-2023-34362', product: 'Progress MOVEit Transfer', internetFacing: true, criticality: 'high', epss: 0.97, cvss: 9.8 },
  { assetId: 'app-log-01', hostname: 'app-07.example.internal', cve: 'CVE-2021-44228', product: 'Apache Log4j2', internetFacing: false, criticality: 'high', epss: 0.98, cvss: 10.0 },
  { assetId: 'wiki-01', hostname: 'confluence-01.example.internal', cve: 'CVE-2022-26134', product: 'Atlassian Confluence', internetFacing: true, criticality: 'medium', epss: 0.95, cvss: 9.8 },
  { assetId: 'ws-print-114', hostname: 'ws-114.example.internal', cve: 'CVE-2021-34527', product: 'Windows Print Spooler', internetFacing: false, criticality: 'low', epss: 0.72, cvss: 8.8 },
  { assetId: 'db-01', hostname: 'db-01.example.internal', cve: 'CVE-2024-99999', product: 'Example Database (fictional CVE)', internetFacing: false, criticality: 'critical', epss: 0.04, cvss: 7.5 },
  { assetId: 'ws-221', hostname: 'ws-221.example.internal', cve: 'CVE-2023-00001', product: 'Example Office Suite (fictional CVE)', internetFacing: false, criticality: 'low', epss: 0.01, cvss: 4.3 },
]);
