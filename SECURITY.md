# Security Policy

KEVStrike is a defensive, read-only prioritization tool. It performs no
scanning, contains no exploit code, and makes no network requests: the
bundled demo and UI run entirely offline/locally.

## Handling untrusted input

- Imported inventory/KEV files are rendered in the UI with `textContent` /
  `createElement` only — never via HTML-string sinks — so crafted fields cannot inject
  markup or script.
- CSV export neutralises spreadsheet formula injection (leading `= + - @`
  cells are prefixed) and quotes fields per RFC 4180.
- Malformed inventory rows are rejected with named errors; malformed KEV
  catalog shapes throw instead of being silently trusted.

## Data honesty

The bundled KEV subset and EPSS-like values are labelled samples, not live
CISA/FIRST data. Do not use them for operational patch decisions; import the
live KEV feed as documented in the README.

## Reporting

Found a bug or a way this tool could mislead a defender? Open a GitHub issue
on the repository (no sensitive inventory data, please — synthetic repro
only). Maintainer: Cyberjay.
