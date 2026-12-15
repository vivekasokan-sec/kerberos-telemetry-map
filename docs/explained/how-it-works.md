# How it works

The catalog in `src/kerberos_telemetry_map/catalog.py` is the source of truth. One technique record holds the event, the field, the audit subcategory, the citation, and the analytic. JSON, the coverage matrix, and Sigma YAML are written from that catalog. The evaluator runs the catalog directly.

## A simple example

1. Open `samples/cases.json` and find the case `pos_kerberoast_burst`.
2. The events are 4769 successes. `TicketEncryptionType` is `0x17`. `ServiceAvailableKeys` contains AES. Three different `ServiceName` values share one `IpAddress`.
3. Run:

   ```bash
   python3 -m kerberos_telemetry_map evaluate --samples samples/cases.json
   ```

4. Expected: `Detected: 20` and the case is one of the positives. The command scores every case. It does not print a per-case line.

## Why it matters

A field change has to land in the catalog. `python3 -m kerberos_telemetry_map generate` rewrites `data/telemetry_map.json`, `docs/coverage-matrix.md`, and `sigma/rules/`. `generate --check` exits 1 when a generated file was edited by hand.

Sigma is a subset. An absence join, a bit test, and a field compared with another field stay in the evaluator. The [analytics table](analytics.md) marks those rows `sigma: no`.

## Exit codes

| Command | 0 | 1 | 2 |
| --- | --- | --- | --- |
| `audit-gaps` | Every Windows technique is covered, or the technique has no Windows audit subcategory. | At least one technique is missing Success or Failure auditing. | The file is not an `auditpol` text or CSV export. |
| `evaluate` | The file parsed. False positives still exit 0. | Unused. | The file is not the labelled JSON shape. |
| `validate-public --check` | The aggregate matches `validation/public-expected.json`. | The aggregate differs, or the expected file is missing. | The expected file is not JSON, or the download or hash check fails. |

A parse error on any command exits 2. See [troubleshooting](../troubleshooting.md).
