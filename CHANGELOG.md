# Changelog

## Unreleased

## 0.1.2 - 2027-01-02

- The release workflow keeps the generated SBOM as a workflow artifact without trying to attach it to a GitHub Release, so it works with the workflow's read-only token.
- Refreshed requirements.lock to build 1.6.1, mypy 2.5.0, and ruff 0.17.8, matching requirements.in.

## 0.1.1 - 2026-12-28

- Updated the development dependencies `build` to 1.6.1, `mypy` to 2.5.0, and `ruff` to 0.17.8.
- Docs and licence notices. `NOTICE` and `THIRD_PARTY.md` record the MITRE ATT&CK terms and the python-evtx licence. Emitted Sigma rules carry `license: Apache-2.0`.

## 0.1.0 - 2026-12-15

Initial catalog of Kerberos techniques, the Windows events and fields that show them, audit-policy prerequisites, and original analytics.

- `audit-gaps` reads an `auditpol /get` text or CSV export and reports missing Success or Failure auditing per technique.
- `evaluate` scores the alert analytics on the labelled sample file. Visibility and the optional pass-the-ticket address check are excluded from that score.
- `generate`, `generate-sigma`, and `generate-matrix` write the JSON map, the coverage matrix, and Sigma YAML from the same catalog.
- `validate-public` downloads pinned EVTX-ATTACK-SAMPLES and OTRF Security-Datasets files, scores each file as one case, and checks the aggregate in `validation/public-expected.json`.
- Sample hosts and accounts use the `viveka.lab` lab names.
- `make verify` reruns lint, types, tests, the labelled score, and the public-dataset check.
- GitHub Actions are pinned to commit SHAs. The release workflow builds a CycloneDX SBOM and signs build provenance on tags only.
