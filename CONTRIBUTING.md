# Contributing

The catalog is the source of truth. Generated JSON, the coverage matrix, and Sigma YAML are rewritten from it. Do not edit those outputs by hand.

## A new technique or analytic

1. Add the technique only when a primary public source describes the event, the field, or the ATT&CK relationship. Put that URL on the technique and on the analytic. Do not invent an ATT&CK id. If the behavior has no id, leave `mitre` empty and say so in `mitre_note`.
2. State the audit subcategory the event actually belongs to, including whether Success, Failure, or both are required. If no Windows Security subcategory applies, leave `audit` empty.
3. Add at least one labelled positive and one labelled negative in `samples/build_cases.py`. Hosts and accounts in that file use `viveka.lab` (`VIVEKA-DC`, `viveka.admin`, and the other names in the README). Regenerate `samples/cases.json` with `python samples/build_cases.py`.
4. If the analytic can be expressed in Sigma without an absence join, a bitwise test, or a field-to-field comparison, emit it from `sigma_emit.py`. Otherwise leave `sigma` empty.
5. Run `python -m kerberos_telemetry_map generate` and commit the catalog and the generated files together.
6. Update the measured-score block in `README.md` from `python -m kerberos_telemetry_map evaluate --samples samples/cases.json` when the counts change.

Do not add attack procedures, tool command lines, or ticket-forging steps. Do not copy a SigmaHQ rule, its id, or its title. A contribution that only rewords an existing public rule will not be merged.

Run `make verify` before opening a pull request. That runs ruff, mypy, pytest, `generate --check`, the labelled score, and `validate-public --check`. Python 3.11 is the minimum. The public-dataset check needs the `validate` extra (`python-evtx==0.8.1`) and network access on a cold cache.

Authorized use only. Test with the synthetic samples or with logs from systems you own or are authorized to assess.
