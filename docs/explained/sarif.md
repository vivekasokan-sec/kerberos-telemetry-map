# What is a SARIF file?

SARIF (Static Analysis Results Interchange Format) is a JSON file that code scanners use to report findings. GitHub can draw those findings on the Security tab when a workflow uploads the file.

## A simple example

This repository has two workflows that produce SARIF:

- CodeQL (`.github/workflows/codeql.yml`) analyzes the Python.
- OpenSSF Scorecard (`.github/workflows/scorecard.yml`) writes `results.sarif` and uploads it.

A result inside the file has a rule id, a message, and a location (`uri` plus line). A SARIF file from Scorecard describes the repository's supply-chain settings. A SARIF file from CodeQL describes a line of Python.

## Why it matters

The badge and the workflow are the check. Opening the SARIF tells you which rule fired and which file it points at. `publish_results` is false on Scorecard so a private repository does not try to publish a public score.
