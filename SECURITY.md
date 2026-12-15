# Security

This project is a detection-engineering reference. It reads local audit-policy exports and local JSON logs. It does not connect to a directory, change audit policy, or scan a network.

Use it only on systems or code you own or are explicitly authorized to assess. Do not send real hostnames, ticket material, or production logs when reporting a problem. The samples in this repository are synthetic.

## Reporting

Open a private security advisory on the repository if you believe the code itself can be abused beyond reading the files you pass it, or if a documented event field or technique mapping is wrong in a way that would cause a defender to miss or mis-handle a detection. For ordinary detection-quality issues, open a normal issue and include the synthetic event and the analytic id.

There is no vulnerability disclosure program and no bounty.

## Dependencies

Runtime dependencies: none. Development and validation pins are in `requirements.lock` with hashes. pytest is pinned to 9.2.0, which is newer than 9.0.3 (PYSEC-2026-1845). setuptools is pinned to 84.2.1 and wheel to 0.48.0. The tool image in `Dockerfile` is `python:3.12-slim` pinned by the amd64 image digest, and `pip install` in that image uses `--require-hashes`.

Public event files are downloaded into `.cache/public-datasets/` and checked with a sha256 pin. They are not committed. Do not send those files, or a production log, when you report a bug.
