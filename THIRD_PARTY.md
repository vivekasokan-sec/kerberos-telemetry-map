# Third-party components and data

## MITRE ATT&CK

Technique ids and names from MITRE ATT&CK appear in `src/kerberos_telemetry_map/catalog.py`, `data/telemetry_map.json`, the docs, and the Sigma tags.

MITRE ATT&CK® is used under the ATT&CK Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. The MITRE Corporation grants a non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes. Any copy made for such purposes is authorized provided that MITRE's copyright designation and this license are reproduced in the copy. "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

## python-evtx

Optional extra `validate` (`python-evtx==0.8.1`). Apache License 2.0. Author listed on the package: Willi Ballenthin. This repository does not vendor the source. There are no runtime dependencies.

https://github.com/williballenthin/python-evtx

## Data that is not shipped

EVTX-ATTACK-SAMPLES (GPL-3.0) and OTRF Security-Datasets (MIT) are downloaded at verify time into `.cache/public-datasets/`, which is git-ignored. Event bodies from those files are not committed. `validation/public-expected.json` holds ids, counts, and hashes only.
