PYTHON ?= python3

.PHONY: verify
verify:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m mypy
	$(PYTHON) -m pytest
	$(PYTHON) -m kerberos_telemetry_map generate --check
	$(PYTHON) -m kerberos_telemetry_map evaluate --samples samples/cases.json > /tmp/ktm-score.txt
	$(PYTHON) scripts/check_readme_score.py /tmp/ktm-score.txt VALIDATION.md
	$(PYTHON) -m kerberos_telemetry_map validate-public --check
