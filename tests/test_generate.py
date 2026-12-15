"""Generated artifacts round-trip, and a bad sample is a usage error."""

from __future__ import annotations

import json
from pathlib import Path

from kerberos_telemetry_map.artifacts import check_artifacts, write_artifacts
from kerberos_telemetry_map.cli import main


def test_generate_check_round_trip(tmp_path: Path) -> None:
    write_artifacts(tmp_path)
    assert check_artifacts(tmp_path) == ()
    assert main(["generate", "--check", "--root", str(tmp_path)]) == 0
    rule = tmp_path / "sigma" / "rules" / "asrep_preauth_not_used.yml"
    rule.write_text(rule.read_text(encoding="utf-8") + "\nchanged: true\n", encoding="utf-8")
    problems = check_artifacts(tmp_path)
    assert problems == ("differs sigma/rules/asrep_preauth_not_used.yml",)
    assert main(["generate-sigma", "--check", "--root", str(tmp_path)]) == 1


def test_map_json_carries_citations(tmp_path: Path) -> None:
    write_artifacts(tmp_path, "map")
    document = json.loads((tmp_path / "data" / "telemetry_map.json").read_text(encoding="utf-8"))
    assert document["author"] == "Vivek Asokan"
    assert document["version"] == "0.1.0"
    assert document["techniques"]
    assert document["analytics"]
    blob = json.dumps(document)
    assert "https://attack.mitre.org/techniques/T1558/003/" in blob
    assert "https://learn.microsoft.com/" in blob
    assert "0x18" in blob
    assert "advertised" in blob


def test_bad_sample_exits_2(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{", encoding="utf-8")
    assert main(["evaluate", "--samples", str(path)]) == 2
