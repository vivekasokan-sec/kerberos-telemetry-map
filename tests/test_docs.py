"""Homepage, validation write-up, and lab names stay tied to the measured files."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CREDIT = (
    "Built with AI assistance; designed, reviewed and validated by "
    "Vivek Asokan, security researcher and red teamer."
)


def test_readme_names_the_lab_and_keeps_the_credit() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert CREDIT in text
    assert "viveka.lab" in text
    assert "Vivek A built a 3-machine lab:" in text
    assert "lab.example" not in text
    assert "example.invalid" not in text
    assert "NOTICE" in text
    assert "THIRD_PARTY.md" in text
    assert "Product and project names are trademarks of their owners." in text
    assert "ticket-hash fields added in 2025" not in text
    dated = ("14 January 2025", "January 14, 2025")
    for relative in (
        "README.md",
        "docs/faq.md",
        "VALIDATION.md",
        "docs/explained/analytics.md",
        "src/kerberos_telemetry_map/catalog.py",
    ):
        body = (ROOT / relative).read_text(encoding="utf-8")
        for phrase in dated:
            assert phrase not in body


def test_validation_lists_every_public_source() -> None:
    expected_path = ROOT / "validation" / "public-expected.json"
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    text = (ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    sources = expected["sources"]
    assert isinstance(sources, list)
    for item in sources:
        assert isinstance(item, dict)
        source_id = item["id"]
        assert isinstance(source_id, str)
        assert source_id in text
        alerts = item["alerts"]
        assert isinstance(alerts, list)
        for alert in alerts:
            assert alert in text
    assert "Vivek A built a 3-machine lab:" in text
    assert "viveka.lab" in text
