"""Local event shapes, without downloading public datasets."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from kerberos_telemetry_map.ingest import IngestError, event_from_xml, events_from_path
from kerberos_telemetry_map.public_data import render_report, reports_match
from kerberos_telemetry_map.report import CaseError, load_cases

_XML = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4771</EventID>
    <TimeCreated SystemTime="2026-12-15T00:00:00.1234567Z"/>
    <Channel>Security</Channel>
    <Computer>VIVEKA-DC.viveka.lab</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">viveka.admin</Data>
    <Data Name="Status">0x00000018</Data>
    <Data Name="IpAddress">::ffff:203.0.113.10</Data>
  </EventData>
</Event>
"""


def test_event_xml_keeps_windows_field_names() -> None:
    event = event_from_xml(_XML)
    assert event["EventID"] == 4771
    assert event["Computer"] == "VIVEKA-DC.viveka.lab"
    data = event["EventData"]
    assert isinstance(data, dict)
    assert data["Status"] == "0x00000018"
    assert data["TargetUserName"] == "viveka.admin"


def test_flat_json_lines_and_zip(tmp_path: Path) -> None:
    row = {
        "@timestamp": "2026-12-15T00:00:01.000Z",
        "EventID": 4769,
        "Channel": "Security",
        "Hostname": "VIVEKA-DC.viveka.lab",
        "Message": "not a field",
        "ServiceName": "HTTP/VIVEKA-FTS.viveka.lab",
        "TicketEncryptionType": "0x17",
        "Status": "0x0",
    }
    path = tmp_path / "events.json"
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    events = events_from_path(path)
    assert len(events) == 1
    data = events[0]["EventData"]
    assert isinstance(data, dict)
    assert "Message" not in data
    assert data["ServiceName"] == "HTTP/VIVEKA-FTS.viveka.lab"
    archive_path = tmp_path / "events.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("events.json", json.dumps(row) + "\n")
    assert events_from_path(archive_path) == events


def test_broken_xml_raises() -> None:
    with pytest.raises(IngestError):
        event_from_xml("<Event>")


def test_doctype_is_rejected_before_parsing() -> None:
    payload = '<!DOCTYPE Event [<!ENTITY x "secret">]><Event>&x;</Event>'
    with pytest.raises(IngestError, match="DOCTYPE"):
        event_from_xml(payload)


def test_non_string_case_fields_raise(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": 1,
                        "label": "benign",
                        "technique": "kerberoasting",
                        "summary": "not a string id",
                        "events": [],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CaseError):
        load_cases(path)


def test_public_report_match_ignores_key_order() -> None:
    left = {"accessed": "2026-12-15", "sources": [{"id": "a", "alerts": []}]}
    right = {"sources": [{"alerts": [], "id": "a"}], "accessed": "2026-12-15"}
    assert reports_match(left, right)
    changed = {"accessed": "2026-12-15", "sources": [{"id": "a", "alerts": ["x"]}]}
    assert not reports_match(left, changed)
    text = render_report(left)
    assert "a:" in text
    assert "alerts=(none)" in text


def test_samples_use_the_viveka_lab(sample_document: dict[str, object]) -> None:
    text = json.dumps(sample_document)
    assert "viveka.lab" in text
    assert "VIVEKA-DC.viveka.lab" in text
    assert "viveka.admin" in text
    assert "svc-viveka-backup" in text
    assert "lab.example" not in text
    assert "vivekasokan.lab" not in text
    assert "VIVEKASOKAN" not in text
    assert "example.invalid" not in text
