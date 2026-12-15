"""Turn EVTX, JSON lines, and zip archives into evaluator events.

EVTX-ATTACK-SAMPLES publishes Windows EVTX. OTRF Security-Datasets host
exports are one JSON object per line, with the event fields beside EventID.
A document that already has EventData is kept. Nothing from those projects
is stored in this repository.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from kerberos_telemetry_map.evtx_io import EvtxDependencyError, read_evtx_xml

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SKIP = frozenset(
    {
        "@timestamp",
        "@version",
        "Category",
        "Channel",
        "EventID",
        "EventReceivedTime",
        "EventTime",
        "EventType",
        "ExecutionProcessID",
        "Hostname",
        "Keywords",
        "Message",
        "Opcode",
        "OpcodeValue",
        "ProcessId",
        "ProviderGuid",
        "RecordNumber",
        "Severity",
        "SeverityValue",
        "SourceModuleName",
        "SourceModuleType",
        "SourceName",
        "Task",
        "ThreadID",
        "Version",
        "host",
        "port",
        "tags",
        "type",
    }
)


class IngestError(ValueError):
    """A local log file could not be turned into events."""


def event_from_xml(xml: str) -> dict[str, object]:
    """Parse one Windows event XML document into the evaluator shape."""

    # Reject a DTD before ElementTree sees it. A DOCTYPE can declare an entity
    # that this parser expands.
    if "<!DOCTYPE" in xml.upper():
        raise IngestError("Event XML must not contain a DOCTYPE")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise IngestError(f"Event XML is not well formed: {exc}") from exc
    event_id_node = root.find(f".//{_NS}EventID")
    created = root.find(f".//{_NS}TimeCreated")
    channel = root.find(f".//{_NS}Channel")
    computer = root.find(f".//{_NS}Computer")
    data: dict[str, object] = {}
    for node in root.findall(f".//{_NS}Data"):
        name = node.get("Name")
        if name:
            data[name] = node.text or ""
    raw_id = ""
    if event_id_node is not None and event_id_node.text:
        raw_id = event_id_node.text.strip()
    timestamp = ""
    if created is not None:
        timestamp = created.get("SystemTime") or ""
    return {
        "TimeCreated": timestamp,
        "EventID": int(raw_id) if raw_id.isdigit() else raw_id,
        "Channel": channel.text if channel is not None and channel.text else "",
        "Computer": computer.text if computer is not None and computer.text else "",
        "EventData": data,
    }


def events_from_json_text(text: str) -> tuple[dict[str, object], ...]:
    """Parse a JSON array or a JSON-lines document."""

    stripped = text.lstrip()
    if not stripped:
        return ()
    if stripped.startswith("["):
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise IngestError(f"Event file is not JSON: {exc}") from exc
        if not isinstance(raw, list):
            raise IngestError("A JSON event file must be an array or one object per line")
        return tuple(_from_json_object(item) for item in raw)
    rows: list[dict[str, object]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise IngestError(f"JSON line {line_no} is not valid JSON: {exc}") from exc
        rows.append(_from_json_object(item))
    return tuple(rows)


def events_from_path(path: Path) -> tuple[dict[str, object], ...]:
    """Load events from .evtx, .json, or a .zip that contains JSON."""

    name = path.name.casefold()
    if name.endswith(".evtx"):
        try:
            chunks = read_evtx_xml(path)
        except EvtxDependencyError as exc:
            raise IngestError(str(exc)) from exc
        return tuple(event_from_xml(chunk) for chunk in chunks)
    if name.endswith(".zip"):
        return _from_zip(path)
    if name.endswith(".json"):
        return events_from_json_text(path.read_text(encoding="utf-8"))
    raise IngestError(f"Unsupported event file: {path.name}")


def _from_zip(path: Path) -> tuple[dict[str, object], ...]:
    rows: list[dict[str, object]] = []
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise IngestError(f"{path.name} is not a zip archive") from exc
    with archive:
        members = [
            info
            for info in archive.infolist()
            if info.filename.casefold().endswith(".json") and not info.is_dir()
        ]
        if not members:
            raise IngestError(f"{path.name} has no JSON member")
        for info in members:
            text = archive.read(info).decode("utf-8")
            rows.extend(events_from_json_text(text))
    return tuple(rows)


def _from_json_object(item: object) -> dict[str, object]:
    if not isinstance(item, dict):
        raise IngestError("Each JSON event must be an object")
    event_data = item.get("EventData")
    if isinstance(event_data, dict) and "EventID" in item:
        return _shaped(item, event_data)
    winlog = item.get("winlog")
    if isinstance(winlog, dict):
        return _from_winlog(item, winlog)
    return _from_flat(item)


def _shaped(item: dict[str, object], event_data: dict[str, object]) -> dict[str, object]:
    timestamp = item.get("TimeCreated")
    channel = item.get("Channel")
    computer = item.get("Computer")
    return {
        "TimeCreated": timestamp if isinstance(timestamp, str) else "",
        "EventID": _event_id(item.get("EventID")),
        "Channel": channel if isinstance(channel, str) else "",
        "Computer": computer if isinstance(computer, str) else "",
        "EventData": {key: value for key, value in event_data.items() if _keep(value)},
    }


def _from_winlog(item: dict[str, object], winlog: dict[str, object]) -> dict[str, object]:
    nested = winlog.get("event_data")
    data = dict(nested) if isinstance(nested, dict) else {}
    timestamp = item.get("@timestamp") or item.get("TimeCreated") or ""
    channel = winlog.get("channel")
    computer = winlog.get("computer_name")
    return {
        "TimeCreated": timestamp if isinstance(timestamp, str) else "",
        "EventID": _event_id(winlog.get("event_id")),
        "Channel": channel if isinstance(channel, str) else "",
        "Computer": computer if isinstance(computer, str) else "",
        "EventData": {str(key): value for key, value in data.items() if _keep(value)},
    }


def _from_flat(item: dict[str, object]) -> dict[str, object]:
    data: dict[str, object] = {}
    for key, value in item.items():
        if key in _SKIP or key.startswith("@"):
            continue
        if _keep(value):
            data[key] = value
    timestamp = item.get("@timestamp") or item.get("EventTime") or ""
    channel = item.get("Channel")
    computer = item.get("Hostname")
    return {
        "TimeCreated": timestamp if isinstance(timestamp, str) else "",
        "EventID": _event_id(item.get("EventID")),
        "Channel": channel if isinstance(channel, str) else "",
        "Computer": computer if isinstance(computer, str) else "",
        "EventData": data,
    }


def _event_id(value: object) -> object:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return value if value is not None else ""


def _keep(value: object) -> bool:
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))
