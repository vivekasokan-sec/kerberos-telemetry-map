"""Write the JSON map, coverage matrix, and Sigma rules."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from kerberos_telemetry_map import __version__
from kerberos_telemetry_map.catalog import (
    ANALYTICS,
    AUDIT_EVENT_NOTES,
    ENCRYPTION_TYPES,
    FIELD_NOTES,
    OVERLAP_NOTES,
    STATUS_CODES,
    SUBCATEGORIES,
    TECHNIQUES,
    TICKET_FLAGS,
)
from kerberos_telemetry_map.matrix import render_matrix
from kerberos_telemetry_map.sigma_emit import render_sigma

MAP_PATH = Path("data/telemetry_map.json")
MATRIX_PATH = Path("docs/coverage-matrix.md")
SIGMA_DIR = Path("sigma/rules")


def render_map() -> str:
    """Return the machine-readable map."""

    document = {
        "name": "kerberos-telemetry-map",
        "version": __version__,
        "author": "Vivek Asokan",
        "accessed": "2026-12-15",
        "notes": [
            "TicketEncryptionType values follow 4768/4769 Table 4 and MS-KILE. "
            "The advertised-etypes hex column, which prints decimal 23 as 0x18, is not used.",
            "TicketOptions bits are MSB-0, matching Microsoft's 0x40810010 example and RFC 4120.",
            "XML field names are used. 4769 Failure Code is Status. "
            "Transited Services is TransmittedServices.",
            "Absence joins, bitwise tests, and field-to-field comparisons "
            "are not emitted as Sigma.",
        ],
        "subcategories": [asdict(item) for item in SUBCATEGORIES],
        "techniques": [asdict(item) for item in TECHNIQUES],
        "analytics": [asdict(item) for item in ANALYTICS],
        "field_notes": [asdict(item) for item in FIELD_NOTES],
        "encryption_types": [asdict(item) for item in ENCRYPTION_TYPES],
        "status_codes": [asdict(item) for item in STATUS_CODES],
        "ticket_flags": [asdict(item) for item in TICKET_FLAGS],
        "overlap": [{"name": name, "url": url, "note": note} for name, url, note in OVERLAP_NOTES],
        "audit_event_notes": [
            {"events": events, "note": note} for events, note in AUDIT_EVENT_NOTES
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"


def _files(root: Path, kind: str) -> dict[Path, str]:
    files: dict[Path, str] = {}
    if kind in {"all", "map"}:
        files[root / MAP_PATH] = render_map()
    if kind in {"all", "matrix"}:
        files[root / MATRIX_PATH] = render_matrix()
    if kind in {"all", "sigma"}:
        for name, text in render_sigma().items():
            files[root / SIGMA_DIR / name] = text
    if not files:
        raise ValueError(f"Unknown artifact kind: {kind}")
    return files


def write_artifacts(root: Path, kind: str = "all") -> tuple[Path, ...]:
    """Write generated files under root and return their paths."""

    written: list[Path] = []
    for path, text in _files(root, kind).items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return tuple(written)


def check_artifacts(root: Path, kind: str = "all") -> tuple[str, ...]:
    """Return paths whose contents differ from the generator, relative to root."""

    problems: list[str] = []
    for path, text in _files(root, kind).items():
        relative = path.relative_to(root).as_posix()
        if not path.is_file():
            problems.append(f"missing {relative}")
            continue
        current = path.read_text(encoding="utf-8")
        if current != text:
            problems.append(f"differs {relative}")
    return tuple(problems)
