# mypy: ignore-errors
"""Read record XML out of an EVTX file.

python-evtx is optional (the validate extra) and has no type stubs.
"""

from __future__ import annotations

from pathlib import Path


class EvtxDependencyError(RuntimeError):
    """The validate extra is not installed."""


def read_evtx_xml(path: Path) -> tuple[str, ...]:
    """Return every record's XML. Raises EvtxDependencyError if python-evtx is missing."""

    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise EvtxDependencyError(
            "Reading EVTX needs the validate extra: pip install 'kerberos-telemetry-map[validate]'"
        ) from exc
    chunks: list[str] = []
    with Evtx(str(path)) as log:
        for record in log.records():
            chunks.append(record.xml())
    return tuple(chunks)
