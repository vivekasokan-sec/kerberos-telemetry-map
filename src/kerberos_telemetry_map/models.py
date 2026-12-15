"""Typed records for the telemetry map."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, kw_only=True)
class Source:
    """A public document checked while building the map."""

    title: str
    url: str
    accessed: str = "2026-12-15"


@dataclass(frozen=True, kw_only=True)
class MitreRef:
    """An ATT&CK technique or sub-technique that was read on attack.mitre.org."""

    id: str
    name: str
    tactic: str
    url: str
    relationship: str


@dataclass(frozen=True, kw_only=True)
class AuditSubcategory:
    """One advanced audit policy subcategory, named as auditpol prints it."""

    id: str
    category: str
    name: str
    guid: str
    scope: str
    events: tuple[str, ...]
    source: str


@dataclass(frozen=True, kw_only=True)
class AuditNeed:
    """Audit setting a technique needs before its analytics can see the events."""

    subcategory_id: str
    success: bool = False
    failure: bool = False
    why: str


@dataclass(frozen=True, kw_only=True)
class Predicate:
    """One comparison against a normalized event."""

    op: str
    field: str = ""
    value: str = ""
    values: tuple[str, ...] = ()
    mask: int = 0
    other_field: str = ""


@dataclass(frozen=True, kw_only=True)
class Analytic:
    """A detection or visibility check evaluated against one labelled case."""

    id: str
    title: str
    description: str
    technique_ids: tuple[str, ...]
    posture: str
    level: str
    references: tuple[str, ...]
    false_positives: tuple[str, ...]
    kind: str
    predicates: tuple[Predicate, ...] = ()
    group_by: tuple[str, ...] = ()
    count_field: str = ""
    threshold: int = 0
    timespan: str = ""
    peer_event_id: int = 0
    anchor_field: str = ""
    peer_field: str = ""
    peer_predicates: tuple[Predicate, ...] = ()
    sigma: str = ""


@dataclass(frozen=True, kw_only=True)
class Technique:
    """One Kerberos technique and the telemetry that can show it."""

    id: str
    name: str
    summary: str
    mitre: tuple[MitreRef, ...]
    mitre_note: str
    audit: tuple[AuditNeed, ...]
    limits: tuple[str, ...]
    sources: tuple[Source, ...]


@dataclass(frozen=True)
class FieldNote:
    """An event field the analytics actually use."""

    event_id: int
    xml_name: str
    ui_name: str
    meaning: str
    source: str


@dataclass(frozen=True)
class NamedValue:
    """A sourced encryption type, status code, or ticket flag."""

    value: str
    name: str
    meaning: str
    source: str
