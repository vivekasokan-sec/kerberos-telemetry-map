"""Parse auditpol /get output and compare it with technique requirements."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass

from kerberos_telemetry_map.models import AuditNeed, AuditSubcategory, Technique


class AuditPolError(ValueError):
    """The file is not an auditpol system-policy export we can read."""


@dataclass(frozen=True, kw_only=True)
class SubcategorySetting:
    subcategory_id: str
    success: bool
    failure: bool
    raw: str


@dataclass(frozen=True, kw_only=True)
class Gap:
    technique_id: str
    subcategory_id: str
    subcategory_name: str
    category: str
    scope: str
    problem: str


@dataclass(frozen=True, kw_only=True)
class TechniqueCoverage:
    technique_id: str
    technique_name: str
    state: str
    gaps: tuple[Gap, ...]
    note: str


_SETTINGS = (
    "success and failure",
    "no auditing",
    "not configured",
    "success",
    "failure",
)


def _flags(setting: str) -> tuple[bool, bool]:
    folded = setting.casefold()
    if folded == "success and failure":
        return True, True
    if folded == "success":
        return True, False
    if folded == "failure":
        return False, True
    return False, False


def _parse_setting(text: str) -> str | None:
    folded = " ".join(text.casefold().split())
    for candidate in _SETTINGS:
        if candidate in folded:
            return candidate
    return None


def parse_auditpol(
    text: str,
    subcategories: tuple[AuditSubcategory, ...],
) -> dict[str, SubcategorySetting]:
    """Parse text from `auditpol /get /category:*` or the CSV from `/r`."""

    stripped = text.strip()
    if not stripped:
        raise AuditPolError("Audit policy export is empty.")
    first = stripped.splitlines()[0]
    if "," in first and "subcategory" in first.casefold():
        return _parse_csv(stripped, subcategories)
    return _parse_text(stripped, subcategories)


def _parse_csv(
    text: str,
    subcategories: tuple[AuditSubcategory, ...],
) -> dict[str, SubcategorySetting]:
    by_name = {item.name.casefold(): item for item in subcategories}
    by_guid = {item.guid.casefold(): item for item in subcategories}
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise AuditPolError("Audit policy CSV has no header.")
    fields = {name.casefold().strip(): name for name in reader.fieldnames if name}
    name_key = next((fields[key] for key in fields if key == "subcategory"), None)
    inclusion_key = next((fields[key] for key in fields if "inclusion" in key), None)
    guid_key = next((fields[key] for key in fields if "guid" in key), None)
    if name_key is None and guid_key is None:
        raise AuditPolError("Audit policy CSV has no Subcategory or GUID column.")
    if inclusion_key is None:
        raise AuditPolError("Audit policy CSV has no inclusion-setting column.")
    found: dict[str, SubcategorySetting] = {}
    for row in reader:
        raw_name = (row.get(name_key) or "").strip() if name_key else ""
        raw_guid = (row.get(guid_key) or "").strip() if guid_key else ""
        subcategory = by_name.get(raw_name.casefold()) or by_guid.get(raw_guid.casefold())
        if subcategory is None:
            continue
        raw_setting = (row.get(inclusion_key) or "").strip()
        setting = _parse_setting(raw_setting)
        if setting is None:
            raise AuditPolError(
                f"Unrecognised inclusion setting for {subcategory.name}: {raw_setting!r}"
            )
        success, failure = _flags(setting)
        found[subcategory.id] = SubcategorySetting(
            subcategory_id=subcategory.id,
            success=success,
            failure=failure,
            raw=setting,
        )
    if not found:
        raise AuditPolError(
            "Audit policy CSV did not contain a known Kerberos-related subcategory."
        )
    return found


def _parse_text(
    text: str,
    subcategories: tuple[AuditSubcategory, ...],
) -> dict[str, SubcategorySetting]:
    ordered = tuple(sorted(subcategories, key=lambda item: len(item.name), reverse=True))
    found: dict[str, SubcategorySetting] = {}
    for line in text.splitlines():
        raw = line.strip()
        if not raw:
            continue
        folded = raw.casefold()
        if folded.startswith("system audit policy") or folded.startswith("category/subcategory"):
            continue
        for subcategory in ordered:
            index = folded.find(subcategory.name.casefold())
            if index < 0:
                continue
            rest = raw[index + len(subcategory.name) :]
            setting = _parse_setting(rest)
            if setting is None:
                continue
            success, failure = _flags(setting)
            found[subcategory.id] = SubcategorySetting(
                subcategory_id=subcategory.id,
                success=success,
                failure=failure,
                raw=setting,
            )
            break
    if not found:
        raise AuditPolError(
            "No audit subcategory from this map was found. "
            "Pass output from `auditpol /get /category:*` or `auditpol /get /category:* /r`."
        )
    return found


def coverage_for(
    techniques: tuple[Technique, ...],
    settings: dict[str, SubcategorySetting],
    subcategories: tuple[AuditSubcategory, ...],
) -> tuple[TechniqueCoverage, ...]:
    """Compare parsed settings with each technique's audit prerequisites."""

    by_id = {item.id: item for item in subcategories}
    results: list[TechniqueCoverage] = []
    for technique in techniques:
        if not technique.audit:
            results.append(
                TechniqueCoverage(
                    technique_id=technique.id,
                    technique_name=technique.name,
                    state="not_applicable",
                    gaps=(),
                    note="No Windows advanced-audit subcategory feeds this technique.",
                )
            )
            continue
        gaps: list[Gap] = []
        for need in technique.audit:
            gaps.extend(
                _need_gaps(
                    technique,
                    need,
                    settings.get(need.subcategory_id),
                    by_id[need.subcategory_id],
                )
            )
        results.append(
            TechniqueCoverage(
                technique_id=technique.id,
                technique_name=technique.name,
                state="gap" if gaps else "covered",
                gaps=tuple(gaps),
                note="",
            )
        )
    return tuple(results)


def _need_gaps(
    technique: Technique,
    need: AuditNeed,
    setting: SubcategorySetting | None,
    subcategory: AuditSubcategory,
) -> tuple[Gap, ...]:
    gaps: list[Gap] = []
    raw = "not present in the export" if setting is None else setting.raw
    success = False if setting is None else setting.success
    failure = False if setting is None else setting.failure
    if need.success and not success:
        gaps.append(
            Gap(
                technique_id=technique.id,
                subcategory_id=subcategory.id,
                subcategory_name=subcategory.name,
                category=subcategory.category,
                scope=subcategory.scope,
                problem=f"Success auditing required ({need.why}); found {raw}.",
            )
        )
    if need.failure and not failure:
        gaps.append(
            Gap(
                technique_id=technique.id,
                subcategory_id=subcategory.id,
                subcategory_name=subcategory.name,
                category=subcategory.category,
                scope=subcategory.scope,
                problem=f"Failure auditing required ({need.why}); found {raw}.",
            )
        )
    return tuple(gaps)
