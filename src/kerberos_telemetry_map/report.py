"""Load labelled cases and score analytics against them."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from kerberos_telemetry_map.catalog import ANALYTICS, analytics_by_id
from kerberos_telemetry_map.engine import matching_ids

ALERTS = frozenset({"alert"})
VISIBILITY = frozenset({"visibility"})
OPTIONAL = frozenset({"optional"})
LABELS = frozenset({"positive", "benign", "blind_spot"})


class CaseError(ValueError):
    """The labelled sample file is not in the expected shape."""


@dataclass(frozen=True, kw_only=True)
class Case:
    id: str
    label: str
    technique: str
    summary: str
    expect_alert_ids: tuple[str, ...]
    expect_visibility_ids: tuple[str, ...]
    events: tuple[dict[str, object], ...]


@dataclass(frozen=True, kw_only=True)
class CaseScore:
    case_id: str
    label: str
    technique: str
    alerts: tuple[str, ...]
    visibility: tuple[str, ...]
    detected: bool
    false_positive: bool


@dataclass(frozen=True, kw_only=True)
class Score:
    positives: int
    detected: int
    benign: int
    false_positives: int
    blind_spots: int
    blind_hits: int
    false_positive_ids: tuple[str, ...]
    blind_hit_ids: tuple[str, ...]
    cases: tuple[CaseScore, ...]

    @property
    def detection_rate(self) -> float:
        if self.positives == 0:
            return 0.0
        return self.detected / self.positives

    @property
    def false_positive_rate(self) -> float:
        if self.benign == 0:
            return 0.0
        return self.false_positives / self.benign

    @property
    def blind_hit_rate(self) -> float:
        if self.blind_spots == 0:
            return 0.0
        return self.blind_hits / self.blind_spots


def _events(value: object, case_id: str) -> tuple[dict[str, object], ...]:
    if not isinstance(value, list) or not value:
        raise CaseError(f"{case_id}: events must be a non-empty list")
    events: list[dict[str, object]] = []
    for item in value:
        if not isinstance(item, dict):
            raise CaseError(f"{case_id}: each event must be an object")
        events.append(item)
    return tuple(events)


def _strings(value: object, case_id: str, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise CaseError(f"{case_id}: {field} must be a list of strings")
    return tuple(value)


def load_cases(path: Path) -> tuple[Case, ...]:
    """Load the labelled sample document."""

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CaseError(f"Sample file is not JSON: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("cases"), list):
        raise CaseError("Sample file must be an object with a cases array")
    cases: list[Case] = []
    seen: set[str] = set()
    for item in raw["cases"]:
        if not isinstance(item, dict):
            raise CaseError("Each case must be an object")
        case_id = item.get("id")
        label = item.get("label")
        technique = item.get("technique")
        summary = item.get("summary")
        if not isinstance(case_id, str) or not case_id:
            raise CaseError("Each case needs id, label, technique, and summary")
        if not isinstance(label, str) or not label:
            raise CaseError("Each case needs id, label, technique, and summary")
        if not isinstance(technique, str) or not technique:
            raise CaseError("Each case needs id, label, technique, and summary")
        if not isinstance(summary, str) or not summary:
            raise CaseError("Each case needs id, label, technique, and summary")
        if label not in LABELS:
            raise CaseError(f"{case_id}: unknown label {label}")
        if case_id in seen:
            raise CaseError(f"Duplicate case id {case_id}")
        seen.add(case_id)
        cases.append(
            Case(
                id=case_id,
                label=label,
                technique=technique,
                summary=summary,
                expect_alert_ids=_strings(
                    item.get("expect_alert_ids", []),
                    case_id,
                    "expect_alert_ids",
                ),
                expect_visibility_ids=_strings(
                    item.get("expect_visibility_ids", []),
                    case_id,
                    "expect_visibility_ids",
                ),
                events=_events(item.get("events"), case_id),
            )
        )
    if not cases:
        raise CaseError("Sample file has no cases")
    return tuple(cases)


def _mapped_alert_ids(technique: str) -> set[str]:
    return {
        analytic.id
        for analytic in ANALYTICS
        if analytic.posture == "alert" and technique in analytic.technique_ids
    }


def score_cases(cases: tuple[Case, ...]) -> Score:
    """Score the default alert posture. Visibility and optional analytics are separate."""

    known = analytics_by_id()
    scored: list[CaseScore] = []
    for case in cases:
        alerts = tuple(sorted(matching_ids(ANALYTICS, case.events, postures=ALERTS)))
        visibility = tuple(sorted(matching_ids(ANALYTICS, case.events, postures=VISIBILITY)))
        for analytic_id in alerts + visibility:
            if analytic_id not in known:
                raise CaseError(f"Unknown analytic {analytic_id}")
        detected = bool(set(alerts) & _mapped_alert_ids(case.technique))
        scored.append(
            CaseScore(
                case_id=case.id,
                label=case.label,
                technique=case.technique,
                alerts=alerts,
                visibility=visibility,
                detected=detected and case.label == "positive",
                false_positive=case.label == "benign" and bool(alerts),
            )
        )
    positives = [item for item in scored if item.label == "positive"]
    benign = [item for item in scored if item.label == "benign"]
    blind = [item for item in scored if item.label == "blind_spot"]
    false_positive_ids = tuple(item.case_id for item in benign if item.false_positive)
    blind_hits = tuple(item.case_id for item in blind if item.alerts)
    return Score(
        positives=len(positives),
        detected=sum(1 for item in positives if item.detected),
        benign=len(benign),
        false_positives=len(false_positive_ids),
        blind_spots=len(blind),
        blind_hits=len(blind_hits),
        false_positive_ids=false_positive_ids,
        blind_hit_ids=blind_hits,
        cases=tuple(scored),
    )


def _rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        ratio = 0.0
    else:
        ratio = numerator / denominator
    return f"{numerator}/{denominator} = {ratio:.5f}"


def render_metrics(score: Score) -> str:
    """Return the score block the README quotes."""

    lines = [
        (
            "Labelled sample score. Default posture is alert. "
            "Visibility and optional analytics are excluded."
        ),
        "",
        f"- Positives: {score.positives}",
        f"- Detected: {score.detected}",
        f"- Detection rate: {_rate(score.detected, score.positives)}",
        f"- Benign: {score.benign}",
        f"- False positives: {score.false_positives}",
        f"- False-positive rate: {_rate(score.false_positives, score.benign)}",
        f"- Blind spots: {score.blind_spots}",
        f"- Blind-spot hits: {score.blind_hits}",
        f"- Blind-spot hit rate: {_rate(score.blind_hits, score.blind_spots)}",
        "",
        "False-positive case ids:",
    ]
    for case_id in score.false_positive_ids:
        lines.append(f"- {case_id}")
    lines.extend(
        [
            "",
            "Reproduce:",
            "",
            "    python -m kerberos_telemetry_map evaluate --samples samples/cases.json",
        ]
    )
    return "\n".join(lines) + "\n"


def optional_ids(case: Case) -> tuple[str, ...]:
    return tuple(sorted(matching_ids(ANALYTICS, case.events, postures=OPTIONAL)))
