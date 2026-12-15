"""Every labelled case fires exactly the analytics it declares."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kerberos_telemetry_map.catalog import ANALYTICS
from kerberos_telemetry_map.cli import main
from kerberos_telemetry_map.report import load_cases, optional_ids, render_metrics, score_cases

ROOT = Path(__file__).resolve().parents[1]


def test_committed_cases_match_the_builder(sample_document: dict[str, object]) -> None:
    committed = json.loads((ROOT / "samples" / "cases.json").read_text(encoding="utf-8"))
    assert committed == sample_document


def test_every_case_matches_its_expected_analytics() -> None:
    cases = load_cases(ROOT / "samples" / "cases.json")
    score = score_cases(cases)
    by_id = {item.id: item for item in cases}
    for result in score.cases:
        case = by_id[result.case_id]
        assert result.alerts == tuple(sorted(case.expect_alert_ids))
        assert result.visibility == tuple(sorted(case.expect_visibility_ids))


def test_measured_rates() -> None:
    score = score_cases(load_cases(ROOT / "samples" / "cases.json"))
    assert (score.detected, score.positives) == (20, 20)
    assert (score.false_positives, score.benign) == (7, 32)
    assert (score.blind_hits, score.blind_spots) == (0, 7)
    assert score.detection_rate == 1.0
    assert score.false_positive_rate == 0.21875
    assert score.false_positive_ids == (
        "fp_authorized_asrep",
        "fp_authorized_rbcd",
        "fp_authorized_constrained",
        "fp_collection_gap_tgt",
        "fp_collection_gap_logon",
        "fp_authorized_protocol_transition",
        "fp_authorized_no_preauth_flag",
    )


def test_visibility_is_not_a_false_positive() -> None:
    score = score_cases(load_cases(ROOT / "samples" / "cases.json"))
    forwarded = next(item for item in score.cases if item.case_id == "tn_forwarded_ticket")
    transited = next(item for item in score.cases if item.case_id == "tn_transited")
    assert forwarded.visibility == ("forwarded_ticket_visibility",)
    assert forwarded.false_positive is False
    assert transited.visibility == ("constrained_transited_services", "s4u_logon_transited")
    assert transited.false_positive is False


def test_optional_pass_the_ticket_is_off_by_default() -> None:
    cases = load_cases(ROOT / "samples" / "cases.json")
    address = next(item for item in cases if item.id == "blind_pass_the_ticket_address")
    score = score_cases(cases)
    result = next(item for item in score.cases if item.case_id == address.id)
    assert result.alerts == ()
    assert optional_ids(address) == ("pass_the_ticket_address_change",)
    same_address = next(item for item in cases if item.id == "tn_hash_matches")
    assert optional_ids(same_address) == ()


def test_each_alert_analytic_has_a_hit_and_a_miss() -> None:
    cases = load_cases(ROOT / "samples" / "cases.json")
    score = score_cases(cases)
    fired = {analytic_id for item in score.cases for analytic_id in item.alerts}
    quiet = {analytic.id for analytic in ANALYTICS if analytic.posture == "alert"} - fired
    for analytic in ANALYTICS:
        if analytic.posture != "alert":
            continue
        assert analytic.id in fired
        missed = any(analytic.id not in item.alerts for item in score.cases)
        assert missed
    assert not quiet


def test_validation_quotes_the_measured_block() -> None:
    score = score_cases(load_cases(ROOT / "samples" / "cases.json"))
    block = render_metrics(score).rstrip("\n")
    validation = (ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    assert "<!-- metrics:begin -->" in validation
    assert block in validation
    assert "python -m kerberos_telemetry_map evaluate --samples samples/cases.json" in validation


def test_evaluate_command_prints_the_score(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["evaluate", "--samples", str(ROOT / "samples" / "cases.json")])
    assert code == 0
    captured = capsys.readouterr()
    assert "Detection rate: 20/20 = 1.00000" in captured.out
    assert "False-positive rate: 7/32 = 0.21875" in captured.out
