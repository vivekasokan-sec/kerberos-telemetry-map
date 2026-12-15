"""auditpol text and CSV parsing, including exports that must be rejected."""

from __future__ import annotations

from pathlib import Path

import pytest

from kerberos_telemetry_map.auditpol import AuditPolError, coverage_for, parse_auditpol
from kerberos_telemetry_map.catalog import SUBCATEGORIES, TECHNIQUES
from kerberos_telemetry_map.cli import main

ROOT = Path(__file__).resolve().parents[1]


def _coverage(path: Path) -> dict[str, str]:
    settings = parse_auditpol(path.read_text(encoding="utf-8"), SUBCATEGORIES)
    return {
        item.technique_id: item.state for item in coverage_for(TECHNIQUES, settings, SUBCATEGORIES)
    }


def test_full_text_covers_every_windows_technique() -> None:
    states = _coverage(ROOT / "samples" / "auditpol" / "full.txt")
    assert states["ccache_files"] == "not_applicable"
    assert states["overpass_the_hash"] == "covered"
    assert states["kerberoasting"] == "covered"
    assert states["kerberos_password_guessing"] == "covered"
    assert all(state == "covered" for key, state in states.items() if key != "ccache_files")


def test_full_csv_matches_text() -> None:
    text = _coverage(ROOT / "samples" / "auditpol" / "full.txt")
    csv = _coverage(ROOT / "samples" / "auditpol" / "full.csv")
    assert text == csv


def test_gaps_export_names_the_missing_side() -> None:
    settings = parse_auditpol(
        (ROOT / "samples" / "auditpol" / "gaps.txt").read_text(encoding="utf-8"),
        SUBCATEGORIES,
    )
    coverage = {
        item.technique_id: item for item in coverage_for(TECHNIQUES, settings, SUBCATEGORIES)
    }
    assert coverage["overpass_the_hash"].state == "covered"
    assert coverage["ccache_files"].state == "not_applicable"
    guessing = " ".join(gap.problem for gap in coverage["kerberos_password_guessing"].gaps)
    assert "Failure auditing required" in guessing
    assert "found success" in guessing
    roasting = " ".join(gap.problem for gap in coverage["kerberoasting"].gaps)
    assert "Success auditing required" in roasting
    assert "no auditing" in roasting
    directory = " ".join(gap.problem for gap in coverage["rbcd"].gaps)
    assert "not present in the export" in directory
    assert coverage["silver_ticket"].state == "gap"


def test_account_logon_category_is_not_the_logon_subcategory() -> None:
    text = (ROOT / "samples" / "auditpol" / "full.txt").read_text(encoding="utf-8")
    settings = parse_auditpol(text, SUBCATEGORIES)
    assert settings["logon"].raw == "success and failure"
    assert settings["kerberos_authentication_service"].raw == "success and failure"


def test_garbage_empty_and_unknown_setting_are_rejected() -> None:
    garbage = (ROOT / "tests" / "fixtures" / "auditpol_garbage.txt").read_text(encoding="utf-8")
    empty = (ROOT / "tests" / "fixtures" / "auditpol_empty.txt").read_text(encoding="utf-8")
    bad = (ROOT / "tests" / "fixtures" / "auditpol_bad_setting.csv").read_text(encoding="utf-8")
    with pytest.raises(AuditPolError, match="auditpol /get"):
        parse_auditpol(garbage, SUBCATEGORIES)
    with pytest.raises(AuditPolError, match="empty"):
        parse_auditpol(empty, SUBCATEGORIES)
    with pytest.raises(AuditPolError, match="Unrecognised"):
        parse_auditpol(bad, SUBCATEGORIES)


def test_csv_without_a_known_subcategory_is_rejected() -> None:
    text = (
        "Machine Name,Policy Target,Subcategory,Inclusion Setting\n"
        ",System,Credential Validation,Success and Failure\n"
    )
    with pytest.raises(AuditPolError, match="known"):
        parse_auditpol(text, SUBCATEGORIES)


def test_cli_exit_codes(repo_root: Path) -> None:
    full = repo_root / "samples" / "auditpol" / "full.txt"
    gaps = repo_root / "samples" / "auditpol" / "gaps.txt"
    garbage = repo_root / "tests" / "fixtures" / "auditpol_garbage.txt"
    assert main(["audit-gaps", "--policy", str(full)]) == 0
    assert main(["audit-gaps", "--policy", str(gaps), "--format", "json"]) == 1
    assert main(["audit-gaps", "--policy", str(garbage)]) == 2
