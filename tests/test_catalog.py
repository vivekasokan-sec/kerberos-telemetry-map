"""Catalog invariants: sourced ids, https citations, and no invented ATT&CK ids."""

from __future__ import annotations

from kerberos_telemetry_map.catalog import ANALYTICS, OVERLAP_NOTES, SUBCATEGORIES, TECHNIQUES

VERIFIED_IDS = {
    "T1558",
    "T1558.001",
    "T1558.002",
    "T1558.003",
    "T1558.004",
    "T1558.005",
    "T1550.002",
    "T1550.003",
    "T1098",
    "T1110",
    "T1110.001",
    "T1110.003",
    "DET0024",
}

FORBIDDEN = {"T1558.006", "T1134", "T1134.001", "T1134.005", "DC0066"}


def test_every_mitre_id_was_verified() -> None:
    seen: set[str] = set()
    for technique in TECHNIQUES:
        for ref in technique.mitre:
            assert ref.id in VERIFIED_IDS
            assert ref.url.startswith("https://attack.mitre.org/")
            assert ref.id.replace(".", "/") in ref.url
            seen.add(ref.id)
    assert "T1558.003" in seen
    assert "T1550.002" in seen
    assert "T1098" in seen
    blob = " ".join(ref.id for technique in TECHNIQUES for ref in technique.mitre)
    for banned in FORBIDDEN:
        assert banned not in blob


def test_techniques_without_an_attack_id_say_so() -> None:
    missing = {item.id for item in TECHNIQUES if not item.mitre}
    assert missing == {
        "unconstrained_delegation",
        "constrained_delegation",
        "s4u",
        "weak_des_encryption",
    }
    for technique in TECHNIQUES:
        if not technique.mitre:
            assert technique.mitre_note


def test_sources_are_https_and_analytics_reference_them() -> None:
    for technique in TECHNIQUES:
        assert technique.sources
        for source in technique.sources:
            assert source.url.startswith("https://")
            assert source.accessed == "2026-12-15"
    for analytic in ANALYTICS:
        assert analytic.references
        for url in analytic.references:
            assert url.startswith("https://")
    for subcategory in SUBCATEGORIES:
        assert subcategory.guid.startswith("{0CCE")
        assert subcategory.source.startswith("https://")


def test_rbcd_is_not_described_as_the_attack_technique() -> None:
    rbcd = next(item for item in TECHNIQUES if item.id == "rbcd")
    assert rbcd.mitre
    assert rbcd.mitre[0].id == "T1098"
    assert rbcd.mitre[0].relationship == "procedure-example-only"


def test_overlap_notes_do_not_restate_other_rules() -> None:
    blob = "\n".join(note for _, _, note in OVERLAP_NOTES)
    assert "no rule text reused" in blob
    assert "TicketOptions" not in blob
    assert "0x40810000" not in blob
    assert "496a0e47-0a33-4dca-b009-9e6ca3591f39" not in blob


def test_diamond_and_sapphire_use_the_nearest_existing_subtechnique() -> None:
    for technique_id in ("diamond_ticket", "sapphire_ticket"):
        technique = next(item for item in TECHNIQUES if item.id == technique_id)
        assert [ref.id for ref in technique.mitre] == ["T1558.001"]
        assert technique.mitre[0].relationship == "nearest-existing-subtechnique"
