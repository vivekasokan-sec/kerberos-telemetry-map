"""Generated Sigma stays original and only covers analytics the language can express."""

from __future__ import annotations

from kerberos_telemetry_map.catalog import ANALYTICS
from kerberos_telemetry_map.sigma_emit import render_sigma, rule_id

COPIED = (
    "d04ae2b8-ad54-4de0-bd87-4bc1da66aa59",
    "496a0e47-0a33-4dca-b009-9e6ca3591f39",
    "Kerberoasting Activity - Initial Query",
    "Suspicious Kerberos RC4 Ticket Encryption",
)


def test_sigma_files_do_not_reuse_sigmahq_rules() -> None:
    rendered = render_sigma()
    blob = "\n".join(rendered.values())
    for marker in COPIED:
        assert marker not in blob
    assert "author: Vivek Asokan" in blob
    assert "license: Apache-2.0" in blob
    assert "date: 2026-12-15" in blob
    for text in rendered.values():
        assert "license: Apache-2.0" in text
    for name in (
        "kerberoasting_rc4_downgrade_burst.yml",
        "kerberos_password_guessing.yml",
        "kerberos_password_spraying.yml",
    ):
        assert rendered[name].count("license: Apache-2.0") == 2


def test_sigma_is_emitted_only_for_marked_analytics() -> None:
    rendered = render_sigma()
    names = {path.removesuffix(".yml") for path in rendered}
    marked = {analytic.id for analytic in ANALYTICS if analytic.sigma}
    assert names == marked
    absent = {"tgt_not_issued_in_case", "u2u_ticket_to_self", "unconstrained_delegation_flag"}
    assert absent.isdisjoint(names)


def test_correlation_rules_follow_the_specification_shape() -> None:
    rendered = render_sigma()
    kerberoast = rendered["kerberoasting_rc4_downgrade_burst.yml"]
    assert "type: value_count" in kerberoast
    assert "field: ServiceName" in kerberoast
    assert "gte: 3" in kerberoast
    assert "timespan: 5m" in kerberoast
    assert "\n---\n" in kerberoast
    guessing = rendered["kerberos_password_guessing.yml"]
    assert "type: event_count" in guessing
    assert "gte: 5" in guessing
    assert "timespan: 10m" in guessing
    spray = rendered["kerberos_password_spraying.yml"]
    assert "type: value_count" in spray
    assert "field: TargetUserName" in spray


def test_rule_ids_are_stable() -> None:
    first = rule_id("kerberoasting_rc4_downgrade_burst")
    assert first == rule_id("kerberoasting_rc4_downgrade_burst")
    assert first in render_sigma()["kerberoasting_rc4_downgrade_burst.yml"]
    assert first not in COPIED
