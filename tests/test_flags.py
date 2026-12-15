"""Ticket-option bit numbering and a few field predicates."""

from __future__ import annotations

from kerberos_telemetry_map.catalog import analytics_by_id
from kerberos_telemetry_map.engine import analytic_matches, predicate_matches, ticket_flags
from kerberos_telemetry_map.fields import flag_mask, parse_int, parse_time
from kerberos_telemetry_map.models import Predicate


def test_windows_status_and_evtx_timestamps_parse() -> None:
    assert parse_int("0x00000018") == parse_int("0x18") == 0x18
    parsed = parse_time("2026-12-15T00:00:00.1234567Z")
    assert parsed is not None
    assert parsed.microsecond == 123456


def test_microsoft_example_bits() -> None:
    assert ticket_flags("0x40810010") == {1, 8, 15, 27}
    assert ticket_flags("0x60810010") == {1, 2, 8, 15, 27}
    assert ticket_flags("0x40810018") == {1, 8, 15, 27, 28}


def test_flag_masks_are_msb0() -> None:
    assert flag_mask(2) == 0x20000000
    assert flag_mask(28) == 0x8
    assert flag_mask(1) == 0x40000000
    assert flag_mask(2) != 0x10000000


def test_value_added_accepts_xml_and_rendered_text() -> None:
    added = Predicate(op="value_added", field="OperationType")
    event = {"EventID": 5136, "EventData": {"OperationType": "%%14674"}}
    rendered = {"EventID": 5136, "EventData": {"OperationType": "Value Added"}}
    deleted = {"EventID": 5136, "EventData": {"OperationType": "%%14675"}}
    assert predicate_matches(event, added)
    assert predicate_matches(rendered, added)
    assert not predicate_matches(deleted, added)


def test_negotiate_with_zero_key_length_counts_as_kerberos() -> None:
    silver = analytics_by_id()["silver_without_service_ticket"]
    event = {
        "EventID": 4624,
        "EventData": {
            "LogonType": "3",
            "AuthenticationPackageName": "Negotiate",
            "KeyLength": "0",
            "LogonGuid": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
        },
    }
    assert analytic_matches(silver, (event,))
    event["EventData"]["KeyLength"] = "128"
    assert not analytic_matches(silver, (event,))


def test_asrep_service_name_is_exact() -> None:
    asrep = analytics_by_id()["asrep_preauth_not_used"]
    base = {
        "EventID": 4768,
        "EventData": {
            "Status": "0x0",
            "PreAuthType": "0",
            "ServiceName": "krbtgt",
        },
    }
    assert analytic_matches(asrep, (base,))
    realm = {
        "EventID": 4768,
        "EventData": {
            "Status": "0x0",
            "PreAuthType": "0",
            "ServiceName": "krbtgt/VIVEKA",
        },
    }
    assert not analytic_matches(asrep, (realm,))
