"""Evaluate map analytics against one case of normalized events."""

from __future__ import annotations

from datetime import UTC, datetime

from kerberos_telemetry_map.fields import (
    as_text,
    event_value,
    flag_mask,
    guid_is_present,
    is_computer_account,
    is_krbtgt_service,
    kerberos_package,
    normalize_ip,
    operation_is_value_added,
    parse_int,
    parse_time,
    parse_timespan,
    same_guid,
    transited_present,
)
from kerberos_telemetry_map.models import Analytic, Predicate


def predicate_matches(event: dict[str, object], predicate: Predicate) -> bool:
    """Return whether one predicate holds for one event."""

    if predicate.op == "event_id":
        return parse_int(event.get("EventID")) == int(predicate.value)
    value = event_value(event, predicate.field)
    if predicate.op == "hex_eq":
        return parse_int(value) == parse_int(predicate.value)
    if predicate.op == "hex_in":
        parsed = parse_int(value)
        return parsed is not None and parsed in {parse_int(item) for item in predicate.values}
    if predicate.op == "int_eq":
        return parse_int(value) == parse_int(predicate.value)
    if predicate.op == "eq_fold":
        return as_text(value).casefold() == predicate.value.casefold()
    if predicate.op == "contains_fold":
        return predicate.value.casefold() in as_text(value).casefold()
    if predicate.op == "not_computer":
        return not is_computer_account(as_text(value))
    if predicate.op == "not_krbtgt":
        return not is_krbtgt_service(as_text(value))
    if predicate.op == "bit_set":
        parsed = parse_int(value)
        return parsed is not None and bool(parsed & predicate.mask)
    if predicate.op == "value_added":
        return operation_is_value_added(value)
    if predicate.op == "dn_excludes":
        text = as_text(value)
        if not text:
            return False
        return predicate.value.casefold() not in text.casefold()
    if predicate.op == "present":
        return as_text(value) not in {"", "-"}
    if predicate.op == "guid_present":
        return guid_is_present(value)
    if predicate.op == "kerberos_package":
        return kerberos_package(value, event_value(event, predicate.other_field))
    if predicate.op == "sam_equals":
        left = as_text(value)
        right = as_text(event_value(event, predicate.other_field))
        if not left or not right:
            return False
        return left.split("@", 1)[0].casefold() == right.split("@", 1)[0].casefold()
    if predicate.op == "transited_present":
        return transited_present(value)
    raise ValueError(f"Unknown predicate: {predicate.op}")


def predicates_match(event: dict[str, object], predicates: tuple[Predicate, ...]) -> bool:
    return all(predicate_matches(event, predicate) for predicate in predicates)


def _group_key(event: dict[str, object], fields: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(as_text(event_value(event, field)).casefold() for field in fields)


def _event_time(event: dict[str, object]) -> datetime:
    parsed = parse_time(event.get("TimeCreated"))
    if parsed is None:
        return datetime.min.replace(tzinfo=UTC)
    return parsed


def _window_hit(
    events: list[dict[str, object]],
    *,
    timespan: str,
    threshold: int,
    mode: str,
    count_field: str,
) -> bool:
    if not events:
        return False
    span = parse_timespan(timespan)
    ordered = sorted(events, key=_event_time)
    for start in range(len(ordered)):
        window: list[dict[str, object]] = []
        start_time = _event_time(ordered[start])
        for candidate in ordered[start:]:
            if _event_time(candidate) - start_time <= span:
                window.append(candidate)
            else:
                break
        if mode == "event_count" and len(window) >= threshold:
            return True
        if mode == "value_count":
            distinct = {as_text(event_value(item, count_field)).casefold() for item in window}
            distinct.discard("")
            if len(distinct) >= threshold:
                return True
    return False


def _peer_found(
    events: tuple[dict[str, object], ...] | list[dict[str, object]],
    anchor: dict[str, object],
    analytic: Analytic,
) -> bool:
    anchor_value = event_value(anchor, analytic.anchor_field)
    for event in events:
        if parse_int(event.get("EventID")) != analytic.peer_event_id:
            continue
        if not predicates_match(event, analytic.peer_predicates):
            continue
        peer_value = event_value(event, analytic.peer_field)
        if analytic.kind == "absent_join":
            if as_text(anchor_value).casefold() == as_text(peer_value).casefold():
                return True
        elif analytic.kind == "guid_absent_join":
            if same_guid(anchor_value, peer_value):
                return True
        elif analytic.kind == "ip_mismatch_join":
            if as_text(anchor_value).casefold() != as_text(peer_value).casefold():
                continue
            anchor_ip = normalize_ip(event_value(anchor, "IpAddress"))
            peer_ip = normalize_ip(event_value(event, "IpAddress"))
            if anchor_ip and peer_ip and anchor_ip != peer_ip:
                return True
        else:
            raise ValueError(f"Not a join analytic: {analytic.kind}")
    return False


def _des_matches(events: tuple[dict[str, object], ...]) -> bool:
    for event in events:
        if parse_int(event.get("EventID")) not in {4768, 4769}:
            continue
        if parse_int(event_value(event, "Status")) != 0:
            continue
        if parse_int(event_value(event, "TicketEncryptionType")) in {0x1, 0x3}:
            return True
    return False


def _ccache_matches(events: tuple[dict[str, object], ...]) -> bool:
    for event in events:
        if parse_int(event.get("EventID")) != 11:
            continue
        name = as_text(event_value(event, "TargetFilename")).casefold().replace("/", "\\")
        if "krb5cc_" in name or name.endswith("\\krb5.ccache") or name.endswith("krb5.ccache"):
            return True
    return False


def analytic_matches(analytic: Analytic, events: tuple[dict[str, object], ...]) -> bool:
    """Return whether the analytic fires on this case."""

    if analytic.kind == "des_or":
        return _des_matches(events)
    if analytic.kind == "ccache_or":
        return _ccache_matches(events)
    if analytic.kind == "single":
        return any(predicates_match(event, analytic.predicates) for event in events)
    if analytic.kind in {"event_count", "value_count"}:
        matched = [event for event in events if predicates_match(event, analytic.predicates)]
        groups: dict[tuple[str, ...], list[dict[str, object]]] = {}
        for event in matched:
            groups.setdefault(_group_key(event, analytic.group_by), []).append(event)
        return any(
            _window_hit(
                group,
                timespan=analytic.timespan,
                threshold=analytic.threshold,
                mode=analytic.kind,
                count_field=analytic.count_field,
            )
            for group in groups.values()
        )
    if analytic.kind in {"absent_join", "guid_absent_join", "ip_mismatch_join"}:
        anchors = [event for event in events if predicates_match(event, analytic.predicates)]
        for anchor in anchors:
            found = _peer_found(events, anchor, analytic)
            if analytic.kind == "ip_mismatch_join":
                if found:
                    return True
            elif not found:
                return True
        return False
    raise ValueError(f"Unknown analytic kind: {analytic.kind}")


def matching_ids(
    analytics: tuple[Analytic, ...],
    events: tuple[dict[str, object], ...],
    *,
    postures: frozenset[str],
) -> tuple[str, ...]:
    return tuple(
        analytic.id
        for analytic in analytics
        if analytic.posture in postures and analytic_matches(analytic, events)
    )


def ticket_flags(value: object) -> set[int]:
    """Return MSB-0 bit numbers set in a TicketOptions value. Used by tests."""

    parsed = parse_int(value)
    if parsed is None:
        return set()
    return {bit for bit in range(32) if parsed & flag_mask(bit)}
