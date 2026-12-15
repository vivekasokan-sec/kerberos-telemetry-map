"""Emit original Sigma YAML for analytics the Sigma language can express.

Absence joins, bitwise tests, and field-to-field comparisons stay in the evaluator.
They are not written out as Sigma. Correlation rules follow the Sigma correlation
rule specification (value_count and event_count).
"""

from __future__ import annotations

import json
import uuid

from kerberos_telemetry_map.catalog import ANALYTICS
from kerberos_telemetry_map.models import Analytic

_NS = uuid.NAMESPACE_URL
_PREFIX = "https://github.com/vivekasokan-sec/kerberos-telemetry-map/"


def rule_id(name: str) -> str:
    return str(uuid.uuid5(_NS, _PREFIX + name))


def _q(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def _block(lines: list[str]) -> str:
    return "\n".join(lines).rstrip() + "\n"


def _refs(urls: tuple[str, ...]) -> list[str]:
    lines = ["references:"]
    for url in urls:
        lines.append(f"    - {_q(url)}")
    return lines


def _false_positives(items: tuple[str, ...]) -> list[str]:
    lines = ["falsepositives:"]
    for item in items:
        lines.append(f"    - {_q(item)}")
    return lines


def _tags(tags: tuple[str, ...]) -> list[str]:
    lines = ["tags:"]
    for tag in tags:
        lines.append(f"    - {tag}")
    return lines


def _header(
    *,
    title: str,
    name: str,
    description: str,
    level: str,
    references: tuple[str, ...],
    false_positives: tuple[str, ...],
    tags: tuple[str, ...],
) -> list[str]:
    lines = [
        f"title: {_q(title)}",
        f"id: {rule_id(name)}",
        "status: experimental",
        f"description: {_q(description)}",
        "author: Vivek Asokan",
        "license: Apache-2.0",
        "date: 2026-12-15",
    ]
    lines.extend(_refs(references))
    lines.extend(_tags(tags))
    lines.extend(_false_positives(false_positives))
    lines.append(f"level: {level}")
    return lines


def kerberoast() -> str:
    analytic = _by_id("kerberoasting_rc4_downgrade_burst")
    base = "rc4_downgrade_service_ticket"
    outer = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description,
        level=analytic.level,
        references=analytic.references
        + (
            "https://github.com/SigmaHQ/sigma-specification/blob/main/specification/"
            "sigma-correlation-rules-specification.md",
        ),
        false_positives=analytic.false_positives,
        tags=("attack.credential_access", "attack.t1558.003"),
    )
    outer.extend(
        [
            "correlation:",
            "    type: value_count",
            "    rules:",
            f"        - {base}",
            "    group-by:",
            "        - IpAddress",
            "    timespan: 5m",
            "    condition:",
            "        field: ServiceName",
            "        gte: 3",
            "---",
            f"title: {_q('RC4 service ticket while the service has an AES key')}",
            f"id: {rule_id(base)}",
            f"name: {base}",
            "license: Apache-2.0",
            "logsource:",
            "    product: windows",
            "    service: security",
            "detection:",
            "    selection:",
            "        EventID: 4769",
            f"        Status: {_q('0x0')}",
            "        TicketEncryptionType:",
            f"            - {_q('0x17')}",
            f"            - {_q('0x18')}",
            "        ServiceAvailableKeys|contains: AES",
            "    filter_krbtgt:",
            "        ServiceName|startswith: krbtgt",
            "    filter_computer_service:",
            "        ServiceName|endswith: '$'",
            "    filter_computer_caller:",
            "        TargetUserName|contains: '$@'",
            "    filter_computer_caller_sam:",
            "        TargetUserName|endswith: '$'",
            "    condition: selection and not 1 of filter_*",
        ]
    )
    return _block(outer)


def asrep() -> str:
    analytic = _by_id("asrep_preauth_not_used")
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description
        + " PreAuthType is the XML text. Keep it as text 0, not a boolean.",
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=("attack.credential_access", "attack.t1558.004"),
    )
    lines.extend(
        [
            "logsource:",
            "    product: windows",
            "    service: security",
            "detection:",
            "    selection:",
            "        EventID: 4768",
            f"        Status: {_q('0x0')}",
            f"        PreAuthType: {_q('0')}",
            "        ServiceName: krbtgt",
            "    condition: selection",
        ]
    )
    return _block(lines)


def overpass() -> str:
    analytic = _by_id("rc4_tgt_with_aes_keys")
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description,
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=("attack.lateral_movement", "attack.t1550.002"),
    )
    lines.extend(
        [
            "logsource:",
            "    product: windows",
            "    service: security",
            "detection:",
            "    selection:",
            "        EventID: 4768",
            f"        Status: {_q('0x0')}",
            f"        PreAuthType: {_q('2')}",
            "        ServiceName: krbtgt",
            "        TicketEncryptionType:",
            f"            - {_q('0x17')}",
            f"            - {_q('0x18')}",
            "        AccountAvailableKeys|contains: AES",
            "    filter_computer_upn:",
            "        TargetUserName|contains: '$@'",
            "    filter_computer_sam:",
            "        TargetUserName|endswith: '$'",
            "    condition: selection and not 1 of filter_*",
        ]
    )
    return _block(lines)


def attribute_write(analytic_id: str, attribute: str, tags: tuple[str, ...]) -> str:
    analytic = _by_id(analytic_id)
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description + " OperationType %%14674 is the XML form of Value Added.",
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=tags,
    )
    lines.extend(
        [
            "logsource:",
            "    product: windows",
            "    service: security",
            "detection:",
            "    selection:",
            "        EventID: 5136",
            f"        AttributeLDAPDisplayName: {attribute}",
            "        OperationType:",
            f"            - {_q('%%14674')}",
            "            - Value Added",
            "    condition: selection",
        ]
    )
    return _block(lines)


def des_ticket() -> str:
    analytic = _by_id("des_ticket_issued")
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description,
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=("detection.kerberos.weak_encryption",),
    )
    lines.extend(
        [
            "logsource:",
            "    product: windows",
            "    service: security",
            "detection:",
            "    selection_tgt:",
            "        EventID: 4768",
            f"        Status: {_q('0x0')}",
            "        TicketEncryptionType:",
            f"            - {_q('0x1')}",
            f"            - {_q('0x3')}",
            "    selection_tgs:",
            "        EventID: 4769",
            f"        Status: {_q('0x0')}",
            "        TicketEncryptionType:",
            f"            - {_q('0x1')}",
            f"            - {_q('0x3')}",
            "    condition: 1 of selection_*",
        ]
    )
    return _block(lines)


def _failure_base(name: str) -> list[str]:
    return [
        "---",
        f"title: {_q('Kerberos preauthentication failed with the wrong password')}",
        f"id: {rule_id(name)}",
        f"name: {name}",
        "license: Apache-2.0",
        "logsource:",
        "    product: windows",
        "    service: security",
        "detection:",
        "    selection:",
        "        EventID: 4771",
        f"        Status: {_q('0x18')}",
        "    condition: selection",
    ]


def password_guessing() -> str:
    analytic = _by_id("kerberos_password_guessing")
    base = "preauth_failed_same_account"
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description,
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=("attack.credential_access", "attack.t1110.001"),
    )
    lines.extend(
        [
            "correlation:",
            "    type: event_count",
            "    rules:",
            f"        - {base}",
            "    group-by:",
            "        - TargetUserName",
            "        - IpAddress",
            "    timespan: 10m",
            "    condition:",
            "        gte: 5",
        ]
    )
    lines.extend(_failure_base(base))
    return _block(lines)


def password_spraying() -> str:
    analytic = _by_id("kerberos_password_spraying")
    base = "preauth_failed_for_spray"
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description,
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=("attack.credential_access", "attack.t1110.003"),
    )
    lines.extend(
        [
            "correlation:",
            "    type: value_count",
            "    rules:",
            f"        - {base}",
            "    group-by:",
            "        - IpAddress",
            "    timespan: 10m",
            "    condition:",
            "        field: TargetUserName",
            "        gte: 5",
        ]
    )
    lines.extend(_failure_base(base))
    return _block(lines)


def ccache() -> str:
    analytic = _by_id("ccache_file_create")
    lines = _header(
        title=analytic.title,
        name=analytic.id,
        description=analytic.description,
        level=analytic.level,
        references=analytic.references,
        false_positives=analytic.false_positives,
        tags=("attack.credential_access", "attack.t1558.005"),
    )
    lines.extend(
        [
            "logsource:",
            "    product: windows",
            "    category: file_event",
            "detection:",
            "    selection_uid:",
            "        EventID: 11",
            "        TargetFilename|contains: krb5cc_",
            "    selection_file:",
            "        EventID: 11",
            "        TargetFilename|endswith: krb5.ccache",
            "    condition: 1 of selection_*",
        ]
    )
    return _block(lines)


def _by_id(analytic_id: str) -> Analytic:
    for analytic in ANALYTICS:
        if analytic.id == analytic_id:
            return analytic
    raise KeyError(analytic_id)


def render_sigma() -> dict[str, str]:
    """Return filename to YAML text for every analytic marked as Sigma."""

    return {
        "kerberoasting_rc4_downgrade_burst.yml": kerberoast(),
        "asrep_preauth_not_used.yml": asrep(),
        "rc4_tgt_with_aes_keys.yml": overpass(),
        "constrained_delegation_spn_write.yml": attribute_write(
            "constrained_delegation_spn_write",
            "msDS-AllowedToDelegateTo",
            ("detection.kerberos.constrained_delegation",),
        ),
        "rbcd_acl_write.yml": attribute_write(
            "rbcd_acl_write",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
            ("attack.persistence", "attack.privilege_escalation", "attack.t1098"),
        ),
        "des_ticket_issued.yml": des_ticket(),
        "kerberos_password_guessing.yml": password_guessing(),
        "kerberos_password_spraying.yml": password_spraying(),
        "ccache_file_create.yml": ccache(),
    }
