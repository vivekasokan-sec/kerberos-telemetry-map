"""Build the labelled sample document. Values are synthetic. Hosts are viveka.lab."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

START = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
IP = "::ffff:203.0.113.10"
IP_B = "::ffff:203.0.113.11"
IP_C = "::ffff:192.0.2.20"
IP_D = "::ffff:198.51.100.30"
USER = "viveka.admin@viveka.lab"
BOB = "viveka.ops@viveka.lab"
LEGACY = "viveka.lab@viveka.lab"
MACHINE = "VIVEKA-CL1$@viveka.lab"
H_ISSUED = "sha256:example-issued-tgt"
H_OTHER = "sha256:example-unrelated-tgt"
H_MOD = "sha256:example-modified-tgt"
H_FORGED = "sha256:example-forged-tgt"
GUID = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
GUID_B = "{bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee}"
ZERO = "{00000000-0000-0000-0000-000000000000}"
USER_DN = "CN=viveka.admin,CN=Users,DC=viveka,DC=lab"
LEGACY_DN = "CN=viveka.lab,CN=Users,DC=viveka,DC=lab"
SVC_DN = "CN=svc-viveka-backup,CN=Users,DC=viveka,DC=lab"
DC_DN = "CN=VIVEKA-DC,OU=Domain Controllers,DC=viveka,DC=lab"
SPNS = (
    "HTTP/VIVEKA-FTS.viveka.lab",
    "HTTP/VIVEKA-WEB.viveka.lab",
    "cifs/VIVEKA-FTS.viveka.lab",
)
SPNS_B = (
    "HTTP/VIVEKA-CA.viveka.lab",
    "cifs/VIVEKA-CL2.viveka.lab",
    "MSSQLSvc/VIVEKA-SQL.viveka.lab:1433",
)
AES_KEYS = "AES-SHA1, RC4"
RC4_KEYS = "RC4"


def ts(minutes: int = 0, seconds: int = 0) -> str:
    moment = START + timedelta(minutes=minutes, seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def security(
    event_id: int,
    data: dict[str, str],
    when: str | None = None,
    computer: str = "VIVEKA-DC.viveka.lab",
) -> dict[str, object]:
    return {
        "TimeCreated": ts() if when is None else when,
        "EventID": event_id,
        "Channel": "Security",
        "Provider": "Microsoft-Windows-Security-Auditing",
        "Computer": computer,
        "EventData": data,
    }


def tgs(
    *,
    user: str = USER,
    service: str,
    etype: str,
    when: str | None = None,
    ip: str = IP,
    options: str = "0x40810010",
    keys: str | None = None,
    request_hash: str | None = None,
    logon_guid: str | None = None,
    transited: str = "-",
    status: str = "0x0",
) -> dict[str, object]:
    data = {
        "TargetUserName": user,
        "TargetDomainName": "VIVEKA",
        "ServiceName": service,
        "ServiceSid": "S-1-5-21-0000000001-0000000002-0000000003-1102",
        "TicketEncryptionType": etype,
        "TicketOptions": options,
        "Status": status,
        "IpAddress": ip,
        "IpPort": "49200",
        "TransmittedServices": transited,
    }
    if keys is not None:
        data["ServiceAvailableKeys"] = keys
    if request_hash is not None:
        data["RequestTicketHash"] = request_hash
    if logon_guid is not None:
        data["LogonGuid"] = logon_guid
    return security(4769, data, when)


def tgt(
    *,
    user: str = USER,
    etype: str,
    preauth: str,
    when: str | None = None,
    ip: str = IP,
    keys: str | None = None,
    response_hash: str | None = None,
    service: str = "krbtgt",
    status: str = "0x0",
) -> dict[str, object]:
    data = {
        "TargetUserName": user,
        "TargetDomainName": "VIVEKA",
        "ServiceName": service,
        "ServiceSid": "S-1-5-21-0000000001-0000000002-0000000003-502",
        "TicketEncryptionType": etype,
        "TicketOptions": "0x40810010",
        "Status": status,
        "PreAuthType": preauth,
        "IpAddress": ip,
        "IpPort": "49200",
    }
    if keys is not None:
        data["AccountAvailableKeys"] = keys
    if response_hash is not None:
        data["ResponseTicket"] = response_hash
    return security(4768, data, when)


def logon(
    *,
    user: str,
    package: str,
    key_length: str,
    guid: str,
    when: str | None = None,
    computer: str = "VIVEKA-CL1.viveka.lab",
    transited: str = "-",
    ip: str = "203.0.113.10",
    logon_type: str = "3",
) -> dict[str, object]:
    return security(
        4624,
        {
            "TargetUserName": user.split("@", 1)[0],
            "TargetDomainName": "VIVEKA",
            "LogonType": logon_type,
            "AuthenticationPackageName": package,
            "KeyLength": key_length,
            "LogonGuid": guid,
            "IpAddress": ip,
            "TransmittedServices": transited,
        },
        when,
        computer,
    )


def change(
    *,
    attribute: str,
    value: str,
    dn: str,
    operation: str = "%%14674",
    when: str | None = None,
) -> dict[str, object]:
    return security(
        5136,
        {
            "ObjectDN": dn,
            "ObjectClass": "user",
            "AttributeLDAPDisplayName": attribute,
            "AttributeValue": value,
            "OperationType": operation,
            "SubjectUserName": "viveka.admin",
            "SubjectDomainName": "VIVEKA",
        },
        when,
    )


def file_create(path: str) -> dict[str, object]:
    return {
        "TimeCreated": ts(),
        "EventID": 11,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Provider": "Microsoft-Windows-Sysmon",
        "Computer": "VIVEKA-CL1.viveka.lab",
        "EventData": {
            "TargetFilename": path,
            "Image": "C:\\Windows\\System32\\example.exe",
        },
    }


def preauth_fail(user: str, ip: str, status: str, when: str) -> dict[str, object]:
    return security(
        4771,
        {
            "TargetUserName": user,
            "TargetDomainName": "VIVEKA",
            "ServiceName": "krbtgt",
            "Status": status,
            "PreAuthType": "2",
            "IpAddress": ip,
            "IpPort": "49200",
        },
        when,
    )


def case(
    case_id: str,
    label: str,
    technique: str,
    summary: str,
    alerts: list[str],
    visibility: list[str],
    events: list[dict[str, object]],
) -> dict[str, object]:
    return {
        "id": case_id,
        "label": label,
        "technique": technique,
        "summary": summary,
        "expect_alert_ids": alerts,
        "expect_visibility_ids": visibility,
        "events": events,
    }


def _burst(
    services: tuple[str, ...], etype: str, keys: str | None, ip: str, gap: int
) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    for index, service in enumerate(services):
        events.append(
            tgs(
                service=service,
                etype=etype,
                when=ts(index * gap),
                ip=ip,
                keys=keys,
            )
        )
    return events


def _failures(users: list[str], status: str, ip: str) -> list[dict[str, object]]:
    return [preauth_fail(user, ip, status, ts(index)) for index, user in enumerate(users)]


def _issued_pair(
    *,
    user: str = USER,
    service: str,
    etype: str = "0x12",
    request_hash: str | None = H_ISSUED,
    response_hash: str | None = H_ISSUED,
    options: str = "0x40810010",
    transited: str = "-",
    guid: str | None = None,
    include_logon: bool = False,
    logon_transited: str = "-",
    request_ip: str = IP,
    issue_ip: str = IP,
) -> list[dict[str, object]]:
    events = [
        tgt(
            user=user,
            etype="0x12",
            preauth="2",
            keys=AES_KEYS,
            response_hash=response_hash,
            ip=issue_ip,
        ),
        tgs(
            user=user,
            service=service,
            etype=etype,
            options=options,
            request_hash=request_hash,
            transited=transited,
            logon_guid=guid,
            ip=request_ip,
        ),
    ]
    if include_logon and guid is not None:
        events.append(
            logon(
                user=user, package="Kerberos", key_length="0", guid=guid, transited=logon_transited
            )
        )
    return events


def build_document() -> dict[str, object]:
    """Return the labelled sample document."""

    spray_users = [
        "viveka.admin@viveka.lab",
        "viveka.ops@viveka.lab",
        "viveka.audit@viveka.lab",
        "viveka.lab@viveka.lab",
        "svc-viveka-backup@viveka.lab",
    ]
    cases = [
        case(
            "pos_kerberoast_rc4",
            "positive",
            "kerberoasting",
            "Three RC4 service tickets for AES-capable services from one address inside five minutes.",
            ["kerberoasting_rc4_downgrade_burst"],
            [],
            _burst(SPNS, "0x17", AES_KEYS, IP, 1),
        ),
        case(
            "pos_kerberoast_rc4_export",
            "positive",
            "kerberoasting",
            "Same shape with TicketEncryptionType 0x18 (RC4-HMAC-EXP in event Table 4).",
            ["kerberoasting_rc4_downgrade_burst"],
            [],
            _burst(SPNS_B, "0x18", AES_KEYS, IP_B, 1),
        ),
        case(
            "pos_asrep_rc4",
            "positive",
            "asrep_roasting",
            "4768 success for krbtgt with PreAuthType 0 and RC4.",
            ["asrep_preauth_not_used"],
            [],
            [tgt(user=LEGACY, etype="0x17", preauth="0")],
        ),
        case(
            "pos_asrep_aes",
            "positive",
            "asrep_roasting",
            "4768 success for krbtgt with PreAuthType 0 and AES256. The analytic is not RC4-only.",
            ["asrep_preauth_not_used"],
            [],
            [tgt(user=LEGACY, etype="0x12", preauth="0", keys=AES_KEYS)],
        ),
        case(
            "pos_asrep_uac",
            "positive",
            "asrep_roasting",
            "5136 adds userAccountControl 4194816 (512 plus DONT_REQUIRE_PREAUTH).",
            ["asrep_preauth_flag_added"],
            [],
            [change(attribute="userAccountControl", value="4194816", dn=LEGACY_DN)],
        ),
        case(
            "pos_golden",
            "positive",
            "golden_ticket",
            "4769 presents a TGT hash that the 4768 in the case did not issue.",
            ["tgt_not_issued_in_case"],
            [],
            [
                tgt(user=BOB, etype="0x12", preauth="2", keys=AES_KEYS, response_hash=H_OTHER),
                tgs(user=USER, service=SPNS[0], etype="0x12", request_hash=H_FORGED),
            ],
        ),
        case(
            "pos_diamond",
            "positive",
            "diamond_ticket",
            "4768 issued one hash and 4769 presented a different hash. Same analytic as golden.",
            ["tgt_not_issued_in_case"],
            [],
            [
                tgt(user=USER, etype="0x12", preauth="2", keys=AES_KEYS, response_hash=H_ISSUED),
                tgs(user=USER, service=SPNS[2], etype="0x12", request_hash=H_MOD),
            ],
        ),
        case(
            "pos_sapphire",
            "positive",
            "sapphire_ticket",
            "4769 has ENC-TKT-IN-SKEY and the service name equals the caller. The TGT hash matches.",
            ["u2u_ticket_to_self"],
            [],
            _issued_pair(service="viveka.admin", options="0x40810018"),
        ),
        case(
            "pos_silver",
            "positive",
            "silver_ticket",
            "4624 network logon with the Kerberos package and a non-zero LogonGuid, and no 4769.",
            ["silver_without_service_ticket"],
            [],
            [logon(user=BOB, package="Kerberos", key_length="0", guid=GUID)],
        ),
        case(
            "pos_overpass",
            "positive",
            "overpass_the_hash",
            "User 4768 uses RC4 with preauthentication while AccountAvailableKeys contains AES.",
            ["rc4_tgt_with_aes_keys"],
            [],
            [tgt(user=USER, etype="0x17", preauth="2", keys=AES_KEYS)],
        ),
        case(
            "pos_unconstrained",
            "positive",
            "unconstrained_delegation",
            "5136 adds userAccountControl 524800 (512 plus TRUSTED_FOR_DELEGATION) on a user.",
            ["unconstrained_delegation_flag"],
            [],
            [change(attribute="userAccountControl", value="524800", dn=SVC_DN)],
        ),
        case(
            "pos_constrained_spn",
            "positive",
            "constrained_delegation",
            "5136 adds msDS-AllowedToDelegateTo.",
            ["constrained_delegation_spn_write"],
            [],
            [
                change(
                    attribute="msDS-AllowedToDelegateTo",
                    value="HTTP/VIVEKA-WEB.viveka.lab",
                    dn=SVC_DN,
                )
            ],
        ),
        case(
            "pos_s4u_protocol_transition",
            "positive",
            "s4u",
            "5136 adds userAccountControl 16777728 (512 plus TRUSTED_TO_AUTH_FOR_DELEGATION).",
            ["protocol_transition_flag"],
            [],
            [change(attribute="userAccountControl", value="16777728", dn=SVC_DN)],
        ),
        case(
            "pos_rbcd",
            "positive",
            "rbcd",
            "5136 adds msDS-AllowedToActOnBehalfOfOtherIdentity.",
            ["rbcd_acl_write"],
            [],
            [
                change(
                    attribute="msDS-AllowedToActOnBehalfOfOtherIdentity",
                    value="O:DAG:DAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-0000000001-0000000002-0000000003-1110)",
                    dn=SVC_DN,
                )
            ],
        ),
        case(
            "pos_des_service",
            "positive",
            "weak_des_encryption",
            "4769 success with TicketEncryptionType 0x1 (DES-CBC-CRC).",
            ["des_ticket_issued"],
            [],
            [tgs(service="HTTP/VIVEKA-CA.viveka.lab", etype="0x1")],
        ),
        case(
            "pos_des_tgt",
            "positive",
            "weak_des_encryption",
            "4768 success with TicketEncryptionType 0x3 (DES-CBC-MD5).",
            ["des_ticket_issued"],
            [],
            [tgt(user=USER, etype="0x3", preauth="2")],
        ),
        case(
            "pos_password_guessing",
            "positive",
            "kerberos_password_guessing",
            "Six 4771 events with Status 0x18 for one account and one address inside ten minutes.",
            ["kerberos_password_guessing"],
            [],
            _failures([USER] * 6, "0x18", IP_C),
        ),
        case(
            "pos_password_spraying",
            "positive",
            "kerberos_password_spraying",
            "Five accounts fail 4771 Status 0x18 from one address inside ten minutes.",
            ["kerberos_password_spraying"],
            [],
            _failures(spray_users, "0x18", IP_D),
        ),
        case(
            "pos_ccache_uid",
            "positive",
            "ccache_files",
            "Sysmon Event ID 11 creates a file whose name contains krb5cc_.",
            ["ccache_file_create"],
            [],
            [file_create("C:\\Users\\Public\\krb5cc_1000")],
        ),
        case(
            "pos_ccache_file",
            "positive",
            "ccache_files",
            "Sysmon Event ID 11 creates a file named krb5.ccache.",
            ["ccache_file_create"],
            [],
            [file_create("C:\\Users\\Public\\cache\\krb5.ccache")],
        ),
        case(
            "tn_aes_tgs",
            "benign",
            "kerberoasting",
            "One AES256 service ticket.",
            [],
            [],
            [tgs(service=SPNS[0], etype="0x12", keys=AES_KEYS)],
        ),
        case(
            "tn_rc4_computer_service",
            "benign",
            "kerberoasting",
            "RC4 ticket for a computer account service name.",
            [],
            [],
            [tgs(service="VIVEKA-CL1$", etype="0x17", keys=AES_KEYS)],
        ),
        case(
            "tn_rc4_krbtgt",
            "benign",
            "kerberoasting",
            "RC4 ticket whose service is krbtgt.",
            [],
            [],
            [tgs(service="krbtgt", etype="0x17", keys=AES_KEYS)],
        ),
        case(
            "tn_two_rc4_spns",
            "benign",
            "kerberoasting",
            "Two RC4 AES-capable service tickets, under the distinct-service threshold.",
            [],
            [],
            _burst(SPNS[:2], "0x17", AES_KEYS, IP, 1),
        ),
        case(
            "tn_rc4_without_aes_keys",
            "benign",
            "kerberoasting",
            "Three RC4 service tickets whose ServiceAvailableKeys list only RC4.",
            [],
            [],
            _burst(SPNS, "0x17", RC4_KEYS, IP, 1),
        ),
        case(
            "tn_rc4_outside_window",
            "benign",
            "kerberoasting",
            "Three RC4 AES-capable service tickets spaced two hours apart.",
            [],
            [],
            _burst(SPNS, "0x17", AES_KEYS, IP, 120),
        ),
        case(
            "tn_aes_tgt",
            "benign",
            "overpass_the_hash",
            "4768 AES256 TGT with preauthentication and AES keys.",
            [],
            [],
            [tgt(user=USER, etype="0x12", preauth="2", keys=AES_KEYS, response_hash=H_ISSUED)],
        ),
        case(
            "tn_two_wrong_passwords",
            "benign",
            "kerberos_password_guessing",
            "Two 4771 Status 0x18 events, under the count threshold.",
            [],
            [],
            _failures([USER, USER], "0x18", IP_C),
        ),
        case(
            "tn_clock_skew",
            "benign",
            "kerberos_password_guessing",
            "Six 4771 events with Status 0x25 (clock skew), not 0x18.",
            [],
            [],
            _failures([USER] * 6, "0x25", IP_C),
        ),
        case(
            "tn_ntlm_logon",
            "benign",
            "silver_ticket",
            "4624 network logon with NTLM and KeyLength 128, and no 4769.",
            [],
            [],
            [logon(user=BOB, package="NTLM", key_length="128", guid=GUID)],
        ),
        case(
            "tn_kerberos_logon_with_tgs",
            "benign",
            "silver_ticket",
            "4624 Kerberos logon whose LogonGuid is on a 4769, and the TGT hash matches 4768.",
            [],
            [],
            _issued_pair(service=SPNS[0], guid=GUID, include_logon=True),
        ),
        case(
            "tn_hash_matches",
            "benign",
            "golden_ticket",
            "4769 RequestTicketHash equals the 4768 ResponseTicket in the case.",
            [],
            [],
            _issued_pair(service=SPNS[1]),
        ),
        case(
            "tn_telephone",
            "benign",
            "rbcd",
            "5136 adds telephoneNumber.",
            [],
            [],
            [change(attribute="telephoneNumber", value="555-0100", dn=USER_DN)],
        ),
        case(
            "tn_uac_normal",
            "benign",
            "unconstrained_delegation",
            "5136 adds userAccountControl 512, the normal-account sample value.",
            [],
            [],
            [change(attribute="userAccountControl", value="512", dn=USER_DN)],
        ),
        case(
            "tn_uac_on_dc",
            "benign",
            "unconstrained_delegation",
            "5136 adds the unconstrained bit on an object in OU=Domain Controllers.",
            [],
            [],
            [change(attribute="userAccountControl", value="524800", dn=DC_DN)],
        ),
        case(
            "tn_sysmon_notes",
            "benign",
            "ccache_files",
            "Sysmon Event ID 11 creates notes.txt.",
            [],
            [],
            [file_create("C:\\Users\\Public\\notes.txt")],
        ),
        case(
            "tn_sysmon_krb5_conf",
            "benign",
            "ccache_files",
            "Sysmon Event ID 11 creates krb5.conf, which is not a ccache file name.",
            [],
            [],
            [file_create("C:\\Users\\Public\\krb5.conf")],
        ),
        case(
            "tn_u2u_to_service",
            "benign",
            "sapphire_ticket",
            "ENC-TKT-IN-SKEY is set, but the service is HTTP/VIVEKA-WEB.viveka.lab rather than the caller.",
            [],
            [],
            _issued_pair(service=SPNS[1], options="0x40810018"),
        ),
        case(
            "tn_rc4_tgt_without_aes",
            "benign",
            "overpass_the_hash",
            "4768 RC4 TGT whose AccountAvailableKeys list only RC4.",
            [],
            [],
            [tgt(user=USER, etype="0x17", preauth="2", keys=RC4_KEYS)],
        ),
        case(
            "tn_computer_rc4_tgt",
            "benign",
            "overpass_the_hash",
            "Computer account 4768 uses RC4 while AES keys exist.",
            [],
            [],
            [tgt(user=MACHINE, etype="0x17", preauth="2", keys=AES_KEYS)],
        ),
        case(
            "tn_three_aes_spns",
            "benign",
            "kerberoasting",
            "Three AES256 service tickets for AES-capable services inside the window.",
            [],
            [],
            _burst(SPNS, "0x12", AES_KEYS, IP, 1),
        ),
        case(
            "tn_spray_three_users",
            "benign",
            "kerberos_password_spraying",
            "Three accounts fail 4771 Status 0x18 from one address, under the distinct-account threshold.",
            [],
            [],
            _failures(spray_users[:3], "0x18", IP_D),
        ),
        case(
            "tn_revoked",
            "benign",
            "kerberos_password_guessing",
            "Six 4771 events with Status 0x12 (client revoked), not 0x18.",
            [],
            [],
            _failures([USER] * 6, "0x12", IP_C),
        ),
        case(
            "tn_forwarded_ticket",
            "benign",
            "unconstrained_delegation",
            "4769 carries the Forwarded flag. The TGT hash matches and a 4624 carries the same LogonGuid.",
            [],
            ["forwarded_ticket_visibility"],
            _issued_pair(service=SPNS[0], options="0x60810010", guid=GUID_B, include_logon=True),
        ),
        case(
            "tn_transited",
            "benign",
            "s4u",
            "4769 and 4624 record transited services. Visibility only.",
            [],
            ["constrained_transited_services", "s4u_logon_transited"],
            _issued_pair(
                service=SPNS[0],
                transited="HTTP/VIVEKA-WEB.viveka.lab",
                guid=GUID,
                include_logon=True,
                logon_transited="HTTP/VIVEKA-WEB.viveka.lab",
            ),
        ),
        case(
            "fp_authorized_asrep",
            "benign",
            "asrep_roasting",
            "Same 4768 PreAuthType 0 shape as the positive. An authorized legacy account is indistinguishable.",
            ["asrep_preauth_not_used"],
            [],
            [tgt(user=LEGACY, etype="0x12", preauth="0")],
        ),
        case(
            "fp_authorized_rbcd",
            "benign",
            "rbcd",
            "Same 5136 attribute write as the positive. An authorized change is the same event.",
            ["rbcd_acl_write"],
            [],
            [
                change(
                    attribute="msDS-AllowedToActOnBehalfOfOtherIdentity",
                    value="O:DAG:DAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-0000000001-0000000002-0000000003-1108)",
                    dn=USER_DN,
                )
            ],
        ),
        case(
            "fp_authorized_constrained",
            "benign",
            "constrained_delegation",
            "Same msDS-AllowedToDelegateTo write as the positive.",
            ["constrained_delegation_spn_write"],
            [],
            [
                change(
                    attribute="msDS-AllowedToDelegateTo",
                    value="cifs/VIVEKA-FTS.viveka.lab",
                    dn=USER_DN,
                )
            ],
        ),
        case(
            "fp_collection_gap_tgt",
            "benign",
            "golden_ticket",
            "4769 has a request-ticket hash and the case has no 4768. Collection gap, not a forged ticket.",
            ["tgt_not_issued_in_case"],
            [],
            [tgs(service=SPNS[0], etype="0x12", request_hash=H_ISSUED)],
        ),
        case(
            "fp_collection_gap_logon",
            "benign",
            "silver_ticket",
            "4624 Kerberos network logon and the case has no 4769. Collection gap, not a silver ticket.",
            ["silver_without_service_ticket"],
            [],
            [logon(user=USER, package="Kerberos", key_length="0", guid=GUID)],
        ),
        case(
            "fp_authorized_protocol_transition",
            "benign",
            "s4u",
            "Same protocol-transition userAccountControl write as the positive.",
            ["protocol_transition_flag"],
            [],
            [change(attribute="userAccountControl", value="16777728", dn=USER_DN)],
        ),
        case(
            "fp_authorized_no_preauth_flag",
            "benign",
            "asrep_roasting",
            "Same DONT_REQUIRE_PREAUTH userAccountControl write as the positive.",
            ["asrep_preauth_flag_added"],
            [],
            [change(attribute="userAccountControl", value="4194816", dn=USER_DN)],
        ),
        case(
            "blind_aes_kerberoast",
            "blind_spot",
            "kerberoasting",
            "Three AES service tickets. The alert requires RC4 or RC4-HMAC-EXP.",
            [],
            [],
            _burst(SPNS_B, "0x12", AES_KEYS, IP_B, 1),
        ),
        case(
            "blind_single_rc4",
            "blind_spot",
            "kerberoasting",
            "One RC4 service ticket for an AES-capable service. Under the distinct-service threshold.",
            [],
            [],
            _burst(SPNS[:1], "0x17", AES_KEYS, IP, 1),
        ),
        case(
            "blind_rc4_no_key_field",
            "blind_spot",
            "kerberoasting",
            "Three RC4 service tickets with no ServiceAvailableKeys field (version-0 shape).",
            [],
            [],
            _burst(SPNS, "0x17", None, IP, 1),
        ),
        case(
            "blind_golden_no_hash",
            "blind_spot",
            "golden_ticket",
            "4769 success with no RequestTicketHash field.",
            [],
            [],
            [tgs(service=SPNS[0], etype="0x12")],
        ),
        case(
            "blind_overpass_no_key_field",
            "blind_spot",
            "overpass_the_hash",
            "4768 RC4 TGT with preauthentication and no AccountAvailableKeys field.",
            [],
            [],
            [tgt(user=USER, etype="0x17", preauth="2")],
        ),
        case(
            "blind_silver_zero_guid",
            "blind_spot",
            "silver_ticket",
            "4624 Kerberos network logon whose LogonGuid is all zeros.",
            [],
            [],
            [logon(user=BOB, package="Kerberos", key_length="0", guid=ZERO)],
        ),
        case(
            "blind_pass_the_ticket_address",
            "blind_spot",
            "pass_the_ticket",
            "The same TGT hash is issued to one address and presented from another. Optional analytic only.",
            [],
            [],
            _issued_pair(service=SPNS[2], issue_ip=IP, request_ip=IP_B),
        ),
    ]
    return {
        "description": (
            "Synthetic EVTX-shaped JSON for the viveka.lab directory. "
            "Operator Vivek A. Hosts are VIVEKA-DC, VIVEKA-FTS, VIVEKA-CL1, "
            "VIVEKA-CL2, VIVEKA-CA, VIVEKA-WEB, and VIVEKA-SQL. "
            "Addresses are documentation ranges. Ticket hashes are placeholders, not ticket material."
        ),
        "cases": cases,
    }


def main() -> None:
    destination = Path(__file__).resolve().parent / "cases.json"
    destination.write_text(json.dumps(build_document(), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
