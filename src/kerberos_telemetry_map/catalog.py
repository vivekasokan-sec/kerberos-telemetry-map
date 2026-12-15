"""Sourced Kerberos technique, field, and analytic catalog.

Field values come from Microsoft Learn, MS-KILE, MS-GPAC, MS-ADTS, and RFC 4120.
ATT&CK ids were read from attack.mitre.org on 2026-12-15. Nothing in this module
is an attack procedure.
"""

from __future__ import annotations

from kerberos_telemetry_map.fields import (
    DONT_REQUIRE_PREAUTH,
    ENC_TKT_IN_SKEY_BIT,
    FORWARDED_BIT,
    TRUSTED_FOR_DELEGATION,
    TRUSTED_TO_AUTH_FOR_DELEGATION,
    flag_mask,
)
from kerberos_telemetry_map.models import (
    Analytic,
    AuditNeed,
    AuditSubcategory,
    FieldNote,
    MitreRef,
    NamedValue,
    Predicate,
    Source,
    Technique,
)

U_4768 = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/event-4768"
)
U_4769 = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/event-4769"
)
U_4770 = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/event-4770"
)
U_4771 = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/event-4771"
)
U_4624 = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/event-4624"
)
U_5136 = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/event-5136"
)
U_AUDIT_AUTH = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/audit-kerberos-authentication-service"
)
U_AUDIT_ADV = (
    "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/"
    "security-best-practices/advanced-audit-policy-configuration"
)
U_AUDIT_LOGON = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/audit-logon"
)
U_GPAC = (
    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/"
    "77878370-0712-47cd-997d-b07053429f6d"
)
U_KILE = (
    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/"
    "b3fa11e2-a878-4734-a9e2-2d77a5a06108"
)
U_ADTS = (
    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/"
    "dd302fd1-0aa7-406b-ad91-2a6b35738557"
)
U_UAC = "https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol"
U_IADS = "https://learn.microsoft.com/en-us/windows/win32/api/iads/ne-iads-ads_user_flag_enum"
U_GMSA = (
    "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/"
    "group-managed-service-accounts/group-managed-service-accounts/"
    "configure-kerberos-delegation-group-managed-service-accounts"
)
U_RBCD_ATTR = (
    "https://learn.microsoft.com/en-us/windows/win32/adschema/"
    "a-msds-allowedtoactonbehalfofotheridentity"
)
U_PSHOP = (
    "https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/"
    "ps-remoting-second-hop?view=powershell-7.6"
)
U_SYSMON = "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon"
U_SYSMON_CFG = (
    "https://learn.microsoft.com/en-us/windows/security/operating-system-security/"
    "sysmon/sysmon-configuration-files"
)
U_RFC4120 = "https://www.rfc-editor.org/rfc/rfc4120"
U_AUDITPOL = (
    "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get"
)
U_TYPE9 = (
    "https://learn.microsoft.com/en-us/answers/questions/6056133/"
    "what-is-windows-security-log-event-id-4624-type-9"
)
U_T1558 = "https://attack.mitre.org/techniques/T1558/"
U_T1558_001 = "https://attack.mitre.org/techniques/T1558/001/"
U_T1558_002 = "https://attack.mitre.org/techniques/T1558/002/"
U_T1558_003 = "https://attack.mitre.org/techniques/T1558/003/"
U_T1558_004 = "https://attack.mitre.org/techniques/T1558/004/"
U_T1558_005 = "https://attack.mitre.org/techniques/T1558/005/"
U_T1550_002 = "https://attack.mitre.org/techniques/T1550/002/"
U_T1550_003 = "https://attack.mitre.org/techniques/T1550/003/"
U_T1098 = "https://attack.mitre.org/techniques/T1098/"
U_T1110 = "https://attack.mitre.org/techniques/T1110/"
U_T1110_001 = "https://attack.mitre.org/techniques/T1110/001/"
U_T1110_003 = "https://attack.mitre.org/techniques/T1110/003/"
U_DET0024 = "https://attack.mitre.org/detectionstrategies/DET0024/"
U_SIGMA_CORR = (
    "https://github.com/SigmaHQ/sigma-specification/blob/main/specification/"
    "sigma-correlation-rules-specification.md"
)
U_SIGMA_KERB = (
    "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/"
    "win_security_kerberoasting_activity.yml"
)
U_SIGMA_RC4 = (
    "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/"
    "win_security_susp_rc4_kerberos.yml"
)
U_OSSEM_4769 = (
    "https://github.com/OTRF/OSSEM-DD/blob/main/windows/etw-providers/"
    "Microsoft-Windows-Security-Auditing/events/event-4769.yml"
)
U_HUNTRESS = "https://www.huntress.com/blog/recutting-the-kerberos-diamond-ticket"
U_UNIT42 = "https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/"

DC_OU = "OU=Domain Controllers"


def _event(value: int) -> Predicate:
    return Predicate(op="event_id", value=str(value))


def _hex_eq(field: str, value: str) -> Predicate:
    return Predicate(op="hex_eq", field=field, value=value)


def _hex_in(field: str, values: tuple[str, ...]) -> Predicate:
    return Predicate(op="hex_in", field=field, values=values)


def _int_eq(field: str, value: str) -> Predicate:
    return Predicate(op="int_eq", field=field, value=value)


def _contains(field: str, value: str) -> Predicate:
    return Predicate(op="contains_fold", field=field, value=value)


def _success() -> Predicate:
    return _hex_eq("Status", "0x0")


def _rc4() -> Predicate:
    return _hex_in("TicketEncryptionType", ("0x17", "0x18"))


SUBCATEGORIES: tuple[AuditSubcategory, ...] = (
    AuditSubcategory(
        id="kerberos_authentication_service",
        category="Account Logon",
        name="Kerberos Authentication Service",
        guid="{0CCE9242-69AE-11D9-BED3-505054503030}",
        scope="domain_controller",
        events=("4768", "4771", "4772"),
        source=U_GPAC,
    ),
    AuditSubcategory(
        id="kerberos_service_ticket_operations",
        category="Account Logon",
        name="Kerberos Service Ticket Operations",
        guid="{0CCE9240-69AE-11D9-BED3-505054503030}",
        scope="domain_controller",
        events=("4769", "4770"),
        source=U_GPAC,
    ),
    AuditSubcategory(
        id="logon",
        category="Logon/Logoff",
        name="Logon",
        guid="{0CCE9215-69AE-11D9-BED3-505054503030}",
        scope="accessed_computer",
        events=("4624", "4625", "4648"),
        source=U_GPAC,
    ),
    AuditSubcategory(
        id="directory_service_changes",
        category="DS Access",
        name="Directory Service Changes",
        guid="{0CCE923C-69AE-11D9-BED3-505054503030}",
        scope="domain_controller",
        events=("5136",),
        source=U_GPAC,
    ),
)

_AUTH_SUCCESS = AuditNeed(
    subcategory_id="kerberos_authentication_service",
    success=True,
    why="4768 is a success audit under Kerberos Authentication Service",
)
_AUTH_FAILURE = AuditNeed(
    subcategory_id="kerberos_authentication_service",
    failure=True,
    why="4771 is a failure audit under Kerberos Authentication Service",
)
_TGS_SUCCESS = AuditNeed(
    subcategory_id="kerberos_service_ticket_operations",
    success=True,
    why="4769 success audits are produced by Kerberos Service Ticket Operations",
)
_LOGON_SUCCESS = AuditNeed(
    subcategory_id="logon",
    success=True,
    why="4624 is produced on the accessed computer by the Logon subcategory",
)
_DS_SUCCESS = AuditNeed(
    subcategory_id="directory_service_changes",
    success=True,
    why="5136 requires Directory Service Changes plus a write SACL on the attribute",
)


def _mitre(technique_id: str, name: str, tactic: str, url: str, relationship: str) -> MitreRef:
    return MitreRef(id=technique_id, name=name, tactic=tactic, url=url, relationship=relationship)


TECHNIQUES: tuple[Technique, ...] = (
    Technique(
        id="kerberoasting",
        name="Kerberoasting",
        summary=(
            "A caller with a TGT can request service tickets from a domain controller. "
            "ATT&CK describes tickets encrypted with RC4 (etype 23) as material that can "
            "be guessed offline. On the version-2 4769 event, ServiceAvailableKeys lists "
            "keys stored for the service. This map alerts only when one client address "
            "receives RC4 or export-grade RC4 tickets for three or more distinct "
            "non-machine services inside five minutes while an AES key is already available."
        ),
        mitre=(
            _mitre(
                "T1558.003",
                "Kerberoasting",
                "Credential Access",
                U_T1558_003,
                "primary",
            ),
        ),
        mitre_note=(
            "DET0157 on the technique page cites 4769 and RC4 (0x17), plus an unusual "
            "number of service tickets. The count of three and the five-minute window "
            "are choices of this project, not a Microsoft constant. Offline guessing of "
            "a captured ticket is T1110.002 and leaves no Kerberos event."
        ),
        audit=(_TGS_SUCCESS,),
        limits=(
            "AES-only service tickets (0x11 or 0x12) do not match.",
            "A single RC4 service ticket is below the distinct-service threshold.",
            "Event version 0 has no ServiceAvailableKeys field, so the downgrade test cannot run.",
            "Legacy applications that request RC4 for several services inside the window still match.",
        ),
        sources=(
            Source(title="4769(S, F)", url=U_4769),
            Source(title="T1558.003 Kerberoasting", url=U_T1558_003),
            Source(title="MS-KILE encryption types", url=U_KILE),
        ),
    ),
    Technique(
        id="asrep_roasting",
        name="AS-REP roasting",
        summary=(
            "Accounts can be configured not to require Kerberos preauthentication. "
            "Microsoft's 4768 monitoring guidance says Pre-Authentication Type 0 means "
            "preauthentication was not used, and that this setting is a security risk. "
            "A separate 5136 analytic watches userAccountControl gain ADS_UF_DONT_REQUIRE_PREAUTH. "
            "Event 4771 is not generated for accounts with that option set."
        ),
        mitre=(
            _mitre(
                "T1558.004",
                "AS-REP Roasting",
                "Credential Access",
                U_T1558_004,
                "primary",
            ),
        ),
        mitre_note=(
            "The technique page describes AS requests without preauthentication and "
            "recommends auditing accounts that have preauthentication disabled. "
            "There is no separate ATT&CK id for the directory-attribute change."
        ),
        audit=(_AUTH_SUCCESS, _DS_SUCCESS),
        limits=(
            "A legitimate account that must not use preauthentication produces 4768 with PreAuthType 0.",
            "An authorized change that sets the userAccountControl bit produces 5136.",
            "4771 cannot be used as the signal: Microsoft says it is not generated when the option is set.",
            "ServiceName is matched as the exact text krbtgt, which is the success-event form on the 4768 page.",
        ),
        sources=(
            Source(title="4768(S, F)", url=U_4768),
            Source(title="4771(F)", url=U_4771),
            Source(title="userAccountControl bits", url=U_ADTS),
            Source(title="T1558.004 AS-REP Roasting", url=U_T1558_004),
        ),
    ),
    Technique(
        id="golden_ticket",
        name="Golden ticket",
        summary=(
            "ATT&CK describes a forged TGT created with the KRBTGT key, which is then "
            "used to request service tickets from the KDC. Version-2 auditing hashes the "
            "TGT a domain controller issued (4768 ResponseTicket) and the ticket a client "
            "presents with a service-ticket request (4769 RequestTicketHash). The analytic "
            "alerts when a successful non-krbtgt 4769 presents a hash that no 4768 in the "
            "same case issued. Ticket lifetime is not a field on these events."
        ),
        mitre=(_mitre("T1558.001", "Golden Ticket", "Credential Access", U_T1558_001, "primary"),),
        mitre_note=(
            "The technique page does not define a distinct sub-technique for diamond tickets. "
            "Diamond tickets are tracked here as a related entry that shares this hash gap."
        ),
        audit=(_AUTH_SUCCESS, _TGS_SUCCESS),
        limits=(
            "The hash comparison needs 4768 ResponseTicket and 4769 RequestTicketHash. An event that omits those fields cannot be scored.",
            "A TGT issued by a domain controller whose 4768 is not in the case looks the same.",
            "RC4-only rules are not used. A forged TGT can still obtain an AES service ticket.",
        ),
        sources=(
            Source(title="4768(S, F), including ResponseTicket", url=U_4768),
            Source(title="4769(S, F), including RequestTicketHash", url=U_4769),
            Source(title="T1558.001 Golden Ticket", url=U_T1558_001),
        ),
    ),
    Technique(
        id="diamond_ticket",
        name="Diamond ticket",
        summary=(
            "Public research describes a diamond ticket as a TGT the KDC issued and that "
            "was then modified. The pages checked on 2026-12-15 do not give it an ATT&CK "
            "sub-technique. Because the bytes change, 4769 RequestTicketHash does not have "
            "to equal the earlier 4768 ResponseTicket. The same absent-hash analytic used "
            "for a golden ticket therefore also matches this shape. It does not prove which "
            "variant produced the mismatch."
        ),
        mitre=(
            _mitre(
                "T1558.001",
                "Golden Ticket",
                "Credential Access",
                U_T1558_001,
                "nearest-existing-subtechnique",
            ),
        ),
        mitre_note=(
            "T1558's sub-technique list is Golden, Silver, Kerberoasting, AS-REP Roasting, "
            "and Ccache Files. Diamond is not among them. The Huntress note is context for "
            "why a prior 4768 can exist and still not match the presented hash."
        ),
        audit=(_AUTH_SUCCESS, _TGS_SUCCESS),
        limits=(
            "No event field names the ticket a diamond ticket.",
            "The analytic is shared with golden tickets and with incomplete 4768 collection.",
        ),
        sources=(
            Source(title="T1558 sub-techniques", url=U_T1558),
            Source(title="4768 ResponseTicket", url=U_4768),
            Source(title="4769 RequestTicketHash", url=U_4769),
            Source(title="Huntress, diamond ticket research context", url=U_HUNTRESS),
        ),
    ),
    Technique(
        id="silver_ticket",
        name="Silver ticket",
        summary=(
            "ATT&CK states that a forged service ticket can be created without contacting "
            "the KDC, so a missing 4769 is expected rather than a positive DC event. "
            "The accessed computer records 4624. Microsoft documents Logon GUID as the "
            "value that ties that 4624 to 4769. The analytic alerts on a Kerberos network "
            "logon (Logon Type 3) with a non-zero Logon GUID when the case has no 4769 "
            "with the same GUID."
        ),
        mitre=(_mitre("T1558.002", "Silver Ticket", "Credential Access", U_T1558_002, "primary"),),
        mitre_note="Mapped only to T1558.002. The correlation is an absence test, not a positive ticket field.",
        audit=(_LOGON_SUCCESS, _TGS_SUCCESS),
        limits=(
            "If 4769 is not collected, every Kerberos network logon with a Logon GUID matches.",
            "A zero Logon GUID is ignored. Microsoft says the field is then all zeros and was not captured.",
            "Domain-controller Kerberos logs alone do not show the forged service ticket.",
        ),
        sources=(
            Source(title="T1558.002 Silver Ticket", url=U_T1558_002),
            Source(title="4624 Logon GUID and Logon Type 3", url=U_4624),
            Source(title="4769 Logon GUID", url=U_4769),
            Source(title="Audit Logon", url=U_AUDIT_LOGON),
        ),
    ),
    Technique(
        id="sapphire_ticket",
        name="Sapphire ticket",
        summary=(
            "No ATT&CK sub-technique is named sapphire. RFC 4120 defines KDC option bit 28, "
            "ENC-TKT-IN-SKEY, as the user-to-user option: the issued ticket is encrypted in "
            "the session key of an additional TGT. Microsoft records that bit in TicketOptions "
            "and gives the worked example 0x40810010 for bits 1, 8, 15, and 27, so bit 28 "
            "is mask 0x8. The analytic alerts when that bit is set and the service name "
            "equals the requesting account. That second comparison is a heuristic. "
            "Legitimate user-to-user tickets name a service, not the caller."
        ),
        mitre=(
            _mitre(
                "T1558.001",
                "Golden Ticket",
                "Credential Access",
                U_T1558_001,
                "nearest-existing-subtechnique",
            ),
        ),
        mitre_note=(
            "Unit 42 describes sapphire tickets as a TGT assembled from legitimate pieces, "
            "including a user-to-user exchange. This project does not restate that procedure. "
            "The rule is the event-field consequence only."
        ),
        audit=(_TGS_SUCCESS,),
        limits=(
            "Sigma cannot compare two fields, so this analytic is not emitted as a Sigma rule.",
            "A user-to-user request whose service name is the caller still may be legitimate.",
            "The bit test does not identify which program set the option.",
        ),
        sources=(
            Source(title="RFC 4120 ENC-TKT-IN-SKEY", url=U_RFC4120),
            Source(title="4769 TicketOptions bit table", url=U_4769),
            Source(title="T1558 sub-techniques", url=U_T1558),
            Source(title="Unit 42 research context", url=U_UNIT42),
        ),
    ),
    Technique(
        id="overpass_the_hash",
        name="Overpass-the-hash",
        summary=(
            "ATT&CK's Pass the Hash page says overpass-the-hash uses a password hash to "
            "create a Kerberos ticket. The KDC still records a normal 4768. When the NT "
            "hash is the key, the ticket encryption type is RC4 (0x17) or export RC4 (0x18) "
            "while AccountAvailableKeys can still list AES. The analytic requires PreAuthType "
            "2, service name krbtgt, a user account, and an available AES key. "
            "Logon Type 9 is documented and is not alerted on: Microsoft's Q&A says NewCredentials "
            "does not by itself mean the computer is compromised."
        ),
        mitre=(
            _mitre(
                "T1550.002",
                "Pass the Hash",
                "Lateral Movement",
                U_T1550_002,
                "primary",
            ),
        ),
        mitre_note=(
            "The overpass-the-hash sentence is on T1550.002. T1550.003 also mentions the "
            "resulting ticket being used for pass the ticket. This entry stays on T1550.002."
        ),
        audit=(_AUTH_SUCCESS,),
        limits=(
            "A client that only has an RC4 key does not match, because AES is not in AccountAvailableKeys.",
            "Event version 0 omits AccountAvailableKeys.",
            "An AES-key overpass produces an AES 4768 and does not match.",
            "Computer accounts are excluded. A user account whose name ends with $ is also excluded.",
        ),
        sources=(
            Source(title="T1550.002 Pass the Hash", url=U_T1550_002),
            Source(title="4768 encryption types and AccountAvailableKeys", url=U_4768),
            Source(title="4624 Logon Type 9", url=U_4624),
            Source(title="4624 type 9 Q&A", url=U_TYPE9),
        ),
    ),
    Technique(
        id="pass_the_ticket",
        name="Pass the ticket",
        summary=(
            "ATT&CK describes presenting a stolen TGT or service ticket. A presented TGT "
            "still produces 4769 when it is used to ask this KDC for a service ticket. "
            "The optional analytic joins 4769 RequestTicketHash to 4768 ResponseTicket and "
            "alerts when the client addresses differ. It is off by default: a host that "
            "changes address produces the same pair. No default alert is shipped."
        ),
        mitre=(
            _mitre(
                "T1550.003",
                "Pass the Ticket",
                "Lateral Movement",
                U_T1550_003,
                "primary",
            ),
        ),
        mitre_note=(
            "Process-access telemetry against lsass is Sysmon Event ID 10 and is upstream "
            "credential theft, not a Kerberos ticket field. This map does not alert on it."
        ),
        audit=(_AUTH_SUCCESS, _TGS_SUCCESS),
        limits=(
            "The address-change analytic is optional and excluded from the default score.",
            "A stolen service ticket that never returns to this KDC has no new 4769.",
            "Sysmon process-creation names are out of scope; they are trivial to rename.",
        ),
        sources=(
            Source(title="T1550.003 Pass the Ticket", url=U_T1550_003),
            Source(title="4768 ResponseTicket and client address", url=U_4768),
            Source(title="4769 RequestTicketHash and client address", url=U_4769),
            Source(title="Sysmon Event ID 10", url=U_SYSMON),
        ),
    ),
    Technique(
        id="unconstrained_delegation",
        name="Unconstrained delegation",
        summary=(
            "ADS_UF_TRUSTED_FOR_DELEGATION (0x80000) marks an account trusted for Kerberos "
            "delegation. Microsoft says any such service can impersonate a requesting client. "
            "The alerting analytic is a 5136 Value Added on userAccountControl whose new "
            "value has that bit, excluding distinguished names under OU=Domain Controllers. "
            "That OU exclusion is a local heuristic: domain controllers are expected to carry "
            "the bit. TicketOptions bit 2 (Forwarded) is recorded but only as visibility, "
            "because forwarded tickets are a normal result of delegation."
        ),
        mitre=(),
        mitre_note=(
            "T1558's sub-technique list does not include unconstrained delegation. "
            "T1098 is account manipulation in general and is not used here, because the "
            "procedure text checked for T1098 discusses resource-based constrained delegation, "
            "not this flag. No ATT&CK id is claimed."
        ),
        audit=(_DS_SUCCESS, _TGS_SUCCESS),
        limits=(
            "An authorized change on a user or member server has the same 5136 shape as an unwanted one.",
            "A domain controller outside OU=Domain Controllers is not excluded.",
            "Enabling Directory Service Changes does not by itself create 5136. The object still needs a write SACL.",
            "The forwarded-ticket bit is not an alert.",
        ),
        sources=(
            Source(title="userAccountControl TRUSTED_FOR_DELEGATION", url=U_UAC),
            Source(title="ADS_UF_TRUSTED_FOR_DELEGATION", url=U_IADS),
            Source(title="MS-ADTS TD bit", url=U_ADTS),
            Source(title="5136 Value Added", url=U_5136),
            Source(title="4769 TicketOptions Forwarded bit", url=U_4769),
            Source(title="gMSA delegation attributes", url=U_GMSA),
        ),
    ),
    Technique(
        id="constrained_delegation",
        name="Constrained delegation",
        summary=(
            "Microsoft's gMSA article says Kerberos-constrained delegation is stored in "
            "msDS-AllowedToDelegateTo. Protocol transition also sets "
            "TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000) on userAccountControl. "
            "4769 TransmittedServices lists SPNs when constrained Kerberos delegation was used. "
            "The alerts are the directory writes. A populated TransmittedServices value is "
            "visibility only, because a configured service produces it during normal use. "
            "Failure code 0xD on 4769 means the target SPN is not in the allowed-to-delegate-to list."
        ),
        mitre=(),
        mitre_note=(
            "No dedicated ATT&CK sub-technique was found for constrained delegation on the "
            "T1558 or T1098 pages reviewed. S4U is the protocol behavior behind protocol "
            "transition and is a separate entry that shares the userAccountControl analytic."
        ),
        audit=(_DS_SUCCESS, _TGS_SUCCESS),
        limits=(
            "An administrator adding an allowed SPN is indistinguishable from any other writer.",
            "Kerberos-only constrained delegation does not change userAccountControl. Only the attribute write is visible.",
            "TransmittedServices is not scored as an intrusion alert.",
        ),
        sources=(
            Source(title="Configure Kerberos delegation for gMSA", url=U_GMSA),
            Source(title="5136 LDAP display name", url=U_5136),
            Source(title="4769 TransmittedServices and 0xD", url=U_4769),
            Source(title="TRUSTED_TO_AUTH_FOR_DELEGATION", url=U_IADS),
        ),
    ),
    Technique(
        id="rbcd",
        name="Resource-based constrained delegation",
        summary=(
            "The schema attribute msDS-AllowedToActOnBehalfOfOtherIdentity is an ACL on the "
            "account that will accept delegated credentials. PowerShell documents "
            "PrincipalsAllowedToDelegateToAccount as the setter for that attribute. "
            "The analytic is 5136 Value Added for that LDAP display name. "
            "T1098's procedure examples include resource-based constrained delegation, "
            "but T1098 is not a sub-technique named RBCD."
        ),
        mitre=(
            _mitre(
                "T1098",
                "Account Manipulation",
                "Persistence, Privilege Escalation",
                U_T1098,
                "procedure-example-only",
            ),
        ),
        mitre_note=(
            "Relationship is procedure-example-only. Do not treat a 5136 hit as coverage of every T1098 behavior."
        ),
        audit=(_DS_SUCCESS,),
        limits=(
            "Authorized resource-based delegation writes the same attribute.",
            "5136 still depends on a write SACL. auditpol cannot show that SACL.",
            "The attribute syntax is a security descriptor. The analytic does not parse the ACL.",
        ),
        sources=(
            Source(title="msDS-AllowedToActOnBehalfOfOtherIdentity", url=U_RBCD_ATTR),
            Source(title="PowerShell resource-based delegation", url=U_PSHOP),
            Source(title="5136", url=U_5136),
            Source(title="T1098 procedure examples", url=U_T1098),
        ),
    ),
    Technique(
        id="s4u",
        name="S4U logon",
        summary=(
            "Microsoft's 4624 description says TransmittedServices is populated when the "
            "logon resulted from S4U, the Service-for-User extension. 4769 uses the same "
            "XML field for SPNs requested when constrained delegation was used. "
            "Neither field is an alert: they record that delegation happened. "
            "The scored analytic shared with constrained delegation is the "
            "TRUSTED_TO_AUTH_FOR_DELEGATION bit, which Microsoft describes as letting the "
            "service authenticate as the user to another server. S4U has no ATT&CK id."
        ),
        mitre=(),
        mitre_note="Protocol behavior. The nearest scored directory change is the protocol-transition flag, not a technique id.",
        audit=(_DS_SUCCESS, _TGS_SUCCESS, _LOGON_SUCCESS),
        limits=(
            "A front-end service using S4U on behalf of a user produces 4624 TransmittedServices during normal operation.",
            "S4U2Self without a populated TransmittedServices value is not claimed. Microsoft does not document that split on 4769.",
        ),
        sources=(
            Source(title="4624 Transited Services and S4U", url=U_4624),
            Source(title="4769 TransmittedServices", url=U_4769),
            Source(title="Protocol transition flag", url=U_GMSA),
        ),
    ),
    Technique(
        id="ccache_files",
        name="Ccache files",
        summary=(
            "T1558.005 is Linux and macOS credential-cache theft. DET0024 names krb5cc_%UID% "
            "and krb5.ccache, and its log source is auditd, not Windows Security. "
            "Windows Kerberos auditing does not record those files. The analytic is Sysmon "
            "Event ID 11 (FileCreate) whose TargetFilename contains krb5cc_ or ends with "
            "krb5.ccache. TargetFilename is the FileCreate filter field in Microsoft's Sysmon "
            "configuration guidance. This is a filename analogue, not a copy of DET0024."
        ),
        mitre=(
            _mitre(
                "T1558.005",
                "Ccache Files",
                "Credential Access",
                U_T1558_005,
                "primary",
            ),
        ),
        mitre_note="Platforms on the technique page are Linux and macOS. The Windows Security log is the wrong place to look.",
        audit=(),
        limits=(
            "auditpol cannot show a gap for this technique.",
            "A build artifact or test file whose name contains krb5cc_ matches.",
            "In-memory macOS caches named API:{uuid} are not files and do not match.",
        ),
        sources=(
            Source(title="T1558.005 Ccache Files", url=U_T1558_005),
            Source(title="DET0024", url=U_DET0024),
            Source(title="Sysmon Event ID 11", url=U_SYSMON),
            Source(title="Sysmon TargetFilename", url=U_SYSMON_CFG),
        ),
    ),
    Technique(
        id="kerberos_password_guessing",
        name="Kerberos password guessing",
        summary=(
            "T1110 is Credential Access. Password guessing is T1110.001. "
            "Microsoft says 4771 Failure Code 0x18 means preauthentication information was "
            "invalid, which is the wrong password, and that many such events can indicate "
            "a brute-force attempt. 4768 does not use 0x18; 4771 does. "
            "The threshold is five events for the same account and client address inside "
            "ten minutes. That number is not in the Microsoft table."
        ),
        mitre=(
            _mitre(
                "T1110.001",
                "Password Guessing",
                "Credential Access",
                U_T1110_001,
                "primary",
            ),
        ),
        mitre_note="The parent technique T1110 lists Kerberos (88/TCP) among services used for guessing. Tactic Credential Access is on T1110.",
        audit=(_AUTH_FAILURE,),
        limits=(
            "Two mistyped passwords stay under the threshold.",
            "Status 0x12 (revoked) and 0x25 (clock skew) are not this analytic.",
            "Accounts with preauthentication disabled do not generate 4771.",
        ),
        sources=(
            Source(title="4771 Failure Code 0x18", url=U_4771),
            Source(title="T1110 Brute Force", url=U_T1110),
            Source(title="T1110.001 Password Guessing", url=U_T1110_001),
            Source(title="4768 does not emit 0x18", url=U_4768),
        ),
    ),
    Technique(
        id="kerberos_password_spraying",
        name="Kerberos password spraying",
        summary=(
            "T1110.003 is password spraying: one password tried across accounts. "
            "The analytic counts distinct TargetUserName values on 4771 Status 0x18 "
            "from one client address and alerts at five or more inside ten minutes. "
            "A single-account burst is the guessing analytic instead."
        ),
        mitre=(
            _mitre(
                "T1110.003",
                "Password Spraying",
                "Credential Access",
                U_T1110_003,
                "primary",
            ),
        ),
        mitre_note="The name and parent tactic were read from the T1110 page, which lists T1110.003 Password Spraying.",
        audit=(_AUTH_FAILURE,),
        limits=(
            "A password-change wave or a stale image that fails for many accounts has the same shape.",
            "The threshold of five accounts is a project choice.",
        ),
        sources=(
            Source(title="4771", url=U_4771),
            Source(title="T1110.003 Password Spraying", url=U_T1110_003),
        ),
    ),
    Technique(
        id="weak_des_encryption",
        name="DES Kerberos encryption",
        summary=(
            "Microsoft's monitoring guidance for 4768 and 4769 says to investigate ticket "
            "encryption types 0x1 (DES-CBC-CRC) and 0x3 (DES-CBC-MD5). DES is disabled by "
            "default starting with Windows 7 and Windows Server 2008 R2. This is a "
            "configuration signal, not an ATT&CK sub-technique. MS-KILE lists DES-CBC-CRC "
            "as etype 1 and DES-CBC-MD5 as etype 3."
        ),
        mitre=(),
        mitre_note="No ATT&CK id is assigned. The signal is Microsoft's own monitoring recommendation.",
        audit=(_AUTH_SUCCESS, _TGS_SUCCESS),
        limits=(
            "A domain that still has a DES-only trust or account will match on every such ticket.",
        ),
        sources=(
            Source(title="4768 Table 4 and monitoring guidance", url=U_4768),
            Source(title="4769 monitoring guidance", url=U_4769),
            Source(title="MS-KILE encryption types", url=U_KILE),
        ),
    ),
)


def _str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, tuple):
        raise TypeError("Expected a tuple of strings")
    return tuple(str(item) for item in value)


def _pred_tuple(value: object) -> tuple[Predicate, ...]:
    if not isinstance(value, tuple):
        raise TypeError("Expected a tuple of predicates")
    predicates: list[Predicate] = []
    for item in value:
        if not isinstance(item, Predicate):
            raise TypeError("Expected a tuple of predicates")
        predicates.append(item)
    return tuple(predicates)


def _as_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def _analytic(**kwargs: object) -> Analytic:
    return Analytic(
        id=str(kwargs["id"]),
        title=str(kwargs["title"]),
        description=str(kwargs["description"]),
        technique_ids=_str_tuple(kwargs["technique_ids"]),
        posture=str(kwargs["posture"]),
        level=str(kwargs["level"]),
        references=_str_tuple(kwargs["references"]),
        false_positives=_str_tuple(kwargs["false_positives"]),
        kind=str(kwargs["kind"]),
        predicates=_pred_tuple(kwargs.get("predicates", ())),
        group_by=_str_tuple(kwargs.get("group_by", ())),
        count_field=str(kwargs.get("count_field", "")),
        threshold=_as_int(kwargs.get("threshold", 0)),
        timespan=str(kwargs.get("timespan", "")),
        peer_event_id=_as_int(kwargs.get("peer_event_id", 0)),
        anchor_field=str(kwargs.get("anchor_field", "")),
        peer_field=str(kwargs.get("peer_field", "")),
        peer_predicates=_pred_tuple(kwargs.get("peer_predicates", ())),
        sigma=str(kwargs.get("sigma", "")),
    )


_USER_TICKET = (
    _event(4769),
    _success(),
    _rc4(),
    _contains("ServiceAvailableKeys", "AES"),
    Predicate(op="not_krbtgt", field="ServiceName"),
    Predicate(op="not_computer", field="ServiceName"),
    Predicate(op="not_computer", field="TargetUserName"),
)
_PREAUTH_FAIL = (_event(4771), _hex_eq("Status", "0x18"))
_UAC_ADDED = (
    _event(5136),
    Predicate(op="eq_fold", field="AttributeLDAPDisplayName", value="userAccountControl"),
    Predicate(op="value_added", field="OperationType"),
    Predicate(op="dn_excludes", field="ObjectDN", value=DC_OU),
)

ANALYTICS: tuple[Analytic, ...] = (
    _analytic(
        id="kerberoasting_rc4_downgrade_burst",
        title="RC4 service tickets for several services while AES keys exist",
        description=(
            "Within five minutes, one client address receives 4769 successes using "
            "RC4-HMAC (0x17) or RC4-HMAC-EXP (0x18) for at least three distinct services, "
            "the service is not krbtgt or a computer account, the caller is not a computer "
            "account, and ServiceAvailableKeys contains AES."
        ),
        technique_ids=("kerberoasting",),
        posture="alert",
        level="medium",
        references=(U_4769, U_KILE, U_T1558_003),
        false_positives=(
            "A legacy client that requests RC4 for several AES-capable services inside the window.",
        ),
        kind="value_count",
        predicates=_USER_TICKET,
        group_by=("IpAddress",),
        count_field="ServiceName",
        threshold=3,
        timespan="5m",
        sigma="value_count",
    ),
    _analytic(
        id="asrep_preauth_not_used",
        title="TGT issued without Kerberos preauthentication",
        description=(
            "4768 success for service krbtgt with Pre-Authentication Type 0. "
            "Microsoft describes type 0 as logon without preauthentication."
        ),
        technique_ids=("asrep_roasting",),
        posture="alert",
        level="medium",
        references=(U_4768, U_T1558_004),
        false_positives=("Accounts intentionally configured not to require preauthentication.",),
        kind="single",
        predicates=(
            _event(4768),
            _success(),
            _int_eq("PreAuthType", "0"),
            Predicate(op="eq_fold", field="ServiceName", value="krbtgt"),
        ),
        sigma="single",
    ),
    _analytic(
        id="asrep_preauth_flag_added",
        title="Account changed to not require Kerberos preauthentication",
        description=(
            "5136 Value Added on userAccountControl sets ADS_UF_DONT_REQUIRE_PREAUTH (0x400000). "
            "Domain Controllers OU objects are excluded by a local heuristic."
        ),
        technique_ids=("asrep_roasting",),
        posture="alert",
        level="medium",
        references=(U_5136, U_ADTS, U_IADS),
        false_positives=("An administrator enabling the option for a legacy client.",),
        kind="single",
        predicates=_UAC_ADDED
        + (Predicate(op="bit_set", field="AttributeValue", mask=DONT_REQUIRE_PREAUTH),),
        sigma="",
    ),
    _analytic(
        id="tgt_not_issued_in_case",
        title="Service ticket presents a TGT hash this case did not issue",
        description=(
            "4769 success for a service other than krbtgt carries RequestTicketHash, and no "
            "4768 in the same case has ResponseTicket equal to that hash."
        ),
        technique_ids=("golden_ticket", "diamond_ticket"),
        posture="alert",
        level="high",
        references=(U_4768, U_4769, U_T1558_001),
        false_positives=(
            "The issuing 4768 was collected on another domain controller or fell outside the case.",
        ),
        kind="absent_join",
        predicates=(
            _event(4769),
            _success(),
            Predicate(op="present", field="RequestTicketHash"),
            Predicate(op="not_krbtgt", field="ServiceName"),
        ),
        peer_event_id=4768,
        anchor_field="RequestTicketHash",
        peer_field="ResponseTicket",
        sigma="",
    ),
    _analytic(
        id="silver_without_service_ticket",
        title="Kerberos network logon has no matching service-ticket event",
        description=(
            "4624 Logon Type 3 uses the Kerberos package, or Negotiate with KeyLength 0, "
            "and LogonGuid is not the zero GUID. No 4769 in the case carries that LogonGuid."
        ),
        technique_ids=("silver_ticket",),
        posture="alert",
        level="high",
        references=(U_4624, U_4769, U_T1558_002),
        false_positives=(
            "4769 auditing or collection does not cover the domain controller that issued the ticket.",
        ),
        kind="guid_absent_join",
        predicates=(
            _event(4624),
            _int_eq("LogonType", "3"),
            Predicate(op="guid_present", field="LogonGuid"),
            Predicate(
                op="kerberos_package",
                field="AuthenticationPackageName",
                other_field="KeyLength",
            ),
        ),
        peer_event_id=4769,
        anchor_field="LogonGuid",
        peer_field="LogonGuid",
        sigma="",
    ),
    _analytic(
        id="u2u_ticket_to_self",
        title="User-to-user service ticket issued to the requesting account",
        description=(
            "4769 success has ENC-TKT-IN-SKEY (TicketOptions bit 28, mask 0x8) and the "
            "service name equals the requesting account."
        ),
        technique_ids=("sapphire_ticket",),
        posture="alert",
        level="medium",
        references=(U_4769, U_RFC4120),
        false_positives=(
            "A user-to-user deployment that requests a ticket whose service name is the caller.",
        ),
        kind="single",
        predicates=(
            _event(4769),
            _success(),
            Predicate(op="bit_set", field="TicketOptions", mask=flag_mask(ENC_TKT_IN_SKEY_BIT)),
            Predicate(op="sam_equals", field="ServiceName", other_field="TargetUserName"),
        ),
        sigma="",
    ),
    _analytic(
        id="rc4_tgt_with_aes_keys",
        title="User TGT issued with RC4 while AES keys exist",
        description=(
            "4768 success, PreAuthType 2, service krbtgt, TicketEncryptionType 0x17 or 0x18, "
            "AccountAvailableKeys contains AES, caller is not a computer account."
        ),
        technique_ids=("overpass_the_hash",),
        posture="alert",
        level="medium",
        references=(U_4768, U_T1550_002, U_KILE),
        false_positives=(
            "A user client that still requests RC4 even though the account has an AES key.",
        ),
        kind="single",
        predicates=(
            _event(4768),
            _success(),
            _int_eq("PreAuthType", "2"),
            Predicate(op="eq_fold", field="ServiceName", value="krbtgt"),
            _rc4(),
            _contains("AccountAvailableKeys", "AES"),
            Predicate(op="not_computer", field="TargetUserName"),
        ),
        sigma="single",
    ),
    _analytic(
        id="pass_the_ticket_address_change",
        title="Presented TGT hash was issued to a different client address",
        description=(
            "Optional. 4769 RequestTicketHash matches a 4768 ResponseTicket and the client "
            "addresses differ after stripping the IPv4-mapped prefix."
        ),
        technique_ids=("pass_the_ticket",),
        posture="optional",
        level="low",
        references=(U_4768, U_4769, U_T1550_003),
        false_positives=(
            "VPN, wireless roaming, and NAT changes between the AS and TGS exchanges.",
        ),
        kind="ip_mismatch_join",
        predicates=(
            _event(4769),
            _success(),
            Predicate(op="present", field="RequestTicketHash"),
            Predicate(op="not_krbtgt", field="ServiceName"),
        ),
        peer_event_id=4768,
        anchor_field="RequestTicketHash",
        peer_field="ResponseTicket",
        sigma="",
    ),
    _analytic(
        id="unconstrained_delegation_flag",
        title="Unconstrained delegation bit added outside Domain Controllers",
        description=(
            "5136 Value Added on userAccountControl includes 0x80000 and the object DN "
            "does not contain OU=Domain Controllers."
        ),
        technique_ids=("unconstrained_delegation",),
        posture="alert",
        level="high",
        references=(U_5136, U_UAC, U_IADS, U_ADTS),
        false_positives=(
            "An authorized unconstrained-delegation change on a member server or service account.",
        ),
        kind="single",
        predicates=_UAC_ADDED
        + (Predicate(op="bit_set", field="AttributeValue", mask=TRUSTED_FOR_DELEGATION),),
        sigma="",
    ),
    _analytic(
        id="protocol_transition_flag",
        title="Protocol-transition delegation bit added",
        description=(
            "5136 Value Added on userAccountControl includes TRUSTED_TO_AUTH_FOR_DELEGATION "
            "(0x1000000), outside OU=Domain Controllers."
        ),
        technique_ids=("constrained_delegation", "s4u"),
        posture="alert",
        level="high",
        references=(U_5136, U_GMSA, U_IADS),
        false_positives=("An administrator enabling protocol transition for a service account.",),
        kind="single",
        predicates=_UAC_ADDED
        + (Predicate(op="bit_set", field="AttributeValue", mask=TRUSTED_TO_AUTH_FOR_DELEGATION),),
        sigma="",
    ),
    _analytic(
        id="constrained_delegation_spn_write",
        title="msDS-AllowedToDelegateTo value added",
        description="5136 Value Added for LDAP display name msDS-AllowedToDelegateTo.",
        technique_ids=("constrained_delegation",),
        posture="alert",
        level="medium",
        references=(U_5136, U_GMSA),
        false_positives=(
            "An administrator adding a service the account is allowed to delegate to.",
        ),
        kind="single",
        predicates=(
            _event(5136),
            Predicate(
                op="eq_fold", field="AttributeLDAPDisplayName", value="msDS-AllowedToDelegateTo"
            ),
            Predicate(op="value_added", field="OperationType"),
        ),
        sigma="single",
    ),
    _analytic(
        id="rbcd_acl_write",
        title="msDS-AllowedToActOnBehalfOfOtherIdentity value added",
        description=(
            "5136 Value Added for msDS-AllowedToActOnBehalfOfOtherIdentity, the resource-based "
            "delegation ACL."
        ),
        technique_ids=("rbcd",),
        posture="alert",
        level="high",
        references=(U_5136, U_RBCD_ATTR, U_PSHOP, U_T1098),
        false_positives=("An administrator configuring resource-based constrained delegation.",),
        kind="single",
        predicates=(
            _event(5136),
            Predicate(
                op="eq_fold",
                field="AttributeLDAPDisplayName",
                value="msDS-AllowedToActOnBehalfOfOtherIdentity",
            ),
            Predicate(op="value_added", field="OperationType"),
        ),
        sigma="single",
    ),
    _analytic(
        id="des_ticket_issued",
        title="DES ticket encryption type issued",
        description="4768 or 4769 success with TicketEncryptionType 0x1 or 0x3.",
        technique_ids=("weak_des_encryption",),
        posture="alert",
        level="high",
        references=(U_4768, U_4769, U_KILE),
        false_positives=("A remaining DES-only account or trust.",),
        kind="des_or",
        predicates=(),
        sigma="single",
    ),
    _analytic(
        id="kerberos_password_guessing",
        title="Repeated Kerberos preauthentication failures for one account",
        description=(
            "Five or more 4771 events with Status 0x18 for the same TargetUserName and "
            "IpAddress inside ten minutes."
        ),
        technique_ids=("kerberos_password_guessing",),
        posture="alert",
        level="medium",
        references=(U_4771, U_T1110_001),
        false_positives=("A user or script retrying one password several times.",),
        kind="event_count",
        predicates=_PREAUTH_FAIL,
        group_by=("TargetUserName", "IpAddress"),
        threshold=5,
        timespan="10m",
        sigma="event_count",
    ),
    _analytic(
        id="kerberos_password_spraying",
        title="Kerberos preauthentication failures across many accounts",
        description=(
            "4771 Status 0x18 from one IpAddress for at least five distinct TargetUserName "
            "values inside ten minutes."
        ),
        technique_ids=("kerberos_password_spraying",),
        posture="alert",
        level="medium",
        references=(U_4771, U_T1110_003),
        false_positives=(
            "Many accounts failing because of a shared stale password or a time skew that still reports 0x18.",
        ),
        kind="value_count",
        predicates=_PREAUTH_FAIL,
        group_by=("IpAddress",),
        count_field="TargetUserName",
        threshold=5,
        timespan="10m",
        sigma="value_count",
    ),
    _analytic(
        id="ccache_file_create",
        title="File create of a Kerberos ccache name",
        description="Sysmon Event ID 11 TargetFilename contains krb5cc_ or ends with krb5.ccache.",
        technique_ids=("ccache_files",),
        posture="alert",
        level="low",
        references=(U_SYSMON, U_SYSMON_CFG, U_T1558_005, U_DET0024),
        false_positives=("A developer or test file that uses those name fragments.",),
        kind="ccache_or",
        predicates=(),
        sigma="single",
    ),
    _analytic(
        id="forwarded_ticket_visibility",
        title="Service ticket carries the Forwarded flag",
        description=(
            "4769 success with TicketOptions bit 2 set (mask 0x20000000). "
            "Microsoft's example 0x60810010 includes Forwarded. Visibility only."
        ),
        technique_ids=("unconstrained_delegation",),
        posture="visibility",
        level="informational",
        references=(U_4769, U_RFC4120),
        false_positives=("Normal use of a service trusted for delegation.",),
        kind="single",
        predicates=(
            _event(4769),
            _success(),
            Predicate(op="bit_set", field="TicketOptions", mask=flag_mask(FORWARDED_BIT)),
        ),
        sigma="",
    ),
    _analytic(
        id="constrained_transited_services",
        title="Service ticket records transited services",
        description=(
            "4769 TransmittedServices is not empty and is not the placeholder '-'. "
            "Microsoft says this field lists SPNs when constrained Kerberos delegation was used."
        ),
        technique_ids=("constrained_delegation", "s4u"),
        posture="visibility",
        level="informational",
        references=(U_4769,),
        false_positives=("Every authorized constrained-delegation logon.",),
        kind="single",
        predicates=(
            _event(4769),
            _success(),
            Predicate(op="transited_present", field="TransmittedServices"),
        ),
        sigma="",
    ),
    _analytic(
        id="s4u_logon_transited",
        title="Logon records S4U transited services",
        description=(
            "4624 TransmittedServices is populated. Microsoft says that happens when the "
            "logon resulted from S4U. Visibility only."
        ),
        technique_ids=("s4u",),
        posture="visibility",
        level="informational",
        references=(U_4624,),
        false_positives=("A front-end service performing S4U for a real user.",),
        kind="single",
        predicates=(_event(4624), Predicate(op="transited_present", field="TransmittedServices")),
        sigma="",
    ),
)

FIELD_NOTES: tuple[FieldNote, ...] = (
    FieldNote(
        4768,
        "Status",
        "Result Code",
        "Hex result of the TGT issue. 0x0 is KDC_ERR_NONE. 4768 is not emitted for 0x10 or 0x18; 4771 is.",
        U_4768,
    ),
    FieldNote(
        4768,
        "TicketEncryptionType",
        "Ticket Encryption Type",
        "Encryption type of the issued TGT. Table 4: 0x11 and 0x12 are AES; 0x17 is RC4-HMAC; 0x18 is RC4-HMAC-EXP.",
        U_4768,
    ),
    FieldNote(
        4768,
        "PreAuthType",
        "Pre-Authentication Type",
        "0 is logon without preauthentication. 2 is PA-ENC-TIMESTAMP.",
        U_4768,
    ),
    FieldNote(4768, "ServiceName", "Service Name", "Typically krbtgt for a TGT request.", U_4768),
    FieldNote(
        4768,
        "TicketOptions",
        "Ticket Options",
        "Kerberos flag bit mask. 0x40810010 is Forwardable, Renewable, Canonicalize, Renewable-ok.",
        U_4768,
    ),
    FieldNote(
        4768,
        "IpAddress",
        "Client Address",
        "Address of the TGT request. IPv4 may be logged as ::ffff:address.",
        U_4768,
    ),
    FieldNote(
        4768,
        "ResponseTicket",
        "Response ticket hash",
        "Hash of the TGT returned to the client. Present on the version-2 event.",
        U_4768,
    ),
    FieldNote(
        4768,
        "AccountAvailableKeys",
        "Available Keys",
        "Keys stored for the account. AES appears after a password rotation at domain functional level 2008 or higher.",
        U_4768,
    ),
    FieldNote(
        4769,
        "Status",
        "Failure Code",
        "XML name Status. 0x0 is success. 0x20 is an expired service ticket and is informational. 0xD can mean the SPN is not in the allowed-to-delegate-to list.",
        U_4769,
    ),
    FieldNote(
        4769,
        "TicketEncryptionType",
        "Ticket Encryption Type",
        "Same Table 4 values as 4768. Microsoft says to monitor values other than 0x11 and 0x12, and specifically DES 0x1 and 0x3.",
        U_4769,
    ),
    FieldNote(
        4769,
        "ServiceName",
        "Service Name",
        "Account or computer the service ticket was requested for. Computer names end with $.",
        U_4769,
    ),
    FieldNote(
        4769,
        "TargetUserName",
        "Account Name",
        "Implicit UPN, samAccountName@domain. A computer account ends with $ before the @.",
        U_4769,
    ),
    FieldNote(
        4769,
        "RequestTicketHash",
        "Request ticket hash",
        "Hash of the ticket the client sent. For a TGS request this is the presented TGT.",
        U_4769,
    ),
    FieldNote(
        4769,
        "ServiceAvailableKeys",
        "Available Keys",
        "Keys stored for the service account the ticket was issued to.",
        U_4769,
    ),
    FieldNote(
        4769,
        "TransmittedServices",
        "Transited Services",
        "SPNs requested when constrained Kerberos delegation was used. The sample value for 'none' is '-'.",
        U_4769,
    ),
    FieldNote(
        4769,
        "LogonGuid",
        "Logon GUID",
        "Correlates with 4624 and 4648 on the target computer. All zeros means it was not captured.",
        U_4769,
    ),
    FieldNote(
        4770,
        "TicketEncryptionType",
        "Ticket Encryption Type",
        "Encryption type of the renewed ticket. Microsoft's monitoring note says the event is typically informational.",
        U_4770,
    ),
    FieldNote(
        4771,
        "Status",
        "Failure Code",
        "0x18 is KDC_ERR_PREAUTH_FAILED, the wrong password. The event is not generated when preauthentication is disabled.",
        U_4771,
    ),
    FieldNote(4771, "PreAuthType", "Pre-Authentication Type", "Same type table as 4768.", U_4771),
    FieldNote(
        4624,
        "LogonType",
        "Logon Type",
        "3 is Network. 9 is NewCredentials and is not alerted on by itself.",
        U_4624,
    ),
    FieldNote(
        4624,
        "AuthenticationPackageName",
        "Authentication Package",
        "Kerberos, NTLM, or Negotiate. Negotiate selects Kerberos unless it cannot.",
        U_4624,
    ),
    FieldNote(
        4624,
        "KeyLength",
        "Key Length",
        "Always 0 when the package is Kerberos, and also 0 when Negotiate selected Kerberos.",
        U_4624,
    ),
    FieldNote(
        4624,
        "LogonGuid",
        "Logon GUID",
        "Same correlation value as 4769. All zeros means it was not captured.",
        U_4624,
    ),
    FieldNote(
        4624,
        "TransmittedServices",
        "Transited Services",
        "Populated when the logon resulted from S4U.",
        U_4624,
    ),
    FieldNote(
        5136,
        "AttributeLDAPDisplayName",
        "LDAP Display Name",
        "Attribute that changed. Monitor this field for a specific attribute.",
        U_5136,
    ),
    FieldNote(
        5136,
        "AttributeValue",
        "Value",
        "Value added or deleted. userAccountControl is an integer.",
        U_5136,
    ),
    FieldNote(
        5136,
        "OperationType",
        "Operation Type",
        "%%14674 is Value Added. %%14675 is Value Deleted.",
        U_5136,
    ),
    FieldNote(5136, "ObjectDN", "DN", "Distinguished name of the object that changed.", U_5136),
    FieldNote(
        11,
        "TargetFilename",
        "TargetFilename",
        "Sysmon FileCreate filter field. Event ID 11 records a file create or overwrite.",
        U_SYSMON_CFG,
    ),
)

ENCRYPTION_TYPES: tuple[NamedValue, ...] = (
    NamedValue(
        "0x1",
        "DES-CBC-CRC",
        "Etype 1. Disabled by default since Windows 7 and Windows Server 2008 R2.",
        U_4768,
    ),
    NamedValue(
        "0x3",
        "DES-CBC-MD5",
        "Etype 3. Disabled by default since Windows 7 and Windows Server 2008 R2.",
        U_4768,
    ),
    NamedValue(
        "0x11",
        "AES128-CTS-HMAC-SHA1-96",
        "Etype 17. Expected AES type from Windows Vista and Windows Server 2008.",
        U_4768,
    ),
    NamedValue(
        "0x12",
        "AES256-CTS-HMAC-SHA1-96",
        "Etype 18. Expected AES type from Windows Vista and Windows Server 2008.",
        U_4768,
    ),
    NamedValue(
        "0x17",
        "RC4-HMAC",
        "Etype 23 in MS-KILE (RC4-HMAC). Event Table 4 name is RC4-HMAC. The advertised-etypes hex column that prints 23 as 0x18 is not used.",
        U_KILE,
    ),
    NamedValue(
        "0x18",
        "RC4-HMAC-EXP",
        "Export-grade RC4 in event Table 4. Not treated as etype 23.",
        U_4768,
    ),
    NamedValue(
        "0xFFFFFFFF",
        "failure placeholder",
        "Shown on audit-failure events. Not a negotiated algorithm.",
        U_4768,
    ),
)

STATUS_CODES: tuple[NamedValue, ...] = (
    NamedValue("0x0", "KDC_ERR_NONE", "No error. Success on 4768 and 4769.", U_4768),
    NamedValue(
        "0x6",
        "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        "Client not found. Microsoft says repeated 4768 0x6 can indicate account enumeration. Not a separate analytic here.",
        U_4768,
    ),
    NamedValue(
        "0xD",
        "KDC_ERR_BADOPTION",
        "On 4769, the SPN is not in the account's allowed-to-delegate-to list, or the TGT is about to expire.",
        U_4769,
    ),
    NamedValue(
        "0x12",
        "KDC_ERR_CLIENT_REVOKED",
        "Account disabled, expired, or locked. Not the wrong-password analytic.",
        U_4771,
    ),
    NamedValue(
        "0x18", "KDC_ERR_PREAUTH_FAILED", "Wrong password. Emitted on 4771, not on 4768.", U_4771
    ),
    NamedValue(
        "0x19",
        "KDC_ERR_PREAUTH_REQUIRED",
        "Additional preauthentication required. Common with clients that omit preauthentication on the first AS-REQ.",
        U_4768,
    ),
    NamedValue(
        "0x20",
        "KRB_AP_ERR_TKT_EXPIRED",
        "Service ticket expired. Microsoft says these 4769 failures have little security relevance.",
        U_4769,
    ),
    NamedValue("0x25", "KRB_AP_ERR_SKEW", "Clock skew too great.", U_4771),
)

TICKET_FLAGS: tuple[NamedValue, ...] = (
    NamedValue(
        "bit 1 / 0x40000000", "Forwardable", "Part of Microsoft's example 0x40810010.", U_4769
    ),
    NamedValue(
        "bit 2 / 0x20000000",
        "Forwarded",
        "Set in Microsoft's example 0x60810010. A TGT was forwarded or the ticket was issued from a forwarded TGT.",
        U_4769,
    ),
    NamedValue("bit 8 / 0x00800000", "Renewable", "Part of 0x40810010.", U_4769),
    NamedValue(
        "bit 13",
        "Ok-as-delegate",
        "KDC sets this when the service account is trusted for delegation. Not an alert by itself.",
        U_4769,
    ),
    NamedValue("bit 15 / 0x00010000", "Name-canonicalize", "Part of 0x40810010.", U_4769),
    NamedValue("bit 27 / 0x10", "Renewable-ok", "Part of 0x40810010.", U_4769),
    NamedValue(
        "bit 28 / 0x8",
        "Enc-tkt-in-skey",
        "RFC 4120 ENC-TKT-IN-SKEY. User-to-user: encrypt the issued ticket in the additional TGT's session key.",
        U_RFC4120,
    ),
)

OVERLAP_NOTES: tuple[tuple[str, str, str], ...] = (
    (
        "SigmaHQ",
        U_SIGMA_KERB,
        "Overlap reviewed; no rule text reused.",
    ),
    (
        "SigmaHQ RC4 rule",
        U_SIGMA_RC4,
        "Overlap reviewed; no rule text reused.",
    ),
    (
        "OTRF OSSEM-DD",
        U_OSSEM_4769,
        "OSSEM-DD documents 4769 field names and types. This project is not a field dictionary and does not vendor that file. The added surface is the technique linkage, the auditpol gap check, and the closed-loop labelled evaluation.",
    ),
    (
        "Sigma correlation specification",
        U_SIGMA_CORR,
        "Count analytics are emitted as Sigma correlation rules (value_count or event_count). Absence joins, bitwise tests, and field-to-field comparisons are not Sigma and are not labelled as Sigma.",
    ),
)

AUDIT_EVENT_NOTES: tuple[tuple[str, str], ...] = (
    (
        "4768, 4771, 4772",
        "Kerberos Authentication Service. The Windows Server advanced-audit article lists these three events. 4772 is 'A Kerberos authentication ticket request failed'. This map does not invent 4772 fields.",
    ),
    (
        "4769, 4770",
        "Kerberos Service Ticket Operations, per the Windows Server advanced-audit article. 4770 is a renewal and Microsoft says it is typically informational, so it has no analytic. 4769 already carries failure in Status.",
    ),
    (
        "4624, 4648",
        "Logon subcategory on the computer that was accessed. 4648 is explicit credentials and is routine, including scheduled tasks. It is not an analytic.",
    ),
    (
        "5136",
        "Directory Service Changes. A write SACL on the attribute is also required. auditpol does not export SACLs, so a covered subcategory can still produce no 5136.",
    ),
)


def analytics_by_id() -> dict[str, Analytic]:
    return {analytic.id: analytic for analytic in ANALYTICS}


def technique_by_id() -> dict[str, Technique]:
    return {technique.id: technique for technique in TECHNIQUES}


def subcategory_by_id() -> dict[str, AuditSubcategory]:
    return {item.id: item for item in SUBCATEGORIES}
