# Analytics

Posture `alert` is in the default score. `visibility` is printed by the engine and is not part of the false-positive count. `optional` stays off unless a caller asks for that posture. Sigma "no" means the check stays in the evaluator. Thresholds are local choices stored in the catalog.

| Id | Posture | Sigma | What has to be true |
| --- | --- | --- | --- |
| `kerberoasting_rc4_downgrade_burst` | alert | value_count | 4769 success, etype `0x17` or `0x18`, `ServiceAvailableKeys` contains AES, not krbtgt, not a computer, three distinct `ServiceName` values for one `IpAddress` in 5 minutes. |
| `asrep_preauth_not_used` | alert | single | 4768 success, `PreAuthType` 0, `ServiceName` exactly `krbtgt`. Any encryption type. |
| `asrep_preauth_flag_added` | alert | no | 5136 Value Added on `userAccountControl` with bit `0x400000`, DN not in `OU=Domain Controllers`. |
| `tgt_not_issued_in_case` | alert | no | 4769 success, not krbtgt, `RequestTicketHash` present, no 4768 `ResponseTicket` in the case equals it. Golden and diamond share this. |
| `silver_without_service_ticket` | alert | no | 4624 type 3, Kerberos or Negotiate with `KeyLength` 0, non-zero `LogonGuid`, no 4769 with that GUID. |
| `u2u_ticket_to_self` | alert | no | 4769 success, TicketOptions bit 28 set, `ServiceName` equals the caller's account. |
| `rc4_tgt_with_aes_keys` | alert | single | 4768 success, `PreAuthType` 2, service `krbtgt`, etype `0x17` or `0x18`, `AccountAvailableKeys` contains AES, caller is not a computer. |
| `pass_the_ticket_address_change` | optional | no | 4769 hash matches a 4768 hash and the client addresses differ after stripping `::ffff:`. |
| `unconstrained_delegation_flag` | alert | no | 5136 Value Added on `userAccountControl` with bit `0x80000`, outside `OU=Domain Controllers`. |
| `protocol_transition_flag` | alert | no | 5136 Value Added on `userAccountControl` with bit `0x1000000`, outside that OU. Counts for constrained delegation and S4U. |
| `constrained_delegation_spn_write` | alert | single | 5136 Value Added for `msDS-AllowedToDelegateTo`. |
| `rbcd_acl_write` | alert | single | 5136 Value Added for `msDS-AllowedToActOnBehalfOfOtherIdentity`. |
| `des_ticket_issued` | alert | single | 4768 or 4769 success with etype `0x1` or `0x3`. No ATT&CK id. |
| `kerberos_password_guessing` | alert | event_count | Five or more 4771 events with `Status` `0x18`, same `TargetUserName` and `IpAddress`, in 10 minutes. |
| `kerberos_password_spraying` | alert | value_count | 4771 `Status` `0x18` for five distinct accounts from one `IpAddress` in 10 minutes. |
| `ccache_file_create` | alert | single | Sysmon Event ID 11, `TargetFilename` contains `krb5cc_` or ends with `krb5.ccache`. |
| `forwarded_ticket_visibility` | visibility | no | 4769 success with TicketOptions bit 2 set. |
| `constrained_transited_services` | visibility | no | 4769 `TransmittedServices` is present and is not `-`. |
| `s4u_logon_transited` | visibility | no | 4624 `TransmittedServices` is present and is not `-`. |

Citations, audit GUIDs, and status codes are in [the coverage matrix](../coverage-matrix.md) and [data/telemetry_map.json](../../data/telemetry_map.json).

Overlap with the SigmaHQ Kerberoasting and RC4 rules was reviewed. No rule text is reused. [Kerberoasting rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml). [RC4 rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml).

Ticket-option bits are numbered from the high bit. Microsoft's example `0x40810010` is bits 1, 8, 15, and 27. Forwarded is bit 2, mask `0x20000000`. ENC-TKT-IN-SKEY is bit 28, mask `0x8`.

Analytics that read `ResponseTicket`, `RequestTicketHash`, `AccountAvailableKeys`, or `ServiceAvailableKeys` stay quiet when the event omits that field. Logon Type 9 (NewCredentials) is documented on 4624 and is not an alert. Offline password guessing has no Kerberos event. Diamond tickets, sapphire tickets, unconstrained delegation, constrained delegation, and S4U have no ATT&CK sub-technique of their own in this catalog. Resource-based constrained delegation is linked from a T1098 procedure example only.
