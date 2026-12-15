# Kerberos events

Kerberos is the protocol a Windows domain uses to hand out tickets. A ticket is a short-lived proof that a domain controller already checked an account. Windows writes a Security event when a ticket is issued, when a ticket is used, and when preauthentication fails.

| Event | Plain meaning | Where it is written |
| --- | --- | --- |
| 4768 | A ticket-granting ticket was requested. | Domain controller |
| 4769 | A service ticket was requested. | Domain controller |
| 4770 | A service ticket was renewed. Recorded, no analytic. | Domain controller |
| 4771 | Preauthentication failed. | Domain controller |
| 4624 | A logon succeeded. Type 3 is a network logon. | The computer that was accessed |
| 5136 | A directory attribute was added or changed. | Domain controller |
| 11 | Sysmon saw a file created. Used only for ccache filenames. | The computer that created the file |

Event 4772 is named in the Kerberos Authentication Service subcategory. This map does not invent fields for it.

## A simple example

A synthetic 4769 from `VIVEKA-DC.viveka.lab` looks like this. The hash is a placeholder.

```json
{
  "EventID": 4769,
  "Computer": "VIVEKA-DC.viveka.lab",
  "EventData": {
    "TargetUserName": "viveka.admin@viveka.lab",
    "ServiceName": "HTTP/VIVEKA-FTS.viveka.lab",
    "TicketEncryptionType": "0x17",
    "Status": "0x0",
    "IpAddress": "203.0.113.10"
  }
}
```

`Status` is the XML name. Event Viewer sometimes labels the same field Failure Code. `0x0` means the ticket was issued.

## Why it matters

4769 is written on the domain controller. A workstation log of the same minute can show the 4624 and still have no 4769. The silver-ticket analytic then sees a Kerberos network logon with no matching service ticket. That is a collection gap, and it is why the public host exports in [VALIDATION.md](../../VALIDATION.md) fire `silver_without_service_ticket`.
