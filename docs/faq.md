# FAQ

## Does 20/20 mean the detections work in production?

It means the labelled shapes in `samples/cases.json` fire. The positives were built in the shape each alert selects. A production domain needs its own baseline. The false-positive rate on that same file is 7/32 = 0.21875. See [false positives](explained/false-positives.md).

## Why did the public Kerberoasting log not alert?

The OTRF playbook export has five RC4 service tickets for user services from one address, and `ServiceAvailableKeys` is missing on every event. The analytic requires that field, so it does not fire. Details are in [VALIDATION.md](../VALIDATION.md).

## Why did a Kerberoasting file alert on a silver ticket?

`silver_without_service_ticket` fires when a 4624 type-3 Kerberos logon has a real `LogonGuid` and no 4769 in the same case carries that GUID. A workstation export, or a domain-controller export that does not contain the matching 4769, looks the same as a silver ticket. That alert is a false positive against the dataset label.

## Where are the golden-ticket and AS-REP captures?

The pinned EVTX-ATTACK-SAMPLES tree and the OTRF credential-access and lateral-movement host directories that were listed have no file named for a golden ticket, a silver ticket, or AS-REP roasting. Those behaviours were not given a public score. The synthetic cases still cover them.

## Can I point this at a live domain controller?

The tool reads a file you pass it. It does not connect to LDAP, Kerberos, or a SIEM. Copy an `auditpol` export or an event file to the machine where you run the command.

## What is `0x18`?

In event Table 4, `0x18` is RC4-HMAC-EXP. RC4-HMAC, etype 23, is `0x17`. A Windows status of `0x00000018` is the number 24, which is the preauthentication failure code, and it is a different field from the encryption type. See [encryption types](explained/encryption-types.md).

## Why is Directory Service Changes "covered" and 5136 still missing?

`auditpol` shows the subcategory. The attribute also needs a write SACL. The export cannot show that SACL. The gap text on 5136 says so.

## Who is the lab named for?

The lab operator is Vivek A. The shell prompt in the demo is `viveka@viveka-lab:~$`. The domain is `viveka.lab`. The repository handle `vivekasokan-sec` is the author account and stays as it is.

## Are the sample hosts real?

`VIVEKA-DC`, `VIVEKA-FTS`, and `VIVEKA-CL1` ran as containers. The other `VIVEKA-*` names in `samples/cases.json` are synthetic. Addresses in the samples are documentation ranges (`203.0.113.0/24` and the other TEST-NET ranges). Ticket hashes in the samples are placeholders.

## What does `make verify` run?

Lint, format, type check, tests, `generate --check`, the sample score compared with the README block, and `validate-public --check`. The last command downloads the pinned public files on a cold cache.
