# Sigma

Sigma is a YAML format for a detection rule that several SIEMs can convert. This repository writes original Sigma under `sigma/rules/` for the analytics that Sigma can express exactly.

A count such as "five accounts" or "three service names" is a Sigma correlation rule (`value_count` or `event_count`), with a group-by and a timespan. The rule id is a UUID version 5 of the analytic id under `https://github.com/vivekasokan-sec/kerberos-telemetry-map/`. Author is Vivek Asokan. Tags are attached only for ATT&CK ids checked against the ATT&CK site.

## A simple example

`sigma/rules/des_ticket_issued.yml` selects a successful 4768 or 4769 whose encryption type is `0x1` or `0x3`. DES has no ATT&CK id in this catalog, so the tag is `detection.kerberos.weak_encryption`.

These checks stay in the evaluator and are not written as Sigma:

- a hash on 4769 that no 4768 in the same case issued
- a 4624 whose `LogonGuid` matches no 4769
- a bit set inside `TicketOptions` or `userAccountControl`
- a service name that must equal the calling account

## Why it matters

Overlap with the SigmaHQ Kerberoasting and RC4 rules was reviewed. No rule text is reused. [Kerberoasting rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml). [RC4 rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_rc4_kerberos.yml). Each file under `sigma/rules/` carries `license: Apache-2.0`.
