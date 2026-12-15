# kerberos-telemetry-map

[![CI](https://github.com/vivekasokan-sec/kerberos-telemetry-map/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/kerberos-telemetry-map/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Maps [Kerberos](docs/explained/kerberos-events.md) techniques to Windows Security events, [audit-policy](docs/explained/audit-policy.md) gaps, and original [Sigma](docs/explained/sigma.md) analytics.

Authorized use only. Run it on audit exports, detection content, and logs from systems or code you own or are explicitly authorized to assess. It reads local files. It does not scan a network and it does not change directory settings.

## The problem

On 8 November 2022 Microsoft published [CVE-2022-37966](https://support.microsoft.com/en-us/servicing/os/windows/2022/10/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966) ([KB5021131](https://support.microsoft.com/en-us/servicing/os/windows/2022/10/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966)). Those updates changed the default ticket encryption from RC4 to AES, because an RC4 service ticket ([encryption type](docs/explained/encryption-types.md) `0x17` on events 4768 and 4769) can be guessed offline. Microsoft's guide is [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos).

## Why it matters now

On 13 January 2026 Microsoft published [KB5073381](https://support.microsoft.com/en-us/servicing/os/windows/2025/11/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2) for CVE-2026-20833. Updates on and after that date add System-log audit events when a domain controller is asked for an RC4 service ticket for an account with no explicit encryption-type setting. Updates on and after 14 April 2026 change the KDC default for those accounts to AES-SHA1 (`0x18`). Updates in or after July 2026 remove the temporary rollback. Teams have to find which accounts still depend on RC4, and confirm the domain controller is logging the Security events that show it, before enforcement. This map does not read those new System-log events.

## The gap

A detection rule does nothing when the domain controller is not writing the event. Failure auditing left off for Kerberos Authentication Service means 4771 is missing. Directory Service Changes can look enabled in an `auditpol` export while 5136 is still absent, because the attribute also needs a write SACL. [How the audit check works](docs/explained/audit-policy.md).

## Where this fits

Published detection rules answer whether a log line matches a technique. This tool asks a different question: whether the events and fields those rules need are present, and whether an audit-policy export still has the switch off. It complements a rule set. It lists the event ids and fields for each technique, checks the export, and scores original analytics on events you already have. It reads local files only. [How it works](docs/explained/how-it-works.md).

## Findings

Labelled samples in `samples/cases.json`, scored 15 December 2026:

- Detection: 20/20 = 1.00000
- False positives: 7/32 = 0.21875
- Blind-spot hits: 0/7 = 0.00000

The 20/20 result is the shape of the synthetic samples. The full block is in [Known limits](#known-limits).

![Labelled sample score on the viveka.lab prompt](docs/demo/evaluate.gif)

Excerpt from [docs/sample-output/evaluate.txt](docs/sample-output/evaluate.txt) (synthetic):

```text
Operator: Vivek A
Prompt: viveka@viveka-lab:~$
Domain: viveka.lab (NetBIOS VIVEKA)
```

Vivek A built a 3-machine lab: `VIVEKA-DC`, `VIVEKA-FTS`, and `VIVEKA-CL1`, on DNS `viveka.lab`. Samba does not emit Windows Security events, so the numbers above are from the synthetic file. Rebuild steps are in [docs/lab-setup.md](docs/lab-setup.md). The run log is in [VALIDATION.md](VALIDATION.md).

Eight pinned public captures were scored the same day. Each file is one case. Alerts below are the analytic id, or none.

| Id | Events | Relevant event ids | Alerts |
| --- | --- | --- | --- |
| `evtx-attack-samples-password-spray` | 12 | 4768=9, 4771=2 | none |
| `evtx-attack-samples-dcsync` | 3 | 4662=3 | none |
| `evtx-attack-samples-spn-add` | 55 | 4662=14, 5136=22 | none |
| `evtx-attack-samples-dcsync-acl` | 28 | 4662=9, 5136=18 | none |
| `otrf-purplesharp-playbook-i` | 25993 | 11=629, 4624=49, 4625=7, 4769=17 | `silver_without_service_ticket` |
| `otrf-empire-dcsync` | 8465 | 11=5, 4624=8, 4662=3, 4769=1 | `silver_without_service_ticket` |
| `otrf-empire-over-pass-the-hash` | 10271 | 11=10, 4624=8 | `silver_without_service_ticket` |
| `otrf-empire-rubeus-asktgt` | 1179 | 11=10, 4624=7, 4768=1 | `silver_without_service_ticket` |

`otrf-purplesharp-playbook-i` also matched the visibility analytic `forwarded_ticket_visibility`. No optional analytic fired. The reason for each miss is in [VALIDATION.md](VALIDATION.md). Questions about a miss are in the [FAQ](docs/faq.md).

## Quick start

Python 3.11 or newer. Confirmed here with Python 3.12.3. Type these from the repository folder. If a command fails, see [troubleshooting](docs/troubleshooting.md). Exit codes are in [how it works](docs/explained/how-it-works.md).

1. Check the interpreter.

   ```bash
   python3 --version
   ```

   Expected: `Python 3.12.3` (or any 3.11+).

2. Create a virtual environment and install the package, the test tools, and the EVTX reader.

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   python3 -m pip install -e ".[dev,validate]"
   ```

   Expected: the last line says `Successfully installed` and includes `kerberos-telemetry-map`.

3. Confirm the command.

   ```bash
   python3 -m kerberos_telemetry_map --version
   ```

   Expected: `kerberos-telemetry-map 0.1.0`.

4. Score the labelled samples. The samples are synthetic events for `viveka.lab`.

   ```bash
   python3 -m kerberos_telemetry_map evaluate --samples samples/cases.json
   ```

   Expected: `Detection rate: 20/20 = 1.00000` and `False-positive rate: 7/32 = 0.21875`. Exit code 0. Read the seven false-positive ids in [false positives](docs/explained/false-positives.md).

5. Check a policy that left service-ticket failure auditing off.

   ```bash
   python3 -m kerberos_telemetry_map audit-gaps --policy samples/auditpol/gaps.txt
   ```

   Expected (middle of the report):

   ```text
   overpass_the_hash: covered
   kerberos_password_guessing: gap
     domain_controller / Account Logon / Kerberos Authentication Service: Failure auditing required (4771 is a failure audit under Kerberos Authentication Service); found success.
   ccache_files: not applicable (No Windows advanced-audit subcategory feeds this technique.)
   ```

   Exit code 1. The same command on `samples/auditpol/full.txt` prints `covered` for every Windows technique and exits 0.

## Problem background (references)

- Microsoft, KB5021131, Kerberos changes related to CVE-2022-37966 (RC4 default change). https://support.microsoft.com/en-us/servicing/os/windows/2022/10/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966
- Microsoft Learn, "Detect and remediate RC4 usage in Kerberos". https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos
- Microsoft Learn, event 4769, a Kerberos service ticket was requested. https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769
- RFC 4120, The Kerberos Network Authentication Service (V5). https://www.rfc-editor.org/rfc/rfc4120
- MITRE ATT&CK, Kerberoasting (T1558.003). https://attack.mitre.org/techniques/T1558/003/

## Our approach

Maps Kerberos events and fields to the techniques they can evidence, checks your Windows audit policy for gaps from an auditpol export, and emits original Sigma-format analytics that are scored against labelled cases.

## Third-party components and data

- MITRE ATT&CK technique ids and names in `data/telemetry_map.json` and the docs, used under the ATT&CK Terms of Use ([NOTICE](NOTICE), [THIRD_PARTY.md](THIRD_PARTY.md)).
- python-evtx, Apache-2.0 (optional `validate` extra). No runtime dependencies.

## Related open-source tools

[SigmaHQ](https://github.com/SigmaHQ/sigma) publishes an open rule collection under the Detection Rule License 1.1. No SigmaHQ rule text is included here.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

<!-- metrics:begin -->
Labelled sample score. Default posture is alert. Visibility and optional analytics are excluded.

- Positives: 20
- Detected: 20
- Detection rate: 20/20 = 1.00000
- Benign: 32
- False positives: 7
- False-positive rate: 7/32 = 0.21875
- Blind spots: 7
- Blind-spot hits: 0
- Blind-spot hit rate: 0/7 = 0.00000

False-positive case ids:
- fp_authorized_asrep
- fp_authorized_rbcd
- fp_authorized_constrained
- fp_collection_gap_tgt
- fp_collection_gap_logon
- fp_authorized_protocol_transition
- fp_authorized_no_preauth_flag

Reproduce:

    python -m kerberos_telemetry_map evaluate --samples samples/cases.json
<!-- metrics:end -->

The RC4-downgrade and TGT-hash analytics did not fire on any pinned public capture. The silver-ticket check fired on all four OTRF host exports, because a Kerberos network logon was present and the matching 4769 was not in the same file. The reason for each miss is in [VALIDATION.md](VALIDATION.md).

`make verify` reruns lint, types, tests, the sample score, and the public-dataset check. CI runs [CodeQL](docs/explained/sarif.md).

## Where to go next

- [Changelog](CHANGELOG.md)
- [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md)
- [Roadmap](ROADMAP.md)
- [Security](SECURITY.md)
- [FAQ](docs/faq.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Analytics](docs/explained/analytics.md)
- [Coverage matrix](docs/coverage-matrix.md)

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

Author: Vivek Asokan. License: Apache-2.0.
