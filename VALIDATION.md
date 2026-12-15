# Validation

Date of this run: 15 December 2026.

## Test lab

I built a 3-machine lab: `VIVEKA-DC` (domain controller), `VIVEKA-FTS` (file server), and `VIVEKA-CL1` (client). They are Docker containers on one Docker bridge named `viveka-lab`. The domain controller is Samba, not Windows, so the lab writes no Windows Security events. The detection numbers later in this file come from synthetic JSON and from public datasets.

| Name | Role | Image and version | What was configured |
| --- | --- | --- | --- |
| `VIVEKA-DC` | Domain controller | `debian:bookworm-slim`, Debian 12.15, Samba 4.17.12-Debian, Docker 29.1.3. Address observed: `172.18.0.2`. | Samba AD. DNS name `viveka.lab`. NetBIOS `VIVEKA`. Hostname `VIVEKA-DC`. Domain SID observed: `S-1-5-21-4062065353-320311797-1614884496`. Account `viveka.admin` created. `samba` stayed up, including the KDC, LDAP, DNS, and winbind. |
| `VIVEKA-FTS` | File server | Same Debian and Samba versions. Address observed: `172.18.0.3`. | Standalone Samba, workgroup `VIVEKA`, netbios name `VIVEKA-FTS`, guest-readable share `transfer`. File `readme.txt` contains `viveka.lab transfer share. Operator Vivek A.` |
| `VIVEKA-CL1` | Client | Same image, smbclient from Samba 4.17.12-Debian. Address observed: `172.18.0.4`. | No domain join. The client listed shares and read the file. |

`VIVEKA-CL2`, `VIVEKA-CA`, `VIVEKA-WEB`, and `VIVEKA-SQL` appear in the synthetic samples only. They were not started.

```mermaid
flowchart LR
  cl1["VIVEKA-CL1<br/>172.18.0.4<br/>client"]
  dc["VIVEKA-DC<br/>172.18.0.2<br/>Samba AD DC<br/>viveka.lab"]
  fts["VIVEKA-FTS<br/>172.18.0.3<br/>share transfer"]
  cl1 -->|"smbclient -L, sysvol and netlogon"| dc
  cl1 -->|"smbclient, read readme.txt"| fts
```

Observed client output against the file server:

```text
	Sharename       Type      Comment
	---------       ----      -------
	transfer        Disk
	IPC$            IPC       IPC Service (VIVEKA-FTS)
getting file \readme.txt of size 45 as /tmp/readme.txt
viveka.lab transfer share. Operator Vivek A.
```

Observed client output against the domain controller:

```text
Anonymous login successful
	Sharename       Type      Comment
	---------       ----      -------
	sysvol          Disk
	netlogon        Disk
	IPC$            IPC       IPC Service (Samba 4.17.12-Debian)
```

The admin password used at provision time was not written into this repository. Rebuild steps are in [docs/lab-setup.md](docs/lab-setup.md).

## Tool environment

| Item | Value |
| --- | --- |
| Host Python | 3.12.3 |
| Package | kerberos-telemetry-map 0.1.0 |
| pytest | 9.2.0 |
| ruff | 0.17.7 |
| mypy | 2.4.1 |
| python-evtx | 0.8.1 |
| Labelled samples | `samples/cases.json`, domain `viveka.lab` |

Synthetic score, unchanged by the rename to `viveka.lab`:

| Measure | Result |
| --- | --- |
| Detection | 20/20 = 1.00000 |
| False positives | 7/32 = 0.21875 |
| Blind-spot hits | 0/7 = 0.00000 |

Command:

```bash
python3 -m kerberos_telemetry_map evaluate --samples samples/cases.json
```

## Labelled sample score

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

## Public datasets

Files are downloaded at verify time into `.cache/public-datasets/` and checked against the sha256 pins in `src/kerberos_telemetry_map/public_data.py`. They are not committed. EVTX-ATTACK-SAMPLES is GPL-3.0. OTRF Security-Datasets host exports are MIT. Each file is one case. Host names from those files are not copied here.

Pins:

- EVTX-ATTACK-SAMPLES commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` (master on 24 January 2023).
- OTRF Security-Datasets commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` (master on 20 September 2023).

Command:

```bash
python3 -m kerberos_telemetry_map validate-public --check
```

Expected first line when the cache is warm and the score matches:

```text
public dataset score matches validation/public-expected.json
```

The credential-access host directory and the lateral-movement host directory at the OTRF commit have no filename containing golden, silver, or asrep. The EVTX-ATTACK-SAMPLES tree at the pinned commit has a Kerberos password-spray file and directory-replication files. It has no file named as a golden ticket, silver ticket, or AS-REP roasting capture. Those three behaviours were not scored from a public capture because no such file was in the pinned trees that were listed.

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

`otrf-purplesharp-playbook-i` also matched the visibility analytic `forwarded_ticket_visibility`. No optional analytic fired on any file.

### Per-capture notes

`evtx-attack-samples-password-spray`. The file name says 4771. The file holds two 4771 events whose status is `0x00000018` (the same code as `0x18`) and nine 4768 events. Seven of those 4768 events are status `0x6`, which the catalog records as a note and does not alert on. Two 4768 events succeeded with AES (`0x12`) and preauthentication type 2, and they have no `AccountAvailableKeys`. Password guessing alerts at five failures for one account, so two failures stay under the threshold.

`evtx-attack-samples-dcsync` and `otrf-empire-dcsync`. Directory replication shows up as 4662. This map has no 4662 analytic. The OTRF file also has one 4769 and eight 4624 events, and the silver-ticket check fired. That silver hit is a false positive against a dataset labelled as directory replication.

`evtx-attack-samples-spn-add`. Twenty-two 5136 events, all on attribute `versionNumber`. No 4769, and none of the delegation attributes this map watches.

`evtx-attack-samples-dcsync-acl`. Eighteen 5136 events on `nTSecurityDescriptor`. That is an ACL change, not `msDS-AllowedToActOnBehalfOfOtherIdentity`.

`otrf-purplesharp-playbook-i`. Seventeen successful 4769 events. Five of them are RC4 (`0x17`) for services that are not computers and not krbtgt, from one address, inside a few seconds. `ServiceAvailableKeys` is absent on every 4769. The Kerberoasting analytic requires that field, so it does not fire. The silver-ticket check does fire, because Kerberos type-3 logons in the file have no matching 4769 `LogonGuid`. Against a dataset labelled as password spray and Kerberoasting, that silver alert is a false positive.

`otrf-empire-over-pass-the-hash`. The file has no 4768. The RC4 TGT analytic has nothing to score. Eight 4624 events make the silver check fire.

`otrf-empire-rubeus-asktgt`. One 4768: success, preauthentication type 2, service `krbtgt`, encryption type `0x17`, caller is not a computer. `AccountAvailableKeys` is absent, so `rc4_tgt_with_aes_keys` does not fire. The silver check fires on the 4624 events in the same file.

The synthetic rates did not move. Public logs were not used to loosen a threshold.
