# Audit policy

An audit policy is the switch that tells Windows to write a Security event. `auditpol /get /category:*` prints the switch. `auditpol /get /r` prints the same settings as CSV. This tool reads either file. It does not turn the switch on.

Four subcategories matter here:

| Subcategory | GUID | Events |
| --- | --- | --- |
| Kerberos Authentication Service | `{0CCE9242-69AE-11D9-BED3-505054503030}` | 4768, 4771, 4772 |
| Kerberos Service Ticket Operations | `{0CCE9240-69AE-11D9-BED3-505054503030}` | 4769, 4770 |
| Logon | `{0CCE9215-69AE-11D9-BED3-505054503030}` | 4624, 4625, 4648 |
| Directory Service Changes | `{0CCE923C-69AE-11D9-BED3-505054503030}` | 5136 |

Success auditing writes the successful ticket or logon. Failure auditing writes 4771. A subcategory set to Success only still leaves password-guessing dark.

## A simple example

```bash
python3 -m kerberos_telemetry_map audit-gaps --policy samples/auditpol/gaps.txt
echo "exit=$?"
```

Expected: `kerberos_password_guessing: gap` and `exit=1`.

```bash
python3 -m kerberos_telemetry_map audit-gaps --policy samples/auditpol/full.txt
echo "exit=$?"
```

Expected: every Windows technique says `covered`, and `exit=0`. `ccache_files` says `not applicable` because the filename check is Sysmon, not a Windows Security subcategory.

## Why it matters

Directory Service Changes can be Success and the 5136 event can still be missing. The attribute also needs a write SACL. `auditpol` cannot show that SACL, and the tool says so on the 5136 techniques.
