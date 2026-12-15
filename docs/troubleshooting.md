# Troubleshooting

## `audit-gaps` exits 2

The file is not an `auditpol /get /category:*` text export or the CSV from `auditpol /get /r`. A settings word the parser does not know also exits 2.

```bash
python3 -m kerberos_telemetry_map audit-gaps --policy samples/auditpol/gaps.txt; echo "exit=$?"
```

Expected: `exit=1` and at least one line ending in `: gap`.

```bash
python3 -m kerberos_telemetry_map audit-gaps --policy tests/fixtures/auditpol_garbage.txt; echo "exit=$?"
```

Expected: `error:` on stderr and `exit=2`.

## `evaluate` exits 2

The JSON must be an object with a `cases` array. Each case needs string fields `id`, `label`, `technique`, and `summary`. A number in `id` is rejected. Labels are `positive`, `benign`, and `blind_spot`.

## `generate --check` exits 1

A generated file was edited, or the catalog changed and the files were not rewritten.

```bash
python3 -m kerberos_telemetry_map generate
python3 -m kerberos_telemetry_map generate --check
```

Expected: `all artifacts match` and the current directory.

## `validate-public` says the score differs

The committed aggregate is `validation/public-expected.json`. A difference means an analytic result changed or a download did not match the pin. The command prints counts and analytic ids. It does not print host names from the datasets.

A hash mismatch is `sha256 ... does not match the pin`. Delete that one file under `.cache/public-datasets/` and run the command again. The URL includes the commit, so a mismatch means the pin or the URL is wrong.

`Reading EVTX needs the validate extra` means python-evtx is not installed:

```bash
python3 -m pip install -e ".[validate]"
```

Expected package: `python-evtx` 0.8.1.

## README score check fails

`make verify` writes the evaluate output to `/tmp/ktm-score.txt` and requires that text inside `README.md`. If you change a threshold, update the measured block from the new evaluate output. The markers `<!-- metrics:begin -->` and `<!-- metrics:end -->` stay around that block.

## Samba provision returns access denied

```text
set_nt_acl_no_snum: fset_nt_acl returned NT_STATUS_ACCESS_DENIED.
```

Start `viveka-dc` with `--privileged` and remove `/etc/samba/smb.conf` before `samba-tool domain provision`. The stock Debian config says `server role = standalone server`, and provision refuses to overwrite that role until the file is gone.

## Samba starts and immediately becomes a zombie

The log line is:

```text
/usr/sbin/winbindd: Failed to exec child - No such file or directory
winbindd daemon died with exit status 255
```

The image in `lab/Dockerfile` installs the `winbind` package. Rebuild the image. `command -v winbindd` inside the container should print `/usr/sbin/winbindd`.

## The client cannot open port 445

`smbclient` prints `NT_STATUS_IO_TIMEOUT`. On this host the legacy firewall was the cause:

```text
iptables-legacy -P FORWARD DROP
```

The host could open the container address, and another container could not. The rule that fixed this run is in [lab setup](lab-setup.md). After the rule, a connect to `172.18.0.3` port 445 from `viveka-cl1` printed `445 open`.

## Docker build of the tool image fails on a hash

`pip install --require-hashes` refuses a wheel whose hash is not in `requirements.lock`. Regenerate the lock with `pip-compile --allow-unsafe --generate-hashes` from `requirements.in`, and keep the setuptools pin. pytest stays at 9.2.0.
