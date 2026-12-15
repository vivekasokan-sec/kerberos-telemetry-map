# What is a false positive?

A false positive here is a labelled benign case in which an alert analytic still fired. The measured rate on the synthetic file is 7 benign cases out of 32, which is 0.21875.

The seven ids:

| Case | Why the alert fired |
| --- | --- |
| `fp_authorized_asrep` | 4768 success with `PreAuthType` 0. An account that is allowed to skip preauthentication looks the same as an unexpected one. |
| `fp_authorized_rbcd` | 5136 Value Added on `msDS-AllowedToActOnBehalfOfOtherIdentity`. An administrator write is the same event. |
| `fp_authorized_constrained` | 5136 Value Added on `msDS-AllowedToDelegateTo`. Same limit. |
| `fp_collection_gap_tgt` | A 4769 ticket hash with no 4768 in the case. A missing domain controller looks like a forged TGT. |
| `fp_collection_gap_logon` | A 4624 Kerberos network logon with no 4769 that carries the same `LogonGuid`. |
| `fp_authorized_protocol_transition` | 5136 sets the protocol-transition bit `0x1000000`. |
| `fp_authorized_no_preauth_flag` | 5136 sets the "do not require preauthentication" bit `0x400000`. |

Twenty-five other benign cases do not fire an alert. Visibility analytics (the Forwarded flag, transited services) are reported and are not counted in the 7.

## A simple example

On the OTRF host exports scored in [VALIDATION.md](../../VALIDATION.md), `silver_without_service_ticket` fired on every file that contained a Kerberos type-3 logon. Those datasets are labelled as Kerberoasting, directory replication, or overpass-the-hash. The silver alert is a false positive against those labels: the 4769 that would explain the logon was not in the file.

## Why it matters

The 20/20 detection rate is the positive shapes firing. It is not a promise about a production domain. Absence checks need the peer event in the same case. Directory writes need a list of expected administrators before they are safe to page on.
