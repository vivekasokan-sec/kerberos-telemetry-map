# Encryption types

`TicketEncryptionType` says which cipher protected the ticket. The hex values used here are Microsoft's event Table 4 and MS-KILE.

| Value | Cipher |
| --- | --- |
| `0x1` | DES-CBC-CRC |
| `0x3` | DES-CBC-MD5 |
| `0x11` | AES128-CTS-HMAC-SHA1-96 |
| `0x12` | AES256-CTS-HMAC-SHA1-96 |
| `0x17` | RC4-HMAC (etype 23) |
| `0x18` | RC4-HMAC-EXP |
| `0xFFFFFFFF` | Failure placeholder. No ticket was issued. |

## A simple example

CVE-2022-37966 is about RC4 still showing up as `0x17` on 4768 and 4769 after the 8 November 2022 change of default to AES. A single `0x17` on a service that has no AES key is a legacy ticket. The Kerberoasting analytic in this map waits for a stronger shape: `ServiceAvailableKeys` contains AES, and one address asks for three different non-computer services within five minutes. See [analytics](analytics.md).

The 4768 and 4769 documentation pages also print an "advertised etypes" column that renders decimal 23 as `0x18`. This map does not use that column. In Table 4, `0x18` is RC4-HMAC-EXP.

## Why it matters

A rule that treats `0x18` as RC4-HMAC will miss etype 23 and will alert on a different cipher. `parse_int` accepts both `0x18` and `0x00000018`, so a wider Windows hex string still matches the same code.
