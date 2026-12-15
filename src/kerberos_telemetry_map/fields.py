"""Event-field helpers.

Ticket-option bits follow Microsoft's MSB-0 numbering on events 4768, 4769, and 4771,
which matches RFC 4120 KerberosFlags: bit 0 is the first bit. Microsoft's worked example
0x40810010 is bits 1, 8, 15, and 27. Bit 28 is ENC-TKT-IN-SKEY (RFC 4120), mask 0x8.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

FORWARDED_BIT = 2
ENC_TKT_IN_SKEY_BIT = 28

# userAccountControl flags. Microsoft iads.h and the schema page.
TRUSTED_FOR_DELEGATION = 0x80000
DONT_REQUIRE_PREAUTH = 0x400000
TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000

ZERO_GUID = "00000000000000000000000000000000"
_EXTRA_FRACTION = re.compile(r"(\.\d{6})\d+")


def flag_mask(msb0_bit: int) -> int:
    """Return the integer mask for an MSB-0 Kerberos flag bit."""

    if msb0_bit < 0 or msb0_bit > 31:
        raise ValueError(f"Kerberos flag bit out of range: {msb0_bit}")
    return 1 << (31 - msb0_bit)


def parse_int(value: object) -> int | None:
    """Parse a Windows event integer stored as int or as decimal/hex text."""

    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text or text == "-":
            return None
        try:
            if text.lower().startswith("0x"):
                return int(text, 16)
            return int(text, 10)
        except ValueError:
            return None
    return None


def as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return ""


def event_value(event: dict[str, object], name: str) -> object:
    """Read a field from EventData first, then from the event envelope."""

    data = event.get("EventData")
    if isinstance(data, dict) and name in data:
        return data[name]
    return event.get(name)


def sam_account(name: str) -> str:
    """Return the account part of a 4769-style implicit UPN."""

    return name.split("@", 1)[0]


def is_computer_account(name: str) -> bool:
    """Computer accounts end with $ in the account name. Microsoft documents this."""

    return sam_account(name).endswith("$")


def is_krbtgt_service(name: str) -> bool:
    folded = name.casefold()
    return folded == "krbtgt" or folded.startswith("krbtgt/")


def normalize_guid(value: str) -> str:
    return value.replace("{", "").replace("}", "").replace("-", "").casefold()


def guid_is_present(value: object) -> bool:
    text = as_text(value)
    if not text or text == "-":
        return False
    return normalize_guid(text) != ZERO_GUID


def same_guid(left: object, right: object) -> bool:
    if not guid_is_present(left) or not guid_is_present(right):
        return False
    return normalize_guid(as_text(left)) == normalize_guid(as_text(right))


def normalize_ip(value: object) -> str:
    text = as_text(value).casefold()
    prefix = "::ffff:"
    if text.startswith(prefix):
        return text[len(prefix) :]
    return text


def parse_time(value: object) -> datetime | None:
    text = as_text(value)
    if not text:
        return None
    # Windows EVTX SystemTime often has 7 fractional digits. fromisoformat keeps 6.
    text = _EXTRA_FRACTION.sub(r"\1", text)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_timespan(text: str) -> timedelta:
    """Parse a Sigma timespan such as 5m, 10m, or 1h."""

    if len(text) < 2:
        raise ValueError(f"Invalid timespan: {text}")
    unit = text[-1]
    try:
        count = int(text[:-1])
    except ValueError as exc:
        raise ValueError(f"Invalid timespan: {text}") from exc
    if unit == "s":
        return timedelta(seconds=count)
    if unit == "m":
        return timedelta(minutes=count)
    if unit == "h":
        return timedelta(hours=count)
    if unit == "d":
        return timedelta(days=count)
    raise ValueError(f"Invalid timespan: {text}")


def operation_is_value_added(value: object) -> bool:
    """5136 stores %%14674. Event Viewer renders that as Value Added."""

    text = as_text(value).casefold()
    return text in {"%%14674", "value added"}


def transited_present(value: object) -> bool:
    text = as_text(value)
    return text not in {"", "-"}


def kerberos_package(package: object, key_length: object) -> bool:
    """Kerberos, or Negotiate when KeyLength is 0.

    Microsoft says KeyLength is always 0 for the Kerberos package, and is also 0 when
    Kerberos was negotiated through the Negotiate package.
    """

    name = as_text(package).casefold()
    if name == "kerberos":
        return True
    return name == "negotiate" and parse_int(key_length) == 0
