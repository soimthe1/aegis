"""
CPE 2.3 formatted-string parsing (NISTIR 7695 section 6.2).

    cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other

Fields are separated by unescaped colons. A backslash quotes the next character
("cpe:2.3:a:microsoft:.net_framework:4.8", "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6.4").
`unescape` removes the quoting so values compare as plain text; '*' (ANY) and '-' (NA) are kept
as-is because the matching engine treats them specially.
"""
from __future__ import annotations

from dataclasses import dataclass

FIELDS = ("part", "vendor", "product", "version", "update", "edition", "language",
          "sw_edition", "target_sw", "target_hw", "other")


class CpeError(ValueError):
    pass


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str
    update: str
    edition: str
    language: str
    sw_edition: str
    target_sw: str
    target_hw: str
    other: str

    def bind(self) -> str:
        return "cpe:2.3:" + ":".join(escape(getattr(self, f)) for f in FIELDS)


def split(cpe: str) -> list[str]:
    out, cur, i = [], [], 0
    while i < len(cpe):
        ch = cpe[i]
        if ch == "\\" and i + 1 < len(cpe):
            cur.append(cpe[i:i + 2])
            i += 2
            continue
        if ch == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def unescape(value: str) -> str:
    if value in ("*", "-"):
        return value
    out, i = [], 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value):
            out.append(value[i + 1])
            i += 2
        else:
            out.append(value[i])
            i += 1
    return "".join(out).lower()


_SPECIAL = set("\\!\"#$%&'()+,/:;<=>@[]^`{|}~?*")


def escape(value: str) -> str:
    if value in ("*", "-"):
        return value
    return "".join("\\" + ch if ch in _SPECIAL else ch for ch in value)


def parse(cpe: str) -> Cpe:
    if not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:"):
        raise CpeError(f"not a CPE 2.3 formatted string: {cpe!r}")
    parts = split(cpe)
    if len(parts) != 13:
        raise CpeError(f"CPE must have 13 components, got {len(parts)}: {cpe!r}")
    values = [unescape(p) for p in parts[2:]]
    if values[0] not in ("a", "o", "h", "*"):
        raise CpeError(f"CPE part must be a, o or h: {cpe!r}")
    if not values[1] or not values[2]:
        raise CpeError(f"CPE vendor/product empty: {cpe!r}")
    return Cpe(*values)


def make(part: str, vendor: str, product: str, version: str = "*", update: str = "*") -> str:
    return Cpe(part, vendor, product, version, update, "*", "*", "*", "*", "*", "*").bind()
