"""Deterministic normalisation of raw software names and publishers (Add/Remove Programs, dpkg, rpm,
CNA 'affected' data). Pure functions: the same input always gives the same key."""
from __future__ import annotations

import re
import unicodedata

_MARKS = re.compile(r"[®™©]")
_BRACKETS = re.compile(r"\((?:[^()]*)\)|\[(?:[^\[\]]*)\]")
_ARCH = re.compile(r"\b(?:64|32)[- ]?bit\b|\bx64\b|\bx86(?:_64)?\b|\bamd64\b|\barm64\b|\bi[3-6]86\b|\bwin(?:32|64)\b")
_DOTTED_VERSION = re.compile(r"\bv?\d+(?:[._]\d+)+[a-z]?\d*\b")
_LANG = re.compile(r"\b[a-z]{2}-[a-z]{2}\b")
_KEEP = re.compile(r"[^a-z0-9+#.]+")
_SPACES = re.compile(r"\s+")

_PUBLISHER_NOISE = {
    "inc", "incorporated", "llc", "l.l.c", "ltd", "limited", "corp", "corporation", "co", "company", "gmbh", "ag",
    "sa", "s.a", "bv", "b.v", "plc", "srl", "s.r.l", "oy", "ab", "as", "kk", "pty", "the", "lp", "llp",
}


def _basic(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "").lower()
    return _MARKS.sub("", text)


def normalize_name(raw: str) -> str:
    """'Google Chrome (64-bit)' -> 'google chrome'; '7-Zip 23.01 (x64)' -> '7 zip';
    'Notepad++ (64-bit x64)' -> 'notepad++'; 'Microsoft .NET Framework 4.8.1' -> 'microsoft .net framework'."""
    text = _basic(raw)
    text = _BRACKETS.sub(" ", text)
    text = _ARCH.sub(" ", text)
    text = _LANG.sub(" ", text)
    text = _DOTTED_VERSION.sub(" ", text)
    text = _KEEP.sub(" ", text)
    words = [w.strip(".") if w not in (".net",) and not w.startswith(".") else w for w in text.split()]
    return _SPACES.sub(" ", " ".join(w for w in words if w)).strip()


def normalize_publisher(raw: str | None) -> str:
    """'Google LLC' -> 'google'; 'Microsoft Corporation' -> 'microsoft'; 'Igor Pavlov' -> 'igor pavlov'."""
    if not raw:
        return ""
    text = _basic(raw)
    text = _BRACKETS.sub(" ", text)
    text = re.sub(r"[^a-z0-9.+ ]+", " ", text)
    words = [w.strip(".") for w in text.split()]
    words = [w for w in words if w and w not in _PUBLISHER_NOISE]
    return " ".join(words)


def cpe_token(text: str) -> str:
    """Name -> CPE-style token: 'Acrobat Reader' -> 'acrobat_reader'."""
    return re.sub(r"\s+", "_", normalize_name(text))
