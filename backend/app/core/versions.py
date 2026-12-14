"""
Version comparison for applicability decisions. Never compare versions as strings.

A version is split into numeric and alphabetic tokens ("1.1.1k" -> 1, 1, 1, "k";
"123.0.6312.86" -> 123, 0, 6312, 86; "1.8.0_381" -> 1, 8, 0, 381; "3.12.0rc1" -> 3, 12, 0, "rc", 1).
Separators (. - _ + ~ and spaces) only split tokens.

Ordering rules of the `generic` scheme:
- numbers compare numerically; missing trailing zeros are equal ("1.0" == "1.0.0");
- pre-release words sort before the release they qualify:
  dev/snapshot < alpha/a < beta/b < pre/preview/c/rc/cr  < (release) ;
  "a", "b", "c" count as pre-release only when a number follows them ("3.12.0a1"); a trailing
  single letter is a post-release letter, as in OpenSSL ("1.1.1k" > "1.1.1");
- any other word (patch, update, u, sp, p, post, build, hotfix, a letter suffix) sorts after the
  release, i.e. "1.0.post1" > "1.0" and "8u381" > "8";
- at the same position a non-zero number sorts after a post-release word ("1.0.1" > "1.0.a"),
  while a zero counts as padding and sorts before it ("8u381" > "8.0").

The `numeric` scheme ignores words entirely (for vendors whose display versions carry text
that is not part of the ordering).

`VersionError` is raised for values that are not versions at all ('*', '-', '', 'n/a').
"""
from __future__ import annotations

import re
from functools import lru_cache

_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE_RANK = {"dev": 0, "snapshot": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2,
             "pre": 3, "preview": 3, "c": 3, "rc": 3, "cr": 3}
_AMBIGUOUS = {"a", "b", "c"}
_NEUTRAL = {"final", "ga", "release", "stable"}       # "1.0-final" == "1.0"
_NOT_A_VERSION = {"", "*", "-", "n/a", "na", "unknown", "none"}

SCHEMES = ("generic", "numeric")


class VersionError(ValueError):
    pass


Token = tuple[int, int | str]       # (kind, value) kind: 0 = pre-release word, 1 = other word, 2 = number


@lru_cache(maxsize=65536)
def tokenize(version: str, scheme: str = "generic") -> tuple[Token, ...]:
    if version is None:
        raise VersionError("no version")
    text = str(version).strip().lower()
    if text in _NOT_A_VERSION:
        raise VersionError(f"not a comparable version: {version!r}")
    if text.startswith("v") and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    raw = _TOKEN.findall(text)
    if not raw:
        raise VersionError(f"not a comparable version: {version!r}")
    tokens: list[Token] = []
    for i, tok in enumerate(raw):
        if tok.isdigit():
            tokens.append((2, int(tok)))
            continue
        if scheme == "numeric" or tok in _NEUTRAL:
            continue
        nxt_is_number = i + 1 < len(raw) and raw[i + 1].isdigit()
        if tok in _PRE_RANK and (tok not in _AMBIGUOUS or nxt_is_number):
            tokens.append((0, _PRE_RANK[tok]))
        else:
            tokens.append((1, tok))
    if not any(kind == 2 for kind, _ in tokens):
        raise VersionError(f"version has no numeric component: {version!r}")
    return tuple(tokens)


def _cmp_token(a: Token, b: Token) -> int:
    (ka, va), (kb, vb) = a, b
    if {ka, kb} == {1, 2}:
        # Post-release word against a number: a zero is only padding ("8u381" > "8.0",
        # "1.0 update 2" > "1.0.0"), any other number is a later release ("1.0.1" > "1.0.a").
        number = vb if ka == 1 else va
        word_wins = number == 0
        return (1 if word_wins else -1) if ka == 1 else (-1 if word_wins else 1)
    if ka != kb:
        return -1 if ka < kb else 1                   # pre-release word < other word < number
    if va == vb:
        return 0
    return -1 if va < vb else 1                      # same kind: numeric or lexical


def _tail_sign(tail: tuple[Token, ...]) -> int:
    """Sign of the remaining tokens of the longer version relative to 'nothing'."""
    for kind, value in tail:
        if kind == 2 and value == 0:
            continue
        return -1 if kind == 0 else 1                # pre-release qualifier makes it older
    return 0


def compare(a: str, b: str, scheme: str = "generic") -> int:
    """-1, 0 or 1. Raises VersionError when either side is not a version."""
    ta, tb = tokenize(a, scheme), tokenize(b, scheme)
    for x, y in zip(ta, tb):
        c = _cmp_token(x, y)
        if c:
            return c
    if len(ta) == len(tb):
        return 0
    if len(ta) > len(tb):
        return _tail_sign(ta[len(tb):])
    return -_tail_sign(tb[len(ta):])


def is_version(value: str | None) -> bool:
    try:
        tokenize(value or "")
        return True
    except VersionError:
        return False


def in_range(version: str, *, start_including: str | None = None, start_excluding: str | None = None,
             end_including: str | None = None, end_excluding: str | None = None, scheme: str = "generic") -> bool:
    """True when version lies within every bound that is given. Raises VersionError on bad input."""
    if start_including and compare(version, start_including, scheme) < 0:
        return False
    if start_excluding and compare(version, start_excluding, scheme) <= 0:
        return False
    if end_including and compare(version, end_including, scheme) > 0:
        return False
    if end_excluding and compare(version, end_excluding, scheme) >= 0:
        return False
    return True


def describe_range(start_including=None, start_excluding=None, end_including=None, end_excluding=None) -> str:
    """Human-readable range, e.g. '>= 2.0.0, < 2.15.0'."""
    parts = []
    if start_including:
        parts.append(f">= {start_including}")
    if start_excluding:
        parts.append(f"> {start_excluding}")
    if end_including:
        parts.append(f"<= {end_including}")
    if end_excluding:
        parts.append(f"< {end_excluding}")
    return ", ".join(parts)
