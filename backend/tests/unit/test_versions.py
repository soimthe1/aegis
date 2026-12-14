import functools
import itertools

import pytest

from app.core.versions import VersionError, compare, in_range, is_version, tokenize


@pytest.mark.parametrize("a,b,expected", [
    # numeric, never lexical
    ("10.0", "9.9", 1),
    ("2.10", "2.9", 1),
    ("123.0.6312.86", "123.0.6312.105", -1),
    ("1.0", "1.0.0", 0),
    ("1.0.0.0", "1", 0),
    ("1.0.1", "1.0", 1),
    ("v2.3.4", "2.3.4", 0),
    ("24.0.7", "24.0.10", -1),
    ("2024.001.20643", "2024.001.20642", 1),
    # pre-releases sort before the release
    ("3.12.0rc1", "3.12.0", -1),
    ("3.12.0a1", "3.12.0b1", -1),
    ("3.12.0b2", "3.12.0rc1", -1),
    ("2.0.0-beta9", "2.0.0", -1),
    ("2.0-beta9", "2.0-rc1", -1),
    ("1.0.dev1", "1.0a1", -1),
    ("1.0.0-SNAPSHOT", "1.0.0", -1),
    ("2.0.0-rc1", "1.9.9", 1),
    # OpenSSL-style trailing letters are post-releases
    ("1.1.1k", "1.1.1", 1),
    ("1.1.1k", "1.1.1l", -1),
    ("1.1.1w", "1.1.2", -1),
    ("1.0.2u", "1.1.0", -1),
    # post-release words
    ("1.0.post1", "1.0", 1),
    ("8u381", "8", 1),
    ("8u381", "8.0", 1),
    ("8u381", "8u401", -1),
    ("1.0 update 2", "1.0.0", 1),
    ("1.0 update 2", "1.0.1", -1),
    ("1.0-final", "1.0", 0),
    # underscores and mixed separators
    ("1.8.0_381", "1.8.0_401", -1),
    ("5.6.0", "5.6.1", -1),
    ("23.01", "22.01", 1),
    ("0.81", "0.78", 1),
    ("6.3.6", "6.3.10", -1),
])
def test_compare(a, b, expected):
    assert compare(a, b) == expected
    assert compare(b, a) == -expected


@pytest.mark.parametrize("value", ["", "*", "-", "N/A", "unknown", "abc", None])
def test_not_versions(value):
    with pytest.raises(VersionError):
        tokenize(value)
    assert not is_version(value)


def test_numeric_scheme_ignores_words():
    assert compare("10.0.17763 build", "10.0.17763", "numeric") == 0
    assert compare("2019 SP2", "2019.2", "numeric") == 0      # words dropped, numbers kept
    assert compare("2019 SP2", "2019", "generic") == 1


def test_total_order_is_consistent():
    versions = ["1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.0.1", "1.0.1", "1.0.1a", "1.0.1b", "1.0.2",
                "1.1", "1.1.1", "1.1.1k", "2.0.0-beta9", "2.0", "2.0.post1", "8u381", "10"]
    ordered = sorted(versions, key=functools.cmp_to_key(compare))
    assert ordered == versions
    # transitivity / antisymmetry over every triple
    for a, b, c in itertools.permutations(versions, 3):
        if compare(a, b) <= 0 and compare(b, c) <= 0:
            assert compare(a, c) <= 0, (a, b, c)


def test_in_range_bounds():
    assert in_range("2.14.1", start_including="2.0.0", end_excluding="2.15.0")
    assert not in_range("2.15.0", start_including="2.0.0", end_excluding="2.15.0")
    assert in_range("2.15.0", end_including="2.15.0")
    assert not in_range("2.0.0", start_excluding="2.0.0")
    assert in_range("2.0.1", start_excluding="2.0.0")
    assert not in_range("1.9", start_including="2.0")
    assert in_range("anything-1", ) is True    # no bounds -> in range
    # the classic string-comparison trap
    assert in_range("10.6", end_excluding="10.8")
    assert not in_range("10.6", end_excluding="10.4")
    assert not in_range("9.10", end_excluding="9.9")


def test_in_range_rejects_garbage():
    with pytest.raises(VersionError):
        in_range("*", end_excluding="1.0")
