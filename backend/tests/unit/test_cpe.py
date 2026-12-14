import pytest

from app.core.cpe import CpeError, make, parse, split


def test_parse_basic():
    c = parse("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
    assert (c.part, c.vendor, c.product, c.version, c.update) == ("a", "apache", "log4j", "2.14.1", "*")


def test_parse_escaped_characters():
    c = parse("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6.4:*:*:*:*:*:*:*")
    assert c.product == "notepad++"
    c = parse("cpe:2.3:a:microsoft:\\.net_framework:4.8:*:*:*:*:*:*:*")
    assert c.product == ".net_framework"
    # escaped colon must not split
    assert len(split("cpe:2.3:a:ven\\:dor:prod:1:*:*:*:*:*:*:*")) == 13
    assert parse("cpe:2.3:a:ven\\:dor:prod:1:*:*:*:*:*:*:*").vendor == "ven:dor"


def test_parse_any_and_na_kept():
    c = parse("cpe:2.3:o:siemens:firmware:-:*:*:*:*:*:*:*")
    assert c.version == "-"
    assert c.update == "*"


def test_parse_lowercases():
    assert parse("cpe:2.3:a:Google:Chrome:1:*:*:*:*:*:*:*").vendor == "google"


@pytest.mark.parametrize("bad", ["", "cpe:/a:apache:log4j:2.0", "cpe:2.3:a:apache", "cpe:2.3:x:a:b:1:*:*:*:*:*:*:*",
                                 "cpe:2.3:a::prod:1:*:*:*:*:*:*:*", None])
def test_parse_rejects(bad):
    with pytest.raises(CpeError):
        parse(bad)


def test_make_round_trip():
    s = make("a", "notepad-plus-plus", "notepad++", "8.6.4")
    assert s == "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6.4:*:*:*:*:*:*:*"
    assert parse(s).product == "notepad++"
