from app.matching.applicability import Criterion, evaluate


def crit(version="*", update="*", target="*", shape="or", si=None, se=None, ei=None, ee=None, cid=1, platforms=(), reason=None):
    return Criterion(id=cid, vulnerability_id=1, configuration_id=cid, config_index=0, shape=shape,
                     unsupported_reason=reason, platforms=tuple(platforms),
                     criteria=f"cpe:2.3:a:vendor:product:{version}:{update}:*:*:*:{target}:*:*", version=version,
                     update=update, target_sw=target, start_including=si, start_excluding=se, end_including=ei, end_excluding=ee)


def level(version, *criteria, update="", scheme="generic", platforms=frozenset({"windows"})):
    o = evaluate(version, update, scheme, list(criteria), platforms)
    return o.level if o else None


def test_range_inclusive_exclusive():
    c = crit(si="2.0.0", ee="2.15.0")
    assert level("2.0.0", c) == "confirmed"
    assert level("2.14.1", c) == "confirmed"
    assert level("2.15.0", c) is None
    assert level("1.9.9", c) is None
    c = crit(se="2.0.0", ei="2.15.0")
    assert level("2.0.0", c) is None
    assert level("2.15.0", c) == "confirmed"


def test_modified_range_scenario():
    # yesterday: < 10.4 ; today: < 10.8 ; installed 10.6 becomes exposed
    assert level("10.6", crit(ee="10.4")) is None
    assert level("10.6", crit(ee="10.8")) == "confirmed"


def test_exact_version():
    assert level("5.6.1", crit(version="5.6.1")) == "confirmed"
    assert level("5.6.2", crit(version="5.6.1")) is None
    assert level("5.6.1.0", crit(version="5.6.1")) == "confirmed"     # trailing zero equal


def test_wildcard_all_versions():
    o = evaluate("1.2.3", "", "generic", [crit()])
    assert o.level == "confirmed" and "all versions" in o.results[0].note


def test_na_version_is_conditional():
    assert level("1.0", crit(version="-")) == "conditional"


def test_and_platform_is_conditional():
    c = crit(ee="3.0", shape="and_platform", platforms=["cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"])
    o = evaluate("2.5", "", "generic", [c])
    assert o.level == "conditional" and "requires platform" in o.results[0].note


def test_unsupported_configuration_goes_to_review():
    c = crit(ee="3.0", shape="unsupported", reason="negated node")
    assert level("2.5", c) == "review"
    assert level("3.5", c) is None              # does not match at all -> nothing to review


def test_strongest_wins():
    a = crit(ee="3.0", shape="and_platform", cid=1)
    b = crit(ee="3.0", cid=2)
    assert level("2.0", a, b) == "confirmed"


def test_update_qualifier():
    c = crit(version="1.8.0", update="update_381")
    assert level("1.8.0", c, update="update_381") == "confirmed"
    assert level("1.8.0", c, update="update_401") is None
    assert level("1.8.0", c, update="") == "conditional"       # unknown update level is not ignored


def test_uncomparable_installed_version_goes_to_review():
    assert level("unknown", crit(ee="3.0")) == "review"


def test_first_unaffected_version_only_from_source():
    o = evaluate("2.14.1", "", "generic", [crit(si="2.0", ee="2.15.0", cid=1), crit(si="2.13", ee="2.16.0", cid=2)])
    assert o.first_unaffected_version == "2.15.0"
    o = evaluate("2.14.1", "", "generic", [crit(ei="2.14.1")])
    assert o.first_unaffected_version is None     # versionEndIncluding gives no fixed version


def test_string_comparison_trap():
    assert level("9.10", crit(ee="9.9")) is None
    assert level("9.10", crit(ee="9.11")) == "confirmed"


def test_target_sw_platform():
    mac_only = crit(version="2019", target="macos")
    assert level("2019", mac_only, platforms=frozenset({"windows"})) is None      # not a Windows finding
    assert level("2019", mac_only, platforms=frozenset({"macos"})) == "confirmed"
    assert level("2019", mac_only, platforms=frozenset()) == "conditional"        # platform unknown
    assert level("2019", crit(version="2019", target="itanium_weird"), platforms=frozenset({"windows"})) == "conditional"
    assert level("2019", crit(version="2019", target="windows")) == "confirmed"


WIN = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
MAC = "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"
ANDROID = "cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"
KERNEL = "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"


def test_and_platform_resolved_against_installed_os_family():
    # real NVD shapes for Chrome: the browser criterion AND "running on" one or more operating systems
    assert level("109.0", crit(ee="150.0", shape="and_platform", platforms=[ANDROID])) is None          # Android-only
    assert level("109.0", crit(ee="150.0", shape="and_platform", platforms=[MAC])) is None              # macOS-only
    assert level("109.0", crit(ee="150.0", shape="and_platform", platforms=[MAC, KERNEL, WIN])) == "confirmed"
    o = evaluate("109.0", "", "generic", [crit(ee="150.0", shape="and_platform", platforms=[WIN])], frozenset({"windows"}))
    assert o.level == "confirmed" and "installed on windows" in o.results[0].note
    # on Linux the same Windows-only flaw does not apply
    assert level("109.0", crit(ee="150.0", shape="and_platform", platforms=[WIN]), platforms=frozenset({"linux"})) is None


def test_and_platform_stays_conditional_when_it_cannot_be_decided():
    specific = "cpe:2.3:o:microsoft:windows_10_1809:-:*:*:*:*:*:*:*"           # a particular Windows release
    assert level("2.5", crit(ee="3.0", shape="and_platform", platforms=[specific])) == "conditional"
    hardware = "cpe:2.3:h:cisco:asa_5505:-:*:*:*:*:*:*:*"                        # not an operating system
    assert level("2.5", crit(ee="3.0", shape="and_platform", platforms=[hardware])) == "conditional"
    assert level("2.5", crit(ee="3.0", shape="and_platform", platforms=[ANDROID]), platforms=frozenset()) == "conditional"
    # a specific release of another family still excludes: no Windows release runs on Linux
    assert level("2.5", crit(ee="3.0", shape="and_platform", platforms=[specific]), platforms=frozenset({"linux"})) is None


def test_platform_check_of_one_criterion_does_not_leak_into_the_next():
    """Regression: evaluate() used to overwrite its `platforms` argument with a display string."""
    a = crit(ee="3.0", shape="and_platform", platforms=[KERNEL, MAC, WIN], cid=1)
    b = crit(ee="3.0", target="windows", cid=2)
    o = evaluate("2.0", "", "generic", [a, b], frozenset({"windows"}))
    assert o.level == "confirmed" and len(o.results) == 2
