"""
Deterministic applicability of NVD criteria to one canonical software version. Pure functions.

Levels (strongest wins across all configurations of a CVE):
  confirmed    criterion matches and the configuration needs nothing else
  conditional  criterion matches but something cannot be verified (platform "running on" node,
               NA version '-', update qualifier we do not know)
  review       the engine will not decide (unsupported configuration logic, version text that
               cannot be compared) - goes to an analyst, never silently dropped
"""
from __future__ import annotations

import functools
from dataclasses import dataclass, field

from app.core.versions import VersionError, compare, describe_range, in_range

RANK = {"review": 1, "conditional": 2, "confirmed": 3}


@dataclass(frozen=True)
class Criterion:
    id: int
    vulnerability_id: int
    configuration_id: int
    config_index: int
    shape: str                       # or | and_platform | unsupported
    unsupported_reason: str | None
    platforms: tuple[str, ...]
    criteria: str
    version: str
    update: str
    target_sw: str
    start_including: str | None
    start_excluding: str | None
    end_including: str | None
    end_excluding: str | None

    @property
    def has_range(self) -> bool:
        return any((self.start_including, self.start_excluding, self.end_including, self.end_excluding))

    def range_text(self) -> str:
        if self.version not in ("*", "-"):
            return f"= {self.version}"
        if not self.has_range:
            return "all versions" if self.version == "*" else "version not applicable ('-')"
        return describe_range(self.start_including, self.start_excluding, self.end_including, self.end_excluding)


@dataclass
class CriterionResult:
    level: str
    note: str
    criterion: Criterion


@dataclass
class Outcome:
    level: str
    results: list[CriterionResult] = field(default_factory=list)

    @property
    def first_unaffected_version(self) -> str | None:
        """Only a source-stated versionEndExcluding of a matching criterion; never inferred."""
        ends = [r.criterion.end_excluding for r in self.results
                if r.level in ("confirmed", "conditional") and r.criterion.end_excluding]
        if not ends:
            return None
        try:
            return min(ends, key=functools.cmp_to_key(compare))
        except VersionError:
            return ends[0]


# CPE target_sw values -> platform names used by catalogue observations (windows | linux | macos | ...).
TARGET_PLATFORM = {
    "windows": "windows", "microsoft_windows": "windows", "windows_10": "windows", "windows_11": "windows",
    "linux": "linux", "linux_kernel": "linux", "ubuntu_linux": "linux", "debian_linux": "linux", "redhat": "linux",
    "macos": "macos", "mac_os_x": "macos", "mac_os": "macos", "macos_x": "macos", "macosx": "macos",
    "android": "android", "iphone_os": "ios", "ios": "ios", "ipados": "ios", "chrome_os": "chromeos",
}


def _target_matches(target_sw: str, platforms: frozenset[str]) -> tuple[bool, str | None]:
    t = (target_sw or "*").lower()
    if t in ("*", "-"):
        return True, None
    platform = TARGET_PLATFORM.get(t)
    if platform is None:
        return True, f"criterion targets '{t}', which is not evaluated automatically"
    if not platforms:
        return True, f"criterion targets {platform}; the installed platform is unknown"
    if platform in platforms:
        return True, None
    return False, None


# "Running on" platform CPEs (and_platform configurations) -> OS family. Product prefixes cover the
# version-specific products too (windows_10, windows_server_2019, ...).
PLATFORM_FAMILY = {
    ("microsoft", "windows"): "windows",
    ("apple", "macos"): "macos", ("apple", "mac_os_x"): "macos", ("apple", "mac_os"): "macos",
    ("apple", "iphone_os"): "ios", ("apple", "ipados"): "ios",
    ("google", "android"): "android", ("google", "chrome_os"): "chromeos",
    ("linux", "linux_kernel"): "linux", ("canonical", "ubuntu_linux"): "linux", ("debian", "debian_linux"): "linux",
    ("redhat", "enterprise_linux"): "linux", ("fedoraproject", "fedora"): "linux", ("suse", "linux_enterprise"): "linux",
}
# Generic family CPEs: any version of the OS satisfies them, so a host of that family meets the condition.
GENERIC_PLATFORM = {("microsoft", "windows"), ("apple", "macos"), ("apple", "mac_os_x"), ("linux", "linux_kernel"),
                    ("google", "android"), ("apple", "iphone_os")}


def _platform_family(cpe: str) -> tuple[str | None, bool]:
    """(family, generic) of an OS platform CPE; family None when it is not a recognised operating system."""
    parts = cpe.split(":")
    if len(parts) < 6 or parts[2] != "o":
        return None, False
    vendor, product, version = parts[3].lower(), parts[4].lower(), parts[5]
    for (v, p), family in PLATFORM_FAMILY.items():
        if vendor == v and (product == p or product.startswith(p + "_")):
            return family, (v, p) == (vendor, product) and version in ("*", "-")
    return None, False


def platform_condition(required: tuple[str, ...], installed: frozenset[str]) -> tuple[str, str | None]:
    """Decide an and_platform 'running on' node against the platforms the software is installed on.
    ('excluded', note)  every required platform is a known OS family and none is installed -> not applicable
    ('satisfied', note) a generic OS CPE of an installed family is listed -> condition met
    ('unknown', None)   anything else (unknown installed platform, hardware/app platforms, specific OS versions)."""
    if not installed or not required:
        return "unknown", None
    families = [_platform_family(c) for c in required]
    if all(f is not None for f, _ in families) and not ({f for f, _ in families} & installed):
        return "excluded", None
    hit = sorted({f for f, generic in families if generic and f in installed})
    if hit:
        return "satisfied", f"platform requirement met: installed on {', '.join(hit)}"
    return "unknown", None


def _update_matches(criterion_update: str, installed_update: str) -> tuple[bool, str | None]:
    """(match, note). Unknown installed update against a specific criterion update -> conditional."""
    cu = (criterion_update or "*").lower()
    if cu in ("*", "-"):
        return True, None
    if not installed_update:
        return True, f"criterion requires update '{cu}'; the installed update level is unknown"
    return cu == installed_update.lower(), None


def evaluate_criterion(version: str, update: str, scheme: str, c: Criterion,
                       platforms: frozenset[str] = frozenset()) -> CriterionResult | None:
    ok, update_note = _update_matches(c.update, update)
    if not ok:
        return None
    ok, target_note = _target_matches(c.target_sw, platforms)
    if not ok:
        return None
    if target_note:
        update_note = f"{update_note}; {target_note}" if update_note else target_note
    try:
        if c.version not in ("*", "-"):
            if c.has_range:
                return CriterionResult("review", "criterion has both an exact version and range bounds", c)
            if compare(version, c.version, scheme) != 0:
                return None
            level, note = "confirmed", f"exact version {c.version}"
        elif c.version == "-":
            level, note = "conditional", "criterion version is NA ('-'); applicability cannot be checked by version"
        elif not c.has_range:
            level, note = "confirmed", "criterion applies to all versions of the product"
        else:
            if not in_range(version, start_including=c.start_including, start_excluding=c.start_excluding,
                            end_including=c.end_including, end_excluding=c.end_excluding, scheme=scheme):
                return None
            level, note = "confirmed", f"installed {version} within {c.range_text()}"
    except VersionError as exc:
        return CriterionResult("review", f"versions not comparable ({exc})", c)
    if update_note and level == "confirmed":
        level, note = "conditional", f"{note}; {update_note}"
    return CriterionResult(level, note, c)


def evaluate(version: str, update: str, scheme: str, criteria: list[Criterion],
             platforms: frozenset[str] = frozenset()) -> Outcome | None:
    """All criteria of ONE vulnerability that name this product -> outcome (None = not applicable).
    `platforms`: platforms of the observations mapped to this version (e.g. {'windows'})."""
    results: list[CriterionResult] = []
    for c in criteria:
        r = evaluate_criterion(version, update, scheme, c, platforms)
        if r is None:
            continue
        if c.shape == "and_platform" and r.level in ("confirmed", "conditional"):
            verdict, note = platform_condition(c.platforms, platforms)
            if verdict == "excluded":                 # e.g. an Android-only Chrome flaw on a Windows host
                continue
            if verdict == "satisfied":
                r = CriterionResult(r.level, f"{r.note}; {note}", c)
            elif r.level == "confirmed":
                shown = ", ".join(c.platforms[:3]) + (" ..." if len(c.platforms) > 3 else "")
                r = CriterionResult("conditional", f"{r.note}; requires platform: {shown}", c)
        elif c.shape == "unsupported":
            r = CriterionResult("review", f"{r.note}; configuration logic not supported ({c.unsupported_reason})", c)
        results.append(r)
    if not results:
        return None
    best = max(RANK[r.level] for r in results)
    level = next(k for k, v in RANK.items() if v == best)
    return Outcome(level, sorted(results, key=lambda r: -RANK[r.level]))
