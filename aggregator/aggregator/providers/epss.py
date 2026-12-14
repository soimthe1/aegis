"""FIRST EPSS daily scores (snapshot). The CSV is validated line by line, never loaded whole."""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Iterable

from .base import ProviderValidationError, SnapshotProvider

HEADER_RE = re.compile(r"^#model_version:([^,\s]+),score_date:(\d{4}-\d{2}-\d{2})(T[0-9:.]+Z?)?$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _unit(value: str, what: str, line_no: int) -> None:
    try:
        f = float(value)
    except ValueError:
        raise ProviderValidationError(f"epss line {line_no}: {what} {value!r} is not a number") from None
    if math.isnan(f) or not 0.0 <= f <= 1.0:
        raise ProviderValidationError(f"epss line {line_no}: {what} {value!r} outside [0,1]")


def validate_epss_lines(lines: Iterable[str]) -> dict:
    it = iter(lines)
    first = next(it, "").rstrip("\r\n")
    m = HEADER_RE.match(first)
    if not m:
        raise ProviderValidationError(f"epss: first line {first[:80]!r} is not '#model_version:<v>,score_date:<iso>'")
    header = next(it, "").rstrip("\r\n")
    if header != "cve,epss,percentile":
        raise ProviderValidationError(f"epss: header {header[:80]!r} is not 'cve,epss,percentile'")
    count = 0
    for line_no, line in enumerate(it, start=3):
        line = line.rstrip("\r\n")
        if not line:
            continue
        parts = line.split(",")
        if len(parts) != 3 or not CVE_RE.match(parts[0]):
            raise ProviderValidationError(f"epss line {line_no}: malformed row {line[:80]!r}")
        _unit(parts[1], "epss", line_no)
        _unit(parts[2], "percentile", line_no)
        count += 1
    if count == 0:
        raise ProviderValidationError("epss: no score rows")
    model, score_date = m.group(1), m.group(2)
    return {"dataset_version": score_date, "to_state": {"score_date": score_date, "model_version": model},
            "records": count}


class EpssProvider(SnapshotProvider):
    name = "epss"
    schema = "first-epss-csv"
    schema_version = "1"
    bundle_file = "epss_scores.csv"
    media_type = "text/csv"

    def validate_file(self, path: Path) -> dict:
        with path.open("r", encoding="utf-8", newline="") as fh:
            return validate_epss_lines(fh)
