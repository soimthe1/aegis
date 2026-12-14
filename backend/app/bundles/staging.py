"""
Stage verified provider files into stg_record / stg_epss: streamed line by line, validated,
inserted in batches, one checkpoint (commit) per file. Bounded memory regardless of bundle size.
"""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, insert, update
from sqlalchemy.orm import Session

from app.bundles.errors import BundleRejected
from app.models import BundleFile, StagedEpss, StagedRecord
from app.vulns.nvd import RecordInvalid, normalize

BATCH = 1000
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _reject_record(bf: BundleFile, line: int, message: str):
    raise BundleRejected("RECORD_INVALID", f"{bf.path} line {line}: {message}", file=bf.path, line=line)


def clear_file(session: Session, bf: BundleFile) -> None:
    """Remove partial staging of one file (restart after a crash mid-file)."""
    if bf.provider == "epss":
        session.execute(delete(StagedEpss).where(StagedEpss.import_id == bf.import_id))
    else:
        session.execute(delete(StagedRecord).where(StagedRecord.file_id == bf.id))


def stage_nvd(session: Session, bf: BundleFile, path: Path) -> int:
    rows, count, seen = [], 0, set()
    with path.open("r", encoding="utf-8", newline="\n") as fh:
        for line_no, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                norm = normalize(record)
            except (ValueError, RecordInvalid) as exc:
                _reject_record(bf, line_no, str(exc)[:300])
            if norm.cve_id in seen:
                _reject_record(bf, line_no, f"{norm.cve_id} appears twice in the file")
            seen.add(norm.cve_id)
            rows.append({"import_id": bf.import_id, "provider": "nvd", "file_id": bf.id, "line_no": line_no,
                         "record_key": norm.cve_id, "source_modified": norm.last_modified, "raw": record})
            count += 1
            if len(rows) >= BATCH:
                session.execute(insert(StagedRecord), rows)
                rows = []
    if rows:
        session.execute(insert(StagedRecord), rows)
    return count


KEV_REQUIRED = ("cveID", "vendorProject", "product", "dateAdded")


def stage_kev(session: Session, bf: BundleFile, path: Path, to_state: dict) -> int:
    try:
        catalog = json.loads(path.read_text(encoding="utf-8"))
        entries = catalog["vulnerabilities"]
        version = catalog["catalogVersion"]
    except (ValueError, KeyError, TypeError) as exc:
        _reject_record(bf, 0, f"KEV catalog malformed: {exc}")
    if not isinstance(entries, list):
        _reject_record(bf, 0, "KEV vulnerabilities is not a list")
    if str(version) != str(to_state.get("catalog_version")):
        _reject_record(bf, 0, f"catalogVersion {version} differs from manifest to_state "
                       f"{to_state.get('catalog_version')}")
    if "count" in catalog and catalog["count"] != len(entries):
        _reject_record(bf, 0, f"catalog count {catalog['count']} != {len(entries)} entries")
    rows, seen = [], set()
    for i, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or any(k not in entry for k in KEV_REQUIRED):
            _reject_record(bf, i, f"KEV entry lacks one of {KEV_REQUIRED}")
        cve = entry["cveID"]
        if not CVE_ID.match(str(cve)):
            _reject_record(bf, i, f"KEV entry has invalid cveID {cve!r}")
        if cve in seen:
            continue                                   # CISA occasionally lists a CVE twice: keep the first
        seen.add(cve)
        rows.append({"import_id": bf.import_id, "provider": "kev", "file_id": bf.id, "line_no": i,
                     "record_key": cve, "source_modified": None, "raw": entry})
    for start in range(0, len(rows), BATCH):
        session.execute(insert(StagedRecord), rows[start:start + BATCH])
    return len(entries)


def stage_epss(session: Session, bf: BundleFile, path: Path, to_state: dict) -> int:
    """COPY the EPSS CSV into stg_epss (about 300k rows) after validating every row."""
    count = 0
    raw_conn = session.connection().connection.driver_connection        # psycopg connection
    with path.open("r", encoding="utf-8", newline="") as fh:
        first = fh.readline().strip()
        if not first.startswith("#"):
            _reject_record(bf, 1, "EPSS file must start with '#model_version:...,score_date:...'")
        meta = dict(part.split(":", 1) for part in first.lstrip("#").split(",") if ":" in part)
        score_date = (meta.get("score_date") or "")[:10]
        if score_date != str(to_state.get("score_date")):
            _reject_record(bf, 1, f"score_date {score_date} differs from manifest to_state {to_state.get('score_date')}")
        reader = csv.reader(fh)
        header = next(reader, None)
        if header != ["cve", "epss", "percentile"]:
            _reject_record(bf, 2, f"unexpected EPSS header {header}")
        with raw_conn.cursor() as cur, cur.copy("COPY stg_epss (import_id, cve_id, epss, percentile) FROM STDIN") as cp:
            seen = set()
            for line_no, row in enumerate(reader, 3):
                if not row:
                    continue
                if len(row) != 3 or not CVE_ID.match(row[0]):
                    _reject_record(bf, line_no, f"malformed EPSS row {row[:3]}")
                try:
                    epss, pct = float(row[1]), float(row[2])
                except ValueError:
                    _reject_record(bf, line_no, f"non-numeric EPSS values {row[1:]}")
                if not (0 <= epss <= 1 and 0 <= pct <= 1):
                    _reject_record(bf, line_no, f"EPSS values out of range {row[1:]}")
                if row[0] in seen:
                    _reject_record(bf, line_no, f"{row[0]} listed twice")
                seen.add(row[0])
                cp.write_row((bf.import_id, row[0], epss, pct))
                count += 1
    return count


def mark_staged(session: Session, bf: BundleFile, count: int) -> None:
    if count != bf.records:
        raise BundleRejected("COUNT_MISMATCH", f"{bf.path}: {count} records, manifest says {bf.records}",
                             file=bf.path)
    session.execute(update(BundleFile).where(BundleFile.id == bf.id)
                    .values(status="staged", staged_records=count, staged_at=datetime.now(timezone.utc)))


def epss_meta(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        first = fh.readline().strip()
    return dict(part.split(":", 1) for part in first.lstrip("#").split(",") if ":" in part)

