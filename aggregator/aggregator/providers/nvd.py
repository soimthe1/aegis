"""NVD CVE API 2.0 (incremental by lastModified)."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..db import compact_json
from ..manifest import utc_iso
from ..models import NvdCve, SyncRun
from .base import Chunk, Export, Provider, ProviderValidationError, Selection, StoreResult

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


# The stored and shipped serialization of one record: key order kept, no whitespace.
compact = compact_json


def parse_nvd_time(value: object) -> datetime:
    """NVD timestamps are UTC without an offset ('2024-11-21T06:52:21.903')."""
    if not isinstance(value, str):
        raise ValueError("not a string")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def validate_record(rec: object) -> tuple[str, datetime, datetime | None, str | None]:
    """Return (id, lastModified, published, vulnStatus) or raise ProviderValidationError."""
    cve = rec.get("cve") if isinstance(rec, dict) else None
    if not isinstance(cve, dict):
        raise ProviderValidationError("nvd: record is not {'cve': {...}}")
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not CVE_RE.match(cve_id):
        raise ProviderValidationError(f"nvd: record without a valid cve.id ({str(cve_id)[:40]!r})")
    try:
        last_modified = parse_nvd_time(cve.get("lastModified"))
    except ValueError:
        raise ProviderValidationError(f"nvd: {cve_id} has no parseable lastModified") from None
    try:
        published = parse_nvd_time(cve["published"]) if "published" in cve else None
    except ValueError:
        raise ProviderValidationError(f"nvd: {cve_id} has an unparseable published date") from None
    status = cve.get("vulnStatus")
    if status is not None and not isinstance(status, str):
        raise ProviderValidationError(f"nvd: {cve_id} vulnStatus is not a string")
    return cve_id, last_modified, published, status


def split_windows(start: datetime, end: datetime, max_days: int) -> list[tuple[datetime, datetime]]:
    """Split (start, end] into consecutive windows of at most max_days (NVD allows 120)."""
    out, step = [], timedelta(days=max_days)
    while start < end:
        stop = min(start + step, end)
        out.append((start, stop))
        start = stop
    return out


def nvd_param(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds")  # ...T06:00:00.000+00:00


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


class NvdProvider(Provider):
    name = "nvd"
    coverage = "incremental"
    schema = "nvd-cve-api"
    schema_version = "2.0"
    media_type = "application/x-ndjson"

    def api_key(self) -> str:
        return self.settings.secret(self.conf.api_key_env)

    def min_interval(self) -> float:
        c = self.settings.cfg.providers.nvd
        return c.delay_with_key_seconds if self.settings.secret(c.api_key_env) else c.delay_without_key_seconds

    # ---- fetching -------------------------------------------------------------------------------
    def _fixture_records(self) -> list[dict]:
        out = []
        for path in sorted(self.settings.path(self.conf.fixture_path).glob("*.json")):
            page = json.loads(path.read_text(encoding="utf-8"))
            out += page.get("vulnerabilities", [])
        return out

    def _pages(self, extra: dict) -> Iterator[list[dict]]:
        headers = {"apiKey": self.api_key()} if self.api_key() else None
        start = 0
        while True:
            params = {**extra, "startIndex": start, "resultsPerPage": self.conf.results_per_page}
            data = self.http.get_json(self.conf.base_url, params=params, headers=headers)
            if not isinstance(data, dict) or data.get("format") != "NVD_CVE" or not isinstance(data.get("vulnerabilities"), list):
                raise ProviderValidationError("nvd: response is not an NVD_CVE 2.0 document")
            vulns, total = data["vulnerabilities"], int(data.get("totalResults", 0))
            yield vulns
            start += len(vulns)
            if not vulns or start >= total:
                return

    def fetch_baseline(self) -> Iterator[Chunk]:
        # The cursor becomes the time the baseline STARTED: records modified while paging through
        # the corpus are picked up again by the first incremental run.
        started = now_utc()
        if self.conf.mode == "fixture":
            recs = self._fixture_records()
            step = self.conf.results_per_page
            for i in range(0, len(recs), step):
                yield Chunk(records=recs[i:i + step])
        else:
            for page in self._pages({}):
                yield Chunk(records=page)
        yield Chunk(cursor=started)

    def fetch_incremental(self, cursor: datetime | None, until: datetime | None = None) -> Iterator[Chunk]:
        if cursor is None:
            raise ValueError("nvd: incremental fetch needs a cursor (run a baseline sync first or pass --since)")
        start = cursor - timedelta(minutes=self.conf.overlap_minutes)
        end = until or now_utc()
        fixture = self._fixture_records() if self.conf.mode == "fixture" else None
        for w_start, w_end in split_windows(start, end, self.conf.max_window_days):
            if fixture is not None:
                yield Chunk(records=[r for r in fixture if w_start < _lm(r) <= w_end])
            else:
                for page in self._pages({"lastModStartDate": nvd_param(w_start), "lastModEndDate": nvd_param(w_end)}):
                    yield Chunk(records=page)
            yield Chunk(cursor=w_end)  # window complete

    def validate(self, chunk: Chunk) -> None:
        for rec in chunk.records:
            validate_record(rec)

    # ---- storing --------------------------------------------------------------------------------
    def store(self, session: Session, chunk: Chunk, run: SyncRun, reconcile: bool = False) -> StoreResult:
        result = StoreResult()
        latest: dict[str, tuple] = {}
        for rec in chunk.records:
            cve_id, lm, pub, status = validate_record(rec)
            if cve_id not in latest or lm >= latest[cve_id][0]:
                latest[cve_id] = (lm, pub, status, rec)
        if not latest:
            return result
        existing = {r.cve_id: r for r in session.execute(
            select(NvdCve.cve_id, NvdCve.last_modified, NvdCve.content_sha256)
            .where(NvdCve.cve_id.in_(list(latest)))).all()}
        rows = []
        for cve_id, (lm, pub, status, rec) in latest.items():
            body = compact(rec)
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            old = existing.get(cve_id)
            if old is None:
                result.new += 1
            elif old.content_sha256 == digest or lm < old.last_modified:
                result.unchanged += 1  # identical, or older than what we hold: keep the latest
                continue
            elif lm == old.last_modified:
                result.drift += 1  # content changed without a lastModified bump
            else:
                result.modified += 1
            rows.append({"cve_id": cve_id, "last_modified": lm, "published": pub, "vuln_status": status,
                         "raw": rec, "content_sha256": digest, "last_changed_run_id": run.id})
        if reconcile:  # anything a reconciliation has to write was missed by incremental syncs
            result.drift += result.new + result.modified
        if rows:
            seq = text("nextval('nvd_change_seq')")
            stmt = insert(NvdCve).values([{**r, "first_seen": func.clock_timestamp(), "updated_at": func.clock_timestamp(),
                                           "change_seq": seq, "first_seq": seq} for r in rows])
            ex = stmt.excluded
            stmt = stmt.on_conflict_do_update(index_elements=[NvdCve.cve_id], set_={
                "last_modified": ex.last_modified, "published": ex.published, "vuln_status": ex.vuln_status,
                "raw": ex.raw, "content_sha256": ex.content_sha256, "updated_at": ex.updated_at,
                "change_seq": ex.change_seq,
                "last_changed_run_id": ex.last_changed_run_id,
            })
            session.execute(stmt)
        return result

    # ---- exporting ------------------------------------------------------------------------------
    def write_data_files(self, session: Session, out_dir: Path, selection: Selection | None) -> Export:
        assert selection is not None
        where, params = ["last_modified <= :to_state"], {"to_state": selection.to_state}
        if selection.from_state is not None:
            cond = "last_modified > :from_state"
            params["from_state"] = selection.from_state
            if selection.changed_since is not None:
                cond = f"({cond} OR change_seq > :changed_since)"
                params["changed_since"] = selection.changed_since
            where.append(cond)
        sql = text(f"""SELECT cve_id, raw::text AS line, content_sha256, vuln_status, first_seq
                       FROM nvd_cve WHERE {' AND '.join(where)}
                       ORDER BY last_modified, cve_id""")
        writer = _NdjsonWriter(out_dir, self.settings.cfg.bundles.nvd_lines_per_file)
        counts = {"total": 0, "new": 0, "modified": 0, "rejected": 0}
        try:
            # Server-side cursor: the corpus is streamed, never held in memory.
            result = session.connection().execution_options(stream_results=True, yield_per=2000).execute(sql, params)
            for row in result:
                rec = json.loads(row.line)
                cve_id, _, _, _ = validate_record(rec)
                if cve_id != row.cve_id or hashlib.sha256(row.line.encode("utf-8")).hexdigest() != row.content_sha256:
                    raise ProviderValidationError(f"nvd: stored record {row.cve_id} is corrupted")
                writer.write(row.line)
                counts["total"] += 1
                is_new = selection.from_state is None or (
                    selection.changed_since is not None and row.first_seq > selection.changed_since)
                counts["new" if is_new else "modified"] += 1
                counts["rejected"] += row.vuln_status == "Rejected"
        finally:
            writer.close()
        to_iso = utc_iso(selection.to_state)
        return Export(files=writer.files, record_counts=counts,
                      from_state=None if selection.from_state is None else {"last_modified": utc_iso(selection.from_state)},
                      to_state={"last_modified": to_iso}, dataset_version=to_iso)


def _lm(rec: dict) -> datetime:
    return parse_nvd_time(rec["cve"]["lastModified"])


class _NdjsonWriter:
    """Rolls data/nvd/cve-NNNNNN.ndjson files at max_lines, hashing while writing."""

    def __init__(self, out_dir: Path, max_lines: int) -> None:
        self.dir = out_dir / "data" / "nvd"
        self.max_lines = max_lines
        self.files: list[dict] = []
        self._fh = None
        self._hash = None
        self._lines = 0
        self._size = 0

    def write(self, line: str) -> None:
        if self._fh is None or self._lines >= self.max_lines:
            self._roll()
        data = (line + "\n").encode("utf-8")
        self._fh.write(data)
        self._hash.update(data)
        self._lines += 1
        self._size += len(data)

    def _roll(self) -> None:
        self._finish()
        self.dir.mkdir(parents=True, exist_ok=True)
        rel = f"data/nvd/cve-{len(self.files) + 1:06d}.ndjson"
        self.files.append({"path": rel, "provider": "nvd"})
        self._fh = (self.dir / Path(rel).name).open("wb")
        self._hash, self._lines, self._size = hashlib.sha256(), 0, 0

    def _finish(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self.files[-1].update(sha256=self._hash.hexdigest(), size=self._size, records=self._lines,
                                  media_type="application/x-ndjson")
            self._fh = None

    def close(self) -> None:
        self._finish()
