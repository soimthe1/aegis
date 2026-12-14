"""Provider parsing/validation and HTTP behaviour with httpx.MockTransport (no network)."""
import gzip
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from aggregator.http import FetchError, Http
from aggregator.providers.base import Chunk, ProviderValidationError
from aggregator.providers.epss import EpssProvider, validate_epss_lines
from aggregator.providers.kev import validate_kev
from aggregator.providers.nvd import NvdProvider, split_windows, validate_record

from .conftest import FIXTURES, make_settings

UTC = timezone.utc


def fixture_records():
    return json.loads((FIXTURES / "nvd" / "cves-page-0001.json").read_text(encoding="utf-8"))["vulnerabilities"]


def http(handler, sleeps=None, retries=3):
    return Http(timeout=5, max_retries=retries, backoff=1, transport=httpx.MockTransport(handler),
                sleep=(sleeps.append if sleeps is not None else (lambda s: None)))


# ---- NVD ----------------------------------------------------------------------------------------
def test_fixture_set_is_realistic():
    recs = fixture_records()
    ids = {r["cve"]["id"] for r in recs}
    assert 15 <= len(recs) <= 25
    assert {"CVE-2021-44228", "CVE-2024-3094", "CVE-2025-0411", "CVE-2023-4863", "CVE-2022-3602"} <= ids
    statuses = {r["cve"]["id"]: r["cve"]["vulnStatus"] for r in recs}
    assert "Rejected" in statuses.values()
    assert any(r["cve"]["vulnStatus"] == "Awaiting Analysis" and "configurations" not in r["cve"] for r in recs)
    assert any(cfg.get("operator") == "AND" for r in recs for cfg in r["cve"].get("configurations", []))
    for r in recs:
        validate_record(r)


def test_validate_record():
    rec = fixture_records()[0]
    cve_id, lm, pub, status = validate_record(rec)
    assert cve_id.startswith("CVE-") and lm.tzinfo is not None and status
    for bad in ({}, {"cve": []}, {"cve": {"id": "XYZ-1", "lastModified": "2024-01-01T00:00:00.000"}},
                {"cve": {"id": "CVE-2024-1234"}}, {"cve": {"id": "CVE-2024-1234", "lastModified": "yesterday"}},
                {"cve": {"id": "CVE-2024-1234", "lastModified": "2024-01-01T00:00:00", "vulnStatus": 3}}):
        with pytest.raises(ProviderValidationError):
            validate_record(bad)
    assert validate_record({"cve": {"id": "CVE-2026-105782", "lastModified": "2026-10-07T12:00:00.123"}})[0] == "CVE-2026-105782"


def test_split_windows_respects_120_day_limit():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(days=300)
    w = split_windows(start, end, 120)
    assert len(w) == 3 and w[0] == (start, start + timedelta(days=120)) and w[-1][1] == end
    assert all(b - a <= timedelta(days=120) for a, b in w)
    assert all(w[i][1] == w[i + 1][0] for i in range(len(w) - 1))
    assert split_windows(start, start, 120) == []
    assert split_windows(start, start + timedelta(hours=2), 120) == [(start, start + timedelta(hours=2))]


def _nvd_page(recs, start, total):
    return {"resultsPerPage": len(recs), "startIndex": start, "totalResults": total, "format": "NVD_CVE",
            "version": "2.0", "timestamp": "2026-10-08T08:00:00.000", "vulnerabilities": recs}


def test_nvd_incremental_paging_windows_overlap_and_api_key(tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "test-key-123")
    settings = make_settings(tmp_path, lambda d: d["providers"]["nvd"].update(mode="live", results_per_page=2))
    recs = fixture_records()[:3]
    seen = []

    def handler(request: httpx.Request):
        q = {k: v[0] for k, v in parse_qs(urlparse(str(request.url)).query).items()}
        seen.append((q, request.headers.get("apiKey")))
        start = int(q["startIndex"])
        return httpx.Response(200, json=_nvd_page(recs[start:start + 2], start, len(recs)))

    p = NvdProvider(settings, http(handler))
    cursor = datetime(2026, 1, 1, tzinfo=UTC)
    until = cursor + timedelta(days=130)
    chunks = list(p.fetch_incremental(cursor, until))
    # two windows (overlap pushes the first start back 15 min), each two pages, each followed by a cursor chunk
    windows = [c.cursor for c in chunks if c.cursor]
    assert windows[-1] == until and len(windows) == 2
    first = seen[0][0]
    assert first["lastModStartDate"] == "2025-12-31T23:45:00.000+00:00"
    assert first["resultsPerPage"] == "2" and first["startIndex"] == "0"
    assert {s[0]["startIndex"] for s in seen} == {"0", "2"}
    assert all(key == "test-key-123" for _, key in seen)
    assert sum(len(c.records) for c in chunks) == 6  # 3 records x 2 windows


def test_nvd_retries_on_rate_limit_and_server_errors(tmp_path):
    settings = make_settings(tmp_path, lambda d: d["providers"]["nvd"].update(mode="live"))
    calls, sleeps = [], []
    responses = [httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(403), httpx.Response(503),
                 httpx.Response(200, json=_nvd_page(fixture_records()[:1], 0, 1))]

    def handler(request):
        calls.append(request)
        return responses[len(calls) - 1]

    h = http(handler, sleeps, retries=5)
    p = NvdProvider(settings, h)
    chunks = list(p.fetch_baseline())
    assert len(calls) == 4 and h.retries == 3
    assert 7 in sleeps  # Retry-After honoured
    assert sum(len(c.records) for c in chunks) == 1 and chunks[-1].cursor is not None


def test_nvd_gives_up_and_does_not_retry_client_errors(tmp_path):
    settings = make_settings(tmp_path, lambda d: d["providers"]["nvd"].update(mode="live"))
    p = NvdProvider(settings, http(lambda r: httpx.Response(503), retries=2))
    with pytest.raises(FetchError, match="giving up after 3 attempts"):
        list(p.fetch_baseline())
    calls = []
    p = NvdProvider(settings, http(lambda r: calls.append(r) or httpx.Response(404, headers={"message": "Invalid apiKey"})))
    with pytest.raises(FetchError, match="404"):
        list(p.fetch_baseline())
    assert len(calls) == 1


def test_nvd_rejects_non_nvd_documents(tmp_path):
    settings = make_settings(tmp_path, lambda d: d["providers"]["nvd"].update(mode="live"))
    p = NvdProvider(settings, http(lambda r: httpx.Response(200, json={"hello": "world"})))
    with pytest.raises(ProviderValidationError):
        list(p.fetch_baseline())


def test_nvd_rate_limit_delay_depends_on_api_key(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    assert NvdProvider(settings).http.min_interval == settings.cfg.providers.nvd.delay_without_key_seconds
    monkeypatch.setenv("NVD_API_KEY", "k")
    assert NvdProvider(settings).http.min_interval == settings.cfg.providers.nvd.delay_with_key_seconds


# ---- KEV ----------------------------------------------------------------------------------------
def test_kev_validation():
    data = json.loads((FIXTURES / "kev" / "known_exploited_vulnerabilities.json").read_text(encoding="utf-8"))
    meta = validate_kev(data)
    assert meta["dataset_version"] == data["catalogVersion"] and meta["records"] == data["count"]
    assert meta["to_state"] == {"catalog_version": data["catalogVersion"], "date_released": data["dateReleased"]}
    for breaker in (lambda d: d.update(count=d["count"] + 1), lambda d: d.pop("catalogVersion"),
                    lambda d: d["vulnerabilities"][0].pop("cveID"), lambda d: d.update(vulnerabilities={})):
        bad = json.loads(json.dumps(data))
        breaker(bad)
        with pytest.raises(ProviderValidationError):
            validate_kev(bad)


# ---- EPSS ---------------------------------------------------------------------------------------
EPSS = "#model_version:v2026.06.15,score_date:2026-10-07T12:00:27Z\ncve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2024-3094,0.84,0.99\n"


def test_epss_validation():
    meta = validate_epss_lines(EPSS.splitlines(True))
    assert meta == {"dataset_version": "2026-10-07", "records": 2,
                    "to_state": {"score_date": "2026-10-07", "model_version": "v2026.06.15"}}
    bad_cases = [EPSS.replace("#model_version", "#model"), EPSS.replace("cve,epss,percentile", "cve,score"),
                 EPSS.replace("0.94358", "1.5"), EPSS.replace("0.84", "abc"), EPSS.replace("CVE-2024-3094", "X-1"),
                 EPSS.replace(",0.99\n", ",0.99,7\n"), "\n".join(EPSS.splitlines()[:2])]
    for bad in bad_cases:
        with pytest.raises(ProviderValidationError):
            validate_epss_lines(bad.splitlines(True))
    with open(FIXTURES / "epss" / "epss_scores-current.csv", encoding="utf-8", newline="") as fh:
        assert validate_epss_lines(fh)["records"] > 20


def test_epss_gzip_download_follows_redirect(tmp_path):
    settings = make_settings(tmp_path, lambda d: d["providers"]["epss"].update(mode="live"))
    body = gzip.compress(EPSS.encode())
    hits = []

    def handler(request):
        hits.append(str(request.url))
        if request.url.host == "epss.empiricalsecurity.com":
            return httpx.Response(302, headers={"Location": "https://cdn.example.test/epss.csv.gz"})
        return httpx.Response(200, content=body, headers={"Content-Type": "application/gzip"})

    p = EpssProvider(settings, http(handler))
    gen = p.fetch_baseline()
    chunk: Chunk = next(gen)
    p.validate(chunk)
    assert chunk.file.read_text(encoding="utf-8") == EPSS  # stored decompressed, byte-exact
    assert chunk.meta["records"] == 2 and chunk.meta["dataset_version"] == "2026-10-07"
    assert len(chunk.meta["sha256"]) == 64 and len(hits) == 2
    gen.close()
    assert not chunk.file.exists()  # temp file cleaned up


def test_epss_corrupt_gzip_is_a_validation_error(tmp_path):
    settings = make_settings(tmp_path, lambda d: d["providers"]["epss"].update(mode="live"))
    p = EpssProvider(settings, http(lambda r: httpx.Response(200, content=b"\x1f\x8b" + b"garbage" * 10)))
    with pytest.raises(ProviderValidationError, match="corrupt gzip"):
        for chunk in p.fetch_baseline():
            p.validate(chunk)
