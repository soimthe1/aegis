"""HTTP client with retries, backoff and a minimum interval between requests (rate limiting)."""
from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Callable

import httpx

from . import __version__

log = logging.getLogger(__name__)
USER_AGENT = f"aegis-aggregator/{__version__}"
RETRY_STATUS = {403, 429, 500, 502, 503, 504}
MAX_BACKOFF = 300.0


class FetchError(RuntimeError):
    pass


class Http:
    """One client per provider run. `retries` counts retried requests for the sync state."""

    def __init__(self, *, timeout: float, max_retries: int, backoff: float, min_interval: float = 0.0,
                 transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep) -> None:
        self.client = httpx.Client(timeout=timeout, follow_redirects=True, transport=transport,
                                   headers={"User-Agent": USER_AGENT})
        self.max_retries = max_retries
        self.backoff = backoff
        self.min_interval = min_interval
        self.sleep = sleep
        self.retries = 0
        self._last = 0.0

    def close(self) -> None:
        self.client.close()

    def _pace(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            self.sleep(wait)
        self._last = time.monotonic()

    def _delay(self, attempt: int, response: httpx.Response | None) -> float:
        retry_after = response.headers.get("Retry-After") if response is not None else None
        if retry_after and retry_after.isdigit():
            return min(float(retry_after), MAX_BACKOFF)
        return min(self.backoff * (2 ** attempt), MAX_BACKOFF)

    def _send(self, url: str, params: dict | None, headers: dict | None, dest: Path | None) -> httpx.Response:
        for attempt in range(self.max_retries + 1):
            self._pace()
            response = None
            try:
                with self.client.stream("GET", url, params=params, headers=headers) as response:
                    if response.status_code == 200:
                        if dest is None:
                            response.read()
                        else:
                            with dest.open("wb") as fh:
                                for block in response.iter_bytes(1 << 20):
                                    fh.write(block)
                        return response
                    response.read()
                    if response.status_code not in RETRY_STATUS:
                        # NVD explains bad parameters in a "message" header.
                        msg = response.headers.get("message", "")
                        raise FetchError(f"HTTP {response.status_code} from {url} {msg}".strip())
                    reason = f"HTTP {response.status_code}"
            except httpx.TransportError as exc:  # timeouts, connection errors, broken streams
                reason = f"{type(exc).__name__}: {exc}"
            if attempt == self.max_retries:
                raise FetchError(f"{url}: giving up after {attempt + 1} attempts ({reason})")
            delay = self._delay(attempt, response)
            self.retries += 1
            log.warning("request failed, retrying", extra={"url": url, "reason": reason, "retry_in_s": delay})
            self.sleep(delay)
        raise AssertionError("unreachable")

    def get_json(self, url: str, params: dict | None = None, headers: dict | None = None):
        response = self._send(url, params, headers, None)
        try:
            return response.json()
        except ValueError as exc:
            raise FetchError(f"{url}: response is not JSON ({exc})") from None

    def download(self, url: str, dest: Path, headers: dict | None = None) -> None:
        self._send(url, None, headers, dest)
