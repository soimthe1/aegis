# Architecture

## Processes

| Process | Command | Role |
|---|---|---|
| app | `uvicorn aggregator.main:app` | Operator UI, JSON health/metrics. Never fetches or builds itself: it enqueues jobs. (`aggregator-migrate` runs migrations first.) |
| worker | `python -m aggregator.cli worker` | Claims and runs jobs; one worker is also the scheduler. Several workers may run. |
| database | the stack's `postgres` service (PostgreSQL 16) | All state, in its own role + database `aggregator`. Snapshot files (KEV/EPSS) live on disk under `data/snapshots/`. |

## Data flow

1. **Scheduler** (`scheduler.py`) - the worker that holds the session-level advisory lock `scheduler`
   enqueues, per configured slot, `sync` jobs per provider, NVD `reconcile` jobs and `bundle:delta` jobs.
   The idempotency key contains the slot start (`sched:sync:nvd:2026-10-08T10:00Z`), so a slot is
   enqueued once no matter how many workers or ticks. Deltas are not scheduled before a baseline exists;
   reconciliations only after a complete NVD corpus sync.
2. **Job queue** (`jobs.py`) - claim = `UPDATE ... WHERE id = (SELECT ... FOR UPDATE SKIP LOCKED LIMIT 1)`.
   Each claim takes a lease (`jobs.lease_seconds`), extended by a heartbeat thread. Failures requeue
   with exponential backoff until `max_attempts`; configuration errors (no baseline, bad key) fail at once.
   A handler that finds its resource busy raises `RetryLater` and is requeued without using an attempt.
   Expired leases (dead worker) are recovered: requeued, or failed when attempts are exhausted.
3. **Sync** (`sync.py` + `providers/`) - holds the advisory lock `provider-data:<name>` while writing.
   Every chunk is validated before it is stored; a validation error fails the run, keeps the cursor and
   marks the provider `invalid`. State per provider: `provider_state`; history: `sync_runs`.
   - **NVD**: first run = complete corpus via `startIndex` paging (no date filter, no age limit);
     the cursor becomes the time the baseline *started*. Later runs page `lastModStartDate/lastModEndDate`
     from `cursor - overlap_minutes` in windows of at most 120 days; the cursor advances per completed
     window. Records are upserted by `cve.id`, keeping the latest `lastModified`; the stored text is
     the compact source serialization in a `json` column (key order preserved) plus its SHA-256.
     Rate limiting: a minimum interval between requests (with/without API key), retries with
     exponential backoff (honouring `Retry-After`) on 403/429/5xx and transport errors.
   - **Reconciliation**: re-reads the whole corpus (or `lookback_days`) without moving the cursor,
     compares content hashes and repairs drift (content changed without a `lastModified` bump, or a
     record incremental syncs missed). Counted as `drift` in the run.
   - **KEV / EPSS**: download (EPSS follows its 302, gzip is decompressed), validate the whole file,
     store the bytes under `data/snapshots/<provider>/` and one row per dataset version; the newest
     `keep_snapshots` files are kept.
4. **Bundle build** (`bundles.py`) - one at a time (`bundle-build` lock), with every provider's data lock held.
   1. Coverage: NVD `to_state` = current cursor. Baseline: everything (`from_state` null). Delta:
      `from_state` = `to_state` of the last dispatched bundle. Recovery: `to_state` of the chosen
      sequence (or a timestamp); `covers_sequences` = every later dispatched sequence.
   2. Export by server-side cursor: records with `lastModified` in `(from, to]` **plus** records whose
      stored content changed after the previous bundle's export (late NVD arrivals inside the overlap,
      reconciliation repairs). "Changed after" uses the monotonic counter `nvd_change_seq` (every content
      change draws a number; each bundle stores the high-water mark), not a clock. Shipping more than the window is harmless by contract (5.2/5.3).
      Sorted by `lastModified`, then `cve.id` (C collation), split at 5000 lines, hashed while written,
      every line re-validated and checked against its stored SHA-256.
   3. Snapshots: latest KEV/EPSS file copied, SHA-256 re-checked, re-validated.
   4. An empty delta (no NVD records, same snapshot versions) is skipped when `bundles.skip_empty_delta`.
   5. Sequence: allocated from `producer_sequences` and committed **before** the archive is built, so a
      sequence is never reused even if the build later fails (gaps are harmless: `previous_sequence`
      chains dispatched bundles).
   6. Manifest -> JSON Schema validation (the contract schema file) + rules the schema cannot express ->
      exact bytes written -> Ed25519 signature over those bytes (`manifest.sig`) -> `checksums.sha256`.
   7. `7z a -t7z -m0=lzma2 -mx=<level>` (argument list, timeout, no shell), re-listed to check exactly
      the expected entries with forward-slash paths.
   8. Dispatch: `<file>.7z.sha256` then `<file>.7z`, each written as `.partial` and renamed; never
      overwritten. A failure removes partials; nothing partial is ever left in the dispatch directory.
   9. A dispatched baseline marks earlier bundles not yet acknowledged as `superseded` (informational).

## Database tables

| Table | Holds |
|---|---|
| `provider_state` | per provider: last attempt/success, cursor, baseline_complete, dataset version, run counters, failures, validation status, last error, last reconciliation |
| `sync_runs` | history of every sync run |
| `nvd_cve` | `cve_id` (PK, C collation), `last_modified`, `published`, `vuln_status`, `raw` (json), `content_sha256`, `first_seen`, `updated_at`, `change_seq`/`first_seq` (from sequence `nvd_change_seq`), `last_changed_run_id` |
| `snapshots` | KEV/EPSS dataset versions with file name, SHA-256, size, record count |
| `bundles` | every bundle: sequence, previous, type, recovery, file, size, archive SHA-256, key id, provider states (manifest section), files, exact manifest, status, acknowledgement (optional, for hand-carried transfers) |
| `producer_sequences` | last sequence per `producer.id` |
| `jobs` | queue with idempotency keys, leases, attempts |
| `workers` | heartbeats (readiness, System Health) |
| `web_sessions` | operator sessions (only the SHA-256 of the cookie token) |

## Clocks

Docker Desktop's VM clock (and so the database clock) can step back and forth by minutes. Nothing
correctness-relevant compares wall clocks across sources: local change tracking uses the sequence
`nvd_change_seq`, NVD windows use source timestamps, and liveness ages (worker heartbeat, scheduler)
are computed in SQL on the database clock and clamped at 0.

## Security

- Secrets only from the environment (`.env`); YAML with secret-looking keys is rejected.
- The signing seed is read from `BUNDLE_SIGNING_KEY` when signing; the application never writes or logs it (in the stack it lives only in the `keys` volume, mode 600).
- Subprocesses (7-Zip) use argument lists and timeouts, stdin closed; no `shell=True` anywhere.
- UI: session cookie `HttpOnly; SameSite=Strict` (`Secure` configurable), per-session CSRF token on every
  POST, form ids as idempotency keys (no double submits), strict CSP (`default-src 'self'`, no inline script),
  `X-Frame-Options: DENY`. Login (when `auth.ldap.enabled`): the user's own Active Directory bind over LDAPS/StartTLS, optional group check, 1 s delay on failure.
- Only SHA-256 is used (archives, files, manifest, keys); no MD5/SHA-1.

## Adding a provider (Microsoft, Red Hat, OSV, GHSA ...)

1. `aggregator/providers/<name>.py`: subclass `Provider` (incremental: implement `fetch_baseline`,
   `fetch_incremental`, `validate`, `store`, `write_data_files`) or `SnapshotProvider` (only `validate_file`).
2. Register it in `providers/__init__.py:REGISTRY`; add a `providers.<name>` section to both config files
   and a pydantic model in `config.py`.
3. Records need a table (migration) if incremental. The manifest entry, scheduling, UI cards and health
   checks follow automatically.

## UI

Server-rendered Jinja2, one CSS file, one small JS file, no CDN. Left navy side panel holds all
navigation and status; the top bar holds only logo, search, theme switch (light/dark tokens,
`[data-theme="dark"]`), language switch (English / Arabic with `dir="rtl"`, dictionary in
`web/i18n.py`) and the user name. Preferences: cookie + localStorage. Fonts: system fonts (Segoe UI /
Tahoma carry Arabic glyphs); nothing is fetched at runtime.
