# Manager - architecture

The analysis application ("Aegis Vulnerability Intelligence" in the UI). It can run next to the aggregator
(root `docker-compose.yaml`) or alone on an air-gapped network. It answers:

> Which software that actually exists in our organisation is vulnerable, how dangerous is that
> to us, where does it exist, and what should we fix first?

It is **not** a scanner. Two inputs, one output:

```
 signed .7z bundles                    software catalogue CSV (the user)
 from the aggregator:                  "what do we own and where"
 NVD, CISA KEV, EPSS
            |                                     |
            v                                     v
   bundle intake + verification          snapshot import (mark-and-sweep)
   staging -> atomic merge               software identity resolution
            |                                     |
            +-----------> matching engine <-------+
                          (deterministic, two-way)
                                  |
                              exposures -> organisational risk -> dashboards,
                                           remediation, exceptions, alerts, reports
```

## 1. Boundaries

| Owner | Owns | Never does |
|---|---|---|
| the user's catalogue (CSV) | assets, installed software, asset context | vulnerability analysis |
| aggregator (internet side) | acquisition, validation, packaging, signing | talking to the manager except through bundles |
| this application | vulnerability knowledge base, identity resolution, matching, exposure, risk, response | scanning, discovery, internet access |

The only exchange with the aggregator is the bundle contract (`docs/contracts/offline-bundle-v1.md`).
The catalogue format is [inventory-csv.md](inventory-csv.md).

## 2. Processes

One image, three roles (modular monolith, no message broker):

| Process | Command | Does |
|---|---|---|
| `app` | `uvicorn app.main:app` | REST API under `/api`, serves the built UI, health/readiness |
| `worker` | `python -m app.worker` | durable job queue consumer + single-instance scheduler |
| `postgres` service | PostgreSQL 16 | all state, in the app's own database (the aggregator has its own) |

The integration tests feed the real snapshot sync from an in-memory inventory (`backend/tests/inventory_fixture/`).

### Job queue (`app/jobs`)

`job` table; workers claim with `SELECT ... FOR UPDATE SKIP LOCKED`, set a lease
(`lease_expires_at`) and heartbeat while running. A lease that expires (worker crash) is recovered:
requeued with backoff while `attempts < max_attempts`, otherwise marked `failed`. `idempotency_key`
(unique while queued/running) prevents duplicate work. Handlers are idempotent so any job can be
retried. The scheduler holds a PostgreSQL advisory lock so only one worker schedules periodic work:
bundle intake scan, catalogue folder scan, full reconciliation, exception expiry, alert
evaluation, daily metric snapshot, retention, scheduled reports.

## 3. Modules (`backend/app`)

| Module | Responsibility |
|---|---|
| `config.py` | settings loader (config.yaml / .env), validation (unknown keys, secrets in YAML) |
| `db.py`, `models/` | SQLAlchemy models, sessions; Alembic migrations in `backend/alembic` |
| `core/versions.py` | vendor-aware version comparison (never string comparison) |
| `core/cpe.py` | CPE 2.3 formatted-string parsing with escape handling |
| `bundles/` | archive safety (7-Zip CLI), trust store, signature verification, staging, merge, coverage/gap tracking, rollback |
| `vulns/` | NVD record normalisation (CVSS, CWE, references, configurations, CNA affected data), revisions, timeline |
| `inventory/` | software catalogue: CSV parsing (`files.py`), full-snapshot sync with mark-and-sweep (`sync.py`) |
| `software/` | software identity resolution engine, mapping rules, mapping review |
| `matching/` | deterministic applicability engine, incremental (both directions) and full reconciliation |
| `risk/` | configurable organisational risk model, explanations, history |
| `exposures/` | exposure lifecycle, asset propagation, history |
| `remediation/` | campaigns, tasks, exceptions + approvals + expiry |
| `alerts/` | alert rules, evaluation, internal delivery (in-app, syslog, webhook, SMTP if configured) |
| `reports/` | analytics queries, report templates, CSV/XLSX/PDF generation |
| `auth/` | sign-in (Active Directory over LDAP when `auth.ldap.enabled`, otherwise none), sessions, CSRF, RBAC, service tokens |
| `admin/` | settings, service accounts, tags, audit log, system information, config export |
| `api/` | FastAPI routers, one per area |

## 4. Data model

PostgreSQL, one schema. Main tables and why they exist:

**Knowledge base** (from bundles; global truth, never edited by users)
- `vulnerability` - one row per CVE: current normalised state (status, CVSS chosen by
  precedence v4.0 > v3.1 > v3.0 > v2 primary, CWE ids, dates, KEV/EPSS denormalised for filtering,
  `applicability_status`), `current_revision_id`.
- `vulnerability_revision` - every distinct source version of a CVE: raw NVD JSON, content hash,
  source `lastModified`, bundle, ingest time and a computed change summary (severity changed,
  ranges changed, status changed ...). Drives the timeline and rollback.
- `cvss_metric`, `vulnerability_reference`, `vulnerability_weakness` - normalised children of the current revision.
- `affected_configuration` - one row per NVD configuration with its shape
  (`or`, `and_platform`, `unsupported`) and platform criteria.
- `cpe_match` - every vulnerable `cpeMatch` criterion with parsed part/vendor/product/version/update
  and version range bounds. Indexed by `(part, vendor, product)`: this is the narrowing index for matching.
- `cna_affected` - CNA-provided `affected` vendor/product/version data, used only to raise
  *review items* for CVEs NVD has not analysed yet (never to create confirmed exposures).
- `kev_entry` (+ `kev_entry_history`), `epss_score` (+ `epss_history` for exposed CVEs).
- `source_state` - per provider dataset version / to_state; `coverage_interval` - covered
  `(from_state, to_state]` intervals per incremental provider; gaps are computed from them.

**Bundles**: `bundle` (signed manifest facts), `bundle_file`, `bundle_import`,
`bundle_import_stage`, `bundle_import_error`, `stg_record` (staging, per import).

**Inventory** (the latest catalogue snapshot, with history): `asset`, `asset_service`,
`software_observation` (one row per distinct name/version/publisher/platform), `installation`
(asset x observation), `swip_sync_state`, `swip_sync_run` (historical table names: one row per import).

**Identity**: `software_product` (canonical vendor/product, CPE part/vendor/product, version
scheme), `software_version` (product x canonical version - **the matching unit**),
`software_alias`, `software_mapping_rule`, `mapping_decision` (review history).
Observations point at a `software_version` with a confidence and resolution status.

**Exposure**: `exposure` (vulnerability x software_version; status, match status, evidence,
first unaffected version if the source states one, cached asset/server/workstation counts, risk),
`exposure_event` (history), `applicability_review` (ambiguous/unsupported/unanalysed cases),
`risk_model`, `risk_score_history`, `metric_snapshot` (daily trend points).

**Response**: `remediation_campaign`, `remediation_task`, `remediation_note`, `risk_exception`,
`exception_decision`.

**Platform**: `user_account`, `user_session`, `service_account`, `audit_event`,
`application_setting`, `alert_rule`, `alert`, `saved_view`, `tag`, `entity_tag`,
`report_run`, `report_schedule`, `reconciliation_run`, `job`, `system_state` (mode lock).

## 5. Bundle import lifecycle

```
received -> verified -> extracted -> staged -> merged -> matched -> risk_calculated -> completed
                \ any failure before "merged": nothing touched the knowledge base; archive quarantined
```

1. **received** - archive copied into the work area, SHA-256 computed, duplicate check.
2. **verified** - entries listed (no extraction): path allow-list, no links, size/ratio/entry limits.
   Only `manifest.json` + `manifest.sig` extracted; Ed25519 signature checked against the trust store
   (key status, validity window; a trust store with a `"demo": true` entry is invalid); manifest validated against the
   contract JSON schema; file name, sequence (duplicate / conflict / gap) and file list checked.
3. **extracted** - full extraction into a fresh directory; only regular files allowed; every
   file's size and SHA-256 checked against the signed manifest.
4. **staged** - files streamed line by line, validated and copied into `stg_record` in batches,
   one checkpoint per file (restart resumes at the first unstaged file).
5. **merged** - **one database transaction**: NVD records upserted (newer `lastModified` only),
   new revisions recorded, normalised children replaced, KEV/EPSS snapshots applied if newer,
   coverage intervals and source state advanced, the list of changed CVEs written. A crash rolls the
   whole merge back; retrying is safe.
6. **matched** - incremental matching for the changed CVEs (stream A, below).
7. **risk_calculated** - risk recomputed for exposures whose inputs changed (KEV, EPSS, CVSS).
8. **completed** - archive moved to the archive directory, alerts evaluated.

## 6. Matching lifecycle

All matching goes through one deterministic function, `matching.engine.rematch(scope)`. The scope
decides what is compared; the evaluation is always the same:

| Trigger | Scope |
|---|---|
| Stream A - new/modified/rejected CVE (bundle merge) | those CVEs x software versions whose product shares a `(part, vendor, product)` with the CVE's criteria **or** already has an exposure for it |
| Stream B - new software, new version, changed mapping (catalogue import, analyst approval) | those software versions x CVEs with a criterion on their product |
| Software removed (missing from the next catalogue snapshot) | exposures of software versions with no remaining installations are resolved; re-appearance re-opens |
| Full reconciliation (scheduled, e.g. weekly) | every present software version x every candidate CVE; differences are fixed and counted as *drift* |

Evaluation of one (CVE, software version):

1. CVE rejected -> no exposure (existing ones resolved, reason "rejected by source").
2. For each configuration of the CVE:
   - shape `or`: any vulnerable criterion that matches makes it applicable -> **confirmed**;
   - shape `and_platform` (one vulnerable node + non-vulnerable platform nodes, "running on"):
     a match is **conditional** (platform condition not verified) and shown with that warning;
   - shape `unsupported` (negation, nested/multi-vulnerable AND): no exposure; an
     `applicability_review` item is opened when the product matches, so nothing is silently dropped.
3. A criterion matches when part/vendor/product are equal, then:
   - version range fields present -> compare with `core.versions` (inclusive/exclusive bounds);
   - exact version in the criterion -> version equality (scheme aware);
   - version `*` with no range -> all versions (evidence says so);
   - version `-` (not applicable) or an update qualifier we cannot evaluate -> conditional.
4. The strongest result wins (confirmed > conditional). Evidence records observed product/version,
   canonical identity, CPE criterion, range, configuration, revision, mapping confidence.
5. CVEs without NVD configurations but with CNA `affected` data naming a catalogued product open
   an `applicability_review` item ("not yet analysed by NVD"). Analysts may confirm (creates an
   exposure with match status `analyst_confirmed`) or dismiss.

Only observations resolved with high confidence or approved by an analyst take part. Low-confidence
identities stay in Software Mapping Review and never become findings on their own.

"First unaffected version" is shown only when a matching criterion carries `versionEndExcluding`
(source-stated); otherwise the UI says "No confirmed fixed version available".

## 7. Organisational risk

`score = 100 * sum(w_i * x_i) / sum(w_i)` over **available** inputs, where inputs are CVSS/10,
KEV (0/1), EPSS probability, asset context (breadth of affected assets, servers, catalogue criticality
when supplied). Inputs the catalogue does not provide are marked unknown and dropped from the denominator,
and the explanation says so. Exceptions do not change the score; they change the exposure state.
Weights and band thresholds live in versioned `risk_model` rows edited in Administration; a change
triggers a recalculation job. Every score keeps model version, inputs and explanation.

## 8. Freshness and degraded states

Two independent clocks are always shown: vulnerability intelligence age (newest imported bundle's
`created_at`) and inventory age (last successful catalogue import). Each has a stale threshold. Coverage
gaps (section 5.2 of the bundle contract) put intelligence into **degraded** state until closed.

## 9. Data sources and safety rules

The application runs on real data only: inventory from the user's catalogue snapshots (inventory-csv.md),
vulnerability intelligence only from signed bundles of the aggregator, software mappings only from analyst
decisions and mapping rules. Enforced in code:

| Rule | Where |
|---|---|
| an empty or malformed catalogue file is refused before anything changes (it would otherwise mark the estate removed) | `inventory/files.py` |
| a trust store entry flagged `"demo": true` makes the trust store invalid (`TRUST_STORE_INVALID`): no bundle is imported | `bundles/trust.py` |
| the application refuses to start on a database whose `system_state` `installation` row says `"mode": "demo"` (created by the former demo mode) | `bootstrap.py` |
| with `auth.ldap.enabled: true` every request needs a directory sign-in, a break-glass account from `create-admin` or a service token; with it off the app is open (documented as trusted-network only) | `config.py`, `auth/` |

## 10. Security

Signature before trust; archive allow-list and limits; extraction into fresh directories; 7-Zip
called with argument lists and timeouts; sessions in HttpOnly SameSite=Strict cookies with CSRF
header on mutations; RBAC on every route; security headers; no CDN or internet calls; secrets only in
env; audit trail with before/after for every decision and setting change.
