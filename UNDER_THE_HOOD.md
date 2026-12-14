# Under the hood

A guided tour of the techniques and decisions behind Aegis: **what** each one is, **where** it lives, **why** it
was chosen, and the **alternative** that was considered. Read it from time to time; it changes with the code.

---

## Architecture

**Two applications joined only by a signed file format.**
- *Where:* `aggregator/` (feed gateway) and `backend/` + `frontend/` (manager). The contract is
  `docs/contracts/offline-bundle-v1.md`, with its JSON schema copied into both sides.
- *Why:* the side that talks to the internet and the side that holds your estate never share code, a database or a
  network call. The same manager runs next to the aggregator or on a sealed network, fed by a USB stick, without a
  single change.
- *Alternative:* one service that calls the NVD API directly (simpler, but useless on an air-gapped network and a
  direct internet dependency for the system that holds your inventory).

**A modular monolith per side, PostgreSQL as the only infrastructure.**
- *Where:* each side is one image with two roles, the web process (`uvicorn`) and a worker (`app.worker`,
  `aggregator.worker`). `docker-compose.yaml` runs one PostgreSQL with two databases (`docker/postgres-init.sh`).
- *Why:* one thing to back up, one thing to monitor, and transactions that cover everything a step changes.
- *Alternative:* a message broker plus microservices (more moving parts than a single team or a sealed network wants).

**Zero-touch first start.**
- *Where:* the `init` service in `docker-compose.yaml` generates an Ed25519 signing key into the `keys` volume
  and writes the manager's trust store from it; the aggregator builds the first baseline by itself (`auto_baseline`).
- *Why:* the only thing a new user has to supply is the software catalogue. No keys to copy, no first bundle to build by hand.
- *Alternative:* a setup guide with key generation commands (every manual step is a place a first-time user gives up).

## Getting the intelligence (aggregator)

**NVD synced incrementally by `lastModified`, in 120-day windows.**
- *Where:* `aggregator/aggregator/providers/nvd.py`.
- *Why:* the NVD API 2.0 allows at most 120 days per modified-date query. The first sync walks the whole corpus
  once; after that each run asks only for what changed since the stored cursor, so updates are small and fast.
- *Alternative:* downloading the full corpus every time (hundreds of MB per run, and slow under the API rate limit).

**KEV and EPSS treated as snapshots, validated line by line.**
- *Where:* `providers/kev.py`, `providers/epss.py`.
- *Why:* both feeds are published whole, so the latest complete file is the truth. The EPSS CSV (over 400,000 rows)
  is streamed and validated row by row, never loaded into memory at once.
- *Alternative:* diffing them like NVD (needless complexity for feeds that are already small snapshots).

**Baseline, deltas and recovery deltas with sequence numbers.**
- *Where:* `aggregator/aggregator/bundles.py` (`build_bundle`, `recovery_plan`).
- *Why:* one complete baseline, then deltas every few hours that hold only changes. Each bundle has a sequence and
  states the interval it covers, so the receiving side can prove nothing is missing. A lost delta is repaired by a
  recovery delta that covers the hole, not by starting over. Empty deltas are skipped.
- *Alternative:* periodic full bundles (simple, but gigabytes per transfer on an air gap).

**Ed25519 signatures over a manifest of SHA-256 hashes.**
- *Where:* `aggregator/aggregator/signing.py` signs; `backend/app/bundles/verify.py` and `trust.py` check.
- *Why:* small keys, fast verification, no certificate authority needed. The manifest lists every file with its size
  and hash, so one signature covers the whole bundle. The trust store supports key rotation and revocation.
- *Alternative:* GPG (heavier tooling, harder to automate) or no signature (anyone who can write to the transfer
  medium could inject vulnerability "truth").

## Taking in a bundle (manager)

**Untrusted archives handled before they are trusted.**
- *Where:* `backend/app/bundles/archive.py`.
- *Why:* a bundle is an untrusted file until its signature checks out. 7-Zip runs as a subprocess with an argument
  list (never a shell), a timeout and a dummy password so an encrypted archive cannot hang on a prompt. Entries are
  listed and checked first (path allow-list, no links, size, ratio and entry-count limits); only the manifest and
  signature are extracted before verification; the full extraction goes into a fresh directory that is walked again
  with `lstat` so only regular files survive.
- *Alternative:* a Python archive library extracting directly (path traversal and decompression bombs are the
  classic ways archive handling goes wrong).

**Staging, then one transaction.**
- *Where:* `bundles/staging.py` (line-by-line, checkpoint per file), `bundles/merge.py` (one transaction),
  `bundles/importer.py` (the stage pipeline shown in the UI).
- *Why:* staging is restartable: a crash resumes at the first unstaged file. The merge into the knowledge base is all
  or nothing, so the database is never half-updated. A record applies only if its `lastModified` is not older than
  the stored one, so out-of-order or recovery bundles can never regress data, and identical content is a no-op.
- *Alternative:* applying records as they are read (a crash mid-bundle leaves an inconsistent knowledge base).

**Every source revision kept.**
- *Where:* `vulnerability_revision` table, `backend/app/vulns/`.
- *Why:* each change to a CVE becomes a new revision with the raw record and a computed change summary (severity,
  ranges, status, KEV added or removed). That drives the timeline on every CVE page and makes rollback exact.
- *Alternative:* overwriting the current state (cheaper, but no history, no provenance and no rollback).

**Coverage-gap detection and rollback.**
- *Where:* `bundles/coverage.py`, `bundles/rollback.py`.
- *Why:* the covered intervals of every incremental provider must reach back to a baseline without holes. Any hole
  puts intelligence into a visible **degraded** state that names the missing sequence numbers, instead of silently
  under-reporting. The latest delta can be rolled back in one transaction; EPSS, a daily snapshot, is deliberately not.
- *Alternative:* trusting that every bundle arrives (on an air gap, sooner or later one does not).

## From catalogue to identity

**A catalogue import is a complete snapshot, applied with mark-and-sweep.**
- *Where:* `backend/app/inventory/files.py` (parsing, refusal rules), `inventory/sync.py`.
- *Why:* every row is upserted with the run id, and everything not listed is marked not present, never deleted. Removed
  software closes its findings; software that comes back re-opens them, with history intact. An empty or malformed
  file is refused before anything changes, because it would otherwise mark the whole estate as removed.
- *Alternative:* incremental add/remove files (the source system would have to track what it sent before, and one
  lost file leaves ghosts forever).

**Deterministic identity resolution, people for the uncertain cases.**
- *Where:* `backend/app/software/normalize.py` (pure normalisation), `software/identity.py` (resolution),
  `software/builtin_catalog.yaml` (built-in rules), `software/review.py` (Mapping Review).
- *Why:* "Google Chrome 127.0.6533.100" from Add/Remove Programs and `cpe:2.3:a:google:chrome` are the same thing only
  if something says so. Evidence is applied strongest first: an analyst decision (never overridden), mapping rules,
  learned aliases, then the CPE index at a confidence low enough to require review. Only high-confidence or approved
  identities take part in matching; the rest wait for a person.
- *Alternative:* fuzzy string matching straight into findings (fast to build, and a stream of false positives that
  teaches analysts to ignore the tool).

## Matching

**One evaluation path, triggered from both directions.**
- *Where:* `backend/app/matching/engine.py` (`rematch`), `matching/applicability.py`.
- *Why:* a new CVE is checked against the whole catalogue (stream A); new software, a new version or a changed mapping is
  checked against the whole knowledge base (stream B); a weekly full reconciliation re-checks everything and counts
  drift. All three call the same function, so they cannot disagree.
- *Alternative:* separate code for "new CVE" and "new software" (two implementations that drift apart over time).

**Narrowed by `(part, vendor, product)`, never N x M.**
- *Where:* index `ix_cpe_match_pvp` on `cpe_match`; work is done per canonical product.
- *Why:* only the CPE criteria that name a product you own are ever loaded, so matching hundreds of thousands of CVEs
  against thousands of software versions stays fast.
- *Alternative:* evaluating every CVE against every version (correct, and hours instead of seconds).

**Vendor-aware version comparison, never string comparison.**
- *Where:* `backend/app/core/versions.py`, `core/cpe.py` (CPE 2.3 parsing with escapes).
- *Why:* "1.10" is newer than "1.9", "1.1.1k" is newer than "1.1.1", "3.12.0rc1" is older than "3.12.0". Versions are
  split into numeric and alphabetic tokens with explicit pre-release ordering, and compared against inclusive or
  exclusive range bounds.
- *Alternative:* a general semantic-versioning library (real-world vendor versions are mostly not semver).

**Honest results: confirmed, conditional, or a review item.**
- *Where:* `matching/applicability.py`, `applicability_review` table.
- *Why:* a plain match is **confirmed**. A match that depends on a platform ("running on Windows") is **conditional**
  and says so. Configurations the engine cannot evaluate safely, and CVEs NVD has not analysed yet, open a review item
  instead of being dropped or guessed. "First unaffected version" is shown only when the source states it.
- *Alternative:* forcing every case into yes or no (silent misses on one side, false alarms on the other).

## Risk and response

**Organisational risk as a weighted mean of what is known.**
- *Where:* `backend/app/risk/engine.py`; weights in versioned `risk_model` rows edited in Administration.
- *Why:* `score = 100 * sum(w_i * x_i) / sum(w_i)` over CVSS, KEV, EPSS and asset context (breadth, servers,
  criticality). Inputs the catalogue does not provide are dropped from the denominator and the explanation says so,
  instead of being counted as zero. Every score keeps its model version, inputs and explanation.
- *Alternative:* CVSS alone (ignores whether anyone is exploiting it, and how much of your estate it touches).

**Exceptions change the state, never the score.**
- *Where:* `backend/app/remediation/service.py`.
- *Why:* an accepted risk is still a risk. Exceptions need an approver other than the requester and always expire, so
  "accepted" cannot quietly become "forgotten".
- *Alternative:* lowering the score of excepted findings (hides real risk from reports).

**Two freshness clocks.**
- *Where:* `backend/app/freshness.py`, shown in the sidebar and on the dashboard.
- *Why:* a conclusion is only as current as the older of its two inputs. Intelligence age and catalogue age are tracked
  separately, each with its own stale threshold.
- *Alternative:* one "last updated" time (a fresh feed over a year-old catalogue looks healthy).

## Jobs and reliability

**A job queue in PostgreSQL.**
- *Where:* `backend/app/jobs/queue.py`, `aggregator/aggregator/jobs.py`.
- *Why:* workers claim jobs with `SELECT ... FOR UPDATE SKIP LOCKED`, hold a lease with heartbeats, and a crashed
  worker's job is recovered with backoff. An idempotency key prevents duplicate work, and every handler is safe to
  retry. One periodic scheduler runs at a time, guarded by a PostgreSQL advisory lock.
- *Alternative:* Celery with Redis or RabbitMQ (another service to run, secure and back up, for a queue PostgreSQL
  already provides).

## Security

**Directory sign-in without a stored service account.**
- *Where:* `backend/app/auth/ldap.py`, `aggregator/aggregator/web/auth.py`; one switch, `auth.ldap.enabled`, in both
  `config.yaml` files.
- *Why:* the user's own credentials are bound over LDAPS or StartTLS, and the same connection reads their groups. No
  directory password sits on disk. Roles map from users and groups in config; break-glass local accounts exist only
  when created explicitly with `create-admin`. With the switch off, the app opens straight on the home page for a
  trusted network or a single user.
- *Alternative:* local accounts with their own passwords (one more set of credentials to manage and leak).

**Defence in depth on the web side.**
- *Where:* `backend/app/auth/core.py`, `auth/rbac.py`, `backend/app/main.py`.
- *Why:* HttpOnly, SameSite=Strict session cookies, a CSRF header on every change, role checks on every route,
  security headers, no CDN or internet calls from the UI, secrets only in the environment (the config loader refuses
  secrets in YAML), and an audit trail with before and after values for every decision and setting.
- *Alternative:* relying on the network perimeter alone.

## Interface

**One token system, two themes, two directions.**
- *Where:* `frontend/src/styles/tokens.css` (pine green on silver, light and dark), `frontend/src/i18n/` (English and
  Arabic). Components use tokens only, never raw colours.
- *Why:* every colour pair is checked against WCAG AA in both themes. Severity colours (red, orange, yellow, green) are
  reserved for severity, so the brand never looks like an alarm. Layouts use logical CSS properties, so Arabic mirrors
  correctly without a separate stylesheet.
- *Alternative:* a component library theme (faster to start, harder to keep consistent across two languages and two themes).

**The empty state is the onboarding.**
- *Where:* `frontend/src/pages/GettingStarted.tsx`.
- *Why:* until a catalogue and intelligence are both present, the dashboard says what is missing, offers the CSV
  template and an upload button, and shows the first-sync progress. It disappears once there is something to show.
- *Alternative:* a separate setup wizard (one more screen to maintain, skipped by everyone who has used it once).
