# Aggregator (internet side)

The **internet-side half** of this repository (operator UI: *Aegis Feed Gateway*). It acquires vulnerability
intelligence, validates it, keeps synchronization state, packages it as signed `.7z` bundles and drops them
in a dispatch directory, which the manager (the repository root) watches and imports.

You do not need to run anything here by hand: the root `docker-compose.yaml` starts it, generates its signing
key, builds the first baseline as soon as the feeds are complete and a delta every 4 hours after that. This
page is for developers and for split (air-gapped) installations.

The two applications share no code, no database and no network path, only the bundle contract:
[`docs/contracts/offline-bundle-v1.md`](../docs/contracts/offline-bundle-v1.md) and its JSON Schema
[`offline-bundle-v1.schema.json`](../docs/contracts/offline-bundle-v1.schema.json) (one copy, at the repository root).
This folder is a self-contained project: run its commands from `aggregator/`. The image builds from the repository root:
`docker build -f aggregator/docker/Dockerfile -t aegis-aggregator .`

| Source | Provider | Coverage | Data shipped |
|---|---|---|---|
| NVD CVE API 2.0 | `nvd` | incremental by `lastModified` | `data/nvd/cve-NNNNNN.ndjson` (`{"cve": {...}}` per line, verbatim, max 5000 lines/file) |
| CISA KEV catalog | `kev` | snapshot | `data/kev/known_exploited_vulnerabilities.json` (byte-identical) |
| FIRST EPSS daily scores | `epss` | snapshot | `data/epss/epss_scores.csv` (decompressed, byte-identical) |

## Architecture map

```
              +-------------------- worker process (python -m aggregator.cli worker) ---------------------+
 NVD API  --> | providers/nvd.py   \                                                                       |
 CISA KEV --> | providers/kev.py    > sync.py ---> PostgreSQL (nvd_cve, snapshots + data/snapshots/*)      |
 EPSS     --> | providers/epss.py  /     |            provider_state, sync_runs                           |
              |                          v                                                                 |
              | scheduler.py (one worker holds a pg advisory lock) -> jobs table (SKIP LOCKED queue)       |
              | bundles.py: export (server-side cursor) -> manifest.py (schema) -> signing.py (Ed25519)    |
              |             -> archive.py (7-Zip CLI) -> shared/bundles/<bundle>.7z (+ .sha256) -------------> manager intake
              +-------------------------------------------------------------------------------------------+
              +-- app process (uvicorn aggregator.main:app) --+
 operator --> | web/: Jinja2 UI (EN/AR, light/dark), CSRF,    |  enqueues jobs, shows state, bundles, health
              | /api/health, /api/ready, /api/metrics,        |
              | /api/health/dependencies                      |
              +-----------------------------------------------+
```

Details: [docs/architecture.md](docs/architecture.md). Operating it: [../docs/operations.md](../docs/operations.md).
All settings: [docs/configuration.md](docs/configuration.md).

## Repository layout

```
aggregator/            application package
  providers/           base.py (interface), nvd.py, kev.py, epss.py
  web/                 FastAPI app, pages, auth, i18n, templates/, static/
  bundles.py manifest.py signing.py archive.py verify.py
  sync.py jobs.py scheduler.py worker.py health.py
  config.py db.py models.py logs.py http.py cli.py main.py
migrations/            Alembic
config/                config.yaml (values for the root docker-compose.yaml)
docker/Dockerfile      production image (python:3.11-slim + Debian 7zip)
docs/                  architecture, configuration, dev trust store
tests/                 pytest suite + fixtures/ (real NVD/KEV/EPSS records)
```

## Development

Requirements: Python 3.11, PostgreSQL 14+ with a role and database `aggregator` (the role needs `CREATEDB` so
the tests can create `aggregator_test`), and the 7-Zip CLI on PATH (or `tools/7zr.exe` on Windows).

```sh
python -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env                                   # DATABASE_PASSWORD
.venv/bin/python -m aggregator.cli keygen --key-id dev-1 --demo     # put BUNDLE_SIGNING_KEY=... into .env
.venv/bin/python -m aggregator.cli migrate
.venv/bin/uvicorn aggregator.main:app --port 8041      # operator UI
.venv/bin/python -m aggregator.cli worker              # syncs + bundles
.venv/bin/pytest                                       # database aggregator_test (host: TEST_DB_HOST, default 127.0.0.1)
```

`config/config.yaml` names the compose host `postgres`; from source set `database.host: 127.0.0.1` and
`signing.key_id` to your key. Set a provider's `mode: fixture` to work offline from `tests/fixtures/`, or pass
`--source fixture` to `sync`. Sign-in follows the same switch as the manager: `auth.ldap.enabled: false`
means no login (the stack binds the console to 127.0.0.1); `true` means users sign in with their Active
Directory account (`auth.ldap.*`, optionally limited to `allowed_groups`). CSRF protection stays on either way.

The public key of the development signing key used by the tests is in
[`docs/dev-trust-store.example.json`](docs/dev-trust-store.example.json) (`"demo": true`).

## CLI

`python -m aggregator.cli <command>` (in the stack: `docker compose exec aggregator python -m aggregator.cli <command>`)

| Command | Does |
|---|---|
| `keygen --key-id ID [--demo] [--comment C]` | New Ed25519 key: prints `BUNDLE_SIGNING_KEY=<seed>` and the consumer trust-store entry |
| `migrate` | Apply database migrations |
| `worker` | Run the job worker (+ scheduler when it wins the advisory lock) |
| `sync nvd\|kev\|epss [--mode auto\|baseline\|incremental\|reconcile] [--since T] [--until T] [--source live\|fixture]` | Synchronize one provider now, in this process |
| `baseline [--allow-incomplete]` | Build + dispatch a baseline (refused until a complete NVD corpus sync finished, unless the demo flag is given) |
| `delta [--force]` | Build + dispatch a delta (skipped when nothing changed, unless `--force`) |
| `recovery --from-sequence N \| --from-timestamp T --reason "..."` | Recovery delta covering everything after bundle N (or NVD time T) |
| `verify <bundle.7z> --public-key <b64>` | Re-open a bundle like the consumer does: entry rules, signature, schema, file name, hashes |

## HTTP endpoints

| Path | Purpose |
|---|---|
| `/api/health` | Liveness (process up, config files loaded) |
| `/api/ready` | 200 only if the DB answers, migrations are at head and a worker heartbeat is fresh |
| `/api/metrics` | JSON: per-provider freshness, last bundle age, queue depth, failures |
| `/api/health/dependencies` | Every external dependency with status, latency and check time (System Health page) |
| `/` `/providers` `/bundles` `/jobs` `/health` `/settings` `/search` | Operator UI |
