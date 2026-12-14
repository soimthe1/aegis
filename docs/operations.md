# Operations

All commands run from the repository root. `docker compose` reads `.env` there.

## Everyday

| Task | How |
|---|---|
| Start / stop | `docker compose up -d` / `docker compose down` |
| Status | `docker compose ps`; in the UI, **System Health** |
| Logs | `docker compose logs -f manager-worker aggregator-worker` (JSON lines) |
| Refresh the software catalogue | Upload a new CSV (Affected Assets → Upload inventory CSV) or drop it in `./catalog/` |
| Feed progress | http://localhost:8098 (feed console, this machine only) |
| Upgrade | `git pull && docker compose up -d --build` (migrations run on start; no data is re-imported) |
| Wipe everything | `docker compose down -v` (database, keys, imported bundles, uploaded catalogues) |

Vulnerability intelligence needs no action. The aggregator syncs NVD every 2 h, CISA KEV every 4 h and
EPSS every 12 h. It builds a signed delta bundle every 4 h, or skips it when nothing changed. The manager imports each bundle
within a minute and re-matches only what changed. A full reconciliation runs weekly.

## First start

1. `init` generates the bundle signing key and writes its public half into the manager's trust store.
2. The aggregator downloads the **whole NVD corpus** once. That takes about 1–2 h with `NVD_API_KEY` set,
   and several hours without it. KEV and EPSS take a minute.
3. As soon as all three feeds are complete, the aggregator builds the **baseline** bundle by itself. The manager imports
   it, and from then on exposures appear for whatever is in your catalogue.

You can upload the catalogue at any time. Before the baseline it is stored and identities are resolved. Matching happens
when the intelligence arrives.

## Something looks wrong

| Symptom | Check |
|---|---|
| Getting started still says intelligence is downloading after many hours | Feed console → Providers: NVD errors (rate limits without an API key are normal but slow); `docker compose logs aggregator-worker` |
| Catalogue upload refused | The message names the problem. `hostname` and `software_name` columns are required, and the file must not be empty ([inventory-csv.md](inventory-csv.md)) |
| A file dropped in `./catalog` is not picked up | It must end in `.csv`. On Linux the folder must be writable by the container. `init` sets `chmod 777 catalog` on start |
| Software not matched | **Software Mapping Review**: low-confidence identities wait for an analyst decision and never become findings on their own |
| Bundle rejected | Bundle Imports → import detail shows the code and a hint; archives go to quarantine with a `.reason.json` |
| Intelligence **degraded** (coverage gap) | A delta was lost. Feed console → Bundles → *Generate recovery delta*; it closes the gap |

A failed import (for example after a database restart) can be retried from its detail page. It resumes from its last
checkpoint. **Rollback** of the latest delta needs permission `bundles.rollback` and a reason. Baselines cannot be
rolled back.

## Backup and restore

All state is in PostgreSQL (`vulnmgr` and `aggregator` databases, volume `pgdata`). The signing key is in volume `keys`.

```sh
docker compose exec -T postgres pg_dump -U vulnmgr -Fc vulnmgr > vulnmgr-$(date +%F).dump
docker compose exec -T postgres pg_dump -U vulnmgr -Fc aggregator > aggregator-$(date +%F).dump
# restore into a fresh stack (after `docker compose up -d postgres`):
docker compose exec -T postgres pg_restore -U vulnmgr -d vulnmgr --clean --if-exists --no-owner < vulnmgr-<date>.dump
```

If you skip the aggregator dump, the aggregator just downloads the feeds again and sends a new baseline.

## Signing key rotation (optional)

The trust store (`keys/bundle-signing-keys.json`) accepts several keys: `active`, `retired` (only for bundles created
inside `not_before..not_after`) and `revoked`. To rotate, run `docker compose exec aggregator python -m aggregator.cli keygen local-2`.
Add the printed entry to the trust store and put the seed in `keys/signing.seed`. Then set `signing.key_id: local-2` in
`aggregator/config/config.yaml`, mark the old entry `retired`, and restart the aggregator services.

## Running the two halves on separate networks (air gap)

The architecture is built for this. The aggregator runs on an internet-connected host and the manager on the isolated network.
Bundles are signed `.7z` files that cross by any means you trust: removable media, a data diode, a transfer gateway.
On the manager side, drop them into `shared/bundles` (or upload them under **Bundle Imports**). Then paste the aggregator's public key
entry into `keys/bundle-signing-keys.json`. Only the bundle contract connects the two halves:
[contracts/offline-bundle-v1.md](contracts/offline-bundle-v1.md).
