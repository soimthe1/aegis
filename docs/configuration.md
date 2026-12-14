# Configuration (manager)

The defaults work as shipped with the root `docker-compose.yaml`; most installations change nothing here.
The aggregator has its own file: [aggregator/docs/configuration.md](../aggregator/docs/configuration.md).

| File | Holds |
|---|---|
| `config/config.yaml` | every non-secret setting; mounted read-only, edit and `docker compose restart manager manager-worker` |
| `.env` (repo root) | secrets only, referred to from YAML by name (`*_env` keys); compose passes them in |
| `keys/bundle-signing-keys.json` (volume `keys`) | public key(s) trusted for bundle signatures, written by the `init` service on first start |

The loader (`backend/app/config.py`) rejects unknown keys, misspelt keys and secret-looking keys in YAML at
startup, naming the key. Policies that administrators change at run time (risk model, alert rules, retention,
SLA days, tags, mapping rules) live in the database and are edited in Administration (all audited).

## Secrets (`.env`)

| Variable | Used for |
|---|---|
| `POSTGRES_PASSWORD` | the bundled PostgreSQL; compose passes it to the manager as `DB_PASSWORD` |
| `NVD_API_KEY` | aggregator only: faster NVD downloads |
| `BUNDLE_ARCHIVE_PASSWORD` | only if bundles are 7z-encrypted (`bundles.archive_password_env`) |
| `SMTP_PASSWORD`, `ALERT_WEBHOOK_TOKEN` | optional alert/report delivery |
| `LLM_API_KEY` | optional OpenAI-compatible AI endpoint |

## Settings (`config.yaml`)

| Section.key | Meaning |
|---|---|
| `app.environment_label` | label in the left panel |
| `app.ui_dist_dir` | built UI served by the API (`frontend/dist` dev, `ui` in the image) |
| `database.*` | host, port, name, user, `password_env`, pool size, statement timeout |
| `auth.ldap.enabled` | the sign-in switch: `false` = no login (everyone is the built-in administrator `admin`), `true` = login page with Active Directory (users bind with their own password over LDAPS/StartTLS; no service account) |
| `auth.ldap.*` | `server_uri`, `domain`, `base_dn` (required when enabled), `ca_file`; roles: `user_roles` (AD user -> role, wins), `group_roles` (AD group CN -> role, first match), `default_role` (`""` refuses unmapped users). Role is re-applied from config at every sign-in. Accounts made with `python -m app.cli create-admin` keep working as break-glass |
| `auth.session_hours`, `auth.cookie_secure` | session lifetime; set `cookie_secure: true` behind HTTPS |
| `bundles.*_dir` | intake (watched; `shared/bundles` = the aggregator's dispatch volume), work, archive, quarantine |
| `bundles.trust_store` | trust store path |
| `bundles.seven_zip` | `auto` or a path; auto tries 7zz, 7z, 7za, 7zr, then `tools/7zr.exe` |
| `bundles.max_*` | archive, uncompressed, per-file size, entries, compression ratio limits |
| `bundles.intake_scan_seconds` | intake folder scan interval |
| `inventory_files.intake_dir` | the software catalogue drop folder (`catalog` = `./catalog` on the host); newest `*.csv` = full snapshot |
| `inventory_files.archive_dir`, `rejected_dir`, `scan_seconds`, `upload_max_mb` | processed / refused files, folder scan interval, UI upload limit |
| `matching.auto_map_confidence` | identities at or above are mapped automatically |
| `matching.reconciliation_interval_hours` | full reconciliation cadence (default weekly) |
| `freshness.*_stale_hours` | thresholds for the two freshness clocks |
| `worker.*` | poll interval, lease, heartbeat, retries, backoff |
| `alerts.smtp/syslog/webhook` | internal delivery channels (all off by default) |
| `reports.output_dir`, `reports.keep_days` | generated report files |
| `logging.*` | level, JSON format, file (one file per process: `manager-api.log`, `manager-worker.log`) |
| `ai.default` | the one optional AI endpoint: `provider: ollama` (`http://<host>:11434`) or `openai` (OpenAI, vLLM, any compatible server, `http://<host>:8000/v1`); `model`; `api_key_env` (openai only); `enabled: false` disables all AI features |
| `ai_features.narratives_profile` | profile used for optional analyst summaries |

## Trust store

```json
{"keys": [{"key_id": "agg-2026-01", "algorithm": "Ed25519", "public_key": "<base64 32 bytes>",
           "status": "active", "not_before": "2026-01-01T00:00:00Z", "not_after": null, "comment": "primary"}]}
```

`status`: `active`, `retired` (accepted only for bundles created inside `not_before..not_after`), `revoked`
(never accepted). The file is re-read for every import, so rotation and revocation need no restart. An entry
flagged `"demo": true` makes the whole trust store invalid (`TRUST_STORE_INVALID`, no bundle is imported).
In the standard setup nobody edits it: `init` generates the aggregator's key pair and writes the public half here.
For a split (air-gapped) installation, paste the entry `python -m aggregator.cli keygen` prints.
