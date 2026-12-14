<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/aegis-logo-dark.svg">
  <img src="docs/images/aegis-logo.svg" alt="Aegis Vulnerability Intelligence" width="330">
</picture>

**Give it the list of software your organisation runs. It tells you which of it is vulnerable, how dangerous that
is to you, where it is installed, and what to fix first.**

A self-hosted, open-source **vulnerability management platform** driven by your own software catalogue: NVD, CISA KEV
and FIRST EPSS kept current automatically, deterministic matching with evidence, organisational risk scoring,
remediation and exceptions. No scanner, no agents, no cloud. Ready for air-gapped networks.

![License](https://img.shields.io/badge/license-Apache--2.0-1b6b4a)
![Python](https://img.shields.io/badge/python-3.11-1b6b4a)
![React](https://img.shields.io/badge/react-18-1b6b4a)
![PostgreSQL](https://img.shields.io/badge/postgresql-16-1b6b4a)
![Feeds](https://img.shields.io/badge/feeds-NVD%20%7C%20CISA%20KEV%20%7C%20FIRST%20EPSS-16a36a)
![Air-gapped](https://img.shields.io/badge/air--gapped-ready-16a36a)
![Languages](https://img.shields.io/badge/UI-English%20%7C%20Arabic-16a36a)
![Tests](https://img.shields.io/badge/tests-237%20passing-16a36a)

[Why](#why-it-exists) · [What sets it apart](#what-sets-it-apart) · [How it works](#how-it-works) · [Tour](#a-tour) ·
[Quick start](#quick-start) · [Demo](#just-want-to-look) · [Sign-in](#sign-in) · [Under the hood](UNDER_THE_HOOD.md)

<img src="docs/images/dashboard.png" alt="Aegis executive dashboard" width="900">

</div>

---

## Why it exists

Vulnerability feeds publish tens of thousands of CVEs every year. Almost none of them matter to you; a handful
matter a lot. Scanners find out which by probing every machine, which needs agents, credentials, network
access and a licence per host. Many organisations already know what they run, from SCCM, Intune, osquery or
a spreadsheet, and just need that list held up against the world's vulnerability data, continuously and with proof.

Aegis does exactly that. You give it one thing, **your software catalogue**. It fetches the vulnerability
intelligence itself, matches the two deterministically, scores every finding for *your* estate, and keeps
doing it as new CVEs, exploits and catalogue changes arrive.

## You provide one thing: your software catalogue

| Input | Who provides it | How |
|---|---|---|
| **Software catalogue**: which software (name, version, publisher) is installed on which host | **you** | a CSV uploaded in the UI or dropped in `./catalog/` ([format](docs/inventory-csv.md)) |
| Vulnerability intelligence: NVD CVEs, CISA Known Exploited Vulnerabilities, FIRST EPSS | automatic | the built-in aggregator downloads, signs and imports it, then keeps it current |

Any tool that can list installed software will do: SCCM/MECM, Intune, osquery, Ansible facts, `dpkg -l`,
`Get-Package`, a spreadsheet. The CSV needs at least `hostname` and `software_name`, ideally also
`software_version` and `publisher`. Each upload is a full snapshot: software that disappears from the next file is
marked removed and its findings close by themselves. Without a catalogue there is nothing to match, so the
dashboard starts with a **Getting started** panel and a downloadable template.

## What sets it apart

| | Typical approach | Aegis |
|---|---|---|
| **Finding what you run** | Scanner agents or credentialed network scans on every host | Your existing inventory export, as a CSV. Nothing installed on endpoints |
| **Vulnerability data** | Vendor cloud feed, or a manual NVD download | NVD, CISA KEV and FIRST EPSS synced automatically into **Ed25519-signed bundles** you can verify, archive and carry |
| **Matching** | Name/keyword search, fuzzy matches presented as findings | **Deterministic CPE 2.3 matching** with vendor-aware version ranges; every exposure carries its evidence (criterion, range, revision, confidence) |
| **Uncertain identities** | Silently guessed | Low-confidence software identities wait in **Mapping Review**; they never become findings on their own |
| **New CVE tomorrow** | Next scheduled scan | **Two-way matching**: new CVEs against your whole catalogue, new software against the whole knowledge base, plus a weekly full reconciliation that reports drift |
| **Prioritisation** | CVSS only | **Organisational risk**: CVSS, KEV, EPSS and asset breadth, with editable, versioned weights and an explanation for every score |
| **Air-gapped networks** | Not supported, or a separate product | Same app. Run the aggregator outside, carry the signed bundles in on any medium; the manager never touches the internet |
| **Lost update** | Unnoticed | **Coverage-gap detection**: a missing delta shows as degraded intelligence until a recovery delta closes it |

## How it works

```
 NVD, CISA KEV, FIRST EPSS                         your software catalogue (CSV)
          |                                                    |
   aggregator (internet side)                                  |
   sync -> signed .7z bundle  ---- shared volume ---->  manager: verify, import, resolve identities
                                                               |
                                      matching -> exposures -> risk -> dashboards, remediation, alerts, reports
```

| Part | Folder | Does |
|---|---|---|
| **Aggregator** (*Aegis Feed Gateway*) | [`aggregator/`](aggregator/) | Syncs the public feeds and packs Ed25519-signed `.7z` bundles ([bundle contract](docs/contracts/offline-bundle-v1.md)): one full baseline, then small deltas every few hours |
| **Manager** (*Aegis Vulnerability Intelligence*) | `backend/` + `frontend/` | Verifies and imports bundles, takes in your catalogue, matches deterministically, runs the response workflow |

The two parts share no code and no database, only the signed bundle format. By default they run side by side
from one `docker-compose.yaml`, and a signing key is generated on first start. On an **air-gapped network**, run the
aggregator outside and carry the bundles in ([docs/operations.md](docs/operations.md#running-the-two-halves-on-separate-networks-air-gap)).

## A tour

**Exposures: what is vulnerable, ranked for you.** Every row is a CVE on a software version you actually run,
with its organisational risk score, KEV and EPSS, the number of affected servers and workstations, and the first
fixed version when the source states one.

<img src="docs/images/exposures.png" alt="Exposures explorer" width="900">

**Every CVE explained.** Why it matters here, which of your assets are affected, the evidence behind the match,
the source timeline, and one click to a remediation task or an exception request.

<img src="docs/images/vulnerability.png" alt="Vulnerability detail" width="900">

**Uncertain software identities wait for a person.** Catalogue entries that cannot be mapped to a CPE identity
with high confidence are queued for review, with the proposed mapping and the observed data side by side.

<img src="docs/images/mapping.png" alt="Software mapping review" width="900">

**Signed intelligence, visible end to end.** Each bundle goes through received, signature verified, extracted,
staged, merged, matched and risk calculated, with timings and record counts. The latest delta can be rolled back.

<img src="docs/images/bundles.png" alt="Bundle imports pipeline" width="900">

**From finding to fix.** Remediation campaigns and tasks with SLAs per risk band, risk exceptions with an approver
and an expiry date, and aging charts that show what is falling behind.

<img src="docs/images/remediation.png" alt="Remediation and exceptions" width="900">

**The feed gateway.** Provider health, sync cursors, bundle dispatch readiness and workers, on its own console
(port 8098, this machine only).

<img src="docs/images/console.png" alt="Aegis feed gateway console" width="900">

<details>
<summary>Dark theme</summary>

<img src="docs/images/dashboard-dark.png" alt="Dashboard, dark theme" width="900">

</details>

## Quick start

Requirements: Docker with Compose v2, about 4 GB RAM and 10 GB disk, internet access for the feeds.

```sh
git clone https://github.com/soimthe1/aegis.git && cd aegis
cp .env.example .env          # set POSTGRES_PASSWORD; NVD_API_KEY optional but recommended
docker compose up -d --build
```

1. Open **http://localhost:8097**. There is no login by default. To require one, see [Sign-in](#sign-in).
2. The dashboard shows **Getting started**. Download the CSV template, fill it from your inventory tool,
   and upload it. A ready-made example: [demo/seed/inventory.csv](demo/seed/inventory.csv).
3. Wait for the first intelligence load. The aggregator downloads the whole NVD corpus once: about 1–2 hours
   with an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key), several hours without. Progress
   is on **http://localhost:8098**. After that, updates arrive every few hours without any action.
4. Exposures appear. Work them in **Exposures**, **Remediation** and **Reports**.

Day-to-day operation, backup and troubleshooting: [docs/operations.md](docs/operations.md).

### Just want to look?

A five-minute demo that needs no internet: a pre-built signed bundle (21 real CVEs: Log4Shell, Heartbleed, xz,
regreSSHion, HTTP/2 Rapid Reset, 7-Zip, Chrome ...) and 8 sample hosts.

```sh
docker compose -f demo/docker-compose.yaml up --build
# http://localhost:8096   (no login)
```

## Sign-in

One switch, the same in `config/config.yaml` and `aggregator/config/config.yaml`:

```yaml
auth:
  ldap:
    enabled: false        # false: no login, the app opens straight on the home page (trusted network / single user)
                          # true:  login page; users sign in with their Active Directory account
    server_uri: ""        # ldaps://dc.example.org:636
    domain: ""            # example.org
    base_dn: ""           # DC=example,DC=org
```

With LDAP on, the user's own password is checked by binding to the directory over LDAPS or StartTLS. No service
account is stored. Roles come from `auth.ldap.user_roles` / `group_roles` / `default_role` in the manager, and
`auth.ldap.allowed_groups` limits who can open the feed console. Then run `docker compose restart`.
**With LDAP off, anyone who can reach port 8097 has full access.** Keep it on a trusted network, or turn LDAP on.

## Features

- **Secure bundle intake**: archive entries checked before extraction (path allow-list, no links, size, ratio and
  entry limits), Ed25519 signature against a trust store with key rotation and revocation, SHA-256 of every file,
  contract schema validation.
- **One pipeline for baseline and delta**: restartable staging, one-transaction merge, idempotent re-import,
  coverage-gap detection, rollback of the latest delta, quarantine with reasons.
- **Vulnerability knowledge base**: every source revision kept with provenance (severity and applicability
  changes, KEV added or removed, EPSS movement, rejection).
- **Software identity resolution**: deterministic rules, learned aliases and CPE-index suggestions with confidence.
- **Deterministic two-way matching**: vendor-aware version comparison, CPE 2.3, version ranges, platform
  conditions (marked *conditional*), weekly full reconciliation.
- **Organisational risk**: versioned, editable weights; an explanation for every score.
- **Response**: remediation campaigns and tasks, risk exceptions with approval and expiry, alerts (e-mail, syslog,
  webhook), 8 report templates (PDF, CSV, XLSX), full audit trail.
- **UI**: English and Arabic (right to left), light and dark themes, role-based access.
- **Optional AI**: analyst summaries through your own Ollama or OpenAI-compatible endpoint. Off by default, and
  never used for vulnerability truth.

## Scope

Aegis matches installed applications and operating systems as your catalogue lists them. Embedded components (a
Log4j jar inside an application), SBOMs and language package managers are out of scope for now. Linux distribution
packages are matched by upstream version and marked *conditional*, because distributors backport fixes.

## Development

Python 3.11, Node 20+, PostgreSQL 14+ and the 7-Zip CLI (`7zz`/`7z`/`7za`/`7zr` on PATH).
Both `config.yaml` files name the compose host `postgres`. When you run from source, set `database.host: 127.0.0.1`
and `app.ui_dist_dir: frontend/dist`.

```sh
# manager
cd backend && python -m venv .venv && .venv/bin/pip install -r requirements.txt
DB_PASSWORD=... .venv/bin/python -m app.cli migrate
DB_PASSWORD=... .venv/bin/uvicorn app.main:app --port 8031     # API + built UI
DB_PASSWORD=... .venv/bin/python -m app.worker                 # jobs + scheduler
cd ../frontend && npm ci && npm run dev                        # UI dev server, proxies /api
# tests (database <name>_test, host from TEST_DB_HOST, default 127.0.0.1)
cd backend && .venv/bin/pytest
cd aggregator && .venv/bin/pytest
```

```
backend/app/     bundles/ vulns/ software/ matching/ inventory/ risk/ exposures/ remediation/ alerts/ reports/ auth/ api/
frontend/src/    React + TypeScript (one folder per screen, i18n en/ar)
aggregator/      feed gateway: providers (nvd, kev, epss), bundles, signing, operator UI, own tests and Dockerfile
docs/            architecture, configuration, operations, catalogue CSV format, bundle contract
demo/            offline demo: compose, seed bundle, sample catalogue
catalog/         drop folder for your catalogue CSV (git-ignored)
```

Manager CLI (`docker compose exec manager python -m app.cli ...`): `migrate`, `check`, `import-bundle FILE [--now]`,
`import-inventory FILE.csv`, `reconcile`, `create-admin USER [--password-env VAR]` (break-glass account when LDAP is on).

## Documents

| Document | Read it for |
|---|---|
| [UNDER_THE_HOOD.md](UNDER_THE_HOOD.md) | The techniques behind Aegis: what, where, why, and the alternative considered |
| [docs/architecture.md](docs/architecture.md) | Processes, modules, data model, import and matching lifecycles |
| [docs/configuration.md](docs/configuration.md) | Every setting in both `config.yaml` files |
| [docs/operations.md](docs/operations.md) | Running, upgrading, backup, air-gap transfer, troubleshooting |
| [docs/inventory-csv.md](docs/inventory-csv.md) | The catalogue CSV format |
| [docs/contracts/offline-bundle-v1.md](docs/contracts/offline-bundle-v1.md) | The signed bundle contract between the two parts |

## License

Apache License 2.0. See [LICENSE](LICENSE).
