# Offline vulnerability bundle contract - version 1.0

Status: **stable** (contract_version `1.0`)
Producer: the aggregator, `aggregator/` (internet side)
Consumer: the manager, `backend/` (next to it, or on an air-gapped network)

This document is the only interface between the two applications. They share no code, no
database and no network path. The same file is copied, unchanged, into both repositories
(`docs/contracts/offline-bundle-v1.md` and `docs/contracts/offline-bundle-v1.schema.json`).
A change to either copy must be made to both, and any incompatible change needs a new major version.

## 1. Transport

- One bundle = one `.7z` file (LZMA2). Nothing else needs to travel with it.
- The transfer mechanism (shared volume, removable media, data diode, transfer gateway) is outside the contract. The producer writes
  finished bundles to its dispatch directory; the consumer reads them from its intake directory
  or from an operator upload.
- Optional `<bundle>.7z.sha256` sidecar (one line, `sha256sum` format) is written for operators to
  compare transfers. The consumer never relies on it: authenticity comes from the signature inside.
- 7z archive encryption is optional and off by default. Public vulnerability data needs integrity and
  authenticity, not confidentiality. If enabled, both sides configure the same password out of band
  and headers must still be listable (no `-mhe=on`), because the consumer inspects entries before extraction.

## 2. File name

```
vulnbundle-<YYYYMMDD>-<sequence:6 digits>-<type>-c<contract major>[-part<NN>of<MM>].7z

vulnbundle-20261008-000001-baseline-c1.7z
vulnbundle-20261009-000002-delta-c1.7z
vulnbundle-20261012-000005-delta-c1.7z              (may be a recovery delta; see manifest)
vulnbundle-20270101-000180-baseline-c1-part02of03.7z
```

`YYYYMMDD` is the UTC creation date. The file name is informational: the consumer trusts only the
signed manifest and rejects a bundle whose manifest disagrees with its file name in sequence or type.

## 3. Archive layout

```
manifest.json              signed description of everything in the bundle
manifest.sig               detached Ed25519 signature over the exact bytes of manifest.json
checksums.sha256           sha256sum-format list of manifest.json and every data file (operator aid)
data/nvd/cve-000001.ndjson
data/nvd/cve-000002.ndjson ...
data/kev/known_exploited_vulnerabilities.json
data/epss/epss_scores.csv
```

Rules (the consumer enforces all of them and rejects the bundle otherwise):

- Allowed entry paths: `manifest.json`, `manifest.sig`, `checksums.sha256` and
  `data/<provider>/<file>` where `<provider>` matches `[a-z0-9_]{1,32}` and `<file>` matches
  `[A-Za-z0-9._-]{1,128}` and does not start with `.`. No other directories, no absolute paths,
  no `..`, no backslashes, no symbolic or hard links, no device files, no empty names.
- Every file under `data/` is listed in `manifest.files`, and every listed file is present. Exactly once.
- No entry exceeds the consumer's configured size limits (defaults: 2 GiB per file, 20 GiB total
  uncompressed, 200 000 entries, compression ratio 200:1).

## 4. Data files

Data is shipped in the providers' own published formats, so the consumer can show exact source
provenance and re-normalise later without a new download. The producer validates but does not rewrite records.

| Provider | Path | Format |
|---|---|---|
| `nvd` | `data/nvd/cve-NNNNNN.ndjson` | UTF-8, one JSON object per line, each exactly one element of the NVD CVE API 2.0 `vulnerabilities` array: `{"cve": {...}}`. At most 5 000 lines per file. Sorted by `cve.lastModified`, then `cve.id`. |
| `kev` | `data/kev/known_exploited_vulnerabilities.json` | The CISA KEV catalog JSON exactly as published (`title`, `catalogVersion`, `dateReleased`, `count`, `vulnerabilities[]`). |
| `epss` | `data/epss/epss_scores.csv` | The FIRST EPSS daily CSV exactly as published, decompressed: first line `#model_version:<v>,score_date:<iso>`, then `cve,epss,percentile`. |

Future providers (vendor advisories, OSV, GHSA) add `data/<provider>/...` files and a
`providers.<provider>` manifest entry. A consumer that does not know a provider rejects the bundle
only if `providers.<provider>.required` is `true`; otherwise it records and skips it.

## 5. Manifest (`manifest.json`)

UTF-8 JSON object. JSON Schema: `offline-bundle-v1.schema.json`. Example (delta):

```json
{
  "contract": "pg-vuln-bundle",
  "contract_version": "1.0",
  "bundle_id": "6f1d3c2e-8a51-4c51-9d0a-3f7e9f0a1b22",
  "bundle_type": "delta",
  "recovery": {"is_recovery": false, "reason": null, "covers_sequences": []},
  "sequence": 107,
  "previous_sequence": 106,
  "baseline": {"baseline_id": "0b8e...", "baseline_sequence": 1},
  "segment": {"index": 1, "count": 1, "set_id": "6f1d3c2e-8a51-4c51-9d0a-3f7e9f0a1b22"},
  "created_at": "2026-10-08T06:00:12Z",
  "producer": {"id": "aggregator-01", "name": "aegis-aggregator", "version": "1.0.0"},
  "providers": {
    "nvd": {
      "required": true,
      "source": "https://services.nvd.nist.gov/rest/json/cves/2.0",
      "schema": "nvd-cve-api", "schema_version": "2.0",
      "coverage": "incremental",
      "from_state": {"last_modified": "2026-10-07T06:00:00Z"},
      "to_state":   {"last_modified": "2026-10-08T06:00:00Z"},
      "dataset_version": "2026-10-08T06:00:00Z",
      "record_counts": {"total": 1873, "new": 312, "modified": 1561, "rejected": 4}
    },
    "kev": {
      "required": true,
      "source": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      "schema": "cisa-kev", "schema_version": "1",
      "coverage": "snapshot",
      "from_state": null,
      "to_state": {"catalog_version": "2026.10.04", "date_released": "2026-10-04T18:52:56.0635Z"},
      "dataset_version": "2026.10.04",
      "record_counts": {"total": 1734}
    },
    "epss": {
      "required": true,
      "source": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
      "schema": "first-epss-csv", "schema_version": "1",
      "coverage": "snapshot",
      "from_state": null,
      "to_state": {"score_date": "2026-10-07", "model_version": "v2026.06.15"},
      "dataset_version": "2026-10-07",
      "record_counts": {"total": 312455}
    }
  },
  "files": [
    {"path": "data/nvd/cve-000001.ndjson", "provider": "nvd", "sha256": "<64 hex>", "size": 4382211, "records": 1873,
     "media_type": "application/x-ndjson"},
    {"path": "data/kev/known_exploited_vulnerabilities.json", "provider": "kev", "sha256": "<64 hex>", "size": 1523311, "records": 1734,
     "media_type": "application/json"},
    {"path": "data/epss/epss_scores.csv", "provider": "epss", "sha256": "<64 hex>", "size": 10934811, "records": 312455,
     "media_type": "text/csv"}
  ]
}
```

### 5.1 Field semantics

| Field | Meaning |
|---|---|
| `contract_version` | `MAJOR.MINOR`. The consumer accepts its own major with any minor; unknown fields are ignored within a major. A different major is rejected with "bundle contract version unsupported". |
| `bundle_id` | UUID, unique per logical bundle. All segments of one segmented bundle share it. |
| `bundle_type` | `baseline` (complete supported corpus; used for first install, rebuild, disaster recovery) or `delta` (changes since `from_state`). Both are imported by the same pipeline. |
| `sequence` | Integer >= 1, strictly increasing per `producer.id`, across baselines and deltas. Never reused. |
| `previous_sequence` | Sequence of the bundle the producer dispatched immediately before this one, or `null` for the producer's first bundle. Used to detect missing bundles. |
| `baseline` | The baseline this bundle builds on (`baseline_id` = that baseline's `bundle_id`). A baseline names itself. |
| `segment` | `index` (1-based) of `count`. `set_id` equals `bundle_id`. Version 1.0 producers emit `count: 1`; consumers must still support `count > 1`. In a segmented bundle every segment carries the same `providers` section (states and `record_counts` describe the whole set) while `files[]` lists only that segment's files; coverage is advanced once all segments are imported. |
| `recovery` | `is_recovery: true` marks a delta generated to close a coverage gap, `covers_sequences` lists the sequences whose content it replaces, `reason` is operator text. |
| `providers.<p>.coverage` | `incremental`: the bundle holds the latest version of every record whose source modification time lies in `(from_state, to_state]` (for a baseline `from_state` is `null`, meaning "since the beginning"). `snapshot`: the bundle holds the provider's complete dataset as of `to_state`. |
| `providers.<p>.from_state` / `to_state` | Provider cursor. For `nvd`: `{"last_modified": <UTC ISO-8601>}`, the NVD `lastModified` window. For snapshot providers `from_state` is `null` and `to_state` identifies the snapshot. |
| `record_counts` | `total` is the number of records shipped for the provider; must equal the sum of `files[].records` for it (across all segments of a segmented bundle). `new`, `modified`, `rejected` are producer-side change classification, informational. |
| `files[]` | Every data file with SHA-256 (lowercase hex), size in bytes, record count and provider. |

### 5.2 Completeness proof

For every `incremental` provider the consumer keeps the union of covered intervals
`(from_state, to_state]` of all imported bundles, starting from a baseline (which covers
`(-inf, to_state]`).

- A delta whose `from_state` is later than the consumer's covered high-water mark leaves a hole.
  The consumer **imports the delta anyway** (records are idempotent upserts), but marks its
  intelligence state **degraded** and shows the exact missing interval and the missing
  sequence numbers, until the hole is covered.
- A hole is closed by importing the missing bundle(s) or a recovery delta whose
  `(from_state, to_state]` covers it. The producer generates a recovery delta on request for any
  `from_state` (normally the `to_state` of the last bundle production confirms it imported). Because
  an incremental bundle always carries the *latest* version of each record in its window, a recovery
  delta may cover more than the hole; that is harmless.
- `snapshot` providers can never have holes. A snapshot older than the one already imported
  (by `to_state`) is recorded and skipped, never applied over newer data.
- Sequence gaps (`previous_sequence` > last imported sequence) are reported separately so
  operators can ask for the exact missing files; coverage intervals are what prove completeness.

### 5.3 Idempotency and ordering

- Importing the same bundle (same `bundle_id`, same segment) twice is a no-op reported as "already imported".
- A different bundle claiming an already-used `(producer.id, sequence)` is rejected as a conflict.
- Records are keyed by provider record id (`cve.id`, KEV `cveID`, EPSS `cve`). An NVD record is
  applied only if its `lastModified` is newer than or equal to the stored one, so an out-of-order or
  recovery bundle cannot regress newer data.

## 6. Signature (`manifest.sig`)

```json
{"algorithm": "Ed25519", "key_id": "agg-2026-01", "signed_file": "manifest.json",
 "manifest_sha256": "<64 hex of manifest.json>", "signature": "<base64 of 64-byte signature>"}
```

- The signature is Ed25519 over the **exact bytes** of `manifest.json` (no re-serialisation).
- `manifest.json` lists the SHA-256 of every data file, so the signature covers the whole bundle.
- SHA-256 is the only digest used. MD5 and SHA-1 are not part of this contract.

### 6.1 Keys, rotation and revocation

- The private key exists only on the producer (secret `BUNDLE_SIGNING_KEY`, base64 32-byte Ed25519 seed).
- `key_id` names the key, recommended form `<producer>-<yyyy>-<nn>`.
- The consumer holds a trust store file of public keys (path in its `config.yaml`):

```json
{"keys": [
  {"key_id": "agg-2026-01", "algorithm": "Ed25519", "public_key": "<base64 32 bytes>",
   "status": "active", "not_before": "2026-01-01T00:00:00Z", "not_after": null,
   "comment": "primary"},
  {"key_id": "agg-2025-01", "algorithm": "Ed25519", "public_key": "...",
   "status": "retired", "not_before": "2025-01-01T00:00:00Z", "not_after": "2026-02-01T00:00:00Z"},
  {"key_id": "agg-2025-02", "algorithm": "Ed25519", "public_key": "...",
   "status": "revoked", "revoked_at": "2026-03-04T00:00:00Z", "reason": "key exposure"}
]}
```

| status | Accepted? |
|---|---|
| `active` | yes, if `created_at` is within `[not_before, not_after]` |
| `retired` | yes, only for bundles whose `created_at` is within `[not_before, not_after]` (rotation overlap) |
| `revoked` | never, whatever the bundle's date (a compromised key can backdate) |

- **Rotation:** generate a new key on the producer (`keygen`), add its public key to the consumer
  trust store as `active` *before* switching the producer, switch the producer, then mark the old
  key `retired` with `not_after` set.
- **Revocation** is an offline administrative act: edit the trust store on the consumer (set
  `status: revoked`), restart. Bundles signed by that key are refused from then on, and the consumer
  lists already-imported bundles signed by it so they can be reviewed.
- Keys with `"demo": true` are not accepted: this consumer treats a trust store containing one as invalid.

## 7. Consumer verification order

1. Archive size within limit; compute archive SHA-256 (for display and duplicate detection).
2. List entries without extracting; enforce section 3 rules and size/ratio limits.
3. Extract only `manifest.json` and `manifest.sig`; verify the signature against the trust store.
4. Validate the manifest against the schema and the contract version; check the file name agrees.
5. Check the manifest file list equals the archive's `data/` entries.
6. Extract the rest into a fresh staging directory; re-check that the result contains only regular
   files; verify every file's size and SHA-256 against the manifest.
7. Only then parse, stage and merge. Nothing from an unverified bundle reaches the knowledge base.

## 8. Producer obligations

- Validate every provider record before packaging (parsable JSON/CSV, required identifier present).
  A malformed provider dataset fails the bundle instead of shipping a partial one.
- A baseline contains the complete supported corpus of every incremental provider: no age limit.
- Keep a history of dispatched bundles with their per-provider `to_state`, so recovery deltas
  can be generated from any earlier point.
