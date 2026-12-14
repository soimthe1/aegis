# Your software catalogue (CSV)

**This is the only input you provide.** Vulnerability intelligence (NVD, CISA KEV, FIRST EPSS) is fetched and
kept current automatically. The catalogue tells the application what is installed where, so it can report
which of *your* software is vulnerable.

## How it flows

1. A scheduled job in your environment exports installed software to CSV (examples below).
2. It writes the file into the `catalog/` folder of the repository (write to a temporary name, then rename
   to `*.csv`). Or an operator uploads it on the dashboard (**Getting started**) or under **Affected Assets →
   Upload inventory CSV**. Or run `docker compose exec manager python -m app.cli import-inventory FILE.csv`.
3. The worker checks the folder every `inventory_files.scan_seconds`. It imports the **newest** file. Older files
   still waiting are moved to `archive/` unread, and rejected files go to `rejected/`.
4. Identity resolution, asset counts and matching run after every import. Exposures appear,
   resolve or reopen.

**Every file is a complete snapshot of the estate.** An asset, software or installation that is missing from the
file is marked *not present*. It is never deleted: history stays. An empty file is refused, so a broken
export cannot wipe the inventory. If several tools each cover part of the estate, concatenate their exports
into one file before dropping it.

## Format

UTF-8 (a BOM is fine) with a header row. Columns are matched by name, ignore case, and can come in any order.
Unknown columns are ignored. Write one row per installation: a host plus one piece of software. Repeat the
host columns on each row; for each asset, the last non-empty value wins. A row with an empty
`software_name` lists a host that has no software.

| Column | Required | Notes |
|---|---|---|
| `hostname` | yes | Identifies the asset (case-insensitive) |
| `software_name` | yes (column) | As the OS reports it, e.g. `7-Zip 24.08 (x64)` |
| `software_version` | | Compared with vendor-aware ordering, never as plain text |
| `publisher` | | Helps identity resolution |
| `platform` | | `windows`, `linux` or `macos`; defaults to `os_family` |
| `source_type` | | `arp`, `msi`, `dpkg`, `rpm`, ...; default `csv` |
| `install_path`, `install_date` | | Evidence shown on the exposure |
| `asset_type` | | `server` or `workstation` (anything else = unknown) |
| `os_family`, `os_name`, `os_version` | | |
| `criticality` | | `critical`, `high`, `medium` or `low`; feeds the risk model |
| `environment`, `business_unit`, `owner`, `location`, `fqdn` | | Context, filters and reports |
| `internet_facing` | | `true`/`false`; feeds the risk model |
| `ip_addresses` | | Separated by `;` |

The minimal file:

```csv
hostname,software_name,software_version,publisher
WEB-01,OpenSSL,3.0.2,OpenSSL Project
PC-07,7-Zip 19.00 (x64),19.00,Igor Pavlov
```

See [`demo/seed/inventory.csv`](../demo/seed/inventory.csv) for a fuller example.

## Example exports

These are starting points. Rename the columns to the headers above.

- **osquery** (Linux, macOS, Windows), run per host and collected centrally:
  `osqueryi --csv "SELECT name AS software_name, version AS software_version, publisher FROM programs"`
  (Windows), or the `deb_packages` / `rpm_packages` / `apps` tables. Add `hostname` from `system_info`.
- **Microsoft Configuration Manager (SCCM)**: a SQL query or report on `v_GS_INSTALLED_SOFTWARE` joined to
  `v_R_System` (`Netbios_Name0`, `ProductName0`, `ProductVersion0`, `Publisher0`), scheduled to file.
- **Intune**: the *Discovered apps* export (Graph `deviceManagement/detectedApps` with `managedDevices`).
- **PowerShell on a host**:
  `Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | ? DisplayName | select @{n='hostname';e={$env:COMPUTERNAME}}, @{n='software_name';e={$_.DisplayName}}, @{n='software_version';e={$_.DisplayVersion}}, Publisher, @{n='install_path';e={$_.InstallLocation}} | Export-Csv inv.csv -NoTypeInformation`
  (merge the per-host files into one snapshot before dropping it).
