"""
Deterministic test inventory (tests only).

Host names, owners and business units are fictitious. Software names, publishers and versions
are real public releases as they appear in Windows Add/Remove Programs, dpkg or rpm, so the
fixtures look like real inventory. Some entries are deliberately hard to map (Teams classic, .NET Framework,
internal tools, drivers, Visual C++ runtimes) so Software Mapping Review has genuine work.
"""
from __future__ import annotations

import hashlib
import random
from datetime import datetime, timedelta, timezone

SEED = 20261008
NOW = datetime(2026, 10, 8, 5, 30, tzinfo=timezone.utc)

# (name, version, publisher, platform, source_type)
Sw = tuple[str, str, str, str, str]

WIN_OS_WORKSTATION: list[tuple[Sw, float]] = [
    (("Microsoft Windows 10 Enterprise", "10.0.19045.3803", "Microsoft Corporation", "windows", "os"), 0.12),
    (("Microsoft Windows 10 Enterprise", "10.0.19045.4291", "Microsoft Corporation", "windows", "os"), 0.20),
    (("Microsoft Windows 11 Enterprise", "10.0.22631.3447", "Microsoft Corporation", "windows", "os"), 0.28),
    (("Microsoft Windows 11 Enterprise", "10.0.22631.4317", "Microsoft Corporation", "windows", "os"), 0.25),
    (("Microsoft Windows 11 Enterprise", "10.0.26100.2033", "Microsoft Corporation", "windows", "os"), 0.15),
]
WIN_OS_SERVER: list[tuple[Sw, float]] = [
    (("Microsoft Windows Server 2016 Standard", "10.0.14393.6796", "Microsoft Corporation", "windows", "os"), 0.12),
    (("Microsoft Windows Server 2019 Datacenter", "10.0.17763.5458", "Microsoft Corporation", "windows", "os"), 0.25),
    (("Microsoft Windows Server 2019 Datacenter", "10.0.17763.6414", "Microsoft Corporation", "windows", "os"), 0.18),
    (("Microsoft Windows Server 2022 Standard", "10.0.20348.2340", "Microsoft Corporation", "windows", "os"), 0.25),
    (("Microsoft Windows Server 2022 Standard", "10.0.20348.2762", "Microsoft Corporation", "windows", "os"), 0.20),
]


def W(name, version, publisher):
    return (name, version, publisher, "windows", "arp")


def D(name, version):
    return (name, version, "", "linux", "dpkg")


def R(name, version):
    return (name, version, "", "linux", "rpm")


# product family -> (probability per workstation, [(software, weight)])
WORKSTATION_APPS = {
    "chrome": (0.92, [(W("Google Chrome", "122.0.6261.129", "Google LLC"), 2), (W("Google Chrome", "123.0.6312.86", "Google LLC"), 3),
                      (W("Google Chrome", "124.0.6367.207", "Google LLC"), 2), (W("Google Chrome", "128.0.6613.138", "Google LLC"), 2),
                      (W("Google Chrome", "129.0.6668.100", "Google LLC"), 3)]),
    "edge": (0.98, [(W("Microsoft Edge", "123.0.2420.97", "Microsoft Corporation"), 2),
                    (W("Microsoft Edge", "124.0.2478.80", "Microsoft Corporation"), 3),
                    (W("Microsoft Edge", "129.0.2792.79", "Microsoft Corporation"), 4)]),
    "firefox": (0.35, [(W("Mozilla Firefox (x64 en-US)", "124.0.2", "Mozilla"), 2), (W("Mozilla Firefox (x64 en-US)", "125.0.1", "Mozilla"), 3),
                       (W("Mozilla Firefox (x64 en-US)", "131.0", "Mozilla"), 2), (W("Mozilla Firefox ESR (x64 en-US)", "115.10.0", "Mozilla"), 1)]),
    "7zip": (0.55, [(W("7-Zip 19.00 (x64)", "19.00", "Igor Pavlov"), 1), (W("7-Zip 22.01 (x64)", "22.01", "Igor Pavlov"), 2),
                    (W("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov"), 4), (W("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"), 2)]),
    "notepadpp": (0.30, [(W("Notepad++ (64-bit x64)", "8.5.8", "Notepad++ Team"), 1), (W("Notepad++ (64-bit x64)", "8.6.4", "Notepad++ Team"), 3),
                         (W("Notepad++ (64-bit x64)", "8.6.9", "Notepad++ Team"), 1)]),
    "reader": (0.70, [(W("Adobe Acrobat Reader DC", "23.008.20470", "Adobe Systems Incorporated"), 2),
                      (W("Adobe Acrobat Reader", "24.001.20643", "Adobe Inc."), 3),
                      (W("Adobe Acrobat Reader", "24.003.20112", "Adobe Inc."), 2)]),
    "java": (0.28, [(W("Java 8 Update 381 (64-bit)", "8.0.3810.9", "Oracle Corporation"), 3),
                    (W("Java 8 Update 401 (64-bit)", "8.0.4010.10", "Oracle Corporation"), 2)]),
    "teams": (0.60, [(W("Microsoft Teams", "1.6.00.4472", "Microsoft Corporation"), 3), (W("Microsoft Teams", "1.7.00.7956", "Microsoft Corporation"), 2)]),
    "dotnet": (0.85, [(W("Microsoft .NET Framework 4.8.1", "4.8.09032", "Microsoft Corporation"), 1)]),
    "vcredist": (0.95, [(W("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135", "14.38.33135.0", "Microsoft Corporation"), 1)]),
    "office": (0.80, [(W("Microsoft Office Professional Plus 2016", "16.0.4266.1001", "Microsoft Corporation"), 1),
                      (W("Microsoft Office Professional Plus 2019", "16.0.10411.20011", "Microsoft Corporation"), 2)]),
    "vlc": (0.25, [(W("VLC media player", "3.0.18", "VideoLAN"), 1), (W("VLC media player", "3.0.20", "VideoLAN"), 2),
                   (W("VLC media player", "3.0.21", "VideoLAN"), 1)]),
    "zoom": (0.30, [(W("Zoom Workplace (64-bit)", "6.2.0.46690", "Zoom Video Communications, Inc."), 1)]),
    "timesheet": (0.45, [(W("Contoso Timesheet Client", "3.2.1", "Contoso IT Services"), 1)]),
    "nvidia": (0.20, [(W("NVIDIA Graphics Driver 551.86", "551.86", "NVIDIA Corporation"), 1)]),
}
ENGINEERING_APPS = {
    "python": (0.70, [(W("Python 3.11.5 (64-bit)", "3.11.5150.0", "Python Software Foundation"), 2),
                      (W("Python 3.12.2 (64-bit)", "3.12.2150.0", "Python Software Foundation"), 2)]),
    "git": (0.80, [(W("Git", "2.44.0", "The Git Development Community"), 2), (W("Git", "2.46.0", "The Git Development Community"), 2)]),
    "vscode": (0.75, [(W("Microsoft Visual Studio Code (User)", "1.88.1", "Microsoft Corporation"), 2),
                      (W("Microsoft Visual Studio Code (User)", "1.93.1", "Microsoft Corporation"), 2)]),
    "putty": (0.50, [(W("PuTTY release 0.80 (64-bit)", "0.80.0.0", "Simon Tatham"), 2), (W("PuTTY release 0.81 (64-bit)", "0.81.0.0", "Simon Tatham"), 1)]),
    "winscp": (0.40, [(W("WinSCP 6.3.3", "6.3.3", "Martin Prikryl"), 1), (W("WinSCP 6.3.5", "6.3.5", "Martin Prikryl"), 1)]),
    "docker": (0.35, [(W("Docker Desktop", "4.28.0", "Docker Inc."), 1), (W("Docker Desktop", "4.33.1", "Docker Inc."), 1)]),
    "wireshark": (0.15, [(W("Wireshark 4.2.4 x64", "4.2.4", "The Wireshark developer community, https://www.wireshark.org"), 1)]),
    "node": (0.35, [(W("Node.js", "20.12.2", "Node.js Foundation"), 1)]),
}
IT_APPS = {
    "teamviewer": (0.60, [(W("TeamViewer", "15.52.3", "TeamViewer"), 1)]),
    "anydesk": (0.20, [(W("AnyDesk", "8.0.9", "AnyDesk Software GmbH"), 1)]),
    "putty": ENGINEERING_APPS["putty"],
    "winscp": ENGINEERING_APPS["winscp"],
}
WIN_SERVER_APPS = {
    "vmtools": (0.85, [(W("VMware Tools", "12.3.5.22544099", "VMware, Inc."), 2), (W("VMware Tools", "12.4.0.23259341", "VMware, Inc."), 1)]),
    "7zip": (0.45, WORKSTATION_APPS["7zip"][1]),
    "notepadpp": (0.40, WORKSTATION_APPS["notepadpp"][1]),
    "edge": (0.90, WORKSTATION_APPS["edge"][1]),
    "chrome": (0.25, WORKSTATION_APPS["chrome"][1]),
    "java": (0.30, WORKSTATION_APPS["java"][1]),
    "pwsh": (0.50, [(W("PowerShell 7-x64", "7.4.1.0", "Microsoft Corporation"), 1), (W("PowerShell 7-x64", "7.4.5.0", "Microsoft Corporation"), 1)]),
    "dotnet": (0.95, WORKSTATION_APPS["dotnet"][1]),
    "vcredist": (0.95, WORKSTATION_APPS["vcredist"][1]),
}
SQL_SERVER = [(W("SQL Server 2019 Database Engine Services", "15.0.4355.3", "Microsoft Corporation"), 1),
              (W("SQL Server 2019 Database Engine Services", "15.0.4382.1", "Microsoft Corporation"), 1)]
UBUNTU_BASE = [D("openssl", "3.0.2-0ubuntu1.15"), D("openssh-server", "1:8.9p1-3ubuntu0.6"), D("git", "1:2.34.1-1ubuntu1.10"),
               D("python3.10", "3.10.12-1~22.04.3"), D("xz-utils", "5.2.5-2ubuntu1")]
RHEL_BASE = [R("openssl", "1:3.0.7-27.el9"), R("openssh", "8.7p1-38.el9"), R("git", "2.43.5-1.el9_4"), R("xz", "5.2.5-8.el9_0")]
LINUX_ROLES = {
    "web": [D("nginx", "1.18.0-6ubuntu14.4")],
    "httpd": [R("httpd", "2.4.57-5.el9")],
    "apache": [D("apache2", "2.4.52-1ubuntu4.9")],
    "tomcat": [D("tomcat9", "9.0.58-1ubuntu0.1"), D("liblog4j2-java", "2.17.1-0.1")],
    "legacy-java": [D("tomcat9", "9.0.58-1ubuntu0.1"), D("liblog4j2-java", "2.14.1-1")],
    "pg": [D("postgresql-14", "14.11-0ubuntu0.22.04.1")],
    "mysql": [D("mysql-server-8.0", "8.0.36-0ubuntu0.22.04.1")],
    "node": [D("nodejs", "12.22.9~dfsg-1ubuntu3.4")],
    "search": [R("elasticsearch", "8.11.3-1")],
    "build-edge": [D("xz-utils", "5.6.1-1")],        # replaces xz-utils 5.2.5 on two build hosts
}
UBUNTU_OS = ("Ubuntu 22.04.4 LTS", "22.04", "", "linux", "os")
RHEL_OS = ("Red Hat Enterprise Linux 9.4 (Plow)", "9.4", "", "linux", "os")

BUSINESS_UNITS = ["Finance", "IT Operations", "Human Resources", "Engineering", "Marketing", "Legal", "Procurement", "Security"]
WS_PREFIX = {"Finance": "FIN-LT", "IT Operations": "ITO-WKS", "Human Resources": "HR-LT", "Engineering": "DEV-WKS",
             "Marketing": "MKT-WKS", "Legal": "LGL-LT", "Procurement": "PRC-WKS", "Security": "SEC-WKS"}
WIN_SERVER_ROLES = [("WIN-SRV-DB", "Finance", "critical", "sql"), ("DB-PROD", "Finance", "critical", "sql"),
                    ("WEB-APP", "IT Operations", "high", "web"), ("WIN-FS", "IT Operations", "high", "file"),
                    ("SQL-REP", "IT Operations", "high", "sql"), ("APP-SRV", "Engineering", "medium", "app"),
                    ("RDS-HOST", "IT Operations", "medium", "rds"), ("DC", "Security", "critical", "dc")]
LINUX_SERVER_ROLES = [("LINUX-APP", "Engineering", "high", ["tomcat"], "ubuntu"),
                      ("LINUX-WEB", "IT Operations", "high", ["web"], "ubuntu"),
                      ("ORACLE-DB", "Finance", "critical", ["pg"], "rhel"),
                      ("API-GW", "Engineering", "high", ["httpd"], "rhel"),
                      ("SEARCH", "Engineering", "medium", ["search"], "rhel"),
                      ("BUILD-RUNNER", "Engineering", "medium", ["node", "build-edge"], "ubuntu"),
                      ("LEGACY-APP", "Finance", "high", ["legacy-java"], "ubuntu"),
                      ("MYSQL", "Marketing", "medium", ["mysql"], "ubuntu"),
                      ("WEB-PORTAL", "Marketing", "high", ["apache"], "ubuntu")]


def software_id(sw: Sw) -> str:
    return "sw-" + hashlib.sha256("|".join(sw).encode()).hexdigest()[:12]


def _pick(rng: random.Random, options: list[tuple[Sw, float]]) -> Sw:
    total = sum(w for _, w in options)
    x = rng.uniform(0, total)
    for sw, w in options:
        x -= w
        if x <= 0:
            return sw
    return options[-1][0]


def _apps(rng: random.Random, catalog: dict) -> list[Sw]:
    return [_pick(rng, options) for prob, options in catalog.values() if rng.random() < prob]


def _services_windows(role: str) -> list[dict]:
    base = [{"name": "WinRM", "display_name": "Windows Remote Management (WS-Management)", "state": "running", "start_mode": "auto"},
            {"name": "Spooler", "display_name": "Print Spooler", "state": "stopped", "start_mode": "manual"}]
    if role == "sql":
        base.append({"name": "MSSQLSERVER", "display_name": "SQL Server (MSSQLSERVER)", "state": "running", "start_mode": "auto"})
    if role == "web":
        base.append({"name": "W3SVC", "display_name": "World Wide Web Publishing Service", "state": "running", "start_mode": "auto"})
    return base


def build() -> dict:
    """Return {"assets": [...], "software": {id: sw}, "installations": [...]} - always the same."""
    rng = random.Random(SEED)
    assets: list[dict] = []
    installations: list[tuple[str, Sw, str | None]] = []

    def add_asset(asset: dict, software: list[Sw], paths: dict | None = None):
        assets.append(asset)
        for sw in software:
            installations.append((asset["asset_id"], sw, (paths or {}).get(sw[0])))

    n = 0
    # Windows servers
    counters: dict[str, int] = {}
    for i in range(96):
        prefix, bu, crit, role = WIN_SERVER_ROLES[i % len(WIN_SERVER_ROLES)]
        counters[prefix] = counters.get(prefix, 0) + 1
        n += 1
        os_sw = _pick(rng, WIN_OS_SERVER)
        env = "production" if rng.random() < 0.75 else rng.choice(["staging", "development"])
        sw = [os_sw, *_apps(rng, WIN_SERVER_APPS)]
        if role == "sql":
            sw.append(_pick(rng, SQL_SERVER))
        add_asset({"asset_id": f"as-{n:05d}", "hostname": f"{prefix}{counters[prefix]:02d}",
                   "fqdn": f"{prefix.lower()}{counters[prefix]:02d}.corp.example", "asset_type": "server",
                   "os": {"name": os_sw[0], "version": os_sw[1], "family": "windows"},
                   "ip_addresses": [f"10.10.{20 + i // 50}.{10 + i % 200}"], "environment": env, "business_unit": bu,
                   "criticality": crit if env == "production" else "medium",
                   "owner": f"{bu.lower().replace(' ', '-')}-admins@corp.example",
                   "internet_facing": True if role == "web" and env == "production" else False, "location": rng.choice(["DC1", "DC2"]),
                   "last_seen": (NOW - timedelta(minutes=rng.randint(5, 240))).isoformat(),
                   "services": _services_windows(role)}, sw)
    # Linux servers
    counters = {}
    for i in range(84):
        prefix, bu, crit, roles, distro = LINUX_SERVER_ROLES[i % len(LINUX_SERVER_ROLES)]
        counters[prefix] = counters.get(prefix, 0) + 1
        n += 1
        base = list(UBUNTU_BASE if distro == "ubuntu" else RHEL_BASE)
        sw: list[Sw] = [UBUNTU_OS if distro == "ubuntu" else RHEL_OS]
        role_sw: list[Sw] = []
        for role in roles:
            if role == "build-edge" and counters[prefix] > 2:
                continue                      # only two build runners took the xz 5.6.1 pre-release package
            role_sw += LINUX_ROLES[role]
        if any(s[0] == "xz-utils" for s in role_sw):
            base = [s for s in base if s[0] != "xz-utils"]
        sw += base + role_sw
        env = "production" if rng.random() < 0.7 else rng.choice(["staging", "development"])
        add_asset({"asset_id": f"as-{n:05d}", "hostname": f"{prefix}-{counters[prefix]:02d}",
                   "fqdn": f"{prefix.lower()}-{counters[prefix]:02d}.corp.example", "asset_type": "server",
                   "os": {"name": sw[0][0], "version": sw[0][1], "family": "linux"},
                   "ip_addresses": [f"10.20.{30 + i // 50}.{10 + i % 200}"], "environment": env, "business_unit": bu,
                   "criticality": crit if env == "production" else "low",
                   "owner": f"{bu.lower().replace(' ', '-')}-admins@corp.example",
                   "internet_facing": True if "web" in roles or "apache" in roles else (False if rng.random() < 0.7 else None),
                   "location": rng.choice(["DC1", "DC2"]),
                   "last_seen": (NOW - timedelta(minutes=rng.randint(5, 300))).isoformat(),
                   "services": [{"name": "sshd", "display_name": "OpenSSH server", "state": "running", "start_mode": "enabled"}]},
                  sw)
    # Workstations
    counters = {}
    for i in range(620):
        bu = BUSINESS_UNITS[rng.randrange(len(BUSINESS_UNITS))]
        prefix = WS_PREFIX[bu]
        counters[prefix] = counters.get(prefix, 0) + 1
        n += 1
        os_sw = _pick(rng, WIN_OS_WORKSTATION)
        sw = [os_sw, *_apps(rng, WORKSTATION_APPS)]
        if bu in ("Engineering",):
            sw += _apps(rng, ENGINEERING_APPS)
        if bu in ("IT Operations", "Security"):
            sw += _apps(rng, IT_APPS)
        crit = None if rng.random() < 0.35 else rng.choice(["low", "low", "medium"])
        add_asset({"asset_id": f"as-{n:05d}", "hostname": f"{prefix}-{counters[prefix]:03d}",
                   "fqdn": f"{prefix.lower()}-{counters[prefix]:03d}.corp.example", "asset_type": "workstation",
                   "os": {"name": os_sw[0], "version": os_sw[1], "family": "windows"},
                   "ip_addresses": [f"10.40.{i // 250}.{10 + i % 240}"], "environment": None, "business_unit": bu,
                   "criticality": crit, "owner": None, "internet_facing": None, "location": rng.choice(["HQ", "Branch-East", "Branch-West"]),
                   "last_seen": (NOW - timedelta(minutes=rng.randint(10, 60 * 30))).isoformat(), "services": None}, sw)

    software: dict[str, Sw] = {}
    inst_rows = []
    seen = set()
    for asset_id, sw, path in installations:
        sid = software_id(sw)
        software[sid] = sw
        if (asset_id, sid) in seen:
            continue
        seen.add((asset_id, sid))
        inst_rows.append({"asset_id": asset_id, "software_id": sid, "install_path": path,
                          "install_date": (NOW - timedelta(days=rng.randint(5, 400))).date().isoformat(),
                          "first_seen": (NOW - timedelta(days=rng.randint(1, 200))).isoformat(),
                          "last_seen": NOW.isoformat()})
    return {"assets": assets, "software": software, "installations": inst_rows}


def software_record(sid: str, sw: Sw, count: int) -> dict:
    name, version, publisher, platform, source_type = sw
    return {"software_id": sid, "name": name, "version": version, "publisher": publisher or None, "platform": platform,
            "source_type": source_type, "attributes": {"architecture": "x64" if platform == "windows" else None},
            "first_seen": (NOW - timedelta(days=180)).isoformat(), "last_seen": NOW.isoformat(),
            "installation_count": count}
