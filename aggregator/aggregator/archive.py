"""7-Zip CLI wrapper: argument lists only (never a shell), with timeouts."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import REPO_ROOT

CANDIDATES = ("7zz", "7z", "7za", "7zr")


class ArchiveError(RuntimeError):
    pass


def find_seven_zip(configured: str = "auto") -> str:
    if configured and configured != "auto":
        found = shutil.which(configured) or (configured if Path(configured).is_file() else None)
        if not found:
            raise ArchiveError(f"archive.seven_zip: {configured} not found")
        return found
    for name in CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    local = REPO_ROOT / "tools" / "7zr.exe"
    if local.is_file():
        return str(local)
    raise ArchiveError("7-Zip not found: install 7zip (7zz) or run .\\scripts\\dev.ps1 setup (downloads tools\\7zr.exe)")


@dataclass
class Entry:
    path: str
    is_dir: bool
    size: int
    attributes: str


class SevenZip:
    def __init__(self, exe: str, timeout: int = 3600, password: str = "") -> None:
        self.exe = exe
        self.timeout = timeout
        self.password = password

    def _run(self, args: list[str], cwd: Path | None = None) -> str:
        # stdin is closed, so 7-Zip can never block on a password prompt. A password passed with -p
        # is visible in the host's process list; archive encryption is off by default (contract 1).
        cmd = [self.exe, *args] + ([f"-p{self.password}"] if self.password else [])
        try:
            proc = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=self.timeout,
                                  stdin=subprocess.DEVNULL, check=False)
        except subprocess.TimeoutExpired:
            raise ArchiveError(f"7-Zip timed out after {self.timeout}s") from None
        out = proc.stdout.decode("utf-8", "replace")
        if proc.returncode != 0:
            err = (proc.stderr.decode("utf-8", "replace") or out).strip().splitlines()[-5:]
            raise ArchiveError(f"7-Zip exit code {proc.returncode}: {' | '.join(err)}")
        return out

    def version(self) -> str:
        try:
            proc = subprocess.run([self.exe], capture_output=True, timeout=15, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"unavailable ({exc})"
        for line in proc.stdout.decode("utf-8", "replace").splitlines():
            if "7-Zip" in line:
                return line.strip()
        return "unknown"

    def create(self, archive: Path, source_dir: Path, members: list[str], level: int) -> None:
        """Create a .7z (LZMA2) from members relative to source_dir. Headers stay unencrypted."""
        if archive.exists():
            archive.unlink()
        self._run(["a", "-t7z", "-m0=lzma2", f"-mx={level}", "-mhe=off", "-bd", "-y", str(archive), *members],
                  cwd=source_dir)

    def list(self, archive: Path) -> list[Entry]:
        out = self._run(["l", "-slt", "-bd", str(archive)])
        # Technical listing: header block, then "----------", then one "Key = value" block per entry.
        body = out.split("\n----------", 1)[-1]
        entries = []
        for block in body.replace("\r", "").split("\n\n"):
            kv = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
            if "Path" not in kv:
                continue
            attrs = kv.get("Attributes", "")
            # 7-Zip prints paths with the OS separator; on Windows that is "\\" for a stored "/".
            path = kv["Path"].replace(os.sep, "/") if os.sep != "/" else kv["Path"]
            entries.append(Entry(path=path, is_dir=kv.get("Folder") == "+" or attrs.startswith("D"),
                                 size=int(kv.get("Size") or 0), attributes=attrs))
        return entries

    def extract(self, archive: Path, dest: Path, members: list[str] | None = None) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        self._run(["x", "-bd", "-y", f"-o{dest}", str(archive), *(members or [])])


def from_settings(settings) -> SevenZip:
    a = settings.cfg.archive
    password = settings.secret(a.password_env) if a.encrypt else ""
    if a.encrypt and not password:
        raise ArchiveError(f"archive.encrypt is true but {a.password_env} is empty")
    return SevenZip(find_seven_zip(a.seven_zip), a.timeout_seconds, password)
