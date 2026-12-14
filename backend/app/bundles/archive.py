"""
Safe handling of untrusted .7z archives with the official 7-Zip command line tool.

7-Zip runs as a subprocess with an argument list (never a shell), a timeout, no stdin and a dummy
password so an encrypted archive can never block on a prompt. Entries are listed and checked
*before* anything is extracted; extraction always goes into a fresh directory, which is walked
again afterwards with lstat so only regular files survive.
"""
from __future__ import annotations

import os
import re
import shutil
import stat as _stat
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from app.bundles.errors import BundleImportFailed, BundleRejected

FIXED_NAMES = {"manifest.json", "manifest.sig", "checksums.sha256"}
DATA_FILE = re.compile(r"^data/([a-z0-9_]{1,32})/([A-Za-z0-9_-][A-Za-z0-9._-]{0,127})$")
DATA_DIR = re.compile(r"^data(/[a-z0-9_]{1,32})?$")
_UNIX_MODE = re.compile(r"(?<!\S)([-dlcbps])[rwxsStT-]{9}(?!\S)")
_NO_PASSWORD = "-pPGVM-NO-PASSWORD"          # wrong-password error instead of an interactive prompt

TOOL_CANDIDATES = ("7zz", "7z", "7za", "7zr")


@dataclass
class Limits:
    max_archive_bytes: int
    max_uncompressed_bytes: int
    max_file_bytes: int
    max_entries: int
    max_ratio: int
    timeout_seconds: int


@dataclass
class Entry:
    path: str
    size: int
    is_dir: bool
    attributes: str
    encrypted: bool


@dataclass
class Listing:
    physical_size: int
    entries: list[Entry] = field(default_factory=list)

    @property
    def files(self) -> list[Entry]:
        return [e for e in self.entries if not e.is_dir]

    @property
    def total_size(self) -> int:
        return sum(e.size for e in self.files)


def find_tool(configured: str, project_root: Path) -> str:
    if configured and configured != "auto":
        path = Path(configured)
        if not path.is_absolute():
            path = project_root / path
        if path.is_file():
            return str(path)
        found = shutil.which(configured)
        if found:
            return found
        raise BundleImportFailed("SEVEN_ZIP_MISSING", f"7-Zip not found at bundles.seven_zip = {configured!r}")
    for name in TOOL_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    for local in (project_root / "tools" / "7zr.exe", project_root / "tools" / "7zz"):
        if local.is_file():
            return str(local)
    raise BundleImportFailed("SEVEN_ZIP_MISSING", "7-Zip CLI not found (looked for 7zz, 7z, 7za, 7zr and tools/7zr.exe)")


class SevenZip:
    def __init__(self, tool: str, limits: Limits, password: str = ""):
        self.tool = tool
        self.limits = limits
        self.password = password

    def _run(self, args: list[str], cwd: Path | None = None, creating: bool = False) -> subprocess.CompletedProcess:
        # Reading: always pass a password (dummy if none) so 7-Zip never prompts.
        # Creating: pass one only when encryption is configured, otherwise -p would encrypt.
        pw = [f"-p{self.password}"] if self.password else ([] if creating else [_NO_PASSWORD])
        cmd = [self.tool, *args[:1], "-bd", "-y", *pw, *args[1:]]
        try:
            return subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=self.limits.timeout_seconds, check=False)
        except subprocess.TimeoutExpired as exc:
            raise BundleImportFailed("TOOL_TIMEOUT", f"7-Zip timed out after {self.limits.timeout_seconds}s") from exc
        except OSError as exc:
            raise BundleImportFailed("SEVEN_ZIP_MISSING", f"7-Zip could not be started: {exc}") from exc

    @staticmethod
    def _stderr(proc: subprocess.CompletedProcess) -> str:
        text = (proc.stderr or b"").decode("utf-8", "replace") + (proc.stdout or b"").decode("utf-8", "replace")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        return " | ".join(lines[-4:])[:500]

    # -- listing ------------------------------------------------------------------
    def list(self, archive: Path) -> Listing:
        proc = self._run(["l", "-slt", "-sccUTF-8", "--", str(archive)])
        if proc.returncode != 0:
            message = self._stderr(proc)
            if "Wrong password" in message or "Can not open encrypted archive" in message:
                raise BundleRejected("ARCHIVE_ENCRYPTED", "Archive headers are encrypted; the consumer must list entries "
                                     "before extraction (contract section 1).")
            raise BundleRejected("ARCHIVE_UNREADABLE", f"7-Zip cannot read the archive: {message}")
        return parse_listing(proc.stdout.decode("utf-8", "replace"))

    def test(self, archive: Path) -> str | None:
        """None if every entry decompresses with a valid CRC, else 7-Zip's message (e.g. a file still in transfer)."""
        proc = self._run(["t", "-sccUTF-8", "--", str(archive)])
        return None if proc.returncode == 0 else (self._stderr(proc) or f"7-Zip exit code {proc.returncode}")

    # -- extraction ---------------------------------------------------------------
    def extract(self, archive: Path, dest: Path, members: list[str] | None = None) -> None:
        if dest.exists() and any(dest.iterdir()):
            raise BundleImportFailed("EXTRACT_TARGET_NOT_EMPTY", f"extraction target {dest} is not empty")
        dest.mkdir(parents=True, exist_ok=True)
        args = ["x", f"-o{dest}", "-sccUTF-8", "--", str(archive)]
        if members:
            args += members
        proc = self._run(args)
        if proc.returncode != 0:
            message = self._stderr(proc)
            if "Wrong password" in message:
                raise BundleRejected("ARCHIVE_PASSWORD_WRONG", "7-Zip reports a wrong password")
            raise BundleRejected("ARCHIVE_UNREADABLE", f"7-Zip extraction failed: {message}")

    # -- creation (test packer only) --------------------------------------------
    def create(self, archive: Path, source_dir: Path, members: list[str], level: int = 5) -> None:
        proc = self._run(["a", "-t7z", f"-mx={level}", "-mhe=off", "-sccUTF-8", "--", str(archive), *members],
                         cwd=source_dir, creating=True)
        if proc.returncode != 0:
            raise BundleImportFailed("ARCHIVE_CREATE_FAILED", f"7-Zip could not create the archive: {self._stderr(proc)}")


def parse_listing(text: str) -> Listing:
    """Parse `7z l -slt` output: an archive block, a '----------' line, then one block per entry."""
    head, sep, body = text.partition("\n----------")
    if not sep:
        raise BundleRejected("ARCHIVE_UNREADABLE", "unexpected 7-Zip listing format")
    physical = 0
    for line in head.splitlines():
        if line.startswith("Physical Size = "):
            physical = int(line.split("=", 1)[1].strip() or 0)
    entries: list[Entry] = []
    for block in re.split(r"\r?\n\s*\r?\n", body.strip()):
        props: dict[str, str] = {}
        for line in block.splitlines():
            key, eq, value = line.partition(" = ")
            if eq:
                props[key.strip()] = value.strip()
            elif line.strip().endswith(" =") or line.strip().endswith("="):
                props[line.strip().rstrip("=").strip()] = ""
        if "Path" not in props:
            continue
        path = props["Path"]
        if sys.platform == "win32":
            path = path.replace("\\", "/")          # 7-Zip shows native separators on Windows
        attrs = props.get("Attributes", "")
        folder = props.get("Folder", "") == "+" or attrs.startswith("D")
        size_text = props.get("Size", "0") or "0"
        entries.append(Entry(path=path, size=int(size_text) if size_text.isdigit() else 0, is_dir=folder,
                             attributes=attrs, encrypted=props.get("Encrypted", "-") == "+"))
    return Listing(physical_size=physical, entries=entries)


def check_listing(listing: Listing, limits: Limits, password_configured: bool) -> None:
    """Contract section 3 rules plus size/ratio/entry limits. Raises BundleRejected."""
    if len(listing.entries) > limits.max_entries:
        raise BundleRejected("TOO_MANY_ENTRIES", f"archive has {len(listing.entries)} entries "
                             f"(limit {limits.max_entries})")
    seen: set[str] = set()
    for entry in listing.entries:
        path = entry.path
        bad = (not path or path.startswith("/") or "\\" in path or "\x00" in path or ".." in path.split("/")
               or re.match(r"^[A-Za-z]:", path) is not None)
        if bad:
            raise BundleRejected("UNSAFE_ENTRY", f"forbidden path in archive: {path!r}")
        mode = _UNIX_MODE.search(entry.attributes)
        if mode and mode.group(1) not in ("-", "d"):
            raise BundleRejected("UNSAFE_ENTRY", f"archive entry {path!r} is not a regular file or directory "
                                 f"(attributes {entry.attributes!r})")
        if entry.is_dir:
            if not DATA_DIR.match(path):
                raise BundleRejected("UNSAFE_ENTRY", f"unexpected directory in archive: {path!r}")
            continue
        if path not in FIXED_NAMES and not DATA_FILE.match(path):
            raise BundleRejected("UNSAFE_ENTRY", f"file not allowed by the bundle contract: {path!r}")
        if path in seen:
            raise BundleRejected("UNSAFE_ENTRY", f"duplicate archive entry: {path!r}")
        seen.add(path)
        if entry.size > limits.max_file_bytes:
            raise BundleRejected("DECOMPRESSION_LIMIT", f"{path} is {entry.size} bytes (limit {limits.max_file_bytes})")
        if entry.encrypted and not password_configured:
            raise BundleRejected("ARCHIVE_ENCRYPTED", "archive entries are encrypted but no archive password is configured")
    total = listing.total_size
    if total > limits.max_uncompressed_bytes:
        raise BundleRejected("DECOMPRESSION_LIMIT", f"uncompressed size {total} bytes exceeds the limit "
                             f"{limits.max_uncompressed_bytes}")
    if listing.physical_size and total / max(listing.physical_size, 1) > limits.max_ratio:
        raise BundleRejected("DECOMPRESSION_LIMIT", f"compression ratio {total / listing.physical_size:.0f}:1 exceeds "
                             f"{limits.max_ratio}:1")
    for required in ("manifest.json", "manifest.sig"):
        if required not in seen:
            raise BundleRejected("MANIFEST_MISSING", f"{required} is missing from the archive")


def check_extracted(root: Path, expected: set[str]) -> None:
    """After extraction: exactly the expected regular files, nothing else (no links, devices, extras)."""
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            st = os.lstat(full)
            if _stat.S_ISLNK(st.st_mode):
                raise BundleRejected("UNSAFE_ENTRY", f"link found after extraction: {rel}")
            if name in dirnames:
                if not _stat.S_ISDIR(st.st_mode):
                    raise BundleRejected("UNSAFE_ENTRY", f"unexpected entry type: {rel}")
                continue
            if not _stat.S_ISREG(st.st_mode):
                raise BundleRejected("UNSAFE_ENTRY", f"not a regular file after extraction: {rel}")
            found.add(rel)
    if found != expected:
        missing, extra = sorted(expected - found), sorted(found - expected)
        raise BundleRejected("FILE_LIST_MISMATCH", "extracted files differ from the verified listing",
                             missing=missing[:20], unexpected=extra[:20])
