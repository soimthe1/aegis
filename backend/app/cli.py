"""
Operator command line.

    python -m app.cli migrate                     apply database migrations (alembic upgrade head)
    python -m app.cli check                       configuration, database, 7-Zip, trust store
    python -m app.cli import-bundle <file.7z>     queue a bundle import (the worker processes it)
    python -m app.cli import-bundle <f> --now     import synchronously in this process
    python -m app.cli import-inventory FILE.csv   apply a CSV inventory snapshot now
    python -m app.cli reconcile                   full reconciliation now
    python -m app.cli create-admin <user>         break-glass administrator with a password (for auth.ldap.enabled: true)
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import socket
import sys
import time
from pathlib import Path


def _migrate() -> None:
    from alembic import command
    from alembic.config import Config
    root = Path(__file__).resolve().parents[1]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    command.upgrade(cfg, "head")
    print("database is at the latest schema")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.cli", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate")
    sub.add_parser("check")
    imp = sub.add_parser("import-bundle")
    imp.add_argument("file")
    imp.add_argument("--now", action="store_true")
    inv = sub.add_parser("import-inventory")
    inv.add_argument("file")
    sub.add_parser("reconcile")
    ca = sub.add_parser("create-admin")
    ca.add_argument("username")
    ca.add_argument("--password-env", help="read the password from this environment variable (unattended setup)")
    args = p.parse_args(argv)

    from app.logging_setup import setup_logging
    setup_logging("cli")
    if args.cmd == "migrate":
        _migrate()
        return 0
    from app.bootstrap import bootstrap
    from app.db import session_scope
    if args.cmd == "check":
        from app import health
        items = health.dependencies()
        for i in items:
            print(f"{i['status']:9s} {i['name']:38s} {i.get('detail', '')}")
        print(f"overall: {health.overall(items)}")
        return 0 if health.overall(items) != "down" else 1
    bootstrap()
    if args.cmd == "import-bundle":
        from app.bundles import importer
        src = Path(args.file)
        if not src.is_file():
            print(f"not a file: {src}", file=sys.stderr)
            return 2
        with session_scope() as s:
            row = importer.create_import(s, src, file_name=src.name, source="cli", operator="cli", move=False)
            iid, jid = row.id, row.job_id
        print(f"queued import #{iid} (job {jid})")
        if args.now:
            # Run it here under a proper lease (claimed + heartbeated like any worker), so a running
            # worker can never process the same import at the same time. If a worker got it first,
            # follow that worker instead.
            from app import worker as wk
            from app.jobs.registry import load_handlers
            from app.models import Job
            load_handlers()
            worker_id = f"cli-{socket.gethostname()}-{os.getpid()}"
            hb = wk.Heartbeat(worker_id)
            hb.start()
            try:
                if not wk.run_one(worker_id, hb, job_id=jid):
                    print(f"job {jid} was taken by a running worker; following it", file=sys.stderr)
                while True:
                    with session_scope() as s:
                        if s.get(Job, jid).status not in ("queued", "running"):
                            break
                    time.sleep(5)
            finally:
                wk._stop.set()
            from app.models import BundleImport
            with session_scope() as s:
                r = s.get(BundleImport, iid)
                print(json.dumps({"status": r.status, "error": r.error_code, "message": r.error_message,
                                  "stats": {k: v for k, v in (r.stats or {}).items() if k != "completeness"}},
                                 default=str, indent=1))
                return 0 if r.status in ("completed", "duplicate") else 1
        return 0
    if args.cmd == "import-inventory":
        from app.inventory.files import import_file
        print(json.dumps(import_file(Path(args.file)), default=str, indent=1))
        return 0
    if args.cmd == "reconcile":
        from app.jobs.registry import JobContext
        from app.matching.jobs import run_reconciliation
        print(json.dumps(run_reconciliation(JobContext(0, "cli", 1), {"trigger": "manual", "actor": "cli"}),
                         default=str, indent=1))
        return 0
    if args.cmd == "create-admin":
        from app.auth.core import hash_password
        from app.config import settings
        from app.models import UserAccount
        from sqlalchemy import select
        with session_scope() as s:
            if s.scalar(select(UserAccount).where(UserAccount.username == args.username.lower())):
                print(f"{args.username} already exists")
                return 0
        if args.password_env:
            pw = os.environ.get(args.password_env, "")
            if len(pw) < 12:
                print(f"{args.password_env} must hold a password of at least 12 characters", file=sys.stderr)
                return 2
        else:
            pw = getpass.getpass("password (min 12 characters): ")
            if pw != getpass.getpass("repeat: "):
                print("passwords differ", file=sys.stderr)
                return 2
        with session_scope() as s:
            s.add(UserAccount(username=args.username.lower(), display_name=args.username, role="administrator",
                              auth_source="local", password_hash=hash_password(pw)))
        print(f"administrator {args.username} created")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
