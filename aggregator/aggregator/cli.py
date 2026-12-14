"""Command line: python -m aggregator.cli <command>. Run without arguments for help."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def _ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _context(args):
    from .config import Settings
    from .db import Database
    from .logs import setup_logging

    settings = Settings.load()
    setup_logging(settings.cfg.logging.level, settings.path(settings.cfg.paths.log_file) if settings.cfg.paths.log_file else None)
    if getattr(args, "source", None):
        for name in ("nvd", "kev", "epss"):
            getattr(settings.cfg.providers, name).mode = args.source
    return settings, Database(settings)


def cmd_keygen(args) -> int:
    from .signing import keygen

    seed, entry = keygen(args.key_id, comment=args.comment, demo=args.demo)
    print("# Private seed - put this line in .env / .env.prod ONLY (never commit it, never send it to production):")
    print(f"BUNDLE_SIGNING_KEY={seed}")
    print(f"# and set signing.key_id: {args.key_id} in config/config.yaml (config.prod.yaml in production)")
    print("# Trust-store entry for the consumer (the Aegis manager) - public, safe to transfer:")
    print(json.dumps(entry, indent=2))
    return 0


def cmd_migrate(args) -> int:
    from .config import Settings
    from .db import upgrade_to_head

    upgrade_to_head(Settings.load().database_url())
    print("database at migration head")
    return 0


def cmd_worker(args) -> int:
    from .worker import Worker

    _, db = _context(args)
    Worker(db).run()
    return 0


def cmd_sync(args) -> int:
    from .sync import run_sync

    _, db = _context(args)
    _print(run_sync(db, args.provider, args.mode, since=_ts(args.since) if args.since else None,
                    until=_ts(args.until) if args.until else None))
    return 0


def _bundle(args, kind: str, **kw) -> int:
    from .bundles import build_bundle

    _, db = _context(args)
    _print(build_bundle(db, kind, **kw))
    return 0



def cmd_verify(args) -> int:
    from . import archive
    from .config import Settings
    from .verify import VerifyError, verify_bundle

    settings = Settings.load()
    try:
        _print(verify_bundle(Path(args.bundle), args.public_key, archive.from_settings(settings)))
    except (VerifyError, ValueError, RuntimeError) as exc:
        print(f"VERIFY FAILED: {exc}", file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m aggregator.cli", description="Vulnerability feed aggregator")
    sub = p.add_subparsers(dest="cmd")

    k = sub.add_parser("keygen", help="new Ed25519 signing key: prints the seed (.env) and the trust-store entry")
    k.add_argument("--key-id", required=True)
    k.add_argument("--comment", default="")
    k.add_argument("--demo", action="store_true", help="mark the trust-store entry demo:true (refused by production consumers)")
    k.set_defaults(fn=cmd_keygen)

    sub.add_parser("migrate", help="apply database migrations").set_defaults(fn=cmd_migrate)
    sub.add_parser("worker", help="run the job worker and scheduler").set_defaults(fn=cmd_worker)

    s = sub.add_parser("sync", help="synchronize one provider now (in this process)")
    s.add_argument("provider", choices=["nvd", "kev", "epss"])
    s.add_argument("--mode", default="auto", choices=["auto", "baseline", "incremental", "reconcile"])
    s.add_argument("--since", help="NVD: fetch lastModified after this UTC time (sets the cursor)")
    s.add_argument("--until", help="NVD: end of the window (default now)")
    s.add_argument("--source", choices=["live", "fixture"], help="override providers.*.mode for this run")
    s.set_defaults(fn=cmd_sync)

    b = sub.add_parser("baseline", help="build and dispatch a baseline bundle")
    b.add_argument("--allow-incomplete", action="store_true", help="demo only: allow a baseline before a complete NVD corpus sync")
    b.set_defaults(fn=lambda a: _bundle(a, "baseline", allow_incomplete=a.allow_incomplete))

    d = sub.add_parser("delta", help="build and dispatch a delta bundle")
    d.add_argument("--force", action="store_true", help="dispatch even if nothing changed")
    d.set_defaults(fn=lambda a: _bundle(a, "delta", force=a.force))

    r = sub.add_parser("recovery", help="build and dispatch a recovery delta")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--from-sequence", type=int, help="last sequence production confirmed it imported")
    g.add_argument("--from-timestamp", help="NVD lastModified to start from (UTC ISO-8601)")
    r.add_argument("--reason", required=True)
    r.set_defaults(fn=lambda a: _bundle(a, "recovery", from_sequence=a.from_sequence, reason=a.reason,
                                        from_timestamp=_ts(a.from_timestamp) if a.from_timestamp else None))


    v = sub.add_parser("verify", help="re-open a bundle and verify signature, schema and hashes")
    v.add_argument("bundle")
    v.add_argument("--public-key", required=True, help="base64 Ed25519 public key (trust-store public_key)")
    v.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 1
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
