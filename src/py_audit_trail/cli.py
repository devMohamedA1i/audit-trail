"""CLI for py-audit-trail."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from . import __version__
from .app import create_app
from .store import AuditStore


def build_parser():
    p = argparse.ArgumentParser(
        prog="py-audit-trail",
        description="Structured audit logging for FastAPI with SQLite storage.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    q = sub.add_parser("query", help="query stored audit events")
    q.add_argument("--db", type=Path, default=Path("audit.db"))
    q.add_argument("--actor")
    q.add_argument("--action")
    q.add_argument("--limit", type=int, default=50)
    s = sub.add_parser("serve", help="run the demo API")
    s.add_argument("--db", type=Path, default=Path("audit.db"))
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        store = AuditStore(args.db)
        if args.command == "query":
            print(json.dumps(store.query(args.actor, args.action, limit=args.limit), indent=2))
            return 0
        uvicorn.run(create_app(store), host=args.host, port=args.port)
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
