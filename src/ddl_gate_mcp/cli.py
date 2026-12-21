"""CLI for ddl-gate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc


def _common(p: argparse.ArgumentParser, strict: bool = True) -> None:
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues (up to 200)")
    p.add_argument("--max-issues", type=int, default=None, help="limit the number of returned issues (1-200)")
    p.add_argument("--dialect", default="postgres", choices=["postgres", "postgresql", "mysql", "sqlite", "auto"], help="SQL dialect (default: postgres)")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable; sets DDLGATE_ALLOWED_DIRS)")
    if strict:
        p.add_argument("--strict", action="store_true", help="treat MEDIUM/LOW findings as failures")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ddl-gate", description="Offline SQL migration safety gate (destructive changes, locks, idempotency, safe rewrites, evolution diff) for AI agents.")
    ap.add_argument("--version", action="version", version=f"ddl-gate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, hlp in (("audit", "audit a migration for destructive or unsafe changes"),
                      ("locks", "estimate table lock risks"),
                      ("idempotency", "check re-run safety and irreversible changes"),
                      ("plan", "generate expand-contract safe rewrite plans")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("sql", nargs="?", default=None, help=".sql file or directory of .sql files")
        _common(p, strict=(name != "plan"))
    p = sub.add_parser("diff", help="compare a baseline schema/migration with a new migration")
    p.add_argument("base")
    p.add_argument("head")
    _common(p, strict=False)
    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        tag = f"({i['change']}) " if i.get("change") else ""
        print(f"  - {i['severity']:8} {i['code']} {tag}{i.get('location') or ''} {i['message']}")
    for p in res.get("data", {}).get("plans", []) or []:
        print(f"  plan {p['plan']}: {p['title']} @ {p['location']}")
        for st in p["steps"]:
            print(f"      {st['step']}. [{st['phase']}] {st['sql']}")
    if res.get("next_action"):
        print(f"  next: {res['next_action']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["DDLGATE_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = {"verbose": a.verbose, "max_issues": a.max_issues, "dialect": a.dialect}
    strict = getattr(a, "strict", False)
    if a.cmd == "audit":
        res = svc.run_guarded(svc.T_AUDIT, svc.ddl_audit_migration, sql_path=a.sql, strict=strict, **common)
    elif a.cmd == "locks":
        res = svc.run_guarded(svc.T_LOCKS, svc.ddl_check_locks, sql_path=a.sql, strict=strict, **common)
    elif a.cmd == "idempotency":
        res = svc.run_guarded(svc.T_IDEMP, svc.ddl_check_idempotency, sql_path=a.sql, strict=strict, **common)
    elif a.cmd == "plan":
        res = svc.run_guarded(svc.T_PLAN, svc.ddl_plan_safe_rewrite, sql_path=a.sql, **common)
    else:
        res = svc.run_guarded(svc.T_DIFF, svc.ddl_diff_evolution, base_path=a.base, head_path=a.head, **common)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    if res.get("error"):
        return 3
    if res["status"] == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
