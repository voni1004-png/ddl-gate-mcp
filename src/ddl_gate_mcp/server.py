"""MCP stdio server for ddl-gate-mcp."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import service as svc

mcp = FastMCP("ddl-gate-mcp")


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def ddl_audit_migration(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit migration SQL offline for destructive or unsafe changes: DROP TABLE/COLUMN (CASCADE = critical), TRUNCATE, DELETE/UPDATE without WHERE or with an always-true WHERE, adding a NOT NULL column without DEFAULT, column type narrowing/changes (compared with CREATE TABLE / earlier statements in the same input), SET NOT NULL, validated FOREIGN KEY/CHECK constraints, renames, DROP DATABASE/SCHEMA, and statements that cannot run inside BEGIN...COMMIT (CREATE/DROP INDEX CONCURRENTLY, VACUUM). dialect: postgres (default), mysql, sqlite or auto. sql_path may be a .sql file or a directory of .sql files inside DDLGATE_ALLOWED_DIRS; or pass sql_content. Returns a PASS/WARN/FAIL envelope with a 0-100 score; literal values are always masked."""
    return _dump(svc.run_guarded(svc.T_AUDIT, svc.ddl_audit_migration, sql_path=sql_path, sql_content=sql_content, dialect=dialect, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def ddl_check_locks(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Estimate table lock risk of migration SQL. PostgreSQL: lock mode per statement/subcommand (ACCESS EXCLUSIVE for ALTER COLUMN TYPE rewrites, volatile defaults, SET NOT NULL, ADD PRIMARY KEY/UNIQUE, validated constraints, DROP, TRUNCATE; SHARE for CREATE INDEX without CONCURRENTLY; SHARE UPDATE EXCLUSIVE for CONCURRENTLY and VALIDATE CONSTRAINT), missing lock_timeout, locks held until COMMIT. MySQL: ALGORITHM=COPY, LOCK=EXCLUSIVE, missing online DDL options. SQLite: changes that require a table rebuild. Returns a lock_report in data."""
    return _dump(svc.run_guarded(svc.T_LOCKS, svc.ddl_check_locks, sql_path=sql_path, sql_content=sql_content, dialect=dialect, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def ddl_check_idempotency(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres", strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Check whether migration SQL can be safely re-run and rolled back: CREATE without IF NOT EXISTS, DROP without IF EXISTS, ADD COLUMN / ADD CONSTRAINT without guards, duplicate CREATE of the same object in one file, and irreversible data-losing statements (DROP TABLE/COLUMN, TRUNCATE, unfiltered DELETE, type changes) that a down migration cannot restore."""
    return _dump(svc.run_guarded(svc.T_IDEMP, svc.ddl_check_idempotency, sql_path=sql_path, sql_content=sql_content, dialect=dialect, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def ddl_plan_safe_rewrite(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres", verbose: bool = False, max_issues: int | None = None) -> str:
    """Generate zero-downtime expand-contract rewrite plans for risky statements: CREATE INDEX -> CONCURRENTLY (PostgreSQL) or ALGORITHM=INPLACE, LOCK=NONE (MySQL); ADD COLUMN NOT NULL -> nullable add, batched backfill, CHECK NOT VALID, VALIDATE, SET NOT NULL; ADD FOREIGN KEY/CHECK -> NOT VALID + VALIDATE; SET NOT NULL via CHECK; ALTER COLUMN TYPE via new column + sync trigger + swap; DROP COLUMN / DROP TABLE quarantine; unfiltered DELETE/UPDATE batched. data.plans[].steps[] has step, phase (guard/expand/migrate/contract), sql, note, transactional, deploy_stage (1 = same deploy as expand, 2 = backfill, 3 = later release), requires_separate_deploy; each plan carries recommended_for_severity (risk of the original statement). lock_timeout guards are included; CONCURRENTLY / VALIDATE steps run with statement_timeout = 0. Literals are masked with placeholders."""
    return _dump(svc.run_guarded(svc.T_PLAN, svc.ddl_plan_safe_rewrite, sql_path=sql_path, sql_content=sql_content, dialect=dialect, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def ddl_diff_evolution(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None, head_content: str | None = None, dialect: str = "postgres", verbose: bool = False, max_issues: int | None = None) -> str:
    """Compare a baseline (previous schema dump of CREATE statements, or a previous migration) with a new migration: verdict INCREASED / UNCHANGED / DECREASED of destructive and lock risk, score change, new and resolved findings, compatibility classification of each head change (breaking / additive / neutral), and baseline consistency checks (target table/column missing, table/column already exists). Give base_path or base_content and head_path or head_content."""
    return _dump(svc.run_guarded(svc.T_DIFF, svc.ddl_diff_evolution, base_path=base_path, head_path=head_path, base_content=base_content, head_content=head_content, dialect=dialect, verbose=verbose, max_issues=max_issues))


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
