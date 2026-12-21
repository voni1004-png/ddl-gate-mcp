---
name: ddl-gate
description: Audit PostgreSQL, MySQL and SQLite migration SQL offline for destructive changes, table locks, non-idempotent or irreversible statements, generate zero-downtime expand-contract rewrite plans, and diff schema evolution risk, using the ddl-gate-mcp MCP server or CLI.
---

# ddl-gate skill

Use this skill when a project contains SQL migrations (`*.sql`, `migrations/`, Flyway/goose/Alembic/Prisma SQL output) and you need to check them after generating or editing them, or before merging or releasing.

## Start the server
```
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate-mcp
```
Set `DDLGATE_ALLOWED_DIRS` to the project directory if it is not the working directory.

## Tools
| Tool | Use when |
|---|---|
| `ddl_audit_migration` | A migration was created or changed: DROP/TRUNCATE, unfiltered DELETE/UPDATE, NOT NULL without DEFAULT, type narrowing, CONCURRENTLY in a transaction |
| `ddl_check_locks` | Check table lock modes, missing lock_timeout, MySQL COPY/EXCLUSIVE, SQLite rebuilds |
| `ddl_check_idempotency` | Check IF NOT EXISTS / IF EXISTS, duplicate creates, irreversible changes |
| `ddl_plan_safe_rewrite` | Get expand-contract steps with lock_timeout guards for risky statements |
| `ddl_diff_evolution` | Before merging: compare baseline schema or previous migration with the new migration |

## Workflow
1. Call `ddl_audit_migration` (file, directory such as `migrations/`, or inline content) with the right `dialect`.
2. Call `ddl_check_locks` on the same input.
3. Call `ddl_check_idempotency`.
4. Call `ddl_plan_safe_rewrite` and propose the generated steps for HIGH findings.
5. Call `ddl_diff_evolution` with base and head to confirm risk did not increase.

## Reading results
- `status`: PASS / WARN / FAIL. `ok=false` with `error` means an input or security error.
- `issues[]` sorted by severity; default max 20, use `verbose=true` for up to 200.
- SQL literal values are never included in results.
- `next_action` suggests the next step.

## CLI
```
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate audit migrations --json
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate plan migrations/0003.sql --json
```
