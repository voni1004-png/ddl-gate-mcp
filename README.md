# ddl-gate-mcp

[![smithery badge](https://smithery.ai/badge/ddl-gate-mcp)](https://smithery.ai/server/ddl-gate-mcp)
[![Glama](https://glama.ai/mcp/servers/voni1004-png/ddl-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/ddl-gate-mcp)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-ddl-gate-mcp-96a3e2b9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-ddl-gate-mcp-96a3e2b9)

Offline MCP server and CLI that audits **SQL migration files** (PostgreSQL, MySQL, SQLite) for destructive changes, table-lock risks, non-idempotent or irreversible statements and transaction mixing, generates zero-downtime **expand-contract** rewrite plans, and compares schema-evolution risk between a baseline and a new migration. It never loads a database driver, never connects to a database, never executes SQL and never uses the network: everything is a pure-Python static tokenizer.

mcp-name: io.github.voni1004-png/ddl-gate-mcp

## For AI Agents

- **Discovery files**: [`llms.txt`](llms.txt), [`skills/ddl-gate/SKILL.md`](skills/ddl-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).
- **Run from GitHub (works now, before PyPI publication)**:
  ```bash
  uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate-mcp
  ```
- **Run from PyPI (after publication)**: `uvx ddl-gate-mcp`
- **Machine-friendly output**: every tool returns a JSON envelope with `schema_version`, `ok`, `status` (PASS/WARN/FAIL), `summary`, `issues[]` (`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`; structured error codes (`DDLG_*`) tell the agent what to fix next. Use `max_issues` / `verbose` to control token usage.
- **Inputs**: pass a `.sql` file or a directory of `.sql` files (e.g. `migrations/`) inside `DDLGATE_ALLOWED_DIRS` (default: current directory; in GUI MCP clients whose working directory is the app folder, set it to the absolute project path), or inline `sql_content`. `dialect` is `postgres` (default), `mysql`, `sqlite` or `auto`.

### MCP client configuration
```json
{
  "mcpServers": {
    "ddl-gate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/ddl-gate-mcp.git", "ddl-gate-mcp"],
      "env": { "DDLGATE_ALLOWED_DIRS": "." }
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `ddl_audit_migration` | Destructive or unsafe changes: `DROP TABLE`/`DROP COLUMN` (`CASCADE` = critical), `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE` or with an always-true `WHERE`, adding a `NOT NULL` column without `DEFAULT`, column type narrowing/changes, `SET NOT NULL`, validated foreign keys/checks, renames, `DROP DATABASE`/`SCHEMA`, `CONCURRENTLY`/`VACUUM` inside `BEGIN ... COMMIT`, runner transaction conflicts, MySQL implicit commits, destructive DDL hidden in `DO` blocks / function bodies / dynamic `EXECUTE`, hardcoded role credentials, psql `\!` / `\i`. Down-migration sections and tables created in the same file are downgraded to INFO. 0-100 score. |
| `ddl_check_locks` | Lock risk: PostgreSQL lock mode per statement/subcommand (`ACCESS EXCLUSIVE`, `SHARE`, `SHARE ROW EXCLUSIVE`, `SHARE UPDATE EXCLUSIVE`), missing `lock_timeout`, locks held until `COMMIT`; MySQL `ALGORITHM=COPY`, `LOCK=EXCLUSIVE`, missing online-DDL options; SQLite table rebuilds. Returns a `lock_report`. |
| `ddl_check_idempotency` | Re-run safety and rollback: `CREATE` without `IF NOT EXISTS`, `DROP` without `IF EXISTS`, `ADD COLUMN`/`ADD CONSTRAINT` without guards, duplicate `CREATE` in one file, irreversible data-losing statements. |
| `ddl_plan_safe_rewrite` | Expand-contract plans for risky statements (`CREATE INDEX` -> `CONCURRENTLY`, `ADD COLUMN NOT NULL`, `ADD CONSTRAINT` -> `NOT VALID` + `VALIDATE`, `SET NOT NULL`, `ALTER COLUMN TYPE` new-column/swap, `DROP COLUMN`, `DROP TABLE` quarantine, unfiltered DML batched). `data.plans[].steps[]` has `step`, `phase` (guard/expand/migrate/contract), `deploy_stage`, `sql`, `note`, `transactional`, `requires_separate_deploy`; `lock_timeout` guards included, `statement_timeout` disabled for long `CONCURRENTLY`/`VALIDATE` steps. |
| `ddl_diff_evolution` | Compare a baseline (schema snapshot of `CREATE` statements, or a previous migration) with a new migration: verdict `INCREASED` / `UNCHANGED` / `DECREASED`, score change, new/resolved findings, compatibility of each change (`breaking` / `additive` / `neutral`), and baseline consistency checks in snapshot mode. |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate audit migrations/0003_add_phone.sql --json
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate locks migrations/ --dialect mysql --json
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate idempotency migrations/0003_add_phone.sql --json
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate plan migrations/0003_add_phone.sql --json
uvx --from git+https://github.com/voni1004-png/ddl-gate-mcp.git ddl-gate diff schema_before.sql migrations/0003_add_phone.sql --json
```

`python -m ddl_gate_mcp` starts the MCP stdio server. Exit codes: `0` PASS/WARN, `1` FAIL, `3` input or security error.

## Response format

```json
{
  "schema_version": "1.0.0",
  "ok": false,
  "tool": "ddl_audit_migration",
  "status": "FAIL",
  "summary": { "headline": "...", "score": 40, "counts": { "high_count": 3 } },
  "issues": [
    { "code": "DDL_DROP_COLUMN", "severity": "HIGH", "location": "migrations/0003.sql:7 (stmt 4)", "message": "...", "fix_hint": "..." }
  ],
  "data": {},
  "next_action": "...",
  "truncated": false
}
```

Status: FAIL if any CRITICAL/HIGH issue (or any MEDIUM/LOW with `strict=true`; INFO never fails); WARN if only MEDIUM/LOW; otherwise PASS. Issues are sorted by severity before truncation, and counts/status use the full list. `ddl_plan_safe_rewrite` returns WARN when plans exist. `ddl_diff_evolution` returns FAIL when risk INCREASED with new CRITICAL/HIGH findings or a higher maximum severity.

## Security defaults

- Fully offline static analysis; no database driver is loaded, no database connection is opened, SQL is never executed.
- Paths are confined to `DDLGATE_ALLOWED_DIRS`; `..`, symbolic links/junctions, UNC paths, URLs, `~`, reserved names and control characters are rejected.
- Limits: 2 MiB per file (`DDLGATE_MAX_FILE_BYTES` can lower it), 20,000 lines, 16,384 characters per line, 300,000 tokens, parenthesis depth 128, block-comment nesting 32, 20,000 statements, 200 files / 10 MiB per directory.
- Zero-leak: string, numeric, dollar-quoted and comment contents (and MySQL double-quoted strings) are never returned; statements are rendered with `'<literal>'` / `<num>` placeholders, parse errors report line numbers only, and the output sanitizer masks emails, phone-like numbers, token patterns and host absolute paths.

## Limitations

Heuristic static rules, not a full SQL grammar or a database engine. Table sizes and row counts are unknown, so lock durations are estimated from statement shape. Included files (`\i`), ORM migration DSLs (Python/Ruby/JS) and procedural logic beyond literal `EXECUTE` strings are not followed. Plans are templates with `<placeholders>` that must be reviewed and tested on staging.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT
