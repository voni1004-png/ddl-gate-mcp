"""Real MCP stdio client-server end-to-end tests for ddl-gate-mcp."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import SECRET_VALUES, codes, write

TOOLS = ["ddl_audit_migration", "ddl_check_idempotency", "ddl_check_locks", "ddl_diff_evolution", "ddl_plan_safe_rewrite"]


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(ws: Path) -> None:
    async def _run() -> None:
        env = dict(os.environ)
        env["DDLGATE_ALLOWED_DIRS"] = str(ws)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        params = StdioServerParameters(command=sys.executable, args=["-m", "ddl_gate_mcp"], env=env, cwd=str(ws))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema

                res = _payload(await session.call_tool("ddl_audit_migration", {"sql_path": "good.sql"}))
                assert res["status"] == "PASS", res
                res = _payload(await session.call_tool("ddl_audit_migration", {"sql_path": "bad.sql", "verbose": True}))
                assert res["status"] == "FAIL" and "DDL_DROP_TABLE" in codes(res)
                for v in SECRET_VALUES:
                    assert v not in json.dumps(res)
                for key in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
                    assert key in res
                res = _payload(await session.call_tool("ddl_check_locks", {"sql_content": "CREATE INDEX i ON t (a);"}))
                assert "DDL_LOCK_PG" in codes(res)
                res = _payload(await session.call_tool("ddl_check_locks", {"sql_content": "ALTER TABLE t MODIFY COLUMN a INT, LOCK=EXCLUSIVE;", "dialect": "mysql"}))
                assert "DDL_LOCK_MYSQL" in codes(res)
                res = _payload(await session.call_tool("ddl_check_idempotency", {"sql_path": "bad.sql"}))
                assert "DDL_IRREVERSIBLE_CHANGE" in codes(res)
                res = _payload(await session.call_tool("ddl_plan_safe_rewrite", {"sql_content": "ALTER TABLE users ADD COLUMN phone text NOT NULL;"}))
                assert res["summary"]["plan_count"] == 1 and res["data"]["plans"][0]["steps"]
                res = _payload(await session.call_tool("ddl_diff_evolution", {"base_path": "base.sql", "head_path": "bad.sql"}))
                assert res["summary"]["verdict"] == "INCREASED" and res["status"] == "FAIL"
                res = _payload(await session.call_tool("ddl_audit_migration", {"sql_path": "../good.sql"}))
                assert res["ok"] is False and codes(res) == ["DDLG_PATH_DENIED"]
                res = _payload(await session.call_tool("ddl_audit_migration", {"sql_content": "SELECT 'unterminated_value_xyz"}))
                assert res["ok"] is False and "unterminated_value_xyz" not in json.dumps(res)

    asyncio.run(_run())


def _cli(ws: Path, *args):
    env = dict(os.environ)
    env["DDLGATE_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    return subprocess.run([sys.executable, "-m", "ddl_gate_mcp.cli", *args], cwd=ws, env=env, capture_output=True, text=True)


def test_cli_exit_codes_and_json(ws: Path) -> None:
    p = _cli(ws, "audit", "good.sql", "--json")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["status"] == "PASS"
    p = _cli(ws, "audit", "bad.sql", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["status"] == "FAIL"
    for cmd in ("locks", "idempotency", "plan"):
        p = _cli(ws, cmd, "good.sql", "--json")
        assert p.returncode in (0, 1), (cmd, p.stdout, p.stderr)
        assert json.loads(p.stdout)["tool"].startswith("ddl_")
    p = _cli(ws, "diff", "base.sql", "bad.sql", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["summary"]["verdict"] == "INCREASED"
    p = _cli(ws, "audit", "../good.sql", "--json")
    assert p.returncode == 3
    p = _cli(ws, "audit", "good.sql")
    assert p.returncode == 0 and "[PASS]" in p.stdout
    p = _cli(ws, "plan", "bad.sql")
    assert "plan 1:" in p.stdout
    p = _cli(ws, "audit", "bad.sql", "--dialect", "auto", "--json")
    assert p.returncode == 1
    p = _cli(ws, "--version")
    assert "0.1.0" in p.stdout
    p = _cli(ws, "--help")
    assert "locks" in p.stdout and "diff" in p.stdout
    p = subprocess.run([sys.executable, "-m", "ddl_gate_mcp", "--help"], capture_output=True, text=True, timeout=5, input="")
