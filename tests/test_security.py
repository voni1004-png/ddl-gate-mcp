from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from conftest import BAD, SECRET_VALUES, codes, run, write

TOOLS = ["ddl_audit_migration", "ddl_check_locks", "ddl_check_idempotency", "ddl_plan_safe_rewrite"]


def _all_outputs(ws: Path, **kw) -> str:
    outs = [json.dumps(run(t, verbose=True, **kw)) for t in TOOLS]
    outs.append(json.dumps(run("ddl_diff_evolution", base_content="CREATE TABLE users (id int);", verbose=True,
                              **{("head_" + k): v for k, v in kw.items()})))
    return "\n".join(outs)


def test_zero_leak_literals_all_tools(ws: Path):
    blob = _all_outputs(ws, sql_path="bad.sql")
    for v in SECRET_VALUES:
        assert v not in blob, v


LEAKY = '''-- owner: carol.comment@example.org token __GH__
CREATE TABLE people (id int, email text DEFAULT 'dave.default@example.org', note text);
INSERT INTO people (email, note) VALUES ('erin.insert@example.org', 'phone 010-1234-5678');
UPDATE people SET note = 'frank.update@example.org' WHERE email = 'gina.where@example.org';
ALTER TABLE people ADD COLUMN pw text DEFAULT 'Str0ngLiteralPw!';
ALTER TABLE people ADD CONSTRAINT chk CHECK (email <> 'henry.check@example.org');
CREATE INDEX idx_p ON people (email) WHERE email <> 'ivan.index@example.org';
COMMENT ON TABLE people IS 'contact judy.comment@example.org';
DO $$ BEGIN INSERT INTO people VALUES (1, 'karl.do@example.org', 'x'); END $$;
CREATE ROLE app_user LOGIN PASSWORD 'RoleLiteralSecret42';
/* block comment liam.block@example.org */
'''
LEAKY = LEAKY.replace("__GH__", "gh" + "p_" + "A" * 36)
LEAK_MARKERS = ["carol.comment", "dave.default", "erin.insert", "010-1234-5678", "frank.update", "gina.where", "Str0ngLiteralPw", "henry.check",
                "ivan.index", "judy.comment", "karl.do", "RoleLiteralSecret42", "liam.block", "A" * 36]


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "sqlite"])
def test_zero_leak_many_literal_positions(ws: Path, dialect: str):
    write(ws, "leaky.sql", LEAKY)
    blob = _all_outputs(ws, sql_path="leaky.sql", dialect=dialect)
    for v in LEAK_MARKERS:
        assert v not in blob, (dialect, v)


def test_mysql_double_quoted_strings_masked(ws: Path):
    sql = 'UPDATE users SET email = "mysql.dq@example.org" WHERE id = 1;\nINSERT INTO t VALUES ("second.dq@example.org");\n'
    write(ws, "dq.sql", sql)
    blob = _all_outputs(ws, sql_path="dq.sql", dialect="mysql")
    assert "mysql.dq" not in blob and "second.dq" not in blob


def test_quoted_identifier_email_masked(ws: Path):
    write(ws, "qi.sql", 'GRANT SELECT ON t TO "mallory.ident@example.org";\n')
    blob = _all_outputs(ws, sql_path="qi.sql")
    assert "mallory.ident" not in blob


def test_parse_errors_do_not_echo_source(ws: Path):
    for sql in ("SELECT 'unterminated_secret_abc", "SELECT $$unterminated_secret_abc", "/* unterminated_secret_abc", 'SELECT "unterminated_secret_abc'):
        for t in TOOLS:
            res = run(t, sql_content=sql)
            assert res["ok"] is False
            assert "unterminated_secret_abc" not in json.dumps(res)


def test_path_traversal_and_absolute_outside(ws: Path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "x.sql").write_text("DROP TABLE a;", encoding="utf-8")
    for p in ("../x.sql", "..", str(outside / "x.sql"), "/etc/passwd"):
        res = run("ddl_audit_migration", sql_path=p)
        assert res["ok"] is False, p
        assert codes(res)[0] in ("DDLG_PATH_DENIED", "DDLG_PATH_INVALID", "DDLG_FILE_NOT_FOUND"), (p, codes(res))
        assert str(outside) not in json.dumps(res)


def test_bad_path_forms(ws: Path):
    for p in ("https://example.com/a.sql", "~/a.sql", "a.sql:stream", "bad\u202e.sql", "", "  "):
        res = run("ddl_audit_migration", sql_path=p)
        assert res["ok"] is False, repr(p)


def test_symlink_escape_blocked(ws: Path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("out2")
    (outside / "secret.sql").write_text("DROP TABLE a;", encoding="utf-8")
    os.symlink(outside / "secret.sql", ws / "link.sql")
    os.symlink(outside, ws / "linkdir")
    for p in ("link.sql", "linkdir/secret.sql", "linkdir"):
        res = run("ddl_audit_migration", sql_path=p)
        assert res["ok"] is False and codes(res) == ["DDLG_SYMLINK_BLOCKED"], (p, res)


def test_symlink_inside_directory_blocked(ws: Path):
    d = ws / "migs"
    d.mkdir()
    (d / "a.sql").write_text("SELECT 1;", encoding="utf-8")
    os.symlink(d / "a.sql", d / "b.sql")
    res = run("ddl_audit_migration", sql_path="migs")
    assert codes(res) == ["DDLG_SYMLINK_BLOCKED"]


def test_size_limits(ws: Path, monkeypatch):
    monkeypatch.setenv("DDLGATE_MAX_FILE_BYTES", "1024")
    write(ws, "big.sql", "SELECT 1;\n" * 300)
    res = run("ddl_audit_migration", sql_path="big.sql")
    assert codes(res) == ["DDLG_SIZE_LIMIT"]
    res = run("ddl_audit_migration", sql_content="SELECT 1;\n" * 300)
    assert codes(res) == ["DDLG_SIZE_LIMIT"]


def test_line_limits(ws: Path):
    res = run("ddl_audit_migration", sql_content="SELECT 1;\n" * 20_001)
    assert codes(res) == ["DDLG_SIZE_LIMIT"]
    res = run("ddl_audit_migration", sql_content="SELECT '" + "a" * 20_000 + "';")
    assert codes(res) == ["DDLG_SIZE_LIMIT"]


def test_paren_and_comment_depth_limits():
    res = run("ddl_audit_migration", sql_content="SELECT " + "(" * 200 + "1" + ")" * 200 + ";")
    assert codes(res) == ["DDLG_SIZE_LIMIT"]
    res = run("ddl_audit_migration", sql_content="/*" * 50 + "x" + "*/" * 50)
    assert codes(res) == ["DDLG_SIZE_LIMIT"]


def test_binary_and_non_utf8(ws: Path):
    write(ws, "bin.sql", b"SELECT\x00 1;")
    assert codes(run("ddl_audit_migration", sql_path="bin.sql")) == ["DDLG_PARSE_ERROR"]
    write(ws, "latin.sql", b"SELECT '\xff\xfe';")
    assert codes(run("ddl_audit_migration", sql_path="latin.sql")) == ["DDLG_PARSE_ERROR"]


def test_input_validation():
    assert codes(run("ddl_audit_migration")) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_path="a", sql_content="b")) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_content=123)) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_content="SELECT 1;", dialect="oracle")) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_content="SELECT 1;", verbose="yes")) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_content="SELECT 1;", max_issues=0)) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_content="SELECT 1;", max_issues=True)) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_diff_evolution", head_content="SELECT 1;")) == ["DDLG_INPUT_INVALID"]
    assert codes(run("ddl_audit_migration", sql_path=5)) == ["DDLG_INPUT_INVALID"]


def test_redos_and_dos_timing():
    payloads = [
        "SELECT " + "'a" + "\\" * 5000 + "';",
        "-- " + "a" * 16000,
        "SELECT " + "a" * 16000,
        "SELECT " + "/*" + "x" * 16000,
        "INSERT INTO t VALUES " + "(" + ",".join(["'x'"] * 5000) + ");",
        "SELECT " + "$" * 16000,
        "SELECT " + "(" * 120 + "1" + ")" * 120,
    ]
    for p in payloads:
        t0 = time.monotonic()
        for tool in TOOLS:
            run(tool, sql_content=p, dialect="mysql")
        assert time.monotonic() - t0 < 10, p[:20]


def test_no_network_or_db_imports():
    import ast
    import ddl_gate_mcp
    pkg = Path(ddl_gate_mcp.__file__).parent
    banned = {"sqlite3", "psycopg", "psycopg2", "pymysql", "MySQLdb", "asyncpg", "sqlalchemy",
              "socket", "urllib", "http", "subprocess", "requests", "httpx", "ssl", "ftplib", "smtplib"}
    files = sorted(pkg.glob("*.py"))
    assert len(files) >= 5
    for f in files:
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            for nm in names:
                assert nm.split(".")[0] not in banned, f"{f.name} imports {nm}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "__import__":
                raise AssertionError(f"{f.name} uses dynamic __import__")

def test_truncation_and_sorting(ws: Path):
    sql = "\n".join(f"DROP TABLE t{i};" for i in range(30)) + "\nALTER TABLE z RENAME COLUMN a TO b;\n"
    res = run("ddl_audit_migration", sql_content=sql)
    assert res["truncated"] is True and len(res["issues"]) == 20
    assert res["summary"]["counts"]["issue_count_total"] >= 30
    res = run("ddl_audit_migration", sql_content=sql, verbose=True)
    assert res["truncated"] is False
    sev = [i["severity"] for i in res["issues"]]
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    assert sev == sorted(sev, key=order.get)


# ---------------------------------------------------------------- R2 regression

def _blob(res) -> str:
    return json.dumps(res, ensure_ascii=False)


def test_r2_numeric_literals_masked():
    sql = ("INSERT INTO users (id, pin, balance) VALUES (42, 987654, 12345.67);\n"
           "SELECT * FROM t WHERE id IN (5551212, 7778888);\n"
           "ALTER TABLE t ADD CONSTRAINT c CHECK (pin <> 246810);\n")
    for tool in ("ddl_audit_migration", "ddl_check_locks", "ddl_check_idempotency", "ddl_plan_safe_rewrite"):
        b = _blob(run(tool, sql_content=sql, verbose=True))
        for leak in ("987654", "12345.67", "5551212", "7778888", "246810"):
            assert leak not in b, (tool, leak)
    b = _blob(run("ddl_audit_migration", sql_content="ALTER TABLE t ADD COLUMN c numeric(10, 2);", verbose=True))


def test_r2_numeric_type_modifier_kept():
    from ddl_gate_mcp.model import render_masked
    from ddl_gate_mcp.tokenizer import tokenize
    assert "10, 2" in render_masked(tokenize("ALTER TABLE t ADD COLUMN c numeric(10, 2);", "postgres"))
    assert "987654" not in render_masked(tokenize("INSERT INTO t VALUES (987654);", "postgres"))


def test_r2_multiline_copy_stdin_skipped():
    mail = "bob" + ".hidden" + "@" + "example.org"
    sql = "COPY users (id, email)\nFROM stdin;\n1\t" + mail + "\tSecretPw99\n" + chr(92) + ".\nDROP TABLE users;\n"
    for tool in ("ddl_audit_migration", "ddl_check_locks", "ddl_check_idempotency", "ddl_plan_safe_rewrite"):
        b = _blob(run(tool, sql_content=sql, verbose=True))
        assert mail not in b and "SecretPw99" not in b and "bob.hidden" not in b, tool
    res = run("ddl_audit_migration", sql_content=sql)
    assert "DDL_DROP_TABLE" in codes(res)


def test_r2_mysql_double_quoted_strings_masked_under_auto():
    sql = 'INSERT INTO accounts (name, pw) VALUES ("alice", "MySqlQuotedSecret"); UPDATE accounts SET pw = "QuotedSecretTwo" WHERE id = 1;'
    from ddl_gate_mcp.model import render_masked
    from ddl_gate_mcp.tokenizer import tokenize
    rendered = render_masked(tokenize(sql, "mysql"))
    assert "MySqlQuotedSecret" not in rendered and "QuotedSecretTwo" not in rendered
    for d in ("auto", "postgres", "mysql"):
        for tool in ("ddl_audit_migration", "ddl_check_locks", "ddl_check_idempotency", "ddl_plan_safe_rewrite"):
            b = _blob(run(tool, sql_content=sql, dialect=d, verbose=True))
            assert "QuotedSecret" not in b, (d, tool)


def test_r2_leading_space_meta_shell():
    res = run("ddl_audit_migration", sql_content="SELECT 1;\n  " + chr(92) + "! echo TopSecretToken\n", verbose=True)
    assert "DDL_META_SHELL_EXEC" in codes(res)
    assert "TopSecretToken" not in _blob(res)


def test_r2_mysql_custom_delimiters():
    for delim in (";;", "//", "$$$$"):
        sql = ("DELIMITER " + delim + "\nCREATE PROCEDURE p() BEGIN SELECT 1; DROP TABLE hidden_a; END" + delim +
               "\nDELIMITER ;\nDROP TABLE hidden_b" + delim + "\n")
        res = run("ddl_audit_migration", sql_content=sql, dialect="mysql", verbose=True)
        msgs = " ".join(i["message"] for i in res["issues"])
        assert "hidden_a" in msgs and "hidden_b" in msgs, delim


def test_r2_mysql_exec_comment_with_quoted_end():
    sql = "/*!40101 DROP TABLE '*/' ; */\n/*!40000 ALTER TABLE t DROP COLUMN c */;\n"
    res = run("ddl_audit_migration", sql_content=sql, dialect="mysql", verbose=True)
    assert any(c in codes(res) for c in ("DDL_DROP_TABLE", "DDL_DROP_COLUMN"))


def test_r2_subquery_where_not_counted_and_tautologies():
    res = run("ddl_audit_migration", sql_content="UPDATE users SET cnt = (SELECT count(*) FROM logs WHERE active = true);")
    assert "DDL_UNFILTERED_DML" in codes(res)
    res = run("ddl_audit_migration", sql_content="DELETE FROM t WHERE id IN (SELECT id FROM u WHERE ok);")
    assert "DDL_UNFILTERED_DML" not in codes(res)
    for w in ("TRUE OR id = 1", "'a' = 'a'", "NOT FALSE", "1 = 1 OR x"):
        res = run("ddl_audit_migration", sql_content=f"DELETE FROM t WHERE {w};")
        assert "DDL_UNFILTERED_DML" in codes(res), w


def test_r2_limits_tokens_and_statements():
    big = "SELECT 1;\n" * 20001
    res = run("ddl_audit_migration", sql_content=big)
    assert res["ok"] is False and any("DDLG_SIZE_LIMIT" in json.dumps(i) or "LIMIT" in json.dumps(res) for i in [res])
    deep = "SELECT " + "(" * 200 + "1" + ")" * 200 + ";"
    res = run("ddl_audit_migration", sql_content=deep)
    assert res["ok"] is False


def test_r3_mysql_exec_comment_with_custom_delimiter():
    sql = "DELIMITER ;;\n/*!80000 SELECT 1 ;; DROP TABLE users ;; */\n"
    res = run("ddl_audit_migration", sql_content=sql, dialect="mysql", verbose=True)
    assert "DDL_DROP_TABLE" in codes(res)


def test_r3_auto_in_list_and_function_args_masked():
    for sql, leaks in [('SELECT * FROM users WHERE pw IN ("MySecretOne", "MySecretTwo");', ("MySecretOne", "MySecretTwo")),
                       ("SELECT char(987654, 123456), timestamp(1700000000);", ("987654", "123456", "1700000000"))]:
        for tool in ("ddl_audit_migration", "ddl_plan_safe_rewrite"):
            b = _blob(run(tool, sql_content=sql, dialect="auto", verbose=True))
            for leak in leaks:
                assert leak not in b, (tool, leak)
