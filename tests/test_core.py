from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import BAD, BASE, GOOD, codes, run, write
from ddl_gate_mcp.tokenizer import detect_dialect, split_statements, tokenize


def kinds(sql: str, dialect: str = "postgres"):
    return [" ".join(t.text for t in st.tokens) for st in split_statements(tokenize(sql, dialect), dialect)]


# ------------------------------------------------------------ tokenizer

def test_split_respects_strings_dollar_quotes_and_comments():
    sql = "SELECT ';'; SELECT $$ a; b $$; /* x; /* y; */ z; */ SELECT 2; -- c;\nSELECT 3"
    assert len(kinds(sql)) == 4


def test_split_trigger_body_sqlite():
    sql = "CREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE t SET a = CASE WHEN 1 THEN 2 ELSE 3 END; DELETE FROM u; END;\nDROP TABLE z;"
    ks = kinds(sql, "sqlite")
    assert len(ks) == 2 and ks[1] == "DROP TABLE z"


def test_mysql_delimiter_and_hash_comment():
    sql = "DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END //\nDELIMITER ;\nSELECT 3 # c;\n;"
    ks = kinds(sql, "mysql")
    assert len(ks) == 2 and ks[1].startswith("SELECT 3")


def test_mysql_executable_comment_is_analyzed():
    res = run("ddl_audit_migration", sql_content="/*!80000 DROP TABLE users */;", dialect="mysql")
    assert "DDL_DROP_TABLE" in codes(res)


def test_mysql_non_nested_block_comment():
    # MySQL ends the comment at the first */
    res = run("ddl_audit_migration", sql_content="/* a /* b */ DROP TABLE users;", dialect="mysql")
    assert "DDL_DROP_TABLE" in codes(res)


def test_pg_nested_block_comment_hides_sql():
    res = run("ddl_audit_migration", sql_content="/* a /* b */ DROP TABLE users; */ SELECT 1;")
    assert "DDL_DROP_TABLE" not in codes(res)


def test_copy_stdin_data_skipped():
    sql = "COPY t (a) FROM stdin;\n1\tDROP TABLE hidden;\n" + "\\." + "\nDROP TABLE real_one;\n"
    res = run("ddl_audit_migration", sql_content=sql, verbose=True)
    drops = [i for i in res["issues"] if i["code"] == "DDL_DROP_TABLE"]
    assert len(drops) == 1 and "real_one" in drops[0]["message"]
    assert "hidden" not in json.dumps(res)


def test_unterminated_string_is_structured_error():
    res = run("ddl_audit_migration", sql_content="SELECT 'abc")
    assert res["ok"] is False and codes(res) == ["DDLG_PARSE_ERROR"]
    assert "abc" not in json.dumps(res)


def test_detect_dialect():
    assert detect_dialect("CREATE TABLE t (id INT AUTO_INCREMENT) ENGINE=InnoDB;") == "mysql"
    assert detect_dialect("PRAGMA foreign_keys=ON; CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT);") == "sqlite"
    assert detect_dialect("CREATE INDEX CONCURRENTLY i ON t (a);") == "postgres"
    assert detect_dialect("SELECT 1;") == "postgres"


def test_auto_dialect(ws: Path):
    res = run("ddl_audit_migration", sql_content="ALTER TABLE t MODIFY COLUMN a VARCHAR(5);", dialect="auto")
    assert res["summary"]["dialects"] == ["mysql"]


# ------------------------------------------------------------ audit

def test_good_migration_passes(ws: Path):
    res = run("ddl_audit_migration", sql_path="good.sql")
    assert res["status"] == "PASS", res
    assert res["summary"]["score"] == 100


def test_bad_migration_findings(ws: Path):
    res = run("ddl_audit_migration", sql_path="bad.sql", verbose=True)
    c = codes(res)
    assert res["status"] == "FAIL"
    for code in ("DDL_DROP_TABLE", "DDL_DROP_COLUMN", "DDL_TRUNCATE", "DDL_UNFILTERED_DML", "DDL_ADD_NOT_NULL_NO_DEFAULT",
                 "DDL_TYPE_NARROWING", "DDL_NON_TRANSACTIONAL_IN_TX"):
        assert code in c, code
    drop = next(i for i in res["issues"] if i["code"] == "DDL_DROP_TABLE")
    assert drop["severity"] == "CRITICAL"


def test_type_alias_not_a_change():
    res = run("ddl_audit_migration", sql_content="CREATE TABLE t (a int);\nALTER TABLE t ALTER COLUMN a TYPE integer;")
    assert "DDL_TYPE_CHANGE" not in codes(res) or all(i["severity"] == "INFO" for i in res["issues"] if i["code"] == "DDL_TYPE_CHANGE")


def test_type_widening_is_change_not_narrowing():
    res = run("ddl_audit_migration", sql_content="CREATE TABLE t (a varchar(50));\nALTER TABLE t ALTER COLUMN a TYPE varchar(100);")
    assert "DDL_TYPE_NARROWING" not in codes(res)


def test_public_schema_normalization():
    res = run("ddl_audit_migration", sql_content="CREATE TABLE public.t (a bigint);\nALTER TABLE t ALTER COLUMN a TYPE integer;")
    assert "DDL_TYPE_NARROWING" in codes(res)


def test_new_table_relaxations():
    res = run("ddl_audit_migration", sql_content="CREATE TABLE fresh (id int);\nALTER TABLE fresh ADD COLUMN a int NOT NULL;\n", verbose=True)
    hits = [i for i in res["issues"] if i["code"] == "DDL_ADD_NOT_NULL_NO_DEFAULT"]
    assert hits and hits[0]["severity"] == "INFO"


def test_do_block_destructive_detected():
    res = run("ddl_audit_migration", sql_content="DO $$ BEGIN DROP TABLE users; EXECUTE 'TRUNCATE audit_log'; END $$;", verbose=True)
    c = codes(res)
    assert "DDL_DROP_TABLE" in c and "DDL_TRUNCATE" in c and "DDL_DYNAMIC_SQL" in c


def test_down_section_downgraded():
    res = run("ddl_audit_migration", sql_content="-- +goose Up\nCREATE TABLE a (id int);\n-- +goose Down\nDROP TABLE a_old;\n", verbose=True)
    drops = [i for i in res["issues"] if i["code"] == "DDL_DROP_TABLE"]
    assert drops and drops[0]["severity"] == "INFO"


def test_where_tautology_with_and_not_flagged():
    res = run("ddl_audit_migration", sql_content="DELETE FROM t WHERE 1=1 AND id = 5;")
    assert "DDL_UNFILTERED_DML" not in codes(res)
    res = run("ddl_audit_migration", sql_content="DELETE FROM t WHERE (1=1);")
    assert "DDL_UNFILTERED_DML" in codes(res)


def test_drop_database_critical():
    res = run("ddl_audit_migration", sql_content="DROP DATABASE prod;")
    assert res["issues"][0]["severity"] == "CRITICAL"


def test_runner_transaction_conflict():
    res = run("ddl_audit_migration", sql_content="CREATE INDEX CONCURRENTLY idx ON t (a);\n")
    assert "DDL_RUNNER_TRANSACTION_CONFLICT" in codes(res)
    res = run("ddl_audit_migration", sql_content="-- +goose NO TRANSACTION\nCREATE INDEX CONCURRENTLY idx ON t (a);\n")
    assert "DDL_RUNNER_TRANSACTION_CONFLICT" not in codes(res)


def test_mysql_implicit_commit():
    res = run("ddl_audit_migration", sql_content="BEGIN;\nUPDATE t SET a = 1 WHERE id = 2;\nALTER TABLE t ADD COLUMN b int;\nCOMMIT;\n", dialect="mysql")
    hits = [i for i in res["issues"] if i["code"] == "DDL_IMPLICIT_COMMIT"]
    assert hits and hits[0]["severity"] == "HIGH"


def test_strict_mode(ws: Path):
    res = run("ddl_audit_migration", sql_content="ALTER TABLE t RENAME COLUMN a TO b;")
    assert res["status"] == "WARN"
    res = run("ddl_audit_migration", sql_content="ALTER TABLE t RENAME COLUMN a TO b;", strict=True)
    assert res["status"] == "FAIL"


def test_directory_input(ws: Path):
    d = ws / "migrations"
    write(ws, "migrations/001_a.sql", GOOD)
    write(ws, "migrations/002_b.sql", "DROP TABLE x;\n")
    write(ws, "migrations/readme.txt", "ignore")
    res = run("ddl_audit_migration", sql_path="migrations")
    assert res["summary"]["files"] == ["migrations/001_a.sql", "migrations/002_b.sql"]
    assert "DDL_DROP_TABLE" in codes(res)


# ------------------------------------------------------------ locks

def test_locks_pg():
    sql = "CREATE INDEX idx ON t (a);\nALTER TABLE t ALTER COLUMN a TYPE text;\nALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES o (id);\nALTER TABLE t ADD CONSTRAINT fk2 FOREIGN KEY (a) REFERENCES o (id) NOT VALID;\n"
    res = run("ddl_check_locks", sql_content=sql, verbose=True)
    msgs = " ".join(i["message"] for i in res["issues"])
    assert "without CONCURRENTLY" in msgs
    assert "DDL_LOCK_TIMEOUT_MISSING" in codes(res)
    report = res["data"]["lock_report"]
    locks = {(r["statement"], r["lock"]) for r in report}
    assert ("CREATE_INDEX", "SHARE") in locks
    assert ("ADD_CONSTRAINT", "SHARE ROW EXCLUSIVE") in locks


def test_locks_concurrent_safe():
    res = run("ddl_check_locks", sql_content="SET lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY idx ON t (a);\n")
    assert res["status"] == "PASS", res


def test_locks_mysql():
    res = run("ddl_check_locks", sql_content="ALTER TABLE t MODIFY COLUMN a VARCHAR(50), ALGORITHM=COPY;", dialect="mysql")
    assert "DDL_LOCK_MYSQL" in codes(res) and res["status"] == "FAIL"
    res = run("ddl_check_locks", sql_content="ALTER TABLE t ADD COLUMN a INT, ALGORITHM=INSTANT;", dialect="mysql")
    assert "DDL_LOCK_MYSQL" not in codes(res)


def test_locks_sqlite_rebuild():
    res = run("ddl_check_locks", sql_content="ALTER TABLE t ALTER COLUMN a SET NOT NULL;", dialect="sqlite")
    assert "DDL_LOCK_SQLITE" in codes(res)


def test_locks_using_index_low():
    res = run("ddl_check_locks", sql_content="SET lock_timeout='2s';\nALTER TABLE t ADD CONSTRAINT pk PRIMARY KEY USING INDEX pk_idx;")
    hits = [i for i in res["issues"] if i["code"] == "DDL_LOCK_PG"]
    assert hits and hits[0]["severity"] == "LOW"


# ------------------------------------------------------------ idempotency

def test_idempotency():
    res = run("ddl_check_idempotency", sql_content="CREATE TABLE t (id int);\nCREATE TABLE t (id int);\nDROP TABLE u;\nCREATE TABLE IF NOT EXISTS v (id int);\n", verbose=True)
    c = codes(res)
    assert "DDL_CREATE_WITHOUT_IF_NOT_EXISTS" in c
    assert "DDL_DUPLICATE_CREATE" in c
    assert "DDL_DROP_WITHOUT_IF_EXISTS" in c
    assert "DDL_IRREVERSIBLE_CHANGE" in c


def test_idempotent_file_passes():
    res = run("ddl_check_idempotency", sql_content="CREATE TABLE IF NOT EXISTS t (id int);\nCREATE INDEX IF NOT EXISTS i ON t (id);\n")
    assert res["status"] == "PASS", res


# ------------------------------------------------------------ plan

def test_plan_add_not_null(ws: Path):
    res = run("ddl_plan_safe_rewrite", sql_content="ALTER TABLE users ADD COLUMN phone text NOT NULL;")
    plans = res["data"]["plans"]
    assert len(plans) == 1
    sqls = [s["sql"] for s in plans[0]["steps"]]
    assert sqls[0].startswith("SET lock_timeout")
    assert any("NOT VALID" in s for s in sqls) and any("VALIDATE CONSTRAINT" in s for s in sqls)
    assert plans[0]["steps"][-1]["requires_separate_deploy"] is True


def test_plan_concurrent_statement_timeout_disabled():
    res = run("ddl_plan_safe_rewrite", sql_content="CREATE INDEX idx ON t (a, b DESC);\n")
    steps = res["data"]["plans"][0]["steps"]
    assert any(s["sql"] == "SET statement_timeout = 0;" for s in steps)
    assert any("CONCURRENTLY IF NOT EXISTS idx ON t" in s["sql"] and "(a, b DESC)" in s["sql"] for s in steps)


def test_plan_none_needed(ws: Path):
    res = run("ddl_plan_safe_rewrite", sql_content="CREATE TABLE IF NOT EXISTS t (id int);\n")
    assert res["status"] == "PASS" and res["summary"]["plan_count"] == 0


def test_plan_mysql_and_sqlite():
    res = run("ddl_plan_safe_rewrite", sql_content="CREATE INDEX idx ON t (a);", dialect="mysql")
    assert "LOCK=NONE" in json.dumps(res)
    res = run("ddl_plan_safe_rewrite", sql_content="ALTER TABLE t DROP COLUMN a;", dialect="sqlite")
    assert "busy_timeout" in json.dumps(res)


# ------------------------------------------------------------ diff

def test_diff_snapshot_increased(ws: Path):
    res = run("ddl_diff_evolution", base_path="base.sql", head_path="bad.sql", verbose=True)
    assert res["summary"]["verdict"] == "INCREASED" and res["status"] == "FAIL"
    assert res["summary"]["compatibility"] == "breaking"
    assert res["summary"]["baseline_kind"] == "schema_snapshot"


def test_diff_unchanged_and_decreased():
    a = "ALTER TABLE t DROP COLUMN c;\n"
    res = run("ddl_diff_evolution", base_content=a, head_content=a)
    assert res["summary"]["verdict"] == "UNCHANGED", res["summary"]
    res = run("ddl_diff_evolution", base_content=a, head_content="ALTER TABLE t ADD COLUMN c text;\n")
    assert res["summary"]["verdict"] == "DECREASED"
    assert res["summary"]["compatibility"] == "additive"


def test_diff_migration_base_no_missing_target():
    res = run("ddl_diff_evolution", base_content="ALTER TABLE users ADD COLUMN n text;\n", head_content="ALTER TABLE orders ADD COLUMN o text;\n")
    assert "DDL_TARGET_MISSING_IN_BASE" not in codes(res)


def test_diff_snapshot_detects_existing_table(ws: Path):
    res = run("ddl_diff_evolution", base_path="base.sql", head_content="CREATE TABLE users (id int);\n")
    assert "DDL_TABLE_ALREADY_IN_BASE" in codes(res)


# ---------------------------------------------------------------- R2 regression

def test_r2_diff_uses_baseline_schema_for_narrowing():
    res = run("ddl_diff_evolution", base_content="CREATE TABLE users (email varchar(255), age bigint, amt numeric(10, 4));",
              head_content="ALTER TABLE users ALTER COLUMN age TYPE integer;\nALTER TABLE users ALTER COLUMN email TYPE varchar(50);\nALTER TABLE users ALTER COLUMN amt TYPE numeric(10, 2);", verbose=True)
    assert sum(1 for i in res["issues"] if i["code"] == "DDL_TYPE_NARROWING") == 3


def test_r2_diff_public_schema_normalization():
    res = run("ddl_diff_evolution", base_content="CREATE TABLE public.users (id int);",
              head_content="ALTER TABLE public.users ADD COLUMN bio text;", verbose=True)
    assert "DDL_TARGET_MISSING_IN_BASE" not in codes(res)
    res = run("ddl_diff_evolution", base_content="CREATE TABLE users (id int);",
              head_content="CREATE TABLE public.users (id int);", verbose=True)
    assert "DDL_TABLE_ALREADY_IN_BASE" in codes(res)


def test_r2_snapshot_detection_with_destructive_alter():
    same = "CREATE TABLE t (id int);\nALTER TABLE old_t DROP COLUMN x;\n"
    res = run("ddl_diff_evolution", base_content=same, head_content=same + "ALTER TABLE t ADD COLUMN y text;\n", verbose=True)
    assert res["summary"]["baseline_kind"] == "migration"
    snap = "CREATE TABLE t (id int);\nALTER TABLE t ADD CONSTRAINT t_pkey PRIMARY KEY (id);\n"
    res = run("ddl_diff_evolution", base_content=snap, head_content="ALTER TABLE t ADD COLUMN a text;", verbose=True)
    assert res["summary"]["baseline_kind"] == "schema_snapshot"


def test_r2_index_rewrite_preserves_clauses():
    for sql, want in [("CREATE INDEX idx_u ON users (email) WHERE tenant_id = 1;", "WHERE tenant_id = <num>"),
                      ("CREATE INDEX idx_g ON docs USING gin (payload);", "USING gin"),
                      ("CREATE UNIQUE INDEX uq ON t (a) INCLUDE (b);", "INCLUDE(b)")]:
        res = run("ddl_plan_safe_rewrite", sql_content=sql)
        sqls = " ".join(st["sql"] for st in res["data"]["plans"][0]["steps"])
        assert want in sqls, (sql, sqls)
        assert "CONCURRENTLY IF NOT EXISTS" in sqls
        assert "tenant_id = 1" not in sqls


def test_r2_multi_target_drop_truncate():
    res = run("ddl_audit_migration", sql_content="DROP TABLE users, orders;\nTRUNCATE TABLE a, b;\n", verbose=True)
    msgs = " ".join(i["message"] for i in res["issues"])
    for name in ("users", "orders", "a", "b"):
        assert f"'{name}'" in msgs


def test_r2_drop_temporary_and_public_created_here():
    res = run("ddl_audit_migration", sql_content="CREATE TEMP TABLE public.tmp_x (id int);\nDROP TEMPORARY TABLE tmp_x;\n", verbose=True)
    assert not any(i["code"] == "DDL_DROP_TABLE" and i["severity"] in ("HIGH", "CRITICAL") for i in res["issues"])
    res = run("ddl_check_locks", sql_content="CREATE TABLE public.fresh (id int);\nCREATE INDEX fi ON public.fresh (id);\n", verbose=True)
    assert not any(i["severity"] in ("HIGH", "MEDIUM") for i in res["issues"])


def test_r2_serial_and_stored_generated_rewrite():
    for sql in ("ALTER TABLE users ADD COLUMN seq_id SERIAL;",
                "ALTER TABLE users ADD COLUMN full_name text GENERATED ALWAYS AS (a || b) STORED;"):
        res = run("ddl_check_locks", sql_content=sql, verbose=True)
        assert any(i["code"] == "DDL_LOCK_PG" and i["severity"] == "HIGH" for i in res["issues"]), sql


def test_r2_brief_access_exclusive_needs_lock_timeout():
    res = run("ddl_check_locks", sql_content="ALTER TABLE users ADD COLUMN bio text;", verbose=True)
    assert "DDL_LOCK_TIMEOUT_MISSING" in codes(res)
    res = run("ddl_check_locks", sql_content="SET lock_timeout = '2s';\nALTER TABLE users ADD COLUMN bio text;", verbose=True)
    assert "DDL_LOCK_TIMEOUT_MISSING" not in codes(res)


def test_r2_set_not_null_after_validated_check():
    sql = ("ALTER TABLE users ADD CONSTRAINT users_email_nn CHECK (email IS NOT NULL) NOT VALID;\n"
           "ALTER TABLE users VALIDATE CONSTRAINT users_email_nn;\n"
           "ALTER TABLE users ALTER COLUMN email SET NOT NULL;\n")
    res = run("ddl_audit_migration", sql_content=sql, verbose=True)
    assert any(i["code"] == "DDL_SET_NOT_NULL" and i["severity"] == "LOW" for i in res["issues"])


def test_r2_down_section_idempotency_and_plan():
    sql = "-- +goose Up\nCREATE TABLE a (id int);\n-- +goose Down\nDROP TABLE a;\n"
    res = run("ddl_check_idempotency", sql_content=sql, verbose=True)
    assert all(i["severity"] == "INFO" for i in res["issues"] if "down/rollback" in i["message"])
    assert any("down/rollback" in i["message"] for i in res["issues"])
    res = run("ddl_plan_safe_rewrite", sql_content="-- +goose Down\nCREATE INDEX i ON users (id);\n")
    assert res["data"]["plans"][0]["recommended_for_severity"] == "INFO"


def test_r2_plan_issue_severity_is_advisory():
    res = run("ddl_plan_safe_rewrite", sql_content="CREATE INDEX i ON users (id);\n")
    assert res["status"] == "WARN"
    assert res["issues"][0]["severity"] == "LOW" and res["issues"][0]["recommended_for_severity"] == "HIGH"


def test_r2_begin_atomic_and_mysql_routine_bodies():
    res = run("ddl_audit_migration", sql_content="CREATE FUNCTION f() RETURNS void LANGUAGE SQL BEGIN ATOMIC\nDROP TABLE users;\nEND;\n")
    assert "DDL_DROP_TABLE" in codes(res)
    res = run("ddl_audit_migration", sql_content="DELIMITER //\nCREATE PROCEDURE p() BEGIN TRUNCATE logs; END//\n", dialect="mysql")
    assert "DDL_TRUNCATE" in codes(res)


def test_r2_plan_type_uses_actual_type():
    res = run("ddl_plan_safe_rewrite", sql_content="ALTER TABLE users ALTER COLUMN age TYPE integer;")
    sqls = " ".join(st["sql"] for p in res["data"]["plans"] for st in p["steps"])
    assert "<target_type>" not in sqls and "::integer" in sqls


def test_r2_directory_natural_sort(ws):
    for n in ("10_c.sql", "2_b.sql", "1_a.sql"):
        (ws / n).write_text("CREATE TABLE t (id int);\n", encoding="utf-8")
    res = run("ddl_audit_migration", sql_path=str(ws), verbose=True)
    files = [f for f in res["summary"]["files"] if f in ("1_a.sql", "2_b.sql", "10_c.sql")]
    assert files == ["1_a.sql", "2_b.sql", "10_c.sql"]


def test_r2_directory_limits(ws):
    for i in range(201):
        (ws / f"m{i:03d}.sql").write_text("SELECT 1;\n", encoding="utf-8")
    res = run("ddl_audit_migration", sql_path=str(ws))
    assert res["ok"] is False and "DDLG_SIZE_LIMIT" in json.dumps(res)


def test_r3_routine_body_if_end_and_depth():
    sql = "DELIMITER //\nCREATE PROCEDURE p()\nBEGIN\n    IF 1 = 1 THEN SELECT 1; END IF;\n    DROP TABLE users;\nEND //\nDELIMITER ;\n"
    assert "DDL_DROP_TABLE" in codes(run("ddl_audit_migration", sql_content=sql, dialect="mysql"))
    sql = "DELIMITER //\nCREATE PROCEDURE p()\nBEGIN\n    UPDATE users SET cnt = (SELECT count(*) FROM logs WHERE active = 1);\n    DROP TABLE orders;\nEND //\nDELIMITER ;\n"
    res = run("ddl_audit_migration", sql_content=sql, dialect="mysql", verbose=True)
    assert "DDL_UNFILTERED_DML" in codes(res)
    locs = {i["code"]: i["location"] for i in res["issues"]}
    assert ":5 " in locs["DDL_DROP_TABLE"] and ":4 " in locs["DDL_UNFILTERED_DML"]


def test_r3_pg_dump_snapshot_detected():
    base = ("CREATE TABLE public.users (id integer NOT NULL, email text);\n"
            "CREATE SEQUENCE public.users_id_seq AS integer START WITH 1;\n"
            "ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;\n"
            "ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);\n"
            "ALTER TABLE ONLY public.users ADD CONSTRAINT users_pkey PRIMARY KEY (id);\n")
    res = run("ddl_diff_evolution", base_content=base, head_content="ALTER TABLE users ALTER COLUMN email TYPE varchar(50);", verbose=True)
    assert res["summary"]["baseline_kind"] == "schema_snapshot"
    assert "DDL_TYPE_NARROWING" in codes(res)


def test_r3_validated_check_set_not_null_consistent():
    sql = ("SET lock_timeout = '2s';\nALTER TABLE users ADD CONSTRAINT users_email_nn CHECK (email IS NOT NULL) NOT VALID;\n"
           "ALTER TABLE users VALIDATE CONSTRAINT users_email_nn;\nALTER TABLE users ALTER COLUMN email SET NOT NULL;\n")
    res = run("ddl_check_locks", sql_content=sql, verbose=True)
    assert not any(i["severity"] in ("HIGH", "MEDIUM") for i in res["issues"])
    res = run("ddl_plan_safe_rewrite", sql_content=sql)
    assert not any(p["title"] == "SET NOT NULL" for p in res["data"]["plans"])


def test_r3_temp_drop_not_irreversible():
    res = run("ddl_check_idempotency", sql_content="CREATE TEMPORARY TABLE tmp_x (id int); DROP TEMPORARY TABLE tmp_x;", dialect="mysql", verbose=True)
    assert "DDL_IRREVERSIBLE_CHANGE" not in codes(res)
