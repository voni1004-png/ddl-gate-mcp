from __future__ import annotations

from pathlib import Path

import pytest

GOOD = '''-- safe additive migration
-- migrate:no-transaction
SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE IF NOT EXISTS accounts (
    id bigserial PRIMARY KEY,
    email varchar(255) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS nickname text;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_accounts_email ON accounts (email);
'''

BAD = '''BEGIN;
CREATE TABLE users (id serial PRIMARY KEY, email varchar(255) NOT NULL, age bigint);
INSERT INTO users (email) VALUES ('alice.secret@example.com');
ALTER TABLE users ADD COLUMN phone text NOT NULL;
ALTER TABLE users ALTER COLUMN age TYPE integer;
ALTER TABLE users ALTER COLUMN email TYPE varchar(100);
ALTER TABLE users DROP COLUMN legacy;
CREATE INDEX CONCURRENTLY idx_users_email ON users (email);
DELETE FROM sessions;
UPDATE users SET email = 'bob.private@example.com' WHERE 1 = 1;
COMMIT;
DROP TABLE orders CASCADE;
TRUNCATE audit_log;
'''

BASE = '''CREATE TABLE users (id serial PRIMARY KEY, email varchar(255) NOT NULL, age bigint, legacy text);
CREATE TABLE orders (id serial PRIMARY KEY);
CREATE TABLE sessions (id serial PRIMARY KEY);
CREATE TABLE audit_log (id serial PRIMARY KEY);
'''

SECRET_VALUES = ["alice.secret@example.com", "bob.private@example.com", "alice.secret", "bob.private"]


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("DDLGATE_ALLOWED_DIRS", str(tmp_path))
    (tmp_path / "good.sql").write_text(GOOD, encoding="utf-8")
    (tmp_path / "bad.sql").write_text(BAD, encoding="utf-8")
    (tmp_path / "base.sql").write_text(BASE, encoding="utf-8")
    return tmp_path


def write(ws: Path, name: str, content: str | bytes) -> Path:
    p = ws / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p


def codes(res: dict) -> list[str]:
    return [i["code"] for i in res["issues"]]


def run(fn_name: str, **kw) -> dict:
    from ddl_gate_mcp import service as svc
    return svc.run_guarded(fn_name, getattr(svc, fn_name), **kw)
