"""ddl-gate tools: SQL migration destructive-change, lock, idempotency, safe-rewrite and evolution-diff audits.

100% offline static analysis with a pure-Python tokenizer: no DB driver, no DB connection,
no SQL execution, no network.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .model import Action, Stmt, classify, has_seq, read_qname, render_masked, word
from .security import (
    GateError,
    check_text_limits,
    is_link_or_junction,
    relative_display,
    resolve_dir,
    resolve_input_file,
    safe_read_text,
    sanitize_output,
)
from .tokenizer import DIALECTS, Tok, detect_dialect, split_statements, tokenize

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
VERBOSE_LIMIT = 200
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}
FAIL_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
MAX_DIR_FILES = 200
MAX_DIR_TOTAL_BYTES = 10 * 1024 * 1024

T_AUDIT = "ddl_audit_migration"
T_LOCKS = "ddl_check_locks"
T_IDEMP = "ddl_check_idempotency"
T_PLAN = "ddl_plan_safe_rewrite"
T_DIFF = "ddl_diff_evolution"


class InputError(GateError):
    pass


# ---------------------------------------------------------------- envelope & inputs

def issue(code: str, severity: str, location: str | None, message: str, hint: str, **extra) -> dict:
    d = {"code": code, "severity": severity, "location": location, "message": message, "fix_hint": hint}
    d.update(extra)
    return d


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "counts": {"critical_count": 0, "high_count": 1, "medium_count": 0, "low_count": 0, "info_count": 0, "issue_count_total": 1}},
        "issues": [issue(code, "HIGH", None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "error": {"code": code, "message": message, "hint": hint},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    })


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except GateError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except RecursionError:
        return error_envelope(tool, "DDLG_SIZE_LIMIT", "Input nesting is too deep to process safely.")
    except Exception:
        return error_envelope(tool, "DDLG_INTERNAL_ERROR", "Internal error while processing the request.")


def _check_bool(v: object, name: str) -> bool:
    if not isinstance(v, bool):
        raise InputError("DDLG_INPUT_INVALID", f"{name} must be a boolean.")
    return v


def _check_dialect(v: object) -> str:
    if v is None:
        return "postgres"
    if not isinstance(v, str) or v.lower() not in DIALECTS + ("postgresql",):
        raise InputError("DDLG_INPUT_INVALID", "dialect must be one of: postgres, mysql, sqlite, auto.")
    v = v.lower()
    return "postgres" if v == "postgresql" else v


def _limit(verbose: bool, max_issues: int | None) -> int:
    verbose = _check_bool(verbose, "verbose")
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    if max_issues is not None:
        if isinstance(max_issues, bool) or not isinstance(max_issues, int) or not (1 <= max_issues <= VERBOSE_LIMIT):
            raise InputError("DDLG_INPUT_INVALID", f"max_issues must be an integer between 1 and {VERBOSE_LIMIT}.")
        lim = max_issues
    return lim


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, verbose: bool = False,
             max_issues: int | None = None, strict: bool = False, status_override: str | None = None) -> dict:
    lim = _limit(verbose, max_issues)
    strict = _check_bool(strict, "strict")
    issues = sorted(issues, key=lambda i: (_SEV_RANK.get(i["severity"], 9), i["code"], str(i.get("location") or ""), i["message"]))
    has_fail = any(i["severity"] in FAIL_SEVERITIES for i in issues)
    has_other = any(i["severity"] in ("MEDIUM", "LOW") for i in issues)
    status = "FAIL" if has_fail or (strict and has_other) else ("WARN" if has_other else "PASS")
    if status_override:
        status = status_override
    truncated = len(issues) > lim
    counts = summary.setdefault("counts", {})
    for sev in SEVERITIES:
        counts.setdefault(sev.lower() + "_count", sum(1 for i in issues if i["severity"] == sev))
    counts.setdefault("issue_count_total", len(issues))
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": issues[:lim],
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    })


def _risk_score(issues: list[dict]) -> int:
    seen: dict[str, int] = {}
    total = 0
    for i in issues:
        if i.get("severity") == "INFO":
            continue
        n = seen.get(i["code"], 0)
        seen[i["code"]] = n + 1
        if n < 3:
            total += _WEIGHT.get(i["severity"], 0)
    return max(0, 100 - total)


def _headline(kind: str, issues: list[dict], score: int) -> str:
    c = sum(1 for i in issues if i["severity"] == "CRITICAL")
    h = sum(1 for i in issues if i["severity"] == "HIGH")
    return f"{kind}: {len(issues)} finding(s) ({c} critical, {h} high); score {score}/100."


_SQL_EXT = (".sql", ".ddl", ".psql")


def _read_dir_entry(p: Path) -> str:
    try:
        st = p.stat()
    except OSError:
        raise GateError("DDLG_FILE_NOT_FOUND", "SQL file could not be inspected.") from None
    from .security import get_max_file_bytes
    import stat as _stat
    if not _stat.S_ISREG(st.st_mode):
        raise GateError("DDLG_FILE_NOT_FOUND", "SQL entry is not a regular file.")
    if st.st_size > get_max_file_bytes():
        raise GateError("DDLG_SIZE_LIMIT", f"SQL file '{relative_display(p)}' exceeds the size limit ({get_max_file_bytes()} bytes).")
    return safe_read_text(p, "SQL file")


def _natural_key(name: str) -> list:
    return [(0, int(x)) if x.isdigit() else (1, x.lower()) for x in re.split(r"(\d+)", name)]


def _dir_sql_files(d: Path) -> list[Path]:
    out: list[Path] = []
    from .security import MAX_SCAN_ENTRIES
    entries = []
    try:
        with os.scandir(d) as it:
            for n, e in enumerate(it, 1):
                if n > MAX_SCAN_ENTRIES:
                    raise GateError("DDLG_SIZE_LIMIT", f"Directory has more than {MAX_SCAN_ENTRIES} entries.")
                entries.append(e)
    except OSError:
        raise GateError("DDLG_FILE_NOT_FOUND", "Directory could not be listed.") from None
    entries.sort(key=lambda e: _natural_key(e.name))
    for e in entries:
        if not e.name.lower().endswith(_SQL_EXT):
            continue
        p = Path(e.path)
        if is_link_or_junction(p):
            raise GateError("DDLG_SYMLINK_BLOCKED", "Symbolic links and directory junctions are not permitted.")
        if e.is_file(follow_symlinks=False):
            out.append(p)
    if not out:
        raise GateError("DDLG_FILE_NOT_FOUND", f"No .sql files found in directory '{relative_display(d)}'.",
                        "Pass a .sql file path or a directory containing .sql migration files.")
    if len(out) > MAX_DIR_FILES:
        raise GateError("DDLG_SIZE_LIMIT", f"Directory contains more than {MAX_DIR_FILES} SQL files.")
    total = 0
    for p in out:
        try:
            total += p.stat().st_size
        except OSError:
            pass
    if total > MAX_DIR_TOTAL_BYTES:
        raise GateError("DDLG_SIZE_LIMIT", f"Directory SQL files exceed the total size limit ({MAX_DIR_TOTAL_BYTES} bytes).")
    return out


def _load_inputs(path: object, content: object, label: str = "sql", allow_dir: bool = True) -> list[tuple[str, str]]:
    """Return [(display name, text)]. Exactly one of path/content."""
    if path is not None and content is not None:
        raise InputError("DDLG_INPUT_INVALID", f"Provide either {label}_path or {label}_content, not both.")
    if content is not None:
        if not isinstance(content, str):
            raise InputError("DDLG_INPUT_INVALID", f"{label}_content must be a string.")
        check_text_limits(content, f"{label} content")
        return [(f"<{label}-inline>", content)]
    if path is None:
        raise InputError("DDLG_INPUT_INVALID", f"Provide {label}_path or {label}_content.",
                         "Pass a .sql file or directory inside DDLGATE_ALLOWED_DIRS, or inline SQL text.")
    if not isinstance(path, str):
        raise InputError("DDLG_INPUT_INVALID", f"{label}_path must be a string.")
    from .security import check_raw_path
    check_raw_path(path)
    try:
        d = resolve_dir(path)
        is_dir = True
    except GateError as e:
        if e.code in ("DDLG_PATH_DENIED", "DDLG_SYMLINK_BLOCKED", "DDLG_PATH_INVALID"):
            raise
        is_dir = False
    if is_dir:
        if not allow_dir:
            raise InputError("DDLG_INPUT_INVALID", f"{label}_path must be a file, not a directory.")
        files = _dir_sql_files(d)
        return [(relative_display(p), _read_dir_entry(p)) for p in files]
    p = resolve_input_file(path, label)
    return [(relative_display(p), safe_read_text(p, label))]


# ---------------------------------------------------------------- migration model

class Migration:
    def __init__(self, name: str, text: str, dialect: str) -> None:
        self.name = name
        self.requested = dialect
        self.no_transaction = bool(_NO_TX_RE.search(text)) or name.lower().endswith(".down.sql")
        self.dialect = detect_dialect(text) if dialect == "auto" else dialect
        toks = tokenize(text, self.dialect)
        raw = split_statements(toks, self.dialect)
        self.stmts: list[Stmt] = []
        down = _down_lines(text)
        self.down_marker = bool(down)
        for st in raw:
            c = classify(st, self.dialect)
            c.extra["down"] = st.line in down
            self.stmts.append(c)
            if c.kind in ("DO", "CREATE_FUNCTION", "CREATE_PROCEDURE", "CREATE_TRIGGER", "CREATE_EVENT"):
                self.stmts.extend(_body_statements(c, self.dialect, st.line in down))
            for extra_name in c.extra.get("more_tables", []):
                dup = classify(st, self.dialect)
                dup.table = extra_name
                if dup.name is not None:
                    dup.name = extra_name
                dup.index = c.index
                dup.extra["down"] = st.line in down
                dup.extra["multi_target"] = True
                self.stmts.append(dup)
        self.temp_tables: set[str] = set()
        for c in self.stmts:
            if c.kind == "CREATE_TABLE" and c.table and any(t.kind == "word" and t.up in ("TEMP", "TEMPORARY") for t in c.tokens[:4]):
                self.temp_tables.add(norm_table(c.table) or c.table)
        self.created_here: set[str] = {norm_table(c.table) or "" for c in self.stmts if c.kind == "CREATE_TABLE" and c.table}


def _load(path: object, content: object, dialect: object, label: str = "sql", allow_dir: bool = True) -> list[Migration]:
    d = _check_dialect(dialect)
    return [Migration(n, t, d) for n, t in _load_inputs(path, content, label, allow_dir)]


def _tname(s: Stmt) -> str:
    return s.table or "<unknown>"


def _safe_ident(name: str | None) -> str:
    if not name:
        return "<unknown>"
    if re.fullmatch(r"[\w.$\-]{1,128}(?:\.[\w.$\-]{1,128})*", name):
        return name
    return "<identifier>"


_NO_TX_RE = re.compile(r"(?:\+goose\s+NO\s+TRANSACTION|migrate:no-transaction|flyway:executeInTransaction\s*=\s*false|ddl-gate:\s*no-transaction)", re.IGNORECASE)
_DOWN_RE = re.compile(r"^\s*(?:--|#|\/\*)?\s*(?:\+goose\s+Down|migrate:down|flyway:undo|liquibase.*rollback|ddl-gate:\s*down|down\s+migration)\b", re.IGNORECASE)
_UP_RE = re.compile(r"^\s*(?:--|#|\/\*)?\s*(?:\+goose\s+Up|migrate:up)\b", re.IGNORECASE)


def _down_lines(text: str) -> set[int]:
    """Line numbers that belong to a down/rollback section (goose Down, migrate:down, *.down.sql markers)."""
    out: set[int] = set()
    active = False
    for n, line in enumerate(text.splitlines(), 1):
        if _DOWN_RE.search(line):
            active = True
        elif _UP_RE.search(line):
            active = False
        if active:
            out.add(n)
    return out


def _inline_routine_statements(c: Stmt, dialect: str, down: bool) -> list[Stmt]:
    """MySQL routine / trigger / event bodies are inline tokens: split the body into statements."""
    toks = c.tokens
    start = None
    for i, x in enumerate(toks):
        if x.kind == "word" and x.up in ("BEGIN",) and i > 0:
            start = i + 1
            break
    single = False
    if start is None:
        for i, x in enumerate(toks):
            if x.kind == "word" and x.up in ("FOR", "DO") and c.kind in ("CREATE_TRIGGER", "CREATE_EVENT"):
                start = i + 1
                if x.up == "FOR":
                    # FOR EACH ROW <stmt>
                    j = i + 1
                    while j < len(toks) and toks[j].kind == "word" and toks[j].up in ("EACH", "ROW"):
                        j += 1
                    start = j
                single = True
                break
    if start is None:
        return []
    end = len(toks)
    if not single:
        depth = 0
        for j in range(start, len(toks)):
            if toks[j].kind == "word" and toks[j].up in ("BEGIN", "CASE", "IF", "LOOP", "WHILE", "REPEAT"):
                prev_up = toks[j - 1].up if toks[j - 1].kind == "word" else ""
                nxt_up = toks[j + 1].up if j + 1 < len(toks) and toks[j + 1].kind == "word" else ""
                if toks[j].up == "IF" and nxt_up in ("NOT", "EXISTS"):
                    continue  # CREATE/DROP ... IF [NOT] EXISTS is not a control-flow IF
                if toks[j].up == "BEGIN" or prev_up not in ("END",):
                    depth += 1
            elif toks[j].kind == "word" and toks[j].up == "END":
                if depth == 0:
                    end = j
                    break
                depth -= 1
    body = [Tok(x.kind, x.text, x.line, x.depth, x.value) for x in toks[start:end]]
    try:
        inner = split_statements(body, dialect)
    except GateError:
        return []
    out = []
    base = toks[start].line if start < len(toks) else c.line
    for ist in inner[:500]:
        sub = classify(ist, dialect)
        if sub.kind in ("OTHER", "SELECT"):
            continue
        sub.index = c.index
        sub.line = ist.line
        sub.extra["inside"] = "routine body"
        sub.extra["down"] = down
        out.append(sub)
    return out


def _body_statements(c: Stmt, dialect: str, down: bool) -> list[Stmt]:
    """Re-tokenize dollar-quoted / string bodies of DO blocks and functions so destructive DDL inside is analysed."""
    out: list[Stmt] = []
    for t in c.tokens:
        body = None
        if t.kind == "dollar":
            body = t.value
        elif t.kind == "string" and c.kind in ("CREATE_FUNCTION", "CREATE_PROCEDURE") and dialect != "mysql":
            raw = t.text
            q = raw.find("'")
            body = raw[q + 1:-1].replace("''", "'") if q >= 0 else None
        if not body or len(body) > 200_000:
            continue
        try:
            inner = split_statements(tokenize(body, dialect), dialect)
        except GateError:
            continue
        base_line = t.line
        for k, ist in enumerate(inner):
            tk = list(ist.tokens)
            while tk and tk[0].kind == "word" and tk[0].up in ("BEGIN", "DECLARE"):
                if tk[0].up == "DECLARE":
                    break
                tk = tk[1:]
            while tk and tk[-1].kind == "word" and tk[-1].up == "END":
                tk = tk[:-1]
            if not tk:
                continue
            ist.tokens = tk
            sub = classify(ist, dialect)
            # dynamic SQL: EXECUTE '<literal>' -> analyse the literal if it is DDL/DML
            if tk[0].kind == "word" and tk[0].up == "EXECUTE":
                lit = next((x for x in tk[1:] if x.kind in ("string", "dollar")), None)
                if lit is not None:
                    txt = lit.value if lit.kind == "dollar" else lit.text[lit.text.find("'") + 1:-1].replace("''", "'")
                    try:
                        inner2 = split_statements(tokenize(txt, dialect), dialect)
                    except GateError:
                        inner2 = []
                    for j2 in inner2:
                        s2 = classify(j2, dialect)
                        s2.index = c.index
                        s2.line = base_line + ist.line - 1
                        s2.extra["inside"] = "dynamic EXECUTE"
                        s2.extra["down"] = down
                        out.append(s2)
                sub.extra["dynamic_stmt"] = True
            if sub.kind in ("OTHER", "SELECT") and not any(x.kind == "word" and x.up in ("EXECUTE", "DROP", "TRUNCATE", "ALTER") for x in sub.tokens):
                continue
            sub.index = c.index
            sub.line = base_line + ist.line - 1
            sub.extra["inside"] = "DO block" if c.kind == "DO" else "function body"
            sub.extra["down"] = down
            if any(x.kind == "word" and x.up == "EXECUTE" for x in sub.tokens) and sub.kind not in ("CREATE_TRIGGER",):
                sub.extra["dynamic"] = True
            out.append(sub)
            if len(out) > 500:
                return out
    if c.kind in ("CREATE_FUNCTION", "CREATE_PROCEDURE") and dialect != "mysql":
        toks = c.tokens
        start = None
        for i in range(len(toks) - 1):
            if toks[i].kind == "word" and toks[i].up == "BEGIN" and toks[i + 1].kind == "word" and toks[i + 1].up == "ATOMIC":
                start = i + 2
                break
        if start is not None:
            end = len(toks)
            for j in range(len(toks) - 1, start - 1, -1):
                if toks[j].kind == "word" and toks[j].up == "END":
                    end = j
                    break
            body_toks = [Tok(x.kind, x.text, x.line - toks[start].line + 1 if start < len(toks) else x.line, x.depth, x.value) for x in toks[start:end]]
            base_line = toks[start].line if start < len(toks) else c.line
            try:
                inner = split_statements(body_toks, dialect)
            except GateError:
                inner = []
            for ist in inner[:500]:
                tk = list(ist.tokens)
                while tk and tk[0].kind == "word" and tk[0].up in ("BEGIN", "END"):
                    tk = tk[1:]
                if not tk:
                    continue
                ist.tokens = tk
                sub = classify(ist, dialect)
                if sub.kind in ("OTHER", "SELECT"):
                    continue
                sub.index = c.index
                sub.line = base_line + ist.line - 1
                sub.extra["inside"] = "BEGIN ATOMIC body"
                sub.extra["down"] = down
                out.append(sub)
    if dialect == "mysql" and c.kind in ("CREATE_FUNCTION", "CREATE_PROCEDURE", "CREATE_TRIGGER", "CREATE_EVENT"):
        out.extend(_inline_routine_statements(c, dialect, down))
    if c.kind == "DO" or c.kind in ("CREATE_FUNCTION", "CREATE_PROCEDURE"):
        for t in c.tokens:
            if t.kind == "word" and t.up == "EXECUTE":
                c.extra["dynamic"] = True
    return out


# ---------------------------------------------------------------- transaction tracking

def _tx_flags(m: Migration) -> dict[int, bool]:
    """Map statement index -> True if the statement executes inside an explicit transaction block."""
    inside = False
    out: dict[int, bool] = {}
    for s in m.stmts:
        if s.kind == "BEGIN":
            inside = True
            out[s.index] = False
            continue
        out[s.index] = inside
        if s.kind in ("COMMIT", "ROLLBACK"):
            inside = False
    return out


def _timeouts_before(m: Migration) -> dict[int, set[str]]:
    """Timeouts set earlier in the file (session-level) or inside the same transaction."""
    seen: set[str] = set()
    out: dict[int, set[str]] = {}
    for s in m.stmts:
        out[s.index] = set(seen)
        if s.kind == "SET":
            seen |= set(s.extra.get("timeouts", []))
    return out


# ---------------------------------------------------------------- type comparison

_INT_RANK = {"smallint": 1, "int2": 1, "tinyint": 0, "integer": 2, "int": 2, "int4": 2, "mediumint": 2, "bigint": 3, "int8": 3}
_TEXT_TYPES = {"text", "longtext", "mediumtext", "clob", "tinytext"}
_CHAR_TYPES = {"varchar", "character varying", "char", "character", "nvarchar", "nchar"}


_TYPE_ALIASES = {
    "int": "integer", "int4": "integer", "int2": "smallint", "int8": "bigint", "bool": "boolean",
    "character varying": "varchar", "nvarchar": "varchar", "character": "char", "nchar": "char",
    "timestamp with time zone": "timestamptz", "timestamp without time zone": "timestamp", "decimal": "numeric", "dec": "numeric",
    "double precision": "double", "float8": "double", "float4": "real", "serial": "integer", "bigserial": "bigint", "smallserial": "smallint",
}


def norm_type(t: str | None) -> str:
    t = " ".join((t or "").lower().split())
    arr = ""
    if t.endswith("[]"):
        arr, t = "[]", t[:-2].strip()
    return _TYPE_ALIASES.get(t, t) + arr


def type_change(old: str | None, old_mods: list[int], new: str, new_mods: list[int]) -> str:
    """Return 'narrowing', 'widening', 'same' or 'change'."""
    if old is None:
        return "unknown"
    o, n = norm_type(old), norm_type(new)
    if o == n:
        if o in _CHAR_TYPES and old_mods and new_mods:
            return "narrowing" if new_mods[0] < old_mods[0] else ("widening" if new_mods[0] > old_mods[0] else "same")
        if o in ("numeric", "decimal", "dec"):
            if old_mods and new_mods:
                op_, os_ = old_mods[0], (old_mods[1] if len(old_mods) > 1 else 0)
                np_, ns_ = new_mods[0], (new_mods[1] if len(new_mods) > 1 else 0)
                if ns_ < os_ or (np_ - ns_) < (op_ - os_):
                    return "narrowing"
                return "same" if (np_, ns_) == (op_, os_) else "widening"
            if old_mods and not new_mods:
                return "widening"  # unconstrained numeric
            if new_mods and not old_mods:
                return "narrowing"
        return "same"
    if o in _INT_RANK and n in _INT_RANK:
        return "narrowing" if _INT_RANK[n] < _INT_RANK[o] else "widening"
    if o in _TEXT_TYPES and n in _CHAR_TYPES:
        return "narrowing"
    if o in _CHAR_TYPES and n in _TEXT_TYPES:
        return "widening"
    if o in _CHAR_TYPES and n in _CHAR_TYPES and old_mods and new_mods:
        return "narrowing" if new_mods[0] < old_mods[0] else "widening"
    if o in ("numeric", "decimal") and n in _INT_RANK:
        return "narrowing"
    if o in ("timestamptz", "timestamp with time zone") and n in ("timestamp", "timestamp without time zone", "datetime"):
        return "narrowing"
    return "change"


# ---------------------------------------------------------------- schema model (for type narrowing & diff)

def _nt(name: str | None) -> str:
    return norm_table(name) or ""


def norm_table(name: str | None) -> str | None:
    """Normalize table names: drop a leading 'public.' / 'main.' schema qualifier."""
    if not name:
        return name
    parts = name.split(".")
    if len(parts) == 2 and parts[0] in ("public", "main"):
        return parts[1]
    return name


def _not_null_check_col(a: Action) -> str | None:
    """If the action adds CHECK (<col> IS NOT NULL), return <col>."""
    if a.constraint_type != "CHECK":
        return None
    ups = [x for x in a.tokens]
    for i, x in enumerate(ups):
        if x.kind == "word" and x.up == "CHECK":
            inner = ups[i + 1:]
            words = [y for y in inner if not (y.kind == "punct" and y.text in "();,")]
            seq = [y.up if y.kind == "word" else y.text for y in words]
            if seq[-2:] == ["NOT", "VALID"]:
                words, seq = words[:-2], seq[:-2]
            if len(seq) == 4 and seq[1] == "IS" and seq[2] == "NOT" and seq[3] == "NULL" and words[0].kind in ("word", "qident"):
                return words[0].ident()
            return None
    return None


class Schema:
    def __init__(self) -> None:
        self.tables: dict[str, dict[str, tuple[str, list[int]]]] = {}
        self.nn_checks: dict[tuple[str, str], bool] = {}  # (table, column) -> constraint validated
        self.named_nn: dict[tuple[str, str], tuple[str, str]] = {}  # (table, constraint) -> (table, column)

    def apply(self, s: Stmt) -> None:
        tbl = norm_table(s.table)
        if s.kind == "CREATE_TABLE" and tbl:
            self.tables[tbl] = {c.name: (c.type, list(c.mods)) for c in s.columns}
        elif s.kind == "DROP_TABLE" and tbl:
            self.tables.pop(tbl, None)
        elif s.kind == "ALTER_TABLE" and tbl:
            cols = self.tables.setdefault(tbl, {})
            for a in s.actions:
                if a.kind == "ADD_CONSTRAINT":
                    col = _not_null_check_col(a)
                    if col:
                        self.nn_checks[(tbl, col)] = not a.not_valid
                        if a.name:
                            self.named_nn[(tbl, a.name)] = (tbl, col)
                elif a.kind == "VALIDATE_CONSTRAINT" and a.name and (tbl, a.name) in self.named_nn:
                    self.nn_checks[self.named_nn[(tbl, a.name)]] = True
                if a.kind == "ADD_COLUMN" and a.column:
                    cols[a.column] = (a.type or "", list(a.mods))
                elif a.kind == "DROP_COLUMN" and a.column:
                    cols.pop(a.column, None)
                elif a.kind in ("ALTER_TYPE", "MODIFY_COLUMN", "CHANGE_COLUMN") and a.column:
                    cols[a.name or a.column] = (a.type or "", list(a.mods))
                    if a.name and a.name != a.column:
                        cols.pop(a.column, None)
                elif a.kind == "RENAME_COLUMN" and a.column and a.name:
                    if a.column in cols:
                        cols[a.name] = cols.pop(a.column)
                elif a.kind == "RENAME_TABLE" and a.name:
                    self.tables[norm_table(a.name) or a.name] = self.tables.pop(tbl, cols)

    def col(self, table: str | None, column: str | None) -> tuple[str, list[int]] | None:
        if not table or not column:
            return None
        return self.tables.get(norm_table(table) or "", {}).get(column)

    def has(self, table: str | None) -> bool:
        return bool(table) and norm_table(table) in self.tables


def _copy_schema(base: "Schema | None") -> Schema:
    sc = Schema()
    if base is not None:
        sc.tables = {t: dict(c) for t, c in base.tables.items()}
        sc.nn_checks = dict(base.nn_checks)
        sc.named_nn = dict(base.named_nn)
    return sc


def _schema_of(migs: list[Migration]) -> Schema:
    sc = Schema()
    for m in migs:
        for s in m.stmts:
            sc.apply(s)
    return sc


# ---------------------------------------------------------------- audit rules

def _mods(mods: list[int]) -> str:
    return "(" + ", ".join(str(x) for x in mods) + ")" if mods else ""


def _lit_count(s: Stmt) -> int:
    n = sum(1 for t in s.tokens if t.kind in ("string", "dollar"))
    n += sum(1 for c in s.comments for _ in [c])
    return n


_NEW_TABLE_RELAX = {"DDL_ADD_NOT_NULL_NO_DEFAULT", "DDL_CONSTRAINT_VALIDATED_ON_ADD", "DDL_INLINE_FK_VALIDATED", "DDL_SET_NOT_NULL",
                    "DDL_DROP_TABLE", "DDL_TRUNCATE", "DDL_DROP_COLUMN", "DDL_TYPE_NARROWING", "DDL_TYPE_CHANGE"}
_LOCK_NEW_TABLE_RELAX = {"DDL_LOCK_PG", "DDL_LOCK_MYSQL", "DDL_LOCK_SQLITE", "DDL_LOCK_TIMEOUT_MISSING", "DDL_LOCK_HELD_UNTIL_COMMIT"}


def audit_migration(m: Migration, base_schema: "Schema | None" = None) -> list[dict]:
    issues: list[dict] = []
    f = m.name
    d = m.dialect
    tx = _tx_flags(m)
    schema = _copy_schema(base_schema)
    created_here: set[str] = set()
    for s in m.stmts:
        loc = s.loc(f)
        k = s.kind
        t = _safe_ident(s.table)
        start = len(issues)
        if k == "META":
            mc = s.tokens[0].text.split()[0][:16]
            if mc.startswith("\\!"):
                issues.append(issue("DDL_META_SHELL_EXEC", "CRITICAL", loc, "psql meta-command '\\!' executes an operating-system shell command.", "Remove shell execution from migrations."))
            elif mc.startswith(("\\i", "\\ir")):
                issues.append(issue("DDL_META_INCLUDE", "MEDIUM", loc, f"psql include command '{mc}' pulls in another file that this offline audit does not follow.", "Inline included SQL or audit included files separately."))
            elif mc.startswith("\\gexec"):
                issues.append(issue("DDL_META_GEXEC", "MEDIUM", loc, "psql '\\gexec' executes generated SQL dynamically.", "Review the generated statements manually."))
            else:
                issues.append(issue("DDL_META_COMMAND", "INFO", loc, f"Client meta-command '{mc}' found; included files are not followed.",
                                    "Inline included SQL or audit included files separately."))
        elif k in ("DROP_DATABASE", "DROP_SCHEMA"):
            issues.append(issue("DDL_DROP_DATABASE_OR_SCHEMA", "CRITICAL", loc, f"{k.replace('_', ' ')} '{t}' removes every object inside it.",
                                "Confirm intent, take a backup, and require explicit approval before applying."))
        elif k == "DROP_TABLE":
            if _nt(s.table) in created_here or s.extra.get("temporary"):
                issues.append(issue("DDL_DROP_TEMP_TABLE", "INFO", loc, f"DROP TABLE '{t}' targets a table created earlier in this migration.", "No action needed if the table is temporary to this migration."))
            else:
                sev = "CRITICAL" if s.cascade else "HIGH"
                issues.append(issue("DDL_DROP_TABLE", sev, loc, f"DROP TABLE '{t}'{' CASCADE' if s.cascade else ''} permanently deletes the table and its data.",
                                    "Use expand-contract: rename the table to a quarantine name, observe, back up, then drop in a later release."))
        elif k == "TRUNCATE":
            issues.append(issue("DDL_TRUNCATE", "HIGH", loc, f"TRUNCATE on '{t}' deletes all rows and cannot be filtered.",
                                "Confirm the data is disposable or back it up; prefer a batched DELETE when partial removal is intended."))
        elif k in ("DELETE", "UPDATE"):
            if not s.has_where:
                issues.append(issue("DDL_UNFILTERED_DML", "HIGH", loc, f"{k} on '{t}' has no WHERE clause and affects every row.",
                                    "Add a WHERE clause, or process rows in bounded batches."))
            elif s.where_always_true:
                issues.append(issue("DDL_UNFILTERED_DML", "HIGH", loc, f"{k} on '{t}' has a WHERE condition that is always true and affects every row.",
                                    "Replace the tautological condition with a selective predicate."))
        elif k == "DROP_INDEX":
            issues.append(issue("DDL_DROP_INDEX", "LOW", loc, f"DROP INDEX '{t}' removes an index; queries may slow down.", "Check dependent queries before dropping."))
        elif k == "ALTER_TABLE":
            for a in s.actions:
                issues.extend(_audit_action(m, s, a, schema, loc))
        elif k == "RENAME_TABLE":
            issues.append(issue("DDL_RENAME", "MEDIUM", loc, "RENAME TABLE breaks code that still uses the old name.",
                                "Use expand-contract: create a compatibility view with the old name, migrate readers, then drop it."))
        if d == "sqlite" and k == "PRAGMA" and "foreign_keys" in s.extra and tx.get(s.index):
            issues.append(issue("DDL_SQLITE_FK_PRAGMA_IN_TX", "HIGH", loc, "PRAGMA foreign_keys inside a transaction is silently ignored by SQLite.",
                                "Set PRAGMA foreign_keys before BEGIN, and run PRAGMA foreign_key_check after table rebuilds."))
        if s.extra.get("dynamic_stmt"):
            issues.append(issue("DDL_DYNAMIC_SQL", "MEDIUM", loc, "Dynamic SQL (EXECUTE) inside a procedural block; statements built at runtime cannot be fully analysed statically.",
                                "Review dynamically executed SQL manually."))
        if k in ("CREATE_ROLE", "ALTER_ROLE", "CREATE_USER", "ALTER_USER") or has_seq(s.tokens, "IDENTIFIED", "BY") or has_seq(s.tokens, "PASSWORD"):
            if any(t.kind in ("string", "dollar") for t in s.tokens) and (k in ("CREATE_ROLE", "ALTER_ROLE", "CREATE_USER", "ALTER_USER") or has_seq(s.tokens, "IDENTIFIED", "BY")):
                issues.append(issue("DDL_HARDCODED_CREDENTIAL", "HIGH", loc, "A role/user statement contains a literal credential (value withheld).",
                                    "Use an external secret manager or set credentials outside version-controlled migrations."))
        if k.startswith("CREATE_") or k.startswith("DROP_") or k in ("VACUUM", "REINDEX") or (k == "ALTER_TABLE" and any(a.kind == "ADD_COLUMN" for a in [])):
            pass
        if tx.get(s.index):
            bad = None
            if s.concurrently and k in ("CREATE_INDEX", "DROP_INDEX", "REINDEX"):
                bad = f"{k.replace('_', ' ')} CONCURRENTLY"
            elif k == "VACUUM":
                bad = "VACUUM"
            elif k in ("CREATE_DATABASE", "DROP_DATABASE") or (k == "ALTER_TYPE" and s.extra.get("add_value") and False):
                bad = k.replace("_", " ")
            elif k == "CREATE_TABLE" and False:
                pass
            if bad:
                issues.append(issue("DDL_NON_TRANSACTIONAL_IN_TX", "HIGH", loc, f"{bad} cannot run inside a transaction block (BEGIN ... COMMIT) and will fail.",
                                    "Run it outside the transaction (e.g. Alembic autocommit_block, or disable the migration transaction)."))
        if k == "ALTER_TYPE" and s.extra.get("add_value") and tx.get(s.index) and d == "postgres":
            issues.append(issue("DDL_ENUM_ADD_VALUE_IN_TX", "LOW", loc, "ALTER TYPE ... ADD VALUE inside a transaction: the new enum value cannot be used until the transaction commits (PostgreSQL before 12 rejects it).",
                                "Do not use the new value in the same transaction; on older PostgreSQL run it outside a transaction."))
        if d in ("mysql",) and (k.startswith("CREATE_") or k.startswith("DROP_") or k in ("ALTER_TABLE", "TRUNCATE", "RENAME_TABLE")):
            pass
        newly = _nt(s.table) in created_here or _nt(s.table) in m.temp_tables
        for i in issues[start:]:
            if s.extra.get("down") and i["severity"] != "INFO":
                i["previous_severity"] = i["severity"]
                i["severity"] = "INFO"
                i["message"] += " (in down/rollback section)"
            elif newly and i["code"] in _NEW_TABLE_RELAX and i["severity"] != "INFO":
                i["previous_severity"] = i["severity"]
                i["severity"] = "INFO"
                i["message"] += " (table created earlier in this migration or temporary: empty table)"
            if s.extra.get("inside"):
                i["message"] += f" (inside {s.extra['inside']})"
        if k == "CREATE_TABLE" and s.table:
            created_here.add(_nt(s.table))
        schema.apply(s)
    if d == "mysql":
        txm = _tx_flags(m)
        ddl_in_tx = [s for s in m.stmts if txm.get(s.index) and (s.kind.startswith("CREATE_") or s.kind.startswith("DROP_") or s.kind in ("ALTER_TABLE", "TRUNCATE", "RENAME_TABLE"))]
        if ddl_in_tx:
            dml_before = any(txm.get(x.index) and x.kind in ("INSERT", "UPDATE", "DELETE") and x.index < ddl_in_tx[0].index for x in m.stmts)
            s0 = ddl_in_tx[0]
            if dml_before:
                issues.append(issue("DDL_IMPLICIT_COMMIT", "HIGH", s0.loc(f), "MySQL DDL inside an explicit transaction causes an implicit COMMIT, so earlier DML in that transaction is committed silently and cannot be rolled back.",
                                    "Move DDL outside the transaction or make each step independently recoverable."))
            else:
                issues.append(issue("DDL_IMPLICIT_COMMIT", "INFO", s0.loc(f), "MySQL implicitly commits before and after each DDL statement, so DDL cannot be rolled back.",
                                    "Do not rely on ROLLBACK to undo DDL in MySQL; prepare a reverse migration."))
    if d == "postgres" and not m.no_transaction:
        has_explicit = any(s.kind == "BEGIN" for s in m.stmts)
        conc = [s for s in m.stmts if (s.concurrently and s.kind in ("CREATE_INDEX", "DROP_INDEX", "REINDEX")) or s.kind == "VACUUM"]
        if conc and not has_explicit and len([s for s in m.stmts if s.kind != "META"]) > 0:
            for s in conc:
                if not tx.get(s.index):
                    issues.append(issue("DDL_RUNNER_TRANSACTION_CONFLICT", "MEDIUM", s.loc(f),
                                        f"{s.kind.replace('_', ' ')}{' CONCURRENTLY' if s.concurrently else ''} cannot run inside a transaction, but migration runners (Flyway, Alembic, Prisma, Rails) wrap each migration file in a transaction by default.",
                                        "Disable the per-migration transaction (e.g. '-- +goose NO TRANSACTION', '-- migrate:no-transaction', Alembic autocommit_block) or add the marker so this check knows."))
    # downgrade findings in down sections and inside newly created / temporary tables
    for i in issues:
        pass
    return issues


def _audit_action(m: Migration, s: Stmt, a: Action, schema: Schema, loc: str) -> list[dict]:
    out: list[dict] = []
    t = _safe_ident(s.table)
    c = _safe_ident(a.column)
    d = m.dialect
    if a.kind == "DROP_COLUMN":
        sev = "CRITICAL" if a.cascade else "HIGH"
        out.append(issue("DDL_DROP_COLUMN", sev, loc, f"DROP COLUMN '{c}' on '{t}'{' CASCADE' if a.cascade else ''} permanently deletes the column data and breaks readers of it.",
                         "Expand-contract: stop reading/writing the column in application code, back it up, then drop it in a later release."))
    elif a.kind == "ADD_COLUMN":
        if a.not_null and not a.has_default:
            if s.table in schema.tables and not schema.tables.get(s.table) and False:
                pass
            out.append(issue("DDL_ADD_NOT_NULL_NO_DEFAULT", "HIGH", loc, f"Adding NOT NULL column '{c}' to '{t}' without a DEFAULT fails if the table has existing rows.",
                             "Add the column as NULLable, backfill in batches, then SET NOT NULL (see ddl_plan_safe_rewrite)."))
        if a.constraint_type == "INLINE REFERENCES" and d == "postgres":
            out.append(issue("DDL_INLINE_FK_VALIDATED", "MEDIUM", loc, f"Column '{c}' has an inline REFERENCES clause; PostgreSQL validates the foreign key while holding locks on both tables.",
                             "Add the column first, then ADD CONSTRAINT ... FOREIGN KEY ... NOT VALID and VALIDATE CONSTRAINT."))
    elif a.kind in ("ALTER_TYPE", "MODIFY_COLUMN", "CHANGE_COLUMN"):
        old = schema.col(s.table, a.column)
        ch = type_change(old[0] if old else None, old[1] if old else [], a.type or "", a.mods)
        if ch == "narrowing":
            out.append(issue("DDL_TYPE_NARROWING", "HIGH", loc, f"Changing column '{c}' on '{t}' from {old[0]}{_mods(old[1])} to {a.type}{_mods(a.mods)} narrows the type; values may be truncated or rejected.",
                             "Verify existing data fits the new type, or add a new column and migrate with expand-contract."))
        elif ch == "same":
            if a.kind != "ALTER_TYPE" and a.not_null:
                out.append(issue("DDL_SET_NOT_NULL", "MEDIUM", loc, f"Column '{c}' on '{t}' is redefined as NOT NULL; fails if NULL rows exist and may rebuild the table.",
                                 "Check for NULLs first; on PostgreSQL use a CHECK ... NOT VALID / VALIDATE CONSTRAINT sequence."))
        else:
            out.append(issue("DDL_TYPE_CHANGE", "MEDIUM", loc, f"Column '{c}' on '{t}' changes type to {a.type or '<unknown>'}; the table may be rewritten and dependent code/casts may break" + (" (previous type unknown: define it in the baseline to detect narrowing)" if ch == "unknown" else "") + ".",
                             "Check compatibility and use expand-contract (new column, backfill, swap) for large tables."))
    elif a.kind == "SET_NOT_NULL":
        v = schema.nn_checks.get((norm_table(s.table) or "", a.column or ""))
        if d == "postgres" and v is True:
            out.append(issue("DDL_SET_NOT_NULL", "LOW", loc, f"SET NOT NULL on '{t}.{c}' is backed by a validated CHECK ({c} IS NOT NULL) constraint; PostgreSQL 12+ skips the table scan, but the ACCESS EXCLUSIVE lock is still taken briefly.",
                             "Keep lock_timeout set; drop the helper CHECK constraint afterwards if desired."))
            return out
        out.append(issue("DDL_SET_NOT_NULL", "MEDIUM", loc, f"SET NOT NULL on '{t}.{c}' scans the whole table under a strong lock and fails if NULL rows exist.",
                         "PostgreSQL 12+: ADD CONSTRAINT ... CHECK (col IS NOT NULL) NOT VALID; VALIDATE CONSTRAINT; SET NOT NULL; DROP CONSTRAINT."))
    elif a.kind in ("RENAME_COLUMN",):
        out.append(issue("DDL_RENAME", "MEDIUM", loc, f"Renaming column '{c}' on '{t}' breaks code, views and queries that use the old name.",
                         "Expand-contract: add the new column, dual-write, backfill, switch readers, then drop the old column."))
    elif a.kind == "RENAME_TABLE":
        out.append(issue("DDL_RENAME", "MEDIUM", loc, f"Renaming table '{t}' breaks code that still uses the old name.",
                         "Create a compatibility view with the old name until all readers migrate."))
    elif a.kind == "ADD_CONSTRAINT" and a.constraint_type in ("FOREIGN KEY", "CHECK") and not a.not_valid and d == "postgres":
        out.append(issue("DDL_CONSTRAINT_VALIDATED_ON_ADD", "MEDIUM", loc, f"Adding {a.constraint_type} constraint '{_safe_ident(a.name)}' to '{t}' without NOT VALID scans and validates all existing rows.",
                         "Add the constraint with NOT VALID, then VALIDATE CONSTRAINT in a separate transaction."))
    elif a.kind == "DROP_CONSTRAINT":
        out.append(issue("DDL_DROP_CONSTRAINT", "LOW", loc, f"Dropping constraint '{_safe_ident(a.name)}' on '{t}' removes a data integrity guarantee.", "Confirm no application logic relies on it."))
    return out


def _summary_common(migs: list[Migration]) -> dict:
    return {
        "files": [m.name for m in migs],
        "dialects": sorted({m.dialect for m in migs}),
        "statement_count": sum(len(m.stmts) for m in migs),
    }


def _next_action(status_issues: list[dict], ok_msg: str) -> str:
    if any(i["severity"] in FAIL_SEVERITIES for i in status_issues):
        return "Fix CRITICAL/HIGH issues using each issue's fix_hint (see ddl_plan_safe_rewrite), then re-run."
    if any(i["severity"] in ("MEDIUM", "LOW") for i in status_issues):
        return "Review MEDIUM/LOW findings and fix_hint suggestions before applying the migration."
    return ok_msg


def ddl_audit_migration(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres",
                        strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    migs = _load(sql_path, sql_content, dialect)
    issues: list[dict] = []
    for m in migs:
        issues.extend(audit_migration(m))
    score = _risk_score(issues)
    summary = {"headline": _headline("Migration audit", issues, score), "score": score, **_summary_common(migs)}
    kinds = Counter(s.kind for m in migs for s in m.stmts)
    data = {"statement_kinds": dict(sorted(kinds.items())),
            "masked_statements": [{"file": m.name, "stmt": s.index, "line": s.line, "kind": s.kind, "sql": render_masked(s.tokens)[:400]}
                                  for m in migs for s in m.stmts][:_limit(verbose, max_issues)]}
    return envelope(T_AUDIT, issues, summary, data, _next_action(issues, "No destructive or unsafe migration statements found."), verbose, max_issues, strict)


# ---------------------------------------------------------------- locks

_LOCK_RANK = {"ACCESS EXCLUSIVE": 8, "SHARE ROW EXCLUSIVE": 6, "SHARE": 5, "SHARE UPDATE EXCLUSIVE": 3,
              "ROW EXCLUSIVE": 2, "ACCESS SHARE": 1, "TABLE REBUILD": 7, "METADATA": 2, "NONE": 0}


def _pg_action_lock(m: Migration, s: Stmt, a: Action, schema: Schema) -> tuple[str, str, str | None]:
    """Return (lock mode, description, risk) for a PostgreSQL ALTER TABLE action. risk None = safe."""
    k = a.kind
    if k == "ADD_COLUMN":
        if a.has_default and a.default_volatile:
            return "ACCESS EXCLUSIVE", "ADD COLUMN with a volatile DEFAULT rewrites the whole table", "HIGH"
        if a.constraint_type == "INLINE REFERENCES":
            return "ACCESS EXCLUSIVE", "ADD COLUMN with inline REFERENCES validates existing rows", "MEDIUM"
        return "ACCESS EXCLUSIVE", "ADD COLUMN (brief; metadata only unless a volatile default or stored generated value is used)", "LOW"
    if k == "DROP_COLUMN":
        return "ACCESS EXCLUSIVE", "DROP COLUMN (brief; marks the column dropped)", "MEDIUM"
    if k == "ALTER_TYPE":
        old = schema.col(s.table, a.column)
        if old and type_change(old[0], old[1], a.type or "", a.mods) == "widening" and (old[0] in _CHAR_TYPES or old[0] in _TEXT_TYPES or old[0] in ("numeric", "decimal")) and (a.type or "") in _CHAR_TYPES | _TEXT_TYPES | {"numeric", "decimal"}:
            return "ACCESS EXCLUSIVE", "ALTER COLUMN TYPE (widening varchar/numeric: no rewrite, brief lock)", "LOW"
        return "ACCESS EXCLUSIVE", "ALTER COLUMN TYPE rewrites the table and rebuilds indexes", "HIGH"
    if k == "SET_NOT_NULL":
        if schema.nn_checks.get((_nt(s.table), a.column or "")) is True:
            return "ACCESS EXCLUSIVE", "SET NOT NULL (brief; scan skipped because a validated CHECK (col IS NOT NULL) exists, PostgreSQL 12+)", "LOW"
        return "ACCESS EXCLUSIVE", "SET NOT NULL scans the whole table", "MEDIUM"
    if k == "DROP_NOT_NULL":
        return "ACCESS EXCLUSIVE", "DROP NOT NULL (brief)", "LOW"
    if k in ("SET_DEFAULT", "DROP_DEFAULT"):
        return "ACCESS EXCLUSIVE", f"{k.replace('_', ' ')} (brief; metadata only)", "LOW"
    if k == "ADD_CONSTRAINT":
        ct = a.constraint_type
        if ct in ("FOREIGN KEY", "CHECK"):
            if a.not_valid:
                return "SHARE ROW EXCLUSIVE" if ct == "FOREIGN KEY" else "ACCESS EXCLUSIVE", f"ADD {ct} NOT VALID (brief; no validation scan)", "LOW"
            return "SHARE ROW EXCLUSIVE" if ct == "FOREIGN KEY" else "ACCESS EXCLUSIVE", f"ADD {ct} validates all existing rows while holding the lock", "HIGH"
        if ct in ("PRIMARY KEY", "UNIQUE"):
            if has_seq(a.tokens, "USING", "INDEX"):
                return "ACCESS EXCLUSIVE", f"ADD {ct} USING INDEX promotes an existing index (brief lock)", "LOW"
            return "ACCESS EXCLUSIVE", f"ADD {ct} builds an index while blocking reads and writes", "HIGH"
        return "ACCESS EXCLUSIVE", "ADD CONSTRAINT", "MEDIUM"
    if k == "VALIDATE_CONSTRAINT":
        return "SHARE UPDATE EXCLUSIVE", "VALIDATE CONSTRAINT (allows reads and writes)", None
    if k == "DROP_CONSTRAINT":
        return "ACCESS EXCLUSIVE", "DROP CONSTRAINT (brief)", "LOW"
    if k in ("RENAME_COLUMN", "RENAME_TABLE"):
        return "ACCESS EXCLUSIVE", "RENAME (brief)", "LOW"
    return "ACCESS EXCLUSIVE", "ALTER TABLE subcommand", "LOW"


def check_locks(m: Migration, base_schema: "Schema | None" = None) -> tuple[list[dict], list[dict]]:
    issues: list[dict] = []
    report: list[dict] = []
    f = m.name
    d = m.dialect
    tx = _tx_flags(m)
    tb = _timeouts_before(m)
    schema = _copy_schema(base_schema)
    created_so_far: set[str] = set()
    for s in m.stmts:
        loc = s.loc(f)
        t = _safe_ident(s.table)
        k = s.kind
        entries: list[tuple[str, str, str | None, str]] = []  # lock, desc, risk, statement label
        start = len(issues)
        if d == "postgres":
            if k == "CREATE_INDEX":
                if s.concurrently:
                    entries.append(("SHARE UPDATE EXCLUSIVE", "CREATE INDEX CONCURRENTLY (allows reads and writes)", None, k))
                else:
                    entries.append(("SHARE", "CREATE INDEX without CONCURRENTLY blocks writes for the whole build", "HIGH", k))
            elif k == "DROP_INDEX":
                entries.append(("ACCESS EXCLUSIVE" if not s.concurrently else "SHARE UPDATE EXCLUSIVE", "DROP INDEX" + (" CONCURRENTLY" if s.concurrently else " blocks reads and writes"), None if s.concurrently else "MEDIUM", k))
            elif k in ("DROP_TABLE", "TRUNCATE"):
                entries.append(("ACCESS EXCLUSIVE", f"{k.replace('_', ' ')} blocks all access", "MEDIUM", k))
            elif k == "ALTER_TABLE":
                for a in s.actions:
                    if a.kind in ("ALGORITHM", "LOCK"):
                        continue
                    lk, desc, risk = _pg_action_lock(m, s, a, schema)
                    entries.append((lk, desc, risk, a.kind))
            elif k == "VACUUM" and s.extra.get("full"):
                entries.append(("ACCESS EXCLUSIVE", "VACUUM FULL rewrites the table", "HIGH", k))
            elif k in ("REINDEX", "CLUSTER") and not s.concurrently:
                entries.append(("ACCESS EXCLUSIVE", f"{k} blocks reads and writes", "HIGH", k))
            elif k in ("UPDATE", "DELETE"):
                if not s.has_where or s.where_always_true:
                    entries.append(("ROW EXCLUSIVE", f"{k} without a selective WHERE locks and rewrites every row", "MEDIUM", k))
            elif k == "CREATE_TABLE":
                pass
        elif d == "mysql":
            if k == "ALTER_TABLE":
                kinds = [a.kind for a in s.actions if a.kind not in ("ALGORITHM", "LOCK")]
                if s.algorithm == "COPY":
                    entries.append(("TABLE REBUILD", "ALGORITHM=COPY rebuilds the table and blocks writes", "HIGH", "ALTER_TABLE"))
                elif s.lock == "EXCLUSIVE":
                    entries.append(("TABLE REBUILD", "LOCK=EXCLUSIVE blocks reads and writes", "HIGH", "ALTER_TABLE"))
                elif s.algorithm == "INSTANT":
                    entries.append(("METADATA", "ALGORITHM=INSTANT (metadata only)", None, "ALTER_TABLE"))
                else:
                    heavy = any(x in ("MODIFY_COLUMN", "CHANGE_COLUMN", "ALTER_TYPE") for x in kinds)
                    if s.algorithm == "INPLACE" or s.lock in ("NONE", "SHARED"):
                        entries.append(("METADATA", f"online DDL requested (ALGORITHM={s.algorithm or 'default'}, LOCK={s.lock or 'default'})", "MEDIUM" if heavy else "LOW", "ALTER_TABLE"))
                    else:
                        entries.append(("TABLE REBUILD" if heavy else "METADATA", "ALTER TABLE without ALGORITHM/LOCK clause: online support depends on the operation and server version", "MEDIUM" if heavy or any(x == "ADD_CONSTRAINT" for x in kinds) else "LOW", "ALTER_TABLE"))
            elif k == "CREATE_INDEX":
                entries.append(("METADATA", "CREATE INDEX (InnoDB builds online, but check LOCK clause)", "LOW", k))
            elif k in ("DROP_TABLE", "TRUNCATE"):
                entries.append(("TABLE REBUILD", f"{k.replace('_', ' ')} takes metadata locks", "LOW", k))
        else:  # sqlite
            if k == "ALTER_TABLE":
                for a in s.actions:
                    if a.kind in ("ADD_COLUMN",):
                        if a.not_null and not a.has_default:
                            entries.append(("METADATA", "SQLite cannot add a NOT NULL column without a non-NULL default", "LOW", a.kind))
                        else:
                            entries.append(("METADATA", "ADD COLUMN (metadata only)", None, a.kind))
                    elif a.kind in ("DROP_COLUMN", "RENAME_COLUMN", "RENAME_TABLE"):
                        entries.append(("METADATA", f"{a.kind.replace('_', ' ')} rewrites the schema (SQLite 3.25+/3.35+)", "LOW", a.kind))
                    else:
                        entries.append(("TABLE REBUILD", f"{a.kind} is not supported by ALTER TABLE in SQLite; it requires a table rebuild (create new table, copy, drop, rename)", "MEDIUM", a.kind))
            elif k == "CREATE_INDEX":
                entries.append(("TABLE REBUILD", "CREATE INDEX reads the whole table while blocking writers", "LOW", k))
        strongest = max((e[0] for e in entries), key=lambda x: _LOCK_RANK.get(x, 0), default=None)
        for lk, desc, risk, label in entries:
            report.append({"file": f, "stmt": s.index, "line": s.line, "statement": label, "table": t, "lock": lk, "detail": desc, "in_transaction": bool(tx.get(s.index))})
            if risk:
                code = {"postgres": "DDL_LOCK_PG", "mysql": "DDL_LOCK_MYSQL", "sqlite": "DDL_LOCK_SQLITE"}[d]
                issues.append(issue(code, risk, loc, f"{desc} on '{t}' (lock: {lk}).", _lock_hint(d, label, s)))
        if strongest in ("ACCESS EXCLUSIVE", "SHARE", "SHARE ROW EXCLUSIVE", "TABLE REBUILD") and any(e[2] is not None for e in entries):
            have = tb.get(s.index, set())
            if d == "postgres" and not ({'lock_timeout'} & have):
                issues.append(issue("DDL_LOCK_TIMEOUT_MISSING", "MEDIUM", loc, f"No lock_timeout set before a statement that takes {strongest} on '{t}'; a blocked DDL queues behind long transactions and blocks all later queries.",
                                    "SET lock_timeout = '2s' (and statement_timeout) before DDL and retry on failure."))
            elif d == "mysql" and not ({'lock_wait_timeout', 'innodb_lock_wait_timeout'} & have):
                issues.append(issue("DDL_LOCK_TIMEOUT_MISSING", "LOW", loc, f"No lock_wait_timeout set before ALTER/DDL on '{t}'.",
                                    "SET SESSION lock_wait_timeout = 5 before DDL."))
        if d == "postgres" and tx.get(s.index) and strongest == "ACCESS EXCLUSIVE" and k == "ALTER_TABLE":
            issues.append(issue("DDL_LOCK_HELD_UNTIL_COMMIT", "LOW", loc, f"ACCESS EXCLUSIVE lock on '{t}' is held until the surrounding transaction commits.",
                                "Keep transactions with strong DDL locks short; avoid mixing slow DML in the same transaction."))
        newly = _nt(s.table) in created_so_far or _nt(s.table) in m.temp_tables
        for i in issues[start:]:
            if s.extra.get("down") and i["severity"] != "INFO":
                i["previous_severity"] = i["severity"]
                i["severity"] = "INFO"
                i["message"] += " (in down/rollback section)"
            elif newly and i["code"] in _LOCK_NEW_TABLE_RELAX and i["severity"] != "INFO":
                i["previous_severity"] = i["severity"]
                i["severity"] = "INFO"
                i["message"] += " (table created in this migration or temporary: empty table, no concurrent traffic)"
        if s.kind == "CREATE_TABLE" and s.table:
            created_so_far.add(_nt(s.table))
        schema.apply(s)
    return issues, report


def _lock_hint(d: str, label: str, s: Stmt) -> str:
    if d == "mysql":
        return "Use ALGORITHM=INPLACE/INSTANT and LOCK=NONE where supported, or an online schema change tool."
    if d == "sqlite":
        return "Plan a table rebuild in a transaction with foreign_keys handled, or avoid the change."
    return "Use ddl_plan_safe_rewrite for a lower-lock expand-contract sequence and set lock_timeout."


def ddl_check_locks(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres",
                    strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    migs = _load(sql_path, sql_content, dialect)
    issues: list[dict] = []
    report: list[dict] = []
    for m in migs:
        i, r = check_locks(m)
        issues.extend(i)
        report.extend(r)
    score = _risk_score(issues)
    lim = _limit(verbose, max_issues)
    summary = {"headline": _headline("Lock risk", issues, score), "score": score, **_summary_common(migs)}
    data = {"lock_report": report[:lim], "data_truncated": len(report) > lim}
    return envelope(T_LOCKS, issues, summary, data, _next_action(issues, "No significant lock risks found."), verbose, max_issues, strict)


# ---------------------------------------------------------------- idempotency

_IF_NOT_EXISTS_CREATE = {"CREATE_TABLE", "CREATE_INDEX", "CREATE_SCHEMA", "CREATE_SEQUENCE", "CREATE_DATABASE", "CREATE_EXTENSION"}
_IF_EXISTS_DROP = {"DROP_TABLE", "DROP_INDEX", "DROP_VIEW", "DROP_SCHEMA", "DROP_SEQUENCE", "DROP_TYPE", "DROP_DATABASE", "DROP_FUNCTION", "DROP_TRIGGER", "DROP_MATERIALIZED"}
_IRREVERSIBLE = {"DROP_TABLE", "DROP_COLUMN", "TRUNCATE", "DROP_SCHEMA", "DROP_DATABASE"}


def check_idempotency(m: Migration) -> list[dict]:
    issues: list[dict] = []
    f = m.name
    d = m.dialect
    created: dict[tuple[str, str], int] = {}
    dropped_then: set[tuple[str, str]] = set()
    destructive: list[tuple[str, str, Stmt]] = []
    origins: list[tuple[dict, Stmt]] = []
    for s in m.stmts:
        start = len(issues)
        loc = s.loc(f)
        k = s.kind
        t = _safe_ident((s.name if s.kind in ("CREATE_INDEX", "DROP_INDEX") else s.table) or s.name)
        if k in _IF_NOT_EXISTS_CREATE and not s.if_not_exists and not s.or_replace:
            if d == "sqlite" or d == "postgres" or d == "mysql":
                if not (d == "mysql" and k == "CREATE_INDEX"):
                    issues.append(issue("DDL_CREATE_WITHOUT_IF_NOT_EXISTS", "LOW", loc,
                                        f"{k.replace('_', ' ')} '{t}' has no IF NOT EXISTS; re-running the migration fails if the object already exists.",
                                        "Add IF NOT EXISTS" + ("" if not (d == "mysql" and k == "CREATE_TABLE") else "") + " if the migration may be retried."))
                else:
                    issues.append(issue("DDL_CREATE_WITHOUT_IF_NOT_EXISTS", "LOW", loc, f"MySQL CREATE INDEX does not support IF NOT EXISTS; re-running fails if index '{t}' exists.",
                                        "Guard with an information_schema check in a prepared statement if retries are expected."))
        if k == "CREATE_INDEX" and d == "mysql" and s.if_not_exists:
            pass
        if k in _IF_EXISTS_DROP and not s.if_exists:
            issues.append(issue("DDL_DROP_WITHOUT_IF_EXISTS", "LOW", loc, f"{k.replace('_', ' ')} '{t}' has no IF EXISTS; re-running the migration fails if the object is already gone.",
                                "Add IF EXISTS if the migration may be retried."))
        if k == "ALTER_TABLE":
            if d == "postgres" and not s.if_exists:
                pass
            for a in s.actions:
                if a.kind == "ADD_COLUMN" and not a.if_exists:
                    if d == "postgres" or d == "sqlite":
                        issues.append(issue("DDL_ADD_COLUMN_WITHOUT_IF_NOT_EXISTS", "LOW", loc, f"ADD COLUMN '{_safe_ident(a.column)}' on '{t}' has no IF NOT EXISTS; re-running fails if the column exists.",
                                            "Use ADD COLUMN IF NOT EXISTS (PostgreSQL 9.6+) if retries are expected." if d == "postgres" else "SQLite has no ADD COLUMN IF NOT EXISTS; guard re-runs in the migration tool."))
                    else:
                        issues.append(issue("DDL_ADD_COLUMN_WITHOUT_IF_NOT_EXISTS", "LOW", loc, f"ADD COLUMN '{_safe_ident(a.column)}' on '{t}': MySQL 8.0 has no IF NOT EXISTS for ADD COLUMN; re-running fails.",
                                            "Guard re-runs with an information_schema check if retries are expected."))
                elif a.kind == "DROP_COLUMN" and not a.if_exists and d == "postgres":
                    issues.append(issue("DDL_DROP_COLUMN_WITHOUT_IF_EXISTS", "LOW", loc, f"DROP COLUMN '{_safe_ident(a.column)}' on '{t}' has no IF EXISTS; re-running fails if the column is gone.",
                                        "Use DROP COLUMN IF EXISTS."))
                elif a.kind == "ADD_CONSTRAINT":
                    issues.append(issue("DDL_ADD_CONSTRAINT_NOT_IDEMPOTENT", "LOW", loc, f"ADD CONSTRAINT '{_safe_ident(a.name)}' on '{t}' has no IF NOT EXISTS form; re-running fails with a duplicate object error.",
                                        "Guard with a catalog check (e.g. DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = ...) THEN ... END IF; END $$;)." if d == "postgres" else "Guard re-runs in the migration tool."))
                elif a.kind == "DROP_CONSTRAINT" and not a.if_exists and d == "postgres":
                    issues.append(issue("DDL_DROP_CONSTRAINT_WITHOUT_IF_EXISTS", "LOW", loc, f"DROP CONSTRAINT on '{t}' has no IF EXISTS; re-running fails.", "Use DROP CONSTRAINT IF EXISTS."))
                if a.kind == "DROP_COLUMN":
                    destructive.append(("DROP_COLUMN", loc, s))
        if k in ("CREATE_TABLE", "CREATE_INDEX", "CREATE_VIEW", "CREATE_SEQUENCE", "CREATE_TYPE", "CREATE_SCHEMA"):
            key = (k, (s.name or s.table or ""))
            if key in created and not s.if_not_exists and key not in dropped_then:
                issues.append(issue("DDL_DUPLICATE_CREATE", "MEDIUM", loc, f"{k.replace('_', ' ')} '{t}' is created more than once in this migration (first at statement {created[key]}).",
                                    "Remove the duplicate or use IF NOT EXISTS / OR REPLACE."))
            created[key] = s.index
            dropped_then.discard(key)
        if k in ("DROP_TABLE", "DROP_INDEX", "DROP_VIEW"):
            dropped_then.add((k.replace("DROP", "CREATE"), s.table or ""))
        if k in ("DROP_TABLE", "TRUNCATE", "DROP_SCHEMA", "DROP_DATABASE"):
            if not (k in ("DROP_TABLE", "TRUNCATE") and (s.extra.get("temporary") or _nt(s.table) in m.temp_tables)):
                destructive.append((k, loc, s))
        if k in ("DELETE",) and (not s.has_where or s.where_always_true):
            destructive.append(("DELETE_ALL", loc, s))
        if k == "ALTER_TABLE":
            for a in s.actions:
                if a.kind in ("ALTER_TYPE", "MODIFY_COLUMN", "CHANGE_COLUMN"):
                    destructive.append(("TYPE_CHANGE", loc, s))
        origins.extend((i, s) for i in issues[start:])
    for i, s0 in origins:
        if s0.extra.get("down") and i["severity"] != "INFO":
            i["previous_severity"] = i["severity"]
            i["severity"] = "INFO"
            i["message"] += " (in down/rollback section)"
    for kind, loc, s0 in destructive:
        issues.append(issue("DDL_IRREVERSIBLE_CHANGE", "MEDIUM" if kind in ("DROP_TABLE", "DROP_COLUMN", "TRUNCATE", "DROP_SCHEMA", "DROP_DATABASE") else "LOW", loc,
                            f"{kind.replace('_', ' ')} loses data or cannot be reversed automatically; a down/rollback migration cannot restore the original data.",
                            "Back up affected data and write an explicit down migration that documents the data loss.", _stmt=s0))
    for i in issues:
        if i["code"] == "DDL_IRREVERSIBLE_CHANGE" and i["_stmt"].extra.get("down") and i["severity"] != "INFO":
            i["previous_severity"] = i["severity"]
            i["severity"] = "INFO"
            i["message"] += " (in down/rollback section)"
        i.pop("_stmt", None)
    return issues


def ddl_check_idempotency(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres",
                          strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    migs = _load(sql_path, sql_content, dialect)
    issues: list[dict] = []
    for m in migs:
        issues.extend(check_idempotency(m))
    score = _risk_score(issues)
    summary = {"headline": _headline("Idempotency", issues, score), "score": score, **_summary_common(migs)}
    data = {"non_idempotent_count": sum(1 for i in issues if i["code"] != "DDL_IRREVERSIBLE_CHANGE"),
            "irreversible_count": sum(1 for i in issues if i["code"] == "DDL_IRREVERSIBLE_CHANGE")}
    return envelope(T_IDEMP, issues, summary, data, _next_action(issues, "All statements are idempotent or safely reversible."), verbose, max_issues, strict)


# ---------------------------------------------------------------- safe rewrite plan

def _q(name: str | None) -> str:
    return _safe_ident(name)


def _guard_steps(d: str) -> list[tuple[str, str, str]]:
    if d == "postgres":
        return [("guard", "SET lock_timeout = '2s';", "Fail fast instead of queueing behind long transactions."),
                ("guard", "SET statement_timeout = '30s';", "Optional cap for steps that scan or rewrite data; raise it for long backfills run in batches.")]
    if d == "mysql":
        return [("guard", "SET SESSION lock_wait_timeout = 5;", "Fail fast on metadata lock waits.")]
    return [("guard", "PRAGMA busy_timeout = 5000;", "Wait briefly instead of failing immediately on a busy database."),
            ("guard", "PRAGMA foreign_keys = OFF;", "Only for table rebuilds; must run OUTSIDE a transaction (inside BEGIN it is silently ignored). Restore with PRAGMA foreign_key_check; PRAGMA foreign_keys = ON; afterwards.")]


def _paren_group_after(toks: list[Tok], start: int) -> str:
    j = start
    while j < len(toks) and not (toks[j].kind == "punct" and toks[j].text == "("):
        if toks[j].kind == "punct" and toks[j].text == ";":
            return ""
        j += 1
    if j >= len(toks):
        return ""
    depth0 = toks[j].depth
    out = []
    j += 1
    while j < len(toks) and not (toks[j].kind == "punct" and toks[j].text == ")" and toks[j].depth == depth0):
        out.append(toks[j])
        j += 1
    return render_masked(out)


def concurrent_index_sql(s: Stmt) -> str:
    """Rewrite CREATE [UNIQUE] INDEX ... to CONCURRENTLY IF NOT EXISTS, preserving USING/INCLUDE/WHERE etc.
    Literals are masked."""
    toks = list(s.tokens)
    out: list[Tok] = []
    inserted = False
    has_ine = has_seq(toks, "IF", "NOT", "EXISTS")
    i = 0
    while i < len(toks):
        t = toks[i]
        out.append(t)
        if not inserted and t.kind == "word" and t.up == "INDEX":
            line = t.line
            out.append(Tok("word", "CONCURRENTLY", line))
            if not has_ine:
                out.extend([Tok("word", "IF", line), Tok("word", "NOT", line), Tok("word", "EXISTS", line)])
            inserted = True
        i += 1
    return render_masked(out) + ";"


def _index_cols(s: Stmt) -> str:
    for i, t in enumerate(s.tokens):
        if t.kind == "word" and t.up == "ON":
            return _paren_group_after(s.tokens, i + 1) or "<columns>"
    return "<columns>"


def _constraint_cols(a: Action) -> str:
    return _paren_group_after(a.tokens, 0) or "<columns>"


def _fk_target(a: Action) -> str:
    toks = a.tokens
    for i, t in enumerate(toks):
        if t.kind == "word" and t.up == "REFERENCES":
            name, j = read_qname(toks, i + 1)
            cols = _paren_group_after(toks, j) if j < len(toks) and toks[j].kind == "punct" and toks[j].text == "(" else ""
            return _safe_ident(name) + (f"({cols})" if cols else "")
    return "<referenced_table>"


def _check_expr(a: Action) -> str:
    toks = a.tokens
    for i, t in enumerate(toks):
        if t.kind == "word" and t.up == "CHECK":
            return _paren_group_after(toks, i + 1) or "<expression>"
    return "<expression>"


def plan_rewrite(m: Migration) -> tuple[list[dict], list[dict]]:
    plans: list[dict] = []
    issues: list[dict] = []
    f = m.name
    d = m.dialect
    schema = Schema()
    tx = _tx_flags(m)

    created_so_far: set[str] = set()

    def add(s: Stmt, title: str, steps: list[tuple[str, str, str, bool]], reason: str, sev: str = "MEDIUM") -> None:
        if s.extra.get("down"):
            sev = "INFO"
            reason += " (in down/rollback section)"
        elif _nt(s.table) in created_so_far or _nt(s.table) in m.temp_tables:
            sev = "INFO"
            reason += " (table created in this migration or temporary: empty table, no concurrent traffic)"
        st = []
        allsteps = [(p, sql, note, True) for p, sql, note in _guard_steps(d)] + steps
        long_running = any("CONCURRENTLY" in x[1] or "VALIDATE CONSTRAINT" in x[1] for x in steps)
        stage = {"guard": 1, "expand": 1, "migrate": 2, "contract": 3}
        for i, (phase, sql, note, transactional) in enumerate(allsteps, 1):
            if phase == "guard" and long_running and sql.startswith("SET statement_timeout"):
                sql = "SET statement_timeout = 0;"
                note = "Disabled: CONCURRENTLY / VALIDATE steps can run long on large tables and must not be cut off (a cancelled concurrent build leaves an INVALID index)."
            st.append({"step": i, "phase": phase, "deploy_stage": stage.get(phase, 1), "sql": sql, "note": note, "transactional": transactional,
                       "requires_separate_deploy": phase == "contract"})
        plans.append({"plan": len(plans) + 1, "file": f, "stmt": s.index, "line": s.line, "location": s.loc(f), "title": title,
                      "reason": reason, "recommended_for_severity": sev, "original_masked": render_masked(s.tokens)[:400], "steps": st})
        # The plan tool reports advice, not risk: the issue is informational-grade (LOW/INFO) and the
        # risk level of the original statement is carried separately in recommended_for_severity.
        issues.append(issue("DDL_REWRITE_AVAILABLE", "INFO" if sev == "INFO" else "LOW", s.loc(f), f"{title}: {reason}.", "Apply the generated expand-contract steps instead of the original statement.",
                            recommended_for_severity=sev))

    for s in m.stmts:
        k = s.kind
        t = _q(s.table)
        short = t.split(".")[-1]
        if k == "CREATE_INDEX" and not s.concurrently:
            cols = _index_cols(s)
            nm = _q(s.name)
            uniq = "UNIQUE " if s.extra.get("unique") else ""
            if d == "postgres":
                add(s, "CREATE INDEX without CONCURRENTLY", [
                    ("expand", concurrent_index_sql(s), "SHARE UPDATE EXCLUSIVE lock: reads and writes continue. Must run outside a transaction block. USING / INCLUDE / WHERE clauses are preserved; literals are masked.", False),
                    ("migrate", f"SELECT indisvalid FROM pg_index WHERE indexrelid = '{nm}'::regclass;", "If indisvalid is false the concurrent build failed: DROP INDEX CONCURRENTLY and retry.", True),
                ], "blocks writes for the duration of the index build", "HIGH")
            elif d == "mysql":
                add(s, "CREATE INDEX", [
                    ("expand", f"ALTER TABLE {t} ADD {uniq}INDEX {nm} ({cols}), ALGORITHM=INPLACE, LOCK=NONE;", "Online index build in InnoDB.", False),
                ], "make online DDL options explicit", "LOW")
        elif k == "CREATE_INDEX" and s.concurrently and tx.get(s.index):
            add(s, "CREATE INDEX CONCURRENTLY inside a transaction", [
                ("expand", "-- move this statement outside BEGIN ... COMMIT (Alembic: op.get_context().autocommit_block())", "CONCURRENTLY cannot run inside a transaction block.", False),
                ("expand", render_masked(s.tokens) + ";", "Run it as its own statement.", False),
            ], "fails inside BEGIN ... COMMIT", "HIGH")
        elif k == "DROP_INDEX" and d == "postgres" and not s.concurrently:
            add(s, "DROP INDEX without CONCURRENTLY", [
                ("contract", f"DROP INDEX CONCURRENTLY IF EXISTS {_q(s.name)};", "Avoids ACCESS EXCLUSIVE lock; must run outside a transaction block.", False),
            ], "takes an ACCESS EXCLUSIVE lock", "LOW")
        elif k == "ALTER_TABLE":
            for a in s.actions:
                c = _q(a.column)
                typ = (a.type or "<type>") + _mods(a.mods)
                if a.kind == "ADD_COLUMN" and a.not_null and not a.has_default:
                    if d == "postgres":
                        cn = f"{short}_{c}_not_null"
                        add(s, "ADD COLUMN NOT NULL without DEFAULT", [
                            ("expand", f"ALTER TABLE {t} ADD COLUMN IF NOT EXISTS {c} {typ};", "Nullable column: brief ACCESS EXCLUSIVE lock, metadata only.", True),
                            ("migrate", f"UPDATE {t} SET {c} = <backfill_value> WHERE {c} IS NULL AND <batch_predicate>;", "Backfill in small batches, committing between batches.", True),
                            ("migrate", f"ALTER TABLE {t} ADD CONSTRAINT {cn} CHECK ({c} IS NOT NULL) NOT VALID;", "Brief lock; existing rows not scanned.", True),
                            ("migrate", f"ALTER TABLE {t} VALIDATE CONSTRAINT {cn};", "SHARE UPDATE EXCLUSIVE: scans without blocking reads/writes.", True),
                            ("contract", f"ALTER TABLE {t} ALTER COLUMN {c} SET NOT NULL;", "PostgreSQL 12+ uses the validated CHECK to skip the scan.", True),
                            ("contract", f"ALTER TABLE {t} DROP CONSTRAINT {cn};", "Remove the redundant CHECK.", True),
                        ], "fails on non-empty tables", "HIGH")
                    else:
                        last = (f"ALTER TABLE {t} MODIFY COLUMN {c} {typ} NOT NULL, ALGORITHM=INPLACE, LOCK=NONE;" if d == "mysql"
                                else f"-- SQLite: rebuild the table with {c} {typ} NOT NULL")
                        add(s, "ADD COLUMN NOT NULL without DEFAULT", [
                            ("expand", f"ALTER TABLE {t} ADD COLUMN {c} {typ} NULL;", "Add as nullable first.", False),
                            ("migrate", f"UPDATE {t} SET {c} = <backfill_value> WHERE {c} IS NULL;", "Backfill in batches.", True),
                            ("contract", last, "Enforce NOT NULL after backfill.", False),
                        ], "fails on non-empty tables", "HIGH")
                elif a.kind == "ADD_COLUMN" and a.has_default and a.default_volatile:
                    add(s, "ADD COLUMN with volatile DEFAULT", [
                        ("expand", f"ALTER TABLE {t} ADD COLUMN {c} {typ};", "Without default: metadata only.", True),
                        ("migrate", f"UPDATE {t} SET {c} = <volatile_expression> WHERE {c} IS NULL AND <batch_predicate>;", "Evaluate the volatile default per batch.", True),
                        ("contract", f"ALTER TABLE {t} ALTER COLUMN {c} SET DEFAULT <volatile_expression>;", "Future rows get the default.", True),
                    ], "rewrites the whole table under ACCESS EXCLUSIVE", "HIGH")
                elif a.kind == "ADD_CONSTRAINT" and a.constraint_type in ("FOREIGN KEY", "CHECK") and not a.not_valid and d == "postgres":
                    nm = _q(a.name) if a.name else f"{short}_{a.constraint_type.split()[0].lower()}"
                    body = (f"FOREIGN KEY ({_constraint_cols(a)}) REFERENCES {_fk_target(a)}" if a.constraint_type == "FOREIGN KEY"
                            else f"CHECK ({_check_expr(a)})")
                    add(s, f"ADD {a.constraint_type} without NOT VALID", [
                        ("expand", f"ALTER TABLE {t} ADD CONSTRAINT {nm} {body} NOT VALID;", "Brief lock; existing rows are not validated.", True),
                        ("migrate", f"ALTER TABLE {t} VALIDATE CONSTRAINT {nm};", "SHARE UPDATE EXCLUSIVE: validates without blocking reads/writes.", True),
                    ], "validates all rows while holding a strong lock", "MEDIUM")
                elif a.kind == "SET_NOT_NULL" and d == "postgres" and schema.nn_checks.get((_nt(s.table), a.column or "")) is True:
                    pass  # already backed by a validated CHECK (col IS NOT NULL): no rewrite needed
                elif a.kind == "SET_NOT_NULL" and d == "postgres":
                    cn = f"{short}_{c}_not_null"
                    add(s, "SET NOT NULL", [
                        ("expand", f"ALTER TABLE {t} ADD CONSTRAINT {cn} CHECK ({c} IS NOT NULL) NOT VALID;", "Brief lock.", True),
                        ("migrate", f"ALTER TABLE {t} VALIDATE CONSTRAINT {cn};", "Scans without blocking reads/writes; fails if NULLs exist.", True),
                        ("contract", f"ALTER TABLE {t} ALTER COLUMN {c} SET NOT NULL;", "PostgreSQL 12+: scan skipped because of the validated CHECK.", True),
                        ("contract", f"ALTER TABLE {t} DROP CONSTRAINT {cn};", "Remove the redundant CHECK.", True),
                    ], "full table scan under ACCESS EXCLUSIVE", "MEDIUM")
                elif a.kind in ("ALTER_TYPE", "MODIFY_COLUMN", "CHANGE_COLUMN"):
                    newc = _q(a.name) if a.kind == "CHANGE_COLUMN" and a.name else c
                    old = schema.col(s.table, a.column)
                    ch = type_change(old[0] if old else None, old[1] if old else [], a.type or "", a.mods)
                    if d == "postgres":
                        add(s, "ALTER COLUMN TYPE", [
                            ("expand", f"ALTER TABLE {t} ADD COLUMN {c}_new {typ};", "New column alongside the old one.", True),
                            ("expand", f"CREATE FUNCTION {short}_{c}_sync() RETURNS trigger AS $$ BEGIN NEW.{c}_new := NEW.{c}::{typ}; RETURN NEW; END $$ LANGUAGE plpgsql;", "Keep both columns in sync (adjust the cast).", True),
                            ("expand", f"CREATE TRIGGER {short}_{c}_sync BEFORE INSERT OR UPDATE ON {t} FOR EACH ROW EXECUTE FUNCTION {short}_{c}_sync();", "Dual-write trigger.", True),
                            ("migrate", f"UPDATE {t} SET {c}_new = {c}::{typ} WHERE {c}_new IS NULL AND <batch_predicate>;", "Backfill in batches." + (" Narrowing: verify all values fit first." if ch == "narrowing" else ""), True),
                            ("contract", f"ALTER TABLE {t} RENAME COLUMN {c} TO {c}_old;", "Swap names in one short transaction with the next step.", True),
                            ("contract", f"ALTER TABLE {t} RENAME COLUMN {c}_new TO {c};", "Application now uses the new type.", True),
                            ("contract", f"DROP TRIGGER {short}_{c}_sync ON {t};", "After the old application version is gone.", True),
                            ("contract", f"ALTER TABLE {t} DROP COLUMN {c}_old;", "Final cleanup in a later release.", True),
                        ], "rewrites the table under ACCESS EXCLUSIVE" + (" and narrows the type" if ch == "narrowing" else ""), "HIGH" if ch == "narrowing" else "MEDIUM")
                    elif d == "mysql":
                        add(s, "MODIFY/CHANGE COLUMN", [
                            ("expand", f"-- online schema change: gh-ost or pt-online-schema-change for: ALTER TABLE {t} {a.kind.split('_')[0]} COLUMN {c}{(' ' + newc) if newc != c else ''} {typ};", "MySQL cannot change a column type with ALGORITHM=INPLACE (COPY rebuild blocks writes); use an online schema change tool or expand-contract. Keep sql_mode STRICT so out-of-range values raise errors instead of being truncated silently, and restate the column's existing DEFAULT, NOT NULL and COMMENT in the MODIFY/CHANGE definition because MySQL replaces the whole column definition.", False),
                        ], "may rebuild the table", "MEDIUM")
                    else:
                        add(s, "Column type/constraint change (SQLite)", [
                            ("expand", f"CREATE TABLE {short}_new (... new definition ...);", "SQLite requires the 12-step table rebuild.", True),
                            ("migrate", f"INSERT INTO {short}_new SELECT ... FROM {t};", "Copy data with the conversion.", True),
                            ("contract", f"DROP TABLE {t}; ALTER TABLE {short}_new RENAME TO {short};", "Swap tables; recreate indexes/triggers/views.", True),
                        ], "SQLite cannot change a column type in place", "MEDIUM")
                elif a.kind == "DROP_COLUMN":
                    add(s, "DROP COLUMN", [
                        ("expand", f"-- deploy application code that no longer reads or writes {t}.{c}", "Contract phase starts only after all readers/writers are gone.", False),
                        ("migrate", f"-- back up: CREATE TABLE {short}_{c}_backup AS SELECT <primary_key>, {c} FROM {t};", "Keep data for rollback.", True),
                        ("contract", f"ALTER TABLE {t} DROP COLUMN {c};", "Brief ACCESS EXCLUSIVE lock; set lock_timeout.", True),
                    ], "permanently deletes data and breaks old code", "HIGH")
                elif a.kind in ("RENAME_COLUMN", "RENAME_TABLE"):
                    add(s, a.kind.replace("_", " ").title(), [
                        ("expand", "-- add the new name alongside the old (new column + dual-write trigger, or compatibility view)", "Expand.", True),
                        ("migrate", "-- backfill and switch readers to the new name", "Migrate.", True),
                        ("contract", "-- remove the old name after all clients migrated", "Contract.", True),
                    ], "breaks clients using the old name", "MEDIUM")
        elif k == "DROP_TABLE":
            add(s, "DROP TABLE", [
                ("expand", f"ALTER TABLE {t} RENAME TO {short}_dropped_quarantine;", "Hide the table but keep data recoverable.", True),
                ("migrate", "-- observe for one release cycle; restore by renaming back if something breaks", "Observation window.", False),
                ("contract", f"-- back up, then: DROP TABLE {short}_dropped_quarantine;", "Final removal.", True),
            ], "permanently deletes the table and its data", "HIGH")
        elif k in ("DELETE", "UPDATE") and (not s.has_where or s.where_always_true):
            stmt_sql = (f"DELETE FROM {t} WHERE <selective_predicate> AND <batch_predicate>;" if k == "DELETE"
                        else f"UPDATE {t} SET <assignments> WHERE <selective_predicate> AND <batch_predicate>;")
            add(s, f"{k} without selective WHERE", [
                ("migrate", stmt_sql, "Process in bounded batches to limit row locks and replication lag.", True),
            ], "affects every row in one statement", "HIGH")
        if s.kind == "CREATE_TABLE" and s.table:
            created_so_far.add(_nt(s.table))
        schema.apply(s)
    return plans, issues


def ddl_plan_safe_rewrite(sql_path: str | None = None, sql_content: str | None = None, dialect: str = "postgres",
                          verbose: bool = False, max_issues: int | None = None) -> dict:
    lim = _limit(verbose, max_issues)
    migs = _load(sql_path, sql_content, dialect)
    plans: list[dict] = []
    issues: list[dict] = []
    for m in migs:
        p, i = plan_rewrite(m)
        plans.extend(p)
        issues.extend(i)
    for n, p in enumerate(plans, 1):
        p["plan"] = n
    summary = {"headline": f"Safe rewrite plan: {len(plans)} statement(s) can be rewritten with expand-contract steps.",
               "plan_count": len(plans), **_summary_common(migs)}
    data = {"plans": plans[:lim], "data_truncated": len(plans) > lim,
            "notes": ["Generated SQL is a template: replace <placeholders> and verify on staging.",
                      "Literals from the input are masked; re-insert real default/backfill values yourself.",
                      "CREATE/DROP INDEX CONCURRENTLY must run outside a transaction block."]}
    na = "Review each plan, fill placeholders, test on staging, then apply." if plans else "No statements needing a safer rewrite were found."
    return envelope(T_PLAN, issues, summary, data, na, verbose, max_issues, False, status_override="WARN" if plans else "PASS")


# ---------------------------------------------------------------- evolution diff

_SEV_LEVEL = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_BREAKING_CODES = {"DDL_DROP_TABLE", "DDL_DROP_COLUMN", "DDL_TRUNCATE", "DDL_TYPE_NARROWING", "DDL_ADD_NOT_NULL_NO_DEFAULT",
                   "DDL_RENAME", "DDL_UNFILTERED_DML", "DDL_DROP_DATABASE_OR_SCHEMA", "DDL_SET_NOT_NULL"}


def _fingerprint(i: dict) -> tuple:
    return (i["code"], i["severity"], i["message"])


_SNAPSHOT_SAFE_ALTER = {"ADD_CONSTRAINT", "VALIDATE_CONSTRAINT", "SET_DEFAULT", "DROP_DEFAULT", "OTHER"}


def _is_snapshot(m: Migration) -> bool:
    """A baseline is a schema snapshot if it only defines objects: CREATE statements plus
    non-destructive ALTER TABLE additions (e.g. pg_dump ADD CONSTRAINT ... PRIMARY KEY)."""
    if not m.stmts or not any(s.kind == "CREATE_TABLE" for s in m.stmts):
        return False
    created = {_nt(s.table) for s in m.stmts if s.kind == "CREATE_TABLE" and s.table}
    for s in m.stmts:
        if s.kind.startswith("CREATE_") or s.kind in ("COMMENT", "SET", "BEGIN", "COMMIT", "OTHER", "ALTER_SEQUENCE", "ALTER_TYPE", "ALTER_SCHEMA", "ALTER_INDEX", "ALTER_VIEW"):
            continue
        if s.kind == "ALTER_TABLE":
            if _nt(s.table) not in created:
                return False
            if any(a.kind not in _SNAPSHOT_SAFE_ALTER for a in s.actions):
                return False
            continue
        return False
    return True


def _all_findings(m: Migration, base_schema: "Schema | None" = None) -> list[dict]:
    out = list(audit_migration(m, base_schema))
    li, _ = check_locks(m, base_schema)
    out += li
    out += [i for i in check_idempotency(m) if i["code"] == "DDL_IRREVERSIBLE_CHANGE"]
    return out


def _changes_of(m: Migration) -> list[dict]:
    out: list[dict] = []
    for s in m.stmts:
        k = s.kind
        t = _safe_ident(s.table)
        if k == "CREATE_TABLE":
            out.append({"stmt": s.index, "line": s.line, "change": "CREATE_TABLE", "table": t, "compatibility": "additive"})
        elif k == "CREATE_INDEX":
            out.append({"stmt": s.index, "line": s.line, "change": "CREATE_INDEX", "table": t, "compatibility": "additive"})
        elif k in ("DROP_TABLE", "TRUNCATE"):
            out.append({"stmt": s.index, "line": s.line, "change": k, "table": t, "compatibility": "breaking"})
        elif k in ("DROP_DATABASE", "DROP_SCHEMA"):
            out.append({"stmt": s.index, "line": s.line, "change": k, "table": t, "compatibility": "breaking"})
        elif k == "ALTER_TABLE":
            for a in s.actions:
                if a.kind in ("ALGORITHM", "LOCK"):
                    continue
                comp = "neutral"
                if a.kind in ("DROP_COLUMN", "RENAME_COLUMN", "RENAME_TABLE", "DROP_CONSTRAINT"):
                    comp = "breaking"
                elif a.kind == "ADD_COLUMN":
                    comp = "breaking" if (a.not_null and not a.has_default) else "additive"
                elif a.kind in ("ALTER_TYPE", "MODIFY_COLUMN", "CHANGE_COLUMN", "SET_NOT_NULL"):
                    comp = "breaking"
                elif a.kind == "ADD_CONSTRAINT":
                    comp = "breaking" if a.constraint_type in ("CHECK", "FOREIGN KEY", "UNIQUE", "PRIMARY KEY") else "neutral"
                out.append({"stmt": s.index, "line": s.line, "change": a.kind, "table": t,
                            "column": _safe_ident(a.column) if a.column else None, "compatibility": comp})
        elif k in ("DELETE", "UPDATE") and (not s.has_where or s.where_always_true):
            out.append({"stmt": s.index, "line": s.line, "change": k + "_ALL_ROWS", "table": t, "compatibility": "breaking"})
    return out


def _compat_issues(base: Schema, m: Migration) -> list[dict]:
    """Check head changes against the baseline schema snapshot."""
    issues: list[dict] = []
    if not base.tables:
        return issues
    cur = Schema()
    cur.tables = {t: dict(c) for t, c in base.tables.items()}
    preexisting = set(base.tables)
    f = m.name
    for s in m.stmts:
        loc = s.loc(f)
        t = _safe_ident(s.table)
        if s.kind in ("DROP_TABLE", "TRUNCATE") and s.table and (_nt(s.table) not in cur.tables) and not s.if_exists:
            issues.append(issue("DDL_TARGET_MISSING_IN_BASE", "MEDIUM", loc, f"{s.kind.replace('_', ' ')} targets table '{t}' which is not in the baseline schema.",
                                "Check the table name or the baseline; the statement will fail unless IF EXISTS is used."))
        elif s.kind == "CREATE_TABLE" and _nt(s.table) in cur.tables and not s.if_not_exists:
            issues.append(issue("DDL_TABLE_ALREADY_IN_BASE", "MEDIUM", loc, f"CREATE TABLE '{t}' but the table already exists in the baseline schema.",
                                "Use IF NOT EXISTS or remove the duplicate creation."))
        elif s.kind == "ALTER_TABLE":
            if s.table and (_nt(s.table) not in cur.tables) and not s.if_exists:
                issues.append(issue("DDL_TARGET_MISSING_IN_BASE", "MEDIUM", loc, f"ALTER TABLE targets table '{t}' which is not in the baseline schema.",
                                    "Check the table name or the baseline."))
            else:
                cols = cur.tables.get(_nt(s.table), {})
                for a in s.actions:
                    c = _safe_ident(a.column)
                    if a.kind == "ADD_COLUMN" and a.column in cols and not a.if_exists:
                        issues.append(issue("DDL_COLUMN_ALREADY_IN_BASE", "MEDIUM", loc, f"ADD COLUMN '{c}' but '{t}' already has this column in the baseline.", "Use IF NOT EXISTS or skip."))
                    elif a.kind in ("DROP_COLUMN", "ALTER_TYPE", "SET_NOT_NULL", "RENAME_COLUMN", "MODIFY_COLUMN", "CHANGE_COLUMN") and a.column and cols and a.column not in cols and not a.if_exists:
                        issues.append(issue("DDL_COLUMN_MISSING_IN_BASE", "MEDIUM", loc, f"{a.kind} references column '{c}' which is not in baseline table '{t}'.",
                                            "Check the column name or baseline."))
        if s.kind == "CREATE_TABLE" and _nt(s.table) in preexisting:
            # table already exists in the baseline: the CREATE fails, keep baseline columns for later checks
            cur.tables[_nt(s.table)] = dict(base.tables[_nt(s.table)])
            continue
        cur.apply(s)
    return issues


def ddl_diff_evolution(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None,
                       head_content: str | None = None, dialect: str = "postgres", verbose: bool = False,
                       max_issues: int | None = None) -> dict:
    lim = _limit(verbose, max_issues)
    if base_path is None and base_content is None:
        raise InputError("DDLG_INPUT_INVALID", "Provide base_path or base_content (the baseline schema or previous migration).")
    if head_path is None and head_content is None:
        raise InputError("DDLG_INPUT_INVALID", "Provide head_path or head_content (the new migration).")
    bm = _load(base_path, base_content, dialect, "base", allow_dir=False)[0]
    hm = _load(head_path, head_content, dialect, "head", allow_dir=False)[0]
    base_schema = _schema_of([bm])
    head_creates = {s.table for s in hm.stmts if s.kind == "CREATE_TABLE" and s.table}
    snapshot = _is_snapshot(bm)
    b_issues = [] if snapshot else _all_findings(bm)
    h_issues = _all_findings(hm, base_schema if snapshot else None)
    compat = _compat_issues(base_schema, hm) if snapshot else []
    b_score, h_score = _risk_score(b_issues), _risk_score(h_issues + compat)

    b_cnt = Counter(_fingerprint(i) for i in b_issues)
    new_issues: list[dict] = []
    for i in h_issues:
        k = _fingerprint(i)
        if b_cnt.get(k, 0) > 0:
            b_cnt[k] -= 1
        else:
            new_issues.append(i)
    h_cnt = Counter(_fingerprint(i) for i in h_issues)
    resolved: list[dict] = []
    for i in b_issues:
        k = _fingerprint(i)
        if h_cnt.get(k, 0) > 0:
            h_cnt[k] -= 1
        else:
            resolved.append(i)

    changes = _changes_of(hm)
    breaking = [c for c in changes if c["compatibility"] == "breaking"]
    additive = [c for c in changes if c["compatibility"] == "additive"]
    compatibility = "breaking" if breaking else ("additive" if additive and all(c["compatibility"] in ("additive", "neutral") for c in changes) else "neutral")

    new_serious = [i for i in new_issues if i["severity"] in FAIL_SEVERITIES]
    b_max = max((_SEV_LEVEL[i["severity"]] for i in b_issues), default=0)
    h_max = max((_SEV_LEVEL[i["severity"]] for i in h_issues + compat), default=0)
    new_weight = sum(_WEIGHT.get(i["severity"], 0) for i in new_issues + compat)
    res_weight = sum(_WEIGHT.get(i["severity"], 0) for i in resolved)
    delta = h_score - b_score
    hard = bool(new_serious) or h_max > b_max
    if hard or new_weight > res_weight or delta < 0:
        verdict = "INCREASED"
    elif res_weight > new_weight or delta > 0:
        verdict = "DECREASED"
    else:
        verdict = "UNCHANGED"

    out_issues: list[dict] = [dict(i, change="new") for i in new_issues]
    out_issues += [dict(i, change="new") for i in compat]
    out_issues += [dict(i, change="resolved", previous_severity=i["severity"], severity="INFO") for i in resolved]
    status = "FAIL" if verdict == "INCREASED" and hard else ("WARN" if verdict == "INCREASED" or compat else "PASS")
    summary = {
        "headline": f"Evolution risk {verdict}: score {b_score} -> {h_score} ({'+' if delta > 0 else ''}{delta}); {len(new_issues)} new, {len(resolved)} resolved finding(s); compatibility {compatibility}.",
        "verdict": verdict, "compatibility": compatibility, "base_score": b_score, "head_score": h_score, "score_delta": delta,
        "new_findings": len(new_issues), "resolved_findings": len(resolved), "new_critical_or_high": len(new_serious),
        "breaking_changes": len(breaking), "additive_changes": len(additive),
        "baseline_tables": len(base_schema.tables), "baseline_kind": "schema_snapshot" if snapshot else "migration", "base_file": bm.name, "head_file": hm.name,
        "dialects": sorted({bm.dialect, hm.dialect}),
    }
    data = {"changes": changes[:lim], "breaking": breaking[:lim], "additive": additive[:lim],
            "new_findings": new_issues[:lim], "resolved_findings": resolved[:lim], "baseline_compatibility": compat[:lim],
            "baseline_tables": sorted(base_schema.tables)[:lim],
            "data_truncated": any(len(x) > lim for x in (changes, new_issues, resolved, compat))}
    na = {"INCREASED": "Review new findings and breaking changes; use ddl_plan_safe_rewrite for safer steps before merging.",
          "DECREASED": "Risk decreased; no action required.",
          "UNCHANGED": "No risk change detected."}[verdict]
    return envelope(T_DIFF, out_issues, summary, data, na, verbose, max_issues, False, status_override=status)


TOOLS = {
    T_AUDIT: ddl_audit_migration,
    T_LOCKS: ddl_check_locks,
    T_IDEMP: ddl_check_idempotency,
    T_PLAN: ddl_plan_safe_rewrite,
    T_DIFF: ddl_diff_evolution,
}
