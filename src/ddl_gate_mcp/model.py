"""Statement classification and schema model for migration SQL (pure static analysis)."""

from __future__ import annotations

import re

from dataclasses import dataclass, field

from .tokenizer import Statement, Tok

# ------------------------------------------------------------------ helpers


def is_punct(t: Tok, s: str) -> bool:
    return t.kind == "punct" and t.text == s


def word(t: Tok | None, *ws: str) -> bool:
    return t is not None and t.kind == "word" and t.up in ws


def top_level_split(toks: list[Tok], sep: str = ",") -> list[list[Tok]]:
    out: list[list[Tok]] = [[]]
    base = toks[0].depth if toks else 0
    depth = 0
    for t in toks:
        if is_punct(t, "("):
            depth += 1
        elif is_punct(t, ")"):
            depth -= 1
        if is_punct(t, sep) and depth == 0:
            out.append([])
            continue
        out[-1].append(t)
    return [g for g in out if g]


def _comma_names(toks: list[Tok], j: int) -> list[str]:
    """Names following a comma list: DROP TABLE a, b, c / TRUNCATE a, b."""
    out: list[str] = []
    while j < len(toks) and is_punct(toks[j], ","):
        n, j2 = read_qname(toks, j + 1)
        if n is None:
            break
        out.append(n)
        j = j2
        if len(out) > 500:
            break
    return out


def read_qname(toks: list[Tok], i: int) -> tuple[str | None, int]:
    """Read [schema.]name starting at i. Returns (normalized 'schema.name' or 'name', next index)."""
    if i >= len(toks):
        return None, i
    first = toks[i].ident()
    if first is None:
        return None, i
    parts = [first]
    i += 1
    while i + 1 < len(toks) and is_punct(toks[i], ".") and toks[i + 1].ident() is not None:
        parts.append(toks[i + 1].ident() or "")
        i += 2
    return ".".join(parts), i


def find_word_top(toks: list[Tok], *ws: str, start: int = 0) -> int:
    for i in range(start, len(toks)):
        t = toks[i]
        if t.depth == (toks[0].depth if toks else 0) and t.kind == "word" and t.up in ws:
            return i
    return -1


def has_seq(toks: list[Tok], *ws: str) -> bool:
    ups = [t.up if t.kind == "word" else None for t in toks]
    for i in range(len(ups) - len(ws) + 1):
        if tuple(ups[i:i + len(ws)]) == ws:
            return True
    return False


def find_seq(toks: list[Tok], *ws: str, start: int = 0) -> int:
    ups = [t.up if t.kind == "word" else None for t in toks]
    for i in range(start, len(ups) - len(ws) + 1):
        if tuple(ups[i:i + len(ws)]) == ws:
            return i
    return -1


def has_if_exists(toks: list[Tok]) -> bool:
    return has_seq(toks, "IF", "EXISTS")


def has_if_not_exists(toks: list[Tok]) -> bool:
    return has_seq(toks, "IF", "NOT", "EXISTS")


def skip_if_not_exists(toks: list[Tok], i: int) -> int:
    if i + 2 < len(toks) and word(toks[i], "IF") and word(toks[i + 1], "NOT") and word(toks[i + 2], "EXISTS"):
        return i + 3
    return i


_TYPE_WORDS = {
    "varchar", "char", "character", "nvarchar", "nchar", "numeric", "decimal", "dec", "bit", "varbit", "timestamp",
    "timestamptz", "time", "timetz", "float", "double", "real", "interval", "binary", "varbinary", "datetime",
    "int", "integer", "bigint", "smallint", "tinyint", "mediumint", "varying", "precision", "zone", "national",
}
_VALUE_CTX_WORDS = {"VALUES", "VALUE", "IN", "LIKE", "ILIKE", "DEFAULT", "PASSWORD", "THEN", "ELSE", "BY", "IS", "SET"}
_VALUE_CTX_OPS = {"=", "<>", "!=", "<", ">", "<=", ">=", "||"}


def _ident_like(v: str) -> bool:
    return bool(re.fullmatch(r"[\w$ ]{1,128}", v or ""))


def render_masked(toks: list[Tok]) -> str:
    """Render tokens back to SQL with every literal replaced by a placeholder.

    Numbers are kept only as type modifiers (varchar(255), numeric(10, 2)); quoted identifiers are
    kept only when they look like identifiers and are not in a value context."""
    out: list[str] = []
    prev: Tok | None = None
    paren_is_type: list[bool] = []
    values_ctx = False
    depth_at_values = -1
    in_stack: list[int] = []
    ddl_ctx = bool(toks) and toks[0].kind == "word" and toks[0].up in ("CREATE", "ALTER")
    depth = 0
    for idx, t in enumerate(toks):
        if t.kind == "punct" and t.text == "(":
            is_type = ddl_ctx and prev is not None and prev.kind == "word" and prev.text.lower() in _TYPE_WORDS
            if prev is not None and prev.kind == "word" and prev.up == "IN":
                in_stack.append(depth)
            paren_is_type.append(is_type)
            depth += 1
        elif t.kind == "punct" and t.text == ")":
            if paren_is_type:
                paren_is_type.pop()
            depth = max(0, depth - 1)
            if values_ctx and depth < depth_at_values:
                values_ctx = False
            while in_stack and in_stack[-1] >= depth:
                in_stack.pop()
        if t.kind == "word" and t.up == "VALUES":
            values_ctx = True
            depth_at_values = depth
        elif t.kind == "punct" and t.text == ";":
            values_ctx = False
        if t.kind == "string":
            txt = "'<literal>'"
        elif t.kind == "dollar":
            txt = "$$<body>$$"
        elif t.kind == "number":
            structural = (prev is not None and prev.kind == "punct" and prev.text in "(," and bool(paren_is_type) and paren_is_type[-1])
            txt = t.text if structural else "<num>"
        elif t.kind == "qident":
            value_ctx = values_ctx or bool(in_stack) or (prev is not None and ((prev.kind == "op" and prev.text in _VALUE_CTX_OPS) or (prev.kind == "word" and prev.up in _VALUE_CTX_WORDS)))
            if t.text.startswith('"') and (value_ctx or not _ident_like(t.value)):
                txt = "'<literal>'"
            else:
                txt = t.text
        elif t.kind == "meta":
            txt = t.text.split()[0][:16] + (" ..." if len(t.text.split()) > 1 else "")
        else:
            txt = t.text
        if out and not (t.kind == "punct" and t.text in ",);.") and not (prev is not None and prev.kind == "punct" and prev.text in "(.") and not (prev is not None and prev.kind == "op" and prev.text in ("::",)) and not (t.kind == "punct" and t.text == "(") and not (t.kind == "op" and t.text == "::"):
            out.append(" ")
        out.append(txt)
        prev = t
    return "".join(out)


# ------------------------------------------------------------------ column types

_TYPE_STOP = {"NOT", "NULL", "DEFAULT", "PRIMARY", "UNIQUE", "REFERENCES", "CHECK", "COLLATE", "GENERATED",
              "CONSTRAINT", "AUTO_INCREMENT", "AUTOINCREMENT", "COMMENT", "ON", "AS", "UNSIGNED", "ZEROFILL"}


def parse_type(toks: list[Tok], i: int) -> tuple[str, list[int], int]:
    """Parse a column type starting at i. Returns (normalized type name, numeric modifiers, next index)."""
    parts: list[str] = []
    while i < len(toks) and toks[i].kind == "word" and toks[i].up not in _TYPE_STOP:
        parts.append(toks[i].text.lower())
        i += 1
        if i < len(toks) and is_punct(toks[i], ".") and i + 1 < len(toks) and toks[i + 1].kind == "word":
            parts.append(".")
            i += 1
            continue
        if parts and parts[-1] in ("double", "character", "bit", "timestamp", "time", "national", "nchar", "nvarchar", "long", "interval") and i < len(toks) and toks[i].kind == "word" and toks[i].up not in _TYPE_STOP:
            continue
        if i < len(toks) and word(toks[i], "VARYING", "PRECISION", "WITHOUT", "WITH", "TIME", "ZONE"):
            continue
        break
    mods: list[int] = []
    if i < len(toks) and is_punct(toks[i], "("):
        j = i + 1
        while j < len(toks) and not is_punct(toks[j], ")"):
            if toks[j].kind == "number":
                try:
                    mods.append(int(toks[j].text))
                except ValueError:
                    pass
            j += 1
        i = j + 1
    while i < len(toks) and word(toks[i], "UNSIGNED", "ZEROFILL"):
        parts.append(toks[i].text.lower())
        i += 1
    if i < len(toks) and is_punct(toks[i], "[") :
        pass
    # array suffix []
    while i + 1 < len(toks) and toks[i].kind == "op" and toks[i].text == "[":
        i += 1
    if i + 1 < len(toks) and toks[i].text == "[" and toks[i + 1].text == "]":
        parts.append("[]")
        i += 2
    return " ".join(parts), mods, i


@dataclass
class Column:
    name: str
    type: str
    mods: list[int] = field(default_factory=list)
    not_null: bool = False
    has_default: bool = False
    default_volatile: bool = False


@dataclass
class Action:
    kind: str  # ADD_COLUMN, DROP_COLUMN, ALTER_TYPE, SET_NOT_NULL, DROP_NOT_NULL, SET_DEFAULT, DROP_DEFAULT, ADD_CONSTRAINT, DROP_CONSTRAINT, VALIDATE_CONSTRAINT, RENAME_COLUMN, RENAME_TABLE, MODIFY_COLUMN, CHANGE_COLUMN, ALTER_COLUMN_OTHER, ADD_PK, OTHER
    column: str | None = None
    name: str | None = None  # constraint / new name
    type: str | None = None
    mods: list[int] = field(default_factory=list)
    not_null: bool = False
    has_default: bool = False
    default_volatile: bool = False
    constraint_type: str | None = None  # FOREIGN KEY, CHECK, UNIQUE, PRIMARY KEY
    not_valid: bool = False
    if_exists: bool = False
    cascade: bool = False
    tokens: list[Tok] = field(default_factory=list)


@dataclass
class Stmt:
    index: int
    line: int
    kind: str
    tokens: list[Tok]
    comments: list[Tok]
    dialect: str
    table: str | None = None
    name: str | None = None
    if_exists: bool = False
    if_not_exists: bool = False
    concurrently: bool = False
    cascade: bool = False
    or_replace: bool = False
    actions: list[Action] = field(default_factory=list)
    columns: list[Column] = field(default_factory=list)
    algorithm: str | None = None
    lock: str | None = None
    has_where: bool = False
    where_always_true: bool = False
    extra: dict = field(default_factory=dict)

    def loc(self, file: str) -> str:
        return f"{file}:{self.line} (stmt {self.index})"


_VOLATILE_FUNCS = {"random", "gen_random_uuid", "uuid_generate_v4", "uuid", "clock_timestamp", "timeofday", "nextval", "rand", "uuid_short"}
_STABLE_TIME_FUNCS = {"now", "current_timestamp", "localtimestamp", "current_time", "current_date", "localtime", "statement_timestamp", "transaction_timestamp"}


def default_is_volatile(toks: list[Tok]) -> bool:
    """True if a DEFAULT expression is volatile (forces a rewrite / per-row evaluation)."""
    for i, t in enumerate(toks):
        if t.kind == "word":
            nxt_paren = i + 1 < len(toks) and is_punct(toks[i + 1], "(")
            if t.text.lower() in _VOLATILE_FUNCS and nxt_paren:
                return True
            if t.text.lower() in _STABLE_TIME_FUNCS:
                return False  # STABLE: PG11+ stores it as missing value, evaluated once
    # serial / nextval handled above; expressions with subqueries are volatile-ish
    if any(word(t, "SELECT") for t in toks):
        return True
    return False


def _column_def(toks: list[Tok]) -> Column | None:
    if not toks or toks[0].ident() is None:
        return None
    if word(toks[0], "CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "EXCLUDE", "LIKE", "KEY", "INDEX", "FULLTEXT", "SPATIAL", "PERIOD"):
        return None
    name = toks[0].ident() or ""
    typ, mods, j = parse_type(toks, 1)
    rest = toks[j:]
    not_null = has_seq(rest, "NOT", "NULL") or has_seq(rest, "PRIMARY", "KEY")
    d = find_word_top(rest, "DEFAULT", "GENERATED")
    has_default = d >= 0 or word(toks[1] if len(toks) > 1 else None, "SERIAL", "BIGSERIAL", "SMALLSERIAL") or has_seq(rest, "AUTO_INCREMENT") or has_seq(rest, "AUTOINCREMENT") or has_seq(rest, "GENERATED")
    vol = default_is_volatile(rest[d + 1:]) if d >= 0 else False
    return Column(name, typ, mods, not_null, has_default, vol)


def _parse_add(toks: list[Tok]) -> Action:
    # toks starts with ADD
    i = 1
    if i < len(toks) and word(toks[i], "COLUMN"):
        i += 1
    if i < len(toks) and word(toks[i], "CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "EXCLUDE"):
        a = Action("ADD_CONSTRAINT", tokens=toks)
        if word(toks[i], "CONSTRAINT"):
            i += 1
            if i < len(toks) and toks[i].ident() is not None:
                a.name = toks[i].ident()
                i += 1
        if i < len(toks):
            if word(toks[i], "FOREIGN"):
                a.constraint_type = "FOREIGN KEY"
            elif word(toks[i], "CHECK"):
                a.constraint_type = "CHECK"
            elif word(toks[i], "UNIQUE"):
                a.constraint_type = "UNIQUE"
            elif word(toks[i], "PRIMARY"):
                a.constraint_type = "PRIMARY KEY"
            elif word(toks[i], "EXCLUDE"):
                a.constraint_type = "EXCLUDE"
            else:
                a.constraint_type = "OTHER"
        a.not_valid = has_seq(toks, "NOT", "VALID")
        return a
    if i < len(toks) and word(toks[i], "INDEX", "KEY", "FULLTEXT", "SPATIAL"):
        return Action("ADD_INDEX", tokens=toks)
    if i < len(toks) and word(toks[i], "IF"):
        pass
    ine = False
    if i + 2 < len(toks) and word(toks[i], "IF") and word(toks[i + 1], "NOT"):
        ine = True
        i += 3
    col = _column_def(toks[i:])
    if col is None:
        return Action("OTHER", tokens=toks)
    a = Action("ADD_COLUMN", column=col.name, type=col.type, mods=col.mods, not_null=col.not_null,
               has_default=col.has_default, default_volatile=col.default_volatile, tokens=toks)
    ups = [x.up for x in toks if x.kind == "word"]
    if any(u in ("SERIAL", "BIGSERIAL", "SMALLSERIAL") for u in ups) or ("GENERATED" in ups and "STORED" in ups):        a.default_volatile = True  # serial / stored generated columns rewrite the table
    a.if_exists = ine  # reused: IF NOT EXISTS present
    # inline REFERENCES => FK validation
    if has_seq(toks, "REFERENCES"):
        a.constraint_type = "INLINE REFERENCES"
    return a


def _parse_alter_column(toks: list[Tok], dialect: str) -> Action:
    # ALTER [COLUMN] col ...
    i = 1
    if i < len(toks) and word(toks[i], "COLUMN"):
        i += 1
    col = toks[i].ident() if i < len(toks) else None
    i += 1
    rest = toks[i:]
    if rest and (word(rest[0], "TYPE") or (dialect != "postgres" and rest[0].kind in ("word", "qident") and not word(rest[0], "SET", "DROP", "RESTART", "ADD"))):
        j = 1 if word(rest[0], "TYPE") else 0
        typ, mods, _ = parse_type(rest, j)
        return Action("ALTER_TYPE", column=col, type=typ, mods=mods, tokens=toks)
    if len(rest) >= 2 and word(rest[0], "SET") and word(rest[1], "NOT"):
        return Action("SET_NOT_NULL", column=col, tokens=toks)
    if len(rest) >= 2 and word(rest[0], "DROP") and word(rest[1], "NOT"):
        return Action("DROP_NOT_NULL", column=col, tokens=toks)
    if rest and word(rest[0], "SET") and len(rest) > 1 and word(rest[1], "DEFAULT"):
        return Action("SET_DEFAULT", column=col, default_volatile=default_is_volatile(rest[2:]), tokens=toks)
    if len(rest) >= 2 and word(rest[0], "DROP") and word(rest[1], "DEFAULT"):
        return Action("DROP_DEFAULT", column=col, tokens=toks)
    return Action("ALTER_COLUMN_OTHER", column=col, tokens=toks)


def _parse_modify(toks: list[Tok]) -> Action:
    # MODIFY [COLUMN] col type ...   / CHANGE [COLUMN] old new type ...
    i = 1
    if i < len(toks) and word(toks[i], "COLUMN"):
        i += 1
    change = word(toks[0], "CHANGE")
    col = toks[i].ident() if i < len(toks) else None
    i += 1
    new = None
    if change:
        new = toks[i].ident() if i < len(toks) else None
        i += 1
    typ, mods, j = parse_type(toks, i)
    rest = toks[j:]
    a = Action("CHANGE_COLUMN" if change else "MODIFY_COLUMN", column=col, name=new, type=typ, mods=mods,
               not_null=has_seq(rest, "NOT", "NULL"), has_default=find_word_top(rest, "DEFAULT") >= 0, tokens=toks)
    return a


def parse_alter_actions(toks: list[Tok], dialect: str) -> list[Action]:
    acts: list[Action] = []
    for g in top_level_split(toks):
        if not g:
            continue
        h = g[0].up if g[0].kind == "word" else ""
        if h == "ADD":
            acts.append(_parse_add(g))
        elif h == "DROP":
            if len(g) > 1 and word(g[1], "COLUMN", "IF") or (len(g) > 1 and g[1].ident() is not None and not word(g[1], "CONSTRAINT", "PRIMARY", "FOREIGN", "INDEX", "KEY", "CHECK", "DEFAULT", "PARTITION")):
                i = 2
                ie = False
                if len(g) > 2 and word(g[1], "COLUMN") and word(g[2], "IF"):
                    ie = True
                    i = 4
                elif word(g[1], "IF"):
                    ie = True
                    i = 3
                elif not word(g[1], "COLUMN"):
                    i = 1
                col = g[i].ident() if i < len(g) else None
                a = Action("DROP_COLUMN", column=col, if_exists=ie, cascade=has_seq(g, "CASCADE"), tokens=g)
                acts.append(a)
            elif len(g) > 1 and word(g[1], "CONSTRAINT", "FOREIGN", "PRIMARY", "CHECK", "INDEX", "KEY"):
                a = Action("DROP_CONSTRAINT", tokens=g)
                k = 2
                if word(g[1], "FOREIGN", "PRIMARY"):
                    k = 3
                if k < len(g) and word(g[k], "IF"):
                    a.if_exists = True
                    k += 2
                a.name = g[k].ident() if k < len(g) else None
                acts.append(a)
            else:
                acts.append(Action("OTHER", tokens=g))
        elif h == "ALTER":
            acts.append(_parse_alter_column(g, dialect))
        elif h in ("MODIFY", "CHANGE"):
            acts.append(_parse_modify(g))
        elif h == "RENAME":
            if len(g) > 1 and word(g[1], "COLUMN"):
                old = g[2].ident() if len(g) > 2 else None
                k = find_word_top(g, "TO")
                new = g[k + 1].ident() if 0 <= k < len(g) - 1 else None
                acts.append(Action("RENAME_COLUMN", column=old, name=new, tokens=g))
            elif len(g) > 1 and word(g[1], "INDEX", "KEY"):
                acts.append(Action("OTHER", tokens=g))
            else:
                k = find_word_top(g, "TO", "AS")
                new, _ = read_qname(g, k + 1) if k >= 0 else (None, 0)
                acts.append(Action("RENAME_TABLE", name=new, tokens=g))
        elif h == "VALIDATE":
            k = 2 if len(g) > 1 and word(g[1], "CONSTRAINT") else 1
            acts.append(Action("VALIDATE_CONSTRAINT", name=g[k].ident() if k < len(g) else None, tokens=g))
        elif h == "ALGORITHM":
            val = g[-1].text.upper() if len(g) > 1 else ""
            acts.append(Action("ALGORITHM", name=val, tokens=g))
        elif h == "LOCK":
            val = g[-1].text.upper() if len(g) > 1 else ""
            acts.append(Action("LOCK", name=val, tokens=g))
        else:
            acts.append(Action("OTHER", tokens=g))
    return acts


_CREATE_OBJECTS = ("TABLE", "INDEX", "SCHEMA", "TYPE", "VIEW", "SEQUENCE", "DATABASE", "EXTENSION", "FUNCTION",
                   "PROCEDURE", "TRIGGER", "MATERIALIZED", "ROLE", "USER", "DOMAIN", "POLICY", "PUBLICATION")


def classify(st: Statement, dialect: str) -> Stmt:
    toks = st.tokens
    s = Stmt(st.index, st.line, "OTHER", toks, st.comments, dialect)
    if not toks:
        return s
    if toks[0].kind == "meta":
        s.kind = "META"
        return s
    h = toks[0].up if toks[0].kind == "word" else ""
    ups = [t.up for t in toks]
    if h in ("BEGIN",) or (h == "START" and "TRANSACTION" in ups):
        s.kind = "BEGIN"
    elif h in ("COMMIT", "END") and len(toks) <= 3:
        s.kind = "COMMIT"
    elif h == "ROLLBACK" and "TO" not in ups:
        s.kind = "ROLLBACK"
    elif h == "SET":
        s.kind = "SET"
        for i, t in enumerate(toks):
            if t.kind == "word" and t.text.lower() in ("lock_timeout", "statement_timeout", "lock_wait_timeout", "innodb_lock_wait_timeout", "idle_in_transaction_session_timeout"):
                s.extra.setdefault("timeouts", []).append(t.text.lower())
        if len(toks) > 1 and word(toks[1], "FOREIGN_KEYS", "FOREIGN") or has_seq(toks, "FOREIGN_KEYS"):
            s.extra["foreign_keys"] = toks[-1].text.lower()
    elif h == "PRAGMA":
        s.kind = "PRAGMA"
        if has_seq(toks, "FOREIGN_KEYS") or any(t.kind == "word" and t.text.lower() == "foreign_keys" for t in toks):
            s.extra["foreign_keys"] = toks[-1].text.lower()
    elif h == "CREATE":
        i = 1
        while i < len(toks) and word(toks[i], "OR", "REPLACE", "TEMP", "TEMPORARY", "GLOBAL", "LOCAL", "UNLOGGED", "UNIQUE", "FULLTEXT", "SPATIAL", "VIRTUAL", "MATERIALIZED"):
            if word(toks[i], "OR"):
                s.or_replace = True
            if word(toks[i], "UNIQUE"):
                s.extra["unique"] = True
            i += 1
        obj = toks[i].up if i < len(toks) and toks[i].kind == "word" else ""
        i += 1
        s.kind = "CREATE_" + (obj or "OTHER")
        s.concurrently = i < len(toks) and word(toks[i], "CONCURRENTLY")
        if s.concurrently:
            i += 1
        s.if_not_exists = i + 2 < len(toks) and word(toks[i], "IF")
        i = skip_if_not_exists(toks, i)
        if obj == "INDEX":
            s.name, i = read_qname(toks, i)
            k = find_word_top(toks, "ON", start=i)
            if k >= 0:
                j = k + 1
                if j < len(toks) and word(toks[j], "ONLY"):
                    j += 1
                s.table, _ = read_qname(toks, j)
        elif obj in ("TABLE", "VIEW", "SEQUENCE", "TYPE", "SCHEMA", "MATERIALIZED"):
            if obj == "MATERIALIZED" and i < len(toks) and word(toks[i], "VIEW"):
                i += 1
                s.kind = "CREATE_VIEW"
                s.if_not_exists = i + 2 < len(toks) and word(toks[i], "IF")
                i = skip_if_not_exists(toks, i)
            s.table, i = read_qname(toks, i)
            s.name = s.table
            if obj == "TABLE":
                _parse_create_table(s, toks, i)
        elif obj in ("DATABASE", "FUNCTION", "PROCEDURE", "TRIGGER", "EXTENSION"):
            s.name, _ = read_qname(toks, i)
    elif h == "DROP":
        i = 1
        if i < len(toks) and word(toks[i], "TEMPORARY", "TEMP"):
            s.extra["temporary"] = True
            i += 1
        obj = toks[i].up if i < len(toks) and toks[i].kind == "word" else ""
        i += 1
        if obj == "MATERIALIZED":
            i += 1
            obj = "VIEW"
        s.kind = "DROP_" + (obj or "OTHER")
        s.concurrently = i < len(toks) and word(toks[i], "CONCURRENTLY")
        if s.concurrently:
            i += 1
        s.if_exists = has_if_exists(toks)
        if s.if_exists:
            i += 2
        s.table, j = read_qname(toks, i)
        s.name = s.table
        s.cascade = "CASCADE" in ups
        if obj in ("TABLE", "VIEW", "INDEX"):
            names = _comma_names(toks, j)
            if names:
                s.extra["more_tables"] = names
        if obj == "INDEX":
            pass
    elif h == "TRUNCATE":
        s.kind = "TRUNCATE"
        i = 2 if len(toks) > 1 and word(toks[1], "TABLE") else 1
        if i < len(toks) and word(toks[i], "ONLY"):
            i += 1
        s.table, j = read_qname(toks, i)
        names = _comma_names(toks, j)
        if names:
            s.extra["more_tables"] = names
        s.cascade = "CASCADE" in ups
    elif h == "ALTER":
        i = 1
        obj = toks[i].up if i < len(toks) and toks[i].kind == "word" else ""
        s.kind = "ALTER_" + (obj or "OTHER")
        i += 1
        if obj == "TABLE":
            if i < len(toks) and word(toks[i], "IF"):
                s.if_exists = True
                i += 2
            if i < len(toks) and word(toks[i], "ONLY"):
                i += 1
            s.table, i = read_qname(toks, i)
            rest = toks[i:]
            # SQLite forms: RENAME TO, RENAME COLUMN, ADD COLUMN, DROP COLUMN
            s.actions = parse_alter_actions(rest, dialect)
            for a in s.actions:
                if a.kind == "ALGORITHM":
                    s.algorithm = a.name
                elif a.kind == "LOCK":
                    s.lock = a.name
        elif obj == "TYPE":
            s.name, _ = read_qname(toks, i)
            s.extra["add_value"] = has_seq(toks, "ADD", "VALUE")
        elif obj == "INDEX":
            s.name, _ = read_qname(toks, i)
    elif h in ("DELETE", "UPDATE"):
        s.kind = h
        i = 1
        if h == "DELETE" and i < len(toks) and word(toks[i], "FROM"):
            i += 1
        if i < len(toks) and word(toks[i], "ONLY", "LOW_PRIORITY", "QUICK", "IGNORE"):
            i += 1
        s.table, _ = read_qname(toks, i)
        w = find_word_top(toks, "WHERE")
        s.has_where = w >= 0
        if w >= 0:
            cond = toks[w + 1:]
            s.where_always_true = _always_true(cond)
        lim = find_word_top(toks, "LIMIT")
        if lim >= 0:
            s.extra["limit"] = True
    elif h in ("INSERT", "REPLACE"):
        s.kind = "INSERT"
    elif h == "VACUUM":
        s.kind = "VACUUM"
        s.extra["full"] = "FULL" in ups
    elif h in ("REINDEX", "CLUSTER"):
        s.kind = h
        s.concurrently = "CONCURRENTLY" in ups
    elif h == "RENAME":
        s.kind = "RENAME_TABLE"
    elif h == "WITH":
        # CTE followed by DELETE/UPDATE
        for t in toks:
            if t.kind == "word" and t.up in ("DELETE", "UPDATE") and t.depth == 0:
                s.kind = t.up
                j = toks.index(t) + 1
                if j < len(toks) and word(toks[j], "FROM"):
                    j += 1
                if j < len(toks) and word(toks[j], "ONLY"):
                    j += 1
                s.table, _ = read_qname(toks, j)
                w = next((q for q in range(j, len(toks)) if word(toks[q], "WHERE") and toks[q].depth == 0), -1)
                s.has_where = w >= 0
                if w >= 0:
                    s.where_always_true = _always_true(toks[w + 1:])
                break
        else:
            s.kind = "SELECT"
    elif h in ("SELECT", "DO", "COMMENT", "GRANT", "REVOKE", "ANALYZE", "LOCK", "COPY", "CALL", "EXPLAIN", "SAVEPOINT", "RELEASE", "USE", "SHOW", "DESCRIBE"):
        s.kind = h
    return s


def _split_bool(toks: list[Tok], op: str) -> list[list[Tok]]:
    out: list[list[Tok]] = [[]]
    depth = 0
    between = 0
    for t in toks:
        if is_punct(t, "("):
            depth += 1
        elif is_punct(t, ")"):
            depth -= 1
        if depth == 0 and t.kind == "word" and t.up == "BETWEEN":
            between = 1
        if depth == 0 and t.kind == "word" and t.up == op and not (op == "AND" and between):
            if op == "AND":
                between = 0
            out.append([])
            continue
        if depth == 0 and t.kind == "word" and t.up == "AND":
            between = 0
        out[-1].append(t)
    return out


def _strip_parens(toks: list[Tok]) -> list[Tok]:
    while len(toks) >= 2 and is_punct(toks[0], "(") and is_punct(toks[-1], ")"):
        depth = 0
        ok = True
        for i, t in enumerate(toks):
            if is_punct(t, "("):
                depth += 1
            elif is_punct(t, ")"):
                depth -= 1
                if depth == 0 and i != len(toks) - 1:
                    ok = False
                    break
        if not ok:
            break
        toks = toks[1:-1]
    return toks


def _always_true(cond: list[Tok]) -> bool:
    """Conservative tautology check: TRUE / 1=1 literals, OR with a tautological branch, AND with all tautological parts."""
    sig = [t for t in cond if not (t.kind == "punct" and t.text == ";")]
    # cut off trailing clauses
    for i, t in enumerate(sig):
        if t.kind == "word" and t.up in ("LIMIT", "RETURNING", "ORDER", "OFFSET"):
            sig = sig[:i]
            break
    return _taut(sig, 0)


def _taut(sig: list[Tok], depth: int) -> bool:
    if not sig or depth > 16 or len(sig) > 500:
        return False
    sig = _strip_parens(sig)
    ors = _split_bool(sig, "OR")
    if len(ors) > 1:
        return any(_taut(p, depth + 1) for p in ors)
    ands = _split_bool(sig, "AND")
    if len(ands) > 1:
        return all(_taut(p, depth + 1) for p in ands)
    txt = "".join(t.text.upper() for t in sig)
    if txt in ("TRUE", "1", "1=1", "'1'='1'", "TRUE=TRUE", "2=2", "0=0", "NOTFALSE", "1<>0", "NULLISNULL"):
        return True
    # 'a' = 'a' style: identical string literals compared with =
    if len(sig) == 3 and sig[1].kind == "op" and sig[1].text == "=" and sig[0].kind == sig[2].kind and sig[0].kind in ("string", "number") and sig[0].text == sig[2].text:
        return True
    return False


def _parse_create_table(s: Stmt, toks: list[Tok], i: int) -> None:
    # body in parentheses at top level
    if i < len(toks) and word(toks[i], "AS", "LIKE"):
        s.extra["as_select"] = True
        return
    while i < len(toks) and not is_punct(toks[i], "("):
        if word(toks[i], "AS"):
            s.extra["as_select"] = True
            return
        i += 1
    if i >= len(toks):
        return
    depth0 = toks[i].depth
    j = i + 1
    body: list[Tok] = []
    while j < len(toks):
        if is_punct(toks[j], ")") and toks[j].depth == depth0:
            break
        body.append(toks[j])
        j += 1
    for g in top_level_split(body):
        if g and word(g[0], "PRIMARY") and has_seq(g, "KEY"):
            s.extra.setdefault("pk", True)
        col = _column_def(g)
        if col is not None:
            s.columns.append(col)
    tail = toks[j:]
    if has_seq(tail, "WITHOUT", "ROWID"):
        s.extra["without_rowid"] = True
