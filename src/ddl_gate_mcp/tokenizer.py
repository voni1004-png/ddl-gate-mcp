"""Pure-Python SQL tokenizer and statement splitter for ddl-gate-mcp.

Supports PostgreSQL, MySQL and SQLite lexical rules: single-quoted strings ('' and,
for MySQL / PostgreSQL E'..', backslash escapes), quoted identifiers ("..", `..`,
[..]), PostgreSQL dollar quoting ($tag$..$tag$), line comments (-- and MySQL #),
nested (PostgreSQL) block comments, psql meta-commands and MySQL DELIMITER changes.
No database driver, no execution, no network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .security import GateError

MAX_TOKENS = 300_000
MAX_PAREN_DEPTH = 128
MAX_COMMENT_DEPTH = 32
MAX_STATEMENTS = 20_000
MAX_DOLLAR_TAG = 64

DIALECTS = ("postgres", "mysql", "sqlite", "auto")


@dataclass
class Tok:
    kind: str  # word | qident | string | dollar | number | param | punct | op | comment | meta
    text: str
    line: int
    depth: int = 0  # parenthesis depth before this token
    value: str = ""  # decoded identifier text for qident
    pos: int = 0  # start offset in the source text

    @property
    def up(self) -> str:
        return self.text.upper() if self.kind == "word" else ""

    def ident(self) -> str | None:
        if self.kind == "word":
            return self.text.lower()
        if self.kind == "qident":
            return self.value
        return None


@dataclass
class Statement:
    index: int
    line: int
    tokens: list[Tok]  # significant tokens (comments removed)
    comments: list[Tok] = field(default_factory=list)

    @property
    def words(self) -> list[str]:
        return [t.up for t in self.tokens]

    def first(self) -> str:
        for t in self.tokens:
            return t.up if t.kind == "word" else ""
        return ""


_PUNCT = set("(),;.")
_OPCHARS = set("+-*/<>=!~%^&|:@#?")


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_" or ord(ch) >= 128


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_$" or ord(ch) >= 128


class _Scanner:
    def __init__(self, text: str, dialect: str) -> None:
        self.s = text
        self.n = len(text)
        self.d = dialect
        self.i = 0
        self.line = 1
        self.depth = 0
        self.count = 0
        self.toks: list[Tok] = []
        self._tok_start = 0
        self.base = 0

    def _adv(self, k: int) -> None:
        seg = self.s[self.i:self.i + k]
        self.line += seg.count("\n")
        self.i += k

    def _at_command_start(self) -> bool:
        """True if only whitespace (or nothing) precedes on this line, or the previous token ended a statement."""
        j = self.i - 1
        while j >= 0 and self.s[j] in " \t\r\f\v":
            j -= 1
        if j < 0 or self.s[j] == "\n" or self.s[j] == ";":
            return True
        return False

    def _emit(self, kind: str, text: str, line: int, value: str = "") -> None:
        self.count += 1
        if self.count > MAX_TOKENS:
            raise GateError("DDLG_SIZE_LIMIT", f"SQL input exceeds the token limit ({MAX_TOKENS}).", "Split the migration into smaller files.")
        tk = Tok(kind, text, line, self.depth, value)
        tk.pos = self._tok_start
        self.toks.append(tk)

    def run(self) -> list[Tok]:
        s, n = self.s, self.n
        mysql = self.d == "mysql"
        while self.i < n:
            ch = s[self.i]
            line = self.line
            self._tok_start = self.i
            if ch in " \t\r\n\f\v\u00a0":
                self._adv(1)
                continue
            if ch == "-" and s.startswith("--", self.i):
                nxt = s[self.i + 2] if self.i + 2 < n else "\n"
                if not mysql or nxt in " \t\r\n" or ord(nxt) < 32:
                    j = s.find("\n", self.i)
                    j = n if j < 0 else j
                    self._emit("comment", s[self.i:j], line)
                    self._adv(j - self.i)
                    continue
            if mysql and ch == "#":
                j = s.find("\n", self.i)
                j = n if j < 0 else j
                self._emit("comment", s[self.i:j], line)
                self._adv(j - self.i)
                continue
            if ch == "/" and s.startswith("/*", self.i):
                self._block_comment(line)
                continue
            if ch == "'":
                self._string(self.i, line, backslash=mysql)
                continue
            if ch in "eEbBxXnN" and self.i + 1 < n and s[self.i + 1] == "'" and (self.i == 0 or not _is_ident_char(s[self.i - 1])):
                if ch in "eE":
                    self._string(self.i + 1, line, backslash=(self.d != "sqlite"))
                else:
                    self._string(self.i + 1, line, backslash=False)
                continue
            if ch == '"':
                if mysql:
                    self._string(self.i, line, backslash=True, quote='"')
                else:
                    self._quoted_ident('"', line)
                continue
            if ch == "`" and self.d != "postgres":
                self._quoted_ident("`", line)
                continue
            if ch == "[" and self.d == "sqlite":
                j = s.find("]", self.i + 1)
                if j < 0:
                    raise GateError("DDLG_PARSE_ERROR", f"Unterminated bracket identifier at line {line}.")
                self._emit("qident", s[self.i:j + 1], line, s[self.i + 1:j])
                self._adv(j + 1 - self.i)
                continue
            if ch == "$" and self.d != "mysql":
                if self._dollar(line):
                    continue
                j = self.i + 1
                while j < n and s[j].isdigit():
                    j += 1
                if j > self.i + 1:
                    self._emit("param", s[self.i:j], line)
                    self._adv(j - self.i)
                    continue
            if ch.isdigit() or (ch == "." and self.i + 1 < n and s[self.i + 1].isdigit()):
                j = self.i + 1
                while j < n and (s[j].isalnum() or s[j] in "._"):
                    j += 1
                if j < n and s[j] in "+-" and s[j - 1] in "eEpP" and j + 1 < n and s[j + 1].isdigit():
                    j += 2
                    while j < n and s[j].isdigit():
                        j += 1
                self._emit("number", s[self.i:j], line)
                self._adv(j - self.i)
                continue
            if _is_ident_start(ch):
                j = self.i + 1
                while j < n and _is_ident_char(s[j]):
                    j += 1
                self._emit("word", s[self.i:j], line)
                self._adv(j - self.i)
                continue
            if ch == "\\" and self._at_command_start():
                j = s.find("\n", self.i)
                j = n if j < 0 else j
                self._emit("meta", s[self.i:j].rstrip(), line)
                self._adv(j - self.i)
                continue
            if ch in _PUNCT:
                if ch == "(":
                    if self.depth >= MAX_PAREN_DEPTH:
                        raise GateError("DDLG_SIZE_LIMIT", f"Parenthesis nesting deeper than {MAX_PAREN_DEPTH} at line {line}.")
                    self._emit("punct", ch, line)
                    self.depth += 1
                elif ch == ")":
                    self.depth = max(0, self.depth - 1)
                    self._emit("punct", ch, line)
                else:
                    self._emit("punct", ch, line)
                self._adv(1)
                continue
            if ch in _OPCHARS:
                j = self.i + 1
                while j < n and s[j] in _OPCHARS and j - self.i < 3 and not s.startswith("--", j) and not s.startswith("/*", j):
                    if s[j] == "#" and mysql:
                        break
                    j += 1
                self._emit("op", s[self.i:j], line)
                self._adv(j - self.i)
                continue
            self._emit("op", ch, line)
            self._adv(1)
        return self.toks

    def _block_comment(self, line: int) -> None:
        s, n = self.s, self.n
        start = self.i
        if self.d == "mysql" and s.startswith("/*!", start):
            j = start + 3
            while j < n and s[j].isdigit():
                j += 1
            k = _find_comment_end_skipping_strings(s, j)
            if k < 0:
                raise GateError("DDLG_PARSE_ERROR", f"Unterminated block comment starting at line {line}.")
            inner = s[j:k]
            self._adv(j - start)
            sub = _Scanner(inner, self.d)
            sub.line = self.line
            sub.depth = self.depth
            for t in sub.run():
                t.pos += j
                self.count += 1
                if self.count > MAX_TOKENS:
                    raise GateError("DDLG_SIZE_LIMIT", f"SQL input exceeds the token limit ({MAX_TOKENS}).")
                self.toks.append(t)
            self.depth = sub.depth
            self._adv(k + 2 - self.i)
            return
        depth = 0
        j = self.i
        nested = self.d == "postgres"
        while j < n:
            if nested and s.startswith("/*", j):
                depth += 1
                if depth > MAX_COMMENT_DEPTH:
                    raise GateError("DDLG_SIZE_LIMIT", f"Block comment nesting deeper than {MAX_COMMENT_DEPTH} at line {line}.")
                j += 2
                continue
            if nested and s.startswith("*/", j):
                depth -= 1
                j += 2
                if depth == 0:
                    break
                continue
            if not nested:
                k = s.find("*/", start + 2)
                if k < 0:
                    depth = 1
                    break
                j = k + 2
                break
            j += 1
        if depth != 0:
            raise GateError("DDLG_PARSE_ERROR", f"Unterminated block comment starting at line {line}.")
        self._emit("comment", s[start:j], line)
        self._adv(j - start)

    def _string(self, qpos: int, line: int, backslash: bool, quote: str = "'") -> None:
        s, n = self.s, self.n
        start = self.i
        j = qpos + 1
        while j < n:
            c = s[j]
            if backslash and c == "\\":
                j += 2
                continue
            if c == quote:
                if j + 1 < n and s[j + 1] == quote:
                    j += 2
                    continue
                j += 1
                self._emit("string", s[start:j], line)
                self._adv(j - start)
                return
            j += 1
        raise GateError("DDLG_PARSE_ERROR", f"Unterminated string literal starting at line {line}.")

    def _quoted_ident(self, q: str, line: int) -> None:
        s, n = self.s, self.n
        j = self.i + 1
        val: list[str] = []
        while j < n:
            c = s[j]
            if c == q:
                if j + 1 < n and s[j + 1] == q:
                    val.append(q)
                    j += 2
                    continue
                self._emit("qident", s[self.i:j + 1], line, "".join(val))
                self._adv(j + 1 - self.i)
                return
            val.append(c)
            j += 1
        raise GateError("DDLG_PARSE_ERROR", f"Unterminated quoted identifier starting at line {line}.")

    def _dollar(self, line: int) -> bool:
        s, n = self.s, self.n
        j = self.i + 1
        while j < n and (s[j].isalnum() or s[j] == "_") and (j > self.i + 1 or not s[j].isdigit()):
            if j - self.i > MAX_DOLLAR_TAG + 1:
                return False
            j += 1
        if j < n and s[j] == "$":
            tag = s[self.i:j + 1]
            k = s.find(tag, j + 1)
            if k < 0:
                raise GateError("DDLG_PARSE_ERROR", f"Unterminated dollar-quoted string starting at line {line}.")
            self._emit("dollar", s[self.i:k + len(tag)], line, s[j + 1:k])
            self._adv(k + len(tag) - self.i)
            return True
        return False


_COPY_STDIN_RE = re.compile(r"(?:^|;)[ \t]*COPY\b[^;]{0,8192}?\bFROM\s+stdin\b[^;\n]*;[ \t]*(?:--[^\n]*)?\r?\n", re.IGNORECASE | re.MULTILINE)


def strip_copy_data(text: str) -> str:
    """Replace pg_dump COPY ... FROM stdin data rows (until a line '\\.') with blank lines,
    keeping line numbers. The data rows are never tokenized or returned."""
    out = []
    pos = 0
    while True:
        m = _COPY_STDIN_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        out.append(text[pos:m.end()])
        end = m.end()
        # find line that is exactly \\.
        k = end
        n = len(text)
        while k < n:
            nl = text.find("\n", k)
            line_end = n if nl < 0 else nl
            line = text[k:line_end].rstrip("\r")
            if line == "\\.":
                out.append("\n" if nl >= 0 else "")
                k = n if nl < 0 else nl + 1
                break
            out.append("\n" if nl >= 0 else "")
            k = n if nl < 0 else nl + 1
        pos = k
        if k >= n:
            break
    return "".join(out)


def _find_comment_end_skipping_strings(s: str, j: int) -> int:
    n = len(s)
    while j < n:
        c = s[j]
        if c in (chr(39), chr(34), chr(96)):
            q = c
            j += 1
            while j < n:
                if s[j] == "\\":
                    j += 2
                    continue
                if s[j] == q:
                    if j + 1 < n and s[j + 1] == q:
                        j += 2
                        continue
                    break
                j += 1
            j += 1
            continue
        if s.startswith("*/", j):
            return j
        j += 1
    return -1


def tokenize(text: str, dialect: str) -> list[Tok]:
    if dialect != "mysql" and "stdin" in text.lower():
        text = strip_copy_data(text)
    return _Scanner(text, dialect).run()


def _match_delimiter(toks: list[Tok], idx: int, delim: str) -> int:
    """Return number of consecutive adjacent tokens starting at idx that together equal delim
    (e.g. ';;' -> ';', ';'), else 0."""
    joined = ""
    k = 0
    while idx + k < len(toks) and len(joined) < len(delim):
        t = toks[idx + k]
        if t.kind == "comment":
            return 0
        if k > 0:
            prev = toks[idx + k - 1]
            if t.pos != prev.pos + len(prev.text):
                return 0
        joined += t.text
        k += 1
    return k if joined == delim else 0


def split_statements(toks: list[Tok], dialect: str) -> list[Statement]:
    """Split tokens into statements on top-level ';' (respecting BEGIN...END bodies of
    triggers, MySQL routines, BEGIN ATOMIC bodies, DO/CREATE RULE bodies) and custom DELIMITER."""
    stmts: list[Statement] = []
    cur: list[Tok] = []
    comments: list[Tok] = []
    delim = ";"
    stack: list[str] = []  # BEGIN / CASE / IF / LOOP
    routine = False
    paren_rule = 0

    def flush() -> None:
        nonlocal cur, comments
        sig = [t for t in cur if t.kind != "comment"]
        if sig:
            if len(stmts) >= MAX_STATEMENTS:
                raise GateError("DDLG_SIZE_LIMIT", f"SQL input exceeds the statement limit ({MAX_STATEMENTS}).")
            while sig and sig[-1].kind == "punct" and sig[-1].text == ";":
                sig = sig[:-1]
            if sig:
                stmts.append(Statement(len(stmts) + 1, sig[0].line, sig, list(comments)))
        elif comments and stmts:
            stmts[-1].comments.extend(comments)
        cur, comments = [], []

    idx = 0
    saw_comment = False
    n = len(toks)
    while idx < n:
        t = toks[idx]
        if t.kind == "comment":
            comments.append(t)
            saw_comment = True
            idx += 1
            continue
        sig_cur = cur if not saw_comment else [x for x in cur if x.kind != "comment"]
        if delim != ";" and t.kind in ("word", "qident") and len(t.text) > len(delim) and t.text.endswith(delim) and idx + 1 < n + 1:
            # delimiter glued to the previous token, e.g. "END//" or "a$$$$"
            head = Tok(t.kind, t.text[:-len(delim)], t.line, t.depth, t.value)
            head.pos = t.pos
            tail = Tok("op", delim, t.line, t.depth)
            tail.pos = t.pos + len(head.text)
            toks[idx] = head
            toks.insert(idx + 1, tail)
            n = len(toks)
            t = head
        if dialect == "mysql" and not sig_cur and t.kind == "word" and t.up == "DELIMITER":
            j = idx + 1
            parts: list[str] = []
            while j < n and toks[j].line == t.line and toks[j].kind != "comment":
                parts.append(toks[j].text)
                j += 1
            if parts:
                delim = "".join(parts)[:8]
            comments = []
            idx = j
            continue
        if delim != ";":
            k = _match_delimiter(toks, idx, delim)
            if k > 0:
                flush()
                routine = False
                stack.clear()
                idx += k
                continue
        if t.kind == "word" and t.depth == 0:
            u = t.up
            if not sig_cur and u == "CREATE":
                routine = _looks_like_routine(toks, idx)
            prev = sig_cur[-1].up if sig_cur and sig_cur[-1].kind == "word" else ""
            if u == "BEGIN":
                nxt = toks[idx + 1].up if idx + 1 < n and toks[idx + 1].kind == "word" else ""
                if routine or prev in ("THEN", "ELSE", "LOOP", "DO") or nxt == "ATOMIC" or (dialect == "mysql" and sig_cur and not stack):
                    if not (not sig_cur and nxt in ("", "TRANSACTION", "WORK", "ISOLATION", "READ", "DEFERRABLE")) or routine:
                        stack.append("BEGIN")
            elif u == "CASE":
                if stack or routine:
                    stack.append("CASE")
            elif u in ("IF", "LOOP", "WHILE", "REPEAT", "FOR") and stack and prev not in ("END",):
                if u == "IF":
                    stack.append("IF")
                elif u in ("LOOP", "WHILE", "REPEAT", "FOR"):
                    stack.append("LOOP")
            elif u == "END" and stack:
                stack.pop()
        elif t.kind == "punct" and t.text == "(" and routine is False:
            pass
        if t.kind == "punct" and t.text == ";" and not stack and delim == ";":
            cur.append(t)
            flush()
            routine = False
            idx += 1
            continue
        cur.append(t)
        idx += 1
    flush()
    return stmts


def _looks_like_routine(toks: list[Tok], idx: int) -> bool:
    for t in toks[idx + 1: idx + 8]:
        if t.kind == "word" and t.up in ("TRIGGER", "PROCEDURE", "FUNCTION", "EVENT"):
            return True
        if t.kind == "punct" and t.text == "(":
            return False
    return False


def detect_dialect(text: str) -> str:
    low = text.lower()
    scores = {"postgres": 0, "mysql": 0, "sqlite": 0}
    for kw in ("concurrently", "serial", "bigserial", "$$", "::", "plpgsql", "using gin", "jsonb", "timestamptz", "ilike"):
        if kw in low:
            scores["postgres"] += 1
    for kw in ("auto_increment", "engine=", "`", "unsigned", "modify column", "tinyint", "datetime", "character set", "utf8mb4", "delimiter "):
        if kw in low:
            scores["mysql"] += 1
    for kw in ("pragma", "autoincrement", "sqlite_", "without rowid"):
        if kw in low:
            scores["sqlite"] += 1
    best = max(scores, key=lambda k: scores[k])
    if scores[best] == 0:
        return "postgres"
    vals = sorted(scores.values(), reverse=True)
    if vals[0] == vals[1]:
        return "postgres" if scores["postgres"] == vals[0] else best
    return best
