"""Security primitives for ddl-gate-mcp.

Path confinement (DDLGATE_ALLOWED_DIRS or cwd), symlink/junction rejection,
size/line limits, zero-leak secret detection and a final output sanitizer that
masks absolute host paths and secret-looking values. Fully offline: no DB driver, no DB connection, no SQL execution,
no shell execution, no network.
"""

from __future__ import annotations

import math
import os
import re
import stat
from pathlib import Path

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINES = 20_000
MAX_LINE_CHARS = 16_384
MAX_SCAN_DEPTH = 24
MAX_SCAN_ENTRIES = 50_000

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[a-zA-Z]:[/\\]")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)
_BIDI_RE = re.compile("[\\u202a-\\u202e\\u2066-\\u2069]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class GateError(ValueError):
    """Structured, path-safe error raised anywhere in the pipeline."""

    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


SecurityError = GateError



# ------------------------------------------------------------------ paths

def get_max_file_bytes() -> int:
    raw = os.environ.get("DDLGATE_MAX_FILE_BYTES", "").strip()
    try:
        val = int(raw) if raw else MAX_FILE_BYTES
    except ValueError:
        return MAX_FILE_BYTES
    return max(256, min(val, MAX_FILE_BYTES))


def _dedupe(items: list[Path]) -> list[Path]:
    out: list[Path] = []
    for x in items:
        if x not in out:
            out.append(x)
    return out


def get_allowed_dirs() -> list[Path]:
    raw = os.environ.get("DDLGATE_ALLOWED_DIRS")
    if raw is None or raw.strip() == "":
        cwd = Path(os.path.abspath(os.getcwd()))
        return _dedupe([cwd, Path(os.path.realpath(cwd))])
    dirs: list[Path] = []
    for part in raw.split(os.pathsep):
        p = part.strip()
        if p:
            ap = Path(os.path.abspath(os.path.expanduser(p)))
            rp = Path(os.path.realpath(ap))
            if rp.is_dir():
                dirs.extend([ap, rp])
    dirs = _dedupe(dirs)
    if not dirs:
        raise GateError(
            "DDLG_PATH_DENIED",
            "DDLGATE_ALLOWED_DIRS is set but contains no valid existing directories (fail-closed).",
            "Provide existing directories separated by the OS path separator.",
        )
    return dirs


def _is_within(child: Path, parent: Path) -> bool:
    try:
        c = os.path.normcase(str(child))
        p = os.path.normcase(str(parent))
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def _is_link_or_junction(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(p):
                return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
    if os.name == "nt":
        try:
            st = os.lstat(p)
            if getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                tag = getattr(st, "st_reparse_tag", None)
                if tag is None or tag in (0xA000000C, 0xA0000003) or (tag & 0x20000000) or not (tag & 0x80000000):
                    return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
    return False


is_link_or_junction = _is_link_or_junction


def check_raw_path(raw_path: object) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise GateError("DDLG_PATH_INVALID", "Path must be a non-empty string.")
    if _BIDI_RE.search(raw_path):
        raise GateError("DDLG_PATH_INVALID", "Path contains bidirectional control characters.")
    if _CTRL_RE.search(raw_path):
        raise GateError("DDLG_PATH_INVALID", "Path contains illegal control characters.")
    if raw_path != raw_path.strip():
        raise GateError("DDLG_PATH_INVALID", "Path must not have leading or trailing whitespace.")
    if _URL_SCHEME_RE.match(raw_path) or raw_path.lower().startswith("data:"):
        raise GateError("DDLG_PATH_INVALID", "Remote URLs and URI schemes are not permitted.", "Pass a local path inside DDLGATE_ALLOWED_DIRS.")
    if raw_path.replace("\\", "/").startswith("//"):
        raise GateError("DDLG_PATH_INVALID", "UNC/network and device namespace paths are not permitted.")
    if raw_path.startswith("~"):
        raise GateError("DDLG_PATH_INVALID", "Home-directory expansion ('~') is not permitted.", "Use a path relative to the allowed directory.")
    check_colon = raw_path[2:] if _WIN_DRIVE_PREFIX_RE.match(raw_path) else raw_path
    if ":" in check_colon:
        raise GateError("DDLG_PATH_INVALID", "Colons (NTFS alternate data streams or drive-relative paths) are not permitted.")
    if os.name != "nt" and "\\" in raw_path:
        raise GateError("DDLG_PATH_INVALID", "Backslashes are not permitted in paths on this platform.")
    parts = [seg for seg in raw_path.replace("\\", "/").split("/") if seg]
    for i, seg in enumerate(parts):
        if i == 0 and re.match(r"^[a-zA-Z]:$", seg):
            continue
        if seg == "..":
            raise GateError("DDLG_PATH_DENIED", "Parent directory segments ('..') are not permitted.")
        if seg == "." and not (i == 0 and not raw_path.replace("\\", "/").startswith("/")):
            raise GateError("DDLG_PATH_INVALID", "Relative '.' segments inside a path are not permitted.")
        if seg.endswith((" ", ".")) and seg not in (".",):
            raise GateError("DDLG_PATH_INVALID", "Path segments must not end with a space or dot.")
        stem = seg.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WINDOWS_RESERVED:
            raise GateError("DDLG_PATH_INVALID", f"Reserved device name '{stem}' is not permitted in paths.")
    return raw_path


def _prefix_parts(candidate: Path, root: Path) -> tuple[str, ...] | None:
    cp = Path(os.path.normpath(str(candidate))).parts
    rp = Path(os.path.normpath(str(root))).parts
    if len(cp) < len(rp):
        return None
    for a, b in zip(cp, rp):
        if os.path.normcase(a) != os.path.normcase(b):
            return None
    return cp[len(rp):]


def _check_links_below_root(candidate: Path, roots: list[Path]) -> None:
    if _is_link_or_junction(candidate):
        raise GateError("DDLG_SYMLINK_BLOCKED", "Symbolic links and directory junctions are not permitted.")
    match: tuple[Path, tuple[str, ...]] | None = None
    for r in roots:
        rel = _prefix_parts(candidate, r)
        if rel is not None and (match is None or len(rel) < len(match[1])):
            match = (r, rel)
    if match is None:
        real = Path(os.path.realpath(candidate))
        if any(_is_within(real, Path(os.path.realpath(r))) for r in roots):
            raise GateError("DDLG_SYMLINK_BLOCKED", "Path reaches the allowed directory through a link; use the direct path.")
        raise GateError("DDLG_PATH_DENIED", "Access denied: path is outside the allowed directories.")
    root, rel = match
    cur = root
    for part in rel:
        cur = cur / part
        if _is_link_or_junction(cur):
            raise GateError("DDLG_SYMLINK_BLOCKED", "Symbolic links and directory junctions are not permitted.")


def _resolve(raw_path: object) -> Path:
    clean = check_raw_path(raw_path)
    roots = get_allowed_dirs()
    p = Path(clean)
    if p.is_absolute():
        cand = p
    else:
        # Relative paths resolve against the first allowed root; if the entry does not exist
        # there, fall back to the other configured roots (still confined to allowed roots).
        cand = roots[0] / p
        if not os.path.lexists(cand):
            for r in roots[1:]:
                if os.path.lexists(r / p):
                    cand = r / p
                    break
    _check_links_below_root(cand, roots)
    real = Path(os.path.realpath(cand))
    if not any(_is_within(real, Path(os.path.realpath(r))) for r in roots):
        raise GateError(
            "DDLG_PATH_DENIED",
            "Access denied: path is outside the allowed directories.",
            "Set DDLGATE_ALLOWED_DIRS or use a path inside the current working directory.",
        )
    return real


def relative_display(p: Path) -> str:
    rp = Path(os.path.realpath(p))
    for r in get_allowed_dirs():
        if _is_within(rp, r):
            try:
                rel = rp.relative_to(r).as_posix()
                return rel if rel != "." else "."
            except ValueError:
                continue
    return rp.name


def resolve_input_file(raw_path: object, label: str = "file") -> Path:
    real = _resolve(raw_path)
    if not real.exists() or not real.is_file():
        raise GateError("DDLG_FILE_NOT_FOUND", f"{label.capitalize()} '{relative_display(real)}' does not exist or is not a regular file.")
    try:
        size = real.stat().st_size
    except OSError:
        raise GateError("DDLG_FILE_NOT_FOUND", f"{label.capitalize()} '{relative_display(real)}' could not be inspected.") from None
    if size > get_max_file_bytes():
        raise GateError("DDLG_SIZE_LIMIT", f"{label.capitalize()} '{relative_display(real)}' exceeds the size limit ({get_max_file_bytes()} bytes).")
    return real


def resolve_dir(raw_path: object) -> Path:
    real = _resolve(raw_path)
    if not real.exists() or not real.is_dir():
        raise GateError("DDLG_FILE_NOT_FOUND", f"Directory '{relative_display(real)}' does not exist or is not a directory.")
    return real


def safe_read_text(path: Path, label: str = "file") -> str:
    limit = get_max_file_bytes()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        raise GateError("DDLG_FILE_NOT_FOUND", f"Could not safely open {label} '{relative_display(path)}'.") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GateError("DDLG_FILE_NOT_FOUND", f"{label.capitalize()} is not a regular file.")
        if st.st_size > limit:
            raise GateError("DDLG_SIZE_LIMIT", f"{label.capitalize()} exceeds the size limit ({limit} bytes).")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(limit + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > limit:
        raise GateError("DDLG_SIZE_LIMIT", f"{label.capitalize()} exceeded the read cap.")
    if b"\x00" in data:
        raise GateError("DDLG_PARSE_ERROR", f"{label.capitalize()} appears to be binary (NUL byte found).", "Provide a UTF-8 text file.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise GateError("DDLG_PARSE_ERROR", f"{label.capitalize()} is not valid UTF-8 text.", "Save the file as UTF-8.") from None
    check_text_limits(text, label)
    return text


def check_text_limits(text: str, label: str = "content") -> None:
    if not isinstance(text, str):
        raise GateError("DDLG_INPUT_INVALID", f"{label.capitalize()} must be a string.")
    if len(text.encode("utf-8", "replace")) > get_max_file_bytes():
        raise GateError("DDLG_SIZE_LIMIT", f"{label.capitalize()} exceeds the size limit ({get_max_file_bytes()} bytes).")
    if "\x00" in text:
        raise GateError("DDLG_PARSE_ERROR", f"{label.capitalize()} contains NUL bytes.")
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        raise GateError("DDLG_SIZE_LIMIT", f"{label.capitalize()} exceeds the line limit ({MAX_LINES}).")
    if any(len(ln) > MAX_LINE_CHARS for ln in lines):
        raise GateError("DDLG_SIZE_LIMIT", f"{label.capitalize()} has a line longer than {MAX_LINE_CHARS} characters.")


# ------------------------------------------------------------------ secrets

_SECRET_NAME_RE = re.compile(
    r"(?:^|[_\-.])(?:PASS(?:WORD|WD)?|PWD|SECRET|TOKEN|API[_\-.]?KEY|APIKEY|ACCESS[_\-.]?KEY|PRIVATE[_\-.]?KEY|"
    r"AUTH(?:ORIZATION)?|CREDENTIALS?|CLIENT[_\-.]?SECRET|SIGNING[_\-.]?KEY|ENCRYPTION[_\-.]?KEY|SESSION[_\-.]?KEY|"
    r"JWT|DSN|CONNECTION[_\-.]?STRING|DATABASE[_\-.]?URL|DB[_\-.]?PASS(?:WORD)?|WEBHOOK)(?:$|[_\-.])",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]*>|\*{2,}|x{3,}|X{3,}|changeme|change[_-]?me|placeholder|example|dummy|"
    r"your[_-][a-z0-9_-]*|todo|none|null|true|false|redacted|secret|password|\?+)$",
    re.IGNORECASE,
)
_TOKEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("url_credentials", re.compile(r"""\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@'"`]{1,64}:[^\s/@'"`]{3,}@""")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{16,}\b")),
    ("slack_webhook", re.compile(r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{8,}", re.I)),
    ("discord_webhook", re.compile(r"(?:discord|discordapp)\.com/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9_\-]{8,}", re.I)),
    ("teams_webhook", re.compile(r"(?:webhook\.office\.com/webhookb2/|logic\.azure\.com(?::\d+)?/workflows/)[A-Za-z0-9/_\-]{8,}", re.I)),
]

WEBHOOK_PATTERNS = [t for t in _TOKEN_PATTERNS if t[0].endswith("_webhook")]


def is_secret_name(name: str) -> bool:
    n = name.strip().strip('"\'')
    if not n:
        return False
    if re.search(r"[_\-.](?:FILE|PATH|DIR|TTL|PROVIDER|TYPE|MODE|NAME|LENGTH|LEN|EXPIRY|EXPIRES|ENABLED|REQUIRED|HEADER|ALGORITHM|ALG|FORMAT|ROTATION|VERSION)$", n, re.IGNORECASE):
        return False
    if _SECRET_NAME_RE.search(n):
        return True
    return bool(re.search(r"(?:KEY|PASS|SECRET|TOKEN)$", n, re.IGNORECASE)) and not re.search(
        r"(?:PUBLIC_KEY|SSH_PUBLIC_KEY|GPG_KEY|KEYBOARD|KEYMAP|MONKEY|TURKEY|DONKEY|HOTKEY)", n, re.IGNORECASE
    )


def is_placeholder_value(value: str | None) -> bool:
    if value is None:
        return True
    v = value.strip().strip('"\'')
    if not v or len(v) < 4:
        return True
    if _PLACEHOLDER_RE.match(v):
        return True
    if v.startswith(("$", "${")) or "${" in v:
        return True
    if re.fullmatch(r"[/\w.\-]*\.(?:pem|crt|key|pub)", v) and "PRIVATE" not in v.upper():
        return True
    return False


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def detect_token_kinds(text: str) -> list[str]:
    """Return the kinds of well-known secret token patterns found (never the values)."""
    return [kind for kind, rx in _TOKEN_PATTERNS if rx.search(text)]


def looks_high_entropy_secret(value: str) -> bool:
    v = value.strip().strip('"\'')
    if len(v) < 20 or len(v) > 512 or " " in v or "/" in v and v.count("/") > 2:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/=_\-.~]+", v):
        return False
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    return classes >= 2 and _entropy(v) >= 4.0


# ------------------------------------------------------------------ sanitizer

_ABS_UNIX_RE = re.compile(r'''(?<![\w./\-:])/(?:home|Users|mnt|workspace|private/var/folders|tmp|root|opt|var)/[^\s'"<>|,;)]*''')
_ABS_WIN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/](?:[^\\/\s'\"<>|,;)]+[\\/]?)*")
_UNC_RE = re.compile(r"\\\\[^\\\s]+\\[^\s'\"<>|,;)]*")


def _mask_tokens(text: str) -> str:
    for kind, rx in _TOKEN_PATTERNS:
        if kind == "url_credentials":
            text = rx.sub(lambda m: m.group(0).split("://", 1)[0] + "://[REDACTED]@", text)
        else:
            text = rx.sub("[REDACTED_SECRET]", text)
    return text


def sanitize_text(text: str) -> str:
    text = _mask_tokens(text)
    text = _ABS_UNIX_RE.sub("[ABS_PATH]", text)
    text = _ABS_WIN_RE.sub("[ABS_PATH]", text)
    text = _UNC_RE.sub("[ABS_PATH]", text)
    try:
        for r in get_allowed_dirs():
            variants = {str(r), os.path.realpath(r)}
            variants |= {v.replace("\\", "/") for v in list(variants)}
            for cand in variants:
                if len(cand) > 3 and cand in text:
                    text = text.replace(cand, "[ROOT]")
    except GateError:
        pass
    for extra in (os.path.expanduser("~"),):
        if len(extra) > 3 and extra in text:
            text = text.replace(extra, "[HOME]")
    return text


def sanitize_output(obj: object) -> object:
    """Recursively sanitize strings in a JSON-serializable structure."""
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, dict):
        return {k: sanitize_output(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitize_output(v) for v in obj]
    return obj


# ------------------------------------------------------------------ SQL literals / PII

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})+")
_PHONE_RE = re.compile(r"(?<![\w.])\+?\d{2,4}[- ]\d{3,4}[- ]\d{4}(?![\w.])")
_KR_RRN_RE = re.compile(r"(?<!\d)\d{6}-[1-4]\d{6}(?!\d)")
_HASH_RE = re.compile(r"[$](?:2[aby]?|argon2(?:id|i|d)?|6|5|1)[$][^\s\x27\x22]{8,}")


def mask_pii(text: str) -> str:
    text = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _KR_RRN_RE.sub("[REDACTED_PII]", text)
    text = _PHONE_RE.sub("[REDACTED_PII]", text)
    text = _HASH_RE.sub("[REDACTED_SECRET]", text)
    return text


_base_sanitize_text = sanitize_text


def sanitize_text(text: str) -> str:  # type: ignore[no-redef]  # noqa: F811
    return mask_pii(_base_sanitize_text(text))
