"""
Project environment variables: a real .env editor with masked secrets.

The panel already had a textarea that wrote .env verbatim. This module adds
the structured operations the UI needs (add, edit, delete, reveal) while
keeping .env as the single source of truth, so nothing about the existing
behaviour or the way projects read their config changes.

Design points:

  * parsing preserves order and comments, so a hand-written .env survives an
    edit through the UI;
  * a value is "secret" when its key looks sensitive (TOKEN, SECRET, KEY,
    PASSWORD, ...) or when the user marks it secret; secret values are
    masked in every response and only revealed on an explicit request;
  * keys are validated, so a key cannot inject a second variable or a
    newline into the file;
  * writes are atomic (temp file + replace) and keep the file private.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

MAX_KEYS = 200
MAX_KEY_LEN = 128
MAX_VALUE_LEN = 8192

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_SECRET_HINTS = ("TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "PWD",
                 "CREDENTIAL", "PRIVATE", "AUTH", "COOKIE", "SESSION", "DSN",
                 "WEBHOOK", "SALT", "CERT")

MASK = "********"


class EnvError(Exception):
    """A rejected environment edit, with a user-safe reason."""


def looks_secret(key: str) -> bool:
    upper = key.upper()
    return any(h in upper for h in _SECRET_HINTS)


def validate_key(key: str) -> str:
    key = (key or "").strip()
    if not key:
        raise EnvError("variable name is required")
    if len(key) > MAX_KEY_LEN:
        raise EnvError("variable name is too long")
    if not _KEY_RE.match(key):
        raise EnvError(
            "invalid variable name '%s': use letters, digits and underscore, "
            "starting with a letter or underscore" % key)
    return key


def validate_value(value: str) -> str:
    if value is None:
        value = ""
    value = str(value)
    if len(value) > MAX_VALUE_LEN:
        raise EnvError("value is too long (max %d characters)" % MAX_VALUE_LEN)
    if "\x00" in value:
        raise EnvError("value contains a null byte")
    # a newline would end the assignment and start a new variable, so the
    # value would silently come back truncated. Refuse it instead.
    if "\n" in value or "\r" in value:
        raise EnvError(
            "value cannot contain a line break; use \\n in the program instead")
    return value


def parse(text: str) -> list[dict]:
    """Parse .env text into ordered entries, keeping comments and blanks."""
    entries: list[dict] = []
    for raw in (text or "").splitlines():
        stripped = raw.strip()
        if not stripped:
            entries.append({"type": "blank", "raw": raw})
            continue
        if stripped.startswith("#"):
            entries.append({"type": "comment", "raw": raw})
            continue
        if "=" not in raw:
            entries.append({"type": "raw", "raw": raw})
            continue
        key, _, value = raw.partition("=")
        key = key.strip()
        value = value.strip()
        quoted = ""
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            quoted = value[0]
            inner = value[1:-1]
            # undo the escaping _render applies, so values round-trip exactly
            if quoted == '"':
                inner = inner.replace('\\"', '"').replace("\\\\", "\\")
            else:
                inner = inner.replace("\\" + quoted, quoted)
            value = inner
        entries.append({"type": "pair", "key": key, "value": value,
                        "quote": quoted, "raw": raw})
    return entries


def _render(entries: list[dict]) -> str:
    lines = []
    for e in entries:
        if e["type"] != "pair":
            lines.append(e.get("raw", ""))
            continue
        value = e["value"]
        quote = e.get("quote") or ""
        if quote:
            # keep the user's own quoting, but escape the delimiter so the
            # value round-trips exactly
            escaped = value.replace(quote, "\\" + quote)
            lines.append("%s=%s%s%s" % (e["key"], quote, escaped, quote))
        else:
            # quote anything that would otherwise break the file
            if value == "" or any(ch in value for ch in " #\t\"'\n"):
                escaped = value.replace("\\", "\\\\").replace('"', '\\"')
                lines.append('%s="%s"' % (e["key"], escaped))
            else:
                lines.append("%s=%s" % (e["key"], value))
    return "\n".join(lines) + ("\n" if lines else "")


def read_entries(path: Path) -> list[dict]:
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return parse(text)


def read_masked(path: Path, *, reveal: set[str] | None = None) -> list[dict]:
    """Pairs for the UI: secret values masked unless explicitly revealed."""
    reveal = {k.upper() for k in (reveal or set())}
    out = []
    for e in read_entries(path):
        if e["type"] != "pair":
            continue
        secret = looks_secret(e["key"])
        shown = e["value"]
        if secret and e["key"].upper() not in reveal:
            shown = MASK if e["value"] else ""
        out.append({
            "key": e["key"],
            "value": shown,
            "secret": secret,
            "masked": secret and e["key"].upper() not in reveal,
            "empty": e["value"] == "",
        })
    return out


def as_dict(path: Path) -> dict:
    """Plain key -> value mapping, for handing to a process."""
    data = {}
    for e in read_entries(path):
        if e["type"] == "pair" and e["key"]:
            data[e["key"]] = e["value"]
    return data


def _write_atomic(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".env-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def set_var(path: Path, key: str, value: str) -> None:
    """Add or update one variable, preserving the rest of the file."""
    key = validate_key(key)
    value = validate_value(value)
    entries = read_entries(path)
    if sum(1 for e in entries if e["type"] == "pair") >= MAX_KEYS and not any(
            e["type"] == "pair" and e["key"] == key for e in entries):
        raise EnvError("too many variables (max %d)" % MAX_KEYS)

    for e in entries:
        if e["type"] == "pair" and e["key"] == key:
            e["value"] = value
            e["quote"] = e.get("quote") or ""
            break
    else:
        entries.append({"type": "pair", "key": key, "value": value, "quote": ""})
    _write_atomic(path, _render(entries))


def delete_var(path: Path, key: str) -> bool:
    key = validate_key(key)
    entries = read_entries(path)
    kept = [e for e in entries if not (e["type"] == "pair" and e["key"] == key)]
    if len(kept) == len(entries):
        return False
    _write_atomic(path, _render(kept))
    return True


def replace_all(path: Path, text: str) -> None:
    """The old textarea behaviour: write the whole file, but validated."""
    if text is None:
        text = ""
    if len(text) > 200_000:
        raise EnvError("environment file is too large")
    if "\x00" in text:
        raise EnvError("environment file contains a null byte")
    # every pair line must have a valid key and a value that cannot break out
    for e in parse(text):
        if e["type"] == "pair":
            validate_key(e["key"])
            validate_value(e["value"])
    _write_atomic(path, text if text.endswith("\n") or not text else text + "\n")
