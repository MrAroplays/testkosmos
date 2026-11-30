"""
Advanced log reading: search, filter, download, error extraction.

The console log is already bounded by applog.RotatingLog. This module adds
the read side the UI needs: filter by level, search text, pull out tracebacks
as structured blocks, and produce a downloadable slice.

Everything is line-oriented and bounded, so a large log cannot blow up the
response or the browser.
"""

from __future__ import annotations

import re
from pathlib import Path

MAX_LINES = 5000
MAX_BYTES = 2 * 1024 * 1024

LEVELS = ("error", "warn", "info", "debug")

_ERROR_RE = re.compile(
    r"(\bTraceback \(most recent call last\)|\b\w*Error\b|\b\w*Exception\b|"
    r"\bCRITICAL\b|\bFATAL\b|\bfailed\b|\bexception\b)", re.IGNORECASE)
_WARN_RE = re.compile(r"(\bWARNING\b|\bwarn(ing)?\b|\bdeprecat)", re.IGNORECASE)
_DEBUG_RE = re.compile(r"(\bDEBUG\b|\btrace\b)", re.IGNORECASE)


def level_of(line: str) -> str:
    if _ERROR_RE.search(line):
        return "error"
    if _WARN_RE.search(line):
        return "warn"
    if _DEBUG_RE.search(line):
        return "debug"
    return "info"


def read_lines(path: Path, *, limit: int = MAX_LINES) -> list[str]:
    """The tail of a log, bounded by lines and bytes."""
    path = Path(path)
    try:
        if not path.exists():
            return []
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > MAX_BYTES:
                fh.seek(size - MAX_BYTES)
            data = fh.read()
    except OSError:
        return []
    text = data.decode("utf-8", "replace")
    lines = text.splitlines()
    if len(lines) > limit:
        lines = lines[-limit:]
    return lines


def filter_lines(lines: list[str], *, query: str = "", level: str = "",
                 invert: bool = False) -> list[dict]:
    """Annotate and filter lines. Returns [{n, text, level}]."""
    q = (query or "").strip().lower()
    level = (level or "").strip().lower()
    out = []
    for i, line in enumerate(lines, 1):
        lvl = level_of(line)
        if level and level in LEVELS and lvl != level:
            continue
        if q and (q in line.lower()) == invert:
            continue
        out.append({"n": i, "text": line, "level": lvl})
    return out


def errors(lines: list[str], *, limit: int = 20) -> list[dict]:
    """Group tracebacks into blocks: the header line plus its context."""
    blocks = []
    i = 0
    n = len(lines)
    while i < n and len(blocks) < limit:
        line = lines[i]
        if "Traceback (most recent call last)" in line:
            block = [line]
            j = i + 1
            # a traceback ends at the exception line
            while j < n and j - i < 60:
                block.append(lines[j])
                if re.match(r"^\w*(Error|Exception)\b", lines[j].strip()) or \
                        re.match(r"^\w+(\.\w+)*(Error|Exception):", lines[j].strip()):
                    j += 1
                    break
                j += 1
            blocks.append({"line": i + 1, "text": "\n".join(block),
                           "level": "error"})
            i = j
            continue
        if level_of(line) == "error":
            blocks.append({"line": i + 1, "text": line, "level": "error"})
        i += 1
    return blocks


def stats(lines: list[str]) -> dict:
    counts = {"error": 0, "warn": 0, "info": 0, "debug": 0}
    for line in lines:
        counts[level_of(line)] += 1
    return {"lines": len(lines), **counts}


def download_slice(path: Path, *, query: str = "", level: str = "",
                   limit: int = MAX_LINES) -> str:
    """Text for a download: the filtered view, or the whole tail."""
    lines = read_lines(path, limit=limit)
    if not query and not level:
        return "\n".join(lines) + ("\n" if lines else "")
    kept = filter_lines(lines, query=query, level=level)
    return "\n".join(item["text"] for item in kept) + ("\n" if kept else "")
