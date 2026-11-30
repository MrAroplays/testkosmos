"""
Bounded console logs for AroPyHost projects.

The panel streams each project's stdout into <project>/console.log. Left
alone that file grows without limit and eventually fills the disk, so every
write goes through a size check that rotates the file first.

Rotation is size-based with a fixed number of generations:

    console.log      <- live
    console.log.1    <- previous
    console.log.2
    ...
    console.log.N    <- oldest, deleted on the next rotation

The SSE stream watches the file size and resets its read offset when the
file shrinks, so a rotation shows up as a normal "read from the top" instead
of a gap or a repeated block.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from flask import current_app

DEFAULT_MAX_BYTES = 5 * 1024 * 1024      # 5 MB per file
DEFAULT_BACKUPS = 3                      # 4 files total, ~20 MB per project


def _env_int(name: str, default: int) -> int:
    try:
        raw = os.environ.get(name, "")
        return int(raw) if str(raw).strip() else default
    except (TypeError, ValueError):
        return default


class RotatingLog:
    """A single project's console log with size-based rotation."""

    def __init__(self, path: Path, max_bytes: int = DEFAULT_MAX_BYTES,
                 backups: int = DEFAULT_BACKUPS):
        self.path = Path(path)
        # honour the configured ceiling; only guard against a nonsensical value
        self.max_bytes = max(1024, int(max_bytes))
        self.backups = max(1, int(backups))
        self._lock = threading.Lock()

    # -- rotation ---------------------------------------------------------
    def _rotate_locked(self) -> None:
        """Shift generations. Caller already holds the lock."""
        # drop the oldest generation
        oldest = self.path.with_name(self.path.name + ".%d" % self.backups)
        try:
            oldest.unlink(missing_ok=True)
        except OSError:
            pass
        for i in range(self.backups - 1, 0, -1):
            src = self.path.with_name(self.path.name + ".%d" % i)
            dst = self.path.with_name(self.path.name + ".%d" % (i + 1))
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        try:
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))
        except OSError:
            # if the rename fails, truncating is still better than growing
            try:
                self.path.write_text("", encoding="utf-8")
            except OSError:
                pass

    def rotate_if_needed(self) -> bool:
        """Rotate when the live file is at or over the ceiling."""
        with self._lock:
            try:
                if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
                    self._rotate_locked()
                    return True
            except OSError:
                pass
            return False

    # -- writing ----------------------------------------------------------
    def append(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                size = self.path.stat().st_size if self.path.exists() else 0
                if size + len(text.encode("utf-8", "replace")) > self.max_bytes and size > 0:
                    self._rotate_locked()
                with open(self.path, "a", encoding="utf-8", errors="replace") as fh:
                    fh.write(text)
            except OSError:
                pass

    # -- reading ----------------------------------------------------------
    def read_tail(self, limit: int = 20000) -> str:
        """The last `limit` characters, across the live file only.

        Reading only the live file keeps the console bounded and matches what
        the stream shows; the rotated generations stay on disk for forensics.
        """
        try:
            if not self.path.exists():
                return ""
            size = self.path.stat().st_size
            with open(self.path, "rb") as fh:
                if size > limit:
                    fh.seek(size - limit)
                data = fh.read()
            return data.decode("utf-8", "replace")
        except OSError:
            return ""

    def clear(self) -> None:
        """Empty the live log and drop the rotated generations."""
        with self._lock:
            try:
                self.path.write_text("", encoding="utf-8")
            except OSError:
                pass
            for i in range(1, self.backups + 1):
                try:
                    self.path.with_name(self.path.name + ".%d" % i).unlink(missing_ok=True)
                except OSError:
                    pass

    def size(self) -> int:
        try:
            return self.path.stat().st_size if self.path.exists() else 0
        except OSError:
            return 0


# --------------------------------------------------------------------------- #
# registry: one RotatingLog per project, configured from the app
# --------------------------------------------------------------------------- #

_logs: dict[str, RotatingLog] = {}
_logs_lock = threading.Lock()


def for_project(name: str, path: Path) -> RotatingLog:
    """The shared RotatingLog for a project, sized from app config."""
    with _logs_lock:
        log = _logs.get(name)
        if log is None or log.path != Path(path):
            try:
                max_bytes = current_app.config.get("LOG_MAX_BYTES", DEFAULT_MAX_BYTES)
                backups = current_app.config.get("LOG_BACKUPS", DEFAULT_BACKUPS)
            except RuntimeError:
                max_bytes, backups = DEFAULT_MAX_BYTES, DEFAULT_BACKUPS
            log = RotatingLog(path, max_bytes=max_bytes, backups=backups)
            _logs[name] = log
        return log


def configure(app) -> None:
    """Read rotation settings once at startup."""
    app.config.setdefault("LOG_MAX_BYTES", _env_int("LOG_MAX_MB", 5) * 1024 * 1024)
    app.config.setdefault("LOG_BACKUPS", _env_int("LOG_BACKUPS", DEFAULT_BACKUPS))
