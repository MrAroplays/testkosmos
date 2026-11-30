"""
Project backups: create, list, download, restore, delete.

A backup is a zip of the project's source, taken with the same safety rules
as an upload: the archive is written by us, so the risk is on the restore
side, and restore goes through security.safe_extract (path containment, entry
count, unpacked size, compression ratio).

Backups live outside the project directory, under DATA_DIR/.backups/<project>/,
so a backup never ends up inside the tree it is backing up and never gets
included in a later backup.

Restore is deliberately conservative: it extracts into a staging directory
first, verifies it, and only then swaps it into place, keeping the previous
tree as a rollback copy. A failed restore leaves the project untouched.
"""

from __future__ import annotations

import os
import shutil
import time
import zipfile
from pathlib import Path

import security as sec

MAX_BACKUPS_PER_PROJECT = 20
EXCLUDE_DIRS = {".venv", "__pycache__", ".runtime", ".git", "node_modules", ".pytest_cache"}
EXCLUDE_FILES = {"upload.zip", "export.zip", "autostart", "console.log"}


class BackupError(Exception):
    """A refused or failed backup operation."""


def backups_root(data_dir: Path) -> Path:
    root = Path(data_dir) / ".backups"
    root.mkdir(parents=True, exist_ok=True)
    return root


def project_backup_dir(data_dir: Path, name: str) -> Path:
    safe = "".join(c for c in name if c.isalnum() or c in "-_")[:80] or "project"
    d = backups_root(data_dir) / safe
    d.mkdir(parents=True, exist_ok=True)
    return d


def _iter_files(project_dir: Path):
    """Source files worth backing up, with a stable order."""
    project_dir = Path(project_dir)
    for path in sorted(project_dir.rglob("*")):
        rel = path.relative_to(project_dir)
        if any(part in EXCLUDE_DIRS for part in rel.parts):
            continue
        if not path.is_file():
            continue
        if path.name in EXCLUDE_FILES:
            continue
        # console.log.1, console.log.2 ...
        if path.name.startswith("console.log"):
            continue
        if path.stat().st_size > 64 * 1024 * 1024:
            continue
        yield path, rel


def create(data_dir: Path, name: str, project_dir: Path, *, label: str = "") -> dict:
    """Zip the project source into a new backup. Returns its metadata."""
    project_dir = Path(project_dir)
    if not project_dir.is_dir():
        raise BackupError("project directory does not exist")

    out_dir = project_backup_dir(data_dir, name)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    safe_label = "".join(c for c in (label or "") if c.isalnum() or c in "-_")[:40]
    filename = "%s%s.zip" % (stamp, ("-" + safe_label) if safe_label else "")
    target = out_dir / filename

    count = 0
    try:
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
            for path, rel in _iter_files(project_dir):
                z.write(path, rel.as_posix())
                count += 1
    except OSError as exc:
        target.unlink(missing_ok=True)
        raise BackupError("cannot write backup: %s" % exc)

    _prune(out_dir)
    return {
        "file": filename,
        "size": target.stat().st_size,
        "files": count,
        "created": stamp,
        "label": safe_label,
    }


def _prune(out_dir: Path) -> None:
    """Keep only the newest MAX_BACKUPS_PER_PROJECT archives."""
    try:
        archives = sorted(out_dir.glob("*.zip"), key=lambda p: p.stat().st_mtime,
                          reverse=True)
    except OSError:
        return
    for old in archives[MAX_BACKUPS_PER_PROJECT:]:
        try:
            old.unlink()
        except OSError:
            pass


def list_backups(data_dir: Path, name: str) -> list[dict]:
    out_dir = project_backup_dir(data_dir, name)
    items = []
    for f in out_dir.glob("*.zip"):
        try:
            st = f.stat()
        except OSError:
            continue
        items.append({
            "file": f.name,
            "size": st.st_size,
            "mtime": st.st_mtime,
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
        })
    items.sort(key=lambda i: i["mtime"], reverse=True)
    return items


def resolve_backup(data_dir: Path, name: str, filename: str) -> Path:
    """A backup path, refusing anything outside this project's backup dir."""
    filename = (filename or "").strip()
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise BackupError("invalid backup name")
    if not filename.endswith(".zip"):
        raise BackupError("invalid backup name")
    path = project_backup_dir(data_dir, name) / filename
    if not path.is_file():
        raise BackupError("backup not found")
    if not sec.is_inside(project_backup_dir(data_dir, name), path):
        raise BackupError("invalid backup path")
    return path


def delete(data_dir: Path, name: str, filename: str) -> None:
    path = resolve_backup(data_dir, name, filename)
    try:
        path.unlink()
    except OSError as exc:
        raise BackupError("cannot delete backup: %s" % exc)


def restore(data_dir: Path, name: str, project_dir: Path, filename: str,
            *, keep_current: bool = True) -> dict:
    """Restore a backup into the project, with a rollback copy of the current tree.

    Extraction happens in a staging directory first. Only when the whole
    archive has been extracted and validated is it swapped into place.
    """
    project_dir = Path(project_dir)
    archive = resolve_backup(data_dir, name, filename)

    staging = project_dir.parent / (".restore-%s-%d" % (name, int(time.time())))
    rollback = project_dir.parent / (".rollback-%s-%d" % (name, int(time.time())))
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)

    try:
        with sec.open_zip_checked(archive) as zf:
            # safe_extract validates the archive itself (entry count, unpacked
            # size, compression ratio) and refuses any path outside `root`
            sec.safe_extract(zf, staging, staging)
    except (sec.SecurityError, zipfile.BadZipFile, OSError) as exc:
        shutil.rmtree(staging, ignore_errors=True)
        raise BackupError("restore rejected: %s" % exc)

    # the extracted tree must be non-empty and inside the staging dir
    restored = [p for p in staging.rglob("*") if p.is_file()]
    if not restored:
        shutil.rmtree(staging, ignore_errors=True)
        raise BackupError("backup contains no files")

    moved_old = False
    try:
        if project_dir.exists():
            if keep_current:
                os.replace(project_dir, rollback)
                moved_old = True
            else:
                shutil.rmtree(project_dir, ignore_errors=True)
        os.replace(staging, project_dir)
    except OSError as exc:
        # put the original tree back if the swap failed
        if moved_old and not project_dir.exists():
            try:
                os.replace(rollback, project_dir)
            except OSError:
                pass
        shutil.rmtree(staging, ignore_errors=True)
        raise BackupError("restore failed: %s" % exc)

    # the project's venv and runtime state are not part of a backup; keep the
    # rollback copy only when the caller asked for it
    if moved_old and not keep_current:
        shutil.rmtree(rollback, ignore_errors=True)

    return {
        "files": len(restored),
        "rollback": rollback.name if moved_old else "",
    }


def discard_rollback(project_dir: Path, rollback_name: str) -> None:
    if not rollback_name:
        return
    path = Path(project_dir).parent / rollback_name
    if path.exists() and path.name.startswith(".rollback-"):
        shutil.rmtree(path, ignore_errors=True)
