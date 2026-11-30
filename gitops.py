"""
GitHub import: clone a repository into a project, and pull updates into it.

Security decisions that matter here:

  * only https:// and ssh:// (or git@host:path) URLs are accepted. file://,
    ext::, and local paths are refused, because git will happily run a
    command or read the panel's own filesystem through them;
  * the URL is validated before it reaches git, and passed as a single argv
    entry, so no shell is involved;
  * credentials are never stored. A token, when supplied, is used once for
    the operation and never written to disk or to the log;
  * every message from git is redacted for URL-embedded credentials before
    it is shown or logged;
  * clone refuses to run into a non-empty directory, so existing project
    files are never overwritten;
  * pull refuses when the working tree has local changes, so a pull cannot
    silently discard the user's edits.

The module drives the real `git` binary; there is no reimplementation.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

IS_WINDOWS = os.name == "nt"

MAX_URL_LEN = 500
GIT_TIMEOUT = 300

# hosts we accept. Anything else must be added deliberately.
ALLOWED_HOSTS = {"github.com", "www.github.com", "gitlab.com", "bitbucket.org"}

_URL_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")
_SSH_RE = re.compile(r"^[\w.-]+@[\w.-]+:[\w./~-]+$")
# user:pass@host or token@host inside a URL
_CRED_RE = re.compile(r"(?P<scheme>\w+://)(?P<user>[^/@\s:]+)(?::(?P<pw>[^/@\s]+))?@")


class GitError(Exception):
    """A refused or failed git operation, with a user-safe message."""


def redact(text: str) -> str:
    """Strip credentials out of anything git printed."""
    if not text:
        return ""
    out = _CRED_RE.sub(lambda m: m.group("scheme") + "***@", text)
    # a bare token echoed on its own line
    out = re.sub(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b", "***", out)
    out = re.sub(r"\b(github_pat_[A-Za-z0-9_]{20,})\b", "***", out)
    return out


def validate_url(url: str) -> str:
    """Normalise and validate a repository URL. Raises GitError."""
    if not url or not isinstance(url, str):
        raise GitError("repository URL is required")
    url = url.strip()
    if len(url) > MAX_URL_LEN:
        raise GitError("repository URL is too long")
    if "\x00" in url or "\n" in url or "\r" in url:
        raise GitError("repository URL contains invalid characters")

    # scp-style ssh: git@github.com:user/repo.git
    if _SSH_RE.match(url):
        host = url.split("@", 1)[1].split(":", 1)[0].lower()
        if host not in ALLOWED_HOSTS:
            raise GitError("host not allowed: %s (allowed: %s)"
                           % (host, ", ".join(sorted(ALLOWED_HOSTS))))
        return url

    if not _URL_RE.match(url):
        raise GitError("repository URL contains invalid characters")

    parsed = urlparse(url)
    if parsed.scheme not in ("https", "ssh"):
        raise GitError(
            "only https:// and ssh:// URLs are allowed (got '%s')"
            % (parsed.scheme or "no scheme"))
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise GitError("host not allowed: %s (allowed: %s)"
                       % (host or "(none)", ", ".join(sorted(ALLOWED_HOSTS))))
    if not parsed.path or parsed.path in ("/", ""):
        raise GitError("repository URL has no owner/repo path")
    # a .git suffix is fine; a path with .. is not
    if ".." in parsed.path:
        raise GitError("repository URL path is invalid")
    return url


def _git_binary() -> str:
    exe = shutil.which("git")
    if not exe:
        raise GitError("git is not installed or not on PATH")
    return exe


def _env() -> dict:
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("PANEL_PASSWORD", "SECRET_KEY")}
    env["GIT_TERMINAL_PROMPT"] = "0"     # never block waiting for a password
    env["GIT_ASKPASS"] = "echo"
    env["GCM_INTERACTIVE"] = "never"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _run(args: list[str], cwd: Path, *, timeout: int = GIT_TIMEOUT,
         token: str | None = None) -> subprocess.CompletedProcess:
    """Run git with an argv list. The token, if any, goes in via env only."""
    env = _env()
    cmd = [_git_binary()] + args
    if token:
        # an askpass helper that prints the token: it never touches disk
        helper = _askpass_script()
        env["GIT_ASKPASS"] = helper
        env["ARO_GIT_TOKEN"] = token
        env["GIT_USERNAME"] = "x-access-token"
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        raise GitError("git timed out after %ds" % timeout)
    except OSError as exc:
        raise GitError("cannot run git: %s" % exc)


_ASKPASS_PATH: Path | None = None


def _askpass_script() -> str:
    """A tiny helper that answers git's credential prompt from the env."""
    global _ASKPASS_PATH
    if _ASKPASS_PATH and _ASKPASS_PATH.exists():
        return str(_ASKPASS_PATH)
    import tempfile
    if IS_WINDOWS:
        body = "@echo off\r\nif \"%1\"==\"\" exit /b 1\r\necho %ARO_GIT_TOKEN%\r\n"
        suffix = ".bat"
    else:
        body = "#!/bin/sh\nprintf '%s\\n' \"$ARO_GIT_TOKEN\"\n"
        suffix = ".sh"
    fd, path = tempfile.mkstemp(prefix="aro-askpass-", suffix=suffix)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(body)
    p = Path(path)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    _ASKPASS_PATH = p
    return str(p)


def is_repo(path: Path) -> bool:
    return (Path(path) / ".git").exists()


def clone(url: str, dest: Path, *, token: str | None = None,
          depth: int | None = None) -> dict:
    """Clone `url` into `dest`. `dest` must be empty or absent."""
    url = validate_url(url)
    dest = Path(dest)
    if dest.exists():
        try:
            existing = [p for p in dest.iterdir()]
        except OSError as exc:
            raise GitError("cannot read target directory: %s" % exc)
        if existing:
            raise GitError(
                "target project is not empty (%d entries). "
                "Clone needs an empty project so nothing is overwritten."
                % len(existing))
    dest.mkdir(parents=True, exist_ok=True)

    args = ["clone", "--no-hardlinks"]
    if depth:
        args += ["--depth", str(int(depth))]
    args += [url, "."]
    result = _run(args, dest, token=token)
    out = redact((result.stdout or "") + (result.stderr or ""))
    if result.returncode != 0:
        # do not leave a half-cloned directory behind
        try:
            for child in dest.iterdir():
                if child.name == ".git":
                    shutil.rmtree(child, ignore_errors=True)
                elif child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
        except OSError:
            pass
        raise GitError("clone failed: %s" % (out.strip()[-800:] or "unknown error"))
    return {"ok": True, "url": redact(url), "output": out.strip()[-2000:],
            "branch": current_branch(dest)}


def pull(dest: Path, *, token: str | None = None) -> dict:
    """Pull into an existing repository, refusing to clobber local changes."""
    dest = Path(dest)
    if not is_repo(dest):
        raise GitError("this project is not a git repository")
    if dirty(dest):
        raise GitError(
            "the project has uncommitted changes. Commit or discard them "
            "before pulling, so nothing is lost.")

    remote = _run(["remote", "get-url", "origin"], dest)
    if remote.returncode != 0:
        raise GitError("this repository has no 'origin' remote")
    remote_url = redact(remote.stdout.strip())
    validate_url(remote.stdout.strip())

    result = _run(["pull", "--ff-only"], dest, token=token)
    out = redact((result.stdout or "") + (result.stderr or ""))
    if result.returncode != 0:
        raise GitError("pull failed: %s" % (out.strip()[-800:] or "unknown error"))
    return {"ok": True, "remote": remote_url, "output": out.strip()[-2000:],
            "branch": current_branch(dest)}


def dirty(dest: Path) -> bool:
    r = _run(["status", "--porcelain"], Path(dest))
    return bool(r.stdout.strip())


def current_branch(dest: Path) -> str:
    r = _run(["rev-parse", "--abbrev-ref", "HEAD"], Path(dest))
    return r.stdout.strip() if r.returncode == 0 else ""


def status(dest: Path) -> dict:
    """Small summary for the UI: branch, remote, dirty, last commit."""
    dest = Path(dest)
    if not is_repo(dest):
        return {"repo": False}
    branch = current_branch(dest)
    remote = _run(["remote", "get-url", "origin"], dest)
    last = _run(["log", "-1", "--pretty=%h|%an|%ar|%s"], dest)
    parts = (last.stdout.strip().split("|", 3) + ["", "", "", ""])[:4]
    return {
        "repo": True,
        "branch": branch,
        "remote": redact(remote.stdout.strip()) if remote.returncode == 0 else "",
        "dirty": dirty(dest),
        "commit": parts[0],
        "author": parts[1],
        "when": parts[2],
        "subject": parts[3],
    }


def init(dest: Path) -> dict:
    """Turn an existing project into a repository (no remote)."""
    dest = Path(dest)
    if is_repo(dest):
        return {"ok": True, "already": True}
    r = _run(["init"], dest)
    if r.returncode != 0:
        raise GitError("git init failed: %s" % redact(r.stderr)[-400:])
    return {"ok": True, "already": False}
