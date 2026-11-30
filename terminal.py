"""
Safe in-panel terminal for a project.

The panel runs on the user's own machine, so a terminal that executes
arbitrary shell strings is a remote-code-execution hole the moment the panel
is reachable by anyone else. This module gives a real terminal without that
hole:

  * no shell, ever: the command line is split with shlex and executed as an
    argv list, so `;`, `|`, `&&`, backticks and `$(...)` are literal text
    rather than operators;
  * an allowlist of executables, each with an allowlist of subcommands;
  * every argument that looks like a path is resolved and must stay inside
    the project directory, so `cat ../../.panel_password` is refused;
  * the working directory is the project directory and cannot be changed;
  * a wall-clock timeout and an output ceiling, with the whole process tree
    killed when either is hit;
  * a scrubbed environment: panel secrets (password, secret key, session
    cookie settings) are never handed to a command.

Anything the allowlist does not cover is refused with a clear reason instead
of being silently attempted.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

IS_WINDOWS = os.name == "nt"

MAX_OUTPUT_CHARS = 200_000
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 120
MAX_ARGS = 64
MAX_ARG_LEN = 512

# Environment variables the panel must never leak into a command.
_SECRET_ENV = {
    "PANEL_PASSWORD", "SECRET_KEY", "SESSION_COOKIE_SECURE", "PANEL_HTTPS",
    "PANEL_PASSWORD_HASH", "FLASK_SECRET_KEY",
}

# Commands implemented in-process rather than as a subprocess. They behave
# identically on Windows and POSIX (where `cat`/`pwd`/`ls` are shell builtins
# or aliases with no executable behind them), they cannot spawn anything, and
# every path they touch is checked against the project root.
BUILTINS = {"pwd", "ls", "dir", "cat", "type", "head", "tail", "echo", "wc", "grep"}

MAX_BUILTIN_FILE = 4 * 1024 * 1024

# executable -> allowed subcommands (None = any argument allowed)
ALLOWED: dict[str, set[str] | None] = {
    "git": {"status", "log", "diff", "branch", "remote", "show", "rev-parse",
            "ls-files", "add", "commit", "pull", "fetch", "checkout", "switch",
            "stash", "restore", "config", "init", "describe", "tag", "reset",
            "clean", "clone"},
    "python": None,
    "python3": None,
    "pip": {"install", "list", "freeze", "show", "uninstall", "check"},
    "pytest": None,
    "ls": None,
    "dir": None,
    "cat": None,
    "type": None,
    "head": None,
    "tail": None,
    "wc": None,
    "grep": None,
    "find": None,
    "which": None,
    "where": None,
    "echo": None,
    "pwd": None,
    "node": None,
    "npm": {"install", "run", "list", "ci", "test"},
}

# git subcommands that can execute code or rewrite history irreversibly.
GIT_BLOCKED = {
    "config": ("--global", "--system", "--edit", "-e"),
    "clean": ("-x", "-X", "-fdx", "-fX"),
    "reset": ("--hard",),
}

# arguments that are never acceptable regardless of executable
BLOCKED_ARGS = {
    "--upload-pack", "--receive-pack", "--exec", "--exec-path",
    "-c",  # git -c can set core.pager / hooks
}

# `python -m <module>` runs a library as a program, which is a second
# allowlist: http.server opens a network listener, venv/ensurepip write
# outside the project, and anything not listed here is simply not run.
ALLOWED_MODULES = {"pytest", "pip", "unittest", "json.tool", "compileall",
                   "py_compile", "doctest", "timeit", "venv"}

# modules that must never be run even if someone widens the list above
BLOCKED_MODULES = {"http.server", "httpserver", "socketserver", "ftplib",
                   "smtpd", "webbrowser", "antigravity", "this", "ensurepip"}

# pip subcommands that execute code from the network at install time
PIP_INSTALL_FLAGS_BLOCKED = {"--index-url", "-i", "--extra-index-url",
                             "--trusted-host", "--find-links", "-f"}

SHELL_META = set(";|&`$><\n\r")


class TerminalError(Exception):
    """A refused command, with a reason safe to show the user."""


def _scrubbed_env(project_env: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() not in _SECRET_ENV}
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # never let git or python prompt interactively: there is no tty
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "echo"
    env["PIP_NO_INPUT"] = "1"
    if project_env:
        for k, v in project_env.items():
            if k.upper() in _SECRET_ENV:
                continue
            env[str(k)] = str(v)
    return env


def _looks_like_path(arg: str) -> bool:
    if not arg or arg.startswith("-"):
        return False
    return ("/" in arg or "\\" in arg or arg in (".", "..")
            or arg.startswith("~") or (len(arg) > 1 and arg[1] == ":"))


def _check_path_arg(arg: str, root: Path) -> None:
    """A path argument must resolve inside the project directory.

    The containment check is the real control. Rejecting absolute paths and
    "~" up front is only a convenience: a path like "....//x" passes every
    textual test and still resolves inside the project, which is harmless,
    while a path that resolves outside is refused no matter how it is spelled.
    """
    raw = arg.replace("\\", "/")
    if raw.startswith("~"):
        raise TerminalError("home-relative paths are not allowed: %s" % arg)
    if raw.startswith("/") or (len(raw) > 1 and raw[1] == ":"):
        raise TerminalError("absolute paths are not allowed: %s" % arg)
    # a null byte or control character can truncate a path inside the OS
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise TerminalError("control character in path: %r" % arg)
    candidate = (root / raw)
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError):
        raise TerminalError("unresolvable path: %s" % arg)
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise TerminalError("path escapes the project directory: %s" % arg)


def parse(command: str) -> list[str]:
    """Split a command line into argv. Refuses shell syntax outright."""
    if not command or not command.strip():
        raise TerminalError("empty command")
    if len(command) > 4000:
        raise TerminalError("command too long")
    if any(ch in SHELL_META for ch in command):
        raise TerminalError(
            "shell operators (; | & $ > < `) are not supported. "
            "Run one command at a time.")
    try:
        argv = shlex.split(command, posix=not IS_WINDOWS)
    except ValueError as exc:
        raise TerminalError("cannot parse command: %s" % exc)
    if not argv:
        raise TerminalError("empty command")
    if len(argv) > MAX_ARGS:
        raise TerminalError("too many arguments")
    for a in argv:
        if len(a) > MAX_ARG_LEN:
            raise TerminalError("argument too long")
        if "\x00" in a:
            raise TerminalError("null byte in argument")
        # control characters can truncate a path inside the OS, so they are
        # refused on every argument, not only on ones that look like paths
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in a):
            raise TerminalError("control character in argument: %r" % a)
    return argv


def validate(argv: list[str], root: Path) -> list[str]:
    """Check the command against the allowlist and the project boundary."""
    exe = os.path.basename(argv[0]).lower()
    if exe.endswith(".exe"):
        exe = exe[:-4]
    if exe not in ALLOWED:
        raise TerminalError(
            "'%s' is not an allowed command. Allowed: %s"
            % (argv[0], ", ".join(sorted(ALLOWED))))
    if exe not in BUILTINS and shutil.which(argv[0]) is None \
            and not (root / argv[0]).exists():
        raise TerminalError("command not found: %s" % argv[0])

    args = argv[1:]
    for a in args:
        if a in BLOCKED_ARGS:
            raise TerminalError("argument not allowed: %s" % a)

    sub = ALLOWED[exe]
    if sub is not None:
        # the first non-flag argument is the subcommand
        first = next((a for a in args if not a.startswith("-")), None)
        if first is None:
            raise TerminalError("%s needs a subcommand (%s)"
                                % (exe, ", ".join(sorted(sub))))
        if first not in sub:
            raise TerminalError(
                "%s %s is not allowed. Allowed: %s"
                % (exe, first, ", ".join(sorted(sub))))
        if exe == "git":
            blocked = GIT_BLOCKED.get(first, ())
            for a in args:
                if a in blocked:
                    raise TerminalError("git %s %s is not allowed" % (first, a))
            # a repo path argument must stay inside the project
            for a in args:
                if _looks_like_path(a):
                    _check_path_arg(a, root)
        if exe == "pip" and first == "install":
            for a in args:
                if a in PIP_INSTALL_FLAGS_BLOCKED or \
                        a.split("=", 1)[0] in PIP_INSTALL_FLAGS_BLOCKED:
                    raise TerminalError(
                        "pip install %s is not allowed: it can point pip at an "
                        "untrusted index or a local path" % a)

    # `python -m <module>`: the module itself needs approval
    if exe in ("python", "python3"):
        for i, a in enumerate(args):
            if a == "-m":
                if i + 1 >= len(args):
                    raise TerminalError("python -m needs a module name")
                module = args[i + 1]
                if module in BLOCKED_MODULES:
                    raise TerminalError(
                        "python -m %s is not allowed" % module)
                if module not in ALLOWED_MODULES:
                    raise TerminalError(
                        "python -m %s is not allowed. Allowed modules: %s"
                        % (module, ", ".join(sorted(ALLOWED_MODULES))))
                break

    for a in args:
        if _looks_like_path(a):
            _check_path_arg(a, root)
    return argv


class Result:
    def __init__(self, argv, code, output, duration, timed_out=False, truncated=False):
        self.argv = argv
        self.code = code
        self.output = output
        self.duration = duration
        self.timed_out = timed_out
        self.truncated = truncated

    def to_dict(self) -> dict:
        return {
            "command": " ".join(self.argv),
            "code": self.code,
            "output": self.output,
            "duration": round(self.duration, 3),
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "ok": self.code == 0 and not self.timed_out,
        }


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _builtin_paths(args: list[str], root: Path) -> list[Path]:
    """Resolve the file arguments of a builtin, refusing anything outside."""
    paths = []
    for a in args:
        if a.startswith("-"):
            continue
        raw = a.replace("\\", "/")
        if raw.startswith("~") or raw.startswith("/") or \
                (len(raw) > 1 and raw[1] == ":"):
            raise TerminalError("absolute paths are not allowed: %s" % a)
        target = (root / raw).resolve()
        try:
            target.relative_to(root.resolve())
        except ValueError:
            raise TerminalError("path escapes the project directory: %s" % a)
        paths.append(target)
    return paths


def _read_text(path: Path) -> str:
    if not path.exists():
        raise TerminalError("no such file: %s" % path.name)
    if path.is_dir():
        raise TerminalError("%s is a directory" % path.name)
    if path.stat().st_size > MAX_BUILTIN_FILE:
        raise TerminalError("%s is too large to display" % path.name)
    return path.read_text(encoding="utf-8", errors="replace")


def _run_builtin(argv: list[str], root: Path) -> Result:
    """Execute one of the in-process commands. No subprocess, no shell."""
    started = time.time()
    exe = os.path.basename(argv[0]).lower().replace(".exe", "")
    args = argv[1:]
    flags = [a for a in args if a.startswith("-")]
    operands = [a for a in args if not a.startswith("-")]
    paths = _builtin_paths(operands, root)
    out: list[str] = []
    code = 0

    if exe in ("pwd",):
        out.append(str(root.resolve()))

    elif exe in ("ls", "dir"):
        target = paths[0] if paths else root
        if not target.exists():
            raise TerminalError("no such directory: %s" % target.name)
        if target.is_file():
            out.append(target.name)
        else:
            for child in sorted(target.iterdir(),
                                key=lambda p: (not p.is_dir(), p.name.lower())):
                if child.name in (".venv", "__pycache__"):
                    continue
                out.append(child.name + ("/" if child.is_dir() else ""))

    elif exe in ("cat", "type"):
        if not paths:
            raise TerminalError("%s needs a file name" % exe)
        for p in paths:
            out.append(_read_text(p))

    elif exe in ("head", "tail"):
        count = 10
        for f in flags:
            body = f.lstrip("-")
            if body.isdigit():
                count = int(body)
            elif body in ("n", "lines"):
                pass
        if "n" in flags:
            for i, a in enumerate(args):
                if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                    count = int(args[i + 1])
        if not paths:
            raise TerminalError("%s needs a file name" % exe)
        for p in paths:
            lines = _read_text(p).splitlines()
            out.extend(lines[:count] if exe == "head" else lines[-count:])

    elif exe == "wc":
        if paths:
            for p in paths:
                text = _read_text(p)
                out.append("%8d %8d %8d %s" % (text.count("\n"),
                                               len(text.split()),
                                               len(text), p.name))
        else:
            raise TerminalError("wc needs a file name")

    elif exe == "grep":
        # grep PATTERN [FILE...]
        if not operands:
            raise TerminalError("grep needs a pattern")
        pattern = operands[0]
        targets = paths[1:] if len(paths) > 1 else (
            paths if len(operands) > 1 else [])
        if not targets:
            raise TerminalError("grep needs a file name")
        try:
            rx = re.compile(pattern, re.IGNORECASE if "-i" in flags else 0)
        except re.error as exc:
            raise TerminalError("invalid pattern: %s" % exc)
        for p in targets:
            for n, line in enumerate(_read_text(p).splitlines(), 1):
                if rx.search(line):
                    out.append("%s:%d:%s" % (p.name, n, line))
        if not out:
            code = 1

    elif exe == "echo":
        out.append(" ".join(operands))

    text = "\n".join(out)
    if text:
        text += "\n"
    return Result(argv, code, text, time.time() - started)


def _pump(stream, sink: dict) -> None:
    """Drain a pipe in a background thread.

    Reading has to happen off the main thread: a blocking readline() on a
    silent child never returns, so a deadline checked inside the read loop
    would never fire. The main thread owns the deadline instead, and this
    thread only keeps the pipe from filling up.
    """
    try:
        for line in iter(stream.readline, ""):
            if sink["truncated"]:
                continue          # keep draining, stop accumulating
            if sink["size"] < MAX_OUTPUT_CHARS:
                sink["chunks"].append(line)
                sink["size"] += len(line)
            else:
                sink["truncated"] = True
    except (ValueError, OSError):
        pass                      # pipe closed under us: normal on kill


def run(command: str, root: Path, *, timeout: int = DEFAULT_TIMEOUT,
        project_env: dict | None = None, python_exe: str | None = None) -> Result:
    """Validate and execute one command inside the project directory."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise TerminalError("project directory does not exist")

    argv = validate(parse(command), root)
    timeout = max(1, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))

    # in-process commands never spawn anything, so they cannot hang or escape
    if os.path.basename(argv[0]).lower().replace(".exe", "") in BUILTINS:
        return _run_builtin(argv, root)

    # run the project's own interpreter when the command is python/pip
    exe = os.path.basename(argv[0]).lower().replace(".exe", "")
    if python_exe and exe in ("python", "python3", "pip", "pytest"):
        if Path(python_exe).exists():
            if exe == "pip":
                argv = [python_exe, "-m", "pip"] + argv[1:]
            elif exe == "pytest":
                argv = [python_exe, "-m", "pytest"] + argv[1:]
            else:
                argv = [python_exe] + argv[1:]

    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True

    started = time.time()
    try:
        proc = subprocess.Popen(
            argv, cwd=str(root), env=_scrubbed_env(project_env),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, text=True, bufsize=1,
            encoding="utf-8", errors="replace", **kwargs)
    except (OSError, ValueError) as exc:
        raise TerminalError("cannot run command: %s" % exc)

    sink = {"chunks": [], "size": 0, "truncated": False}
    reader = threading.Thread(target=_pump, args=(proc.stdout, sink), daemon=True)
    reader.start()

    timed_out = False
    try:
        # the deadline lives here, so it fires whether or not the child talks
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    finally:
        # the pipe closes when the child (and its tree) is gone
        reader.join(timeout=5)
        try:
            proc.stdout.close()
        except Exception:
            pass

    output = "".join(sink["chunks"])
    if sink["truncated"]:
        output += "\n[output truncated at %d characters]\n" % MAX_OUTPUT_CHARS
    if timed_out:
        output += "\n[timed out after %ds; process tree killed]\n" % timeout
    return Result(argv, proc.returncode, output, time.time() - started,
                  timed_out=timed_out, truncated=sink["truncated"])


def allowed_commands() -> list[str]:
    """For the UI: what the terminal will accept."""
    return sorted(ALLOWED)
