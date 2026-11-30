"""
Interactive console: the input side of a project process.

The bug this module exists to fix
---------------------------------
The supervisor started every project with `stdout=PIPE` and no `stdin=`, so
the child inherited the panel's own stdin. That is not a pipe anyone can
write to, so `input()` inside a project either got EOF or blocked forever.
There was also no route, no UI and no queue for sending a line, and the
reader used `readline()`, which never returns a prompt that has no trailing
newline. A program printing `Password: ` showed nothing at all.

What this module provides
-------------------------
  * `Console` — the per-project input queue plus the record of what the
    program last printed, so the UI can tell "waiting for you" from "busy".
  * `detect_prompt` — decides whether the tail of the output looks like a
    question, so the console can offer an input box at the right moment.
  * `SecretFilter` — keeps passwords, codes and tokens out of the log.

Security decisions, and why
---------------------------
A console that accepts input is a console that accepts *secrets*. Three
things follow, and all three are enforced here rather than in the UI:

  1. Input is never written to the log. Not the line, not a prefix of it.
     The log records that a line was sent, and how long it was.
  2. A line sent to a prompt that looks like a password or a code is masked
     even if the program echoes it back. Programs that echo (most terminals
     do) would otherwise put the password in the log through the back door.
  3. Input is addressed to one process *generation*. A restart creates a new
     generation, so a line typed for the old process can never land in the
     new one. That is the "wrong process" guard.

Nothing here is a shell. A line is written to the stdin of a process the
panel already started for that project; it cannot start anything.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque

# ------------------------------------------------------------------ prompts
# A prompt is the tail of the output after the last newline. These patterns
# are deliberately generous: a false positive only means the UI shows an
# input box a little early, while a false negative means the user cannot
# answer a program that is waiting. The generous direction is the safe one.
_PROMPT_PATTERNS = [
    re.compile(r"[:?]\s*$"),                       # "Password: " / "Continue? "
    re.compile(r"\[\s*(y/n|yes/no|y/N|Y/n)\s*\]\s*$", re.I),
    re.compile(r"\(\s*(y/n|yes/no)\s*\)\s*$", re.I),
    re.compile(r">\s*$"),                          # ">>> " / "> "
    re.compile(r"\benter\b.*$", re.I),
    re.compile(r"\b(password|passphrase|passcode|code|token|otp|pin|secret)\b",
               re.I),
    re.compile(r"\b(phone|number|username|user|login|email|api[_ ]?key)\b", re.I),
    re.compile(r"\b(verification|verify|confirm|choose|select|input)\b", re.I),
    re.compile(r"\b(کد|رمز|گذرواژه|شماره|نام کاربری|تایید|تأیید|ورودی)\b"),
]

# A prompt that asks for a secret. Input answering one of these is masked in
# the log even when the program echoes it.
_SECRET_WORDS = re.compile(
    r"\b(password|passphrase|passcode|passwd|pwd|secret|token|otp|pin|"
    r"api[_ ]?key|apikey|auth[_ ]?code|2fa|mfa|recovery)\b", re.I)
_SECRET_WORDS_FA = re.compile(r"(رمز|گذرواژه|کد|توکن|کلید)")

# How much of the tail we look at when deciding what the program is asking.
TAIL_CHARS = 400

# The console keeps this many output characters for the "what is it asking"
# decision. The full log lives on disk; this is only the live view.
TAIL_KEEP = 8000


def detect_prompt(tail: str) -> dict:
    """Is the program waiting for input, and is it asking for a secret?

    Returns {"waiting": bool, "secret": bool, "prompt": str}. `prompt` is the
    last line of output, trimmed, which is what the UI shows above the box.
    """
    if not tail:
        return {"waiting": False, "secret": False, "prompt": ""}

    # the prompt is whatever follows the final newline
    idx = max(tail.rfind("\n"), tail.rfind("\r"))
    last = tail[idx + 1:] if idx >= 0 else tail
    last = last.strip("\x00").rstrip()
    if len(last) > 200:
        last = last[-200:]

    if not last:
        return {"waiting": False, "secret": False, "prompt": ""}

    waiting = any(p.search(last) for p in _PROMPT_PATTERNS)
    secret = bool(_SECRET_WORDS.search(last) or _SECRET_WORDS_FA.search(last))
    return {"waiting": bool(waiting), "secret": secret, "prompt": last}


def looks_secret(prompt: str) -> bool:
    """True when this prompt is asking for something that must not be logged."""
    if not prompt:
        return False
    return bool(_SECRET_WORDS.search(prompt) or _SECRET_WORDS_FA.search(prompt))


# ------------------------------------------------------------------ masking
class SecretFilter:
    """Keeps secrets out of the log without breaking the console.

    Two separate jobs:

    * `mask_echo` rewrites output that the program echoed back while a secret
      prompt was open. The line is replaced, not deleted, so the transcript
      still reads correctly.
    * `redact` scrubs a value that happens to appear in the log by accident,
      for example a traceback that includes the token it failed to use.
    """

    MASK = "••••••"

    def __init__(self):
        self._lock = threading.Lock()
        self._secrets: deque[str] = deque(maxlen=40)

    def remember(self, value: str) -> None:
        """Remember a value so it can be scrubbed from later output."""
        if not value or len(value) < 3:
            return
        with self._lock:
            if value not in self._secrets:
                self._secrets.append(value)

    def forget_all(self) -> None:
        with self._lock:
            self._secrets.clear()

    def redact(self, text: str) -> str:
        """Replace any remembered secret that appears in `text`."""
        if not text:
            return text
        with self._lock:
            secrets = list(self._secrets)
        for s in secrets:
            if s and s in text:
                text = text.replace(s, self.MASK)
        return text


# ------------------------------------------------------------------ console
class Console:
    """The live state of one project's console.

    One instance per project, held by the panel. It is the single place that
    knows: what the program last printed, whether it is waiting for input,
    and which generation an input line belongs to.
    """

    def __init__(self, name: str, *, echo_window: float = 2.0):
        self.name = name
        self._lock = threading.Lock()
        self._tail = ""
        self._prompt = {"waiting": False, "secret": False, "prompt": ""}
        self._generation = ""
        self._pid = 0
        self._last_output_at = 0.0
        self._last_input_at = 0.0
        self._inputs_sent = 0
        self._echo_window = echo_window
        # set while a secret prompt is open, so the echo can be masked
        self._secret_open = False
        self._secret_deadline = 0.0
        self.filter = SecretFilter()

    # -- output side ------------------------------------------------------
    def feed(self, text: str) -> None:
        """Record output. Called by the supervisor's reader for every chunk."""
        if not text:
            return
        with self._lock:
            self._tail = (self._tail + text)[-TAIL_KEEP:]
            self._last_output_at = time.time()
            self._prompt = detect_prompt(self._tail)
            if self._prompt["secret"]:
                self._secret_open = True
        # a secret prompt stays "open" for a short window after it appears,
        # which is when an echoing program prints the value back
        if self._prompt["secret"]:
            self._secret_deadline = time.time() + self._echo_window

    def mask_echo(self, text: str) -> str:
        """Mask the echo of a secret, and only the secret.

        The first version of this blanked the whole chunk while a secret
        prompt was open, which hid the password but also threw away every
        line that arrived with it: a program echoing the value and then
        printing its next prompt lost the prompt. Redacting the known value
        is the right granularity, because it hides exactly the secret and
        leaves the transcript readable.

        A value is remembered when it is sent, so the echo that follows is
        matched against it. The "secret prompt is open" window is kept for
        one case redaction cannot cover: a program that prints the value back
        transformed (trimmed, re-quoted, or with a prefix), where the exact
        string no longer matches.
        """
        if not text:
            return text

        # exact redaction of anything we know was a secret
        text = self.filter.redact(text)

        with self._lock:
            open_now = self._secret_open and time.time() <= self._secret_deadline
            if open_now:
                self._secret_open = False
        if not open_now:
            return text

        # a short line that appeared right after a secret prompt, and that is
        # not itself a new prompt, is the echo in some altered form
        out = []
        for line in text.splitlines(keepends=True):
            body = line.strip()
            if body and len(body) <= 120 and not detect_prompt(body)["waiting"]:
                out.append(self.filter.MASK + ("\n" if line.endswith("\n") else ""))
            else:
                out.append(line)
        return "".join(out)

    def tail(self) -> str:
        with self._lock:
            return self._tail

    def prompt(self) -> dict:
        with self._lock:
            return dict(self._prompt)

    def snapshot(self) -> dict:
        """Everything the console UI needs to render its state."""
        with self._lock:
            return {
                "project": self.name,
                "waiting": bool(self._prompt["waiting"]),
                "secret": bool(self._prompt["secret"]),
                "prompt": self._prompt["prompt"],
                "generation": self._generation,
                "pid": self._pid,
                "inputs_sent": self._inputs_sent,
                "last_output_at": self._last_output_at or None,
                "last_input_at": self._last_input_at or None,
            }

    # -- lifecycle --------------------------------------------------------
    def bind(self, generation: str, pid: int) -> None:
        """A new process started: this console now belongs to it."""
        with self._lock:
            self._generation = generation or ""
            self._pid = int(pid or 0)
            self._tail = ""
            self._prompt = {"waiting": False, "secret": False, "prompt": ""}
            self._secret_open = False
            self._secret_deadline = 0.0
            # A fresh process has received nothing yet. Without this reset the
            # count carried over from the previous run and the console showed
            # "Inputs sent 3" against a process that had just started.
            self._inputs_sent = 0
            self._last_input_at = 0.0
            self._last_output_at = 0.0
        self.filter.forget_all()

    def unbind(self) -> None:
        """The process ended: nothing may be sent to it any more."""
        with self._lock:
            self._generation = ""
            self._pid = 0
            self._prompt = {"waiting": False, "secret": False, "prompt": ""}
            self._secret_open = False

    def generation(self) -> str:
        with self._lock:
            return self._generation

    # -- input side -------------------------------------------------------
    def note_input(self, value: str, *, secret: bool) -> None:
        """Record that a line was sent. Never stores the value in the log."""
        with self._lock:
            self._inputs_sent += 1
            self._last_input_at = time.time()
            self._prompt = {"waiting": False, "secret": False, "prompt": ""}
            self._secret_open = bool(secret)
        if secret:
            self.filter.remember(value)
            self._secret_deadline = time.time() + self._echo_window
        else:
            self._secret_deadline = 0.0


# ------------------------------------------------------------------ registry
class ConsoleRegistry:
    """One console per project, created on demand."""

    def __init__(self):
        self._lock = threading.Lock()
        self._consoles: dict[str, Console] = {}

    def get(self, name: str) -> Console:
        with self._lock:
            c = self._consoles.get(name)
            if c is None:
                c = Console(name)
                self._consoles[name] = c
            return c

    def drop(self, name: str) -> None:
        with self._lock:
            self._consoles.pop(name, None)

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._consoles)


registry = ConsoleRegistry()
