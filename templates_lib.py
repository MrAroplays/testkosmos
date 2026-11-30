"""
Project templates: real, runnable starting points.

Each template is a dict of relative path -> file content. Creating a project
from a template writes those files through the same path validation as every
other write, so a template can never place a file outside the project.

Templates are deliberately small and dependency-light: a bot, a Flask app, a
FastAPI app, and a plain Python script. Each one runs as-is once its
requirements are installed.
"""

from __future__ import annotations

from pathlib import Path

import security as sec

MAX_FILES = 40
MAX_TOTAL_BYTES = 512 * 1024


class TemplateError(Exception):
    """A refused template operation."""


TEMPLATES: dict[str, dict] = {
    "python": {
        "label": "Python script",
        "description": "A plain Python project with a main.py entry point.",
        "entry": "main.py",
        "requirements": [],
        "files": {
            "main.py": '''"""Entry point. Run it from the panel with the Run button."""

import time


def main():
    print("hello from AroPyHost")
    for i in range(3):
        print("tick", i + 1)
        time.sleep(1)
    print("done")


if __name__ == "__main__":
    main()
''',
            "README.md": "# Python project\n\nRun `main.py` from the AroPyHost panel.\n",
        },
    },
    "bot": {
        "label": "Telegram bot",
        "description": "A long-running bot loop with a token read from .env.",
        "entry": "main.py",
        "requirements": ["python-dotenv"],
        "files": {
            "main.py": '''"""A long-running bot skeleton.

The token comes from .env, which the panel manages under Settings > Environment.
Nothing secret is written into the source.
"""

import os
import time

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def get_token():
    token = os.environ.get("BOT_TOKEN", "").strip()
    if not token:
        raise SystemExit("BOT_TOKEN is not set. Add it in Settings > Environment.")
    return token


def handle(message: str) -> str:
    return "echo: " + message


def main():
    token = get_token()
    print("bot starting, token length:", len(token))
    while True:
        # replace this loop with your polling or webhook logic
        print("heartbeat", time.strftime("%H:%M:%S"), flush=True)
        time.sleep(10)


if __name__ == "__main__":
    main()
''',
            ".env": "BOT_TOKEN=\n",
            "requirements.txt": "python-dotenv\n",
            "README.md": "# Bot project\n\n1. Put your token in `.env` (Settings > Environment).\n2. Press Run.\n",
        },
    },
    "flask": {
        "label": "Flask app",
        "description": "A small Flask web app listening on the port from .env.",
        "entry": "app.py",
        "requirements": ["Flask"],
        "files": {
            "app.py": '''"""A minimal Flask app."""

import os

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/")
def index():
    return "<h1>Hello from AroPyHost</h1>"


@app.route("/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    app.run(host="0.0.0.0", port=port)
''',
            ".env": "PORT=8000\n",
            "requirements.txt": "Flask\n",
            "README.md": "# Flask project\n\nRun `app.py`, then open port 8000.\n",
        },
    },
    "fastapi": {
        "label": "FastAPI app",
        "description": "A FastAPI service with an automatic /docs page.",
        "entry": "main.py",
        "requirements": ["fastapi", "uvicorn"],
        "files": {
            "main.py": '''"""A minimal FastAPI service."""

import os

import uvicorn
from fastapi import FastAPI

app = FastAPI(title="AroPyHost project")


@app.get("/")
def index():
    return {"message": "hello from AroPyHost"}


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
''',
            ".env": "PORT=8000\n",
            "requirements.txt": "fastapi\nuvicorn\n",
            "README.md": "# FastAPI project\n\nRun `main.py`, then open `/docs`.\n",
        },
    },
}


def list_templates() -> list[dict]:
    return [
        {
            "id": key,
            "label": tpl["label"],
            "description": tpl["description"],
            "entry": tpl["entry"],
            "requirements": tpl["requirements"],
            "files": sorted(tpl["files"]),
        }
        for key, tpl in TEMPLATES.items()
    ]


def get(template_id: str) -> dict:
    tpl = TEMPLATES.get((template_id or "").strip())
    if not tpl:
        raise TemplateError("unknown template: %s" % template_id)
    return tpl


def apply(template_id: str, project_dir: Path, *, overwrite: bool = False) -> dict:
    """Write a template into an empty (or explicitly overwritable) project."""
    tpl = get(template_id)
    project_dir = Path(project_dir)
    project_dir.mkdir(parents=True, exist_ok=True)

    files = tpl["files"]
    if len(files) > MAX_FILES:
        raise TemplateError("template has too many files")
    total = sum(len(v.encode("utf-8")) for v in files.values())
    if total > MAX_TOTAL_BYTES:
        raise TemplateError("template is too large")

    if not overwrite:
        existing = [p for p in project_dir.iterdir()
                    if p.name not in (".venv", ".runtime")]
        if existing:
            raise TemplateError(
                "project is not empty (%d entries); choose an empty project "
                "or enable overwrite" % len(existing))

    written = []
    for rel, content in files.items():
        clean = sec.normalize_rel(rel, allow_empty=False)
        target = sec.resolve_inside(project_dir, clean, allow_empty=False)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
        written.append(clean)

    return {
        "template": template_id,
        "entry": tpl["entry"],
        "files": written,
        "requirements": tpl["requirements"],
    }
