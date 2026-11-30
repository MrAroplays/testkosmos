# AroPyHost — GitHub-ready package

This folder contains **only what is needed to run AroPyHost**. It was copied out of
`C:\Users\HOME\Desktop\AroPyHost` and verified by running it.

## Push it

```powershell
cd C:\Users\HOME\Desktop\AroPyHost-github
git init
git add .
git commit -m "AroPyHost: hosting panel"
git branch -M main
git remote add origin https://github.com/<you>/<repo>.git
git push -u origin main
```

## Run it

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python serve.py            # Windows (Waitress)
```

Linux / macOS / Railway:

```bash
pip install -r requirements.txt
gunicorn wsgi:app --workers 1 --threads 8 --worker-class gthread --bind 0.0.0.0:8080
```

The panel creates `data/` on first start. Default password is `123456` and the panel
forces a change on first login. Set `PANEL_PASSWORD` to override.

## What is in here

- 24 Python modules (app + supervisor, security, scheduler, alerts, monitor, ...)
- `templates/` — 19 Jinja templates
- `static/style.css` — the only static asset (all logos removed)
- `tests/` — the full pytest suite
- `requirements.txt`, `Dockerfile`, `railway.json`, `run-server.ps1/.sh`
- `.env.example`, `.gitignore`, `.dockerignore`, `LICENSE`

## What was deliberately left out

| Left out | Why |
|---|---|
| `data/` | Runtime state: projects, SQLite DB, password hash, session key |
| `.venv/` | 31 MB of local dependencies, rebuilt by `pip install` |
| `__pycache__/`, `.pytest_cache/` | Build junk |
| `_audit_*`, `_live_*`, `_ui*`, `_repro`, `_testdata`, `_verify_p2`, `_gdata`, `_waitress` | Scratch folders from testing |
| `static/logo.png` | All logos were removed on request |
| `UI_FIX_REPORT.md`, `UI_THEME_FILES_REPORT.md` | Internal work reports, not part of the app |

`.gitignore` blocks all of the above, so a stray `git add .` cannot leak them.

## Verification

- All 22 importable modules import cleanly from this folder.
- `serve.py` starts here and answers `GET /health` with `200 ok` and `GET /login` with `200`.
- **Full test suite run from inside this folder: `428 passed, 9 skipped in 140.66s`.**
- No `.env`, `.secret_key`, `.panel_password`, `.db`, `.png`, `.pyc` or `.log` file exists here.

## Note

`README.md` in this folder was corrected: the header image pointed at `logo.png`,
which no longer exists, and the file tree listed six logo files that were deleted.
Both file trees now describe the real layout.
