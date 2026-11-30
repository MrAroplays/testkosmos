#!/usr/bin/env bash
# Run AroPyHost locally on macOS / Linux.
set -e
cd "$(dirname "$0")"

# PANEL_PASSWORD is left unset on purpose: the panel starts with the default
# password 123456 and forces a change on first login.
export DATA_DIR="./data"

if [ ! -x ".venv/bin/python" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
  ./.venv/bin/python -m pip install --upgrade pip --quiet
  ./.venv/bin/python -m pip install -r requirements.txt --quiet
fi

echo "AroPyHost -> http://127.0.0.1:8080"
exec ./.venv/bin/python app.py
