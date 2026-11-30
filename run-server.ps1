$ErrorActionPreference = 'Continue'
# Run AroPyHost locally on Windows.
# No absolute paths: works from wherever you cloned the repo.
Set-Location $PSScriptRoot

# PANEL_PASSWORD is left unset on purpose: the panel starts with the default
# password 123456 and forces a change on first login.
$env:DATA_DIR = '.\data'
# Windows system proxy (VPN) breaks pip inside project venvs; bypass it.
$env:NO_PROXY = '*'
$env:no_proxy = '*'

$py = '.\.venv\Scripts\python.exe'
if (-not (Test-Path $py)) {
  Write-Host 'Creating virtual environment...' -ForegroundColor Cyan
  python -m venv .venv
  & $py -m pip install --upgrade pip --quiet
  & $py -m pip install -r requirements.txt --quiet
}

Write-Host 'AroPyHost -> http://127.0.0.1:8080' -ForegroundColor Green
& $py app.py
