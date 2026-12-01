import os, sys, json, time, shutil, zipfile, subprocess, threading, secrets, datetime
import re, hashlib, atexit, signal, io
from collections import deque
from pathlib import Path
from flask import (
    Flask, request, jsonify, render_template, send_file, redirect, url_for,
    session, flash, Response, has_request_context, g, abort,
)
from werkzeug.utils import secure_filename

import security as sec
import applog
import terminal as term
import gitops
import deploylog
import envstore
import backup as backupmod
import templates_lib
import logview
import history
import projectlimits
import dockeriso
import db
import scheduler
import restartpolicy
import alerts
import monitor
import runtime_ticker
import console_io
from supervisor import Supervisor, Limits as ProcLimits, Settings as ProcSettings

try:
    import psutil
except ImportError:
    psutil = None

ROOT = Path(os.environ.get("DATA_DIR", "./data"))
PROJECTS = ROOT / "projects"
PROJECTS.mkdir(parents=True, exist_ok=True)

APP_PASSWORD = os.environ.get("PANEL_PASSWORD", "") or "123456"
DEFAULT_PASSWORD = "123456"
PASSWORD_FILE = ROOT / ".panel_password"


def stored_password():
    """The persisted password: a PBKDF2 hash, or legacy plaintext from an old install."""
    saved = sec.read_private(PASSWORD_FILE)
    return saved or APP_PASSWORD


def current_password():
    """Kept for compatibility: the value used for comparison."""
    return stored_password()


def is_default_password():
    """True while the panel still runs on the shipped default password."""
    return sec.verify_password(DEFAULT_PASSWORD, stored_password())


def password_matches(candidate):
    return sec.verify_password(candidate or "", stored_password())


def save_password(new_password):
    """Persist a new password as a salted PBKDF2 hash, owner-readable only."""
    sec.write_private(PASSWORD_FILE, sec.hash_password(new_password))


def migrate_password_storage():
    """Hash a legacy plaintext password file in place, once."""
    saved = sec.read_private(PASSWORD_FILE)
    if saved and not sec.is_hashed(saved):
        try:
            sec.write_private(PASSWORD_FILE, sec.hash_password(saved))
        except Exception:
            pass


def load_secret():
    """Persistent secret so sessions survive a restart."""
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    f = ROOT / ".secret_key"
    try:
        s = sec.read_private(f)
        if s:
            return s
        s = secrets.token_hex(32)
        sec.write_private(f, s)
        return s
    except Exception:
        return secrets.token_hex(32)


app = Flask(__name__)
app.secret_key = load_secret()
app.permanent_session_lifetime = datetime.timedelta(days=30)
sec.configure_session(app)
migrate_password_storage()

# login throttling: 5 failures in 5 minutes -> 30s lockout, doubling to 15m
login_throttle = sec.LoginThrottle(
    max_attempts=sec.env_int("LOGIN_MAX_ATTEMPTS", 5),
    window=sec.env_int("LOGIN_WINDOW_SECONDS", 300),
    base_lockout=sec.env_int("LOGIN_LOCKOUT_SECONDS", 30),
    max_lockout=sec.env_int("LOGIN_MAX_LOCKOUT_SECONDS", 900),
)

BIN = "Scripts" if os.name == "nt" else "bin"
EXE = ".exe" if os.name == "nt" else ""
# the supervisor owns every project process; `processes` is gone
supervisor = Supervisor(ROOT / ".runtime")
# per-project resource limits and disk quotas (phase 3)
limit_store = projectlimits.LimitStore(ROOT / ".limits")
# durable state for schedules, restart policies and alerts (phase 3 part 2)
db.configure(ROOT / "panel.db")
db.migrate()
installs = {}
locks = {}
# per-project notification feed for the live toast on the page
notifs = {}
# guards so a dependency install never runs twice at the same time
dep_locks = {}
# projects we already auto-repaired in this process, so we never loop
auto_fixed = set()

applog.configure(app)

# phase 2 tunables
app.config.setdefault("TERMINAL_TIMEOUT", sec.env_int("TERMINAL_TIMEOUT", 30))
app.config.setdefault("TERMINAL_ENABLED", sec.env_flag("TERMINAL_ENABLED", True))
app.config.setdefault("GIT_ENABLED", sec.env_flag("GIT_ENABLED", True))

# ".runtime" is the supervisor's per-project state directory: panel
# bookkeeping, not user content. Keeping it reserved also keeps it out of
# ZIP exports and backups, where it would be noise at best.
RESERVED = {"upload.zip", "export.zip", "autostart", ".venv", ".runtime",
            ".secret_key", ".panel_password"}


def is_user_file(rel):
    """True when a project-relative path is real user content.

    Reserved names have to be tested against every part of the path, not just
    the filename: ".runtime/state.json" is supervisor state even though its
    own name is ordinary. Comparing only the basename made the dashboard file
    count and the ZIP export disagree with the file manager.
    """
    parts = rel.parts if hasattr(rel, "parts") else Path(rel).parts
    return ".venv" not in parts and not any(part in RESERVED for part in parts)

# ---------------------------------------------------------------- i18n
STRINGS = {
    "en": {
        "dashboard": "Dashboard", "projects": "Projects", "health": "Health",
        "logout": "Log out", "console": "Console", "online": "Online",
        "system_online": "System online", "language": "فارسی",
        "control_center": "Control Center",
        "control_center_sub": "Deploy, run and monitor your Python workloads from one place.",
        "total_projects": "Total projects", "in_workspace": "in workspace",
        "running": "Running", "active_processes": "active processes",
        "autostart": "Auto-start", "on_boot": "on boot",
        "status": "Status", "system_healthy": "system healthy",
        "new_project": "New project", "project_name": "new-project-name",
        "create": "Create", "project": "Project", "dependencies": "Dependencies",
        "actions": "Actions", "open": "Open", "no_projects": "No projects yet. Create your first one above.",
        "project_workspace": "Project workspace and runtime controls.",
        "entry_file": "Entry file", "run": "Run", "stop": "Stop", "restart": "Restart",
        "autostart_on": "Auto-start on", "autostart_off": "Auto-start off",
        "clear_logs": "Clear logs", "export_zip": "Export ZIP",
        "files": "Files", "files_count": "files", "upload_file_zip": "Upload file or ZIP",
        "upload": "Upload", "create_save_file": "Create / save file",
        "filename": "filename.py", "file_contents": "File contents",
        "create_save": "Create / Save", "no_files": "No files yet. Upload or create one.",
        "dependencies_hint": "If requirements.txt exists it is installed automatically; otherwise enter a package name.",
        "package_placeholder": "e.g. requests (optional)",
        "install_deps": "Install dependencies", "env_title": "Environment (.env)",
        "save_env": "Save environment", "live_console": "Live console",
        "live": "Live", "no_output": "No output yet. Start the project to see logs.",
        "edit_file": "Edit file", "save_file": "Save file", "cancel": "Cancel",
        "welcome_back": "Welcome back", "enter_password": "Enter your panel password to continue.",
        "panel_password": "Panel password", "sign_in": "Sign in",
        "login_footer": "Personal Python hosting dashboard",
        "delete_confirm": "Delete this file?",
        "tab_console": "Console", "tab_files": "Files", "tab_settings": "Settings",
        "quick_start": "Quick start", "step_upload": "Upload or create your script",
        "step_install": "Install dependencies", "step_run": "Run and watch the console",
        "done": "Done", "todo": "To do",
        "started": "Started", "stopped": "Stopped", "restarted": "Restarted",
        "entry_missing": "Entry file not found", "already_running": "Already running",
        "install_started": "Installation started", "install_running": "Installation already running",
        "env_saved": "Environment saved", "file_saved": "Saved", "file_deleted": "Deleted",
        "uploaded": "Uploaded", "zip_extracted": "ZIP extracted", "zip_error": "ZIP error",
        "invalid_name": "Enter a valid project name", "choose_file": "Choose a file",
        "no_requirements": "No requirements.txt and no package given.",
        "auto_install_start": "Installing prerequisites",
        "auto_install_done": "Prerequisites installed",
        "auto_install_fail": "Could not install prerequisites",
        "auto_pkg_start": "Installing missing packages",
        "auto_pkg_done": "Missing packages installed",
        "auto_pkg_fail": "Could not install packages",
        "auto_restart_after_fix": "restarting after installing",
        "notify_missing_module": "Missing module",
        "notify_port_busy": "Port already in use",
        "notify_permission": "Permission denied",
        "notify_crash": "The process crashed",
        "notify_syntax": "Syntax error in your code",
        "notify_token": "Check your token or credentials",
        "notify_exited": "The process stopped unexpectedly",
    "notify_finished": "The process finished (exit code 0)",
        "notify_auto_repair": "Trying an automatic repair",
        "notify_done": "Done",
        "notify_dismiss": "Dismiss",
        "cpu": "CPU", "memory": "Memory", "disk": "Disk", "uptime": "Uptime",
        "processes": "Processes", "resources": "System resources",
        "manage": "Manage", "back": "Back", "overview": "Overview",
        "project_name_hint": "Letters, numbers, dash and underscore only.",
        "empty_state_title": "No projects yet",
        "empty_state_sub": "Create a project to get started. It takes one click.",
        "guide_title": "New here?",
        "guide_sub": "Create a project, upload your bot file, install dependencies, then press Run.",
        "confirm_stop": "Stop the running process?",
        # file manager
        "files_title": "Files", "files_sub": "Manage, download and edit your files.",
        "search_files": "Search files...", "new_folder": "New folder", "new_file": "New file",
        "name": "Name", "size": "Size", "modified": "Modified", "folder": "Folder",
        "rename": "Rename", "delete": "Delete", "download": "Download", "edit": "Edit",
        "empty_folder": "This folder is empty. Create a file or upload one.",
        "folder_name": "Folder name", "file_name": "File name",
        "create_btn": "Create", "close": "Close", "confirm_delete": "Delete permanently?",
        "uploading": "Uploading...", "root": "Root", "move": "Move",
        "items": "items", "loading": "Loading...",
        "upload_folder": "Upload folder", "overwrite": "Overwrite existing files",
        "wrong_password": "Incorrect password",
    "project_not_found": "That project does not exist.",
        "password_short": "Password must be at least 6 characters",
        "password_mismatch": "Passwords do not match",
        "password_same_default": "Choose a password different from the default",
        "password_changed": "Password changed",
        "change_password": "Change password", "change_password_sub": "Set a new password for this panel.",
        "default_password_warning": "You are still using the default password. Set a new one to continue.",
        "new_password": "New password", "confirm_password": "Confirm new password",
        "save_password": "Save password", "current_password": "Current password",
        "uploaded_n": "Uploaded", "skipped_n": "skipped",
        "upload_folder_hint": "Tip: drag a folder here to upload it with its structure.",
    "fm_load_failed": "Could not load the file list.",
        "select_all": "Select all", "selected_n": "selected",
        "compress": "Compress to ZIP", "extract": "Extract",
        "compress_title": "Compress to ZIP", "compress_label": "Archive name",
        "extract_title": "Extract archive", "extract_label": "Extract into folder (leave empty for the current folder)",
        "compressed_ok": "Archive created", "extracted_ok": "Extracted",
        "nothing_selected": "Select at least one item first",
        "clear_selection": "Clear",
        "cancel_selection": "Cancel",
        "confirm_delete_many": "Delete {n} selected item(s)? This cannot be undone.",
        "delete_failed": "{n} item(s) could not be deleted",
        "toggle_theme": "Switch theme",
        "login_locked": "Too many failed attempts. Try again in {seconds} seconds.",
        "session_expired": "Your session expired. Please sign in again.",
        "invalid_package": "Invalid package name. Use a plain requirement like requests or requests==2.32.3.",
        "error_title": "Something went wrong",
        "back_to_panel": "Back to the panel",
        "notify_recovered": "Process recovered after panel restart",

        # ---- phase 2: developer experience
        "terminal_title": "Terminal",
        "terminal_sub": "Run commands inside this project directory.",
        "terminal_note": "Allowed commands:",
        "terminal_placeholder": "git status",
        "terminal_hint": "One command at a time. No shell operators, no paths outside the project.",
        "terminal_disabled": "The terminal is disabled on this panel (set TERMINAL_ENABLED=1 to enable).",
        "back_to_project": "Back to project",
        "git_sub": "Import a repository or pull updates into this project.",
        "git_disabled": "Git integration is disabled on this panel (set GIT_ENABLED=1 to enable).",
        "git_status": "Repository",
        "git_branch": "Branch",
        "git_remote": "Remote",
        "git_working_tree": "Working tree",
        "git_dirty": "uncommitted changes",
        "git_clean": "clean",
        "git_last_commit": "Last commit",
        "git_not_repo": "This project is not a git repository yet.",
        "git_init": "Make this a repository",
        "git_clone": "Clone repository",
        "git_clone_hint": "The project must be empty so nothing is overwritten.",
        "git_clone_note": "Only https:// and ssh:// URLs on github.com, gitlab.com or bitbucket.org are accepted. The token is used once and never stored.",
        "git_url": "Repository URL",
        "git_token_optional": "Access token (optional, private repos)",
        "git_token_placeholder": "ghp_... (never stored)",
        "git_token_note": "The token is passed to git for this operation only. It is never written to disk or to the log.",
        "git_depth": "Clone depth (optional)",
        "git_pull": "Pull updates",
        "git_history": "Import history",
        "git_working": "Working…",
        "git_cloned": "Cloned.",
        "git_pulled": "Pulled.",
        "deploys_title": "Deploy history",
        "deploys_sub": "Every start, stop, crash, install and import, with its result.",
        "events": "events",
        "failed": "failed",
        "all_kinds": "All kinds",
        "all_statuses": "All statuses",
        "kind": "Kind",
        "message": "Message",
        "details": "details",
        "no_history": "Nothing recorded yet.",
        "confirm_clear_history": "Clear the whole deploy history for this project?",
        "env_sub": "Variables written to this project's .env file.",
        "env_variables": "Variables",
        "env_key": "Name",
        "env_value": "Value",
        "env_value_placeholder": "value",
        "env_add": "Add a variable",
        "env_empty": "No variables yet.",
        "env_note": "Values that look sensitive (TOKEN, SECRET, KEY, PASSWORD…) are masked and only revealed on request.",
        "secret": "secret",
        "reveal": "Reveal",
        "hide": "Hide",
        "edit": "Edit",
        "delete": "Delete",
        "save": "Save",
        "saved": "Saved.",
        "cancel": "Cancel",
        "confirm_delete_var": "Delete variable",
        "logs_title": "Logs",
        "logs_sub": "Search, filter, download and clear this project's console log.",
        "lines": "lines",
        "errors": "errors",
        "warnings": "warnings",
        "all_levels": "All levels",
        "refresh": "Refresh",
        "download": "Download",
        "error_blocks": "Errors",
        "no_errors": "No errors in the current log.",
        "line": "line",
        "matching_lines": "matching lines",
        "confirm_clear_logs": "Clear this project's console log?",
        "backups_title": "Backups",
        "backups_sub": "Snapshot the project source, download it, or restore it.",
        "backup_label": "Label (optional)",
        "backup_create": "Create backup",
        "backup_restore": "Restore",
        "backup_working": "Creating backup…",
        "backup_created": "Backup created:",
        "backup_restoring": "Restoring…",
        "backup_restored": "Restored",
        "backups_empty": "No backups yet.",
        "backups_note": "Backups exclude the virtualenv, logs and git history. Restoring stops the process first and keeps a rollback copy of the previous tree.",
        "confirm_delete_backup": "Delete this backup?",
        "confirm_restore": "Restore this backup? The current files are replaced (a rollback copy is kept).",
        "size": "Size",
        "files": "files",
        "time": "Time",
        "status": "Status",
        "search": "Search…",
        "clear": "Clear",
        "template_title": "Template",
        "template_apply": "Apply template",
        "template_hint": "Optional starting point",
        "template_none": "Empty project",
        "template_applied": "Template applied.",
        "tools_title": "Developer tools",
        "tool_terminal": "Terminal",
        "tool_git": "GitHub",
        "tool_deploys": "Deploy history",
        "tool_env": "Environment",
        "tool_logs": "Logs",
        "tool_backups": "Backups",
        "tool_limits": "Limits & isolation",
        "limits_title": "Resource limits & isolation",
        "limits_saved": "Limits saved.",
        "limit_unsupported_nofile": "Open-file limits are not supported on Windows, so this value was not saved.",
        "iso_docker_missing": "Docker is not available on this host. The project runs as a plain process and is NOT isolated from other projects' files.",
        "iso_reason_no_docker": "Docker is not installed or not reachable, so projects run as plain processes on the host and are NOT isolated from each other's files.",
        "iso_reason_docker_ok": "Docker is available, so a project can run in its own container.",
        "iso_process": "Process (no isolation)",
        "iso_docker": "Docker container",
        "iso_docker_hint": "Each container sees only this project's folder, runs without capabilities and with no network unless you enable it.",
        "iso_status": "Isolation status",
        "iso_available": "Docker available",
        "iso_unavailable": "Docker unavailable",
        "iso_container_running": "Container running",
        "iso_container_stopped": "No container",
        "iso_start": "Start container",
        "iso_stop": "Stop container",
        "iso_remove": "Remove container",
        "limits_memory": "Memory limit (MB)",
        "limits_cpu": "CPU time limit (seconds)",
        "limits_nproc": "Max processes",
        "limits_nofile": "Max open files",
        "limits_disk": "Disk quota (MB)",
        "limits_image": "Container image",
        "limits_network": "Allow network access in the container",
        "limits_zero_hint": "0 means no limit.",
        "limits_save": "Save limits",
        "usage_title": "Live usage",
        "usage_cpu": "CPU",
        "usage_memory": "Memory",
        "usage_disk": "Disk",
        "usage_processes": "Processes",
        "usage_used_of": "used of",
        "usage_no_limit": "no limit set",
        "usage_not_running": "Not running",
        "caps_title": "What this host can enforce",
        "caps_supported": "enforced",
        "caps_unsupported": "not supported",
        "caps_mechanism": "Mechanism",
        "caps_caveat": "Note",
        "caps_memory": "Memory",
        "caps_cpu_time": "CPU time",
        "caps_cpu_share": "CPU share (%)",
        "caps_processes": "Process count",
        "caps_open_files": "Open files",
        "caps_disk": "Disk quota",
        "quota_exceeded": "Disk quota exceeded",
        "tool_schedules": "Schedules",
        "schedules_title": "Schedules & restart policy",
        "schedule_created": "Schedule created.",
        "schedule_saved": "Schedule saved.",
        "schedule_deleted": "Schedule deleted.",
        "schedule_already_running": "This schedule is already running.",
        "schedule_new": "New schedule",
        "schedule_label": "Label",
        "schedule_kind": "Type",
        "schedule_once": "One time",
        "schedule_interval": "Repeating",
        "schedule_cron": "Cron",
        "schedule_spec": "When",
        "schedule_spec_hint": "One time: 2026-11-30T14:30 · Repeating: seconds (min 10) · Cron: minute hour day month weekday",
        "schedule_entry": "Entry file (optional)",
        "schedule_enabled": "Enabled",
        "schedule_next": "Next run",
        "schedule_last": "Last run",
        "schedule_run_now": "Run now",
        "schedule_never": "never",
        "schedule_none": "No schedules yet.",
        "schedule_history": "Run history",
        "schedule_run_status": "Result",
        "policy_title": "Restart policy",
        "policy_mode": "Mode",
        "policy_never": "Never",
        "policy_always": "Always",
        "policy_on_failure": "On failure",
        "policy_delay": "Delay between attempts (s)",
        "policy_max": "Max attempts",
        "policy_window": "Within window (s)",
        "policy_saved": "Restart policy saved.",
        "policy_attempts": "Recent attempts",
        "policy_hint": "The delay doubles after each attempt, and the attempt counter is stored in the database so a panel restart does not reset it.",
        "tool_monitor": "Monitoring",
        "monitor_title": "Monitoring",
        "monitor_host": "Host",
        "monitor_cpu": "CPU",
        "monitor_memory": "Memory",
        "monitor_disk": "Disk",
        "monitor_uptime": "Uptime",
        "monitor_state": "State",
        "monitor_processes": "Processes",
        "monitor_unknown": "—",
        "monitor_live": "updates automatically",
        "monitor_no_projects": "No projects yet.",
        "tool_alerts": "Alerts",
        "alerts_title": "Alerts",
        "alerts_none": "No alerts.",
        "alerts_open": "Open",
        "alerts_resolved": "Resolved",
        "alerts_resolve": "Mark resolved",
        "alerts_resolve_all": "Resolve all",
        "alerts_resolved_n": "Resolved {n} alert(s).",
        "alert_resolved": "Alert marked as resolved.",
        "alert_not_found": "That alert was already resolved.",
        "alerts_only_open": "Open only",
        "alerts_severity": "Severity",
        "alerts_kind": "Kind",
        "alert_crash": "Crash",
        "alert_unexpected_stop": "Unexpected stop",
        "alert_restart_limit": "Restart limit",
        "alert_memory": "Memory threshold",
        "alert_disk": "Disk threshold",
        "alert_cpu": "CPU threshold",
        "alert_quota": "Disk quota",
        "uptime_d": "d",
        "all_projects": "All projects",
        "enable": "Enable",
        "disable": "Disable",
        "schedule_ticker_off": "The background scheduler is not running, so scheduled jobs will not fire. Restart the panel.",
        "brand_tagline": "RUNTIME CONSOLE",
        "nav_group_overview": "Overview",
        "nav_group_projects": "Projects",
        "nav_group_system": "System",
        "toggle_sidebar": "Collapse sidebar",
        "dash_kpi_projects": "Projects",
        "dash_kpi_running": "Running",
        "dash_kpi_stopped": "Stopped",
        "dash_kpi_alerts": "Open alerts",
        "dash_kpi_schedules": "Schedules",
        "dash_kpi_storage": "Project storage",
        "dash_scheduler": "Scheduler",
        "dash_scheduler_on": "Ticker running",
        "dash_scheduler_off": "Ticker stopped",
        "dash_next_runs": "Next scheduled runs",
        "dash_no_schedules": "No schedule is enabled yet.",
        "dash_activity": "Recent activity",
        "dash_no_activity": "No deploy or change has been recorded yet.",
        "dash_alerts": "Latest alerts",
        "dash_no_alerts": "No alert has been raised.",
        "dash_charts": "Trends",
        "dash_chart_cpu": "Host CPU",
        "dash_chart_mem": "Host memory",
        "dash_chart_disk": "Disk used",
        "dash_chart_empty": "Collecting samples. The chart fills as the ticker runs.",
        "dash_window": "last {n}",
        "dash_avg": "avg",
        "dash_peak": "peak",
        "dash_server": "Server",
        "dash_cores": "cores",
        "dash_load": "Load average",
        "dash_platform": "Platform",
        "dash_uptime_ticker": "Ticker interval",
        "dash_view_all": "View all",
        "dash_quick": "Quick actions",
        "dash_open_monitor": "Monitoring",
        "dash_open_alerts": "Alerts",
        "dash_new_project": "New project",
        "proj_tools": "Tools",
        "proj_console": "Console",
        "con_uptime": "Uptime",
        "con_pid": "PID",
        "con_exit": "Exit code",
        "con_inputs": "Inputs sent",
        "con_autoscroll": "Auto scroll",
        "con_copy": "Copy",
        "con_copied": "Copied",
        "con_clear": "Clear",
        "con_send": "Send",
        "con_input_placeholder": "Type your answer and press Enter",
        "con_waiting_hint": "The program is not asking for anything right now.",
        "con_ready_hint": "Running. The input box opens when the program asks a question.",
        "con_secret_note": "This looks like a password or code. It is sent straight to the process and never written to the log.",
        "con_plain_note": "Sent straight to the process stdin. One line per send.",
        "con_send_failed": "Could not send input",
        "proj_files": "Files",
        "proj_settings": "Settings",
        "proj_status_running": "Process is running",
        "proj_status_stopped": "Process is stopped",
        "proj_meta_files": "files",
        "proj_meta_entry": "entry",
        "proj_meta_venv": "venv",
        "proj_meta_ready": "ready",
        "proj_meta_missing": "missing",
        "proj_meta_deps": "dependencies",
        "proj_meta_autostart": "autostart",
        "proj_meta_on": "on",
        "proj_meta_off": "off",
        "proj_meta_limits": "limits",
        "proj_meta_isolated": "isolated",
        "proj_meta_shared": "shared host",
        "proj_confirm_delete": "Delete this project and all of its files?",
        "proj_no_output_hint": "Start the project to see its output here.",
        "env_page_hint": "Add, edit, mask and delete environment variables on their own page. The .env file stays the single source of truth.",
        "limits_page_hint": "CPU, memory, disk quota and Docker isolation are configured on the limits page.",
    },
    "fa": {
        "dashboard": "داشبورد", "projects": "پروژه‌ها", "health": "سلامت",
        "logout": "خروج", "console": "کنسول", "online": "آنلاین",
        "system_online": "سیستم فعال", "language": "English",
        "control_center": "مرکز کنترل",
        "control_center_sub": "پروژه‌های پایتون را از یک‌جا اجرا، مدیریت و پایش کنید.",
        "total_projects": "کل پروژه‌ها", "in_workspace": "در فضای کاری",
        "running": "در حال اجرا", "active_processes": "فرآیند فعال",
        "autostart": "اجرای خودکار", "on_boot": "هنگام روشن شدن",
        "status": "وضعیت", "system_healthy": "سیستم سالم",
        "new_project": "پروژه جدید", "project_name": "نام-پروژه",
        "create": "ساخت", "project": "پروژه", "dependencies": "وابستگی‌ها",
        "actions": "عملیات", "open": "باز کردن", "no_projects": "هنوز پروژه‌ای نیست. اولین پروژه را بالا بسازید.",
        "project_workspace": "فضای کاری پروژه و کنترل اجرا.",
        "entry_file": "فایل اجرا", "run": "اجرا", "stop": "توقف", "restart": "ری‌استارت",
        "autostart_on": "اجرای خودکار روشن", "autostart_off": "اجرای خودکار خاموش",
        "clear_logs": "پاک کردن لاگ", "export_zip": "خروجی ZIP",
        "files": "فایل‌ها", "files_count": "فایل", "upload_file_zip": "آپلود فایل یا ZIP",
        "upload": "آپلود", "create_save_file": "ساخت / ذخیره فایل",
        "filename": "filename.py", "file_contents": "محتوای فایل",
        "create_save": "ساخت / ذخیره", "no_files": "فایلی نیست. آپلود کنید یا بسازید.",
        "dependencies_hint": "اگر requirements.txt باشد خودکار نصب می‌شود؛ وگرنه نام پکیج را وارد کنید.",
        "package_placeholder": "مثلا requests (اختیاری)",
        "install_deps": "نصب وابستگی‌ها", "env_title": "متغیرهای محیطی (.env)",
        "save_env": "ذخیره محیط", "live_console": "کنسول زنده",
        "live": "زنده", "no_output": "هنوز خروجی‌ای نیست. پروژه را اجرا کنید.",
        "edit_file": "ویرایش فایل", "save_file": "ذخیره فایل", "cancel": "انصراف",
        "welcome_back": "خوش برگشتید", "enter_password": "برای ادامه رمز پنل را وارد کنید.",
        "panel_password": "رمز پنل", "sign_in": "ورود",
        "login_footer": "داشبورد میزبانی پایتون شخصی",
        "delete_confirm": "این فایل حذف شود؟",
        "tab_console": "کنسول", "tab_files": "فایل‌ها", "tab_settings": "تنظیمات",
        "quick_start": "شروع سریع", "step_upload": "اسکریپت را آپلود یا بسازید",
        "step_install": "وابستگی‌ها را نصب کنید", "step_run": "اجرا کنید و کنسول را ببینید",
        "done": "انجام شد", "todo": "باقی‌مانده",
        "started": "اجرا شد", "stopped": "متوقف شد", "restarted": "ری‌استارت شد",
        "entry_missing": "فایل اجرا پیدا نشد", "already_running": "از قبل در حال اجراست",
        "install_started": "نصب شروع شد", "install_running": "نصب از قبل در حال اجراست",
        "env_saved": "محیط ذخیره شد", "file_saved": "ذخیره شد", "file_deleted": "حذف شد",
        "uploaded": "آپلود شد", "zip_extracted": "ZIP باز شد", "zip_error": "خطای ZIP",
        "invalid_name": "نام پروژه معتبر وارد کنید", "choose_file": "یک فایل انتخاب کنید",
        "no_requirements": "requirements.txt نیست و پکیجی هم وارد نشده.",
        "auto_install_start": "در حال نصب پیش‌نیازها",
        "auto_install_done": "پیش‌نیازها نصب شد",
        "auto_install_fail": "نصب پیش‌نیازها انجام نشد",
        "auto_pkg_start": "در حال نصب پکیج‌های گم‌شده",
        "auto_pkg_done": "پکیج‌های گم‌شده نصب شد",
        "auto_pkg_fail": "نصب پکیج‌ها انجام نشد",
        "auto_restart_after_fix": "اجرای مجدد بعد از نصب",
        "notify_missing_module": "ماژول گم‌شده",
        "notify_port_busy": "پورت اشغال است",
        "notify_permission": "دسترسی رد شد",
        "notify_crash": "فرآیند کرش کرد",
        "notify_syntax": "خطای سینتکس در کد شما",
        "notify_token": "توکن یا اطلاعات ورود را بررسی کنید",
        "notify_exited": "فرآیند به‌طور غیرمنتظره متوقف شد",
    "notify_finished": "فرآیند با موفقیت تمام شد (کد خروج ۰)",
        "notify_auto_repair": "تلاش برای ترمیم خودکار",
        "notify_done": "انجام شد",
        "notify_dismiss": "بستن",
        "cpu": "پردازنده", "memory": "حافظه", "disk": "دیسک", "uptime": "زمان فعالیت",
        "processes": "فرآیندها", "resources": "منابع سیستم",
        "manage": "مدیریت", "back": "بازگشت", "overview": "نمای کلی",
        "project_name_hint": "فقط حروف انگلیسی، عدد، خط تیره و آندرلاین.",
        "empty_state_title": "هنوز پروژه‌ای نیست",
        "empty_state_sub": "برای شروع یک پروژه بسازید. فقط یک کلیک است.",
        "guide_title": "تازه‌وارد هستید؟",
        "guide_sub": "پروژه بسازید، فایل ربات را آپلود کنید، وابستگی‌ها را نصب کنید و اجرا را بزنید.",
        "confirm_stop": "فرآیند در حال اجرا متوقف شود؟",
        # file manager
        "files_title": "فایل‌ها", "files_sub": "فایل‌ها را مدیریت، دانلود و ویرایش کنید.",
        "search_files": "جستجوی فایل...", "new_folder": "پوشه جدید", "new_file": "فایل جدید",
        "name": "نام", "size": "حجم", "modified": "تاریخ تغییر", "folder": "پوشه",
        "rename": "تغییر نام", "delete": "حذف", "download": "دانلود", "edit": "ویرایش",
        "empty_folder": "این پوشه خالی است. یک فایل بسازید یا آپلود کنید.",
        "folder_name": "نام پوشه", "file_name": "نام فایل",
        "create_btn": "ساخت", "close": "بستن", "confirm_delete": "برای همیشه حذف شود؟",
        "uploading": "در حال آپلود...", "root": "ریشه", "move": "انتقال",
        "items": "مورد", "loading": "در حال بارگذاری...",
        "upload_folder": "آپلود پوشه", "overwrite": "جایگزینی فایل‌های موجود",
        "wrong_password": "رمز اشتباه است",
    "project_not_found": "این پروژه وجود ندارد.",
        "password_short": "رمز باید حداقل ۶ کاراکتر باشد",
        "password_mismatch": "رمزها یکسان نیستند",
        "password_same_default": "رمزی متفاوت از رمز پیش‌فرض انتخاب کنید",
        "password_changed": "رمز تغییر کرد",
        "change_password": "تغییر رمز", "change_password_sub": "یک رمز جدید برای پنل تعیین کنید.",
        "default_password_warning": "هنوز از رمز پیش‌فرض استفاده می‌کنید. برای ادامه رمز جدید بگذارید.",
        "new_password": "رمز جدید", "confirm_password": "تکرار رمز جدید",
        "save_password": "ذخیره رمز", "current_password": "رمز فعلی",
        "uploaded_n": "آپلود شد", "skipped_n": "رد شد",
        "upload_folder_hint": "نکته: پوشه را همین‌جا بکشید و رها کنید تا با ساختارش آپلود شود.",
    "fm_load_failed": "فهرست فایل‌ها بارگذاری نشد.",
        "select_all": "انتخاب همه", "selected_n": "انتخاب‌شده",
        "compress": "فشرده‌سازی به ZIP", "extract": "استخراج",
        "compress_title": "فشرده‌سازی به ZIP", "compress_label": "نام آرشیو",
        "extract_title": "استخراج آرشیو", "extract_label": "استخراج در پوشه (خالی = همین پوشه)",
        "compressed_ok": "آرشیو ساخته شد", "extracted_ok": "استخراج شد",
        "nothing_selected": "اول حداقل یک مورد را انتخاب کنید",
        "clear_selection": "پاک کردن",
        "cancel_selection": "لغو",
        "confirm_delete_many": "{n} مورد انتخاب‌شده حذف شود؟ این کار برگشت‌پذیر نیست.",
        "delete_failed": "{n} مورد حذف نشد",
        "toggle_theme": "تغییر تم",
        "login_locked": "تلاش‌های ناموفق بیش از حد. {seconds} ثانیه دیگر دوباره تلاش کنید.",
        "session_expired": "نشست شما منقضی شد. لطفاً دوباره وارد شوید.",
        "invalid_package": "نام پکیج معتبر نیست. یک نیازمندی ساده مثل requests یا requests==2.32.3 وارد کنید.",
        "error_title": "خطایی رخ داد",
        "back_to_panel": "بازگشت به پنل",
        "notify_recovered": "پروسه پس از ری‌استارت پنل بازیابی شد",

        # ---- phase 2: developer experience
        "terminal_title": "ترمینال",
        "terminal_sub": "اجرای دستورات داخل پوشهٔ همین پروژه.",
        "terminal_note": "دستورات مجاز:",
        "terminal_placeholder": "git status",
        "terminal_hint": "هر بار یک دستور. بدون عملگرهای شل و بدون مسیر بیرون از پروژه.",
        "terminal_disabled": "ترمینال در این پنل غیرفعال است (برای فعال‌سازی TERMINAL_ENABLED=1 تنظیم کنید).",
        "back_to_project": "بازگشت به پروژه",
        "git_sub": "وارد کردن مخزن یا گرفتن تغییرات جدید در این پروژه.",
        "git_disabled": "یکپارچه‌سازی گیت در این پنل غیرفعال است (برای فعال‌سازی GIT_ENABLED=1 تنظیم کنید).",
        "git_status": "مخزن",
        "git_branch": "شاخه",
        "git_remote": "ریموت",
        "git_working_tree": "وضعیت فایل‌ها",
        "git_dirty": "تغییرات ذخیره‌نشده",
        "git_clean": "تمیز",
        "git_last_commit": "آخرین کامیت",
        "git_not_repo": "این پروژه هنوز مخزن گیت نیست.",
        "git_init": "ساخت مخزن در این پروژه",
        "git_clone": "کلون کردن مخزن",
        "git_clone_hint": "پروژه باید خالی باشد تا چیزی بازنویسی نشود.",
        "git_clone_note": "فقط آدرس‌های https:// و ssh:// روی github.com، gitlab.com یا bitbucket.org پذیرفته می‌شود. توکن فقط یک بار استفاده می‌شود و ذخیره نمی‌گردد.",
        "git_url": "آدرس مخزن",
        "git_token_optional": "توکن دسترسی (اختیاری، مخزن خصوصی)",
        "git_token_placeholder": "ghp_... (ذخیره نمی‌شود)",
        "git_token_note": "توکن فقط برای همین عملیات به گیت داده می‌شود و نه روی دیسک و نه در لاگ نوشته نمی‌شود.",
        "git_depth": "عمق کلون (اختیاری)",
        "git_pull": "گرفتن تغییرات",
        "git_history": "تاریخچهٔ ورود کد",
        "git_working": "در حال انجام…",
        "git_cloned": "کلون شد.",
        "git_pulled": "به‌روزرسانی شد.",
        "deploys_title": "تاریخچهٔ استقرار",
        "deploys_sub": "هر اجرا، توقف، کرش، نصب و ورود کد همراه با نتیجه‌اش.",
        "events": "رویداد",
        "failed": "ناموفق",
        "all_kinds": "همهٔ انواع",
        "all_statuses": "همهٔ وضعیت‌ها",
        "kind": "نوع",
        "message": "پیام",
        "details": "جزئیات",
        "no_history": "هنوز چیزی ثبت نشده است.",
        "confirm_clear_history": "کل تاریخچهٔ استقرار این پروژه پاک شود؟",
        "env_sub": "متغیرهایی که در فایل .env این پروژه نوشته می‌شوند.",
        "env_variables": "متغیرها",
        "env_key": "نام",
        "env_value": "مقدار",
        "env_value_placeholder": "مقدار",
        "env_add": "افزودن متغیر",
        "env_empty": "هنوز متغیری وجود ندارد.",
        "env_note": "مقادیری که حساس به‌نظر می‌رسند (TOKEN، SECRET، KEY، PASSWORD…) پوشیده می‌شوند و فقط با درخواست شما نمایش داده می‌شوند.",
        "secret": "محرمانه",
        "reveal": "نمایش",
        "hide": "پنهان",
        "edit": "ویرایش",
        "delete": "حذف",
        "save": "ذخیره",
        "saved": "ذخیره شد.",
        "cancel": "انصراف",
        "confirm_delete_var": "حذف متغیر",
        "logs_title": "لاگ‌ها",
        "logs_sub": "جست‌وجو، فیلتر، دانلود و پاک‌سازی لاگ کنسول این پروژه.",
        "lines": "خط",
        "errors": "خطا",
        "warnings": "هشدار",
        "all_levels": "همهٔ سطوح",
        "refresh": "به‌روزرسانی",
        "download": "دانلود",
        "error_blocks": "خطاها",
        "no_errors": "در لاگ فعلی خطایی نیست.",
        "line": "خط",
        "matching_lines": "خط مطابق",
        "confirm_clear_logs": "لاگ کنسول این پروژه پاک شود؟",
        "backups_title": "پشتیبان‌گیری",
        "backups_sub": "گرفتن نسخهٔ پشتیبان از سورس پروژه، دانلود یا بازیابی آن.",
        "backup_label": "برچسب (اختیاری)",
        "backup_create": "ساخت پشتیبان",
        "backup_restore": "بازیابی",
        "backup_working": "در حال ساخت پشتیبان…",
        "backup_created": "پشتیبان ساخته شد:",
        "backup_restoring": "در حال بازیابی…",
        "backup_restored": "بازیابی شد",
        "backups_empty": "هنوز پشتیبانی وجود ندارد.",
        "backups_note": "پشتیبان‌ها محیط مجازی، لاگ‌ها و تاریخچهٔ گیت را شامل نمی‌شوند. بازیابی ابتدا پروسه را متوقف می‌کند و یک نسخهٔ بازگشتی از فایل‌های فعلی نگه می‌دارد.",
        "confirm_delete_backup": "این پشتیبان حذف شود؟",
        "confirm_restore": "این پشتیبان بازیابی شود؟ فایل‌های فعلی جایگزین می‌شوند (نسخهٔ بازگشتی نگه داشته می‌شود).",
        "size": "حجم",
        "files": "فایل",
        "time": "زمان",
        "status": "وضعیت",
        "search": "جست‌وجو…",
        "clear": "پاک‌سازی",
        "template_title": "قالب",
        "template_apply": "اعمال قالب",
        "template_hint": "نقطهٔ شروع اختیاری",
        "template_none": "پروژهٔ خالی",
        "template_applied": "قالب اعمال شد.",
        "tools_title": "ابزارهای توسعه",
        "tool_terminal": "ترمینال",
        "tool_git": "GitHub",
        "tool_deploys": "تاریخچهٔ استقرار",
        "tool_env": "متغیرهای محیطی",
        "tool_logs": "لاگ‌ها",
        "tool_backups": "پشتیبان‌گیری",
        "tool_limits": "محدودیت‌ها و ایزولیشن",
        "limits_title": "محدودیت منابع و ایزولیشن",
        "limits_saved": "محدودیت‌ها ذخیره شد.",
        "limit_unsupported_nofile": "محدودیت تعداد فایل باز در ویندوز پشتیبانی نمی‌شود، بنابراین این مقدار ذخیره نشد.",
        "iso_docker_missing": "Docker روی این میزبان در دسترس نیست. پروژه به‌صورت پروسهٔ معمولی اجرا می‌شود و از فایل‌های پروژه‌های دیگر جدا نیست.",
        "iso_reason_no_docker": "Docker نصب نیست یا در دسترس نیست، بنابراین پروژه‌ها به‌صورت پروسهٔ معمولی روی میزبان اجرا می‌شوند و از فایل‌های یکدیگر جدا نیستند.",
        "iso_reason_docker_ok": "Docker در دسترس است و می‌توانید پروژه را در کانتینر مستقل اجرا کنید.",
        "iso_process": "پروسه (بدون ایزولیشن)",
        "iso_docker": "کانتینر Docker",
        "iso_docker_hint": "هر کانتینر فقط پوشهٔ همین پروژه را می‌بیند، بدون هیچ capability و بدون شبکه اجرا می‌شود مگر اینکه خودتان فعال کنید.",
        "iso_status": "وضعیت ایزولیشن",
        "iso_available": "Docker در دسترس است",
        "iso_unavailable": "Docker در دسترس نیست",
        "iso_container_running": "کانتینر در حال اجراست",
        "iso_container_stopped": "کانتینری وجود ندارد",
        "iso_start": "اجرای کانتینر",
        "iso_stop": "توقف کانتینر",
        "iso_remove": "حذف کانتینر",
        "limits_memory": "حد حافظه (مگابایت)",
        "limits_cpu": "حد زمان CPU (ثانیه)",
        "limits_nproc": "حداکثر تعداد پروسه",
        "limits_nofile": "حداکثر فایل باز",
        "limits_disk": "سهمیهٔ دیسک (مگابایت)",
        "limits_image": "ایمیج کانتینر",
        "limits_network": "اجازهٔ دسترسی به شبکه در کانتینر",
        "limits_zero_hint": "مقدار ۰ یعنی بدون محدودیت.",
        "limits_save": "ذخیرهٔ محدودیت‌ها",
        "usage_title": "مصرف زنده",
        "usage_cpu": "CPU",
        "usage_memory": "حافظه",
        "usage_disk": "دیسک",
        "usage_processes": "پروسه‌ها",
        "usage_used_of": "مصرف از",
        "usage_no_limit": "حدی تعیین نشده",
        "usage_not_running": "در حال اجرا نیست",
        "caps_title": "این میزبان چه چیزی را واقعاً اعمال می‌کند",
        "caps_supported": "اعمال می‌شود",
        "caps_unsupported": "پشتیبانی نمی‌شود",
        "caps_mechanism": "روش",
        "caps_caveat": "توضیح",
        "caps_memory": "حافظه",
        "caps_cpu_time": "زمان CPU",
        "caps_cpu_share": "سهم CPU (درصد)",
        "caps_processes": "تعداد پروسه",
        "caps_open_files": "فایل‌های باز",
        "caps_disk": "سهمیهٔ دیسک",
        "quota_exceeded": "سهمیهٔ دیسک پر شده است",
        "tool_schedules": "زمان‌بندی",
        "schedules_title": "زمان‌بندی و سیاست ری‌استارت",
        "schedule_created": "زمان‌بندی ساخته شد.",
        "schedule_saved": "زمان‌بندی ذخیره شد.",
        "schedule_deleted": "زمان‌بندی حذف شد.",
        "schedule_already_running": "این زمان‌بندی همین حالا در حال اجراست.",
        "schedule_new": "زمان‌بندی جدید",
        "schedule_label": "برچسب",
        "schedule_kind": "نوع",
        "schedule_once": "یک‌باره",
        "schedule_interval": "دوره‌ای",
        "schedule_cron": "کرون",
        "schedule_spec": "زمان",
        "schedule_spec_hint": "یک‌باره: 2026-11-30T14:30 · دوره‌ای: ثانیه (حداقل ۱۰) · کرون: دقیقه ساعت روز ماه روزهفته",
        "schedule_entry": "فایل ورودی (اختیاری)",
        "schedule_enabled": "فعال",
        "schedule_next": "اجرای بعدی",
        "schedule_last": "آخرین اجرا",
        "schedule_run_now": "اجرای فوری",
        "schedule_never": "هرگز",
        "schedule_none": "هنوز زمان‌بندی‌ای وجود ندارد.",
        "schedule_history": "تاریخچهٔ اجراها",
        "schedule_run_status": "نتیجه",
        "policy_title": "سیاست ری‌استارت",
        "policy_mode": "حالت",
        "policy_never": "هرگز",
        "policy_always": "همیشه",
        "policy_on_failure": "فقط در خطا",
        "policy_delay": "فاصلهٔ بین تلاش‌ها (ثانیه)",
        "policy_max": "حداکثر تلاش",
        "policy_window": "در بازهٔ (ثانیه)",
        "policy_saved": "سیاست ری‌استارت ذخیره شد.",
        "policy_attempts": "تلاش‌های اخیر",
        "policy_hint": "فاصله بعد از هر تلاش دو برابر می‌شود و شمارندهٔ تلاش در دیتابیس ذخیره می‌شود، بنابراین ری‌استارت پنل آن را صفر نمی‌کند.",
        "tool_monitor": "مانیتورینگ",
        "monitor_title": "مانیتورینگ",
        "monitor_host": "میزبان",
        "monitor_cpu": "CPU",
        "monitor_memory": "حافظه",
        "monitor_disk": "دیسک",
        "monitor_uptime": "زمان اجرا",
        "monitor_state": "وضعیت",
        "monitor_processes": "پروسه‌ها",
        "monitor_unknown": "—",
        "monitor_live": "به‌صورت خودکار به‌روز می‌شود",
        "monitor_no_projects": "هنوز پروژه‌ای وجود ندارد.",
        "tool_alerts": "هشدارها",
        "alerts_title": "هشدارها",
        "alerts_none": "هشداری وجود ندارد.",
        "alerts_open": "باز",
        "alerts_resolved": "رفع‌شده",
        "alerts_resolve": "علامت‌گذاری به‌عنوان رفع‌شده",
        "alerts_resolve_all": "رفع همه",
        "alerts_resolved_n": "{n} هشدار رفع شد.",
        "alert_resolved": "هشدار به‌عنوان رفع‌شده علامت خورد.",
        "alert_not_found": "این هشدار قبلاً رفع شده بود.",
        "alerts_only_open": "فقط باز",
        "alerts_severity": "شدت",
        "alerts_kind": "نوع",
        "alert_crash": "کرش",
        "alert_unexpected_stop": "توقف غیرمنتظره",
        "alert_restart_limit": "حد ری‌استارت",
        "alert_memory": "آستانهٔ حافظه",
        "alert_disk": "آستانهٔ دیسک",
        "alert_cpu": "آستانهٔ CPU",
        "alert_quota": "سهمیهٔ دیسک",
        "uptime_d": "روز",
        "all_projects": "همهٔ پروژه‌ها",
        "enable": "فعال‌سازی",
        "disable": "غیرفعال‌سازی",
        "schedule_ticker_off": "زمان‌بند پس‌زمینه اجرا نمی‌شود، بنابراین کارهای زمان‌بندی‌شده اجرا نخواهند شد. پنل را ری‌استارت کنید.",
        "brand_tagline": "کنسول اجرا",
        "nav_group_overview": "نمای کلی",
        "nav_group_projects": "پروژه‌ها",
        "nav_group_system": "سیستم",
        "toggle_sidebar": "جمع کردن نوار کناری",
        "dash_kpi_projects": "پروژه‌ها",
        "dash_kpi_running": "در حال اجرا",
        "dash_kpi_stopped": "متوقف",
        "dash_kpi_alerts": "هشدارهای باز",
        "dash_kpi_schedules": "زمان‌بندی‌ها",
        "dash_kpi_storage": "فضای پروژه‌ها",
        "dash_scheduler": "زمان‌بند",
        "dash_scheduler_on": "زمان‌بند فعال است",
        "dash_scheduler_off": "زمان‌بند اجرا نمی‌شود",
        "dash_next_runs": "اجراهای زمان‌بندی‌شدهٔ بعدی",
        "dash_no_schedules": "هنوز هیچ زمان‌بندی فعالی وجود ندارد.",
        "dash_activity": "آخرین فعالیت‌ها",
        "dash_no_activity": "هنوز هیچ دیپلوی یا تغییری ثبت نشده است.",
        "dash_alerts": "آخرین هشدارها",
        "dash_no_alerts": "هیچ هشداری ثبت نشده است.",
        "dash_charts": "روندها",
        "dash_chart_cpu": "مصرف CPU سرور",
        "dash_chart_mem": "مصرف حافظهٔ سرور",
        "dash_chart_disk": "فضای مصرف‌شده",
        "dash_chart_empty": "در حال جمع‌آوری نمونه. نمودار با اجرای زمان‌بند پر می‌شود.",
        "dash_window": "{n} گذشته",
        "dash_avg": "میانگین",
        "dash_peak": "اوج",
        "dash_server": "سرور",
        "dash_cores": "هسته",
        "dash_load": "میانگین بار",
        "dash_platform": "پلتفرم",
        "dash_uptime_ticker": "فاصلهٔ زمان‌بند",
        "dash_view_all": "مشاهدهٔ همه",
        "dash_quick": "دسترسی سریع",
        "dash_open_monitor": "مانیتورینگ",
        "dash_open_alerts": "هشدارها",
        "dash_new_project": "پروژهٔ جدید",
        "proj_tools": "ابزارها",
        "proj_console": "کنسول",
        "con_uptime": "زمان اجرا",
        "con_pid": "شناسهٔ پروسه",
        "con_exit": "کد خروج",
        "con_inputs": "ورودی‌های ارسالی",
        "con_autoscroll": "اسکرول خودکار",
        "con_copy": "کپی",
        "con_copied": "کپی شد",
        "con_clear": "پاک کردن",
        "con_send": "ارسال",
        "con_input_placeholder": "پاسخ را بنویسید و Enter بزنید",
        "con_waiting_hint": "برنامه الان چیزی نمی‌خواهد.",
        "con_ready_hint": "در حال اجرا. وقتی برنامه سؤالی بپرسد، کادر ورودی باز می‌شود.",
        "con_secret_note": "این ورودی مثل رمز یا کد است. مستقیم به پروسه ارسال می‌شود و هرگز در لاگ نوشته نمی‌شود.",
        "con_plain_note": "مستقیم به stdin پروسه ارسال می‌شود. هر بار یک خط.",
        "con_send_failed": "ارسال ورودی ممکن نشد",
        "proj_files": "فایل‌ها",
        "proj_settings": "تنظیمات",
        "proj_status_running": "پروسه در حال اجراست",
        "proj_status_stopped": "پروسه متوقف است",
        "proj_meta_files": "فایل",
        "proj_meta_entry": "فایل اجرا",
        "proj_meta_venv": "محیط مجازی",
        "proj_meta_ready": "آماده",
        "proj_meta_missing": "ساخته نشده",
        "proj_meta_deps": "وابستگی‌ها",
        "proj_meta_autostart": "اجرای خودکار",
        "proj_meta_on": "روشن",
        "proj_meta_off": "خاموش",
        "proj_meta_limits": "محدودیت‌ها",
        "proj_meta_isolated": "ایزوله",
        "proj_meta_shared": "میزبان مشترک",
        "proj_confirm_delete": "این پروژه و همهٔ فایل‌هایش حذف شود؟",
        "proj_no_output_hint": "برای دیدن خروجی، پروژه را اجرا کنید.",
        "env_page_hint": "متغیرهای محیطی را در صفحهٔ اختصاصی خودشان اضافه، ویرایش، پنهان یا حذف کنید. فایل .env تنها منبع حقیقت باقی می‌ماند.",
        "limits_page_hint": "محدودیت CPU، حافظه، سهمیهٔ دیسک و ایزوله‌سازی Docker در صفحهٔ محدودیت‌ها تنظیم می‌شود.",
    },
}


def t(key, **kw):
    lang = "fa"
    if has_request_context():
        lang = session.get("lang", "fa")
    else:
        # background threads (installs, crash handlers) have no session,
        # so they read the language the user last picked in the panel
        lang = read_lang()
    text = STRINGS.get(lang, STRINGS["fa"]).get(key) or STRINGS["en"].get(key, key)
    return text.format(**kw) if kw else text


LANG_FILE = ROOT / ".lang"


def read_lang():
    try:
        v = LANG_FILE.read_text(encoding="utf-8").strip()
        return v if v in ("fa", "en") else "fa"
    except Exception:
        return "fa"


def save_lang(code):
    try:
        LANG_FILE.write_text("fa" if code == "fa" else "en", encoding="utf-8")
    except Exception:
        pass


@app.before_request
def before_request():
    g.lang = session.get("lang", read_lang())
    g.dir = "rtl" if g.lang == "fa" else "ltr"
    sec.sync_cookie_secure(app)


app.jinja_env.globals.update(t=t, app_name="AroPyHost", app_version="2.3",
                             csrf_token=sec.csrf_token)


@app.context_processor
def _sidebar_context():
    """The sidebar lists the projects on every page, not just the dashboard.

    Cheap enough to do per request (a directory listing plus the supervisor's
    in-memory state), and it keeps every route from having to pass it.
    """
    try:
        items = list_projects()
        nav = [{"name": p["name"], "status": p["status"]} for p in items]
    except Exception:
        nav = []
    return {"nav_projects": nav}


# ---------------------------------------------------------------- helpers
def project_path(name, create=True):
    """Resolve a project directory, creating it only when asked.

    Creating on every call meant a deleted project came back the moment
    anything looked at it: the sidebar, the dashboard count, an API probe.
    Read paths pass create=False so a missing project stays missing.
    """
    safe = secure_filename(name or "")
    if not safe or safe != name:
        raise ValueError("Invalid project name")
    p = PROJECTS / safe
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p


def missing_project(name):
    """A 404 response when the project does not exist, else None.

    Read routes call this first. Without it a deleted project rendered an
    empty page that looked like a real, empty project.
    """
    if not project_path(name, create=False).is_dir():
        return render_template("error.html", code=404,
                               message=t("project_not_found")), 404
    return None


def safe_rel(p, rel):
    """Resolve a user-supplied relative path inside the project, or raise.

    Delegates to security.resolve_inside, which rejects absolute paths,
    drive letters, "..", NTFS streams, reserved device names and anything
    that resolves outside the project (including via a symlink).
    """
    return sec.resolve_inside(p, rel)


def rel_of(p, dest):
    r = dest.resolve().relative_to(p.resolve()).as_posix()
    return "" if r == "." else r


def is_reserved(p, dest):
    try:
        r = rel_of(p, dest)
    except Exception:
        return True
    parts = r.split("/")
    if any(part in (".venv",) for part in parts):
        return True
    return r in RESERVED


def get_lock(name):
    locks.setdefault(name, threading.Lock())
    return locks[name]


def venv_python(p):
    candidate = p / ".venv" / BIN / ("python" + EXE)
    return candidate if candidate.exists() else Path(sys.executable)


def venv_pip(p):
    return p / ".venv" / BIN / ("pip" + EXE)


def status(name):
    return supervisor.status(name)


def list_projects():
    items = []
    for d in PROJECTS.iterdir():
        if d.is_dir():
            items.append({
                "name": d.name,
                "status": status(d.name),
                "install": installs.get(d.name, "idle"),
                "autostart": (d / "autostart").exists(),
                "files": sum(1 for f in d.rglob("*")
                             if f.is_file()
                             and is_user_file(f.relative_to(d))),
            })
    return sorted(items, key=lambda x: x["name"])


def log_file(name):
    # Reading a log must not create the project: every project page calls this,
    # so a deleted project would reappear as an empty directory on first view.
    return project_path(name, create=False) / "console.log"


def project_log(name):
    """The rotating log for a project (size-bounded, never grows forever)."""
    return applog.for_project(name, log_file(name))


def append_log(name, text):
    with get_lock(name):
        project_log(name).append(text)


# ---------------------------------------------------------------- notifications
def notify(name, kind, message, detail=""):
    """Queue a toast for the project page. kind: info | ok | warn | error."""
    with get_lock(name):
        q = notifs.setdefault(name, deque(maxlen=40))
        q.append({
            "id": "%d-%d" % (int(time.time() * 1000), len(q)),
            "kind": kind,
            "message": message,
            "detail": detail,
            "ts": time.strftime("%H:%M:%S"),
        })


def get_dep_lock(name):
    # reentrant: heal_missing holds it and then calls start_process, which needs it too
    lock = dep_locks.get(name)
    if lock is None:
        lock = threading.RLock()
        dep_locks[name] = lock
    return lock


# ---------------------------------------------------------------- dependencies
# import name -> pip package name, for the cases where they differ
PIP_ALIASES = {
    "telegram": "python-telegram-bot",
    "telebot": "pyTelegramBotAPI",
    "telethon": "telethon",
    "pyrogram": "pyrogram",
    "tgcrypto": "TgCrypto",
    "cv2": "opencv-python",
    "PIL": "Pillow",
    "dotenv": "python-dotenv",
    "bs4": "beautifulsoup4",
    "yaml": "PyYAML",
    "sklearn": "scikit-learn",
    "skimage": "scikit-image",
    "dateutil": "python-dateutil",
    "jwt": "PyJWT",
    "OpenSSL": "pyOpenSSL",
    "Crypto": "pycryptodome",
    "serial": "pyserial",
    "psutil": "psutil",
    "aiohttp": "aiohttp",
    "requests": "requests",
    "flask": "Flask",
    "numpy": "numpy",
    "pandas": "pandas",
    "discord": "discord.py",
    "aiogram": "aiogram",
    "uvicorn": "uvicorn",
    "fastapi": "fastapi",
    "websockets": "websockets",
    "pytz": "pytz",
    "sqlalchemy": "SQLAlchemy",
    "redis": "redis",
    "pymongo": "pymongo",
    "httpx": "httpx",
    "colorama": "colorama",
    "rich": "rich",
}

# modules that ship with Python - never try to pip install these
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {
    "os", "sys", "re", "json", "time", "datetime", "math", "random", "asyncio",
    "threading", "subprocess", "shutil", "pathlib", "typing", "logging", "socket",
    "sqlite3", "hashlib", "base64", "uuid", "collections", "itertools", "functools",
    "io", "csv", "zipfile", "tarfile", "gzip", "urllib", "http", "ssl", "email",
    "html", "xml", "unittest", "argparse", "configparser", "copy", "glob", "pickle",
    "platform", "queue", "secrets", "signal", "string", "struct", "tempfile",
    "traceback", "types", "warnings", "weakref", "zlib", "abc", "enum", "dataclasses",
    "decimal", "fractions", "statistics", "textwrap", "unicodedata", "venv", "ctypes",
    "multiprocessing", "concurrent", "contextlib", "inspect", "importlib", "operator",
    "pprint", "shlex", "stat", "sysconfig", "timeit", "tokenize", "typing_extensions",
}

IMPORT_RE = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w.,\s]*))", re.M)
MISSING_RE = re.compile(r"(?:ModuleNotFoundError|ImportError):\s*(?:No module named\s*)?['\"]?([A-Za-z_][\w.]*)")


def imports_of(p):
    """Every top-level module the project's own .py files import."""
    found = set()
    for f in p.rglob("*.py"):
        if ".venv" in f.parts:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        for m in IMPORT_RE.finditer(text):
            raw = m.group(1) or m.group(2) or ""
            for part in raw.split(","):
                mod = part.strip().split(" as ")[0].strip().split(".")[0]
                if mod and mod.isidentifier():
                    found.add(mod)
    return found


def local_modules(p):
    """Modules that are just files/folders inside the project - not pip packages."""
    names = set()
    for f in p.rglob("*"):
        if ".venv" in f.parts:
            continue
        if f.is_file() and f.suffix == ".py":
            names.add(f.stem)
        elif f.is_dir() and (f / "__init__.py").exists():
            names.add(f.name)
    return names


def missing_packages(p):
    """Third-party imports that are not installed in the project's venv."""
    py = venv_python(p)
    have_venv = (p / ".venv" / BIN / ("python" + EXE)).exists()
    if not have_venv:
        return set()
    own = local_modules(p)
    wanted = imports_of(p) - own - STDLIB
    if not wanted:
        return set()
    code = (
        "import importlib.util,json,sys\n"
        "mods=json.loads(sys.argv[1])\n"
        "print(json.dumps([m for m in mods if importlib.util.find_spec(m) is None]))\n"
    )
    try:
        res = subprocess.run(
            [str(py), "-c", code, json.dumps(sorted(wanted))],
            capture_output=True, text=True, timeout=60,
        )
        if res.returncode == 0 and res.stdout.strip():
            return set(json.loads(res.stdout.strip().splitlines()[-1]))
    except Exception:
        pass
    return set()


def package_for(module):
    return PIP_ALIASES.get(module, module)


def pip_install(p, packages, label):
    """Install packages into the project venv. Returns True on success."""
    venv = p / ".venv"
    if not (venv / BIN / ("python" + EXE)).exists():
        append_log(p.name, "\n$ creating virtual environment...\n")
        try:
            subprocess.run([sys.executable, "-m", "venv", str(venv)],
                           check=True, timeout=180, capture_output=True)
        except Exception as e:
            append_log(p.name, "venv error: %s\n" % e)
            return False
    pip = venv_pip(p)
    env = os.environ.copy()
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    cmd = [str(pip), "install", "--disable-pip-version-check"] + list(packages)
    append_log(p.name, "\n$ " + " ".join(cmd) + "\n")
    try:
        res = subprocess.run(cmd, cwd=str(p.resolve()), capture_output=True, text=True,
                             timeout=900, env=env)
        out = (res.stdout or "") + (res.stderr or "")
        append_log(p.name, out[-8000:] + "\n")
        return res.returncode == 0
    except Exception as e:
        append_log(p.name, "pip error: %s\n" % e)
        return False


def ensure_requirements(name, quiet=False):
    """Install requirements.txt if the venv has never seen it. Returns True if ok."""
    p = project_path(name)
    req = find_requirements(p)
    if not req:
        return True
    stamp = p / ".venv" / ".req-stamp"
    try:
        digest = hashlib.sha256(req.read_bytes()).hexdigest()
    except Exception:
        digest = ""
    if stamp.exists() and digest:
        try:
            if stamp.read_text(encoding="utf-8").strip() == digest:
                return True
        except Exception:
            pass
    if not quiet:
        notify(name, "info", t("auto_install_start"),
               req.relative_to(p).as_posix())
    if not pip_install(p, ["-r", str(req.resolve())], "requirements"):
        notify(name, "error", t("auto_install_fail"),
               req.relative_to(p).as_posix())
        return False
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.write_text(digest, encoding="utf-8")
    except Exception:
        pass
    if not quiet:
        notify(name, "ok", t("auto_install_done"), req.relative_to(p).as_posix())
    return True


def install_missing(name, modules):
    """pip install the given import names. Returns the list that failed."""
    p = project_path(name)
    pkgs = sorted({package_for(m) for m in modules})
    if not pkgs:
        return []
    notify(name, "info", t("auto_pkg_start"), ", ".join(pkgs))
    ok = pip_install(p, pkgs, "missing")
    if ok:
        notify(name, "ok", t("auto_pkg_done"), ", ".join(pkgs))
        return []
    notify(name, "error", t("auto_pkg_fail"), ", ".join(pkgs))
    return pkgs


def on_process_output(name, line):
    """Supervisor hook: every chunk of project stdout lands here.

    The console sees the chunk first, because it is the only place that knows
    whether the program is currently asking for a secret. A program that
    echoes the password back (most terminals do) would otherwise write it
    straight into the log, so the echo is masked before anything is stored.
    """
    con = console_io.registry.get(name)
    safe = con.mask_echo(line)
    con.feed(safe)
    append_log(name, safe)
    check_line(name, safe)


def on_process_exit(name, code, state):
    """Supervisor hook: the process ended. React outside the supervisor lock."""
    try:
        console_io.registry.get(name).unbind()
    except Exception:
        pass
    try:
        p = project_path(name)
        if state == "crashed":
            deploylog.record(p, deploylog.CRASH, deploylog.FAILED,
                             "process exited with code %s" % code,
                             project_log(name).read_tail(2000))
            alerts.on_crash(name, code)
        else:
            deploylog.record(p, deploylog.EXIT, deploylog.INFO,
                             "process exited with code %s" % code)
            if code not in (0, None):
                alerts.on_unexpected_stop(name, code)
    except Exception:
        pass
    threading.Thread(target=after_exit, args=(name, code, state), daemon=True).start()
    # the restart policy runs on its own thread so a slow start cannot block
    # the supervisor's reader thread
    try:
        restarter.handle_exit(name, code, state)
    except Exception:
        pass


def on_process_state(name, state):
    """Supervisor hook: state changed (used by the SSE stream)."""
    # the stream polls supervisor.status(); nothing to push from here
    return


supervisor.on_output = on_process_output
supervisor.on_exit = on_process_exit
supervisor.on_state = on_process_state


def _restart_start(name):
    """Start a project on behalf of the restart policy.

    Goes through the normal start path, so limits, environment and logging
    all still apply. Returns True when the project is running afterwards.
    """
    if status(name) == "running":
        return True
    return start_process(name, restarting=True)


def _restart_event(name, kind, detail):
    try:
        p = project_path(name)
        # "scheduled" and "restarted" are normal; only a skipped, failed or
        # errored attempt is a failure worth flagging in the deploy history
        ok = kind in ("scheduled", "restarted")
        deploylog.record(p, deploylog.RESTART,
                         deploylog.OK if ok else deploylog.FAILED,
                         "restart policy: %s" % kind, detail)
    except Exception:
        pass
    if kind in ("skipped", "failed"):
        try:
            policy = restartpolicy.get(name)
            alerts.on_restart_limit(name, restartpolicy.recent_attempts(
                name, policy["window_seconds"]), policy["window_seconds"])
        except Exception:
            pass


# the restart policy engine; it never starts a process except through the
# panel's own start path
restarter = restartpolicy.RestartEngine(_restart_start, on_event=_restart_event)


def _ticker_projects():
    """The project list the ticker samples, with limits and start times."""
    out = []
    try:
        dirs = [d for d in PROJECTS.iterdir() if d.is_dir()]
    except OSError:
        return out
    for d in dirs:
        try:
            st = supervisor.state(d.name)
            out.append({
                "name": d.name,
                "dir": d,
                "pid": st.pid,
                "state": st.state,
                "started_at": st.started_at or None,
                "limits": limit_store.load(d.name),
            })
        except Exception:
            continue
    return out


def _ticker_run(project, sched, status_text, detail):
    try:
        deploylog.record(project_path(project), deploylog.START,
                         deploylog.OK if status_text == "started" else deploylog.FAILED,
                         "scheduled run #%s" % sched["id"], detail)
    except Exception:
        pass


ticker = runtime_ticker.Ticker(
    start_project=lambda name, entry=None: start_process(name, entry),
    list_projects=_ticker_projects,
    project_dir=lambda name: PROJECTS / name if (PROJECTS / name).is_dir() else None,
    root=ROOT,
    interval=float(os.environ.get("SCHEDULER_TICK", "5")),
    on_run=_ticker_run,
)


def check_line(name, line):
    """Turn a traceback line into a toast, and auto-install a missing module."""
    low = line.lower()
    m = MISSING_RE.search(line)
    if m:
        mod = m.group(1).split(".")[0]
        if mod and mod not in STDLIB and mod not in local_modules(project_path(name)):
            notify(name, "error", t("notify_missing_module"), mod)
            threading.Thread(target=heal_missing, args=(name, mod), daemon=True).start()
        return
    if "address already in use" in low or "eaddrinuse" in low:
        notify(name, "error", t("notify_port_busy"), line.strip()[:200])
    elif "permission denied" in low or "errno 13" in low:
        notify(name, "warn", t("notify_permission"), line.strip()[:200])
    elif "traceback (most recent call last)" in low:
        notify(name, "error", t("notify_crash"), "")
    elif "syntaxerror" in low or "indentationerror" in low:
        notify(name, "error", t("notify_syntax"), line.strip()[:200])
    elif "token" in low and ("invalid" in low or "unauthorized" in low or "401" in low):
        notify(name, "warn", t("notify_token"), line.strip()[:200])


def heal_missing(name, module):
    """Install a module the crashed process was missing, then restart once."""
    p = project_path(name)
    lock = get_dep_lock(name)
    if not lock.acquire(blocking=False):
        return
    try:
        if status(name) == "running":
            return
        failed = install_missing(name, {module})
        if failed:
            return
        entry = entry_of(p)
        append_log(name, "\n[auto] %s %s\n" % (t("auto_restart_after_fix"), module))
        start_process(name, entry)
    finally:
        lock.release()


def after_exit(name, code=None, state=None):
    """The process ended on its own. React, but do not cry wolf.

    A script that finishes its work and exits with code 0 did exactly what it
    was asked to do. Reporting that as "The process stopped unexpectedly"
    trained the user to ignore the warning, and made a successful run look
    broken. Only a non-zero exit, or a state the supervisor already called a
    crash, is worth a warning.
    """
    time.sleep(0.5)
    if status(name) == "running":
        return
    if code == 0 and state != "crashed":
        # a clean finish: the console already shows the exit code
        notify(name, "ok", t("notify_finished"), "")
        return
    tail = project_log(name).read_tail(4000)
    if "ModuleNotFoundError" in tail or "ImportError" in tail:
        return  # heal_missing already handled it
    notify(name, "warn", t("notify_exited"), "")
    if name not in auto_fixed and "Traceback" in tail:
        auto_fixed.add(name)
        notify(name, "info", t("notify_auto_repair"), "")


def project_files(p):
    """Every user-visible file in the project, as posix paths.

    Checking only ``f.name`` let files *inside* a reserved directory through:
    ``.runtime/state.json`` has name ``state.json``, so it counted as project
    content and the tab badge disagreed with the file manager. Reserved
    directory names have to be checked against the whole relative path.
    """
    out = []
    for f in p.rglob("*"):
        if not f.is_file():
            continue
        rel = f.relative_to(p)
        if is_user_file(rel):
            out.append(rel.as_posix())
    return sorted(out)


def read_env(p):
    f = p / ".env"
    return f.read_text(encoding="utf-8", errors="replace") if f.exists() else ""


def entry_of(p):
    marker = p / "autostart"
    if marker.exists():
        try:
            saved = marker.read_text(encoding="utf-8").strip()
            if saved:
                return saved
        except Exception:
            pass
    return find_entry(p)


def system_stats():
    if not psutil:
        return None
    try:
        vm = psutil.virtual_memory()
        du = shutil.disk_usage(str(ROOT))
        return {
            "cpu": round(psutil.cpu_percent(interval=None)),
            "cores": psutil.cpu_count() or 1,
            "mem": round(vm.percent),
            "mem_used": round(vm.used / 1024 ** 3, 2),
            "mem_total": round(vm.total / 1024 ** 3, 2),
            "disk": round(du.used / du.total * 100),
            "disk_used": round(du.used / 1024 ** 3, 2),
            "disk_total": round(du.total / 1024 ** 3, 2),
        }
    except Exception:
        return None


# ---------------------------------------------------------------- auth
@app.before_request
def auth():
    if request.endpoint in ("login", "static", "health", "set_lang"):
        return
    if not session.get("authenticated"):
        if request.path.startswith("/api/") or "/api/" in request.path:
            return jsonify(error="auth"), 401
        return redirect(url_for("login"))
    # expired sessions are dropped even if the cookie is still valid
    reason = sec.session_expired()
    if reason:
        session.clear()
        if request.path.startswith("/api/") or "/api/" in request.path:
            return jsonify(error="session_expired", reason=reason), 401
        flash(t("session_expired"))
        return redirect(url_for("login"))
    sec.touch_session()
    # force a password change while the default password is still in use
    if is_default_password() and request.endpoint not in ("change_password", "logout"):
        if request.path.startswith("/api/") or "/api/" in request.path:
            return jsonify(error="password_change_required"), 403
        return redirect(url_for("change_password"))


@app.before_request
def csrf_protect():
    """Reject state-changing requests that do not carry this session's token."""
    if not app.config.get("CSRF_ENABLED", True):
        return
    if request.method in sec.SAFE_METHODS:
        return
    if sec.csrf_exempt_endpoint(request.endpoint):
        return
    if sec.csrf_valid():
        return
    if request.path.startswith("/api/") or "/api/" in request.path:
        return jsonify(error="csrf", message="Invalid or missing CSRF token"), 400
    abort(400, description="Invalid or missing CSRF token")


@app.after_request
def security_headers(response):
    sec.apply_security_headers(response)
    return response


@app.errorhandler(400)
def bad_request(err):
    if request.path.startswith("/api/") or "/api/" in request.path:
        return jsonify(error="bad_request", message=getattr(err, "description", "bad request")), 400
    return render_template("error.html", code=400, message=getattr(err, "description", "")), 400


@app.errorhandler(413)
def too_large(err):
    limit_mb = app.config.get("MAX_CONTENT_LENGTH", 0) // (1024 * 1024)
    msg = "Upload exceeds the %d MB request limit" % limit_mb
    if request.path.startswith("/api/") or "/api/" in request.path:
        return jsonify(error="too_large", message=msg), 413
    return render_template("error.html", code=413, message=msg), 413


@app.errorhandler(429)
def rate_limited(err):
    msg = getattr(err, "description", "Too many requests")
    resp = None
    if request.path.startswith("/api/") or "/api/" in request.path:
        resp = jsonify(error="rate_limited", message=msg)
    else:
        resp = render_template("error.html", code=429, message=msg)
    r = app.make_response(resp)
    r.status_code = 429
    return r


@app.route("/health")
def health():
    return "ok", 200


@app.route("/lang/<code>")
def set_lang(code):
    session["lang"] = "fa" if code == "fa" else "en"
    save_lang(session["lang"])
    return redirect(request.referrer or "/")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = sec.client_ip()
        wait = login_throttle.retry_after(ip)
        if wait:
            flash(t("login_locked", seconds=int(wait) + 1))
            return render_template("login.html"), 429

        if password_matches(request.form.get("password", "")):
            login_throttle.succeed(ip)
            lang = session.get("lang")
            # fresh session: new id, new CSRF token, fixation impossible
            sec.start_authenticated_session(lang=lang)
            return redirect("/")

        cooldown = login_throttle.fail(ip)
        if cooldown:
            flash(t("login_locked", seconds=int(cooldown) + 1))
            return render_template("login.html"), 429
        flash(t("wrong_password"))
    return render_template("login.html")


@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    forced = is_default_password()
    if request.method == "POST":
        new = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if len(new) < 8:
            flash(t("password_short"))
        elif new != confirm:
            flash(t("password_mismatch"))
        elif new == DEFAULT_PASSWORD:
            flash(t("password_same_default"))
        else:
            try:
                save_password(new)
            except Exception as e:
                flash(f"Could not save password: {e}")
                return render_template("change_password.html", forced=forced)
            login_throttle.reset()
            lang = session.get("lang")
            # rotate the session and CSRF token after a credential change
            sec.start_authenticated_session(lang=lang)
            flash(t("password_changed"))
            return redirect("/")
    return render_template("change_password.html", forced=forced)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


# ---------------------------------------------------------------- pages
@app.route("/")
def index():
    return render_template("index.html", projects=list_projects(),
                           stats=system_stats(),
                           templates=templates_lib.list_templates())


@app.route("/api/projects", methods=["POST"])
def create_project():
    name = secure_filename(request.form.get("name", ""))
    if not name:
        flash(t("invalid_name"))
        return redirect("/")
    try:
        p = project_path(name)
    except ValueError:
        flash(t("invalid_name"))
        return redirect("/")

    template_id = (request.form.get("template") or "").strip()
    if template_id:
        try:
            result = templates_lib.apply(template_id, p)
        except templates_lib.TemplateError as exc:
            flash(str(exc))
            return redirect(url_for("project", name=name))
        deploylog.record(p, deploylog.TEMPLATE, deploylog.OK,
                         "template %s" % template_id,
                         "files: %s" % ", ".join(result["files"]))
    return redirect(url_for("project", name=name))


@app.route("/p/<name>")
def project(name):
    p = project_path(name, create=False)
    if not p.is_dir():
        return render_template("error.html", code=404,
                               message=t("project_not_found")), 404
    lf = log_file(name)
    # Read the tail as bytes so the page can tell the stream exactly where it
    # stopped. Without the offset the stream replayed the whole log from byte 0
    # on top of what the page had already rendered, so every line appeared
    # twice the moment the console opened.
    log, log_offset = "", 0
    if lf.exists():
        try:
            size = lf.stat().st_size
            start = max(0, size - 20000)
            with open(lf, "rb") as fh:
                fh.seek(start)
                raw = fh.read()
            log = raw.decode("utf-8", "replace")
            # The page just rendered bytes [start, size), so the stream must
            # resume at `size`. Using `start` made it replay everything the
            # page had already shown whenever the log was smaller than the
            # 20 KB tail window, which is exactly when it is most visible.
            log_offset = size
        except OSError:
            log, log_offset = "", 0
    st = supervisor.state(name)
    return render_template(
        "project.html", name=name, files=project_files(p), status=status(name),
        install=installs.get(name, "idle"), autostart=(p / "autostart").exists(),
        env=read_env(p), log=log,
        has_venv=(p / ".venv" / BIN / ("python" + EXE)).exists(),
        has_requirements=bool(find_requirements(p)),
        stats=system_stats(), entry=entry_of(p),
        # the console header shows these before the first poll arrives
        pid=(st.pid if status(name) == "running" else 0),
        last_exit=st.last_exit,
        log_offset=log_offset,
    )


@app.route("/p/<name>/files")
def files_page(name):
    gone = missing_project(name)
    if gone:
        return gone
    return render_template("files.html", name=name, status=status(name))


@app.route("/api/system")
def api_system():
    return jsonify(stats=system_stats(), projects=[
        {"name": n, "status": status(n)} for n in
        [d.name for d in PROJECTS.iterdir() if d.is_dir()]
    ])


# ---------------------------------------------------------------- file manager API
@app.route("/p/<name>/api/files")
def api_files(name):
    p = project_path(name, create=False)
    try:
        target = safe_rel(p, request.args.get("path", ""))
    except ValueError:
        return jsonify(error="invalid path"), 400
    if not target.is_dir():
        return jsonify(error="not a directory"), 400

    entries = []
    try:
        children = list(target.iterdir())
    except Exception as e:
        return jsonify(error=str(e)), 500

    for f in children:
        # ".runtime" holds the supervisor's own state for this project; it is
        # not user content and must not appear in the file manager.
        if f.name in (".venv", ".runtime", ".secret_key", ".panel_password",
                      "upload.zip", "export.zip", "autostart"):
            continue
        try:
            st = f.stat()
            entries.append({
                "name": f.name,
                "dir": f.is_dir(),
                "size": 0 if f.is_dir() else st.st_size,
                "mtime": int(st.st_mtime),
                "path": rel_of(p, f),
                "ext": "" if f.is_dir() else f.suffix.lower().lstrip("."),
            })
        except Exception:
            continue

    entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
    return jsonify(path=request.args.get("path", ""), entries=entries)


@app.route("/p/<name>/api/mkdir", methods=["POST"])
def api_mkdir(name):
    p = project_path(name)
    data = request.get_json(silent=True) or request.form
    parent = data.get("path", "")
    try:
        folder = sec.validate_name(data.get("name") or "")
    except sec.UnsafePath as e:
        return jsonify(error="invalid name: %s" % e), 400
    try:
        target = sec.resolve_inside(p, "/".join(x for x in (parent, folder) if x))
    except sec.UnsafePath:
        return jsonify(error="invalid path"), 400
    if is_reserved(p, target):
        return jsonify(error="reserved"), 400
    if target.exists():
        return jsonify(error="exists"), 409
    target.mkdir(parents=True)
    return jsonify(ok=True, path=rel_of(p, target))


@app.route("/p/<name>/api/newfile", methods=["POST"])
def api_newfile(name):
    p = project_path(name)
    data = request.get_json(silent=True) or request.form
    parent = data.get("path", "")
    content = data.get("content", "")
    try:
        fname = sec.validate_name(data.get("name") or "")
    except sec.UnsafePath as e:
        return jsonify(error="invalid name: %s" % e), 400
    if not isinstance(content, str):
        return jsonify(error="invalid content"), 400
    if len(content.encode("utf-8", "replace")) > sec.Limits.max_file_bytes:
        return jsonify(error="content too large"), 400
    try:
        target = sec.resolve_inside(p, "/".join(x for x in (parent, fname) if x))
    except sec.UnsafePath:
        return jsonify(error="invalid path"), 400
    if is_reserved(p, target):
        return jsonify(error="reserved"), 400
    if target.exists():
        return jsonify(error="exists"), 409
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return jsonify(ok=True, path=rel_of(p, target))


@app.route("/p/<name>/api/rename", methods=["POST"])
def api_rename(name):
    p = project_path(name)
    data = request.get_json(silent=True) or request.form
    src = data.get("path", "")
    try:
        new = sec.validate_name(data.get("name") or "")
    except sec.UnsafePath as e:
        return jsonify(error="invalid name: %s" % e), 400
    try:
        target = safe_rel(p, src)
    except ValueError:
        return jsonify(error="invalid path"), 400
    if is_reserved(p, target) or not target.exists():
        return jsonify(error="not found"), 404
    dest = target.parent / new
    if not sec.is_inside(p, dest):
        return jsonify(error="invalid path"), 400
    if is_reserved(p, dest):
        return jsonify(error="reserved"), 400
    if dest.exists():
        return jsonify(error="exists"), 409
    target.rename(dest)
    return jsonify(ok=True, path=rel_of(p, dest))


@app.route("/p/<name>/api/delete", methods=["POST"])
def api_delete(name):
    p = project_path(name)
    data = request.get_json(silent=True) or request.form
    try:
        target = safe_rel(p, data.get("path", ""))
    except ValueError:
        return jsonify(error="invalid path"), 400
    if is_reserved(p, target) or target == p.resolve() or not target.exists():
        return jsonify(error="not allowed"), 400
    if not sec.is_inside(p, target):
        return jsonify(error="not allowed"), 400
    if target.is_dir() and not target.is_symlink():
        shutil.rmtree(target)
    else:
        target.unlink()
    return jsonify(ok=True)


@app.route("/p/<name>/api/upload", methods=["POST"])
def api_upload(name):
    p = project_path(name)
    root = p.resolve()
    parent = request.form.get("path", "")
    overwrite = request.form.get("overwrite", "1") == "1"
    try:
        folder = safe_rel(p, parent)
    except ValueError:
        return jsonify(error="invalid path"), 400
    if not folder.is_dir():
        return jsonify(error="not a directory"), 400

    files = request.files.getlist("files") or request.files.getlist("file")
    rels = request.form.getlist("relpaths")
    if not files:
        return jsonify(error="no files"), 400
    if len(files) > sec.Limits.max_zip_entries:
        return jsonify(error="too many files in one upload (max %d)"
                       % sec.Limits.max_zip_entries), 400

    saved, skipped = [], []
    plim = limit_store.load(name)

    def store(dest, src_stream, declared=None):
        if is_reserved(p, dest):
            skipped.append(rel_of(p, dest))
            return
        if not sec.is_inside(root, dest):
            skipped.append(rel_of(p, dest) if sec.is_inside(root, dest) else dest.name)
            return
        if dest.is_symlink():
            skipped.append(rel_of(p, dest))
            return
        if dest.exists() and not overwrite:
            skipped.append(rel_of(p, dest))
            return
        if declared is not None and declared > sec.Limits.max_file_bytes:
            skipped.append(rel_of(p, dest))
            return
        # the quota is checked per file, so a multi-file upload stops at the
        # point it would exceed the project's allowance
        try:
            projectlimits.check_quota(p, plim, extra_bytes=declared or 0)
        except projectlimits.QuotaExceeded:
            skipped.append(rel_of(p, dest))
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(dest, "wb") as out:
                sec.copy_stream_limited(src_stream, out,
                                        remaining=sec.Limits.max_file_bytes)
        except sec.LimitExceeded:
            dest.unlink(missing_ok=True)
            skipped.append(rel_of(p, dest))
            return
        saved.append(rel_of(p, dest))

    for idx, f in enumerate(files):
        if not f or not f.filename:
            continue
        # a folder upload sends the relative path (folder/sub/file.py)
        raw = rels[idx] if idx < len(rels) and rels[idx] else f.filename
        try:
            clean = sec.normalize_rel(raw)
        except sec.UnsafePath:
            skipped.append(str(raw)[:200])
            continue
        if not clean:
            continue
        parts = [secure_filename(seg) for seg in clean.split("/")]
        parts = [seg for seg in parts if seg]
        if not parts:
            skipped.append(str(raw)[:200])
            continue
        if parts[-1].lower().endswith(".zip"):
            temp = folder / ".upload_tmp.zip"
            f.save(temp)
            try:
                if temp.stat().st_size > sec.Limits.max_file_bytes:
                    return jsonify(error="archive exceeds the %d MB file limit"
                                   % (sec.Limits.max_file_bytes // sec.MB)), 400
                with zipfile.ZipFile(temp) as z:
                    try:
                        _enforce_zip_quota(p, plim, z)
                    except projectlimits.QuotaExceeded as e:
                        return jsonify(error="zip: %s" % e), 413
                    written, skipped_entries = sec.safe_extract(
                        z, root, folder,
                        skip=lambda t: is_reserved(p, t),
                        exclude={temp},
                    )
                saved.extend(written)
                skipped.extend(skipped_entries)
            except sec.ArchiveRejected as e:
                return jsonify(error="zip: %s" % e), 400
            except zipfile.BadZipFile:
                return jsonify(error="zip: corrupt archive"), 400
            except sec.UnsafePath as e:
                return jsonify(error="zip: %s" % e), 400
            except Exception as e:
                return jsonify(error="zip: %s" % e), 400
            finally:
                temp.unlink(missing_ok=True)
        else:
            try:
                dest = sec.resolve_inside(root, "/".join(parts))
            except sec.UnsafePath:
                skipped.append(str(raw)[:200])
                continue
            store(dest, f.stream, declared=getattr(f, "content_length", None))

    return jsonify(ok=True, saved=saved, skipped=skipped)


@app.route("/p/<name>/api/compress", methods=["POST"])
def api_compress(name):
    """Zip the selected files/folders into one archive inside the current folder."""
    p = project_path(name)
    root = p.resolve()
    data = request.get_json(silent=True) or request.form
    parent = data.get("path", "") or ""
    paths = data.get("paths") or []
    if isinstance(paths, str):
        paths = [paths]
    if not paths:
        return jsonify(error="nothing selected"), 400

    try:
        folder = safe_rel(p, parent)
    except ValueError:
        return jsonify(error="invalid path"), 400
    if not folder.is_dir():
        return jsonify(error="not a directory"), 400

    archive_name = (data.get("name") or "archive").strip()
    archive_name = secure_filename(archive_name) or "archive"
    if not archive_name.lower().endswith(".zip"):
        archive_name += ".zip"
    dest = (folder / archive_name).resolve()
    if not dest.is_relative_to(root):
        return jsonify(error="invalid path"), 400
    if dest.exists():
        stem = dest.stem
        i = 2
        while dest.exists():
            dest = (folder / f"{stem}-{i}.zip").resolve()
            i += 1

    added = 0
    base = folder.resolve()
    try:
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            for rel in paths:
                try:
                    target = safe_rel(p, rel)
                except ValueError:
                    continue
                if not target.exists() or is_reserved(p, target):
                    continue
                if target.is_dir():
                    for f in target.rglob("*"):
                        if not f.is_file():
                            continue
                        if ".venv" in f.parts or is_reserved(p, f):
                            continue
                        z.write(f, f.resolve().relative_to(base).as_posix())
                        added += 1
                else:
                    z.write(target, target.resolve().relative_to(base).as_posix())
                    added += 1
    except Exception as e:
        dest.unlink(missing_ok=True)
        return jsonify(error=str(e)), 400

    return jsonify(ok=True, archive=rel_of(p, dest), files=added,
                   size=dest.stat().st_size)


@app.route("/p/<name>/api/extract", methods=["POST"])
def api_extract(name):
    """Extract a .zip from the project into its own folder (or a given target folder)."""
    p = project_path(name)
    root = p.resolve()
    data = request.get_json(silent=True) or request.form
    try:
        archive = safe_rel(p, data.get("path", ""))
    except ValueError:
        return jsonify(error="invalid path"), 400
    if not archive.is_file() or archive.suffix.lower() != ".zip":
        return jsonify(error="not a zip file"), 400
    if archive.stat().st_size > sec.Limits.max_file_bytes:
        return jsonify(error="archive exceeds the %d MB file limit"
                       % (sec.Limits.max_file_bytes // sec.MB)), 400

    dest_rel = (data.get("dest") or "").strip()
    if dest_rel:
        try:
            folder = safe_rel(p, dest_rel)
        except ValueError:
            return jsonify(error="invalid path"), 400
    else:
        folder = archive.parent
    folder.mkdir(parents=True, exist_ok=True)

    # the destination itself must be inside the project, not just its children
    if not sec.is_inside(root, folder):
        return jsonify(error="invalid path"), 400

    try:
        with zipfile.ZipFile(archive) as z:
            extracted, skipped = sec.safe_extract(
                z, root, folder,
                skip=lambda t: is_reserved(p, t),
                exclude={archive},
            )
    except sec.ArchiveRejected as e:
        return jsonify(error=str(e)), 400
    except sec.UnsafePath as e:
        return jsonify(error=str(e)), 400
    except zipfile.BadZipFile:
        return jsonify(error="corrupt zip"), 400
    except Exception as e:
        return jsonify(error=str(e)), 400

    return jsonify(ok=True, extracted=extracted, skipped=skipped,
                   dest=rel_of(p, folder))


@app.route("/p/<name>/api/download")
def api_download(name):
    p = project_path(name, create=False)
    try:
        target = safe_rel(p, request.args.get("path", ""))
    except ValueError:
        abort(400)
    if not target.exists() or is_reserved(p, target):
        abort(404)
    if not sec.is_inside(p, target):
        abort(400)
    if target.is_dir():
        tmp = p / ".download_tmp.zip"
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for f in target.rglob("*"):
                if f.is_file() and ".venv" not in f.parts and not is_reserved(p, f):
                    z.write(f, f.relative_to(target))
        return send_file(tmp, as_attachment=True, download_name=target.name + ".zip")
    return send_file(target, as_attachment=True, download_name=target.name)


@app.route("/p/<name>/api/raw")
def api_raw(name):
    p = project_path(name, create=False)
    try:
        target = safe_rel(p, request.args.get("path", ""))
    except ValueError:
        return jsonify(error="invalid path"), 400
    if not target.is_file() or is_reserved(p, target):
        return jsonify(error="not found"), 404
    if target.stat().st_size > 2 * 1024 * 1024:
        return jsonify(error="too large"), 400
    try:
        return jsonify(content=target.read_text(encoding="utf-8", errors="replace"),
                       path=rel_of(p, target))
    except Exception as e:
        return jsonify(error=str(e)), 400


@app.route("/p/<name>/api/write", methods=["POST"])
def api_write(name):
    p = project_path(name)
    data = request.get_json(silent=True) or request.form
    try:
        target = safe_rel(p, data.get("path", ""))
    except ValueError:
        return jsonify(error="invalid path"), 400
    if is_reserved(p, target) or not target.is_file():
        return jsonify(error="not allowed"), 400
    content = data.get("content", "")
    if not isinstance(content, str):
        return jsonify(error="invalid content"), 400
    if len(content.encode("utf-8", "replace")) > sec.Limits.max_file_bytes:
        return jsonify(error="content too large"), 400
    target.write_text(content, encoding="utf-8")
    return jsonify(ok=True)


# ---------------------------------------------------------------- legacy file routes
def _enforce_upload_quota(p, plim, file_storage):
    """Refuse an upload that would break the project's disk quota."""
    if not plim.disk_bytes:
        return
    size = 0
    try:
        pos = file_storage.stream.tell()
        file_storage.stream.seek(0, os.SEEK_END)
        size = file_storage.stream.tell()
        file_storage.stream.seek(pos)
    except (AttributeError, OSError):
        size = 0
    projectlimits.check_quota(p, plim, extra_bytes=size)


def _enforce_zip_quota(p, plim, zf):
    """Refuse an archive whose declared content would break the quota.

    The declared sizes are what the archive says it holds; safe_extract still
    enforces the real byte budget while writing, so a lying header cannot
    get past this.
    """
    if not plim.disk_bytes:
        return
    declared = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        declared += max(0, info.file_size)
    projectlimits.check_quota(p, plim, extra_bytes=declared)


@app.route("/p/<name>/upload", methods=["POST"])
def upload(name):
    p = project_path(name)
    root = p.resolve()
    plim = limit_store.load(name)
    f = request.files.get("file")
    if not f or not f.filename:
        flash(t("choose_file"))
        return redirect(url_for("project", name=name))
    fn = secure_filename(f.filename)
    if not fn:
        return "Invalid filename", 400
    if fn.lower().endswith(".zip"):
        temp = p / "upload.zip"
        f.save(temp)
        try:
            if temp.stat().st_size > sec.Limits.max_file_bytes:
                flash("%s: %s" % (t("zip_error"), "archive exceeds the size limit"))
                return redirect(url_for("project", name=name))
            with zipfile.ZipFile(temp) as z:
                # the quota is checked against what the archive will actually
                # write, before anything is extracted
                _enforce_zip_quota(p, plim, z)
                sec.safe_extract(z, root, root,
                                 skip=lambda t: is_reserved(p, t),
                                 exclude={temp})
            flash(t("zip_extracted"))
        except projectlimits.QuotaExceeded as e:
            flash("%s: %s" % (t("zip_error"), e))
        except sec.ArchiveRejected as e:
            flash("%s: %s" % (t("zip_error"), e))
        except sec.UnsafePath as e:
            flash("%s: %s" % (t("zip_error"), e))
        except Exception as e:
            flash(f"{t('zip_error')}: {e}")
        finally:
            temp.unlink(missing_ok=True)
    else:
        try:
            dest = sec.resolve_inside(root, fn)
        except sec.UnsafePath:
            return "Invalid filename", 400
        if is_reserved(p, dest):
            return "Reserved filename", 400
        try:
            _enforce_upload_quota(p, plim, f)
            with open(dest, "wb") as out:
                sec.copy_stream_limited(f.stream, out,
                                        remaining=sec.Limits.max_file_bytes)
        except projectlimits.QuotaExceeded as e:
            dest.unlink(missing_ok=True)
            flash("%s: %s" % (t("uploaded"), e))
            return redirect(url_for("project", name=name))
        except sec.LimitExceeded:
            dest.unlink(missing_ok=True)
            flash("%s: %s" % (t("uploaded"), "file exceeds the size limit"))
            return redirect(url_for("project", name=name))
        flash(f"{t('uploaded')}: {fn}")
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/file", methods=["POST"])
def save_file(name):
    p = project_path(name)
    rel = request.form.get("path", "")
    try:
        dest = safe_rel(p, rel)
    except ValueError:
        return "Invalid path", 400
    if is_reserved(p, dest) or rel == "":
        return "Invalid path", 400
    content = request.form.get("content", "")
    if len(content.encode("utf-8", "replace")) > sec.Limits.max_file_bytes:
        return "Content too large", 413
    plim = limit_store.load(name)
    try:
        # the editor is a write boundary, so it counts against the quota too;
        # the delta is what this save adds on top of the file's current size
        old = dest.stat().st_size if dest.is_file() else 0
        projectlimits.check_quota(
            p, plim, extra_bytes=max(0, len(content.encode("utf-8")) - old))
    except projectlimits.QuotaExceeded as e:
        flash(str(e))
        return redirect(url_for("project", name=name))
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    flash(f"{t('file_saved')}: {rel}")
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/edit")
def edit_file(name):
    p = project_path(name, create=False)
    rel = request.args.get("path", "")
    try:
        dest = safe_rel(p, rel)
    except ValueError:
        return "Invalid file", 400
    if not dest.is_file():
        return "Invalid file", 400
    content = dest.read_text(encoding="utf-8", errors="replace")
    return render_template("edit.html", name=name, path=rel, content=content)


@app.route("/p/<name>/delete", methods=["POST"])
def delete_file(name):
    p = project_path(name)
    rel = request.form.get("path", "")
    try:
        dest = safe_rel(p, rel)
    except ValueError:
        return "Invalid path", 400
    if is_reserved(p, dest) or not dest.is_file():
        return "Invalid path", 400
    dest.unlink()
    flash(f"{t('file_deleted')}: {rel}")
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/env", methods=["POST"])
def save_env(name):
    p = project_path(name)
    content = request.form.get("env", "")
    if len(content.encode("utf-8", "replace")) > 1024 * 1024:
        return "Environment too large", 413
    # go through the same validation as the structured editor, so this route
    # cannot write a key that breaks the file or a line that injects one
    try:
        envstore.replace_all(p / ".env", content)
    except envstore.EnvError as exc:
        flash(str(exc))
        return redirect(url_for("project", name=name))
    deploylog.record(p, deploylog.ENV, deploylog.OK, "environment saved")
    flash(t("env_saved"))
    return redirect(url_for("project", name=name))


# ---------------------------------------------------------------- install
def find_requirements(p):
    """Locate requirements.txt anywhere in the project (root first, then one level, then deep)."""
    root = p / "requirements.txt"
    if root.is_file():
        return root
    shallow = None
    for f in p.rglob("requirements.txt"):
        if ".venv" in f.parts or not f.is_file():
            continue
        depth = len(f.relative_to(p).parts)
        if depth == 2:
            return f
        if depth > 2 and shallow is None:
            shallow = f
    return shallow


def find_entry(p):
    """Guess the runnable entry file when the user has not set one."""
    for candidate in ("main.py", "bot.py", "app.py", "run.py", "start.py", "__main__.py"):
        if (p / candidate).is_file():
            return candidate
    for f in sorted(p.rglob("*.py")):
        if ".venv" in f.parts:
            continue
        if f.name in ("setup.py", "conftest.py"):
            continue
        return f.relative_to(p).as_posix()
    return "main.py"


PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(\[[A-Za-z0-9,._-]{1,128}\])?"
                        r"((==|>=|<=|~=|!=|>|<)[A-Za-z0-9._*+!-]{1,64})?$")


def valid_package(spec):
    """A single pip requirement, with no leading dash and no separators.

    Blocks option injection such as `--index-url http://evil` or
    `-r /etc/passwd`, which subprocess list-args would otherwise pass to pip
    as real flags.
    """
    if not spec or len(spec) > 200:
        return False
    if spec.startswith("-") or " " in spec or "\t" in spec:
        return False
    return bool(PACKAGE_RE.match(spec))


def do_install(name, package=None):
    p = project_path(name)
    installs[name] = "running"
    try:
        venv = p / ".venv"
        if not (venv / BIN / ("python" + EXE)).exists():
            append_log(name, "\n$ creating virtual environment...\n")
            subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=180)
        pip = venv_pip(p)
        req = find_requirements(p)
        if package:
            cmd = [str(pip), "install", "--disable-pip-version-check", package]
        elif req:
            append_log(name, f"\n$ found {req.relative_to(p).as_posix()}\n")
            cmd = [str(pip), "install", "--disable-pip-version-check", "-r", str(req.resolve())]
        else:
            append_log(name, f"\n{t('no_requirements')}\n")
            installs[name] = "error"
            return
        append_log(name, "\n$ " + " ".join(cmd) + "\n")
        env = os.environ.copy()
        env["NO_PROXY"] = "*"
        env["no_proxy"] = "*"
        result = subprocess.run(cmd, cwd=str((req.parent if req else p).resolve()),
                                capture_output=True, text=True, timeout=900, env=env)
        append_log(name, (result.stdout or "") + (result.stderr or "") + "\n")
        installs[name] = "ok" if result.returncode == 0 else "error"
        # Record what was installed, so Run does not install it a second time.
        # Without this stamp a manual install from Settings had no effect on
        # start_process: ensure_requirements saw no stamp and ran pip again on
        # every Run, which is the "I installed it myself and it still will not
        # start" report. The stamp is the same one ensure_requirements writes,
        # so the two paths now agree.
        if result.returncode == 0 and req:
            try:
                stamp = venv / ".req-stamp"
                stamp.write_text(hashlib.sha256(req.read_bytes()).hexdigest(),
                                 encoding="utf-8")
            except Exception:
                pass
    except Exception as e:
        append_log(name, f"\nInstall error: {e}\n")
        installs[name] = "error"


@app.route("/p/<name>/install", methods=["POST"])
def install(name):
    if installs.get(name) == "running":
        flash(t("install_running"))
        return redirect(url_for("project", name=name))
    package = request.form.get("package", "").strip() or None
    if package and not valid_package(package):
        flash(t("invalid_package"))
        return redirect(url_for("project", name=name))
    threading.Thread(target=do_install, args=(name, package), daemon=True).start()
    flash(t("install_started"))
    return redirect(url_for("project", name=name))


# ---------------------------------------------------------------- process
# Variables the panel itself needs that a project must never inherit. A
# project that can read PANEL_PASSWORD can log into the panel; one that reads
# DATA_DIR can find every other project.
_PANEL_SECRET_ENV = {
    "PANEL_PASSWORD", "PANEL_HTTPS", "SESSION_COOKIE_SECURE", "SECRET_KEY",
    "FLASK_SECRET", "DATA_DIR", "PERCH_TOKEN", "GITHUB_TOKEN", "GH_TOKEN",
}


def _scrubbed_base_env():
    """os.environ minus the panel's own secrets."""
    env = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper in _PANEL_SECRET_ENV:
            continue
        if any(marker in upper for marker in ("PASSWORD", "SECRET", "TOKEN",
                                              "API_KEY", "PRIVATE_KEY")):
            continue
        env[key] = value
    return env


def env_from_file(p):
    """Only the project's own .env, as a dict. Used for container starts."""
    out = {}
    path = Path(p) / ".env"
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if not k or not k.replace("_", "").isalnum():
            continue
        out[k] = v.strip().strip('"').strip("'")
    return out


def build_env(p):
    """The environment a project process runs with: panel env + project .env.

    The panel's own secrets are stripped first: a project is untrusted code
    and must not be able to read the panel password out of its environment.
    """
    env = _scrubbed_base_env()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env.update(env_from_file(p))
    return env


def launcher_prefix(limits=None):
    """argv prefix that applies rlimits, on POSIX only.

    `limits` is a projectlimits.ProjectLimits (or a supervisor Limits). When it
    is None the panel-wide ceiling from phase 2 is used, so existing behaviour
    is unchanged for projects with no per-project limits set.
    """
    if os.name == "nt":
        return None
    launcher = Path(__file__).resolve().parent / "runtime_launcher.py"
    if not launcher.is_file():
        return None
    limits = limits if limits is not None else supervisor.limits
    if not limits.any:
        return None
    return [sys.executable, str(launcher),
            "--mem-mb", str(limits.memory_mb),
            "--cpu-seconds", str(limits.cpu_seconds),
            "--nofile", str(limits.nofile),
            "--nproc", str(limits.nproc),
            "--"]


def proc_limits(limits):
    """Translate per-project limits into the supervisor's Limits object."""
    if limits is None:
        return None
    return ProcLimits(
        memory_mb=limits.memory_mb,
        cpu_seconds=limits.cpu_seconds,
        nofile=limits.nofile,
        nproc=limits.nproc,
    )


def start_process(name, entry=None, *, restarting=False):
    """Start a project. Returns True when it is running afterwards."""
    p = project_path(name)
    if status(name) == "running":
        return False
    entry = (entry or "").strip()
    if not entry or entry == "main.py":
        # no explicit entry, or the default guess: use what is actually in the project
        guessed = find_entry(p)
        if entry == "main.py" and not (p / "main.py").is_file():
            entry = guessed
        elif not entry:
            entry = guessed
    try:
        target = safe_rel(p, entry)
    except ValueError:
        append_log(name, f"\n{t('entry_missing')}: {entry}\n")
        notify(name, "error", t("entry_missing"), entry)
        return False
    if not target.is_file():
        append_log(name, f"\n{t('entry_missing')}: {entry}\n")
        notify(name, "error", t("entry_missing"), entry)
        return False

    # ---- automatic prerequisites, before the process starts
    with get_dep_lock(name):
        if not ensure_requirements(name):
            return False
        missing = missing_packages(p)
        if missing:
            if install_missing(name, missing):
                return False

    env = build_env(p)
    plim = limit_store.load(name)

    # a project marked for Docker isolation runs in its own container; if the
    # daemon is gone we refuse rather than silently running it unisolated
    if plim.isolation == "docker":
        if not dockeriso.available():
            append_log(name, f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] "
                             f"! docker unavailable\n")
            notify(name, "error", t("iso_docker_missing"), name)
            deploylog.record(p, deploylog.START, deploylog.FAILED,
                             "docker isolation requested but Docker is unavailable")
            return False
        try:
            info = dockeriso.start(
                project=name, project_dir=p,
                image=plim.image or dockeriso.DEFAULT_IMAGE,
                entry=entry, limits=plim,
                network=plim.network,
                env=env_from_file(p))
        except dockeriso.DockerError as exc:
            append_log(name, f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] ! {exc}\n")
            notify(name, "error", t("notify_exited"), str(exc)[:200])
            deploylog.record(p, deploylog.START, deploylog.FAILED,
                             "docker start failed", str(exc))
            return False
        deploylog.record(p, deploylog.START, deploylog.RUNNING,
                         "started %s in container %s" % (entry, info["name"]),
                         "container %s" % info["id"][:12])
        return True

    append_log(name, f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] ▶ {entry}\n")
    ok, reason = supervisor.start(
        name,
        [str(venv_python(p)), "-u", str(target)],
        cwd=target.parent,
        env=env,
        entry=entry,
        launcher=launcher_prefix(plim),
        limits=proc_limits(plim),
    )
    if ok:
        # a new process generation: the console now belongs to it, and any
        # line typed for the previous process can no longer be delivered
        st = supervisor.state(name)
        console_io.registry.get(name).bind(st.generation, st.pid)
        deploylog.record(p, deploylog.RESTART if restarting else deploylog.START,
                         deploylog.RUNNING, "started %s" % entry,
                         "pid %d" % supervisor.pid_of(name))
    elif reason not in ("already_running",):
        append_log(name, f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] ! {reason}\n")
        notify(name, "error", t("notify_exited"), reason[:200])
        deploylog.record(p, deploylog.START, deploylog.FAILED,
                         "start failed: %s" % entry, reason)
    return ok


def kill_process(name):
    """Graceful stop of a project process and its children."""
    was_running = status(name) == "running"
    ok = supervisor.stop(name)
    if was_running:
        deploylog.record(project_path(name), deploylog.STOP,
                         deploylog.OK if ok else deploylog.FAILED, "stopped")
    return ok


@app.route("/p/<name>/run", methods=["POST"])
def run(name):
    entry = request.form.get("entry", "").strip() or find_entry(project_path(name))
    if status(name) == "running":
        flash(t("already_running"))
    elif start_process(name, entry):
        flash(f"{t('started')}: {entry}")
    else:
        flash(t("entry_missing"))
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/stop", methods=["POST"])
def stop(name):
    kill_process(name)
    append_log(name, f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] ■ stopped\n")
    flash(t("stopped"))
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/restart", methods=["POST"])
def restart(name):
    entry = request.form.get("entry", "").strip() or find_entry(project_path(name))
    kill_process(name)
    time.sleep(0.4)
    if start_process(name, entry, restarting=True):
        flash(f"{t('restarted')}: {entry}")
    else:
        flash(t("entry_missing"))
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/autostart", methods=["POST"])
def toggle_autostart(name):
    p = project_path(name)
    marker = p / "autostart"
    if marker.exists():
        marker.unlink()
        flash(t("autostart_off"))
    else:
        entry = request.form.get("entry", "main.py")
        try:
            # the marker is read back and executed on boot: validate it now
            rel = sec.normalize_rel(entry, allow_empty=False)
        except sec.UnsafePath:
            flash(t("entry_missing"))
            return redirect(url_for("project", name=name))
        marker.write_text(rel, encoding="utf-8")
        flash(t("autostart_on"))
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/clearlogs", methods=["POST"])
def clearlogs(name):
    project_log(name).clear()
    return redirect(url_for("project", name=name))


@app.route("/p/<name>/logs")
def logs(name):
    if not project_path(name, create=False).is_dir():
        return jsonify(error="not found"), 404
    return jsonify(
        log=project_log(name).read_tail(20000),
        status=status(name), install=installs.get(name, "idle"),
    )


@app.route("/p/<name>/api/input", methods=["POST"])
def console_input(name):
    """Send one line to the stdin of this project's running process.

    This is the missing half of the console. Everything below is a guard, not
    a convenience: a console that accepts input is a console that accepts
    secrets, and it must never deliver a line to the wrong process or write
    one to the log.

    Guards, in order:
      * the project must exist and be running (supervisor checks again)
      * the caller must name the process generation it is answering; a
        restart mints a new generation, so a line typed for the old process
        is refused instead of being handed to the new one
      * one line per request, no newline smuggling, no null bytes
      * the value is never written to the log; only its length is recorded
      * a value answering a secret prompt is remembered so it can be scrubbed
        from output the program echoes back
    """
    p = project_path(name)
    if not p.is_dir():
        return jsonify(ok=False, error="no such project"), 404

    value = request.form.get("line", request.form.get("value", ""))
    if value is None:
        value = ""
    generation = (request.form.get("generation") or "").strip()

    con = console_io.registry.get(name)
    prompt = con.prompt()
    secret = bool(prompt.get("secret"))

    ok, reason = supervisor.send_input(name, value, generation=generation)
    if not ok:
        code = 409 if reason in ("stale_generation", "not_running",
                                 "stdin_closed") else 400
        return jsonify(ok=False, error=reason,
                       waiting=prompt.get("waiting", False),
                       generation=con.generation()), code

    con.note_input(value, secret=secret)
    # the log records that a line was sent and how long it was, never the line
    append_log(name, "\n[%s] ⌨ input sent (%d chars%s)\n" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), len(value),
        ", masked" if secret else ""))
    return jsonify(ok=True, sent=True, masked=secret,
                   generation=con.generation(),
                   inputs_sent=con.snapshot()["inputs_sent"])


@app.route("/p/<name>/api/console")
def console_state(name):
    """What the console should show right now: waiting, prompt, status."""
    if not project_path(name, create=False).is_dir():
        return jsonify(error="no such project"), 404
    con = console_io.registry.get(name)
    snap = con.snapshot()
    st = supervisor.state(name)
    snap.update({
        "status": status(name),
        "stdin_available": supervisor.stdin_available(name),
        "pid": st.pid or 0,
        "generation": st.generation or "",
        "started_at": st.started_at or None,
        "last_exit": st.last_exit,
        "uptime": (time.time() - st.started_at) if st.started_at and st.pid else None,
    })
    return jsonify(snap)


@app.route("/p/<name>/stream")
def stream(name):
    """Server-Sent Events: pushes new console output the moment it is written."""
    # `from` is the byte offset the page already rendered. It has to be read
    # here, while the request context is alive: the generator body runs later,
    # once the response has started streaming, and touching `request` in there
    # raises "Working outside of request context" and kills the stream with a
    # 500. Clamp it so a stale or bogus value can never rewind past the start
    # or skip past the end.
    path = log_file(name)
    try:
        start_pos = max(0, int(request.args.get("from", 0)))
    except (TypeError, ValueError):
        start_pos = 0
    try:
        if path.exists() and start_pos > path.stat().st_size:
            start_pos = path.stat().st_size
    except OSError:
        start_pos = 0

    def gen():
        pos = start_pos
        last_status = None
        last_install = None
        sent = set()
        idle = 0
        while True:
            try:
                if path.exists():
                    size = path.stat().st_size
                    if size < pos:
                        # the log rotated or was cleared: start over from the top
                        pos = 0
                        yield "data: " + json.dumps({"reset": True}) + "\n\n"
                    if size > pos:
                        with open(path, "rb") as fh:
                            fh.seek(pos)
                            chunk = fh.read()
                            pos = fh.tell()
                        text = chunk.decode("utf-8", "replace")
                        if text:
                            yield "data: " + json.dumps({"chunk": text}) + "\n\n"
                            idle = 0
                st = status(name)
                if st != last_status:
                    last_status = st
                    yield "data: " + json.dumps({"status": st}) + "\n\n"
                ins = installs.get(name, "idle")
                if ins != last_install:
                    last_install = ins
                    yield "data: " + json.dumps({"install": ins}) + "\n\n"
                # toasts: only the ones this client has not seen yet
                q = notifs.get(name)
                if q:
                    for item in list(q):
                        if item["id"] in sent:
                            continue
                        sent.add(item["id"])
                        yield "data: " + json.dumps({"notify": item}) + "\n\n"
                        idle = 0
                    if len(sent) > 200:
                        sent = {i["id"] for i in list(q)[-20:]}
            except GeneratorExit:
                return
            except Exception:
                pass
            idle += 1
            if idle >= 40:
                idle = 0
                yield ": ping\n\n"
            time.sleep(0.25)
    # No "Connection" header here: it is hop-by-hop, and PEP 3333 forbids a
    # WSGI app from setting it. Waitress enforces that with an AssertionError,
    # so every SSE connection died with a 500 the moment the console opened.
    # The server keeps the connection alive on its own; the client asks for it.
    return Response(gen(), mimetype="text/event-stream", headers={
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    })


@app.route("/p/<name>/download")
def download(name):
    p = project_path(name, create=False)
    out = p / "export.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in p.rglob("*"):
            if f.is_file() and is_user_file(f.relative_to(p)):
                z.write(f, f.relative_to(p))
    return send_file(out, as_attachment=True, download_name=name + ".zip")


# ================================================================ phase 2
# Developer experience: terminal, git, deploy history, env, logs, templates,
# backups. Every route below is behind the same auth + CSRF gate as the rest
# of the panel; the state-changing ones are POST only.
# ---------------------------------------------------------------- terminal


@app.route("/p/<name>/terminal")
def terminal_page(name):
    p = project_path(name, create=False)
    return render_template(
        "terminal.html", name=name, status=status(name),
        commands=term.allowed_commands(),
        enabled=app.config.get("TERMINAL_ENABLED", True),
    )


@app.route("/p/<name>/api/terminal", methods=["POST"])
def api_terminal(name):
    if not app.config.get("TERMINAL_ENABLED", True):
        return jsonify(error="the terminal is disabled on this panel"), 403
    p = project_path(name)
    command = (request.form.get("command") or "").strip()
    if not command:
        return jsonify(error="empty command"), 400
    try:
        timeout = int(request.form.get("timeout") or app.config.get("TERMINAL_TIMEOUT", 30))
    except (TypeError, ValueError):
        timeout = app.config.get("TERMINAL_TIMEOUT", 30)

    try:
        result = term.run(
            command, p, timeout=timeout,
            project_env=envstore.as_dict(p / ".env"),
            python_exe=str(venv_python(p)),
        )
    except term.TerminalError as exc:
        deploylog.record(p, deploylog.INSTALL, deploylog.FAILED,
                         "terminal refused: %s" % command, str(exc))
        return jsonify(error=str(exc), refused=True), 400
    except Exception as exc:
        return jsonify(error="command failed: %s" % exc), 500

    append_log(name, "\n$ %s\n%s" % (result.to_dict()["command"], result.output))
    deploylog.record(
        p, deploylog.INSTALL,
        deploylog.OK if result.code == 0 else deploylog.FAILED,
        "terminal: %s" % result.to_dict()["command"],
        result.output[-2000:])
    return jsonify(result.to_dict())


@app.route("/p/<name>/api/terminal/history")
def api_terminal_history(name):
    p = project_path(name, create=False)
    events = deploylog.read(p, limit=30, kind=deploylog.INSTALL)
    return jsonify(events=[
        {"time": e.get("time"), "status": e.get("status"),
         "message": e.get("message")} for e in events
    ])


# ---------------------------------------------------------------- git


@app.route("/p/<name>/git")
def git_page(name):
    p = project_path(name, create=False)
    return render_template(
        "git.html", name=name, status=status(name),
        repo=gitops.status(p) if app.config.get("GIT_ENABLED", True) else {"repo": False},
        enabled=app.config.get("GIT_ENABLED", True),
        history=deploylog.read(p, limit=20, kind=deploylog.CLONE)
        + deploylog.read(p, limit=20, kind=deploylog.PULL),
    )


@app.route("/p/<name>/api/git/status")
def api_git_status(name):
    p = project_path(name, create=False)
    if not app.config.get("GIT_ENABLED", True):
        return jsonify(error="git is disabled on this panel"), 403
    try:
        return jsonify(gitops.status(p))
    except gitops.GitError as exc:
        return jsonify(error=str(exc)), 400


@app.route("/p/<name>/api/git/clone", methods=["POST"])
def api_git_clone(name):
    p = project_path(name)
    if not app.config.get("GIT_ENABLED", True):
        return jsonify(error="git is disabled on this panel"), 403
    url = (request.form.get("url") or "").strip()
    token = (request.form.get("token") or "").strip() or None
    depth_raw = (request.form.get("depth") or "").strip()
    depth = int(depth_raw) if depth_raw.isdigit() and int(depth_raw) > 0 else None
    try:
        result = gitops.clone(url, p, token=token, depth=depth)
    except gitops.GitError as exc:
        deploylog.record(p, deploylog.CLONE, deploylog.FAILED, "clone", str(exc))
        return jsonify(error=str(exc)), 400
    # a clone is a bulk write: check it against the quota afterwards and
    # report it, since git writes through its own process
    plim = limit_store.load(name)
    if plim.disk_bytes:
        usage = projectlimits.disk_usage(p)
        if usage["bytes"] > plim.disk_bytes:
            deploylog.record(p, deploylog.CLONE, deploylog.OK,
                             "cloned %s" % result["url"],
                             "warning: project is now over its disk quota")
            append_log(name, "\n[git] warning: project exceeds its disk quota\n")
    deploylog.record(p, deploylog.CLONE, deploylog.OK,
                     "cloned %s" % result["url"], result["output"])
    append_log(name, "\n[git] cloned %s\n" % result["url"])
    return jsonify(result)


@app.route("/p/<name>/api/git/pull", methods=["POST"])
def api_git_pull(name):
    p = project_path(name)
    if not app.config.get("GIT_ENABLED", True):
        return jsonify(error="git is disabled on this panel"), 403
    token = (request.form.get("token") or "").strip() or None
    try:
        result = gitops.pull(p, token=token)
    except gitops.GitError as exc:
        deploylog.record(p, deploylog.PULL, deploylog.FAILED, "pull", str(exc))
        return jsonify(error=str(exc)), 400
    deploylog.record(p, deploylog.PULL, deploylog.OK,
                     "pulled %s" % result["remote"], result["output"])
    append_log(name, "\n[git] pulled %s\n" % result["remote"])
    return jsonify(result)


@app.route("/p/<name>/api/git/init", methods=["POST"])
def api_git_init(name):
    p = project_path(name)
    if not app.config.get("GIT_ENABLED", True):
        return jsonify(error="git is disabled on this panel"), 403
    try:
        result = gitops.init(p)
    except gitops.GitError as exc:
        return jsonify(error=str(exc)), 400
    deploylog.record(p, deploylog.CLONE, deploylog.OK, "git init", "")
    return jsonify(result)


# ---------------------------------------------------------------- deploy history


@app.route("/p/<name>/deploys")
def deploys_page(name):
    p = project_path(name, create=False)
    return render_template(
        "deploys.html", name=name, status=status(name),
        events=deploylog.read(p, limit=100),
        summary=deploylog.summary(p),
    )


def _int_arg(value, default: int, *, low: int = 1, high: int = 1000) -> int:
    """Parse an integer query/form value, clamped and never raising.

    A bad value from the URL must not become a 500: it falls back to the
    default, and a valid one is clamped into range.
    """
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(parsed, high))


@app.route("/p/<name>/api/deploys")
def api_deploys(name):
    p = project_path(name, create=False)
    limit = _int_arg(request.args.get("limit"), 100, low=1, high=500)
    return jsonify(
        events=deploylog.read(
            p, limit=limit,
            kind=request.args.get("kind", ""),
            status=request.args.get("status", ""),
            query=request.args.get("q", ""),
        ),
        summary=deploylog.summary(p),
    )


@app.route("/p/<name>/api/deploys/clear", methods=["POST"])
def api_deploys_clear(name):
    deploylog.clear(project_path(name))
    return jsonify(ok=True)


# ---------------------------------------------------------------- environment


@app.route("/p/<name>/env")
def env_page(name):
    gone = missing_project(name)
    if gone:
        return gone
    p = project_path(name, create=False)
    return render_template(
        "env.html", name=name, status=status(name),
        variables=envstore.read_masked(p / ".env"),
    )


@app.route("/p/<name>/api/env", methods=["POST"])
def api_env_set(name):
    p = project_path(name)
    key = request.form.get("key", "")
    value = request.form.get("value", "")
    try:
        envstore.set_var(p / ".env", key, value)
    except envstore.EnvError as exc:
        return jsonify(error=str(exc)), 400
    deploylog.record(p, deploylog.ENV, deploylog.OK, "set %s" % key.strip())
    return jsonify(ok=True, variables=envstore.read_masked(p / ".env"))


@app.route("/p/<name>/api/env/delete", methods=["POST"])
def api_env_delete(name):
    p = project_path(name)
    key = request.form.get("key", "")
    try:
        removed = envstore.delete_var(p / ".env", key)
    except envstore.EnvError as exc:
        return jsonify(error=str(exc)), 400
    if removed:
        deploylog.record(p, deploylog.ENV, deploylog.OK, "deleted %s" % key.strip())
    return jsonify(ok=True, removed=removed,
                   variables=envstore.read_masked(p / ".env"))


@app.route("/p/<name>/api/env/reveal", methods=["POST"])
def api_env_reveal(name):
    p = project_path(name)
    key = request.form.get("key", "")
    try:
        key = envstore.validate_key(key)
    except envstore.EnvError as exc:
        return jsonify(error=str(exc)), 400
    values = envstore.read_masked(p / ".env", reveal={key})
    match = next((v for v in values if v["key"] == key), None)
    if not match:
        return jsonify(error="variable not found"), 404
    return jsonify(ok=True, key=key, value=match["value"])


# ---------------------------------------------------------------- advanced logs


@app.route("/p/<name>/logs/view")
def logs_view(name):
    p = project_path(name, create=False)
    lines = logview.read_lines(log_file(name))
    return render_template(
        "logs.html", name=name, status=status(name),
        stats=logview.stats(lines),
        errors=logview.errors(lines),
    )


@app.route("/p/<name>/api/logs")
def api_logs(name):
    p = project_path(name, create=False)
    lines = logview.read_lines(log_file(name))
    filtered = logview.filter_lines(
        lines,
        query=request.args.get("q", ""),
        level=request.args.get("level", ""),
    )
    limit = _int_arg(request.args.get("limit"), 2000, low=1,
                     high=logview.MAX_LINES)
    return jsonify(
        lines=filtered[-limit:],
        stats=logview.stats(lines),
        errors=logview.errors(lines),
        total=len(filtered),
    )


@app.route("/p/<name>/api/logs/download")
def api_logs_download(name):
    p = project_path(name, create=False)
    text = logview.download_slice(
        log_file(name),
        query=request.args.get("q", ""),
        level=request.args.get("level", ""),
    )
    stamp = time.strftime("%Y%m%d-%H%M%S")
    buf = io.BytesIO(text.encode("utf-8"))
    return send_file(buf, as_attachment=True,
                     download_name="%s-%s.log" % (name, stamp),
                     mimetype="text/plain")


# ---------------------------------------------------------------- templates


@app.route("/api/templates")
def api_templates():
    return jsonify(templates=templates_lib.list_templates())


@app.route("/p/<name>/api/template", methods=["POST"])
def api_template(name):
    p = project_path(name)
    template_id = (request.form.get("template") or "").strip()
    overwrite = request.form.get("overwrite") == "1"
    try:
        result = templates_lib.apply(template_id, p, overwrite=overwrite)
    except templates_lib.TemplateError as exc:
        return jsonify(error=str(exc)), 400
    deploylog.record(p, deploylog.TEMPLATE, deploylog.OK,
                     "template %s" % template_id,
                     "files: %s" % ", ".join(result["files"]))
    append_log(name, "\n[template] %s\n" % template_id)
    return jsonify(result)


# ---------------------------------------------------------------- backups


@app.route("/p/<name>/backups")
def backups_page(name):
    p = project_path(name, create=False)
    return render_template(
        "backups.html", name=name, status=status(name),
        backups=backupmod.list_backups(ROOT, name),
    )


@app.route("/p/<name>/api/backups")
def api_backups(name):
    return jsonify(backups=backupmod.list_backups(ROOT, name))


@app.route("/p/<name>/api/backups/create", methods=["POST"])
def api_backups_create(name):
    p = project_path(name)
    try:
        result = backupmod.create(ROOT, name, p,
                                  label=request.form.get("label", ""))
    except backupmod.BackupError as exc:
        deploylog.record(p, deploylog.BACKUP, deploylog.FAILED, "backup", str(exc))
        return jsonify(error=str(exc)), 400
    deploylog.record(p, deploylog.BACKUP, deploylog.OK,
                     "backup %s" % result["file"],
                     "%d files, %d bytes" % (result["files"], result["size"]))
    return jsonify(result)


@app.route("/p/<name>/api/backups/download")
def api_backups_download(name):
    try:
        path = backupmod.resolve_backup(ROOT, name, request.args.get("file", ""))
    except backupmod.BackupError as exc:
        return jsonify(error=str(exc)), 404
    return send_file(path, as_attachment=True, download_name=path.name)


@app.route("/p/<name>/api/backups/delete", methods=["POST"])
def api_backups_delete(name):
    p = project_path(name)
    try:
        backupmod.delete(ROOT, name, request.form.get("file", ""))
    except backupmod.BackupError as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(ok=True, backups=backupmod.list_backups(ROOT, name))


@app.route("/p/<name>/api/backups/restore", methods=["POST"])
def api_backups_restore(name):
    p = project_path(name)
    was_running = status(name) == "running"
    if was_running:
        kill_process(name)
        time.sleep(0.4)
    try:
        result = backupmod.restore(ROOT, name, p, request.form.get("file", ""))
    except backupmod.BackupError as exc:
        deploylog.record(p, deploylog.RESTORE, deploylog.FAILED, "restore", str(exc))
        return jsonify(error=str(exc)), 400
    deploylog.record(p, deploylog.RESTORE, deploylog.OK,
                     "restored %s" % request.form.get("file", ""),
                     "%d files" % result["files"])
    append_log(name, "\n[restore] %s\n" % request.form.get("file", ""))
    return jsonify(result, restarted=False, was_running=was_running)


# --------------------------------------------------------------------------- #
# phase 3: per-project limits, isolation and disk quota
# --------------------------------------------------------------------------- #


@app.route("/p/<name>/limits")
def limits_page(name):
    p = project_path(name, create=False)
    plim = limit_store.load(name)
    caps = projectlimits.capabilities()
    return render_template(
        "limits.html",
        name=name,
        limits=plim,
        usage=projectlimits.quota_status(p, plim),
        caps=caps,
        images=dockeriso.allowed_images(),
        default_image=dockeriso.DEFAULT_IMAGE,
        container=dockeriso.status(name),
        status=status(name),
    )


@app.route("/p/<name>/limits", methods=["POST"])
def save_limits(name):
    project_path(name)
    data = {
        "memory_mb": request.form.get("memory_mb", ""),
        "cpu_seconds": request.form.get("cpu_seconds", ""),
        "nproc": request.form.get("nproc", ""),
        "nofile": request.form.get("nofile", ""),
        "disk_mb": request.form.get("disk_mb", ""),
        "isolation": request.form.get("isolation", "process"),
        "image": request.form.get("image", ""),
        "network": request.form.get("network", ""),
    }
    try:
        plim = projectlimits.validate(data)
    except projectlimits.LimitError as exc:
        flash(str(exc))
        return redirect(url_for("limits_page", name=name))

    # an unsupported limit is refused instead of silently ignored, so the UI
    # never shows a control that does nothing
    caps = projectlimits.capabilities()
    if plim.nofile and not caps["open_files"]["supported"]:
        flash(t("limit_unsupported_nofile"))
        return redirect(url_for("limits_page", name=name))
    if plim.isolation == "docker" and not caps["isolation"]["docker"]:
        flash(t("iso_docker_missing"))
        return redirect(url_for("limits_page", name=name))
    if plim.image:
        try:
            plim.image = dockeriso.validate_image(plim.image)
        except dockeriso.DockerError as exc:
            flash(str(exc))
            return redirect(url_for("limits_page", name=name))

    limit_store.save(name, plim)
    deploylog.record(project_path(name), deploylog.ENV, deploylog.OK,
                     "limits updated",
                     "mem=%sMB cpu=%ss disk=%sMB iso=%s"
                     % (plim.memory_mb, plim.cpu_seconds, plim.disk_mb,
                        plim.isolation))
    flash(t("limits_saved"))
    return redirect(url_for("limits_page", name=name))


@app.route("/p/<name>/api/limits")
def api_limits(name):
    p = project_path(name, create=False)
    plim = limit_store.load(name)
    return jsonify(
        limits=plim.to_dict(),
        usage=projectlimits.quota_status(p, plim),
        caps=projectlimits.capabilities(),
        container=dockeriso.status(name),
    )


@app.route("/p/<name>/api/usage")
def api_usage(name):
    """Live CPU and memory for a running project, next to its ceiling."""
    p = project_path(name, create=False)
    plim = limit_store.load(name)
    pid = supervisor.pid_of(name)
    live = {"running": bool(pid), "pid": pid, "cpu_percent": None,
            "memory_mb": None, "processes": None}
    if pid and psutil:
        try:
            proc = psutil.Process(pid)
            with proc.oneshot():
                live["cpu_percent"] = round(proc.cpu_percent(interval=0.15), 1)
                live["memory_mb"] = round(proc.memory_info().rss / projectlimits.MB, 1)
                live["processes"] = len(proc.children(recursive=True)) + 1
        except Exception:
            live["running"] = False
    container = dockeriso.status(name) if plim.isolation == "docker" else None
    return jsonify(
        live=live,
        limits=plim.to_dict(),
        disk=projectlimits.quota_status(p, plim),
        container=container,
        caps=projectlimits.capabilities(),
    )


@app.route("/p/<name>/api/isolation", methods=["POST"])
def api_isolation(name):
    """Start or stop the project's own container."""
    p = project_path(name)
    plim = limit_store.load(name)
    action = (request.form.get("action") or "").strip()
    if not dockeriso.available():
        return jsonify(error=t("iso_docker_missing")), 503
    try:
        if action == "start":
            entry = (request.form.get("entry") or "").strip() or find_entry(p)
            info = dockeriso.start(
                project=name, project_dir=p,
                image=plim.image or dockeriso.DEFAULT_IMAGE,
                entry=entry, limits=plim,
                network=plim.network,
                env=env_from_file(p))
            deploylog.record(p, deploylog.START, deploylog.RUNNING,
                             "container started", info["name"])
            return jsonify(ok=True, container=info)
        if action == "stop":
            ok = dockeriso.stop(name)
            deploylog.record(p, deploylog.STOP,
                             deploylog.OK if ok else deploylog.FAILED,
                             "container stop")
            return jsonify(ok=ok)
        if action == "remove":
            ok = dockeriso.remove(name)
            deploylog.record(p, deploylog.STOP,
                             deploylog.OK if ok else deploylog.FAILED,
                             "container removed")
            return jsonify(ok=ok)
        if action == "logs":
            return jsonify(logs=dockeriso.logs(name))
    except dockeriso.DockerError as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(error="unknown action"), 400


# --------------------------------------------------------------------------- #
# phase 3 part 2: schedules, restart policy, monitoring, alerts
# --------------------------------------------------------------------------- #


@app.route("/p/<name>/schedules")
def schedules_page(name):
    p = project_path(name, create=False)
    return render_template(
        "schedules.html",
        name=name,
        schedules=scheduler.list_all(name),
        runs=scheduler.runs(project=name, limit=40),
        policy=restartpolicy.get(name),
        attempts=restartpolicy.attempts(name, limit=10),
        entry=entry_of(p),
        ticker_running=ticker.running(),
    )


@app.route("/p/<name>/schedules", methods=["POST"])
def create_schedule(name):
    project_path(name)
    kind = request.form.get("kind", "")
    spec = request.form.get("spec", "")
    label = request.form.get("label", "")
    entry = request.form.get("entry", "")
    try:
        sid = scheduler.create(name, kind, spec, name=label, entry=entry,
                               enabled=request.form.get("enabled", "1") == "1")
    except scheduler.ScheduleError as exc:
        flash(str(exc))
        return redirect(url_for("schedules_page", name=name))
    deploylog.record(project_path(name), deploylog.START, deploylog.OK,
                     "schedule created #%s" % sid,
                     scheduler.describe(kind, spec))
    flash(t("schedule_created"))
    return redirect(url_for("schedules_page", name=name))


@app.route("/p/<name>/schedules/<int:sid>", methods=["POST"])
def update_schedule(name, sid):
    project_path(name)
    sched = scheduler.get(sid)
    if not sched or sched["project"] != name:
        abort(404)
    action = request.form.get("action", "save")
    if action == "delete":
        scheduler.delete(sid)
        flash(t("schedule_deleted"))
        return redirect(url_for("schedules_page", name=name))
    if action == "toggle":
        scheduler.update(sid, enabled=not sched["enabled"])
        flash(t("schedule_saved"))
        return redirect(url_for("schedules_page", name=name))
    try:
        scheduler.update(
            sid,
            kind=request.form.get("kind", sched["kind"]),
            spec=request.form.get("spec", sched["spec"]),
            name=request.form.get("label", sched["name"]),
            entry=request.form.get("entry", sched["entry"]),
            enabled=request.form.get("enabled", "1") == "1",
        )
    except scheduler.ScheduleError as exc:
        flash(str(exc))
        return redirect(url_for("schedules_page", name=name))
    flash(t("schedule_saved"))
    return redirect(url_for("schedules_page", name=name))


@app.route("/p/<name>/schedules/<int:sid>/run", methods=["POST"])
def run_schedule_now(name, sid):
    """Fire a schedule immediately, through the same claim as the ticker."""
    project_path(name)
    sched = scheduler.get(sid)
    if not sched or sched["project"] != name:
        abort(404)
    if not scheduler.claim(sid):
        return jsonify(error=t("schedule_already_running")), 409
    try:
        result = ticker._run_schedule(sched)
    finally:
        pass
    return jsonify(result)


@app.route("/p/<name>/api/schedules")
def api_schedules(name):
    project_path(name, create=False)
    return jsonify(
        schedules=scheduler.list_all(name),
        runs=scheduler.runs(project=name, limit=40),
        policy=restartpolicy.get(name),
        attempts=restartpolicy.attempts(name, limit=10),
        ticker_running=ticker.running(),
    )


@app.route("/p/<name>/policy", methods=["POST"])
def save_policy(name):
    project_path(name)
    try:
        policy = restartpolicy.save(
            name,
            request.form.get("mode", "never"),
            request.form.get("delay_seconds", "3"),
            request.form.get("max_attempts", "5"),
            request.form.get("window_seconds", "600"),
        )
    except restartpolicy.PolicyError as exc:
        flash(str(exc))
        return redirect(url_for("schedules_page", name=name))
    # a deliberate policy change starts the budget fresh
    restartpolicy.clear_attempts(name)
    deploylog.record(project_path(name), deploylog.RESTART, deploylog.OK,
                     "restart policy set to %s" % policy["mode"],
                     "delay=%ss max=%s window=%ss"
                     % (policy["delay_seconds"], policy["max_attempts"],
                        policy["window_seconds"]))
    flash(t("policy_saved"))
    return redirect(url_for("schedules_page", name=name))


@app.route("/monitor")
def monitor_page():
    return render_template("monitor.html", projects=list_projects())


@app.route("/api/monitor")
def api_monitor():
    """Live metrics for every project plus the host. Never 500s on a dead pid."""
    data = monitor.snapshot(_ticker_projects(), ROOT)
    data["alerts_open"] = alerts.open_count()
    data["ticker_running"] = ticker.running()
    data["ticker_last_tick"] = ticker.last_tick
    return jsonify(data)


@app.route("/api/dashboard")
def api_dashboard():
    """Everything the dashboard needs, in one payload, all of it real.

    The charts read the ticker's sample buffer, so a series only exists once
    the ticker has ticked. `history.samples == 0` is reported honestly rather
    than filled with a flat invented line.
    """
    rows = _ticker_projects()
    snap = monitor.snapshot(rows, ROOT)
    running = [r for r in snap["projects"] if r["running"]]

    # last activity per project, newest first, from the append-only deploy log
    activity = []
    for item in rows:
        try:
            ev = deploylog.read(item["dir"], limit=1)
        except Exception:
            ev = []
        if ev:
            e = ev[0]
            activity.append({
                "project": item["name"],
                "action": e.get("kind"),
                "status": e.get("status"),
                "detail": e.get("message") or e.get("detail"),
                "at": e.get("ts"),
            })
    activity.sort(key=lambda x: x.get("at") or 0, reverse=True)

    try:
        schedules = scheduler.list_all()
    except Exception:
        schedules = []
    enabled = [s for s in schedules if s.get("enabled")]

    try:
        recent_alerts = alerts.list_alerts(None, limit=8)
    except Exception:
        recent_alerts = []

    # disk used by the projects themselves, not the whole volume
    proj_bytes = 0
    for item in rows:
        try:
            proj_bytes += projectlimits.disk_usage(item["dir"])
        except Exception:
            pass

    return jsonify(
        host=snap["host"],
        projects=snap["projects"],
        counts={
            "projects": len(rows),
            "running": len(running),
            "stopped": len(rows) - len(running),
            "alerts_open": alerts.open_count(),
            "schedules": len(schedules),
            "schedules_enabled": len(enabled),
            "projects_bytes": proj_bytes,
        },
        activity=activity[:8],
        alerts=recent_alerts,
        schedules=[{
            "id": s.get("id"), "project": s.get("project"),
            "kind": s.get("kind"), "spec": s.get("spec"),
            "enabled": bool(s.get("enabled")),
            "next_run_at": s.get("next_run_at"),
            "label": s.get("label"),
        } for s in enabled[:8]],
        history=history.history.host(),
        history_stats=history.history.stats(),
        ticker={
            "running": ticker.running(),
            "last_tick": ticker.last_tick,
            "interval": float(os.environ.get("SCHEDULER_TICK", "5")),
        },
        generated_at=time.time(),
    )


@app.route("/alerts")
def alerts_page():
    project = request.args.get("project", "")
    return render_template(
        "alerts.html",
        projects=list_projects(),
        selected=project,
        items=alerts.list_alerts(project or None, limit=200),
        open_only=request.args.get("open") == "1",
    )


@app.route("/api/alerts")
def api_alerts():
    project = request.args.get("project", "")
    return jsonify(
        alerts=alerts.list_alerts(project or None,
                                  open_only=request.args.get("open") == "1",
                                  limit=_int_arg(request.args.get("limit"), 100,
                                                 low=1, high=500)),
        open_count=alerts.open_count(project or None),
    )


@app.route("/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):
    ok = alerts.resolve(alert_id, by="user")
    if request.is_json or request.headers.get("X-Requested-With") == "fetch":
        return jsonify(ok=ok)
    flash(t("alert_resolved") if ok else t("alert_not_found"))
    return redirect(url_for("alerts_page"))


@app.route("/alerts/resolve-all", methods=["POST"])
def resolve_all_alerts():
    project = request.form.get("project", "") or None
    count = alerts.resolve_all(project, by="user")
    if request.is_json:
        return jsonify(resolved=count)
    flash(t("alerts_resolved").replace("{n}", str(count)))
    return redirect(url_for("alerts_page"))


def restore_processes():
    """Bring the runtime back after a panel restart.

    Two cases, handled differently:
      * a process the previous panel started is still alive -> re-adopt it,
        so the panel shows it as running instead of starting a duplicate;
      * the project is marked autostart and is not running -> start it.
    """
    adopted = supervisor.recover()
    for name in adopted:
        append_log(name, "\n[panel] re-adopted running process (pid %d)\n"
                    % supervisor.pid_of(name))
        notify(name, "info", t("notify_recovered"), "pid %d" % supervisor.pid_of(name))

    started = []
    for d in PROJECTS.iterdir():
        if not d.is_dir():
            continue
        marker = d / "autostart"
        if not marker.exists():
            continue
        if status(d.name) == "running":
            continue
        try:
            entry = marker.read_text(encoding="utf-8").strip() or "main.py"
        except OSError:
            entry = "main.py"
        if start_process(d.name, entry):
            started.append(d.name)
    return adopted, started


def shutdown_runtime():
    """Stop every managed process when the panel itself is shutting down."""
    try:
        ticker.stop()
    except Exception:
        pass
    try:
        restarter.stop()
    except Exception:
        pass
    try:
        supervisor.shutdown(final=True)
    except Exception:
        pass


atexit.register(shutdown_runtime)


def _install_signal_handlers():
    """Stop managed processes on SIGTERM/SIGINT before the panel exits.

    Docker and Railway send SIGTERM on redeploy; without this the project
    processes would be orphaned and keep running against a dead panel.
    """
    def handler(signum, frame):
        shutdown_runtime()
        raise SystemExit(0)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError, AttributeError):
            pass


@app.template_filter("datetime")
def _fmt_datetime(value):
    """Render a unix timestamp as a compact local date-time.

    A missing or unparseable value renders as an em dash, never as 1970.
    """
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return "—"
    if ts <= 0:
        return "—"
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "—"


def create_app():
    """WSGI entry point used by gunicorn: `create_app()`."""
    return app


def start_runtime():
    """Bring the background runtime up: recover processes, then tick.

    Called from both entry points (main() and the WSGI factory) so a
    gunicorn deployment schedules jobs too, not just a local `python app.py`.
    """
    restore_processes()
    try:
        # a panel that died mid-run leaves claims behind; free them now
        scheduler.release_stale()
    except Exception:
        pass
    ticker.start()
    return ticker.running()


def main():
    """Local/dev entry point. Production uses gunicorn (see wsgi.py)."""
    _install_signal_handlers()
    start_runtime()
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "0.0.0.0")
    app.run(host=host, port=port, threaded=True)


if __name__ == "__main__":
    main()
