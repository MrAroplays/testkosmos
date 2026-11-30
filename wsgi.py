"""
WSGI entry point for AroPyHost.

Production runs gunicorn against `wsgi:app`. The Flask development server is
only used by `python app.py` for local work.

Why a single worker with threads: the supervisor lives in process memory and
owns the child processes, so two workers would each believe they own the
runtime and could start the same project twice. One worker with many threads
keeps the SSE console streams and the file manager responsive while
guaranteeing a single owner of every project process.
"""

import os

from app import (app, restore_processes, start_runtime,
                 _install_signal_handlers)


def _boot():
    """Runs once per worker at startup: recover the runtime."""
    _install_signal_handlers()
    try:
        adopted, started = restore_processes()
        if adopted or started:
            app.logger.info("runtime recovered: adopted=%s started=%s", adopted, started)
    except Exception as exc:      # never block the panel from serving
        app.logger.warning("runtime recovery failed: %s", exc)
    try:
        # the schedule/monitor ticker must run under gunicorn too, not only
        # under `python app.py`
        if start_runtime():
            app.logger.info("scheduler ticker started")
    except Exception as exc:
        app.logger.warning("scheduler ticker failed to start: %s", exc)


# gunicorn calls this hook after forking, before serving
def when_ready(server):
    _boot()


def post_fork(server, worker):
    _boot()


__all__ = ["app", "when_ready", "post_fork"]
