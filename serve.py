"""
Windows production entry point.

gunicorn is POSIX-only (it imports fcntl), so on Windows the panel runs under
waitress instead. Same WSGI app, same single-process/many-threads model, same
runtime recovery on boot.

    python serve.py
"""

import os
import sys

from app import app, restore_processes, start_runtime, _install_signal_handlers


def main():
    _install_signal_handlers()
    try:
        adopted, started = restore_processes()
        if adopted or started:
            print("runtime recovered: adopted=%s started=%s" % (adopted, started))
    except Exception as exc:
        print("runtime recovery failed: %s" % exc)

    # the schedule/monitor ticker must run under waitress too, not only under
    # `python app.py`: without this, scheduled jobs never fire on Windows
    try:
        if start_runtime():
            print("scheduler ticker started")
    except Exception as exc:
        print("scheduler ticker failed to start: %s" % exc)

    try:
        from waitress import serve
    except ImportError:
        sys.exit("waitress is required on Windows: pip install -r requirements.txt")

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    threads = int(os.environ.get("WEB_THREADS", "16"))
    serve(app, host=host, port=port, threads=threads,
          channel_timeout=120, ident="AroPyHost")


if __name__ == "__main__":
    main()
