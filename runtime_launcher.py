"""
Resource-limit launcher for project processes.

Runs as:  python runtime_launcher.py --mem-mb N --cpu-seconds N --nofile N --nproc N -- <target> [args...]

It applies kernel-enforced limits and then exec()s the real target, so the
PID never changes and the supervisor keeps tracking the same process.

Why a separate file instead of preexec_fn: preexec_fn runs between fork()
and exec() while other threads may hold locks, which can deadlock. This
launcher is a plain process that sets limits on itself and then execs, which
is safe and works the same way under gunicorn's threads.

On POSIX the limits are real rlimits enforced by the kernel. On Windows
rlimits do not exist; the supervisor applies a Job Object instead, and this
launcher is not used.
"""

import os
import sys


def _parse(argv):
    opts = {"mem_mb": 0, "cpu_seconds": 0, "nofile": 0, "nproc": 0}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            return opts, argv[i + 1:]
        key = a.lstrip("-").replace("-", "_")
        if key in opts and i + 1 < len(argv):
            try:
                opts[key] = int(argv[i + 1])
            except ValueError:
                opts[key] = 0
            i += 2
            continue
        i += 1
    return opts, []


def apply_limits(opts):
    """Set rlimits. Best effort per limit: a failure never blocks the start."""
    try:
        import resource
    except ImportError:
        return

    def setlimit(which, value):
        if not value or value <= 0:
            return
        try:
            soft, hard = resource.getrlimit(which)
            # never try to raise a hard limit we are not allowed to touch
            new_hard = hard if hard != resource.RLIM_INFINITY else value
            resource.setrlimit(which, (min(value, new_hard), hard))
        except (ValueError, OSError):
            pass

    if opts["mem_mb"]:
        limit = opts["mem_mb"] * 1024 * 1024
        setlimit(resource.RLIMIT_AS, limit)      # address space
        setlimit(resource.RLIMIT_DATA, limit)    # heap
    if opts["cpu_seconds"]:
        setlimit(resource.RLIMIT_CPU, opts["cpu_seconds"])
    if opts["nofile"]:
        setlimit(resource.RLIMIT_NOFILE, opts["nofile"])
    if opts["nproc"]:
        setlimit(resource.RLIMIT_NPROC, opts["nproc"])
    # no core dumps from a runaway child
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass


def main():
    opts, rest = _parse(sys.argv[1:])
    if not rest:
        sys.stderr.write("runtime_launcher: no target given\n")
        return 2
    apply_limits(opts)
    target = rest[0]
    args = rest
    try:
        os.execv(target, args)
    except OSError as exc:
        sys.stderr.write("runtime_launcher: cannot exec %s: %s\n" % (target, exc))
        return 127


if __name__ == "__main__":
    sys.exit(main())
