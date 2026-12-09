"""Test-only: installs the live-file guard in EVERY Python child of a test run (plan 1.10, c2-e3).

Loaded because run_tool() puts tests/guard_site first on the child's PYTHONPATH (it shadows the distribution's
sitecustomize). Never exported in a shell (c3-e1). Fails closed: if MSM_FORBID_LIVE=1 and the guard cannot be
installed, the interpreter exits before running anything; an uncaught LiveWriteBlocked exits the same way.

Exit code (B2 rework r2): 3 when the process is a lock tool (server-lock / ssh-sudo, or any script under
/opt/data/bin), because the SSH Match-exec guard blocks ONLY on exit 3 - any other code would fail OPEN for a
LOCKED host if the guard env leaked into a shell. 97 for everything else.
"""

import os
import sys

LOCK_TOOLS = ("server-lock", "ssh-sudo")
LIVE_BIN = "/opt/data/bin/"
LOCK_EXIT = 3
GUARD_EXIT = 97


def failure_exit_code(argv) -> int:
    """3 if ARGV (sys.orig_argv) runs a lock tool, else 97."""
    argv = [str(a) for a in argv or ()]
    candidates = argv[:1]
    for arg in argv[1:]:
        if arg in ("-c", "-m"):
            break
        if not arg.startswith("-"):
            candidates.append(arg)
            break
    for c in candidates:
        if os.path.basename(c) in LOCK_TOOLS or os.path.abspath(c).startswith(LIVE_BIN):
            return LOCK_EXIT
    return GUARD_EXIT


if os.environ.get("MSM_FORBID_LIVE") == "1":
    _exit_code = failure_exit_code(getattr(sys, "orig_argv", None) or sys.argv)
    try:
        from msm_inventory import safety

        safety.install_test_guard(forbid_live=True)
    except BaseException as exc:  # noqa: BLE001 - fail closed on anything
        sys.stderr.write(
            f"guard_site: cannot install the live-file guard ({type(exc).__name__}); exit {_exit_code}\n"
        )
        sys.stderr.flush()
        os._exit(_exit_code)

    _previous_hook = sys.excepthook

    def _exit_on_live_block(exc_type, exc, tb):
        _previous_hook(exc_type, exc, tb)
        if issubclass(exc_type, safety.LiveWriteBlocked):
            sys.stderr.flush()
            os._exit(_exit_code)

    sys.excepthook = _exit_on_live_block
