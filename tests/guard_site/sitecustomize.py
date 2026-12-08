"""Test-only: installs the live-file guard in EVERY Python child of a test run (plan 1.10, c2-e3).

Loaded because run_tool() puts tests/guard_site first on the child's PYTHONPATH (it shadows the distribution's
sitecustomize). Never exported in a shell (c3-e1). Fails closed: if MSM_FORBID_LIVE=1 and the guard cannot be
installed, the interpreter exits 97 before running anything. An uncaught LiveWriteBlocked exits 97 as well.
"""

import os
import sys

if os.environ.get("MSM_FORBID_LIVE") == "1":
    try:
        from msm_inventory import safety

        safety.install_test_guard(forbid_live=True)
    except BaseException as exc:  # noqa: BLE001 - fail closed on anything
        sys.stderr.write(f"guard_site: cannot install the live-file guard ({type(exc).__name__}); exit 97\n")
        sys.stderr.flush()
        os._exit(97)

    _previous_hook = sys.excepthook

    def _exit_97_on_live_block(exc_type, exc, tb):
        _previous_hook(exc_type, exc, tb)
        if issubclass(exc_type, safety.LiveWriteBlocked):
            sys.stderr.flush()
            os._exit(safety.EXIT_CODE)

    sys.excepthook = _exit_97_on_live_block
