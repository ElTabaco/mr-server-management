"""The SSH config's server-lock GUARD block (plan 0 fact 3, a1, c3-e1): a generator CONSTANT, never a DB slot.

Every generated SSH config carries exactly these lines after its header, and parsers/ssh_config refuses a
file whose guard is missing or differs in any byte. The `Match exec` line runs `server-lock check` and blocks
only on exit 3 (`[ "$?" = 3 ]`); a match routes the connection to `ProxyCommand /bin/false`. The two comment
lines are the ones of the T58B fixture (the parser contract). Tests rewrite the guard PATH to a stub
(T27/T34); this module only holds text and never opens or runs anything.
"""

from __future__ import annotations

__all__ = ["GUARD_PATH", "SSH_GUARD_BLOCK", "SSH_GUARD_DIRECTIVES"]

GUARD_PATH = "/opt/data/bin/server-lock"
SSH_GUARD_BLOCK: tuple[str, ...] = (
    "# ===== SERVER-LOCK GUARD (managed, do not edit) =====",
    "# LOCKED hosts are refused before any connection: server-lock check exits 3",
    f'Match exec "{GUARD_PATH} check %n -q >/dev/null 2>&1; [ \\"$?\\" = 3 ]"',
    "    ProxyCommand /bin/false",
)
# B16-D1: the REAL guard form of the live config - the two directives directly after the header paragraph
# (no blank line, no guard comment lines). The generator writes exactly this; the parser reads exactly this.
SSH_GUARD_DIRECTIVES: tuple[str, ...] = SSH_GUARD_BLOCK[2:]
