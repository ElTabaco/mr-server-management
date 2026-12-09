"""Vault IP/User cell notes (P2-D5). Stdlib only.

The real Server-Groups tables carry free-text notes after the IP and User values: `<ip> (<ifname>)`,
`<ip> (DHCP, hostname `x`)`, `<ip> (...) = <text>`, `<user> (<note>)`, `- (<note>)`. The value is a derived
fact (primary interface IP, ssh option User); the note is kept verbatim as the vault row's cell of that
column:

    split_cell(cell)   -> (value or None, note or None): value = the text before the first space ('-' = none),
                          note = everything after that space, byte for byte
    join_cell(v, note) -> the cell again: '<value> <note>', '-' for a missing value; None without either

join_cell(*split_cell(cell)) == cell for every cell except '' and '-', which both mean "no value"
(rendered '-').
"""

from __future__ import annotations

__all__ = ["NOTE_COLUMNS", "NO_VALUE", "join_cell", "split_cell"]

NOTE_COLUMNS = ("IP", "User")
NO_VALUE = "-"


def split_cell(cell: str | None) -> tuple[str | None, str | None]:
    if not cell:
        return None, None
    value, sep, note = cell.partition(" ")
    return (None if value == NO_VALUE else value), (note if sep else None)


def join_cell(value: str | None, note: str | None) -> str | None:
    if note is None:
        return value or None
    return f"{value or NO_VALUE} {note}"
