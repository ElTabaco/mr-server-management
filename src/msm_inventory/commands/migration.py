"""inventory migration status | switch | unswitch --authorization TEXT (plan 1.8, 3 G14 + Unswitch; T61).

status    GET /v1/settings/migration.switched -> `switched: true|false`.
switch    PUT /v1/settings/migration.switched {"value": true} (false -> true only; G14 step 8 alone).
unswitch  POST /v1/migration/unswitch {authorization}: the only true -> false path (database trigger +
          event row kind migration / action unswitch, the text verbatim). A blank or missing
          --authorization -> exit 2 before any request; already false -> `switched: false (already)`,
          exit 0. Used by hermes/install.py --rollback and the runbook (c3-a1).
Offline -> exit 4 for every subcommand (cli.main maps Offline); API refusals -> exit 1 (403/409 -> 3).
The token is never printed (the client never echoes a request).
"""

from __future__ import annotations

from msm_inventory import client as api_client

__all__ = ["register"]

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED = 0, 1, 2, 3
KEY = "/settings/migration.switched"


def register(subparsers) -> None:
    p = subparsers.add_parser("migration", help="the switch state of the migration (c3-a1)")
    sub = p.add_subparsers(dest="action", metavar="ACTION", required=True)
    q = sub.add_parser("status", help="print migration.switched")
    q.set_defaults(func=cmd_status)
    q = sub.add_parser("switch", help="migration.switched = true (G14 step 8 only)")
    q.set_defaults(func=cmd_switch)
    q = sub.add_parser("unswitch", help="migration.switched = false (audited; install.py --rollback)")
    q.add_argument("--authorization", required=True, help="the owner's authorization, verbatim")
    q.set_defaults(func=cmd_unswitch)


def _refused(ctx, exc: api_client.ApiError) -> int:
    code = EXIT_REFUSED if exc.status in (403, 409) else EXIT_ERROR
    return ctx.fail(f"API {exc.status} {exc.error}".strip(), code)


def _word(value: object) -> str:
    return "true" if value is True else "false" if value is False else "unknown"


def cmd_status(ctx, args) -> int:  # noqa: ARG001
    try:
        answer = ctx.client().get(KEY) or {}
    except api_client.ApiError as exc:
        return _refused(ctx, exc)
    ctx.print(f"switched: {_word(answer.get('value'))}")
    return EXIT_OK


def cmd_switch(ctx, args) -> int:  # noqa: ARG001
    try:
        answer = ctx.client().request("PUT", KEY, {"value": True}) or {}
    except api_client.ApiError as exc:
        return _refused(ctx, exc)
    if answer.get("value") is not True:
        return ctx.fail("the API did not confirm switched = true")
    ctx.print("switched: true")
    return EXIT_OK


def cmd_unswitch(ctx, args) -> int:
    text = args.authorization
    if not any(ch.isalnum() for ch in text):
        return ctx.fail("--authorization must not be blank", EXIT_USAGE)
    try:
        answer = ctx.client().request("POST", "/migration/unswitch", {"authorization": text}) or {}
    except api_client.ApiError as exc:
        if exc.status == 422:
            return ctx.fail(f"API 422 {exc.error}: --authorization refused".strip(), EXIT_USAGE)
        return _refused(ctx, exc)
    if answer.get("switched") is not False:
        return ctx.fail("the API did not confirm switched = false")
    ctx.print(f"switched: false ({'changed' if answer.get('changed') else 'already'})")
    return EXIT_OK
