"""``pridem register [--panel <url>]``: the box's key and its registration in
the Panel by a one-time token (``PRIMER-PANEL-TZ-2`` 4, DM-139).

The token comes from the environment, ``PRIDEM_REGISTER_TOKEN``, never from
the command line: argv is anyone's to read in ``ps``, a root process's
environment is root's. It is a secret of the run (``Secrets``): never in the
verdict's ``args``, cleaned from the journal and the console. A box without a
token of a secret's length is refused before the lock, with no verdict. The
box registers before it has a passport (DM-241): the Panel issued the token for
one server, answers its name, and adds the box's age key to that server's
passport.

Under the lock one stack, ``pridem-identity``: ``box_key``, ``age_key``, then
``register`` (``pridem/steps/identity.py``). A verdict always: the agent and
the Panel read the registration's outcome from ``history/`` as any other.
Re-registering a registered box is ``register:already`` -- unless
``--reconnect`` (DM-242): the Panel's command (``install.sh`` with a token) on
a box with a registration before, of any form, connects it anew. Its new
registration comes first; at the Panel's 201 the old connection is forgotten
(``pridem/steps/reconnect.py``) and the new registration takes the old one's
place. A box with a product on it is not reconnected: ``destroy --all`` first
(``register:product-on-box``, before any request).
"""

import os
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, SecretStr

from pridem import __version__
from pridem.contract import SECRET_MIN_LENGTH, Strict
from pridem.events import Secrets
from pridem.stacks import names as machine
from pridem.state import Box
from pridem.steps.base import Step
from pridem.steps.identity import (
    DEFAULT_PANEL,
    BoxKey,
    HttpTransport,
    Reconnect,
    Register,
    Transport,
    panel_origin,
)
from pridem.steps.passport import AgeKey, Fetched
from pridem.steps.reconnect import forget, product
from pridem.verbs.base import Context, Refused, Verb
from pridem.verbs.run import one_stack, read_copy, run_plan_verb

TOKEN_ENV = "PRIDEM_REGISTER_TOKEN"  # noqa: S105 -- the name of a variable


class RegisterArgs(Strict):
    """``--panel``: the Panel's origin; ``--reconnect``: a box registered
    before is connected anew (DM-242)."""

    panel: Annotated[str, AfterValidator(panel_origin)] = DEFAULT_PANEL
    reconnect: bool = False


def make_register(
    transport: Callable[[], Transport] = HttpTransport,
    owner: Callable[[], int] = os.geteuid,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Verb:
    """The verb with its way to the Panel, the owner its files must have and
    its clock -- a test gives its own."""

    def _run(args: Strict, ctx: Context) -> int:
        if not isinstance(args, RegisterArgs):
            raise TypeError("register takes RegisterArgs")
        token = os.environ.get(TOKEN_ENV, "")
        if not token:
            raise Refused("token-missing", {"env": TOKEN_ENV})
        if len(token) < SECRET_MIN_LENGTH:
            raise Refused(
                "token-short", {"env": TOKEN_ENV, "length": SECRET_MIN_LENGTH}
            )
        copy = read_copy(ctx)
        root = ctx.root

        def steps(
            box: Box, run_id: str, fetched: Fetched, secrets: Secrets
        ) -> Sequence[Step]:
            secrets.add([SecretStr(token)])  # before any line could carry it
            uid = owner()
            age = AgeKey(ctx.fs_root)
            return [
                BoxKey(root, uid),
                age,
                Register(
                    root,
                    panel=args.panel,
                    token=token,
                    machine_version=__version__,
                    age_public=age.public,
                    transport=transport(),
                    owner=uid,
                    now=now,
                    reconnect=(
                        Reconnect(
                            product=lambda: product(ctx.fs_root),
                            forget=lambda step: forget(step, ctx.fs_root),
                        )
                        if args.reconnect
                        else None
                    ),
                ),
            ]

        return run_plan_verb(
            ctx,
            verb="register",
            mode="command",
            make=one_stack(machine.IDENTITY, steps),
            args={"panel": args.panel, "reconnect": args.reconnect},
            copy=copy,
        )

    return Verb(
        "register",
        RegisterArgs,
        _run,
        options={"--panel": ("panel", "value"), "--reconnect": ("reconnect", "flag")},
        group="server",
        queued=False,  # the box's first contact, never a command of the queue
    )


REGISTER = make_register()
