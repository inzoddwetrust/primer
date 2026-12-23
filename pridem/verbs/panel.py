"""The verbs of the Panel's buttons (DM-309, the owner's word 14.12): ``test``
-- the product's tests on the release that runs, ``key-check`` -- the keys of
the box looked at once, ``logs-find`` and ``logs-tail`` -- the logs of the box
in the verdict, ``stop-run`` -- the run that holds the box stopped,
``key-look`` -- the key a run waits for looked at now (DM-377).

``logs-find`` takes a pattern as ``grep -E`` does and the containers to read,
``<entry>:<service>`` each, every one without them (DM-322); a pattern that
does not compile is refused before the run, in the words of the error.

``test``, ``key-check``, ``logs-find`` and ``logs-tail`` are runs like any
command of the queue: the box's lock, a journal, a verdict; the answer is the
fact of their step. How many lines and since when are their arguments, never a
number of the machine: the Panel gives its own.

``stop-run <run_id>`` takes no lock and writes no verdict: it signals the
process the lock's file names (``pid``, DM-309) -- the run stops as at Ctrl-C
(the rest of its steps skipped, ``finally`` run under its shield, its verdict
red, ``interrupted``), the lock goes with its process. A lock held by no run,
by another run, or a holder that names no process (a machine before DM-309) is
refused before anything is done. One signal: a second ``stop-run`` of the
same run, while its ``finally`` runs, stops the step of ``finally`` that runs
then -- as a second Ctrl-C does.

``key-look <run_id>`` takes no lock and writes no verdict either: it takes
away the mark of the run that holds the box and waits for a key
(``pridem.press``), and that run looks at the key at once. Its answer is the
run's own, a ``key_attempt`` in its journal. A run that waits for no key now --
over, gone on, or looking already -- is refused, ``key-not-waiting``.
"""

import os
import re
import signal
from typing import Annotated

from pydantic import Field, ValidationError

from pridem.contract import Strict
from pridem.events import Json
from pridem.plan import StackSteps
from pridem.press import press
from pridem.report.schema import RunId
from pridem.stacks import names as machine
from pridem.stacks.schema import Ident, Product
from pridem.state import LOCK, LockHolder, holders
from pridem.steps.declared import REF, Declared
from pridem.steps.keys import KeyCheck
from pridem.steps.logs import LogsFind, LogsTail, pattern_of
from pridem.steps.tests import TestReport, Tests
from pridem.verbs.base import Context, Refused, Verb
from pridem.verbs.data import box_entries, compose_of
from pridem.verbs.run import Planned, Session, read_copy, run_plan_verb

Lines = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,5}$")]
"""A count of lines, as the command line carries it: ``200``."""


# --- test -------------------------------------------------------------------------


class TestArgs(Strict):
    __test__ = False  # not a pytest class
    entry: Ident | None = None


def _test(args: Strict, ctx: Context) -> int:
    """``test [<entry>]``: the tests of every entry of the product that declares
    them -- or of the one named -- on the release ``current`` runs, on its
    configuration, run again whatever an earlier run of the commit said. On
    the role ``test`` alone (the owner's word 14.12): refused elsewhere before
    the run."""
    if not isinstance(args, TestArgs):
        raise TypeError("test takes TestArgs")
    products = [(stack, m) for stack, m in box_entries(ctx) if isinstance(m, Product)]
    if not products:
        raise Refused("test-no-product")
    stack, made = products[0]
    entries = [
        entry
        for entry, stage in made.stacks.items()
        if stage.test is not None
        and stage.app is not None
        and (args.entry is None or entry == args.entry)
    ]
    if not entries:
        raise Refused("test-none", {"entry": args.entry or made.name})
    report = TestReport()

    def allowed(box: object) -> None:
        passport = read_copy(ctx).passport
        role = None if passport is None else passport.server.role
        if role != "test":
            raise Refused("test-role", {"role": role or "none"})

    def make(session: Session) -> Planned:
        fetched = read_copy(ctx)
        steps: list[StackSteps] = []
        for entry in entries:
            compose = compose_of(ctx, stack, made, entry)
            tests = Tests(
                made,
                entry,
                release=compose.release,
                ref=compose.ref,
                commit=compose.commit,
                report=report,
                secrets=session.secrets,
                root=ctx.fs_root,
                fetched=fetched,
                staged=False,
                again=True,
            )
            steps.append(StackSteps(entry, [tests], root=entry == entries[-1]))
        return Planned(steps, fetched=fetched, report=report)

    given: dict[str, Json] = {} if args.entry is None else {"entry": args.entry}
    return run_plan_verb(
        ctx, verb="test", mode="command", make=make, args=given, before=allowed
    )


TEST = Verb("test", TestArgs, _test, positionals=("entry",), group="project")


# --- key-check --------------------------------------------------------------------


class KeyCheckArgs(Strict):
    pass


def _key_check(args: Strict, ctx: Context) -> int:
    """``key-check``: the key of every repository the box reads -- the
    product's, its services', its packages' -- looked at once (DM-309)."""

    def make(session: Session) -> Planned:
        fetched = read_copy(ctx)
        passport = fetched.passport
        addresses: list[str] = []
        if passport is not None:
            addresses.append(passport.product.repo)
            addresses += [package.repo for package in passport.packages.values()]
        for _, made in box_entries(ctx):
            if isinstance(made, Product):
                addresses += [dep.repo for dep in made.dependencies.values()]
        unique = sorted(set(addresses))
        step = KeyCheck(unique, ctx.fs_root)
        return Planned([StackSteps(machine.KEYS, [step], root=True)], fetched=fetched)

    return run_plan_verb(ctx, verb="key-check", mode="command", make=make, args={})


KEY_CHECK = Verb("key-check", KeyCheckArgs, _key_check, group="deploy")


# --- declared ------------------------------------------------------------------


class DeclaredArgs(Strict):
    ref: Annotated[str, Field(pattern=REF)] | None = None
    """A tag, a branch or a commit; none -- the release in place."""


def _declared(args: Strict, ctx: Context) -> int:
    """``declared [<ref>]``: what the product declares at ``<ref>`` -- at the
    release in place without one -- with the services of its lock, for the
    Panel's fields and buttons (DM-324). Its bare repositories are fetched;
    nothing else on the box changes."""
    if not isinstance(args, DeclaredArgs):
        raise TypeError("declared takes DeclaredArgs")

    def make(session: Session) -> Planned:
        fetched = read_copy(ctx)
        step = Declared(fetched=fetched, ref=args.ref, root=ctx.fs_root)
        return Planned(
            [StackSteps(machine.DECLARED, [step], root=True)], fetched=fetched
        )

    given: dict[str, Json] = {} if args.ref is None else {"ref": args.ref}
    return run_plan_verb(ctx, verb="declared", mode="command", make=make, args=given)


DECLARED = Verb(
    "declared", DeclaredArgs, _declared, positionals=("ref",), group="project"
)


# --- logs-find, logs-tail -------------------------------------------------------


Container = Annotated[
    str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*:[A-Za-z0-9][A-Za-z0-9_.-]*$")
]
"""``<entry>:<service>``: one container of the machine (DM-322)."""


class LogsFindArgs(Strict):
    pattern: Annotated[str, Field(min_length=1)]
    """``grep -E``'s pattern (DM-322): a string alone is one too."""
    since: Annotated[str, Field(min_length=1, pattern=r"^[0-9A-Za-z:.+-]+$")]
    """docker's ``--since``: ``10m``, ``2h``, a time."""
    lines: Lines
    containers: list[Container] = []
    """The containers to read; none -- every one of the machine."""


def _logs_find(args: Strict, ctx: Context) -> int:
    """``logs-find <pattern> [--container <entry>:<service>]... --since
    <window> --lines <n>``: the lines the pattern finds in the containers
    named, every container of the machine without them (DM-309, DM-322); a
    pattern that does not compile -- refused before the run."""
    if not isinstance(args, LogsFindArgs):
        raise TypeError("logs-find takes LogsFindArgs")
    try:
        pattern_of(args.pattern)
    except re.error as error:
        raise Refused(
            "logs-find-pattern", {"pattern": args.pattern, "error": str(error)}
        ) from None
    named = [
        (entry, service)
        for entry, _, service in (c.partition(":") for c in args.containers)
    ]
    step = LogsFind(
        pattern=args.pattern,
        since=args.since,
        lines=int(args.lines),
        containers=named,
    )

    def make(session: Session) -> Planned:
        return Planned([StackSteps(machine.LOGS, [step], root=True)])

    given: dict[str, Json] = {
        "pattern": args.pattern,
        "since": args.since,
        "lines": args.lines,
    }
    if args.containers:
        given["containers"] = list[Json](args.containers)
    return run_plan_verb(ctx, verb="logs-find", mode="command", make=make, args=given)


LOGS_FIND = Verb(
    "logs-find",
    LogsFindArgs,
    _logs_find,
    positionals=("pattern",),
    options={
        "--since": ("since", "value"),
        "--lines": ("lines", "value"),
        "--container": ("containers", "list"),
    },
    group="logs",
)


class LogsTailArgs(Strict):
    entry: Ident
    service: Ident
    lines: Lines


def _logs_tail(args: Strict, ctx: Context) -> int:
    """``logs-tail <entry> <service> --lines <n>``: the last lines of one
    container (DM-309)."""
    if not isinstance(args, LogsTailArgs):
        raise TypeError("logs-tail takes LogsTailArgs")
    step = LogsTail(entry=args.entry, service=args.service, lines=int(args.lines))

    def make(session: Session) -> Planned:
        return Planned([StackSteps(machine.LOGS, [step], root=True)])

    given: dict[str, Json] = {
        "entry": args.entry,
        "service": args.service,
        "lines": args.lines,
    }
    return run_plan_verb(ctx, verb="logs-tail", mode="command", make=make, args=given)


LOGS_TAIL = Verb(
    "logs-tail",
    LogsTailArgs,
    _logs_tail,
    positionals=("entry", "service"),
    options={"--lines": ("lines", "value")},
    group="logs",
)


# --- stop-run ---------------------------------------------------------------------


class StopRunArgs(Strict):
    run_id: RunId
    """The run to stop: a run that holds the box no more is not stopped --
    nor the run that took the box after it."""


class Stopped(Strict):
    """What ``stop-run --json`` prints: the run signalled and its process."""

    stopped: RunId
    pid: Annotated[int, Field(ge=1)]


def holder_pid(ctx: Context, run_id: str) -> int:
    """The process of ``run_id``, the run that holds the box; refused when no
    run holds it, another run does, the holder names no process, or that
    process holds the lock no more."""
    path = ctx.root / LOCK
    held = holders(path)
    if not held:
        raise Refused("stop-no-run")
    try:
        holder = LockHolder.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError, ValueError):
        raise Refused("stop-no-run") from None
    if holder.run_id != run_id:
        raise Refused("stop-not-holder", {"run_id": run_id})
    if holder.pid is None or not any(f"pid {holder.pid} " in h for h in held):
        raise Refused("stop-no-process", {"run_id": run_id})
    return holder.pid


def _stop_run(args: Strict, ctx: Context) -> int:
    """``stop-run <run_id>``: SIGTERM to the process of the run that holds the
    box -- it stops as at Ctrl-C and writes its verdict (DM-309)."""
    if not isinstance(args, StopRunArgs):
        raise TypeError("stop-run takes StopRunArgs")
    pid = holder_pid(ctx, args.run_id)
    os.kill(pid, signal.SIGTERM)
    if ctx.json:
        ctx.out.write(Stopped(stopped=args.run_id, pid=pid).model_dump_json() + "\n")
    else:
        ctx.out.write(f"stop-run: {args.run_id} (pid {pid}) is stopping\n")
    return 0


STOP_RUN = Verb(
    "stop-run",
    StopRunArgs,
    _stop_run,
    positionals=("run_id",),
    verdict=False,
    prints_json=True,  # what it signalled, for the agent (DM-309)
    group="server",
)


# --- key-look ---------------------------------------------------------------------


class KeyLookArgs(Strict):
    run_id: RunId
    """The run that waits for the key."""


class KeyAsked(Strict):
    """What ``key-look --json`` prints: the run that looks at its key now."""

    key_asked: RunId


def _key_look(args: Strict, ctx: Context) -> int:
    """``key-look <run_id>``: the person's "Check the key" (DM-377)."""
    if not isinstance(args, KeyLookArgs):
        raise TypeError("key-look takes KeyLookArgs")
    try:
        holder_pid(ctx, args.run_id)  # a mark a dead run left is no wait
        waits = press(ctx.root, args.run_id)
    except Refused:
        waits = False
    if not waits:
        raise Refused("key-not-waiting", {"run_id": args.run_id})
    if ctx.json:
        ctx.out.write(KeyAsked(key_asked=args.run_id).model_dump_json() + "\n")
    else:
        ctx.out.write(f"key-look: {args.run_id} looks at its key now\n")
    return 0


KEY_LOOK = Verb(
    "key-look",
    KeyLookArgs,
    _key_look,
    positionals=("run_id",),
    verdict=False,
    prints_json=True,  # the run it reached, for the agent
    group="deploy",
)
