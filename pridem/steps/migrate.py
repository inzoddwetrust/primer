"""``migrate``: the stack's ``migrate`` on the new image, in a throwaway
container -- the point of no return (TZ 7.3; contract 3 section 1).

The stack is the blank's (TZ 2): its migrations are alembic's. ``check`` reads
the heads of the image ``build`` made for this commit (found by its labels,
the key of ``steps.packages.image_key`` among them)
with ``docker run --rm --network none --env-file <the app's environment>
<image> python -m alembic heads`` -- no compose, no dependency, no network: the
scripts of the image, with the environment ``migrate`` runs with (DM-124: an
``env.py`` may refuse to load without its settings). A stack that
declares ``migrate`` has a head: none read is red (``no-heads``), never "no
migration"; more than one is red too -- both before anything is written. One
head is compared with the
revision the running application reports (``/health.alembic_head``, TZ 11,
read by ``observe`` of DM-15): the same -- no ``act``, the point of no return
is not crossed; another -- ``act``. With no head said -- no answer, a
``/health`` without ``alembic_head`` (a service), no running ``app`` -- a plan
that acts reads the database's own revision in ``check`` (``alembic current
--verbose``, its database up by ``depends_on``; it stops nothing): the
image's head -- no ``act`` (DM-250: nothing changed is nothing stopped); one
the code does not hold is ``db-ahead`` before the point of no return, which
the plan crosses when ``act`` begins (DM-186, B14); another or none (a first
install) -- ``act``. ``check`` of ``doctor`` starts no database.

``act`` runs the declared ``migrate`` in ``run --rm <app>`` -- its database
comes up by ``depends_on`` -- and ``verify`` reads ``alembic current`` back:
it must be the head. Once ``act`` has started, nothing automatic undoes it: a
red step after it ends the plan with "restore needed" -- or, when no app
answered ``check`` and ``alembic current`` before the migration read no
revision, with "nothing to restore": the database was empty (DM-132).

``stop_for_migrate`` (DM-22, protocol 6.3, contract 3 rule 35) runs just before
``migrate``, before the point of no return: the services of the entry's
``stop_for_migrate`` are stopped when -- and only when -- ``migrate`` will act
(its ``check`` is read), and ``verify`` reads that none of them runs. Stopping
is undone by ``start_stopped`` of ``finally``: a plan that ends before
``migrate`` started its ``act`` starts again what it stopped; once ``migrate``
acted, nothing is started -- protocol 6.5 and 6.8, at ``StartStopped``. After
a green ``migrate`` the services come up by ``up`` of the entry, as every
service does.
"""

import json
import re
import shlex
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar, Protocol

from pridem.conformance.stack import observe
from pridem.events import Json
from pridem.runner import TAIL_LINES, CommandFailed, Stream
from pridem.stacks.env import write_private
from pridem.stacks.schema import Product, Service
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.compose import (
    ComposeStack,
    app_environment,
    current,
    heads,
    image_of,
    out,
)
from pridem.steps.packages import KEY_CODES, image_key
from pridem.steps.passport import NO_PASSPORT, Fetched

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
ALEMBIC = ("python", "-m", "alembic")
ALEMBIC_ENV = "alembic.env"
"""The app's environment for alembic's throwaway container (DM-124), in the
stack's ``env/``, there only while the command runs."""


def running_head(ctx: StepContext, compose: ComposeStack) -> str | None:
    """``/health.alembic_head`` of the running app; ``None`` -- nothing said it."""
    seen = observe(
        ctx,
        compose.stack,
        compose.entry,
        release=compose.release,
        project=compose.project,
        env_file=compose.env_file,
    )
    if seen.health is None:
        return None
    try:
        document = json.loads(seen.health)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    head = document.get("alembic_head") if isinstance(document, dict) else None
    return head if isinstance(head, str) else None


UNKNOWN_EXIT = 255
"""The exit of ``alembic`` that refused (``FAILED: ...``)."""

UNKNOWN_HEAD = "FAILED: Can't locate revision identified by '{head}'"
_UNKNOWN = re.compile(
    r"^FAILED: Can't locate revision identified by '([0-9A-Za-z_]+)'$"
)
"""What ``alembic show <head>`` prints, exit 255, for a revision its scripts do
not hold (alembic 1.20, measured): the machine's only reading of a database
ahead of the code -- another text is a failed command, never an ``act``."""

ALEMBIC_UNREAD = "alembic current of {stack} said no revision in its own form"
"""Its ``--verbose`` header missing: an output that is not alembic's answer is
no revision and no empty database (DM-186, B16)."""

DB_AHEAD = (
    "the database of {entry} is at {head}, which the code of this release does "
    "not know: it is ahead of the code -- deploy code that holds {head}, or "
    "restore a dump"
)


def unknown_head(ctx: StepContext, argv: Sequence[str], head: str) -> bool:
    """``alembic show <head>`` (``argv``) in the image of the code to run:
    ``True`` -- the code does not know ``head`` (exit 255 and alembic's line);
    ``False`` -- it does (exit 0). Exit 255 with another text is
    ``CommandFailed``: a form the machine cannot read is red before any
    ``act`` (DM-24)."""
    code, lines = out(ctx, argv, expect=(0, UNKNOWN_EXIT))
    if code == 0:
        return False
    if UNKNOWN_HEAD.format(head=head) in (line.strip() for line in lines):
        return True
    tail = tuple((Stream.STDOUT, line) for line in lines[-TAIL_LINES:])
    raise CommandFailed(tuple(argv), code, (0,), tail)


AFTER_RESTORE = "the database was restored in this run"
"""Why a migration ran on a database at the code's head (DM-405): a role of the
database is the cluster's and is in no dump, a right given to it is not
restored -- the product's ``migrate`` brings both."""


class Migrate(Step):
    """The stack's migrations, once, on the image of the new commit; not when
    the database is at its head -- unless ``restored``, the swap of ``install
    --restore``, put it there in this run (``AFTER_RESTORE``)."""

    name = "migrate"
    title = "Migrate the database"
    said = "database at {alembic_head}"
    order = 13  # after dump_before_migrate (12, DM-87) and stop_for_migrate (11)
    modes = ALL_MODES
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset({"db_ahead", "database"})
    codes: ClassVar[dict[str, str]] = {
        "db-ahead": DB_AHEAD,
        "alembic-unread": ALEMBIC_UNREAD,
        **NO_PASSPORT,
        **KEY_CODES,
        "migrate": "migrate {entry} to {head}",
        "alembic-heads": "the migrations of {stack} have {count} heads: {heads}",
        "no-heads": "no alembic head read from the image of {stack} in {lines} lines",
        "env-multiline": "{key} of the app of {stack} is more than one line: the "
        "environment of alembic's container is an env file",
        "no-image": "no image of {service} at {commit}: build runs before migrate",
        "not-at-head": "the database of {stack} is at {current}, not at {head}",
    }

    def __init__(
        self,
        stack: Product | Service,
        entry: str,
        *,
        release: Path,
        ref: str,
        commit: str,
        root: Path = Path("/"),
        fetched: Fetched | None = None,
        restored: "Acting | None" = None,
    ) -> None:
        self.compose = ComposeStack(
            stack, entry, release, ref, commit, root, staged=True
        )
        self.fetched = fetched
        self.restored = restored
        stage = stack.stacks[entry]
        if stage.migrate is None or stage.app is None:
            raise ValueError(f"{entry} has no migrate to run in an app container")
        self.command = shlex.split(stage.migrate)
        self.app = stage.app.service
        self.acted = False
        self.attempts = 0
        """The tries ``act`` took (DM-87): 1 to ``policies.limits.migrate_tries``."""
        self.checked: CheckResult | None = None
        """The one ``check`` of the run (B14)."""
        """``act`` has started: the point of no return of this entry is
        crossed, ``start_stopped`` starts nothing for it (DM-22)."""
        self.live: str | None = None
        """The head the running app reported to ``check``."""
        self.had_data = True
        """``act`` found a revision in the database, or did not look: an app
        that answers with a head has a database with one (DM-132)."""

    def _heads(self, ctx: StepContext) -> tuple[list[str], int]:
        """Heads of the built image, by ``docker run`` on it; and the line count."""
        with self._alembic(ctx, "heads") as argv:
            _, lines = out(ctx, argv, timeout=ctx.limits.command)
        return heads(lines), len(lines)

    @contextmanager
    def _alembic(self, ctx: StepContext, *args: str) -> Iterator[list[str]]:
        """``alembic <args>`` in the built image of the release, no network,
        with the environment of the entry's app -- the one ``migrate`` runs
        with (DM-124: comms checks its settings when alembic imports
        ``env.py``). The environment goes in a file of the stack's ``env/``
        (0600, the docker form ``KEY=value``), there only while the command
        runs; only its path is in the argv."""
        passport = None if self.fetched is None else self.fetched.passport
        key = image_key(self.compose.stack, self.app, passport, self.compose.root)
        images = image_of(ctx, self.compose, self.app, key)
        if len(images) != 1:
            raise StepFailed(
                "no-image", {"service": self.app, "commit": self.compose.commit}
            )
        environment = app_environment(ctx, self.compose)
        labels = [
            word
            for key, value in self.compose.release_labels().items()
            for word in ("--label", f"{key}={value}")
        ]
        env_file = self.compose.env_file.parent / ALEMBIC_ENV
        try:
            text = "".join(f"{k}={v}\n" for k, v in environment.items())
            write_private(env_file, text)
            yield [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                *labels,
                "--env-file",
                str(env_file),
                "--",  # the image is an operand, never an option (DM-93)
                images[0],
                *ALEMBIC,
                *args,
            ]
        finally:
            env_file.unlink(missing_ok=True)

    def _current(self, ctx: StepContext) -> list[str]:
        """``alembic current --verbose`` of the database, in the image of the
        code to run: its revisions in alembic's own form (B16); a revision the
        code does not hold -- ``db-ahead`` (exit 255 and alembic's line); no
        answer of alembic's -- ``alembic-unread`` (DM-186)."""
        argv = self.compose.argv(
            "run", "--rm", operands=(self.app, *ALEMBIC, "current", "--verbose")
        )
        code, lines = out(
            ctx, argv, expect=(0, UNKNOWN_EXIT), timeout=ctx.limits.command
        )
        if code == UNKNOWN_EXIT:
            ahead = [m.group(1) for ln in lines if (m := _UNKNOWN.match(ln.strip()))]
            if not ahead:
                tail = tuple((Stream.STDOUT, line) for line in lines[-TAIL_LINES:])
                raise CommandFailed(tuple(argv), code, (0,), tail)
            params: dict[str, Json] = {"entry": self.compose.entry, "head": ahead[0]}
            refuse(ctx, "db_ahead", "db-ahead", params)
            return ahead  # off: the revisions the code does not hold
        found = current(lines)
        if found is None:
            raise StepFailed("alembic-unread", {"stack": self.compose.entry})
        return found

    def target_head(self, ctx: StepContext) -> str:
        """The one alembic head of the target release's image; ``rollback``
        measures it too (``steps/rollback.py``)."""
        found, read = self._heads(ctx)
        if not found:
            raise StepFailed("no-heads", {"stack": self.compose.entry, "lines": read})
        if len(found) > 1:
            raise StepFailed(
                "alembic-heads",
                {
                    "stack": self.compose.entry,
                    "count": len(found),
                    "heads": list[Json](found),
                },
            )
        return found[0]

    def check(self, ctx: StepContext) -> CheckResult:
        """Once a run: ``stop_for_migrate`` asks it first, while the app still
        answers ``/health``; the plan's own ``check`` after the stop gets that
        same answer -- read again, the stopped app said nothing and the guard
        of ``db-ahead`` was passed over (DM-186, B14)."""
        if self.checked is None:
            self.checked = self._check(ctx)
        return self.checked

    def _check(self, ctx: StepContext) -> CheckResult:
        head = self.target_head(ctx)
        data: dict[str, Json] = {"head": head}
        live = running_head(ctx, self.compose)
        self.live = live
        if live == head:
            return CheckResult(False, None, data)
        if live is not None:
            with self._alembic(ctx, "show", live) as argv:
                ahead = unknown_head(ctx, argv, live)
            if ahead:
                found = {"entry": self.compose.entry, "head": live}
                refuse(ctx, "db_ahead", "db-ahead", found)
        elif not ctx.doctor:
            # no app said a head: the database's own revision, read here --
            # before the plan crosses the point of no return at ``act`` -- by a
            # plan that acts; ``doctor`` brings no container up (DM-186, B14).
            # One the code does not hold is db-ahead here (``_current``).
            now = self._current(ctx)
            self.had_data = bool(now)
            if now == [head]:
                # the database is at the image's head: nothing to migrate --
                # nothing stopped, dumped or run again (DM-250: a service whose
                # /health says no head was migrated on every update)
                data["read"] = "database"
                if self.restored is None or not self.restored.acted:
                    return CheckResult(False, None, data)
                data["why"] = AFTER_RESTORE
        params: dict[str, Json] = {"entry": self.compose.entry, "head": head}
        return CheckResult(True, local_code("migrate", params), data)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        """Up to ``policies.limits.migrate_tries`` tries (one without it,
        DM-309), ``migrate_pause`` apart (none without it), while the
        command exits non-zero (protocol 6.5: a migration that can run again is
        the project's duty); a timeout or a signal is not tried again. Each
        try is a line of the journal; how many it took is the fact
        ``attempts`` (DM-87)."""
        self.acted = True
        argv = self.compose.argv("run", "--rm", operands=(self.app, *self.command))
        tries = ctx.limits.migrate_tries or 1
        for attempt in range(1, tries + 1):
            self.attempts = attempt
            line = f"pridem: migrate, try {attempt} of {tries}"
            ctx.on_line(Stream.STDOUT, line, False)
            try:
                out(ctx, argv, timeout=ctx.limits.migrate)
                return
            except CommandFailed:
                if attempt == tries:
                    raise
            if ctx.limits.migrate_pause is not None:
                ctx.interrupt.sleep(ctx.limits.migrate_pause)

    def crossed_data(self) -> bool:
        """An empty database before ``act`` -- no revision of alembic -- had
        nothing a restore would bring back (DM-132)."""
        return self.had_data

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        head = check.data.get("head")
        if not isinstance(head, str):
            raise RuntimeError("migrate verifies after a check that read a head")
        now = self._current(ctx)
        if now != [head]:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "head": head,
                "current": ",".join(now) or "none",
            }
            refuse(ctx, "database", "not-at-head", params)
        fact: dict[str, Json] = {
            "alembic_head": ",".join(now) or "none",
            "acted": self.acted,
        }
        if self.acted:
            fact["attempts"] = self.attempts
        if "why" in check.data:
            fact["why"] = check.data["why"]
        return Verified(fact)


# --- stop_for_migrate ---------------------------------------------------------------


def alive(ctx: StepContext, compose: ComposeStack, services: list[str]) -> list[str]:
    """Those of ``services`` with a container running or restarting, sorted:
    what a stop for a restore or a migration must stop -- a restarting one
    comes back up by its policy while the database is rewritten (DM-186,
    B15)."""
    found: list[str] = []
    for service in services:
        _, lines = out(
            ctx,
            compose.argv(
                "ps",
                "--status",
                "running",
                "--status",
                "restarting",
                "-q",
                operands=(service,),
            ),
            timeout=ctx.limits.command,
        )
        if any(line.strip() for line in lines):
            found.append(service)
    return sorted(found)


def running(ctx: StepContext, compose: ComposeStack, services: list[str]) -> list[str]:
    """Those of ``services`` with a running container, sorted."""
    found: list[str] = []
    for service in services:
        _, lines = out(
            ctx,
            compose.argv("ps", "--status", "running", "-q", operands=(service,)),
            timeout=ctx.limits.command,
        )
        if any(line.strip() for line in lines):
            found.append(service)
    return sorted(found)


IMAGE_CODES: dict[str, str] = {
    "image-not-current": (
        "the image {stack} runs one-off containers from is of {image_commit}, not of "
        "the current release {release_commit}: a green deploy first"
    ),
    "image-unread": "the image {image} of {stack} has no commit label",
}
"""The refusals of a one-off container of a verb whose image is not the current
release's (``steps/data.py``, DM-86)."""

MIGRATE_VERB_CODES: dict[str, str] = {
    "db-ahead": DB_AHEAD,
    "alembic-unread": ALEMBIC_UNREAD,
    "no-app": "{stack} has no app to run its migrations in",
    "no-migrate": "{stack} has no migrate",
    "migrate": "migrate {entry} from {current} to {head}",
    "alembic-heads": "the migrations of {stack} have {count} heads: {heads}",
    "not-at-head": "the database of {stack} is at {current}, not at {head}",
}
"""The codes of ``db_migrate`` (``steps/data.py``, DM-86)."""


class Acting(Protocol):
    """The step services were stopped for: ``acted`` -- its ``act`` began
    (``migrate``; ``db_restore``, ``db_reset``, ``db_migrate`` of DM-86)."""

    acted: bool


class Migrating(Acting, Protocol):
    """A migration ``stop_for_migrate`` stops for: its entry and its own
    ``check`` -- ``migrate`` of a deploy, ``db_migrate`` of the verb (DM-86)."""

    compose: ComposeStack

    def check(self, ctx: StepContext) -> CheckResult: ...


@dataclass
class Stopped:
    """What ``stop_for_migrate`` (or ``stop_for_restore``, DM-86) stopped in
    this run, entry by entry, with the step it stopped them for:
    ``start_stopped`` reads it."""

    entries: list[tuple[ComposeStack, list[str], Acting]] = field(default_factory=list)


class StopForMigrate(Step):
    """The services of ``stop_for_migrate``, stopped before ``migrate`` acts."""

    name = "stop_for_migrate"
    title = "Stop services for the migration"
    idle = "stopped"
    order = 11
    modes = ALL_MODES | {"command"}  # db migrate stops too (DM-86)
    checks: ClassVar[frozenset[str]] = frozenset({"services_up"})
    codes: ClassVar[dict[str, str]] = {
        # what the check of the migration it reads may refuse with -- a
        # refusal there is this step's (DM-86, pass 2: the codes were missing)
        **Migrate.codes,
        **IMAGE_CODES,
        **MIGRATE_VERB_CODES,
        "stop": "stop {services} of {entry} for its migration",
        "stop-failed": "{services} of {stack} still run after stop",
    }

    def __init__(self, migrate: Migrating, stopped: Stopped) -> None:
        self.migrate = migrate
        self.compose = migrate.compose
        stage = self.compose.stack.stacks[self.compose.entry]
        self.services = list(stage.stop_for_migrate)
        self.stopped = stopped

    def check(self, ctx: StepContext) -> CheckResult:
        """Nothing to stop without a list, or when ``migrate`` has nothing to
        do -- its ``check`` decides, read here before it runs."""
        if not self.services or not self.migrate.check(ctx).needed:
            return CheckResult(False, None, {})
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "services": list[Json](self.services),
        }
        return CheckResult(True, local_code("stop", params), {"stop": True})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        # recorded before the command: a stop that fails half-way is started
        # again by ``start_stopped`` all the same
        self.stopped.entries.append((self.compose, self.services, self.migrate))
        out(
            ctx,
            self.compose.argv("stop", operands=self.services),
            timeout=ctx.limits.stop,
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if not check.data.get("stop"):
            return Verified({"stack": self.compose.entry, "stopped": []})
        still = alive(ctx, self.compose, self.services)  # restarting too (B15)
        if still:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "services": list[Json](still),
            }
            refuse(ctx, "services_up", "stop-failed", params)
        return Verified(
            {"stack": self.compose.entry, "stopped": list[Json](self.services)}
        )


class StartStopped(Step):
    """``finally``: what ``stop_for_migrate`` stopped, started again where the
    entry's ``migrate`` never began its ``act``.

    Once ``migrate`` began its ``act``, nothing is started: a ``migrate``
    red after its three tries (protocol 6.5) leaves the services of
    ``stop_for_migrate`` stopped, named in its fact, and the verdict says
    restore is needed. The way back is a restore of a dump -- the one
    ``dump_before_migrate`` took (``backups/migrate/<run_id>/``) -- by the
    operator's word (protocol 6.8); starting the old code again on a schema
    that may be half migrated would be worse than keeping it stopped. This is
    the protocol's decision, not a ceiling (DM-87, which retired the KNOWN
    CEILING of DM-22 here).
    """

    name = "start_stopped"
    title = "Start the stopped services"
    idle = "started"
    order = 1
    modes = ALL_MODES | {"command"}  # db restore stops too (DM-86)
    checks: ClassVar[frozenset[str]] = frozenset({"services_up"})
    codes: ClassVar[dict[str, str]] = {
        "start": "start {services} of {entry} again: what they stopped for never acted",
        "start-failed": "{services} of {stack} do not run after start",
    }

    def __init__(self, stopped: Stopped) -> None:
        self.stopped = stopped

    def _due(self) -> list[tuple[ComposeStack, list[str]]]:
        return [
            (compose, services)
            for compose, services, step in self.stopped.entries
            if not step.acted
        ]

    def check(self, ctx: StepContext) -> CheckResult:
        due = self._due()
        if not due:
            return CheckResult(False, None, {})
        params: dict[str, Json] = {
            "entry": ", ".join(compose.entry for compose, _ in due),
            "services": [s for _, services in due for s in services],
        }
        return CheckResult(True, local_code("start", params), {"start": True})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        for compose, services in self._due():
            out(ctx, compose.argv("start", operands=services), timeout=ctx.limits.stop)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        started: dict[str, Json] = {}
        for compose, services in self._due():
            down = sorted(set(services) - set(running(ctx, compose, services)))
            if down:
                params: dict[str, Json] = {
                    "stack": compose.entry,
                    "services": list[Json](down),
                }
                refuse(ctx, "services_up", "start-failed", params)
            started[compose.entry] = list[Json](services)
        return Verified({"started": started})
