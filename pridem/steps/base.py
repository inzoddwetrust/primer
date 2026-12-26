"""The step: ``check -> act -> verify``.

``check`` reads the box and says whether ``act`` is needed and what it would do;
whatever ``act`` and ``verify`` need from it travels in the returned
``CheckResult``, never in ``self``. ``act`` changes the box. ``verify`` reads
the result back and returns a non-empty fact; a step whose ``verify`` returns
no fact is failed, not ok -- there is no ``act`` without a ``verify`` that
reads the fact back. A step reports a contradiction it read back by raising
``StepFailed`` with the fact it saw, and something left undone by returning
``Verified(fact, incomplete=...)``.

What a step says is a code with parameters, never a phrase (contract 2 v1.6):
``StepFailed``, ``CheckResult`` and ``Verified.incomplete`` take a code the
step declares in ``codes`` (code -> catalog template); the plan prefixes the
step name, ``<step>:<code>``, and the verdict is not built for a code without
a text.

A check of the machine -- a refusal to go on where the step could go on:
the state against what is expected, a threshold, a gate before the point of
no return, a fact read back after ``act`` -- is said through ``refuse`` with
its name in ``CHECKS`` (FIX2 DM-309, the owner's word 16.12): on, as it was,
``StepFailed``; turned off by the run's passport (``policies.checks``), the
step goes on and the plan says one warning for each check of the step that
is off, with what it would have stopped on. A step declares the checks it
holds in ``checks``. What the tool itself did not do -- a command that
failed, no docker, not root, ``nginx -t`` red -- is no check: ``StepFailed``.
"""

import math
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar, Literal, Protocol, TypeVar

from pridem.events import Code, Fact, Json, Notice
from pridem.interrupt import Interrupt
from pridem.press import Presses
from pridem.report.codes import LOCAL_CODE
from pridem.runner import OnLine, Runner, RunnerError
from pridem.stacks.passport import CHECKS, NO_LIMITS, Limits

Mode = Literal["install", "deploy", "reinstall", "destroy", "gc", "renew", "command"]
"""The plans a step can belong to: the three of a deploy, ``destroy``, the
one-step plans of the verbs ``gc`` and ``ssl renew``, and ``command`` -- the
plans of the data verbs (``db``, ``backup``; DM-86)."""
Role = Literal["test", "prod", "preview"]
MODES: frozenset[Mode] = frozenset(
    {"install", "deploy", "reinstall", "destroy", "gc", "renew", "command"}
)

NO_NETWORK = ("--network", "none")
"""A throwaway container of a product with no network at all (protocol 4.1:
a product has no way out); a service's keeps its way out."""
THROWAWAY = ("--cap-drop", "ALL")
"""Every throwaway container of DM-79 (``derive``, ``validate`` of a package
and of a service's data) runs with no capability."""
NO_PULL = ("--pull", "never")
"""On an image this run built or found by its key: never one of a registry."""


def local_code(code: str, params: Mapping[str, Json] | None = None) -> Code:
    """A code as a step says it, before the plan prefixes the step name."""
    if not re.fullmatch(LOCAL_CODE, code):
        raise ValueError(f"a step code is {LOCAL_CODE}: {code!r}")
    return Code(code, dict(params or {}))


DOCTOR_KEYS = frozenset({"stack", "name"})
"""The keys of a doctor entry around a step's code: a code ``check`` says
``act`` would do never takes them as parameters -- ``doctor`` would have no
verdict (DM-92, R2-B2)."""


@dataclass(frozen=True)
class CheckResult:
    """What ``check`` found: is ``act`` needed, the code of what it would do,
    data for later."""

    needed: bool
    would: Code | None = None
    data: Mapping[str, Json] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.needed and self.would is None:
            raise ValueError("a needed act must say, by a code, what it would do")
        taken = sorted(DOCTOR_KEYS & set(self.would.params if self.would else ()))
        if taken:  # contract 2: a doctor entry is {stack, name, code, ...} (DM-92)
            code = self.would.code if self.would else ""
            raise ValueError(f"{code}: what act would do does not take {taken}")


@dataclass(frozen=True)
class Verified:
    """The fact ``verify`` read back, and what was left undone, if anything;
    ``warnings`` -- what did not match and did not stop the run (DM-291: a
    package of the passport out of step with the product or a service), each
    the code the step refused with before, in its own ``codes``."""

    fact: Fact
    incomplete: Code | None = None
    warnings: tuple[Code, ...] = ()
    last: bool = False
    """The run ends here, green: the rest of ``main`` is skipped with
    ``nothing-new``, ``finally`` runs (package 21.12: ``nothing_new``)."""


class StepFailed(Exception):
    """``verify`` read back a fact that contradicts what the step promised."""

    def __init__(
        self,
        code: str,
        params: Mapping[str, Json] | None = None,
        fact: Fact | None = None,
    ) -> None:
        self.reason = local_code(code, params)
        super().__init__(code)
        self.fact: Fact = dict(fact or {})


@dataclass(frozen=True)
class StepContext:
    """What a step may use: the runner, an ``on_line`` bound to this step and
    the command's interrupt -- a step that waits asks it (``check``,
    ``sleep``) whether a signal stops the wait."""

    runner: Runner
    mode: Mode
    role: Role
    stack: str
    on_line: OnLine
    interrupt: Interrupt = field(default_factory=Interrupt)
    notice: Callable[[Notice], None] = field(default=lambda notice: None)
    """What the step tells a person -- a key to add (DM-107): the console's
    block, and a ``notice`` line of the journal (DM-137)."""
    doctor: bool = False
    """The plan is ``doctor``: only ``check`` runs, and ``mode`` is the
    ``deploy`` it diagnoses -- a ``check`` that would bring a container up for
    a plan that acts asks this and does not (DM-186, B14)."""
    limits: Limits = NO_LIMITS
    """The limits of the run, ``policies.limits`` of its passport (DM-309):
    every timeout, wait and pause a step passes is one of them; ``None`` --
    no limit."""
    off: frozenset[str] = frozenset()
    """The checks the run's passport turns off (``policies.checks``, FIX2
    DM-309): ``refuse`` on one of them goes on."""
    presses: "Presses[StepContext] | None" = None
    """How a person's "Check the key" reaches the step (DM-377); ``None`` --
    nobody to press: a run of a timer or of the Panel by itself, ``doctor``. A
    step does not wait then."""
    code: "Passes | None" = None
    """The passes to the code (DM-420), under ``access.mode: github-app`` of
    the run's passport; ``None`` -- repositories are reached by deploy keys."""
    seen: dict[str, list[Code]] = field(default_factory=dict)
    """What each check that is off would have stopped the step on, in order:
    the plan says it in the check's warning."""


@dataclass(frozen=True)
class Way:
    """How a command of git reaches a repository on its remote (DM-420): its
    address, its environment (``None`` -- the machine's own, ``git_env``) and
    where git's stderr goes for the door to read."""

    url: str
    env: Mapping[str, str] | None = None
    errors: list[str] = field(default_factory=list)


class Passes(Protocol):
    """The passes to the code of a run (``CodePasses`` of ``code_pass.py``)."""

    def way(
        self, ctx: StepContext, root: Path, address: str, *, new: bool = False
    ) -> Way:
        """The way to the repository ``address`` by a pass; ``new`` -- by one
        asked now."""
        ...


def refuse(
    ctx: StepContext,
    check: str,
    code: str,
    params: Mapping[str, Json] | None = None,
    fact: Fact | None = None,
) -> None:
    """A check of the machine refusing to go on (FIX2 DM-309): ``StepFailed``
    with ``code`` -- or, the check off in the run's passport, nothing but a
    record of what it saw, and the caller goes on as if it held."""
    if check not in CHECKS:
        raise ValueError(f"no check {check!r} in CHECKS")
    if check not in ctx.off:
        raise StepFailed(code, params, fact)
    ctx.seen.setdefault(check, []).append(local_code(code, params))


def asked(ctx: StepContext, check: str) -> bool:
    """A check of the machine that warns and never stops a run (DM-353,
    ``time_sync``): ``True`` -- it is on, the step asks what it checks; off in
    the run's passport -- nothing is asked."""
    if check not in CHECKS:
        raise ValueError(f"no check {check!r} in CHECKS")
    return check not in ctx.off


class _Command:
    """``timeout`` not given: the run's ``limits.command`` (DM-309)."""


COMMAND = _Command()


def limit_of(ctx: "StepContext", timeout: "float | None | _Command") -> float | None:
    """The timeout a command runs with: as given, or the run's limit of a
    command of the machine (``policies.limits.command``); ``None`` -- none."""
    return ctx.limits.command if isinstance(timeout, _Command) else timeout


_T = TypeVar("_T")


class LeftUndone:
    """A step after ``finalize`` (DM-63): the release is out and running, so
    what the step is refused is left undone -- ``incomplete`` through
    ``verify``, never a red verdict. ``_guard`` is the one place a refusal is
    caught: ``StepFailed``, a command that failed or timed out (``RunnerError``)
    and a file the box would not write (``OSError``) -- the last two as
    ``failed {error}``, the class named. ``Interrupted`` is no ``Exception``
    and goes through; any other exception is the machine's defect, red."""

    left: Code | None = None

    def _guard(self, call: Callable[[], _T]) -> _T | None:
        try:
            return call()
        except StepFailed as error:
            self.left = error.reason
        except (RunnerError, OSError) as error:
            self.left = local_code("failed", {"error": type(error).__name__})
        return None


class Step(ABC):
    """A named, idempotent step of a plan.

    ``order`` is the phase number of the step within its stack (contract 2);
    ``modes`` -- the plans it belongs to, never empty; ``point_of_no_return`` --
    the start of its ``act`` makes the plan irreversible; ``roles`` -- the
    roles it runs on, ``None`` for all; ``for_the_run`` -- its ``act`` pauses
    something of the host for the time of the run and ``finally`` gives it
    back (``wait_host_quiet``: the apt timers): what it would do is no
    difference of the box from its passport, and ``doctor`` names none
    (DM-105); ``quiet`` -- its ``act`` changes nothing that runs and nothing a
    person deployed (``gc``, ``finalize``, the giving back of the timers): it
    is not among the steps that acted (``report.acted``, DM-250), nor is a
    step ``for_the_run``.
    """

    name: str
    title: ClassVar[str] = ""
    """The step's name for a person (the console, DM-107); its ``name`` is the
    journal's and the verdict's."""
    idle: ClassVar[str | None] = None
    """The key of the step's fact whose emptiness -- ``none``, ``absent``,
    ``not needed``, an empty list or mapping -- says it had nothing to do
    (DM-112: a product without types, a box with no service); the console says
    "nothing to do". A step that did nothing because all was in place is not
    idle: its fact says what is in place."""
    said: ClassVar[str | None] = None
    """A short sentence of the step's fact for the console, over keys of its
    ``verify`` (DM-107); ``None`` -- the console says no fact, the journal has
    it."""
    order: int
    modes: frozenset[Mode]
    codes: ClassVar[Mapping[str, str]] = {}
    """The step's own codes -> their catalog templates (English)."""
    checks: ClassVar[frozenset[str]] = frozenset()
    """The checks of ``CHECKS`` the step holds (``refuse``): each one off in
    the run's passport is a warning of the step (FIX2 DM-309)."""
    point_of_no_return: bool = False
    roles: frozenset[Role] | None = None
    for_the_run: bool = False
    quiet: bool = False

    @abstractmethod
    def check(self, ctx: StepContext) -> CheckResult:
        """Read the box; never change it."""

    @abstractmethod
    def act(self, ctx: StepContext, check: CheckResult) -> None:
        """Change the box as ``check`` said."""

    @abstractmethod
    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        """Read the result back; return a non-empty fact."""

    def crossed_data(self) -> bool:
        """A step of ``point_of_no_return`` whose ``act`` began: was there
        data on the far side -- something a restore would bring back. ``True``
        unless the step measured otherwise (``migrate`` of an empty database,
        DM-132): a plan stopped past it says ``restore/empty`` only when no
        step crossed data."""
        return True


@dataclass(frozen=True, kw_only=True)
class Waiting:
    """How a step waits for a state it reads back: until ``deadline_s`` after
    the first look, ``poll_s`` between looks, by ``clock`` and ``sleep``.
    ``deadline_s`` ``None`` -- the run's limit of a service coming up,
    ``policies.limits.up``, and none without it (DM-309). By keyword alone:
    the two numbers of a wait are never taken one for the other."""

    deadline_s: float | None = None
    poll_s: float
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] | None = None
    """``None`` -- the command's interrupt sleeps: a signal ends the wait
    within a slice (DM-190, E6); a test gives its own."""


def wait_until(ctx: StepContext, ready: Callable[[], bool], waiting: Waiting) -> bool:
    """Look with ``ready`` until it is true or the deadline passes; whether it
    became true. A signal ends the wait between two looks (DM-45). One helper
    for every ``verify`` that waits for a service to come up (DM-80)."""
    limit = waiting.deadline_s if waiting.deadline_s is not None else ctx.limits.up
    deadline = math.inf if limit is None else waiting.clock() + limit
    while not ready():
        if waiting.clock() >= deadline:
            return False
        ctx.interrupt.check()
        (waiting.sleep or ctx.interrupt.sleep)(waiting.poll_s)
        ctx.interrupt.check()
    return True
