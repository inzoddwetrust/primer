"""The plan: a ladder of steps by stacks, modes, point of no return, ``finally``.

The ladder runs the dependencies of the box's root stack in the order given,
then the root stack last; there is exactly one root, of any kind (a box of an
external service has a service as its root). Inside a stack, steps run by
``order``; ``restore`` and ``finally`` steps are chosen the same way, by
``order`` and by ``modes``.

There is no final check: no step's ``verify`` runs twice in a run (DM-309, the
owner's word 09.12 and 14.12 -- no final or safety checks).

In every mode but ``doctor`` -- ``install``, ``deploy``, ``reinstall``,
``destroy`` and the one-step plans ``gc`` and ``renew`` -- every step runs
``check``, then ``act`` if needed, then ``verify``. The first failed step stops
the ladder: the rest are ``skipped`` with the reason. If the plan has not yet
started the ``act`` of a point-of-no-return step, the caller's ``restore``
steps run; after that point nothing automatic is done and the outcome says a
restore is needed.
``finally`` steps run every time, after everything else; nothing stops them --
a failed ``finally`` step never stops the others. A green step whose
``verify`` says ``last`` ends ``main`` there, green: the rest is ``skipped``
with ``nothing-new`` (package 21.12: an update with nothing new to do).
``doctor`` runs only ``check`` of the ``deploy`` steps and reports what would be
done; a step that refuses in ``check`` is recorded by its own code, as in a run.
What a step ``for_the_run`` would do -- a pause of the host a run gives back in
``finally`` -- is no difference (DM-105).

A step never crashes a plan: any exception from a phase is that step's failure.

An interrupt is a flag, never an exception in the plan's code
(``pridem/interrupt.py``). The plan reads it between steps and between stacks:
an interrupt since the phase began stops ``main`` (and ``doctor``) -- the rest
is ``skipped`` with ``after-interrupt``, ``restore`` (before the point of no
return) and ``finally`` still run, and the outcome says ``interrupted``. An
interrupt while a command or a wait of a step runs stops it there: that step
fails with ``interrupted`` and the rest is skipped after it. ``restore`` stops
on an interrupt during it. ``finally`` is shielded: it runs to its last step,
and an interrupt during one of its steps is a line of that step in the
journal; the command's first is only that, a later one stops the step of
``finally`` it lands in (``interrupted``), and the steps after it still run.

A sink never crashes a plan either: its first failure is ``{what: journal,
code: write-failed}`` in the outcome and the sink is not called again.

A plan runs once: a second ``run`` is refused (``RunRefused``) before any event
and any command. The stacks of a plan are given whole (``StackSteps``) or
deferred (``Deferred``): the steps of a deferred stack are made when the
ladder reaches it, from what the steps before it read (the passport, the
product's ``primer.yaml@target``). When they cannot be made yet -- ``doctor``
does not fetch, so a new target is not read -- the stack is the one step
``ladder`` with ``ladder:unresolved``: a difference in ``doctor``, a red step
in a run.

Every reason is a code with parameters (contract 2 v1.6), never a phrase. A
step a command let down has the code of the runner's error with the command
and its exit code, timeout or ``errno`` -- by name, from the ``OSError`` behind
``CommandNotStarted``, else ``null`` -- never its output. Any other unexpected
exception is ``exception {type}``; its text, and the system's text for a
command that did not start, go to the journal as ``stderr`` lines, where known
secrets are cleaned. A step's own codes (``StepFailed``, ``CheckResult.would``,
``Verified.incomplete``) are prefixed with its name, ``<step>:<code>``;
``catalog`` is the machine's catalog plus the texts the plan's steps declare.
"""

import errno
import signal
import time
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import ClassVar

from pridem.events import (
    AFTER_INTERRUPT,
    INTERRUPTED,
    NO_FACT,
    NOTHING_NEW,
    Attachable,
    Code,
    DoctorItem,
    Event,
    EventSink,
    Fact,
    Incomplete,
    Json,
    LogLine,
    Notice,
    Phase,
    PlanFinished,
    PlanMode,
    PlanOutcome,
    Status,
    StepFinished,
    StepRecord,
    StepStarted,
    Warned,
    after_failure,
    cut_ctx,
    role_skip,
)
from pridem.interrupt import ESCALATION, Interrupt, Interrupted
from pridem.press import Presses
from pridem.report.catalog import ENGLISH, Catalog, with_steps
from pridem.report.catalog import text as words_of
from pridem.report.codes import ExitCode, worst
from pridem.runner import (
    CommandFailed,
    CommandNotStarted,
    CommandTimedOut,
    Runner,
    Stream,
)
from pridem.stacks.passport import NO_LIMITS, Limits
from pridem.steps.base import (
    MODES,
    CheckResult,
    Mode,
    Passes,
    Role,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
)

CHECK_OFF = "check-off"
CHECK_OFF_TEXT = "the check {check} is off by the passport"
CHECK_OFF_SAW = "check-off-saw"
CHECK_OFF_SAW_TEXT = (
    "the check {check} is off by the passport; it would have stopped here: {saw}"
)
"""The warning of a step for each of its checks the passport turns off (FIX2
DM-309): one line, and what the check saw when it saw anything."""


class RunRefused(RuntimeError):
    """A plan that already ran was asked to run again: one run, one journal."""


def _errno_name(error: CommandNotStarted) -> str | None:
    """The ``errno`` name of the ``OSError`` behind ``error``, if there is one."""
    cause = error.__cause__
    if isinstance(cause, OSError) and cause.errno is not None:
        return errno.errorcode.get(cause.errno)
    return None


def _failure_code(error: Exception) -> Code:
    """The reason of a step that raised ``error``.

    A runner's command error is the command and what happened to it, never its
    output. Any other error is its type name: its text may quote anything, a
    secret included, and the verdict lives forever; the text goes to the
    journal instead.
    """
    if isinstance(error, CommandFailed):
        return Code(
            "command-failed", {"argv": list(error.argv), "exit_code": error.code}
        )
    if isinstance(error, CommandTimedOut):
        return Code(
            "command-timed-out", {"argv": list(error.argv), "timeout_s": error.timeout}
        )
    if isinstance(error, CommandNotStarted):
        return Code(
            "command-not-started",
            {"argv": list(error.argv), "errno": _errno_name(error)},
        )
    return Code("exception", {"type": type(error).__name__})


def _qualified(step: Step, code: Code) -> Code:
    """A step's own code as the verdict keeps it: ``<step>:<code>``."""
    return Code(f"{step.name}:{code.code}", code.params)


@dataclass(frozen=True)
class StackSteps:
    """The steps of one stack; ``root`` marks the box's root stack."""

    name: str
    steps: Sequence[Step]
    root: bool = False


@dataclass(frozen=True)
class Deferred:
    """Stacks made when the ladder reaches them.

    ``build`` makes them -- one or several, in ladder order (a product's
    entries) -- from what the steps before read, or returns ``None`` when that
    is not known yet; ``after`` names the step whose fact it waits for, and
    ``name`` is the stack of the step ``ladder`` that says so.
    """

    name: str
    build: Callable[[], Sequence[StackSteps] | None]
    after: str
    root: bool = False


Stack = StackSteps | Deferred


class Unresolved(Step):
    """The one step of a deferred stack whose steps cannot be made yet."""

    name = "ladder"
    title = "Resolve the steps"
    order = 0
    modes = MODES
    codes: ClassVar[dict[str, str]] = {
        "unresolved": "the steps of this stack are known after {after}",
    }

    def __init__(self, after: str) -> None:
        self.params: dict[str, str | None] = {"after": after}

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(True, local_code("unresolved", dict(self.params)))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise StepFailed("unresolved", dict(self.params))

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        raise StepFailed("unresolved", dict(self.params))


class Unbuilt(Step):
    """The one step of a deferred stack whose ``build`` raised (DM-77): its
    ``check`` raises what ``build`` did, so the plan records it as any step
    that raises -- ``exception {type}`` in the verdict, the text in the
    journal under the cleaning -- and goes on to ``finally`` and the verdict.
    A step never crashes a plan; a ladder that cannot be built does not
    either."""

    name = "ladder"
    title = "Resolve the steps"
    order = 0
    modes = MODES
    codes: ClassVar[dict[str, str]] = {}

    def __init__(self, error: Exception) -> None:
        self.error = error

    def check(self, ctx: StepContext) -> CheckResult:
        raise self.error

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise self.error

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        raise self.error


def _validate_steps(name: str, steps: Sequence[Step]) -> None:
    names: set[str] = set()
    orders: set[int] = set()
    for step in steps:
        for attribute in ("name", "order", "modes"):
            if not hasattr(step, attribute):
                raise ValueError(f"{name}: step {step!r} declares no {attribute}")
        if not step.modes or not step.modes <= MODES:
            raise ValueError(
                f"{name}/{step.name}: modes must be a non-empty subset of "
                f"{sorted(MODES)}, got {sorted(step.modes)}"
            )
        if step.name in names:
            raise ValueError(f"{name}: two steps named {step.name!r}")
        if step.order in orders:
            raise ValueError(f"{name}: two steps with order {step.order}")
        names.add(step.name)
        orders.add(step.order)


def ladder(stacks: Sequence[Stack]) -> list[Stack]:
    """Dependencies in the given order, then the root; exactly one root."""
    roots = [stack for stack in stacks if stack.root]
    if len(roots) != 1:
        raise ValueError(f"a plan needs exactly one root stack, got {len(roots)}")
    seen: set[str] = set()
    for stack in stacks:
        if stack.name in seen:
            raise ValueError(f"two stacks named {stack.name!r}")
        seen.add(stack.name)
        if isinstance(stack, StackSteps):
            _validate_steps(stack.name, stack.steps)
    return [stack for stack in stacks if not stack.root] + roots


@dataclass
class _Run:
    """Mutable bookkeeping of one run; never leaves the plan."""

    crossed: bool = False
    crossed_by: list[Step] = field(default_factory=list)
    """The steps of ``point_of_no_return`` whose ``act`` began (DM-132)."""
    interrupted: bool = False
    incomplete: list[Incomplete] = field(default_factory=list)
    sink_failed: bool = False
    acted: list[str] = field(default_factory=list)
    """``<stack>/<step>`` of every step whose ``act`` began, but the quiet
    ones (DM-250: none -- nothing changed, nothing stopped)."""
    warnings: list[Warned] = field(default_factory=list)
    """What the green steps found out of step (DM-291), in the order they ran."""
    last: bool = False
    """A green step said the run ends with it (``Verified.last``, package
    21.12): the rest of ``main`` is skipped with ``nothing-new``."""


SINK_FAILED = Incomplete("journal", Code("write-failed"))


def _chosen(stacks: Sequence[StackSteps], mode: Mode) -> list[tuple[str, Step]]:
    """The steps of ``stacks`` for ``mode``, by ``order`` inside each stack."""
    return [
        (stack.name, step)
        for stack in stacks
        for step in sorted(stack.steps, key=lambda s: s.order)
        if mode in step.modes
    ]


class Plan:
    """A plan for one mode and role, ready to ``run`` once."""

    def __init__(
        self,
        stacks: Sequence[Stack],
        *,
        mode: PlanMode,
        role: Role | Callable[[], Role],
        runner: Runner,
        sink: EventSink,
        restore: Sequence[StackSteps] = (),
        finally_: Sequence[StackSteps] = (),
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        interrupt: Interrupt | None = None,
        presses: Presses[StepContext] | None = None,
        notice: Callable[[Notice], None] | None = None,
        limits: Callable[[], Limits] = lambda: NO_LIMITS,
        checks: Callable[[], frozenset[str]] = frozenset,
        code: Callable[[], Passes | None] = lambda: None,
    ) -> None:
        # the plan connects its console itself, whoever builds it (DM-107 FIX 2)
        if isinstance(sink, Attachable):
            sink.attach(lambda: self.catalog)
            if notice is None:
                notice = sink.notice
        self._notice: Callable[[Notice], None] = notice or (lambda notice: None)
        self._selected: Mode = "deploy" if mode == "doctor" else mode
        self._mode = mode
        self._role_of = role
        self._limits = limits
        """The limits of the run (DM-309), read at each step: the passport may
        arrive in the run itself (``fetch_passport``)."""
        self._off = checks
        """The checks the run's passport turns off (FIX2 DM-309), read at each
        step as the limits are."""
        self._code = code
        """The passes to the code when the run's passport reaches it by them
        (DM-420), read at each step as the limits are."""
        self._runner = runner
        self._sink = sink
        self._clock = clock
        self._now = now
        self._interrupt = interrupt if interrupt is not None else Interrupt()
        self._presses = presses
        self._run = _Run()
        self._ran = False
        self.outcome: PlanOutcome | None = None
        """The outcome of the run."""
        self._stacks = ladder(stacks)
        known = [stack for stack in self._stacks if isinstance(stack, StackSteps)]
        deferred = len(known) < len(self._stacks)
        if not deferred and not _chosen(known, self._selected):
            raise ValueError(f"no step of the plan runs in mode {mode!r}")
        for extra in (*restore, *finally_):
            _validate_steps(extra.name, extra.steps)
        self._restore = _chosen(restore, self._selected)
        self._finally = _chosen(finally_, self._selected)
        self._named: list[Step] = [
            *(step for _, step in _chosen(known, self._selected)),
            *(step for _, step in (*self._restore, *self._finally)),
        ]
        self._main_known: list[Step] = [
            step for _, step in _chosen(known, self._selected)
        ]
        """The steps of ``main`` known so far: a deferred stack adds its own
        when it is made -- the ``M`` of "step N of M" grows then (DM-250)."""
        self._index = 0
        """The ``N`` of the last step of ``main`` started."""
        self._pairs: set[tuple[str, str]] = {
            (stack.name, step.name) for stack in known for step in stack.steps
        }
        """The main phase's ``(stack, step)`` -- the key of a fact. A deferred
        stack built late adds its own (``_made``); a pair taken already is a
        red ``ladder`` (DM-102): a stack's name may be shared -- ``seams`` is
        built by the services and by the product -- a fact's key may not."""

    @property
    def _role(self) -> Role:
        """The box's role; a function when the plan itself reads the passport."""
        return self._role_of() if callable(self._role_of) else self._role_of

    @property
    def catalog(self) -> Catalog:
        """The machine's texts and those of the plan's steps -- the steps of a
        deferred stack once the ladder made them."""
        merged = with_steps(
            ENGLISH, ((step.name, type(step).codes) for step in self._named)
        )
        for step in self._named:  # a check off: the step's warning (FIX2 DM-309)
            merged[f"{step.name}:{CHECK_OFF}"] = CHECK_OFF_TEXT
            merged[f"{step.name}:{CHECK_OFF_SAW}"] = CHECK_OFF_SAW_TEXT
        for step in self._named:  # a person's words for the console (DM-107)
            merged[f"@title.{step.name}"] = type(step).title or step.name
            if type(step).said is not None:
                merged[f"@said.{step.name}"] = str(type(step).said)
            if type(step).idle is not None:
                merged[f"@idle.{step.name}"] = str(type(step).idle)
        return merged

    # --- events ---------------------------------------------------------------

    def _emit(self, event: Event) -> None:
        """Hand ``event`` to the sink; its failure is recorded, never raised."""
        if self._run.sink_failed:
            return
        try:
            self._sink.emit(event)
        except Exception:  # disk full, I/O error: the plan goes on (contract 2)
            self._run.sink_failed = True

    def _finish(self, outcome: PlanOutcome) -> PlanOutcome:
        """Emit the outcome; a sink that fails on it still shows in the outcome."""
        failed_before = self._run.sink_failed
        self._emit(PlanFinished(outcome))
        if self._run.sink_failed and not failed_before:
            outcome = replace(
                outcome,
                code=worst([outcome.code, ExitCode.INCOMPLETE]),
                incomplete=(*outcome.incomplete, SINK_FAILED),
            )
        self.outcome = outcome
        return outcome

    def _context(self, phase: Phase, stack: str, step: Step) -> StepContext:
        pieces: set[Stream] = set()  # streams in the middle of a line cut in pieces

        def on_line(stream: Stream, line: str, continued: bool) -> None:
            # KNOWN CEILING: a line longer than the runner's LINE_LIMIT.
            # 1. mechanics: it arrives in pieces, none of them JSON, so its ctx
            #    is not measured and not cut (protocol 9.4: over 8 KB, cut);
            #    its secrets are still cleaned by the sinks, across the pieces.
            # 2. status: acknowledged by design.
            # 3. task: none -- no stack writes such a line yet.
            # 4. trigger: a journal holding a log line of a stack, with ctx,
            #    longer than LINE_LIMIT.
            # 5. agreed fix: join the pieces of a line here up to a bound
            #    before cut_ctx, and pass the rest as pieces.
            # 6. rejected: keeping the head of a cut ctx -- cut before the
            #    sinks clean secrets, it could carry a part of one.
            if continued:
                pieces.add(stream)
            elif stream in pieces:
                pieces.discard(stream)  # the last piece of a long line
            else:
                line = cut_ctx(line)
            self._emit(LogLine(phase, stack, step.name, stream, line, continued))

        return StepContext(
            self._runner,
            self._selected,
            self._role,
            stack,
            on_line,
            self._interrupt,
            self._notice,
            doctor=self._mode == "doctor",
            limits=self._limits(),
            off=self._off(),
            presses=None if self._mode == "doctor" else self._presses,
            code=self._code(),
        )

    def _record(self, phase: Phase, record: StepRecord) -> StepRecord:
        self._emit(StepFinished(phase, record))
        return record

    def _skipped(
        self, phase: Phase, stack: str, step: Step, reason: Code
    ) -> StepRecord:
        record = StepRecord(stack, step.name, step.order, "skipped", reason)
        return self._record(phase, record)

    def _unexpected(
        self, phase: Phase, stack: str, step: Step, error: Exception
    ) -> Code:
        """The code of ``error``; text a verdict cannot keep goes to the log.

        That is the text of an error from outside the runner, and the system's
        reason a command did not start.
        """
        texts: list[str] = []
        if isinstance(error, CommandNotStarted):
            texts = [error.reason]
        elif not isinstance(error, CommandFailed | CommandTimedOut):
            texts = traceback.format_exception_only(error)
        for text in texts:
            for line in text.rstrip("\n").split("\n"):
                self._emit(LogLine(phase, stack, step.name, Stream.STDERR, line))
        return _failure_code(error)

    # --- the stacks -------------------------------------------------------------

    def _made(self, stack: Stack) -> list[tuple[str, Step]]:
        """The steps of ``stack`` for the plan's mode; deferred stacks are
        made now, or are the one step ``ladder`` when they cannot be."""
        if isinstance(stack, StackSteps):
            return _chosen([stack], self._selected)
        try:
            built = stack.build()
        except Exception as error:  # a ladder that cannot be built is a red step
            built = [StackSteps(stack.name, [Unbuilt(error)])]
        made: Sequence[StackSteps] = (
            [StackSteps(stack.name, [Unresolved(stack.after)])]
            if built is None
            else built
        )
        try:
            for part in made:
                _validate_steps(part.name, part.steps)
        except ValueError as error:  # a ladder of no form is a red step (B10)
            made = [StackSteps(stack.name, [Unbuilt(error)])]
        pairs = [(part.name, step.name) for part in made for step in part.steps]
        twice = [pair for pair in pairs if pair in self._pairs or pairs.count(pair) > 1]
        if twice:
            # two steps of one (stack, name) would mix their facts (DM-102)
            twin = ValueError(f"two steps named {twice[0][1]!r} in {twice[0][0]!r}")
            made = [StackSteps(stack.name, [Unbuilt(twin)])]
        else:
            self._pairs.update(pairs)
        chosen = _chosen(made, self._selected)
        self._named.extend(step for _, step in chosen)
        self._main_known.extend(step for _, step in chosen)
        return chosen

    def _total(self) -> int:
        """The steps of ``main`` the run knows it runs: its role's (DM-250)."""
        role = self._role
        return sum(
            1 for step in self._main_known if step.roles is None or role in step.roles
        )

    # --- the run --------------------------------------------------------------

    def run(self) -> PlanOutcome:
        """Run the plan; emit every event; return the outcome."""
        if self._ran:
            raise RunRefused("a plan runs once; this one has run")
        self._ran = True
        if self._mode == "doctor":
            return self._doctor()
        state = self._run
        steps = self._main()
        main_failed = any(record.status == "failed" for record in steps)
        stopped = main_failed or state.interrupted
        restore: list[StepRecord] = []
        if stopped and not state.crossed:
            restore = self._ladder("restore", self._restore)
        # the first signal during finally is shielded: the clean-up ran to its
        # end, the run is what main made of it (DM-190, B11); a second stops
        # a step of finally, which says so itself (interrupted)
        final = self._finally_ladder()
        records = (*steps, *restore, *final)
        if state.interrupted and not any(
            record.reason == INTERRUPTED for record in records
        ):
            # no step to say it -- main was empty or not yet made: never a red
            # verdict without its reason (DM-190)
            state.incomplete.append(Incomplete("run", INTERRUPTED))
        if state.sink_failed:
            state.incomplete.append(SINK_FAILED)
        incomplete = tuple(state.incomplete)
        codes = [ExitCode.OK]
        codes += [ExitCode.FAILED for record in records if record.status == "failed"]
        codes += [ExitCode.INCOMPLETE for _ in incomplete]
        if state.interrupted:
            codes.append(ExitCode.FAILED)
        return self._finish(
            PlanOutcome(
                mode=self._mode,
                code=worst(codes),
                steps=tuple(steps),
                restore=tuple(restore),
                finally_=tuple(final),
                incomplete=incomplete,
                needs_restore=stopped and state.crossed,
                restore_empty=stopped
                and state.crossed
                and not any(step.crossed_data() for step in state.crossed_by),
                interrupted=state.interrupted,
                acted=tuple(state.acted),
                plan_steps=self._total(),
                warnings=tuple(state.warnings),
            )
        )

    def _main(self) -> list[StepRecord]:
        """The main ladder, stack by stack; a deferred stack is made when it is
        reached and not made at all once the ladder has stopped -- but after a
        step that said ``last`` (``nothing-new``): what it read is all there, so
        the stack is made and each of its steps is skipped by name (FIX of the
        package 21.12)."""
        records: list[StepRecord] = []
        stopped: Code | None = None
        begin = 0  # a signal since the command began, the plan's start too (B3)
        for stack in self._stacks:
            if (
                stopped is None
                and self._interrupt.count > begin
                and isinstance(stack, Deferred)
            ):
                # a stack not made yet is not made after a signal: no step of
                # it to name -- the run says it (run/interrupted)
                stopped = AFTER_INTERRUPT
            if (
                stopped is not None
                and stopped != NOTHING_NEW
                and isinstance(stack, Deferred)
            ):
                continue  # its steps are not known: nothing to skip by name
            part, stopped = self._steps("main", self._made(stack), stopped, begin)
            records.extend(part)
        if self._interrupt.count > begin:
            self._run.interrupted = True
        return records

    def _ladder(
        self, phase: Phase, steps: Sequence[tuple[str, Step]]
    ) -> list[StepRecord]:
        """``restore``: stops on a failed step and on a signal received during it."""
        begin = self._interrupt.count
        records, _ = self._steps(phase, steps, None, begin)
        if self._interrupt.count > begin:
            self._run.interrupted = True
        return records

    def _steps(
        self,
        phase: Phase,
        steps: Sequence[tuple[str, Step]],
        stopped: Code | None,
        begin: int,
    ) -> tuple[list[StepRecord], Code | None]:
        """Run ``steps`` until one fails or a signal received since ``begin``
        stops them; the rest are skipped with the reason."""
        records: list[StepRecord] = []
        for stack, step in steps:
            if stopped is None and self._interrupt.count > begin:
                # the step the signal kept from starting says so: interrupted,
                # its check never asked; the rest after it (DM-190, B3)
                record = StepRecord(stack, step.name, step.order, "failed", INTERRUPTED)
                records.append(self._record(phase, record))
                stopped = AFTER_INTERRUPT
                continue
            if stopped is not None:
                records.append(self._skipped(phase, stack, step, stopped))
                continue
            if step.roles is not None and self._role not in step.roles:
                records.append(self._skipped(phase, stack, step, role_skip(self._role)))
                continue
            self._interrupt.watch()
            record = self._execute(phase, stack, step)
            records.append(record)
            if record.status == "failed":
                stopped = after_failure(phase, stack, step.name)
            elif phase == "main" and self._run.last:
                stopped = NOTHING_NEW  # the rest has nothing new to do
        return records, stopped

    def _finally_ladder(self) -> list[StepRecord]:
        """``finally``, shielded: every step runs; a signal received during one
        is a line of that step in the journal. The shield yields to a signal
        after the command's first (``Interrupt.stops``): the step running then
        is ``interrupted``, the steps after it still run (DM-24)."""
        records: list[StepRecord] = []
        with self._interrupt.shield():
            for stack, step in self._finally:
                if step.roles is not None and self._role not in step.roles:
                    records.append(
                        self._skipped("finally", stack, step, role_skip(self._role))
                    )
                    continue
                before = self._interrupt.count
                self._interrupt.watch()
                records.append(self._execute("finally", stack, step))
                received = self._interrupt.received
                for at in range(before, len(received)):
                    name = signal.Signals(received[at]).name
                    line = (
                        f"pridem: {name} during finally; the clean-up goes on"
                        if at + 1 < ESCALATION
                        else f"pridem: {name} again during finally; this step stops, "
                        "the clean-up goes on after it"
                    )
                    self._emit(
                        LogLine("finally", stack, step.name, Stream.STDERR, line)
                    )
        return records

    def _execute(self, phase: Phase, stack: str, step: Step) -> StepRecord:
        state = self._run
        fact: Fact = {}
        reason: Code | None = None
        started = self._now()
        begin = self._clock()
        ctx: StepContext | None = None
        if phase == "main":
            self._index += 1
            self._emit(
                StepStarted(
                    phase,
                    stack,
                    step.name,
                    step.order,
                    started,
                    index=self._index,
                    total=max(self._total(), self._index),
                )
            )
        else:
            self._emit(StepStarted(phase, stack, step.name, step.order, started))
        try:
            ctx = self._context(phase, stack, step)
            check = step.check(ctx)
            if check.needed:
                if step.point_of_no_return:
                    state.crossed = True
                    state.crossed_by.append(step)
                if not (step.quiet or step.for_the_run):
                    state.acted.append(f"{stack}/{step.name}")
                step.act(ctx, check)
            verified = step.verify(ctx, check)
            fact = dict(verified.fact)
            if not fact:
                reason = NO_FACT
            else:
                if verified.incomplete is not None:
                    state.incomplete.append(
                        Incomplete(step.name, _qualified(step, verified.incomplete))
                    )
                state.warnings += [
                    Warned(stack, step.name, _qualified(step, code))
                    for code in verified.warnings
                ]
                state.last = state.last or verified.last
        except StepFailed as error:
            reason, fact = _qualified(step, error.reason), dict(error.fact)
        except Interrupted:
            state.interrupted = True
            reason = INTERRUPTED
        except Exception as error:  # a step never crashes the plan; it fails
            reason = self._unexpected(phase, stack, step, error)
        if ctx is not None:
            state.warnings += self._checks_off(stack, step, ctx)
        status: Status = "ok" if reason is None else "failed"
        duration = self._clock() - begin
        return self._record(
            phase,
            StepRecord(
                stack, step.name, step.order, status, reason, started, duration, fact
            ),
        )

    def _checks_off(self, stack: str, step: Step, ctx: StepContext) -> list[Warned]:
        """One warning for each check of ``step`` the passport turns off, with
        what it would have stopped on, if it saw anything (FIX2 DM-309)."""
        found: list[Warned] = []
        catalog = self.catalog
        # a check the step said without declaring it is said all the same
        for check in sorted((type(step).checks & ctx.off) | set(ctx.seen)):
            seen = ctx.seen.get(check, [])
            if not seen:
                code = local_code(CHECK_OFF, {"check": check})
            else:
                codes = [f"{step.name}:{each.code}" for each in seen]
                saw = "; ".join(
                    words_of(catalog, key, each.params)
                    for key, each in zip(codes, seen, strict=True)
                )
                params: dict[str, Json] = {
                    "check": check,
                    "saw": saw,
                    "codes": list[Json](codes),
                }
                code = local_code(CHECK_OFF_SAW, params)
            found.append(Warned(stack, step.name, _qualified(step, code)))
        return found

    def _doctor(self) -> PlanOutcome:
        state = self._run
        records: list[StepRecord] = []
        diff: list[DoctorItem] = []
        begin = self._interrupt.count
        for stack in self._stacks:
            if self._interrupt.count > begin and isinstance(stack, Deferred):
                continue  # its steps are not known: nothing to skip by name
            for name, step in self._made(stack):
                if self._interrupt.count > begin:
                    records.append(self._skipped("main", name, step, AFTER_INTERRUPT))
                    continue
                if step.roles is not None and self._role not in step.roles:
                    records.append(
                        self._skipped("main", name, step, role_skip(self._role))
                    )
                    continue
                self._interrupt.watch()
                self._check(name, step, records, diff)
        if self._interrupt.count > begin:
            state.interrupted = True
        if state.sink_failed:
            state.incomplete.append(SINK_FAILED)
        codes = [ExitCode.OK]
        codes += [ExitCode.FAILED for record in records if record.status == "failed"]
        codes += [ExitCode.INCOMPLETE for _ in diff]
        codes += [ExitCode.INCOMPLETE for _ in state.incomplete]
        if state.interrupted:
            codes.append(ExitCode.FAILED)
        return self._finish(
            PlanOutcome(
                mode="doctor",
                code=worst(codes),
                steps=tuple(records),
                incomplete=tuple(state.incomplete),
                doctor_diff=tuple(diff),
                interrupted=state.interrupted,
            )
        )

    def _check(
        self,
        stack: str,
        step: Step,
        records: list[StepRecord],
        diff: list[DoctorItem],
    ) -> None:
        """One ``doctor`` check: a failed check is a record, a needed one a diff.

        A step that refuses in ``check`` (``StepFailed``) is recorded with its
        own code, parameters and fact, as ``_execute`` records it: one refusal
        reads the same in ``doctor`` and in ``install``; it is no ``exception``
        and leaves no text in the journal.
        """
        state = self._run
        check: CheckResult | None = None
        reason: Code | None = None
        fact: Fact = {}
        started = self._now()
        begin = self._clock()
        try:
            check = step.check(self._context("main", stack, step))
        except StepFailed as error:
            reason, fact = _qualified(step, error.reason), dict(error.fact)
        except Interrupted:
            state.interrupted = True
            reason = INTERRUPTED
        except Exception as error:  # a check never crashes doctor; it fails
            reason = self._unexpected("main", stack, step, error)
        if reason is not None:
            record = StepRecord(
                stack,
                step.name,
                step.order,
                "failed",
                reason,
                started,
                self._clock() - begin,
                fact,
            )
            records.append(self._record("main", record))
        elif step.for_the_run:
            pass  # a pause for the time of a run: no difference (DM-105)
        elif check is not None and check.needed and check.would is not None:
            diff.append(DoctorItem(stack, step.name, _qualified(step, check.would)))
