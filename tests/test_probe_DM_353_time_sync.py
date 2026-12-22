"""Probe of DM-353, tier 1: ``preflight`` asks whether the server's clock is
kept in step -- ``timedatectl show -p NTPSynchronized --value`` -- and a clock
that is not is a warning ``clock-not-synced`` with why; the run goes on, the
machine sets nothing up. The check ``time_sync`` off in the passport: the
command is not run, the run says the check was off.

The host's plan is ``test_steps_host``'s, its strict script of ``preflight``."""

from collections.abc import Callable
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from plan_support import ListSink
from test_probe_DM_309_checks import _After, _Fetch
from test_probe_DM_309_checks import _passport as _box_passport
from test_steps_host import box, preflight_calls

from pridem.events import Code, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks.passport import off_of
from pridem.steps.base import Step
from pridem.steps.host import SYNCED, Preflight
from pridem.steps.passport import Fetched
from pridem.verbs.run import run_passport


def _run(
    root: Path, calls: list[FakeCall], off: frozenset[str] = frozenset()
) -> PlanOutcome:
    ticks = count()
    with FakeRunner(*calls) as runner:
        return Plan(
            [StackSteps("pridem-host", [Preflight(root), _After()], root=True)],
            mode="install",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 22, tzinfo=UTC),
            checks=lambda: off,
        ).run()


def _with(said: FakeCall) -> list[FakeCall]:
    """``preflight``'s script with ``said`` for ``timedatectl``."""
    return [*preflight_calls(synced=None), said]


def test_probe_DM_353_a_synced_clock_is_silent(tmp_path: Path) -> None:
    """``yes``: no warning, the fact says the clock is in step."""
    outcome = _run(box(tmp_path), preflight_calls())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.warnings == ()
    assert outcome.steps[0].verify is not None
    assert outcome.steps[0].verify["clock_synced"] is True


@pytest.mark.parametrize(
    ("said", "why"),
    [
        (FakeCall(tuple(SYNCED), lines=()), "NTPSynchronized=nothing"),
        (FakeCall(tuple(SYNCED), code=1), "timedatectl exited 1"),
        (
            FakeCall(tuple(SYNCED), outcome="not_started"),
            "timedatectl did not start: scripted: not started",
        ),
    ],
    ids=["nothing", "exit", "not-started"],
)
def test_probe_DM_353_a_clock_not_in_step_warns_and_the_run_goes_on(
    tmp_path: Path, said: FakeCall, why: str
) -> None:
    """Not ``yes``, a failing ``timedatectl``, none at all: one warning
    ``preflight:clock-not-synced`` with why; ``preflight`` green, the step
    after it runs. The ``no`` of a host without NTP is the pair below."""
    outcome = _run(box(tmp_path), _with(said))
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [w.reason for w in outcome.warnings] == [
        Code("preflight:clock-not-synced", {"why": why})
    ]
    assert [s.status for s in outcome.steps] == ["ok", "ok"]


def test_a_host_without_ntp_says_no(tmp_path: Path) -> None:
    """``timedatectl`` says ``no``: the warning names it."""
    outcome = _run(box(tmp_path), preflight_calls(synced="no"))
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [w.reason for w in outcome.warnings] == [
        Code("preflight:clock-not-synced", {"why": "NTPSynchronized=no"})
    ]
    assert outcome.steps[0].verify is not None
    assert outcome.steps[0].verify["clock_synced"] is False


def test_probe_DM_353_time_sync_off_asks_nothing(tmp_path: Path) -> None:
    """``policies.checks.time_sync: off``: no ``timedatectl`` (the strict
    script holds none), the run says the check was off -- nothing more."""
    outcome = _run(
        box(tmp_path), preflight_calls(synced=None), frozenset({"time_sync"})
    )
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [w.reason for w in outcome.warnings] == [
        Code("preflight:check-off", {"check": "time_sync"})
    ]
    assert outcome.steps[0].verify is not None
    assert "clock_synced" not in outcome.steps[0].verify


def test_time_sync_off_in_a_new_passport_holds_from_the_next_run(
    tmp_path: Path,
) -> None:
    """FIX DM-353 (22.12): ``preflight`` is the first step of a run, before
    ``fetch_passport`` -- it goes by the box's copy, the passport of the run
    before (``run_passport``; the class: ``test_probe_DM_309_the_runs_passport
    _decides``, for ``disk``). A new passport turning ``time_sync`` off: its
    run still asks ``timedatectl``, no ``check-off`` of ``preflight``; the
    next run, its passport the copy -- no command, ``check-off``."""
    off = _box_passport(tmp_path / "off", {"time_sync": "off"})
    plain = _box_passport(tmp_path / "plain", None)
    root = box(tmp_path / "host")
    copy, read = Fetched(passport=plain), Fetched()
    first = _two_steps(
        [Preflight(root), _Fetch(read, off)],
        preflight_calls(),
        lambda: off_of(run_passport(read, copy)),
    )
    assert first.code is ExitCode.OK, first.steps
    assert first.steps[0].verify is not None
    assert first.steps[0].verify["clock_synced"] is True
    assert not [w for w in first.warnings if w.name == "preflight"]
    copy, read = Fetched(passport=off), Fetched()  # the copy is the new one
    second = _two_steps(
        [Preflight(root), _Fetch(read, off)],
        preflight_calls(synced=None),
        lambda: off_of(run_passport(read, copy)),
    )
    assert second.code is ExitCode.OK, second.steps
    assert second.steps[0].verify is not None
    assert "clock_synced" not in second.steps[0].verify
    assert [w.reason for w in second.warnings if w.name == "preflight"] == [
        Code("preflight:check-off", {"check": "time_sync"})
    ]


def _two_steps(
    steps: list[Step], calls: list[FakeCall], checks: Callable[[], frozenset[str]]
) -> PlanOutcome:
    ticks = count()
    with FakeRunner(*calls) as runner:
        return Plan(
            [StackSteps("pridem-host", steps, root=True)],
            mode="install",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 22, tzinfo=UTC),
            checks=checks,
        ).run()
