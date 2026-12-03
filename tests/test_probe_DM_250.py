"""Probes of DM-250, tier 1: an update with nothing changed stops nothing --
``migrate`` of an entry whose ``/health`` says no head reads the database and
finds it at the image's head; the verdict names the steps that acted (none
then); the journal says "step N of M"; the button of release takes the last
commit of ``main`` that ``ci.yml`` ran green.

The steps of migration run on a strict ``FakeRunner``: a command the script
does not name -- ``stop``, ``run --rm app <migrate>`` -- fails the test.
"""

import json
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from compose_support import (
    HEAD,
    LiveApp,
    alembic_call,
    health,
    live,
    migrate_call,
)
from plan_support import Journal, ListSink, ScriptedStep
from report_support import build
from test_probe_DM_22_forms import (
    alive_call,
    cs_of,
    ladder,
    migrate_check,
    run_with_finally,
    stop_call,
    stopping,
)

from pridem.events import StepStarted
from pridem.plan import Deferred, Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner, SubprocessRunner

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def app() -> Iterator[LiveApp]:
    yield from live()


def _headless(app: LiveApp) -> None:
    """The app answers ``/health`` without ``alembic_head`` -- a service."""
    said = health()
    said.pop("alembic_head")
    app.health = said


# --- nothing changed, nothing stopped ---------------------------------------------


def test_probe_DM_250_nothing_changed_stops_nothing(
    tmp_path: Path, app: LiveApp
) -> None:
    """An update of an entry with ``stop_for_migrate`` whose ``/health`` says
    no head (comms on GooDo): ``migrate`` reads ``alembic current`` of the
    database -- the image's head -- so nothing is stopped, dumped or migrated
    (the strict script has no ``stop`` and no migration) and no step acted.
    The pair: the database one revision behind -- the stop and the
    migration run, and both acted."""
    _headless(app)
    stack = stopping(app.port, "worker")
    stop, migrate, start, _ = ladder(stack, tmp_path)
    cs = cs_of(stack, tmp_path)
    script = [
        *migrate_check(cs),
        alembic_call(cs, "current", f"{HEAD} (head)", deps=True),  # check: at head
        alembic_call(cs, "current", f"{HEAD} (head)", deps=True),  # verify
    ]
    with FakeRunner(*script) as runner:
        outcome = run_with_finally([stop, migrate], [start], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {"stack": "blank", "stopped": []}
    assert outcome.steps[1].verify == {"alembic_head": HEAD, "acted": False}
    assert outcome.acted == ()
    assert not outcome.needs_restore
    # the pair: the database behind the image -- stop, migrate, both acted
    stop, migrate, start, _ = ladder(stack, tmp_path / "behind")
    cs = cs_of(stack, tmp_path / "behind")
    behind = [
        *migrate_check(cs),
        alembic_call(cs, "current", "0000", deps=True),
        stop_call(cs, "worker"),
        alive_call(cs, "worker"),
        migrate_call(cs),
        alembic_call(cs, "current", f"{HEAD} (head)", deps=True),
    ]
    with FakeRunner(*behind) as runner:
        outcome = run_with_finally([stop, migrate], [start], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.acted == ("blank/stop_for_migrate", "blank/migrate")


# --- what acted --------------------------------------------------------------------


def _plan(steps: list[ScriptedStep], **kw: object) -> Plan:
    ticks = count()
    return Plan(
        [StackSteps("blank", steps, root=True)],
        mode="install",
        role="test",
        runner=FakeRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 3, tzinfo=UTC),
        **kw,  # type: ignore[arg-type]
    )


def test_probe_DM_250_a_part_touches_only_it(tmp_path: Path) -> None:
    """Of the steps of a run, those that acted are named in the verdict --
    in their order; a step that found all in place is not, nor is a quiet
    one (``gc``, ``finalize``) though it acted. None acted -- an empty list:
    the box stands as it should."""
    journal = Journal()
    quiet = ScriptedStep("gc", 30, journal)
    quiet.quiet = True
    steps = [
        ScriptedStep("build", 10, journal, needed=False),
        ScriptedStep("packages", 11, journal),
        ScriptedStep("migrate", 12, journal, needed=False),
        ScriptedStep("up", 15, journal),
        quiet,
    ]
    outcome = _plan(steps).run()
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.acted == ("blank/packages", "blank/up")
    verdict = build(outcome)
    assert verdict.report.acted == ["blank/packages", "blank/up"]
    # the pair: nothing to do anywhere -- an empty list, said
    still = [
        ScriptedStep(n, o, Journal(), needed=False) for n, o in (("a", 1), ("b", 2))
    ]
    outcome = _plan(still).run()
    assert build(outcome).report.acted == []


# --- step N of M -------------------------------------------------------------------


def test_probe_DM_250_the_journal_says_step_n_of_m() -> None:
    """Every step of ``main`` starts with its number and the steps the run
    knows it runs; a deferred stack made later raises ``M``; a step not of
    the box's role is not counted. The verdict says the last ``M``."""
    journal = Journal()
    sink = ListSink()
    later = Deferred(
        "product",
        lambda: [
            StackSteps(
                "product",
                [
                    ScriptedStep("build", 1, journal),
                    ScriptedStep("prod-only", 2, journal, roles=frozenset({"prod"})),
                    ScriptedStep("up", 3, journal),
                ],
            )
        ],
        after="fetch",
        root=True,
    )
    ticks = count()
    outcome = Plan(
        [StackSteps("sources", [ScriptedStep("fetch", 1, journal)]), later],
        mode="install",
        role="test",
        runner=FakeRunner(),
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 3, tzinfo=UTC),
    ).run()
    assert outcome.code is ExitCode.OK, outcome.steps
    started = [e for e in sink.events if isinstance(e, StepStarted)]
    assert [(e.name, e.index, e.total) for e in started] == [
        ("fetch", 1, 1),
        ("build", 2, 3),
        ("up", 3, 3),
    ]
    assert outcome.plan_steps == 3
    assert build(outcome).plan_steps == 3


# --- the release takes a commit ci ran green ----------------------------------------


@pytest.mark.parametrize(
    ("runs", "green"),
    [
        ([{"run_number": 1, "status": "completed", "conclusion": "success"}], True),
        (
            [
                {"run_number": 1, "status": "completed", "conclusion": "success"},
                {"run_number": 2, "status": "completed", "conclusion": "failure"},
            ],
            False,
        ),
        ([{"run_number": 3, "status": "in_progress", "conclusion": None}], False),
        ([], False),
    ],
    ids=["green", "newest-red", "running", "none"],
)
def test_probe_DM_250_release_takes_the_last_tier3_green_commit(
    tmp_path: Path, runs: list[dict[str, object]], green: bool
) -> None:
    """The button walks the first parent of ``main`` from its head and takes
    the first commit whose newest run of ``ci.yml`` finished green (and whose
    tier 3 ran every group green -- ``groups.py --full-run``, as before): a
    newest run red, still running, or none passes the commit over."""
    answer = tmp_path / "runs.json"
    answer.write_text(json.dumps({"workflow_runs": runs}))
    said: list[str] = []
    done = SubprocessRunner().run(
        [sys.executable, str(REPO / "tools" / "release_commit.py"), str(answer)],
        expect=(0, 1),
        timeout=60,
        on_line=lambda stream, line, cut: said.append(line),
    )
    assert (done.code == 0) is green, said
    workflow = (REPO / ".github" / "workflows" / "release.yml").read_text()
    assert "python3 tools/release_commit.py" in workflow
    assert 'git rev-list --first-parent -n "$DEPTH" origin/main' in workflow


def test_the_journal_keeps_step_n_of_m_and_reads_it_back(tmp_path: Path) -> None:
    """The line ``step_started`` of ``main`` carries ``index`` and ``total`` --
    the Panel reads them from the journal -- and the journal's own model
    reads them back; a step of ``finally`` has none."""
    from history_support import run_of
    from state_support import header

    from pridem.events import Secrets
    from pridem.state import Box, JournalSink, read_journal

    box = Box(tmp_path / "opt" / "pridem")
    run = run_of(1)
    with box.lock("a"):
        box.open_journal(header(run), Secrets(())).close()
    path = box.journals / f"{run}.jsonl"
    sink = JournalSink(path, Secrets(()))
    at = datetime(2026, 12, 3, tzinfo=UTC)
    sink.emit(StepStarted("main", "blank", "up", 15, at, index=2, total=5))
    sink.emit(StepStarted("finally", "pridem-stopped", "start_stopped", 1, at))
    sink.close()
    rows = [json.loads(line) for line in path.read_text().splitlines()[1:]]
    assert [(r.get("index"), r.get("total")) for r in rows] == [(2, 5), (None, None)]
    read = read_journal(path)
    started = [e for e in read.events if isinstance(e, StepStarted)]
    assert [(e.index, e.total) for e in started] == [(2, 5), (None, None)]
