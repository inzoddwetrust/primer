"""DM-87, part B, tier 1: the dump before ``migrate`` and its tries.

- ``dump_before_migrate`` (order 12, between ``stop_for_migrate`` 11 and
  ``migrate`` 13): it dumps only when ``migrate`` acts and the database has
  a revision, into ``backups/migrate/<run_id>/``, and keeps the newest three
  runs there -- never a dump people asked for.
- ``migrate``: up to three tries on a non-zero exit, 10 s apart (a signal ends
  the pause), never on a timeout or a signal; the fact ``acted`` and
  ``attempts``.
"""

from pathlib import Path

import pytest
from compose_support import (
    APP_IMAGE,
    HEAD,
    LiveApp,
    alembic_call,
    heads_call,
    image_call,
    live,
    migrate_call,
    observe_calls,
)
from compose_support import compose as migrate_compose
from compose_support import run as run_entry
from data_support import blank_box
from plan_support import Journal, ScriptedStep
from test_verbs_data import Copying, dump_calls, git_call, head_call
from test_verbs_data import compose as data_compose

from pridem.backup import dump_file
from pridem.events import Code, Json
from pridem.interrupt import Interrupt
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks.passport import Limits
from pridem.steps.base import CheckResult, StepContext
from pridem.steps.data import BACKUPS, MIGRATE_BACKUPS, DumpBeforeMigrate
from pridem.steps.migrate import Migrate

RUN = "2026-11-29T10:00:00Z-dd04"

MANIFEST_HEAD: dict[str, Json] = {
    "schema": 1,
    "server": "box-1",
    "role": "test",
    "made_at": "2026-11-10T21:00:00Z",
    "made_by": "machine 0.0.0.dev0",
    "run_id": RUN,
    "composition": {},
}
"""The head of the manifest of a dump before a migration (DM-228)."""


class _Migrating:
    """What ``dump_before_migrate`` reads of ``migrate``: its one ``check``
    of the run, the head the app said, whether the database had a revision."""

    def __init__(self, *, needed: bool, live: str | None, had_data: bool) -> None:
        would = Code("migrate", {"entry": "blank", "head": HEAD}) if needed else None
        self.answer = CheckResult(needed, would, {"head": HEAD})
        self.live = live
        self.had_data = had_data

    def check(self, ctx: StepContext) -> CheckResult:
        return self.answer


def _ctx(runner: FakeRunner) -> StepContext:
    return StepContext(runner, "deploy", "test", "x", lambda *_: None, Interrupt())


def _step(root: Path, migrating: _Migrating) -> DumpBeforeMigrate:
    return DumpBeforeMigrate(
        migrating,  # type: ignore[arg-type]
        data_compose(root),
        box_root=root / "opt" / "pridem",
        run_id=RUN,
        sealed=lambda: dict(MANIFEST_HEAD),  # DM-228: a dump of its own is a backup
    )


@pytest.mark.parametrize(
    ("needed", "live", "had_data", "why"),
    [
        (False, HEAD, True, "no migration"),  # the database at the head
        (True, None, False, "no revision"),  # a first install, an empty database
    ],
)
def test_no_dump_when_migrate_does_not_act_on_data(
    tmp_path: Path, needed: bool, live: str | None, had_data: bool, why: str
) -> None:
    """``migrate`` will not act, or there is no revision to lose: no dump, no
    command (strict), the fact says why; ``backups/migrate`` is not made."""
    blank_box(tmp_path)
    step = _step(tmp_path, _Migrating(needed=needed, live=live, had_data=had_data))
    with FakeRunner() as runner:
        found = step.check(_ctx(runner))
        assert found.needed is False
        assert step.verify(_ctx(runner), found).fact == {
            "stack": "blank",
            "dumped": False,
            "why": why,
        }
    assert not (tmp_path / "opt" / "pridem" / BACKUPS / MIGRATE_BACKUPS).exists()


def test_the_first_dump_before_migrate_makes_its_directories(tmp_path: Path) -> None:
    """FIX of B+C: a box that never took a backup has no ``backups/`` and no
    ``backups/migrate/`` -- the step makes both (0700, as ``backups/``) before
    the dump; the stand was red on every deploy that migrated, and the test
    below held the environment (its directory was made by the test)."""
    box = blank_box(tmp_path)
    assert not (box.root / BACKUPS).exists()
    step = _step(tmp_path, _Migrating(needed=True, live="0000", had_data=True))
    cs = data_compose(tmp_path)
    directory = box.root / BACKUPS / MIGRATE_BACKUPS / RUN
    calls = [*dump_calls(cs, directory, run_id=RUN), head_call(cs), git_call(cs)]
    with Copying(*calls) as runner:
        found = step.check(_ctx(runner))
        step.act(_ctx(runner), found)
        fact = step.verify(_ctx(runner), found).fact
    assert fact["dumped"] is True and fact["dropped"] == []
    for place in (box.root / BACKUPS, box.root / BACKUPS / MIGRATE_BACKUPS):
        assert place.stat().st_mode & 0o777 == 0o700, place
    assert (directory / dump_file("blank")).is_file()


def test_the_dump_before_migrate_keeps_the_newest_three_runs(tmp_path: Path) -> None:
    """``migrate`` will act on a database at a revision: the dump goes to
    ``backups/migrate/<run_id>/``, by ``db_dump``; after it is green the oldest
    runs of ``backups/migrate`` beyond three go -- and a dump people asked for
    (``backups/<run_id>/``) stays."""
    box = blank_box(tmp_path)
    home = box.root / BACKUPS / MIGRATE_BACKUPS
    for old in ("2026-11-01T00:00:00Z-aaaa", "2026-11-02T00:00:00Z-bbbb",
                "2026-11-03T00:00:00Z-cccc"):  # fmt: skip
        (home / old).mkdir(parents=True)
    asked = box.root / BACKUPS / "2026-10-01T00:00:00Z-keep"
    asked.mkdir(parents=True)
    step = _step(tmp_path, _Migrating(needed=True, live="0000", had_data=True))
    cs = data_compose(tmp_path)
    directory = home / RUN
    calls = [*dump_calls(cs, directory, run_id=RUN), head_call(cs), git_call(cs)]
    with Copying(*calls) as runner:
        found = step.check(_ctx(runner))
        assert found.needed
        step.act(_ctx(runner), found)
        fact = step.verify(_ctx(runner), found).fact
    assert fact["dumped"] is True
    assert fact["dropped"] == ["2026-11-01T00:00:00Z-aaaa"]
    assert sorted(p.name for p in home.iterdir()) == [
        "2026-11-02T00:00:00Z-bbbb",
        "2026-11-03T00:00:00Z-cccc",
        RUN,
    ]
    assert (directory / dump_file("blank")).is_file() and asked.is_dir()


@pytest.fixture
def app() -> object:
    yield from live()


def _migrate(root: Path, port: int) -> Migrate:
    cs = migrate_compose(root, port)
    return Migrate(
        cs.stack, cs.entry, release=cs.release, ref=cs.ref, commit=cs.commit, root=root
    )


def _first(cs: object) -> list[FakeCall]:
    return [
        image_call(cs, "app", APP_IMAGE),  # type: ignore[arg-type]
        *heads_call(cs, APP_IMAGE, f"{HEAD} (head)"),  # type: ignore[arg-type]
        *observe_calls(cs, running=False),  # type: ignore[arg-type]
        alembic_call(cs, "current", "0000", deps=True),  # type: ignore[arg-type]
    ]


TRIES = Limits(migrate_tries=3, migrate_pause=10)
"""The passport's tries of ``migrate`` and the pause between them (DM-309)."""


def test_migrate_tries_again_on_a_red_exit_and_says_how_many(
    tmp_path: Path, app: LiveApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red, red, green: three tries, the pause asked of the interrupt between
    them; the fact ``acted: true, attempts: 3``. The pair: red three times --
    red, ``restore`` needed; a timeout -- no second try.

    Changed by DM-309 (the owner's word 14.12): the tries and the pause are
    the passport's ``policies.limits.migrate_tries`` and ``migrate_pause``
    (given here: 3 and 10 s); without them ``migrate`` is tried once -- the
    pair below."""
    pauses: list[float] = []
    monkeypatch.setattr(Interrupt, "sleep", lambda self, s: pauses.append(s))
    cs = migrate_compose(tmp_path, app.port)
    after = ScriptedStep("up", 15, Journal(), fact={})
    calls = [
        *_first(cs),
        migrate_call(cs, code=1),
        migrate_call(cs, code=1),
        migrate_call(cs),
        alembic_call(cs, "current", f"{HEAD} (head)", deps=True),
    ]
    with FakeRunner(*calls) as runner:
        outcome, _ = run_entry(
            [_migrate(tmp_path, app.port), after], runner, limits=TRIES
        )
    expected: dict[str, Json] = {"alembic_head": HEAD, "acted": True, "attempts": 3}
    assert outcome.steps[0].verify == expected
    assert pauses == [10.0] * 2
    # three red: red, restore needed
    pauses.clear()
    red = [*_first(cs), *(migrate_call(cs, code=1) for _ in range(3))]
    with FakeRunner(*red) as runner:
        outcome, _ = run_entry([_migrate(tmp_path, app.port)], runner, limits=TRIES)
    assert outcome.steps[0].status == "failed" and outcome.needs_restore
    assert len(pauses) == 2
    # no limits in the passport: one try, red at once, no pause
    pauses.clear()
    once = [*_first(cs), migrate_call(cs, code=1)]
    with FakeRunner(*once) as runner:
        outcome, _ = run_entry([_migrate(tmp_path, app.port)], runner)
    assert outcome.steps[0].status == "failed" and pauses == []
    # a timeout: one try, no pause
    pauses.clear()
    timed = FakeCall(migrate_call(cs).argv, outcome="timeout")
    with FakeRunner(*_first(cs), timed) as runner:
        outcome, _ = run_entry([_migrate(tmp_path, app.port)], runner)
    assert outcome.steps[0].status == "failed" and pauses == []
