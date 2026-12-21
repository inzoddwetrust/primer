"""Package 21.12, item 4 (DM-94, DM-186): a copy of a server put back --
``restore`` -- every database it holds in one run, no dump of a live
database first (the owner's law: a loss of data is better than a safety
copy), and the migrations of each entry after its swap (an older copy
brought to the code of the release that runs).

09.12, the move of velo's prod fell on its two databases; the plan of
``restore`` is read here as it is made: one plan, one ladder per entry."""

import io
from pathlib import Path

import pytest
import yaml
from data_support import STACK, blank_box
from test_verbs_data import _a_dump

from pridem.events import Secrets
from pridem.plan import StackSteps
from pridem.runner import FakeRunner
from pridem.state import Box
from pridem.steps.data import DbDump, DbMigrate
from pridem.steps.passport import Fetched
from pridem.verbs import data as data_verbs
from pridem.verbs.base import Context
from pridem.verbs.run import Planned, Session

OTHER = "entry-two"


def _second_entry(root: Path) -> None:
    """A second stack of the machine with a database and its migrations."""
    release = root / "opt" / OTHER / "releases" / "v1.0.0"
    release.mkdir(parents=True)
    (root / "opt" / OTHER / "current").symlink_to(release)
    (root / "opt" / OTHER / ".pridem").write_text(f"{OTHER}\n")
    primer = {
        "schema": 1,
        "name": OTHER,
        "kind": "service",
        "stacks": {
            OTHER: {
                "compose": "docker-compose.yml",
                "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
                "migrate": "alembic upgrade head",
            }
        },
        "env": {},
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    (release / "primer.yaml").write_text(yaml.safe_dump(primer))
    compose = {
        "services": {
            "app": {
                "image": "a",
                "environment": ["DATABASE_URL=postgresql://s:p@db:5432/s"],
            }
        }
    }
    (release / "docker-compose.yml").write_text(yaml.safe_dump(compose))
    box = Box(root / "opt" / "pridem")
    state = box.read_state()
    assert state is not None
    with box.lock("setup"):  # the box runs it: state.json names it
        box.write_state(
            state.model_copy(
                update={"current": {**state.current, OTHER: "releases/v1.0.0"}}
            )
        )


def _planned(root: Path, backup: Path, monkeypatch: pytest.MonkeyPatch) -> Planned:
    """The plan ``restore <backup>`` runs, made as the verb makes it."""
    made: list[Planned] = []

    def capture(ctx: object, **given: object) -> int:
        make = given["make"]
        session = Session(Box(root / "opt" / "pridem"), "r1", Fetched(), Secrets(()))
        made.append(make(session))  # type: ignore[operator]
        return 0

    monkeypatch.setattr(data_verbs, "run_plan_verb", capture)
    with FakeRunner() as runner:
        ctx = Context(
            root / "opt" / "pridem",
            io.StringIO(),
            io.StringIO(),
            runner=runner,
            fs_root=root,
        )
        args = data_verbs.RestoreArgs(backup=str(backup), confirm="box-1")
        assert data_verbs._restore(args, ctx) == 0
    [planned] = made
    return planned


def test_probe_DM_94_two_databases_restore_in_one_run_without_insurance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A copy with two databases: one plan, a ladder for each entry -- stop,
    restore into a new database, the swap, the entry's migrations, start --
    and no ``db_dump`` anywhere in it."""
    blank_box(tmp_path, name="box-1")
    _second_entry(tmp_path)
    _a_dump(tmp_path)
    backup = _a_dump(tmp_path, entry=OTHER).parent
    planned = _planned(tmp_path, backup, monkeypatch)
    stacks = [s for s in planned.stacks if isinstance(s, StackSteps)]
    every = [step for stack in stacks for step in stack.steps]
    assert not [step for step in every if isinstance(step, DbDump)]
    ladders = {
        stack.name: [step.name for step in stack.steps]
        for stack in stacks
        if stack.name in (STACK, OTHER)
    }
    assert ladders == {
        entry: [
            "stop_for_restore",
            "db_restore",
            "db_swap",
            "db_migrate",
            "start_restored",
        ]
        for entry in (STACK, OTHER)
    }
    migrates = [step for step in every if isinstance(step, DbMigrate)]
    assert sorted(m.compose.entry for m in migrates) == sorted([STACK, OTHER])
    orders = {
        step.name: step.order for step in stacks[-1].steps
    }  # migrate after the swap, start after the migrate
    assert orders["db_swap"] < orders["db_migrate"] < orders["start_restored"]


def test_an_entry_without_migrations_is_not_migrated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second entry declares no ``migrate``: its ladder has none."""
    blank_box(tmp_path, name="box-1")
    _second_entry(tmp_path)
    release = tmp_path / "opt" / OTHER / "releases" / "v1.0.0" / "primer.yaml"
    primer = yaml.safe_load(release.read_text())
    del primer["stacks"][OTHER]["migrate"]
    release.write_text(yaml.safe_dump(primer))
    _a_dump(tmp_path)
    backup = _a_dump(tmp_path, entry=OTHER).parent
    planned = _planned(tmp_path, backup, monkeypatch)
    ladder = {
        s.name: [step.name for step in s.steps]
        for s in planned.stacks
        if isinstance(s, StackSteps)
    }
    assert ladder[OTHER] == [
        "stop_for_restore",
        "db_restore",
        "db_swap",
        "start_restored",
    ]
    assert "db_migrate" in ladder[STACK]
