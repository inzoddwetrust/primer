"""DM-352: after the swap of a restore, the database is brought to its
release before the product starts -- ``migrate``, then the product's command
after a restore (``stacks.<entry>.restored``), then the start -- in each of
the three ways a database is put back: ``db restore``, ``restore`` and
``install --restore``. Past the swap nothing starts the product on a database
not brought to its release: ``migrate`` or the command red -- the product
stays stopped, ``finally`` included. Before the swap (the dump red), the
product starts again on the database it had. A product without the command:
``migrate`` and the start.

The box of ``test_verbs_data.py`` (``db restore``), of
``test_probe_DM_94_restore_without_insurance.py`` (``restore``) and the
remotes of ``services_support`` (``install --restore``)."""

import io
from pathlib import Path

import pytest
import yaml
from data_support import SHA, STACK, blank_box
from services_support import deferred, planned
from test_probe_DM_94_restore_without_insurance import _planned
from test_restore_install_DM_87 import HEAD as MANIFEST
from test_verbs_data import (
    Copying,
    _a_dump,
    _cli,
    _restore_calls,
    _verdict,
    compose,
    lines,
    migrate_at_head,
)

from pridem.backup import seal
from pridem.events import Secrets
from pridem.plan import StackSteps
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks import names as machine
from pridem.state import Box
from pridem.steps.compose import ComposeStack
from pridem.steps.passport import Fetched
from pridem.verbs import data as data_verbs
from pridem.verbs.base import Context
from pridem.verbs.run import Planned, Session

RESTORED = "python -m app.restored"


def _with_restored(fs_root: Path) -> None:
    """The release on the box declares the command after a restore."""
    path = fs_root / "opt" / STACK / "releases" / SHA / "primer.yaml"
    primer = yaml.safe_load(path.read_text())
    primer["stacks"][STACK]["restored"] = RESTORED
    path.write_text(yaml.safe_dump(primer, sort_keys=False))


def _db_restore_plan(
    fs_root: Path, dump: Path, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """The ladder of ``db restore`` as the verb makes it, by ``order``."""
    made: list[Planned] = []

    def capture(ctx: object, **given: object) -> int:
        make = given["make"]
        box = Box(fs_root / "opt" / "pridem")
        made.append(make(Session(box, "r1", Fetched(), Secrets(()))))  # type: ignore[operator]
        return 0

    monkeypatch.setattr(data_verbs, "run_plan_verb", capture)
    with FakeRunner() as runner:
        ctx = Context(
            fs_root / "opt" / "pridem",
            io.StringIO(),
            io.StringIO(),
            runner=runner,
            fs_root=fs_root,
        )
        args = data_verbs.DbArgs(
            action="restore", stack=STACK, dump=str(dump), confirm="box-1"
        )
        assert data_verbs._db(args, ctx) == 0
    [plan] = made
    [stack] = [s for s in plan.stacks if isinstance(s, StackSteps)]
    return [step.name for step in sorted(stack.steps, key=lambda s: s.order)]


AFTER_SWAP = ["db_swap", "db_migrate", "restored", "start_restored"]


def test_probe_DM_352_after_the_swap_migrate_restored_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``db restore`` and ``restore``: past ``db_swap`` -- ``db_migrate``,
    ``restored``, ``start_restored``, in this order; ``install --restore``:
    past ``migrate`` -- ``restored``, before ``up``. The pair: no
    ``restored`` declared -- ``migrate`` and the start (the box as it was)."""
    blank_box(tmp_path / "db", name="box-1")
    _with_restored(tmp_path / "db")
    dump = _a_dump(tmp_path / "db")
    assert _db_restore_plan(tmp_path / "db", dump, monkeypatch)[2:] == AFTER_SWAP
    blank_box(tmp_path / "copy", name="box-1")
    _with_restored(tmp_path / "copy")
    backup = _a_dump(tmp_path / "copy").parent
    copy = _planned(tmp_path / "copy", backup, monkeypatch)
    [ladder] = [
        [step.name for step in sorted(s.steps, key=lambda s: s.order)]
        for s in copy.stacks
        if isinstance(s, StackSteps) and s.name == STACK
    ]
    assert ladder[2:] == AFTER_SWAP
    blank_box(tmp_path / "plain", name="box-1")
    plain = _a_dump(tmp_path / "plain")
    assert _db_restore_plan(tmp_path / "plain", plain, monkeypatch)[2:] == [
        "db_swap",
        "db_migrate",
        "start_restored",
    ]


def _install_ladders(
    tmp: Path, restored: bool, *, restore: bool = True
) -> dict[str, list[str]]:
    """The product's stacks of ``install`` -- ``--restore`` or not -- by entry,
    as the plan runs them: every stack in turn, each by ``order``."""
    dumps = tmp / "dumps"
    dumps.mkdir(parents=True)
    seal(dumps, MANIFEST)

    def patch(data: dict[str, object]) -> None:
        if restored:
            stacks = data["stacks"]
            assert isinstance(stacks, dict)
            for stage in stacks.values():
                if isinstance(stage, dict) and "migrate" in stage:
                    stage["restored"] = RESTORED

    given = dumps if restore else None
    made, _ = planned(tmp / "with", "full", restore=given, product_patch=patch)
    found: dict[str, list[str]] = {}
    for stack in deferred(made, machine.PRODUCT):
        steps = sorted(stack.steps, key=lambda s: s.order)
        found.setdefault(stack.name, []).extend(step.name for step in steps)
    return found


def test_install_restore_runs_restored_past_migrate(tmp_path: Path) -> None:
    """``install --restore`` of a product declaring ``restored``: the command
    after ``migrate``, before ``up``; the pairs -- none declared, or no
    ``--restore`` (a new database, nothing restored), none run."""
    ladders = _install_ladders(tmp_path / "a", restored=True)
    [entry] = [name for name, steps in ladders.items() if "restored" in steps]
    steps = ladders[entry]
    assert steps.index("db_swap") < steps.index("migrate") < steps.index("restored")
    assert steps.index("restored") < steps.index("up")
    plain = _install_ladders(tmp_path / "b", restored=False)
    assert not [name for name, steps in plain.items() if "restored" in steps]
    fresh = _install_ladders(tmp_path / "c", restored=True, restore=False)
    assert not [name for name, steps in fresh.items() if "restored" in steps]


def _run_restored(cs: ComposeStack, code: int) -> FakeCall:
    """The product's command after a restore, in a one-off container of the
    app."""
    return FakeCall(
        tuple(cs.argv("run", "--rm", operands=("app", *RESTORED.split()))), code=code
    )


def test_db_restore_journals_migrate_restored_start(tmp_path: Path) -> None:
    """``db restore`` run: the verdict has the steps in this order, each
    green; ``restored`` names its command."""
    blank_box(tmp_path, name="box-1")
    _with_restored(tmp_path)
    path = _a_dump(tmp_path)
    cs = compose(tmp_path)
    calls = _restore_calls(cs, path)
    with Copying(*calls[:-3], _run_restored(cs, 0), *calls[-3:]) as runner:
        code, out, _ = _cli(
            tmp_path, ["db", "restore", STACK, str(path), "--confirm", "box-1"], runner
        )
    verdict = _verdict(out)
    assert code == 0, verdict.steps
    assert [(s.name, s.status) for s in verdict.steps] == [
        ("stop_for_restore", "ok"),
        ("db_restore", "ok"),
        ("db_swap", "ok"),
        ("db_migrate", "ok"),
        ("restored", "ok"),
        ("start_restored", "ok"),
        ("start_stopped", "ok"),
    ]
    assert verdict.steps[4].verify == {"stack": STACK, "command": RESTORED}


@pytest.mark.parametrize("red", ["db_migrate", "restored"])
def test_probe_DM_352_a_failure_after_the_swap_starts_nothing(
    tmp_path: Path, red: str
) -> None:
    """``db restore``: the swap acted, ``db_migrate`` or the product's
    command red -- the product is not started: ``start_restored`` skipped,
    ``start_stopped`` starts nothing (the swap acted, P1 of the gate)."""
    blank_box(tmp_path, name="box-1")
    _with_restored(tmp_path)
    path = _a_dump(tmp_path)
    cs = compose(tmp_path)
    calls = _restore_calls(cs, path)[:-3]
    if red == "db_migrate":  # two heads: red at its check, past the swap
        heads = len(migrate_at_head(cs))
        two = FakeCall(
            calls[-heads + 3].argv, lines=lines("0001 (head)", "0002 (head)")
        )
        calls = [*calls[:-heads], *calls[-heads : -heads + 3], two]
    else:
        calls.append(_run_restored(cs, 1))
    with Copying(*calls) as runner:
        code, out, _ = _cli(
            tmp_path, ["db", "restore", STACK, str(path), "--confirm", "box-1"], runner
        )
    verdict = _verdict(out)
    assert code == 1, verdict.steps
    by_name = {step.name: step for step in verdict.steps}
    assert by_name["db_swap"].status == "ok"
    assert by_name[red].status == "failed"
    assert by_name["restored"].status == ("failed" if red == "restored" else "skipped")
    assert by_name["start_restored"].status == "skipped"
    assert by_name["start_stopped"].verify == {"started": {}}


def test_probe_DM_352_a_failure_before_the_swap_starts_the_old_database(
    tmp_path: Path,
) -> None:
    """``db restore`` of a product declaring ``restored``: the stop red,
    nothing past it runs -- ``finally`` starts what it stopped, on the
    database it had."""
    blank_box(tmp_path, name="box-1")
    _with_restored(tmp_path)
    path = _a_dump(tmp_path)
    cs = compose(tmp_path)
    with Copying(*_restore_calls(cs, path, stop_code=1)) as runner:
        code, out, _ = _cli(
            tmp_path, ["db", "restore", STACK, str(path), "--confirm", "box-1"], runner
        )
    verdict = _verdict(out)
    assert code == 1, verdict.steps
    by_name = {step.name: step for step in verdict.steps}
    assert by_name["restored"].status == "skipped"
    assert by_name["start_stopped"].verify == {"started": {STACK: ["app", "frontend"]}}


def test_probe_DM_352_without_restored_migrate_and_start(tmp_path: Path) -> None:
    """A product without the command: ``db restore`` runs ``db_migrate`` and
    starts it -- no ``restored`` in the verdict."""
    blank_box(tmp_path, name="box-1")
    path = _a_dump(tmp_path)
    cs = compose(tmp_path)
    with Copying(*_restore_calls(cs, path)) as runner:
        code, out, _ = _cli(
            tmp_path, ["db", "restore", STACK, str(path), "--confirm", "box-1"], runner
        )
    verdict = _verdict(out)
    assert code == 0, verdict.steps
    names = [step.name for step in verdict.steps]
    assert names[2:5] == ["db_swap", "db_migrate", "start_restored"]
    assert "restored" not in names
