"""DM-87, part A, tier 1: ``install --restore <directory>``.

Before ``stop_for_migrate`` of each entry that migrates -- a service's and
the product's -- its database alone (``data_up``), its dump into a new
database (``db_restore``, no point of no return) and in its place
(``db_swap``); seeds of ``when: install`` do not run (the data is the
dump's). A dump with no manifest of the machine -- the old prod's -- is
``foreign``: read by its table of contents, its revision left to
``migrate``. Refused before the plan: a directory that is not one, a box with
a composition.
"""

import io
import json
from pathlib import Path

from data_support import blank_box
from services_support import deferred, planned
from test_verbs_data import IMAGE, config_call, lines, running_call
from test_verbs_data import compose as data_compose

from pridem.cli import run as cli
from pridem.events import Code
from pridem.interrupt import Interrupt
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks import names as machine
from pridem.steps.base import StepContext, StepFailed
from pridem.steps.data import DataUp, DbRestore, DbSwap

RESTORE = [
    "data_up",
    "db_restore",
    "db_swap",
    "stop_for_migrate",
    "dump_before_migrate",  # DM-87 B
    "migrate",
]


def _second_half(stacks: list[object], entry: str) -> list[str]:
    names = [  # in the order the plan runs them: by ``order`` (plan.py)
        [s.name for s in sorted(stack.steps, key=lambda s: s.order)]  # type: ignore[attr-defined]
        for stack in stacks
        if stack.name == entry  # type: ignore[attr-defined]
    ]
    return names[-1]


def test_the_restore_comes_before_the_migration_of_every_migrating_entry(
    tmp_path: Path,
) -> None:
    """With ``--restore``: comms (a service) and aivis (the product) each get
    ``data_up``, ``db_restore``, ``db_swap`` before ``stop_for_migrate`` and
    ``migrate``; the product's seeds of ``when: install`` are not in the
    ladder. The dump of comms has the machine's manifest beside it -- not
    foreign; the product's has none -- foreign. The pair: without
    ``--restore``, the ladder is as it was."""
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    (dumps / "comms.json").write_text(json.dumps({"sha256": "0" * 64}))
    made, _ = planned(tmp_path / "with", "full", restore=dumps)
    services = deferred(made, machine.SERVICES)
    product = deferred(made, machine.PRODUCT)
    every = [*services, *product]  # the second halves of both are the product's
    assert _second_half(every, "comms")[:6] == RESTORE  # type: ignore[arg-type]
    aivis = _second_half(every, "aivis")  # type: ignore[arg-type]
    assert aivis[:6] == RESTORE and "seeds" not in aivis
    # the persistent entry, no migrate: no restore of a database -- its
    # volumes from their archives before its first up (part C)
    assert _second_half(every, "storage") == ["volume_restore", "up"]  # type: ignore[arg-type]
    restores = {
        step.compose.entry: step
        for stack in [*services, *product]
        for step in stack.steps
        if isinstance(step, DbRestore)
    }
    assert restores["comms"].foreign is False
    assert restores["aivis"].foreign is True
    assert restores["aivis"].path == dumps / "aivis.dump"
    swaps = [s for stack in every for s in stack.steps if isinstance(s, DbSwap)]
    assert [s.order for s in swaps] == [10, 10, 10]  # comms, payments, aivis
    assert all(s.point_of_no_return for s in swaps)
    # the pair: no --restore, no step of it
    plain, _ = planned(tmp_path / "without", "full")
    plain_stacks = [
        *deferred(plain, machine.SERVICES),
        *deferred(plain, machine.PRODUCT),
    ]
    plain_names = {step.name for stack in plain_stacks for step in stack.steps}
    assert not {"data_up", "db_restore", "db_swap"} & plain_names
    assert "seeds" in _second_half(plain_stacks, "aivis")  # type: ignore[arg-type]


def _ctx(runner: FakeRunner) -> StepContext:
    return StepContext(runner, "install", "test", "x", lambda *_: None, Interrupt())


def test_a_missing_dump_names_the_files_it_expects(tmp_path: Path) -> None:
    """No ``<entry>.dump`` in the directory: ``restore-missing`` names the
    file (and its manifest) -- after the compose is read, to know the entry
    has a database (FIX 2), and before any other command."""
    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    step = DbRestore(cs, path=tmp_path / "dumps" / "blank.dump", manifest=None, order=9)
    with FakeRunner(config_call(cs)) as runner:
        try:
            step.check(_ctx(runner))
        except StepFailed as failed:
            reason = failed.reason
    assert reason == Code(
        "restore-missing",
        {"stack": "blank", "expected": "blank.dump (and blank.json, if the machine's)"},
    )


def test_a_foreign_dump_is_read_by_the_image_of_its_database(tmp_path: Path) -> None:
    """A dump with no manifest: no sha256 to check against; ``pg_restore
    --list`` of the database's image reads it -- one it cannot read is red
    before the restore. The fact says ``foreign``."""
    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    dump = tmp_path / "old-prod" / "blank.dump"
    dump.parent.mkdir()
    dump.write_bytes(b"PGDMP\x00old")
    toc = FakeCall(
        (
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "--pull", "never", "--mount",
            f"type=bind,source={dump},target=/primer/db.dump,readonly",
            "--", IMAGE, "pg_restore", "--list", "/primer/db.dump",
        ),
        lines=lines("1; 2615 2200 SCHEMA - public", "2; 1259 16385 TABLE public t"),
    )  # fmt: skip
    step = DbRestore(cs, path=dump, manifest=None, order=9)
    with FakeRunner(
        config_call(cs), toc, running_call(cs, "postgres", "c-pg")
    ) as runner:
        found = step.check(_ctx(runner))
    assert found.needed and step.foreign


def test_data_up_starts_the_database_alone_and_waits(tmp_path: Path) -> None:
    """The database service alone, healthy: ``up -d --wait --no-deps``; one
    that runs already -- nothing to do; one that does not run after it --
    ``not-up``."""
    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    step = DataUp(cs)
    up = FakeCall(
        tuple(cs.argv("up", "-d", "--wait", "--no-deps", operands=("postgres",)))
    )
    with FakeRunner(config_call(cs), running_call(cs, "postgres")) as runner:
        found = step.check(_ctx(runner))
    assert found.needed and found.data == {"service": "postgres"}
    with FakeRunner(up, running_call(cs, "postgres", "c-pg")) as runner:
        step.act(_ctx(runner), found)
        assert step.verify(_ctx(runner), found).fact == {
            "stack": "blank",
            "service": "postgres",
        }
    with FakeRunner(running_call(cs, "postgres")) as runner:
        try:
            step.verify(_ctx(runner), found)
        except StepFailed as failed:
            assert failed.reason == Code(
                "not-up", {"stack": "blank", "service": "postgres"}
            )
        else:
            raise AssertionError("not-up")
    with FakeRunner(config_call(cs), running_call(cs, "postgres", "c-pg")) as runner:
        assert step.check(_ctx(runner)).needed is False


def _cli(root: Path, argv: list[str]) -> tuple[int, str]:
    err = io.StringIO()
    with FakeRunner() as runner:
        code = cli(argv, root=root / "opt" / "pridem", out=io.StringIO(), err=err,
                   runner=runner, fs_root=root)  # fmt: skip
    return code, err.getvalue()


def test_install_restore_is_refused_on_a_box_that_is_not_clean(tmp_path: Path) -> None:
    """``install --restore``: a path that is no directory, and a box with a
    composition (``state.json``) -- refused before the plan, exit 1, no
    verdict. The pair: a clean box goes on to the plan (it stops later, on
    the passport this box has not -- not on the refusals)."""
    blank_box(tmp_path)
    dumps = tmp_path / "dumps"
    dumps.mkdir()
    code, err = _cli(tmp_path, ["install", "--restore", str(tmp_path / "none")])
    assert code == 1 and "is no directory of dumps" in err, err
    code, err = _cli(tmp_path, ["install", "--restore", str(dumps)])
    assert code == 1 and "the box is not clean" in err, err
    assert not list((tmp_path / "opt" / "pridem" / "history").glob("*.json"))


def test_a_swap_over_a_new_database_crosses_no_data(tmp_path: Path) -> None:
    """``install --restore``: the live database is the one just made, with no
    table -- ``db_swap`` says it crossed no data (``restore/empty``, not
    ``restore/needed``, if the plan stops past it). The pair: a table there --
    data crossed; and ``db restore`` (command) asks nothing of it."""
    from test_verbs_data import SESSIONS_SQL, psql_call

    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    tables = (
        "SELECT count(*) FROM pg_tables "
        "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
    )
    for count, crossed in (("0", False), ("3", True)):
        restore = DbRestore(cs, path=tmp_path / "x.dump", manifest=None, order=9)
        swap = DbSwap(restore, order=10)
        calls = [
            config_call(cs),
            psql_call(cs, SESSIONS_SQL, "0"),
            psql_call(cs, tables, count, database="blank"),
        ]
        with FakeRunner(*calls) as runner:
            swap.check(_ctx(runner))
        assert swap.crossed_data() is crossed, count
    swap = DbSwap(DbRestore(cs, path=tmp_path / "x.dump", manifest=None))
    with FakeRunner(config_call(cs), psql_call(cs, SESSIONS_SQL, "0")) as runner:
        swap.check(
            StepContext(runner, "command", "test", "x", lambda *_: None, Interrupt())
        )
    assert swap.crossed_data() is True


def test_an_entry_with_no_database_url_restores_nothing(tmp_path: Path) -> None:
    """FIX 2 of part A: an entry that migrates but whose app names no
    ``DATABASE_URL`` (a service of the blank) has no database -- in ``install
    --restore`` ``data_up``, ``db_restore`` and ``db_swap`` read the compose,
    do nothing, ask no dump (no ``restore-missing``), and say ``database:
    none``. The pair: ``db restore`` (command) on it is red ``no-database-url``
    as it was."""
    from test_verbs_data import CONFIG

    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    services = dict(CONFIG["services"])  # type: ignore[arg-type]
    services["app"] = {"environment": {"OTHER": "x"}}
    without = {**CONFIG, "services": services}
    missing = tmp_path / "dumps" / "blank.dump"  # no file: its dump is not asked
    restore = DbRestore(cs, path=missing, manifest=None, order=9)
    for step in (DataUp(cs), restore, DbSwap(restore, order=10)):
        with FakeRunner(config_call(cs, without)) as runner:
            found = step.check(_ctx(runner))
            assert found.needed is False, step.name
            assert step.verify(_ctx(runner), found).fact == {
                "stack": "blank",
                "database": "none",
            }, step.name
    from pridem.steps.data import sha256_of

    missing.parent.mkdir()
    missing.write_bytes(b"PGDMP\x00")
    manifest: dict[str, object] = {"sha256": sha256_of(missing)}
    with FakeRunner(config_call(cs, without)) as runner:
        command = StepContext(runner, "command", "test", "x", lambda *_: None)
        try:
            DbRestore(cs, path=missing, manifest=manifest).check(command)  # type: ignore[arg-type]
        except StepFailed as failed:
            assert failed.reason.code == "no-database-url"
        else:
            raise AssertionError("db restore of an entry with no database")


def test_the_final_check_of_a_restore_reads_no_temporary_database(
    tmp_path: Path,
) -> None:
    """FIX 2 of B+C: ``install --restore`` of a machine's dump (its manifest,
    a revision older than the code): ``db_restore`` and ``db_swap`` green,
    then the final check -- it reads neither again (``rechecked``): the
    temporary database is gone (renamed by the swap) and ``migrate`` moves
    the revision beyond the manifest's by design. The strict script has no
    command after the swap's ``verify``: nothing asks ``pridem_restore_new``."""
    from plan_support import ListSink
    from test_verbs_data import (
        NAMES_SQL,
        REVISION_SQL,
        SESSIONS_SQL,
        SWAP_SQL,
        psql_call,
    )
    from test_verbs_data import _a_dump as a_dump

    from pridem.plan import Plan, StackSteps
    from pridem.steps.data import read_manifest
    from pridem.steps.finalize import FinalCheck

    blank_box(tmp_path, name="box-1")
    cs = data_compose(tmp_path)
    path = a_dump(tmp_path)
    manifest = read_manifest(path.with_suffix(".json"))
    assert manifest is not None and manifest.get("alembic_head")  # the machine's
    restore = DbRestore(cs, path=path, manifest=manifest, order=9)
    swap = DbSwap(restore, order=10)
    head = str(manifest["alembic_head"])
    inside = f"/tmp/pridem-restore-{cs.entry}.dump"  # noqa: S108
    tables = (
        "SELECT count(*) FROM pg_tables "
        "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
    )
    calls = [
        config_call(cs),
        running_call(cs, "postgres", "c-pg"),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_new WITH (FORCE)"),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_old WITH (FORCE)"),
        psql_call(cs, 'CREATE DATABASE pridem_restore_new OWNER "blank"'),
        FakeCall(tuple(cs.argv("cp", operands=(str(path), f"postgres:{inside}")))),
        FakeCall(
            tuple(
                cs.argv(
                    "exec",
                    "-T",
                    operands=(
                        "postgres",
                        "pg_restore",
                        "--no-owner",
                        "--no-privileges",
                        "--single-transaction",
                        "--exit-on-error",
                        "-U",
                        "blank",
                        "-d",
                        "pridem_restore_new",
                        inside,
                    ),
                )
            )
        ),  # fmt: skip
        FakeCall(
            tuple(cs.argv("exec", "-T", operands=("postgres", "rm", "-f", inside)))
        ),
        psql_call(cs, REVISION_SQL, head, database="pridem_restore_new"),
        config_call(cs),
        psql_call(cs, SESSIONS_SQL, "0"),
        psql_call(cs, tables, "0", database="blank"),
        psql_call(cs, SWAP_SQL),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_old WITH (FORCE)"),
        psql_call(cs, NAMES_SQL, "blank", "postgres"),
        psql_call(cs, REVISION_SQL, head, database="blank"),
    ]
    with FakeRunner(*calls) as runner:
        outcome = Plan(
            [
                StackSteps("blank", [restore, swap]),
                StackSteps("pridem-finalize", [FinalCheck()], root=True),
            ],
            mode="install",
            role="test",
            runner=runner,
            sink=ListSink(),
        ).run()
    assert outcome.code.name == "OK", outcome.steps
    assert [s.name for s in outcome.steps] == ["db_restore", "db_swap", "final_check"]
    assert outcome.steps[-1].verify == {"verified": 0}
