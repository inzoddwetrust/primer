"""DM-94: ``db restore``, ``db_restore`` and ``backup`` on the edges -- each
row of REVIEW-0002/0003 a test red on ``ca20615``.

R2-S7/R3-S7: the live database was dumped first, in a stack before the
entry's. Changed by the package 21.12 (the owner's law: a loss of data is
better than a safety copy; the dispatcher's word): no dump of the live
database, no way back said -- the first step is the entry's. R2-E13:
``db_restore`` reads that the database runs. R2-E14: ``backup`` refuses a
stack or a compose it cannot read. R2-E15: a dump or a restore that fails
leaves no file in the container and no ``.partial`` on the box; a clean-up
that fails is a line of the journal and never the step's cause.
"""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path

import pytest
from data_support import STACK, blank_box
from plan_support import ListSink
from test_verbs_data import (
    RUN_ID,
    Copying,
    _a_dump,
    _cli,
    _restore_calls,
    _verdict,
    compose,
    config_call,
    dump_calls,
    git_call,
    head_call,
    inside,
    plan,
    psql_call,
    running_call,
)

from pridem.backup import dump_file
from pridem.events import Code
from pridem.plan import Plan, StackSteps
from pridem.runner import CommandFailed, FakeCall, OnLine, Result
from pridem.steps.data import DbDump, DbRestore, backups_dir, manifest_of_dump

# --- R2-S7 / R3-S7: no dump before the restore (package 21.12) ---------------------


def test_db_restore_dumps_no_live_database_first(tmp_path: Path) -> None:
    """The strict script holds the restore's commands alone -- no
    ``pg_dump`` of the live database: green, no step of the stack
    ``pridem-backup``, no backup of the run on the box, no ``insurance`` in
    the fact of ``db_restore``.

    Changed by the package 21.12 (the dispatcher's word): it was
    ``test_a_red_insurance_dump_stops_everything_before_anything_stops`` --
    the dump it stood on is gone."""
    blank_box(tmp_path, name="box-1")
    path = _a_dump(tmp_path)
    cs = compose(tmp_path)
    with Copying(*_restore_calls(cs, path)) as runner:
        code, out, _ = _cli(
            tmp_path, ["db", "restore", STACK, str(path), "--confirm", "box-1"], runner
        )
    verdict = _verdict(out)
    assert code == 0, verdict.steps
    assert [s.stack for s in verdict.steps if s.stack == "pridem-backup"] == []
    assert verdict.steps[0].name == "stop_for_restore"
    restored = {s.name: s.verify for s in verdict.steps}["db_restore"]
    assert restored is not None and "insurance" not in restored
    runs = backups_dir(tmp_path / "opt" / "pridem", verdict.run_id)
    assert not runs.exists()


def test_no_way_back_is_said_before_pg_restore(tmp_path: Path) -> None:
    """``db_restore`` says no dump of the live database -- there is none:
    no line before the first command of the restore.

    Changed by the package 21.12 (the dispatcher's word): it was
    ``test_the_way_back_is_said_before_pg_restore``."""
    blank_box(tmp_path, name="box-1")
    path = _a_dump(tmp_path)
    manifest = manifest_of_dump(path)
    assert manifest is not None
    cs = compose(tmp_path)
    step = DbRestore(cs, path=path, manifest=manifest)
    seen: list[str] = []

    class Watching(Copying):
        def run(
            self,
            argv: Sequence[str],
            *,
            expect: tuple[int, ...] = (0,),
            timeout: float | None,
            cwd: Path | None = None,
            env: Mapping[str, str] | None = None,
            on_line: OnLine,
        ) -> Result:
            seen.append("command: " + " ".join(argv))
            return super().run(
                argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
            )

    from env_support import context

    restore_inside = f"/tmp/pridem-restore-{STACK}.dump"  # noqa: S108
    calls = [
        config_call(cs),
        running_call(cs, "postgres", "c-pg"),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_new WITH (FORCE)"),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_old WITH (FORCE)"),
        psql_call(cs, 'CREATE DATABASE pridem_restore_new OWNER "blank"'),
        FakeCall(tuple(cs.argv("cp", operands=(
            str(path), f"postgres:{restore_inside}")))),
        FakeCall(tuple(cs.argv("exec", "-T", operands=(
            "postgres", "pg_restore", "--no-owner", "--no-privileges",
            "--single-transaction", "--exit-on-error", "-U", "blank",
            "-d", "pridem_restore_new",
            restore_inside,
        )))),
        FakeCall(tuple(cs.argv("exec", "-T", operands=(
            "postgres", "rm", "-f", restore_inside)))),
    ]  # fmt: skip
    with Watching(*calls) as runner:
        ctx = replace(
            context(runner), on_line=lambda stream, line, cut: seen.append(line)
        )
        check = step.check(ctx)
        step.act(ctx, check)
    assert [line for line in seen if "pg_restore" in line]  # the restore ran
    assert not [line for line in seen if "the database before the restore" in line]


# --- R2-E13: the database runs ----------------------------------------------------


def test_a_database_that_does_not_run_is_refused_before_anything_stops(
    tmp_path: Path,
) -> None:
    """``db restore`` on a database that does not run: refused by the first
    step before anything is stopped. ``db_restore`` reads it too, on its own
    step.

    Changed by the package 21.12 (the dispatcher's word): the first step was
    the insurance ``db_dump``; now it is ``stop_for_restore``, whose check
    is ``db_restore``'s."""
    blank_box(tmp_path, name="box-1")
    path = _a_dump(tmp_path)
    cs = compose(tmp_path)
    with Copying(config_call(cs), running_call(cs, "postgres")) as runner:
        code, out, _ = _cli(
            tmp_path, ["db", "restore", STACK, str(path), "--confirm", "box-1"], runner
        )
    verdict = _verdict(out)
    assert code == 1
    assert verdict.steps[0].name == "stop_for_restore"
    assert verdict.steps[0].reason is not None
    assert verdict.steps[0].reason.model_dump() == {
        "code": "stop_for_restore:database-down",
        "stack": STACK,
        "service": "postgres",
    }
    assert [s.status for s in verdict.steps[1:4]] == ["skipped"] * 3
    manifest = manifest_of_dump(path)
    assert manifest is not None
    step = DbRestore(cs, path=path, manifest=manifest)
    with Copying(config_call(cs), running_call(cs, "postgres")) as runner:
        outcome = plan([step], runner)
    assert outcome.steps[0].reason == Code(
        "db_restore:database-down", {"stack": STACK, "service": "postgres"}
    )


# --- R2-E14: backup sees every stack ----------------------------------------------


def test_backup_refuses_a_stack_it_cannot_read(tmp_path: Path) -> None:
    """A ``primer.yaml`` of ``current`` that cannot be read: refused, not a
    green ``dumped: []``. A compose that cannot be read: refused, not ``no
    database``. Nothing runs (the empty script)."""
    blank_box(tmp_path)
    release = (tmp_path / "opt" / STACK / "current").resolve()
    (release / "primer.yaml").write_text("schema: [\n")
    with Copying() as runner:
        code, out, err = _cli(tmp_path, ["backup"], runner)
    assert code == 1 and f"primer.yaml of {STACK} cannot be read" in err, err
    other = tmp_path / "other"
    other.mkdir()
    blank_box(other)
    release = (other / "opt" / STACK / "current").resolve()
    (release / "docker-compose.yml").write_text("services: [\n")
    with Copying() as runner:
        code, out, err = _cli(other, ["backup"], runner)
    assert code == 1 and f"the compose of {STACK} cannot be read" in err, err


# --- R2-E15: a dump that fails leaves nothing -------------------------------------


class Failing(Copying):
    """The strict script, a command of which fails (exit 1) by its words."""

    def __init__(self, *calls: FakeCall, fails: str) -> None:
        super().__init__(*calls)
        self.fails = fails

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float | None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        if self.fails in argv:
            if 1 in expect:
                return Result(tuple(argv), 1)
            raise CommandFailed(tuple(argv), 1, expect, ())
        return super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )


@pytest.mark.parametrize("fails", ["pg_dump", "cp"])
def test_a_dump_that_fails_leaves_no_file_anywhere(tmp_path: Path, fails: str) -> None:
    """``pg_dump`` or ``cp`` fails: ``rm -f`` of the file in the container ran
    (the strict script holds it last), and no ``.partial`` on the box."""
    box = blank_box(tmp_path)
    cs = compose(tmp_path)
    directory = backups_dir(box.root, RUN_ID)
    step = DbDump(cs, directory=directory, run_id=RUN_ID)
    rm = FakeCall(tuple(cs.argv("exec", "-T", operands=("postgres", "rm", "-f",
                                                        inside()))))  # fmt: skip
    calls = [config_call(cs), running_call(cs, "postgres", "c-pg")]
    if fails == "cp":
        calls.append(
            FakeCall(
                tuple(
                    cs.argv(
                        "exec",
                        "-T",
                        operands=(
                            "postgres",
                            "pg_dump",
                            "-U",
                            "blank",
                            "-Fc",
                            "-f",
                            inside(),
                            "blank",
                        ),
                    )
                )
            )  # fmt: skip
        )
    with Failing(*calls, rm, fails=fails) as runner:
        outcome = plan([step], runner)
    assert outcome.steps[0].reason is not None
    assert outcome.steps[0].reason.code == "command-failed"
    assert not (directory / f"{dump_file(STACK)}.partial").exists()
    assert not (directory / dump_file(STACK)).exists()


def test_an_empty_dump_leaves_no_partial(tmp_path: Path) -> None:
    """Changed by DM-186 (REVIEW-0006 B13): a dump with no entry was
    ``dump-empty``, red; it is the dump of an empty database -- named, so no
    ``.partial`` is left either way. The name stays."""
    box = blank_box(tmp_path)
    cs = compose(tmp_path)
    directory = backups_dir(box.root, RUN_ID)
    step = DbDump(cs, directory=directory, run_id=RUN_ID)
    calls = [
        *dump_calls(cs, directory, toc=(";", "; nothing")),
        head_call(cs, None),
        git_call(cs),
    ]
    with Copying(*calls) as runner:
        outcome = plan([step], runner)
    assert outcome.steps[0].status == "ok", outcome.steps
    assert not (directory / f"{dump_file(STACK)}.partial").exists()
    assert (directory / dump_file(STACK)).exists()


def test_a_restore_that_fails_leaves_no_file_in_the_container(tmp_path: Path) -> None:
    blank_box(tmp_path, name="box-1")
    path = _a_dump(tmp_path)
    manifest = manifest_of_dump(path)
    assert manifest is not None
    cs = compose(tmp_path)
    step = DbRestore(cs, path=path, manifest=manifest)
    restore_inside = f"/tmp/pridem-restore-{STACK}.dump"  # noqa: S108
    rm = FakeCall(tuple(cs.argv("exec", "-T", operands=(
        "postgres", "rm", "-f", restore_inside))))  # fmt: skip
    calls = [  # changed by DM-186: the new database is made first, dropped after
        config_call(cs),
        running_call(cs, "postgres", "c-pg"),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_new WITH (FORCE)"),
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_old WITH (FORCE)"),
        psql_call(cs, 'CREATE DATABASE pridem_restore_new OWNER "blank"'),
        FakeCall(
            tuple(cs.argv("cp", operands=(str(path), f"postgres:{restore_inside}")))
        ),
        rm,
        psql_call(cs, "DROP DATABASE IF EXISTS pridem_restore_new"),
    ]
    with Failing(*calls, fails="pg_restore") as runner:
        outcome = plan([step], runner)
    assert outcome.steps[0].reason is not None
    assert outcome.steps[0].reason.code == "command-failed"


class BothFail(Copying):
    """``pg_dump`` fails, and so does ``rm`` in the container after it."""

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float | None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        if "-Fc" in argv or "rm" in argv:
            if 1 in expect:
                return Result(tuple(argv), 1)
            raise CommandFailed(tuple(argv), 1, expect, ())
        return super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )


def test_a_clean_up_that_fails_is_said_and_hides_nothing(tmp_path: Path) -> None:
    """``pg_dump`` fails, then ``rm`` in the container fails too: the step is
    red by ``pg_dump`` -- its own cause -- and the journal has the file left,
    with its path and why."""
    box = blank_box(tmp_path)
    cs = compose(tmp_path)
    directory = backups_dir(box.root, RUN_ID)
    step = DbDump(cs, directory=directory, run_id=RUN_ID)
    sink = ListSink()
    with BothFail(config_call(cs), running_call(cs, "postgres", "c-pg")) as runner:
        outcome = Plan(
            [StackSteps(STACK, [step], root=True)],
            mode="command",
            role="test",
            runner=runner,
            sink=sink,
        ).run()
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "command-failed"
    assert "pg_dump" in str(reason.params["argv"]), reason
    said = f"pridem: {inside()} left in postgres: rm exited 1"
    assert said in [line.line for line in sink.lines()], sink.lines()
