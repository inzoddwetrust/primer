"""The probes of DM-405 (the owner's word 25.12): the database of a persistent
entry is restored from its dump alone.

The volume of the service ``DATABASE_URL`` names is not archived by ``backup``
and, in a backup made before, neither unpacked by ``install --restore`` nor put
in place by ``restore``; the fact of each step names it. A backup that holds
the volume and no dump is red before anything is put back. A migration runs
after every restore, at the code's head too: the roles of a cluster are in no
dump. The commands are written as docker gets them, by literal.

Changed by DM-414, on the dispatcher's word 25.12: ``THROWAWAY`` -- no
``--pull never``: the image is a registry's, by its digest, and a clean server
has to pull it. And the commands of ``volume_restore``: the volumes of the box
are listed before ``create``, and a volume is emptied before its archive --
docker puts the files of an image into it.
"""

import hashlib
import io
import json
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from compose_support import HEAD as CODE_HEAD
from compose_support import LiveApp, alembic_call, live, migrate_call
from data_support import SHA, STACK, blank_box, recorded
from services_support import deferred, planned
from test_probe_DM_22_forms import cs_of, migrate_check, stopping
from test_probe_DM_250 import _headless
from test_restore_install_DM_87 import HEAD as MANIFEST
from test_verbs_data import (
    CONFIG,
    HEAD,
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
    lines,
    plan,
)

from pridem.backup import MANIFEST as MANIFEST_FILE
from pridem.backup import (
    PARTIAL,
    VolumeFile,
    problems,
    read_manifest,
    record,
    seal,
)
from pridem.events import Code, Json, Secrets
from pridem.interrupt import Interrupt
from pridem.plan import StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner, OnLine, Result
from pridem.stacks import names as machine
from pridem.state import Box
from pridem.steps.base import Mode, StepContext, StepFailed
from pridem.steps.compose import ComposeStack
from pridem.steps.data import (
    DbDump,
    DbSwap,
    DumpBeforeMigrate,
    RestoreScope,
    VolumeDump,
    VolumeReplace,
    VolumeRestore,
    backups_dir,
)
from pridem.steps.edge import NGINX_IMAGE
from pridem.steps.migrate import Migrate
from pridem.steps.passport import Fetched
from pridem.verbs import data as data_verbs
from pridem.verbs.base import Context
from pridem.verbs.run import Session

FILES = "blank_files"
THROWAWAY = ("docker", "run", "--rm", "--network", "none")
DUMP_SH = 'tar -cf "/to/$1.tar" -C /from . && find /from -type f | wc -l'
REPLACE_SH = (
    "find /to -mindepth 1 -delete && "
    'tar -xf "/from/$1.tar" -C /to && find /to -type f | wc -l'
)
WHY = "the database was restored in this run"
VOLUMES = pytest.mark.parametrize(
    "database", ["blank_pgdata", "people-db"], ids=["by-project", "by-name"]
)
"""The volume of the database as docker has it: ``<project>_<key>``, and the
``name:`` of the compose file (what ``config`` prints of each, measured)."""


def _box(root: Path, **stage: object) -> ComposeStack:
    """The blank on the box, its entry persistent; ``stage`` -- fields of the
    entry in ``primer.yaml`` besides, ``None`` takes one out."""
    blank_box(root, name="box-1")
    path = root / "opt" / STACK / "releases" / SHA / "primer.yaml"
    primer = yaml.safe_load(path.read_text())
    entry = primer["stacks"][STACK]
    for key, value in {"persistent": True, **stage}.items():
        entry.pop(key, None)
        if value is not None:
            entry[key] = value
    path.write_text(yaml.safe_dump(primer, sort_keys=False))
    return compose(root)


def _config(database: str = "blank_pgdata", *, url: bool = True) -> dict[str, Json]:
    """``config`` of the entry: the database on ``pgdata``, with a bind and an
    anonymous volume beside it, and the app on ``files``; ``url`` -- the app
    names its ``DATABASE_URL``."""
    document: dict[str, Json] = json.loads(json.dumps(CONFIG))
    services = document["services"]
    assert isinstance(services, dict)
    app, postgres = services["app"], services["postgres"]
    assert isinstance(app, dict) and isinstance(postgres, dict)
    app["volumes"] = [{"type": "volume", "source": "files", "target": "/srv"}]
    if not url:
        app["environment"] = {"OTHER": "x"}
    postgres["volumes"] = [
        {"type": "volume", "source": "pgdata", "target": "/var/lib/postgresql/data"},
        {"type": "bind", "source": "/srv/conf", "target": "/conf"},
        {"type": "volume", "target": "/anonymous", "volume": {}},
    ]
    document["volumes"] = {"files": {"name": FILES}, "pgdata": {"name": database}}
    return document


def _ctx(runner: FakeRunner, mode: Mode = "command") -> StepContext:
    return StepContext(runner, mode, "test", "x", lambda *_: None, Interrupt())


def _listed(*volumes: str) -> FakeCall:
    argv = ("docker", "volume", "ls", "-q", "--filter",
            f"label=com.docker.compose.project={STACK}")  # fmt: skip
    return FakeCall(argv, lines=lines(*volumes))


NO_VOLUME = FakeCall(("docker", "volume", "ls", "-q"))
"""A clean box, as ``volume_restore`` asks it before ``create``."""


def _tar_here() -> FakeCall:
    argv = (*THROWAWAY, "--entrypoint", "sh", NGINX_IMAGE, "-c", "command -v tar")
    return FakeCall(argv, lines=lines("/bin/tar"))


def _archive_call(directory: Path, volume: str) -> FakeCall:
    argv = (*THROWAWAY,
            "--mount", f"type=volume,source={volume},target=/from,readonly",
            "--mount", f"type=bind,source={directory / 'volumes'},target=/to",
            "--entrypoint", "sh", NGINX_IMAGE, "-c", DUMP_SH, "sh", volume)  # fmt: skip
    return FakeCall(argv, lines=lines("2"))


def _unpack_call(directory: Path, volume: str, script: str = REPLACE_SH) -> FakeCall:
    argv = (*THROWAWAY,
            "--mount", f"type=volume,source={volume},target=/to",
            "--mount",
            f"type=bind,source={directory / 'volumes'},target=/from,readonly",
            "--entrypoint", "sh", NGINX_IMAGE, "-c", script,
            "sh", volume)  # fmt: skip
    return FakeCall(argv, lines=lines("2"))


class _Tars(Copying):
    """The strict script; the ``tar`` of ``volume_dump`` writes its archive."""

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
        found = super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )
        if DUMP_SH in argv:
            [bind] = [a for a in argv if a.startswith("type=bind,source=")]
            into = bind.removeprefix("type=bind,source=").removesuffix(",target=/to")
            (Path(into) / f"{argv[-1]}.tar").write_bytes(b"archive")
        return found


def _backup(root: Path, *volumes: str, dump: bool = True) -> Path:
    """A backup as the machine made them before DM-405: the dump of the blank
    and the archives of ``volumes``, sealed."""
    directory = backups_dir(root / "opt" / "pridem", RUN_ID)
    (directory / "volumes").mkdir(parents=True)
    if dump:
        _a_dump(root)
    for volume in volumes:
        archive = directory / "volumes" / f"{volume}.tar"
        archive.write_bytes(b"archive")
        item = VolumeFile(
            entry=STACK,
            volume=volume,
            file=f"volumes/{volume}.tar",
            sha256=hashlib.sha256(b"archive").hexdigest(),
            bytes=7,
            files=2,
        )
        record(directory, item)
    seal(directory, MANIFEST)
    return directory


# --- 1: backup ------------------------------------------------------------------


@VOLUMES
def test_probe_DM_405_a_backup_leaves_the_database_volume_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, database: str
) -> None:
    """The dump and the archive of the files are in the backup, the volume of
    the database is not, and the fact names it. The pairs: the database's the
    one volume -- the dump alone, no ``tar`` asked for; a database the plan
    does not dump -- ``no-dump``, before a volume is looked at; ``backup``
    itself tells the step that the dump is taken.

    Changed by DM-423, on the dispatcher's word 26.12: where the database's is
    the one volume of the box, ``config`` declares it alone -- a volume declared
    and not on the box is ``volumes-missing`` now."""
    cs = _box(tmp_path)
    directory = backups_dir(tmp_path / "opt" / "pridem", RUN_ID)
    dumping = [*dump_calls(cs, directory), head_call(cs), git_call(cs)]
    config = config_call(cs, _config(database))
    script = [
        *dumping,
        config,
        _listed(FILES, database),
        _tar_here(),
        _archive_call(directory, FILES),
    ]
    steps = [
        DbDump(cs, directory=directory, run_id=RUN_ID),
        VolumeDump(cs, directory=directory, dumped=True),
    ]
    with _Tars(*script) as runner:
        outcome = plan(list(steps), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert recorded(directory, STACK)["file"] == "db-blank.dump"
    held = json.loads((directory / PARTIAL).read_text())["volumes"]
    assert [item["volume"] for item in held] == [FILES]
    assert [p.name for p in (directory / "volumes").iterdir()] == [f"{FILES}.tar"]
    fact = outcome.steps[1].verify
    assert fact == {"stack": STACK, "volumes": held, "database_volumes": [database]}

    alone = VolumeDump(cs, directory=directory, dumped=True)
    single = _config(database)
    single["volumes"] = {"pgdata": {"name": database}}
    services = single["services"]
    assert isinstance(services, dict) and isinstance(services["app"], dict)
    del services["app"]["volumes"]
    with FakeRunner(config_call(cs, single), _listed(database)) as runner:
        found = alone.check(_ctx(runner))
        assert found.needed is False
        assert alone.verify(_ctx(runner), found).fact == {
            "stack": STACK,
            "volumes": [],
            "database_volumes": [database],
        }

    with FakeRunner(config) as runner, pytest.raises(StepFailed) as failed:
        VolumeDump(cs, directory=directory).check(_ctx(runner))
    assert failed.value.reason == Code("no-dump", {"stack": STACK})

    given = _plan_of_backup(tmp_path, monkeypatch)
    [archiving] = [step for step in given if isinstance(step, VolumeDump)]
    assert archiving.dumped is True


def _plan_of_backup(root: Path, monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """The steps ``backup`` runs, as the verb makes them."""
    made: list[object] = []

    def capture(ctx: object, **given: object) -> int:
        session = Session(Box(root / "opt" / "pridem"), "r1", Fetched(), Secrets(()))
        stacks = given["make"](session).stacks  # type: ignore[operator]
        made.extend(step for stack in stacks for step in stack.steps)
        return 0

    monkeypatch.setattr(data_verbs, "run_plan_verb", capture)
    ctx = Context(root / "opt" / "pridem", io.StringIO(), io.StringIO(), fs_root=root)
    assert data_verbs._backup(data_verbs.BackupArgs(), ctx) == 0
    return made


# --- 2: install --restore ----------------------------------------------------------


@VOLUMES
def test_probe_DM_405_an_old_backup_restores_from_its_dump(
    tmp_path: Path, database: str
) -> None:
    """A backup with the archive of the database's volume: ``volume_restore``
    unpacks the files alone and names the other. The pairs: no archive but the
    database's -- nothing is made; that archive damaged -- the backup is not
    whole: ``archive-drift`` before any command."""
    cs = _box(tmp_path)
    directory = _backup(tmp_path, FILES, database)
    config = config_call(cs, _config(database))
    create = FakeCall(tuple(cs.argv("create")))
    unpack = _unpack_call(directory, FILES)
    script = [config, _tar_here(), NO_VOLUME, create, unpack]
    step = VolumeRestore(cs, directory=directory)
    with FakeRunner(*script) as runner:
        ctx = _ctx(runner, "install")
        found = step.check(ctx)
        step.act(ctx, found)
        fact = step.verify(ctx, found).fact
    assert fact == {
        "stack": STACK,
        "volumes": [{"volume": FILES, "files": 2}],
        "database_volumes": [database],
    }

    other = _box(tmp_path / "alone")
    alone = VolumeRestore(other, directory=_backup(tmp_path / "alone", database))
    with FakeRunner(config_call(other, _config(database))) as runner:
        found = alone.check(_ctx(runner, "install"))
        assert found.needed is False
        fact = alone.verify(_ctx(runner, "install"), found).fact
    assert fact == {"stack": STACK, "volumes": [], "database_volumes": [database]}

    (directory / "volumes" / f"{database}.tar").write_bytes(b"other")
    with FakeRunner() as runner, pytest.raises(StepFailed) as failed:
        VolumeRestore(cs, directory=directory).check(_ctx(runner, "install"))
    assert failed.value.reason.code == "archive-drift"


# --- 3: restore on a live server -----------------------------------------------------


@VOLUMES
def test_probe_DM_405_a_live_restore_leaves_the_database_volume(
    tmp_path: Path, database: str
) -> None:
    """``restore`` of such a backup, the whole run: the database from its dump,
    then the files in place of theirs; no command names the volume of the
    database (the strict script), and the fact does. The pair: no archive but
    the database's -- the entry is not stopped for its volumes."""
    cs = _box(tmp_path)
    directory = _backup(tmp_path, FILES, database)
    config = config_call(cs, _config(database))
    script = [
        *_restore_calls(cs, directory / "db-blank.dump"),
        config,
        _tar_here(),
        FakeCall(tuple(cs.argv("stop"))),
        _unpack_call(directory, FILES, REPLACE_SH),
        FakeCall(tuple(cs.argv("start"))),
    ]
    with Copying(*script) as runner:
        argv = ["restore", str(directory), "--confirm", "box-1"]
        code, out, _ = _cli(tmp_path, argv, runner)
    verdict = _verdict(out)
    assert code == 0, verdict.steps
    facts = {step.name: step.verify for step in verdict.steps}
    assert facts["volume_replace"] == {
        "stack": STACK,
        "volumes": [{"volume": FILES, "files": 2}],
        "database_volumes": [database],
    }

    other = _box(tmp_path / "alone")
    alone = VolumeReplace(other, directory=_backup(tmp_path / "alone", database))
    with FakeRunner(config_call(other, _config(database))) as runner:
        found = alone.check(_ctx(runner))
        assert found.needed is False
        fact = alone.verify(_ctx(runner), found).fact
    assert fact == {"stack": STACK, "volumes": [], "database_volumes": [database]}


# --- 4: an entry without a database ---------------------------------------------------


@pytest.mark.parametrize("app", [True, False], ids=["no-url", "no-app"])
def test_probe_DM_405_an_entry_without_a_database_is_as_before(
    tmp_path: Path, app: bool
) -> None:
    """An app that names no ``DATABASE_URL``, and an entry with no app -- a
    restore does not read its compose: every volume is archived, unpacked and
    put in place, and no fact names a volume left out.

    Changed by DM-423, on the dispatcher's word 26.12: ``volume_dump`` reads
    ``config`` of an entry with no app too -- the volumes it declares are held
    against docker's; ``volume_restore``, ``volume_replace`` and
    ``restore_scope`` read none of it, as before."""
    gone = {"app": None, "frontend": None, "migrate": None, "test": None, "seeds": None}
    cs = _box(tmp_path, **({} if app else gone))
    read = [config_call(cs, _config(url=False))] if app else []
    both = [FILES, "blank_pgdata"]
    directory = _backup(tmp_path, *both, dump=False)

    made = tmp_path / "made"
    dumping = [_archive_call(made, volume) for volume in sorted(both)]
    dump = VolumeDump(cs, directory=made)
    declared = config_call(cs, _config(url=False))
    with _Tars(declared, _listed(*both), _tar_here(), *dumping) as runner:
        found = dump.check(_ctx(runner))
        dump.act(_ctx(runner), found)
        fact = dump.verify(_ctx(runner), found).fact
    assert [item["volume"] for item in fact["volumes"]] == sorted(both)  # type: ignore[index, union-attr, call-overload]
    assert "database_volumes" not in fact

    create = FakeCall(tuple(cs.argv("create")))
    stop, start = (FakeCall(tuple(cs.argv(verb))) for verb in ("stop", "start"))
    unpacked = [_unpack_call(directory, volume) for volume in both]
    replaced = [_unpack_call(directory, volume, REPLACE_SH) for volume in both]
    whole = [{"volume": volume, "files": 2} for volume in both]
    restore = VolumeRestore(cs, directory=directory)
    with FakeRunner(*read, _tar_here(), NO_VOLUME, create, *unpacked) as runner:
        ctx = _ctx(runner, "install")
        found = restore.check(ctx)
        restore.act(ctx, found)
        assert restore.verify(ctx, found).fact == {"stack": STACK, "volumes": whole}
    replace = VolumeReplace(cs, directory=directory)
    with FakeRunner(*read, _tar_here(), stop, *replaced, start) as runner:
        found = replace.check(_ctx(runner))
        replace.act(_ctx(runner), found)
        fact = replace.verify(_ctx(runner), found).fact
    assert fact == {"stack": STACK, "volumes": whole}
    # the backup has no dump of the entry, and needs none
    scope = RestoreScope(directory, {STACK: cs})
    with FakeRunner(*read) as runner:
        assert scope.check(_ctx(runner)).data == {"entries": [STACK]}


# --- 5: the archive without the dump --------------------------------------------------


@VOLUMES
def test_probe_DM_405_an_archive_without_its_dump_is_red_first(
    tmp_path: Path, database: str
) -> None:
    """The volume of the database in the backup and no dump of it: ``restore``
    is red in ``restore_scope`` with the entry and the file it wants, nothing
    stopped -- the script holds one reading of the compose. ``install
    --restore`` asks the same step after every build and before the first
    step that puts anything back. The pairs: the dump there, or an archive of
    another volume alone -- green; an entry the box does not install -- passed
    over by ``install``, refused by ``restore``."""
    cs = _box(tmp_path)
    directory = _backup(tmp_path, FILES, database, dump=False)
    config = config_call(cs, _config(database))
    with FakeRunner(config) as runner:
        argv = ["restore", str(directory), "--confirm", "box-1"]
        code, out, _ = _cli(tmp_path, argv, runner)
    verdict = _verdict(out)
    assert code == 1
    [scope] = [step for step in verdict.steps if step.name == "restore_scope"]
    expected = {"stack": STACK, "expected": "db-blank.dump"}
    assert scope.reason is not None and scope.reason.model_dump() == {
        "code": "restore_scope:restore-missing",
        **expected,
    }
    ran = {step.name for step in verdict.steps if step.status != "skipped"}
    assert ran == {"restore_scope", "start_stopped"}
    with FakeRunner(config) as runner, pytest.raises(StepFailed) as failed:
        RestoreScope(directory, {STACK: cs}).check(_ctx(runner, "install"))
    assert failed.value.reason == Code("restore-missing", expected)

    for name, held in (("whole", (FILES, database)), ("files", (FILES,))):
        other = _box(tmp_path / name)
        given = _backup(tmp_path / name, *held, dump=name == "whole")
        read = [config_call(other, _config(database))] if name == "files" else []
        with FakeRunner(*read) as runner:
            step = RestoreScope(given, {STACK: other})
            assert step.check(_ctx(runner)).data == {"entries": [STACK]}
    with FakeRunner() as runner:
        scope_step = RestoreScope(directory, {})
        found = scope_step.check(_ctx(runner, "install"))
        assert found.data == {"entries": []}
        with pytest.raises(StepFailed) as failed:
            scope_step.check(_ctx(runner))
    assert failed.value.reason == Code("entry-absent", {"entries": [STACK]})


def _install(tmp: Path, patch: object = None) -> list[StackSteps]:
    """The product's stacks of ``install --restore`` of the example product, by
    the order they run in; the services' second halves are among them."""
    dumps = tmp / "dumps"
    dumps.mkdir(parents=True)
    seal(dumps, MANIFEST)
    made, _ = planned(tmp / "plan", "full", restore=dumps, product_patch=patch)  # type: ignore[arg-type]
    deferred(made, machine.SERVICES)
    return deferred(made, machine.PRODUCT)


def _names(stack: StackSteps) -> list[str]:
    return [step.name for step in sorted(stack.steps, key=lambda step: step.order)]


def test_probe_DM_405_the_backup_is_read_between_the_builds_and_the_restore(
    tmp_path: Path,
) -> None:
    """The plan of ``install --restore``: ``restore_scope`` once, over every
    entry of the services and the product, past the last ``build`` and before
    the first step that puts a volume or a database back. The pair: an
    ``install`` has no such step."""
    stacks = _install(tmp_path)
    [at] = [i for i, stack in enumerate(stacks) if stack.name == machine.RESTORE]
    [scope] = stacks[at].steps
    assert isinstance(scope, RestoreScope)
    assert set(scope.entries) == {"comms", "payments", "aivis", "storage"}
    assert all(compose.staged for compose in scope.entries.values())
    before = [name for stack in stacks[:at] for name in _names(stack)]
    after = [name for stack in stacks[at + 1 :] for name in _names(stack)]
    back = {"volume_restore", "data_up", "db_restore", "db_swap"}
    assert "build" in before and not back & set(before)
    assert "build" not in after and back <= set(after)
    plain, _ = planned(tmp_path / "plain", "full")
    deferred(plain, machine.SERVICES)
    names = [stack.name for stack in deferred(plain, machine.PRODUCT)]
    assert machine.RESTORE not in names


# --- the migration after a restore ----------------------------------------------------


@pytest.mark.parametrize("command", ["db restore", "restore"])
def test_probe_DM_405_a_restored_database_is_migrated_at_its_head(
    tmp_path: Path, command: str
) -> None:
    """``db restore`` and ``restore`` of a dump at the code's head: past the
    swap the migration runs all the same (the script holds it), and its fact
    says why."""
    blank_box(tmp_path, name="box-1")
    path = _a_dump(tmp_path)
    given = {"db restore": ["db", "restore", STACK, str(path)]}
    argv = given.get(command, ["restore", str(path.parent)])
    with Copying(*_restore_calls(compose(tmp_path), path)) as runner:
        code, out, _ = _cli(tmp_path, [*argv, "--confirm", "box-1"], runner)
    verdict = _verdict(out)
    assert code == 0, verdict.steps
    facts = {step.name: step.verify for step in verdict.steps}
    assert facts["db_migrate"] == {"stack": STACK, "alembic_head": HEAD, "why": WHY}


@pytest.fixture
def app() -> Iterator[LiveApp]:
    yield from live()


@pytest.mark.parametrize("swapped", [True, False], ids=["restored", "not-restored"])
def test_probe_DM_405_install_restore_migrates_at_the_head(
    tmp_path: Path, app: LiveApp, swapped: bool
) -> None:
    """``migrate`` of ``install --restore`` on a database at the image's head:
    it runs when the swap of its entry acted, its fact says why, and nothing
    is dumped before it -- the dump is what was restored. The pair: the swap
    did not act (an entry with no database) -- nothing to do, as in every
    update (DM-250)."""
    _headless(app)
    stack = stopping(app.port, "worker")
    cs = cs_of(stack, tmp_path)
    migrate = Migrate(
        stack,
        STACK,
        release=cs.release,
        ref=cs.ref,
        commit=cs.commit,
        root=tmp_path,
        restored=SimpleNamespace(acted=swapped),
    )
    dump = DumpBeforeMigrate(
        migrate, cs, box_root=tmp_path / "home", run_id=RUN_ID, sealed=dict
    )
    at_head = alembic_call(cs, "current", f"{CODE_HEAD} (head)", deps=True)
    acting = [migrate_call(cs)] if swapped else []
    with FakeRunner(*migrate_check(cs), at_head, *acting, at_head) as runner:
        ctx = _ctx(runner, "install")
        dumping = dump.check(ctx)
        found = migrate.check(ctx)
        if found.needed:
            migrate.act(ctx, found)
        fact = migrate.verify(ctx, found).fact
    assert found.needed is swapped and dumping.needed is False
    assert dumping.data == {"why": WHY if swapped else "no migration"}
    expected: dict[str, Json] = {"alembic_head": CODE_HEAD, "acted": swapped}
    assert fact == ({**expected, "attempts": 1, "why": WHY} if swapped else expected)


def test_probe_DM_405_every_migration_knows_the_restore_before_it(
    tmp_path: Path,
) -> None:
    """The plan: each ``migrate`` of ``install --restore`` -- of a service, of
    the product -- is given the swap of its own entry. The pair: an
    ``install`` gives none."""
    found: dict[str, object] = {}
    for stack in _install(tmp_path / "a"):
        for step in stack.steps:
            if isinstance(step, Migrate):
                [swap] = [s for s in stack.steps if isinstance(s, DbSwap)]
                assert step.restored is swap
                found[stack.name] = step
    assert set(found) == {"comms", "payments", "aivis"}
    plain, _ = planned(tmp_path / "plain", "full")
    deferred(plain, machine.SERVICES)
    every = [s for x in deferred(plain, machine.PRODUCT) for s in x.steps]
    assert [s.restored for s in every if isinstance(s, Migrate)] == [None] * 3


# --- a database with no migrations --------------------------------------------------


def test_probe_DM_405_a_database_without_migrate_is_restored(tmp_path: Path) -> None:
    """``install --restore`` of a persistent entry with an app and no
    ``migrate``: its dump is restored -- its volume is not put back any more.
    The pairs: the entry not persistent -- as it was, no step of a restore; an
    entry with no app -- its volumes alone."""

    def patch(persistent: bool) -> object:
        def given(data: dict[str, object]) -> None:
            stacks = data["stacks"]
            assert isinstance(stacks, dict)
            entry = stacks["aivis"]
            entry.pop("migrate")
            entry.pop("stop_for_migrate", None)
            entry["persistent"] = persistent

        return given

    ladders: dict[bool, dict[str, list[str]]] = {}
    for persistent in (True, False):
        stacks = _install(tmp_path / str(persistent), patch(persistent))
        ladders[persistent] = {stack.name: _names(stack) for stack in stacks}
    kept = ["volume_restore", "data_up", "db_restore", "db_swap"]
    assert ladders[True]["aivis"][:4] == kept
    assert "migrate" not in ladders[True]["aivis"]
    assert not set(kept) & set(ladders[False]["aivis"])
    assert ladders[True]["storage"] == ["volume_restore", "up"]


def test_the_backups_of_the_probes_are_whole(tmp_path: Path) -> None:
    """The backup the probes stand on is one of the machine's: its manifest
    reads, its files are what it says."""
    _box(tmp_path)
    directory = _backup(tmp_path, FILES, "blank_pgdata")
    assert (directory / MANIFEST_FILE).is_file()
    assert problems(directory, read_manifest(directory)) == []
