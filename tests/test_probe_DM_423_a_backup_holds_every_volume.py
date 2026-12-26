"""The probes of DM-423 (the owner's word 26.12): a backup without a volume the
compose of a persistent entry declares is red.

``backup`` runs whole, by its command line, against a docker of the test
(``Docker``): its volumes, the compose project each is labelled with, what
``config`` prints of an entry. The commands about volumes are written as docker
gets them, by literal; one the test does not know is a failure.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import yaml
from compose_support import current_lines
from data_support import STACK
from test_probe_DM_228 import _a_backup
from test_probe_DM_228 import _verdict as _history
from test_probe_DM_405_database_volume import (
    DUMP_SH,
    NO_VOLUME,
    THROWAWAY,
    _box,
    _ctx,
    _tar_here,
    _unpack_call,
)
from test_verbs_data import (
    HEAD,
    TOC,
    _cli,
    _service,
    _verdict,
    compose,
    config_call,
    lines,
)

from pridem.backup import BackupManifest, Given, read_manifest, write_given
from pridem.events import Json
from pridem.report.codes import ExitCode
from pridem.report.schema import Verdict
from pridem.runner import (
    CommandFailed,
    FakeCall,
    FakeRunner,
    OnLine,
    Result,
    Stream,
)
from pridem.steps.data import VolumeRestore
from pridem.steps.edge import NGINX_IMAGE
from pridem.steps.passport import PASSPORT_COPY

FILES, PHOTOS, DATABASE = "blank_files", "blank_photos", "blank_pgdata"
SERVICE, LETTERS = "comms", "comms_letters"
BY_LABEL = ("docker", "volume", "ls", "-q", "--filter")
EVERY = ("docker", "volume", "ls", "-q")
URL = "postgresql://u:pw@db:5432/x"


def _document(
    *app: str, database: str | None = DATABASE, project: str = STACK
) -> dict[str, Json]:
    """``config`` of an entry whose app mounts ``app`` and whose database is on
    ``database``; ``None`` -- it has none. The top level names what is mounted,
    as compose prints it (measured, v5.8.1)."""

    def mounts(names: Sequence[str]) -> list[Json]:
        found: list[Json] = [
            {"type": "volume", "source": n.removeprefix(f"{project}_"), "target": "/v"}
            for n in names
        ]
        return [*found, {"type": "volume", "target": "/anonymous", "volume": {}}]

    environment: dict[str, Json] = {} if database is None else {"DATABASE_URL": URL}
    services: dict[str, Json] = {
        "app": {"image": "a", "environment": environment, "volumes": mounts(app)}
    }
    named = list(app)
    if database is not None:
        services["db"] = {"image": "postgres:18", "volumes": mounts([database])}
        named.append(database)
    top: dict[str, Json] = {n.removeprefix(f"{project}_"): {"name": n} for n in named}
    found: dict[str, Json] = {"name": project, "services": services}
    return {**found, "volumes": top} if top else found


@dataclass
class Docker:
    """The docker of the box, and its git (see the module)."""

    volumes: dict[str, str | None]
    """A volume -> the project of its label; ``None`` -- it has no label."""
    configs: dict[str, dict[str, Json]]
    asked: int = 0
    """How many times it was asked for the volumes of a project."""
    calls: list[tuple[str, ...]] = field(default_factory=list)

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
        command = tuple(argv)
        self.calls.append(command)
        for line in self._answer(command):
            on_line(Stream.STDOUT, line, False)
        if 0 not in expect:
            raise CommandFailed(command, 0, expect, ())
        return Result(command, 0)

    def _answer(self, argv: tuple[str, ...]) -> list[str]:
        if argv[:5] == BY_LABEL:
            [label] = argv[5:]
            project = label.removeprefix("label=com.docker.compose.project=")
            self.asked += 1
            return [name for name, of in self.volumes.items() if of == project]
        if argv == EVERY:
            return list(self.volumes)
        if argv[:2] == ("docker", "compose"):
            return self._compose(argv[3], argv)
        if argv[:5] == THROWAWAY and "command -v tar" in argv:
            return ["/bin/tar"]
        if argv[:5] == THROWAWAY and DUMP_SH in argv:
            volume = argv[-1]
            assert f"type=volume,source={volume},target=/from,readonly" in argv
            assert NGINX_IMAGE in argv
            assert volume in self.volumes, f"docker would make {volume} anew"
            [into] = [a for a in argv if a.startswith("type=bind,source=")]
            path = into.removeprefix("type=bind,source=").removesuffix(",target=/to")
            (Path(path) / f"{volume}.tar").write_bytes(volume.encode())
            return ["2"]
        if argv[:3] == ("docker", "run", "--rm") and "pg_restore" in argv:
            return list(TOC)
        if argv[0] == "git" and argv[-2:] == ("rev-parse", "HEAD"):
            return ["0e82be562d186afc933b8779d91dddcae4278cea"]
        raise AssertionError(f"a command the test does not know: {argv}")

    def _compose(self, project: str, argv: tuple[str, ...]) -> list[str]:
        if argv[-3:] == ("config", "--format", "json"):
            return [json.dumps(self.configs[project])]
        if "ps" in argv:
            return ["c-db"]
        if "cp" in argv:
            Path(argv[-1]).write_bytes(b"PGDMP\x00dump")
            return []
        if "alembic" in argv:
            return list(current_lines(f"{HEAD} (head)"))
        if "exec" in argv:
            return []
        raise AssertionError(f"a command the test does not know: {argv}")

    def dumped(self) -> list[str]:
        """The projects whose database ``pg_dump`` was asked of."""
        return [argv[3] for argv in self.calls if "pg_dump" in argv]


@dataclass
class Server:
    root: Path

    @property
    def home(self) -> Path:
        return self.root / "opt" / "pridem"

    def copies(self) -> dict[str, bytes]:
        """Every file of ``backups/``, by its path."""
        home = self.home / "backups"
        files = [path for path in home.rglob("*") if path.is_file()]
        return {str(path.relative_to(home)): path.read_bytes() for path in files}

    def backup(self, docker: Docker) -> tuple[int, Verdict]:
        runner: object = docker
        code, out, err = _cli(self.root, ["backup"], runner)  # type: ignore[arg-type]
        assert out, err
        return code, _verdict(out)

    def made(self, verdict: Verdict) -> BackupManifest:
        return read_manifest(self.home / "backups" / verdict.run_id)


GIVEN = ("2026-12-01T03:00:00Z-aaaa", "2026-12-02T03:00:00Z-bbbb")
WAITS = "2026-12-03T03:00:00Z-cccc"


@pytest.fixture
def server(tmp_path: Path) -> Server:
    """A box with three backups: two given to the Panel -- the older is what
    ``backup_prune`` removes once it is reached -- and one that is not."""
    _box(tmp_path)
    found = Server(tmp_path)
    for run in (*GIVEN, WAITS):
        _a_backup(found.home / "backups" / run, run)
        _history(found.home, run)
    write_given(found.home, Given(given=list(GIVEN)))
    return found


def _red(
    server: Server, docker: Docker, *missing: str, step: str = "backup_volumes"
) -> Verdict:
    """``backup`` is red with ``missing`` named, there is no new backup and
    those before it are as they were."""
    before = server.copies()
    code, verdict = server.backup(docker)
    assert (code, verdict.result) == (ExitCode.FAILED, "red")
    [failed] = [s for s in verdict.steps if s.status == "failed"]
    assert failed.reason is not None and failed.name == step
    assert failed.reason.model_dump() == {
        "code": f"{step}:volumes-missing",
        "volumes": list(missing),
    }
    after = server.copies()
    assert {path: after.get(path) for path in before} == before
    assert not (server.home / "backups" / verdict.run_id / "manifest.json").exists()
    if step == "backup_volumes":  # before the first dump: nothing is left
        assert after == before and docker.dumped() == []
    return verdict


def _persistent_service(root: Path) -> None:
    """A service with a database and volumes of its own beside the blank; the
    box's ladder has it first."""
    _service(root, SERVICE, with_database=True)
    path = root / "opt" / SERVICE / "releases" / "v1.0.0" / "primer.yaml"
    primer = yaml.safe_load(path.read_text())
    primer["stacks"][SERVICE]["persistent"] = True
    path.write_text(yaml.safe_dump(primer, sort_keys=False))


def test_probe_DM_423_an_empty_answer_is_no_backup(server: Server) -> None:
    """``config`` declares volumes, docker lists none: red before the first
    dump, every volume but the database's named; no new directory, the backups
    before it whole. No check of the passport turns it off. The pair: the same
    box with its volumes -- green, sealed, and the older backup given is
    removed: what the red run did not come to."""
    declared = {STACK: _document(FILES, PHOTOS)}
    names = (f"{STACK}: {FILES}", f"{STACK}: {PHOTOS}")
    _red(server, Docker({}, declared), *names)
    copy = server.root / PASSPORT_COPY
    passport = yaml.safe_load(copy.read_text())
    passport["policies"]["checks"] = {"backup_integrity": "off"}
    copy.write_text(yaml.safe_dump(passport, sort_keys=False))
    _red(server, Docker({}, declared), *names)

    whole = Docker({FILES: STACK, PHOTOS: STACK, DATABASE: STACK}, declared)
    code, verdict = server.backup(whole)
    assert code == ExitCode.OK, verdict.steps
    held = server.made(verdict)
    assert [v.volume for v in held.volumes] == [FILES, PHOTOS]
    assert not (server.home / "backups" / GIVEN[0]).exists()
    assert (server.home / "backups" / WAITS).is_dir()


def test_probe_DM_423_one_volume_gone_is_named(server: Server) -> None:
    """One of several is gone: it alone is named, with its entry. Two entries:
    the volume of the last one is missed before the first one's dump; one of
    each -- both named. And docker's list is held where the archives are made
    too: whole for the first step and empty for the second, it is red there --
    a dump and no manifest."""
    declared = {STACK: _document(FILES, PHOTOS)}
    left = {FILES: STACK, DATABASE: STACK}
    _red(server, Docker(dict(left), declared), f"{STACK}: {PHOTOS}")

    _persistent_service(server.root)
    declared[SERVICE] = _document(
        LETTERS, database=f"{SERVICE}_pgdata", project=SERVICE
    )
    theirs = {LETTERS: SERVICE, f"{SERVICE}_pgdata": SERVICE}
    _red(server, Docker({**left, **theirs}, declared), f"{STACK}: {PHOTOS}")
    names = (f"{SERVICE}: {LETTERS}", f"{STACK}: {PHOTOS}")
    _red(server, Docker(dict(left), declared), *names)

    class Forgetful(Docker):
        """It forgets the volumes of the last entry after the first step."""

        def _answer(self, argv: tuple[str, ...]) -> list[str]:
            if self.asked >= 2 and argv in (EVERY, (*BY_LABEL, OF_STACK)):
                return []
            return super()._answer(argv)

    every: dict[str, str | None] = {**left, PHOTOS: STACK, **theirs}
    names = (f"{STACK}: {FILES}", f"{STACK}: {PHOTOS}")
    _red(server, Forgetful(every, declared), *names, step="volume_dump")


OF_STACK = f"label=com.docker.compose.project={STACK}"


def test_probe_DM_423_the_database_alone_is_green(server: Server) -> None:
    """The database's is the one volume declared: green, whether docker lists
    it or not -- the dump is the database, its volume is never archived."""
    declared = {STACK: _document()}
    for volumes in ({DATABASE: STACK}, {}):
        docker = Docker(dict[str, str | None](volumes), declared)
        code, verdict = server.backup(docker)
        assert code == ExitCode.OK, verdict.steps
        held = server.made(verdict)
        assert [d.entry for d in held.databases] == [STACK] and held.volumes == []
        assert EVERY not in docker.calls


def test_probe_DM_423_no_volumes_is_green(server: Server, tmp_path: Path) -> None:
    """An entry with no volume at all -- no top-level ``volumes`` in ``config``
    -- is green. The pair: an entry with no app declares its volumes all the
    same, and one gone is red."""
    docker = Docker({}, {STACK: _document(database=None)})
    path = compose(tmp_path).release / "primer.yaml"
    primer = yaml.safe_load(path.read_text())
    source = compose(tmp_path).compose_file
    source.write_text(re.sub(r"DATABASE_URL", "OTHER_URL", source.read_text()))
    code, verdict = server.backup(docker)
    assert code == ExitCode.OK, verdict.steps
    held = server.made(verdict)
    assert (held.databases, held.volumes) == ([], [])

    for key in ("app", "frontend", "migrate", "test", "seeds"):
        primer["stacks"][STACK].pop(key, None)
    path.write_text(yaml.safe_dump(primer, sort_keys=False))
    declared = {STACK: _document(FILES, PHOTOS, database=None)}
    _red(server, Docker({FILES: STACK}, declared), f"{STACK}: {PHOTOS}")


def test_probe_DM_423_a_volume_no_longer_declared_is_archived(server: Server) -> None:
    """A volume of the project ``config`` no longer names is archived, as
    before, and is no shortage. A volume declared and made without compose's
    label is archived by its exact name; one of another name without a label
    is nobody's."""
    volumes = {FILES: STACK, "blank_old": STACK, DATABASE: STACK}
    docker = Docker(dict[str, str | None](volumes), {STACK: _document(FILES)})
    code, verdict = server.backup(docker)
    assert code == ExitCode.OK, verdict.steps
    assert [v.volume for v in server.made(verdict).volumes] == [FILES, "blank_old"]
    assert EVERY not in docker.calls  # asked for only when one is missed

    bare = {PHOTOS: None, FILES: STACK, "blank_other": None, DATABASE: STACK}
    docker = Docker(bare, {STACK: _document(FILES, PHOTOS)})
    code, verdict = server.backup(docker)
    assert code == ExitCode.OK, verdict.steps
    assert [v.volume for v in server.made(verdict).volumes] == [FILES, PHOTOS]
    [ahead] = [s.verify for s in verdict.steps if s.name == "backup_volumes"]
    assert ahead == {"volumes": [f"{STACK}: {FILES}", f"{STACK}: {PHOTOS}"]}


def test_probe_DM_423_a_whole_backup_is_as_it_was(server: Server) -> None:
    """A backup of a whole box: its manifest, its files, the steps after the
    new first one, and ``volume_restore`` out of it. A box with no persistent
    entry has no such step."""
    declared = {STACK: _document(FILES)}
    docker = Docker({FILES: STACK, DATABASE: STACK}, declared)
    code, verdict = server.backup(docker)
    assert code == ExitCode.OK, verdict.steps
    assert [(s.stack, s.name) for s in verdict.steps] == [
        ("pridem-backup-volumes", "backup_volumes"),
        (STACK, "db_dump"),
        (STACK, "volume_dump"),
        ("pridem-backup", "backup_scope"),
        ("pridem-backup", "backup_seal"),
        ("pridem-backup", "backup_prune"),
    ]
    held = server.made(verdict)
    assert [d.file for d in held.databases] == [f"db-{STACK}.dump"]
    assert [(v.entry, v.file) for v in held.volumes] == [
        (STACK, f"volumes/{FILES}.tar")
    ]
    assert verdict.steps[2].verify == {
        "stack": STACK,
        "volumes": [v.model_dump(mode="json") for v in held.volumes],
        "database_volumes": [DATABASE],
    }
    directory = server.home / "backups" / verdict.run_id
    assert sorted(p.name for p in directory.iterdir()) == [
        f"db-{STACK}.dump", "manifest.json", "volumes",
    ]  # fmt: skip

    cs = compose(server.root)
    create = FakeCall(tuple(cs.argv("create")), lines=lines())
    script = [_tar_here(), NO_VOLUME, create, _unpack_call(directory, FILES)]
    restore = VolumeRestore(cs, directory=directory)
    with FakeRunner(config_call(cs, declared[STACK]), *script) as runner:
        ctx = _ctx(runner, "install")
        found = restore.check(ctx)
        restore.act(ctx, found)
        fact = restore.verify(ctx, found).fact
    assert fact == {"stack": STACK, "volumes": [{"volume": FILES, "files": 2}]}

    path = cs.release / "primer.yaml"
    path.write_text(path.read_text().replace("persistent: true", "persistent: false"))
    code, verdict = server.backup(Docker({}, declared))
    assert code == ExitCode.OK, verdict.steps
    assert "backup_volumes" not in [s.name for s in verdict.steps]
