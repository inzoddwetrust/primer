"""Tier 3 of DM-87 -- ``install --restore``, the dump before ``migrate``, the
archives of ``persistent`` volumes -- group ``q`` (later parts: theirs too).

A file of its own (the dispatcher's word, FIX of part A): a change here runs
group ``q`` alone (``tier3/groups.py`` ``affected``), not every group that a
change of ``test_tier3_whole_install.py`` runs. Its box comes from the same
preparation as every group of ``NEEDS_BOX``: the fixtures of
``test_tier3_whole_install.py`` are taken in here by name -- pytest finds a
module's fixtures by its names, and the autouse ones (``_group_box``,
``_mirror_back_at_the_pin``) apply to this module's tests too.
"""

import hashlib
import os
import shutil
import tarfile
import threading
import time
import warnings
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import unquote

import yaml
from test_tier3_whole_install import (  # noqa: F401 -- fixtures, by name
    FILES_VOLUME,
    OPT,
    STACK,
    _app_health,
    _container,
    _copy_of_blank,
    _env,
    _group_box,
    _group_elapsed_s,
    _mirror_back_at_the_pin,
    _nothing_new,
    _passport,
    _pridem,
    _psql,
    _push,
    _replace_once,
    _run,
    _stdout,
    _verdict_of,
    mirror,
)

from pridem import identity
from pridem.agent.backups import Giver, give, waiting
from pridem.agent.client import PanelClient
from pridem.backup import VolumeFile, dump_file, record, seal, volume_file
from pridem.backup import read_manifest as read_backup
from pridem.protocol import CONTENT_SHA256_HEADER, BackupOffer
from pridem.report.schema import Verdict
from pridem.steps.edge import NGINX_IMAGE
from pridem.steps.identity import HttpTransport


def test_probe_DM_87_an_old_schema_restores_and_migrates(tmp_path: Path) -> None:
    """DM-87 (A), group q, on the box of the group's preparation.

    The blank's migrations are one (``<base> -> 0001``, measured on stand
    #191): the "revision below the head" of the blank is the empty schema
    -- ``downgrade -1`` leaves no revision. So the probe holds what the blank
    can show: a table of data the code does not know (``dm87_kept``) in that
    empty schema, its database dumped (``db dump`` -- one database a run;
    ``backup`` follows the passport's policy, off on this box), the dumps put
    in one backup with one ``manifest.json`` (DM-228: a backup is taken by its
    manifest; the old prod's is ``backup --foreign``), ``destroy``, ``install
    --restore`` of that directory: the database alone up, the dump restored,
    ``migrate`` brings the schema to the head, the data is there, the ``app``
    started after ``migrate`` ended. A move over ten migrations is the
    rehearsal of velo, not this probe.

    Measured into the run's log first (par0 14.3): the composition of the box,
    which stacks have no ``DATABASE_URL`` (``db dump`` refuses them before its
    plan -- FIX 2: on stand #191 the service of the blank and
    ``primer-blank-files``), the dumps ``install --restore`` will be given --
    the stacks with a database, the ones it expects -- the head, what
    ``downgrade -1`` did, the time of each step; busybox ``tar`` of
    ``NGINX_IMAGE`` was measured on #191 (part C)."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    started = time.monotonic()
    measured: dict[str, object] = {}
    app = _container(STACK, "app")
    head = _psql("SELECT version_num FROM alembic_version")
    measured["head"] = head
    _psql("CREATE TABLE dm87_kept (v text)")
    _psql("INSERT INTO dm87_kept VALUES ('kept')")
    measured["downgrade"] = _run(
        ["docker", "exec", app, "python", "-m", "alembic", "downgrade", "-1"],
        expect=tuple(range(256)),
    )[-4:]
    measured["old"] = _psql(
        "SELECT CASE WHEN to_regclass('alembic_version') IS NULL THEN 'none' "
        "ELSE coalesce((SELECT max(version_num) FROM alembic_version), 'none') END"
    )
    # the stacks of the box; a database is what the machine counts as one --
    # DATABASE_URL of the app (FIX 2): db dump refuses the others before its
    # plan, and install --restore asks no dump of them either
    composition = [
        name
        for name in _stdout(["ls", "/opt"])
        if name != "pridem" and (Path("/opt") / name / "current").is_symlink()
    ]
    measured["composition"] = composition
    steps: dict[str, float] = {}
    directory: Path | None = None
    dumped: dict[str, object] = {}
    no_database: list[str] = []
    for name in composition:
        mark = time.monotonic()
        code, out, err = _pridem("--json", "db", "dump", name)
        steps[f"db dump {name}"] = round(time.monotonic() - mark, 1)
        if code == 1 and any("has no DATABASE_URL" in line for line in err):
            no_database.append(name)  # no database: said, not a failure
            continue
        verdict = Verdict.model_validate_json("\n".join(out))  # a database: dumped
        assert verdict.result == "green", "\n".join(err)
        found = [s for s in verdict.steps if s.name == "db_dump"]
        dumped[name] = [(verdict.result, s.reason, s.verify) for s in found]
        for dump in found:
            if not dump.verify or "path" not in dump.verify:
                continue
            path = Path(str(dump.verify["path"]))
            if directory is None:
                directory = path.parent
            elif path.parent != directory:  # one backup for install --restore
                path.rename(directory / path.name)
                for item in read_backup(path.parent).databases:  # DM-228
                    record(directory, item)
    measured["dumped"] = dumped
    measured["no DATABASE_URL"] = no_database
    measured["install --restore expects"] = sorted(
        p.name
        for p in (directory.iterdir() if directory else [])
        if p.suffix == ".dump"
    )
    warnings.warn(f"DM-87 A measure: {measured}", stacklevel=1)
    assert directory is not None, "no dump of the blank's database"
    sealed = read_backup(directory).model_dump(mode="json", by_alias=True)
    for kind in ("databases", "volumes"):
        sealed.pop(kind)
    seal(directory, sealed)  # one manifest of every dump moved in (DM-228)

    mark = time.monotonic()
    verdict, printed = _verdict_of("destroy", "--confirm", "tier3-env")
    steps["destroy"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    passport = _passport(tmp_path, version=187)
    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "install", "--passport", str(passport), "--restore", str(directory)
    )
    steps["install --restore"] = round(time.monotonic() - mark, 1)
    facts = {(s.stack, s.name): s for s in verdict.steps}
    mine = [(n, s.status, s.duration_s) for (st, n), s in facts.items() if st == STACK]
    warnings.warn(f"DM-87 A run: {steps}, the steps of {STACK}: {mine}", stacklevel=1)
    warnings.warn(f"group time so far: {_group_elapsed_s():.0f} s", stacklevel=1)
    assert verdict.result in ("green", "incomplete"), printed
    restore = facts[(STACK, "db_restore")]
    assert restore.status == "ok", printed
    migrate = facts[(STACK, "migrate")]
    assert migrate.status == "ok", printed
    assert _psql("SELECT version_num FROM alembic_version") == head
    assert _psql("SELECT v FROM dm87_kept") == ["kept"]
    # the app saw no database before migrate: it started after migrate ended
    assert migrate.started is not None and migrate.duration_s is not None
    ended = migrate.started.timestamp() + migrate.duration_s
    [app_started] = _stdout(
        ["docker", "inspect", "-f", "{{.State.StartedAt}}", _container(STACK, "app")]
    )
    when = datetime.fromisoformat(app_started.replace("Z", "+00:00")[:26] + "+00:00")
    assert when.timestamp() >= ended - 1, (app_started, migrate.started)
    warnings.warn(f"DM-87 A took {time.monotonic() - started:.0f} s", stacklevel=1)


def _box_passport(tmp_path: Path, *, backup: bool) -> Path:
    """The tier-3 passport, its backup policy as asked: ``backup`` archives
    nothing with the policy off (FIX 1 of part A)."""
    path = _passport(tmp_path, version=200)
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document["policies"]["backup"] = {"enabled": backup}
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _in_volume(volume: str, script: str) -> list[str]:
    from pridem.steps.edge import NGINX_IMAGE

    return _stdout(
        ["docker", "run", "--rm", "--network", "none", "-v", f"{volume}:/v",
         "--entrypoint", "sh", NGINX_IMAGE, "-c", script]
    )  # fmt: skip


def _a_volume_gone() -> None:
    """DM-423, on the box of the move, its first backup made: the containers
    on the persistent volume removed and the volume with them -- ``backup`` is
    red before any dump, the volume named, the directories of the backups the
    same. The volume made again by hand, with no label and a file in it --
    ``backup`` is green and holds it. Measured into the run's output (par0
    14.3): the labels docker gives such a volume."""
    home = Path("/opt/pridem/backups")
    before = sorted(home.iterdir())
    held = _stdout(["docker", "ps", "-aq", "--filter", f"volume={FILES_VOLUME}"])
    assert held, "the entry of the files runs on its volume"
    _run(["docker", "rm", "-f", *held])
    _run(["docker", "volume", "rm", FILES_VOLUME])
    verdict, printed = _verdict_of("backup")
    assert verdict.result == "red", printed
    [failed] = [s for s in verdict.steps if s.status == "failed"]
    assert failed.reason is not None, printed
    named = f"{FILES_VOLUME.removesuffix('_files')}: {FILES_VOLUME}"
    assert failed.reason.model_dump() == {
        "code": "backup_volumes:volumes-missing",
        "volumes": [named],
    }, printed
    assert sorted(home.iterdir()) == before

    _run(["docker", "volume", "create", FILES_VOLUME])
    _in_volume(FILES_VOLUME, "echo bare > /v/dm423.txt")
    labels = ["docker", "volume", "inspect", "-f", "{{json .Labels}}", FILES_VOLUME]
    warnings.warn(f"DM-423 measure: labels {_stdout(labels)}", stacklevel=1)
    verdict, printed = _verdict_of("backup")
    assert verdict.result == "green", printed
    [made] = set(home.iterdir()) - set(before)
    archived = read_backup(made)
    assert [(v.volume, v.files) for v in archived.volumes] == [(FILES_VOLUME, 1)]


def test_probe_DM_87_a_move_keeps_data_and_files(tmp_path: Path) -> None:
    """DM-87 (C), group q, after the probe of part A (its box restored): the
    move of the blank. Data in its database (``dm87_moved``) and a file with a
    space in its name in the persistent volume of ``primer-blank-files``;
    ``backup`` (policy on) -- the dumps and the archive of the volume;
    ``destroy``, and the persistent volume removed (``destroy`` keeps it: a
    new box has none); ``install --restore`` of the backup; ``update`` (the
    next deploy). The data and the file are there; the time of each step is
    printed.

    Measured first (par0 14.3, the dispatcher's word on B): ``update`` with
    nothing changed -- ``/health.alembic_head`` of the app, the code's head,
    the fact ``migrate.acted`` and the lines ``alembic upgrade`` of its
    journal: ``acted`` on a database at the head is a defect, asked about.

    Changed by the FIX of the package 21.12 (the dispatcher's word): that
    ``update`` ends at ``nothing_new`` -- ``migrate`` is skipped, nothing
    acts.

    Changed by DM-423, on the dispatcher's word 26.12: between the backup and
    ``destroy`` the volume of the files is taken off the server
    (``_a_volume_gone``) -- ``backup`` is red and names it -- then made anew
    without compose's label, and ``backup`` archives it by its name. The restore
    is of the first backup, as before."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    started = time.monotonic()
    steps: dict[str, float] = {}

    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "update", "--passport", str(_box_passport(tmp_path, backup=True))
    )
    steps["update, backup on"] = round(time.monotonic() - mark, 1)
    assert verdict.result in ("green", "incomplete"), printed
    mark = time.monotonic()
    verdict, printed = _verdict_of("update")
    steps["update, nothing changed"] = round(time.monotonic() - mark, 1)
    migrate = [s for s in verdict.steps if s.stack == STACK and s.name == "migrate"]
    journal = Path("/opt/pridem") / str(verdict.log_ref)
    upgrades = [
        line for line in journal.read_text(encoding="utf-8").splitlines()
        if "alembic" in line and "upgrade" in line
    ]  # fmt: skip
    app = _container(STACK, "app")
    health = _run(
        ["docker", "exec", app, "python", "-c",
         "import json,urllib.request;print(json.load(urllib.request.urlopen("
         "'http://127.0.0.1:8000/health')).get('alembic_head'))"],
        expect=tuple(range(256)),
    )  # fmt: skip
    measured = {
        "health alembic_head": health[-1:],
        "migrate fact": [m.verify for m in migrate],
        "alembic upgrade lines": len(upgrades),
    }
    warnings.warn(f"DM-87 B measure: {measured}", stacklevel=1)
    _nothing_new(verdict, printed)
    assert [(m.status, m.reason and m.reason.code) for m in migrate] == [
        ("skipped", "nothing-new")
    ], printed

    _psql("CREATE TABLE dm87_moved (v text)")
    _psql("INSERT INTO dm87_moved VALUES ('moved')")
    _in_volume(FILES_VOLUME, 'echo people > "/v/dm87 a file.txt"')
    mark = time.monotonic()
    verdict, printed = _verdict_of("backup")
    steps["backup"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    archived = [s for s in verdict.steps if s.name == "volume_dump"]
    dumps = [s for s in verdict.steps if s.name == "db_dump"]
    warnings.warn(
        f"DM-87 C backup: {[(s.stack, s.verify) for s in archived]}", stacklevel=1
    )
    assert archived and dumps, printed
    directory = Path(str((dumps[0].verify or {})["path"])).parent

    mark = time.monotonic()
    _a_volume_gone()
    steps["DM-423: red, then by its name"] = round(time.monotonic() - mark, 1)

    mark = time.monotonic()
    verdict, printed = _verdict_of("destroy", "--confirm", "tier3-env")
    steps["destroy"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    _run(["docker", "volume", "rm", FILES_VOLUME])  # a new box has none
    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "install",
        "--passport",
        str(_box_passport(tmp_path, backup=True)),
        "--restore",
        str(directory),
    )
    steps["install --restore"] = round(time.monotonic() - mark, 1)
    restored = [s for s in verdict.steps if s.name == "volume_restore"]
    warnings.warn(
        f"DM-87 C restore: {[(s.stack, s.status, s.verify) for s in restored]}",
        stacklevel=1,
    )
    assert verdict.result in ("green", "incomplete"), printed
    mark = time.monotonic()
    verdict, printed = _verdict_of("update")
    steps["update after the move"] = round(time.monotonic() - mark, 1)
    warnings.warn(f"DM-87 C steps: {steps}", stacklevel=1)
    warnings.warn(f"group time so far: {_group_elapsed_s():.0f} s", stacklevel=1)
    assert verdict.result in ("green", "incomplete"), printed
    assert _psql("SELECT v FROM dm87_moved") == ["moved"]
    assert _in_volume(FILES_VOLUME, 'cat "/v/dm87 a file.txt"') == ["people"]
    warnings.warn(f"DM-87 C took {time.monotonic() - started:.0f} s", stacklevel=1)


class _BackupPanel(BaseHTTPRequestHandler):
    """The Panel's side of the backups (DM-228), on the loopback of the run:
    an offer kept, each file as its stream, done; the manifest and the files
    given back. In memory -- the Panel's own keeping is the Panel's."""

    manifest: ClassVar[bytes] = b""
    files: ClassVar[dict[str, bytes]] = {}
    done: ClassVar[list[str]] = []
    seen: ClassVar[list[tuple[str, str, int]]] = []

    def log_message(self, *args: object) -> None:
        return

    def _answer(self, status: int, body: bytes = b"") -> None:
        self.seen.append((self.command, self.path, status))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 -- http.server's name
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/agent/v1/backups":
            offer = BackupOffer.model_validate_json(body)
            type(self).manifest = offer.manifest.model_dump_json(by_alias=True).encode()
            self._answer(201, b'{"backup_id": "bk-228", "have": []}')
        elif self.path == "/agent/v1/backups/bk-228/done":
            self.done.append("bk-228")
            self._answer(204)
        else:
            self._answer(404)

    def do_PUT(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        name = unquote(self.path.removeprefix("/agent/v1/backups/bk-228/files/"))
        if hashlib.sha256(body).hexdigest() != self.headers[CONTENT_SHA256_HEADER]:
            self._answer(422, b'{"code": "signature-bad"}')
            return
        self.files[name] = body
        self._answer(204)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/agent/v1/backups/bk-228/manifest":
            self._answer(200, self.manifest)
            return
        name = unquote(self.path.removeprefix("/agent/v1/backups/bk-228/files/"))
        if name not in self.files:
            self._answer(404)
            return
        self._answer(200, self.files[name])


def test_probe_DM_228_a_move_through_the_panel(tmp_path: Path) -> None:
    """DM-228, group q, after the move of part C (its box restored, the
    backup policy on): a move through the Panel. Data in the database
    (``dm228_moved``) and a file in the persistent volume; ``backup``; the
    machine's agent code gives it to a Panel on the loopback -- the manifest,
    each file as a stream signed by its sha256, done; ``destroy`` and the
    volume removed; ``install --restore panel:<id>`` -- ``fetch_backup`` takes
    it back from the Panel, file by file against the manifest, then the
    restore. The data and the file are there.

    Measured into the run's journal (par0 14.3): the sizes given, the time of
    each step, the requests the Panel saw."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    steps: dict[str, float] = {}
    _psql("CREATE TABLE dm228_moved (v text)")
    _psql("INSERT INTO dm228_moved VALUES ('through the panel')")
    _in_volume(FILES_VOLUME, 'echo panel > "/v/dm228 a file.txt"')
    mark = time.monotonic()
    verdict, printed = _verdict_of("backup")
    steps["backup"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    box = Path("/opt/pridem")
    _BackupPanel.files, _BackupPanel.done, _BackupPanel.seen = {}, [], []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BackupPanel)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        identity.mint_key(box)  # the box's key and a registration to that Panel
        identity.write_registration(
            box,
            identity.Registration.model_validate(
                {
                    "box_id": "tier3-dm228",
                    "server_name": "tier3-env",
                    "agent_url": "https://panel.tier3/agent/v1/",
                    "heartbeat_s": 30,
                    "full_state_s": 300,
                    "poll_s": 60,
                    "panel": origin,
                    "registered_at": "2026-12-06T10:00:00Z",
                }
            ),
        )
        registration = identity.read_registration(box)
        assert registration is not None
        seed = identity.load_seed(box, os.geteuid())
        transport = HttpTransport()
        client = PanelClient(
            registration, seed, transport, lambda: datetime.now(UTC), transport
        )

        def offer(made: BackupOffer) -> tuple[str, list[str]]:
            accepted = client.offer(made)
            return accepted.backup_id, list(accepted.have)

        giver = Giver(offer, client.upload, client.done)
        said: list[str] = []
        mark = time.monotonic()
        runs = waiting(box)  # part C's backup too: oldest first, the newest last
        assert runs, "the backup of this probe waits to be given"
        for run in runs:
            assert give(box, run, giver, said.append)
        steps["give"] = round(time.monotonic() - mark, 1)
        assert _BackupPanel.done == ["bk-228"] * len(runs), _BackupPanel.seen

        mark = time.monotonic()
        verdict, printed = _verdict_of("destroy", "--confirm", "tier3-env")
        steps["destroy"] = round(time.monotonic() - mark, 1)
        assert verdict.result == "green", printed
        _run(["docker", "volume", "rm", FILES_VOLUME])  # a new box has none
        mark = time.monotonic()
        verdict, printed = _verdict_of(
            "install",
            "--passport",
            str(_box_passport(tmp_path, backup=True)),
            "--restore",
            "panel:bk-228",
        )
        steps["install --restore panel"] = round(time.monotonic() - mark, 1)
        fetched = [s for s in verdict.steps if s.name == "fetch_backup"]
        warnings.warn(
            f"DM-228 measure: {said}, {steps}, the Panel saw "
            f"{_BackupPanel.seen}, fetch {[s.verify for s in fetched]}",
            stacklevel=1,
        )
        assert verdict.result in ("green", "incomplete"), printed
        assert [s.status for s in fetched] == ["ok"], printed
        assert _psql("SELECT v FROM dm228_moved") == ["through the panel"]
        assert _in_volume(FILES_VOLUME, 'cat "/v/dm228 a file.txt"') == ["panel"]
    finally:
        server.shutdown()
        shutil.rmtree(box / "agent", ignore_errors=True)  # the group's box: no Panel


FOREIGN_POSTGRES = (
    "postgres:16-alpine@sha256:"
    "f4610795587492cd4fb887c2dc3de301b813278bb6f616992061141b5f15ac36"
)
"""The database of the server without the machine: the pinned image of tier 3."""


def test_probe_DM_228_a_backup_of_a_server_without_the_machine(tmp_path: Path) -> None:
    """DM-228 B4, group q, last: a server without the machine is a postgres
    container the machine never made (``foreign-postgres``, not of a stack).
    Its database is dumped by ``pg_dump -Fc`` (from the server's stdout, a
    person's way; here through the throwaway container and ``docker cp``) into
    a directory of its own; ``backup seal`` makes it a backup of the machine's
    form (``made_by: foreign``, no ``toc``); ``destroy``; ``install
    --restore`` of it: the table of the foreign server is in the blank's
    database. The name and role of its manifest (``old-server``, ``prod``) are
    not the box's: taken all the same.

    Measured into the run's journal (par0 14.3): the manifest as sealed, the
    time of each step."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    steps: dict[str, float] = {}
    name = "foreign-postgres"
    _run(
        ["docker", "run", "-d", "--name", name, "--network", "none",
         "-e", "POSTGRES_USER=app", "-e", "POSTGRES_DB=app",
         "-e", "POSTGRES_PASSWORD=foreign-only-here", FOREIGN_POSTGRES]
    )  # fmt: skip
    try:
        began = time.monotonic()
        while _run(
            ["docker", "exec", name, "pg_isready", "-U", "app", "-d", "app"],
            expect=tuple(range(256)),
        ) != ["/var/run/postgresql:5432 - accepting connections"]:
            assert time.monotonic() - began < 120, "the foreign database never came up"
            time.sleep(2)
        for sql in (
            "CREATE TABLE dm228_foreign (v text)",
            "INSERT INTO dm228_foreign VALUES ('from a server without the machine')",
        ):
            _run(["docker", "exec", name, "psql", "-U", "app", "-d", "app", "-c", sql])
        laid = tmp_path / "old-server-backup"
        laid.mkdir(mode=0o700)
        mark = time.monotonic()
        # a person takes the dump from stdout; the runner's tools read lines,
        # not bytes -- here it goes through the throwaway container's /tmp and
        # docker cp
        _run(
            ["docker", "exec", name, "sh", "-c",
             "pg_dump -Fc -U app app > /tmp/old.dump"]
        )  # fmt: skip
        _run(["docker", "cp", f"{name}:/tmp/old.dump", str(laid / dump_file(STACK))])
        steps["dump"] = round(time.monotonic() - mark, 1)
    finally:
        _run(["docker", "rm", "-f", name])
    code, out, err = _pridem(
        "backup", "seal", str(laid), "--server", "old-server", "--role", "prod"
    )
    assert code == 0, err
    manifest = read_backup(laid)
    warnings.warn(
        f"DM-228 B4 measure: {manifest.model_dump(mode='json')}", stacklevel=1
    )
    assert manifest.made_by == "foreign" and manifest.databases[0].toc is None
    mark = time.monotonic()
    verdict, printed = _verdict_of("destroy", "--confirm", "tier3-env")
    steps["destroy"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "install",
        "--passport",
        str(_box_passport(tmp_path, backup=True)),
        "--restore",
        str(laid),
    )
    steps["install --restore"] = round(time.monotonic() - mark, 1)
    warnings.warn(f"DM-228 B4 steps: {steps}", stacklevel=1)
    assert verdict.result in ("green", "incomplete"), printed
    found = _psql("SELECT v FROM dm228_foreign")
    assert found == ["from a server without the machine"]


DATABASE_VOLUME = f"{STACK}_pgdata"
IMAGE_MOUNT = "/usr/share/nginx"
"""Where the persistent entry of the copy below mounts its volume: a path of
``NGINX_IMAGE`` with a directory and files in it (read back by the probe)."""


def _files_on_the_mount() -> list[str]:
    """What ``NGINX_IMAGE`` has at ``IMAGE_MOUNT``, printed: docker copies it
    into a new volume (DM-414). No directory or no regular file there -- red:
    the probe would hold nothing. The files, named as in an archive."""
    run = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "find"]
    of_image = [*run, NGINX_IMAGE, IMAGE_MOUNT, "-mindepth", "1", "-type"]
    found = {kind: _stdout([*of_image, kind]) for kind in ("d", "f")}
    warnings.warn(f"DM-414 measure: {IMAGE_MOUNT} of the image {found}", stacklevel=1)
    assert found["d"] and found["f"], found
    return [f".{path.removeprefix(IMAGE_MOUNT)}" for path in found["f"]]


def _nothing_of_docker_on_the_box() -> tuple[int, int]:
    """Every image and every volume off the box, ``destroy --all`` behind: a
    clean server has none (DM-414). A container left would hold its image --
    red; an image or a volume left -- red. The number of each taken; the build
    cache is not theirs and stays."""
    assert _stdout(["docker", "ps", "-aq"]) == [], _run(["docker", "ps", "-a"])
    volumes = _stdout(["docker", "volume", "ls", "-q"])
    if volumes:
        _run(["docker", "volume", "rm", *volumes])
    images = sorted(set(_stdout(["docker", "image", "ls", "-aq", "--no-trunc"])))
    for image in images:  # one may go with another: what is left is read below
        _run(["docker", "image", "rm", "-f", image], expect=(0, 1))
    assert _stdout(["docker", "volume", "ls", "-q"]) == []
    left = _stdout(["docker", "image", "ls", "-aq"])
    assert left == [], _run(["docker", "image", "ls", "-a"])
    return len(images), len(volumes)


def _archive_of_the_database(directory: Path) -> None:
    """The archive of the live database's volume put into the backup of
    ``directory`` and its manifest, as the machine made them before DM-405."""
    _run(
        ["docker", "run", "--rm", "--network", "none",
         "-v", f"{DATABASE_VOLUME}:/from:ro",
         "--mount", f"type=bind,source={directory / 'volumes'},target=/to",
         "--entrypoint", "sh", NGINX_IMAGE,
         "-c", f"tar -cf /to/{DATABASE_VOLUME}.tar -C /from ."]
    )  # fmt: skip
    archive = directory / volume_file(DATABASE_VOLUME)
    record(
        directory,
        VolumeFile(
            entry=STACK,
            volume=DATABASE_VOLUME,
            file=volume_file(DATABASE_VOLUME),
            bytes=archive.stat().st_size,
            sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            files=-1,
        ),
    )
    sealed = read_backup(directory).model_dump(mode="json", by_alias=True)
    for kind in ("databases", "volumes"):
        sealed.pop(kind)
    seal(directory, sealed)


def test_probe_DM_405_a_persistent_database_moves_under_new_secrets(
    tmp_path: Path,
    mirror: Path,  # noqa: F811 -- the fixture taken in by name
) -> None:
    """DM-405, group q, on the box the foreign backup left: a copy of the blank
    whose own entry -- app, frontend and a real Postgres -- is ``persistent``.

    ``backup``: the dump and the files, no archive of the database's volume;
    the fact names it. That archive is then put into the backup, as the
    machine made them before. ``restore`` on the live box: a row written after
    the backup is gone, the volume of the database left alone and named.
    ``destroy --all`` -- the volumes and the minted secrets gone; ``install
    --restore`` of the same backup: another ``POSTGRES_PASSWORD``, the row
    there, the file there, the app up on the database (``up`` waits for its
    health), the archive named and not unpacked, ``migrate`` run on a database
    at its head and saying why.

    DM-414: before that install there is no image and no volume on the box -- a
    condition, read back -- as on a clean server: ``volume_restore`` is the
    first to need ``NGINX_IMAGE``. And the entry of the files runs on that
    image, its volume at a path with a directory and files in it: ``compose
    create`` puts them into the new volume, and after the install it holds what
    its archive holds, name by name. Changed on the dispatcher's word 25.12.

    Measured into the run's output (par0 14.3): the facts and the time of each
    step."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    steps: dict[str, float] = {}

    def timed(name: str, *args: str) -> tuple[Verdict, str]:
        mark = time.monotonic()
        verdict, printed = _verdict_of(*args)
        steps[name] = round(time.monotonic() - mark, 1)
        assert verdict.result in ("green", "incomplete"), printed
        return verdict, printed

    def fact(verdict: Verdict, name: str) -> dict[str, object]:
        [found] = [s for s in verdict.steps if (s.stack, s.name) == (STACK, name)]
        return dict(found.verify or {})

    copy = _copy_of_blank(tmp_path, mirror, "persistent")
    _replace_once(
        copy / "primer.yaml",
        "    migrate:  python -m alembic upgrade head\n",
        "    migrate:  python -m alembic upgrade head\n    persistent: true\n",
    )
    files = copy / "deploy" / "files-compose.yml"
    [image] = [
        line.strip().removeprefix("image: ")
        for line in files.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("image: ")
    ]
    _replace_once(files, image, NGINX_IMAGE)
    _replace_once(files, "- files:/srv/files\n", f"- files:{IMAGE_MOUNT}\n")
    _replace_once(files, '"-d", "/srv/files"]', f'"-d", "{IMAGE_MOUNT}"]')
    _push(copy, mirror, "DM-405: the blank's own entry is persistent")
    passport = str(_box_passport(tmp_path, backup=True))
    timed("update", "update", "--passport", passport)
    _psql("CREATE TABLE dm405_kept (v text)")
    _psql("INSERT INTO dm405_kept VALUES ('kept')")
    # the volume holds what is written here alone: no file of the image, which
    # docker had put into it if the group's box came with it empty
    _in_volume(
        FILES_VOLUME, "find /v -mindepth 1 -delete && echo people > /v/dm405.txt"
    )

    verdict, printed = timed("backup", "backup")
    dumped = fact(verdict, "volume_dump")
    print("DM-405 measure: volume_dump", dumped)
    assert dumped["database_volumes"] == [DATABASE_VOLUME], printed
    made = Path(str(fact(verdict, "db_dump")["path"])).parent
    held = read_backup(made)
    assert STACK in [item.entry for item in held.databases]
    assert [item.volume for item in held.volumes] == [FILES_VOLUME]
    backup = tmp_path / "backup"
    shutil.copytree(made, backup)
    _archive_of_the_database(backup)
    volumes = {item.volume for item in read_backup(backup).volumes}
    assert volumes == {FILES_VOLUME, DATABASE_VOLUME}
    with tarfile.open(backup / volume_file(FILES_VOLUME)) as tar:
        archived = sorted(name for name in tar.getnames() if name != ".")
    assert "./dm405.txt" in archived, archived
    of_image = _files_on_the_mount()
    assert not set(of_image) & set(archived), (of_image, archived)

    _psql("INSERT INTO dm405_kept VALUES ('after the backup')")
    verdict, printed = timed("restore", "restore", str(backup))
    print(
        "DM-405 measure: restore", [(s.stack, s.name, s.verify) for s in verdict.steps]
    )
    replaced = [s.verify for s in verdict.steps if s.name == "volume_replace"]
    named = [f for f in replaced if f and f.get("database_volumes")]
    assert [f["database_volumes"] for f in named] == [[DATABASE_VOLUME]], printed
    assert _psql("SELECT v FROM dm405_kept") == ["kept"]
    assert _app_health()

    before = _env()["POSTGRES_PASSWORD"]
    timed("destroy --all", "destroy", "--all", "--confirm", "tier3-env")
    left = _stdout(["docker", "volume", "ls", "-q", "--filter", "label=pridem.stack"])
    assert DATABASE_VOLUME not in left and FILES_VOLUME not in left, left
    images, others = _nothing_of_docker_on_the_box()

    verdict, printed = timed(
        "install --restore", "install", "--passport", passport, "--restore", str(backup)
    )
    restored = {
        name: fact(verdict, name) for name in ("volume_restore", "db_swap", "migrate")
    }
    print("DM-405 measure: install --restore", restored)
    # the steps that pull again, by their time: shown on a green run too
    slow = {f"{s.stack}/{s.name}": s.duration_s for s in verdict.steps}
    slow = {name: took for name, took in slow.items() if took and took >= 1}
    warnings.warn(
        f"DM-414 measure: {images} images and {others} volumes taken off the "
        f"box; seconds {steps}; "
        f"the steps of install --restore {slow}; "
        f"group time so far: {_group_elapsed_s():.0f} s",
        stacklevel=1,
    )
    assert _env()["POSTGRES_PASSWORD"] != before
    assert restored["volume_restore"]["database_volumes"] == [DATABASE_VOLUME]
    assert restored["volume_restore"]["volumes"] == []
    assert restored["migrate"]["acted"] is True
    assert restored["migrate"]["why"] == "the database was restored in this run"
    assert _psql("SELECT v FROM dm405_kept") == ["kept"]
    there = sorted(_in_volume(FILES_VOLUME, "cd /v && find . -mindepth 1"))
    assert there == archived, (there, archived)
    assert _in_volume(FILES_VOLUME, "cat /v/dm405.txt") == ["people"]
    assert _app_health()
