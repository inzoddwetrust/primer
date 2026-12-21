"""Probes of DM-228, tier 1: backups off the server through the Panel.

A backup is one directory and one ``manifest.json``, written last; the agent
gives it to the Panel -- the manifest, each file as a stream signed by its
sha256, done -- and the box keeps the last one given and every one not given;
the Panel's backup comes back by ``fetch_backup``, checked file by file before
anything stops; ``restore`` puts a backup back on a live server; a backup laid
by hand is taken by its manifest.

The Panel is ``_Panel``: a real HTTP server on the loopback, ``http.client``
of the machine talking to it -- the streams are real streams.
"""

import base64
import hashlib
import io
import json
import os
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from typing import ClassVar

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from data_support import blank_box
from plan_support import ListSink
from test_verbs_data import _a_dump, _cli

from pridem import identity
from pridem.agent.backups import Giver, give, waiting
from pridem.agent.client import PanelClient
from pridem.backup import (
    MANIFEST,
    PARTIAL,
    BackupManifest,
    DatabaseFile,
    Given,
    VolumeFile,
    problems,
    read_given,
    read_manifest,
    record,
    seal,
    write_given,
)
from pridem.events import PlanOutcome
from pridem.identity import Registration
from pridem.plan import Plan, StackSteps
from pridem.protocol import (
    CONTENT_SHA256_HEADER,
    BackupOffer,
    signed_headers,
    signing_string,
)
from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner
from pridem.steps.backups import FetchBackup
from pridem.steps.base import Step
from pridem.steps.data import BackupPrune
from pridem.steps.identity import HttpTransport, PanelUnreachable
from pridem.steps.timers import BACKUP_TIMER, units, unwanted
from pridem.verbs.base import Context, Refused
from pridem.verbs.plans import restore_source

HEAD: dict[str, object] = {
    "schema": 1,
    "server": "tier1-box",
    "role": "prod",
    "made_at": "2026-12-06T10:00:00Z",
    "made_by": "machine 0.0.0.dev0",
    "composition": {"blank": "abc"},
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _a_backup(directory: Path, run_id: str | None = None) -> dict[str, bytes]:
    """A backup of a database and a volume, sealed; its files by name."""
    files = {"db-blank.dump": b"PGDMP\x00blank", "volumes/blank_files.tar": b"tar" * 9}
    (directory / "volumes").mkdir(parents=True)
    for name, data in files.items():
        (directory / name).write_bytes(data)
    record(
        directory,
        DatabaseFile(
            entry="blank",
            stack="blank",
            file="db-blank.dump",
            bytes=len(files["db-blank.dump"]),
            sha256=_sha(files["db-blank.dump"]),
            toc=2,
        ),
    )
    record(
        directory,
        VolumeFile(
            entry="blank",
            volume="blank_files",
            file="volumes/blank_files.tar",
            bytes=len(files["volumes/blank_files.tar"]),
            sha256=_sha(files["volumes/blank_files.tar"]),
            files=3,
        ),
    )
    seal(directory, {**HEAD, **({"run_id": run_id} if run_id else {})})
    return files


# --- the Panel ----------------------------------------------------------------------


class _Panel(BaseHTTPRequestHandler):
    """The Panel's side of the backups: kept in memory, by id."""

    manifests: ClassVar[dict[str, bytes]] = {}
    files: ClassVar[dict[tuple[str, str], bytes]] = {}
    done: ClassVar[list[str]] = []
    have: ClassVar[list[str]] = []
    spoil: ClassVar[str | None] = None
    public: ClassVar[bytes] = b""
    """The box's public key: a stream is signed by its sha256."""
    """A file the Panel gives spoilt -- its sha256 another than the manifest's."""

    def log_message(self, *args: object) -> None:
        return

    def _answer(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 -- http.server's name
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/agent/v1/backups":
            offer = BackupOffer.model_validate_json(body)
            self.manifests["bk-1"] = offer.manifest.model_dump_json(
                by_alias=True
            ).encode()
            answer = {"backup_id": "bk-1", "have": list(self.have)}
            self._answer(201, json.dumps(answer).encode())
        elif self.path == "/agent/v1/backups/bk-1/done":
            self.done.append("bk-1")
            self._answer(204)
        else:
            self._answer(404)

    def do_PUT(self) -> None:  # noqa: N802
        prefix = "/agent/v1/backups/bk-1/files/"
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length)
        if not self.path.startswith(prefix):
            self._answer(404)
            return
        digest = self.headers[CONTENT_SHA256_HEADER]
        if _sha(body) != digest:
            self._answer(422, b'{"code":"signature-bad"}')
            return
        found = signed_headers(dict(self.headers))
        message = signing_string("PUT", self.path, found.time, b"", digest=digest)
        try:
            Ed25519PublicKey.from_public_bytes(self.public).verify(
                base64.b64decode(found.signature), message.encode()
            )
        except InvalidSignature:
            self._answer(401, b'{"code":"signature-bad"}')
            return
        name = self.path.removeprefix(prefix).replace("%2F", "/")
        self.files[("bk-1", name)] = body
        self._answer(204)

    def do_GET(self) -> None:  # noqa: N802
        prefix = "/agent/v1/backups/bk-1/"
        if self.path == prefix + "manifest":
            self._answer(200, self.manifests["bk-1"])
            return
        name = self.path.removeprefix(prefix + "files/").replace("%2F", "/")
        data = self.files.get(("bk-1", name))
        if data is None:
            self._answer(404)
            return
        if name == self.spoil:
            data = data[:-1] + b"!"
        self._answer(200, data)


@pytest.fixture
def panel() -> Iterator[str]:
    _Panel.manifests, _Panel.files, _Panel.done = {}, {}, []
    _Panel.have, _Panel.spoil = [], None
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Panel)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _registered(box_root: Path, origin: str) -> Registration:
    identity.mint_key(box_root)
    registration = Registration.model_validate(
        {
            "box_id": "box-1",
            "server_name": "tier1-box",
            "agent_url": "https://panel.example/agent/v1/",
            "heartbeat_s": 30,
            "full_state_s": 300,
            "poll_s": 60,
            "panel": origin,
            "registered_at": "2026-12-06T10:00:00Z",
        }
    )
    identity.write_registration(box_root, registration)
    return registration


def _giver(box_root: Path, origin: str) -> Giver:
    registration = _registered(box_root, origin)
    seed = identity.load_seed(box_root, os.geteuid())
    _Panel.public = base64.b64decode(identity.public_key(seed))
    transport = HttpTransport()
    client = PanelClient(
        registration, seed, transport, lambda: datetime.now(UTC), transport
    )

    def offer(made: BackupOffer) -> tuple[str, list[str]]:
        accepted = client.offer(made)
        return accepted.backup_id, list(accepted.have)

    return Giver(offer, client.upload, client.done)


def _plan(steps: list[Step], mode: str) -> PlanOutcome:
    ticks = count()
    return Plan(
        [StackSteps("pridem-backup", steps, root=True)],
        mode=mode,  # type: ignore[arg-type]
        role="prod",
        runner=FakeRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
    ).run()


def _verdict(box_root: Path, run_id: str, verb: str = "backup") -> None:
    history = box_root / "history"
    history.mkdir(parents=True, exist_ok=True)
    (history / f"{run_id}.json").write_text(json.dumps({"verb": verb}))


# --- probes -------------------------------------------------------------------------


def test_probe_DM_228_a_backup_is_one_manifest_of_its_files(tmp_path: Path) -> None:
    """The files of a backup are recorded as they are written, and the
    manifest is written last, by a rename: one ``manifest.json`` naming every
    file -- its size and sha256 -- the partial record gone; a second seal of
    the run keeps the first one's files. The pairs: a file changed since is
    named by ``problems``; a run of ``backup`` whose first dump is red never
    seals -- no manifest, no backup."""
    directory = tmp_path / "backup"
    files = _a_backup(directory)
    manifest = read_manifest(directory)
    assert [d.file for d in manifest.databases] == ["db-blank.dump"]
    assert [v.file for v in manifest.volumes] == ["volumes/blank_files.tar"]
    assert not (directory / PARTIAL).exists()
    written = (directory / MANIFEST).stat().st_mtime_ns
    assert all((directory / name).stat().st_mtime_ns <= written for name in files)
    assert problems(directory, manifest) == []
    (directory / "db-blank.dump").write_bytes(b"PGDMP\x00other")  # the same size
    assert problems(directory, manifest) == ["db-blank.dump: sha256 differs"]
    (directory / "db-blank.dump").write_bytes(b"PGDMP\x00longer")
    assert problems(directory, manifest) == ["db-blank.dump: 12 bytes, not 11"]
    # a second seal keeps the first one's files
    (directory / "db-other.dump").write_bytes(b"x")
    record(
        directory,
        DatabaseFile(
            entry="other", stack="other", file="db-other.dump", bytes=1,
            sha256=_sha(b"x"), toc=0,
        ),
    )  # fmt: skip
    seal(directory, HEAD)
    again = read_manifest(directory)
    assert [d.file for d in again.databases] == ["db-blank.dump", "db-other.dump"]
    # the pair: a red first dump -- the run never seals
    box = tmp_path / "box"
    blank_box(box)

    class Refusing(FakeRunner):
        def run(self, argv, **kw):  # type: ignore[no-untyped-def]
            from pridem.runner import CommandNotStarted

            raise CommandNotStarted(tuple(argv), "refused by the test")

    code, _, _ = _cli(box, ["backup"], Refusing())
    assert code == 1
    assert not list((box / "opt" / "pridem" / "backups").rglob(MANIFEST))


def test_probe_DM_228_the_agent_gives_the_backup_to_the_panel_and_keeps_the_last(
    tmp_path: Path, panel: str
) -> None:
    """Two backups of ``backup`` not given: the agent gives them, oldest
    first -- the manifest, every file as a stream signed by its sha256, done
    -- and records them; a backup of another run (``db dump``) is not given.
    A file the Panel holds whole already is not sent again. The run of
    ``backup`` then removes the given but the newest; a backup not given
    stays. The pair: the Panel away -- nothing given, nothing recorded."""
    box = tmp_path / "opt" / "pridem"
    runs = ["2026-12-04T02:00:00Z-aa01", "2026-12-05T02:00:00Z-aa02"]
    for run in runs:
        _verdict(box, run)
        _a_backup(box / "backups" / run, run)
    other = "2026-12-05T09:00:00Z-dd01"
    _verdict(box, other, verb="db")
    _a_backup(box / "backups" / other, other)
    assert waiting(box) == runs
    said: list[str] = []
    giver = _giver(box, panel)
    _Panel.have = ["volumes/blank_files.tar"]  # whole at the Panel already
    for run in waiting(box):
        assert give(box, run, giver, said.append)
    assert read_given(box).given == runs
    assert waiting(box) == []
    assert ("bk-1", "db-blank.dump") in _Panel.files
    assert ("bk-1", "volumes/blank_files.tar") not in _Panel.files
    assert _Panel.files[("bk-1", "db-blank.dump")] == b"PGDMP\x00blank"
    assert _Panel.done == ["bk-1", "bk-1"]
    # the run of backup removes the given but the newest
    third = "2026-12-06T02:00:00Z-aa03"
    _verdict(box, third)
    _a_backup(box / "backups" / third, third)
    prune = BackupPrune(box)
    outcome = _plan([prune], "command")
    assert outcome.code is ExitCode.OK, outcome.steps
    left = sorted(p.name for p in (box / "backups").iterdir())
    assert left == [runs[1], other, third]  # the newest given, not given, other
    # the pair: the Panel away
    write_given(box, Given())
    away = Giver(
        lambda offer: (_ for _ in ()).throw(PanelUnreachable("refused")),
        giver.upload,
        giver.done,
    )
    with pytest.raises(PanelUnreachable):
        give(box, third, away, said.append)
    assert read_given(box).given == []


def _fetch(box: Path, origin: str) -> tuple[ExitCode, FetchBackup, list[object]]:
    registration = _registered(box, origin) if not (box / "agent").exists() else None
    step = FetchBackup(
        box,
        "bk-1",
        registration=lambda: identity.read_registration(box),
        owner=os.geteuid(),
        requests=HttpTransport,
        downloads=HttpTransport,
        now=lambda: datetime.now(UTC),
    )
    del registration
    outcome = _plan([step], "install")
    return outcome.code, step, list(outcome.steps)


def test_probe_DM_228_restore_from_the_panel_checks_before_it_stops(
    tmp_path: Path, panel: str
) -> None:
    """The Panel's backup onto the box: every file as a stream into
    ``backups/incoming/<id>``, its size and sha256 against the manifest the
    moment it is there, the manifest last. The pair: a file the Panel gives
    spoilt -- red ``sha-differs`` before anything else, no manifest, no
    partial file left."""
    source = tmp_path / "made"
    files = _a_backup(source)
    _Panel.manifests["bk-1"] = (source / MANIFEST).read_bytes()
    for name, data in files.items():
        _Panel.files[("bk-1", name)] = data
    box = tmp_path / "box"
    code, step, records = _fetch(box, panel)
    assert code is ExitCode.OK, records
    assert problems(step.directory, read_manifest(step.directory)) == []
    # the pair: spoilt
    spoilt = tmp_path / "spoilt"
    _Panel.spoil = "db-blank.dump"
    identity.mint_key(spoilt)
    _registered_again = Registration.model_validate_json(
        (box / "agent" / "registration.json").read_text()
    )
    identity.write_registration(spoilt, _registered_again)
    code, step, records = _fetch(spoilt, panel)
    assert code is ExitCode.FAILED
    [record_] = records
    assert record_.reason is not None  # type: ignore[attr-defined]
    assert record_.reason.code == "fetch_backup:sha-differs"  # type: ignore[attr-defined]
    assert not (step.directory / MANIFEST).exists()
    assert not list(step.directory.rglob("*.partial"))


def test_probe_DM_228_restore_on_a_live_server(tmp_path: Path) -> None:
    """``restore <dir>`` on a live box: the backup read whole, then the
    entry stopped -- a red stop crosses no point of no return. The pairs: a
    backup of an entry the box does not run is red at ``restore_scope``,
    before any command; on prod the server's name is asked; a backup not
    whole is refused before the lock.

    Changed by the package 21.12 (the dispatcher's word, DM-94): no dump of
    the live database first -- the first command is the entry's, and no step
    of the stack ``pridem-backup`` is in the run."""
    blank_box(tmp_path, role="test", name="box-1")
    backup = _a_dump(tmp_path).parent

    class Refusing(FakeRunner):
        def run(self, argv, **kw):  # type: ignore[no-untyped-def]
            from pridem.runner import CommandNotStarted

            raise CommandNotStarted(tuple(argv), "refused by the test")

    code, out, err = _cli(tmp_path, ["--json", "restore", str(backup)], Refusing())
    verdict = json.loads(out)
    steps = {(s["stack"], s["name"]): s["status"] for s in verdict["steps"]}
    assert steps[("pridem-restore", "restore_scope")] == "ok"
    assert not [s for s in steps if s[0] == "pridem-backup"]
    assert steps[("blank", "stop_for_restore")] == "failed"
    assert steps[("blank", "db_swap")] == "skipped"
    assert steps[("blank", "db_migrate")] == "skipped"
    # the pair: an entry the box does not run
    manifest = backup / MANIFEST
    document = json.loads(manifest.read_text())
    document["databases"][0]["entry"] = "ghost"
    manifest.write_text(json.dumps(document))
    with FakeRunner() as runner:  # no command at all
        code, out, err = _cli(tmp_path, ["--json", "restore", str(backup)], runner)
    verdict = json.loads(out)
    [scope] = [s for s in verdict["steps"] if s["name"] == "restore_scope"]
    assert scope["reason"]["code"] == "restore_scope:entry-absent"
    # the pair: a backup not whole -- refused before the lock
    (backup / "db-blank.dump").write_bytes(b"other")
    code, out, err = _cli(tmp_path, ["restore", str(backup)], FakeRunner())
    assert code == 1 and "is not a whole backup" in err, err


def test_probe_DM_228_a_hand_laid_backup_is_taken_by_its_manifest(
    tmp_path: Path,
) -> None:
    """A backup a person laid by hand -- the files and a manifest of the same
    form, ``made_by: manual`` -- is taken as the machine's. The pairs: a
    directory without a manifest, a file of another size -- refused before
    the plan, the problems named; ``panel:<id>`` is the Panel's, its check is
    the plan's first step."""
    laid = tmp_path / "laid"
    _a_backup(laid)
    document = json.loads((laid / MANIFEST).read_text())
    document["made_by"] = "manual"
    (laid / MANIFEST).write_text(json.dumps(document))
    ctx = Context(
        root=tmp_path / "opt" / "pridem",
        out=io.StringIO(),
        err=io.StringIO(),
        fs_root=tmp_path,
    )
    assert restore_source(ctx, str(laid)) == (laid.resolve(), None)
    assert restore_source(ctx, "panel:bk-1") == (
        tmp_path / "opt" / "pridem" / "backups" / "incoming" / "bk-1",
        "bk-1",
    )
    (laid / MANIFEST).rename(laid / "kept.json")
    with pytest.raises(Refused) as refused:
        restore_source(ctx, str(laid))
    assert "has no manifest.json" in str(refused.value.refusal)
    (laid / "kept.json").rename(laid / MANIFEST)
    (laid / "volumes" / "blank_files.tar").write_bytes(b"tar")
    with pytest.raises(Refused) as refused:
        restore_source(ctx, str(laid))
    assert "volumes/blank_files.tar: 3 bytes, not 27" in str(refused.value.refusal)
    with pytest.raises(Refused):
        restore_source(ctx, "panel:../etc")


def test_the_backup_timer_is_prod_s_by_its_policy(tmp_path: Path) -> None:
    """``pridem-backup.timer`` on prod with ``policies.backup.enabled`` alone;
    a box that no longer asks it has its files named to remove."""
    from passport_support import passport_example

    from pridem.stacks.passport import Passport

    data = passport_example()
    data["server"]["role"] = "prod"  # type: ignore[index]
    data["product"]["ref"] = "v1.0.0"  # type: ignore[index]
    data["policies"]["backup"]["enabled"] = True  # type: ignore[index]
    prod = Passport.model_validate(data)
    assert units(prod)[BACKUP_TIMER] == ("backup", "daily")
    data["server"]["role"] = "test"  # type: ignore[index]
    data["product"]["ref"] = "main"  # type: ignore[index]
    assert BACKUP_TIMER not in units(Passport.model_validate(data))  # prod's alone
    data["server"]["role"] = "prod"  # type: ignore[index]
    data["product"]["ref"] = "v1.0.0"  # type: ignore[index]
    data["policies"]["backup"]["enabled"] = False  # type: ignore[index]
    off = Passport.model_validate(data)
    assert BACKUP_TIMER not in units(off)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    (unit_dir / BACKUP_TIMER).write_text("[Timer]\n")
    assert unwanted(off, unit_dir) == [BACKUP_TIMER]
    assert unwanted(prod, unit_dir) == []


# --- B4: a server without the machine --------------------------------------------


def _laid(directory: Path) -> dict[str, bytes]:
    """The dumps a person laid by hand: of ``pg_dump -Fc``, of a server
    without the machine."""
    directory.mkdir(parents=True)
    dumps = {"db-entry-a.dump": b"PGDMP\x01a", "db-entry-b.dump": b"PGDMP\x01b!"}
    for name, data in dumps.items():
        (directory / name).write_bytes(data)
    return dumps


def test_probe_DM_228_a_backup_of_a_server_without_the_machine(
    tmp_path: Path,
) -> None:
    """``backup seal``: the dumps laid in a directory -- each ``db-<entry>.dump``
    of ``pg_dump -Fc`` -- made a backup of the machine's form: each file by
    its size and sha256, no ``toc`` (``made_by: foreign``), the manifest
    last; the restore takes it as its own. No verdict: it writes a file of the
    directory, nothing of the box. The pairs: a file that is not a dump -- a
    refusal, no manifest; a directory of nothing -- a refusal; a dump of the
    machine without its ``toc`` is no manifest."""
    laid = tmp_path / "old-server-backup"
    dumps = _laid(laid)
    blank_box(tmp_path)
    history = tmp_path / "opt" / "pridem" / "history"
    before = sorted(history.iterdir()) if history.exists() else []
    code, out, err = _cli(
        tmp_path,
        ["backup", "seal", str(laid), "--server", "old-server", "--role", "prod"],
        FakeRunner(),
    )
    assert code == 0, err
    manifest = read_manifest(laid)
    assert (manifest.server, manifest.role, manifest.made_by) == (
        "old-server",
        "prod",
        "foreign",
    )
    found = sorted((d.entry, d.bytes, d.sha256, d.toc) for d in manifest.databases)
    assert found == [
        (
            "entry-a",
            len(dumps["db-entry-a.dump"]),
            _sha(dumps["db-entry-a.dump"]),
            None,
        ),
        (
            "entry-b",
            len(dumps["db-entry-b.dump"]),
            _sha(dumps["db-entry-b.dump"]),
            None,
        ),
    ]
    assert problems(laid, manifest) == []
    assert "sha256" in out
    after = sorted(history.iterdir()) if history.exists() else []
    assert after == before  # no verdict: nothing of the box written
    ctx = Context(
        root=tmp_path / "opt" / "pridem",
        out=io.StringIO(),
        err=io.StringIO(),
        fs_root=tmp_path,
    )
    assert restore_source(ctx, str(laid)) == (laid.resolve(), None)
    # the pairs: a plain SQL dump beside them -- refused, the manifest gone
    (laid / "db-extra.dump").write_text("-- PostgreSQL database dump\n")
    code, out, err = _cli(
        tmp_path,
        ["backup", "seal", str(laid), "--server", "old-server", "--role", "prod"],
        FakeRunner(),
    )
    assert code == 1 and "db-extra.dump: not a dump of pg_dump -Fc" in err, err
    assert not (laid / MANIFEST).exists()
    empty = tmp_path / "empty"
    empty.mkdir()
    code, out, err = _cli(
        tmp_path,
        ["backup", "seal", str(empty), "--server", "old-server", "--role", "prod"],
        FakeRunner(),
    )
    assert code == 1 and "no db-<entry>.dump" in err, err
    document = json.loads(json.dumps(HEAD))
    document["databases"] = [
        {
            "entry": "x",
            "stack": "x",
            "file": "db-x.dump",
            "bytes": 1,
            "sha256": "0" * 64,
        }
    ]
    document["volumes"] = []
    with pytest.raises(ValueError, match="carries its toc"):
        BackupManifest.model_validate_json(json.dumps(document))


def test_probe_DM_228_a_backup_of_another_server_is_taken(tmp_path: Path) -> None:
    """The name and the role in a manifest are where the backup came from,
    not where it goes: ``install --restore`` and ``restore`` compare neither
    with the box's passport -- the backup of ``old-server`` (prod) goes onto
    ``a-box`` (test), and onto any other box."""
    blank_box(tmp_path, role="test", name="a-box")
    backup = _a_dump(tmp_path).parent
    document = json.loads((backup / MANIFEST).read_text())
    document["server"], document["role"] = "old-server", "prod"
    (backup / MANIFEST).write_text(json.dumps(document))

    class Refusing(FakeRunner):
        def run(self, argv, **kw):  # type: ignore[no-untyped-def]
            from pridem.runner import CommandNotStarted

            raise CommandNotStarted(tuple(argv), "refused by the test")

    code, out, err = _cli(tmp_path, ["--json", "restore", str(backup)], Refusing())
    verdict = json.loads(out)
    [scope] = [s for s in verdict["steps"] if s["name"] == "restore_scope"]
    assert scope["status"] == "ok" and scope["verify"]["from"] == "old-server"
    ctx = Context(
        root=tmp_path / "opt" / "pridem",
        out=io.StringIO(),
        err=io.StringIO(),
        fs_root=tmp_path,
    )
    assert restore_source(ctx, str(backup)) == (backup.resolve(), None)
