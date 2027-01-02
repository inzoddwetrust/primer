"""A backup that does not go holds no command of the server (DM-440, a test server,
02.01: the backup server silent, the agent's only loop sending a backup into it
for ever, ``declared`` and ``update`` in the queue not taken).

The Panel is ``StoragePanel``: ``LongPanel`` of the probes of DM-428 -- the
long-poll of ``primer-panel``'s ``queue.py`` -- with the backups as
``app/backups/agent.py`` of ``primer-panel@02ce67f`` keeps them: a second
offer of a run is the same backup and names the files held whole, a ``done`` of
a complete one is ``409``, a storage that takes no file is ``503``, one not set
is ``503`` to the offer. Its storage answers, refuses, is held until the test
lets it go, breaks the file half-way. ``fail`` answers any request instead of
the Panel. The agent, its time and its machine are those of DM-428; a file goes
through ``StoragePanel.upload`` -- the real transport is the last probe's.
"""

import datetime as dt
import hashlib
import http.client
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
from agent_support import AgentPanel, Clock, PridemInProcess, held_so_far, refused
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from identity_support import FakePanel, box_root, register, with_passport
from self_update_support import install_machine
from test_agent import SAMPLES, Pauses, Ticks, _a_run_over, _agent, _copies, _ids
from test_probe_DM_228 import _a_backup, _plan, _verdict
from test_probe_DM_428_handed import (
    RUN,
    SCALE,
    SELF_UPDATE,
    STATUS,
    UPDATE,
    LongPanel,
    Machine,
    World,
    _ended,
    _lock_seen,
    _until,
    agent_now,
)

from pridem.agent.client import END_S
from pridem.agent.history import Cursor, pending, read_cursor, write_cursor
from pridem.agent.service import Agent, journal_lines
from pridem.backup import MANIFEST, read_given
from pridem.events import Json
from pridem.report.codes import ExitCode
from pridem.runner import OnLine, Result
from pridem.steps.data import BackupPrune
from pridem.steps.identity import Answer, HttpTransport, PanelUnreachable

RUNS = [f"2026-12-0{day}T02:00:00Z-aa0{day}" for day in (4, 5, 6)]
DUMP = "db-blank.dump"
TAR = "volumes/blank_files.tar"


# --- the Panel with its storage ---------------------------------------------------


@dataclass
class StoragePanel(LongPanel):
    """``LongPanel`` and the backups (module docstring)."""

    storage: str = "answers"
    """``answers``, ``refuses`` (503), ``unset`` (503 to the offer), ``holds``
    (until ``let``), ``breaks`` (half a file, the connection gone), ``away``
    (no answer to an offer), ``rejects`` (422 to a file)."""
    let: threading.Event = field(default_factory=threading.Event)
    kept: dict[str, dict[str, bytes]] = field(default_factory=dict)
    """``run_id -> its files`` the storage holds whole."""
    wanted: dict[str, dict[str, str]] = field(default_factory=dict)
    complete: list[str] = field(default_factory=list)
    offers: list[str] = field(default_factory=list)
    puts: list[tuple[str, str]] = field(default_factory=list)
    sending: int = 0
    loses_done: int = 0
    """So many answers to ``done`` are lost on their way."""
    fail: Callable[[str, bytes], Answer | str | None] = lambda path, body: None
    asked: int = 0
    """Requests for a command."""

    def request(
        self,
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float | None,
    ) -> Answer:
        path = urlsplit(url).path
        where = path.removeprefix("/agent/v1/")
        if where == "commands/next":
            self.asked += 1
        said = self.fail(where, body)
        if isinstance(said, str):
            raise PanelUnreachable(said)  # type: ignore[arg-type]
        if said is not None:
            return said
        if where == "backups":
            return self._offer(body)
        if where.startswith("backups/") and where.endswith("/done"):
            return self._done(where.split("/")[1])
        return super().request(method, url, body, headers, timeout)

    def _offer(self, body: bytes) -> Answer:
        if self.storage == "away":
            self.offers.append("")
            raise PanelUnreachable("timed-out")
        offer = json.loads(body)
        run = str(offer["run_id"])
        self.offers.append(run)
        if self.storage == "unset":
            return Answer(503, b"{}")
        manifest = offer["manifest"]
        self.wanted[run] = {
            item["file"]: item["sha256"]
            for item in [*manifest["databases"], *manifest["volumes"]]
        }
        have = sorted(self.kept.setdefault(run, {}))
        return Answer(200, json.dumps({"backup_id": run, "have": have}).encode())

    def _done(self, run: str) -> Answer:
        if run in self.complete or set(self.kept[run]) != set(self.wanted[run]):
            return Answer(409, b"{}")
        self.complete.append(run)
        if self.loses_done:
            self.loses_done -= 1
            raise PanelUnreachable("reset")
        return Answer(204, b"")

    def upload(
        self, url: str, path: Path, headers: Mapping[str, str], timeout: float | None
    ) -> Answer:
        _, run, _, name = (
            unquote(urlsplit(url).path).removeprefix("/agent/v1/").split("/", 3)
        )
        self.puts.append((run, name))
        if self.storage == "refuses":
            return Answer(503, b"{}")
        if self.storage == "rejects":
            return Answer(422, b"{}")
        with path.open("rb") as file:
            got = file.read(3)
            if self.storage == "breaks":
                raise PanelUnreachable("reset")
            if self.storage == "holds":
                self.sending += 1
                self.let.wait(60)
                self.sending -= 1
            got += file.read()
        if hashlib.sha256(got).hexdigest() != self.wanted[run][name]:
            return Answer(422, b"{}")
        self.kept[run][name] = got
        return Answer(204, b"")

    def verdict_of(self, number: str) -> bool:
        return any(
            kept.envelope.verdict.command == number for kept in self.verdicts.values()
        )


@dataclass
class AnyVerb(Machine):
    """``Machine`` that runs every command of a verb but ``self-update`` as
    ``status``: a run with its journal and verdict -- the agent's part is the
    same. The command lines as the agent gave them stay in ``calls``."""

    def _in_process(
        self,
        line: object,
        command: tuple[str, ...],
        expect: tuple[int, ...],
        on_line: OnLine,
    ) -> Result:
        if "self-update" in command:
            assert isinstance(line, list)
            return super()._in_process(line, command, expect, on_line)
        at = command.index("--command") + 2
        as_status = [*command[:at], "status"]
        return super()._in_process(as_status, command, expect, on_line)


@dataclass
class StorageWorld(World):
    @property
    def store(self) -> StoragePanel:
        assert isinstance(self.panel, StoragePanel)
        return self.panel

    def backup(self, run_id: str) -> dict[str, bytes]:
        """A backup of the button, its run over and with the Panel."""
        _verdict(self.root, run_id)
        files = _a_backup(self.root / "backups" / run_id, run_id)
        held_so_far(self.root)
        return files

    def any_verb(self) -> AnyVerb:
        made = self.machine()
        return AnyVerb(
            made.fs_root, machine=made.machine, panel=self.panel, root=self.root
        )

    def serving(
        self, machine: Machine | None = None, stamp: list[float] | None = None
    ) -> tuple[Agent, threading.Event, threading.Thread]:
        agent, _, stop = self.agent(machine or self.any_verb(), stamp)
        agent.client.uploads = self.store
        return agent, stop, self.serve(agent, stop)

    def console(self) -> str:
        """A run of the console, over; its verdict not with the Panel."""
        before = {p.stem for p in (self.root / "history").glob("*.json")}
        PridemInProcess(self.fs_root).run(
            ["pridem", "--json", "status"], expect=(0, 1, 2), timeout=60,
            on_line=lambda *line: None,
        )  # fmt: skip
        [run] = {p.stem for p in (self.root / "history").glob("*.json")} - before
        return run


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[StorageWorld]:
    with_passport(tmp_path)
    assert register(tmp_path, monkeypatch, FakePanel()).code == 0
    root = box_root(tmp_path)
    install_machine(root, "v0.1.11")
    held_so_far(root)
    panel = StoragePanel(Clock(), window_s=2.0)
    panel.enrol(root)
    made = StorageWorld(tmp_path, panel)
    try:
        yield made
    finally:
        panel.let.set()
        for stop in made.stops:
            stop.set()


def _lines_about(world: StorageWorld, what: str) -> list[str]:
    return [line for line in world.said if what in line]


# --- 1, 2, 3: the commands beside a backup that does not go -----------------------


def test_probe_DM_440_a_silent_storage_holds_no_command(world: StorageWorld) -> None:
    """The case of 02.01: a green ``backup``, every file of it answered ``503``
    -- then ``declared`` and ``update`` in the queue. Both are taken and run
    while the storage takes nothing; the backup stays, not given."""
    world.backup(RUNS[0])
    world.store.storage = "refuses"
    machine = world.any_verb()
    world.serving(machine)
    _until(lambda: len(world.store.puts) >= 2)
    world.panel.queue += [
        {"verb": "declared", "args": {"ref": "v1.2.0"}},
        dict(UPDATE),
    ]
    _until(lambda: world.store.verdict_of("cmd-2"))
    assert world.store.verdict_of("cmd-1")
    assert [c[4:] for c in machine.calls] == [("declared", "v1.2.0"), ("update",)]
    assert world.store.complete == [] and read_given(world.root).given == []
    assert (world.root / "backups" / RUNS[0] / DUMP).is_file()


@pytest.mark.parametrize(
    "verb",
    ["status", "update", "backup", "rollback", "restart", "restore", "self-update"],
)
def test_probe_DM_440_commands_run_while_the_storage_is_away(
    world: StorageWorld, verb: str
) -> None:
    """The storage holds the file and says nothing: each command is taken and
    run meanwhile, its verdict with the Panel before the storage says a word."""
    world.backup(RUNS[0])
    world.store.storage = "holds"
    args, _ = SAMPLES[verb]
    command: dict[str, Json] = {"verb": verb, "args": args, "confirmed": True}
    world.serving()
    _until(lambda: world.store.sending == 1)
    world.panel.queue.append(dict(SELF_UPDATE) if verb == "self-update" else command)
    _until(lambda: world.store.verdict_of("cmd-1"))
    assert world.store.sending == 1 and world.store.complete == []


def test_probe_DM_440_a_run_is_stopped_while_the_storage_is_away(
    world: StorageWorld,
) -> None:
    """The same with a run of the console holding the box: ``stop-run`` reaches
    it at once."""
    world.backup(RUNS[0])
    world.store.storage = "holds"
    world.serving()
    _until(lambda: world.store.sending == 1)
    with _lock_seen(world.root):
        world.panel.queue.append({"verb": "stop-run", "args": {"run_id": RUN}})
        _until(lambda: world.panel.stopped == {"cmd-1": RUN})
    assert world.store.sending == 1


def test_probe_DM_440_a_command_in_the_middle_of_a_long_file(
    world: StorageWorld,
) -> None:
    """A file that takes minutes: a command that comes half-way runs at once,
    and the backup arrives whole -- each file once, byte for byte."""
    files = world.backup(RUNS[0])
    world.store.storage = "holds"
    world.serving()
    _until(lambda: world.store.sending == 1)
    world.panel.queue.append(dict(STATUS))
    _until(lambda: world.store.verdict_of("cmd-1"))
    assert world.store.complete == []
    world.store.let.set()
    _until(lambda: read_given(world.root).given == [RUNS[0]])
    assert world.store.kept[RUNS[0]] == files
    assert sorted(world.store.puts) == sorted((RUNS[0], name) for name in files)


# --- 4: the storage back ----------------------------------------------------------


def test_probe_DM_440_the_storage_back_every_backup_goes_once_oldest_first(
    world: StorageWorld,
) -> None:
    """Three backups waited out a storage that refuses: once it answers they go
    by themselves, the oldest first, each file and each ``done`` once; nothing
    more goes after. A connection broken half-way through a file is that file
    again, whole."""
    every = {run: world.backup(run) for run in RUNS}
    world.store.storage = "refuses"
    world.serving()
    _until(lambda: {run for run, _ in world.store.puts} == set(RUNS))
    world.store.storage = "breaks"
    _until(lambda: len(_lines_about(world, "no answer, reset")) == 3)
    world.store.storage = "holds"  # a mark between the tries and what goes
    _until(lambda: world.store.sending == 1)
    first = world.store.puts[-1]
    world.store.puts.clear()
    world.store.let.set()
    _until(lambda: read_given(world.root).given == RUNS)
    went = [first, *world.store.puts]
    # the round the storage came back in may have begun at a later one; each
    # goes once all the same
    assert sorted(went) == sorted((r, name) for r in RUNS for name in every[r])
    assert sorted(world.store.complete) == RUNS
    assert world.store.kept == every
    offers = len(world.store.offers)
    time.sleep(20 * SCALE)
    assert len(world.store.offers) == offers


def test_probe_DM_440_backups_go_oldest_first_past_the_ones_that_do_not(
    world: StorageWorld,
) -> None:
    """A round of four: the first has a manifest that does not read, the
    second's file is gone from the disk, the third's is not what its manifest
    says -- each said, and the one after goes. The one the Panel rejects is not
    sent again on the next rounds."""
    for run in RUNS:
        world.backup(run)
    last = "2026-12-07T02:00:00Z-aa07"
    world.backup(last)
    home = world.root / "backups"
    (home / RUNS[0] / MANIFEST).write_text("{")
    (home / RUNS[1] / DUMP).unlink()
    (home / RUNS[2] / DUMP).write_bytes(b"PGDMP\x00other")
    _, _, thread = world.serving()
    _until(lambda: read_given(world.root).given == [last])
    _until(lambda: world.store.offers.count(RUNS[1]) >= 4)
    assert world.store.complete == [last]
    assert world.store.puts.count((RUNS[2], DUMP)) == 1
    [damaged] = _lines_about(world, RUNS[0])
    assert "is not a manifest" in damaged
    [gone] = _lines_about(world, RUNS[1])
    assert gone == (
        f"backup {RUNS[1]}: not given: file {DUMP}: FileNotFoundError ENOENT"
    )
    [other] = _lines_about(world, RUNS[2])
    assert other == f"backup {RUNS[2]}: not given: file {DUMP}: answer 422"
    assert thread.is_alive()
    # and the order itself, all of them whole
    order = list(dict.fromkeys(world.store.offers))
    assert order == [RUNS[1], RUNS[2], last]


def test_probe_DM_440_a_done_whose_answer_was_lost_is_given(
    world: StorageWorld,
) -> None:
    """The Panel took ``done`` and its answer was lost: the next offer names
    every file, the next ``done`` is ``409`` -- the backup is recorded, no file
    of it sent again, and it is not offered any more."""
    files = world.backup(RUNS[0])
    world.store.loses_done = 1
    world.serving()
    _until(lambda: read_given(world.root).given == [RUNS[0]])
    assert world.store.complete == [RUNS[0]]
    assert len(world.store.puts) == len(files)
    assert world.store.offers == [RUNS[0], RUNS[0]]


def test_probe_DM_440_a_done_refused_for_a_file_not_held_is_not_given(
    world: StorageWorld,
) -> None:
    """The pair: ``409`` while the offer did not name every file is no
    "complete" -- nothing is recorded."""
    world.backup(RUNS[0])
    world.store.fail = lambda path, body: (
        Answer(409, b"{}") if path.endswith("/done") else None
    )
    agent, _, _ = world.agent(world.any_verb())
    agent.client.uploads = world.store
    assert agent.give_round(lambda: False) == (False, True)
    assert read_given(world.root).given == []


def test_probe_DM_440_a_panel_away_ends_the_round(world: StorageWorld) -> None:
    """No answer to the offer: one offer a round, not one a backup."""
    for run in RUNS:
        world.backup(run)
    agent, _, _ = world.agent(world.any_verb())
    agent.client.uploads = world.store
    world.store.storage = "away"
    assert agent.give_round(lambda: False) == (False, True)
    assert len(world.store.offers) == 1
    world.store.storage = "unset"  # an answer: every backup has its try
    assert agent.give_round(lambda: False) == (False, True)
    assert world.store.offers[1:] == RUNS


# --- 5: what else stands before the request for a command -------------------------

_BAD = Callable[[str], Callable[[str, bytes], Answer | str | None]]


def _on(end: str, said: Answer | str) -> _BAD:
    """``said`` to every request of the run that ends by ``end``, and to the
    batch that holds it."""

    def made(run: str) -> Callable[[str, bytes], Answer | str | None]:
        def fail(path: str, body: bytes) -> Answer | str | None:
            if path == f"runs/{run}/{end}":
                return said
            if end == "verdict" and path == "history" and run.encode() in body:
                return said
            return None

        return fail

    return made


def _batch(said: Answer | str) -> _BAD:
    return lambda run: lambda path, body: said if path == "history" else None


@pytest.mark.parametrize(
    ("bad", "held"),
    [
        (_batch(Answer(500, b"")), 3),
        (_batch(Answer(413, b"")), 3),
        (_batch(Answer(404, b"")), 3),
        (_batch("reset"), 3),
        (_on("verdict", Answer(500, b"")), 2),
        (_on("verdict", "timed-out"), 2),
        (_on("events", Answer(500, b"")), 2),
        (_on("events", "timed-out"), 2),
        (_on("events", Answer(413, b"")), 3),
        (_on("events", Answer(200, b'{"last_seq":0}')), 2),
    ],
)
def test_probe_DM_440_no_record_of_history_holds_the_queue(
    world: StorageWorld, bad: _BAD, held: int
) -> None:
    """Three runs of the console not with the Panel, one of them -- or their
    batch -- answered badly for ever: the agent asks for a command all the
    same, and every other run is held by the cursor.

    What is proven is that the agent ASKS. A run of a command whose verdict
    never goes is the Panel's to let go of (``Agent.sync``, KNOWN CEILING):
    the run here is the console's."""
    write_cursor(world.root, Cursor())
    runs = [world.console() for _ in range(3)]
    past = {p.stem for p in (world.root / "history").glob("*.json")} - set(runs)
    world.store.fail = bad(runs[1])
    world.panel.queue.append(dict(UPDATE))
    world.serving()
    _until(lambda: world.store.verdict_of("cmd-1"))
    good = set(runs) if held == 3 else {runs[0], runs[2]}

    def settled() -> bool:
        cursor = read_cursor(world.root)
        through = cursor.through or ""
        return all(r in cursor.held or r <= through for r in {*past, *good})

    _until(settled)
    if held == 2:
        cursor = read_cursor(world.root)
        assert runs[1] in pending(world.root, cursor, False)


@pytest.mark.parametrize("gone", ["history", "journal", "cursor"])
def test_probe_DM_440_a_file_of_the_box_that_fails_holds_no_queue(
    world: StorageWorld, gone: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verdict or a journal that cannot be read, a cursor that cannot be
    written -- said once, and the agent goes on: the other runs go, commands
    are taken. (A read that fails is planted: the box's root reads any file.)"""
    write_cursor(world.root, Cursor())
    runs = [world.console() for _ in range(3)]
    from pridem.agent import service
    from pridem.agent.envelope import envelope as real_envelope

    real_lines = service.journal_lines

    def envelope(root: Path, run_id: str, *, owner: int):  # type: ignore[no-untyped-def]
        if gone == "history" and run_id == runs[1]:
            raise OSError(5, "planted")
        return real_envelope(root, run_id, owner=owner)

    def lines(path: Path):  # type: ignore[no-untyped-def]
        if gone == "journal" and path.stem == runs[1]:
            raise OSError(5, "planted")
        return real_lines(path)

    def full(root: Path, cursor: Cursor) -> None:
        raise OSError(28, "planted")

    monkeypatch.setattr(service, "envelope", envelope)
    monkeypatch.setattr(service, "journal_lines", lines)
    if gone == "cursor":
        monkeypatch.setattr(service, "write_cursor", full)
    world.panel.queue.append(dict(UPDATE))
    _, _, thread = world.serving()
    _until(lambda: world.store.verdict_of("cmd-1"))
    _until(lambda: {runs[0], runs[2]} <= set(world.panel.verdicts))
    asked = world.store.asked
    _until(lambda: world.store.asked >= asked + 3)
    assert thread.is_alive()
    if gone == "cursor":
        assert _lines_about(world, "cursor") == [
            "history: the cursor not written: OSError ENOSPC"
        ]
        assert len(world.panel.verdicts) == len(
            list((world.root / "history").glob("*.json"))
        )
    else:
        # its verdict waits for no line; the run is held only with both
        assert (runs[1] in world.panel.verdicts) == (gone == "journal")
        assert runs[1] not in read_cursor(world.root).held
        assert _lines_about(world, runs[1]) == [f"run {runs[1]}: OSError EIO"]


def test_probe_DM_440_a_journal_evicted_keeps_no_verdict(world: StorageWorld) -> None:
    """``gc`` evicts the journal of a run not sent yet: its verdict goes, the
    run is held."""
    write_cursor(world.root, Cursor())
    run = world.console()
    (world.root / "journal" / f"{run}.jsonl").unlink()
    agent, _, _ = world.agent(world.any_verb())
    agent.sync()
    assert run in world.panel.verdicts
    assert run in read_cursor(world.root).held


def test_probe_DM_440_lines_not_taken_go_after_a_restart(world: StorageWorld) -> None:
    """The lines of a command's run answered ``500``, its verdict taken: the
    queue goes on, the run is not held; the verdict is not sent again. The
    agent restarted, the Panel mended -- every line arrives."""
    world.store.fail = lambda path, body: (
        Answer(500, b"") if path.endswith("/events") else None
    )
    world.panel.queue += [dict(UPDATE), dict(STATUS)]
    _, stop, thread = world.serving()
    _until(lambda: world.store.verdict_of("cmd-2"))
    runs = {
        kept.envelope.verdict.command: run for run, kept in world.panel.verdicts.items()
    }
    run = runs["cmd-1"]
    asked = world.store.asked
    _until(lambda: world.store.asked >= asked + 3)
    stop.set()
    _ended(thread)
    sent = [path for _, path in world.panel.requests]
    assert sent.count(f"/agent/v1/runs/{run}/verdict") == 1
    assert world.panel.lines.get(run) is None
    cursor = read_cursor(world.root)
    assert run in pending(world.root, cursor, False)
    world.store.fail = lambda path, body: None
    world.next_agent(lambda: run in read_cursor(world.root).held)
    journal = world.root / "journal" / f"{run}.jsonl"
    every = [line.seq for line in journal_lines(journal)]
    assert every and sorted(world.panel.lines[run]) == every


@pytest.fixture
def fs_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    with_passport(tmp_path)
    assert register(tmp_path, monkeypatch, FakePanel()).code == 0
    return tmp_path


def _the_panel(
    fs_root: Path, panel: AgentPanel, ticks: Ticks
) -> tuple[Agent, list[str]]:
    said: list[str] = []
    machine = PridemInProcess(fs_root)
    agent = _agent(fs_root, panel, machine, Pauses(panel.clock), said, ticks)
    return agent, said


@dataclass
class SlowPanel(AgentPanel):
    """A Panel whose every answer takes ``slow`` seconds of the agent's."""

    ticks: Ticks = field(default_factory=Ticks)
    slow: float = 40.0
    refuses: Callable[[str], Answer | str | None] = lambda path: None

    def request(
        self,
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float | None,
    ) -> Answer:
        if not url.endswith("/commands/next"):
            self.ticks.at += self.slow
        path = urlsplit(url).path
        said = self.refuses(path)
        if said is not None:
            self.requests.append((method, path))
            if isinstance(said, str):
                raise PanelUnreachable(said)  # type: ignore[arg-type]
            return said
        return super().request(method, url, body, headers, timeout)


def test_probe_DM_440_a_run_longer_than_a_portion_goes_on(
    fs_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every batch of lines takes longer than a turn's portion: each turn sends
    one and asks for a command; the next begins after the last line the Panel
    holds, never from the first; the run ends whole -- its lines by ``seq``,
    its verdict once, held."""
    monkeypatch.setattr("pridem.agent.service.BATCH", 2)
    ticks = Ticks()
    panel = SlowPanel(Clock(), ticks=ticks)
    agent, _ = _the_panel(fs_root, panel, ticks)
    path = _a_run_over(fs_root)
    run = path.stem
    head, *_, last = path.read_bytes().splitlines()
    more = [json.dumps({**json.loads(last), "seq": n}).encode() for n in range(2, 8)]
    path.write_bytes(b"\n".join([head, *more]) + b"\n")
    count = len(journal_lines(path))
    assert count == 7
    turns = 0
    while run not in read_cursor(box_root(fs_root)).held:
        before = len(panel.requests)
        agent.turn()
        turns += 1
        assert panel.requests[-1] == ("GET", "/agent/v1/commands/next")
        assert len(panel.requests) - before <= 3
        assert turns <= count
    assert turns > 1
    assert [start for _, start, _ in panel.batches] == list(range(1, count + 1, 2))
    assert sorted(panel.lines[run]) == list(range(1, count + 1))
    paths = [path for _, path in panel.requests]
    assert paths.count(f"/agent/v1/runs/{run}/verdict") == 1


@pytest.mark.parametrize("fails", [None, Answer(500, b""), "timed-out"])
def test_probe_DM_440_the_verdict_the_panel_waits_for_goes_first(
    fs_root: Path, fails: Answer | str | None
) -> None:
    """A past of the box longer than a portion, and the verdict of the last
    command behind it: it goes on the first turn, before the runs older than
    it. The pair: it fails for ever, by an answer or by none -- it is the
    first of every turn all the same, and the others go."""
    ticks = Ticks()
    panel = SlowPanel(Clock(), ticks=ticks)
    agent, _ = _the_panel(fs_root, panel, ticks)
    root = box_root(fs_root)
    before = {p.stem for p in (root / "history").glob("*.json")}
    PridemInProcess(fs_root).run(
        ["pridem", "--json", "--command", "cmd-9", "status"],
        expect=(0, 1, 2),
        timeout=60,
        on_line=lambda *line: None,
    )
    [run] = {p.stem for p in (root / "history").glob("*.json")} - before
    journal = root / "journal" / f"{run}.jsonl"
    old = _copies(fs_root, journal, _ids(run, -5, -4, -3))
    for one in old:  # runs of the console
        path = root / "history" / f"{one}.json"
        verdict = json.loads(path.read_text())
        del verdict["command"]
        path.write_text(json.dumps(verdict))
    write_cursor(root, Cursor())
    where = f"/agent/v1/runs/{run}/verdict"
    if fails:
        panel.refuses = lambda asked: fails if asked == where else None
    agent.turn()
    if not fails:
        assert set(panel.verdicts) == {run}
        return
    assert run not in panel.verdicts
    for _ in range(12):
        began = len(panel.requests)
        agent.turn()
        assert panel.requests[began] == ("POST", where)  # the first, every turn
    assert set(old) <= set(panel.verdicts) and run not in panel.verdicts


def test_probe_DM_440_a_panel_down_for_every_run_is_not_asked_of_each(
    fs_root: Path,
) -> None:
    """``500`` to everything of ``history/``: a turn stops after
    ``FAILED_IN_A_ROW`` and asks for its command; the next turn goes on with the
    runs not tried, so each has its try."""
    ticks = Ticks()
    panel = SlowPanel(Clock(), ticks=ticks, slow=0.0)
    agent, _ = _the_panel(fs_root, panel, ticks)
    runs = [_a_run_over(fs_root).stem for _ in range(8)]
    panel.refuses = lambda path: (
        Answer(500, b"") if "/runs/" in path or path.endswith("/history") else None
    )
    agent.turn()
    first = {p.split("/")[4] for _, p in panel.requests if "/runs/" in p}
    assert len(first) == 5
    assert panel.requests[-1][1].endswith("/commands/next")
    agent.turn()
    tried = {p.split("/")[4] for _, p in panel.requests if "/runs/" in p}
    assert set(runs) <= tried


def test_probe_DM_440_a_batch_taken_apart_keeps_to_the_portion(
    fs_root: Path,
) -> None:
    """A batch the Panel does not read, its every answer slow: the envelopes
    go one by one over several turns, a command asked for on each."""
    ticks = Ticks()
    panel = SlowPanel(Clock(), ticks=ticks)
    agent, _ = _the_panel(fs_root, panel, ticks)
    first = _a_run_over(fs_root)
    runs = _copies(fs_root, first, _ids(first.stem, -0.5, -0.4, -0.3, -0.2))
    panel.unreadable = {runs[0]}
    for _ in range(8):
        before = len(panel.requests)
        agent.turn()
        assert len(panel.requests) - before <= 4
        assert panel.requests[-1][1].endswith("/commands/next")
    assert {*runs[1:], first.stem} <= set(panel.verdicts)


def test_probe_DM_440_runs_that_always_fail_stand_behind_the_whole_ones(
    fs_root: Path,
) -> None:
    """Six runs answered ``500`` for ever, the oldest, and whole ones after:
    a turn ends after five failures, and every whole one goes all the same. The
    agent restarted -- its memory of who failed is gone, it begins with the
    same six -- and the whole ones that came meanwhile go too."""
    ticks = Ticks()
    panel = SlowPanel(Clock(), ticks=ticks, slow=0.0)
    agent, _ = _the_panel(fs_root, panel, ticks)
    first = _a_run_over(fs_root)
    root = box_root(fs_root)
    bad = _copies(fs_root, first, _ids(first.stem, -9, -8, -7, -6, -5, -4))
    for run in bad:  # their lines fail as their verdicts do
        lines = first.read_text().replace(first.stem, run)
        (root / "journal" / f"{run}.jsonl").write_text(lines)
    whole = _copies(fs_root, first, _ids(first.stem, -3, -2, -1))
    write_cursor(root, Cursor())

    def fails(path: str, body: bytes) -> bool:
        return any(run in path or run.encode() in body for run in bad)

    real = panel.request

    def request(
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float | None,
    ) -> Answer:
        path = urlsplit(url).path
        if fails(path, body):
            panel.requests.append((method, path))
            return Answer(500, b"")
        return real(method, url, body, headers, timeout)

    panel.request = request  # type: ignore[method-assign]
    agent.turn()
    assert not set(whole) & set(panel.verdicts)  # five failures, no further
    agent.turn()
    assert {*whole, first.stem} <= set(panel.verdicts)
    later = _copies(fs_root, first, _ids(first.stem, 1, 2))
    again, _ = _the_panel_again(fs_root, panel, ticks)
    again.turn()
    again.turn()
    assert set(later) <= set(panel.verdicts)
    assert not set(bad) & set(panel.verdicts)
    assert set(bad) <= set(pending(root, read_cursor(root), False))


def _the_panel_again(
    fs_root: Path, panel: AgentPanel, ticks: Ticks
) -> tuple[Agent, list[str]]:
    """Another agent on the same box: its cursor as it is."""
    said: list[str] = []
    machine, pauses = PridemInProcess(fs_root), Pauses(panel.clock)
    again = _agent(fs_root, panel, machine, pauses, said, ticks, past_held=False)
    return again, said


def test_probe_DM_440_an_unread_run_is_tried_once_a_day(fs_root: Path) -> None:
    """The daily try of a run the Panel cannot read is one, though the portion
    ended before it: made on a later turn, then not again."""
    ticks = Ticks()
    panel = SlowPanel(Clock(), ticks=ticks, slow=0.0)
    agent, _ = _the_panel(fs_root, panel, ticks)
    first = _a_run_over(fs_root)
    run = first.stem
    panel.unreadable = {run}
    agent.turn()
    path = ("POST", f"/agent/v1/runs/{run}/verdict")
    for _ in range(3):
        agent.turn()
    assert panel.requests.count(path) == 1
    others = _copies(fs_root, first, _ids(run, -0.5, -0.4))  # before it
    for one in others:
        lines = first.read_text().replace(run, one)
        (first.parent / f"{one}.jsonl").write_text(lines)
    ticks.at += 86400
    panel.slow = 40.0
    for _ in range(8):
        agent.turn()
    assert panel.requests.count(path) == 2
    assert set(others) <= set(panel.verdicts)


@pytest.mark.parametrize("said", [Answer(500, b""), "refused", refused("clock-skew")])
@pytest.mark.parametrize("verb", ["frobnicate", "stop-run", "key-look"])
def test_probe_DM_440_what_is_said_of_a_command_ends_with_its_term(
    world: StorageWorld, verb: str, said: Answer | str
) -> None:
    """A refusal, ``stopped``, ``key-asked`` answered badly for ever: repeated
    until the command's term and no longer -- the next command of the same loop
    is taken. The pause before it is never past the term."""
    world.store.fail = lambda path, body: said if "commands/cmd-1/" in path else None
    args: dict[str, Json] = {} if verb == "frobnicate" else {"run_id": RUN}
    agent, _, _ = world.agent(world.any_verb())
    clock, paused = world.panel.clock, []

    def pause(seconds: float) -> bool:
        paused.append(seconds)
        assert len(paused) < 50, "repeated with no end"
        clock.move(seconds)
        return True

    agent.pause = pause
    world.panel.queue.append({"verb": verb, "args": args})
    command = agent.client.next_command()
    assert command is not None
    agent.handle(command)
    assert sum(paused) == pytest.approx(600, abs=1)
    assert world.said[-1].endswith("the command's term is over: given up")
    world.panel.refusals["cmd-1"] = "expired"  # the Panel's own, ``expire_taken``
    world.panel.queue.append({"verb": verb, "args": args})
    command = agent.client.next_command()
    assert command is not None
    agent.handle(command)
    told = {**world.panel.refusals, **world.panel.stopped, **world.panel.key_asked}
    assert "cmd-2" in told


# --- 6: the runs beside the sending -----------------------------------------------


def test_probe_DM_440_runs_and_the_sending_do_not_meet(world: StorageWorld) -> None:
    """A backup is half-way to the storage. ``backup_prune`` of a run under the
    lock takes the given but the newest, never the one on its way; a new backup
    made meanwhile goes after it; the run of ``backup`` still going has no
    verdict and is not offered; what a restore brings (``incoming/``) is not
    offered. A run holds the box's lock: the sending goes on."""
    from pridem.backup import Given, write_given

    given = ["2026-12-01T02:00:00Z-aa01", "2026-12-02T02:00:00Z-aa02"]
    for run in given:
        world.backup(run)
    write_given(world.root, Given(given=given))
    world.backup(RUNS[0])
    _a_backup(world.root / "backups" / "incoming" / "bk-9")
    world.store.storage = "holds"
    world.serving()
    _until(lambda: world.store.sending == 1)
    with _lock_seen(world.root):
        outcome = _plan([BackupPrune(world.root)], "command")
        assert outcome.code is ExitCode.OK, outcome.steps
        _a_backup(world.root / "backups" / RUNS[1], RUNS[1])  # no verdict yet
        names = sorted(p.name for p in (world.root / "backups").iterdir())
        assert names == [given[1], RUNS[0], RUNS[1], "incoming"]
        world.store.let.set()
        _until(lambda: read_given(world.root).given == [*given, RUNS[0]])
        time.sleep(20 * SCALE)
        assert set(world.store.offers) == {RUNS[0]}
        _verdict(world.root, RUNS[1])  # its run is over
        _until(lambda: read_given(world.root).given == [*given, *RUNS[:2]])
    outcome = _plan([BackupPrune(world.root)], "command")
    assert outcome.code is ExitCode.OK, outcome.steps
    names = sorted(p.name for p in (world.root / "backups").iterdir())
    assert names == [RUNS[1], "incoming"]


def test_probe_DM_440_a_backup_taken_off_the_disk_on_its_way_ends_nothing(
    world: StorageWorld,
) -> None:
    """The directory of a backup removed by hand while it goes: the loop says
    it, and gives the next one."""
    import shutil

    world.backup(RUNS[0])
    world.store.storage = "holds"
    world.serving()
    _until(lambda: world.store.sending == 1)
    shutil.rmtree(world.root / "backups" / RUNS[0])
    world.store.let.set()
    _until(lambda: _lines_about(world, RUNS[0]) != [])
    world.backup(RUNS[1])
    _until(lambda: read_given(world.root).given == [RUNS[1]])


# --- 7: the agent's end -----------------------------------------------------------


@pytest.mark.parametrize("how", ["signal", "self-update"])
def test_probe_DM_440_the_end_cuts_the_sending_and_the_next_agent_gives_it(
    world: StorageWorld, how: str
) -> None:
    """The agent ends with a file half-way -- by a signal, by a ``self-update``
    with ``status`` behind it: it does not wait for the file, what the old
    sending does after is not recorded, the next agent runs the command and
    gives the backup whole."""
    files = world.backup(RUNS[0])
    world.store.storage = "holds"
    stamp: list[float] = []
    old, stop, thread = world.serving(stamp=stamp)
    _until(lambda: world.store.sending == 1)
    began = agent_now()
    if how == "signal":
        stamp.append(began)
        stop.set()
    else:
        world.panel.queue += [dict(SELF_UPDATE), dict(STATUS)]
        _until(lambda: old.replaced.is_set())
        began = agent_now()
    while thread.is_alive():
        time.sleep(0.001)
    # its own requests are answered in a moment: what would take END_S is a
    # wait for the file
    assert agent_now() - began < END_S - 15
    assert world.store.sending == 1
    world.store.storage = "answers"
    world.store.let.set()  # the process that is over goes on to its done
    _until(lambda: world.store.complete == [RUNS[0]])
    time.sleep(20 * SCALE)
    assert read_given(world.root).given == []
    _, _, after = world.serving()
    _until(lambda: read_given(world.root).given == [RUNS[0]])
    if how == "self-update":
        _until(lambda: world.store.verdict_of("cmd-2"))
    assert after.is_alive()
    assert world.store.kept[RUNS[0]] == files


# --- 8: the log -------------------------------------------------------------------


def test_probe_DM_440_the_log_says_which_backup_and_why_once(
    world: StorageWorld,
) -> None:
    """A line names the backup, the file and the answer; the same again is not
    said on the next tries; another reason is; and so is the backup given."""
    world.backup(RUNS[0])
    world.store.storage = "refuses"
    world.serving()
    _until(lambda: len(world.store.puts) >= 5)
    first = f"backup {RUNS[0]}: not given: file {DUMP}: answer 503"
    assert _lines_about(world, "backup ") == [first]
    world.store.storage = "unset"
    offers = len(world.store.offers)
    _until(lambda: len(world.store.offers) >= offers + 3)
    second = f"backup {RUNS[0]}: not given: the offer: answer 503"
    assert _lines_about(world, "backup ") == [first, second]
    world.store.storage = "answers"
    _until(lambda: read_given(world.root).given == [RUNS[0]])
    _until(lambda: len(_lines_about(world, "backup ")) == 3)
    assert "given to the Panel as" in _lines_about(world, "backup ")[-1]


def _certificate(directory: Path) -> tuple[Path, Path]:
    """A certificate of ``127.0.0.1`` signed by itself, and its key."""
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert, secret = directory / "cert.pem", directory / "key.pem"
    cert.write_bytes(made.public_bytes(serialization.Encoding.PEM))
    secret.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert, secret


@pytest.mark.parametrize("says", ["503", "nothing"])
@pytest.mark.parametrize("tls", [False, True])
def test_probe_DM_440_a_panel_that_answers_before_it_read_the_file_is_heard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tls: bool, says: str
) -> None:
    """A real socket, plain and under TLS, and a file bigger than its buffers:
    the Panel answers ``503`` without reading the body and closes -- the agent
    hears ``503``, not "no answer". The pair: closed with no word -- ``reset``."""
    server = socket.create_server(("127.0.0.1", 0))
    context = None
    if tls:
        cert, key = _certificate(tmp_path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))

    def answer() -> None:
        plain, _ = server.accept()
        link = context.wrap_socket(plain, server_side=True) if context else plain
        link.recv(4096)
        if says == "503":
            link.sendall(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 2\r\n"
                b"Connection: close\r\n\r\n{}"
            )
            link.shutdown(socket.SHUT_WR)  # as nginx closes on an unread body
            time.sleep(0.2)
        link.close()

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    big = tmp_path / "db-big.dump"
    with big.open("wb") as file:
        file.truncate(60_000_000)
    scheme = "https" if tls else "http"
    url = f"{scheme}://127.0.0.1:{server.getsockname()[1]}/agent/v1/x"
    try:
        if says == "503":
            assert HttpTransport().upload(url, big, {}, 30).status == 503
        else:
            with pytest.raises(PanelUnreachable) as away:
                HttpTransport().upload(url, big, {}, 30)
            assert away.value.cause == "reset"
    finally:
        thread.join(10)
        server.close()


def test_probe_DM_440_the_answer_after_a_break_is_not_waited_for_long(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sending broke, the other side says nothing and does not close: the
    request ends by ``EARLY_ANSWER_S``, not by the ten minutes of a file --
    ``reset``. (The break is planted in ``http.client``: a kernel that reports
    one reports the end of the reading with it.)"""
    from pridem.steps import identity

    assert identity.EARLY_ANSWER_S == 5
    monkeypatch.setattr(identity, "EARLY_ANSWER_S", 0.3)
    server = socket.create_server(("127.0.0.1", 0))
    real = http.client.HTTPConnection.send
    sent: list[int] = []

    def send(self: http.client.HTTPConnection, data: object) -> None:
        sent.append(1)
        if len(sent) > 1:  # the head went, the file breaks
            raise BrokenPipeError
        real(self, data)  # type: ignore[arg-type]

    monkeypatch.setattr(http.client.HTTPConnection, "send", send)
    file = tmp_path / "db.dump"
    file.write_bytes(b"x" * 100_000)
    url = f"http://127.0.0.1:{server.getsockname()[1]}/x"
    began = time.monotonic()
    try:
        with pytest.raises(PanelUnreachable) as away:
            HttpTransport().upload(url, file, {}, 20)
    finally:
        server.close()
    assert away.value.cause == "reset"
    assert 0.3 <= time.monotonic() - began < 10


def test_probe_DM_440_a_file_that_is_gone_is_not_a_panel_away(tmp_path: Path) -> None:
    """The file's own failure keeps its name: never "no answer" of the Panel."""
    with pytest.raises(FileNotFoundError):
        HttpTransport().upload("http://127.0.0.1:9/x", tmp_path / "gone", {}, 5)
