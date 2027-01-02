"""A command the agent took while the machine was replaced under it is not
lost (DM-428, velo-dev 26.12): run once by the next agent, or refused with a
reason -- and the queue does not wait ten minutes for its term.

The harness is this file's own. ``LongPanel`` is ``AgentPanel`` with the
long-poll of ``primer-panel``'s ``queue.py``: a request for a command is held
open -- up to its window, longer while a command of the server is taken and
has no verdict (the run is shorter than the window here) -- and while a
command that is not ``TO_A_RUN`` is taken, nothing else is given; its verdict
frees the queue, and the request open then gets the next. Giving is taking:
a command given into a request its agent no longer reads (``Wire.gone`` -- the
process has ended, its socket closed) is taken and lost, as on the Panel,
which does not see a client gone. Each agent has a wire of its own.

The agent runs in threads, its time scaled: an agent's second is ``SCALE`` of
the test's (``_pause``, ``agent_now``). Its machine (``Machine``) is the
machine in process on the box (``PridemInProcess``), ``self-update`` among it
real, of ``self_update_support``'s releases; a run of ``self-update`` holds
the box's lock for the agent to see (a process with the lock's file open, as
a run of another process is), so the stop's loop has its request open when
the run ends.
"""

import copy
import io
import json
import os
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import identity_support
import pytest
from agent_support import AgentPanel, Clock, PridemInProcess, held_so_far
from identity_support import (
    EXAMPLE,
    OTHER_TOKEN,
    FakePanel,
    box_root,
    register,
    with_passport,
)
from self_update_support import Releases, Spoil, install_machine, releases
from test_agent_service import _read_back, _started
from test_probe_DM_135_protocol import STATE
from test_probe_DM_242 import RUNNING, _connected, _panel

from pridem.agent.client import PanelClient
from pridem.agent.command import TO_A_RUN
from pridem.agent.service import Agent
from pridem.cli import run as cli
from pridem.events import Json
from pridem.identity import key_path, read_registration
from pridem.report.box_snapshot import BoxSnapshot
from pridem.report.refusal import Busy
from pridem.runner import (
    CommandTimedOut,
    FakeRunner,
    OnLine,
    Result,
    Stream,
    SubprocessRunner,
)
from pridem.state import LOCK
from pridem.steps.agent_service import UNIT
from pridem.steps.identity import Answer, PanelUnreachable
from pridem.steps.timers import UNIT_DIR
from pridem.verbs.panel import KeyAsked, Stopped

SCALE = 0.01
"""A second of the agent: ten milliseconds of the test."""
HEARTBEAT_S = 5
FROM = "file:///srv/releases/{tag}/install.sh"
SELF_UPDATE: dict[str, Json] = {
    "verb": "self-update",
    "args": {"tag": "v0.1.12", "source": FROM.format(tag="v0.1.12")},
}
STATUS: dict[str, Json] = {"verb": "status", "args": {}}
UPDATE: dict[str, Json] = {"verb": "update", "args": {}}
UNKNOWN: dict[str, Json] = {"verb": "frobnicate", "args": {}}
RUN = "2027-01-01T10:00:00Z-ab12"
WAIT_S = 10.0
"""The longest a test waits for the agent, in its own seconds."""


def _handed(root: Path) -> Path:
    """``agent/handed.json`` (``pridem.identity.handed_path``), named here so
    the probes run on ``primer@ba72390`` too."""
    return root / "agent" / "handed.json"


def agent_now() -> float:
    """The agent's ``monotonic``: the test's, in the agent's seconds."""
    return time.monotonic() / SCALE


def _pause(stop: threading.Event) -> Callable[[float], bool]:
    """The agent's pause in its seconds, cut short by ``stop`` (``pauser``)."""

    def pause(seconds: float) -> bool:
        end = time.monotonic() + seconds * SCALE
        while not stop.is_set():
            left = end - time.monotonic()
            if left <= 0:
                return True
            time.sleep(min(left, 0.002))
        return False

    return pause


def _until(what: Callable[[], bool], within: float = WAIT_S) -> None:
    end = time.monotonic() + within
    while not what():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.002)


# --- the Panel ---------------------------------------------------------------------


@dataclass
class LongPanel(AgentPanel):
    """``AgentPanel`` with the long-poll of ``queue.py`` (module docstring)."""

    window_s: float = 55.0
    """``queue.POLL_WINDOW_S``, in the agent's seconds."""
    held: bool = False
    """No command is given while set, and a request open is held -- up to
    the agent's own time for it: the test says when."""
    open: int = 0
    beat_held: bool = False
    """A heartbeat is held open -- up to its own time -- while set."""
    beats_open: int = 0
    past_timeout: frozenset[str] = frozenset()
    """Threads whose request for a command is held past the agent's own time
    for it -- a transport that breaks its timeout: the agent's end still keeps
    its limit."""
    knows_handed_unread: bool = True
    """``False`` -- a Panel whose machine knows no ``handed-unread``: a
    refusal that names it is not of its contract 4 (422)."""
    cond: threading.Condition = field(default_factory=threading.Condition)

    def _busy(self) -> bool:
        """A command of the server taken, not ``TO_A_RUN``, with no verdict,
        refusal or stop yet."""
        done = {kept.envelope.verdict.command for kept in self.verdicts.values()}
        return any(
            given["verb"] not in TO_A_RUN
            and number not in done
            and number not in self.refusals
            for number, given in self.given.items()
        )

    def _givable(self) -> bool:
        if self.held or not self.queue:
            return False
        return not self._busy() or self.queue[0]["verb"] in TO_A_RUN

    def request(
        self,
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float | None,
    ) -> Answer:
        path = urlsplit(url).path
        if path.endswith("/heartbeat"):
            self._hold_beat(timeout)
        if path.endswith("/refusal") and not self.knows_handed_unread:
            if b"handed-unread" in body:
                return Answer(422, b"")
        if method != "GET" or not path.endswith("/commands/next"):
            answer = super().request(method, url, body, headers, timeout)
            with self.cond:  # a verdict or a refusal may free the queue
                self.cond.notify_all()
            return answer
        began = agent_now()
        with self.cond:
            self.open += 1
            self.cond.notify_all()
            try:
                while True:
                    if self._givable():
                        return super().request(method, url, body, headers, timeout)
                    waited = agent_now() - began
                    timed = threading.current_thread().name not in self.past_timeout
                    if timed and timeout is not None and waited >= timeout:
                        raise PanelUnreachable("timed-out")  # the agent's socket
                    if waited >= self.window_s and not (self._busy() or self.held):
                        with self._lock:
                            self.requests.append((method, urlsplit(url).path))
                        return Answer(204, b"")
                    self.cond.wait(0.002)
            finally:
                self.open -= 1
                self.cond.notify_all()

    def _hold_beat(self, timeout: float | None) -> None:
        began = agent_now()
        with self.cond:
            self.beats_open += 1
            self.cond.notify_all()
            try:
                while self.beat_held:
                    if timeout is not None and agent_now() - began >= timeout:
                        raise PanelUnreachable("timed-out")
                    self.cond.wait(0.002)
            finally:
                self.beats_open -= 1

    def release(self) -> None:
        with self.cond:
            self.held = False
            self.cond.notify_all()

    def ran(self, number: str) -> bool:
        """``number`` has its verdict or its refusal."""
        done = {kept.envelope.verdict.command for kept in self.verdicts.values()}
        return number in done or number in self.refusals


@dataclass
class Wire:
    """One agent's connection to the Panel: once its process is ``gone``,
    an answer the Panel gives goes nowhere -- a command given then is taken
    and lost (``lost``)."""

    panel: LongPanel
    gone: bool = False
    lost: list[str] = field(default_factory=list)
    asked: list[str] = field(default_factory=list)
    """The paths of its requests, in order."""

    def request(
        self,
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float | None,
    ) -> Answer:
        self.asked.append(urlsplit(url).path)
        answer = self.panel.request(method, url, body, headers, timeout)
        if self.gone:
            if answer.status == 200 and url.endswith("/commands/next"):
                self.lost.append(json.loads(answer.body)["id"])
            raise PanelUnreachable("reset")
        return answer


# --- the machine ---------------------------------------------------------------------


@contextmanager
def _lock_seen(root: Path) -> Iterator[None]:
    """A process with the box's lock file open, not locked: the agent sees
    the box busy (``holders``) -- the run in this process does not show to
    it, and takes the lock itself."""
    lock = root / LOCK
    lock.touch(exist_ok=True)
    seen: list[str] = []
    fd = os.open(lock, os.O_RDONLY)
    try:
        runner = SubprocessRunner()
        runner.hold(fd)
        runner.run(
            ["sh", "-c", "setsid sleep 30 </dev/null >/dev/null 2>&1 & echo $!"],
            timeout=30,
            on_line=lambda stream, line, cut: seen.append(line),
        )
    finally:
        os.close(fd)
    pid = int(seen[0])
    _until(lambda: Path(f"/proc/{pid}/comm").read_text().strip() == "sleep")
    try:
        yield
    finally:
        os.kill(pid, signal.SIGKILL)
        _until(lambda: _gone(pid))


def _gone(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z"
    except (FileNotFoundError, ProcessLookupError):
        return True


@dataclass
class Machine(PridemInProcess):
    """The machine in process (``PridemInProcess``, its own commands those of
    ``releases``). ``self-update`` holds the lock for the agent to see until
    its stop's loop has a request open; ``update`` runs as ``status`` (a run
    with its journal and verdict on a box with no product -- the agent's part
    is the same); ``stop-run`` and ``key-look`` say what the machine says when
    they reach a run."""

    panel: LongPanel | None = None
    root: Path | None = None
    busy: bool = False
    """A run refused before it begins: the box busy (``box-busy``)."""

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
        if command[1:3] == ("--json", "stop-run"):
            self.calls.append(command)
            on_line(
                Stream.STDOUT, Stopped(stopped=RUN, pid=4242).model_dump_json(), False
            )
            return Result(command, 0)
        if command[1:3] == ("--json", "key-look"):
            self.calls.append(command)
            on_line(Stream.STDOUT, KeyAsked(key_asked=RUN).model_dump_json(), False)
            return Result(command, 0)
        if self.busy and "--command" in command:
            self.calls.append(command)
            said = Busy(refused="box-busy", holder_unread="starting", processes=[])
            on_line(Stream.STDOUT, said.model_dump_json(), False)
            return Result(command, 1)
        line = ["status" if word == "update" else word for word in command]
        if "self-update" in command and self.panel is not None:
            assert self.root is not None
            with _lock_seen(self.root):
                _until(lambda: self.panel is not None and self.panel.open > 0)
                result = self._in_process(line, command, expect, on_line)
            return result
        return self._in_process(line, command, expect, on_line)

    def _in_process(
        self,
        line: Sequence[str],
        command: tuple[str, ...],
        expect: tuple[int, ...],
        on_line: OnLine,
    ) -> Result:
        self.calls.append(command)
        out, err = io.StringIO(), io.StringIO()
        code = cli(
            list(line[1:]),
            root=self.fs_root / "opt" / "pridem",
            out=out,
            err=err,
            runner=self.machine,
            fs_root=self.fs_root,
        )
        for text in out.getvalue().splitlines():
            on_line(Stream.STDOUT, text, False)
        assert code in expect, (command, code, err.getvalue())
        return Result(command, code)

    def ran(self, number: str) -> list[tuple[str, ...]]:
        """The runs of the command ``number``."""
        return [c for c in self.calls if "--command" in c and number in c]


# --- the box and its agents --------------------------------------------------------


@dataclass
class World:
    fs_root: Path
    panel: LongPanel
    said: list[str] = field(default_factory=list)
    stops: list[threading.Event] = field(default_factory=list)
    wires: list[Wire] = field(default_factory=list)

    @property
    def root(self) -> Path:
        return box_root(self.fs_root)

    def machine(self, spoil: Spoil | None = None) -> Machine:
        made = releases("v0.1.11", "v0.1.12", v0_1_12=spoil or Spoil())
        return Machine(
            self.fs_root, machine=Releases(made), panel=self.panel, root=self.root
        )

    def agent(
        self, machine: Machine, stamp: list[float] | None = None
    ) -> tuple[Agent, Wire, threading.Event]:
        registration = read_registration(self.root)
        assert registration is not None
        wire = Wire(self.panel)
        self.wires.append(wire)
        stop = threading.Event()
        self.stops.append(stop)
        moment = stamp if stamp is not None else []
        agent = Agent(
            root=self.root,
            client=PanelClient(
                registration, key_path(self.root).read_bytes(), wire, self.panel.clock
            ),
            runner=machine,
            now=self.panel.clock,
            pause=_pause(stop),
            say=self.said.append,
            state=lambda: BoxSnapshot.model_validate(STATE),
            owner=os.geteuid(),
            heartbeat_s=HEARTBEAT_S,
            full_state_s=registration.full_state_s,
            monotonic=agent_now,
        )
        # set after: the agent of ba72390 has no stopped_at, and there the
        # probes are red by the loss, not by a keyword
        vars(agent)["stopped_at"] = lambda: moment[0] if moment else None
        return agent, wire, stop

    def serve(self, agent: Agent, stop: threading.Event) -> threading.Thread:
        thread = threading.Thread(target=agent.serve, args=(stop.is_set,), daemon=True)
        thread.start()
        return thread

    def next_agent(
        self, until: Callable[[], bool], machine: Machine | None = None
    ) -> tuple[Agent, Machine]:
        """The agent that starts after: served until ``until``, then
        stopped."""
        made = machine or self.machine()
        agent, _, stop = self.agent(made)
        thread = self.serve(agent, stop)
        _until(until)
        stop.set()
        thread.join(WAIT_S)
        assert not thread.is_alive()
        return agent, made


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    with_passport(tmp_path)
    assert register(tmp_path, monkeypatch, FakePanel()).code == 0
    root = box_root(tmp_path)
    install_machine(root, "v0.1.11")
    held_so_far(root)
    panel = LongPanel(Clock())
    panel.enrol(root)
    made = World(tmp_path, panel)
    try:
        yield made
    finally:
        for stop in made.stops:
            stop.set()


def _ended(thread: threading.Thread) -> None:
    thread.join(WAIT_S)
    assert not thread.is_alive(), "the agent did not end"


def _self_update(world: World, *queued: dict[str, Json], spoil: Spoil | None = None):  # type: ignore[no-untyped-def]
    """The agent serving, a ``self-update`` and ``queued`` behind it."""
    world.panel.queue += [SELF_UPDATE, *queued]
    machine = world.machine(spoil)
    agent, wire, stop = world.agent(machine)
    thread = world.serve(agent, stop)
    return agent, wire, stop, thread, machine


# --- 1: the case reproduced, both ways of the loss ------------------------------------


def test_probe_DM_428_a_command_in_the_hand_of_an_ending_agent_goes_to_the_next(
    world: World,
) -> None:
    """The way 1 of velo-dev, 26.12: ``self-update`` runs, a command is queued
    behind it; the stop's loop has its request open, and the verdict frees
    the queue: the command is given into that request and reaches the agent's
    hand -- after its queue's loop is over. The agent ends; the next one runs
    the command once, first. Red on ``primer@ba72390``: the command was in the
    hand of an agent that ended -- taken on the Panel, never run, never
    refused (its ``expires_at`` the only end)."""
    agent, wire, _, thread, old = _self_update(world, STATUS)
    _ended(thread)
    wire.gone = True
    assert agent.replaced.is_set()
    assert set(world.panel.given) == {"cmd-1", "cmd-2"}  # both taken
    assert wire.lost == [] and old.ran("cmd-2") == []
    _, new = world.next_agent(lambda: world.panel.ran("cmd-2"))
    assert len(new.ran("cmd-2")) == 1
    assert not _handed(world.root).exists()
    world.panel.assert_consumed()


def test_probe_DM_428_the_ending_agent_waits_for_its_open_request(
    world: World,
) -> None:
    """The way 2: the agent has decided to end -- the ``self-update`` went
    green -- and its stop's loop still has a request open; the Panel gives the
    command into it only then. The agent ends after that answer, not before:
    the command is in its hand and goes to the next agent, run once. The
    heartbeat goes on meanwhile. Red on ``primer@ba72390``: the agent ended
    with the request open; the Panel took the command into a socket nobody
    reads (``Wire.gone``)."""
    world.panel.queue += [SELF_UPDATE, STATUS]
    machine = world.machine()
    agent, wire, stop = world.agent(machine)

    def hold() -> None:  # no command behind the self-update until the test says
        _until(lambda: "cmd-1" in world.panel.given)
        with world.panel.cond:
            world.panel.held = True

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    thread = world.serve(agent, stop)
    _until(agent.replaced.is_set)
    _until(lambda: world.panel.open > 0)
    beats = len(world.panel.beats)
    thread.join(0.25)  # the agent ends now or waits for its request
    if not thread.is_alive():
        wire.gone = True
    world.panel.release()
    _until(lambda: "cmd-2" in world.panel.given)  # given into the open request
    _until(lambda: world.panel.open == 0)
    _ended(thread)
    wire.gone = True
    assert wire.lost == [], "given into a request the agent closed"
    assert len(world.panel.beats) > beats, "no heartbeat while it waited"
    assert machine.ran("cmd-2") == []
    _, new = world.next_agent(lambda: world.panel.ran("cmd-2"))
    assert len(new.ran("cmd-2")) == 1
    world.panel.assert_consumed()


# --- 2: run once by the new machine, or refused with a reason -------------------------


@pytest.mark.parametrize(
    "behind",
    ["status", "update", "self-update", "unknown", "expired", "signal", "busy"],
)
def test_probe_DM_428_the_new_machine_runs_it_once_or_refuses_it(
    world: World, behind: str
) -> None:
    """A command taken while the agent ends goes to the next agent: a command
    of the queue, ``update`` (the box free by then: no refusal of a busy box),
    another ``self-update`` -- run once, by the next machine, not by the one
    that ended; a verb the next machine has not -- ``verb-unknown``; the next
    machine up after the command's ``expires_at`` -- ``expired``. And the end
    by a signal (``systemctl restart`` of a ``self-update`` of the console, a
    stop): the command given into the queue's request after the signal is not
    begun by the agent that ends -- the next one runs it; so is the command
    that waits for a busy box when the signal comes."""
    if behind == "busy":
        world.panel.queue.append(STATUS)
        machine = world.machine()
        machine.busy = True
        stamp: list[float] = []
        agent, wire, stop = world.agent(machine, stamp)
        thread = world.serve(agent, stop)
        _until(lambda: len(machine.calls) >= 2)  # refused busy, tried again
        stamp.append(agent_now())
        stop.set()
        _ended(thread)
        wire.gone = True
        assert world.panel.refusals == {}, "refused, not left"
        machine.calls.clear()
        old = machine
    elif behind == "signal":
        world.panel.queue.append(STATUS)
        world.panel.held = True
        machine = world.machine()
        stamp = []
        agent, wire, stop = world.agent(machine, stamp)
        thread = world.serve(agent, stop)
        _until(lambda: world.panel.open > 0)  # the queue's request
        stamp.append(agent_now())
        stop.set()
        world.panel.release()
        _ended(thread)
        wire.gone = True
        assert machine.calls == [], "begun by the agent that ends"
        old = machine
    else:
        queued = {
            "status": STATUS,
            "update": UPDATE,
            "self-update": SELF_UPDATE,
            "unknown": UNKNOWN,
            "expired": STATUS,
        }[behind]
        agent, wire, _, thread, old = _self_update(world, queued)
        _ended(thread)
        wire.gone = True
    number = "cmd-1" if behind in ("signal", "busy") else "cmd-2"
    assert old.ran(number) == [] and wire.lost == []
    assert _handed(world.root).is_file()
    if behind == "expired":
        world.panel.clock.move(11 * 60)
    _, new = world.next_agent(lambda: world.panel.ran(number))
    if behind in ("unknown", "expired"):
        code = {"unknown": "verb-unknown", "expired": "expired"}[behind]
        assert world.panel.refusals == {number: code}
        assert new.ran(number) == []
    else:
        [line] = new.ran(number)
        verb = {"signal": "status", "busy": "status"}.get(behind, behind)
        assert verb in line, line
        assert world.panel.refusals == {}
        done = {k.envelope.verdict.command for k in world.panel.verdicts.values()}
        assert number in done
    assert not _handed(world.root).exists()
    world.panel.assert_consumed()


# --- 3, 4: the queue goes on, in its order --------------------------------------------


def test_probe_DM_428_the_queue_does_not_wait_its_term(world: World) -> None:
    """Behind the ``self-update``, two commands: the one taken while the
    agent ended is run by the next agent first, and the next command is given
    as soon as its verdict is in -- the Panel's clock never moves, no term is
    waited for (velo-dev: ten minutes, until the Panel expired the first).
    Red on ``primer@ba72390``: the first is never run, the second waits
    behind it."""
    _, wire, _, thread, _ = _self_update(world, STATUS, STATUS)
    _ended(thread)
    wire.gone = True
    began = agent_now()
    at = world.panel.clock()
    _, new = world.next_agent(lambda: world.panel.ran("cmd-3"))
    assert agent_now() - began < 300, "the queue waited"  # its term: 600
    assert world.panel.clock() == at
    assert len(new.ran("cmd-2")) == 1 and len(new.ran("cmd-3")) == 1
    world.panel.assert_consumed()


def test_probe_DM_428_two_commands_keep_their_order(world: World) -> None:
    """Two commands behind the ``self-update`` -- ``update`` taken while the
    agent ended, ``status`` after it: the next agent runs them in the order
    they were queued, each once -- the one left first, before it asks the
    Panel for any."""
    _, wire, _, thread, old = _self_update(world, UPDATE, STATUS)
    _ended(thread)
    wire.gone = True
    _, new = world.next_agent(lambda: world.panel.ran("cmd-3"))
    asked = world.wires[-1].asked
    first_verdict = next(i for i, path in enumerate(asked) if path.endswith("/verdict"))
    first_ask = next(i for i, path in enumerate(asked) if path.endswith("/next"))
    assert first_verdict < first_ask, asked
    runs = [c for c in new.calls if "--command" in c]
    assert [c[c.index("--command") + 1] for c in runs] == ["cmd-2", "cmd-3"]
    assert runs[0][-1] == "update" and runs[1][-1] == "status"
    assert old.ran("cmd-2") == old.ran("cmd-3") == []
    world.panel.assert_consumed()


# --- 5: never twice -------------------------------------------------------------------


@pytest.mark.parametrize("how", ["red", "again", "lost-between"])
def test_probe_DM_428_no_command_runs_twice(world: World, how: str) -> None:
    """- ``red``: the ``self-update`` went red -- nothing replaced, the agent
      goes on and runs the command itself; stopped after, it leaves nothing:
      the next agent runs it no more.
    - ``again``: the next agent ran it; the one after runs nothing.
    - ``lost-between``: the next agent took the file and was gone before the
      run -- the file is gone with it: never run twice, the Panel ends the
      command by its term (KNOWN CEILING of ``_take_left``).
    """
    if how == "red":
        agent, wire, stop, thread, old = _self_update(
            world, STATUS, spoil=Spoil(head="e" * 40)
        )
        _until(lambda: world.panel.ran("cmd-2"))
        assert not agent.replaced.is_set()
        stop.set()
        _ended(thread)
        assert len(old.ran("cmd-2")) == 1
        assert not _handed(world.root).exists()
        _, new = world.next_agent(lambda: True)
        assert new.ran("cmd-2") == []
        return
    _, wire, _, thread, _ = _self_update(world, STATUS)
    _ended(thread)
    wire.gone = True
    if how == "again":
        _, new = world.next_agent(lambda: world.panel.ran("cmd-2"))
        assert len(new.ran("cmd-2")) == 1
    else:
        taker, _, _ = world.agent(world.machine())
        taker._take_left()  # and gone: no serve
        assert not _handed(world.root).exists()
    _, after = world.next_agent(lambda: True)
    assert after.ran("cmd-2") == []


# --- 6: the commands of a run, as before ----------------------------------------------


def test_probe_DM_428_a_run_s_own_commands_are_as_before(world: World) -> None:
    """While a run holds the box the stop's loop runs ``stop-run`` and
    ``key-look`` at once and refuses ``update`` at once, box busy (DM-309,
    DM-377, DM-325) -- none of them left to the next agent when this one ends
    right after."""
    world.panel.queue += [
        {"verb": "stop-run", "args": {"run_id": RUN}},
        {"verb": "key-look", "args": {"run_id": RUN}},
        UPDATE,
    ]
    machine = world.machine()
    stamp: list[float] = []
    agent, wire, stop = world.agent(machine, stamp)
    with _lock_seen(world.root):
        thread = world.serve(agent, stop)
        _until(lambda: world.panel.ran("cmd-3") and len(world.panel.given) == 3)
        stamp.append(agent_now())
        stop.set()
        _ended(thread)
    assert world.panel.stopped == {"cmd-1": RUN}
    assert world.panel.key_asked == {"cmd-2": RUN}
    assert world.panel.refusals == {"cmd-3": "refused-before-run"}
    assert world.panel.reasons["cmd-3"]["refused"] == "box-busy"
    assert [c[2] for c in machine.calls] == ["stop-run", "key-look"]
    assert not _handed(world.root).exists()
    world.panel.assert_consumed()


# --- the end within its limit (the dispatcher's word 01.01) --------------------------


def test_probe_DM_428_the_end_is_within_its_limit_of_the_signal(world: World) -> None:
    """A signal comes while the agent has three requests open: the queue's
    (the box free when it asked), the stop's loop's (a run of another process
    took the lock after) and a heartbeat. The Panel gives a command into one
    of them after the signal and holds the other -- and the heartbeat -- up
    to the agent's own time for each: the agent ends within ``END_S`` of the
    signal, not the sum of its waits, and the command taken goes to the next
    agent, run once."""
    from pridem.agent.client import END_S

    world.panel.queue.append(STATUS)
    world.panel.held = True
    machine = world.machine()
    stamp: list[float] = []
    agent, wire, stop = world.agent(machine, stamp)
    thread = world.serve(agent, stop)
    _until(lambda: world.panel.open == 1)  # the queue's
    with _lock_seen(world.root):
        _until(lambda: world.panel.open == 2)  # and the stop's loop's
        with world.panel.cond:
            world.panel.beat_held = True
        _until(lambda: world.panel.beats_open == 1)
        stamp.append(agent_now())
        stop.set()
        time.sleep(30 * SCALE)
        world.panel.release()
        while thread.is_alive():
            time.sleep(0.001)
        ended = agent_now()
    wire.gone = True
    assert ended - stamp[0] <= END_S + 2, ended - stamp[0]
    assert ended - stamp[0] > 30, "the requests were not waited for"
    assert machine.calls == [] and wire.lost == []
    with world.panel.cond:
        world.panel.beat_held = False
    _, new = world.next_agent(lambda: world.panel.ran("cmd-1"))
    assert len(new.ran("cmd-1")) == 1
    world.panel.assert_consumed()


_STAMPED = """
import os, socket, sys, threading, time
from pridem.interrupt import Interrupt

interrupt = Interrupt()
with interrupt.install():
    for _ in range(3):
        threading.Thread(target=lambda: time.sleep(30), daemon=True).start()
    link = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30)
    print("ready", os.getpid(), flush=True)
    link.recv(1)
    print(interrupt.since, time.monotonic(), flush=True)
"""


def test_probe_DM_428_the_signal_is_stamped_at_once() -> None:
    """The moment the agent's end counts from: the handler of the signal
    stamps it itself -- at once, though the main thread waits in a request
    and other threads run -- not the first look at the flag after the
    request's answer. Measured in a process of its own: SIGTERM while the
    main thread reads a socket; the answer a second later."""
    server = socket.create_server(("127.0.0.1", 0))
    said: list[str] = []

    def child() -> None:
        SubprocessRunner().run(
            [sys.executable, "-c", _STAMPED, str(server.getsockname()[1])],
            timeout=30,
            on_line=lambda stream, line, cut: said.append(line),
        )

    thread = threading.Thread(target=child, daemon=True)
    thread.start()
    try:
        link, _ = server.accept()
        _until(lambda: bool(said))
        pid = int(said[0].split()[1])
        time.sleep(0.2)
        sent = time.monotonic()
        os.kill(pid, signal.SIGTERM)
        time.sleep(1.0)
        link.sendall(b"x")
        thread.join(10)
    finally:
        server.close()
    since, back = (float(word) for word in said[1].split())
    assert 0 <= since - sent < 0.2, since - sent
    assert back - since > 0.5  # stamped long before the answer came


# --- a restart waits for the agent's end past limits.command --------------------------


def _limited(fs_root: Path) -> None:
    """The box's passport copy with ``policies.limits.command: 1``."""
    data = copy.deepcopy(dict(EXAMPLE))
    policies = data.setdefault("policies", {})
    assert isinstance(policies, dict)
    limits = policies.setdefault("limits", {})
    assert isinstance(limits, dict)
    limits["command"] = 1
    with_passport(fs_root, data)


def _slow(argv: Sequence[str], timeout: float | None) -> None:
    """A restart or stop of the agent's service takes as long as the agent's
    end: a limit under it cuts the command, as the runner would."""
    if tuple(argv[:2]) in {("systemctl", "restart"), ("systemctl", "stop")}:
        if timeout is not None and timeout < 80:
            raise CommandTimedOut(tuple(argv), timeout, ())


@pytest.mark.parametrize("where", ["agent_restart", "agent_service", "reconnect"])
def test_probe_DM_428_a_restart_waits_for_the_agent_past_limits_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """``systemctl restart`` (or ``stop``) of the agent's service waits for
    the agent's end now -- its open request answered, up to 75 s. A passport
    with ``limits.command: 1`` does not cut it: ``agent_restart`` of a
    ``self-update`` of the console runs under ``limits.self_update``,
    ``agent_service`` of ``agent install`` and ``register --reconnect``'s
    stop under none -- systemd holds them by its own 90 s. Red on
    ``primer@ba72390``: the command cut at one second, the step red
    ``command-timed-out`` over a service systemd goes on restarting."""
    if where == "agent_restart":

        class SlowReleases(Releases):
            def run(self, argv, *, expect=(0,), timeout, cwd=None, env=None, on_line):  # type: ignore[no-untyped-def]
                _slow(argv, timeout)
                return super().run(
                    argv,
                    expect=expect,
                    timeout=timeout,
                    cwd=cwd,
                    env=env,
                    on_line=on_line,
                )

        install_machine(tmp_path / "opt" / "pridem", "v0.1.11")
        unit = tmp_path / UNIT_DIR / UNIT
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text("[Unit]\n")
        _limited(tmp_path)
        box = SlowReleases(releases("v0.1.11", "v0.1.12"), agent_active=True)
        out, err = io.StringIO(), io.StringIO()
        code = cli(
            ["--json", "self-update", "v0.1.12", "--from", FROM.format(tag="v0.1.12")],
            root=tmp_path / "opt" / "pridem",
            out=out,
            err=err,
            runner=box,
            fs_root=tmp_path,
        )
        assert code == 0, (err.getvalue(), out.getvalue()[-600:])
        assert box.restarted
        return

    class SlowFake(FakeRunner):
        def run(self, argv, *, expect=(0,), timeout, cwd=None, env=None, on_line):  # type: ignore[no-untyped-def]
            _slow(argv, timeout)
            return super().run(
                argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
            )

    if where == "agent_service":
        with_passport(tmp_path)
        assert register(tmp_path, monkeypatch, FakePanel()).code == 0
        _limited(tmp_path)
        out, err = io.StringIO(), io.StringIO()
        with SlowFake(*_started(), *_read_back()) as runner:
            code = cli(
                ["--json", "agent", "install"],
                root=box_root(tmp_path),
                out=out,
                err=err,
                runner=runner,
                fs_root=tmp_path,
            )
        assert code == 0, (err.getvalue(), out.getvalue()[-600:])
        return

    class SlowAge(identity_support.AgeRunner):
        def run(self, argv, *, expect=(0,), timeout, cwd=None, env=None, on_line):  # type: ignore[no-untyped-def]
            _slow(argv, timeout)
            return super().run(
                argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
            )

    home = _connected(tmp_path, monkeypatch)
    _limited(tmp_path)
    left = _handed(home)
    left.write_text('{"id": "cmd-7"}\n')  # a command of the old Panel, left
    monkeypatch.setattr(identity_support, "AgeRunner", SlowAge)
    ran = register(
        tmp_path,
        monkeypatch,
        _panel(),
        token=OTHER_TOKEN,
        argv=("--reconnect",),
        calls=RUNNING,
    )
    assert ran.code == 0, ran.err
    assert not left.exists(), "the old Panel's command kept for the new one"


# --- a file left that does not read as a command --------------------------------------


@pytest.mark.parametrize("panel_knows", [True, False])
def test_probe_DM_428_a_left_command_that_does_not_read_is_refused_by_its_id(
    world: World, panel_knows: bool
) -> None:
    """``agent/handed.json`` does not read as a command of this machine, its
    ``id`` in it: refused at once -- ``refused-before-run``, the reason
    ``handed-unread`` -- and the queue goes on; a Panel whose machine knows no
    such code (422) hears the refusal with no reason. The file is gone."""
    registration = read_registration(world.root)
    assert registration is not None
    world.panel.owners["cmd-9"] = registration.box_id
    world.panel.knows_handed_unread = panel_knows
    _handed(world.root).parent.mkdir(parents=True, exist_ok=True)
    _handed(world.root).write_text('{"id": "cmd-9", "verb": 5}\n')
    world.panel.queue.append(STATUS)
    _, new = world.next_agent(lambda: world.panel.ran("cmd-1"))
    assert world.panel.refusals["cmd-9"] == "refused-before-run"
    if panel_knows:
        assert world.panel.reasons["cmd-9"] == {
            "refused": "handed-unread",
            "params": {},
        }
    else:
        assert "cmd-9" not in world.panel.reasons
    assert len(new.ran("cmd-1")) == 1
    assert not _handed(world.root).exists()
    world.panel.assert_consumed()


def test_a_left_file_with_no_command_in_it_is_a_line_of_the_log(world: World) -> None:
    """No ``id`` to refuse by: a line of the agent's log, the file removed,
    the queue goes on (KNOWN CEILING of ``_take_left``)."""
    _handed(world.root).parent.mkdir(parents=True, exist_ok=True)
    _handed(world.root).write_text("not a command\n")
    world.panel.queue.append(STATUS)
    _, new = world.next_agent(lambda: world.panel.ran("cmd-1"))
    assert "handed.json: no command in it, removed" in world.said
    assert world.panel.refusals == {}
    assert len(new.ran("cmd-1")) == 1
    assert not _handed(world.root).exists()


def test_probe_DM_428_the_end_keeps_its_limit_when_a_request_does_not(
    world: World,
) -> None:
    """The limit is one, from the signal: the stop's loop's request held past
    the agent's own time for it (a transport that breaks its timeout), the
    queue's answered by its own -- the agent ends at ``END_S`` after the
    signal, not at the queue's end and ``END_S`` more."""
    from pridem.agent.client import END_S

    world.panel.held = True
    world.panel.past_timeout = frozenset({"pridem-stop"})
    stamp: list[float] = []
    agent, wire, stop = world.agent(world.machine(), stamp)
    thread = world.serve(agent, stop)
    _until(lambda: world.panel.open == 1)
    with _lock_seen(world.root):
        _until(lambda: world.panel.open == 2)
        stamp.append(agent_now())
        stop.set()
        while thread.is_alive():
            time.sleep(0.001)
        ended = agent_now()
    wire.gone = True
    world.panel.release()
    assert END_S - 2 <= ended - stamp[0] <= END_S + 2, (ended - stamp[0], world.said)


def test_the_long_poll_is_held_no_longer_than_the_end() -> None:
    """The long-poll's own time: ``poll_s`` and the margin -- the Panel's 60,
    70 -- and never past ``END_S`` (KNOWN CEILING of ``END_S``: a
    registration above 65)."""
    from pridem.agent.client import END_S, poll_time

    assert poll_time(60) == 70
    assert poll_time(65) == END_S == poll_time(85) == 75
