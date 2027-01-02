"""``pridem agent``: the agent of the box (``PRIMER-PANEL-TZ-2`` 5-10;
DM-141).

One process per box: it holds ``agent/agent.lock`` of the box's agent
directory by ``flock`` for its whole life; a second agent is refused, the
holder named. It never takes the box's lock: the verbs it runs take it.

Four loops, four threads:

- **The heartbeat** -- every ``heartbeat_s`` of the registration a light one
  (``light_beat``: the moment, the machine's version, the processes that hold
  the box's lock, the journals with no verdict, the last run of
  ``history/``), every ``full_state_s`` and after every run a full one, with
  the state of ``pridem state --json`` (DM-136) measured in the process.
- **The queue** -- while the box's lock is held (a run of the console or a
  timer) the agent does not ask for a command: it looks again in
  ``BUSY_PAUSE_S``. Free: first what of ``history/`` the Panel does not hold
  (``sync``, below), then -- whatever came of it -- the long-poll
  ``commands/next``; a 204 faster than
  ``QUIET_POLL_S`` is followed by a pause to it. A command is
  checked (``pridem.agent.command``) and refused by its code before any run,
  or run as the console would run it: ``pridem --json --command <id> <verb>
  ...``, a process of the runner. A run refused by a busy box (a race with
  the console) is run again every ``BUSY_PAUSE_S`` until ``expires_at``,
  then refused ``expired`` -- but ``update``, refused at once with the
  machine's ``box-busy`` (DM-325: one update at a time, a second one is told,
  never run after the first); another refusal of the command line before a run
  is a line of the agent's log and the refusal ``refused-before-run`` to the
  Panel (DM-231), its ``reason`` the object the machine printed (DM-241). One run at a
  time: the queue's loop asks for no command while one runs.
- **The stop** (DM-309, the owner's word 14.12) -- while the box's lock is held
  (a run of the agent's own, of the console, of a timer) this loop asks the
  queue: the Panel gives ``stop-run`` and ``key-look`` alone then; run at once,
  ``pridem --json stop-run <run_id>`` with no ``--command`` -- it writes no
  verdict; the Panel hears ``commands/<id>/stopped`` with the run signalled,
  or the machine's refusal (``refused-before-run``). The run stopped writes
  its own red verdict, which goes as any run's. ``key-look`` (DM-377: "Check
  the key" of the run that waits for one) goes the same way, its answer
  ``commands/<id>/key-asked``. ``update`` taken then is
  refused at once, ``refused-before-run`` with ``box-busy`` (DM-325). Any
  other command taken then is handed to the queue's loop, run there as a
  command taken while the box is busy; no more is asked for until it is. A
  run of the agent has no
  limit of the agent's own: ``policies.limits.run`` of the passport's copy,
  none without it (a run that hangs is stopped by ``stop-run``).
- **The backups** (DM-440) -- every backup of ``backup`` the Panel has not been
  given goes, the oldest first (``pridem/agent/backups.py``), beside whatever
  the other loops do, a run included: a backup is files that are ready. A file
  takes minutes, its storage may be silent for days (a test server, 02.01: the
  queue's loop sent them, and no command of the server was taken): no other
  loop knows of it. What does not go is a line of the log -- which backup, at
  what, why -- said again only when the reason is another.

The run's journal is the one whose header names the command, written since
the run began. Every ``STREAM_TICK_S`` the agent reads it whole and sends the
lines after the last ``seq`` the Panel holds with no gap, in batches of
``BATCH``; the Panel's answer is where it goes on. When the run is over the
rest of the lines go, then the verdict in its signed envelope (DM-140) --
one try; the next heartbeat is a full one.

**The machine replaced under the agent** (DM-163): a ``self-update`` the agent
ran as a command and that went green turns ``current`` to another release.
The agent sends that run's lines and verdict with the code it has in memory,
then ends; its service (``Restart=always``) starts ``pridem agent`` again --
the new machine -- and its first heartbeat says the new version. It does not
restart its service itself: that would take the running command down with
it.

**The agent's end** (DM-428) -- a ``self-update`` it ran, or a signal:
``systemctl restart`` of a ``self-update`` of the console, ``stop``, the
server going down. A request for a command open then is answered before the
agent ends: closed, the Panel would not see it gone and would give a command
into it, taken and lost until its ``expires_at`` -- ten minutes of a queue
that stands (velo-dev, 26.12). So the stop's loop ends with its request
answered, the queue's with its own, and the heartbeat goes on meanwhile; all
of it within ``END_S`` of the end's start -- the signal, stamped by its
handler, or the ``self-update`` -- 75 s, inside systemd's 90. A command taken
then and not begun -- in the stop's loop's hand, given into the queue's last
request, or waiting for a busy box -- is left to the next agent whole:
``agent/handed.json`` (0600, written by a rename, under ``agent.lock``). The
next agent takes it off the disk before anything else and runs it first, as a
command handed over -- checked, refused ``expired`` past its term,
``verb-unknown`` when its machine has no such verb -- then asks the queue: run
once or refused with a reason, and the queue does not wait for its term. One
that does not read as a command is refused by its ``id``
(``refused-before-run``, ``handed-unread``). A ``self-update`` that went red
replaces nothing: the agent goes on and runs the command itself. Its KNOWN
CEILING: ``_take_left``.

**No verdict lost** (part B): the cursor of ``history/``
(``pridem.agent.history``) says which runs the Panel holds. Before every
long-poll -- so when the agent starts and when the Panel is back -- every
pending run goes, oldest first: its lines while its journal lives, then its
envelope; envelopes in batches of ``HISTORY_BATCH`` by ``history``, a
batch the Panel does not take one by one. A run is held when the Panel has
both. None of it keeps the queue (DM-440): for ``PORTION_S`` of a turn, a run
that fails goes behind the others, and the command is asked for after
(``Agent.sync``). A run of the console, of a
timer, of a command whose verdict did not go, of a command whose run died
with the agent (its verdict written by ``recover`` of the next run under the
lock) -- all go the same way. The cursor's hour before ``through`` and its
KNOWN CEILING (a clock set back by more than it): ``pridem.agent.history``.

The Panel away: the queue's turn, the heartbeat and the round of the backups
-- each by its own -- are repeated after a
pause of 1, 2, 4 ... up to 300 s, with no end (``Backoff``); so are the codes
of the transport (``signature-bad``, ``box-unknown``, ``protocol-too-old``,
``protocol-too-new``, ``clock-skew``) -- the Panel mends them on its side. A
run goes on while the Panel is away; its lines and its verdict wait in
``history/`` and ``journal/``. A refusal of one run (``run-foreign``, an
answer not of contract 4) is kept in the cursor by its code.

The log of the agent says codes, verbs, command ids and run ids -- never a
body, never a value.
"""

import errno
import io
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import TextIO

from pydantic import TypeAdapter, ValidationError

from pridem import __version__
from pridem.agent.backups import Giver, give, record_given, waiting
from pridem.agent.client import (
    END_S,
    BaseMismatch,
    PanelClient,
    PanelDown,
    Refused,
    Unread,
)
from pridem.agent.command import TO_A_RUN, checked
from pridem.agent.envelope import EnvelopeRefused, envelope
from pridem.agent.history import (
    RETRY_UNREAD_S,
    UNREAD,
    Cursor,
    CursorDamaged,
    advanced,
    pending,
    read_cursor,
    write_cursor,
)
from pridem.files import atomic_write, fsync_dir, private_dir
from pridem.identity import AGENT_LOCK as AGENT_LOCK
from pridem.identity import (
    MODE,
    KeyDamaged,
    RegistrationDamaged,
    agent_dir,
    handed_path,
    load_seed,
    read_registration,
)
from pridem.identity import AgentRunning as AgentRunning
from pridem.identity import agent_lock as agent_lock
from pridem.protocol import (
    BackupOffer,
    Command,
    EventBatch,
    Heartbeat,
    HistoryBatch,
    RefusalCode,
    VerdictEnvelope,
)
from pridem.report.box_snapshot import BoxSnapshot
from pridem.report.refusal import REFUSAL, Busy, Coded
from pridem.report.refusal import busy as busy_refusal
from pridem.runner import Runner, RunnerError, Stream, SubprocessRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.passport import limits_of, load_passport
from pridem.state import (
    HISTORY,
    JOURNAL,
    LOCK,
    BoxBusy,
    HeaderLine,
    JournalLine,
    holders,
)
from pridem.steps.identity import HttpTransport, PanelUnreachable, Requests
from pridem.steps.passport import PASSPORT_COPY
from pridem.verbs.base import Context
from pridem.verbs.base import Refused as Refusal
from pridem.verbs.panel import KeyAsked, Stopped
from pridem.verbs.state import snapshot

BUSY_PAUSE_S = 5.0
STREAM_TICK_S = 1.0
BATCH = 200
QUIET_POLL_S = 1.0
"""A long-poll the Panel answers 204 faster than this is followed by a pause
to it: a Panel that holds no long-poll is not asked in a loop."""
HISTORY_BATCH = 20
JOIN_SLICE_S = 0.01
"""How often the end looks at a thread it waits for against its limit."""
SELF_UPDATE = "self-update"
"""The verb that replaces the machine under the agent (DM-163)."""
UPDATE = "update"
"""The verb refused at once while the box is busy, never run after the run
that holds it (DM-325, the owner's word 17.12): an update of a branch is one
run at a time, a second one is told the box is busy."""
BACKOFF_S = (1.0, 300.0)
"""The first pause after a failed request and the longest (TZ-2 10)."""
TRANSPORT: frozenset[RefusalCode] = frozenset(
    {
        "signature-bad",
        "box-unknown",
        "protocol-too-old",
        "protocol-too-new",
        "clock-skew",
    }
)
"""Refusals of any request by who sends it: repeated, never given up."""
TERM_S = 600.0
"""The term of a command on the Panel (``queue.EXPIRE_AFTER``): the limit of
what is said of one whose own cannot be read (``_refuse_unread``)."""
PORTION_S = 30.0
"""How long a turn sends ``history/`` before it asks for a command (DM-440):
the rest goes on the next turns, from where it stopped."""
FAILED_IN_A_ROW = 5
"""So many runs failed one after another -- it is the Panel, not a run: the
turn asks for its command, the rest waits for the next one."""
CURSOR = "cursor"
"""The cursor among the things ``_tell`` speaks of: no run has this id."""
MORE = "more"
"""Of a run's lines: the portion is over, the rest goes on the next turn."""
OFFER, DONE = "the offer", "done"
"""What of a backup's giving failed, in the agent's log; a file by its name."""
PUT_OFF = frozenset({413, 422})
"""Answers to a backup that say the backup itself cannot be taken -- a file
that is not what its manifest says: tried again when the agent starts and once
a day (``RETRY_UNREAD_S``), not its gigabytes every five minutes."""
STAMP = "%Y-%m-%dT%H:%M:%SZ"

_LINE: TypeAdapter[JournalLine] = TypeAdapter(JournalLine)


class Backoff:
    """Pauses of 1, 2, 4 ... up to 300 s after failed requests."""

    def __init__(self) -> None:
        self.next = BACKOFF_S[0]

    def reset(self) -> None:
        self.next = BACKOFF_S[0]

    def wait(self, pause: Callable[[float], bool]) -> bool:
        """Pause; ``False`` -- the agent stops."""
        seconds = self.next
        self.next = min(self.next * 2, BACKOFF_S[1])
        return pause(seconds)


def light_beat(
    root: Path, now: datetime, state: BoxSnapshot | None = None
) -> Heartbeat:
    """The heartbeat: what the box says of itself, measured as ``pridem
    state`` measures it; with ``state`` -- the full one."""
    history, journal = root / HISTORY, root / JOURNAL
    verdicts = {p.stem for p in history.glob("*.json")} if history.is_dir() else set()
    journals = (
        sorted(p.stem for p in journal.glob("*.jsonl")) if journal.is_dir() else []
    )
    found: dict[str, object] = {
        "measured_at": now.astimezone(UTC).strftime(STAMP),
        "machine_version": __version__,
        "lock_open_by": list(holders(root / LOCK)),
        "journals_without_verdict": [j for j in journals if j not in verdicts],
    }
    if verdicts:
        found["last_run_id"] = max(verdicts)
    if state is not None:
        found["state"] = state
    return Heartbeat.model_validate(found)


def journal_lines(path: Path) -> list[JournalLine]:
    """The whole lines of a journal in their order, up to the first that is
    not (a torn last line of a run going on, a damaged one)."""
    lines: list[JournalLine] = []
    for number, raw in enumerate(path.read_bytes().split(b"\n"), start=1):
        try:
            line = _LINE.validate_json(raw)
        except ValueError:
            break
        if line.seq != number:
            break
        lines.append(line)
    return lines


def journal_of(root: Path, command_id: str, since: float) -> Path | None:
    """The journal of the run of ``command_id``: its header names the
    command, it was written since ``since`` (a time of ``time.time``)."""
    directory = root / JOURNAL
    if not directory.is_dir():
        return None
    for path in sorted(directory.glob("*.jsonl")):
        try:
            if path.stat().st_mtime < since - 1:
                continue
            with path.open("rb") as file:
                header = _LINE.validate_json(file.readline())
        except (OSError, ValueError):
            continue
        if isinstance(header, HeaderLine) and header.command == command_id:
            return path
    return None


@dataclass
class Agent:
    """The agent of the box at ``root``; ``pause`` sleeps and says whether
    the agent goes on; ``say`` -- a line of its log."""

    root: Path
    client: PanelClient
    runner: Runner
    now: Callable[[], datetime]
    pause: Callable[[float], bool]
    say: Callable[[str], None]
    state: Callable[[], BoxSnapshot]
    owner: int
    heartbeat_s: int
    full_state_s: int
    executable: str = "pridem"
    fs_root: Path = Path("/")
    monotonic: Callable[[], float] = time.monotonic
    full_due: threading.Event = field(default_factory=threading.Event)
    replaced: threading.Event = field(default_factory=threading.Event)
    """A ``self-update`` the agent ran went green: the machine on disk is
    another; the agent ends and systemd starts it (DM-163)."""
    stopped_at: Callable[[], float | None] = lambda: None
    """``monotonic`` of the signal that stops the agent, stamped by its
    handler (``Interrupt.since``); ``None`` -- none came (DM-428)."""
    _replaced_at: float | None = None
    _over: Callable[[], bool] = lambda: False
    """Whether the agent ends: ``serve``'s ``over``."""
    _cursor: Cursor | None = None
    _retried: float | None = None
    _handed: Command | None = None
    """A command the stop's loop took while the box was busy and that is not
    ``stop-run``: the queue's loop runs it next."""
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _told: dict[str, str] = field(default_factory=dict)
    """The last line said of a run whose history did not go."""
    _at: dict[str, int] = field(default_factory=dict)
    """The last line of a run's journal the Panel said it holds: a portion
    goes on from it, never from the first line (DM-440)."""
    _verdict_held: set[str] = field(default_factory=set)
    """Runs whose verdict the Panel holds and whose lines it does not yet:
    pending still (``held`` is both), the verdict not sent again. In memory
    alone -- a new agent sends such a run whole, the Panel keeps the first."""
    _failed: dict[str, int] = field(default_factory=dict)
    """Runs that failed, by the number of the try: they go after the runs that
    did not, one by one, the longest waiting first."""
    _tries: int = 0
    _unread_due: set[str] = field(default_factory=set)
    """Runs given up as ``unread`` whose daily try is due and not made."""
    _of_command: dict[str, bool] = field(default_factory=dict)
    """Whether a pending run is a command's, by its verdict, read once."""
    _given_told: dict[str, str] = field(default_factory=dict)
    """The last line said of a backup, by the loop of the backups alone."""
    _put_off: dict[str, float] = field(default_factory=dict)
    """Backups the Panel cannot take as they are (``PUT_OFF``), by the moment
    of their next try."""
    _given_lock: threading.Lock = field(default_factory=threading.Lock)
    _ended: bool = False
    """The agent is over: the list of the backups given is the next one's."""

    # --- the heartbeat ----------------------------------------------------------

    def beat(self, full: bool) -> None:
        """One heartbeat to the Panel."""
        state = self.state() if full else None
        self.client.heartbeat(light_beat(self.root, self.now(), state))

    def beats(self, stopping: Callable[[], bool]) -> None:
        """The heartbeat's loop."""
        backoff = Backoff()
        last_full: datetime | None = None
        while not stopping():
            now = self.now()
            full = (
                last_full is None
                or (now - last_full).total_seconds() >= self.full_state_s
                or self.full_due.is_set()
            )
            if self._tried(partial(self.beat, full), "heartbeat"):
                backoff.reset()
                if full:
                    last_full = now
                    self.full_due.clear()
                if not self.pause(self.heartbeat_s):
                    return
            elif not backoff.wait(self.pause):
                return

    # --- the queue ----------------------------------------------------------------

    def turn(self) -> None:
        """One turn of the queue: a command the stop's loop handed over
        first; nothing while the box's lock is held, else one long-poll and
        the command it gives. What of ``history/`` does not go never keeps
        the request from going (DM-440); only the request's own failure raises
        to ``serve``."""
        handed = self._take_handed()
        if handed is not None:
            self._taken(handed)
            return
        if holders(self.root / LOCK):
            self.pause(BUSY_PAUSE_S)
            return
        self._synced()
        self._poll(self._taken)

    def _synced(self) -> None:
        """``sync``, its failure said -- once -- and never raised."""
        try:
            self.sync()
        except (PanelUnreachable, PanelDown, Refused, Unread) as failed:
            self._tell("", f"history: {_waits(failed)}")
        except (OSError, ValueError) as error:
            self._tell("", f"history: {_broken(error)}")
        else:
            self._told.pop("", None)

    def _tell(self, run_id: str, text: str) -> None:
        """A line of the log about ``run_id``, said when it is another than
        the last about it."""
        if self._told.get(run_id) != text:
            self._told[run_id] = text
            self.say(text)

    def _taken(self, command: Command) -> None:
        """A command of the queue's loop: run -- or, the agent ending, left to
        the next agent untouched (DM-428): taken and not begun."""
        if self._over():
            self._hand(command)
            return
        self.handle(command)

    def _poll(self, taken: Callable[[Command], None]) -> None:
        """One long-poll; the command it gives to ``taken``."""
        asked = self.monotonic()
        command = self.client.next_command()
        if command is not None:
            taken(command)
            return
        quick = self.monotonic() - asked
        if quick < QUIET_POLL_S:  # a Panel that holds no long-poll
            self.pause(QUIET_POLL_S - quick)

    # --- stop-run ------------------------------------------------------------------

    def watch(self) -> None:
        """One turn of the stop's loop (DM-309): while the box's lock is held
        -- a run of the agent's or of the console -- the long-poll goes on
        here, the Panel gives ``TO_A_RUN`` alone then; they run at once. Any
        other command taken here goes to the queue's loop, run there as a
        command taken while the box is busy; no more is asked for until it
        is. A failed request raises to ``stops``."""
        if self._has_handed() or not holders(self.root / LOCK):
            self.pause(BUSY_PAUSE_S)
            return
        self._poll(self._taken_busy)

    def _taken_busy(self, command: Command) -> None:
        if command.verb in TO_A_RUN:
            self.handle(command)
            return
        if command.verb == UPDATE and self._refused_busy(command):
            return
        self._hand(command)

    def _refused_busy(self, command: Command) -> bool:
        """``update`` taken while a run holds the box (DM-325): refused at once
        -- ``refused-before-run``, its reason the machine's own ``box-busy``
        from what the lock says -- never run after it. ``False`` -- the box is
        free by now: it goes to the queue as any command."""
        path = self.root / LOCK
        held = holders(path)
        if not held:
            return False
        found = checked(command, self.now())
        if isinstance(found, str):  # refused by its code, as any command
            self.handle(command)
            return True
        try:
            said = path.read_text(encoding="utf-8")
        except OSError:
            said = ""
        refused = busy_refusal(BoxBusy(said, tuple(held)))
        self.say(f"command {command.id}: the box is busy, update refused at once")
        self._deliver(
            partial(self.client.refuse, command.id, "refused-before-run", refused),
            "refusal",
            _term(command),
        )
        return True

    def _hand(self, command: Command) -> None:
        """``command`` to the queue's loop -- or, the agent ending, to the next
        agent (``_leave``). One at a time: the Panel gives one command of a
        server taken at once, but ``TO_A_RUN`` (part 1, 4)."""
        with self._lock:
            self._handed = command

    def _has_handed(self) -> bool:
        with self._lock:
            return self._handed is not None

    def _take_handed(self) -> Command | None:
        with self._lock:
            handed, self._handed = self._handed, None
            return handed

    def stops(self, stopping: Callable[[], bool]) -> None:
        """The stop's loop: turns, a pause after each failed request."""
        backoff = Backoff()
        while not stopping():
            if self._tried(self.watch, "stop-run"):
                backoff.reset()
            elif not backoff.wait(self.pause):
                return

    def _to_a_run(self, command: Command, argv: list[str]) -> None:
        """``stop-run``, ``key-look``: no journal, no verdict of its own -- the
        Panel hears that the run was reached (``commands/<id>/stopped``,
        ``commands/<id>/key-asked``) or the machine's refusal
        (``refused-before-run``)."""
        printed: list[str] = []
        try:
            result = self.runner.run(
                [self.executable, "--json", command.verb, *argv],
                expect=(0, 1, 2),
                timeout=None,
                on_line=lambda stream, text, cut: (
                    printed.append(text) if stream is Stream.STDOUT else None
                ),
            )
            code: int | None = result.code
        except RunnerError as error:
            self.say(f"command {command.id}: {type(error).__name__}")
            code = None
        reached = _reached(printed) if code == 0 else None
        if isinstance(reached, Stopped):
            self.say(f"command {command.id}: run {reached.stopped} is stopping")
            self._deliver(
                partial(self.client.stopped, command.id, reached.stopped),
                "stopped",
                _term(command),
            )
            return
        if isinstance(reached, KeyAsked):
            run_id = reached.key_asked
            self.say(f"command {command.id}: run {run_id} looks at its key")
            self._deliver(
                partial(self.client.key_asked, command.id, run_id),
                "key-asked",
                _term(command),
            )
            return
        refused = _refusal(printed)
        self.say(f"command {command.id}: the machine's refusal {refused.refused}")
        self._deliver(
            partial(self.client.refuse, command.id, "refused-before-run", refused),
            "refusal",
            _term(command),
        )

    def handle(self, command: Command) -> None:
        """A command taken: refused by its code, or run."""
        found = checked(command, self.now())
        if isinstance(found, str):
            code = found
            self.say(f"command {command.id} refused: {code}")
            self._deliver(
                partial(self.client.refuse, command.id, code),
                "refusal",
                _term(command),
            )
            return
        verb, argv = found
        if verb.name in TO_A_RUN:
            self._to_a_run(command, argv)
            return
        nobody = [] if command.attended else ["--unattended"]  # DM-377
        line = [self.executable, "--json", "--command", command.id, *nobody]
        line += [verb.name, *argv]
        while True:
            ran = self._run(command, line)
            if ran != "busy":
                return
            if self.now() > _term(command):
                self.say(f"command {command.id}: the box stayed busy: expired")
                self._deliver(
                    partial(self.client.refuse, command.id, "expired"),
                    "refusal",
                    _term(command),
                )
                return
            if not self.pause(BUSY_PAUSE_S):  # the agent ends: not begun
                self._hand(command)
                return

    def run_limit(self) -> float | None:
        """``policies.limits.run`` of the box's passport copy; none without
        it, or without a copy that reads (DM-309): a run that hangs is
        stopped by ``stop-run``."""
        copy = self.fs_root / PASSPORT_COPY
        try:
            passport = load_passport(copy) if copy.is_file() else None
        except (ContractError, OSError):
            passport = None
        return limits_of(passport).run

    def _run(self, command: Command, argv: list[str]) -> str:
        """Run ``argv`` and stream its journal; ``busy`` -- the box's lock
        refused it before a run."""
        printed: list[str] = []
        failed: list[RunnerError] = []
        ended: list[int] = []
        since = time.time()

        def work() -> None:
            try:
                result = self.runner.run(
                    argv,
                    expect=(0, 1, 2),
                    timeout=self.run_limit(),
                    on_line=lambda stream, text, cut: (
                        printed.append(text) if stream is Stream.STDOUT else None
                    ),
                )
                ended.append(result.code)
            except RunnerError as error:
                failed.append(error)

        worker = threading.Thread(target=work, name="pridem-run", daemon=True)
        worker.start()
        path: Path | None = None
        last = 0
        while True:
            alive = worker.is_alive()
            path = path or journal_of(self.root, command.id, since)
            if path is not None:
                last = self._stream_once(path, last)
            if not alive:
                break
            worker.join(STREAM_TICK_S)
        if failed:
            self.say(f"command {command.id}: {type(failed[0]).__name__}")
        if path is None:
            refused = _refusal(printed)
            if isinstance(refused, Busy) and command.verb != UPDATE:
                return "busy"  # it waits for the box, until its term
            self.say(f"command {command.id}: the machine's refusal {refused.refused}")
            self.say(f"command {command.id}: refused by the machine before a run")
            # the Panel hears it, and why -- no run, no verdict will ever come
            # (DM-231, DM-241)
            self._deliver(
                partial(self.client.refuse, command.id, "refused-before-run", refused),
                "refusal",
                _term(command),
            )
            return "refused"
        self.finish(path, last)
        if command.verb == SELF_UPDATE and ended == [0]:
            self.say(
                f"command {command.id}: the machine is the release now -- the "
                "agent ends, its service starts the new one"
            )
            self._replaced_at = self.monotonic()
            self.replaced.set()
        return "ran"

    def finish(self, path: Path, last: int) -> None:
        """A run that is over: its lines after ``last``, then its verdict --
        one try; what does not go stays pending for ``sync``. The next
        heartbeat a full one."""
        run_id = path.name.partition(".")[0]
        self.full_due.set()
        try:
            held = self._send_lines(path, last)
            lines = journal_lines(path)
            if lines and held < lines[-1].seq:
                raise NotHeld(held)
            sealed = self._sealed(run_id)
            if sealed is not None:
                self._verdict(sealed, whole=True)
        except (PanelUnreachable, PanelDown, Refused, Unread, NotHeld) as failed:
            self.say(f"run {run_id}: {_waits(failed)}")
        except (OSError, ValueError) as error:
            self.say(f"run {run_id}: {_broken(error)}")

    # --- history/ ------------------------------------------------------------------

    def sync(self) -> None:
        """What of ``history/`` the Panel does not hold, for ``PORTION_S`` at
        most: the verdict it waits for first, on every turn (``_awaited``; when
        it fails a batch of the others goes all the same), then the runs that
        never failed, oldest first, in batches, then those that did, one by
        one. A run is held when its verdict and its lines both are.

        One run's failure is its own (DM-440): said, the run left pending, the
        next one goes. No answer at all, or a refusal of the transport, ends
        the turn's sending and raises; so do ``FAILED_IN_A_ROW`` failures end
        it, with no raise.

        KNOWN CEILING -- (1) a run of a command whose verdict never goes -- the
        Panel answers it ``5xx`` for ever, the file of ``history/`` cannot be
        read or is refused as damaged: the agent asks for the next command, and
        the Panel gives none, the one before still ``taken`` there
        (``primer-panel``, ``queue.take_next``; ``expire_taken`` lets go of a
        run that died, and this one has its verdict on the disk). ``stop-run``
        and ``key-look`` are given all the same. (2) Status: acknowledged by
        design. (3) Task: none yet -- the rule is the Panel's, found by DM-440.
        (4) Trigger: a command ``taken`` on the Panel past its term, and the
        agent's line ``run <id>: waits for the Panel`` or ``no envelope`` of
        its run. (5) Fix then: the Panel expires a ``taken`` command whose run
        is no longer open on the box after a term, whatever its verdict. (6)
        Rejected: a verdict made up by the agent -- it signs what the run
        wrote, nothing else; the run dropped by the agent -- the Panel would
        not know of it."""
        cursor = self.cursor()
        now = self.monotonic()
        if self._retried is None or now - self._retried >= RETRY_UNREAD_S:
            self._retried = now
            self._unread_due = set(pending(self.root, cursor, True))
        self._unread_due -= set(cursor.held)
        runs = [
            run_id
            for run_id in pending(self.root, cursor, True)
            if run_id not in cursor.refused or run_id in self._unread_due
        ]
        self._forget(runs)
        until = now + PORTION_S
        awaited = self._awaited(runs)
        if awaited is not None:
            again = awaited in self._failed
            try:
                failed = self._send_runs([awaited], until, 0)
            except PanelUnreachable:
                if not again:
                    raise
                failed = 1  # its own, it may be: the others have their try
            # failed, it does not keep the others out, whatever time it took:
            # a batch of theirs goes on every turn
            if not failed and self.monotonic() >= until:
                return
        fresh = [r for r in runs if r not in self._failed and r != awaited]
        order = [
            fresh[start : start + HISTORY_BATCH]
            for start in range(0, len(fresh), HISTORY_BATCH)
        ]
        behind = [r for r in runs if r in self._failed and r != awaited]
        order += [[r] for r in sorted(behind, key=self._failed.__getitem__)]
        in_a_row = 0
        for batch in order:
            in_a_row = self._send_runs(batch, until, in_a_row)
            if in_a_row >= FAILED_IN_A_ROW or self.monotonic() >= until:
                return

    def _forget(self, runs: list[str]) -> None:
        """The memory of runs no longer pending."""
        left = {*runs, "", CURSOR}
        self._told = {r: text for r, text in self._told.items() if r in left}
        self._at = {r: seq for r, seq in self._at.items() if r in left}
        self._failed = {r: n for r, n in self._failed.items() if r in left}
        self._of_command = {r: c for r, c in self._of_command.items() if r in left}
        self._verdict_held &= left

    def _awaited(self, runs: list[str]) -> str | None:
        """The newest pending run of a command, its verdict not with the
        Panel: the Panel gives no other command until it has it, so that one is
        the first of every turn -- before the past of the box, and however
        often it failed."""
        for run_id in reversed(runs):
            if run_id not in self._of_command:
                path = self.root / HISTORY / f"{run_id}.json"
                try:
                    verdict = json.loads(path.read_bytes())
                except (OSError, ValueError):
                    continue  # said where it is sent
                self._of_command[run_id] = (
                    isinstance(verdict, dict) and verdict.get("command") is not None
                )
            if self._of_command[run_id]:
                return None if run_id in self._verdict_held else run_id
        return None

    def _mark(self, run_id: str, text: str | None) -> None:
        """A failure of ``run_id``: behind the others from now on."""
        self._tries += 1
        self._failed[run_id] = self._tries
        if text is not None:
            self._tell(run_id, f"run {run_id}: {text}")

    def _send_runs(self, runs: list[str], until: float, in_a_row: int) -> int:
        """The lines of ``runs``, then their envelopes; the failures in a row
        so far. A run whose lines do not go, or are more than the portion, does
        not keep its verdict: it goes, the lines stay owed."""
        sealed: list[VerdictEnvelope] = []
        whole: dict[str, bool] = {}
        for run_id in runs:
            if whole and self.monotonic() >= until:
                break
            whole[run_id] = False
            needed = run_id not in self._verdict_held
            try:
                one = self._sealed(run_id) if needed else None
                if needed and one is None:
                    continue
                if one is not None and run_id in self._failed:
                    # what failed before may be its lines: the verdict first
                    self._verdict(one, whole=False)
                    one = None
                    if run_id not in self._verdict_held:
                        continue  # given up, its code kept
                owed = self._lines(run_id, until)
            except (PanelUnreachable, PanelDown, Refused, Unread) as failed:
                self._mark(run_id, None if _transport(failed) else _waits(failed))
                if _transport(failed):
                    raise
                in_a_row += 1
            except (OSError, ValueError) as error:
                self._mark(run_id, _broken(error))
            else:
                if owed is None:
                    continue  # refused: given up, its code kept
                whole[run_id] = owed == ""
                if owed in ("", MORE):
                    in_a_row = 0
                else:
                    self._mark(run_id, owed)
                    in_a_row += 1
                if one is not None:
                    sealed.append(one)
                elif whole[run_id]:
                    self._keep([run_id], {})
            if in_a_row >= FAILED_IN_A_ROW:
                break
        return self._send_sealed(sealed, whole, until, in_a_row)

    def _send_sealed(
        self,
        sealed: list[VerdictEnvelope],
        whole: dict[str, bool],
        until: float,
        in_a_row: int,
    ) -> int:
        """The envelopes of a batch: together by ``history``; one answered by
        anything but its contract, one by one, to find whose -- within the
        portion, one at least."""
        if len(sealed) > 1:
            try:
                held = self.client.history(HistoryBatch(envelopes=sealed))
            except (PanelUnreachable, PanelDown, Refused, Unread) as failed:
                if _transport(failed):
                    for one in sealed:  # next time one by one
                        self._mark(one.verdict.run_id, None)
                    raise
            else:
                self._verdict_held |= set(held)
                if done := [run_id for run_id in held if whole.get(run_id)]:
                    self._keep(done, {})
                return 0
        for number, one in enumerate(sealed):
            if number and self.monotonic() >= until:
                break
            run_id = one.verdict.run_id
            try:
                self._verdict(one, whole[run_id])
            except (PanelUnreachable, PanelDown, Refused, Unread) as failed:
                self._mark(run_id, None if _transport(failed) else _waits(failed))
                if _transport(failed):
                    raise
                in_a_row += 1
                if in_a_row >= FAILED_IN_A_ROW:
                    break
            else:
                in_a_row = 0
        return in_a_row

    # --- the backups -----------------------------------------------------------------

    def givings(self, stopping: Callable[[], bool]) -> None:
        """The loop of the backups (DM-440): a round, then a look again in
        ``BUSY_PAUSE_S`` -- or, when something did not go and nothing did, a
        pause longer each time. Nothing of a round ends the loop: a thread that
        is gone gives no backup, and nobody hears of it."""
        backoff = Backoff()
        while not stopping():
            try:
                went, failed = self.give_round(stopping)
            except Exception as error:  # a defect too: said, the loop goes on
                self._tell_given("", f"backups: {_broken(error)}")
                went, failed = False, True
            else:
                self._given_told.pop("", None)
            if went or not failed:
                backoff.reset()
            if failed:
                goes_on = backoff.wait(self.pause)
            else:
                goes_on = self.pause(BUSY_PAUSE_S)
            if not goes_on:
                return

    def give_round(self, stopping: Callable[[], bool]) -> tuple[bool, bool]:
        """Every backup of ``backup`` not given yet, to the Panel, oldest
        first (``pridem/agent/backups.py``, DM-228): whether one went, whether
        one failed. A backup that does not go is said -- which, at what, why --
        and the next one is tried; no answer to an offer or a ``done`` ends the
        round: it is the Panel that is away. A file the connection broke under
        is one backup's failure."""
        client = self.client
        at = [""]

        def offer(made: BackupOffer) -> tuple[str, list[str]]:
            at[0] = OFFER
            accepted = client.offer(made)
            return accepted.backup_id, list(accepted.have)

        def upload(backup_id: str, name: str, path: Path, sha256: str) -> None:
            at[0] = f"file {name}"
            client.upload(backup_id, name, path, sha256)

        def done(backup_id: str) -> None:
            at[0] = DONE
            client.done(backup_id)

        giver = Giver(offer, upload, done)
        went = failed = False
        runs = waiting(self.root)
        self._given_told = {
            r: text for r, text in self._given_told.items() if r in {*runs, ""}
        }
        for run_id in runs:
            if stopping():
                break
            if self.monotonic() < self._put_off.get(run_id, 0.0):
                continue
            at[0] = "its manifest"
            say = partial(self._tell_given, run_id)
            not_given = f"backup {run_id}: not given: "
            try:
                went = give(self.root, run_id, giver, say, self._record) or went
            except (PanelUnreachable, PanelDown, Refused, Unread) as no:
                say(f"{not_given}{at[0]}: {_said(no)}")
                failed = True
                if isinstance(no, Unread) and no.status in PUT_OFF:
                    self._put_off[run_id] = self.monotonic() + RETRY_UNREAD_S
                if isinstance(no, PanelUnreachable) and at[0] in (OFFER, DONE):
                    break
            except (OSError, ValueError) as error:
                say(f"{not_given}{at[0]}: {_broken(error)}")
                failed = True
        return went, failed

    def _tell_given(self, run_id: str, text: str) -> None:
        """``_tell`` of the loop of the backups, its memory its own."""
        if self._given_told.get(run_id) != text:
            self._given_told[run_id] = text
            self.say(text)

    def _record(self, root: Path, run_id: str) -> None:
        """A backup given, into ``agent/backups.json`` -- never after the
        agent is over: the next one writes it then."""
        with self._given_lock:
            if not self._ended:
                record_given(root, run_id)

    def cursor(self) -> Cursor:
        """The cursor, read once; a damaged file said and taken as none."""
        if self._cursor is None:
            try:
                self._cursor = read_cursor(self.root)
            except CursorDamaged:
                self.say("history: agent/cursor.json cannot be read: all of it again")
                self._cursor = Cursor()
        return self._cursor

    def _keep(self, held: list[str], refused: dict[str, str]) -> None:
        old = self.cursor()
        merged = Cursor.model_validate(
            {
                **({"through": old.through} if old.through is not None else {}),
                "held": sorted({*old.held, *held}),
                "refused": {
                    **{r: c for r, c in old.refused.items() if r not in held},
                    **refused,
                },
            }
        )
        self._cursor = advanced(self.root, merged)
        try:
            write_cursor(self.root, self._cursor)
        except OSError as error:  # right in memory; a new agent sends them again
            self._tell(CURSOR, f"history: the cursor not written: {_broken(error)}")
        else:
            self._told.pop(CURSOR, None)

    def _sealed(self, run_id: str) -> VerdictEnvelope | None:
        """The envelope of ``run_id``; ``None`` -- it cannot be built, its code
        kept in the cursor."""
        try:
            return envelope(self.root, run_id, owner=self.owner)
        except EnvelopeRefused as no:
            self.say(f"run {run_id}: no envelope: {no.code}")
            self._keep([], {run_id: no.code})
            return None

    def _verdict(self, one: VerdictEnvelope, whole: bool) -> None:
        """One envelope by ``runs/<id>/verdict``; ``whole`` -- its lines are
        all with the Panel, the run is held. A refusal of the run and an answer
        not of contract 4 are kept by their code; the rest raises."""
        run_id = one.verdict.run_id
        try:
            self.client.verdict(run_id, one)
        except Refused as no:
            if no.code in TRANSPORT:
                raise
            self.say(f"run {run_id}: refused: {no.code}")
            self._keep([], {run_id: no.code})
        except Unread as unread:
            self.say(f"run {run_id}: an answer not of contract 4 ({unread.status})")
            self._unread_due.discard(run_id)
            self._keep([], {run_id: f"{UNREAD}{unread.status}"})
        else:
            self._verdict_held.add(run_id)
            if whole:
                self._keep([run_id], {})

    # --- a run's lines and its verdict -------------------------------------------

    def _lines(self, run_id: str, until: float) -> str | None:
        """The lines of a run that is over, from the last the Panel said it
        holds: ``""`` -- it holds all it takes of them, ``MORE`` -- the portion
        is over and the rest goes on the next turn, a reason -- they did not
        go; ``None`` -- the run is refused for good. At least one batch goes,
        whatever the portion: a run begun always goes on."""
        path = self.root / JOURNAL / f"{run_id}.jsonl"
        try:
            lines = journal_lines(path)
        except FileNotFoundError:  # evicted: a verdict outlives its journal
            return ""
        except OSError as error:
            return _broken(error)
        at = self._at.get(run_id, 0)
        while left := [line for line in lines if line.seq > at]:
            batch = EventBatch(from_seq=left[0].seq, events=left[:BATCH])
            try:
                held = self.client.events(run_id, batch)
            except PanelDown as down:
                return _waits(down)
            except Refused as no:
                if no.code in TRANSPORT:
                    raise
                self.say(f"run {run_id}: refused: {no.code}")
                self._keep([], {run_id: no.code})
                return None
            except Unread as unread:  # the lines are the Panel's to lose
                self.say(f"run {run_id}: lines unread ({unread.status})")
                return ""
            self._at[run_id] = held
            if held <= at:  # the next try goes from what it holds
                return _waits(NotHeld(held))
            at = held
            if self.monotonic() >= until and lines[-1].seq > at:
                return MORE
        return ""

    def _send_lines(self, path: Path, last: int) -> int:
        """The lines after ``last`` to the Panel; the last ``seq`` it holds."""
        run_id = path.name.partition(".")[0]
        lines = [line for line in journal_lines(path) if line.seq > last]
        while lines:
            batch = EventBatch(from_seq=lines[0].seq, events=lines[:BATCH])
            held = self.client.events(run_id, batch)
            if held <= last:  # the Panel holds no more: it is its to say why
                return held
            last = held
            lines = [line for line in lines if line.seq > held]
        return last

    def _stream_once(self, path: Path, last: int) -> int:
        """A tick of a run going on: what the Panel did not get, if it is
        there to get it."""
        try:
            return self._send_lines(path, last)
        except (PanelUnreachable, PanelDown, Refused, Unread, OSError):
            return last  # the rest goes when the run is over

    # --- delivery ---------------------------------------------------------------

    def _tried(self, action: Callable[[], None], what: str) -> bool:
        """``action`` once; whether it went, its failure said."""
        try:
            action()
        except PanelUnreachable as away:
            self.say(f"{what}: the Panel did not answer ({away.cause})")
            return False
        except PanelDown as down:
            self.say(f"{what}: the Panel answered {down.status}")
            return False
        except Refused as refused:
            self.say(f"{what}: refused: {refused.code}")
            return False
        except Unread as unread:
            self.say(f"{what}: an answer not of contract 4 ({unread.status})")
            return False
        return True

    def _deliver(self, action: Callable[[], None], what: str, until: datetime) -> bool:
        """``action`` -- what the Panel hears of a command taken -- until it
        goes, a pause after each failure; a refusal of the message itself gives
        it up, and so does ``until``, the command's term (DM-440): past it the
        Panel has the command expired and the message changes nothing, while
        the loop that repeats it takes no other command. ``False`` -- not
        delivered."""
        backoff = Backoff()
        while True:
            try:
                action()
                return True
            except Refused as refused:
                self.say(f"{what}: refused: {refused.code}")
                if refused.code not in TRANSPORT:
                    return False
            except Unread as unread:
                self.say(f"{what}: an answer not of contract 4 ({unread.status})")
                return False
            except PanelUnreachable as away:
                self.say(f"{what}: the Panel did not answer ({away.cause})")
            except PanelDown as down:
                self.say(f"{what}: the Panel answered {down.status}")
            except NotHeld as behind:
                self.say(f"{what}: the Panel holds up to seq {behind.seq}")
            left = (until - self.now()).total_seconds()
            if left <= 0:
                self.say(f"{what}: the command's term is over: given up")
                return False
            # not past the term: the loop is free by then
            if not backoff.wait(partial(self._pause_within, left)):
                return False

    def _pause_within(self, left: float, seconds: float) -> bool:
        return self.pause(min(seconds, left))

    # --- the whole ----------------------------------------------------------------

    def serve(self, stopping: Callable[[], bool]) -> None:
        """The loops until ``stopping`` -- or until the machine is replaced
        under the agent (``replaced``); first the command the agent before
        left, last the end (module docstring, DM-428)."""

        def over() -> bool:
            return stopping() or self.replaced.is_set()

        self._over = over
        self._take_left()
        ended = threading.Event()
        heart = threading.Thread(
            target=self.beats,
            args=(lambda: stopping() or ended.is_set(),),  # on until the end
            name="pridem-heartbeat",
            daemon=True,
        )
        heart.start()
        watcher = threading.Thread(
            target=self.stops, args=(over,), name="pridem-stop", daemon=True
        )
        watcher.start()
        if self.client.uploads is not None:
            # not joined: a file takes minutes, the end does not wait for it --
            # it dies with the process, the next agent gives the backup
            threading.Thread(
                target=self.givings, args=(over,), name="pridem-backups", daemon=True
            ).start()
        self.queue(over)
        deadline = self._end_began() + END_S
        # the stop's loop ends with its open request answered: closed before,
        # the Panel would give a command into it all the same (DM-428)
        self._join(watcher, deadline)
        self._leave()
        ended.set()
        self._join(heart, min(deadline, self.monotonic() + self.heartbeat_s + 1))
        with self._given_lock:  # ``agent.lock`` goes next
            self._ended = True

    def _join(self, thread: threading.Thread, until: float) -> None:
        """Wait for ``thread`` until ``until`` of the agent's ``monotonic``."""
        while thread.is_alive() and self.monotonic() < until:
            thread.join(JOIN_SLICE_S)

    def _end_began(self) -> float:
        """When the agent's end began: the signal that stops it, the
        ``self-update`` that replaced it -- the first; now, without either."""
        moments = [m for m in (self.stopped_at(), self._replaced_at) if m is not None]
        return min(moments) if moments else self.monotonic()

    def _leave(self) -> None:
        """The command taken and not begun, to the next agent: ``agent/
        handed.json`` under ``agent.lock``, written whole (DM-428)."""
        handed = self._take_handed()
        if handed is None:
            return
        try:
            private_dir(agent_dir(self.root))
            atomic_write(handed_path(self.root), handed.model_dump_json() + "\n", MODE)
        except OSError as error:  # its expires_at ends it on the Panel
            self.say(f"command {handed.id}: not left to the next agent ({error.errno})")
            return
        self.say(f"command {handed.id}: taken, not begun -- left to the next agent")

    def _refuse_unread(self, raw: bytes) -> None:
        """A command left that does not read as one: refused by its ``id`` --
        ``refused-before-run``, ``handed-unread`` -- so the queue goes on at
        once; no ``id`` -- a line of the log (``_take_left``). A Panel whose
        machine knows no ``handed-unread`` (422) hears the refusal with no
        reason."""
        try:
            found = json.loads(raw)
        except ValueError:
            found = None
        number = found.get("id") if isinstance(found, dict) else None
        if not isinstance(number, str) or not number:
            self.say(f"{handed_path(self.root).name}: no command in it, removed")
            return
        self.say(f"command {number}: left in a form this machine cannot read")
        # the longest its term may still be: the Panel's own (queue.py)
        until = self.now() + timedelta(seconds=TERM_S)
        reason = Coded(refused="handed-unread", params={})

        def with_reason() -> None:
            self.client.refuse(number, "refused-before-run", reason)

        def without() -> None:
            self.client.refuse(number, "refused-before-run")

        try:
            with_reason()
        except Unread:  # a Panel that knows no handed-unread
            self._deliver(without, "refusal", until)
        except (PanelUnreachable, PanelDown, Refused):
            self._deliver(with_reason, "refusal", until)

    def _take_left(self) -> None:
        """The command the agent before this one left: off the disk before
        anything -- never run twice -- then the first of the queue's loop, as
        one the stop's loop hands over: checked, its ``expires_at`` too, and
        run or refused, before any command is asked for (DM-428).

        KNOWN CEILING -- (1) the file goes before the run: an agent killed
        between the two loses the command until its ``expires_at`` on the
        Panel (``PRIMER-PANEL-TZ-2`` 6: a command taken and gone before its
        run). A file that does not read as a command and names no ``id`` --
        a line of the log alone. A machine older than DM-428 after it (a
        ``self-update`` back) does not know the file: it lies until a machine
        that does, which refuses it ``expired``. (2) Acknowledged by design.
        (3) DM-428. (4) Trigger: a command the Panel shows expired that the
        log says was left or taken by the next agent. (5) Fix then: the file
        kept until the run's journal names the command. (6) Rejected: the
        file removed after the run -- a command run twice, worse than one
        expired."""
        path = handed_path(self.root)
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return
        except OSError as error:
            self.say(f"{path.name}: cannot be read ({error.errno})")
            return
        path.unlink()
        fsync_dir(path.parent)
        try:
            command = Command.model_validate_json(raw)
        except ValidationError:
            self._refuse_unread(raw)
            return
        self.say(f"command {command.id}: left by the agent before -- first")
        self._hand(command)

    def queue(self, stopping: Callable[[], bool]) -> None:
        """The queue's loop: turns, a pause after each failed request."""
        backoff = Backoff()
        while not stopping():
            if self._tried(self.turn, "commands"):
                backoff.reset()
            elif not backoff.wait(self.pause):
                return


def _term(command: Command) -> datetime:
    return datetime.fromisoformat(command.expires_at)


def _broken(error: Exception) -> str:
    """What failed on the box itself, in the agent's words: no value."""
    name = errno.errorcode.get(getattr(error, "errno", None) or 0, "")
    return f"{type(error).__name__} {name}".strip()


def _waits(failed: Exception) -> str:
    return f"waits for the Panel ({_said(failed)})"


def _transport(failed: Exception) -> bool:
    """The Panel does not answer this box at all: no request will do better."""
    return isinstance(failed, PanelUnreachable) or (
        isinstance(failed, Refused) and failed.code in TRANSPORT
    )


def _said(failed: Exception) -> str:
    """A failure of a request in the agent's words: its code, no body."""
    if isinstance(failed, PanelUnreachable):
        return f"no answer, {failed.cause}"
    if isinstance(failed, PanelDown | Unread):
        return f"answer {failed.status}"
    if isinstance(failed, Refused):
        return f"refused: {failed.code}"
    return f"lines held to seq {failed}"


class NotHeld(Exception):
    """The Panel holds the lines of a run that is over up to ``seq`` only."""

    def __init__(self, seq: int) -> None:
        super().__init__(seq)
        self.seq = seq


def _reached(printed: list[str]) -> Stopped | KeyAsked | None:
    """What ``stop-run --json`` or ``key-look --json`` printed: the run it
    reached; ``None`` -- no line that reads."""
    for text in reversed(printed):
        for form in (Stopped, KeyAsked):
            try:
                return form.model_validate_json(text)
            except ValidationError:
                continue
    return None


def _refusal(printed: list[str]) -> Busy | Coded:
    """The machine's refusal: the last line of ``--json`` that is one
    (contract 2, ``cli-refusal.v1.json``); none that reads -- ``unread``,
    never a guess (DM-241)."""
    for text in reversed(printed):
        try:
            return REFUSAL.validate_json(text)
        except ValidationError:
            continue
    return Coded(refused="unread", params={})


def pauser(stopping: Callable[[], bool]) -> Callable[[float], bool]:
    """A pause cut short when the agent stops; ``False`` then."""

    def pause(seconds: float) -> bool:
        end = time.monotonic() + seconds
        while not stopping():
            left = end - time.monotonic()
            if left <= 0:
                return True
            time.sleep(min(left, 0.5))
        return False

    return pause


def run_agent(
    root: Path,
    out: TextIO,
    stopping: Callable[[], bool],
    *,
    fs_root: Path = Path("/"),
    runner: Runner | None = None,
    requests: Requests | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    owner: int | None = None,
    stopped_at: Callable[[], float | None] = lambda: None,
) -> int:
    """``pridem agent``: the agent of the box until ``stopping``;
    ``stopped_at`` -- when the signal that stops it came (DM-428)."""
    uid = os.geteuid() if owner is None else owner
    try:
        registration = read_registration(root)
    except RegistrationDamaged:
        raise Refusal("agent-registration-damaged") from None
    if registration is None:
        raise Refusal("agent-not-registered")
    try:
        seed = load_seed(root, uid)
    except (FileNotFoundError, KeyDamaged):
        raise Refusal("agent-key-damaged") from None
    try:
        transport = requests or HttpTransport()
        # a file of a backup goes as a stream -- by http.client alone (DM-228)
        uploads = transport if isinstance(transport, HttpTransport) else None
        client = PanelClient(registration, seed, transport, now, uploads)
    except BaseMismatch as mismatch:
        raise Refusal("agent-base-mismatch", {"mismatch": str(mismatch)}) from None
    machine = runner if runner is not None else SubprocessRunner()

    def say(text: str) -> None:
        out.write(f"agent: {text}\n")
        out.flush()

    def measured() -> BoxSnapshot:
        quiet = io.StringIO()
        return snapshot(Context(root, quiet, quiet, runner=machine, fs_root=fs_root))

    try:
        with agent_lock(root):
            say(f"box {registration.box_id}: the Panel {client.base}")
            Agent(
                root=root,
                client=client,
                runner=machine,
                now=now,
                pause=pauser(stopping),
                say=say,
                state=measured,
                owner=uid,
                heartbeat_s=registration.heartbeat_s,
                full_state_s=registration.full_state_s,
                fs_root=fs_root,
                stopped_at=stopped_at,
            ).serve(stopping)
    except AgentRunning as running:
        held = f" ({running})" if str(running) else ""
        raise Refusal("agent-running", {"held": held}) from None
    return 0
