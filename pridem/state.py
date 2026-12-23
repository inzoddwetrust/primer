"""Where the truth about runs lives on a box (contract 2 section 3).

``<root>/`` (``/opt/pridem`` on a box) holds:

- ``lock`` -- one active command per box: ``flock(LOCK_EX | LOCK_NB)``; a second
  command is refused with ``BoxBusy`` naming the holder -- the command written
  into the lock file and the processes that hold the lock now (``/proc``) --
  it never waits. The kernel drops the lock when the last descriptor of its
  open file is closed: the runner hands the descriptor (``lock_fd``) to every
  command, and ``pridem`` only closes its own at the end, never ``LOCK_UN``
  (which drops the lock for every holder of the open file at once, a process
  the command left behind too -- measured, DM-24): the box stays held while
  any process of the command lives, ``pridem`` gone by its end or by
  ``SIGKILL``.
  Every write below requires the lock; it is checked, not hoped for. One hold
  of the lock is one session: it opens one journal, a second is
  ``JournalTaken`` before anything is written.
- ``state.json`` -- composition, passport version, ``current`` of each stack,
  last ``run_id`` per verb; replaced by ``atomic_write`` (temp + fsync +
  rename + fsync of the directory).
- ``history/<run_id>.json`` -- every verdict, append-only: ``atomic_write``
  with ``exclusive`` links the temp file to the final name, so a name already
  taken is ``HistoryExists`` and the first verdict stays as it was. Nothing
  here edits or removes a verdict.
- ``journal/<run_id>.jsonl`` -- the header first (``run_id, verb, mode, args,
  actor, started, passport_version, composition_before``), created with it by
  ``atomic_write`` with ``exclusive`` before the first step, so no journal
  exists without one; then one JSON line per step event, log line and notice
  of the console (a key to add), each with its plan phase where it has one;
  last, after the verdict is in ``history/``, ``run_finished`` with the exit
  code and the result. Every line carries ``seq`` -- its number in the file,
  the header 1, no gap -- and ``at``, the moment it was written, UTC to the
  millisecond: the journal is the run's stream of events (DM-137), read by the
  agent and kept by the Panel by ``(run_id, seq)``. A journal without
  ``run_finished`` is a run that did not end: killed, cut by the power, or
  stopped by an error of the machine. Known secrets are cleaned on write. A
  line is flushed when written; the file is fsynced on every finished step,
  before the verdict, and when closed. A reader drops a torn last line (the
  writer died in it) and stops at the first damaged line after the header --
  a line of another form, a ``seq`` that is not its number, a line after
  ``run_finished`` -- naming it; a damaged header is ``JournalDamaged``.
  Journals are evicted oldest ``run_id`` first down to the passport's budget,
  quarantined ones (``<run_id>.jsonl.damaged``) with them; the journal of the
  current run is never evicted, and a verdict outlives its journal.

A run that ended without a verdict (journal, no verdict) is recovered under
the lock before a new journal opens: a red verdict whose steps are the
finished steps of the journal and whose ``incomplete`` is ``run/no-verdict``
with the last step the journal reached (``ended_at``, ``null`` before the
first), or ``run/journal-damaged`` with the damaged line (contract 2 rule 4). Its
``composition_before`` is the header's; its ``composition_after`` is what
``state.json`` holds at recovery -- a run may die between writing
``state.json`` and writing its verdict, so only the header knows the
composition before. A journal whose header is damaged cannot give a verdict (no verb, no
actor): it is quarantined and recovery goes on, so one bad file never blocks
the box.

``state.json`` is written only by ``Box.write_state`` and removed only by
``Box.remove_state`` (``destroy``). ``write_verdict``
records the last run of a verb in an existing ``state.json`` and never creates
it: a red first ``install`` must not leave a composition the box does not have.
"""

import contextlib
import fcntl
import json
import os
import secrets as token
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, TextIO

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from pridem.contract import Strict
from pridem.events import (
    Code,
    Event,
    Incomplete,
    Json,
    KeyAttempt,
    KeyNeeded,
    LogLine,
    Notice,
    Phase,
    PlanOutcome,
    RecipientNeeded,
    RunMode,
    Secrets,
    SecretsUnread,
    StepFinished,
    StepRecord,
    StepStarted,
)
from pridem.files import TEMP_SUFFIX, atomic_write, fsync_dir
from pridem.report.catalog import ENGLISH, Catalog
from pridem.report.codes import ExitCode
from pridem.report.schema import (
    Actor,
    CommandId,
    Composition,
    Moment,
    Reason,
    RunId,
    Text,
    Verdict,
    build_verdict,
)
from pridem.runner import Stream

STATE = "state.json"
STATE_SCHEMA = 1
"""The schema of ``state.json`` this machine reads and writes (DM-191). A
file with no ``schema`` is of schema 1 -- the form before DM-191 -- and at
schema 1 the field is not written: a machine older than DM-191 put back on the
box (``self-update`` back) reads the file as its own. The field appears with
schema 2."""
LOCK = "lock"
HISTORY = "history"
JOURNAL = "journal"
KEY_WAIT = "key-wait"
"""The mark of a run waiting for "Check the key": its run id (DM-377,
``pridem.press``); absent -- no run waits."""
_QUARANTINE_SUFFIX = ".damaged"
_DIR_MODE = 0o700
_FILE_MODE = 0o600


@dataclass(frozen=True)
class RunFinished:
    """The last line of a journal: the run ended and its verdict is in
    ``history/`` (DM-137)."""

    exit_code: ExitCode
    result: Literal["green", "incomplete", "red"]


JournalEvent = (
    StepStarted
    | StepFinished
    | LogLine
    | KeyNeeded
    | KeyAttempt
    | RecipientNeeded
    | SecretsUnread
)


class LockHolder(Strict):
    """What the lock's file says of the command that holds the box (DM-138):
    its run, its verb, who ran it, since when, and the Panel's command when
    it came from the queue. One line of JSON, written under the lock."""

    run_id: RunId
    verb: Text
    actor: Actor
    since: Moment
    command: CommandId | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    pid: Annotated[int, Field(ge=1)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    """The process of the command (DM-309): ``stop-run`` signals it; absent --
    a machine before it holds the lock."""


class BoxBusy(Exception):
    """Another command holds the box. ``holder`` -- the command that took it,
    as the lock's file says; ``None`` with ``unread``: ``starting`` -- the
    file is empty, a command took the lock and is writing it; ``unreadable``
    -- the file says something else (a machine of an earlier version holds
    it): no holder is made up. ``processes`` -- ``pid N (comm)`` of each
    process that holds its descriptor now, a process a command left behind
    among them."""

    def __init__(self, held: str, processes: tuple[str, ...] = ()) -> None:
        self.held = held
        self.processes = processes
        self.holder: LockHolder | None = None
        self.unread: Literal["starting", "unreadable"] | None = None
        if not held.strip():
            self.unread = "starting"
            said = "a command is starting"
        else:
            try:
                self.holder = LockHolder.model_validate_json(held)
            except ValueError:
                self.unread = "unreadable"
                said = held.strip()
            else:
                by = f", command {self.holder.command}" if self.holder.command else ""
                said = f"{self.holder.verb} {self.holder.run_id}{by}"
        held_by = f"; held by {', '.join(processes)}" if processes else ""
        super().__init__(f"the box is busy: {said}{held_by}")


def holders(path: Path) -> tuple[str, ...]:
    """``pid N (comm)`` of every other process with ``path`` open, read from
    ``/proc``; a process whose ``fd`` cannot be read (gone, another user) is
    left out."""
    try:
        inode = path.stat()
    except OSError:
        return ()
    found: list[str] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            fds = list((entry / "fd").iterdir())
        except OSError:
            continue
        for fd in fds:
            try:
                target = fd.stat()
            except OSError:
                continue
            if (target.st_dev, target.st_ino) == (inode.st_dev, inode.st_ino):
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8").strip()
                except OSError:
                    comm = "?"
                found.append(f"pid {entry.name} ({comm})")
                break
    return tuple(sorted(found, key=lambda text: int(text.split()[1])))


class NotLocked(RuntimeError):
    """A write to the box outside the lock."""


class JournalTaken(RuntimeError):
    """This hold of the lock has opened its journal: one run, one journal."""


class HistoryExists(FileExistsError):
    """A verdict with this run_id is already in history/; history is append-only."""


class RunIdTaken(FileExistsError):
    """No free run id in this second after ``RUN_ID_TRIES`` draws."""


RUN_ID_TRIES = 16


class JournalDamaged(ValueError):
    """The header line of a journal is not a valid journal header."""


class VerdictDamaged(ValueError):
    """A file in ``history/`` cannot be read as a verdict; the text never quotes it."""


class StateDamaged(ValueError):
    """``state.json`` is there but cannot be read, and it is left as it is.

    Only a ``Box`` that may quarantine (a verb that writes the composition)
    puts a file that is no JSON in quarantine instead. The message never
    quotes the file: it names the kind of damage only.
    """


class StateSchema(ValueError):
    """``state.json`` is of another schema than this machine's (DM-191): a
    machine of another release wrote it. Nothing reads it as data and nothing
    writes it; the file stays as it is, byte for byte."""

    def __init__(self, found: int) -> None:
        super().__init__(f"state.json is of schema {found}, not {STATE_SCHEMA}")
        self.found = found


class StateStamp(BaseModel):
    """The schema of a ``state.json``, read from a file of any machine: the
    fields it does not know are ignored (``extra="ignore"``) -- a file a newer
    machine wrote is told by its stamp, never taken for damage. Only the stamp
    is read this way; the state of this machine's schema is ``BoxState``,
    closed (DM-191)."""

    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)
    schema_: Annotated[int, Field(ge=1)] = Field(default=1, alias="schema")


class BoxState(Strict):
    schema_: Literal[1] = Field(
        default=1, alias="schema", exclude_if=lambda value: value == 1
    )
    """``STATE_SCHEMA``: absent in the file at schema 1 (DM-191)."""
    composition: Composition
    passport_version: Annotated[int, Field(ge=1)]
    current: dict[str, Text]
    last_run: dict[str, RunId]


class JournalHeader(Strict):
    run_id: RunId
    verb: Text
    mode: RunMode
    args: dict[str, Json]
    actor: Actor
    started: Moment
    # absent while the box has no passport (contract 2 v1.9)
    passport_version: Annotated[int, Field(ge=1)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    composition_before: Composition
    command: CommandId | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    """The command of the Panel that started the run (DM-138): ``recover``
    gives it to the verdict of a run that did not end."""


Seq = Annotated[int, Field(ge=1)]
At = Annotated[str, Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")]
"""The moment a line was written: UTC to the millisecond."""


def _absent(value: object) -> bool:
    """A line of a journal leaves out a field with nothing to say: the file
    has none, and its model's dump -- a line of contract 4 (DM-141) -- writes
    none either (DM-189: no explicit ``null``)."""
    return value is None


class StepStartedLine(Strict):
    event: Literal["step_started"]
    seq: Seq
    at: At
    phase: Phase
    stack: Text
    name: Text
    order: int
    started: Moment
    index: Annotated[int, Field(ge=1)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    """``main``: the step's number in the run, from 1 -- "step N of M" of the
    Panel (DM-250)."""
    total: Annotated[int, Field(ge=1)] | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    """``main``: the steps the run knows it runs now; it grows when the plan
    makes a deferred stack (a product's entries after ``check_lock``)."""


class StepFinishedLine(Strict):
    event: Literal["step_finished"]
    seq: Seq
    at: At
    phase: Phase
    stack: Text
    name: Text
    order: int
    status: Literal["ok", "failed", "skipped"]
    reason: Reason | None = Field(default=None, exclude_if=_absent)
    started: Moment | None = Field(default=None, exclude_if=_absent)
    duration_s: float | None = Field(default=None, exclude_if=_absent)
    verify: dict[str, Json] = {}


class LogLineLine(Strict):
    event: Literal["log"]
    seq: Seq
    at: At
    phase: Phase
    stack: Text
    name: Text
    stream: Literal["stdout", "stderr"]
    line: str
    continued: bool = False


ANSWER_LINES = 5
"""The most lines of a refusal a look at a key keeps: the last ones."""

ANSWER_LINE = 300
"""The longest line of it, in characters: a longer one is cut."""


class KeyNeededNotice(Strict):
    kind: Literal["key_needed"]
    repo: Text
    key: Text
    page: str | None = Field(default=None, exclude_if=_absent)  # not a GitHub address
    write: bool
    why: str | None = Field(default=None, exclude_if=_absent)
    wait_s: float | None = Field(default=None, exclude_if=_absent)
    """How long the run waited for the key: a journal of a machine before
    DM-309 says it -- this one waits with no term (DM-377) and writes neither."""
    again: bool | None = Field(default=None, exclude_if=_absent)


class KeyAttemptNotice(Strict):
    """One look at a key a run waits for (DM-247): what came back -- the time
    is the line's ``at``. Changed by DM-377: a look a person asked for ("Check
    the key"). A journal of a machine before DM-309 looked by itself and says
    ``row``, ``steady``, ``next_s`` and ``left_s`` too; this one has no next
    look of its own and writes none of them."""

    kind: Literal["key_attempt"]
    repo: Text
    attempt: Annotated[int, Field(ge=1)]
    result: Literal["access", "refused"]
    answer: list[Annotated[str, Field(max_length=ANSWER_LINE)]] = Field(
        max_length=ANSWER_LINES
    )
    row: Annotated[int, Field(ge=0)] | None = Field(default=None, exclude_if=_absent)
    steady: Annotated[int, Field(ge=1)] | None = Field(default=None, exclude_if=_absent)
    next_s: Annotated[float, Field(ge=0)] | None = Field(
        default=None, exclude_if=_absent
    )
    left_s: Annotated[float, Field(ge=0)] | None = Field(
        default=None, exclude_if=_absent
    )


class RecipientNeededNotice(Strict):
    kind: Literal["recipient_needed"]
    key: Text
    wait_s: float | None = Field(default=None, exclude_if=_absent)
    """A journal of a machine before DM-309 says it; this one waits for no
    passport and writes none."""


class SecretsUnreadNotice(Strict):
    kind: Literal["secrets_unread"]
    stack: Text
    why: Literal["minted", "env", "primer-yaml"]


class NoticeLine(Strict):
    """What the console showed a person (a key to add): ``notice`` holds it."""

    event: Literal["notice"]
    seq: Seq
    at: At
    notice: Annotated[
        KeyNeededNotice
        | RecipientNeededNotice
        | SecretsUnreadNotice
        | KeyAttemptNotice,
        Field(discriminator="kind"),
    ]


class RunFinishedLine(Strict):
    event: Literal["run_finished"]
    seq: Seq
    at: At
    exit_code: Literal[0, 1, 2]
    result: Literal["green", "incomplete", "red"]


_RUN_ID: TypeAdapter[str] = TypeAdapter(RunId)


class HeaderLine(JournalHeader):
    """The first line of a journal: its header, ``seq`` 1."""

    event: Literal["header"]
    seq: Annotated[int, Field(ge=1, le=1)]
    at: At


_Line = StepStartedLine | StepFinishedLine | LogLineLine | NoticeLine | RunFinishedLine
_LINE: TypeAdapter[_Line] = TypeAdapter(Annotated[_Line, Field(discriminator="event")])
JournalLine = Annotated[
    HeaderLine
    | StepStartedLine
    | StepFinishedLine
    | LogLineLine
    | NoticeLine
    | RunFinishedLine,
    Field(discriminator="event"),
]
"""Any line of a journal, as the agent sends it (contract 4, DM-135): the
header first, then events, ``run_finished`` last (DM-137)."""


@dataclass(frozen=True)
class Journal:
    """A journal as read back: header, events, whether the last line was torn."""

    header: JournalHeader
    events: tuple[JournalEvent, ...]
    torn: bool
    written: datetime
    """When the journal was last written (its mtime)."""
    damaged_at: int | None = None
    """The first damaged line after the header; ``events`` end before it."""
    finished: RunFinished | None = None
    """The last line ``run_finished``; ``None`` -- the run did not end."""


@dataclass(frozen=True)
class Recovery:
    """What ``recover`` did: verdicts written, journals put in quarantine."""

    verdicts: tuple[Verdict, ...]
    quarantined: tuple[str, ...]
    state_quarantined: bool = False


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def at_now() -> str:
    """The ``at`` of a line written now: UTC to the millisecond."""
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _event_line(event: JournalEvent, secrets: Secrets) -> dict[str, Json]:
    """The fields of a journal line but its ``seq`` and ``at``."""
    raw: dict[str, Json]
    if isinstance(event, StepStarted):
        raw = {
            "event": "step_started",
            "phase": event.phase,
            "stack": event.stack,
            "name": event.name,
            "order": event.order,
            "started": _stamp(event.started),
        }
        if event.index is not None:  # main: "step N of M" (DM-250)
            raw["index"] = event.index
        if event.total is not None:
            raw["total"] = event.total
    elif isinstance(event, StepFinished):
        record = event.record
        raw = {
            "event": "step_finished",
            "phase": event.phase,
            "stack": record.stack,
            "name": record.name,
            "order": record.order,
            "status": record.status,
        }
        if record.reason is not None:
            raw["reason"] = secrets.value(record.reason.as_json())
        if record.started is not None:
            raw["started"] = _stamp(record.started)
        if record.duration_s is not None:
            raw["duration_s"] = record.duration_s
        raw["verify"] = secrets.fact(record.verify)
    elif isinstance(event, KeyNeeded):
        raw = {
            "event": "notice",
            "notice": secrets.value(
                _present(
                    {
                        "kind": "key_needed",
                        "repo": event.repo,
                        "key": event.key,
                        "page": event.page,
                        "write": event.write,
                        "why": event.why,
                    }
                )
            ),
        }
    elif isinstance(event, KeyAttempt):
        raw = {
            "event": "notice",
            "notice": secrets.value(
                {
                    "kind": "key_attempt",
                    "repo": event.repo,
                    "attempt": event.attempt,
                    "result": event.result,
                    "answer": list[Json](event.answer),
                }
            ),
        }
    elif isinstance(event, SecretsUnread):
        raw = {
            "event": "notice",
            "notice": {
                "kind": "secrets_unread",
                "stack": event.stack,
                "why": event.why,
            },
        }
    elif isinstance(event, RecipientNeeded):
        raw = {
            "event": "notice",
            "notice": secrets.value(
                _present(
                    {
                        "kind": "recipient_needed",
                        "key": event.key,
                    }
                )
            ),
        }
    else:
        raw = {
            "event": "log",
            "phase": event.phase,
            "stack": event.stack,
            "name": event.name,
            "stream": event.stream.value,
            "line": secrets.text(event.line),
        }
        if event.continued:
            raw["continued"] = True
    return raw


def _present(fields: Mapping[str, Json]) -> dict[str, Json]:
    """``fields`` without the keys that say nothing: a line writes no null."""
    return {key: value for key, value in fields.items() if value is not None}


def _numbered(raw: Mapping[str, Json], seq: int) -> str:
    """One line of the journal: ``event`` first, then ``seq`` and ``at``."""
    head: dict[str, Json] = {"event": raw["event"], "seq": seq, "at": at_now()}
    body = {key: value for key, value in raw.items() if key != "event"}
    return json.dumps({**head, **body}, ensure_ascii=False) + "\n"


def _event(
    line: StepStartedLine | StepFinishedLine | LogLineLine | NoticeLine,
) -> JournalEvent:
    if isinstance(line, NoticeLine):
        found = line.notice
        if isinstance(found, SecretsUnreadNotice):
            return SecretsUnread(found.stack, found.why)
        if isinstance(found, KeyNeededNotice):
            return KeyNeeded(
                found.repo,
                found.key,
                found.page,
                found.write,
                found.why,
            )
        if isinstance(found, KeyAttemptNotice):
            return KeyAttempt(
                found.repo, found.attempt, found.result, tuple(found.answer)
            )
        return RecipientNeeded(found.key)
    if isinstance(line, StepStartedLine):
        return StepStarted(
            line.phase,
            line.stack,
            line.name,
            line.order,
            line.started,
            index=line.index,
            total=line.total,
        )
    if isinstance(line, StepFinishedLine):
        reason = None
        if line.reason is not None:
            params = line.reason.model_dump()
            reason = Code(str(params.pop("code")), params)
        record = StepRecord(
            line.stack,
            line.name,
            line.order,
            line.status,
            reason,
            line.started,
            line.duration_s,
            line.verify,
        )
        return StepFinished(line.phase, record)
    return LogLine(
        line.phase,
        line.stack,
        line.name,
        Stream(line.stream),
        line.line,
        line.continued,
    )


_LineKey = tuple[Phase, str, str, Stream]


class JournalSink:
    """The journal of the current run as an event sink; cleans secrets on write.

    A line longer than the runner's limit arrives in pieces, and a known secret
    may be cut by a piece boundary. The sink holds back the end of every piece
    that is ``continued`` -- the last ``longest - 1`` characters, more if a
    found secret crosses there -- and cleans it joined to the next piece, so no
    written piece carries a secret whole or in parts. What is held is written
    with the last piece of the line, at ``StepFinished`` of its step (a line cut
    by a timeout or an interrupt) and at ``sync``: nothing is lost.

    ``seq`` is given when a line goes into the file, never when its event
    arrives: a held piece written later takes the next number, so the order
    of the file is the order of ``seq``. ``sync`` before the verdict,
    ``finish`` after it -- ``run_finished`` and the close; ``close`` alone --
    a run that did not end (an error of the machine), no ``run_finished``.
    """

    def __init__(self, path: Path, secrets: Secrets, limit: int | None = None) -> None:
        self._secrets = secrets
        self._held: dict[_LineKey, str] = {}
        self._limit = limit
        self._logged = 0
        self.cut: int | None = None
        """The limit the run's output reached (its later lines not written)."""
        self._seq = 2  # the header is 1 (Box.open_journal)
        self._broken: OSError | None = None
        # the journal exists (open_journal created it, 0600); never create one here
        fd = os.open(path, os.O_WRONLY | os.O_APPEND)
        self._handle: TextIO = os.fdopen(fd, "a", encoding="utf-8")

    def emit(self, event: Event) -> None:
        if not isinstance(event, StepStarted | StepFinished | LogLine):
            return  # the outcome belongs to the verdict, not to the journal
        if isinstance(event, LogLine):
            self._log(event)
        else:
            if isinstance(event, StepFinished):
                record = event.record
                self._release(
                    key
                    for key in self._held
                    if key[:3] == (event.phase, record.stack, record.name)
                )
            self._write(event)
        self._flush()
        if isinstance(event, StepFinished):
            os.fsync(self._handle.fileno())

    def notice(self, notice: Notice) -> None:
        """What the console shows a person -- a key to add -- into the stream
        too (DM-137): written whatever the limit, as a step's event."""
        self._write(notice)
        self._flush()

    def sync(self) -> None:
        """Every held piece written, the file on the disk: before the verdict,
        so a failure is ``{journal, write-failed}`` in it."""
        self._release(self._held)
        self._flush()
        os.fsync(self._handle.fileno())

    def finish(
        self, exit_code: ExitCode, result: Literal["green", "incomplete", "red"]
    ) -> None:
        """``run_finished`` -- once the verdict is in ``history/`` -- and the
        close: whatever the limit, the last line."""
        end: dict[str, Json] = {
            "event": "run_finished",
            "exit_code": int(exit_code),
            "result": result,
        }
        self._put(end)
        self.close()

    def close(self) -> None:
        if self._broken is not None:
            # the write that failed was raised once and is in the verdict
            # (journal/write-failed); the file goes, whatever its buffer still
            # tries -- never a line after it with a seq of its own (E3)
            with contextlib.suppress(OSError):
                self._handle.close()
            raise self._broken
        self._release(self._held)
        self._flush()
        os.fsync(self._handle.fileno())
        self._handle.close()

    def _put(self, raw: Mapping[str, Json]) -> None:
        """One line into the file, with the next ``seq``. After a write that
        failed nothing more is written (DM-190, E3): a line torn by a full
        disk stays the last one -- the reader drops it -- and no ``seq`` is
        written twice."""
        if self._broken is not None:
            raise self._broken
        try:
            self._handle.write(_numbered(raw, self._seq))
        except OSError as error:
            self._broken = error
            raise
        self._seq += 1

    def _flush(self) -> None:
        if self._broken is not None:
            raise self._broken
        try:
            self._handle.flush()
        except OSError as error:
            self._broken = error
            raise

    def _write(self, event: JournalEvent) -> None:
        raw = _event_line(event, self._secrets)
        if isinstance(event, LogLine) and self._limit is not None:
            if self.cut is not None:
                return
            size = len(json.dumps(raw, ensure_ascii=False).encode("utf-8")) + 1
            if self._logged + size > self._limit:
                self.cut = self._limit
                text = f"output-cut {self._limit} bytes: the journal is at its limit"
                cut = LogLine(event.phase, event.stack, event.name, event.stream, text)
                self._put(_event_line(cut, self._secrets))
                return
            self._logged += size
        self._put(raw)

    def _log(self, event: LogLine) -> None:
        key = (event.phase, event.stack, event.name, event.stream)
        text = self._held.pop(key, "") + event.line
        if not event.continued:
            self._write(replace(event, line=text))
            return
        cut = self._secrets.safe_cut(text)
        if cut < len(text):
            self._held[key] = text[cut:]
        if cut:
            self._write(replace(event, line=text[:cut]))

    def _release(self, keys: Iterable[_LineKey]) -> None:
        """Write what is held for ``keys``: the end of a line that will not go on."""
        for key in list(keys):
            phase, stack, name, stream = key
            self._write(LogLine(phase, stack, name, stream, self._held.pop(key)))


def read_journal(path: Path) -> Journal:
    """The journal at ``path``, read as bytes and decoded line by line.

    A torn last line is dropped (a writer can die inside a UTF-8 character);
    the first damaged line after the header -- invalid UTF-8 included -- ends
    the events and is named in ``damaged_at``; a damaged header raises.
    """
    lines = path.read_bytes().split(b"\n")
    torn = lines[-1] != b""
    body = lines if torn else lines[:-1]
    try:
        first = HeaderLine.model_validate_json(body[0].decode("utf-8"))
        header = JournalHeader.model_validate(
            first.model_dump(exclude={"event", "seq", "at"})
        )
    except (IndexError, ValueError) as error:  # UnicodeDecodeError is a ValueError
        # the line is not quoted: a header carries the run's args
        raise JournalDamaged(f"{path}:1: {type(error).__name__}") from None
    events: list[JournalEvent] = []
    damaged_at: int | None = None
    finished: RunFinished | None = None
    for number, raw in enumerate(body[1:], start=2):
        try:
            line = _LINE.validate_json(raw.decode("utf-8"))
            if line.seq != number or finished is not None:
                # a gap, a number out of place, or a line after the end
                raise ValueError(f"line {number}: not seq {number} of a run")
        except ValueError:  # ValidationError and UnicodeDecodeError alike
            if not (torn and number == len(body)):
                damaged_at = number
            break
        if isinstance(line, RunFinishedLine):
            finished = RunFinished(ExitCode(line.exit_code), line.result)
        else:
            events.append(_event(line))
    written = datetime.fromtimestamp(path.stat().st_mtime, UTC)
    return Journal(header, tuple(events), torn, written, damaged_at, finished)


def _run_of(path: Path) -> str:
    """The run id of a journal file, quarantined or not."""
    return path.name.partition(".")[0]


def _actor(actor: Actor) -> Mapping[str, str]:
    return {k: v for k, v in actor.model_dump().items() if isinstance(v, str)}


class Box:
    """The machine's directory on a box; writes only under the box lock."""

    def __init__(self, root: Path, *, quarantine: bool = True) -> None:
        self.root = root
        self.quarantine = quarantine
        """It may put a ``state.json`` that is no JSON in quarantine, under the
        lock. A verb that writes no composition of the box passes ``False``
        (``status``, ``run_plan_verb`` by its mode): it is refused and the file
        stays (DM-191). A file of another schema is quarantined by none."""
        self.history = root / HISTORY
        self.journals = root / JOURNAL
        self._locked = False
        self._journal_opened = False
        self.lock_fd: int | None = None
        """The descriptor of the held lock, for the runner to hand on."""
        self.state_quarantined = False
        """``state.json`` was quarantined while this ``Box`` held the lock."""

    def _require_lock(self) -> None:
        if not self._locked:
            raise NotLocked("the box is written only under its lock")

    @contextmanager
    def lock(self, holder: str) -> Iterator[None]:
        """Hold the box for one command; ``BoxBusy`` if another holds it.
        ``holder`` is what the lock's file says while it is held: a command
        writes its ``LockHolder`` as JSON (DM-138)."""
        for directory in (self.root, self.history, self.journals):
            directory.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
        fd = os.open(self.root / LOCK, os.O_RDWR | os.O_CREAT, _FILE_MODE)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                held = os.pread(fd, 4096, 0).decode("utf-8", "replace")
                raise BoxBusy(held, holders(self.root / LOCK)) from None
            os.ftruncate(fd, 0)
            os.pwrite(fd, holder.encode("utf-8"), 0)
            os.fsync(fd)
            self._locked = True
            self._journal_opened = False
            self.lock_fd = fd
            self.state_quarantined = False
            try:
                self._remove_temps()
                yield
            finally:
                self._locked = False
                self.lock_fd = None
                # no LOCK_UN: it would drop the lock for a process the command
                # left holding the descriptor too; closing drops it with the last
        finally:
            os.close(fd)

    def _remove_temps(self) -> None:
        """Temp files a dead writer left; none is a verdict, a state or a journal."""
        for directory in (self.root, self.history, self.journals):
            for temp in directory.glob(f".*{TEMP_SUFFIX}"):
                temp.unlink()

    # --- state.json -------------------------------------------------------------

    def read_state(self) -> BoxState | None:
        """The box state, or ``None`` when there is no ``state.json``.

        Its stamp is read first (``StateStamp``): another schema than this
        machine's is ``StateSchema`` -- nothing reads it as data, nothing
        writes it, nothing renames it (DM-191). A file that is no JSON (not
        UTF-8, not JSON, empty) is quarantined -- renamed ``state.json.damaged``
        over an earlier one, ``state_quarantined`` set, the box lives as without
        it (TZ section 7.3) -- only by a ``Box`` that may (``quarantine``) and
        under the lock; to any other it is ``StateDamaged``, and so is JSON
        that is not this schema's form, to every ``Box``: the file stays.
        """
        path = self.root / STATE
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_bytes().decode("utf-8"))
        except ValueError as error:  # UnicodeDecodeError and JSONDecodeError alike
            self._not_json(path, type(error).__name__)
            return None
        try:  # a value that is no object is no stamp either
            stamp = StateStamp.model_validate(data)
        except ValueError:
            raise StateDamaged(f"{path} is damaged (schema)") from None
        if stamp.schema_ != STATE_SCHEMA:
            raise StateSchema(stamp.schema_)
        try:
            return BoxState.model_validate(data)
        except ValueError as error:
            raise StateDamaged(f"{path} is damaged ({type(error).__name__})") from None

    def _not_json(self, path: Path, kind: str) -> None:
        """A ``state.json`` that is no JSON: quarantined by a ``Box`` that may,
        under the lock; ``StateDamaged`` to any other."""
        if not (self._locked and self.quarantine):
            raise StateDamaged(f"{path} is damaged ({kind})")
        os.replace(path, path.with_name(STATE + _QUARANTINE_SUFFIX))
        fsync_dir(self.root)
        self.state_quarantined = True

    def write_state(self, state: BoxState) -> None:
        """Replace ``state.json`` atomically."""
        self._require_lock()
        atomic_write(
            self.root / STATE,
            state.model_dump_json(indent=2, by_alias=True),
            _FILE_MODE,
        )

    def remove_state(self) -> None:
        """Remove ``state.json`` (``destroy``): the box has no composition left."""
        self._require_lock()
        path = self.root / STATE
        if path.exists():
            path.unlink()
            fsync_dir(self.root)

    # --- history/ ---------------------------------------------------------------

    def read_verdict(self, run_id: str) -> Verdict:
        """The verdict of ``run_id``; a damaged file is ``VerdictDamaged``.

        History is append-only, so a damaged verdict stays where it is; the
        error names the kind of damage only, never the file's content.
        """
        path = self.history / f"{_RUN_ID.validate_python(run_id)}.json"
        try:
            return Verdict.model_validate_json(path.read_bytes().decode("utf-8"))
        except ValueError as error:  # ValidationError and UnicodeDecodeError alike
            kind = type(error).__name__
        raise VerdictDamaged(f"{path}: {kind}") from None

    def history_ids(self) -> list[str]:
        """Run ids in history, oldest first."""
        return sorted(path.stem for path in self.history.glob("*.json"))

    def write_verdict(self, verdict: Verdict) -> None:
        """Add ``verdict`` to history, then record it as the last run of its verb."""
        self._require_lock()
        final = self.history / f"{verdict.run_id}.json"
        try:
            atomic_write(
                final, verdict.model_dump_json(indent=2), _FILE_MODE, exclusive=True
            )
        except FileExistsError as error:
            raise HistoryExists(f"history already holds {verdict.run_id}") from error
        state = self.read_state()
        if state is None:
            return  # write_verdict never creates state.json
        last = state.last_run.get(verdict.verb)
        if last is None or last < verdict.run_id:
            runs = {**state.last_run, verdict.verb: verdict.run_id}
            self.write_state(state.model_copy(update={"last_run": runs}))

    # --- journal/ ---------------------------------------------------------------

    def new_run_id(self, now: datetime) -> str:
        """A run id of ``now`` that names neither a journal nor a verdict on the
        box (DM-77). ``history/`` is kept for ever and journals are cut by
        budget: a run id free in ``journal/`` may still name a verdict, and
        that would stop the run at its very end (``HistoryExists``)."""
        for _ in range(RUN_ID_TRIES):
            run_id = f"{now:%Y-%m-%dT%H:%M:%SZ}-{token.token_hex(2)}"
            taken = (self.history / f"{run_id}.json").exists() or (
                self.journals / f"{run_id}.jsonl"
            ).exists()
            if not taken:
                return run_id
        raise RunIdTaken(f"{now:%Y-%m-%dT%H:%M:%SZ}")

    def open_journal(
        self, header: JournalHeader, secrets: Secrets, limit: int | None = None
    ) -> JournalSink:
        """Create the journal of a run with its header line; return its sink.

        One per hold of the lock: a second is ``JournalTaken``, nothing written.
        ``limit`` -- the bytes of output lines the run may write (DM-24): past
        it one line ``output-cut <limit> bytes`` and no more output; the events
        of its steps are written whatever the limit.
        """
        self._require_lock()
        if self._journal_opened:
            raise JournalTaken(f"this session has its journal; not {header.run_id}")
        self._journal_opened = True
        final = self.journals / f"{header.run_id}.jsonl"
        raw = header.model_dump(mode="json", exclude_none=True)
        raw["args"] = secrets.value(raw["args"])
        line = _numbered({"event": "header", **raw}, 1)
        atomic_write(final, line, _FILE_MODE, exclusive=True)
        return JournalSink(final, secrets, limit)

    def read_journal(self, run_id: str) -> Journal | None:
        """The journal of ``run_id``, or ``None`` when it was evicted."""
        path = self.journals / f"{_RUN_ID.validate_python(run_id)}.jsonl"
        return read_journal(path) if path.exists() else None

    def evict_journals(self, budget: int, keep: str) -> dict[str, Json]:
        """Evict journals oldest ``run_id`` first until ``journal/`` fits ``budget``.

        The journal of ``keep`` (the current run) is never evicted; when it alone
        exceeds the budget every other journal goes and the fact says so.
        """
        self._require_lock()
        files = sorted(self._journal_files(), key=_run_of)
        sizes = {path: path.stat().st_size for path in files}
        total = sum(sizes.values())
        evicted: list[Json] = []
        for path in files:
            if total <= budget:
                break
            if path.name == f"{keep}.jsonl":
                continue
            path.unlink()
            total -= sizes[path]
            evicted.append(_run_of(path))
        if evicted:
            fsync_dir(self.journals)
        return {"evicted": evicted, "kept_bytes": total, "over_budget": total > budget}

    # --- a run that ended without a verdict ---------------------------------------

    def _journal_files(self) -> list[Path]:
        return [
            *self.journals.glob("*.jsonl"),
            *self.journals.glob(f"*.jsonl{_QUARANTINE_SUFFIX}"),
        ]

    def recover(
        self, secrets: Secrets, machine_version: str, catalog: Catalog = ENGLISH
    ) -> Recovery:
        """Write a red verdict for every journal that has none (contract 2 rule 4).

        A journal whose header is damaged, or from which no verdict can be
        built (``build_verdict`` refuses it: a code without a text in
        ``catalog``, as after an update of the machine that removed a step), is
        renamed ``<run_id>.jsonl.damaged`` and listed in the result; recovery
        goes on with the next journal.
        ``state.json`` is read once, before the journals: one that is no JSON
        is quarantined then by a ``Box`` that may (a verb that writes the
        composition, DM-191) -- any other is refused -- and every verdict
        written here carries
        ``{what: state, code: quarantined}`` after its ``run`` entry -- its
        ``composition_after`` is the bare ``{pridem}`` for that reason. The
        ``run`` entry is ``{what: run, code: no-verdict, ended_at}`` (the last
        step the journal reached, ``null`` before the first) or ``{what: run,
        code: journal-damaged, line}``. A code without a text in ``catalog`` is
        refused, as ``build_verdict`` refuses it -- and the journal quarantined.
        """
        self._require_lock()
        state = self.read_state()
        verdicts: list[Verdict] = []
        quarantined: list[str] = []
        for path in sorted(self.journals.glob("*.jsonl"), key=_run_of):
            if (self.history / f"{path.stem}.json").exists():
                continue
            try:
                journal = read_journal(path)
                verdict = self._orphan_verdict(
                    journal, state, secrets, machine_version, catalog
                )
            except (JournalDamaged, ValueError):
                # a damaged header, or a verdict this machine cannot build from
                # the journal -- a code its catalog no longer has (a step another
                # release removed): quarantined, never a box every command fails
                # on (DM-24)
                path.rename(path.with_name(path.name + _QUARANTINE_SUFFIX))
                fsync_dir(self.journals)
                quarantined.append(path.stem)
                continue
            self.write_verdict(verdict)
            verdicts.append(verdict)
        return Recovery(tuple(verdicts), tuple(quarantined), self.state_quarantined)

    def _orphan_verdict(
        self,
        journal: Journal,
        state: BoxState | None,
        secrets: Secrets,
        machine_version: str,
        catalog: Catalog,
    ) -> Verdict:
        header = journal.header
        phases: dict[Phase, list[StepRecord]] = {
            "main": [],
            "restore": [],
            "finally": [],
        }
        last: Json = None  # no step started: the journal ends at the start
        for event in journal.events:
            if isinstance(event, StepStarted):
                last = {"phase": event.phase, "stack": event.stack, "name": event.name}
            elif isinstance(event, StepFinished):
                phases[event.phase].append(event.record)
                record = event.record
                last = {
                    "phase": event.phase,
                    "stack": record.stack,
                    "name": record.name,
                }
        if journal.damaged_at is not None:
            run = Code("journal-damaged", {"line": journal.damaged_at})
        else:
            run = Code("no-verdict", {"ended_at": last})
        outcome = PlanOutcome(
            mode=header.mode,
            code=ExitCode.FAILED,
            steps=tuple(phases["main"]),
            restore=tuple(phases["restore"]),
            finally_=tuple(phases["finally"]),
            incomplete=(
                Incomplete("run", run),
                *(
                    (Incomplete("state", Code("quarantined")),)
                    if self.state_quarantined
                    else ()
                ),
            ),
        )
        after = state.composition if state else {"pridem": machine_version}
        return build_verdict(
            outcome,
            run_id=header.run_id,
            verb=header.verb,
            args=header.args,
            actor=_actor(header.actor),
            started=header.started,
            # a clock stepped back must not make a run end before it began
            finished=max(journal.written, header.started),
            passport_version=header.passport_version,
            composition_before=header.composition_before,
            composition_after=after,
            secrets=secrets,
            catalog=catalog,
            command=header.command,  # the Panel's command ended here too (DM-138)
        )
