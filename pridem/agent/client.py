"""The agent's way to the Panel (``PRIMER-PANEL-TZ-2`` 2, 3, 11; DM-141).

Every request is signed by the box's key (``pridem.identity.signed_headers``)
over the request's path with no query, carries the protocol's version in its
header and a body of contract 4 dumped by its model -- never ``exclude_none``
(contract 4, DM-189). An answer is read by its model too: what is not of the
contract is ``Unread`` and the agent goes on.

The base of the agent's paths (``agent_base``): the Panel the box registered
with plus ``/agent/v1/``. For a Panel over ``https`` that is ``agent_url`` of
the registration, held equal -- a port of ``--panel`` that ``agent_url``
cannot carry is a refusal to start, both values named (gate of DM-141). A
Panel over ``http`` is the loopback of tests (``panel_origin``): its base is
the Panel's own, port and all.

What the Panel answers is one of: done; ``Refused {code}`` -- its refusal of
contract 4; ``Unread {status}`` -- an answer not of the contract (a 422 to a
body it does not read, a 4xx with no refusal, a 2xx of another form);
``PanelDown {status}`` -- a 5xx; ``PanelUnreachable {cause}`` -- no answer.
"""

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ValidationError

from pridem.identity import BaseMismatch as BaseMismatch
from pridem.identity import Registration, agent_base, signed_headers
from pridem.protocol import (
    CONTENT_SHA256_HEADER,
    BackupAccepted,
    BackupOffer,
    Command,
    CommandKeyAsked,
    CommandRefusal,
    CommandRefusalCode,
    CommandStopped,
    EventBatch,
    EventsAccepted,
    Heartbeat,
    HistoryAccepted,
    HistoryBatch,
    Refusal,
    RefusalCode,
    VerdictEnvelope,
)
from pridem.report.refusal import Busy, Coded
from pridem.steps.identity import Answer, Requests, Uploads

REQUEST_TIMEOUT_S = 30.0
UPLOAD_TIMEOUT_S = 600.0
"""One block of a stream: a link that says nothing this long is cut."""
"""Every request but the long-poll."""
POLL_MARGIN_S = 10.0
"""The long-poll waits ``poll_s`` and this more for the Panel's answer."""
END_S = 75.0
"""The longest the agent's end takes from its start (DM-428, the dispatcher's
word 01.01): its open requests answered, its loops over, the command taken and
not begun left to the next agent -- 15 s inside systemd's 90 before SIGKILL.
A long-poll is held no longer either (``poll_time``): one opened before the
end is answered by then.

KNOWN CEILING -- (1) a Panel whose registration says ``poll_s`` above 65 and
that holds a long-poll longer than 75 s has it closed by the agent first: a
command it gives into it then is lost until its ``expires_at``, the case of
DM-428 itself. (2) Status: acknowledged by design. (3) DM-428. (4) Trigger: a
Panel registering ``poll_s`` above 65 -- ``app.agent.router.POLL_S`` is 60,
its window 55 s. (5) Fix then: the agent's unit holds ``TimeoutStopSec``
above the Panel's window plus 15, and this limit follows it. (6) Rejected:
closing the request at the end -- the Panel does not see a client gone and
gives the command into it (the loss itself)."""


def poll_time(poll_s: float) -> float:
    """The long-poll's time to wait for the Panel's answer: ``poll_s`` and
    ``POLL_MARGIN_S``, no longer than ``END_S`` (DM-428)."""
    return min(poll_s + POLL_MARGIN_S, END_S)


class Refused(Exception):
    """The Panel's refusal of contract 4."""

    def __init__(self, code: RefusalCode, status: int) -> None:
        super().__init__(code)
        self.code: RefusalCode = code
        self.status = status


class Unread(Exception):
    """An answer of the Panel not of contract 4."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class PanelDown(Exception):
    """The Panel answered 5xx."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


Method = Literal["GET", "POST"]


class PanelClient:
    """The signed requests of the agent."""

    def __init__(
        self,
        registration: Registration,
        seed: bytes,
        requests: Requests,
        now: Callable[[], datetime],
        uploads: Uploads | None = None,
    ) -> None:
        self.uploads = uploads
        """How a file of a backup goes as a stream (DM-228); ``None`` -- the
        agent sends no backup (a test's client of the other messages)."""
        self.base = agent_base(registration)
        self.box_id = registration.box_id
        self.poll_s = registration.poll_s
        self._seed = seed
        self._requests = requests
        self._now = now

    def _send(
        self, method: Method, where: str, message: BaseModel | None, timeout: float
    ) -> Answer:
        url = self.base + where
        body = b"" if message is None else message.model_dump_json().encode("utf-8")
        time = int(self._now().timestamp())
        headers: dict[str, str] = signed_headers(
            self._seed, self.box_id, method, urlsplit(url).path, body, time
        )
        if message is not None:
            headers["Content-Type"] = "application/json"
        return self._answered(
            self._requests.request(method, url, body, headers, timeout)
        )

    @staticmethod
    def _empty(answer: Answer) -> None:
        if answer.status != 204:
            raise Unread(answer.status)

    def _answered(self, answer: Answer) -> Answer:
        if answer.status >= 500:
            raise PanelDown(answer.status)
        if answer.status >= 400:
            try:
                refusal = Refusal.model_validate_json(answer.body)
            except ValidationError:
                raise Unread(answer.status) from None
            raise Refused(refusal.code, answer.status)
        return answer

    # --- backups (DM-228) -------------------------------------------------------

    def offer(self, offer: BackupOffer) -> BackupAccepted:
        """``POST backups``: the Panel's id of the backup, the files it has."""
        answer = self._send("POST", "backups", offer, REQUEST_TIMEOUT_S)
        if answer.status not in (200, 201):
            raise Unread(answer.status)
        try:
            return BackupAccepted.model_validate_json(answer.body)
        except ValidationError:
            raise Unread(answer.status) from None

    def upload(self, backup_id: str, name: str, path: Path, sha256: str) -> None:
        """``PUT backups/<id>/files/<name>``: the file as a stream, signed by
        its sha256 (``CONTENT_SHA256_HEADER``); 204."""
        if self.uploads is None:
            raise RuntimeError("no way to stream a file: the client has no uploads")
        url = f"{self.base}backups/{backup_id}/files/{quote(name)}"
        time = int(self._now().timestamp())
        headers = signed_headers(
            self._seed, self.box_id, "PUT", urlsplit(url).path, b"", time, digest=sha256
        )
        headers[CONTENT_SHA256_HEADER] = sha256
        headers["Content-Type"] = "application/octet-stream"
        self._empty(
            self._answered(self.uploads.upload(url, path, headers, UPLOAD_TIMEOUT_S))
        )

    def done(self, backup_id: str) -> None:
        """``POST backups/<id>/done``: every file sent; 204."""
        self._empty(
            self._send("POST", f"backups/{backup_id}/done", None, REQUEST_TIMEOUT_S)
        )

    def heartbeat(self, beat: Heartbeat) -> None:
        """``POST heartbeat``: 204."""
        self._empty(self._send("POST", "heartbeat", beat, REQUEST_TIMEOUT_S))

    def next_command(self) -> Command | None:
        """``GET commands/next``: the command taken, or ``None`` (204)."""
        answer = self._send("GET", "commands/next", None, poll_time(self.poll_s))
        if answer.status == 204:
            return None
        if answer.status != 200:
            raise Unread(answer.status)
        try:
            return Command.model_validate_json(answer.body)
        except ValidationError:
            raise Unread(answer.status) from None

    def refuse(
        self,
        command_id: str,
        code: CommandRefusalCode,
        reason: Busy | Coded | None = None,
    ) -> None:
        """``POST commands/<id>/refusal``: 204. ``reason`` -- the machine's
        own refusal, with ``refused-before-run`` alone (DM-241)."""
        refusal = (
            CommandRefusal(code=code)
            if reason is None
            else CommandRefusal(code=code, reason=reason)
        )
        where = f"commands/{command_id}/refusal"
        self._empty(self._send("POST", where, refusal, REQUEST_TIMEOUT_S))

    def stopped(self, command_id: str, run_id: str) -> None:
        """``POST commands/<id>/stopped``: 204 -- ``stop-run`` signalled the
        run (DM-309)."""
        where = f"commands/{command_id}/stopped"
        body = CommandStopped(run_id=run_id)
        self._empty(self._send("POST", where, body, REQUEST_TIMEOUT_S))

    def key_asked(self, command_id: str, run_id: str) -> None:
        """``POST commands/<id>/key-asked``: 204 -- ``key-look`` reached the
        run (DM-377)."""
        where = f"commands/{command_id}/key-asked"
        body = CommandKeyAsked(run_id=run_id)
        self._empty(self._send("POST", where, body, REQUEST_TIMEOUT_S))

    def events(self, run_id: str, batch: EventBatch) -> int:
        """``POST runs/<run_id>/events``: the last ``seq`` the Panel holds
        with no gap before it."""
        answer = self._send("POST", f"runs/{run_id}/events", batch, REQUEST_TIMEOUT_S)
        if answer.status != 200:
            raise Unread(answer.status)
        try:
            return EventsAccepted.model_validate_json(answer.body).last_seq
        except ValidationError:
            raise Unread(answer.status) from None

    def history(self, batch: HistoryBatch) -> list[str]:
        """``POST history``: the runs of the batch the Panel holds now."""
        answer = self._send("POST", "history", batch, REQUEST_TIMEOUT_S)
        if answer.status != 200:
            raise Unread(answer.status)
        try:
            return HistoryAccepted.model_validate_json(answer.body).run_ids
        except ValidationError:
            raise Unread(answer.status) from None

    def verdict(self, run_id: str, envelope: VerdictEnvelope) -> None:
        """``POST runs/<run_id>/verdict``: 204."""
        where = f"runs/{run_id}/verdict"
        self._empty(self._send("POST", where, envelope, REQUEST_TIMEOUT_S))
