"""The logs of the box for the Panel (DM-309): ``logs-find`` -- a string in
the journals of every container the machine runs, ``logs-tail`` -- the last
lines of one. The answer is the step's fact, in the verdict: the Panel reads
it there. How many lines and since when are the command's arguments, never a
number of the machine (the owner's word 14.12); the Panel gives its own.

A container of the machine is one with the label ``pridem.stack`` (the entry
it belongs to, the machine's own stacks too); its service is compose's label
``com.docker.compose.service``, or the container's name without one. Every
line is ``docker logs --timestamps``'s: the time it carries is the one docker
wrote, the rest of the line is the container's. A line goes into the fact as
the container wrote it; the verdict cleans the box's secrets out of every
fact (contract 2 rule 2), as for any other.
"""

from collections.abc import Sequence
from typing import ClassVar

from pridem.events import Json
from pridem.runner import Stream
from pridem.steps.base import COMMAND as _COMMAND
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    limit_of,
)

COMMAND_MODES: frozenset[Mode] = frozenset({"command"})
STACK_LABEL = "pridem.stack"
SERVICE_LABEL = "com.docker.compose.service"
ROW = '{{.Names}}\t{{.Label "pridem.stack"}}\t{{.Label "com.docker.compose.service"}}'
"""``docker ps --format``: the container, its entry, its service."""


def _run(ctx: StepContext, argv: Sequence[str]) -> list[tuple[Stream, str]]:
    """``argv``'s lines, both streams, in order: ``docker logs`` writes the
    container's stderr to its own stderr. Kept by the step, not the journal's:
    a search of the logs would copy them all into the run's log."""
    lines: list[tuple[Stream, str]] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        if cut and lines and lines[-1][0] is stream:
            lines[-1] = (stream, lines[-1][1] + line)
        else:
            lines.append((stream, line))

    ctx.runner.run(list(argv), timeout=limit_of(ctx, _COMMAND), on_line=keep)
    return lines


def containers(ctx: StepContext) -> list[tuple[str, str, str]]:
    """``(container, stack, service)`` of every container of the machine, by
    name."""
    argv = ["docker", "ps", "-a", "--filter", f"label={STACK_LABEL}", "--format", ROW]
    found: list[tuple[str, str, str]] = []
    for stream, line in _run(ctx, argv):
        if stream is not Stream.STDOUT or not line.strip():
            continue
        name, _, rest = line.partition("\t")
        stack, _, service = rest.partition("\t")
        found.append((name, stack, service or name))
    return sorted(found)


def _split(line: str) -> tuple[str, str]:
    """``docker logs --timestamps``: the time, a space, the line."""
    time, _, text = line.partition(" ")
    return time, text


class LogsFind(Step):
    """``logs-find <text> --since <window> --lines <n>``: the lines with
    ``text`` in every container of the machine, since ``window`` -- docker's
    own form, ``10m``, ``2h`` or a time -- the first ``lines`` of them by
    container and time; ``truncated`` -- more were found."""

    name = "logs_find"
    title = "Find in the logs"
    said = "{found} lines"
    order = 1
    modes = COMMAND_MODES
    codes: ClassVar[dict[str, str]] = {
        "no-container": "the box runs no container of the machine",
    }

    def __init__(self, *, text: str, since: str, lines: int) -> None:
        self.text = text
        self.since = since
        self.lines = lines

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)  # it only reads; the answer is verify's

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("logs_find has no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        found: list[Json] = []
        more = False
        running = containers(ctx)
        if not running:
            raise StepFailed("no-container")
        for name, stack, service in running:
            argv = ["docker", "logs", "--timestamps", "--since", self.since, name]
            for _, line in _run(ctx, argv):
                if self.text not in line:
                    continue
                if len(found) >= self.lines:
                    more = True
                    break
                time, text = _split(line)
                found.append(
                    {"time": time, "stack": stack, "service": service, "line": text}
                )
            if more:
                break
        return Verified(
            {"text": self.text, "found": len(found), "lines": found, "truncated": more}
        )


class LogsTail(Step):
    """``logs-tail <entry> <service> --lines <n>``: the last ``lines`` lines of
    the service's container of the entry."""

    name = "logs_tail"
    title = "The last lines of a log"
    said = "{count} lines of {service}"
    order = 1
    modes = COMMAND_MODES
    codes: ClassVar[dict[str, str]] = {
        "no-container": "{entry} has no container of {service}",
    }

    def __init__(self, *, entry: str, service: str, lines: int) -> None:
        self.entry = entry
        self.service = service
        self.lines = lines

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)  # it only reads; the answer is verify's

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("logs_tail has no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        mine = [
            name
            for name, stack, service in containers(ctx)
            if stack == self.entry and service == self.service
        ]
        if not mine:
            params: dict[str, Json] = {"entry": self.entry, "service": self.service}
            raise StepFailed("no-container", params)
        argv = ["docker", "logs", "--timestamps", "--tail", str(self.lines), mine[0]]
        found: list[Json] = []
        for _, line in _run(ctx, argv):
            time, text = _split(line)
            found.append({"time": time, "line": text})
        return Verified(
            {
                "entry": self.entry,
                "service": self.service,
                "count": len(found),
                "lines": found,
            }
        )
