"""DM-322 (the owner's word 16.12): ``logs-find`` takes a pattern as ``grep
-E`` does -- groups, ``|``, escapes, a POSIX class -- and the containers to
read, ``<entry>:<service>`` each, every one without them; a container named
that the box does not run is said (``missing``), a broken pattern is refused
before the run in words. The pattern is DM-322's, word for word; the names
of entries are no product's (0.6)."""

import io
import json
from itertools import count
from pathlib import Path

from plan_support import ListSink

from pridem.cli import run as cli
from pridem.events import PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner, Stream
from pridem.steps.logs import ROW, LogsFind, pattern_of

PATTERN = '"event": "(agent\\.call|connection\\.(health|state)|callback\\.received)'
"""DM-322's pattern, as the owner gives it to ``grep -E``."""
PS = ("ps", "-a", "--filter", "label=pridem.stack", "--format", ROW)
SINCE = ("logs", "--timestamps", "--since", "24h")
PAY = "entry-pay-app-1\tentry-pay\tapp"
WEB = "entry-web-app-1\tentry-web\tapp"
PAY_LINES = (
    '2026-12-17T10:00:00Z {"event": "agent.call", "id": 1}',
    '2026-12-17T10:00:01Z {"event": "agent.reply", "id": 2}',
    '2026-12-17T10:00:02Z {"event": "connection.state", "id": 3}',
    '2026-12-17T10:00:03Z {"event": "connection.health", "id": 4}',
    '2026-12-17T10:00:04Z {"event": "callback.received", "id": 5}',
    '2026-12-17T10:00:05Z {"event": "agentXcall", "id": 6}',
)
WEB_LINES = ('2026-12-17T10:00:06Z {"event": "agent.call", "id": 7}',)


def _docker(*argv: str, lines: tuple[str, ...] = ()) -> FakeCall:
    return FakeCall(
        ("docker", *argv), lines=tuple((Stream.STDOUT, line) for line in lines)
    )


def _plan(step: LogsFind, calls: list[FakeCall]) -> PlanOutcome:
    ticks = count()
    with FakeRunner(*calls) as runner:
        return Plan(
            [StackSteps("pridem-logs", [step], root=True)],
            mode="command",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
        ).run()


def _ids(fact: object) -> list[int]:
    assert isinstance(fact, dict)
    lines = fact["lines"]
    assert isinstance(lines, list)
    return [json.loads(str(line["line"]))["id"] for line in lines]


def test_probe_DM_322_the_pattern_of_DM_322_in_one_container() -> None:
    """The pattern of DM-322 in the one container named: the events it names
    and no other -- ``agent.reply`` and ``agentXcall`` (the escaped dot) are
    not found; the other container is not read (the strict scenario holds no
    ``docker logs`` of it). The pair: no container named -- both read."""
    step = LogsFind(
        pattern=PATTERN, since="24h", lines=40, containers=[("entry-pay", "app")]
    )
    calls = [
        _docker(*PS, lines=(PAY, WEB)),
        _docker(*SINCE, "entry-pay-app-1", lines=PAY_LINES),
    ]
    outcome = _plan(step, calls)
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = outcome.steps[0].verify
    assert _ids(fact) == [1, 3, 4, 5]
    assert fact is not None and fact["missing"] == [] and fact["pattern"] == PATTERN
    # the pair: every container
    step = LogsFind(pattern=PATTERN, since="24h", lines=40)
    calls = [
        _docker(*PS, lines=(PAY, WEB)),
        _docker(*SINCE, "entry-pay-app-1", lines=PAY_LINES),
        _docker(*SINCE, "entry-web-app-1", lines=WEB_LINES),
    ]
    assert _ids(_plan(step, calls).steps[0].verify) == [1, 3, 4, 5, 7]


def test_probe_DM_322_a_container_the_box_does_not_run_is_said() -> None:
    """A container named that the box does not run: nothing of it, named in
    ``missing``; the one it runs is read."""
    step = LogsFind(
        pattern="agent",
        since="24h",
        lines=40,
        containers=[("entry-web", "app"), ("entry-none", "worker")],
    )
    calls = [
        _docker(*PS, lines=(PAY, WEB)),
        _docker(*SINCE, "entry-web-app-1", lines=WEB_LINES),
    ]
    fact = _plan(step, calls).steps[0].verify
    assert fact is not None and fact["missing"] == ["entry-none:worker"]
    assert _ids(fact) == [7]


def test_a_posix_class_is_grep_s() -> None:
    """``[[:digit:]]`` and the other classes of ``grep -E``: their ranges."""
    assert pattern_of('id": [[:digit:]]+}').search('{"id": 12}') is not None
    assert pattern_of("^[[:upper:]][[:lower:]]+$").search("Hello") is not None
    assert pattern_of("[[:space:]]").search("nospace") is None


def test_probe_DM_322_a_broken_pattern_is_refused_in_words(tmp_path: Path) -> None:
    """``(`` opens a group it never closes: refused before the run -- no
    journal, no command -- in the words of the error, not an empty answer."""
    out, err = io.StringIO(), io.StringIO()
    root = tmp_path / "opt" / "pridem"
    with FakeRunner() as runner:
        code = cli(
            ["--json", "logs-find", "(agent", "--since", "1h", "--lines", "5"],
            root=root,
            out=out,
            err=err,
            runner=runner,
            fs_root=tmp_path,
        )
    assert code == 1
    refused = json.loads(out.getvalue().splitlines()[-1])
    assert refused["refused"] == "logs-find-pattern"
    assert refused["params"]["pattern"] == "(agent"
    assert "missing )" in refused["params"]["error"]
    assert not (root / "journal").exists() or not list((root / "journal").iterdir())
