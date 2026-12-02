"""Probes of DM-247, tier 1: the wait for a key goes into the journal look by
look -- and to the Panel by it; the check of access writes the outcome, not
the repository's branches.

The key's step runs a real ``Plan`` on a strict ``FakeRunner`` (``ssh-keygen``
leaves the pair as the real one does); its events and notices go into a real
journal (``JournalSink``), read back by the journal's own model
(``read_journal``).
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

from history_support import run_of
from pydantic import SecretStr
from state_support import header
from test_steps_keys import ADDRESS, PUBLIC, _KeygenRunner, keygen

from pridem.events import Event, KeyAttempt, Notice, Secrets
from pridem.plan import Plan, StackSteps
from pridem.runner import FakeCall, Stream
from pridem.state import ANSWER_LINE, Box, JournalSink, read_journal
from pridem.steps.git import git_env, repo
from pridem.steps.keys import PAUSES_S, STEADY, STEADY_PAUSE_S, DeployKey

REFUSAL = (
    "git@github.com: Permission denied (publickey).",
    "fatal: Could not read from remote repository.",
    "",
    "Please make sure you have the correct access rights",
    "and the repository exists.",
)
"""What GitHub says to a key it does not take -- the blank line is ssh's."""

SECRET = "tok-" + "s" * 28
"""A secret of the run that GitHub's words happen to carry."""


def _ls_remote(
    root: Path, code: int, lines: tuple[tuple[Stream, str], ...]
) -> FakeCall:
    found = repo(ADDRESS)
    return FakeCall(
        ("git", "ls-remote", "--heads", found.url()),
        code=code,
        lines=lines,
        env=git_env(root),
    )


def _refused(root: Path, extra: tuple[str, ...] = ()) -> FakeCall:
    return _ls_remote(
        root, 128, tuple((Stream.STDERR, line) for line in (*REFUSAL, *extra))
    )


def _branches(root: Path, n: int) -> FakeCall:
    return _ls_remote(
        root,
        0,
        tuple((Stream.STDOUT, f"{i:040x}\trefs/heads/feature-{i}") for i in range(n)),
    )


class _Both:
    """The plan's sink and its ``notice``: both into the run's journal."""

    def __init__(self, sink: JournalSink) -> None:
        self.sink = sink

    def emit(self, event: Event) -> None:
        self.sink.emit(event)

    def notice(self, notice: Notice) -> None:
        self.sink.notice(notice)


def _journal(
    tmp_path: Path, step: DeployKey, calls: list[FakeCall]
) -> list[Mapping[str, object]]:
    """The step in a plan, its journal written and read back by its model."""
    box = Box(tmp_path / "opt" / "pridem")
    run = run_of(1)
    with box.lock("a"):
        box.open_journal(header(run), Secrets(())).close()
    path = box.journals / f"{run}.jsonl"
    both = _Both(JournalSink(path, Secrets([SecretStr(SECRET)])))
    ticks = count()
    with _KeygenRunner(*calls) as runner:
        Plan(
            [StackSteps("pridem-sources", [step], root=True)],
            mode="install",
            role="test",
            runner=runner,
            sink=both,
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 2, tzinfo=UTC),
            notice=both.notice,
        ).run()
    both.sink.close()
    read_journal(path)  # the journal's own model takes every line
    return [json.loads(line) for line in path.read_text().splitlines()[1:]]


def _attempts(rows: list[Mapping[str, object]]) -> list[Mapping[str, object]]:
    out: list[Mapping[str, object]] = []
    for row in rows:
        notice = row.get("notice")
        if isinstance(notice, Mapping) and notice.get("kind") == "key_attempt":
            out.append(notice)
    return out


def _step(root: Path) -> DeployKey:
    clock = count()
    return DeployKey(
        ADDRESS,
        root,
        wait_s=100,
        clock=lambda: float(next(clock)),
        sleep=lambda s: None,
    )


def test_probe_DM_247_each_look_of_the_wait_is_in_the_journal(tmp_path: Path) -> None:
    """A key minted and waited for: refused, refused, then ``STEADY`` looks
    with access. One ``key_attempt`` per look, in order -- its number, what
    came back, GitHub's words to a refusal, the row, the pause before the next
    look (growing as ``PAUSES_S`` say, ``0`` at the end), what is left; the
    line's time is its ``at``. A secret of the run in GitHub's words is
    cleaned; a line longer than the journal keeps is cut."""
    root = tmp_path
    long = "x" * (ANSWER_LINE + 50)
    rows = _journal(
        root,
        _step(root),
        [
            keygen(root),
            _refused(root, (f"remote: {SECRET}",)),
            _refused(root, (long,)),
            *[_branches(root, 3) for _ in range(STEADY)],
            _branches(root, 3),  # verify reads the access back: no wait, no attempt
        ],
    )
    attempts = _attempts(rows)
    assert [(a["attempt"], a["result"], a["row"]) for a in attempts] == [
        (1, "refused", 0),
        (2, "refused", 0),
        *[(3 + i, "access", i + 1) for i in range(STEADY)],
    ]
    assert [a["next_s"] for a in attempts] == [
        PAUSES_S[0],
        PAUSES_S[1],
        *[STEADY_PAUSE_S] * (STEADY - 1),
        0.0,
    ]
    first, second = attempts[0]["answer"], attempts[1]["answer"]
    assert isinstance(first, list) and isinstance(second, list)
    assert first[:2] == list(REFUSAL[:2]) and SECRET not in json.dumps(first)
    assert len(first) == 5  # the last five, ssh's blank line not among them
    assert second[-1] == long[: ANSWER_LINE - 1] + "…"
    assert all(a["answer"] == [] for a in attempts[2:])
    assert all(a["steady"] == STEADY and a["repo"] == ADDRESS for a in attempts)
    lefts = [float(str(a["left_s"])) for a in attempts]
    assert lefts == sorted(lefts, reverse=True) and all(x > 0 for x in lefts)
    notices = [row for row in rows if row.get("event") == "notice"]
    assert all("at" in row for row in notices)
    kinds = [row["notice"]["kind"] for row in notices]  # type: ignore[index]
    assert kinds == ["key_needed", *["key_attempt"] * (2 + STEADY)]
    assert PUBLIC.split()[1] in json.dumps(notices[0])  # the block: the key


def test_probe_DM_247_the_check_of_access_writes_no_branches(tmp_path: Path) -> None:
    """``ls-remote --heads`` of a repository with 300 branches: the journal
    has one line of the outcome, not a branch. The pair: a refusal -- GitHub's
    words in the journal, and the line that says no access."""
    root = tmp_path
    key = root / "opt" / "pridem" / "keys" / repo(ADDRESS).alias
    key.parent.mkdir(parents=True)
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    key.with_name(key.name + ".pub").write_text(PUBLIC + "\n")
    key.chmod(0o600)
    # check looks once, verify reads it back: two looks, no wait
    rows = _journal(
        root, DeployKey(ADDRESS, root), [_branches(root, 300), _branches(root, 300)]
    )
    lines = [str(row["line"]) for row in rows if row.get("event") == "log"]
    assert not any("refs/heads/" in line for line in lines)
    assert lines.count(f"access to {ADDRESS}: 300 branches") == 2
    assert _attempts(rows) == []  # one look of check, no wait
    # the pair: refused
    refused = tmp_path / "refused"
    step = DeployKey(
        ADDRESS, refused, wait_s=1, clock=count().__next__, sleep=lambda s: None
    )
    rows = _journal(refused, step, [keygen(refused), _refused(refused)])
    lines = [str(row["line"]) for row in rows if row.get("event") == "log"]
    assert REFUSAL[0] in lines and f"no access to {ADDRESS}" in lines


def test_the_console_draws_no_attempt() -> None:
    """``key_attempt`` is the journal's and the Panel's: the console's live
    line waits already, it draws nothing of it."""
    import io

    from pridem.events import ConsoleSink

    out = io.StringIO()
    console = ConsoleSink(
        out, Secrets(()), now=lambda: datetime(2026, 12, 2, tzinfo=UTC)
    )
    console.notice(KeyAttempt(ADDRESS, 1, "refused", ("no",), 0, STEADY, 10.0, 90.0))
    assert out.getvalue() == ""
