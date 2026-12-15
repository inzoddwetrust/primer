"""Probes of DM-247, tier 1: the check of access writes the outcome, not the
repository's branches.

Changed by DM-309 (the owner's word 14.12): no run waits for a key, so no
``key_attempt`` goes into the journal -- its probes went with the wait; the
Panel reads GitHub's words to a key from the fact of ``key-check``.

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
from test_steps_keys import ADDRESS, PUBLIC, _KeygenRunner

from pridem.events import Event, Notice, Secrets
from pridem.plan import Plan, StackSteps
from pridem.runner import FakeCall, Stream
from pridem.state import Box, JournalSink, read_journal
from pridem.steps.git import git_env, repo
from pridem.steps.keys import DeployKey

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


def test_probe_DM_247_the_check_of_access_writes_no_branches(tmp_path: Path) -> None:
    """``ls-remote --heads`` of a repository with 300 branches: the journal
    has one line of the outcome, not a branch. The pair: a refusal -- GitHub's
    words in the journal, and the line that says no access.

    Changed by DM-309 (the owner's word 14.12): the pair's key is in place
    and refused on the one look of ``check`` -- no wait, no look after the
    block."""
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
    # the pair: refused
    refused = tmp_path / "refused"
    key = refused / "opt" / "pridem" / "keys" / repo(ADDRESS).alias
    key.parent.mkdir(parents=True)
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    key.with_name(key.name + ".pub").write_text(PUBLIC + "\n")
    key.chmod(0o600)
    rows = _journal(refused, DeployKey(ADDRESS, refused), [_refused(refused)])
    lines = [str(row["line"]) for row in rows if row.get("event") == "log"]
    assert REFUSAL[0] in lines and f"no access to {ADDRESS}" in lines
