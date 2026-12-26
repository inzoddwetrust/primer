"""The probe of DM-420, delivery 0 (the dispatcher's word 26.12): what a command
writes just before its end is read.

``_pump`` looks at the pipes and, finding nothing, asks whether the command
ended. One that wrote and ended between the two was done with its output
unread and code 0: ``git ls-remote`` without its tag, ``docker volume ls``
without a volume of people's files. The window is opened here by the look
itself (``last_words``), on real processes: neither time nor luck decides it.
"""

import os
import selectors
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from pridem import runner
from pridem.runner import Stream, SubprocessRunner

Lines = list[tuple[Stream, str]]


Run = Callable[[str], Lines]


@pytest.fixture
def last_words(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    """Runs a script whose every word comes in the window: the first look that
    found nothing opens the gate, a FIFO the script waits at, and comes back
    once the command has ended, not yet reaped."""
    gate, pid = tmp_path / "gate", tmp_path / "pid"
    os.mkfifo(gate)
    opened: list[int] = []
    look = selectors.DefaultSelector.select

    def window(self: selectors.DefaultSelector, timeout: float | None = None) -> object:
        ready = look(self, timeout)
        if not ready and timeout != 0 and not opened:
            gate.write_text("go\n")  # blocks until the script is there
            opened.append(int(pid.read_text()))
            os.waitid(os.P_PID, opened[0], os.WEXITED | os.WNOWAIT)
        return ready

    monkeypatch.setattr(selectors.DefaultSelector, "select", window)

    def run(script: str) -> Lines:
        got: Lines = []
        before = f'echo $$ >"{pid}"; read -r _ <"{gate}"; '
        result = SubprocessRunner().run(
            ["sh", "-c", before + script],
            timeout=60,
            on_line=lambda stream, line, cut: got.append((stream, line)),
        )
        assert (result.code, len(opened)) == (0, 1)
        return got

    return run


def test_probe_DM_420_the_last_words_of_a_command_are_read(last_words: Run) -> None:
    """Both streams, written between the look and the question."""
    got = last_words("echo said; echo told >&2")
    assert sorted(got) == [(Stream.STDERR, "told"), (Stream.STDOUT, "said")]


def test_probe_DM_420_long_last_words_are_whole(
    last_words: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """More than one reading of each stream, the last line with no newline."""
    monkeypatch.setattr(runner, "_READ_SIZE", 1000)
    numbers = "i=0; while [ $i -lt 2000 ]; do echo line-$i; i=$((i+1)); done"
    got = last_words(f"{{ {numbers}; printf end; }}; {{ {numbers}; printf end; }} >&2")
    whole = [*(f"line-{n}" for n in range(2000)), "end"]
    for stream in Stream:
        assert [line for where, line in got if where is stream] == whole


def test_probe_DM_420_a_silent_child_holds_no_command(last_words: Run) -> None:
    """DM-190, B2, as it was: a child left in the group holds both pipes and
    says nothing -- the command is done, its last words read."""
    began = time.monotonic()
    got = last_words("sleep 300 & echo said; printf end")
    assert got == [(Stream.STDOUT, "said"), (Stream.STDOUT, "end")]
    assert time.monotonic() - began < 30
