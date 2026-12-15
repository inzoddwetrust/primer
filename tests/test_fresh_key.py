"""DM-111: the cause of a failed command in the console -- its last line that
is no git set phrase, cleaned as the journal is.

Changed by DM-309 (the owner's word 14.12): the fresh key of a run -- steady
access, a refusal waited for again -- is gone with every wait for a key; its
tests went with it. The console's part stays.
"""

import io
from datetime import UTC, datetime
from pathlib import Path

from pridem.events import (
    Code,
    ConsoleSink,
    LogLine,
    Secrets,
    StepFinished,
    StepRecord,
    StepStarted,
)
from pridem.runner import Stream

REFUSED_TAIL = (
    (Stream.STDERR, "git@github.com: Permission denied (publickey)."),
    (Stream.STDERR, "fatal: Could not read from remote repository."),
    (Stream.STDERR, ""),
    (Stream.STDERR, "Please make sure you have the correct access rights"),
    (Stream.STDERR, "and the repository exists."),
)


# --- the console ------------------------------------------------------------------


def _console_of(lines: tuple[tuple[Stream, str], ...], secret: str) -> str:
    out = io.StringIO()
    console = ConsoleSink(out, _secrets(secret))
    at = datetime(2026, 11, 17, tzinfo=UTC)
    console.emit(StepStarted("main", "aivis", "fetch_root", 1, at))
    for stream, line in lines:
        console.emit(LogLine("main", "aivis", "fetch_root", stream, line))
    record = StepRecord(
        stack="aivis",
        name="fetch_root",
        order=1,
        status="failed",
        reason=Code("command-failed", {"argv": ["git", "fetch"], "exit_code": 128}),
        started=at,
        duration_s=1.0,
        verify={},
    )
    console.emit(StepFinished("main", record))
    return out.getvalue()


def _secrets(secret: str) -> Secrets:
    from pydantic import SecretStr

    return Secrets([SecretStr(secret)])


def test_the_console_says_why_a_command_failed_cleaned(tmp_path: Path) -> None:
    """The last line that says why -- ``Permission denied (publickey)``, not
    git's set phrases after it; a secret in it -- ``[redacted]``, the rest of
    the line there. The pair: nothing that says why -- no cause."""
    secret = "pridem-planted-secret-111a"  # noqa: S105 -- planted
    lines = (
        (Stream.STDOUT, "fetching"),
        (Stream.STDERR, f"git@github.com: Permission denied (publickey). {secret}"),
        *REFUSED_TAIL[1:],
    )
    printed = _console_of(lines, secret)
    assert "Permission denied (publickey). [redacted]" in printed
    assert secret not in printed and "and the repository exists." not in printed
    only_git = _console_of(REFUSED_TAIL[1:], secret)
    assert "Could not read" not in only_git
    stdout_only = _console_of(((Stream.STDOUT, "make: *** [x] Error 2"),), secret)
    assert "make: *** [x] Error 2" in stdout_only
