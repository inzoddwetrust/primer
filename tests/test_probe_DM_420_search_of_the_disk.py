"""The probe of DM-420's own tool, ``holders_of`` (FIX 26.12: tier 3 was red on
a directory of systemd that left ``/tmp`` under a running grep): the search for
a pass on the disk neither falls on what is gone nor passes over what it could
not read. grep is the real one; the world changes before each of its runs."""

import os
import shutil
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import closed_github
import pytest
from closed_github import SEARCHES, holders_of

from pridem.runner import CommandFailed, OnLine, Result, SubprocessRunner

VALUE = "ghs_invented-value-of-a-search"
Before = Callable[[int], None]


def _changing(patch: pytest.MonkeyPatch, before: Before) -> list[tuple[str, ...]]:
    """``before`` is told the number of each search as it starts, from 1; root
    searches without its right to read past the modes of files. The searches
    made."""
    made: list[tuple[str, ...]] = []

    class Changing(SubprocessRunner):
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
            made.append(tuple(argv))
            before(len(made))
            bound = ["setpriv", "--bounding-set", "-dac_override,-dac_read_search"]
            return super().run(
                [*([*bound, "--"] if os.geteuid() == 0 else []), *argv],
                expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line,
            )  # fmt: skip

    patch.setattr(closed_github, "SubprocessRunner", Changing)
    return made


@pytest.fixture
def disk(tmp_path: Path) -> Path:
    for name in ("stays", "leaves"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "file").write_text("nothing here\n")
    return tmp_path


def test_probe_DM_420_a_search_outlives_a_directory_that_leaves(
    disk: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory gone as grep comes to it: the search is made anew and is
    green. The value beside it is found -- by the last search, and by the first
    alone when its file has gone since. Gone at every search -- red after
    ``SEARCHES``. No right to read -- red at the first, beside a directory that
    left too, with what was found named."""
    stays, leaves = disk / "stays", disk / "leaves"
    planted = stays / "planted"

    def away_until(number: int) -> Before:
        def before(search: int) -> None:
            if search < number:
                shutil.rmtree(leaves, ignore_errors=True)
            else:
                leaves.mkdir(exist_ok=True)

        return before

    made = _changing(monkeypatch, away_until(SEARCHES))
    assert holders_of(VALUE, stays, leaves) == []
    assert len(made) == SEARCHES and len(set(made)) == 1

    planted.write_text(f"token={VALUE}\n")
    made = _changing(monkeypatch, away_until(2))
    assert holders_of(VALUE, stays, leaves) == [str(planted)]
    assert len(made) == 2

    def both_leave(search: int) -> None:
        away_until(2)(search)
        if search == 2:
            planted.unlink()

    _changing(monkeypatch, both_leave)
    assert holders_of(VALUE, stays, leaves) == [str(planted)]

    made = _changing(monkeypatch, away_until(SEARCHES + 1))
    with pytest.raises(CommandFailed):
        holders_of(VALUE, stays, leaves)
    assert len(made) == SEARCHES

    planted.write_text(f"token={VALUE}\n")
    (stays / "file").chmod(0)
    for before in (away_until(1), away_until(2)):
        made = _changing(monkeypatch, before)
        with pytest.raises(CommandFailed) as failed:
            holders_of(VALUE, stays, leaves)
        assert len(made) == 1
        assert str(planted) in failed.value.__notes__[0]
