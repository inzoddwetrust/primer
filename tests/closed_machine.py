"""A release of the machine in its own closed repository (DM-420), for
``self-update`` and ``install.sh``: the repository is a real one, tagged, on
the GitHub of ``closed_github.py``; the files of the release are there too.

``MachineRunner`` is the runner of a box: git and curl are the real ones, sent
to that GitHub; what builds a venv is answered by ``self_update_support``.
"""

import os
import signal
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from closed_github import ClosedGithub, outside
from self_update_support import RELEASES, Release, Releases, Spoil
from test_steps_sources import git, remote

from pridem.runner import OnLine, Result, SubprocessRunner, clean_env

MACHINE = "inzoddwetrust/primer"
INSTALL = Path(__file__).resolve().parents[1] / "install.sh"


def published(
    tmp: Path, github: ClosedGithub, tag: str = "v0.1.12", spoil: Spoil | None = None
) -> Release:
    """The release ``tag`` of the machine on ``github``, closed."""
    files = {"requirements.lock": "", "wheels/none": ""}
    bare = remote(tmp, "machine", files)
    work = tmp / "work" / "machine"
    git(work, "tag", "-a", tag, "-m", tag)
    git(work, "push", "-q", "--tags", str(bare))
    where = github.repos / f"{MACHINE}.git"
    where.parent.mkdir(parents=True, exist_ok=True)
    where.symlink_to(bare)
    release = Release(
        tag, git(work, "rev-parse", "HEAD")[0], b"wheel", spoil or Spoil()
    )
    wheel = f"pridem-{release.version}-py3-none-any.whl"
    text = release.install_sh(RELEASES).replace(
        f"file:///srv/releases/{tag}/", f"{RELEASES}/releases/download/{tag}/"
    )
    if release.spoil.commit:
        text = text.replace(release.commit, release.spoil.commit)
    github.releases[MACHINE, tag] = {
        "install.sh": text.encode(),
        wheel: release.spoil.wheel or release.wheel,
    }
    return release


class MachineRunner:
    """See the module. ``before`` -- called with each command of the network
    before it runs, for a test to change the world; ``cut`` -- this process
    dies of SIGKILL at the command of that number."""

    def __init__(
        self,
        net: Mapping[str, str],
        release: Release,
        *,
        before: Callable[[Sequence[str]], None] = lambda argv: None,
        cut: int | None = None,
    ) -> None:
        self.net = dict(net)
        self.built = Releases({release.tag: release})
        self.real = SubprocessRunner()
        self.before = before
        self.cut = cut
        self.calls: list[tuple[str, ...]] = []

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
        self.calls.append(tuple(argv))
        if self.cut == len(self.calls):
            os.kill(os.getpid(), signal.SIGKILL)
        if argv[0] not in ("git", "curl"):
            return self.built.run(
                argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
            )
        self.before(argv)
        given = {**(clean_env() if env is None else env), **self.net}
        return self.real.run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=given, on_line=on_line
        )


def machine_runner(
    github: ClosedGithub,
    release: Release,
    home: Path,
    before: Callable[[Sequence[str]], None] = lambda argv: None,
) -> MachineRunner:
    """The runner of a box whose root lives in ``home``."""
    net = {**outside(github), "HOME": str(home)}
    return MachineRunner(net, release, before=before)
