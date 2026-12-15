"""git for the machine: one environment, one identity per repository.

git runs through the runner with an explicit environment, never a copy of the
caller's (``env`` replaces it): an inherited ``GIT_DIR`` or ``GIT_WORK_TREE``
would aim git at another repository, a root ``url.*.insteadOf`` would change an
address, and a prompt for ``https`` credentials would wait. The box and a test
see the same git.

A repository's identity is its full path -- host, port, account, name -- so
``partner-x/velo-look`` and ``partner-y/velo-look`` get two keys and two ssh
aliases, and so do one path on two ports. ``file://`` repositories need no key.

An address is read without losses: the scp form ``[user@]host:path`` and
``ssh://[user@]host[:port]/path`` keep their user (``git`` when the address
names none), port and path as given; git is pointed at the ssh alias in the
same form, and the alias's ``Host`` block carries the user and the port.
``https://`` and ``http://`` are refused: the machine reaches repositories by
deploy keys over ssh only (passport ``access.mode: deploy-keys``).
"""

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from pridem.runner import Stream
from pridem.steps.base import COMMAND, StepContext, _Command, limit_of

KEYS = Path("opt/pridem/keys")
"""The machine's keys, ``ssh_config`` and ``known_hosts`` (contract 2 section 3)."""

_SCP = re.compile(r"^(?:(?P<user>[\w.-]+)@)?(?P<host>[\w.-]+):(?P<path>[^/].*)$")
_SSH = re.compile(
    r"^ssh://(?:(?P<user>[\w.-]+)@)?(?P<host>[\w.-]+)(?::(?P<port>[0-9]+))?/(?P<path>.+)$"
)
_WEB = re.compile(r"^(?P<scheme>https?)://", re.IGNORECASE)
DEFAULT_USER = "git"
"""The ssh user when an address names none: the user of git hostings."""
GITHUB = "github.com"
GITHUB_443 = "ssh.github.com"
"""GitHub's ssh on port 443 (its ssh port 22 closed): the same host keys, read
by ssh as ``[ssh.github.com]:443`` (DM-188)."""

Form = Literal["scp", "ssh", "file"]


@dataclass(frozen=True)
class Repo:
    """A repository as the machine reaches it."""

    address: str
    host: str  # "" for file://
    path: str  # account/name, without .git and slashes at the ends
    user: str = DEFAULT_USER  # "" for file://
    port: int | None = None
    form: Form = "scp"
    remote: str = ""  # the path as the address gives it
    write: bool = False
    """The key that writes (``<alias>-write``, DM-63): a repository has a
    key to read and, for the types a test box commits, one to write -- two
    deploy keys, two ssh aliases, one address."""

    @property
    def local(self) -> bool:
        return not self.host

    @property
    def pinned(self) -> bool:
        """GitHub over ssh -- ``github.com`` on port 22 or ``ssh.github.com``
        on port 443: its host keys are the machine's own copy (DM-52, DM-188).
        Any other host or port is not: ``ssh.github.com`` on 22 and
        ``github.com`` on 443 included."""
        host = self.host.lower()
        if host == GITHUB:
            return self.port in (None, 22)
        return host == GITHUB_443 and self.port == 443

    @property
    def alias(self) -> str:
        """The ssh alias and key name: from host, port and full path, lower case."""
        port = "" if self.port is None else f"-{self.port}"
        raw = f"{self.host}{port}-{self.path}"
        base = "pridem-" + re.sub(r"[^a-z0-9.-]+", "-", raw.lower()).strip("-")
        return f"{base}-write" if self.write else base

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    def url(self) -> str:
        """What git fetches from: the alias in the address's own form for ssh, the
        address itself for file://."""
        if self.form == "file":
            return self.address
        if self.form == "ssh":
            return f"ssh://{self.alias}/{self.remote}"
        return f"{self.alias}:{self.remote}"


def repo(address: str, *, write: bool = False) -> Repo:
    """Parse ``[user@]host:path``, ``ssh://[user@]host[:port]/path`` or
    ``file://``; ``https://`` and ``http://`` are refused. ``write`` -- the
    repository as its write key reaches it (``<alias>-write``, DM-63)."""
    found = _parsed(address)
    return replace(found, write=True) if write else found


def _parsed(address: str) -> Repo:
    if address.startswith("file://"):
        path = address.removeprefix("file://").removesuffix(".git")
        return Repo(address, "", path, user="", form="file", remote=path)
    web = _WEB.match(address)
    if web is not None:
        raise ValueError(
            f"{web['scheme'].lower()} is not supported: add an ssh address"
        )
    ssh = _SSH.match(address)
    match = ssh or _SCP.match(address)
    if match is None:
        raise ValueError(f"not a repository address: {address!r}")
    port = int(ssh["port"]) if ssh is not None and ssh["port"] is not None else None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"not a repository address: {address!r} (port {port})")
    path = match["path"].strip("/").removesuffix(".git")
    if not path:
        raise ValueError(f"not a repository address: {address!r} (no path)")
    return Repo(
        address,
        match["host"],
        path,
        user=match["user"] or DEFAULT_USER,
        port=port,
        form="ssh" if ssh is not None else "scp",
        remote=match["path"],
    )


def collisions(addresses: Sequence[str], write: Sequence[str] = ()) -> list[str]:
    """Different repositories, or one repository by two users, that would share
    one alias (one key, one ``Host`` block with one user): sorted. ``write`` --
    addresses whose write key is drawn too: ``a/b``'s (``…-a-b-write``) is the
    same alias as the read key of ``a/b-write`` (DM-63 FIX)."""
    seen: dict[str, tuple[str, str, bool]] = {}
    clashes: set[str] = set()
    keys = [(address, False) for address in addresses]
    keys += [(address, True) for address in write]
    for address, writes in keys:
        found = repo(address, write=writes)
        if found.local:
            continue
        mine = (found.path, found.user, writes)
        other = seen.setdefault(found.alias, mine)
        if other != mine:
            clashes.add(found.alias)
    return sorted(clashes)


def git_env(root: Path) -> dict[str, str]:
    """The whole environment of every git the machine runs."""
    keys = root / KEYS
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(keys),
        "GIT_SSH_COMMAND": f"ssh -F {keys / 'ssh_config'}",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }


def run_git(
    ctx: StepContext,
    root: Path,
    args: Sequence[str],
    *,
    expect: tuple[int, ...] = (0,),
    timeout: float | None | _Command = COMMAND,
    env: Mapping[str, str] | None = None,
    stderr: list[str] | None = None,
    journal_stdout: bool = True,
) -> tuple[int, list[str]]:
    """``git <args>`` with the machine's environment; its stdout lines.

    Pieces of a long line (``continued``) are joined back, so a file read with
    ``git show`` comes back whole. ``stderr``, when given, gets the lines of
    stderr too, as they come (pieces not joined). ``journal_stdout`` false --
    stdout goes to the caller alone, not to the journal and the console: the
    caller writes what it made of it (DM-247: ``ls-remote --heads`` is
    hundreds of branches).
    """
    lines: list[str] = []
    joining = False

    def keep(stream: Stream, line: str, cut: bool) -> None:
        nonlocal joining
        if journal_stdout or stream is not Stream.STDOUT:
            ctx.on_line(stream, line, cut)
        if stream is not Stream.STDOUT:
            if stderr is not None:
                stderr.append(line)
            return
        if joining and lines:
            lines[-1] += line
        else:
            lines.append(line)
        joining = cut

    result = ctx.runner.run(
        ["git", *args],
        expect=expect,
        timeout=limit_of(ctx, timeout),
        env=dict(env) if env is not None else git_env(root),
        on_line=keep,
    )
    return result.code, lines
