"""The deploy-key ceremony (TZ section 6.2 item 3): a key per repository.

For a repository reached over ssh the machine mints an ed25519 pair under
``/opt/pridem/keys/`` (the private part 0600), named by its server
(``<server.name> <IP>``: GitHub shows it on the page of the keys, DM-377),
prints the public part, and the owner adds it as a read-only deploy key.

A run a person started waits for their "Check the key" under the box's lock,
with no term and no request of its own (DM-377, the owner's word 23.12;
``pridem.press``): the press is one ``git ls-remote`` at once -- the key works
and the run goes on, or the answer is said and the run waits for the next
press. ``stop-run`` ends the wait. A run of a timer, or one the Panel began by
itself (an automatic update), has nobody to press it: it is red
``no-access`` at once. A key in place that works is asked of nobody.

ssh goes through the
machine's ``ssh_config``: ``Host <alias>`` per repository with its user, its
port when the address names one, its key only (``IdentitiesOnly yes``) and no
prompt ever (``BatchMode yes``). GitHub over ssh -- ``github.com`` on port 22
and ``ssh.github.com`` on port 443 (``Repo.pinned``) -- is checked against the
machine's own copy of GitHub's host keys, ``known_hosts.github``, and nothing
else (``StrictHostKeyChecking yes``, ``GlobalKnownHostsFile none``): no trust on
first use (DM-52, DM-188). Every other host of a product, a service or a
package goes to the machine's ``known_hosts`` (``StrictHostKeyChecking
accept-new``). A repository's block is drawn again from
its address each time, the blocks of other repositories are kept; root's
``~/.ssh`` is never touched.
A key already in place with access and files already as drawn need no
``act`` -- tier 3 puts the key there from the CI secrets. ``check`` only
compares: the files are written by ``act`` and read back by ``verify``, so
``doctor`` changes nothing on disk. The private part is never in a fact, a log
or a reason.

``ls-remote`` is 128 both when the server refuses the key and when ssh never
reached it; git's own line is the same (``Could not read from remote
repository``). Only ssh's line tells: ssh prefixes its own failures --
the name not resolved, the connection refused or timed out -- with ``ssh:``.
Such a 128 is ``unreachable``; any other 128 is the server's refusal,
``no-access``.

GitHub spreads a new deploy key server by server: the key may answer one look
and be refused by the next request (measured 17.11). A key this run waited
for and saw work, then refused by the next command to its repository, is shown
again and waits for the next press (``by_key``, DM-377); a key the run did not
wait for is refused as it is, red.
"""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Literal

from pridem.events import Json, KeyAttempt, KeyNeeded
from pridem.files import atomic_write, commit_set, private_dir, temp_of
from pridem.press import Presses
from pridem.runner import CommandFailed, Stream
from pridem.state import ANSWER_LINE, ANSWER_LINES
from pridem.steps.base import (
    CheckResult,
    LeftUndone,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    Way,
    local_code,
    refuse,
)
from pridem.steps.code_pass import CODE_CODES, by_pass
from pridem.steps.git import KEYS, Repo, collisions, repo, run_git

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})


GITHUB_HOST_KEYS: tuple[str, ...] = (
    (
        "ssh-ed25519 "
        "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9"
        "GKJl"
    ),
    (
        "ecdsa-sha2-nistp256 "
        "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEez"
        "OmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2"
        "YB/++Tpockg="
    ),
    (
        "ssh-rsa "
        "AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTv"
        "DP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7a"
        "GCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6"
        "JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCf"
        "lmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVr"
        "uj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM"
        "4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0"
        "ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJz"
        "K5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk="
    ),
)
"""GitHub's ssh host keys, ``<type> <base64>``: the ``known_hosts`` lines of
GitHub's publication "GitHub's SSH key fingerprints",
https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints,
read on 2026-11-01. Their SHA256 fingerprints are the ones the same page lists
(tier 1 checks it); tier 3 checks them against ``ssh-keyscan github.com``,
``ssh-keyscan -p 443 ssh.github.com`` and ``api.github.com/meta`` on every
run, so a rotation turns tier 3 red. ``ssh.github.com`` on port 443 serves the
same keys (DM-188, measured by tier 3)."""

PINNED = "known_hosts.github"
"""The machine's copy of GitHub's host keys, beside its ``known_hosts``."""

PINNED_HOSTS: tuple[str, ...] = ("github.com", "[ssh.github.com]:443")
"""The names of GitHub's ssh in ``known_hosts.github``, as ssh looks them up:
``github.com`` on port 22, ``[ssh.github.com]:443`` on port 443 (DM-188)."""


def pinned_known_hosts() -> str:
    """``known_hosts.github``: one line per GitHub host key and name -- one
    file of one form, whichever of GitHub's ssh hosts the box reaches."""
    return "".join(
        f"{host} {key}\n" for host in PINNED_HOSTS for key in GITHUB_HOST_KEYS
    )


def _block(keys: Path, found: Repo) -> str:
    lines = [
        f"Host {found.alias}",
        f"  HostName {found.host}",
        f"  User {found.user}",
    ]
    if found.port is not None:
        lines.append(f"  Port {found.port}")
    lines += [
        f"  IdentityFile {keys / found.alias}",
        "  IdentitiesOnly yes",
        "  BatchMode yes",
    ]
    if found.pinned:
        lines += [
            "  StrictHostKeyChecking yes",
            f"  UserKnownHostsFile {keys / PINNED}",
            "  GlobalKnownHostsFile none",
        ]
    else:
        lines += [
            "  StrictHostKeyChecking accept-new",
            f"  UserKnownHostsFile {keys / 'known_hosts'}",
        ]
    return "\n".join(lines) + "\n"


def ssh_config(root: Path, repos: Sequence[Repo]) -> str:
    """``ssh_config`` of the machine for ``repos`` (ssh ones)."""
    keys = root / KEYS
    return "\n".join(_block(keys, found) for found in repos if not found.local)


def _blocks(text: str) -> dict[str, str]:
    """``Host`` alias -> its block, in the order of the file."""
    found: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines(keepends=True):
        if line.startswith("Host "):
            current = line.split()[1]
            found[current] = ""
        if current is not None and line.strip():
            found[current] += line
    return found


def key_blocks(keys: Path) -> dict[str, str]:
    """The ``Host`` blocks of the machine's ``ssh_config`` in ``keys``."""
    return _blocks(_present(keys / "ssh_config"))


def _present(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def drawn_ssh_config(root: Path, repos: Sequence[Repo]) -> dict[Path, str]:
    """The machine's ``ssh_config`` with the blocks of ``repos`` drawn and the
    other blocks kept, and ``known_hosts.github`` when one of them is GitHub;
    nothing is written."""
    keys = root / KEYS
    config = keys / "ssh_config"
    blocks = _blocks(_present(config))
    for found in repos:
        if not found.local:
            blocks[found.alias] = _block(keys, found)
    files = {config: "\n".join(blocks.values())}
    if any(found.pinned for found in repos if not found.local):
        files[keys / PINNED] = pinned_known_hosts()
    return files


def ssh_config_differs(root: Path, repos: Sequence[Repo]) -> list[Path]:
    """The files of ``drawn_ssh_config`` that are not as drawn."""
    drawn = drawn_ssh_config(root, repos)
    return [path for path, text in drawn.items() if _present(path) != text]


def write_ssh_config(root: Path, repos: Sequence[Repo]) -> None:
    """Write the files of ``drawn_ssh_config`` (0600) that are not as drawn."""
    private_dir(root / KEYS)
    drawn = drawn_ssh_config(root, repos)
    for path in ssh_config_differs(root, repos):
        atomic_write(path, drawn[path], 0o600)


SSH_OWN = "ssh: "
"""How ssh starts a line of its own failure (not the server's refusal)."""

HOST_KEY = "Host key verification failed"
"""What ssh says when the server's host key is not the one the machine keeps
(``known_hosts.github``): no deploy key can answer it (DM-190, E5)."""

REFUSED = "Permission denied (publickey)"
"""What the server says to a key it does not take."""

KEY_CODES: dict[str, str] = {
    "unreachable": "ssh does not reach {repo}: no key can answer before it does",
    "host-key-mismatch": "the host key of {repo} is not the one the machine "
    "keeps: no deploy key can answer it",
}
"""The codes of a command to a repository by its key, in every step that goes
there through a key (DM-190, E4): the key's own step and every step of
sources."""

REACH_CODES: dict[str, str] = {**KEY_CODES, **CODE_CODES}
"""The codes of a command to a repository, by a key or by a pass (DM-420)."""


@dataclass(frozen=True)
class Look:
    """One look at a repository by its key: whether the key works and what
    the server said to a refusal -- its lines of stderr, the last
    ``ANSWER_LINES``, each cut to ``ANSWER_LINE`` (DM-247)."""

    ok: bool
    answer: tuple[str, ...] = ()


class Unreachable(StepFailed):
    """``unreachable``, with ssh's own words: a look a person asked for says
    them and waits on (DM-377)."""

    def __init__(self, found: Repo, errors: list[str]) -> None:
        super().__init__("unreachable", {"repo": found.address})
        self.answer = _said(errors)


def _said(errors: list[str]) -> tuple[str, ...]:
    lines = [line.rstrip() for line in errors if line.strip()][-ANSWER_LINES:]
    return tuple(
        line if len(line) <= ANSWER_LINE else line[: ANSWER_LINE - 1] + "…"
        for line in lines
    )


def look_access(ctx: StepContext, root: Path, found: Repo) -> Look:
    """``git ls-remote`` answers: the key works (read access is enough); else
    the server refused it and said why. ssh's own failure (``SSH_OWN``) is
    ``unreachable``: the server never saw the key.

    The branches ``ls-remote`` prints go to no journal: one line of the
    machine says the outcome (DM-247) -- ``access to <repo>: <n> branches``,
    or ``no access to <repo>`` with the server's lines of stderr above it."""
    errors: list[str] = []

    def look(way: Way) -> tuple[int, list[str]]:
        way.errors.clear()
        found_heads = run_git(
            ctx,
            root,
            ["ls-remote", "--heads", way.url],
            expect=(0, 128),
            env=way.env,
            stderr=way.errors,
            journal_stdout=False,
        )
        errors.extend(way.errors)
        return found_heads

    code, branches = through(ctx, root, found, look, waits=False)
    if code != 0 and any(HOST_KEY in line for line in errors):
        # not a key to wait for: refused at once
        raise StepFailed("host-key-mismatch", {"repo": found.address})
    if code != 0 and any(line.startswith(SSH_OWN) for line in errors):
        raise Unreachable(found, errors)
    if code == 0:
        said = f"access to {found.address}: {len(branches)} branches"
        ctx.on_line(Stream.STDOUT, said, False)
        return Look(True)
    ctx.on_line(Stream.STDOUT, f"no access to {found.address}", False)
    return Look(False, _said(errors))


def by_key[T](ctx: StepContext, found: Repo, call: Callable[[], T]) -> T:
    """``call``, a command to the repository ``found``. The server refuses a
    key this run waited for -- it is not spread yet (DM-111): the key shown
    again, the next press waited for, the command again. Any other failure,
    and any other key's -- the failure as it is."""
    while True:
        try:
            return call()
        except CommandFailed as error:
            ask = ctx.presses.waited.get(found.alias) if ctx.presses else None
            if ask is None or not any(REFUSED in line for _, line in error.tail):
                raise
            ask(ctx)


def through[T](
    ctx: StepContext,
    root: Path,
    found: Repo,
    call: Callable[[Way], T],
    *,
    waits: bool = True,
) -> T:
    """The one door of a command that reads ``found`` on its remote (DM-420):
    ``call`` with the way there -- a pass of the Panel under ``github-app``
    (``by_pass``), the key's alias under ``deploy-keys``; ``waits`` -- there, a
    key not spread yet is asked for again (``by_key``). ``file://`` needs
    neither."""
    if ctx.code is not None and not found.local:
        return by_pass(ctx, ctx.code, root, found, call)
    way = Way(found.url())
    if waits:
        return by_key(ctx, found, lambda: call(way))
    return call(way)


def has_access(ctx: StepContext, root: Path, found: Repo) -> bool:
    """``look_access`` answered: the key works."""
    return look_access(ctx, root, found).ok


GITHUB = re.compile(
    r"^(?:git@github\.com:|ssh://git@github\.com/|https://github\.com/)"
    r"(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?/?$"
)


def keys_page(address: str) -> str | None:
    """The page of deploy keys of a GitHub repository; ``None`` for another
    host -- the console shows the address alone (DM-107)."""
    found = GITHUB.match(address)
    if found is None:
        return None
    return f"https://github.com/{found['owner']}/{found['repo']}/settings/keys"


class DeployKey(Step):
    """The key of one repository; ``name`` is the step, ``repo`` its address."""

    name = "deploy_key"  # the class's own: the report's catalog finds its codes (DM-92)
    title = "Repository key"
    order = 1
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"ssh_config"})
    codes: ClassVar[dict[str, str]] = {
        "mint": "mint a deploy key for {repo} and show it",
        "show": "show the key of {repo}: it has no access",
        "alias-clash": "repositories share one key: {aliases}",
        "ssh-config": "draw {repo} into {files}",
        "ssh-config-differs": "{path} is not as drawn after the write",
        "no-access": "no read access to {repo} with key {public_key} -- add it to "
        "{repo}",
        **KEY_CODES,
    }

    def __init__(
        self,
        address: str,
        root: Path = Path("/"),
        *,
        name: str = "deploy_key",
        others: Sequence[str] = (),
        signature: Callable[[StepContext], str] | None = None,
    ) -> None:
        """``signature`` -- what the key is named by, the server and its IP
        (DM-377), asked when the key is shown; ``None`` -- a step made outside
        a run of a box: the repository's alias."""
        self.signature = signature
        self.repo = repo(address)
        self.root = root
        self.name = name
        self.others = tuple(others)

    @property
    def _key(self) -> Path:
        return self.root / KEYS / self.repo.alias

    def check(self, ctx: StepContext) -> CheckResult:
        clash = collisions([self.repo.address, *self.others])
        if clash:
            raise StepFailed("alias-clash", {"aliases": list[Json](clash)})
        if self.repo.local:
            return CheckResult(False)
        mint = CheckResult(True, local_code("mint", {"repo": self.repo.address}))
        if not self._key.exists():
            return mint
        differs = ssh_config_differs(self.root, [self.repo])
        if differs:  # ls-remote would read the old files: act draws them first
            files = list[Json](str(path) for path in differs)
            params: dict[str, Json] = {"repo": self.repo.address, "files": files}
            return CheckResult(True, local_code("ssh-config", params))
        if not self._access(ctx):
            return CheckResult(True, local_code("show", {"repo": self.repo.address}))
        return CheckResult(False)

    writes: ClassVar[bool] = False
    """The key must be allowed to write (the console's words, DM-107)."""
    why_write: ClassVar[str | None] = None

    def _look(self, ctx: StepContext) -> Look:
        """The key works for what it is for: read, ``git ls-remote``."""
        return look_access(ctx, self.root, self.repo)

    def _access(self, ctx: StepContext) -> bool:
        return self._look(ctx).ok

    @property
    def _title(self) -> str:
        return "deploy key"

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        """The files drawn, the key minted when there is none, and asked of a
        person when it has no access (``_ask``). A key whose files only were
        not as drawn is looked at once, after they are."""
        write_ssh_config(self.root, [self.repo])
        drawn = check.would is not None and check.would.code == "ssh-config"
        if drawn and self._key.exists() and self._access(ctx):
            return  # only the files were not as drawn
        if not self._key.exists():
            self._mint(ctx)
        self._ask(ctx)

    def _refused(self) -> StepFailed:
        return StepFailed(
            "no-access", {"repo": self.repo.address, "public_key": self._public()}
        )

    def _ask(self, ctx: StepContext) -> None:
        """The key shown -- the block of the console and a notice of the
        journal, for the Panel -- and, in a run a person started, their press
        waited for until the key works (DM-377); with nobody to press --
        ``no-access`` at once. The mark is there before the key is shown: a
        press on what is seen always finds it."""
        self._name(ctx)
        presses = ctx.presses
        if presses is not None:
            presses.waited[self.repo.alias] = self._ask
            presses.begin()
        try:
            title = f"{self._title} for {self.repo.address}:"
            ctx.on_line(Stream.STDOUT, title, False)
            ctx.on_line(Stream.STDOUT, self._public(), False)
            ctx.notice(  # the block: the key, its page, its rights (DM-107)
                KeyNeeded(
                    repo=self.repo.address,
                    key=self._public(),
                    page=keys_page(self.repo.address),
                    write=self.writes,
                    why=self.why_write,
                    run_id=None if presses is None else presses.run_id,
                )
            )
            if presses is None:
                raise self._refused()
            self._wait(ctx, presses)
        finally:
            if presses is not None:
                presses.end()

    def _wait(self, ctx: StepContext, presses: Presses[StepContext]) -> None:
        """A press -- one look at once: the key works, or its answer is said
        and the next press is waited for. ssh that did not reach the server is
        an answer too; a host key that is not the machine's is red: no key
        answers it."""
        attempt = 0
        while True:
            presses.wait(ctx.interrupt)
            attempt += 1
            try:
                seen = self._look(ctx)
            except Unreachable as failed:
                seen = Look(False, failed.answer)
            ctx.interrupt.check()
            if not seen.ok:
                presses.begin()
            result: Literal["access", "refused"] = "access" if seen.ok else "refused"
            ctx.notice(KeyAttempt(self.repo.address, attempt, result, seen.answer))
            if seen.ok:
                return

    def _name(self, ctx: StepContext) -> None:
        """The public part named by its server (DM-377): the comment alone is
        written anew, the key is the same -- a key made before is not minted
        again. A name with the IP stays when the IP is not known now."""
        if self.signature is None:
            return
        kind, blob, *rest = self._public().split(" ", 2)
        there, name = "".join(rest), self.signature(ctx)
        if there == name or there.startswith(f"{name} "):
            return
        path = self._key.with_name(self._key.name + ".pub")
        mode = path.stat().st_mode & 0o777
        atomic_write(path, f"{kind} {blob} {name}\n", mode=mode)

    def _mint(self, ctx: StepContext) -> None:
        """A new pair as one change (DM-80): ``ssh-keygen`` writes both parts
        into temporary files, the public part is renamed first and the private
        part last -- a key in place always has its ``.pub``, and a crash leaves
        no key, so the next run mints again."""
        private_dir(self._key.parent)
        temp = temp_of(self._key)
        public = self._key.with_name(self._key.name + ".pub")
        temp_public = temp.with_name(temp.name + ".pub")
        temp.unlink(missing_ok=True)  # left by a run that died
        temp_public.unlink(missing_ok=True)
        comment = f"pridem {self.repo.alias}"
        argv = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment]
        try:
            ctx.runner.run(
                [*argv, "-f", str(temp)],
                timeout=ctx.limits.command,
                on_line=ctx.on_line,
            )
            temp.chmod(0o600)
        except BaseException:
            temp.unlink(missing_ok=True)
            temp_public.unlink(missing_ok=True)
            raise
        commit_set([(temp_public, public), (temp, self._key)])

    def _public(self) -> str:
        path = self._key.with_name(self._key.name + ".pub")
        return path.read_text(encoding="utf-8").strip() if path.exists() else ""

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if self.repo.local:
            return Verified({"repo": self.repo.address, "key": "none: file://"})
        for path in ssh_config_differs(self.root, [self.repo]):
            refuse(ctx, "ssh_config", "ssh-config-differs", {"path": str(path)})
        while not self._access(ctx):
            if ctx.presses is None or self.repo.alias not in ctx.presses.waited:
                raise self._refused()
            self._ask(ctx)  # seen to work a moment ago: not spread yet
        mode = oct(self._key.stat().st_mode & 0o777)
        return Verified(
            {
                "repo": self.repo.address,
                "alias": self.repo.alias,
                "key_mode": mode,
                "host_keys": PINNED if self.repo.pinned else "accept-new",
            }
        )


WRITE_CHECK = "refs/pridem/write-check"
"""The ref a dry push names to ask for write access: a ref of the machine's
own, so the answer never depends on the branch or the commit."""


def look_write_access(
    ctx: StepContext, root: Path, found: Repo, git_dir: Path, commit: str
) -> Look:
    """``git push --dry-run`` of ``commit`` to ``WRITE_CHECK`` through the
    write key's alias answers 0: the key may write; anything else -- refused.
    Nothing is written: a dry run sends no object and moves no ref. ssh's own
    failure (``SSH_OWN``) is ``unreachable``, as for ``has_access``.

    KNOWN CEILING (DM-63).

    1. Mechanics: that a dry push through a read-only deploy key is refused by
       GitHub before anything is sent, and one through a key with write
       access answers 0, is not measured: port 22 is closed from the sandbox
       and tier 3 reaches its repositories by ``file://``, where no key is
       asked. A server that accepts the dry run of a key it would refuse on
       the real push leaves ``types`` to find it: ``write-refused``.
    2. Status: acknowledged by design.
    3. Task: none -- the first box of the role test with ``types`` on GitHub
       measures it.
    4. Trigger: ``write_key`` green and ``types:write-refused`` on the same
       run, or ``write_key:no-access`` with the key added with write access.
    5. Agreed fix: the answer of GitHub to a dry push measured on a live box,
       and the check made by what it says.
    6. Rejected: checking by a real push of a ref -- it writes the product's
       repository for a question.
    """
    errors: list[str] = []
    code, _ = run_git(
        ctx,
        root,
        [
            "--git-dir",
            str(git_dir),
            "push",
            "--dry-run",
            "--porcelain",
            found.url(),
            f"{commit}:{WRITE_CHECK}",
        ],
        expect=(0, 1, 128),
        stderr=errors,
    )
    if code != 0 and any(HOST_KEY in line for line in errors):
        # not a key to wait for: refused at once
        raise StepFailed("host-key-mismatch", {"repo": found.address})
    if code != 0 and any(line.startswith(SSH_OWN) for line in errors):
        raise Unreachable(found, errors)
    return Look(True) if code == 0 else Look(False, _said(errors))


def has_write_access(
    ctx: StepContext, root: Path, found: Repo, git_dir: Path, commit: str
) -> bool:
    """``look_write_access`` answered: the key may write."""
    return look_write_access(ctx, root, found, git_dir, commit).ok


class WriteKey(LeftUndone, DeployKey):
    """The key that writes the types of a ``test`` box (DM-63): a deploy key
    with write access, its own pair and alias (``<alias>-write``), the ceremony
    of ``DeployKey``. It runs after ``finalize``, with ``types``: whatever it
    is refused is left undone -- ``incomplete``, never a red verdict
    (``LeftUndone``). It waits for "Check the key" as every key does
    (DM-377)."""

    name = "write_key"
    title = "Write key for the types"
    writes = True
    why_write = "the box pushes the generated types to the product's repository"
    order = 3  # in the root stack: after finalize
    codes: ClassVar[dict[str, str]] = {
        **DeployKey.codes,
        "mint": "mint a write key for {repo} and show it",
        "no-access": "no write access to {repo} with key {public_key}: add it as "
        "a deploy key with write access",
        "failed": "the write key was not made: {error}",
    }

    def __init__(
        self,
        address: str,
        root: Path = Path("/"),
        *,
        git_dir: Path,
        commit: str,
        others: Sequence[str] = (),
        signature: Callable[[StepContext], str] | None = None,
    ) -> None:
        super().__init__(
            address, root, name="write_key", others=others, signature=signature
        )
        self.address = address
        self.repo = repo(address, write=True)
        self.git_dir = git_dir
        self.commit = commit

    def _look(self, ctx: StepContext) -> Look:
        return look_write_access(ctx, self.root, self.repo, self.git_dir, self.commit)

    @property
    def _title(self) -> str:
        return "write key (a deploy key with write access)"

    def _clashes(self) -> None:
        """The write key's alias among the box's read keys (DM-63 FIX)."""
        clash = collisions([*self.others], write=[self.address])
        if clash:
            raise StepFailed("alias-clash", {"aliases": list[Json](clash)})

    def check(self, ctx: StepContext) -> CheckResult:
        self.left = None

        def look() -> CheckResult:
            self._clashes()
            return DeployKey.check(self, ctx)

        found = self._guard(look)
        if found is not None or self.left is None:
            return found or CheckResult(False)
        return CheckResult(True, self.left, {"left": True})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        if check.data.get("left") is True:
            return
        self._guard(lambda: DeployKey.act(self, ctx, check))

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if self.left is None:
            found = self._guard(lambda: DeployKey.verify(self, ctx, check))
            if found is not None or self.left is None:
                return found or Verified({"repo": self.repo.address})
        return Verified(
            {"repo": self.repo.address, "left": self.left.code}, incomplete=self.left
        )


class KeyCheck(Step):
    """``key-check`` (DM-309): under ``github-app`` (DM-420) the look is by a
    pass of the Panel. One look with each read key of the box at its
    repository, at once, in a run of its own. The fact names every
    repository and whether its key works, with the server's words to a
    refusal (or the machine's code when ssh never reached it: ``unreachable``,
    ``host-key-mismatch``); one without access is ``no-access``, the fact
    still whole. It writes nothing: no key is minted, no file drawn."""

    name = "key_check"
    title = "Check the keys"
    said = "{ok} of {total} keys work"
    order = 1
    modes = frozenset[Mode]({"command"})
    codes: ClassVar[dict[str, str]] = {
        **REACH_CODES,
        "no-access": "no access with the key of {repos}: add it to its repository",
    }

    def __init__(self, addresses: Sequence[str], root: Path = Path("/")) -> None:
        self.repos = [repo(address) for address in addresses]
        self.root = root

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)  # it only looks; the answer is verify's

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("key_check has no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        found: list[Json] = []
        refused: list[Json] = []
        for each in self.repos:
            if each.local:
                continue
            try:
                seen = look_access(ctx, self.root, each)
            except StepFailed as failed:  # ssh never reached it: said, go on
                seen = Look(False, (failed.reason.code,))
            found.append(
                {"repo": each.address, "access": seen.ok, "answer": list(seen.answer)}
            )
            if not seen.ok:
                refused.append(each.address)
        ok = sum(1 for item in found if isinstance(item, dict) and item["access"])
        fact: dict[str, Json] = {"repos": found, "ok": ok, "total": len(found)}
        if refused:
            raise StepFailed("no-access", {"repos": refused}, fact)
        return Verified(fact)
