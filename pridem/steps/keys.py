"""The deploy-key ceremony (TZ section 6.2 item 3): a key per repository.

For a repository reached over ssh the machine mints an ed25519 pair under
``/opt/pridem/keys/`` (the private part 0600), prints the public part, and
waits until the repository answers ``git ls-remote`` with it -- the owner adds
the public part as a read-only deploy key meanwhile. ssh goes through the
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
Such a 128, in ``check``, ``act`` or any poll of the wait, is
``unreachable`` at once: no key the owner adds can answer it, and waiting
``KEY_WAIT_S`` under the box's lock for it would end in a false ``no-access``
(DM-81). Any other 128 is the server's refusal: the ceremony waits.

GitHub spreads a new deploy key server by server: the key answers one look
and is refused by the next request (velo-dev 17.11). So a key the step waited
for counts as working after ``STEADY`` looks in a row, and the pauses between
looks grow (``PAUSES_S``) -- never a look without a pause (``wait_for_access``,
DM-111). A key minted in this run goes into the run's ``FreshKeys`` with the
end of its wait: a ``Permission denied (publickey)`` of the next command to
its repository (``ls-remote``, ``fetch``) is the key's block again and a wait
again up to that same end, then the command again -- never a red step while
the key's half hour lasts.

Every look of a wait is a ``key_attempt`` of the journal (DM-247) -- its
number, access or refused and GitHub's words to a refusal (the last lines of
stderr, cut), the row, the pause before the next look, what is left -- and the
Panel sees the wait go by the journal. A look writes no branch of the
repository: ``ls-remote --heads`` prints hundreds; one line of the machine
says the outcome.

A key is fresh until a run has seen it work steadily, not until the run that
minted it ends: a run cut while it waited (Ctrl-C, a closed terminal) leaves
the key in place, and to the next run GitHub may answer once and refuse the
next request just the same. So the pair is minted with a mark beside it,
``keys/<alias>.fresh``, which goes only after ``STEADY`` looks in a row. A
key with the mark is, in any later run, as one minted in it: ``check`` does
not take one look for an answer (``steady``), ``act`` waits again from the
start and puts the key into the run's ``FreshKeys`` (DM-126). A key without
the mark -- one a run saw steady -- is refused at once. The write key keeps
no mark: it waits only in the run that minted it (DM-63 FIX).
"""

import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from pridem.events import Json, KeyAttempt, KeyNeeded
from pridem.files import atomic_write, commit_set, fsync_dir, private_dir, temp_of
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
    local_code,
)
from pridem.steps.git import KEYS, Repo, collisions, repo, run_git

KEY_WAIT_S = 1800
PAUSES_S = (10.0, 30.0, 60.0)
"""The pauses between looks at a key that does not work yet, growing, the
last kept: never a look without a pause, and GitHub is asked at most once a
minute after the first two (DM-111)."""
STEADY = 3
STEADY_PAUSE_S = 15.0
"""A key GitHub has just taken works for a moment and not for the next
request (its servers learn it one by one, velo-dev 17.11): ``STEADY`` looks
in a row, ``STEADY_PAUSE_S`` apart, before the key counts as working."""
"""How long the ceremony waits for the owner to add the public part."""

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

KEY_CODES: dict[str, str] = {
    "unreachable": "ssh does not reach {repo}: no key can answer before it does",
    "host-key-mismatch": "the host key of {repo} is not the one the machine "
    "keeps: no deploy key can answer it",
}
"""The codes of a command to a repository by its key, in every step that goes
there through a key (DM-190, E4): the key's own step and every step of
sources -- ``by_key`` waits for a fresh key in each."""


@dataclass(frozen=True)
class Look:
    """One look at a repository by its key: whether the key works and what
    the server said to a refusal -- its lines of stderr, the last
    ``ANSWER_LINES``, each cut to ``ANSWER_LINE`` (DM-247)."""

    ok: bool
    answer: tuple[str, ...] = ()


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
    code, branches = run_git(
        ctx,
        root,
        ["ls-remote", "--heads", found.url()],
        expect=(0, 128),
        stderr=errors,
        journal_stdout=False,
    )
    if code != 0 and any(HOST_KEY in line for line in errors):
        # not a key to wait for: refused at once, never 1800 s under the lock
        raise StepFailed("host-key-mismatch", {"repo": found.address})
    if code != 0 and any(line.startswith(SSH_OWN) for line in errors):
        raise StepFailed("unreachable", {"repo": found.address})
    if code == 0:
        said = f"access to {found.address}: {len(branches)} branches"
        ctx.on_line(Stream.STDOUT, said, False)
        return Look(True)
    ctx.on_line(Stream.STDOUT, f"no access to {found.address}", False)
    return Look(False, _said(errors))


def has_access(ctx: StepContext, root: Path, found: Repo) -> bool:
    """``look_access`` answered: the key works."""
    return look_access(ctx, root, found).ok


GITHUB = re.compile(
    r"^(?:git@github\.com:|ssh://git@github\.com/|https://github\.com/)"
    r"(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?/?$"
)


def wait_for_access(
    ctx: StepContext,
    look: Callable[[], Look],
    deadline: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None] | None,
    repo: str,
) -> bool:
    """Until ``look`` answers ``STEADY`` times in a row, ``STEADY_PAUSE_S``
    apart -- ``True``; ``False`` at ``deadline``. A refusal starts the row
    again and pauses as ``PAUSES_S`` say, growing: one policy for the step of
    the key and for every command that goes to its repository (DM-111). A
    signal ends the wait. Every look is a ``key_attempt`` of the journal --
    its outcome, what the server said, the pause before the next, what is left
    (DM-247): the Panel sees the wait go."""
    pauses = iter(PAUSES_S)
    row = 0
    attempt = 0
    while True:
        seen = look()
        attempt += 1
        if seen.ok:
            row += 1
            pause = 0.0 if row >= STEADY else STEADY_PAUSE_S
        else:
            row = 0
            pause = next(pauses, PAUSES_S[-1])
        left = max(deadline - clock(), 0.0)
        over = (seen.ok and row >= STEADY) or left <= 0
        ctx.notice(
            KeyAttempt(
                repo=repo,
                attempt=attempt,
                result="access" if seen.ok else "refused",
                answer=seen.answer,
                row=row,
                steady=STEADY,
                next_s=0.0 if over else float(pause),
                left_s=left,
            )
        )
        if seen.ok and row >= STEADY:
            return True
        if left <= 0:
            return False
        ctx.interrupt.check()
        # None -- the interrupt's own sleep: a signal ends it in a slice (E6)
        (sleep or ctx.interrupt.sleep)(pause)
        ctx.interrupt.check()


FRESH_SUFFIX = ".fresh"
"""``keys/<alias>.fresh``: the key was minted and no run saw it work steadily."""

REFUSED = "Permission denied (publickey)"
"""What ssh says when the server does not take the key."""


class FreshKeys:
    """The fresh keys of this run, by alias, with the end of their wait
    (DM-111): a key minted now -- or minted by a run that never saw it work
    steadily, and waited for again in this one (DM-126) -- may be refused by
    the next request to its repository though it was just taken: such a
    refusal is a wait again, within the same ``KEY_WAIT_S`` from the start of
    its wait, never a red step. A key an earlier run saw steady is not here:
    its refusal stays a refusal. One object
    for the run, in memory: the plan makes it, ``DeployKey`` fills it, the
    steps that go to a repository read it."""

    def __init__(
        self,
        root: Path = Path("/"),
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.root = root
        self.clock = clock
        self.sleep = sleep
        self._ends: dict[str, float] = {}
        self._keys: dict[str, str] = {}

    def minted(self, found: Repo, public: str, deadline: float) -> None:
        self._ends[found.alias] = deadline
        self._keys[found.alias] = public

    def deadline(self, found: Repo) -> float | None:
        return self._ends.get(found.alias)

    def retried[T](self, ctx: StepContext, found: Repo, call: Callable[[], T]) -> T:
        """``call`` -- a command to the repository ``found`` -- and, while
        its key is fresh and the server refuses it, the key's block again and
        the wait of ``wait_for_access`` up to the key's own deadline, then the
        command again. Any other failure, a key that is not fresh in this
        run, or the deadline passed -- the failure as it is."""
        while True:
            try:
                return call()
            except CommandFailed as error:
                deadline = self.deadline(found)
                said = any(REFUSED in line for _, line in error.tail)
                if deadline is None or not said or self.clock() >= deadline:
                    raise
                ctx.notice(
                    KeyNeeded(
                        repo=found.address,
                        key=self._keys[found.alias],
                        page=keys_page(found.address),
                        write=False,
                        why=None,
                        wait_s=max(deadline - self.clock(), 0.0),
                        again=True,
                    )
                )
                if not wait_for_access(
                    ctx,
                    lambda: look_access(ctx, self.root, found),
                    deadline,
                    self.clock,
                    self.sleep,
                    found.address,
                ):
                    raise


def by_key[T](
    ctx: StepContext, fresh: FreshKeys | None, found: Repo, call: Callable[[], T]
) -> T:
    """A command to the repository ``found``: through ``fresh`` when the run
    has one (DM-111), as it is otherwise."""
    return call() if fresh is None else fresh.retried(ctx, found, call)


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
    waits_always = True
    """A key in place without access is waited for on every run: nothing goes
    on without it. ``WriteKey`` waits only for a key it minted."""
    codes: ClassVar[dict[str, str]] = {
        "mint": "mint a deploy key for {repo} and wait for access",
        "steady": "wait until the key of {repo} works steadily: no run saw it yet",
        "alias-clash": "repositories share one key: {aliases}",
        "ssh-config": "draw {repo} into {files}",
        "ssh-config-differs": "{path} is not as drawn after the write",
        "no-access": "no read access to {repo} with key {public_key} after {wait_s} s "
        "-- check that the key is added to {repo}",
        **KEY_CODES,
    }

    def __init__(
        self,
        address: str,
        root: Path = Path("/"),
        *,
        name: str = "deploy_key",
        others: Sequence[str] = (),
        wait_s: float = KEY_WAIT_S,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
        fresh: FreshKeys | None = None,
    ) -> None:
        self.repo = repo(address)
        self.root = root
        self.name = name
        self.others = tuple(others)
        self.wait_s = wait_s
        self.clock = clock
        self.sleep = sleep
        self.fresh = fresh
        """The run's keys minted now: a key this step mints goes there, with
        the end of its wait (DM-111)."""

    @property
    def _key(self) -> Path:
        return self.root / KEYS / self.repo.alias

    marks_fresh: ClassVar[bool] = True
    """The key is minted with the mark ``<alias>.fresh`` and is fresh in every
    run until one saw it steady (DM-126). ``WriteKey`` keeps none."""

    @property
    def _mark(self) -> Path:
        return self._key.with_name(self._key.name + FRESH_SUFFIX)

    def _marked(self) -> bool:
        """No run saw the key work steadily yet. Asked of a key in place: a
        mark without a key says nothing -- the key is minted then."""
        return self.marks_fresh and self._mark.exists()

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
            return mint
        if self._marked():  # one look of a fresh key is no answer (DM-126)
            return CheckResult(True, local_code("steady", {"repo": self.repo.address}))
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
        write_ssh_config(self.root, [self.repo])
        fresh = self._marked()  # minted by a run that never saw it steady
        if self._key.exists() and not fresh and self._access(ctx):
            return  # only the files were not as drawn
        minted = not self._key.exists()
        if minted:
            self._mint(ctx)
        ctx.on_line(Stream.STDOUT, f"{self._title} for {self.repo.address}:", False)
        ctx.on_line(Stream.STDOUT, self._public(), False)
        waits = minted or self.waits_always
        ctx.notice(  # the console's block: the key, its page, its rights (DM-107)
            KeyNeeded(
                repo=self.repo.address,
                key=self._public(),
                page=keys_page(self.repo.address),
                write=self.writes,
                why=self.why_write,
                wait_s=self.wait_s if waits else 0,
            )
        )
        deadline = self.clock() + (self.wait_s if waits else 0)
        if (minted or fresh) and self.fresh is not None:
            self.fresh.minted(self.repo, self._public(), deadline)
        # the key works only when it works a few times in a row (DM-111);
        # a signal ends the wait (DM-45)
        if not wait_for_access(
            ctx,
            lambda: self._look(ctx),
            deadline,
            self.clock,
            self.sleep,
            self.repo.address,
        ):
            raise StepFailed(
                "no-access",
                {
                    "repo": self.repo.address,
                    "public_key": self._public(),
                    "wait_s": self.wait_s,
                },
            )
        if self.marks_fresh and self._mark.exists():
            self._mark.unlink()  # a run saw it steady: fresh no more
            fsync_dir(self._mark.parent)

    def _mint(self, ctx: StepContext) -> None:
        """A new pair as one change (DM-80): ``ssh-keygen`` writes both parts
        into temporary files, the public part is renamed first and the private
        part last -- a key in place always has its ``.pub``, and a crash leaves
        no key, so the next run mints again. The mark of a fresh key goes
        first of all (``marks_fresh``): a key in place that no run saw steady
        always has it; a mark without a key says nothing."""
        private_dir(self._key.parent)
        temp = temp_of(self._key)
        public = self._key.with_name(self._key.name + ".pub")
        temp_public = temp.with_name(temp.name + ".pub")
        temp.unlink(missing_ok=True)  # left by a run that died
        temp_public.unlink(missing_ok=True)
        comment = f"pridem {self.repo.alias}"
        argv = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment]
        try:
            ctx.runner.run([*argv, "-f", str(temp)], timeout=60, on_line=ctx.on_line)
            temp.chmod(0o600)
        except BaseException:
            temp.unlink(missing_ok=True)
            temp_public.unlink(missing_ok=True)
            raise
        if self.marks_fresh:
            atomic_write(self._mark, f"{comment}\n", 0o600)
        commit_set([(temp_public, public), (temp, self._key)])

    def _public(self) -> str:
        path = self._key.with_name(self._key.name + ".pub")
        return path.read_text(encoding="utf-8").strip() if path.exists() else ""

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if self.repo.local:
            return Verified({"repo": self.repo.address, "key": "none: file://"})
        for path in ssh_config_differs(self.root, [self.repo]):
            raise StepFailed("ssh-config-differs", {"path": str(path)})
        if not self._access(ctx):
            raise StepFailed(
                "no-access",
                {"repo": self.repo.address, "public_key": self._public(), "wait_s": 0},
            )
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
        # not a key to wait for: refused at once, never 1800 s under the lock
        raise StepFailed("host-key-mismatch", {"repo": found.address})
    if code != 0 and any(line.startswith(SSH_OWN) for line in errors):
        raise StepFailed("unreachable", {"repo": found.address})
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
    (``LeftUndone``). It waits ``KEY_WAIT_S`` only for a key it minted in this
    run (DM-63 FIX): a key in place without write access is ``no-access`` at
    once -- the release is out, and the box's lock is not held for half an
    hour on every deploy."""

    name = "write_key"
    title = "Write key for the types"
    writes = True
    why_write = "the box pushes the generated types to the product's repository"
    order = 3  # in the root stack: after final_check and finalize
    waits_always = False
    marks_fresh = False
    codes: ClassVar[dict[str, str]] = {
        **DeployKey.codes,
        "mint": "mint a write key for {repo} and wait for write access",
        "no-access": "no write access to {repo} with key {public_key} after "
        "{wait_s} s: add it as a deploy key with write access",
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
        wait_s: float = KEY_WAIT_S,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        super().__init__(
            address,
            root,
            name="write_key",
            others=others,
            wait_s=wait_s,
            clock=clock,
            sleep=sleep,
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
