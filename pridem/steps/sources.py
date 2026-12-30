"""Sources (TZ sections 6.2 items 3-4, 7.3, 7.4): every stack on its ref.

A stack lives in a bare repository ``/opt/<stack>/git``; what is built and run
is a worktree ``/opt/<stack>/releases/<id>`` -- ``<sha>`` for a branch (test),
``<tag>`` for a tag (prod, preview, every service). Nothing runs from
``releases/`` and nothing here touches ``current``: ``finalize`` switches it
after the gates. A release that drifted -- changed or untracked files, or a
``HEAD`` off the target (a moved tag) -- is reset to the target commit, and the
discarded paths are the fact ``drift_discarded``. A file ``.gitignore`` names
is drift too (``status --ignored=matching``): a ``.env`` planted in a release
is in it as soon as compose reads the release; the reset removes it with the
nested repositories (``clean -ffdx``). A ``<release>.tmp`` a run left when it
died is taken off whatever it is -- a worktree still locked ``initializing``
(``worktree remove -f -f``) or a directory git does not know -- before the
release is added again.

The configuration is the target commit's: ``primer.yaml`` and ``primer.lock``
are read with ``git show <commit>:<file>`` from the bare repository, never from
a worktree. A ref missing on the remote is found by ``git ls-remote`` in
``check``, before anything acts. That the commit has no such file is
``git ls-tree <commit> -- <file>`` answering 0 with nothing; a repository that
cannot answer -- ``ls-tree`` 128 (the commit's tree) or 1 (a tree on the way),
or the file listed and ``show`` 128 -- is
``repo-damaged``, never "no file" (DM-81: both are 128 for ``git show``).

The steps of one stack ``sources``, in order: the root (``fetch_root``), the
lock against ``primer.yaml`` and against the tags of the services the box uses
(``check_lock``; a lock ``commit`` is a prefix of 7+ characters of the tag's
commit), the co-located services the box uses by the lock's tags, each with
its ``primer.yaml`` (``fetch_services``), the instance packages by the passport's
``v<version>`` tags (``fetch_packages``) with their ``primer-package.yaml``
contract checked against the product's range before a worktree is made. They
share what they read through one ``Resolved``.
"""

import os
import re
import shutil
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

from packaging.specifiers import SpecifierSet
from packaging.version import Version

from pridem.events import Code, Fact, Json, strings
from pridem.files import atomic_write
from pridem.stacks.loader import ContractError
from pridem.stacks.lock import Lock, LockEntry, check_lock, parse_primer_lock
from pridem.stacks.package import PACKAGE_FILE, parse_primer_package
from pridem.stacks.passport import Package
from pridem.stacks.schema import Product, Service, parse_primer_yaml
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    Way,
    local_code,
    refuse,
)
from pridem.steps.code_pass import remote_url
from pridem.steps.git import Repo, repo, run_git
from pridem.steps.keys import REACH_CODES, through

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})


def _j(items: Sequence[str]) -> list[Json]:
    return list(items)


def _known[T](value: T | None, what: str) -> T:
    """What an earlier step of ``sources`` learned; missing only in a misbuilt plan."""
    if value is None:
        raise RuntimeError(f"{what} is not known: the sources steps run out of order")
    return value


@dataclass(frozen=True)
class Hold:
    """What ``update <component>`` keeps as the box runs it (DM-237, TZ
    0.7.47 R): ``release`` -- the product as its ``current`` runs it (a brand
    or a service updated alone): the name of that release, a commit (a
    branch's or a commit's) or a tag -- the same release, never the head of
    ``product.ref`` (DM-309: a brand updated on a box running a tag took the
    head of the branch); ``packages`` -- every package by
    branch at the commit of its link (the product or a service updated);
    ``services`` -- every service at the release of its ``current`` where it
    is not the lock's (a version tried on a test box stays until the product
    is updated), above the passport's version of it (rule 20, DM-326). All
    decided by what is on the disk."""

    release: str | None = None
    packages: bool = False
    services: bool = False


@dataclass
class Resolved:
    """What the sources steps learn, in the order they learn it."""

    product: Product | None = None
    lock: Lock | None = None
    services: dict[str, Service] = field(default_factory=dict)
    """``primer.yaml`` of each fetched service, from its lock tag's commit."""
    commits: dict[str, str] = field(default_factory=dict)
    """The full commit of each fetched service's tag."""
    releases: dict[str, Path] = field(default_factory=dict)
    tries: dict[str, str] = field(default_factory=dict)
    """``update --try <service>=<version>``: the version a test box runs in
    place of the lock's; ``check_lock`` puts it in ``lock``."""
    pins: dict[str, str] = field(default_factory=dict)
    """``services.<stack>.version`` of the passport (rule 20, DM-326): the
    version a test box runs while the lock is below it -- under a version of
    the run and a held one; or ``services.<stack>.commit`` (DM-354), 40 hex:
    the commit a test box runs, whatever the lock and the product's range."""
    by_commit: dict[str, str] = field(default_factory=dict)
    """The services ``check_lock`` set on a commit of the passport (DM-354):
    their release is the commit, no tag is asked."""
    packages_new: list[str] = field(default_factory=list)
    """The slots whose package by a branch ``fetch_packages`` found with its
    link not at the commit taken (package 21.12: ``nothing_new`` reads it)."""
    hold: Hold | None = None
    """``update <component>`` (DM-237): what stays as the box runs it."""
    on_disk: bool = False
    """``rollback`` of a box that reads the code by passes (DM-420): what is on
    the disk already -- a release and its tag -- is taken from there, no remote
    asked: a Panel that is away does not hold a rollback. What is not there is
    asked of its remote as ever."""


@dataclass(frozen=True)
class Target:
    """A ref of a repository on the remote: its commit and the release dir id.
    ``pinned`` -- the ref is a commit itself (DM-248): no branch to push to;
    ``here`` -- found on the disk (``Resolved.on_disk``): nothing to fetch."""

    ref: str
    tag: bool
    commit: str
    pinned: bool = False
    here: bool = False

    @property
    def release(self) -> str:
        return self.ref if self.tag else self.commit


class RepoDamaged(Exception):
    """The bare repository cannot answer for ``path`` at a commit: a tree or a
    blob is missing or broken. Each step that reads a file names it in its
    own ``repo-damaged``."""

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.path = path


_RELEASE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
"""A release tag ``vX.Y.Z``, the newest of a range is chosen among."""

COMMIT = re.compile(r"[0-9a-f]{40}")
HEX_REF = re.compile(r"[0-9a-f]{7,40}")
"""A ref a test server takes for a commit when no branch or tag has its name
(DM-248): its hex, seven characters or the whole of it."""
"""A commit as the machine takes it from a remote: 40 lower-case hex digits."""

NOT_A_COMMIT: dict[str, str] = {
    "not-a-commit": "{repo} answered {ref} with {commit}, not a 40-hex commit",
    # every step that checks a repository out marks its directory (DM-93)
    "not-ours": "{path} holds files and no mark of the machine: it is not the "
    "machine's to write in",
}
"""The code of every step that asks a remote for a commit: what the remote
answered is checked before it reaches a git command or a release path."""


def remote_target(
    ctx: StepContext,
    root: Path,
    found: Repo,
    ref: str,
    tag: bool,
) -> Target | None:
    """The commit of ``ref`` on the remote (``git ls-remote``); ``None`` if missing.

    The answer is refused (``not-a-commit``) unless it is 40 hex digits: it
    becomes an argument of ``git show``, ``reset`` and ``worktree add`` and the
    name of a release directory.
    """
    full = f"refs/tags/{ref}" if tag else f"refs/heads/{ref}"

    def ask(way: Way) -> tuple[int, list[str]]:
        argv = ["ls-remote", way.url, full, f"{full}^{{}}"]
        return run_git(ctx, root, argv, env=way.env, stderr=way.errors)

    _, lines = through(ctx, root, found, ask)
    commits: dict[str, str] = {}
    for line in lines:
        commit, _, name = line.partition("\t")
        if name:
            commits[name] = commit
    peeled = commits.get(f"{full}^{{}}") or commits.get(full)
    if not peeled:
        return None
    if COMMIT.fullmatch(peeled) is None:
        raise StepFailed(
            "not-a-commit",
            {"repo": found.address, "ref": full, "commit": peeled[:80]},
        )
    return Target(ref, tag, peeled)


NEXT = ".next"
"""The suffix of the link a branch's newest fetched commit waits under, until
``packages`` validated it and moves it over the link (DM-237)."""


def branch_path(branch: str) -> str:
    """A branch as one part of a path: ``%`` and ``/`` percent-encoded, so
    ``feature/x`` is ``feature%2Fx`` -- every name ``R9.package-branch``
    takes is a name of a file then."""
    return branch.replace("%", "%25").replace("/", "%2F")


def package_link(package: Package) -> str:
    """The name of the link of a package by branch, ``<repo>@<branch>``:
    it points at the release of its commit, ``<repo>@<commit12>`` (DM-237)."""
    if package.branch is None:
        raise ValueError("a package by tag has no link")
    return f"{repo(package.repo).name}@{branch_path(package.branch)}"


def _link_target(link: Path) -> str | None:
    if not link.is_symlink():
        return None
    target = os.readlink(link)
    return None if "/" in target else target


def package_release(
    package: Package, root: Path | None = None, stack: str | None = None
) -> str:
    """The release directory name of a package: ``<repo>@<version>`` for a
    tag; ``<repo>@<commit12>`` for a commit (DM-354); for a branch (DM-237),
    the release of its commit the box has -- the waiting one first
    (``<link>.next``, a run between ``fetch_packages`` and ``packages``), then
    the link's -- ``<repo>@<commit12>``; none on the box yet -- the link's own
    name."""
    name = repo(package.repo).name
    if package.commit is not None:  # its own commit, no link (DM-354)
        return f"{name}@{package.commit[:12]}"
    if package.branch is None:
        return f"{name}@{package.version}"
    if root is None or stack is None:
        raise ValueError("a package by branch is named by its commit on the box")
    releases = root / "opt" / stack / "releases"
    link = package_link(package)
    for candidate in (releases / f"{link}{NEXT}", releases / link):
        target = _link_target(candidate)
        if target is not None:
            return target
    return link


def package_held(root: Path, stack: str, package: Package) -> set[Path]:
    """The releases of a package that stay (``gc``): of a tag or a commit, its
    own; of a branch, what its link and its waiting link point at."""
    releases = root / "opt" / stack / "releases"
    if package.branch is None:
        return {releases / package_release(package)}
    link = package_link(package)
    held = {
        releases / target
        for candidate in (releases / link, releases / f"{link}{NEXT}")
        if (target := _link_target(candidate)) is not None
    }
    return held


def switch_link(releases: Path, link: str, target: str) -> None:
    """``<link>`` pointing at ``target``, atomically: a new link beside it and
    a rename over it (§0 8), as ``current``."""
    temp = releases / f"{link}.tmp"
    if temp.is_symlink() or temp.exists():
        temp.unlink()
    temp.symlink_to(target)
    os.replace(temp, releases / link)


def package_named(package: Package) -> str:
    """A package of the passport as a warning names it (DM-291):
    ``<repo>@<version>`` by tag, ``<repo>@<branch>`` by branch,
    ``<repo>@<commit>`` by commit (DM-354)."""
    return f"{package.repo}@{package.ref}"


def package_dir(root: Path, stack: str, package: Package) -> Path:
    """Where a package of ``stack`` is on the box: ``/opt/<stack>/releases/
    <name>@<version>``. ``fetch_packages`` puts it there, ``packages`` mounts it
    from there, ``gc`` keeps it by it -- this one function for all three."""
    return root / "opt" / stack / "releases" / package_release(package, root, stack)


MARKER = ".pridem"
"""``/opt/<stack>/.pridem``: the machine's mark on the directory of a stack it
checked out, holding the stack's name (DM-76). ``destroy`` and ``gc`` take as
a stack only a directory with the mark whose name is the directory's: any
other directory of ``/opt`` -- a virtualenv ``env/``, a ``releases/`` of
someone else -- is not the machine's and is left alone."""


class NotOurs(Exception):
    """``/opt/<stack>`` holds someone else's files and no mark of the machine."""


def mark(home: Path, stack: str) -> None:
    """The mark of ``home``, written once, atomically -- in a directory that is
    new or empty only: one that holds files and no mark is someone else's
    (``/opt/pridem`` of the box, a deploy before the machine), and a mark would
    hand it to ``destroy`` and ``gc`` (DM-93, R2-S6, B27)."""
    marker = home / MARKER
    if marker.is_file():
        return
    if home.exists() and (not home.is_dir() or any(home.iterdir())):
        raise NotOurs(str(home))
    home.mkdir(parents=True, exist_ok=True)
    atomic_write(marker, f"{stack}\n", 0o644)


def marked(root: Path) -> tuple[list[Path], list[Path]]:
    """``/opt/<stack>`` with the machine's mark, and the directories whose
    mark names another stack -- neither the machine's nor anyone's to touch."""
    opt = root / "opt"
    mine: list[Path] = []
    astray: list[Path] = []
    if not opt.is_dir():
        return mine, astray
    for path in sorted(opt.iterdir()):
        marker = path / MARKER
        if path.is_dir() and marker.is_file():
            name = marker.read_text(encoding="utf-8").strip()
            (mine if name == path.name else astray).append(path)
    return mine, astray


class Checkout:
    """A bare repository and its release worktrees under ``/opt/<stack>``."""

    def __init__(
        self,
        root: Path,
        stack: str,
        found: Repo,
        bare: Path | None = None,
    ) -> None:
        self.root = root
        self.stack = stack
        self.repo = found
        self.home = root / "opt" / stack
        self.bare = bare or self.home / "git"
        self.releases = self.home / "releases"

    def git(
        self,
        ctx: StepContext,
        *args: str,
        expect: tuple[int, ...] = (0,),
        way: Way | None = None,
    ) -> tuple[int, list[str]]:
        """git in the bare repository; ``way`` -- a command to its remote."""
        return run_git(
            ctx,
            self.root,
            ["-C", str(self.bare), *args],
            expect=expect,
            env=None if way is None else way.env,
            stderr=None if way is None else way.errors,
        )

    def from_remote(
        self,
        ctx: StepContext,
        *args: str,
        expect: tuple[int, ...] = (0,),
        waits: bool = True,
    ) -> tuple[int, list[str]]:
        """``git fetch <args>`` of the bare repository through the door
        (``through``, DM-420): no fetch of the machine goes past it."""
        return through(
            ctx,
            self.root,
            self.repo,
            lambda way: self.git(ctx, "fetch", *args, expect=expect, way=way),
            waits=waits,
        )

    def fetch(self, ctx: StepContext) -> None:
        """The bare repository with every branch and tag of the remote; the
        stack's directory marked as the machine's (``MARKER``)."""
        if "/" not in self.stack:
            try:
                mark(self.home, self.stack)
            except NotOurs:  # off: fetched into it all the same
                refuse(ctx, "foreign_dirs", "not-ours", {"path": str(self.home)})
        if not (self.bare / "HEAD").exists():
            self.bare.parent.mkdir(parents=True, exist_ok=True)
            run_git(ctx, self.root, ["init", "--quiet", "--bare", str(self.bare)])
            self.git(ctx, "remote", "add", "origin", remote_url(ctx, self.repo))
        else:
            self.git(ctx, "remote", "set-url", "origin", remote_url(ctx, self.repo))
        args = ("--quiet", "--prune", "--tags", "--force", "origin")
        self.from_remote(ctx, *args, "+refs/heads/*:refs/heads/*")

    def show(self, ctx: StepContext, commit: str, path: str) -> str | None:
        """``git show <commit>:<path>``: the target commit's file, or ``None``
        when the commit has none; a repository that cannot say is
        ``RepoDamaged``."""
        # 1: a tree on the way to path is missing; 128: the commit's own tree
        code, listed = self.git(ctx, "ls-tree", commit, "--", path, expect=(0, 1, 128))
        if code != 0:
            raise RepoDamaged(path)
        if not [line for line in listed if line.strip()]:
            return None
        code, lines = self.git(ctx, "show", f"{commit}:{path}", expect=(0, 128))
        if code != 0:
            raise RepoDamaged(path)
        return "\n".join(lines) + "\n"

    def drift(self, ctx: StepContext, release: Path, commit: str) -> list[str] | None:
        """``None`` if the release is missing; else what differs from ``commit``."""
        if not (release / ".git").exists():
            return None
        _, head = run_git(ctx, self.root, ["-C", str(release), "rev-parse", "HEAD"])
        _, status = run_git(
            ctx,
            self.root,
            [
                "-C",
                str(release),
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignored=matching",
            ],
        )
        paths = sorted({line[3:] for line in status if line.strip()})
        if head != [commit]:
            paths = sorted({*paths, "HEAD"})
        return paths

    def release_dir(self, target: Target) -> Path:
        return self.releases / target.release

    def _take_off(self, ctx: StepContext, temp: Path) -> None:
        """A ``.tmp`` a dead run left, removed whatever it is: a worktree of
        the bare repository -- locked ``initializing`` when ``worktree add``
        died, which only ``remove -f -f`` takes (DM-81) -- or anything else
        git does not know as one, removed as a path. A worktree whose
        directory is gone is still listed while it is locked, and ``worktree
        add`` refuses its path: the list is read every time, not only when
        the path is there."""
        _, listed = self.git(ctx, "worktree", "list", "--porcelain")
        if temp in _worktrees(listed):
            self.git(ctx, "worktree", "remove", "-f", "-f", str(temp))
        elif temp.is_dir() and not temp.is_symlink():
            shutil.rmtree(temp)
        elif os.path.lexists(temp):
            temp.unlink()

    def materialize(self, ctx: StepContext, target: Target) -> None:
        """The release on ``target.commit``: added in ``.tmp`` and moved, or reset."""
        final = self.release_dir(target)
        temp = final.with_name(final.name + ".tmp")
        self._take_off(ctx, temp)  # left by a run that died, if anything
        self.git(ctx, "worktree", "prune")
        if (final / ".git").exists():
            run_git(
                ctx,
                self.root,
                ["-C", str(final), "reset", "--quiet", "--hard", target.commit],
            )
            run_git(ctx, self.root, ["-C", str(final), "clean", "-q", "-ffdx"])
            return
        self.releases.mkdir(parents=True, exist_ok=True)
        self.git(
            ctx, "worktree", "add", "--quiet", "--detach", str(temp), target.commit
        )
        self.git(ctx, "worktree", "move", str(temp), str(final))


def disk_target(
    ctx: StepContext, checkout: Checkout, ref: str, release: str
) -> Target | None:
    """``ref`` as the box has it (``Resolved.on_disk``): its release on the
    disk and its tag in the bare repository -- or, a whole commit, its release;
    ``None`` -- not all of it is there."""
    if not (checkout.releases / release / ".git").exists():
        return None
    if not (checkout.bare / "HEAD").exists():
        return None
    commit = COMMIT.fullmatch(ref) is not None
    name = f"{ref}^{{commit}}" if commit else f"refs/tags/{ref}^{{commit}}"
    code, lines = checkout.git(
        ctx, "rev-parse", "--verify", "--quiet", name, expect=(0, 1, 128)
    )
    found = lines[0].strip() if code == 0 and lines else ""
    if COMMIT.fullmatch(found) is None:
        return None
    return Target(ref, not commit, found, pinned=commit, here=True)


def have_commit(ctx: StepContext, checkout: Checkout, commit: str) -> bool:
    """A commit a part stands on (DM-354): in the bare repository after the
    fetch of its branches and tags, or asked of the remote by its hash --
    GitHub gives any commit it can reach. ``False`` -- the remote has none."""
    for asked in (False, True):
        if asked:
            checkout.from_remote(
                ctx, "--quiet", "origin", commit, expect=(0, 1, 128), waits=False
            )
        code, kind = checkout.git(ctx, "cat-file", "-t", commit, expect=(0, 1, 128))
        if code == 0 and kind == ["commit"]:
            return True
    return False


def _worktrees(lines: Sequence[str]) -> set[Path]:
    """The paths of ``git worktree list --porcelain``."""
    return {
        Path(line[len("worktree ") :]) for line in lines if line.startswith("worktree ")
    }


def _verify_release(
    ctx: StepContext, checkout: Checkout, target: Target, fact: Fact
) -> Fact:
    drift = checkout.drift(ctx, checkout.release_dir(target), target.commit)
    if drift is None or drift:
        off = {"release": str(checkout.release_dir(target))}
        refuse(ctx, "release_tree", "release-off-target", off)
    return {**fact, "head": target.commit, "release": target.release}


Chosen = Callable[[Product], Sequence[str]]
"""The dependencies a box uses: those of its edition (``installed`` of
``stacks/seams.py``)."""


class _SourceStep(Step):
    modes = ALL_MODES

    def _tagged(
        self, ctx: StepContext, service: str, address: str, tag: str
    ) -> Target | None:
        """The tag of a service: on the disk (``Resolved.on_disk``), else on
        its remote."""
        found = repo(address)
        if self.resolved.on_disk:
            here = disk_target(ctx, Checkout(self.root, service, found), tag, tag)
            if here is not None:
                return here
        return remote_target(ctx, self.root, found, tag, True)

    def __init__(
        self, resolved: Resolved, root: Path = Path("/"), chosen: Chosen | None = None
    ) -> None:
        """``chosen`` -- the dependencies this box uses; ``None`` -- all of them."""
        self.resolved = resolved
        self.root = root
        self.chosen = chosen

    def _used(self, product: Product) -> list[str]:
        """The product's dependencies this box uses, in the product's order."""
        given = product.dependencies if self.chosen is None else self.chosen(product)
        names = set(given)
        return [name for name in product.dependencies if name in names]


class FetchRoot(_SourceStep):
    """The product: its release on the passport's ref, its config from that commit.

    The product's directory ``/opt/<stack>`` is named by its repository, its
    env and override by the ``name`` of its ``primer.yaml``: the two are one
    name, or the product is refused (``name-mismatch``) before its worktree is
    made -- in ``check`` on a box that has the commit, in ``act`` once fetched."""

    name = "fetch_root"
    title = "Fetch the product"
    said = "at {release}"
    order = 2
    checks: ClassVar[frozenset[str]] = frozenset({"foreign_dirs", "release_tree"})
    codes: ClassVar[dict[str, str]] = {
        **NOT_A_COMMIT,
        **REACH_CODES,
        "fetch": "fetch {entry} at {ref}",
        "missing-ref": "{ref} is not on {repo}",
        "no-primer-yaml": "{ref} has no primer.yaml",
        "repo-damaged": "the repository of {ref} cannot give {path}: a tree or a "
        "blob is missing",
        "not-a-product": "primer.yaml of {ref} is not a product",
        "name-mismatch": "the repository {stack} names its product {name} in "
        "primer.yaml",
        "invalid-config": "{file} of {ref} breaks its contract: {codes}",
        "release-off-target": "{release} is not on the target commit after the reset",
        "ambiguous-commit": "{ref} is the start of more than one commit: {commits}",
    }

    def __init__(
        self,
        resolved: Resolved,
        root: Path = Path("/"),
        *,
        stack: str,
        address: str,
        ref: str,
        tag: bool | None,
    ) -> None:
        """``tag``: the ref is a tag, a branch, or -- ``None``, any ref of a
        test box (DM-248) -- a tag if the remote has one of that name, else a
        branch, else a commit its hex starts (``HEX_REF``): one the bare
        repository has after its fetch of every branch and tag, else -- the
        whole hex -- fetched by it, then ``missing-ref``; a hex more than one
        commit starts is ``ambiguous-commit`` with them."""
        super().__init__(resolved, root)
        self.stack = stack
        self.checkout = Checkout(root, stack, repo(address))
        self.ref = ref
        self.tag = tag
        self.target: Target | None = None

    def _target(self, ctx: StepContext) -> Target | None:
        hold = self.resolved.hold
        if hold is not None and hold.release is not None:
            # the product as the box runs it (update of a brand or a service
            # alone, DM-237): its release, no remote asked
            return self._held(ctx, hold.release)
        if self.resolved.on_disk:
            here = disk_target(ctx, self.checkout, self.ref, self.ref)
            if here is not None:
                return here
        kinds = (True, False) if self.tag is None else (self.tag,)
        for tag in kinds:
            found = remote_target(ctx, self.root, self.checkout.repo, self.ref, tag)
            if found is not None:
                return found
        if self._by_hex() and (self.checkout.bare / "HEAD").exists():
            return self._commit(ctx)
        return None

    def _held(self, ctx: StepContext, release: str) -> Target:
        """The release ``current`` names: a commit is its own target; a tag --
        its release's commit, read from the release on the box (DM-309), so
        the tag stays the release's name and the head of a branch is never
        taken for it."""
        if COMMIT.fullmatch(release) is not None:
            return Target(self.ref, False, release)
        where = self.checkout.releases / release
        _, lines = run_git(ctx, self.root, ["-C", str(where), "rev-parse", "HEAD"])
        commit = lines[0].strip() if lines else ""
        if COMMIT.fullmatch(commit) is None:
            raise StepFailed(
                "not-a-commit",
                {
                    "repo": self.checkout.repo.address,
                    "ref": release,
                    "commit": commit[:80],
                },
            )
        return Target(release, True, commit)

    def _by_hex(self) -> bool:
        """The ref may be a commit: a test box's ref of hex (DM-248)."""
        return self.tag is None and HEX_REF.fullmatch(self.ref) is not None

    def _commit(self, ctx: StepContext) -> Target | None:
        """The commit the bare repository has whose hex starts with the ref;
        ``None`` -- none; more than one -- ``ambiguous-commit``."""
        _, found = self.checkout.git(ctx, "rev-parse", f"--disambiguate={self.ref}")
        commits = []
        for name in found:
            _, kind = self.checkout.git(ctx, "cat-file", "-t", name.strip())
            if kind == ["commit"]:
                commits.append(name.strip())
        if len(commits) > 1:
            raise StepFailed(
                "ambiguous-commit", {"ref": self.ref, "commits": _j(sorted(commits))}
            )
        if not commits or COMMIT.fullmatch(commits[0]) is None:
            return None
        return Target(self.ref, False, commits[0], pinned=True)

    def _missing(self) -> StepFailed:
        return StepFailed(
            "missing-ref", {"ref": self.ref, "repo": self.checkout.repo.address}
        )

    def check(self, ctx: StepContext) -> CheckResult:
        target = self._target(ctx)
        if target is None and self._by_hex():
            # a commit the box has not fetched yet: act fetches, then finds it
            self.target = None
            return CheckResult(
                True,
                local_code("fetch", {"entry": self.stack, "ref": self.ref}),
                {"drift": []},
            )
        if target is None:
            raise self._missing()
        self.target = target
        drift = self.checkout.drift(
            ctx, self.checkout.release_dir(target), target.commit
        )
        if drift == [] and (self.checkout.bare / "HEAD").exists():
            self._read_config(ctx, target)
            return CheckResult(False, data={"drift": []})
        return CheckResult(
            True,
            local_code("fetch", {"entry": self.stack, "ref": self.ref}),
            {"drift": _j(drift or [])},
        )

    def _show(self, ctx: StepContext, target: Target, path: str) -> str | None:
        try:
            return self.checkout.show(ctx, target.commit, path)
        except RepoDamaged as error:
            raise StepFailed(
                "repo-damaged", {"ref": self.ref, "path": error.path}
            ) from None

    def _read_config(self, ctx: StepContext, target: Target) -> None:
        text = self._show(ctx, target, "primer.yaml")
        if text is None:
            raise StepFailed("no-primer-yaml", {"ref": self.ref})
        try:
            config = parse_primer_yaml(text, f"primer.yaml@{target.commit}")
            lock_text = self._show(ctx, target, "primer.lock")
            lock = (
                None
                if lock_text is None
                else parse_primer_lock(lock_text, f"primer.lock@{target.commit}")
            )
        except ContractError as error:
            codes = sorted({problem.code for problem in error.problems})
            raise StepFailed(
                "invalid-config",
                {"file": error.file.name, "ref": self.ref, "codes": _j(codes)},
            ) from None
        if not isinstance(config, Product) or isinstance(config, Service):
            raise StepFailed("not-a-product", {"ref": self.ref})
        if config.name != self.stack:
            raise StepFailed(
                "name-mismatch", {"stack": self.stack, "name": config.name}
            )
        self.resolved.product = config
        self.resolved.lock = lock
        self.resolved.releases[self.stack] = self.checkout.release_dir(target)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        target = self._fetched(ctx)
        self._read_config(ctx, target)
        self.checkout.materialize(ctx, target)

    def read_target(self, ctx: StepContext) -> Product:
        """``primer.yaml`` of the target, the bare repository fetched for it
        and nothing checked out: what ``reinstall`` needs is known before it
        removes anything (DM-420, ``code_ahead``)."""
        self.target = self._target(ctx)
        if self.target is None and not self._by_hex():
            raise self._missing()
        self._read_config(ctx, self._fetched(ctx))
        return _known(self.resolved.product, "primer.yaml")

    def _fetched(self, ctx: StepContext) -> Target:
        """The bare repository fetched and the target in it."""
        if self.target is None or not self.target.here:
            self.checkout.fetch(ctx)
        if self.target is None:  # a commit by its hex (DM-248)
            self.target = self._commit(ctx)
        if self.target is None and COMMIT.fullmatch(self.ref) is not None:
            # not on a branch or a tag of the remote: asked for by its hash --
            # GitHub gives any commit it can reach, a pull request's included
            self.checkout.from_remote(
                ctx, "--quiet", "origin", self.ref, expect=(0, 1, 128), waits=False
            )
            self.target = self._commit(ctx)
        if self.target is None:
            raise self._missing()
        return self.target

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        target = _known(self.target, "the target")
        drift = strings(check.data.get("drift"))
        product = self.resolved.product
        fact: Fact = {"stack": self.stack, "drift_discarded": _j(drift)}
        fact = _verify_release(ctx, self.checkout, target, fact)
        # what ran before the run, and whether the target is another release:
        # an update of a branch whose head is in place is "nothing new" (DM-325)
        link = self.checkout.home / "current"
        current = Path(os.readlink(link)).name if link.is_symlink() else None
        return Verified(
            {
                **fact,
                "config": product.name if product else "",
                "current": current,
                "new": current != target.release,
            }
        )


class CheckLock(_SourceStep):
    """``primer.lock@target`` against ``primer.yaml@target``, and the tags of the
    services the box uses (its edition's): the repository of a service the box
    does not use is never asked."""

    name = "check_lock"
    title = "Check the lock"
    idle = "services"
    order = 3
    codes: ClassVar[dict[str, str]] = {
        **NOT_A_COMMIT,
        **REACH_CODES,
        "lock-missing": "primer.lock is missing and the product has dependencies",
        "lock-range": "primer.lock breaks primer.yaml: {codes}",
        "lock-commit": "{service}: tag {tag} is {found}, the lock says {commit}",
        "missing-tag": "{service}: tag {tag} is not on {repo}",
        "try-off-test": "--try runs on a test box only; this one is {role}",
        "try-unknown": "--try {service}: the product has no such dependency",
        "try-none-in-range": "update {service}: no release in the product's range "
        "{range}",
        "lock-reached": "the lock reached {service} {version}; the passport's "
        "version is not needed",
        "pin-unused": "the passport holds {service} {version}: the box installs "
        "no such service; the version is not used",
    }

    tried: set[str]
    """The services this run tries (``--try``, ``update <service>``) or the
    passport holds: their entries are the tags', not the lock's (DM-248: out
    of range on test)."""
    by_passport: set[str]
    """Of ``tried``, the services at the passport's version (rule 20)."""
    warnings: list[Code]
    """The passport's versions not used: the lock reached them, or the box
    installs no such service (rule 20, DM-326)."""

    def check(self, ctx: StepContext) -> CheckResult:
        """Nothing to act. ``doctor``, which runs no ``verify``, takes here the
        versions a run takes there -- the passport's (rule 20) by ``_tried``,
        held ones and ``--try`` none: it compares the box with what a plain
        ``update`` would put on it (DM-430). Memory and ``git ls-remote``
        alone; a run keeps it to ``verify`` -- twice is the lock tried
        again."""
        product, lock = self.resolved.product, self.resolved.lock
        if ctx.doctor and product is not None and lock is not None:
            if product.dependencies:
                self.tried, self.by_passport, self.warnings = set(), set(), []
                self.resolved.by_commit = {}
                self._tried(ctx, product, lock)
        return CheckResult(False)  # it reads; it never acts

    def _tried(self, ctx: StepContext, product: Product, lock: Lock) -> Lock:
        """``lock`` with the versions of ``--try``, the held ones and the
        passport's (rule 20, in that order): a tried entry's commit is the
        tag's on the remote, the lock's commit no longer binds it."""
        tries = dict(self.resolved.tries)
        held: set[str] = set()
        hold = self.resolved.hold
        if hold is not None and hold.services and ctx.role == "test":
            # a version tried before stays until the product is updated
            # (DM-237): the release of the service's current, not the lock's
            for name, entry in lock.dependencies.items():
                current = self.root / "opt" / name / "current"
                running = (
                    Path(os.readlink(current)).name if current.is_symlink() else None
                )
                if running is not None:
                    held.add(name)  # as it runs: the passport's version waits
                if name in tries or running is None or running == entry.tag:
                    continue
                if running.startswith("v"):
                    tries[name] = running[1:]
                elif COMMIT.fullmatch(running) is not None:
                    tries[name] = running  # a commit it runs (DM-354)
        # the passport holds versions on a test box alone (its loader, rule 20)
        tries.update(self._pinned(product, lock, skip=set(tries) | held))
        if not tries:
            return lock
        if ctx.role != "test":
            raise StepFailed("try-off-test", {"role": ctx.role})
        entries = dict(lock.dependencies)
        for name, version in sorted(tries.items()):
            dependency = product.dependencies.get(name)
            if dependency is None:
                raise StepFailed("try-unknown", {"service": name})
            if COMMIT.fullmatch(version) is not None:
                # the passport's commit (DM-354): the lock's entry on it, its
                # version the lock's -- the range is not asked of a commit
                entries[name] = entries[name].model_copy(update={"commit": version})
                self.resolved.by_commit[name] = version
                self.tried.add(name)
                continue
            if not version:
                # update <service> with no version: the newest release in the
                # product's range (TZ 0.7.47 R)
                version = self._newest(ctx, name, dependency.repo, dependency.version)
            tag = f"v{version}"
            target = remote_target(ctx, self.root, repo(dependency.repo), tag, True)
            if target is None:
                raise StepFailed(
                    "missing-tag",
                    {"service": name, "tag": tag, "repo": dependency.repo},
                )
            entries[name] = LockEntry(version=version, tag=tag, commit=target.commit)
            self.tried.add(name)
        tried = lock.model_copy(update={"dependencies": entries})
        self.resolved.lock = tried
        return tried

    def _pinned(
        self, product: Product, lock: Lock, *, skip: set[str]
    ) -> dict[str, str]:
        """The passport's versions the run takes (rule 20, DM-326): a service
        the box installs, its lock below the version, none of ``skip`` -- a
        version of the run or a held one. The rest is a warning."""
        used = set(self._used(product))
        out: dict[str, str] = {}
        for name, version in sorted(self.resolved.pins.items()):
            if name in skip:
                continue
            entry = lock.dependencies.get(name)
            if name not in used or entry is None:
                self.warnings.append(
                    local_code("pin-unused", {"service": name, "version": version})
                )
            elif COMMIT.fullmatch(version) is not None:
                # a commit (DM-354): no lock reaches it, no range asks of it
                out[name] = version
                self.by_passport.add(name)
            elif Version(entry.version) >= Version(version):
                self.warnings.append(
                    local_code(
                        "lock-reached", {"service": name, "version": entry.version}
                    )
                )
            else:
                out[name] = version
                self.by_passport.add(name)
        return out

    def _newest(self, ctx: StepContext, name: str, address: str, wanted: str) -> str:
        """The newest release ``vX.Y.Z`` of a service in the product's range."""
        found = repo(address)

        def ask(way: Way) -> tuple[int, list[str]]:
            argv = ["ls-remote", "--tags", way.url]
            return run_git(ctx, self.root, argv, env=way.env, stderr=way.errors)

        _, lines = through(ctx, self.root, found, ask)
        versions: list[Version] = []
        for line in lines:
            ref = line.partition("\t")[2]
            tag = ref.removeprefix("refs/tags/")
            if ref.endswith("^{}") or not _RELEASE.fullmatch(tag):
                continue
            version = Version(tag[1:])
            if SpecifierSet(wanted).contains(version):
                versions.append(version)
        if not versions:
            raise StepFailed("try-none-in-range", {"service": name, "range": wanted})
        return str(max(versions))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("check_lock has no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        product = _known(self.resolved.product, "primer.yaml")
        lock = self.resolved.lock
        if not product.dependencies:
            tries = sorted(self.resolved.tries)
            if tries and ctx.role != "test":
                raise StepFailed("try-off-test", {"role": ctx.role})
            if tries:  # a tried service the product does not have
                raise StepFailed("try-unknown", {"service": tries[0]})
            unused = [  # no service at all: the passport's versions, unused
                local_code("pin-unused", {"service": name, "version": version})
                for name, version in sorted(self.resolved.pins.items())
            ]
            return Verified({"services": []}, warnings=tuple(unused))
        if lock is None:
            raise StepFailed("lock-missing")
        self.tried, self.by_passport, self.warnings = set(), set(), []
        self.resolved.by_commit = {}
        lock = self._tried(ctx, product, lock)
        problems = check_lock(product, lock)
        # a test box takes a tried version out of the product's range (DM-248):
        # said in the fact, never a refusal there
        outside = sorted(
            name
            for name in self.tried
            if any(
                p.code == "R3.lock-range" and p.path == f"dependencies.{name}.version"
                for p in problems
            )
        )
        if ctx.role == "test":
            problems = [
                p
                for p in problems
                if not any(p.path == f"dependencies.{n}.version" for n in outside)
            ]
        if problems:
            raise StepFailed(
                "lock-range", {"codes": _j(sorted({p.code for p in problems}))}
            )
        pinned: list[Json] = []
        for name in self._used(product):
            dependency = product.dependencies[name]
            entry = lock.dependencies[name]
            if name in self.resolved.by_commit:  # no tag: the commit (DM-354)
                pinned.append({"service": name, "commit": entry.commit})
                continue
            target = self._tagged(ctx, name, dependency.repo, entry.tag)
            if target is None:
                raise StepFailed(
                    "missing-tag",
                    {"service": name, "tag": entry.tag, "repo": dependency.repo},
                )
            if target.commit != entry.commit:  # a full sha both (DM-241)
                raise StepFailed(
                    "lock-commit",
                    {
                        "service": name,
                        "tag": entry.tag,
                        "found": target.commit,
                        "commit": entry.commit,
                    },
                )
            pinned.append({"service": name, "tag": entry.tag, "commit": target.commit})
        fact: dict[str, Json] = {"services": pinned}
        if outside:
            fact["out_of_range"] = _j(outside)
        if self.by_passport:
            fact["by_passport"] = _j(sorted(self.by_passport))
        return Verified(fact, warnings=tuple(self.warnings))


class FetchServices(_SourceStep):
    """Every co-located service the box uses at its lock's tag, in
    ``/opt/<service>``, and its ``primer.yaml`` from that tag's commit.

    A service's directory is named by its key in ``dependencies``, its env by
    the ``name`` of its ``primer.yaml``: the two are one name, or the service
    is refused (``name-mismatch``) before its worktree is made; so is a
    service with an entry another stack of the box has (``entry-taken``,
    DM-182). A ``remote``
    dependency is never fetched (rule 13), nor one the edition leaves out."""

    name = "fetch_services"
    title = "Fetch the services"
    idle = "services"
    order = 4
    checks: ClassVar[frozenset[str]] = frozenset({"foreign_dirs", "release_tree"})
    codes: ClassVar[dict[str, str]] = {
        **NOT_A_COMMIT,
        **REACH_CODES,
        "fetch": "fetch {services}",
        "missing-tag": "{service}: tag {tag} is not on {repo}",
        "missing-commit": "{service}: the commit {commit} is not in {repo}",
        "release-off-target": "{release} is not on the target commit after the reset",
        "no-primer-yaml": "{service}: {tag} has no primer.yaml",
        "repo-damaged": "{service}: the repository of {tag} cannot give {path}: "
        "a tree or a blob is missing",
        "not-a-service": "{service}: primer.yaml of {tag} is not a service",
        "invalid-config": "{service}: {file} of {tag} breaks its contract: {codes}",
        "name-mismatch": "the dependency {service} names itself {name} in primer.yaml",
        "entry-taken": "the dependency {service} has an entry {entry} another stack "
        "has: one compose project for two",
    }

    def _targets(self, ctx: StepContext) -> list[tuple[Checkout, Target]]:
        product, lock = self.resolved.product, self.resolved.lock
        if product is None or lock is None or not product.dependencies:
            return []
        out = []
        for name in self._used(product):
            dependency = product.dependencies[name]
            entry = lock.dependencies[name]
            found = repo(dependency.repo)
            commit = self.resolved.by_commit.get(name)
            if commit is not None:  # the passport's commit (DM-354): its release
                out.append(
                    (
                        Checkout(self.root, name, found),
                        Target(commit, False, commit, True),
                    )
                )
                continue
            target = self._tagged(ctx, name, dependency.repo, entry.tag)
            if target is None:  # check_lock says it in its verify; doctor runs
                # none -- the remote holds no such tag: this step's code, never
                # an exception (DM-92 FIX)
                raise StepFailed(
                    "missing-tag",
                    {"service": name, "tag": entry.tag, "repo": dependency.repo},
                )
            out.append((Checkout(self.root, name, found), target))
        return out

    def _read(self, ctx: StepContext, checkout: Checkout, target: Target) -> None:
        """``primer.yaml`` of the service at ``target``, from git."""
        params: dict[str, Json] = {"service": checkout.stack, "tag": target.ref}
        try:
            text = checkout.show(ctx, target.commit, "primer.yaml")
        except RepoDamaged as error:
            raise StepFailed("repo-damaged", {**params, "path": error.path}) from None
        if text is None:
            raise StepFailed("no-primer-yaml", params)
        try:
            config = parse_primer_yaml(text, f"primer.yaml@{target.commit}")
        except ContractError as error:
            codes = sorted({problem.code for problem in error.problems})
            raise StepFailed(
                "invalid-config",
                {**params, "file": error.file.name, "codes": _j(codes)},
            ) from None
        if not isinstance(config, Service):
            raise StepFailed("not-a-service", params)
        if config.name != checkout.stack:
            raise StepFailed(
                "name-mismatch", {"service": checkout.stack, "name": config.name}
            )
        taken = self._entries_taken(checkout.stack)
        for entry in sorted(config.stacks):
            if entry in taken:  # one compose project, -p <entry>, for two
                raise StepFailed(
                    "entry-taken", {"service": checkout.stack, "entry": entry}
                )
        self.resolved.services[checkout.stack] = config
        self.resolved.commits[checkout.stack] = target.commit
        self.resolved.releases[checkout.stack] = checkout.release_dir(target)

    def _entries_taken(self, service: str) -> set[str]:
        """The entries of the product and of every other service read so far:
        an entry names its compose project (``-p <entry>``) and its alias on
        the shared network, so a service's entry of the same name would take
        another stack's containers (DM-182, B27)."""
        taken: set[str] = set()
        if self.resolved.product is not None:
            taken |= set(self.resolved.product.stacks)
        for other, config in self.resolved.services.items():
            if other != service:
                taken |= set(config.stacks)
        return taken

    def check(self, ctx: StepContext) -> CheckResult:
        stale = []
        for checkout, target in self._targets(ctx):
            if checkout.drift(ctx, checkout.release_dir(target), target.commit) != []:
                stale.append(checkout.stack)
            else:
                self._read(ctx, checkout, target)
        if not stale:
            return CheckResult(False)
        return CheckResult(True, local_code("fetch", {"services": _j(stale)}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        for checkout, target in self._targets(ctx):
            if not target.here:
                checkout.fetch(ctx)
            if target.pinned and not have_commit(ctx, checkout, target.commit):
                raise StepFailed(
                    "missing-commit",
                    {
                        "service": checkout.stack,
                        "commit": target.commit,
                        "repo": checkout.repo.address,
                    },
                )
            self._read(ctx, checkout, target)  # before any worktree
            checkout.materialize(ctx, target)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        done: list[Json] = []
        for checkout, target in self._targets(ctx):
            self._read(ctx, checkout, target)
            fact = _verify_release(ctx, checkout, target, {"stack": checkout.stack})
            done.append(dict(fact))
        return Verified({"services": done})


PACKAGE_CODES = {
    "no-manifest": "{slot}: {path} is missing at {tag}",
    "invalid-manifest": "{slot}: {path} at {tag} breaks its contract: {codes}",
    "contract": "{slot}: package contract {found} is outside {wanted}",
}
"""The texts of ``package_contract``'s codes, for every step that gives them."""


@dataclass(frozen=True)
class PackageContract:
    """What the manifest of a package says against the product's slot:
    ``contract`` -- its version, ``None`` when it gives none; ``warning`` --
    what does not match (DM-291), ``None`` when it does."""

    contract: str | None
    warning: Code | None


def package_contract(
    product: Product, slot: str, text: str | None, path: str, tag: str, package: str
) -> PackageContract:
    """The contract of the package of ``slot``, read from the text of its
    ``primer-package.yaml`` (``None`` -- there is none), against the product's
    range. A package out of step -- ``no-manifest``, ``invalid-manifest``,
    ``contract`` -- is a warning, never a refusal (DM-291, the owner's word
    11.12: the product, a service and a package are updated apart and in any
    order); ``package`` names it (``package_named``). One function for
    ``fetch_packages`` and ``pridem check``."""
    named: dict[str, Json] = {"slot": slot, "package": package}
    if text is None:
        code = local_code("no-manifest", {**named, "path": path, "tag": tag})
        return PackageContract(None, code)
    try:
        manifest = parse_primer_package(text, f"{path}@{tag}")
    except ContractError as error:
        codes = sorted({problem.code for problem in error.problems})
        params = {**named, "path": path, "tag": tag, "codes": _j(codes)}
        return PackageContract(None, local_code("invalid-manifest", params))
    wanted = product.packages[slot].contract
    if not SpecifierSet(wanted).contains(Version(manifest.contract)):
        params = {**named, "found": manifest.contract, "wanted": wanted}
        return PackageContract(manifest.contract, local_code("contract", params))
    return PackageContract(manifest.contract, None)


class FetchPackages(_SourceStep):
    """The instance's packages at ``v<version>``, their contract checked first."""

    name = "fetch_packages"
    title = "Fetch the packages"
    idle = "packages"
    order = 5
    checks: ClassVar[frozenset[str]] = frozenset({"foreign_dirs", "release_tree"})
    codes: ClassVar[dict[str, str]] = {
        **NOT_A_COMMIT,
        **REACH_CODES,
        "fetch": "fetch {packages}",
        "undeclared": "{slot}: the product declares no such package slot",
        "missing-tag": "{slot}: tag {tag} is not on {repo}",
        "dir-clash": "{slots} would share the release directory {release}",
        "missing-branch": "{slot}: the branch {branch} is not in {repo}",
        "missing-commit": "{slot}: the commit {commit} is not in {repo}",
        "repo-damaged": "{slot}: the repository cannot give {path}: a tree or a "
        "blob is missing",
        **PACKAGE_CODES,
    }

    def __init__(
        self,
        resolved: Resolved,
        root: Path = Path("/"),
        *,
        stack: str,
        packages: Mapping[str, Package],
    ) -> None:
        super().__init__(resolved, root)
        self.stack = stack
        self.packages = dict(packages)

    def _plan(self, ctx: StepContext) -> list[tuple[str, Checkout, Target, str]]:
        """(slot, checkout, target, manifest path) for every slot the product
        declares; a package of a slot it does not declare is not fetched
        (``_undeclared``, DM-291)."""
        dirs: dict[str, tuple[str, str]] = {}
        out = []
        for slot, package in sorted(self._declared().items()):
            found = repo(package.repo)
            head: Target | None = None
            held = self._held(ctx, package)
            if held is not None:
                head = held
                release = f"{found.name}@{held.commit[:12]}"
                tag = f"{package.branch}@{held.commit[:12]}"
            elif package.commit is not None:
                # the commit itself (DM-354): no remote asked; act fetches it
                head = Target(package.commit, False, package.commit, pinned=True)
                release = package_release(package)
                tag = package.commit[:12]
            elif package.branch is not None:
                # the newest commit of the branch, its release by the commit
                head = remote_target(ctx, self.root, found, package.branch, False)
                if head is None:
                    raise StepFailed(
                        "missing-branch",
                        {"slot": slot, "branch": package.branch, "repo": package.repo},
                    )
                release = f"{found.name}@{head.commit[:12]}"
                tag = f"{package.branch}@{head.commit[:12]}"
            else:
                tag = f"v{package.version}"
                release = package_release(package)
            other = dirs.setdefault(release, (found.path, slot))
            if other[0] != found.path:
                raise StepFailed(
                    "dir-clash", {"slots": _j([other[1], slot]), "release": release}
                )
            bare = self.root / "opt" / self.stack / "packages" / f"{found.alias}.git"
            checkout = Checkout(self.root, self.stack, found, bare=bare)
            if head is not None:
                # named as a tag's release is, by its directory: <repo>@<commit12>
                target = Target(
                    release, True, head.commit, pinned=head.pinned, here=head.here
                )
            else:
                tagged = (
                    disk_target(ctx, checkout, tag, release)
                    if self.resolved.on_disk
                    else None
                ) or remote_target(ctx, self.root, found, tag, True)
                if tagged is None:
                    raise StepFailed(
                        "missing-tag", {"slot": slot, "tag": tag, "repo": package.repo}
                    )
                target = Target(release, True, tagged.commit, here=tagged.here)
            path = (
                f"{package.subpath}/{PACKAGE_FILE}" if package.subpath else PACKAGE_FILE
            )
            out.append((slot, checkout, target, path))
        return out

    def _commit(
        self, ctx: StepContext, slot: str, checkout: Checkout, target: Target
    ) -> None:
        """A package by its commit (DM-354), fetched; none -- ``missing-commit``."""
        if have_commit(ctx, checkout, target.commit):
            return
        given = self.packages[slot]
        raise StepFailed(
            "missing-commit",
            {"slot": slot, "commit": target.commit, "repo": given.repo},
        )

    def _declared(self) -> dict[str, Package]:
        product = _known(self.resolved.product, "primer.yaml")
        return {s: p for s, p in self.packages.items() if s in product.packages}

    def _undeclared(self) -> list[Code]:
        """A package of the passport for a slot the product does not declare:
        not fetched, a warning (DM-291: the product dropped the slot first)."""
        product = _known(self.resolved.product, "primer.yaml")
        return [
            local_code("undeclared", {"slot": slot, "package": package_named(given)})
            for slot, given in sorted(self.packages.items())
            if slot not in product.packages
        ]

    def _contract(
        self, ctx: StepContext, slot: str, checkout: Checkout, target: Target, path: str
    ) -> PackageContract:
        product = _known(self.resolved.product, "primer.yaml")
        try:
            text = checkout.show(ctx, target.commit, path)
        except RepoDamaged as error:
            raise StepFailed(
                "repo-damaged", {"slot": slot, "path": error.path}
            ) from None
        given = self.packages[slot]
        if given.commit is not None:
            tag = given.commit[:12]
        elif given.branch is not None:
            tag = f"{given.branch}@{target.commit[:12]}"
        else:
            tag = f"v{target.ref.rsplit('@', 1)[1]}"
        return package_contract(product, slot, text, path, tag, package_named(given))

    def check(self, ctx: StepContext) -> CheckResult:
        if self.resolved.product is None:
            # doctor (DM-92 FIX, R2-B18): fetch_root only said it would fetch,
            # primer.yaml of the target is not read -- every package of the
            # passport is to fetch, said by this step's code, never an exception
            if not self.packages:
                return CheckResult(False)
            slots = sorted(self.packages)
            return CheckResult(True, local_code("fetch", {"packages": _j(slots)}))
        stale = [
            slot
            for slot, checkout, target, _ in self._plan(ctx)
            if checkout.drift(ctx, checkout.release_dir(target), target.commit) != []
            or not self._linked(slot, target)
        ]
        if not stale:
            return CheckResult(False)
        return CheckResult(True, local_code("fetch", {"packages": _j(stale)}))

    def _releases(self) -> Path:
        return self.root / "opt" / self.stack / "releases"

    def _held(self, ctx: StepContext, package: Package) -> Target | None:
        """A package by branch kept at the commit of its link (DM-237: the
        product or a service updated, the brand as it runs); ``None`` -- not
        held, or no link yet (its first fetch takes the head)."""
        hold = self.resolved.hold
        holds = self.resolved.on_disk or (hold is not None and hold.packages)
        if not holds or package.branch is None:
            return None
        target = _link_target(self._releases() / package_link(package))
        if target is None:
            return None
        _, lines = run_git(
            ctx, self.root, ["-C", str(self._releases() / target), "rev-parse", "HEAD"]
        )
        commit = lines[0].strip() if lines else ""
        if COMMIT.fullmatch(commit) is None:
            raise StepFailed(
                "not-a-commit",
                {"repo": package.repo, "ref": package.branch, "commit": commit[:80]},
            )
        return Target(package.branch, False, commit, here=self.resolved.on_disk)

    def _linked(self, slot: str, target: Target) -> bool:
        """A package by branch (DM-237): its commit's release is the link's or
        waits under ``<link>.next``. A package by tag has no link."""
        given = self.packages[slot]
        if given.branch is None:
            return True
        link = self._releases() / package_link(given)
        waiting = self._releases() / f"{package_link(given)}{NEXT}"
        return target.release in (_link_target(link), _link_target(waiting))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        done: set[str] = set()
        for slot, checkout, target, path in self._plan(ctx):
            if not target.here:
                checkout.fetch(ctx)
            if target.pinned:
                self._commit(ctx, slot, checkout, target)
            self._contract(ctx, slot, checkout, target, path)  # before any worktree
            if target.release not in done:
                checkout.materialize(ctx, target)
                done.add(target.release)
            given = self.packages[slot]
            if given.branch is None:
                continue
            # the newest commit waits under <link>.next; packages moves it over
            # the link after its validate (DM-237) -- or drops a stale waiting
            # link when the link is at this commit already
            link = package_link(given)
            if _link_target(self._releases() / link) == target.release:
                waiting = self._releases() / f"{link}{NEXT}"
                if waiting.is_symlink():
                    waiting.unlink()
            else:
                switch_link(self._releases(), f"{link}{NEXT}", target.release)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        facts: list[Json] = []
        warnings = self._undeclared()
        self.resolved.packages_new = []
        for slot, checkout, target, path in self._plan(ctx):
            given = self.packages[slot]
            if given.branch is not None:  # a package by tag: in the passport's version
                link = self._releases() / package_link(given)
                if _link_target(link) != target.release:
                    self.resolved.packages_new.append(slot)  # applied by this run
            found = self._contract(ctx, slot, checkout, target, path)
            said: dict[str, Json] = {"slot": slot}
            if found.contract is not None:
                said["contract"] = found.contract
            facts.append(dict(_verify_release(ctx, checkout, target, said)))
            if found.warning is not None:
                warnings.append(found.warning)
        return Verified({"packages": facts}, warnings=tuple(warnings))


def source_steps(
    root: Path,
    *,
    stack: str,
    address: str,
    ref: str,
    tag: bool | None,
    packages: Mapping[str, Package] | None = None,
    tries: Mapping[str, str] | None = None,
    chosen: Chosen | None = None,
    hold: Hold | None = None,
    pins: Mapping[str, str] | None = None,
    on_disk: bool = False,
) -> tuple[Resolved, list[Step]]:
    """The ``sources`` ladder a plan builder puts after ``host``; ``chosen`` --
    the dependencies the box uses (``None`` -- every one); ``pins`` -- the
    passport's versions of services (rule 20); ``on_disk`` -- what the box has
    is asked of no remote (DM-420)."""
    resolved = Resolved(
        tries=dict(tries or {}), pins=dict(pins or {}), hold=hold, on_disk=on_disk
    )
    steps: list[Step] = [
        FetchRoot(resolved, root, stack=stack, address=address, ref=ref, tag=tag),
        CheckLock(resolved, root, chosen),
        FetchServices(resolved, root, chosen),
        FetchPackages(resolved, root, stack=stack, packages=packages or {}),
    ]
    return resolved, steps
