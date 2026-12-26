"""The steps of ``access.mode: github-app`` (DM-420): the way to the code by a
pass of the Panel (``pridem/steps/code_pass.py``), and the keys to read that
the box needs no more.

``code_access`` stands where ``deploy_key`` does under ``deploy-keys``: a pass
to each repository the box is about to read, and one ``git ls-remote`` with
it. No key is minted and nobody is waited for: a repository not of GitHub, a
Panel that refuses or is away -- red, with its own code, before anything of
the product is stopped.

``reinstall`` removes the product before its sources are read, so there
``code_ahead`` stands before ``destroy``: the product and the packages, then
the services ``primer.yaml`` of the target names -- read from the product's
bare repository, fetched for it -- each reached by its pass while everything
still runs. No bare repository -- nothing of the product to hold on to: the
step looks at the product and the packages and leaves the rest to the install.

``drop_read_keys`` is the last step of the ladder, after ``finalize`` and the
types: once a run by passes went out green the keys to read are nobody's. It
takes what ``DeployKey`` made and nothing else: a ``Host`` block of the
machine's ``ssh_config`` whose key is the file of its alias, and that file and
its ``.pub``. A key that writes (``<alias>-write``, DM-63), the box's age key,
any file of ``keys/`` no block names stay. The files go first and the block
last: a run that dies between them leaves the block, by which the next one
finds what is left.
"""

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import ClassVar

from pridem.events import Json, strings
from pridem.files import atomic_write
from pridem.stacks.schema import Product
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
)
from pridem.steps.git import KEYS, repo
from pridem.steps.keys import REACH_CODES, key_blocks, look_access
from pridem.steps.sources import FetchRoot

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
WRITE = "-write"
"""How the alias of a key that writes ends (``Repo.alias``)."""


def _reach(ctx: StepContext, root: Path, addresses: Sequence[str]) -> list[Json]:
    """Each repository looked at by its pass, once; the names of those that
    open. ``file://`` needs no pass."""
    opened: list[Json] = []
    for address in dict.fromkeys(addresses):
        found = repo(address)
        if found.local:
            continue
        seen = look_access(ctx, root, found)
        if not seen.ok:
            answer = seen.answer[-1] if seen.answer else "no word of git"
            raise StepFailed(
                "code-github-unreachable", {"repo": address, "answer": answer}
            )
        opened.append(address)
    return opened


class CodeAccess(Step):
    """The repositories the next steps read, reached by a pass of the Panel."""

    name = "code_access"
    title = "Reach the code by the Panel's pass"
    idle = "repos"
    order = 1
    quiet = True  # it only looks (DM-250)
    modes = ALL_MODES
    codes: ClassVar[dict[str, str]] = dict(REACH_CODES)

    def __init__(self, addresses: Sequence[str], root: Path = Path("/")) -> None:
        self.addresses = tuple(addresses)
        self.root = root

    def check(self, ctx: StepContext) -> CheckResult:
        opened = _reach(ctx, self.root, self.addresses)
        return CheckResult(False, data={"repos": opened})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("code_access has no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"repos": check.data["repos"], "by": "a pass of the Panel"})


class CodeAhead(Step):
    """Before ``destroy`` of ``reinstall``: every repository the new install
    reads, reached while the product still runs."""

    name = "code_ahead"
    title = "Reach the code before anything is removed"
    said = "{ref}"
    order = 1
    quiet = True  # it fetches into the bare repository; nothing that runs changes
    modes = frozenset[Mode]({"reinstall"})
    checks: ClassVar[frozenset[str]] = FetchRoot.checks
    codes: ClassVar[dict[str, str]] = {
        **FetchRoot.codes,
        "read": "read what {ref} of the product needs, before anything is removed",
    }
    services: Sequence[Json] = ()

    def __init__(
        self,
        root_step: FetchRoot,
        addresses: Sequence[str],
        chosen: Callable[[Product], Sequence[str]],
        root: Path = Path("/"),
    ) -> None:
        """``root_step`` -- a ``fetch_root`` of this step alone, read and never
        checked out; ``chosen`` -- the services the box installs."""
        self.root_step = root_step
        self.addresses = tuple(addresses)
        self.chosen = chosen
        self.root = root

    def check(self, ctx: StepContext) -> CheckResult:
        opened = _reach(ctx, self.root, self.addresses)
        if not (self.root_step.checkout.bare / "HEAD").exists():
            return CheckResult(False, data={"repos": opened})
        params: dict[str, Json] = {"ref": self.root_step.ref}
        return CheckResult(True, local_code("read", params), {"repos": opened})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        product = self.root_step.read_target(ctx)
        services = [product.dependencies[name].repo for name in self.chosen(product)]
        self.services = _reach(ctx, self.root, services)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        repos = [*strings(check.data.get("repos")), *strings(list(self.services))]
        return Verified({"ref": self.root_step.ref, "repos": list[Json](repos)})


class DropReadKeys(Step):
    """The keys to read of a box that reads by passes: taken off."""

    name = "drop_read_keys"
    title = "Remove the keys to the repositories"
    idle = "dropped"
    order = 5  # in the root stack: after finalize, write_key and types
    quiet = True  # changes nothing that runs (DM-250)
    modes = ALL_MODES
    codes: ClassVar[dict[str, str]] = {
        "drop": "remove the keys {aliases}: the box reads the code by a pass",
        "not-dropped": "{paths} are still there after their removal",
    }

    def __init__(self, addresses: Sequence[str], root: Path = Path("/")) -> None:
        """``addresses`` -- the repositories the box reads: a repository whose
        own name ends with ``-write`` has a key to read of such an alias."""
        self.keys = root / KEYS
        self.read = {found.alias for a in addresses if not (found := repo(a)).local}

    def _doomed(self) -> list[str]:
        """The aliases of the blocks ``DeployKey`` drew for a key to read."""
        found: list[str] = []
        for alias, block in key_blocks(self.keys).items():
            mine = f"  IdentityFile {self.keys / alias}\n" in block
            reads = alias in self.read or not alias.endswith(WRITE)
            if mine and reads and alias.startswith("pridem-"):
                found.append(alias)
        return found

    def check(self, ctx: StepContext) -> CheckResult:
        doomed = list[Json](self._doomed())
        if not doomed:
            return CheckResult(False, data={"dropped": []})
        would = local_code("drop", {"aliases": doomed})
        return CheckResult(True, would, {"dropped": doomed})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        doomed = strings(check.data["dropped"])
        for alias in doomed:
            (self.keys / alias).unlink(missing_ok=True)
            (self.keys / f"{alias}.pub").unlink(missing_ok=True)
        blocks = key_blocks(self.keys)
        left = [text for alias, text in blocks.items() if alias not in doomed]
        config = self.keys / "ssh_config"
        if left:
            atomic_write(config, "\n".join(left), 0o600)
        else:
            config.unlink(missing_ok=True)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        dropped = strings(check.data["dropped"])
        blocks = key_blocks(self.keys)
        left = [
            str(path)
            for alias in dropped
            for path in (self.keys / alias, self.keys / f"{alias}.pub")
            if path.exists()
        ]
        left += [f"Host {alias}" for alias in dropped if alias in blocks]
        if left:
            raise StepFailed("not-dropped", {"paths": list[Json](left)})
        return Verified({"dropped": list[Json](dropped)})
