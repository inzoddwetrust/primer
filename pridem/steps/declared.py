"""What a commit of the product declares (DM-324) and whether the passport
holds it (DM-325).

``declared`` (the verb ``declared [<ref>]``, a command of the Panel's queue):
the product's bare repository fetched -- as ``fetch_root`` fetches it, every
branch and tag, never a worktree, never ``current`` -- then ``primer.yaml`` of
``<ref>``'s commit read from it, and of every service of that commit's lock
the box installs (its edition's, its options' -- ``installed``), each from
its own bare repository at the lock's tag, fetched the same way (the gate of
DM-324: a ref the Panel puts in the passport is read before the first deploy
of it). A service the box does not install is neither read nor fetched
(package 21.12: its repository may be closed to the box); its fields show
once the passport switches it on. No ref -- the release ``current`` names. Its fact is
``Declared`` whole (``contract/schema/declared.v1.json``). A ref neither the
remote nor the bare repository has is red, in words. ``services`` (v0.1.31):
each service read, the lock's release and the one ``state.json`` says the box
runs (``null`` -- none), both without ``v``; a ``state.json`` the machine
cannot read is red (``state-unread``), never a guess.

``product_fit`` (DM-325) stands in the deploy plan after ``fetch_services``,
before ``seams_check`` -- before anything is built, stopped or started: what
the commit declares and the passport lacks (``lacking``) is a refusal naming
it, the release in place untouched and still running. Before it a domain the
passport lacked was found by ``nginx`` alone, after ``up`` of the new
commit. ``asked`` and ``params`` are judged only when nobody is there to ask
(the Panel's passport, no terminal); at the terminal ``render_env`` asks for
them. It is the check ``product_fit`` (``policies.checks``). The hosts of
``egress`` are held against the agreed list here too, those of the passport's
parameters among them (``egress_refusal``, DM-387) -- the list is Primer's, so
no check of the passport's turns that off.
"""

import os
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar

from pridem.events import Json
from pridem.stacks.declared import (
    DeclaredService,
    bare_version,
    declared_of,
    lacking,
)
from pridem.stacks.egress import REFUSALS as EGRESS_REFUSALS
from pridem.stacks.egress import egress_refusal
from pridem.stacks.loader import ContractError
from pridem.stacks.lock import parse_primer_lock
from pridem.stacks.options import switched_on
from pridem.stacks.passport import Passport
from pridem.stacks.schema import Product, Service, parse_primer_yaml
from pridem.stacks.seams import installed
from pridem.state import Box, StateDamaged, StateSchema
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    refuse,
)
from pridem.steps.git import repo
from pridem.steps.passport import Fetched
from pridem.steps.sources import Checkout, RepoDamaged, Resolved

COMMAND_MODES: frozenset[Mode] = frozenset({"command"})
DEPLOY_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
REF = r"^[A-Za-z0-9][A-Za-z0-9._/-]*$"
"""A ref ``declared`` takes: a tag, a branch, a commit's hex -- never an
option of git."""


def _commit(ctx: StepContext, checkout: Checkout, ref: str) -> str | None:
    """The commit ``ref`` names in the bare repository; ``None`` -- none."""
    code, lines = checkout.git(
        ctx, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", expect=(0, 1)
    )
    if code != 0 or not lines:
        return None
    return lines[0].strip()


def _config(
    ctx: StepContext, checkout: Checkout, commit: str, ref: str, path: str
) -> str | None:
    try:
        return checkout.show(ctx, commit, path)
    except RepoDamaged as error:
        raise StepFailed("repo-damaged", {"ref": ref, "path": error.path}) from None


class Declared(Step):
    """``declared [<ref>]``: what ``<ref>`` of the product declares -- the
    release ``current`` names without one."""

    name = "declared"
    title = "Read what the product declares"
    said = "{ref} at {commit}"
    order = 1
    modes = COMMAND_MODES
    codes: ClassVar[dict[str, str]] = {
        "no-passport": "the box has no passport: no product to read",
        "no-current": "{stack} has no release in place: name the ref to read",
        "ref-missing": "{ref} is neither on {repo} nor in its bare repository",
        "no-primer-yaml": "{ref} has no primer.yaml",
        "not-a-product": "primer.yaml of {ref} is not a product",
        "invalid-config": "{file} of {ref} breaks its contract: {codes}",
        "repo-damaged": "the repository of {ref} cannot give {path}: a tree or a "
        "blob is missing",
        "service-missing": "the lock of {ref} names {service} at {tag}, which "
        "its repository {repo} does not have",
        "service-not-a-service": "primer.yaml of {service} at {tag} is not a service",
        "state-unread": "the state of the box cannot be read ({why}): the "
        "releases it runs are not known",
    }

    def __init__(
        self,
        *,
        fetched: Fetched,
        ref: str | None,
        root: Path = Path("/"),
    ) -> None:
        self.fetched = fetched
        self.ref = ref
        self.root = root
        self.box = Box(root / "opt" / "pridem", quarantine=False)
        """Its ``state.json`` says the release of each service the box runs;
        read alone -- a damaged one is never put aside by ``declared``."""

    def _running(self) -> dict[str, str]:
        """What ``state.json`` says the box runs, by stack; none -- empty."""
        try:
            state = self.box.read_state()
        except StateDamaged:
            raise StepFailed("state-unread", {"why": "damaged"}) from None
        except StateSchema:
            raise StepFailed("state-unread", {"why": "another schema"}) from None
        return {} if state is None else dict(state.composition)

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)  # it reads; the answer is verify's

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("declared has no act")

    def _parsed(self, text: str, file: str, ref: str) -> Product | Service:
        try:
            return parse_primer_yaml(text, file)
        except ContractError as error:
            codes = sorted({problem.code for problem in error.problems})
            params: dict[str, Json] = {
                "file": "primer.yaml",
                "ref": ref,
                "codes": list[Json](codes),
            }
            raise StepFailed("invalid-config", params) from None

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        passport = self.fetched.passport
        if passport is None:
            raise StepFailed("no-passport")
        address = passport.product.repo
        stack = repo(address).name
        checkout = Checkout(self.root, stack, repo(address))
        ref = self.ref
        if ref is None:
            link = self.root / "opt" / stack / "current"
            if not link.is_symlink():
                raise StepFailed("no-current", {"stack": stack})
            ref = Path(os.readlink(link)).name
        checkout.fetch(ctx)
        commit = _commit(ctx, checkout, ref)
        if commit is None:
            raise StepFailed("ref-missing", {"ref": ref, "repo": address})
        text = _config(ctx, checkout, commit, ref, "primer.yaml")
        if text is None:
            raise StepFailed("no-primer-yaml", {"ref": ref})
        product = self._parsed(text, f"primer.yaml@{commit}", ref)
        if not isinstance(product, Product):
            raise StepFailed("not-a-product", {"ref": ref})
        lock_text = _config(ctx, checkout, commit, ref, "primer.lock")
        try:
            lock = (
                None
                if lock_text is None
                else parse_primer_lock(lock_text, f"primer.lock@{commit}")
            )
        except ContractError as error:
            codes = sorted({problem.code for problem in error.problems})
            params: dict[str, Json] = {
                "file": "primer.lock",
                "ref": ref,
                "codes": list[Json](codes),
            }
            raise StepFailed("invalid-config", params) from None
        running = self._running()
        services: list[Service] = []
        versions: list[DeclaredService] = []
        here = set(installed(product, passport.edition, on=switched_on(passport)))
        for name, dependency in product.dependencies.items():
            entry = None if lock is None else lock.dependencies.get(name)
            if entry is None or name not in here:
                continue
            theirs = Checkout(self.root, name, repo(dependency.repo))
            theirs.fetch(ctx)
            at = _commit(ctx, theirs, entry.tag)
            said = {"ref": ref, "service": name, "tag": entry.tag}
            found = None if at is None else _config(ctx, theirs, at, ref, "primer.yaml")
            if at is None or found is None:
                raise StepFailed("service-missing", {**said, "repo": dependency.repo})
            service = self._parsed(found, f"primer.yaml@{at}", ref)
            if not isinstance(service, Service):
                raise StepFailed("service-not-a-service", said)
            services.append(service)
            now = running.get(name)
            versions.append(
                DeclaredService(
                    stack=name,
                    locked=bare_version(entry.tag),
                    installed=None if now is None else bare_version(now),
                )
            )
        form = declared_of(product, services, ref=ref, commit=commit, versions=versions)
        fact: dict[str, Json] = form.model_dump(mode="json")
        return Verified(fact)


class ProductFit(Step):
    """The passport against what the new commit declares (DM-325): before
    anything is built or stopped."""

    name = "product_fit"
    title = "Hold the passport against the commit"
    said = "the passport holds what {ref} declares"
    order = 1
    modes = DEPLOY_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"product_fit"})
    codes: ClassVar[dict[str, str]] = {
        "product-fit": "the passport lacks what {ref} declares -- domains: "
        "{domains}; options: {options}; asked: {asked}; params: {params}. The "
        "release in place runs on; add them to the passport",
        "product-fit-unread": "the commit or the passport is not read: the "
        "sources steps ran out of order",
        **EGRESS_REFUSALS,
    }

    def __init__(
        self,
        resolved: Resolved,
        fetched: Fetched,
        *,
        ref: Callable[[], str],
        asking: bool,
    ) -> None:
        """``asking`` -- a person at the terminal is asked for what the
        passport lacks (``render_env``): ``asked`` and ``params`` not judged."""
        self.resolved = resolved
        self.fetched = fetched
        self.ref = ref
        self.asking = asking

    def _lacking(self) -> tuple[Passport, dict[str, list[str]]]:
        passport = self.fetched.passport
        product = self.resolved.product
        if passport is None or product is None:
            raise StepFailed("product-fit-unread")
        here = installed(product, passport.edition, on=switched_on(passport))
        services = [
            self.resolved.services[n] for n in here if n in self.resolved.services
        ]
        found = lacking(product, services, passport, variables=not self.asking)
        return passport, found

    def check(self, ctx: StepContext) -> CheckResult:
        _, found = self._lacking()
        if any(found.values()):
            params: dict[str, Json] = {
                "ref": self.ref(),
                **{kind: list[Json](names) for kind, names in found.items()},
            }
            refuse(ctx, "product_fit", "product-fit", params)
        product = self.resolved.product
        if product is not None:
            refusal = egress_refusal(product, self.fetched.passport, asking=self.asking)
            if refusal is not None:
                raise StepFailed(*refusal)
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("product_fit has no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        _, found = self._lacking()
        fact: dict[str, Json] = {
            "ref": self.ref(),
            "lacking": {kind: list[Json](names) for kind, names in found.items()},
        }
        return Verified(fact)
