"""``packages``: the instance's packages checked and validated before they
are mounted (contract 3 rule 10; TZ 8), and where a package built into an
image goes (``apply: build``).

A package belongs to the stack entry whose compose has its service: the
binds (``package_mounts``) and the build places (``build_places``) of an
entry are those of its own services; that a service is in no entry at all is
``build``'s finding (``steps.compose.package_places``), not this step's.

A package slot of the product (``packages.<slot>``) is filled by the
passport (``packages.<slot>: {repo, version, subpath}``), cloned by
``fetch_packages`` into ``/opt/<stack>/releases/<repo>@<version>``. Each
``mount`` element with ``service`` is a read-only bind of the package's
directory (``from`` -- a relative subdirectory: the loader refuses ``..`` and
an absolute one, rule 10) at ``path`` in that service of the stack's compose;
the machine's override carries it (``steps/compose.py``) and it takes effect
on ``up``. An element
with ``dependency`` -- the section of a package a service takes -- is not a
bind of the product: ``data_copy`` of that service copies it (form D,
``steps/services.py``).

``check`` and ``validate`` read the deploy's override (``<entry>.next.yml``,
``build``'s). Nothing here puts it in place: ``finalize`` does, with
``current`` and ``.env``, at the end of a plan in which every ``validate`` its
services needed was run (DM-89). A red ``validate`` is a warning, not a
refusal (DM-291, the owner's word 11.12: a package of the passport never
stops the run): the package is mounted all the same and the service decides
what to do with it. A candidate a red run left is validated again by the
next: its services are not on its configuration until ``up`` of a green run
puts them there.

``check`` refuses, before anything is run, a directory that resolves out of
the package (a symlink of the package's repository). A section ``from`` the
package does not have is no bind and a warning (``missing-release``); a slot
of ``apply: build`` the passport gives no package for, not ``optional``, is a
warning too (``package-missing``), its service built as its repository has it.
It acts only when a service a package is mounted into is not on its
configuration (``steps.compose.stale``: the hash ``up`` gives it now, with the
override that names the package's release) -- another version, or no
container yet; ``up`` recreates such a service (DM-58). ``act`` runs the
product's ``validate`` in a throwaway container of the service's new image
(``image_key``) with the same mounts, ``<dir>`` replaced by the mount path,
with no network and no capability (``--network none --cap-drop ALL``; the
image of this run with ``--pull never``): red -- a warning
``validate-failed`` (DM-291); a command that timed out or did not start is
red, as any command of the machine.

``apply: build`` (the owner's decision of 02.11): ``build`` copies the build
context of the service out of the immutable release into
``/opt/<stack>/contexts/<entry>/<service>`` (``context_dir``) with the
package in place of ``path``, and builds from there with ``PRIMER_EDITION``.
Such a package has no ``validate``: the product's build is its check. The
image of that service is the commit's, the edition's and the packages'
(``image_key``: labels ``pridem.edition`` when the product declares
``editions``, ``pridem.package.<slot>=<repo>@<version>``); every step that
finds an image finds it by that key.
"""

import shlex
import shutil
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from pridem.events import Code, Json
from pridem.files import PathOutside, private_dir, resolve_inside
from pridem.runner import CommandFailed
from pridem.stacks.env import own_entry
from pridem.stacks.passport import Package, Passport
from pridem.stacks.schema import Product, Service
from pridem.steps.base import (
    NO_NETWORK,
    NO_PULL,
    THROWAWAY,
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
)
from pridem.steps.compose import (
    REFUSAL_CODES,
    ComposeStack,
    bind,
    config,
    image_of,
    mount_flag,
    out,
    stale,
)
from pridem.steps.passport import NO_PASSPORT, Fetched
from pridem.steps.sources import (
    NEXT,
    package_dir,
    package_link,
    package_named,
    package_release,
    switch_link,
)

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
VALIDATE_TIMEOUT_S = 600


@dataclass(frozen=True)
class PackageMount:
    """One read-only bind of a package directory into a service."""

    slot: str
    release: str
    service: str
    source: Path
    path: str
    package: Path

    @property
    def volume(self) -> dict[str, Json]:
        """The override's bind, compose's long form (DM-86 FIX)."""
        return bind(self.source, self.path)

    @property
    def mount(self) -> list[str]:
        """The same bind for ``docker run`` (``--mount``, DM-86 FIX)."""
        return mount_flag(self.source, self.path)


@dataclass(frozen=True)
class PackagePlace:
    """A package put into the build context of a service (``apply: build``)."""

    slot: str
    release: str
    service: str
    source: Path
    path: str


KEY_CODES = {
    "edition-missing": "the passport gives no edition for the build of {service}",
    "edition-unknown": "edition {edition} is not in editions",
}
"""The texts of ``image_key``'s and ``build_places``' codes, for every step
that finds an image by its key."""


def inside_package(base: Path, rel: str, slot: str) -> Path:
    """``base / rel`` with no symlink on the way and inside ``base``
    (``resolve_inside``): the package is someone else's tree, the binds and
    the copies are its own directory and nothing of the box beside it."""
    try:
        return resolve_inside(base, rel)
    except PathOutside:
        raise StepFailed("path-outside", {"slot": slot, "from": rel}) from None


def package_base(root: Path, stack: str, given: Package, slot: str) -> Path:
    """The package's directory on the box, its ``subpath`` checked the same
    way (DM-78: a symlinked ``subpath`` led the copy and the mount out)."""
    base = package_dir(root, stack, given)
    if given.subpath is None:
        return base
    return inside_package(base, given.subpath, slot)


ABSENT = "absent"
"""The key's value and the fact's of an optional slot of ``apply: build`` the
passport gives no package for (DM-101): never a package's ``<repo>@<version>``,
which always has an ``@``."""


def build_slots(product: Product, passport: Passport) -> dict[str, Package | None]:
    """Every slot of ``apply: build`` and the passport's package of it --
    ``None`` for a slot it gives none: its service builds as its repository
    has it (DM-101). A slot that is not ``optional`` and has none is no
    refusal but a warning of ``packages`` (DM-291, the owner's word 11.12:
    a package of the passport never stops the run). The one decision of
    ``build_places``, ``image_key`` and the fact of ``packages``."""
    slots: dict[str, Package | None] = {}
    for slot, declared in sorted(product.packages.items()):
        if declared.apply == "build":
            slots[slot] = passport.packages.get(slot)
    return slots


def build_places(
    product: Product,
    stack: str,
    passport: Passport,
    root: Path,
    services: Collection[str],
) -> list[PackagePlace]:
    """The build places of ``services`` (one entry's), every package of
    ``apply: build`` given by the passport (``build_slots``): an optional slot
    with no package has no place -- its service builds as the repository has
    it."""
    out_: list[PackagePlace] = []
    for slot, given in build_slots(product, passport).items():
        if given is None:
            continue
        base = package_base(root, stack, given, slot)
        for place in product.packages[slot].build:
            if place.service in services:
                out_.append(
                    PackagePlace(
                        slot,
                        package_release(given, root, stack),
                        place.service,
                        base,
                        place.path,
                    )
                )
    return out_


def image_key(
    stack: Product | Service,
    service: str,
    passport: Passport | None,
    root: Path = Path("/"),
) -> dict[str, str]:
    """The labels that tell the image of ``service`` beyond its commit: for a
    service a package of ``apply: build`` goes into, ``pridem.edition`` (when
    the product declares ``editions``) and ``pridem.package.<slot>`` --
    ``<repo>@<version>``, or ``absent`` for an optional slot with no package
    (DM-101: a build with and one without a package are two images); ``{}``
    for every other service."""
    if not isinstance(stack, Product):
        return {}
    slots = [
        slot
        for slot, declared in sorted(stack.packages.items())
        if declared.apply == "build"
        and any(place.service == service for place in declared.build)
    ]
    if not slots:
        return {}
    if passport is None:
        raise StepFailed("no-passport")
    key: dict[str, str] = {}
    if stack.editions:
        edition = passport.edition
        if edition is None:
            raise StepFailed("edition-missing", {"service": service})
        if edition not in stack.editions:
            raise StepFailed("edition-unknown", {"edition": edition})
        key["pridem.edition"] = edition
    given_of = build_slots(stack, passport)
    for slot in slots:
        given = given_of[slot]
        key[f"pridem.package.{slot}"] = (
            ABSENT if given is None else package_release(given, root, stack.name)
        )
    return key


def context_dir(root: Path, stack: str, entry: str, service: str) -> Path:
    """The build context of ``service`` with its packages, out of the release."""
    return root / "opt" / stack / "contexts" / entry / service


def _ignore_git(directory: str, names: list[str]) -> set[str]:
    """Not the ``.git`` of a worktree: a release and a package are worktrees."""
    return {".git"} if ".git" in names else set()


def write_context(source: Path, target: Path, places: Collection[PackagePlace]) -> None:
    """``target``: a copy of the context ``source`` with each place's package in
    place of its ``path`` (a directory the repository has there is replaced
    whole), written in ``<target>.tmp`` and renamed; the release is never
    touched. Symlinks are copied as links: the build sees only the context."""
    temp = target.with_name(target.name + ".tmp")
    if temp.exists():  # left by a run that died
        shutil.rmtree(temp)
    private_dir(target.parent)
    shutil.copytree(source, temp, symlinks=True, ignore=_ignore_git)
    for place in places:
        # the copy keeps the context's symlinks as links: a write through one
        # would land outside -- the path is checked on the copy written to,
        # the representation the write acts on (DM-93, R2-S3; the class of
        # the DM-63 FIX)
        try:
            inside = resolve_inside(temp, place.path)
        except PathOutside:
            shutil.rmtree(temp)
            params: dict[str, Json] = {"slot": place.slot, "from": place.path}
            raise StepFailed("path-outside", params) from None
        if inside.is_symlink() or inside.is_file():
            inside.unlink()
        elif inside.exists():
            shutil.rmtree(inside)
        inside.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(place.source, inside, symlinks=True, ignore=_ignore_git)
    if target.exists():
        shutil.rmtree(target)
    temp.rename(target)


def package_mounts(
    product: Product,
    stack: str,
    passport: Passport,
    root: Path,
    services: Collection[str] | None = None,
) -> list[PackageMount]:
    """The binds of the instance's packages of ``apply: runtime``; of
    ``services`` alone (one entry's) when given; refused by name before
    ``act``. A section ``from`` a package does not have is no bind -- the
    one decision of the override (``build``) and of ``packages``; that step
    names it in a warning (``mounts_missing``, DM-291).

    A package is where ``fetch_packages`` put it: ``package_dir`` of the stack,
    whatever the compose entry is called."""
    return [
        mount
        for mount in _all_mounts(product, stack, passport, root, services)
        if mount.source.is_dir()
    ]


def mounts_missing(
    product: Product,
    stack: str,
    passport: Passport,
    root: Path,
    services: Collection[str] | None = None,
) -> list[PackageMount]:
    """The binds whose section the package does not have (DM-291)."""
    return [
        mount
        for mount in _all_mounts(product, stack, passport, root, services)
        if not mount.source.is_dir()
    ]


def _all_mounts(
    product: Product,
    stack: str,
    passport: Passport,
    root: Path,
    services: Collection[str] | None,
) -> list[PackageMount]:
    out_: list[PackageMount] = []
    for slot, declared in sorted(product.packages.items()):
        given = passport.packages.get(slot)
        if given is None:  # a slot of apply: build has no mount (rule 10)
            continue
        release = package_release(given, root, stack)
        base = package_base(root, stack, given, slot)
        for element in declared.mount:
            if element.service is None or element.path is None:
                continue
            if services is not None and element.service not in services:
                continue  # another entry's service: its stack binds it
            part = element.from_ or ""  # relative, normalized: the loader's R10
            source = inside_package(base, part, slot) if part else base
            out_.append(
                PackageMount(slot, release, element.service, source, element.path, base)
            )
    return out_


def volumes(mounts: list[PackageMount]) -> dict[str, list[Json]]:
    """The override's ``volumes`` by service."""
    found: dict[str, list[Json]] = {}
    for mount in mounts:
        found.setdefault(mount.service, []).append(mount.volume)
    return found


class Packages(Step):
    """The instance's packages: in the release, mountable, validated."""

    name = "packages"
    title = "Mount packages"
    idle = "packages"
    order = 9
    modes = ALL_MODES
    codes: ClassVar[dict[str, str]] = {
        **REFUSAL_CODES,
        **NO_PASSPORT,
        **KEY_CODES,
        "package-missing": "{slot}: the passport gives no package of apply: build",
        "validate": "validate the packages {slots}",
        "switch": "switch the packages {slots} to the commits fetched of their "
        "branches",
        "path-outside": "{slot}: mount from {from} leaves the package",
        "missing-release": "{slot}: {path} is not on the box",
        "validate-failed": "{slot}: the product refuses the package: exit code "
        "{exit_code}",
        "no-image": "{slot}: no image of {service} at {commit}",
    }

    def __init__(
        self,
        product: Product,
        entry: str,
        *,
        release: Path,
        ref: str,
        commit: str,
        fetched: Fetched,
        root: Path = Path("/"),
    ) -> None:
        self.product = product
        self.compose = ComposeStack(
            product, entry, release, ref, commit, root, staged=True
        )
        self.fetched = fetched
        self.root = root
        self.refused: list[Code] = []
        """Packages the product's ``validate`` refused in this run's ``act``
        (DM-291): mounted all the same, each a warning."""

    def _mounts(self, ctx: StepContext) -> tuple[list[PackageMount], dict[str, Json]]:
        passport = self.fetched.passport
        if passport is None:
            raise StepFailed("no-passport")
        if not package_mounts(
            self.product, self.compose.stack.name, passport, self.root
        ):
            return [], {}
        document = config(ctx, self.compose)
        services = document.get("services")
        known = services if isinstance(services, dict) else {}
        mounts = package_mounts(
            self.product, self.compose.stack.name, passport, self.root, known
        )
        return mounts, known

    def _missing(self, ctx: StepContext) -> list[Code]:
        """A section ``from`` a package does not have: not bound, a warning
        ``missing-release`` (DM-291: the service decides what to do without
        it)."""
        passport = self.fetched.passport
        if passport is None:
            raise StepFailed("no-passport")
        stack = self.compose.stack.name
        if not mounts_missing(self.product, stack, passport, self.root):
            return []
        services = config(ctx, self.compose).get("services")
        known = services if isinstance(services, dict) else {}
        return [
            local_code(
                "missing-release",
                {
                    "slot": mount.slot,
                    "path": str(mount.source),
                    "package": package_named(passport.packages[mount.slot]),
                },
            )
            for mount in mounts_missing(self.product, stack, passport, self.root, known)
        ]

    def check(self, ctx: StepContext) -> CheckResult:
        """A package is validated when a service it is mounted into is not
        on its configuration yet (``stale``): the override names the
        package's release, so another version -- or no container at all --
        is another hash. On a box whose containers already run on these
        packages there is nothing to validate and ``doctor`` stays empty.
        The configuration is the deploy's: its override and environment."""
        mounts, _ = self._mounts(ctx)
        waiting = self._waiting()
        if mounts:
            behind = stale(ctx, self.compose)
            if any(mount.service in behind for mount in mounts):
                # act validates every mounted package, the unchanged ones too
                slots: list[Json] = list[Json](sorted({m.slot for m in mounts}))
                code = local_code("validate", {"slots": slots})
                return CheckResult(True, code, {"validate": True})
        if waiting and self._last_entry():
            code = local_code("switch", {"slots": list[Json](sorted(waiting))})
            return CheckResult(True, code)
        return CheckResult(False)

    def _last_entry(self) -> bool:
        """The product's last entry: its ``packages`` runs after every other
        entry's ``validate`` ran -- a red one is a warning (DM-291), one that
        could not run stops the plan before it (DM-237) -- so the links of
        branches move here, once, and only then."""
        first = own_entry(self.product)  # the plan's order: its own entry first
        rest = [name for name in self.product.stacks if name != first]
        return self.compose.entry == (rest[-1] if rest else first)

    def _waiting(self) -> dict[str, str]:
        """The packages by branch whose fetched commit waits under
        ``<link>.next`` (DM-237), by slot: the link's name."""
        passport = self.fetched.passport
        if passport is None:
            return {}
        releases = self.root / "opt" / self.compose.stack.name / "releases"
        return {
            slot: package_link(given)
            for slot, given in sorted(passport.packages.items())
            if given.branch is not None
            and (releases / f"{package_link(given)}{NEXT}").is_symlink()
        }

    def _links(self) -> list[str]:
        """The waiting links, each once (DM-237 FIX): two slots of one package
        by one branch -- each by its ``subpath`` -- share one link, so one
        switch and one ``.next`` to drop, not one a slot."""
        return sorted(set(self._waiting().values()))

    def _image(
        self, ctx: StepContext, mount: PackageMount, known: dict[str, Json]
    ) -> tuple[str, bool]:
        """The image ``validate`` runs in, and whether this run has it by its
        key (built or found): only such an image runs with ``--pull never``;
        a registry image of a service with no ``build`` is still pulled by
        ``docker run`` itself -- no step of the machine pulls it before."""
        key = image_key(self.product, mount.service, self.fetched.passport, self.root)
        found = image_of(ctx, self.compose, mount.service, key)
        if len(found) == 1:
            return found[0], True
        body = known.get(mount.service)
        if isinstance(body, dict):
            image = body.get("image")
            if isinstance(image, str) and "build" not in body:
                return image, False
        raise StepFailed(
            "no-image",
            {
                "slot": mount.slot,
                "service": mount.service,
                "commit": self.compose.commit,
            },
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        releases = self.root / "opt" / self.compose.stack.name / "releases"
        if check.data.get("validate") is True:
            try:
                self._validate(ctx)
            except StepFailed:
                # a validate that could not run (no image) of any entry -- a
                # red one is a warning (DM-291): the links stay on the commits
                # the box runs, and the waiting ones go -- a run that fetches
                # no package (restart, doctor) never takes them for the box's
                # (DM-237); the next update fetches the branch again -- each
                # waiting link once, however many slots share it (DM-237 FIX)
                for link in self._links():
                    (releases / f"{link}{NEXT}").unlink()
                raise
        if not self._last_entry():
            return
        # every entry's validate ran, a red one a warning (DM-291): a branch's
        # fetched commit is the link's now -- a new link beside it, renamed
        # over it, one switch a link, whatever slots share it (DM-237 FIX)
        for link in self._links():
            waiting = releases / f"{link}{NEXT}"
            switch_link(releases, link, waiting.readlink().name)
            waiting.unlink()

    def _validate(self, ctx: StepContext) -> None:
        mounts, known = self._mounts(ctx)
        labels = [
            word
            for key, value in self.compose.release_labels().items()
            for word in ("--label", f"{key}={value}")
        ]
        for slot in sorted({mount.slot for mount in mounts}):
            mine = [mount for mount in mounts if mount.slot == slot]
            first = mine[0]
            same = [mount for mount in mine if mount.service == first.service]
            validate = self.product.packages[slot].validate_
            if validate is None:
                raise RuntimeError("apply: runtime has validate (rule 10)")
            command = shlex.split(validate.replace("<dir>", first.path))
            binds = [word for mount in same for word in mount.mount]
            image, ours = self._image(ctx, first, known)
            # the product's image has no network (protocol 4.1) and no
            # capability; one of this run is never pulled
            try:
                out(
                    ctx,
                    [
                        "docker",
                        "run",
                        "--rm",
                        *NO_NETWORK,
                        *THROWAWAY,
                        *(NO_PULL if ours else ()),
                        *labels,
                        *binds,
                        "--",  # the image is an operand, never an option (DM-93)
                        image,
                        *command,
                    ],
                    timeout=VALIDATE_TIMEOUT_S,
                )
            except CommandFailed as error:
                # a package of the passport the product refuses: mounted all
                # the same, the run goes on (DM-291, the owner's word 11.12)
                passport = self.fetched.passport
                if passport is None:  # _mounts refused it before
                    raise RuntimeError("packages validates with a passport") from None
                params: dict[str, Json] = {
                    "slot": slot,
                    "exit_code": error.code,
                    "package": package_named(passport.packages[slot]),
                }
                self.refused.append(local_code("validate-failed", params))

    def _absent(self, ctx: StepContext) -> list[str]:
        """The slots of ``apply: build`` of this entry's services the passport
        gives no package for (DM-101): each is ``absent`` in the fact, and one
        that is not ``optional`` is a warning too (DM-291). The compose of the
        entry is read only when there is one."""
        passport = self.fetched.passport
        if passport is None:
            raise StepFailed("no-passport")
        empty = [s for s, g in build_slots(self.product, passport).items() if g is None]
        if not empty:
            return []
        services = config(ctx, self.compose).get("services")
        known = services if isinstance(services, dict) else {}
        return [
            slot
            for slot in empty
            if any(
                place.service in known for place in self.product.packages[slot].build
            )
        ]

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        mounts, _ = self._mounts(ctx)
        found: dict[str, Json] = {mount.slot: mount.release for mount in mounts}
        absent = self._absent(ctx)
        found.update(dict.fromkeys(absent, ABSENT))
        fact: dict[str, Json] = {"packages": found} if found else {"packages": "none"}
        warnings = [
            local_code("package-missing", {"slot": slot})
            for slot in absent
            if not self.product.packages[slot].optional
        ]
        warnings += self._missing(ctx)
        return Verified(fact, warnings=(*warnings, *self.refused))
