"""``build``: the images of one stack entry at one commit (TZ 7.3; contract 3
rules 10, 11, 18-19).

``docker compose … build`` from the release, with two build arguments for
every service: ``PRIMER_RELEASE`` (tag or branch) and ``PRIMER_COMMIT`` (sha)
-- one image for every instance of a commit, but for a service a package is
built into (below); a ``build.args`` in the product's
compose would carry an instance's value and is refused before anything is
built. So is a compose that asks the host for more than the stack's trust
(``compose-forbidden``, every finding of ``steps.compose.forbidden``): the
check reads it, so ``doctor`` names it too; ``check`` also reads
``config --no-interpolate``, the only output that still names ``env_file``
and writes the variables as the file does: one that may be empty or has a
default (not ``${NAME:?}``) and one that is not a key of ``env`` are findings
of the same code. ``pridem check`` refuses by the same ``refusal``. A host of
a product's ``egress`` that is not a row of the list agreed with Primer for
that product is refused first, before any command (``egress-unlisted``;
``stacks/egress.py``), as is a passport's parameter that gives no host
(``egress-param``, DM-387); ``product_fit`` said both before.
Images carry ``pridem.stack``, ``pridem.release``, ``pridem.commit`` and
``pridem.service`` from the machine's override (``steps/compose.py``), which
this step renders: the deploy's override (``<entry>.next.yml``), which
``check`` compares with what it renders and ``act`` writes and builds with.
Every later step of the deploy -- ``packages``, ``data_copy``, ``tests``,
``migrate``, ``up`` -- reads it; the override of the release ``current`` names
(``<entry>.yml``) changes only in ``finalize``, with ``current`` (DM-89), so a
red ``validate`` or a red step after it leaves the running release its own.

A package of ``apply: build`` (contract 3 rules 10, 11, 19; the owner's
decision of 02.11) is built into the image of its service: ``act`` writes the
service's context with the package in it out of the release
(``steps.packages.write_context``), and the override points the service's
``build`` there, with ``PRIMER_EDITION`` -- the passport's edition, one of
``editions`` -- as the third and last build argument, for that service alone,
and the labels of the image's key (``steps.packages.image_key``). So the image
of such a service is the commit's, the edition's and the packages': a new
version of a package or another edition makes another override and another
build on the same commit; the same ones make none. The product's
``config`` the step refuses by is read without the override: the machine's
own argument is never a ``build.args`` of the product. A package that fails the
product's build fails ``build``: the old image and its containers stay. Where a
package goes is checked against the compose of every entry of the product
(``package_places``): a service of another entry is that entry's.

A red build stops the plan: nothing has touched a running container -- the
build only makes images. ``check`` needs no ``act`` when every built service
has its image of this commit (and key) and the override is the rendered one.
The fact names every image and the ``app`` image. ``derive_env`` takes that
image for ``derive`` from the step itself (``app_image``): from ``verify``,
or from ``check`` when it found every image and nothing to build -- the one
lookup of ``image_of``, so ``doctor`` knows it too.

A secret file whose value is new -- no override of the stack names its file
yet -- and whose ``file`` declares a ``check`` (DM-351) is checked before any
service takes it: ``act`` builds with the override holding each such key's
file the running release binds (none, on the first install), writes the new
file, runs the product's command on it in a throwaway container of the first
service's image -- no network, no capabilities, as the service's user, the
file read-only at its path -- and only on ``0`` writes the override with the
new file. Not ``0``: red ``secret-file-check`` with the command's output, the
override left with the old file, so no ``up`` and no ``finally`` gives a
service the bad one. The check ``secret_file`` off -- no command.

On a service's entry the override also carries the product's data the service
takes (form D, ``steps/services.py``): a read-only bind of its copy and the
variable with its path in the container, on the service's ``app``; it goes in
place only after the service's ``validate`` of it (``data_copy``).
"""

import os
import shlex
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import ClassVar

from pridem.events import Json
from pridem.stacks.egress import REFUSALS as EGRESS_REFUSALS
from pridem.stacks.egress import egress_refusal
from pridem.stacks.env import file_keys
from pridem.stacks.options import open_rows, switched_on
from pridem.stacks.passport import Passport
from pridem.stacks.schema import Product, Service
from pridem.stacks.seams import Pair
from pridem.steps import release_files, secret_files
from pridem.steps.base import (
    NO_NETWORK,
    THROWAWAY,
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.compose import (
    REFUSAL_CODES,
    ComposeStack,
    built_services,
    checked,
    config,
    env_files,
    executable,
    host_ports,
    image_of,
    out,
    override_text,
    package_places,
    variables,
    write_override,
)
from pridem.steps.packages import (
    KEY_CODES,
    PackageMount,
    PackagePlace,
    build_places,
    context_dir,
    image_key,
    package_mounts,
    volumes,
    write_context,
)
from pridem.steps.passport import NO_PASSPORT, Fetched
from pridem.steps.services import DataItem, data_binds

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})


def build_args(compose: ComposeStack) -> list[str]:
    """The only build arguments a build gets (contract 3 rule 19)."""
    return [
        "--build-arg",
        f"PRIMER_RELEASE={compose.ref}",
        "--build-arg",
        f"PRIMER_COMMIT={compose.commit}",
    ]


@dataclass(frozen=True)
class Rendered:
    """What ``build`` renders for its entry: the built services, the override
    and, by service of ``apply: build``, its context and places."""

    built: list[str]
    text: str
    contexts: dict[str, tuple[Path, Path, list[PackagePlace]]]
    """service -> (the context in the release, the context with the packages,
    the places)."""
    files: dict[secret_files.Wanted, Path | None] = field(default_factory=dict)
    """The secret files of the entry and where each is -- ``None``: no file
    with its value yet (DM-145)."""
    document: Mapping[str, Json] = field(default_factory=dict)
    """``config`` of the entry, for the users of its services."""
    placed: dict[str, release_files.Placed] = field(default_factory=dict)
    """The binds of the release that go by their copies (DM-350)."""
    kept: list[release_files.Kept] = field(default_factory=list)
    """The binds of the release that stay bound from it, with why."""


def copied_dockerfile(context: Path, dockerfile: str) -> str:
    """The ``Dockerfile`` of a context copied out of the release: relative,
    when it lies inside the context (as it usually does); else its absolute
    path in the release."""
    full = Path(os.path.realpath(os.path.join(context, dockerfile)))
    inside = Path(os.path.realpath(context))
    return str(full.relative_to(inside)) if full.is_relative_to(inside) else str(full)


class Build(Step):
    """The images of one stack entry: once per commit, and per edition and
    package versions for a service a package is built into."""

    name = "build"
    title = "Build images"
    said = "release {release}"
    order = 7
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"secret_file"})
    codes: ClassVar[dict[str, str]] = {
        **NO_PASSPORT,
        **KEY_CODES,
        "build": "build {services} of {entry} at {commit}",
        "path-outside": "{slot}: the package's path {from} leaves the package",
        **REFUSAL_CODES,
        **EGRESS_REFUSALS,
        "missing-release": "{slot}: {path} is not on the box",
        "no-image": "no image of {service} at {commit} after the build",
        "file-owner": "the user {service} runs as is not one its image knows",
        "secret-file": "the secret file {key} of {service} is not as written",
        "release-file": "a copy of a bind of the release of {entry} is not there",
        "release-bind-kept": (
            "{service} binds {source} from the release ({why}): a new release "
            "recreates it"
        ),
        "two-images": "{count} images of {service} at {commit}",
        "secret-file-check": "the new value of {key} fails the product's "
        "check in {service} (exit {exit}): the running service keeps its file",
    }

    def __init__(
        self,
        stack: Product | Service,
        entry: str,
        *,
        release: Path,
        ref: str,
        commit: str,
        root: Path = Path("/"),
        fetched: Fetched | None = None,
        data: Sequence[DataItem] = (),
        points: Sequence[Pair] = (),
        routed: Collection[str] = (),
    ) -> None:
        """``data`` -- what the product gives this entry of a service (form D):
        its binds and variables go into the override (``data_copy``)."""
        self.compose = ComposeStack(
            stack, entry, release, ref, commit, root, staged=True
        )
        self.fetched = fetched
        self.data = list(data)
        self.points = list(points)  # the pairs of the box (DM-62)
        self.routed = frozenset(routed)
        """The services of this dependency a route of the product goes to
        (DM-264): each gets its alias on ``pridem`` in the override."""
        self.app_image: str | None = None
        """The ``app`` image of this commit, once one was found (see above)."""
        self.app_built: bool | None = None
        """Whether the entry builds ``app``; known once ``config`` is read."""

    def _passport(self) -> Passport | None:
        return None if self.fetched is None else self.fetched.passport

    def _proxied(self) -> bool:
        """The product has a host of ``egress`` open on this instance."""
        stack, passport = self.compose.stack, self._passport()
        if not isinstance(stack, Product) or not stack.egress:
            return False
        if passport is None:
            raise StepFailed("no-passport")
        return bool(open_rows(stack, switched_on(passport)))

    def _mounts(self, services: set[str]) -> list[PackageMount]:
        """The packages' binds of this entry's services (DM-19, DM-61)."""
        stack = self.compose.stack
        if self.fetched is None or not isinstance(stack, Product):
            return []
        passport = self.fetched.passport
        if passport is None:
            raise StepFailed("no-passport")
        return package_mounts(stack, stack.name, passport, self.compose.root, services)

    def _places(self, services: set[str]) -> list[PackagePlace]:
        """The build places of this entry's services (``apply: build``)."""
        stack = self.compose.stack
        if not isinstance(stack, Product) or not any(
            place.service in services
            for package in stack.packages.values()
            for place in package.build
        ):
            return []
        passport = self._passport()
        if passport is None:
            raise StepFailed("no-passport")
        places = build_places(stack, stack.name, passport, self.compose.root, services)
        for place in places:
            if not place.source.is_dir():
                raise StepFailed(
                    "missing-release", {"slot": place.slot, "path": str(place.source)}
                )
        return places

    def _documents(
        self, ctx: StepContext, document: dict[str, Json]
    ) -> dict[str, Mapping[str, Json]]:
        """The ``config`` of every entry of the stack, this one's given: where
        a package goes (a product's) and which ports are published (a
        service's, DM-220) is the stack's, not one compose's."""
        compose = self.compose
        found: dict[str, Mapping[str, Json]] = {compose.entry: document}
        for entry in sorted(compose.stack.stacks):
            if entry != compose.entry:
                other = replace(compose, entry=entry)
                found[entry] = config(ctx, other)
        return found

    def _rendered(
        self,
        ctx: StepContext,
        raw: Mapping[str, Json],
        also: Sequence[str] = (),
        *,
        fresh: bool = False,
        held: bool = False,
    ) -> Rendered:
        """The built services, the override and the contexts; ``raw`` -- the
        product's ``config --no-interpolate``, every caller reads it (the build
        arguments are read there, ``refusal``); ``also`` -- findings of the
        caller, refused with those of ``forbidden`` and ``package_places`` in
        one code; ``held`` -- a file no override names yet is replaced by the
        one the running release binds (DM-351: the override to build with
        while the new file is unchecked)."""
        compose = self.compose
        document = config(ctx, compose)
        documents = self._documents(ctx, document)
        places_found = package_places(compose.stack, documents)
        ports_found = host_ports(compose.stack, documents)  # DM-220
        files = secret_files.wanted(compose, self._passport())
        # the check reads what compose would execute: every profile, the env
        # file as compose reads it (DM-182); the build's own document stays
        # the one compose starts
        found = executable(ctx, compose)
        refused = checked(compose, found, [*places_found, *ports_found, *also])
        if refused is not None:
            raise StepFailed(*refused)
        bodies = document.get("services")
        services = set(bodies) if isinstance(bodies, dict) else set()
        mounts = self._mounts(services)
        places = self._places(services)
        builds: dict[str, dict[str, Json]] = {}
        contexts: dict[str, tuple[Path, Path, list[PackagePlace]]] = {}
        # every service of a slot of apply: build, not every place: an optional
        # slot with no package has none, and its service still builds by its
        # key -- the labels up, migrate and tests find it by (DM-101)
        slotted = {
            place.service
            for declared in (
                compose.stack.packages.values()
                if isinstance(compose.stack, Product)
                else ()
            )
            if declared.apply == "build"
            for place in declared.build
            if place.service in services
        }
        for service in sorted(slotted):
            body = bodies.get(service) if isinstance(bodies, dict) else None
            build = body.get("build") if isinstance(body, dict) else None
            context = build.get("context") if isinstance(build, dict) else None
            if not isinstance(build, dict) or not isinstance(context, str):
                continue  # package_places has refused a service with no build
            source = Path(context)
            target = context_dir(
                compose.root, compose.stack.name, compose.entry, service
            )
            key = image_key(compose.stack, service, self._passport(), compose.root)
            given = str(build.get("dockerfile") or "Dockerfile")
            extra: dict[str, Json] = {
                "context": str(target),
                "dockerfile": copied_dockerfile(source, given),
                "labels": dict[str, Json](key),
            }
            if "pridem.edition" in key:
                extra["args"] = {"PRIMER_EDITION": key["pridem.edition"]}
            builds[service] = extra
            mine = [place for place in places if place.service == service]
            contexts[service] = (source, target, mine)
        binds = volumes(mounts)
        data_mounts, data_env = data_binds(self.data, compose.app_service)
        for service, more in data_mounts.items():
            binds[service] = [*binds.get(service, []), *more]
        # secret files (DM-145): the file on disk with the value, or -- act --
        # a new name; check with a file missing has to act anyway
        chosen: dict[secret_files.Wanted, Path | None] = {}
        for item in files:
            on_disk = secret_files.matching(compose, item)
            if on_disk is None and fresh:
                on_disk = secret_files.new_path(compose, item)
            if held and (on_disk is None or not secret_files.named(compose, on_disk)):
                on_disk = secret_files.held(compose, item)
            chosen[item] = on_disk
        placed = {item: path for item, path in chosen.items() if path is not None}
        for service, more in secret_files.binds(placed).items():
            binds[service] = [*binds.get(service, []), *more]
        copies, kept = release_files.placed(
            compose.root, compose.stack.name, compose.release, document
        )
        text = override_text(
            compose,
            document,
            binds,
            builds,
            data_env,
            proxy=self._proxied(),
            points=self.points,
            references=raw,  # ${VAR} lives in --no-interpolate only (DM-62 FIX 2)
            routed=self.routed,
            placed={source: item.target for source, item in copies.items()},
        )
        return Rendered(
            built_services(document), text, contexts, chosen, document, copies, kept
        )

    def _key(self, service: str) -> dict[str, str]:
        return image_key(
            self.compose.stack, service, self._passport(), self.compose.root
        )

    def check(self, ctx: StepContext) -> CheckResult:
        stack = self.compose.stack
        if isinstance(stack, Product):
            # said before anything by product_fit, but for a parameter the
            # terminal was asked for since (DM-387)
            refusal = egress_refusal(stack, self._passport())
            if refusal is not None:
                raise StepFailed(*refusal)
        uninterpolated = config(ctx, self.compose, interpolate=False)
        keys = self.compose.stack.env
        files = file_keys(self.compose.stack)
        found = [
            *env_files(uninterpolated),
            *variables(uninterpolated, keys, files),
        ]
        rendered = self._rendered(ctx, uninterpolated, found)
        app = self.compose.app_service
        self.app_image = None
        self.app_built = app is not None and app in rendered.built
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "commit": self.compose.commit,
            "services": list[Json](rendered.built),
        }
        needed = CheckResult(True, local_code("build", params))
        path = self.compose.override
        if not path.exists() or path.read_text(encoding="utf-8") != rendered.text:
            return needed
        app_ids: list[str] = []
        for service in rendered.built:
            ids = image_of(ctx, self.compose, service, self._key(service))
            if not ids:
                return needed
            if service == app:
                app_ids = ids
        if len(app_ids) == 1:
            self.app_image = app_ids[0]
        if any(file is None for file in rendered.files.values()):
            return needed
        if not self._release_files_placed(rendered):  # DM-350
            return needed
        for item, file in rendered.files.items():
            if file is not None and not self._owned(ctx, rendered, item, file):
                return needed
        return CheckResult(False)

    def _release_files_placed(self, rendered: Rendered) -> bool:
        """Every copy of a bind of the release is there, and the release's
        record of its entry names them (DM-350)."""
        compose = self.compose
        prints = [item.fingerprint for item in rendered.placed.values()]
        return all(item.target.exists() for item in rendered.placed.values()) and (
            not prints
            or release_files.is_recorded(
                compose.root,
                compose.stack.name,
                compose.release.name,
                compose.entry,
                prints,
            )
        )

    def _place(self, rendered: Rendered) -> None:
        """The copies of the release's binds and the record of them, before
        any override names them (DM-350)."""
        compose = self.compose
        for item in rendered.placed.values():
            release_files.place(item)
        release_files.record(
            compose.root,
            compose.stack.name,
            compose.release.name,
            compose.entry,
            [item.fingerprint for item in rendered.placed.values()],
        )

    def _image(self, ctx: StepContext, rendered: Rendered, service: str) -> str:
        """The image ``service`` runs: built by its labels, else ``image``."""
        if service in rendered.built:
            found = image_of(ctx, self.compose, service, self._key(service))
            if len(found) == 1:
                return found[0]
            raise StepFailed(
                "no-image", {"service": service, "commit": self.compose.commit}
            )
        services = rendered.document.get("services")
        body = services.get(service) if isinstance(services, dict) else None
        image = body.get("image") if isinstance(body, dict) else None
        if not isinstance(image, str):
            raise StepFailed("file-owner", {"service": service})
        return image

    def _owner(
        self, ctx: StepContext, rendered: Rendered, item: secret_files.Wanted
    ) -> tuple[int, int]:
        image = self._image(ctx, rendered, item.service)
        return secret_files.owner(ctx, item.service, image, rendered.document)

    def _owned(
        self,
        ctx: StepContext,
        rendered: Rendered,
        item: secret_files.Wanted,
        path: Path,
    ) -> bool:
        uid, gid = self._owner(ctx, rendered, item)
        return secret_files.as_owned(path) == (uid, gid, secret_files.MODE)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raw = config(ctx, self.compose, interpolate=False)
        rendered = self._rendered(ctx, raw, fresh=True)
        unchecked = self._unchecked(ctx, rendered)
        for source, target, places in rendered.contexts.values():
            write_context(source, target, places)
        self._place(rendered)  # the release's binds, by their copies (DM-350)
        # a new file to check: build with the running release's file (DM-351)
        before = self._rendered(ctx, raw, held=True).text if unchecked else None
        write_override(self.compose, before or rendered.text)
        out(
            ctx,
            self.compose.argv("build", *build_args(self.compose)),
            timeout=ctx.limits.build,
        )
        # the images are there: each file under the user its service runs as
        for item, path in rendered.files.items():
            if path is None:
                raise RuntimeError("act names every secret file (fresh)")
            uid, gid = self._owner(ctx, rendered, item)
            secret_files.write(self.compose, path, item.value, uid, gid)
        for item, path in unchecked:
            self._check_file(ctx, rendered, item, path)
        if before is not None:  # every new file passed: the override takes it
            write_override(self.compose, rendered.text)

    def _unchecked(
        self, ctx: StepContext, rendered: Rendered
    ) -> list[tuple[secret_files.Wanted, Path]]:
        """The files ``act`` checks (DM-351): a ``check`` declared, a value no
        override names yet -- a new one -- and the check ``secret_file`` on."""
        if "secret_file" in ctx.off:
            return []
        return [
            (item, path)
            for item, path in rendered.files.items()
            if item.check is not None
            and path is not None
            and not secret_files.named(self.compose, path)
        ]

    def _check_file(
        self,
        ctx: StepContext,
        rendered: Rendered,
        item: secret_files.Wanted,
        path: Path,
    ) -> None:
        """The product's ``check`` of the new file at ``path``: a throwaway
        container of the service's image, no network, no capabilities, as the
        service's user, the file read-only where the service reads it."""
        if item.check is None:
            raise RuntimeError("_unchecked gives a file with its check alone")
        image = self._image(ctx, rendered, item.service)
        uid, gid = self._owner(ctx, rendered, item)
        mount = f"type=bind,source={path},target={item.path},readonly"
        code, lines = out(
            ctx,
            ["docker", "run", "--rm", *NO_NETWORK, *THROWAWAY,
             "--user", f"{uid}:{gid}", "--mount", mount,
             "--", image, *shlex.split(item.check)],
            expect=tuple(range(256)),
            timeout=ctx.limits.command,
        )  # fmt: skip
        if code != 0:  # off, the command was never run (_unchecked)
            refuse(
                ctx,
                "secret_file",
                "secret-file-check",
                {
                    "key": item.key,
                    "service": item.service,
                    "exit": code,
                    "output": list[Json](lines[-20:]),
                },
            )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        # the same fact as check: the build arguments read where they show
        rendered = self._rendered(ctx, config(ctx, self.compose, interpolate=False))
        images: dict[str, Json] = {}
        for service in rendered.built:
            found = image_of(ctx, self.compose, service, self._key(service))
            if not found:
                raise StepFailed(
                    "no-image", {"service": service, "commit": self.compose.commit}
                )
            if len(found) > 1:
                raise StepFailed(
                    "two-images",
                    {
                        "service": service,
                        "commit": self.compose.commit,
                        "count": len(found),
                    },
                )
            images[service] = found[0]
        fact: dict[str, Json] = {
            "release": self.compose.ref,
            "commit": self.compose.commit,
            "images": images,
        }
        keys = {service: self._key(service) for service in rendered.contexts}
        if keys:
            fact["keys"] = {name: dict[str, Json](key) for name, key in keys.items()}
        app = self.compose.app_service
        self.app_built = app is not None and app in rendered.built
        self.app_image = None
        if app is not None and app in images:
            self.app_image = str(images[app])
            fact["app_image"] = images[app]
        # each secret file read back: its value, its owner, 0600 -- the fact
        # names no value and no hash of one (DM-145)
        read: list[Json] = []
        for item, path in sorted(rendered.files.items(), key=lambda p: str(p[0])):
            if path is None or not self._owned(ctx, rendered, item, path):
                raise StepFailed(
                    "secret-file", {"key": item.key, "service": item.service}
                )
            uid, gid, mode = secret_files.as_owned(path)
            read.append(
                {
                    "key": item.key,
                    "service": item.service,
                    "path": item.path,
                    "uid": uid,
                    "gid": gid,
                    "mode": f"{mode:04o}",
                    "matches": True,
                }
            )
        if read:
            fact["secret_files"] = read
        if not self._release_files_placed(rendered):
            raise StepFailed("release-file", {"entry": self.compose.entry})
        if rendered.placed:  # DM-350: what each bind of the release is bound from
            fact["release_files"] = [
                {"source": source, "bound": str(item.target)}
                for source, item in sorted(rendered.placed.items())
            ]
        warnings = tuple(
            local_code(
                "release-bind-kept",
                {"service": item.service, "source": item.source, "why": item.why},
            )
            for item in rendered.kept
        )
        return Verified(fact, warnings=warnings)
