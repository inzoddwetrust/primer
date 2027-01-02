"""The plans of the box's verbs, made by the machine (TZ 7.1, 7.3; protocol 6).

One function makes the plan of ``install``, ``update``, ``deploy``,
``reinstall`` and ``doctor`` (``deploy_plan``), one that of ``destroy``
(``destroy_plan``). The order is protocol 6's, the same for every product;
``primer.yaml`` has no steps of its own.

    host -> passport -> [destroy: reinstall] -> network -> timers -> sources ->
    dependencies -> <before the first migrate: the services' entries, then the
    product's> -> <from the first migrate on: the services' entries, then the
    product's> -> edge -> frontend -> finalize -> types (DM-63: after the
    gate; refusals left undone)
    finally: stopped (what stop_for_migrate stopped, when migrate never
    acted), host (timers back), gc

What a stack needs and when it is known:

- ``host``, ``passport``, ``timers`` -- known before the run;
- ``sources`` -- deferred: the repository and ref are the passport's, read by
  ``fetch_passport`` (``deploy <ref>`` gives the ref; on a test box it is a tag
  if the remote has one, else a branch; on prod and preview a tag); the
  product repository's deploy key first (``deploy_key``), then ``fetch_root``
  and ``fetch_packages``. Under ``access.mode: github-app`` (DM-420) no key is
  made anywhere: ``code_access`` stands in its place, here and in
  ``dependencies``; ``reinstall`` has ``code_ahead`` before ``destroy``; the
  last step of the ladder is ``drop_read_keys``;
- ``dependencies`` -- deferred on ``fetch_root``: the deploy key of every
  dependency the edition uses (a stack named as the dependency), then
  ``check_lock`` and ``fetch_services`` -- a service the edition leaves out is
  never asked of its remote;
- ``services`` -- deferred on ``fetch_services``, which read their
  ``primer.yaml``: ``seams_check`` first, before any ``act`` of a stack; then
  the first half of each co-located service of the edition in the order of
  ``installed``, one stack per entry: ``render_env -> build -> [derive_env]
  -> data_copy`` (``steps/services.py``);
- the product -- deferred: its ``primer.yaml@target``, read by ``fetch_root``.
  One stack per entry of ``stacks``, the entry named as the product first,
  then the others. The first half of every entry: ``render_env`` at the head
  of the first, ``build -> [derive_env] -> packages``. Then the
  second half of every service's entry, ``stop_for_migrate -> migrate -> up
  -> seeds``, and of every entry of the product, ``stop_for_migrate ->
  migrate -> egress -> up -> seeds`` -- ``migrate`` where the entry declares
  it, each after its ``stop_for_migrate`` (DM-22), ``egress`` on the first;
  then ``seams_verify``, every seam read from the live providers. An entry
  is one stack of the verdict in both halves: the steps of a half are its
  own, so a pair ``(stack, name)`` is still one step;
- ``derive_env`` -- on the own entry of a stack (service or product) with a
  ``derived`` value, right after its ``build``: ``derive`` runs in the ``app``
  image ``build`` found or made in this run, before anything starts a
  container of the stack (``steps/env.py``);
- ``edge``, ``frontend``, ``finalize`` -- deferred on the product; ``write_key``
  and ``types`` in the root stack, after ``finalize`` (DM-63).

Where the passport comes from (contract 1 section 3, DM-241): ``--passport
<file>`` -- the Panel's own server (R-25); else a box registered in the Panel
takes it from the Panel (``fetch_passport``: ``GET passport``, the copy when
the Panel is away); else a box that holds a copy and no registration -- the
Panel's server again -- works on the copy as on a file; else the run is
refused before the lock (``no-passport-source``). The Panel's passport is
asked of nobody: with it ``ask`` is ``None`` in every step.

The directory of the product on the box, ``/opt/<name>``, is named from its
repository (``<name>.git``): ``primer.yaml`` is read from git, after the
repository is fetched there -- and its ``name`` is that name, or ``fetch_root``
refuses it (``name-mismatch``): the env and the override are under
``/opt/<name>`` of ``primer.yaml``, and one product has one directory.

The point of no return of a plan is the first ``migrate`` that acts, of a
service or of the product. Every build of the product is before it (DM-126).
The product's tests are in no deploy on any role -- the ``test`` command runs
them on the release that runs (DM-309, the owner's word 14.12): a test the
product's own CI did not run is not before the point of no return.
The product's ``render_env`` takes a seam's value once the provider's
``next.env`` is read back with no placeholder left -- before the provider's
health; the product's ``up`` still comes after the provider's.
"""

import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pridem import __version__
from pridem.backup import BackupDamaged, dump_file
from pridem.backup import problems as backup_problems
from pridem.backup import read_manifest as read_backup
from pridem.identity import Registration, RegistrationDamaged, read_registration
from pridem.plan import Deferred, Stack, StackSteps
from pridem.runner import RunnerError
from pridem.stacks import names as machine
from pridem.stacks.env import own_entry
from pridem.stacks.options import switched_on
from pridem.stacks.passport import Passport, size_bytes
from pridem.stacks.routes import dependency_routes
from pridem.stacks.schema import Derived, Product, Service
from pridem.stacks.seams import Pair, SeamMemory, installed, pairs
from pridem.steps.backups import FetchBackup, incoming
from pridem.steps.base import Step, StepContext
from pridem.steps.build import Build
from pridem.steps.cloudflare import Cloudflare
from pridem.steps.code_access import CodeAccess, CodeAhead, DropReadKeys
from pridem.steps.compose import ComposeStack
from pridem.steps.data import (
    DataUp,
    DbRestore,
    DbSwap,
    DumpBeforeMigrate,
    Restored,
    RestoreScope,
    Seeds,
    VolumeRestore,
    manifest_of_dump,
)
from pridem.steps.declared import ProductFit
from pridem.steps.destroy import STACK as DESTROY_STACK
from pridem.steps.destroy import destroy_steps
from pridem.steps.egress import Egress
from pridem.steps.env import DeriveEnv, RenderEnv, SeamsCheck
from pridem.steps.finalize import Finalize
from pridem.steps.frontend import Frontend
from pridem.steps.gc import GC_STACK, gc_steps
from pridem.steps.git import repo
from pridem.steps.host import EnsureNetwork, host_steps, public_ip
from pridem.steps.host_policy import host_policy_steps
from pridem.steps.identity import HttpTransport, Requests
from pridem.steps.keys import DeployKey, WriteKey
from pridem.steps.migrate import Migrate, StartStopped, StopForMigrate, Stopped
from pridem.steps.nginx import Nginx, dependency_entries
from pridem.steps.nothing_new import NothingNew
from pridem.steps.packages import Packages
from pridem.steps.passport import (
    BOX_HOME,
    PASSPORT_ANSWER_MAX,
    PASSPORT_COPY,
    Ask,
    Fetched,
    PanelSource,
    passport_steps,
)
from pridem.steps.points import PairNetworks, PairNetworksLeft
from pridem.steps.rollback import ROLLBACK_CHECK, RollbackCheck
from pridem.steps.services import (
    DataCopy,
    DataItem,
    SeamsVerify,
    data_items,
    sections_missing,
)
from pridem.steps.sources import (
    CheckLock,
    FetchPackages,
    FetchRoot,
    FetchServices,
    Hold,
    Resolved,
    source_steps,
)
from pridem.steps.ssl import Ssl, TlsFiles
from pridem.steps.timers import timer_steps
from pridem.steps.types import Types
from pridem.steps.up import Up
from pridem.verbs.base import Context, Refused
from pridem.verbs.run import Planned, Session, backup_head

PRODUCT = machine.PRODUCT
"""The stack of the step ``ladder`` while the product's entries are unknown."""


@dataclass(frozen=True)
class Source:
    """Where the passport comes from: a file, or the Panel the box is
    registered in."""

    file: Path | None = None
    panel: Registration | None = None


def panel_requests() -> Requests:
    """How ``fetch_passport`` reaches the Panel: ``http.client``, an answer
    as long as a passport -- a test puts its own Panel here."""
    return HttpTransport(limit=PASSPORT_ANSWER_MAX)


def signature_of(server: str) -> Callable[[StepContext], str]:
    """What a key of the box is named by (DM-377): ``<server.name> <IP>`` --
    GitHub shows whose key it is; the name alone when no echo service says
    the IP."""

    def signature(ctx: StepContext) -> str:
        try:
            ip = public_ip(ctx)
        except RunnerError:  # no curl on the box yet
            ip = None
        return server if ip is None else f"{server} {ip}"

    return signature


def source_of(fs_root: Path, copy: Fetched, *, file: Path | None) -> Source:
    """The passport's source (see the module); ``Refused`` when nothing says
    where it is."""
    if file is not None:
        return Source(file=file)
    try:
        registration = read_registration(fs_root / BOX_HOME)
    except RegistrationDamaged:
        raise Refused("registration-damaged") from None
    if registration is not None:
        return Source(panel=registration)
    if copy.passport is not None:
        return Source(file=fs_root / PASSPORT_COPY)
    raise Refused("no-passport-source")


@dataclass
class _Known:
    """What the deferred stacks read from the steps before them."""

    resolved: Resolved | None = None
    fetch_root: FetchRoot | None = None
    dependencies: list[Step] = field(default_factory=list)
    """``check_lock`` and ``fetch_services``: made with ``sources``, run after
    the dependencies' keys."""
    product: Product | None = None
    memory: SeamMemory = field(default_factory=SeamMemory)
    stopped: Stopped = field(default_factory=Stopped)
    """What ``stop_for_migrate`` stopped; ``start_stopped`` reads it (DM-22)."""
    later: list[StackSteps] = field(default_factory=list)
    """The second half of the services' entries -- from ``stop_for_migrate``
    on: made by ``services`` with the first, run after the first half of the
    product's entries (DM-126)."""
    pairs: list[Pair] = field(default_factory=list)
    """The pairs that stand, read by ``pair_networks`` (DM-432); the stacks
    after it are made when the ladder reaches them, and take them from here."""
    composes: list[ComposeStack] = field(default_factory=list)
    """The entries of the services: what ``restore_scope`` reads with the
    product's (DM-405)."""


@dataclass(frozen=True)
class Wanted:
    """What the verb asks of the plan."""

    mode: str
    """``install``, ``deploy`` (``update``, ``deploy``), ``reinstall``, ``doctor``."""
    source: Source
    ref: str | None = None
    """``deploy <ref>``; ``None`` -- the passport's."""
    tries: Mapping[str, str] = field(default_factory=dict)
    new_secrets: bool = False
    rollback: bool = False
    """``rollback`` on prod: ``ref`` is the previous release, and
    ``rollback_check`` measures the migrations before any step acts (DM-24)."""
    restore: Path | None = None
    """``install --restore``: the directory of the stacks' dumps (DM-87)."""
    backup_id: str | None = None
    """``install --restore panel:<id>``: the backup the Panel gives, fetched
    into ``restore`` by the plan's first step (DM-228)."""
    hold: Hold | None = None
    """``update <component>`` (DM-237): what stays as the box runs it."""
    ask: Ask | None = None
    """Who the steps ask what the passport lacks (contract 1 rule 3): the
    person at the terminal; ``None`` -- nobody (``doctor``, and a passport of
    the Panel: its secrets are the Panel's, DM-241)."""
    requests: Callable[[], Requests] = panel_requests
    """How ``fetch_passport`` reaches the Panel."""
    from_disk: bool = False
    """``rollback``: of a box that reads the code by passes, what is on the
    disk is asked of no remote (DM-420)."""
    nothing_new: bool = False
    """``update`` by the passport -- no component, no ``--try`` (package
    21.12): it ends green at ``nothing_new`` when nothing is new."""


def _derives(stack: Product | Service) -> bool:
    """The stack has a ``derived`` value: its own entry gets ``derive_env``."""
    return any(isinstance(var, Derived) for var in stack.env.values())


def _passport(fetched: Fetched) -> Passport | None:
    return fetched.passport


def _min_free(passport: Passport | None) -> int:
    """``policies.host.disk_min_free`` in bytes; 0 without it (DM-309)."""
    host = None if passport is None else passport.policies.host
    if host is None or host.disk_min_free is None:
        return 0
    return size_bytes(host.disk_min_free)


def by_pass(passport: Passport) -> bool:
    """The box reads its repositories by passes of the Panel (DM-420)."""
    return passport.access.mode == "github-app"


def _own_repos(passport: Passport) -> list[str]:
    """The product's repository and its packages': the passport's own."""
    return [passport.product.repo, *(p.repo for p in passport.packages.values())]


def service_ref(resolved: Resolved, name: str) -> str:
    """The ref a service is deployed by: the lock's tag, or the passport's
    commit it stands on (DM-354) -- as a product by a commit is."""
    commit = resolved.by_commit.get(name)
    if commit is not None:
        return commit
    return resolved.lock.dependencies[name].tag if resolved.lock else ""


def deploy_plan(
    session: Session, fs_root: Path, wanted: Wanted, preread: Passport | None
) -> Planned:
    """The plan of ``install``, ``update``, ``deploy``, ``reinstall``, ``doctor``."""
    root, box, secrets = fs_root, session.box, session.secrets
    known = _Known()
    host, final = host_steps(root, min_free=_min_free(preread), network=False)
    source = wanted.source
    panel = (
        None
        if source.panel is None
        else PanelSource(
            source.panel,
            owner=os.geteuid(),
            requests=wanted.requests(),
            now=lambda: datetime.now(UTC),
        )
    )
    ask = wanted.ask if panel is None else None  # the Panel's: nobody is asked
    fetched, first = passport_steps(
        root, secrets=secrets, panel=panel, file=source.file, ask=ask
    )

    def on_disk(passport: Passport) -> bool:
        return wanted.from_disk and by_pass(passport)

    def sources() -> Sequence[StackSteps] | None:
        passport = _passport(fetched)
        if passport is None:
            return None
        role = passport.server.role
        ref = wanted.ref if wanted.ref is not None else passport.product.ref
        # a test box takes any ref (DM-248): a tag of that name, else a
        # branch, else a commit by its hex; prod and preview -- a release tag
        tag: bool | None = None if role == "test" else True
        edition = passport.edition

        def chosen(product: Product) -> list[str]:
            return installed(product, edition, on=switched_on(passport))

        resolved, steps = source_steps(
            root,
            stack=repo(passport.product.repo).name,
            address=passport.product.repo,
            ref=ref,
            tag=tag,
            packages=passport.packages,
            tries=wanted.tries,
            chosen=chosen,
            hold=wanted.hold,
            pins={name: pin.ref for name, pin in passport.services.items()},
            on_disk=on_disk(passport),
        )
        known.resolved = resolved
        known.fetch_root = next(s for s in steps if isinstance(s, FetchRoot))
        known.dependencies = [
            s for s in steps if isinstance(s, CheckLock | FetchServices)
        ]
        own: list[Step] = []
        for step in steps:
            if isinstance(step, FetchRoot | FetchPackages):
                own.append(step)
        if by_pass(passport):  # no key to read, nobody waited for (DM-420)
            if on_disk(passport):  # asked for only when something is missing
                return [StackSteps(machine.SOURCES, own)]
            access = CodeAccess(_own_repos(passport), root)
            return [StackSteps(machine.SOURCES, [access, *own])]
        # file:// none
        named = signature_of(passport.server.name)
        key = DeployKey(passport.product.repo, root, signature=named)
        # a package of the passport from its own repository: its key, as a
        # product's or a service's, in a stack of its slot -- one key a stack
        # (DM-127, contract 1 section 9); file:// has none
        addresses = [
            passport.product.repo,
            *(p.repo for p in passport.packages.values()),
        ]
        keys = [
            StackSteps(
                f"{machine.MACHINE_PREFIX}package-{slot}",
                [
                    DeployKey(
                        package.repo,
                        root,
                        others=[a for a in addresses if a != package.repo],
                        signature=named,
                    )
                ],
            )
            for slot, package in sorted(passport.packages.items())
        ]
        return [*keys, StackSteps(machine.SOURCES, [key, *own])]

    def dependencies() -> Sequence[StackSteps] | None:
        """The keys of the dependencies the edition uses, the lock, the services."""
        resolved, passport = known.resolved, _passport(fetched)
        product = None if resolved is None else resolved.product
        if product is None or passport is None or not known.dependencies:
            return None
        edition = passport.edition
        used = installed(product, edition, on=switched_on(passport))
        addresses = [
            passport.product.repo,
            *(d.repo for d in product.dependencies.values()),
        ]
        made: list[StackSteps] = []
        if by_pass(passport):
            services = [
                product.dependencies[n].repo for n in product.dependencies if n in used
            ]
            access = [] if on_disk(passport) else [CodeAccess(services, root)]
            return [StackSteps(machine.DEPENDENCIES, [*access, *known.dependencies])]
        for name in [n for n in product.dependencies if n in used]:
            address = product.dependencies[name].repo
            others = [a for a in addresses if a != address]
            named = signature_of(passport.server.name)
            key = DeployKey(address, root, others=others, signature=named)
            made.append(StackSteps(name, [key]))
        made.append(StackSteps(machine.DEPENDENCIES, list(known.dependencies)))
        return made

    def ahead() -> Sequence[StackSteps] | None:
        """``code_ahead``: under ``github-app``, before ``destroy`` (DM-420);
        by keys nothing is added -- they are in place."""
        passport = _passport(fetched)
        if passport is None:
            return None
        if not by_pass(passport):
            return []
        read = FetchRoot(
            Resolved(),
            root,
            stack=repo(passport.product.repo).name,
            address=passport.product.repo,
            ref=wanted.ref if wanted.ref is not None else passport.product.ref,
            tag=None if passport.server.role == "test" else True,
        )

        def chosen(product: Product) -> list[str]:
            return installed(product, passport.edition, on=switched_on(passport))

        step = CodeAhead(read, _own_repos(passport), chosen, root)
        return [StackSteps(machine.CODE, [step])]

    def drop() -> list[Step]:
        """``drop_read_keys``: the last of the ladder, under ``github-app``."""
        passport, resolved = _passport(fetched), known.resolved
        product = None if resolved is None else resolved.product
        if passport is None or product is None or not by_pass(passport):
            return []
        services = [d.repo for d in product.dependencies.values()]
        return [DropReadKeys([*_own_repos(passport), *services], root)]

    def rollback() -> Sequence[StackSteps] | None:
        """``rollback_check``: every entry that migrates, of the services the
        box uses and of the product, measured before any of them acts."""
        found = target()
        passport = _passport(fetched)
        resolved = known.resolved
        if found is None or passport is None or resolved is None:
            return None
        product, release, ref, commit = found
        here = installed(product, passport.edition, on=switched_on(passport))
        if any(name not in resolved.services for name in here):
            return None
        migrates: list[Migrate] = []
        for name in here:
            service = resolved.services[name]
            tag = service_ref(resolved, name)
            migrates += [
                Migrate(
                    service,
                    entry,
                    release=resolved.releases[name],
                    ref=tag,
                    commit=resolved.commits[name],
                    root=root,
                    fetched=fetched,
                )
                for entry, stage in service.stacks.items()
                if stage.migrate is not None and stage.app is not None
            ]
        migrates += [
            Migrate(
                product,
                entry,
                release=release,
                ref=ref,
                commit=commit,
                root=root,
                fetched=fetched,
            )
            for entry, stage in product.stacks.items()
            if stage.migrate is not None and stage.app is not None
        ]
        check = RollbackCheck(migrates, passport.product.ref)
        return [StackSteps(machine.ROLLBACK, [check])]

    def services() -> Sequence[StackSteps] | None:
        """``seams_check`` and the first half of each service's ladder; the
        second goes to ``known.later``, for ``entries`` to run."""
        found = target()
        passport = _passport(fetched)
        resolved = known.resolved
        if found is None or passport is None or resolved is None:
            return None
        product, release, _, _ = found
        here = installed(product, passport.edition, on=switched_on(passport))
        fetch = known.fetch_root
        if fetch is None or fetch.target is None:
            return None
        made: list[StackSteps] = [
            StackSteps(
                machine.SEAMS,
                [SeamsCheck(product, resolved.services, fetched, root)],
            )
        ]
        known.later = []
        known.composes = []
        for name in here:
            service = resolved.services[name]
            before, after = _service_stacks(
                service,
                release=resolved.releases[name],
                tag=service_ref(resolved, name),
                commit=resolved.commits[name],
                items=data_items(
                    product,
                    service,
                    release_dir=release,
                    release=fetch.target.release,
                    passport=passport,
                    root=root,
                ),
                missing=sections_missing(
                    product,
                    service,
                    release_dir=release,
                    release=fetch.target.release,
                    passport=passport,
                    root=root,
                ),
                product=product,
            )
            made += before
            known.later += after
            known.composes += [
                ComposeStack(
                    service,
                    entry,
                    resolved.releases[name],
                    service_ref(resolved, name),
                    resolved.commits[name],
                    root,
                    staged=True,
                )
                for entry in service.stacks
            ]
        return made

    def fit() -> Sequence[StackSteps] | None:
        """``product_fit`` (DM-325): the passport against what the commit
        declares, before anything is built or stopped; ``asked`` and
        ``params`` only when nobody is there to ask. Built once the commit is
        read whole (``target``): ``doctor`` on a box whose branch, or a service,
        went on has the stack unresolved -- a difference, never a red step
        (DM-430)."""
        resolved, fetch = known.resolved, known.fetch_root
        if resolved is None or fetch is None or target() is None:
            return None

        def ref() -> str:
            return fetch.target.ref if fetch.target is not None else fetch.ref

        step = ProductFit(resolved, fetched, ref=ref, asking=ask is not None)
        return [StackSteps(machine.FIT, [step])]

    def dump_before(migrate: Migrate) -> DumpBeforeMigrate:
        """The dump of an entry's database before its ``migrate`` acts
        (DM-87, protocol 6.4): it acts only when ``migrate`` does."""
        return DumpBeforeMigrate(
            migrate,
            migrate.compose,
            box_root=box.root,
            run_id=session.run_id,
            sealed=backup_head(session),
        )

    def restoring(
        stack: Product | Service, entry: str, release: Path, ref: str, commit: str
    ) -> list[Step]:
        """``install --restore`` (DM-87): before ``stop_for_migrate`` of an
        entry that migrates, its database alone (``data_up``), its dump into a
        new database (``db_restore``, no point of no return) and in its place
        (``db_swap``) -- an entry whose app names no ``DATABASE_URL`` has none:
        the three steps find it at their ``check`` (the compose is read there,
        not here) and do nothing, its dump not asked (FIX 2). The dump is
        ``db-<entry>.dump`` of the backup, which its ``manifest.json`` names
        (DM-228); none named -- ``restore-missing``. A persistent entry gets
        them with no ``migrate`` too: its database's volume is not put back
        (DM-405), so its dump is. None without ``--restore``."""
        stage = stack.stacks[entry]
        if wanted.restore is None:
            return []
        compose = ComposeStack(stack, entry, release, ref, commit, root, staged=True)
        volumes: list[Step] = (  # the files of people, before the first up (C)
            [VolumeRestore(compose, directory=wanted.restore)]
            if stage.persistent
            else []
        )
        if stage.app is None or not (stage.migrate or stage.persistent):
            return volumes
        dump = wanted.restore / dump_file(entry)
        restore = DbRestore(
            compose,
            path=dump,
            manifest=manifest_of_dump(dump),
            order=9,
            seeds_restored=any(s.when == "install" for s in stage.seeds.values()),
        )
        return [*volumes, DataUp(compose), restore, DbSwap(restore, order=10)]

    def _swap(steps: Sequence[Step]) -> DbSwap | None:
        """The swap of a restore among ``steps``: ``migrate`` runs after it,
        the database at the code's head too (DM-405)."""
        return next((step for step in steps if isinstance(step, DbSwap)), None)

    def restore_scope(composes: Sequence[ComposeStack]) -> list[StackSteps]:
        """The backup read against the entries of the box, every build behind
        and nothing put back yet (DM-405); none without ``--restore``."""
        if wanted.restore is None:
            return []
        entries = {compose.entry: compose for compose in composes}
        return [StackSteps(machine.RESTORE, [RestoreScope(wanted.restore, entries)])]

    def _service_stacks(
        service: Service,
        *,
        release: Path,
        tag: str,
        commit: str,
        items: Sequence[DataItem],
        missing: Sequence[DataItem],
        product: Product,
    ) -> tuple[list[StackSteps], list[StackSteps]]:
        """One stack per entry of a service, in two halves: up to
        ``data_copy``, and from ``stop_for_migrate`` on
        (``steps/services.py``)."""
        render = RenderEnv(
            service,
            product=product,
            fetched=fetched,
            secrets=secrets,
            memory=known.memory,
            root=root,
            ask=ask,
        )
        first = own_entry(service)
        names = [first, *(n for n in service.stacks if n != first)]
        before: list[StackSteps] = []
        after: list[StackSteps] = []
        for index, entry in enumerate(names):
            stage = service.stacks[entry]
            mine = items if index == 0 else ()
            build = Build(
                service,
                entry,
                release=release,
                ref=tag,
                commit=commit,
                root=root,
                fetched=fetched,
                data=mine,
                points=known.pairs,
                routed=routed_into(product, service.name),
            )
            steps: list[Step] = [render] if index == 0 else []
            steps.append(build)
            if index == 0 and _derives(service):
                steps.append(DeriveEnv(render, build))
            steps += [
                DataCopy(
                    service,
                    entry,
                    release=release,
                    ref=tag,
                    commit=commit,
                    items=mine,
                    root=root,
                    missing=missing if index == 0 else (),
                ),
            ]
            before.append(StackSteps(entry, steps))
            steps = restoring(service, entry, release, tag, commit)
            if stage.migrate is not None and stage.app is not None:
                migrate = Migrate(
                    service,
                    entry,
                    release=release,
                    ref=tag,
                    commit=commit,
                    root=root,
                    fetched=fetched,
                    restored=_swap(steps),
                )
                steps += [
                    StopForMigrate(migrate, known.stopped),
                    dump_before(migrate),
                    migrate,
                ]
            steps.append(
                Up(
                    service,
                    entry,
                    release=release,
                    ref=tag,
                    commit=commit,
                    root=root,
                    fetched=fetched,
                    points=known.pairs,
                )
            )
            steps += _seeds(service, entry, release, tag, commit)
            after.append(StackSteps(entry, steps))
        return before, after

    def _seeds(
        stack: Product | Service, entry: str, release: Path, ref: str, commit: str
    ) -> list[Step]:
        """``seeds`` after ``up`` of an entry with seeds of ``when: install``
        (contract 3 rule 17, DM-86); none without them."""
        stage = stack.stacks[entry]
        if not any(seed.when == "install" for seed in stage.seeds.values()):
            return []
        if wanted.restore is not None:  # the dump's data, not a seed (DM-87)
            return []
        if stage.app is None:
            return []
        compose = ComposeStack(stack, entry, release, ref, commit, root, staged=True)
        return [Seeds(compose)]

    def routed_into(product: Product, dependency: str) -> frozenset[str]:
        """The services of ``dependency`` a route of the product goes to on
        this passport's options (DM-264): its build gives them an alias."""
        passport = _passport(fetched)
        on = switched_on(passport) if passport is not None else frozenset()
        return frozenset(dependency_routes(product, on).get(dependency, set()))

    def possible(product: Product) -> list[Pair]:
        """The pairs of the box (DM-62), those that may be among them
        (DM-432): ``pair_networks`` leaves the ones that stand in
        ``known.pairs``, and each ``build`` puts its side of them into its
        override."""
        passport, resolved = _passport(fetched), known.resolved
        if passport is None or resolved is None:
            return []
        on = switched_on(passport)
        return pairs(product, resolved.services, passport.edition, on=on)

    def pair_networks() -> Sequence[StackSteps] | None:
        """The networks of the box's pairs, before any stack (DM-23): a
        consumer that runs before its provider -- a service taking a point of
        the product -- finds its network made."""
        found = target()
        if found is None:
            return None
        product, release, ref, commit = found

        def settle(stand: Sequence[Pair]) -> None:
            known.pairs[:] = stand

        step = PairNetworks(
            possible(product),
            product=[
                ComposeStack(product, entry, release, ref, commit, root, staged=True)
                for entry in product.stacks
            ],
            settled=settle,
        )
        return [StackSteps(machine.POINTS, [step])]

    def target() -> tuple[Product, Path, str, str] | None:
        """The product, its release, ref and commit, once the commit is read
        whole: ``fetch_root`` read the product and ``fetch_services`` every
        service the box installs. A service not read -- ``doctor`` runs no
        fetch, and the version a run takes is not on the box -- leaves every
        ladder built over it unresolved, never built over half the services
        (DM-430)."""
        resolved, fetch = known.resolved, known.fetch_root
        if resolved is None or fetch is None or fetch.target is None:
            return None
        product = resolved.product
        release = resolved.releases.get(fetch.stack)
        if product is None or release is None:
            return None
        passport = _passport(fetched)
        if passport is not None:
            here = installed(product, passport.edition, on=switched_on(passport))
            if any(name not in resolved.services for name in here):
                return None
        known.product = product
        return product, release, fetch.target.ref, fetch.target.commit

    def entries() -> Sequence[StackSteps] | None:
        found = target()
        if found is None:
            return None
        product, release, ref, commit = found
        render = RenderEnv(
            product,
            product=product,
            fetched=fetched,
            secrets=secrets,
            memory=known.memory,
            root=root,
            ask=ask,
        )
        first = own_entry(product)
        names = [first, *(n for n in product.stacks if n != first)]
        made: list[StackSteps] = []
        after: list[StackSteps] = []
        for index, entry in enumerate(names):
            stage = product.stacks[entry]
            build = Build(
                product,
                entry,
                release=release,
                ref=ref,
                commit=commit,
                root=root,
                fetched=fetched,
                points=known.pairs,
            )
            steps: list[Step] = []
            if index == 0:
                steps.append(render)
            steps.append(build)
            if index == 0 and _derives(product):
                steps.append(DeriveEnv(render, build))
            steps += [
                Packages(
                    product,
                    entry,
                    release=release,
                    ref=ref,
                    commit=commit,
                    root=root,
                    fetched=fetched,
                ),
            ]
            made.append(StackSteps(entry, steps))
            steps = restoring(product, entry, release, ref, commit)
            restores = _swap(steps) is not None  # a database
            if stage.migrate is not None and stage.app is not None:
                migrate = Migrate(
                    product,
                    entry,
                    release=release,
                    ref=ref,
                    commit=commit,
                    root=root,
                    fetched=fetched,
                    restored=_swap(steps),
                )
                steps += [
                    StopForMigrate(migrate, known.stopped),
                    dump_before(migrate),
                    migrate,
                ]
            if restores and stage.restored is not None and stage.app is not None:
                # the product's command after the restore, past migrate and
                # before anything starts the product (DM-352): a stack of its
                # own, the ladder's orders kept
                staged = ComposeStack(
                    product, entry, release, ref, commit, root, staged=True
                )
                after += [
                    StackSteps(entry, steps),
                    StackSteps(entry, [Restored(staged, order=1)]),
                ]
                steps = []
            if index == 0:
                steps.append(Egress(product, fetched=fetched, root=root))
            steps.append(
                Up(
                    product,
                    entry,
                    release=release,
                    ref=ref,
                    commit=commit,
                    root=root,
                    fetched=fetched,
                    points=known.pairs,
                )
            )
            steps += _seeds(product, entry, release, ref, commit)
            after.append(StackSteps(entry, steps))
        # every build of the product is behind, no migrate has run: the
        # services from stop_for_migrate on, then the product (DM-126). The
        # product's tests are not in a deploy on any role -- the ``test``
        # command runs them (DM-309)
        mine = [
            ComposeStack(product, entry, release, ref, commit, root, staged=True)
            for entry in names
        ]
        scope = restore_scope([*known.composes, *mine])
        made += [*scope, *known.later, *after]
        made.append(
            StackSteps(
                machine.SEAMS,
                [
                    _seams_verify(product, release, ref, commit),
                    PairNetworksLeft(known.pairs),
                ],
            )
        )
        return made

    def _seams_verify(
        product: Product, release: Path, ref: str, commit: str
    ) -> SeamsVerify:
        """Every seam of the box, read from the live product and services."""
        resolved = known.resolved
        passport = _passport(fetched)
        edition = None if passport is None else passport.edition
        on = frozenset[str]() if passport is None else switched_on(passport)
        stacks = {
            product.name: ComposeStack(
                product, own_entry(product), release, ref, commit, root, staged=True
            )
        }
        services: dict[str, Service] = {}
        if resolved is not None:
            for name in installed(product, edition, on=on):
                service = services[name] = resolved.services[name]
                stacks[name] = ComposeStack(
                    service,
                    own_entry(service),
                    resolved.releases[name],
                    service_ref(resolved, name),
                    resolved.commits[name],
                    root,
                    staged=True,
                )
        return SeamsVerify(product, services, stacks, on)

    def types() -> list[Step]:
        """``write_key`` and ``types``: in the root stack after ``finalize``
        (DM-63) -- the ladder puts the root last, and the types go after the
        gate. ``write_key`` only on a test box deploying a branch: a tag or a
        commit has no branch the types are pushed to (v0.1.31)."""
        found = target()
        passport = _passport(fetched)
        if found is None or passport is None or known.fetch_root is None:
            return []
        product, release, ref, commit = found
        declared = [name for name, stage in product.stacks.items() if stage.types]
        entry = declared[0] if declared else own_entry(product)
        bare = known.fetch_root.checkout.bare
        target_of = known.fetch_root.target
        # a tag or a commit is no branch: nothing to push the types to, so no
        # key to push with either (v0.1.31: write_key on a branch alone)
        tag = target_of is not None and (target_of.tag or target_of.pinned)
        made: list[Step] = []
        if declared and passport.server.role == "test" and not tag:
            others = [  # every read key of the box: no write alias among them
                passport.product.repo,
                *(d.repo for d in product.dependencies.values()),
                *(p.repo for p in passport.packages.values()),
            ]
            made.append(
                WriteKey(
                    passport.product.repo,
                    root,
                    git_dir=bare,
                    commit=commit,
                    others=others,
                    signature=signature_of(passport.server.name),
                )
            )
        made.append(
            Types(
                product,
                entry,
                release=release,
                ref=ref,
                commit=commit,
                role=passport.server.role,
                branch=None if tag else ref,  # a tag is no branch (DM-63 FIX)
                run_id=session.run_id,
                push_to=passport.product.repo,
                git_dir=bare,
                root=root,
                secrets=session.secrets,  # none goes into the types (DM-183)
            )
        )
        return made

    def edge() -> Sequence[StackSteps] | None:
        found = target()
        if found is None:
            return None
        product = found[0]
        return [
            StackSteps(
                machine.EDGE,
                [
                    Cloudflare(root=root),
                    TlsFiles(product, fetched=fetched, root=root),
                    Nginx(
                        product,
                        fetched=fetched,
                        secrets=secrets,
                        root=root,
                        dependencies=lambda: dependency_entries(
                            known.resolved.services if known.resolved else {},
                            known.resolved.releases if known.resolved else {},
                        ),
                    ),
                    Ssl(product, fetched=fetched, secrets=secrets, root=root),
                ],
            )
        ]

    def frontend() -> Sequence[StackSteps] | None:
        found = target()
        if found is None:
            return None
        return [
            StackSteps(
                machine.FRONTEND, [Frontend(found[0], fetched=fetched, root=root)]
            )
        ]

    def composition() -> dict[str, str] | None:
        """What ``finalize`` writes in ``state.json``: the product's release,
        each installed service's, the machine's version; ``nothing_new``
        holds it against the last one (package 21.12)."""
        found = target()
        if found is None or known.fetch_root is None or known.fetch_root.target is None:
            return None
        product = found[0]
        resolved, passport = known.resolved, _passport(fetched)
        edition = None if passport is None else passport.edition
        on = frozenset[str]() if passport is None else switched_on(passport)
        made = {known.fetch_root.stack: known.fetch_root.target.release}
        for name in installed(product, edition, on=on):
            if resolved is not None and name in resolved.releases:
                made[name] = resolved.releases[name].name
        made["pridem"] = __version__
        return made

    def same() -> Sequence[StackSteps] | None:
        def packages() -> list[str]:
            resolved = known.resolved
            return [] if resolved is None else list(resolved.packages_new)

        step = NothingNew(
            box=box, fetched=fetched, composition=composition, packages=packages
        )
        return [StackSteps(machine.SAME, [step])]

    def finalize() -> Sequence[StackSteps] | None:
        found = target()
        made = composition()
        if found is None or made is None or known.fetch_root is None:
            return None
        product, release, _, _ = found
        resolved, passport = known.resolved, _passport(fetched)
        edition = None if passport is None else passport.edition
        on = frozenset[str]() if passport is None else switched_on(passport)
        releases = {known.fetch_root.stack: release}
        entries = {known.fetch_root.stack: list(product.stacks)}
        for name in installed(product, edition, on=on):
            if resolved is not None and name in resolved.releases:
                releases[name] = resolved.releases[name]
                entries[name] = list(resolved.services[name].stacks)
        return [
            StackSteps(
                machine.FINALIZE,
                [
                    Finalize(
                        releases=releases,
                        entries=entries,
                        composition=made,
                        box=box,
                        fetched=fetched,
                        root=root,
                    ),
                    *types(),
                    *drop(),
                ],
                root=True,
            )
        ]

    fetching: list[Stack] = (
        []
        if wanted.backup_id is None
        else [
            StackSteps(
                machine.BACKUP,
                [
                    FetchBackup(
                        box.root,
                        wanted.backup_id,
                        registration=lambda: read_registration(box.root),
                        owner=os.geteuid(),
                        requests=wanted.requests,
                        downloads=HttpTransport,
                        now=lambda: datetime.now(UTC),
                    )
                ],
            )
        ]
    )
    stacks: list[Stack] = [
        *fetching,  # the backup first, checked whole before anything (DM-228)
        StackSteps(machine.HOST, host),
        StackSteps(machine.PASSPORT, first),
        # policies.host once the passport is read, before destroy of reinstall
        # and the first build: the host ladder has no passport from the Panel
        StackSteps(machine.HOST_POLICY, host_policy_steps(root, fetched=fetched)),
    ]
    if wanted.mode == "reinstall":
        stacks.append(Deferred(machine.CODE, ahead, after="fetch_passport"))
        stacks.append(
            StackSteps(
                DESTROY_STACK,
                destroy_steps(root, box=box, new_secrets=wanted.new_secrets),
            )
        )
    stacks += [
        # what destroy undoes stands after it: the machine's networks, the
        # timers (DM-86 FIX -- ensure_network stood in host, before destroy)
        StackSteps(machine.NETWORK, [EnsureNetwork(root)]),
        StackSteps(machine.TIMERS, timer_steps(root, fetched=fetched)),
        Deferred(machine.SOURCES, sources, after="fetch_passport"),
        Deferred(machine.DEPENDENCIES, dependencies, after="fetch_root"),
        # an update with nothing new ends here, before anything is built,
        # stopped or tested (package 21.12)
        *(
            [Deferred(machine.SAME, same, after="fetch_services")]
            if wanted.nothing_new
            else []
        ),
        # the passport against the commit before anything is built (DM-325)
        Deferred(machine.FIT, fit, after="fetch_services"),
        *(
            [Deferred(machine.ROLLBACK, rollback, after="fetch_services")]
            if wanted.rollback
            else []
        ),
        # the networks of the points before the first stack (DM-23)
        Deferred(machine.POINTS, pair_networks, after="fetch_services"),
        Deferred(machine.SERVICES, services, after="fetch_services"),
        Deferred(PRODUCT, entries, after="fetch_root"),
        Deferred(machine.EDGE, edge, after="fetch_root"),
        Deferred(machine.FRONTEND, frontend, after="fetch_root"),
        # finalize, then the types (DM-63): a red deploy pushes no types, and
        # what types is refused once the release is out is left undone
        Deferred(machine.FINALIZE, finalize, after="fetch_root", root=True),
    ]
    finally_ = [
        StackSteps(machine.STOPPED, [StartStopped(known.stopped)]),
        StackSteps(machine.HOST, final),
        StackSteps(
            GC_STACK, gc_steps(root, box=box, run_id=session.run_id, fetched=fetched)
        ),
    ]
    restore_on = (
        frozenset({f"{ROLLBACK_CHECK}:migrated"}) if wanted.rollback else frozenset()
    )
    return Planned(stacks, finally_, fetched, restore_on=restore_on)


def destroy_plan(
    session: Session, fs_root: Path, *, everything: bool = False
) -> Planned:
    """The plan of ``destroy``: the ladder of ``pridem/steps/destroy.py``;
    ``everything`` -- ``destroy --all`` (DM-86)."""
    steps = destroy_steps(fs_root, box=session.box, everything=everything)
    return Planned([StackSteps(DESTROY_STACK, steps, root=True)])


PANEL_BACKUP = "panel:"
"""``install --restore panel:<id>``: a backup the Panel keeps (DM-228)."""
BACKUP_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def restore_source(ctx: Context, given: str | None) -> tuple[Path | None, str | None]:
    """The backup of ``install --restore`` / ``restore``: a directory on the
    box, checked whole by its manifest before the plan; or ``panel:<id>`` --
    the Panel's, fetched by the plan's first step (``fetch_backup``) into
    ``backups/incoming/<id>`` and checked there before anything stops."""
    if given is None or not given.startswith(PANEL_BACKUP):
        return restore_dir(ctx, given), None
    backup_id = given.removeprefix(PANEL_BACKUP)
    if BACKUP_ID.fullmatch(backup_id) is None:
        raise Refused("restore-not-dumps", {"given": given})
    return incoming(ctx.root, backup_id), backup_id


def restore_dir(ctx: Context, given: str | None) -> Path | None:
    """The directory of ``install --restore`` -- refused before the plan when
    it is no directory or not a whole backup (DM-228)."""
    if given is None:
        return None
    directory = Path(given)
    if not directory.is_dir():
        raise Refused("restore-not-dumps", {"given": given})
    # a backup is taken by its manifest.json alone, its files read against it
    # -- size and sha256 -- before anything is made (DM-228)
    try:
        found = backup_problems(directory, read_backup(directory))
    except BackupDamaged as damaged:
        found = [str(damaged)]
    if found:
        raise Refused(
            "restore-not-a-backup", {"given": given, "problems": "; ".join(found)}
        )
    return directory.resolve()
