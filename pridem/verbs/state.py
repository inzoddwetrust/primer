"""``pridem state [--json]``: the state of the box, read and never written
(DM-136).

No lock (taking it is a write: its file, its directories, the temp files it
clears), no journal, no verdict, nothing in ``history/`` -- so a heartbeat
may ask it as often as it likes and a run under the lock is never in its way.
``status`` prints the same form after its verdict; ``ssl status`` prints its
part ``ssl``.

Every part is measured on the box, never taken from ``state.json``
(TZ 7.3): the stacks by their mark ``/opt/<stack>/.pridem`` -- but one with no
release that the box does not install (DM-364, ``_shown``) -- and the
``primer.yaml`` of ``current``; the services of an entry by ``compose config
--services`` of its current release -- ``--services`` alone: the whole output
carries the values of the environment -- and their containers by docker's
labels; the disks by ``statvfs``; memory and swap by ``/proc/meminfo``; the
images by ``docker system df``; the certificate by ``openssl``. Of the
passport copy ``version``, ``policies.ssl`` and ``domains`` are read, and
its secrets with the stacks' as ``logs`` reads them (``box_secrets``): to
clean what the apps say in ``warnings`` of their ``/health``, read at the
address the ``inspect`` of the containers gives (DM-338). A part docker or
a file does not give is ``{"unmeasured": <code>}``.
"""

import json
import os
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from packaging.specifiers import SpecifierSet
from packaging.version import Version

from pridem import __version__
from pridem.conformance.health import FORM_LINE, warnings_of
from pridem.conformance.stack import BODY_LIMIT, NETWORK, BodyTooBig, http_get
from pridem.contract import Strict
from pridem.events import Secrets, said
from pridem.hostinfo import meminfo
from pridem.report.box_snapshot import (
    TAGS,
    BoxSnapshot,
    BrandComponent,
    Components,
    ContainerState,
    Disk,
    DomainPart,
    EntryPart,
    Health,
    Images,
    InstanceSet,
    JobLast,
    JobPart,
    Machine,
    MachinePart,
    MachineStackPart,
    Memory,
    PassportPart,
    ProductComponent,
    Remote,
    RemoteHead,
    RemoteTag,
    Resources,
    ServiceComponent,
    ServiceState,
    Space,
    SslPart,
    StackPart,
    Swap,
    Unmeasured,
)
from pridem.report.catalog import ENGLISH, say
from pridem.runner import RunnerError, Stream
from pridem.stacks import names as machine
from pridem.stacks.loader import ContractError
from pridem.stacks.lock import load_primer_lock
from pridem.stacks.options import open_hosts, switched_on
from pridem.stacks.passport import Package, Passport
from pridem.stacks.schema import App, Product, Service, load_primer_yaml
from pridem.stacks.seams import installed
from pridem.state import HISTORY, JOURNAL, LOCK, Box, holders
from pridem.steps.agent_service import UNIT as AGENT_UNIT
from pridem.steps.compose import ComposeStack
from pridem.steps.destroy import machine_stacks
from pridem.steps.edge import certs_dir
from pridem.steps.gc import UnreadableOutput, docker_size, reclaimable_size
from pridem.steps.git import repo
from pridem.steps.history import instance_set
from pridem.steps.sources import HEX_REF, package_link, package_release
from pridem.steps.ssl import CERT_ARGS, RENEW_BEFORE, read_cert, signs_itself
from pridem.steps.up import JOBS_DIR
from pridem.verbs.base import Context, NoArgs, Verb
from pridem.verbs.run import box_secrets, read_copy

DOCKER_TIMEOUT_S = 60
"""One command of docker of the state: a minute at most."""

DISK_PATHS = ("", "var/lib/docker")
"""The disks of the state, under the root of the file system: ``/`` and
docker's own directory."""

MACHINE_LABELS = (machine.EDGE_LABEL, machine.EGRESS_LABEL)
"""The stacks of the machine's own whose containers the state names."""

HEALTH_DEADLINE_S = 5.0
"""One ``GET /health`` of the state (DM-338): its checks answer in 1--2 s
(protocol 9.5); a stack still silent at this deadline is not measured."""

STAMP = "%Y-%m-%dT%H:%M:%SZ"

_STATES: dict[str, ContainerState] = {
    "running": "running",
    "exited": "exited",
    "restarting": "restarting",
    "paused": "paused",
    "created": "created",
    "dead": "dead",
    "removing": "removing",
}
"""Every ``State.Status`` docker has; another word is not docker's answer."""
_HEALTHS: dict[str, Health] = {
    "healthy": "healthy",
    "unhealthy": "unhealthy",
    "starting": "starting",
}


_RELEASE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


class DockerGone(Exception):
    """docker did not answer a command of the state."""


def _lines(ctx: Context, argv: list[str]) -> list[str]:
    """What ``argv`` prints on stdout; ``DockerGone`` on any failure."""
    found: list[str] = []
    try:
        ctx.runner.run(
            argv,
            timeout=DOCKER_TIMEOUT_S,
            on_line=lambda s, line, c: (
                found.append(line) if s is Stream.STDOUT else None
            ),
        )
    except RunnerError:
        raise DockerGone(argv[0]) from None
    return found


# --- containers -------------------------------------------------------------------


Container = tuple[str, str, ContainerState, Health]
"""``(pridem.stack, service, state, health)`` of one container."""

Addresses = dict[tuple[str, str], str]
"""``(pridem.stack, service)`` of a running container -> its address on the
network ``pridem`` (DM-338: where the state reads ``/health``)."""


def _containers(ctx: Context, addresses: Addresses) -> list[Container]:
    """Every container with the label ``pridem.stack``, one-off containers of
    ``compose run`` left out (a seed, a test, a verb running now); the
    address of each running one put in ``addresses`` -- from the same
    ``inspect``, no command of its own."""
    ids = _lines(
        ctx,
        ["docker", "ps", "-a", "-q", "--no-trunc", "--filter", "label=pridem.stack"],
    )
    ids = [line.strip() for line in ids if line.strip()]
    if not ids:
        return []
    try:
        found = json.loads("".join(_lines(ctx, ["docker", "inspect", "--", *ids])))
    except ValueError:
        raise DockerGone("inspect") from None
    out: list[Container] = []
    for item in found if isinstance(found, list) else []:
        config = item.get("Config") if isinstance(item, dict) else None
        state = item.get("State") if isinstance(item, dict) else None
        labels = config.get("Labels") if isinstance(config, dict) else None
        if not isinstance(labels, dict) or not isinstance(state, dict):
            raise DockerGone("inspect")
        if str(labels.get("com.docker.compose.oneoff", "")).lower() == "true":
            continue
        status = _STATES.get(str(state.get("Status")))
        health = state.get("Health")
        if status is None or not (health is None or isinstance(health, dict)):
            raise DockerGone("inspect")  # not docker's answer: never a guess
        # no Health at all: the container has no healthcheck (measured, DM-136)
        known: Health = "none"
        if isinstance(health, dict):
            said_health = _HEALTHS.get(str(health.get("Status")))
            if said_health is None:
                raise DockerGone("inspect")
            known = said_health
        mark = (
            str(labels.get("pridem.stack")),
            str(labels.get("com.docker.compose.service", "")),
        )
        out.append((*mark, status, known))
        address = _address(item) if status == "running" else None
        if address is not None:
            addresses[mark] = address
    return sorted(out)


def _address(item: dict[str, object]) -> str | None:
    """The container's address on the network ``pridem``, if it has one."""
    settings = item.get("NetworkSettings")
    networks = settings.get("Networks") if isinstance(settings, dict) else None
    attached = networks.get(NETWORK) if isinstance(networks, dict) else None
    address = attached.get("IPAddress") if isinstance(attached, dict) else None
    return address if isinstance(address, str) and address else None


def _services(
    expected: list[str], containers: list[Container], stack: str
) -> list[ServiceState]:
    """Every service of ``expected`` by its containers, ``absent`` without
    one; a container of a service the compose no longer names is shown too."""
    mine = [c for c in containers if c[0] == stack]
    found = [
        ServiceState(service=service, state=state, health=health)
        for _, service, state, health in mine
    ]
    seen = {c[1] for c in mine}
    found += [
        ServiceState(service=name, state="absent", health="none")
        for name in expected
        if name not in seen
    ]
    return sorted(found, key=lambda s: (s.service, s.state))


# --- stacks -----------------------------------------------------------------------


def _shown(root: Path, passport: Passport | None) -> list[Path]:
    """``/opt/<stack>`` of every stack the state names (DM-364): each with a
    release in place -- the product's own too -- and each the box installs --
    ``installed`` by the ``primer.yaml`` of the product's current release, the
    passport's edition and options -- which says ``no-current`` until it has
    one. Any other is only a mirror ``declared`` or an option since off left:
    nothing of it runs or will. The lock does not tell them apart: it pins a
    service whose option is off too (rule 3).

    Nothing to decide by -- no passport, no current release of the product, a
    ``primer.yaml`` that does not read: every stack with the machine's mark."""
    homes = machine_stacks(root)
    if passport is None:
        return homes
    product = repo(passport.product.repo).name
    current = root / "opt" / product / "current"
    if not current.is_symlink():
        return homes
    try:
        made = load_primer_yaml(current.resolve() / "primer.yaml")
    except (ContractError, OSError):
        return homes
    if not isinstance(made, Product):
        return homes
    ours = installed(made, passport.edition, on=switched_on(passport))
    return [
        home for home in homes if home.name in ours or (home / "current").is_symlink()
    ]


class _Said:
    """What the apps say in ``warnings`` of their ``/health`` (DM-338), read
    at their addresses and cleaned of the box's secrets; ``secrets`` --
    ``None`` when they could not all be read: nothing is measured then."""

    def __init__(self, addresses: Addresses, secrets: Secrets | None) -> None:
        self.addresses = addresses
        self.secrets = secrets

    def of(self, entry: str, app: App) -> list[str] | None:
        address = self.addresses.get((entry, app.service))
        if address is None or self.secrets is None:
            return None
        try:
            got = http_get(
                address, app.port, app.health, limit=BODY_LIMIT,
                deadline_s=HEALTH_DEADLINE_S,
            )  # fmt: skip
        except BodyTooBig:
            return None
        if got is None:  # its status is no matter, as at the deploy (observe)
            return None
        try:
            document = json.loads(got[1])
        except ValueError:
            return None
        if not isinstance(document, dict):
            return None
        lines, problem = warnings_of(document)
        if problem is not None:
            lines = [FORM_LINE.format(problem=problem)]
        return [self.secrets.text(line) for line in lines]


def _said(
    ctx: Context, passport: Passport | None, readable: bool, addresses: Addresses
) -> _Said:
    """The reader of ``warnings``: the box's secrets as ``logs`` cleans with;
    an unreadable passport or a stack's file unread -- none measured."""
    if not readable:
        return _Said(addresses, None)
    known = box_secrets(ctx, passport)
    return _Said(addresses, None if known.unread else Secrets(known.values))


def _stacks(
    ctx: Context, homes: list[Path], containers: list[Container] | None, said: _Said
) -> list[StackPart] | Unmeasured:
    """The stacks at ``homes`` (``_shown``)."""
    parts: list[StackPart] = []
    for home in homes:
        current = home / "current"
        if not current.is_symlink():
            parts.append(
                StackPart(
                    stack=home.name,
                    release=Unmeasured(unmeasured="no-current"),
                    entries=Unmeasured(unmeasured="no-current"),
                )
            )
            continue
        release = current.resolve()
        parts.append(
            StackPart(
                stack=home.name,
                release=release.name,
                entries=_entries(ctx, home.name, release, containers, said),
            )
        )
    return parts


def _entries(
    ctx: Context,
    stack: str,
    release: Path,
    containers: list[Container] | None,
    said: _Said,
) -> list[EntryPart] | Unmeasured:
    try:
        made = load_primer_yaml(release / "primer.yaml")
    except (ContractError, OSError):
        return Unmeasured(unmeasured="primer-yaml-unreadable")
    entries: list[EntryPart] = []
    for entry, stage in sorted(made.stacks.items()):
        services: list[ServiceState] | Unmeasured
        if containers is None:
            services = Unmeasured(unmeasured="docker-unreachable")
        else:
            compose = ComposeStack(
                made, entry, release, release.name, release.name, ctx.fs_root
            )
            try:
                # --services alone: the whole config carries the env's values
                expected = _lines(ctx, compose.argv("config", "--services"))
                services = _services(
                    [line.strip() for line in expected if line.strip()],
                    containers,
                    entry,
                )
            except DockerGone:
                services = Unmeasured(unmeasured="compose-unread")
        # DM-338: an entry with an app says its warnings, null unmeasured
        app = {} if stage.app is None else {"warnings": said.of(entry, stage.app)}
        entries.append(
            EntryPart(
                entry=entry,
                persistent=stage.persistent,
                services=services,
                database=_database(ctx, made, entry, release, containers),
                jobs=_jobs(
                    ctx.fs_root,
                    stack,
                    entry,
                    {name: job.service for name, job in stage.jobs.items()},
                ),
                **app,
            )
        )
    return entries


def _database(
    ctx: Context,
    made: Product | Service,
    entry: str,
    release: Path,
    containers: list[Container] | None,
) -> bool | Unmeasured:
    """DM-231: the entry's app names ``DATABASE_URL`` in compose's config --
    the condition of ``db dump`` and of the dump before ``migrate``."""
    if containers is None:
        return Unmeasured(unmeasured="docker-unreachable")
    stage = made.stacks[entry]
    app = stage.app.service if stage.app is not None else None
    if app is None:
        return False
    compose = ComposeStack(
        made,
        entry,
        release,
        release.name,
        release.name,
        ctx.fs_root,
    )
    try:
        found = json.loads(
            "".join(_lines(ctx, compose.argv("config", "--format", "json")))
        )
    except (DockerGone, ValueError):
        return Unmeasured(unmeasured="compose-unread")
    services = found.get("services") if isinstance(found, dict) else None
    body = services.get(app) if isinstance(services, dict) else None
    environment = body.get("environment") if isinstance(body, dict) else None
    return isinstance(environment, dict) and "DATABASE_URL" in environment


def _jobs(root: Path, stack: str, entry: str, jobs: Mapping[str, str]) -> list[JobPart]:
    """DM-231: the entry's jobs, each with its compose service (DM-241), and
    when each last ended well -- the record ``/opt/<stack>/jobs/<entry>/<job>``
    (contract 3 rule 75)."""
    out: list[JobPart] = []
    for job, service in sorted(jobs.items()):
        record = root / "opt" / stack / JOBS_DIR / entry / job
        last = None
        if record.is_file():
            at = datetime.fromtimestamp(record.stat().st_mtime, UTC)
            last = JobLast(result="ok", at=at.strftime(STAMP))
        out.append(JobPart.model_validate(_given(job=job, service=service, last=last)))
    return out


# --- components -------------------------------------------------------------------


def _remote(ctx: Context, bare: Path, branch: str | None) -> Remote | Unmeasured:
    """What the box's mirror holds of a repository: the head of ``branch``
    and the release tags, newest first (DM-231)."""
    if not (bare / "HEAD").is_file():
        return Unmeasured(unmeasured="no-key")
    git = ["git", "--git-dir", str(bare)]
    try:
        head = None
        if branch is not None:
            found = _lines(
                ctx,
                [*git, "log", "-1", "--format=%H %cI", f"refs/heads/{branch}", "--"],
            )
            if found and found[0].strip():
                commit, _, at = found[0].strip().partition(" ")
                head = RemoteHead(commit=commit, committed_at=_utc(at))
        lines = _lines(
            ctx,
            [
                *git,
                "for-each-ref",
                "--sort=-v:refname",
                f"--count={TAGS * 4}",
                "--format=%(refname:short) %(*objectname)%(objectname) "
                "%(*committerdate:iso-strict)%(committerdate:iso-strict)",
                "refs/tags/v*",
            ],
        )
    except DockerGone:
        return Unmeasured(unmeasured="remote-unreachable")
    tags: list[RemoteTag] = []
    for line in lines:
        parts = line.split()
        if len(parts) != 3 or not _RELEASE.fullmatch(parts[0]):
            continue
        # an annotated tag prints the peeled commit before the tag object
        tags.append(
            RemoteTag(tag=parts[0], commit=parts[1][:40], tagged_at=_utc(parts[2][:25]))
        )
        if len(tags) == TAGS:
            break
    return Remote.model_validate(_given(head=head, tags=tags))


def _given(**fields: object) -> dict[str, object]:
    """The fields of a part of the form without the absent ones: a field the
    form leaves out is omitted, never null (contract 4)."""
    return {key: value for key, value in fields.items() if value is not None}


def _utc(text: str) -> str:
    return datetime.fromisoformat(text).astimezone(UTC).strftime(STAMP)


def _current_of(root: Path, stack: str) -> str | Unmeasured:
    link = root / "opt" / stack / "current"
    if not link.is_symlink():
        return Unmeasured(unmeasured="no-current")
    return Path(os.readlink(link)).name


def _kind(role: str, ref: str, release: str | Unmeasured) -> str:
    """What the product's ref is (DM-248): prod and preview stand on a tag; a
    test box on a tag when its release is named by the ref, on a commit when
    the release is the commit the ref's hex starts, else on a branch."""
    if role != "test" or release == ref:
        return "tag"
    if (
        isinstance(release, str)
        and HEX_REF.fullmatch(ref) is not None
        and release.startswith(ref)
    ):
        return "commit"
    return "branch"


def _instance_set(ctx: Context, instance: str | None) -> InstanceSet | None:
    """DM-241: the run that put ``instance`` on the server, from history."""
    if instance is None:
        return None
    found = instance_set(Box(ctx.root, quarantine=False), instance)
    if found is None:
        return None
    return InstanceSet.model_validate(
        _given(at=found.at, run_id=found.run_id, via=found.via, command=found.command)
    )


def _components(ctx: Context, passport: Passport | None) -> Components:
    """DM-231, DM-237: the components of the server as the box runs them."""
    machine_part = Machine(version=__version__)
    if passport is None:
        none = Unmeasured(unmeasured="no-passport")
        return Components(machine=machine_part, product=none, brand=[], services=none)
    root = ctx.fs_root
    name = repo(passport.product.repo).name
    ref = passport.product.ref
    current = _current_of(root, name)
    kind = _kind(passport.server.role, ref, current)
    branch = kind == "branch"
    product = ProductComponent.model_validate(
        _given(
            stack=name,
            release=current,
            ref=ref,
            kind=kind,
            instance=passport.instance,
            instance_set=_instance_set(ctx, passport.instance),
            remote=_remote(
                ctx,
                root / "opt" / name / "git",
                passport.product.ref if branch else None,
            ),
        )
    )
    brand: list[BrandComponent] = []
    releases = root / "opt" / name / "releases"
    for slot, given in sorted(passport.packages.items()):
        found = repo(given.repo)
        release: str | Unmeasured
        if given.branch is not None:
            link = releases / package_link(given)
            release = (
                Path(os.readlink(link)).name
                if link.is_symlink()
                else Unmeasured(unmeasured="no-current")
            )
        else:  # a tag or a commit (DM-354): its own release, no link
            here = releases / package_release(given)
            release = (
                here.name if here.is_dir() else Unmeasured(unmeasured="no-current")
            )
        brand.append(
            BrandComponent(
                slot=slot,
                repo=found.name,
                ref=given.ref,
                kind=_package_kind(given),
                release=release,
                remote=_remote(
                    ctx,
                    root / "opt" / name / "packages" / f"{found.alias}.git",
                    given.branch,
                ),
            )
        )
    return Components(
        machine=machine_part,
        product=product,
        brand=brand,
        services=_service_components(
            ctx,
            _shown(root, passport),
            name,
            product.release,
            {  # a commit's release is the commit (DM-354)
                stack: pin.commit or f"v{pin.version}"
                for stack, pin in passport.services.items()
            },
        ),
    )


def _package_kind(given: Package) -> Literal["branch", "tag", "commit"]:
    """What the passport's ref of a package is (DM-354: a commit too)."""
    if given.commit is not None:
        return "commit"
    return "branch" if given.branch is not None else "tag"


def _service_components(
    ctx: Context,
    homes: list[Path],
    product: str,
    release: str | Unmeasured,
    held: dict[str, str],
) -> list[ServiceComponent] | Unmeasured:
    """The services as the box runs them, those at ``homes`` (``_shown``);
    ``held`` -- the passport's tag of a service (rule 20): a release not the
    lock's and that tag is ``by_passport``.
    ``newest`` -- the newest release of the box's mirror in the range of the
    product's release (DM-326)."""
    if isinstance(release, Unmeasured):
        return release
    root = ctx.fs_root
    at = root / "opt" / product / "releases" / release
    try:
        lock = load_primer_lock(at / "primer.lock")
    except (ContractError, OSError):
        lock = None
    ranges: dict[str, str] = {}
    try:
        made = load_primer_yaml(at / "primer.yaml")
    except (ContractError, OSError):
        made = None
    if isinstance(made, Product):
        ranges = {name: dep.version for name, dep in made.dependencies.items()}
    out: list[ServiceComponent] = []
    for home in homes:
        if home.name == product or home.name in machine.MACHINE_STACKS:
            continue
        running = _current_of(root, home.name)
        entry = lock.dependencies.get(home.name) if lock is not None else None
        locked: str | Unmeasured = (
            entry.tag if entry is not None else Unmeasured(unmeasured="no-current")
        )
        tried = (
            isinstance(running, str) and isinstance(locked, str) and running != locked
        )
        out.append(
            ServiceComponent(
                stack=home.name,
                release=running,
                locked=locked,
                tried=tried,
                by_passport=tried and held.get(home.name) == running,
                newest=_newest(ctx, home / "git", ranges.get(home.name)),
            )
        )
    return out


def _newest(ctx: Context, bare: Path, wanted: str | None) -> str | None:
    """The newest ``vX.Y.Z`` of the mirror ``bare`` within ``wanted``, without
    ``v`` (DM-326); ``None`` -- no range, no mirror, none in it."""
    if wanted is None or not (bare / "HEAD").is_file():
        return None
    try:
        tags = _lines(
            ctx,
            [
                "git", "--git-dir", str(bare), "for-each-ref",
                "--format=%(refname:short)", "refs/tags/v*",
            ],
        )  # fmt: skip
    except DockerGone:
        return None
    within = SpecifierSet(wanted)
    found = [
        Version(tag[1:])
        for tag in (line.strip() for line in tags)
        if _RELEASE.fullmatch(tag) and Version(tag[1:]) in within
    ]
    return str(max(found)) if found else None


Part = Literal["agent", "edge", "egress", "timer:gc", "timer:ssl_renew", "timer:backup"]
_PARTS: tuple[tuple[Part, str], ...] = (
    ("timer:gc", "pridem-gc.timer"),
    ("timer:ssl_renew", "pridem-ssl-renew.timer"),
    ("timer:backup", "pridem-backup.timer"),  # DM-228: on prod, by the policy
)


def _own_labels(
    root: Path, passport: Passport | None, containers: list[Container] | None
) -> tuple[str, ...]:
    """The stacks of the machine the state names (DM-377): the edge always;
    the proxy when a host of the product's ``egress`` is open -- by the
    ``primer.yaml`` of its current release and the passport's options, as the
    step ``egress`` decides -- or when its container is there anyway. A server
    that needs no proxy names none: absent, it is no fault. No current release
    -- nothing needs it yet; a ``primer.yaml`` that does not read -- named, as
    nothing says it is not needed."""
    label = machine.EGRESS_LABEL
    if any(c[0] == label for c in containers or []):
        return MACHINE_LABELS
    without = tuple(each for each in MACHINE_LABELS if each != label)
    if passport is None:
        return without
    current = root / "opt" / repo(passport.product.repo).name / "current"
    if not current.is_symlink():
        return without
    try:
        made = load_primer_yaml(current.resolve() / "primer.yaml")
    except (ContractError, OSError):
        return MACHINE_LABELS
    needed = isinstance(made, Product) and open_hosts(made, switched_on(passport))
    return MACHINE_LABELS if needed else without


def _machine_parts(
    ctx: Context, containers: list[Container] | None, labels: tuple[str, ...]
) -> list[MachinePart] | Unmeasured:
    """DM-231: the parts of the machine -- the agent's unit, the containers of
    ``labels`` (the edge, the proxy: ``_own_labels``), the timers with their
    next run."""
    parts: list[MachinePart] = []
    try:
        agent = _lines(
            ctx, ["systemctl", "show", "-p", "ActiveState", "--value", AGENT_UNIT]
        )
        parts.append(MachinePart(part="agent", state=(agent or ["unknown"])[0].strip()))
        for part, unit in _PARTS:
            if (
                part == "timer:backup"
                and not (ctx.fs_root / "etc" / "systemd" / "system" / unit).exists()
            ):
                continue  # the backup's timer is prod's, by the policy (DM-228)
            found = _lines(
                ctx,
                [
                    "systemctl",
                    "show",
                    "-p",
                    "ActiveState,NextElapseUSecRealtime",
                    "--timestamp=utc",
                    unit,
                ],
            )
            values = dict(line.strip().partition("=")[::2] for line in found)
            state = values.get("ActiveState", "unknown")
            nxt = values.get("NextElapseUSecRealtime", "").strip()
            parts.append(
                MachinePart.model_validate(
                    _given(part=part, state=state, next_at=_systemd_utc(nxt))
                )
            )
    except DockerGone:
        return Unmeasured(unmeasured="docker-unreachable")
    for label in labels:
        if containers is None:
            state = "unknown"
        else:
            states = sorted({c[2] for c in containers if c[0] == label})
            state = ",".join(states) if states else "absent"
        named: Part = "edge" if label == machine.EDGE_LABEL else "egress"
        parts.append(MachinePart(part=named, state=state))
    return parts


def _systemd_utc(text: str) -> str | None:
    """``Sun 2026-11-30 02:00:00 UTC`` -> ``2026-11-30T02:00:00Z``; none -> ``None``."""
    words = text.split()
    if len(words) < 3:
        return None
    try:
        at = datetime.strptime(f"{words[1]} {words[2]}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return at.replace(tzinfo=UTC).strftime(STAMP)


# --- resources --------------------------------------------------------------------


def _disk(root: Path, path: str) -> Disk:
    where = "/" + path
    try:
        found = os.statvfs(root / path)
    except OSError:
        return Disk(path=where, space=Unmeasured(unmeasured="path-missing"))
    return Disk(
        path=where,
        space=Space(
            total_bytes=found.f_blocks * found.f_frsize,
            free_bytes=found.f_bavail * found.f_frsize,
        ),
    )


def _memory(info: dict[str, int] | None) -> Memory | Unmeasured:
    if info is None or "MemTotal" not in info or "MemAvailable" not in info:
        return Unmeasured(unmeasured="meminfo-unreadable")
    return Memory(total_bytes=info["MemTotal"], available_bytes=info["MemAvailable"])


def _swap(info: dict[str, int] | None) -> Swap | Unmeasured:
    if info is None or "SwapTotal" not in info or "SwapFree" not in info:
        return Unmeasured(unmeasured="meminfo-unreadable")
    return Swap(total_bytes=info["SwapTotal"], free_bytes=info["SwapFree"])


def _images(ctx: Context) -> Images | Unmeasured:
    try:
        lines = _lines(ctx, ["docker", "system", "df", "--format", "json"])
        for line in lines:
            row = json.loads(line) if line.strip() else {}
            if isinstance(row, dict) and row.get("Type") == "Images":
                return Images(
                    count=int(str(row["TotalCount"])),
                    bytes=docker_size(str(row["Size"])),
                    reclaimable_bytes=reclaimable_size(str(row["Reclaimable"])),
                )
    except (DockerGone, ValueError, KeyError, UnreadableOutput):
        pass
    return Unmeasured(unmeasured="docker-unreachable")


# --- ssl --------------------------------------------------------------------------


def _covered(domain: str, names: list[str]) -> bool:
    """``domain`` is a name of the certificate, or under one of its wildcards
    by one label (``*.preview.x`` covers ``a.preview.x``, not ``preview.x``)."""
    for name in names:
        if name == domain:
            return True
        if name.startswith("*.") and "." in domain:
            head, _, rest = domain.partition(".")
            if head and rest == name[2:]:
                return True
    return False


def _ssl(ctx: Context, passport: Passport | None) -> SslPart | Unmeasured:
    if passport is None:
        return Unmeasured(unmeasured="no-passport")
    cert = certs_dir(ctx.fs_root) / "fullchain.pem"
    if not cert.is_file():
        return Unmeasured(unmeasured="no-certificate")
    try:
        facts = read_cert(
            _lines(ctx, ["openssl", "x509", "-in", str(cert), *CERT_ARGS])
        )
    except (DockerGone, KeyError, ValueError):
        return Unmeasured(unmeasured="certificate-unreadable")
    expires = datetime.strptime(str(facts["cert_expires"]), STAMP).replace(tzinfo=UTC)
    mode = passport.policies.ssl
    names = [str(name) for name in facts["domains"]]  # type: ignore[union-attr]
    return SslPart(
        mode=mode,
        expires=expires.strftime(STAMP),
        self_signed=signs_itself(cert),  # its own key verifies it (DM-185)
        renews_from=(
            Unmeasured(unmeasured="renewed-by-passport")
            if mode == "provided"
            else (expires - RENEW_BEFORE).strftime(STAMP)
        ),
        domains=[
            DomainPart(domain=domain, covered=_covered(domain, names))
            for domain in sorted(set(passport.domains.values()))
        ],
    )


# --- the form ---------------------------------------------------------------------


def _passport(ctx: Context) -> tuple[Passport | None, PassportPart | Unmeasured]:
    """The passport copy, and its part of the form: its version alone."""
    try:
        passport = read_copy(ctx).passport
    except (ContractError, OSError):
        return None, Unmeasured(unmeasured="passport-unreadable")
    if passport is None:
        return None, Unmeasured(unmeasured="no-passport")
    return passport, PassportPart(version=passport.version)


def ssl_part(ctx: Context) -> SslPart | Unmeasured:
    """The part ``ssl`` alone, for ``ssl status``: the passport copy and the
    certificate, nothing of docker."""
    passport, part = _passport(ctx)
    if isinstance(part, Unmeasured) and part.unmeasured == "passport-unreadable":
        return part
    return _ssl(ctx, passport)


def snapshot(ctx: Context, now: Callable[[], datetime] | None = None) -> BoxSnapshot:
    """The state of the box, measured now; nothing on the box is written."""
    moment = (now or (lambda: datetime.now(UTC)))().replace(microsecond=0)
    passport, passport_part = _passport(ctx)
    addresses: Addresses = {}
    try:
        containers: list[Container] | None = _containers(ctx, addresses)
    except DockerGone:
        containers = None
    readable = not (
        isinstance(passport_part, Unmeasured)
        and passport_part.unmeasured == "passport-unreadable"
    )
    labels = _own_labels(ctx.fs_root, passport, containers)
    said = _said(ctx, passport, readable, addresses)
    info = meminfo(ctx.fs_root)
    history, journal = ctx.root / HISTORY, ctx.root / JOURNAL
    verdicts = {p.stem for p in history.glob("*.json")} if history.is_dir() else set()
    journals = (
        sorted(p.stem for p in journal.glob("*.jsonl")) if journal.is_dir() else []
    )
    return BoxSnapshot.model_validate(
        {
            "schema": 1,
            "measured_at": moment.strftime(STAMP),
            "machine": {"version": __version__},
            "passport": passport_part,
            "lock_open_by": list(holders(ctx.root / LOCK)),
            "journals_without_verdict": [j for j in journals if j not in verdicts],
            "stacks": _stacks(ctx, _shown(ctx.fs_root, passport), containers, said),
            "machine_stacks": (
                Unmeasured(unmeasured="docker-unreachable")
                if containers is None
                else [
                    MachineStackPart(
                        stack=label, services=_services([], containers, label)
                    )
                    for label in labels
                ]
            ),
            "resources": Resources(
                disk=[_disk(ctx.fs_root, path) for path in DISK_PATHS],
                memory=_memory(info),
                swap=_swap(info),
                images=_images(ctx),
            ),
            "ssl": (
                passport_part
                if isinstance(passport_part, Unmeasured)
                and passport_part.unmeasured == "passport-unreadable"
                else _ssl(ctx, passport)
            ),
            "components": _components(ctx, passport),
            "machine_parts": _machine_parts(ctx, containers, labels),
        },
        strict=False,
    )


def rendered(state: BoxSnapshot) -> str:
    """The form as ``--json`` prints it: the JSON of the model."""
    return state.model_dump_json(by_alias=True, indent=2)


# --- the console ------------------------------------------------------------------


def _size(count: int) -> str:
    for unit, step in (("GB", 10**9), ("MB", 10**6), ("kB", 10**3)):
        if count >= step:
            return f"{count / step:.1f} {unit}"
    return f"{count} B"


def _why(part: Unmeasured) -> str:
    return say(ENGLISH, "@state.unmeasured", why=part.unmeasured)


def ssl_lines(ssl: SslPart | Unmeasured) -> list[str]:
    """``ssl status``: the mode, the end, from when it renews, each domain."""
    if isinstance(ssl, Unmeasured):
        return [say(ENGLISH, "@state.ssl.none", why=_why(ssl))]
    renews = (
        ssl.renews_from if isinstance(ssl.renews_from, str) else _why(ssl.renews_from)
    )
    lines = [
        say(
            ENGLISH,
            "@state.ssl",
            mode=ssl.mode,
            expires=ssl.expires,
            renews=renews,
        )
    ]
    for domain in ssl.domains:
        key = "@state.ssl.covered" if domain.covered else "@state.ssl.uncovered"
        lines.append(say(ENGLISH, key, domain=domain.domain, expires=ssl.expires))
    return lines


def console_lines(state: BoxSnapshot) -> list[str]:
    """The form for a person: stacks, entries, services, resources, SSL."""
    lines: list[str] = []
    if isinstance(state.stacks, Unmeasured):
        lines.append(say(ENGLISH, "@state.stacks.none", why=_why(state.stacks)))
    elif not state.stacks:
        lines.append(say(ENGLISH, "@state.stacks.empty"))
    for stack in state.stacks if isinstance(state.stacks, list) else []:
        release = (
            stack.release if isinstance(stack.release, str) else _why(stack.release)
        )
        lines.append(say(ENGLISH, "@state.stack", stack=stack.stack, release=release))
        if isinstance(stack.entries, Unmeasured):
            lines.append(say(ENGLISH, "@state.entry.none", why=_why(stack.entries)))
            continue
        for entry in stack.entries:
            if isinstance(entry.services, Unmeasured):
                shown = _why(entry.services)
            else:
                shown = ", ".join(
                    say(ENGLISH, "@state.service", service=s.service, state=s.state)
                    + (f" ({s.health})" if s.health != "none" else "")
                    for s in entry.services
                ) or say(ENGLISH, "@state.entry.empty")
            lines.append(
                say(ENGLISH, "@state.entry", entry=entry.entry, services=shown)
            )
            # DM-338: what the entry's app warns of, a line each
            said = entry.warnings if isinstance(entry.warnings, list) else []
            lines += [say(ENGLISH, "@state.warning", warning=w) for w in said]
    res = state.resources
    for disk in res.disk:
        shown = (
            _why(disk.space)
            if isinstance(disk.space, Unmeasured)
            else say(
                ENGLISH,
                "@state.free",
                free=_size(disk.space.free_bytes),
                total=_size(disk.space.total_bytes),
            )
        )
        lines.append(say(ENGLISH, "@state.disk", path=disk.path, shown=shown))
    for key, part in (("@state.memory", res.memory), ("@state.swap", res.swap)):
        if isinstance(part, Unmeasured):
            shown = _why(part)
        elif isinstance(part, Memory):
            shown = say(
                ENGLISH,
                "@state.free",
                free=_size(part.available_bytes),
                total=_size(part.total_bytes),
            )
        elif part.total_bytes == 0:
            shown = say(ENGLISH, "@state.swap.none")
        else:
            shown = say(
                ENGLISH,
                "@state.free",
                free=_size(part.free_bytes),
                total=_size(part.total_bytes),
            )
        lines.append(say(ENGLISH, key, shown=shown))
    images = res.images
    lines.append(
        say(ENGLISH, "@state.images", shown=_why(images))
        if isinstance(images, Unmeasured)
        else say(
            ENGLISH,
            "@state.images",
            shown=say(
                ENGLISH,
                "@state.images.size",
                count=images.count,
                size=_size(images.bytes),
                reclaimable=_size(images.reclaimable_bytes),
            ),
        )
    )
    lines += ssl_lines(state.ssl)
    if state.lock_open_by:
        lines.append(say(ENGLISH, "@state.lock", by=", ".join(state.lock_open_by)))
    if state.journals_without_verdict:
        lines.append(
            say(
                ENGLISH,
                "@state.journals",
                runs=", ".join(state.journals_without_verdict),
            )
        )
    return lines


def _run(args: Strict, ctx: Context) -> int:
    state = snapshot(ctx)
    if ctx.json:
        ctx.out.write(rendered(state) + "\n")
    else:
        said(ctx.out, "\n".join(console_lines(state)) + "\n")
    return 0


STATE = Verb(
    "state", NoArgs, _run, verdict=False, box=False, prints_json=True, group="server"
)
"""``pridem state``: read, as ``logs`` and ``report`` -- no lock, no verdict."""
