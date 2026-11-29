"""The verbs that run the box's plan (TZ 9.1): ``install``, ``update``,
``deploy <ref>``, ``doctor``, ``reinstall``, ``rollback``, ``destroy``.

Each makes its plan itself (``pridem/verbs/plans.py``), prints the ladder as it
runs and ends with the verdict's summary line, or with the verdict under
``--json`` (the ladder then goes to stderr). ``update`` brings the box to its
passport and ``primer.yaml``; ``deploy <ref>`` does the same at another ref of
the product, and the next ``update`` -- like ``doctor`` -- goes by the
passport's ref again. ``doctor`` runs ``check`` of every step and acts on
nothing.

On a test box ``update`` and ``deploy`` refuse a commit of another task while
the stand is red (``stand``, ``steps/stand.py``; DM-24).

``rollback`` (TZ 10.6, 19; DM-24) goes back to the previous release -- the one
``gc`` keeps (``steps/history.py``) -- by the deploy plan of that release, with
``rollback_check`` before any step acts: migrations between the releases are a
refusal and ``{restore, needed}``. It is "the previous release": a second
``rollback`` goes forward again, back to the release the first one left. The
passport still names its own ref, which the next ``update`` brings back; the
console says so. On test the stand moves only by its branch: ``rollback`` is a
refusal that names the commit to revert and the branch.

Refused before the run (exit 1, no verdict): an option the verb does not take,
a passport source given twice or half, ``--try`` not ``<service>=<x.y.z>`` or a
service twice, and on a box whose passport says ``prod`` -- ``destroy`` and
``reinstall`` without ``--confirm <server.name>``; ``rollback`` on test, and
on prod without a current release or a previous green one. A passport file its
loader rejects is a message, never a traceback (``cli.py``).
"""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Annotated

from pydantic import Field

from pridem.contract import Strict
from pridem.events import Json, PlanMode
from pridem.report.catalog import Catalog, say
from pridem.report.schema import Verdict
from pridem.stacks.passport import Passport, load_passport
from pridem.state import STATE, Box
from pridem.steps.finalize import current_link
from pridem.steps.git import repo
from pridem.steps.history import last_deployed, previous_releases
from pridem.steps.passport import Ask
from pridem.steps.sources import COMMIT, Hold
from pridem.steps.stand import ROLLBACK_CHECK
from pridem.verbs.asker import terminal_asker
from pridem.verbs.base import Context, Destructive, OptionKind, Refused, Verb
from pridem.verbs.plans import Wanted, deploy_plan, destroy_plan, source_of
from pridem.verbs.run import Planned, Session, read_copy, run_plan_verb

TRY = r"^[A-Za-z0-9][A-Za-z0-9._-]*=\d+\.\d+\.\d+$"
"""``--try <service>=<version>``: an exact version, never a range."""

SOURCE: dict[str, tuple[str, OptionKind]] = {
    "--passport": ("passport", "value"),
    "--ops": ("ops", "value"),
    "--server": ("server", "value"),
}


class SourceArgs(Strict):
    passport: str | None = None
    ops: str | None = None
    server: str | None = None


class InstallArgs(SourceArgs):
    restore: str | None = None
    """``install --restore <directory>`` (DM-87): the dumps of the stacks,
    ``<entry>.dump`` each -- with ``<entry>.json`` when the machine made it."""


COMPONENT = (
    r"^[a-z0-9][a-z0-9_-]{0,62}(=(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))?$"
)
"""``update <component>[=<version>]`` (DM-237): ``brand``, the product's name,
or a service's -- with a version, or the newest in the product's range."""


class UpdateArgs(SourceArgs):
    component: Annotated[str, Field(pattern=COMPONENT)] | None = None
    tries: list[Annotated[str, Field(pattern=TRY)]] = []


class DeployArgs(SourceArgs):
    ref: Annotated[str, Field(min_length=1)]


class ReinstallArgs(SourceArgs):
    new_secrets: bool = False
    confirm: str | None = None


class DestroyArgs(Strict):
    confirm: str | None = None
    all: bool = False
    """``--all``: the persistent volumes and the minted secrets go too --
    ``--confirm <server.name>`` on any role (contract 3 rule 14, DM-86)."""


def _given(args: Strict) -> dict[str, Json]:
    """The verdict's ``args``: what was given, nothing defaulted."""
    found: dict[str, Json] = {}
    for name, value in args.model_dump().items():
        if value is None or value is False or value == []:
            continue
        found[name] = value
    return found


def _asker(ctx: Context, verb: str) -> Ask | None:
    """Who is asked what the passport lacks: the person at the terminal --
    never for ``doctor``, which writes nothing; nobody without a terminal
    (the Panel): the steps then say what to add to the passport (DM-118)."""
    if verb == "doctor" or not ctx.terminal():
        return None
    return terminal_asker(ctx.interrupt)


def _asked_name(
    ctx: Context, verb: str, confirm: str | None, passport: Passport | None
) -> str:
    """The server's name a verb that takes the box down is given: ``--confirm``
    (the Panel), else asked at the terminal -- before the lock: a person
    thinking does not hold the box. No passport, no terminal, nothing typed --
    refused (the owner's decision of 17.11, DM-110: ``destroy`` and
    ``reinstall`` on any role)."""
    if confirm is not None:
        return confirm
    if passport is None:
        raise Refused(f"{verb}: the box has no passport to confirm against")
    name = passport.server.name
    answer = ctx.ask(f"Type the server's name to {verb.split()[0]} {name}: ")
    if answer is None:
        raise Refused(f"{verb}: --confirm {name}, or answer on a terminal")
    if not answer:  # Ctrl-C, a closed terminal, an empty line
        raise Refused(f"{verb}: not confirmed")
    return answer


def _named(verb: str, confirm: str, passport: Passport | None) -> None:
    """Under the lock, against the copy read now (DM-24): the name given is the
    server's -- on any role (DM-110)."""
    if passport is None:
        raise Refused(f"{verb}: the box has no passport to confirm against")
    if confirm != passport.server.name:
        name = passport.server.name
        said = f"{verb}: {confirm!r} is not the server's name — --confirm {name}"
        raise Refused(said)


def _tries(given: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for item in given:
        service, _, version = item.partition("=")
        if service in found:
            raise Refused(f"--try {service} is given twice")
        found[service] = version
    return found


def _current(ctx: Context, stack: str) -> str | None:
    """What ``current`` of ``stack`` names: a commit or a tag; ``None`` -- not
    installed."""
    link = ctx.fs_root / "opt" / stack / "current"
    if not link.is_symlink():
        return None
    return Path(os.readlink(link)).name


def _component(
    ctx: Context, given: str, passport: Passport | None
) -> tuple[Hold, dict[str, str]]:
    """``update <component>`` (DM-237, TZ 0.7.47 R): what stays and what
    is tried. ``brand`` -- every package of the passport, on the product's
    commit as it runs, the services as they run; the product's name -- the
    product and the services by its lock, the brand as it runs; any other --
    a service of the product on a test box, at its version or the newest in
    the range, the rest as it runs. Refused before the plan when the box has
    no passport, the product is not installed, a version is given to what
    takes none, or a service is asked off a test box."""
    if passport is None:
        raise Refused(f"update {given}: the box has no passport")
    name, _, version = given.partition("=")
    product = repo(passport.product.repo).name
    if name == product:
        if version:
            raise Refused(
                f"update {name}: the product goes by its passport, no version"
            )
        return Hold(packages=True), {}
    running = _current(ctx, product)
    if running is None:
        raise Refused(f"update {name}: the product {product} is not installed")
    commit = running if COMMIT.fullmatch(running) else None
    if name == "brand":
        if version:
            raise Refused("update brand: a brand goes by its passport, no version")
        if not passport.packages:
            raise Refused("update brand: the passport gives no package")
        return Hold(commit=commit, services=True), {}
    if passport.server.role != "test":
        raise Refused(
            f"update {name}: a service goes by the product's lock on role "
            f"{passport.server.role}; update {product}"
        )
    return Hold(commit=commit, packages=True, services=True), {name: version}


def _restore_dir(ctx: Context, given: str | None) -> Path | None:
    """The directory of ``install --restore`` -- refused before the plan when
    it is no directory or the box is not clean (``state.json`` there: a box
    with a composition is updated, never installed over, DM-87)."""
    if given is None:
        return None
    directory = Path(given)
    if not directory.is_dir():
        raise Refused(f"install --restore: {given} is no directory of dumps")
    if (ctx.root / STATE).exists():
        raise Refused(
            "install --restore: the box is not clean -- it has a composition "
            f"({ctx.root / STATE}); restore a dump into it with pridem db restore"
        )
    return directory.resolve()


def _plan_verb(name: str, mode: PlanMode) -> Callable[[Strict, Context], int]:
    """The run of a verb of the deploy plan."""

    def run(args: Strict, ctx: Context) -> int:
        if not isinstance(args, SourceArgs):
            raise TypeError(f"{name} takes SourceArgs")
        tries = _tries(args.tries) if isinstance(args, UpdateArgs) else {}
        hold: Hold | None = None
        # a new passport given: a copy the loader rejects is no obstacle --
        # this run is what replaces it (DM-190, E10)
        replacing = args.passport is not None or args.ops is not None
        copy = read_copy(ctx, replaced=replacing)
        file = Path(args.passport) if args.passport is not None else None
        preread = load_passport(file) if file is not None else copy.passport
        source = source_of(
            ctx.fs_root, copy, file=file, ops=args.ops, server=args.server
        )
        ref = args.ref if isinstance(args, DeployArgs) else None
        new_secrets = False
        before: Callable[[Box], None] | None = None
        if _PLAN_VERBS[name].destroys(_given(args)):  # the registry's mark
            if not isinstance(args, ReinstallArgs):
                raise TypeError(f"{name} is destructive and takes no --confirm")
            confirm = _asked_name(ctx, name, args.confirm, copy.passport or preread)

            def before(box: Box) -> None:
                """The server's name under the lock (DM-24), any role (DM-110)."""
                copied = read_copy(ctx, replaced=replacing).passport
                _named(name, confirm, copied or preread)

        if isinstance(args, UpdateArgs) and args.component is not None:
            hold, tried = _component(ctx, args.component, preread or copy.passport)
            if tries and tried:
                raise Refused("update <service> and --try are one thing: give one")
            tries = {**tries, **tried}
        if isinstance(args, ReinstallArgs):
            new_secrets = args.new_secrets
        restore = (
            _restore_dir(ctx, args.restore) if isinstance(args, InstallArgs) else None
        )
        wanted = Wanted(
            mode=name if name in ("install", "reinstall", "doctor") else "deploy",
            source=source,
            ref=ref,
            tries=tries,
            new_secrets=new_secrets,
            ask=_asker(ctx, name),
            restore=restore,
            hold=hold,
        )

        def make(session: Session) -> Planned:
            return deploy_plan(session, ctx.fs_root, wanted, preread)

        return run_plan_verb(
            ctx,
            verb=name,
            mode=mode,
            make=make,
            args=_given(args),
            ladder=True,
            copy=copy,
            before=before,
        )

    return run


def _rollback(args: Strict, ctx: Context) -> int:
    """``rollback`` (TZ 10.6, 19; DM-24): on prod the previous release, on test
    a refusal that says how to roll back by the branch."""
    if not isinstance(args, SourceArgs):
        raise TypeError("rollback takes SourceArgs")
    copy = read_copy(ctx)
    file = Path(args.passport) if args.passport is not None else None
    preread = load_passport(file) if file is not None else copy.passport
    source = source_of(ctx.fs_root, copy, file=file, ops=args.ops, server=args.server)
    chosen: dict[str, str] = {}

    def before(box: Box) -> None:
        passport = read_copy(ctx).passport  # the role under the lock
        if passport is None:
            raise Refused("rollback: the box has no passport")
        stack = repo(passport.product.repo).name
        if passport.server.role == "test":
            deployed = last_deployed(box)
            what = deployed.sha if deployed is not None else "the commit to undo"
            raise Refused(
                "rollback on test moves the stand only by its branch: "
                f"git revert {what} on {passport.product.ref}, push it, "
                "then pridem update"
            )
        link = current_link(ctx.fs_root, stack)
        if not link.is_symlink():
            raise Refused(f"rollback: {stack} has no current release")
        current = Path(os.readlink(link)).name
        previous = previous_releases(box, {stack: current}).previous.get(stack)
        if previous is None:
            raise Refused(f"rollback: no previous green release of {stack}")
        chosen["ref"] = previous

    def make(session: Session) -> Planned:
        wanted = Wanted(
            mode="deploy",
            source=source,
            ref=chosen["ref"],
            rollback=True,
            ask=_asker(ctx, "rollback"),
        )
        return deploy_plan(session, ctx.fs_root, wanted, preread)

    def notes(verdict: Verdict, catalog: Catalog) -> list[str]:
        """The passport still naming the release rolled back from: the next
        ``update`` brings it back."""
        if verdict.result != "green":
            return []
        for step in verdict.steps:
            if step.name == ROLLBACK_CHECK and step.verify is not None:
                ref = step.verify.get("passport_ref")
                if isinstance(ref, str) and ref != chosen.get("ref"):
                    return [say(catalog, "@rollback.passport-ref", ref=ref)]
        return []

    return run_plan_verb(
        ctx,
        verb="rollback",
        mode="deploy",
        make=make,
        args=_given(args),
        ladder=True,
        copy=copy,
        before=before,
        notes=notes,
    )


def _destroy(args: Strict, ctx: Context) -> int:
    if not isinstance(args, DestroyArgs):
        raise TypeError("destroy takes DestroyArgs")
    copy = read_copy(ctx)
    confirm = args.confirm
    verb = "destroy --all" if args.all else "destroy"
    destroys = DESTROY.destroys(_given(args))  # the registry's mark (DM-198)
    named = _asked_name(ctx, verb, confirm, copy.passport) if destroys else ""

    def before(box: Box) -> None:
        """The server's name under the lock, on any role (the owner's decision
        of 17.11, DM-110; ``--all`` since DM-86): the copy read now (DM-24)."""
        if destroys:
            _named(verb, named, read_copy(ctx).passport)

    def make(session: Session) -> Planned:
        return destroy_plan(session, ctx.fs_root, everything=args.all)

    return run_plan_verb(
        ctx,
        verb="destroy",
        mode="destroy",
        make=make,
        args=_given(args),
        ladder=True,
        copy=copy,
        before=before,
    )


INSTALL = Verb(
    "install",
    InstallArgs,
    _plan_verb("install", "install"),
    options={**SOURCE, "--restore": ("restore", "value")},
    group="deploy",
)
UPDATE = Verb(
    "update",
    UpdateArgs,
    _plan_verb("update", "deploy"),
    positionals=("component",),
    options={**SOURCE, "--try": ("tries", "list")},
    group="deploy",
)
DEPLOY = Verb(
    "deploy",
    DeployArgs,
    _plan_verb("deploy", "deploy"),
    positionals=("ref",),
    options=SOURCE,
    group="deploy",
)
DOCTOR = Verb(
    "doctor",
    SourceArgs,
    _plan_verb("doctor", "doctor"),
    options=SOURCE,
    group="server",
)
REINSTALL = Verb(
    "reinstall",
    ReinstallArgs,
    _plan_verb("reinstall", "reinstall"),
    options={
        **SOURCE,
        "--new-secrets": ("new_secrets", "flag"),
        "--confirm": ("confirm", "value"),
    },
    group="deploy",
    destructive=Destructive(always=True),
)
ROLLBACK = Verb("rollback", SourceArgs, _rollback, options=SOURCE, group="deploy")
DESTROY = Verb(
    "destroy",
    DestroyArgs,
    _destroy,
    options={"--confirm": ("confirm", "value"), "--all": ("all", "flag")},
    group="deploy",
    destructive=Destructive(always=True),
)

_PLAN_VERBS = {verb.name: verb for verb in (INSTALL, UPDATE, DEPLOY, DOCTOR, REINSTALL)}
"""The verbs ``_plan_verb`` runs, by name: each asks its own mark."""
