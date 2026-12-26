"""The verbs that run the box's plan (TZ 9.1): ``install``, ``update``,
``deploy <ref>``, ``doctor``, ``reinstall``, ``rollback``, ``destroy``.

Each makes its plan itself (``pridem/verbs/plans.py``), prints the ladder as it
runs and ends with the verdict's summary line, or with the verdict under
``--json`` (the ladder then goes to stderr). ``update`` brings the box to its
passport and ``primer.yaml``; ``deploy <ref>`` does the same at another ref of
the product, and the next ``update`` -- like ``doctor`` -- goes by the
passport's ref again. ``doctor`` runs ``check`` of every step and acts on
nothing.

A test box allows everything (the owner's word of 02.12, DM-248): its ref --
of the passport, of ``deploy <ref>``, of ``rollback <ref>`` -- is a branch, a
tag or a commit; ``update`` and ``deploy`` go after a red deploy as after a
green one (DM-241); a verb that wipes its data asks no ``--confirm`` (a name
given is still the server's or a refusal).

``rollback`` (TZ 10.6, 19; DM-24) goes back to the previous release -- the one
``gc`` keeps (``steps/history.py``) -- by the deploy plan of that release, with
``rollback_check`` before any step acts: migrations between the releases are a
refusal and ``{restore, needed}``. It is "the previous release": a second
``rollback`` goes forward again, back to the release the first one left. The
passport still names its own ref, which the next ``update`` brings back; the
console says so. On a test box ``rollback <ref>`` goes to any ref -- back to
the first commit of the history -- and with no ref to the previous release,
measuring nothing: a red ``migrate`` is an outcome there, not a refusal. On
prod and preview a ref of ``rollback`` is refused.

Refused before the run (exit 1, no verdict): an option the verb does not take,
no source of the passport (no ``--passport``, no registration in the
Panel, no copy), ``--try`` not ``<service>=<x.y.z>`` or a
service twice, and on prod and preview -- ``destroy`` and ``reinstall``
without ``--confirm <server.name>``; ``rollback`` with a ref, and without a
current release or a previous green one. A passport file its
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
from pridem.steps.history import previous_releases
from pridem.steps.passport import Ask
from pridem.steps.rollback import ROLLBACK_CHECK
from pridem.steps.sources import Hold
from pridem.verbs.asker import terminal_asker
from pridem.verbs.base import Context, Destructive, OptionKind, Refused, Verb
from pridem.verbs.plans import (
    PANEL_BACKUP,
    Wanted,
    deploy_plan,
    destroy_plan,
    restore_source,
    source_of,
)
from pridem.verbs.run import Planned, Session, read_copy, run_plan_verb

TRY = r"^[A-Za-z0-9][A-Za-z0-9._-]*=\d+\.\d+\.\d+$"
"""``--try <service>=<version>``: an exact version, never a range."""

SOURCE: dict[str, tuple[str, OptionKind]] = {
    "--passport": ("passport", "value"),
}
"""The passport given as a file: the Panel's own server (R-25); every other
box takes its passport from the Panel (DM-241)."""


class SourceArgs(Strict):
    passport: str | None = None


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


class RollbackArgs(SourceArgs):
    """``rollback [<ref>]``: on a test box any ref -- a commit, a tag, a branch
    (DM-248); on prod and preview none, the previous release."""

    ref: Annotated[str, Field(min_length=1)] | None = None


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
) -> str | None:
    """The server's name a verb that takes the box down is given: ``--confirm``
    (the Panel), else asked at the terminal -- before the lock: a person
    thinking does not hold the box. No passport, no terminal, nothing typed --
    refused (the owner's decision of 17.11, DM-110: ``destroy`` and
    ``reinstall`` on prod and preview). A test box asks nothing (DM-248):
    ``None``."""
    if confirm is not None:
        return confirm
    if passport is None:
        raise Refused("confirm-no-passport", {"verb": verb})
    if passport.server.role == "test":
        return None
    name = passport.server.name
    answer = ctx.ask(f"Type the server's name to {verb.split()[0]} {name}: ")
    if answer is None:
        raise Refused("confirm-on-terminal", {"verb": verb, "name": name})
    if not answer:  # Ctrl-C, a closed terminal, an empty line
        raise Refused("not-confirmed", {"verb": verb})
    return answer


def _named(verb: str, confirm: str | None, passport: Passport | None) -> None:
    """Under the lock, against the copy read now (DM-24): the name given is the
    server's (DM-110); on a test box no name is needed, a name given is still
    the server's (DM-248)."""
    if passport is None:
        raise Refused("confirm-no-passport", {"verb": verb})
    if confirm is None:
        if passport.server.role == "test":
            return
        raise Refused("not-confirmed", {"verb": verb})
    if confirm != passport.server.name:
        name = passport.server.name
        raise Refused("confirm-wrong", {"verb": verb, "confirm": confirm, "name": name})


def _tries(given: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for item in given:
        service, _, version = item.partition("=")
        if service in found:
            raise Refused("try-twice", {"service": service})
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
    product and the services by its lock and the passport's versions (rule
    20, DM-326), the brand as it runs; any other --
    a service of the product on a test box, at its version or the newest in
    the range, the rest as it runs. Refused before the plan when the box has
    no passport, the product is not installed, a version is given to what
    takes none, or a service is asked off a test box."""
    if passport is None:
        raise Refused("no-passport", {"verb": f"update {given}"})
    name, _, version = given.partition("=")
    product = repo(passport.product.repo).name
    if name == product:
        if version:
            raise Refused("update-product-version", {"name": name})
        return Hold(packages=True), {}
    running = _current(ctx, product)
    if running is None:
        raise Refused("update-not-installed", {"name": name, "product": product})
    if name == "brand":
        if version:
            raise Refused("update-brand-version")
        if not passport.packages:
            raise Refused("update-brand-none")
        return Hold(release=running, services=True), {}
    if passport.server.role != "test":
        raise Refused(
            "update-service-role",
            {"name": name, "role": passport.server.role, "product": product},
        )
    return Hold(release=running, packages=True, services=True), {name: version}


def _plan_verb(name: str, mode: PlanMode) -> Callable[[Strict, Context], int]:
    """The run of a verb of the deploy plan."""

    def run(args: Strict, ctx: Context) -> int:
        if not isinstance(args, SourceArgs):
            raise TypeError(f"{name} takes SourceArgs")
        tries = _tries(args.tries) if isinstance(args, UpdateArgs) else {}
        hold: Hold | None = None
        # a new passport given: a copy the loader rejects is no obstacle --
        # this run is what replaces it (DM-190, E10)
        replacing = args.passport is not None
        copy = read_copy(ctx, replaced=replacing)
        file = Path(args.passport) if args.passport is not None else None
        preread = load_passport(file) if file is not None else copy.passport
        source = source_of(ctx.fs_root, copy, file=file)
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
                raise Refused("update-and-try")
            tries = {**tries, **tried}
        if isinstance(args, ReinstallArgs):
            new_secrets = args.new_secrets
        given = args.restore if isinstance(args, InstallArgs) else None
        if given is not None and not given.startswith(PANEL_BACKUP):
            if not Path(given).is_dir():
                raise Refused("restore-not-dumps", {"given": given})
        if given is not None and (ctx.root / STATE).exists():
            # a box with a composition is updated, never installed over (DM-87)
            raise Refused("restore-not-clean", {"state": str(ctx.root / STATE)})
        restore, backup_id = restore_source(ctx, given)
        wanted = Wanted(
            mode=name if name in ("install", "reinstall", "doctor") else "deploy",
            source=source,
            ref=ref,
            tries=tries,
            new_secrets=new_secrets,
            ask=_asker(ctx, name),
            restore=restore,
            backup_id=backup_id,
            hold=hold,
            # package 21.12: an update by the passport ends on nothing new
            nothing_new=name == "update" and hold is None and not tries,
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
    """``rollback [<ref>]`` (TZ 10.6, 19; DM-24, DM-248). On prod and preview
    the previous release, the database measured first (``rollback_check``:
    it goes only forward); a ref is refused there. On a test box nothing
    holds it: the ref given -- any commit, tag or branch, back to the first
    commit of the history -- or, with none, the previous release; no
    ``rollback_check`` -- a red ``migrate`` is an outcome of a test box, not a
    reason to refuse."""
    if not isinstance(args, RollbackArgs):
        raise TypeError("rollback takes RollbackArgs")
    copy = read_copy(ctx)
    file = Path(args.passport) if args.passport is not None else None
    preread = load_passport(file) if file is not None else copy.passport
    source = source_of(ctx.fs_root, copy, file=file)
    chosen: dict[str, str] = {}

    def before(box: Box) -> None:
        passport = read_copy(ctx).passport  # the role under the lock
        if passport is None:
            raise Refused("no-passport", {"verb": "rollback"})
        stack = repo(passport.product.repo).name
        test = passport.server.role == "test"
        chosen["passport_ref"] = passport.product.ref
        if test:
            chosen["test"] = "yes"
        if args.ref is not None:
            if not test:
                raise Refused(
                    "rollback-ref-off-test",
                    {"ref": args.ref, "role": passport.server.role},
                )
            chosen["ref"] = args.ref
            return
        link = current_link(ctx.fs_root, stack)
        if not link.is_symlink():
            raise Refused("rollback-no-current", {"stack": stack})
        current = Path(os.readlink(link)).name
        previous = previous_releases(box, {stack: current}).previous.get(stack)
        if previous is None:
            raise Refused("rollback-no-previous", {"stack": stack})
        chosen["ref"] = previous

    def make(session: Session) -> Planned:
        wanted = Wanted(
            mode="deploy",
            source=source,
            ref=chosen["ref"],
            rollback="test" not in chosen,  # a test box: nothing measured
            from_disk=True,
            ask=_asker(ctx, "rollback"),
        )
        return deploy_plan(session, ctx.fs_root, wanted, preread)

    def notes(verdict: Verdict, catalog: Catalog) -> list[str]:
        """The passport still naming the release rolled back from: the next
        ``update`` brings it back."""
        if verdict.result != "green":
            return []
        passport_ref = chosen.get("passport_ref")
        if "test" in chosen and passport_ref not in (None, chosen.get("ref")):
            return [say(catalog, "@rollback.passport-ref", ref=passport_ref)]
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
    named = _asked_name(ctx, verb, confirm, copy.passport) if destroys else None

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
ROLLBACK = Verb(
    "rollback",
    RollbackArgs,
    _rollback,
    positionals=("ref",),
    options=SOURCE,
    group="deploy",
)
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
