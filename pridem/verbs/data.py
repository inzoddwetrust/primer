"""The data verbs (TZ 9.1, 12; DM-86): ``db dump <stack>``, ``db restore
<stack> <dump> --confirm <server.name>``, ``backup``.

``<stack>`` is an entry of a stack the box runs: ``state.json`` names the
stacks, ``primer.yaml`` of each one's ``current`` names its entries. Each verb
is a plan of mode ``command`` with its verdict, under the box's lock.

Refused before the run (exit 1, no verdict): an entry the box does not run, or
whose app has no ``DATABASE_URL`` in its compose file; ``db restore`` of a file
that is not a dump of ``db_dump`` for that entry (under
``/opt/pridem/backups/``, with its manifest); ``db restore`` without
``--confirm <server.name>`` on any role -- a verb that wipes data asks where
it is allowed (protocol 1.11 to 8.2, the owner's word 10.11); ``backup``
without the box's passport, or with a stack's ``primer.yaml`` or an entry's
compose it cannot read -- it dumps every database or says which it cannot
see (DM-94, R2-E14).

``db restore`` dumps the live database first, in the stack ``backup`` before
the entry's (DM-94, R2-S7): a red dump stops it before anything is stopped,
and the dump is the way back -- said before ``pg_restore`` and in the fact.
"""

import json
import os
import re
import shlex
import sys
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, ClassVar, Literal

import yaml
from pydantic import Field

from pridem.backup import MANIFEST, BackupDamaged, dump_file, seal_foreign
from pridem.backup import read_manifest as read_backup
from pridem.contract import SERVER_NAME, Strict
from pridem.events import Json, Secrets
from pridem.identity import read_registration
from pridem.interrupt import Interrupted
from pridem.plan import Deferred, Stack, StackSteps
from pridem.runner import Interactive, RunnerError, Stream
from pridem.stacks import names as machine
from pridem.stacks.loader import ContractError
from pridem.stacks.schema import Ident, Product, Seed, Service, load_primer_yaml
from pridem.state import Box
from pridem.steps.backups import FetchBackup
from pridem.steps.base import CheckResult, Step, StepContext, StepFailed, Verified
from pridem.steps.compose import ComposeStack, verb_entry, verb_service
from pridem.steps.data import (
    BACKUPS,
    SERVICE_ACTIONS,
    BackupPrune,
    BackupScope,
    BackupSeal,
    DbDump,
    DbMigrate,
    DbReset,
    DbRestore,
    DbSwap,
    ProjectVerb,
    SeedPlan,
    SeedReset,
    SeedRun,
    StartRestored,
    StopForRestore,
    VolumeDump,
    VolumeReplace,
    backups_dir,
    manifest_of_dump,
    own_copy,
)
from pridem.steps.finalize import current_link
from pridem.steps.gc import CONNECT_DIR
from pridem.steps.identity import HttpTransport
from pridem.steps.migrate import StartStopped, StopForMigrate, Stopped
from pridem.steps.tests import database
from pridem.verbs.base import Context, Destructive, Refused, Verb
from pridem.verbs.plans import panel_requests, restore_source
from pridem.verbs.run import (
    Planned,
    Session,
    backup_head,
    box_secrets,
    read_copy,
    run_plan_verb,
)


class DbArgs(Strict):
    action: Literal["dump", "restore", "reset", "migrate", "connect"]
    stack: Ident
    dump: str | None = None
    confirm: str | None = None


def box_entries(
    ctx: Context, *, strict: bool = False
) -> list[tuple[str, Product | Service]]:
    """Every stack ``state.json`` names, with its ``primer.yaml`` of
    ``current``: services first, the product last. A ``primer.yaml`` that
    cannot be read is passed over -- or, ``strict``, refused: ``backup``
    dumps every database or says which it cannot see (R2-E14)."""
    state = Box(ctx.root).read_state()
    found: list[tuple[str, Product | Service]] = []
    for stack in sorted(state.current if state is not None else ()):
        try:
            made = load_primer_yaml(current_link(ctx.fs_root, stack) / "primer.yaml")
        except (ContractError, OSError):
            if strict:
                raise Refused("backup-primer-yaml", {"stack": stack}) from None
            continue
        found.append((stack, made))
    return sorted(found, key=lambda item: isinstance(item[1], Product))


def compose_of(
    ctx: Context, stack: str, made: Product | Service, entry: str
) -> ComposeStack:
    """The entry on its ``current`` release."""
    release = current_link(ctx.fs_root, stack).resolve()
    return ComposeStack(made, entry, release, release.name, release.name, ctx.fs_root)


def has_database_url(compose: ComposeStack) -> bool:
    """The app of the entry names ``DATABASE_URL`` in its compose file, as
    written -- read before the run, without docker."""
    return database_url_named(compose, strict=False)


def database_url_named(compose: ComposeStack, *, strict: bool) -> bool:
    """``has_database_url``; a compose file that cannot be read is no
    database -- or, ``strict``, refused (R2-E14: ``backup`` never counts an
    entry it cannot read as one without a database)."""
    app = compose.app_service
    if app is None:
        return False
    try:
        document = yaml.safe_load(compose.compose_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        if strict:
            raise Refused("backup-compose", {"entry": compose.entry}) from None
        return False
    services = document.get("services") if isinstance(document, dict) else None
    body = services.get(app) if isinstance(services, dict) else None
    env = body.get("environment") if isinstance(body, dict) else None
    if isinstance(env, dict):
        return "DATABASE_URL" in env
    if isinstance(env, list):
        return any(str(item).split("=", 1)[0] == "DATABASE_URL" for item in env)
    return False


def _target(ctx: Context, entry: str) -> ComposeStack:
    for stack, made in box_entries(ctx):
        if entry in made.stacks:
            compose = compose_of(ctx, stack, made, entry)
            if not has_database_url(compose):
                raise Refused("no-database-url", {"verb": "db", "entry": entry})
            return compose
    raise Refused("no-entry", {"verb": "db", "entry": entry})


def _confirmed(ctx: Context, verb: str, confirm: str | None) -> None:
    """A verb that wipes data names the server on prod and preview; a test
    box needs no name -- one given is still the server's (DM-248)."""
    passport = read_copy(ctx).passport
    if passport is None:
        raise Refused("confirm-no-passport", {"verb": verb})
    if confirm is None and passport.server.role == "test":
        return
    if confirm != passport.server.name:
        raise Refused("confirm-missing", {"verb": verb, "name": passport.server.name})


def _dump(
    ctx: Context, compose: ComposeStack, given: str
) -> tuple[Path, dict[str, Json]]:
    """A dump of ``db_dump`` for this entry, and its manifest."""
    home = (ctx.root / BACKUPS).resolve()
    path = Path(given).resolve()
    if home not in path.parents or path.name != dump_file(compose.entry):
        raise Refused(
            "dump-not-found",
            {"given": given, "entry": compose.entry, "home": str(home)},
        )
    manifest = manifest_of_dump(path)  # the backup's manifest.json (DM-228)
    if manifest is None or not path.is_file():
        raise Refused("dump-no-manifest", {"given": given})
    if (manifest.get("stack"), manifest.get("entry")) != (
        compose.stack.name,
        compose.entry,
    ):
        raise Refused("dump-of-another", {"given": given})
    return path, manifest


def _given(args: DbArgs) -> dict[str, Json]:
    found: dict[str, Json] = {"stack": args.stack}
    if args.dump is not None:
        found["dump"] = args.dump
    if args.confirm is not None:
        found["confirm"] = args.confirm
    return found


def _db(args: Strict, ctx: Context) -> int:
    if not isinstance(args, DbArgs):
        raise TypeError("db takes DbArgs")
    compose = _target(ctx, args.stack)
    verb = f"db {args.action}"
    if args.action == "reset":
        return _reset(args, ctx, compose)
    if args.action == "migrate":
        return _migrate(args, ctx, compose)
    if args.action == "connect":
        return _connect(args, ctx, compose)
    if args.action == "dump":
        if args.dump is not None or args.confirm is not None:
            raise Refused("entry-alone", {"verb": "db dump"})

        def dump(session: Session) -> Planned:
            directory = backups_dir(session.box.root, session.run_id)
            step = DbDump(
                compose,
                directory=directory,
                run_id=session.run_id,
                sealed=backup_head(session),  # a backup of its own (DM-228)
            )
            return Planned([StackSteps(compose.entry, [step], root=True)])

        return run_plan_verb(
            ctx, verb=verb, mode="command", make=dump, args=_given(args)
        )
    if args.dump is None:
        raise Refused("dump-not-named")
    path, manifest = _dump(ctx, compose, args.dump)
    confirm = args.confirm
    destroys = DB.destroys({"action": args.action})  # the registry's mark

    def confirmed(box: Box) -> None:
        if destroys:
            _confirmed(ctx, verb, confirm)  # the copy read under the lock (DM-24)

    def restore(session: Session) -> Planned:
        """The live database dumped first, in a stack of its own before the
        entry's (DM-94): a red dump stops the ladder before anything is
        stopped; the dump is the way back."""
        directory = backups_dir(session.box.root, session.run_id)
        insurance = DbDump(
            compose,
            directory=directory,
            run_id=session.run_id,
            sealed=backup_head(session),
        )
        stopped = Stopped()
        restoring = DbRestore(
            compose, path=path, manifest=manifest, insurance=insurance.path
        )
        swap = DbSwap(restoring)  # the point of no return (DM-186)
        steps: list[Step] = [
            StopForRestore(restoring, stopped, acting=swap),
            restoring,
            swap,
            StartRestored(compose, stopped, order=4),
        ]
        return Planned(
            [
                StackSteps(machine.BACKUP, [insurance]),
                StackSteps(compose.entry, steps, root=True),
            ],
            finally_=[StackSteps(machine.STOPPED, [StartStopped(stopped)])],
        )

    return run_plan_verb(
        ctx,
        verb=verb,
        mode="command",
        make=restore,
        args=_given(args),
        before=confirmed,
    )


class BackupArgs(Strict):
    """``backup`` -- a backup of the box; ``backup seal <dir> --server <name>
    --role <role>`` -- the dumps a person laid in ``dir``, of a server without
    the machine, made a backup of the machine's form (DM-228 B4)."""

    action: Literal["seal"] | None = None
    directory: str | None = None
    server: Annotated[str, Field(pattern=SERVER_NAME)] | None = None
    role: Literal["test", "prod", "preview"] | None = None


def _seal(args: BackupArgs, ctx: Context) -> int:
    """``backup seal``: no verdict -- it writes one file of a directory the
    person laid, nothing of the box; what it sealed is printed."""
    if args.directory is None or args.server is None or args.role is None:
        raise Refused("seal-form")
    directory = Path(args.directory)
    if not directory.is_dir() or directory.is_symlink():
        raise Refused("seal-not-a-directory", {"given": args.directory})
    made_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        manifest = seal_foreign(
            directory, server=args.server, role=args.role, made_at=made_at
        )
    except BackupDamaged as wrong:
        raise Refused(
            "seal-not-dumps", {"given": args.directory, "wrong": str(wrong)}
        ) from None
    for item in manifest.databases:
        ctx.out.write(f"{item.file}  {item.bytes} bytes  sha256 {item.sha256}\n")
    ctx.out.write(
        f"sealed {directory / MANIFEST}: a backup of {manifest.server} "
        f"({manifest.role}), made by {manifest.made_by}\n"
    )
    return 0


def _backup(args: Strict, ctx: Context) -> int:
    if not isinstance(args, BackupArgs):
        raise TypeError("backup takes BackupArgs")
    if args.action == "seal":
        return _seal(args, ctx)
    if (args.directory, args.server, args.role) != (None, None, None):
        raise Refused("seal-form")
    passport = read_copy(ctx).passport
    if passport is None:
        raise Refused("no-passport-policy", {"verb": "backup"})
    if not passport.policies.backup.enabled:

        def off(session: Session) -> Planned:
            step = BackupScope({"policy": "disabled"})
            return Planned([StackSteps(machine.BACKUP, [step], root=True)])

        return run_plan_verb(ctx, verb="backup", mode="command", make=off)
    dumped: list[ComposeStack] = []
    without: list[str] = []
    kept: list[ComposeStack] = []  # persistent: their volumes archived (DM-87 C)
    for stack, made in box_entries(ctx, strict=True):
        for entry in made.stacks:
            compose = compose_of(ctx, stack, made, entry)
            if made.stacks[entry].persistent:
                kept.append(compose)
            if database_url_named(compose, strict=True):
                dumped.append(compose)
            else:
                without.append(entry)

    def every(session: Session) -> Planned:
        directory = backups_dir(session.box.root, session.run_id)
        stacks: list[StackSteps] = [
            StackSteps(c.entry, [DbDump(c, directory=directory, run_id=session.run_id)])
            for c in dumped
            if c not in kept
        ]
        stacks += [
            StackSteps(
                c.entry,
                [
                    *(
                        [DbDump(c, directory=directory, run_id=session.run_id)]
                        if c in dumped
                        else []
                    ),
                    VolumeDump(c, directory=directory),
                ],
            )
            for c in kept
        ]
        scope: dict[str, Json] = {
            "dumped": [c.entry for c in dumped],
            "no_database": list[Json](without),
            "volumes": [c.entry for c in kept],
        }
        sealing = BackupSeal(directory, backup_head(session))  # last: DM-228
        pruning = BackupPrune(session.box.root)  # the given, but the newest
        stacks.append(
            StackSteps(
                machine.BACKUP, [BackupScope(scope), sealing, pruning], root=True
            )
        )
        return Planned(stacks)

    return run_plan_verb(ctx, verb="backup", mode="command", make=every)


DB = Verb(
    "db",
    DbArgs,
    _db,
    positionals=("action", "stack", "dump"),
    options={"--confirm": ("confirm", "value")},
    group="data",
    destructive=Destructive(when=(("action", ("restore", "reset")),)),
    no_verdict=(("action", ("connect",)),),  # a session on a terminal
)
BACKUP = Verb(
    "backup",
    BackupArgs,
    _backup,
    positionals=("action", "directory"),
    options={"--server": ("server", "value"), "--role": ("role", "value")},
    timer=True,
    group="data",
    no_verdict=(("action", ("seal",)),),  # a file of a directory laid by hand
)


class RestoreArgs(Strict):
    """``restore <dir | panel:<id>>``: a backup put back on a live server."""

    backup: Annotated[str, Field(min_length=1)]
    confirm: str | None = None


class RestoreScope(Step):
    """What ``restore`` puts back (DM-228): the entries the backup's manifest
    names -- each one the box runs, or red before anything is stopped."""

    name = "restore_scope"
    title = "Read what the backup puts back"
    order = 1
    modes = frozenset({"command"})
    codes: ClassVar[dict[str, str]] = {
        "entry-absent": "the backup holds {entries}, which the box does not run",
    }

    def __init__(self, directory: Path, entries: frozenset[str]) -> None:
        self.directory = directory
        self.entries = entries

    def check(self, ctx: StepContext) -> CheckResult:
        manifest = read_backup(self.directory)
        named = sorted(
            {i.entry for i in manifest.databases} | {v.entry for v in manifest.volumes}
        )
        absent = [entry for entry in named if entry not in self.entries]
        if absent:
            raise StepFailed("entry-absent", {"entries": list[Json](absent)})
        return CheckResult(False, None, {"entries": list[Json](named)})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("restore_scope never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        manifest = read_backup(self.directory)
        return Verified(
            {
                "entries": check.data.get("entries", []),
                "from": manifest.server,
                "made_at": manifest.made_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )


def _restore(args: Strict, ctx: Context) -> int:
    """``restore`` (DM-228): a whole backup put back on a live server. Every
    database the manifest names: the live one dumped first (the way back),
    the entry's services stopped, the dump into a new database and in place
    of the live one (``db_swap``: the point of no return), the services
    started; every volume it names: the entry stopped, the volume emptied,
    the archive unpacked, the entry started. A backup of a directory is
    checked whole before the lock; one of the Panel (``panel:<id>``) is
    fetched and checked by the plan's first step -- before anything stops.
    On prod and preview the server's name (``--confirm``); a test box asks
    none (DM-248)."""
    if not isinstance(args, RestoreArgs):
        raise TypeError("restore takes RestoreArgs")
    directory, backup_id = restore_source(ctx, args.backup)
    if directory is None:  # restore_source refuses or names one
        raise Refused("restore-not-dumps", {"given": args.backup})
    entries = {
        entry: (stack, made)
        for stack, made in box_entries(ctx, strict=True)
        for entry in made.stacks
    }

    def confirmed(box: Box) -> None:
        _confirmed(ctx, "restore", args.confirm)  # the copy read under the lock

    def stacks_of(session: Session) -> list[StackSteps]:
        manifest = read_backup(directory)
        insurance_dir = backups_dir(session.box.root, session.run_id)
        stopped_all = stopped
        found: list[StackSteps] = []
        dumps: list[Step] = []
        for item in manifest.databases:
            if item.entry not in entries:  # restore_scope is red on it first
                continue
            stack, made = entries[item.entry]
            compose = compose_of(ctx, stack, made, item.entry)
            insurance = DbDump(
                compose,
                directory=insurance_dir,
                run_id=session.run_id,
                sealed=backup_head(session),
            )
            dumps.append(insurance)
            restoring = DbRestore(
                compose,
                path=directory / item.file,
                manifest=item.model_dump(mode="json"),
                insurance=insurance.path,
            )
            swap = DbSwap(restoring)  # the point of no return (DM-186)
            found.append(
                StackSteps(
                    item.entry,
                    [
                        StopForRestore(restoring, stopped_all, acting=swap),
                        restoring,
                        swap,
                        StartRestored(compose, stopped_all, order=4),
                    ],
                )
            )
        for entry in sorted({v.entry for v in manifest.volumes} & set(entries)):
            stack, made = entries[entry]
            compose = compose_of(ctx, stack, made, entry)
            found.append(
                StackSteps(
                    f"{entry}-volumes", [VolumeReplace(compose, directory=directory)]
                )
            )
        # the way back first, every one: a red dump stops before anything stops
        ordered = [StackSteps(machine.BACKUP, dumps), *found] if dumps else found
        if ordered:  # the last stack is the root: a plan runs its root last
            ordered[-1] = replace(ordered[-1], root=True)
        return ordered

    stopped = Stopped()

    def plan(session: Session) -> Planned:
        scope = StackSteps(
            machine.RESTORE, [RestoreScope(directory, frozenset(entries))]
        )
        fetching: list[Stack] = []
        if backup_id is not None:
            fetching = [
                StackSteps(
                    machine.BACKUP + "-fetch",
                    [
                        FetchBackup(
                            session.box.root,
                            backup_id,
                            registration=lambda: read_registration(session.box.root),
                            owner=os.geteuid(),
                            requests=panel_requests,
                            downloads=HttpTransport,
                            now=lambda: datetime.now(UTC),
                        )
                    ],
                )
            ]
            later = Deferred(
                machine.RESTORE + "-entries",
                lambda: stacks_of(session),
                after="restore_scope",
                root=True,
            )
            return Planned(
                [*fetching, scope, later],
                finally_=[StackSteps(machine.STOPPED, [StartStopped(stopped)])],
            )
        entries_of = stacks_of(session)
        if not entries_of:  # a backup of nothing: the scope alone, the root
            scope = replace(scope, root=True)
        return Planned(
            [scope, *entries_of],
            finally_=[StackSteps(machine.STOPPED, [StartStopped(stopped)])],
        )

    return run_plan_verb(
        ctx,
        verb="restore",
        mode="command",
        make=plan,
        args={"backup": args.backup},
        before=confirmed,
    )


RESTORE = Verb(
    "restore",
    RestoreArgs,
    _restore,
    positionals=("backup",),
    options={"--confirm": ("confirm", "value")},
    group="data",
    destructive=Destructive(always=True),
)


def _role(ctx: Context, verb: str) -> str:
    passport = read_copy(ctx).passport
    if passport is None:
        raise Refused("no-passport-role", {"verb": verb})
    return passport.server.role


def _resettable(
    ctx: Context, verb: str, compose: ComposeStack, confirm: str | None
) -> None:
    """``db reset``: on the role ``test`` only, the server named on any role
    (protocol 1.11), an entry with ``migrate`` -- the schema comes back."""
    if _role(ctx, verb) != "test":
        raise Refused("test-role-only", {"verb": verb})
    if DB.destroys({"action": "reset"}):  # the registry's mark (DM-198)
        _confirmed(ctx, verb, confirm)
    if compose.stack.stacks[compose.entry].migrate is None:
        raise Refused("no-migrate-back", {"verb": verb, "entry": compose.entry})


def _reset_steps(compose: ComposeStack, stopped: Stopped) -> list[Step]:
    reset = DbReset(compose)
    return [StopForRestore(reset, stopped), reset, StartRestored(compose, stopped)]


def _reset(args: DbArgs, ctx: Context, compose: ComposeStack) -> int:
    if args.dump is not None:
        raise Refused("entry-and-confirm-alone", {"verb": "db reset"})
    confirm = args.confirm

    def resettable(box: Box) -> None:
        _resettable(ctx, "db reset", compose, confirm)  # under the lock (DM-24)

    def make(session: Session) -> Planned:
        stopped = Stopped()
        return Planned(
            [StackSteps(compose.entry, _reset_steps(compose, stopped), root=True)],
            finally_=[StackSteps(machine.STOPPED, [StartStopped(stopped)])],
        )

    return run_plan_verb(
        ctx,
        verb="db reset",
        mode="command",
        make=make,
        args=_given(args),
        before=resettable,
    )


def _migrate(args: DbArgs, ctx: Context, compose: ComposeStack) -> int:
    if args.dump is not None or args.confirm is not None:
        raise Refused("entry-alone", {"verb": "db migrate"})
    if compose.stack.stacks[compose.entry].migrate is None:
        raise Refused("no-migrate", {"verb": "db migrate", "entry": compose.entry})

    def make(session: Session) -> Planned:
        stopped = Stopped()
        migrating = DbMigrate(compose)
        steps: list[Step] = [
            StopForMigrate(migrating, stopped),
            migrating,
            StartRestored(compose, stopped, order=13),
        ]
        return Planned(
            [StackSteps(compose.entry, steps, root=True)],
            finally_=[StackSteps(machine.STOPPED, [StartStopped(stopped)])],
        )

    return run_plan_verb(
        ctx, verb="db migrate", mode="command", make=make, args=_given(args)
    )


class SeedArgs(Strict):
    stack: Ident | None = None
    profile: Ident | None = None
    list_: bool = False
    dry_run: bool = False
    reset: bool = False
    reset_only: bool = False
    reset_all: bool = False
    confirm: str | None = None


def _seed_list(ctx: Context) -> dict[str, Json]:
    found: dict[str, Json] = {}
    for _, made in box_entries(ctx):
        for entry, stage in made.stacks.items():
            found[entry] = [
                {
                    "profile": name,
                    "when": seed.when,
                    **({"roles": list[Json](seed.roles)} if seed.roles else {}),
                }
                for name, seed in stage.seeds.items()
            ]
    return found


ALL_ROLES: frozenset[str] = frozenset({"test", "prod", "preview"})


def _reset_all_roles(seeds: Mapping[str, Seed]) -> frozenset[str]:
    """The roles ``--reset-all`` may run on: those of every profile of the
    entry -- it takes back the data of each, so it is as strict as the
    strictest; a profile without ``roles`` -- every role; no profile --
    every role (DM-133)."""
    allowed = ALL_ROLES
    for seed in seeds.values():
        if seed.roles is not None:
            allowed = allowed & frozenset(seed.roles)
    return allowed


def _seed(args: Strict, ctx: Context) -> int:
    """``seed --list``; ``seed <stack> --profile <n> [--dry-run | --reset
    --confirm <server.name> | --reset-only --confirm <server.name>]``; ``seed
    <stack> --reset-all --confirm <server.name>`` -- every one a command of
    the product (owner's decision of 23.11, DM-133): ``run`` of a profile of
    ``when: command`` (rule 17), its ``reset`` (its data back and seeded
    again), its ``reset_only`` (its data back alone), ``seeds_reset_all`` of
    the entry (the data of every profile back). The machine touches no data
    itself: none of these wipes the database, which is ``db reset`` alone. A
    command the product did not declare is refused before the run; the role
    and the server's name are checked under the lock."""
    if not isinstance(args, SeedArgs):
        raise TypeError("seed takes SeedArgs")
    resets = [
        flag
        for flag, given in (
            ("--reset", args.reset),
            ("--reset-only", args.reset_only),
            ("--reset-all", args.reset_all),
        )
        if given
    ]
    if args.list_:
        if args.stack or args.profile or args.dry_run or resets or args.confirm:
            raise Refused("seed-list-alone")
        listed = _seed_list(ctx)

        def lists(session: Session) -> Planned:
            step = SeedPlan("seed_list", {"entries": listed})
            return Planned([StackSteps(machine.SEED, [step], root=True)])

        return run_plan_verb(
            ctx, verb="seed", mode="command", make=lists, args={"list": True}
        )
    if len(resets) > 1:
        raise Refused("seed-two-resets", {"resets": " and ".join(resets)})
    if args.dry_run and (resets or args.confirm):
        raise Refused("seed-dry-run-reset")
    # the registry's mark (DM-198): a reset is what the server is named to
    flags = {"reset": args.reset, "reset_only": args.reset_only}
    destroys = SEED.destroys({**flags, "reset_all": args.reset_all})
    copied = read_copy(ctx).passport
    test = copied is not None and copied.server.role == "test"
    if destroys and args.confirm is None and not test:  # DM-248: test asks none
        raise Refused("seed-confirm-missing", {"flag": resets[0]})
    if not destroys and args.confirm is not None:
        raise Refused("seed-confirm-unasked")
    if args.reset_all:
        if args.stack is None or args.profile is not None:
            raise Refused("seed-reset-all-form")
        return _seed_reset_all(ctx, args.stack, args.confirm)
    if args.stack is None or args.profile is None:
        raise Refused("seed-form")
    compose = _target(ctx, args.stack)
    seed = compose.stack.stacks[compose.entry].seeds.get(args.profile)
    if seed is None:
        raise Refused(
            "seed-no-profile", {"entry": compose.entry, "profile": args.profile}
        )
    if seed.when != "command":
        raise Refused("seed-install-only", {"profile": args.profile})
    given: dict[str, Json] = {"stack": compose.entry, "profile": args.profile}
    confirm, profile, roles = args.confirm, args.profile, seed.roles
    step: Step
    if args.reset or args.reset_only:
        mode: Literal["reset", "reset-only"] = "reset" if args.reset else "reset-only"
        field = "reset" if args.reset else "reset_only"
        command = seed.reset if args.reset else seed.reset_only
        if command is None:
            raise Refused(
                "seed-no-reset",
                {
                    "flag": resets[0],
                    "owner": f"the profile {profile} of {compose.entry}",
                    "field": field,
                    "entry": compose.entry,
                },
            )
        step = SeedReset(compose, mode, command, profile)
        given = {**given, field: True, "confirm": confirm or ""}
    else:
        step = SeedRun(compose, profile, seed.run)

    def seedable(box: Box) -> None:
        """The role and the confirmation under the lock (DM-24)."""
        role = _role(ctx, "seed")
        if roles is not None and role not in roles:
            raise Refused("seed-role", {"profile": profile, "role": role})
        if destroys:
            _confirmed(ctx, f"seed {resets[0]}", confirm)

    if args.dry_run:
        app = compose.app_service or ""
        argv = compose.argv("run", "--rm", operands=(app, *shlex.split(seed.run)))
        fact: dict[str, Json] = {
            "stack": compose.entry,
            "profile": args.profile,
            "service": app,
            "argv": list[Json](argv),
        }

        def dry(session: Session) -> Planned:
            planned = SeedPlan("seed_dry_run", fact)
            return Planned([StackSteps(compose.entry, [planned], root=True)])

        return run_plan_verb(
            ctx,
            verb="seed",
            mode="command",
            make=dry,
            args={**given, "dry_run": True},
            before=seedable,
        )

    def make(session: Session) -> Planned:
        return Planned([StackSteps(compose.entry, [step], root=True)])

    return run_plan_verb(
        ctx, verb="seed", mode="command", make=make, args=given, before=seedable
    )


def _seed_reset_all(ctx: Context, entry: str, confirm: str | None) -> int:
    """``seed <stack> --reset-all --confirm <server.name>``: the entry's
    ``seeds_reset_all``, on the roles of every profile (DM-133)."""
    compose = _target(ctx, entry)
    stage = compose.stack.stacks[compose.entry]
    if stage.seeds_reset_all is None:
        raise Refused(
            "seed-no-reset",
            {
                "flag": "--reset-all",
                "owner": compose.entry,
                "field": "seeds_reset_all",
                "entry": compose.entry,
            },
        )
    roles = _reset_all_roles(stage.seeds)
    step = SeedReset(compose, "reset-all", stage.seeds_reset_all)

    def resettable(box: Box) -> None:
        """The role and the confirmation under the lock (DM-24)."""
        role = _role(ctx, "seed")
        if role not in roles:
            raise Refused("seed-reset-all-role", {"entry": compose.entry, "role": role})
        if SEED.destroys({"reset_all": True}):  # the registry's mark (DM-198)
            _confirmed(ctx, "seed --reset-all", confirm)

    def make(session: Session) -> Planned:
        return Planned([StackSteps(compose.entry, [step], root=True)])

    given: dict[str, Json] = {
        "stack": compose.entry,
        "reset_all": True,
        "confirm": confirm or "",
    }
    return run_plan_verb(
        ctx, verb="seed", mode="command", make=make, args=given, before=resettable
    )


SEED = Verb(
    "seed",
    SeedArgs,
    _seed,
    positionals=("stack",),
    options={
        "--profile": ("profile", "value"),
        "--list": ("list_", "flag"),
        "--dry-run": ("dry_run", "flag"),
        "--reset": ("reset", "flag"),
        "--reset-only": ("reset_only", "flag"),
        "--reset-all": ("reset_all", "flag"),
        "--confirm": ("confirm", "value"),
    },
    group="data",
    destructive=Destructive(
        when=(("reset", (True,)), ("reset_only", (True,)), ("reset_all", (True,)))
    ),
)


# --- pass 3: a verb of the project ------------------------------------------------


class VerbArgs(Strict):
    name: Ident
    pairs: list[str] = []
    confirm: str | None = None


def _values(verb: str, declared: list[str], pairs: list[str]) -> dict[str, str]:
    """``<arg>=<value>`` of each declared argument, once, none other, none
    empty -- refused before the run otherwise."""
    given: dict[str, str] = {}
    for pair in pairs:
        name, sep, value = pair.partition("=")
        if not sep:
            raise Refused("verb-pair", {"verb": verb, "pair": pair})
        if name not in declared:
            raise Refused("verb-no-argument", {"verb": verb, "name": name})
        if name in given:
            raise Refused("verb-argument-twice", {"verb": verb, "name": name})
        if not value:
            raise Refused("verb-argument-empty", {"verb": verb, "name": name})
        given[name] = value
    missing = [name for name in declared if name not in given]
    if missing:
        raise Refused(
            "verb-arguments-missing", {"verb": verb, "names": ", ".join(missing)}
        )
    return given


def _verb(args: Strict, ctx: Context) -> int:
    """``verb <name> [<arg>=<value> ...] [--confirm <server.name>]``: a verb of
    the product, refused before the run when its name, arguments, role or
    confirmation do not hold, or an argument is a secret of the box (DM-86)."""
    if not isinstance(args, VerbArgs):
        raise TypeError("verb takes VerbArgs")
    products = [(stack, m) for stack, m in box_entries(ctx) if isinstance(m, Product)]
    if not products:
        raise Refused("verb-no-product")
    stack, made = products[0]
    declared = made.verbs.get(args.name)
    if declared is None:
        raise Refused("verb-unknown", {"verb": args.name})
    values = _values(args.name, list(declared.args), args.pairs)
    # the registry's mark (DM-198): the product says which of its verbs is
    destroys = VERB.destructive.declared and declared.destructive
    if not destroys and args.confirm is not None:
        raise Refused("verb-confirm-unasked", {"verb": args.name})
    name, confirm = args.name, args.confirm

    def allowed(box: Box) -> None:
        """The role, the confirmation and the box's secrets under the lock
        (DM-24): the copy and the minted files read now."""
        role = _role(ctx, "verb")
        if declared.roles is not None and role not in declared.roles:
            raise Refused("verb-role", {"verb": name, "role": role})
        if destroys:
            _confirmed(ctx, f"verb {name}", confirm)
        known = box_secrets(ctx, read_copy(ctx).passport)
        if known.unread:
            stack, why = known.unread[0]
            raise Refused(
                "secrets-unread", {"verb": "verb", "stack": stack, "why": why}
            )
        for key, value in values.items():
            if value in known.every or value.strip() in known.every:
                raise Refused("verb-secret", {"verb": name, "name": key})

    service = verb_service(made, args.name)
    entry = verb_entry(made, args.name)
    if service is None or entry not in made.stacks:
        raise Refused("verb-no-service", {"verb": args.name, "entry": entry})
    compose = compose_of(ctx, stack, made, entry)
    argv = [*shlex.split(declared.run), *(values[name] for name in declared.args)]
    jobs = {job.service for job in made.stacks[entry].jobs.values()}
    step = ProjectVerb(
        compose,
        verb=args.name,
        service=service,
        argv=argv,
        oneoff=service in jobs,  # a job runs as a one-off container (pass 4b)
        own=entry == made.name,
    )

    def make(session: Session) -> Planned:
        return Planned([StackSteps(made.name, [step], root=True)])

    given: dict[str, Json] = {"name": args.name}
    if values:
        given["args"] = dict[str, Json](values)
    if args.confirm is not None:
        given["confirm"] = args.confirm
    return run_plan_verb(
        ctx, verb="verb", mode="command", make=make, args=given, before=allowed
    )


VERB = Verb(
    "verb",
    VerbArgs,
    _verb,
    positionals=("name",),
    rest="pairs",
    options={"--confirm": ("confirm", "value")},
    group="project",
    destructive=Destructive(declared=True),  # ``destructive`` of its primer.yaml
)


# --- pass 4: logs, start, stop, restart, db connect -----------------------------

LOGS_FOLLOW_S = 24 * 3600
"""``logs -f``: until Ctrl-C, or a day."""
LOGS_TIMEOUT_S = 300


class LogsArgs(Strict):
    stack: Ident
    words: list[str] = []
    """``[<service>] [<field>=<value> ...]``: a first word without ``=`` is the
    service; every other word is a filter."""
    follow: bool = False
    tail: str | None = None


def _filters(pairs: list[str]) -> dict[str, str]:
    """``<field>=<value>`` pairs of ``logs``; refused before the run otherwise."""
    found: dict[str, str] = {}
    for pair in pairs:
        name, sep, value = pair.partition("=")
        if not sep or not name:
            raise Refused("logs-pair", {"pair": pair})
        found[name] = value
    return found


def matches(line: str, filters: dict[str, str]) -> bool:
    """A line of a JSON log whose every field named equals its value -- a
    number or a boolean compared by its JSON text (``status=500``, ``ok=true``);
    without filters every line."""
    if not filters:
        return True
    try:
        record = json.loads(line)
    except ValueError:
        return False
    if not isinstance(record, dict):
        return False
    for name, value in filters.items():
        if name not in record:
            return False
        seen = record[name]
        text = seen if isinstance(seen, str) else json.dumps(seen)
        if text != value:
            return False
    return True


def _entry(ctx: Context, entry: str) -> ComposeStack:
    for stack, made in box_entries(ctx):
        if entry in made.stacks:
            return compose_of(ctx, stack, made, entry)
    raise Refused("no-entry", {"verb": "logs", "entry": entry})


STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\S+) (.*)$", re.S)
"""``compose logs --timestamps``: an RFC 3339 time, a space, the line."""


def _stamped(line: str) -> tuple[str, str]:
    """The stamp and the line without it -- a line with none sorts first."""
    found = STAMP.match(line)
    return (found[1], found[2]) if found else ("", line)


def _logs(args: Strict, ctx: Context) -> int:
    """``logs <entry> [<service>] [-f] [--tail N] [<field>=<value> ...]``: the
    entry's logs through compose, filtered by the fields of each JSON line, the
    box's known secrets cleaned out of what is printed (contract 2 rule 2).
    No verdict and no lock, as ``report``: it reads, and ``-f`` lasts until
    Ctrl-C -- a lock would hold every deploy that long (DM-86)."""
    if not isinstance(args, LogsArgs):
        raise TypeError("logs takes LogsArgs")
    words = list(args.words)
    service = words.pop(0) if words and "=" not in words[0] else None
    filters = _filters(words)
    filters_said = list(words)
    if args.tail is not None and not args.tail.isdigit():
        raise Refused("logs-tail")
    tail = int(args.tail) if args.tail is not None else None
    compose = _entry(ctx, args.stack)
    known = box_secrets(ctx, read_copy(ctx).passport)
    if known.unread:
        stack, why = known.unread[0]
        raise Refused("secrets-unread", {"verb": "logs", "stack": stack, "why": why})
    secrets = Secrets(known.values)
    argv = ["logs", "--no-color", "--no-log-prefix", "--timestamps"]
    if args.follow:
        # KNOWN CEILING (DM-107): with -f, --tail N is N lines of each service.
        # 1. mechanics: compose prints each service's last N, then follows;
        #    the machine cannot tell where the first part ends to cut it to N
        #    in all, as it does without -f (merged by time, the newest N).
        # 2. status: acknowledged by design.
        # 3. task: none -- a test box's owner asked for the last lines of a
        #    box, which is logs without -f.
        # 4. unfreeze when: an operator asks for -f with N lines in all.
        # 5. agreed fix: follow without --tail after the merged last N of a
        #    run without -f, printing only lines past the newest stamp.
        # 6. rejected: buffering -f's first lines for a time -- a guess at
        #    when compose stops replaying, wrong on a slow box.
        argv.append("-f")
    if args.tail is not None:
        argv += ["--tail", str(args.tail)]
    shown = 0
    dropped = 0
    kept: list[tuple[str, str]] = []  # without -f: every service's, by time

    def line(stream: Stream, text: str, cut: bool) -> None:
        nonlocal shown, dropped
        stamp, plain = _stamped(text)  # the stamp off before the filter (DM-107)
        if not matches(plain, filters):
            dropped += 1
            return
        if args.follow:
            shown += 1
            print(secrets.text(plain), file=ctx.out, flush=True)
        else:
            kept.append((stamp, plain))

    try:
        ctx.runner.run(
            compose.argv(*argv, operands=() if service is None else (service,)),
            timeout=LOGS_FOLLOW_S if args.follow else LOGS_TIMEOUT_S,
            on_line=line,
        )
    except (Interrupted, KeyboardInterrupt):  # Ctrl-C ends -f: as it is meant to
        pass  # (DM-92: under the command's interrupt the runner raises Interrupted)
    except RunnerError as error:
        raise Refused("logs-failed", {"error": str(error)}) from None
    if not args.follow:
        # --tail N is N lines in all, the newest by their stamps (DM-107):
        # compose gives N of each service
        ordered = [plain for _, plain in sorted(kept, key=lambda item: item[0])]
        if tail is not None:
            ordered = ordered[-tail:] if tail else []
        for plain in ordered:
            print(secrets.text(plain), file=ctx.out, flush=True)
        shown = len(ordered)
    if filters and not shown:  # none matched: say so, not a count (DM-107)
        print(f"logs: no lines match {' '.join(filters_said)}", file=ctx.err)
    elif filters:
        print(f"logs: {dropped} line(s) not matching", file=ctx.err)
    return 0


def _action(action: str) -> Callable[[Strict, Context], int]:
    def run(args: Strict, ctx: Context) -> int:
        """``start|stop|restart [<entry> [<service>]]``: the services of the
        box's entries in order -- services, then the product, for ``start``
        and ``restart``; the reverse for ``stop`` (DM-86)."""
        if not isinstance(args, ServiceArgs):
            raise TypeError(f"{action} takes ServiceArgs")
        entries = [
            compose_of(ctx, stack, made, entry)
            for stack, made in box_entries(ctx)
            for entry in made.stacks
        ]
        if args.stack is not None:
            entries = [c for c in entries if c.entry == args.stack]
            if not entries:
                raise Refused("no-entry", {"verb": action, "entry": args.stack})
        elif args.service is not None:
            raise Refused("service-without-entry", {"verb": action})
        if action == "stop":
            entries.reverse()
        chosen = [args.service] if args.service is not None else None
        step = SERVICE_ACTIONS[action]

        def make(session: Session) -> Planned:
            stacks = [StackSteps(c.entry, [step(c, chosen)]) for c in entries]
            stacks[-1] = StackSteps(stacks[-1].name, stacks[-1].steps, root=True)
            return Planned(stacks)

        given: dict[str, Json] = {}
        if args.stack is not None:
            given["stack"] = args.stack
        if args.service is not None:
            given["service"] = args.service
        return run_plan_verb(ctx, verb=action, mode="command", make=make, args=given)

    return run


class ServiceArgs(Strict):
    stack: Ident | None = None
    service: Ident | None = None


LOGS = Verb(
    "logs",
    LogsArgs,
    _logs,
    positionals=("stack",),
    rest="words",
    options={"-f": ("follow", "flag"), "--tail": ("tail", "value")},
    verdict=False,  # it reads, as report: no verdict, no lock (DM-86)
    group="logs",
)
START = Verb(
    "start",
    ServiceArgs,
    _action("start"),
    positionals=("stack", "service"),
    group="server",
)
STOP = Verb(
    "stop",
    ServiceArgs,
    _action("stop"),
    positionals=("stack", "service"),
    group="server",
)
RESTART = Verb(
    "restart",
    ServiceArgs,
    _action("restart"),
    positionals=("stack", "service"),
    group="server",
)


READ_ONLY = "PGOPTIONS=-c default_transaction_read_only=on"
"""The session of ``db connect`` reads: every transaction read-only."""


def _connect(args: DbArgs, ctx: Context, compose: ComposeStack) -> int:
    """``db connect <entry> [--confirm <server.name>]``: ``psql`` in the
    database's container on this terminal, every transaction read-only, its
    log -- queries and their results -- kept on the box in
    ``/opt/pridem/connect/<time>-<entry>.log`` (0600), ``gc`` removing it after
    ``CONNECT_KEEP_DAYS``. On ``prod`` the server is named: the session shows
    people's data. No verdict and no lock, as ``logs``: a session lasts as long
    as its person wants (DM-86).

    KNOWN CEILING (DM-86, read-only):
    1. mechanics: ``default_transaction_read_only`` is the session's own
       setting -- ``SET default_transaction_read_only = off`` takes it off; it
       guards against a mistake, not against intent (a person at the box is
       root of it anyway); and the log holds the results of the queries -- on
       ``prod``, people's data, for ``CONNECT_KEEP_DAYS``;
    2. status: acknowledged by design;
    3. task: none -- a read-only role is the product's to give (protocol);
    4. trigger: a product declares a read-only role of its database;
    5. agreed form of the fix: connect as that role (``pg_read_all_data``);
    6. rejected: the machine making a role -- a write into the product's
       cluster, outside every migration."""
    if args.dump is not None:
        raise Refused("entry-and-confirm-alone", {"verb": "db connect"})
    passport = read_copy(ctx).passport
    if passport is None:
        raise Refused("no-passport-role", {"verb": "db connect"})
    if passport.server.role == "prod":
        _confirmed(ctx, "db connect on prod", args.confirm)
    elif args.confirm is not None:
        raise Refused("connect-confirm-unasked")
    runner = ctx.runner
    if not isinstance(runner, Interactive):
        raise Refused("connect-no-terminal")
    app = compose.app_service or ""

    def lines_of(argv: list[str]) -> list[str]:
        got: list[str] = []
        runner.run(
            argv,
            timeout=LOGS_TIMEOUT_S,
            on_line=lambda s, line, c: got.append(line) if s is Stream.STDOUT else None,
        )
        return got

    try:
        document = json.loads(
            "".join(lines_of(compose.product_argv("config", "--format", "json")))
        )
        found = database(document, app)
        if not "".join(
            lines_of(
                compose.argv(
                    "ps", "--status", "running", "-q", operands=(found.service,)
                )
            )
        ).strip():
            raise Refused("connect-database-down", {"service": found.service})
    except (RunnerError, ValueError, StepFailed) as error:
        raise Refused("connect-database-unknown", {"error": str(error)}) from None
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    # a path inside the database's container, not on the box
    inside = f"/tmp/pridem-connect-{stamp}.log"  # noqa: S108
    home = ctx.root / CONNECT_DIR
    home.mkdir(exist_ok=True, mode=0o700)
    home.chmod(0o700)
    kept = home / f"{stamp}-{compose.entry}.log"
    tty = [] if sys.stdin.isatty() else ["-T"]  # no terminal: stdin is a file
    session = compose.argv(
        "exec", *tty, "-e", READ_ONLY,
        operands=(
            found.service, "psql", "-U", found.user, "-d", found.live, "-L", inside,
        ),
    )  # fmt: skip
    code = runner.interactive(session)
    remove = compose.argv("exec", "-T", operands=(found.service, "rm", "-f", inside))
    try:
        lines_of(compose.argv("cp", operands=(f"{found.service}:{inside}", str(kept))))
        # only a regular file, by one descriptor, no link followed (DM-186, S5)
        if own_copy(kept) is None:
            raise OSError("the log came out of the container as no regular file")
    except (RunnerError, OSError) as error:
        print(f"db connect: the session's log was not kept ({error})", file=ctx.err)
        # the log -- what the person read of the database -- never stays in the
        # container, kept or not (DM-190, E15)
        try:
            lines_of(remove)
        except RunnerError as gone:
            print(f"db connect: the log in the container stays ({gone})", file=ctx.err)
        return 1
    try:
        lines_of(remove)
    except RunnerError as error:
        print(f"db connect: the log in the container stays ({error})", file=ctx.err)
        return 1
    print(f"db connect: psql ended with {code}; its log: {kept}", file=ctx.err)
    return 0 if code == 0 else 1
