"""The steps of the data verbs (DM-86, TZ 9.1, 12): ``db_dump``, and for
``db restore`` -- ``stop_for_restore``, ``db_restore``, ``db_swap``,
``db_migrate``, ``restored``, ``start_restored``.

The database of an entry is the one ``DATABASE_URL`` of its app names in
``config`` (``steps/tests.py``: its host is the compose service, its user and
name are the live database's): the stack of the blank (TZ 2), Postgres.

``db_dump`` dumps it with ``pg_dump -Fc`` inside the database's container,
takes the file out with ``compose cp`` -- a dump is binary, and the runner
decodes and cuts lines -- and removes it from the container. The file goes to
``/opt/pridem/backups/<run_id>/<entry>.dump`` (0600, the directory 0700):
under ``/opt/pridem``, which ``destroy`` and ``reinstall`` leave, not under
``/opt/<stack>``, which they remove -- the move of a box (DM-87) stands on it.
The file ``compose cp`` brings out is taken only as a regular file, by one
descriptor opened without following a link (``own_copy``: ``docker cp`` brings a
link out as a link -- DM-186, S5). It is written under ``<entry>.dump.partial``
and named only once its table of contents is read back -- an empty database
dumps to no entry, and that is a dump too (B13); the manifest ``<entry>.json``
-- ``stack, entry, release, commit, alembic_head, bytes, sha256, toc`` (TZ 12)
-- is
written last: a dump without a manifest is no dump. An ``alembic current``
that fails after the dump was read leaves the dump and a manifest without
``alembic_head``, said as ``head-unread`` (DM-186, E11). ``verify`` reads the
file and the manifest back: the same sha256 and size.

A dump that fails leaves nothing behind (R2-E15): the file in the
container goes in ``finally``, red or green, and so does the ``.partial`` on
the box; a removal that fails is a line of the journal, never the step's cause
and never silent (``clean_inside``).

``db restore`` dumps no live database first (package 21.12, the owner's law:
a loss of data is better than a safety copy -- DM-94's insurance is gone). It
stops every service of the entry but the database
-- running or restarting (``stop_for_restore``, ``alive``: DM-186, B15) --
restores into a new database beside the live one, ``pridem_restore_new``, in
one transaction, and reads its revision back against the manifest
(``db_restore``: a red step drops the new one, the live one untouched -- no
point of no return). ``db_swap`` is the point of no return: no session in the
live database (``database-busy`` before it), one transaction renames the live
one ``pridem_restore_old`` and the new one the live name, the old one is
dropped (``restore-old-left`` when it stays) -- the database is the dump,
not the dump over what newer migrations made (DM-186, S9). Past it, the
database to its release: ``db_migrate``, then the product's command after a
restore (``restored``, DM-352), each when the entry declares it; then
``start_restored`` starts again what was stopped. A red step before ``db_swap`` acted --
``start_stopped`` of ``finally`` starts them; once it acted, they stay stopped
(the KNOWN CEILING of ``StartStopped``, ``steps/migrate.py``).

A DATABASE IS ITS DUMP, NEVER ITS VOLUME (DM-405, the owner's word 25.12).
Of an entry of ``persistent: true`` a backup holds the dump of its database
and an archive of every named volume but those of the database's service
(``database_volumes``): the files of a running Postgres are no copy of it, and
a cluster brought back opens with the password it was made with, not the one
the new box minted. A backup made before that holds such an archive all the
same: it is read against the manifest with the rest, then left where it is --
``volume_restore`` and ``volume_replace`` name it in their fact. A backup with
the archive and no dump is red in ``restore_scope``, before any volume or
database of the box is put back.

A BACKUP HOLDS EVERY VOLUME ITS COMPOSE DECLARES (DM-423, the owner's word
26.12). What the top-level ``volumes`` of an entry's ``config`` names -- the
volumes its services mount -- is archived, or is its database's; one that is
not on the box is ``volumes-missing``: red, no manifest, the backups before it
as they were. Asked twice: of every persistent entry before the first dump
(``backup_volumes``), and by ``volume_dump`` of the list it archives by, which
is another answer of docker. A volume of that name without compose's label is
the entry's all the same -- the machine lets a volume have no name but
``<project>_<key>`` (``steps/compose.py``) -- and is archived. A volume of the
project that ``config`` no longer names is archived too and is never missing.

A role of the database is the cluster's and is in no dump, a right given to
one is not restored (``--no-privileges``): the product's ``migrate`` brings
them. So the migration runs after every restore, at the code's head too --
``migrate`` of ``install --restore``, ``db_migrate`` of ``restore`` and ``db
restore`` -- and its fact says why (``AFTER_RESTORE``).

KNOWN CEILING (DM-86, the keeping of dumps):
1. mechanics: ``/opt/pridem/backups/`` grows by a directory per ``backup`` and
   ``db dump``; nothing removes them -- not ``gc``, not ``destroy``;
2. status: acknowledged by design;
3. task: none -- the store of backups is phase 5 (TZ 12), no card yet;
4. trigger: phase 5 begins (the object store), or a box's disk is short by
   ``backups/`` (``gc``'s measure of the box names its size);
5. agreed form of the fix: a policy of the passport for keeping and the
   object store, by TZ 12;
6. rejected: ``gc`` removing old dumps by count -- the dump a move needs could
   be the one removed.
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import ClassVar, Literal, Protocol

from pridem.backup import (
    VOLUMES,
    BackupDamaged,
    DatabaseFile,
    VolumeFile,
    dump_file,
    made_by_backup,
    read_given,
    record,
    seal,
    volume_file,
)
from pridem.backup import problems as backup_problems
from pridem.backup import read_manifest as read_backup
from pridem.events import Code, Json, strings
from pridem.runner import TAIL_LINES, CommandFailed, RunnerError, Stream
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
    refuse,
)
from pridem.steps.compose import (
    ComposeStack,
    config,
    current,
    heads,
    mount_flag,
    out,
)
from pridem.steps.edge import NGINX_IMAGE
from pridem.steps.migrate import (
    AFTER_RESTORE,
    ALEMBIC,
    ALEMBIC_UNREAD,
    ALL_MODES,
    IMAGE_CODES,
    MIGRATE_VERB_CODES,
    Acting,
    Migrate,
    Stopped,
    alive,
    running,
    unknown_head,
)
from pridem.steps.tests import Database, database

COMMAND: frozenset[Mode] = frozenset({"command"})
RESTORING: frozenset[Mode] = frozenset({"command", "install"})
"""The modes of the steps of a restore: ``db restore`` and ``install
--restore`` (DM-87)."""
BACKUPS = "backups"


class Wiping(Acting, Protocol):
    """A step that writes over the entry's database: ``db_restore``,
    ``db_reset`` -- what ``stop_for_restore`` stops for, after its ``check``:
    a refusal of the step stops nothing (DM-86, pass 2)."""

    compose: ComposeStack

    def check(self, ctx: StepContext) -> CheckResult: ...


RESET_CODES: dict[str, str] = {
    "reset": "drop and make again the database of {entry}",
    "alembic-heads": MIGRATE_VERB_CODES["alembic-heads"],
    "no-migrate": "{stack} has no migrate to bring the schema back",
    "database-name": "the database name {name} of {stack} is not a plain name",
    "not-reset": "the database of {stack} is the same one after the reset",
    "head-mismatch": "the database of {stack} is at {current}, the release at {head}",
}


def backups_dir(box_root: Path, run_id: str) -> Path:
    """``/opt/pridem/backups/<run_id>``."""
    return box_root / BACKUPS / run_id


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _app_of(compose: ComposeStack) -> str:
    if compose.app_service is None:
        raise StepFailed("no-app", {"stack": compose.entry})
    return compose.app_service


def _found(
    ctx: StepContext, compose: ComposeStack
) -> tuple[Database, str, dict[str, Json]]:
    """The entry's database, the image of its service and ``config``."""
    _app_of(compose)  # with no app the compose is not read
    return _found_in(config(ctx, compose), compose)


def _found_in(
    document: dict[str, Json], compose: ComposeStack
) -> tuple[Database, str, dict[str, Json]]:
    """``_found`` in a ``config`` read already."""
    found = database(document, _app_of(compose))
    services = document.get("services")
    body = services.get(found.service) if isinstance(services, dict) else None
    image = body.get("image") if isinstance(body, dict) else None
    if not isinstance(image, str) or not image:
        raise StepFailed("no-database-image", {"service": found.service})
    return found, image, document


NO_DATABASE: dict[str, Json] = {"database": "none"}
"""The check data of a step of ``install --restore`` on an entry whose app
names no ``DATABASE_URL``: nothing to restore there (DM-87, the gate's Р4)."""


def _database_of(
    ctx: StepContext, compose: ComposeStack
) -> tuple[Database, str, dict[str, Json]] | None:
    """``_found``, and ``None`` for an entry with no app or whose app names no
    ``DATABASE_URL`` -- what the machine counts as a database is that, not
    ``migrate`` (FIX 2 of DM-87 A: a service of the blank migrates with no
    ``DATABASE_URL``)."""
    return _if_any(lambda: _found(ctx, compose))


def _if_any(
    read: Callable[[], tuple[Database, str, dict[str, Json]]],
) -> tuple[Database, str, dict[str, Json]] | None:
    try:
        return read()
    except StepFailed as failed:
        if failed.reason.code in ("no-app", "no-database-url"):
            return None
        raise


def _named_volumes(document: dict[str, Json], service: str) -> list[str]:
    """The named volumes ``service`` mounts, by the names docker has -- the
    top-level ``volumes`` of ``config`` gives each: ``name:`` as written, else
    ``<project>_<key>``."""
    services, top = document.get("services"), document.get("volumes")
    body = services.get(service) if isinstance(services, dict) else None
    mounts = body.get("volumes") if isinstance(body, dict) else None
    found: set[str] = set()
    for mount in mounts if isinstance(mounts, list) else []:
        if not isinstance(mount, dict) or mount.get("type") != "volume":
            continue
        made = top.get(str(mount.get("source"))) if isinstance(top, dict) else None
        if isinstance(made, dict):  # an anonymous one has no source
            found.add(str(made["name"]))
    return sorted(found)


def database_volumes(ctx: StepContext, compose: ComposeStack) -> list[str] | None:
    """The named volumes of the entry's database -- of the service
    ``DATABASE_URL`` of its app names (DM-405); ``None`` -- the entry has no
    database."""
    known = _database_of(ctx, compose)
    return None if known is None else _named_volumes(known[2], known[0].service)


def _declared(
    ctx: StepContext, compose: ComposeStack
) -> tuple[list[str], list[str] | None]:
    """The volumes the entry's compose declares, by the names docker has, and
    those of its database (``database_volumes``) -- of one ``config``, read for
    an entry with no app too (DM-423). ``config`` names a volume a service
    mounts, and no other: not an anonymous one, not one of a service whose
    profile is off, not one nobody mounts (measured, compose v5.8.1)."""
    document = config(ctx, compose)
    top = document.get("volumes")
    named = sorted(
        str(body["name"])
        for body in (top.values() if isinstance(top, dict) else ())
        if isinstance(body, dict)
    )
    known = _if_any(lambda: _found_in(document, compose))
    return named, None if known is None else _named_volumes(document, known[0].service)


def _held(
    ctx: StepContext,
    compose: ComposeStack,
    named: Sequence[str],
    of_database: Sequence[str] | None,
) -> tuple[list[str], list[str]]:
    """The volumes of the entry on the box, and those ``named`` that are not
    there, its database's aside (DM-423). A name the project's label did not
    give is looked for among every volume of the box: one made without
    compose's label holds the files all the same."""
    every = _volumes(ctx, compose)
    wanted = [name for name in named if name not in (of_database or ())]
    if set(wanted) <= set(every):
        return every, []
    _, lines = out(ctx, ["docker", "volume", "ls", "-q"], timeout=ctx.limits.command)
    there = {line.strip() for line in lines}
    every = sorted({*every, *(name for name in wanted if name in there)})
    return every, [name for name in wanted if name not in every]


VOLUMES_MISSING: dict[str, str] = {
    "volumes-missing": "volumes the compose declares are not on the server: "
    "{volumes}; there is no backup without them",
}


def _of_entry(compose: ComposeStack, volumes: Sequence[str]) -> list[str]:
    return [f"{compose.entry}: {name}" for name in volumes]


class BackupVolumes(Step):
    """The first step of ``backup`` (DM-423): every volume the compose of each
    entry of ``persistent: true`` declares is on the box, its database's aside
    -- before the first dump, so that a red one leaves nothing in
    ``backups/``, and of every entry at once: the reason names each volume
    with its entry. No check of the passport turns it off."""

    name = "backup_volumes"
    title = "Find every volume to archive"
    said = "{volumes}"
    order = 1
    modes = COMMAND
    codes: ClassVar[dict[str, str]] = {**VOLUMES_MISSING}

    def __init__(self, entries: Sequence[ComposeStack]) -> None:
        self.entries = tuple(entries)

    def check(self, ctx: StepContext) -> CheckResult:
        found: list[str] = []
        missing: list[str] = []
        for compose in self.entries:
            named, of_database = _declared(ctx, compose)
            every, lost = _held(ctx, compose, named, of_database)
            own = [name for name in every if name not in (of_database or ())]
            found += _of_entry(compose, own)
            missing += _of_entry(compose, lost)
        if missing:
            raise StepFailed("volumes-missing", {"volumes": list[Json](missing)})
        return CheckResult(False, None, {"volumes": list[Json](found)})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("backup_volumes never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"volumes": check.data["volumes"]})


def _head(ctx: StepContext, compose: ComposeStack) -> str | None:
    """``alembic current --verbose`` of an entry that migrates, in alembic's
    own form (DM-186, B16); ``None`` -- it does not migrate, or the database
    has no one revision. An answer that is not alembic's -- ``alembic-unread``."""
    stage = compose.stack.stacks[compose.entry]
    if stage.migrate is None or compose.app_service is None:
        return None
    _, lines = out(
        ctx,
        compose.argv(
            "run",
            "--rm",
            operands=(compose.app_service, *ALEMBIC, "current", "--verbose"),
        ),
        timeout=ctx.limits.command,
    )
    heads = current(lines)
    if heads is None:
        raise StepFailed("alembic-unread", {"stack": compose.entry})
    return heads[0] if len(heads) == 1 else None


def own_copy(path: Path) -> tuple[int, str] | None:
    """A file ``compose cp`` took out of a container, made the box's: opened
    with ``O_NOFOLLOW`` -- a link is never followed -- and only a regular file
    is taken, ``0600`` by its descriptor (``fchmod``), its size and sha256 read
    from that same descriptor: nothing can be put in its place between the
    look and the change (DM-186, S5; ``docker cp`` brings a link out as a link,
    measured). Anything else -- a link out of the container or into it, a
    directory, a device -- is removed without following it and is ``None``:
    nothing on the box but the entry itself is touched."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:  # ELOOP: a link; or nothing there
        _remove_entry(path)
        return None
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            _remove_entry(path)
            return None
        os.fchmod(fd, 0o600)
        digest = hashlib.sha256()
        with os.fdopen(os.dup(fd), "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        return found.st_size, digest.hexdigest()
    finally:
        os.close(fd)


def _remove_entry(path: Path) -> None:
    """The entry itself, whatever it is, never what it points to."""
    try:
        if stat.S_ISDIR(os.lstat(path).st_mode):
            shutil.rmtree(path)  # it reads no link inside as a directory
        else:
            path.unlink()
    except FileNotFoundError:
        pass


def _toc(ctx: StepContext, path: Path, image: str) -> int:
    """Entries of the dump's table of contents, by ``pg_restore --list`` of the
    database's image in a throwaway container -- no network, no capability, no
    pull; the file mounted read-only."""
    _, lines = out(
        ctx,
        [
            "docker",
            "run",
            "--rm",
            *NO_NETWORK,
            *THROWAWAY,
            *NO_PULL,
            *mount_flag(path, "/primer/db.dump"),  # a run_id holds colons
            "--",  # the image is an operand, never an option (DM-93)
            image,
            "pg_restore",
            "--list",
            "/primer/db.dump",
        ],
        timeout=ctx.limits.command,
    )
    return sum(1 for line in lines if line.strip() and not line.startswith(";"))


def manifest_of_dump(path: Path) -> dict[str, Json] | None:
    """What the backup's ``manifest.json`` says of the dump at ``path`` (the
    backup is its directory, DM-228); ``None`` -- no manifest there, or none
    that names the file: a dump of another hand (DM-87)."""
    try:
        manifest = read_backup(path.parent)
    except BackupDamaged:
        return None
    for item in manifest.databases:
        if item.file == path.name:
            return item.model_dump(mode="json")
    return None


def clean_inside(
    ctx: StepContext, compose: ComposeStack, service: str, inside: str
) -> None:
    """``rm -f`` of the machine's file in the database's container (R2-E15):
    it never hides the step's own cause -- any exit, any failure of the
    command, is no exception here -- and it is never silent: a file left is a
    line of the run's journal, with the path and why (par0 10, as the
    worktree of ``types``, DM-63 FIX)."""
    argv = compose.argv("exec", "-T", operands=(service, "rm", "-f", inside))
    try:
        code, _ = out(ctx, argv, expect=tuple(range(256)), timeout=ctx.limits.command)
    except RunnerError as error:
        why = type(error).__name__
    else:
        if code == 0:
            return
        why = f"rm exited {code}"
    ctx.on_line(Stream.STDERR, f"pridem: {inside} left in {service}: {why}", False)


def _clean_partial(ctx: StepContext, partial: Path) -> None:
    """The ``.partial`` of a dump that failed, removed; a failure to, said."""
    try:
        partial.unlink(missing_ok=True)
    except OSError as error:
        why = type(error).__name__
        ctx.on_line(Stream.STDERR, f"pridem: {partial} left: {why}", False)


class DbDump(Step):
    """The database of one entry, dumped to ``<directory>/db-<entry>.dump``
    and recorded for the backup's ``manifest.json`` (DM-228); ``sealed`` --
    the dump is a backup of its own (``db dump``, ``dump_before_migrate``):
    its manifest is written right after it."""

    name = "db_dump"
    title = "Dump the database"
    order = 1
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity"})
    codes: ClassVar[dict[str, str]] = {
        "dump": "dump the database of {entry}",
        "no-app": "{stack} has no app to take the database from",
        "no-database-url": "{service} has no DATABASE_URL to take the database from",
        "test-db-is-live": "the database {live} cannot be told from its test one",
        "no-database-image": "the database service {service} names no image",
        "database-down": "the database {service} of {stack} is not running",
        "container-file": "the file {path} of {stack} came out of its container "
        "as no regular file; nothing on the box was changed",
        "head-unread": "the dump {path} of {stack} is kept; its alembic revision "
        "could not be read",
        "alembic-unread": ALEMBIC_UNREAD,
        "dump-drift": "the dump of {stack} at {path} is not what was written",
    }

    def __init__(
        self,
        compose: ComposeStack,
        *,
        directory: Path,
        run_id: str,
        sealed: Callable[[], dict[str, Json]] | None = None,
    ) -> None:
        self.compose = compose
        self.directory = directory
        self.run_id = run_id
        self.sealed = sealed
        """The head of the manifest when the dump is a backup of its own."""
        self.item: DatabaseFile | None = None
        self.head_unread = False
        """``alembic current`` failed after the dump was read: the dump and its
        manifest stay, without ``alembic_head`` (DM-186, E11)."""

    @property
    def path(self) -> Path:
        return self.directory / dump_file(self.compose.entry)

    def check(self, ctx: StepContext) -> CheckResult:
        found, image, _ = _found(ctx, self.compose)
        if not running(ctx, self.compose, [found.service]):
            raise StepFailed(
                "database-down", {"stack": self.compose.entry, "service": found.service}
            )
        data: dict[str, Json] = {
            "service": found.service,
            "user": found.user,
            "live": found.live,
            "image": image,
        }
        params: dict[str, Json] = {"entry": self.compose.entry}
        return CheckResult(True, local_code("dump", params), data)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        service, user, live, image = (
            str(check.data[k]) for k in ("service", "user", "live", "image")
        )
        # a path inside the database's container, not on the box
        inside = f"/tmp/pridem-{self.run_id}-{self.compose.entry}.dump"  # noqa: S108
        partial = self.directory / f"{dump_file(self.compose.entry)}.partial"
        for place in (self.directory.parent, self.directory):
            place.mkdir(exist_ok=True, mode=0o700)
            place.chmod(0o700)
        exec_ = ("exec", "-T")  # the service among the operands, after --
        named = False
        try:
            try:
                out(
                    ctx,
                    self.compose.argv(
                        *exec_,
                        operands=(
                            service, "pg_dump", "-U", user, "-Fc", "-f", inside, live,
                        ),
                    ),
                    timeout=ctx.limits.dump,
                )  # fmt: skip
                out(
                    ctx,
                    self.compose.argv(
                        "cp", operands=(f"{service}:{inside}", str(partial))
                    ),
                    timeout=ctx.limits.dump,
                )
            finally:  # the file in the container goes, the dump red or green
                clean_inside(ctx, self.compose, service, inside)
            owned = own_copy(partial)  # S5: no link, no chmod through one
            if owned is None:
                params: dict[str, Json] = {
                    "stack": self.compose.entry,
                    "path": str(partial),
                }
                raise StepFailed("container-file", params)
            size, digest = owned
            # an empty database dumps to no entry: a dump all the same (B13); a
            # file pg_restore cannot read is red in _toc
            toc = _toc(ctx, partial, image)
            try:
                head = _head(ctx, self.compose)
            except (StepFailed, RunnerError):  # the dump is kept all the same (E11)
                head, self.head_unread = None, True
            fields: dict[str, Json] = {
                "entry": self.compose.entry,
                "stack": self.compose.stack.name,
                "file": dump_file(self.compose.entry),
                "bytes": size,
                "sha256": digest,
                "toc": toc,
                "release": self.compose.ref,
                "commit": release_commit(ctx, self.compose),  # a service's: no tag
            }
            if head is not None:  # absent, never null: not read (E11)
                fields["alembic_head"] = head
            item = DatabaseFile.model_validate(fields)
            partial.replace(self.path)
            named = True
            record(self.directory, item)
            self.item = item
            if self.sealed is not None:
                seal(self.directory, self.sealed())
        finally:  # a dump that failed leaves no .partial (R2-E15)
            if not named:
                _clean_partial(ctx, partial)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        item = self.item
        path = str(self.path)
        if item is None or not self.path.is_file():
            raise StepFailed("dump-drift", {"stack": self.compose.entry, "path": path})
        size, digest = self.path.stat().st_size, sha256_of(self.path)
        if item.sha256 != digest:  # the same digest, the same size
            drift: dict[str, Json] = {"stack": self.compose.entry, "path": path}
            refuse(ctx, "backup_integrity", "dump-drift", drift)
        fact: dict[str, Json] = {
            "stack": self.compose.entry,
            "path": path,
            "bytes": size,
            "sha256": digest,
            "toc": item.toc,
        }
        if item.alembic_head is not None:
            fact["alembic_head"] = item.alembic_head
        if self.head_unread:  # kept, said (E11)
            return Verified(fact, incomplete=Code("head-unread", {
                "stack": self.compose.entry, "path": path,
            }))  # fmt: skip
        return Verified(fact)


MIGRATE_BACKUPS = "migrate"
"""``backups/migrate/<run_id>/``: the dumps ``dump_before_migrate`` takes --
apart from the dumps people asked for (``backup``, ``db dump``), which the
machine never removes (DM-87)."""
MIGRATE_KEPT = 3
"""The runs of ``backups/migrate/`` kept: the newest three, the others removed
after a green dump -- every deploy that migrates dumps, and the disk of a box
is not endless (DM-207); more is the operator's ``backup``."""


class DumpBeforeMigrate(Step):
    """The database of an entry dumped right before its ``migrate`` acts
    (protocol 6.3--6.4, DM-87): after ``stop_for_migrate``, so the dump holds
    every write; only when ``migrate`` will act (its one ``check`` of the run)
    and the database has a revision -- a first install, an empty database, a
    database at the head are not dumped; an entry whose app names no
    ``DATABASE_URL`` has no database. ``db_dump`` itself does the dump, into
    ``backups/migrate/<run_id>/``; a red dump is before the point of no
    return -- ``finally`` starts what was stopped. After a green dump the
    oldest runs of ``backups/migrate/`` beyond ``MIGRATE_KEPT`` are removed --
    only there."""

    name = "dump_before_migrate"
    title = "Dump the database before its migration"
    order = 12
    modes = ALL_MODES
    codes: ClassVar[dict[str, str]] = {
        **DbDump.codes,
        **IMAGE_CODES,
        **MIGRATE_VERB_CODES,
        "dump": "dump the database of {entry} before its migration",
    }

    def __init__(
        self,
        migrate: Migrate,
        compose: ComposeStack,
        *,
        box_root: Path,
        run_id: str,
        sealed: Callable[[], dict[str, Json]],
    ) -> None:
        self.migrate = migrate
        self.compose = compose
        self.home = box_root / BACKUPS / MIGRATE_BACKUPS
        self.dump = DbDump(
            compose, directory=self.home / run_id, run_id=run_id, sealed=sealed
        )
        self.dropped: list[str] = []

    def check(self, ctx: StepContext) -> CheckResult:
        migrating = self.migrate.check(ctx)  # read once a run (DM-186, B14)
        if not migrating.needed:
            return CheckResult(False, None, {"why": "no migration"})
        if "why" in migrating.data:  # at the head, just restored: its dump is there
            return CheckResult(False, None, {"why": AFTER_RESTORE})
        if self.migrate.live is None and not self.migrate.had_data:
            return CheckResult(False, None, {"why": "no revision"})
        try:
            dumping = self.dump.check(ctx)
        except StepFailed as failed:  # no DATABASE_URL: no database to dump
            if failed.reason.code != "no-database-url":
                raise
            return CheckResult(False, None, {"why": "no database"})
        would: dict[str, Json] = {"entry": self.compose.entry}
        return CheckResult(True, local_code("dump", would), dumping.data)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        # backups/ and backups/migrate/ may not be there yet: a box that never
        # took a backup has neither (FIX of DM-87 B: db_dump makes only the
        # run's directory and its parent)
        for place in (self.home.parent, self.home):
            place.mkdir(exist_ok=True, mode=0o700)
            place.chmod(0o700)
        self.dump.act(ctx, check)
        # the dump is named and its manifest written: the oldest runs beyond
        # MIGRATE_KEPT go -- here, so that verify only reads (FIX 2)
        runs = sorted(p for p in self.home.iterdir() if p.is_dir())
        for old in runs[:-MIGRATE_KEPT]:
            shutil.rmtree(old)
            self.dropped.append(old.name)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if not check.needed:
            return Verified(
                {"stack": self.compose.entry, "dumped": False, **check.data}
            )
        verified = self.dump.verify(ctx, check)
        fact: dict[str, Json] = {
            **verified.fact,
            "dumped": True,
            "dropped": list[Json](self.dropped),
        }
        return Verified(fact, incomplete=verified.incomplete)


_THROWAWAY = ("docker", "run", "--rm", *NO_NETWORK)
"""The container that archives and unpacks volumes, on ``NGINX_IMAGE``: an
image of a registry, pinned by its digest, so it may be pulled (DM-414) -- on a
clean server ``install --restore`` comes to it before ``nginx`` does. With the
image on the box no registry is asked. ``NO_PULL`` stays where the image is one
of the box alone: built by the machine, or that of the running database."""


def _volumes(ctx: StepContext, compose: ComposeStack) -> list[str]:
    """The named volumes of an entry's compose project, by compose's label."""
    _, lines = out(
        ctx,
        ["docker", "volume", "ls", "-q", "--filter",
         f"label=com.docker.compose.project={compose.project}"],
        timeout=ctx.limits.command,
    )  # fmt: skip
    return sorted(line.strip() for line in lines if line.strip())


def _has_tar(ctx: StepContext) -> bool:
    """``tar`` in the machine's ``NGINX_IMAGE`` (busybox, measured on stand
    #191) -- the one image every box comes to have, whatever a stack is made
    of. Its first container of the step: an image that is not there and cannot
    be pulled is red here, before any volume is touched (DM-414)."""
    code, _ = out(
        ctx,
        [*_THROWAWAY, "--entrypoint", "sh", NGINX_IMAGE, "-c", "command -v tar"],
        expect=(0, 1, 127),
        timeout=ctx.limits.command,
    )
    return code == 0


def _holding(ctx: StepContext, compose: ComposeStack, volumes: list[str]) -> list[str]:
    """Those of ``volumes`` that are on the box already with something in them
    -- the check ``volume_empty`` -- read before ``compose create``: after it
    docker has copied into a volume, a new one or an empty one, what the image
    has at the mount (measured, DM-414), and nothing tells that from the files
    of people. Every volume of the box is asked by its name, not by a
    label: compose takes one of that name without its labels too."""
    _, lines = out(ctx, ["docker", "volume", "ls", "-q"], timeout=ctx.limits.command)
    there = {line.strip() for line in lines}
    holding: list[str] = []
    for volume in volumes:
        if volume not in there:
            continue
        # an ``ls`` that fails is red (1), never an empty volume
        code, _ = out(
            ctx,
            [*_THROWAWAY,
             "--mount", f"type=volume,source={volume},target=/from,readonly",
             "--entrypoint", "sh", NGINX_IMAGE,
             "-c", 'found="$(ls -A /from)" || exit 1; [ -z "$found" ] || exit 3'],
            expect=(0, 3),
            timeout=ctx.limits.command,
        )  # fmt: skip
        if code == 3:
            params: dict[str, Json] = {"stack": compose.entry, "volume": volume}
            refuse(ctx, "volume_empty", "volume-not-empty", params)
            holding.append(volume)  # off: unpacked over what is there
    return holding


_EMPTY = "find /to -mindepth 1 -delete && "
_UNPACK = 'tar -xf "/from/$1.tar" -C /to && find /to -type f | wc -l'
"""An archive into its volume, the files counted; ``_EMPTY`` before it --
nothing in the volume but the archive."""


def _count(lines: list[str]) -> int:
    found = [line.strip() for line in lines if line.strip().isdigit()]
    return int(found[-1]) if found else -1


class VolumeDump(Step):
    """``backup`` of an entry of ``persistent: true`` (DM-87 C): every named
    volume of its compose project but its database's (DM-405: the dump is the
    database; the fact names them, ``database_volumes``) archived -- ``tar`` in
    a throwaway container of ``NGINX_IMAGE``, the volume read only, the box's
    directory of the run written -- into ``volumes/<volume>.tar`` (DM-228: the
    owner's layout, no gzip), the file taken by ``own_copy`` (a regular file
    only, by one descriptor), its size, sha256 and the number of its files
    recorded for the backup's ``manifest.json``. The files of people are in the
    backup, not only the databases. ``dumped`` -- the plan dumps the entry's
    database; one that ``config`` names and the plan does not dump is
    ``no-dump``: a backup without the database is never green. A volume the
    compose declares and docker does not list is ``volumes-missing`` (DM-423):
    this list is not the one ``backup_volumes`` read."""

    name = "volume_dump"
    title = "Archive the persistent volumes"
    order = 2
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity"})
    codes: ClassVar[dict[str, str]] = {
        **VOLUMES_MISSING,
        "archive": "archive the volumes {volumes} of {entry}",
        "no-tar": "the machine's image has no tar to archive the volumes of {stack}",
        "container-file": "the archive {path} of {stack} came out of its container "
        "as no regular file; nothing on the box was changed",
        "no-dump": "the backup has no dump of the database of {stack}: its volume "
        "is no copy of it and is not archived",
    }

    def __init__(
        self, compose: ComposeStack, *, directory: Path, dumped: bool = False
    ) -> None:
        self.compose = compose
        self.directory = directory
        self.dumped = dumped
        self.archived: list[VolumeFile] = []

    def check(self, ctx: StepContext) -> CheckResult:
        named, of_database = _declared(ctx, self.compose)
        if of_database is not None and not self.dumped:
            raise StepFailed("no-dump", {"stack": self.compose.entry})
        every, lost = _held(ctx, self.compose, named, of_database)
        if lost:
            missing = list[Json](_of_entry(self.compose, lost))
            raise StepFailed("volumes-missing", {"volumes": missing})
        volumes = [name for name in every if name not in (of_database or [])]
        left = [name for name in every if name not in volumes]
        data: dict[str, Json] = {"volumes": list[Json](volumes), **_left_out(left)}
        if not volumes:
            return CheckResult(False, None, data)
        if not _has_tar(ctx):
            raise StepFailed("no-tar", {"stack": self.compose.entry})
        would: dict[str, Json] = {
            "entry": self.compose.entry,
            "volumes": list[Json](volumes),
        }
        return CheckResult(True, local_code("archive", would), data)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        into = self.directory / VOLUMES
        into.mkdir(exist_ok=True, mode=0o700)
        into.chmod(0o700)
        for volume in (str(v) for v in _list(check.data.get("volumes"))):
            archive = self.directory / volume_file(volume)
            _, lines = out(
                ctx,
                [*_THROWAWAY,
                 "--mount", f"type=volume,source={volume},target=/from,readonly",
                 "--mount", f"type=bind,source={into},target=/to",
                 "--entrypoint", "sh", NGINX_IMAGE,
                 "-c", 'tar -cf "/to/$1.tar" -C /from . && '
                 "find /from -type f | wc -l", "sh", volume],
                timeout=ctx.limits.dump,
            )  # fmt: skip
            owned = own_copy(archive)  # S5: a regular file only, no link
            if owned is None:
                path: dict[str, Json] = {
                    "stack": self.compose.entry,
                    "path": str(archive),
                }
                raise StepFailed("container-file", path)
            size, digest = owned
            item = VolumeFile(
                entry=self.compose.entry,
                volume=volume,
                file=volume_file(volume),
                bytes=size,
                sha256=digest,
                files=_count(lines),
            )
            record(self.directory, item)
            self.archived.append(item)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        for item in self.archived:
            archive = self.directory / item.file
            if sha256_of(archive) != item.sha256:
                path: dict[str, Json] = {
                    "stack": self.compose.entry,
                    "path": str(archive),
                }
                refuse(ctx, "backup_integrity", "container-file", path)
        said = [item.model_dump(mode="json") for item in self.archived]
        return Verified(
            {"stack": self.compose.entry, "volumes": list[Json](said), **_left(check)}
        )


def _left_out(volumes: Sequence[str]) -> dict[str, Json]:
    """``database_volumes`` of a step's fact: the volumes of the database it
    leaves alone (DM-405); absent -- none."""
    return {"database_volumes": list[Json](volumes)} if volumes else {}


def _left(check: CheckResult) -> dict[str, Json]:
    """``_left_out`` as the step's ``check`` found it, for its fact."""
    return {k: v for k, v in check.data.items() if k == "database_volumes"}


def _without_database(
    ctx: StepContext, compose: ComposeStack, manifests: list[dict[str, Json]]
) -> tuple[list[dict[str, Json]], list[str]]:
    """The archives of a backup to put back, and the volumes of the entry's
    database among them: those stay as they are (DM-405)."""
    of_database = database_volumes(ctx, compose) or []
    kept = [m for m in manifests if m["volume"] not in of_database]
    return kept, sorted(str(m["volume"]) for m in manifests if m not in kept)


def _archives_sound(ctx: StepContext, directory: Path, manifests: list[Json]) -> None:
    """Each archive of the manifest is there -- or nothing to put back -- and
    is its digest, the check ``backup_integrity``."""
    for manifest in manifests:
        if not isinstance(manifest, dict):
            continue
        archive = directory / str(manifest["file"])
        if not archive.is_file():
            raise StepFailed("archive-drift", {"path": str(archive)})
        if sha256_of(archive) != manifest.get("sha256"):
            refuse(ctx, "backup_integrity", "archive-drift", {"path": str(archive)})


def _volumes_back(
    ctx: StepContext,
    compose: ComposeStack,
    found: list[dict[str, Json]],
    check: CheckResult,
) -> Verified:
    """The files counted in each volume put back, against the manifest."""
    wanted = {
        str(m["volume"]): m.get("files")
        for m in _list(check.data.get("volumes"))
        if isinstance(m, dict)
    }
    for seen in found:
        if seen["files"] != wanted.get(str(seen["volume"])):
            params: dict[str, Json] = {
                "stack": compose.entry,
                "volume": seen["volume"],
                "found": seen["files"],
                "files": wanted.get(str(seen["volume"])),
            }
            refuse(ctx, "backup_integrity", "restored-differs", params)
    return Verified(
        {"stack": compose.entry, "volumes": list[Json](found), **_left(check)}
    )


class VolumeRestore(Step):
    """``install --restore`` of an entry of ``persistent: true`` (DM-87 C):
    before its first ``up``, its volumes made by ``compose create`` (with
    compose's labels, nothing started) and every archive the backup's
    ``manifest.json`` names for this entry (``volumes/<volume>.tar``, DM-228)
    unpacked into its volume; the number of files read back against the
    manifest. A volume that had something in it before ``create`` is
    ``volume-not-empty`` in ``check``: nothing is made or written, in no volume
    (``_holding``). Any other holds after ``create`` only what docker copied
    out of the image: it goes, and the volume is its archive (DM-414). No
    archive of the entry -- nothing to do. The archive of its database's
    volume, in a backup made before DM-405, is not unpacked: ``db_restore``
    restores the dump, and the fact names the volume (``database_volumes``)."""

    name = "volume_restore"
    title = "Restore the persistent volumes"
    order = 7
    modes: frozenset[Mode] = frozenset({"install"})
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity", "volume_empty"})
    codes: ClassVar[dict[str, str]] = {
        "unpack": "unpack the archives of {entry} into its volumes",
        "no-tar": VolumeDump.codes["no-tar"],
        "archive-drift": "the archive {path} is not what its manifest says",
        "volume-not-empty": "the volume {volume} of {stack} is not empty; "
        "nothing is unpacked into it",
        "restored-differs": "the volume {volume} of {stack} holds {found} files, "
        "the archive {files}",
    }

    def __init__(self, compose: ComposeStack, *, directory: Path) -> None:
        self.compose = compose
        self.directory = directory
        self.found: list[dict[str, Json]] = []

    def _manifests(self) -> list[dict[str, Json]]:
        try:
            manifest = read_backup(self.directory)
        except BackupDamaged:
            return []
        return [
            item.model_dump(mode="json")
            for item in manifest.volumes
            if item.entry == self.compose.entry
        ]

    def check(self, ctx: StepContext) -> CheckResult:
        manifests = self._manifests()
        if not manifests:
            return CheckResult(False, None, {"volumes": []})
        _archives_sound(ctx, self.directory, list[Json](manifests))
        kept, left = _without_database(ctx, self.compose, manifests)
        data: dict[str, Json] = {"volumes": list[Json](kept), **_left_out(left)}
        if not kept:
            return CheckResult(False, None, data)
        if not _has_tar(ctx):
            raise StepFailed("no-tar", {"stack": self.compose.entry})
        holding = _holding(ctx, self.compose, [str(m["volume"]) for m in kept])
        data["holding"] = list[Json](holding)
        return CheckResult(
            True, local_code("unpack", {"entry": self.compose.entry}), data
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        out(ctx, self.compose.argv("create"), timeout=ctx.limits.command)
        holding = strings(check.data.get("holding"))
        for manifest in _list(check.data.get("volumes")):
            if not isinstance(manifest, dict):
                continue
            volume = str(manifest["volume"])
            # the check volume_empty off: unpacked over what is there (FIX2 DM-309)
            emptied = "" if volume in holding else _EMPTY
            _, lines = out(
                ctx,
                [*_THROWAWAY,
                 "--mount", f"type=volume,source={volume},target=/to",
                 "--mount", f"type=bind,source={self.directory / VOLUMES},"
                 "target=/from,readonly",
                 "--entrypoint", "sh", NGINX_IMAGE,
                 "-c", emptied + _UNPACK, "sh", volume],
                timeout=ctx.limits.dump,
            )  # fmt: skip
            self.found.append({"volume": volume, "files": _count(lines)})

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return _volumes_back(ctx, self.compose, self.found, check)


class VolumeReplace(Step):
    """``restore`` on a live server (DM-228): every archive the backup's
    manifest names for this entry put in place of its volume -- the entry's
    services stopped first (nothing writes the volume), the volume emptied,
    the archive unpacked, the number of files read back, the services started
    again whatever came of it. The volume of the entry's database is never
    touched (DM-405): the fact names it, and with no other archive nothing is
    stopped. The file of a size or sha256 other than the
    manifest's is red in ``check``, before anything is stopped."""

    name = "volume_replace"
    title = "Put the persistent volumes back"
    order = 6
    modes = COMMAND
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity"})
    codes: ClassVar[dict[str, str]] = {
        "replace": "put the archives of {entry} in place of its volumes",
        "no-tar": VolumeDump.codes["no-tar"],
        "archive-drift": VolumeRestore.codes["archive-drift"],
        "restored-differs": VolumeRestore.codes["restored-differs"],
    }

    def __init__(self, compose: ComposeStack, *, directory: Path) -> None:
        self.compose = compose
        self.directory = directory
        self.found: list[dict[str, Json]] = []
        self.acted = False

    def check(self, ctx: StepContext) -> CheckResult:
        manifests = VolumeRestore(self.compose, directory=self.directory)._manifests()
        if not manifests:
            return CheckResult(False, None, {"volumes": []})
        _archives_sound(ctx, self.directory, list[Json](manifests))
        kept, left = _without_database(ctx, self.compose, manifests)
        data: dict[str, Json] = {"volumes": list[Json](kept), **_left_out(left)}
        if not kept:
            return CheckResult(False, None, data)
        if not _has_tar(ctx):
            raise StepFailed("no-tar", {"stack": self.compose.entry})
        return CheckResult(
            True, local_code("replace", {"entry": self.compose.entry}), data
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.acted = True
        out(ctx, self.compose.argv("stop"), timeout=ctx.limits.command)
        try:
            for manifest in _list(check.data.get("volumes")):
                if not isinstance(manifest, dict):
                    continue
                volume = str(manifest["volume"])
                _, lines = out(
                    ctx,
                    [*_THROWAWAY,
                     "--mount", f"type=volume,source={volume},target=/to",
                     "--mount", f"type=bind,source={self.directory / VOLUMES},"
                     "target=/from,readonly",
                     "--entrypoint", "sh", NGINX_IMAGE,
                     "-c", _EMPTY + _UNPACK, "sh", volume],
                    timeout=ctx.limits.dump,
                )  # fmt: skip
                self.found.append({"volume": volume, "files": _count(lines)})
        finally:  # the entry runs again, the volumes put back or not
            out(ctx, self.compose.argv("start"), timeout=ctx.limits.command)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return _volumes_back(ctx, self.compose, self.found, check)


class RestoreScope(Step):
    """What a backup puts back (DM-228), read before the box is touched: of
    ``restore`` -- the entries its manifest names, each one the box runs, or
    red before anything is stopped; of ``install --restore`` -- after every
    build and before the first volume or database is put back (DM-405). An
    entry whose database's volume is in the backup and whose dump is not is
    ``restore-missing``: a database is restored from its dump alone."""

    name = "restore_scope"
    title = "Read what the backup puts back"
    order = 1
    modes = RESTORING
    codes: ClassVar[dict[str, str]] = {
        "entry-absent": "the backup holds {entries}, which the box does not run",
        "restore-missing": "the backup holds the volume of the database of {stack} "
        "and no {expected}: a database is restored from its dump alone",
    }

    def __init__(self, directory: Path, entries: Mapping[str, ComposeStack]) -> None:
        self.directory = directory
        self.entries = entries

    def check(self, ctx: StepContext) -> CheckResult:
        manifest = read_backup(self.directory)
        dumped = {item.entry for item in manifest.databases}
        named = sorted(dumped | {v.entry for v in manifest.volumes})
        absent = [entry for entry in named if entry not in self.entries]
        if absent and ctx.mode == "command":  # an install takes what it installs
            raise StepFailed("entry-absent", {"entries": list[Json](absent)})
        for entry in named:
            if entry in dumped or entry in absent:
                continue
            archived = {v.volume for v in manifest.volumes if v.entry == entry}
            of_database = database_volumes(ctx, self.entries[entry]) or []
            if archived & set(of_database):
                missing: dict[str, Json] = {
                    "stack": entry,
                    "expected": dump_file(entry),
                }
                raise StepFailed("restore-missing", missing)
        found = [entry for entry in named if entry not in absent]
        return CheckResult(False, None, {"entries": list[Json](found)})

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


class DataUp(Step):
    """``install --restore`` (DM-87): the database service of an entry -- the
    one ``DATABASE_URL`` of its ``app`` names -- up alone and healthy
    (``--wait``), before its dump is restored; no ``app`` sees the database
    before ``migrate`` has brought its schema to the code's head (the owner's
    word 04.11). Redis and the rest come up with ``up``, after ``migrate``."""

    name = "data_up"
    title = "Start the database alone"
    order = 8
    modes: frozenset[Mode] = frozenset({"install"})
    checks: ClassVar[frozenset[str]] = frozenset({"services_up"})
    codes: ClassVar[dict[str, str]] = {
        **{k: v for k, v in DbDump.codes.items() if k != "dump"},
        "up": "start {service} of {entry} alone, to restore its dump",
        "not-up": "{service} of {stack} is not running after its start",
    }

    def __init__(self, compose: ComposeStack) -> None:
        self.compose = compose

    def check(self, ctx: StepContext) -> CheckResult:
        known = _database_of(ctx, self.compose)
        if known is None:  # no DATABASE_URL: no database to bring up
            return CheckResult(False, None, NO_DATABASE)
        found = known[0]
        data: dict[str, Json] = {"service": found.service}
        if running(ctx, self.compose, [found.service]):
            return CheckResult(False, None, data)
        would: dict[str, Json] = {"entry": self.compose.entry, "service": found.service}
        return CheckResult(True, local_code("up", would), data)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        service = str(check.data["service"])
        argv = self.compose.argv("up", "-d", "--wait", "--no-deps", operands=(service,))
        out(ctx, argv, timeout=ctx.limits.command)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if check.data == NO_DATABASE:
            return Verified({"stack": self.compose.entry, **NO_DATABASE})
        service = str(check.data["service"])
        if not running(ctx, self.compose, [service]):
            params: dict[str, Json] = {"stack": self.compose.entry, "service": service}
            refuse(ctx, "services_up", "not-up", params)
        return Verified({"stack": self.compose.entry, "service": service})


class DbRestore(Step):
    """A dump of ``db_dump`` into a new database beside the live one --
    ``RESTORE_NEW``: made, restored in one transaction, its revision read back
    against the manifest. No point of no return: the live database is not
    touched, and a red step drops the new one; ``db_swap`` puts it in the live
    one's place (DM-186, S9)."""

    name = "db_restore"
    title = "Restore the database beside the live one"
    order = 2
    modes = RESTORING
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity", "database"})
    codes: ClassVar[dict[str, str]] = {
        **{k: v for k, v in DbDump.codes.items() if k != "dump"},
        "restore": "restore {path} into a new database beside the one of {entry}",
        "restore-missing": "no dump of {stack} to restore: {expected}",
        "head-mismatch": "the database of {stack} is at {current}, the dump at {head}",
        "database-name": RESET_CODES["database-name"],
    }

    def __init__(
        self,
        compose: ComposeStack,
        *,
        path: Path,
        manifest: dict[str, Json] | None,
        order: int = 2,
        seeds_restored: bool = False,
    ) -> None:
        self.compose = compose
        self.seeds_restored = seeds_restored
        """``install --restore`` of an entry with seeds of ``when: install``:
        they do not run -- the data is the dump's; the fact says ``seeds:
        restored`` (DM-87, the dispatcher's word)."""
        self.path = path
        self.manifest = manifest if manifest is not None else {}
        self.named = manifest is not None
        """The backup's ``manifest.json`` names the dump (DM-228): a backup is
        taken by its manifest alone -- of the machine, by hand, of a server
        without the machine (``backup seal``, DM-228 B4)."""
        self.order = order
        self.acted = False
        """Never the point of no return: ``db_swap`` is (DM-186)."""

    def check(self, ctx: StepContext) -> CheckResult:
        """The file is what its manifest says -- a dump with no manifest, a
        dump ``pg_restore`` of the database's image reads -- before anything
        is written."""
        drift: dict[str, Json] = {"stack": self.compose.entry, "path": str(self.path)}
        known = _database_of(ctx, self.compose) if ctx.mode == "install" else None
        if ctx.mode == "install" and known is None:  # no DATABASE_URL: no dump
            return CheckResult(False, None, NO_DATABASE)
        if not self.named:  # the backup has no dump of this entry
            missing: dict[str, Json] = {
                "stack": self.compose.entry,
                "expected": f"{self.path.name} in the backup's manifest.json",
            }
            raise StepFailed("restore-missing", missing)
        if not self.path.is_file():
            raise StepFailed("dump-drift", drift)
        if self.manifest.get("sha256") != sha256_of(self.path):
            refuse(ctx, "backup_integrity", "dump-drift", drift)
        found, _, _ = known if known is not None else _found(ctx, self.compose)
        _safe(self.compose, found)
        if not running(ctx, self.compose, [found.service]):  # R2-E13
            raise StepFailed(
                "database-down", {"stack": self.compose.entry, "service": found.service}
            )
        data: dict[str, Json] = {
            "service": found.service,
            "user": found.user,
            "live": found.live,
        }
        would = {"entry": self.compose.entry, "path": str(self.path)}
        return CheckResult(True, local_code("restore", would), data)

    def _db(self, check: CheckResult) -> Database:
        service, user, live = (str(check.data[k]) for k in ("service", "user", "live"))
        return Database(service, user, live, "", "")

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        db = self._db(check)
        # a path inside the database's container, not on the box
        inside = f"/tmp/pridem-restore-{self.compose.entry}.dump"  # noqa: S108
        # what a restore cut short left: the new one, and an old one a swap
        # that died before its drop left -- the live one is the restored one
        for leftover in (RESTORE_NEW, RESTORE_OLD):
            _psql(
                ctx,
                self.compose,
                db,
                f"DROP DATABASE IF EXISTS {leftover} WITH (FORCE)",
            )
        _psql(ctx, self.compose, db, f'CREATE DATABASE {RESTORE_NEW} OWNER "{db.user}"')
        try:
            try:
                out(
                    ctx,
                    self.compose.argv(
                        "cp", operands=(str(self.path), f"{db.service}:{inside}")
                    ),
                    timeout=ctx.limits.dump,
                )
                # one transaction, stopped at the first error, into the new
                # database: the live one is not touched (DM-93, DM-186)
                # no owner, no privileges: a dump of another box names roles
                # this one has not, and a GRANT to one fails the transaction
                # (DM-87)
                restore = (
                    "pg_restore", "--no-owner", "--no-privileges",
                    "--single-transaction", "--exit-on-error",
                )  # fmt: skip
                out(
                    ctx,
                    self.compose.argv(
                        "exec",
                        "-T",
                        operands=(
                            db.service,
                            *restore,
                            "-U",
                            db.user,
                            "-d",
                            RESTORE_NEW,
                            inside,
                        ),
                    ),  # fmt: skip
                    timeout=ctx.limits.dump,
                )
            finally:  # the copy in the container goes, the restore red or green
                clean_inside(ctx, self.compose, db.service, inside)
        except BaseException:
            self._drop_new(ctx, db)
            raise

    def _drop_new(self, ctx: StepContext, db: Database) -> None:
        """The new database of a restore that failed: dropped; a drop that
        fails is a line of the journal, never the step's cause."""
        try:
            _psql(ctx, self.compose, db, f"DROP DATABASE IF EXISTS {RESTORE_NEW}")
        except RunnerError as error:
            line = f"pridem: {RESTORE_NEW} left: {type(error).__name__}"
            ctx.on_line(Stream.STDERR, line, False)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if check.data == NO_DATABASE:
            return Verified({"stack": self.compose.entry, **NO_DATABASE})
        db = self._db(check)
        fact: dict[str, Json] = {
            "stack": self.compose.entry,
            "path": str(self.path),
            "database": RESTORE_NEW,
        }
        if self.seeds_restored:
            fact["seeds"] = "restored"
        head = self.manifest.get("alembic_head")
        if isinstance(head, str):
            now = _revision(ctx, self.compose, db, RESTORE_NEW)
            if now != head:
                params: dict[str, Json] = {
                    "stack": self.compose.entry,
                    "head": head,
                    "current": now,
                }
                try:  # off: the restored one stays, at its own head
                    refuse(ctx, "database", "head-mismatch", params)
                except StepFailed:
                    self._drop_new(ctx, db)  # nothing put in the live one's place
                    raise
            fact["alembic_head"] = now
        return Verified(fact)


class DbSwap(Step):
    """The restored database in the live one's place -- the point of no return
    of ``db restore`` (DM-186, S9): one transaction renames the live database
    ``RESTORE_OLD`` and the restored one the live name, then the old one is
    dropped.

    ``check`` refuses while a session holds the live database
    (``database-busy``): before the point of no return, nothing renamed. A
    session that comes between the ``check`` and the swap makes PostgreSQL
    refuse the rename itself -- after waiting 5 s for it to leave -- and the
    transaction rolls back, both databases as they were (measured): then
    ``act`` is red ``database-busy`` and nothing is changed.

    KNOWN CEILING (the verdict of a swap refused in ``act``):
    1. mechanics: the plan marks the point of no return crossed when ``act``
       begins, so a swap PostgreSQL refused (a session between ``check`` and
       ``act``) ends with ``restore/needed`` though no database was renamed;
    2. status: acknowledged by design;
    3. task: none -- the services are stopped (``alive``, B15): no session is
       expected in that window;
    4. trigger: a ``db_swap`` red with ``database-busy`` from ``act`` (its
       fact has no ``database``) seen on a box;
    5. agreed form of the fix: the plan marks the crossing by the step's word
       -- a form of the plan for every step of a point of no return;
    6. rejected: ``ALLOW_CONNECTIONS false`` on the live database before the
       swap -- one more change to undo, and the same verdict when it fails.
    """

    name = "db_swap"
    title = "Put the restored database in place"
    order = 3
    modes = RESTORING
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset({"database_busy", "database"})
    codes: ClassVar[dict[str, str]] = {
        "swap": "put the restored database in the place of the one of {entry}",
        "database-busy": "{sessions} sessions hold the database of {stack}; "
        "nothing is restored",
        "not-swapped": "the database of {stack} is not the restored one",
        "restore-old-left": "the database {database} of {stack}, the one before "
        "the restore, is left",
        "head-mismatch": "the database of {stack} is at {current}, the dump at {head}",
        "no-app": DbDump.codes["no-app"],
        "no-database-url": DbDump.codes["no-database-url"],
        "test-db-is-live": DbDump.codes["test-db-is-live"],
        "no-database-image": DbDump.codes["no-database-image"],
    }

    def __init__(self, restore: DbRestore, *, order: int = 3) -> None:
        self.restore = restore
        self.compose = restore.compose
        self.order = order
        self.had_data = True
        """The live database had a table of its own before the swap: the
        fresh one of ``install --restore`` has none -- ``restore/empty``, not
        ``restore/needed``, when the plan stops past the swap (DM-87)."""
        self.acted = False
        """The swap is done: what ``stop_for_restore`` stopped stays stopped."""
        self.old_left = False

    def _sessions(self, ctx: StepContext, db: Database) -> int:
        sql = (  # the names are [A-Za-z0-9_] only: _safe() refused the rest
            f"SELECT count(*) FROM pg_stat_activity WHERE datname = '{db.live}'"  # noqa: S608
        )
        found = _psql(ctx, self.compose, db, sql)
        return int(found[0]) if found and found[0].isdigit() else 0

    def check(self, ctx: StepContext) -> CheckResult:
        if ctx.mode == "install":
            known = _database_of(ctx, self.compose)
            if known is None:  # no DATABASE_URL: nothing restored, no swap
                return CheckResult(False, None, NO_DATABASE)
            found = known[0]
        else:
            found, _, _ = _found(ctx, self.compose)
        _safe(self.compose, found)
        sessions = self._sessions(ctx, found)
        if ctx.mode == "install":  # install --restore: a database just made
            tables = _psql(
                ctx,
                self.compose,
                found,
                "SELECT count(*) FROM pg_tables "
                "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')",
                database=found.live,
            )
            self.had_data = not (tables and tables[0] == "0")
        if sessions:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "sessions": sessions,
            }
            refuse(ctx, "database_busy", "database-busy", params)
        data: dict[str, Json] = {
            "service": found.service,
            "user": found.user,
            "live": found.live,
        }
        return CheckResult(
            True, local_code("swap", {"entry": self.compose.entry}), data
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        db = self.restore._db(check)
        swap = (
            f'BEGIN; ALTER DATABASE "{db.live}" RENAME TO {RESTORE_OLD}; '
            f'ALTER DATABASE {RESTORE_NEW} RENAME TO "{db.live}"; COMMIT;'
        )
        argv = self.compose.argv(
            "exec",
            "-T",
            operands=(
                db.service,
                "psql",
                "-U",
                db.user,
                "-d",
                "postgres",
                "-tAc",
                swap,
            ),
        )
        code, lines = out(ctx, argv, expect=(0, 1), timeout=ctx.limits.command)
        if code != 0:
            if any(BUSY_LINE in line for line in lines):
                params: dict[str, Json] = {
                    "stack": self.compose.entry,
                    "sessions": self._sessions(ctx, db),
                }
                raise StepFailed("database-busy", params)  # rolled back: nothing
            tail = tuple((Stream.STDOUT, line) for line in lines[-TAIL_LINES:])
            raise CommandFailed(tuple(argv), code, (0,), tail)
        self.acted = True
        try:
            _psql(
                ctx,
                self.compose,
                db,
                f"DROP DATABASE IF EXISTS {RESTORE_OLD} WITH (FORCE)",
            )
        except RunnerError as error:  # the data is safe: said, not the cause
            self.old_left = True
            line = f"pridem: {RESTORE_OLD} left: {type(error).__name__}"
            ctx.on_line(Stream.STDERR, line, False)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if check.data == NO_DATABASE:
            return Verified({"stack": self.compose.entry, **NO_DATABASE})
        db = self.restore._db(check)
        names = _names(ctx, self.compose, db)
        if db.live not in names or RESTORE_NEW in names:
            refuse(ctx, "database", "not-swapped", {"stack": self.compose.entry})
        fact: dict[str, Json] = {"stack": self.compose.entry, "database": db.live}
        head = self.restore.manifest.get("alembic_head")
        if isinstance(head, str):
            now = _revision(ctx, self.compose, db, db.live)
            if now != head:
                params: dict[str, Json] = {
                    "stack": self.compose.entry,
                    "head": head,
                    "current": now,
                }
                refuse(ctx, "database", "head-mismatch", params)
            fact["alembic_head"] = now
        if RESTORE_OLD in names:
            left: dict[str, Json] = {
                "stack": self.compose.entry,
                "database": RESTORE_OLD,
            }
            return Verified(fact, incomplete=Code("restore-old-left", left))
        return Verified(fact)

    def crossed_data(self) -> bool:
        """There was data where the swap put the restored database."""
        return self.had_data


class StopForRestore(Step):
    """Every service of the entry but its database, stopped before
    ``db_restore`` or ``db_reset``: the app's connections would hold
    ``--clean`` and ``DROP DATABASE``."""

    name = "stop_for_restore"
    title = "Stop services for the restore"
    order = 1
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"services_up"})
    codes: ClassVar[dict[str, str]] = {
        **{k: v for k, v in DbDump.codes.items() if k != "dump"},
        # what db_restore's and db_reset's checks refuse with, run here first
        **IMAGE_CODES,
        "restore-missing": "no dump of {stack} to restore: {expected}",
        **RESET_CODES,
        "stop": "stop {services} of {entry} for its restore",
        "stop-failed": "{services} of {stack} still run after stop",
    }

    def __init__(
        self, restore: "Wiping", stopped: Stopped, *, acting: Acting | None = None
    ) -> None:
        self.restore = restore
        self.compose = restore.compose
        self.stopped = stopped
        self.acting = acting if acting is not None else restore
        """Whose ``acted`` keeps the stopped stopped: ``db_swap`` for a
        restore -- its point of no return (DM-186); the step itself for a
        reset."""
        self.services: list[str] = []

    def check(self, ctx: StepContext) -> CheckResult:
        self.restore.check(ctx)  # its refusal before anything is stopped
        found, _, document = _found(ctx, self.compose)
        services = document.get("services")
        names = sorted(services) if isinstance(services, dict) else []
        self.services = [name for name in names if name != found.service]
        live = alive(ctx, self.compose, self.services)  # restarting too (B15)
        if not live:
            return CheckResult(False, None, {})
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "services": list[Json](live),
        }
        return CheckResult(True, local_code("stop", params), {"stop": list[Json](live)})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        stop = [str(name) for name in _list(check.data.get("stop"))]
        self.stopped.entries.append((self.compose, stop, self.acting))
        out(ctx, self.compose.argv("stop", operands=stop), timeout=ctx.limits.stop)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        stop = [str(name) for name in _list(check.data.get("stop"))]
        still = alive(ctx, self.compose, stop)
        if still:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "services": list[Json](still),
            }
            refuse(ctx, "services_up", "stop-failed", params)
        return Verified({"stack": self.compose.entry, "stopped": list[Json](stop)})


class StartRestored(Step):
    """What ``stop_for_restore`` or ``stop_for_migrate`` stopped, started again
    after a green ``db_restore``, ``db_reset`` or ``db_migrate``: the same
    containers, on the same release -- ``compose start`` reads no override for
    their configuration."""

    name = "start_restored"
    title = "Start services after the restore"
    order = 3
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"services_up"})
    codes: ClassVar[dict[str, str]] = {
        "start": "start {services} of {entry} again on its database",
        "start-failed": "{services} of {stack} do not run after start",
    }

    def __init__(
        self, compose: ComposeStack, stopped: Stopped, *, order: int = 3
    ) -> None:
        self.compose = compose
        self.stopped = stopped
        self.order = order  # after db_migrate (12) in db migrate's ladder

    def _mine(self) -> list[str]:
        return [
            name
            for compose, services, _ in self.stopped.entries
            if compose.entry == self.compose.entry
            for name in services
        ]

    def check(self, ctx: StepContext) -> CheckResult:
        mine = self._mine()
        if not mine:
            return CheckResult(False, None, {})
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "services": list[Json](mine),
        }
        return CheckResult(True, local_code("start", params), {})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        out(
            ctx,
            self.compose.argv("start", operands=self._mine()),
            timeout=ctx.limits.stop,
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        mine = self._mine()
        down = sorted(set(mine) - set(running(ctx, self.compose, mine)))
        if down:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "services": list[Json](down),
            }
            refuse(ctx, "services_up", "start-failed", params)
        return Verified({"stack": self.compose.entry, "started": list[Json](mine)})


def _list(value: Json) -> Sequence[Json]:
    return value if isinstance(value, list) else []


class BackupSeal(Step):
    """The backup of ``backup`` sealed (DM-228): its ``manifest.json`` written
    last, from every file its steps recorded -- the dumps and the archives of
    the volumes -- and the head of the run. A run cut before it leaves no
    manifest: no backup."""

    name = "backup_seal"
    title = "Seal the backup"
    order = 2
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity"})
    codes: ClassVar[dict[str, str]] = {
        "seal": "write the manifest of the backup {directory}",
        "backup-drift": "the backup {directory} is not what its manifest says: "
        "{problems}",
    }

    def __init__(self, directory: Path, head: Callable[[], dict[str, Json]]) -> None:
        self.directory = directory
        self.head = head

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(
            True, local_code("seal", {"directory": str(self.directory)}), {}
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        seal(self.directory, self.head())

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        manifest = read_backup(self.directory)
        found = backup_problems(self.directory, manifest)
        if found:
            params: dict[str, Json] = {
                "directory": str(self.directory),
                "problems": list[Json](found),
            }
            refuse(ctx, "backup_integrity", "backup-drift", params)
        size = sum(d.bytes for d in manifest.databases) + sum(
            v.bytes for v in manifest.volumes
        )
        return Verified(
            {
                "directory": str(self.directory),
                "databases": len(manifest.databases),
                "volumes": len(manifest.volumes),
                "bytes": size,
            }
        )


class BackupPrune(Step):
    """The backups of ``backup`` the agent gave the Panel, but the newest
    given (DM-228): removed, under the box's lock -- the box keeps the last
    backup given and every one not given (``agent/backups.json``); the
    backups of other runs are not its own to remove. Closes the growth of
    ``backups/`` the KNOWN CEILING of DM-86 named, for the backups of
    ``backup``."""

    name = "backup_prune"
    title = "Remove the backups given"
    order = 3
    modes = COMMAND
    quiet = True  # nothing that runs, nothing a person deployed
    checks: ClassVar[frozenset[str]] = frozenset({"cleanup"})
    codes: ClassVar[dict[str, str]] = {
        "prune": "remove the backups given to the Panel: {runs}",
        "prune-left": "the backups {runs} are still on the box",
    }

    def __init__(self, box_root: Path) -> None:
        self.box_root = box_root

    def _doomed(self) -> list[str]:
        given = sorted(read_given(self.box_root).given)
        home = self.box_root / BACKUPS
        return [
            run
            for run in given[:-1]
            if (home / run).is_dir()
            and not (home / run).is_symlink()
            and made_by_backup(self.box_root, run)
        ]

    def check(self, ctx: StepContext) -> CheckResult:
        doomed = self._doomed()
        if not doomed:
            return CheckResult(False, None, {"runs": []})
        runs: dict[str, Json] = {"runs": list[Json](doomed)}
        return CheckResult(True, local_code("prune", runs), runs)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        for run in (str(r) for r in _list(check.data.get("runs"))):
            shutil.rmtree(self.box_root / BACKUPS / run)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        runs = [str(r) for r in _list(check.data.get("runs"))]
        left = [r for r in runs if (self.box_root / BACKUPS / r).exists()]
        if left:
            refuse(ctx, "cleanup", "prune-left", {"runs": list[Json](left)})
        return Verified({"removed": list[Json](sorted(set(runs) - set(left)))})


class BackupScope(Step):
    """What ``backup`` covers: the entries dumped and those without a
    database -- or, with ``policies.backup.enabled: false``, that nothing is
    (the verdict says why)."""

    name = "backup_scope"
    title = "Read what the backup holds"
    order = 1
    modes = COMMAND

    def __init__(self, fact: dict[str, Json]) -> None:
        self.fact = fact

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False, None, {})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("backup_scope never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified(dict(self.fact))


# --- pass 2: the image of a one-off container, db reset, db migrate, seeds -----------

_PG_NAME = re.compile(r"[A-Za-z0-9_]+")


def release_commit(ctx: StepContext, compose: ComposeStack) -> str:
    """The commit of the release ``current`` names: its worktree's ``HEAD`` --
    a service's release is named by its tag, not its commit (DM-86)."""
    _, lines = out(
        ctx,
        ["git", "-C", str(compose.release), "rev-parse", "HEAD"],
        timeout=ctx.limits.command,
        passed_on=False,
    )
    found = [line.strip() for line in lines if line.strip()]
    return found[0] if found else ""


def run_image(document: dict[str, Json], compose: ComposeStack, service: str) -> str:
    """The image ``compose run <service>`` starts. Of a built service, the
    name the machine's override of the release gives it -- the override wins
    the merge, and its ``image`` is ``steps.compose.release_image``'s (DM-90);
    of any other, the one the product's ``config`` (``document``) names."""
    for found in (_override_services(compose), document.get("services")):
        body = found.get(service) if isinstance(found, dict) else None
        image = body.get("image") if isinstance(body, dict) else None
        if isinstance(image, str) and image:
            return image
    raise StepFailed("image-unread", {"stack": compose.entry, "image": service})


def _override_services(compose: ComposeStack) -> Json:
    """``services`` of the override ``compose`` reads (its JSON text)."""
    if not compose.override.is_file():
        return None
    document: Json = json.loads(compose.override.read_text(encoding="utf-8"))
    return document.get("services") if isinstance(document, dict) else None


def image_is_current(
    ctx: StepContext,
    compose: ComposeStack,
    document: dict[str, Json],
    service: str | None = None,
) -> str:
    """Outside a deploy, ``compose run --rm <app>`` takes the image by its name:
    the release's own since DM-90 (``steps.compose.release_image``), which a
    deploy of a new commit no longer takes over. A name is still a name --
    any ``docker tag`` or ``compose build`` outside the machine moves it --
    and a migration or a seed of other code on the release's database is what
    this refuses: the image's ``pridem.commit``, the fact, against the current
    release's commit -- red before anything is stopped (DM-86). A name with no
    image under it is ``image-unread``. ``service`` -- a built job of a verb
    (pass 4b); by default the app. Returns the commit."""
    app = service if service is not None else compose.app_service
    if app is None:
        raise StepFailed("no-app", {"stack": compose.entry})
    image = run_image(document, compose, app)
    label = '{{index .Config.Labels "pridem.commit"}}'
    _, lines = out(
        ctx,
        ["docker", "image", "inspect", "-f", label, "--", image],
        timeout=ctx.limits.command,
        passed_on=False,
    )
    seen = next((line.strip() for line in lines if line.strip()), "")
    if not seen or seen == "<no value>":
        raise StepFailed("image-unread", {"stack": compose.entry, "image": image})
    commit = release_commit(ctx, compose)
    if seen != commit:
        params: dict[str, Json] = {
            "stack": compose.entry,
            "image_commit": seen,
            "release_commit": commit,
        }
        refuse(ctx, "image_current", "image-not-current", params)
    return commit


def _heads(ctx: StepContext, compose: ComposeStack) -> list[str]:
    """``alembic heads`` of the release's code, in its app's image, no deps."""
    app = compose.app_service or ""
    _, lines = out(
        ctx,
        compose.argv("run", "--rm", "--no-deps", operands=(app, *ALEMBIC, "heads")),
        timeout=ctx.limits.command,
    )
    return heads_of(lines)


def heads_of(lines: Sequence[str]) -> list[str]:
    return heads(lines)


def _psql(
    ctx: StepContext,
    compose: ComposeStack,
    db: Database,
    sql: str,
    *,
    database: str = "postgres",
) -> list[str]:
    _, lines = out(
        ctx,
        compose.argv(
            "exec",
            "-T",
            operands=(db.service, "psql", "-U", db.user, "-d", database, "-tAc", sql),
        ),
        timeout=ctx.limits.command,
    )
    return [line.strip() for line in lines if line.strip()]


RESTORE_NEW = "pridem_restore_new"
"""The database ``db_restore`` restores a dump into, beside the live one
(DM-186, S9): ``pg_restore --clean`` over the live database left the tables of
newer migrations in it (measured, PostgreSQL 16)."""
RESTORE_OLD = "pridem_restore_old"
"""The live database's name after ``db_swap``, until it is dropped."""
BUSY_LINE = "is being accessed by other users"
"""What PostgreSQL says to ``ALTER DATABASE ... RENAME`` of a database another
session holds, after waiting 5 s for it to leave (PostgreSQL 16, measured):
the transaction of the swap rolls back, both databases as they were."""


def _revision(ctx: StepContext, compose: ComposeStack, db: Database, name: str) -> str:
    """The revision ``alembic_version`` of the database ``name`` holds, read
    by ``psql`` -- no alembic, no app; ``none`` -- none."""
    sql = (
        "SELECT CASE WHEN to_regclass('alembic_version') IS NULL THEN 'none' "
        "ELSE (SELECT coalesce(max(version_num), 'none') FROM alembic_version) END"
    )
    found = _psql(ctx, compose, db, sql, database=name)
    return found[0] if found else "none"


def _names(ctx: StepContext, compose: ComposeStack, db: Database) -> list[str]:
    sql = "SELECT datname FROM pg_database ORDER BY datname"
    return _psql(ctx, compose, db, sql)


def _oid(ctx: StepContext, compose: ComposeStack, db: Database) -> str:
    # the names are [A-Za-z0-9_] only: database() and _safe() refuse the rest
    sql = f"SELECT oid FROM pg_database WHERE datname = '{db.live}'"  # noqa: S608
    found = _psql(ctx, compose, db, sql)
    return found[0] if found else ""


def _safe(compose: ComposeStack, db: Database) -> None:
    for name in (db.live, db.user):
        if not _PG_NAME.fullmatch(name):
            raise StepFailed("database-name", {"stack": compose.entry, "name": name})


def _migrate_argv(compose: ComposeStack) -> list[str]:
    stage = compose.stack.stacks[compose.entry]
    if stage.migrate is None or compose.app_service is None:
        raise StepFailed("no-migrate", {"stack": compose.entry})
    return compose.argv(
        "run", "--rm", operands=(compose.app_service, *shlex.split(stage.migrate))
    )


class DbReset(Step):
    """The entry's database dropped and made again, then migrated to the head
    of its release -- the point of no return of ``db reset``."""

    name = "db_reset"
    title = "Reset the database"
    order = 2
    modes = COMMAND
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset({"image_current", "database"})
    codes: ClassVar[dict[str, str]] = {
        **{k: v for k, v in DbDump.codes.items() if k != "dump"},
        **IMAGE_CODES,
        **RESET_CODES,
    }

    def __init__(self, compose: ComposeStack) -> None:
        self.compose = compose
        self.acted = False
        """``act`` began: what ``stop_for_restore`` stopped stays stopped."""

    def check(self, ctx: StepContext) -> CheckResult:
        found, _, document = _found(ctx, self.compose)
        _safe(self.compose, found)
        _migrate_argv(self.compose)
        image_is_current(ctx, self.compose, document)
        # the head the new database is migrated to is the code's -- never the
        # revision of the database it replaces, which may be behind or ahead
        # of the code (DM-186, B12)
        heads = _heads(ctx, self.compose)
        if len(heads) != 1:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "count": len(heads),
                "heads": list[Json](heads),
            }
            raise StepFailed("alembic-heads", params)
        data: dict[str, Json] = {
            "service": found.service,
            "user": found.user,
            "live": found.live,
            "oid": _oid(ctx, self.compose, found),
            "head": heads[0],
        }
        would: dict[str, Json] = {"entry": self.compose.entry}
        return CheckResult(True, local_code("reset", would), data)

    def _db(self, check: CheckResult) -> Database:
        service, user, live = (str(check.data[k]) for k in ("service", "user", "live"))
        return Database(service, user, live, "", "")

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.acted = True
        db = self._db(check)
        _psql(ctx, self.compose, db, f'DROP DATABASE "{db.live}" WITH (FORCE)')
        _psql(ctx, self.compose, db, f'CREATE DATABASE "{db.live}" OWNER "{db.user}"')
        out(ctx, _migrate_argv(self.compose), timeout=ctx.limits.dump)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        db = self._db(check)
        before, now = str(check.data.get("oid") or ""), _oid(ctx, self.compose, db)
        if not now or now == before:
            refuse(ctx, "database", "not-reset", {"stack": self.compose.entry})
        head = check.data.get("head")
        current = _head(ctx, self.compose)
        if isinstance(head, str) and current != head:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "head": head,
                "current": current or "none",
            }
            refuse(ctx, "database", "head-mismatch", params)
        fact: dict[str, Json] = {
            "stack": self.compose.entry,
            "oid_before": before,
            "oid_after": now,
        }
        if current is not None:
            fact["alembic_head"] = current
        return Verified(fact)


class DbMigrate(Step):
    """The entry's migrations on the image of its current release -- after a
    ``db restore`` of an older dump; the point of no return of ``db
    migrate``. Nothing to do when the database is at the code's head -- unless
    ``restored``, the swap of this run, put it there (``AFTER_RESTORE``)."""

    name = "db_migrate"
    title = "Migrate the database"
    order = 12
    modes = COMMAND
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset(
        {"image_current", "db_ahead", "database"}
    )
    codes: ClassVar[dict[str, str]] = {**IMAGE_CODES, **MIGRATE_VERB_CODES}

    def __init__(
        self, compose: ComposeStack, *, restored: Acting | None = None
    ) -> None:
        self.compose = compose
        self.restored = restored
        self.acted = False

    def check(self, ctx: StepContext) -> CheckResult:
        _migrate_argv(self.compose)
        image_is_current(ctx, self.compose, config(ctx, self.compose))
        found = _heads(ctx, self.compose)
        if len(found) != 1:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "count": len(found),
                "heads": list[Json](found),
            }
            raise StepFailed("alembic-heads", params)
        now = _head(ctx, self.compose)
        data: dict[str, Json] = {"head": found[0]}
        params = {"entry": self.compose.entry, "head": found[0]}
        if now == found[0]:
            if self.restored is None or not self.restored.acted:
                return CheckResult(False, None, data)
            data["why"] = AFTER_RESTORE
            would = local_code("migrate", {**params, "current": now})
            return CheckResult(True, would, data)
        app = self.compose.app_service or ""
        show = self.compose.argv(
            "run", "--rm", "--no-deps", operands=(app, *ALEMBIC, "show")
        )
        if now is not None and unknown_head(ctx, [*show, now], now):
            ahead = {"entry": self.compose.entry, "head": now}
            refuse(ctx, "db_ahead", "db-ahead", ahead)
        params["current"] = now or "none"
        return CheckResult(True, local_code("migrate", params), data)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.acted = True
        out(ctx, _migrate_argv(self.compose), timeout=ctx.limits.dump)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        head = str(check.data.get("head"))
        now = _head(ctx, self.compose)
        if now != head:
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "head": head,
                "current": now or "none",
            }
            refuse(ctx, "database", "not-at-head", params)
        fact: dict[str, Json] = {
            "stack": self.compose.entry,
            "alembic_head": now or "none",
        }
        if "why" in check.data:
            fact["why"] = check.data["why"]
        return Verified(fact)


class Restored(Step):
    """The product's command after a restore (DM-352, ``stacks.<entry>.
    restored``): after the swap and the migrate, before the product starts --
    in ``db restore``, ``restore`` and ``install --restore``. It runs on the
    image of the release whose compose it is given, with the app's
    environment, as ``migrate``. Red -- nothing starts the product: the swap
    has acted, ``start_stopped`` starts nothing past it."""

    name = "restored"
    title = "Run the product's command after the restore"
    said = "ran {command}"
    modes: frozenset[Mode] = COMMAND | ALL_MODES
    codes: ClassVar[dict[str, str]] = {
        "restored": "run {command} of {entry} on its restored database",
    }

    def __init__(self, compose: ComposeStack, *, order: int) -> None:
        self.compose = compose
        self.order = order
        stage = compose.stack.stacks[compose.entry]
        if stage.restored is None or compose.app_service is None:
            raise ValueError(f"{compose.entry} has no restored to run in its app")
        self.command = stage.restored

    def check(self, ctx: StepContext) -> CheckResult:
        params: dict[str, Json] = {"entry": self.compose.entry, "command": self.command}
        return CheckResult(True, local_code("restored", params))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        app = self.compose.app_service or ""
        argv = self.compose.argv(
            "run", "--rm", operands=(app, *shlex.split(self.command))
        )
        out(ctx, argv, timeout=ctx.limits.dump)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        # the command's own word is its exit code: 0, or act was red
        return Verified({"stack": self.compose.entry, "command": self.command})


def _seed_argv(compose: ComposeStack, run: str) -> list[str]:
    app = compose.app_service or ""
    return compose.argv("run", "--rm", operands=(app, *shlex.split(run)))


class Seeds(Step):
    """The entry's seeds of ``when: install`` (contract 3 rule 17), on
    ``install`` and ``reinstall`` -- a new database needs its bootstrap -- in
    the order of ``primer.yaml``, after ``up``: a seed outside its ``roles``
    is not run and is named (DM-86)."""

    name = "seeds"
    title = "Seed the database"
    idle = "ran"
    order = 16  # after up (15; 15 before DM-87)
    modes: frozenset[Mode] = frozenset({"install", "reinstall"})

    def __init__(self, compose: ComposeStack) -> None:
        self.compose = compose
        stage = compose.stack.stacks[compose.entry]
        self.profiles = [
            (name, seed) for name, seed in stage.seeds.items() if seed.when == "install"
        ]

    def _split(self, ctx: StepContext) -> tuple[list[str], list[str]]:
        inside = [n for n, s in self.profiles if s.roles is None or ctx.role in s.roles]
        outside = [n for n, _ in self.profiles if n not in inside]
        return inside, outside

    def check(self, ctx: StepContext) -> CheckResult:
        inside, _ = self._split(ctx)
        if not inside:
            return CheckResult(False, None, {})
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "profiles": list[Json](inside),
        }
        return CheckResult(True, local_code("seed", params), {})

    codes: ClassVar[dict[str, str]] = {"seed": "seed {entry} with {profiles}"}

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        inside, _ = self._split(ctx)
        seeds = dict(self.profiles)
        for name in inside:
            out(ctx, _seed_argv(self.compose, seeds[name].run), timeout=ctx.limits.seed)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        inside, outside = self._split(ctx)
        ran = inside if check.needed else []
        return Verified(
            {
                "stack": self.compose.entry,
                "ran": list[Json](ran),
                "outside_role": list[Json](outside),
            }
        )


class SeedRun(Step):
    """One seed profile by the verb ``seed`` -- ``when: command`` -- in the
    app of the current release (DM-86)."""

    name = "seed"
    title = "Seed the database"
    order = 4
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"image_current"})
    codes: ClassVar[dict[str, str]] = {
        **IMAGE_CODES,
        "no-app": "{stack} has no app to seed in",
        "seed": "seed {entry} with {profile}",
    }

    def __init__(self, compose: ComposeStack, profile: str, run: str) -> None:
        self.compose = compose
        self.profile = profile
        self.run = run

    def check(self, ctx: StepContext) -> CheckResult:
        image_is_current(ctx, self.compose, config(ctx, self.compose))
        params: dict[str, Json] = {"entry": self.compose.entry, "profile": self.profile}
        return CheckResult(True, local_code("seed", params), {})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        out(ctx, _seed_argv(self.compose, self.run), timeout=ctx.limits.seed)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"stack": self.compose.entry, "profile": self.profile})


class SeedReset(Step):
    """Seeds taken back by the product's own command (owner's decision of
    23.11, DM-133): ``reset`` of a profile -- its data back and seeded again;
    ``reset-only`` -- its data back alone; ``reset-all`` -- the data of every
    profile of the entry. The command runs as ``seed`` runs one -- a one-off
    container of the app of the current release. The machine touches no data
    itself: no service stopped, no database made again (that is ``db reset``
    alone). The step stands instead of ``seed``; it is the point of no return
    -- what the product took back is gone, and a red step after it needs a
    restore."""

    name = "seed_reset"
    title = "Reset the seeds"
    order = 4
    modes = COMMAND
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset({"image_current"})
    codes: ClassVar[dict[str, str]] = {
        **IMAGE_CODES,
        "no-app": "{stack} has no app to reset seeds in",
        "reset": "take back the seed {profile} of {entry} and seed it again",
        "reset-only": "take back the seed {profile} of {entry}",
        "reset-all": "take back every seed of {entry}",
    }

    def __init__(
        self,
        compose: ComposeStack,
        mode: Literal["reset", "reset-only", "reset-all"],
        command: str,
        profile: str | None = None,
    ) -> None:
        if (profile is None) != (mode == "reset-all"):
            raise ValueError("a profile goes with reset and reset-only alone")
        self.compose = compose
        self.mode = mode
        self.command = command
        self.profile = profile

    def _named(self) -> dict[str, Json]:
        return {} if self.profile is None else {"profile": self.profile}

    def check(self, ctx: StepContext) -> CheckResult:
        image_is_current(ctx, self.compose, config(ctx, self.compose))
        params: dict[str, Json] = {"entry": self.compose.entry, **self._named()}
        return CheckResult(True, local_code(self.mode, params), {})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        out(ctx, _seed_argv(self.compose, self.command), timeout=ctx.limits.seed)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        # the command's code 0, read by the runner: the product's command is
        # the whole of the act (as ``seed`` and ``project_verb``)
        return Verified(
            {"stack": self.compose.entry, "mode": self.mode, **self._named()}
        )


class SeedPlan(Step):
    """What ``seed`` would do without doing it: ``--dry-run`` (the command) and
    ``--list`` (every entry's profiles) -- no command runs (DM-86)."""

    order = 1
    modes = COMMAND

    def __init__(self, name: str, fact: dict[str, Json]) -> None:
        self.name = name
        self.fact = fact

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False, None, {})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError(f"{self.name} never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified(dict(self.fact))


# --- pass 3: a verb of the project ------------------------------------------------


class ProjectVerb(Step):
    """A verb of ``verbs`` (contract 3 rule 7, protocol 8.2) in its service of
    its entry (``entry``, by default the product's own). A running service:
    ``exec`` in its live container -- the current release's, no question of
    an image. A job of the entry (pass 4b): a one-off container, ``run --rm
    --no-deps``, on the ``.env`` and override of the release ``current`` --
    as the job runs on a deploy; a job built from the product's code is
    checked for its image first (``image-not-current``), one from a registry
    is not -- the machine neither builds nor labels it. Its code 0 and its
    output, whole, stdout and stderr in the order they came, are the fact:
    the machine runs it, knowing nothing of what it does (DM-86); the report
    shows the output (DM-309, the owner's word 14.12: not "done")."""

    name = "project_verb"
    title = "Run the project's command"
    order = 1
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"image_current"})
    codes: ClassVar[dict[str, str]] = {
        **IMAGE_CODES,
        "verb": "run the verb {verb} in {service} of {entry}",
        "service-down": ("{service} of {stack} does not run; the verb {verb} needs it"),
    }

    def __init__(
        self,
        compose: ComposeStack,
        *,
        verb: str,
        service: str,
        argv: Sequence[str],
        oneoff: bool = False,
        own: bool = True,
    ) -> None:
        self.compose = compose
        self.verb = verb
        self.service = service
        self.argv = list(argv)
        self.oneoff = oneoff
        self.own = own
        self.output: list[str] = []

    def check(self, ctx: StepContext) -> CheckResult:
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "service": self.service,
            "verb": self.verb,
        }
        if self.oneoff:
            document = config(ctx, self.compose)
            services = document.get("services")
            body = services.get(self.service) if isinstance(services, dict) else None
            if isinstance(body, dict) and "build" in body:
                image_is_current(ctx, self.compose, document, self.service)
        elif not running(ctx, self.compose, [self.service]):
            down = {
                "stack": self.compose.entry,  # a reason, not a doctor entry
                "service": self.service,
                "verb": self.verb,
            }
            raise StepFailed("service-down", down)
        return CheckResult(True, local_code("verb", params), {})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        how = ("run", "--rm", "--no-deps") if self.oneoff else ("exec", "-T")
        self.output = []
        joining = False  # the next piece goes on the last line (a long one)

        def keep(stream: Stream, line: str, cut: bool) -> None:
            nonlocal joining
            ctx.on_line(stream, line, cut)
            if joining:
                self.output[-1] += line
            else:
                self.output.append(line)
            joining = cut

        ctx.runner.run(
            self.compose.argv(*how, operands=(self.service, *self.argv)),
            timeout=ctx.limits.verb,
            on_line=keep,
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        fact: dict[str, Json] = {
            "verb": self.verb,
            "service": self.service,
            "exit_code": 0,
            "output": list[Json](self.output),
        }
        if not self.own:
            fact["entry"] = self.compose.entry
        if self.oneoff:
            fact["oneoff"] = True
        return Verified(fact)


# --- pass 4: start, stop, restart -----------------------------------------------


class _ServiceAction(Step):
    """``start``, ``stop`` or ``restart`` of an entry's services -- the same
    containers, on the same release; the jobs of the entry are none of them
    (they do not live between deploys). ``verify`` reads each one back:
    running after ``start`` and ``restart``, not after ``stop`` (DM-86)."""

    order = 1
    modes = COMMAND
    checks: ClassVar[frozenset[str]] = frozenset({"services_up"})

    action: ClassVar[str]

    def __init__(
        self, compose: ComposeStack, services: Sequence[str] | None = None
    ) -> None:
        self.compose = compose
        self.chosen = list(services) if services is not None else None

    def _services(self, ctx: StepContext) -> list[str]:
        if self.chosen is not None:
            return self.chosen
        services = config(ctx, self.compose).get("services")
        jobs = {
            j.service
            for j in self.compose.stack.stacks[self.compose.entry].jobs.values()
        }
        return sorted(set(services) - jobs) if isinstance(services, dict) else []

    def check(self, ctx: StepContext) -> CheckResult:
        services = self._services(ctx)
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "services": list[Json](services),
        }
        return CheckResult(
            bool(services),
            local_code(self.action, params) if services else None,
            {"services": list[Json](services)},
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        services = [str(s) for s in _list(check.data.get("services"))]
        out(
            ctx,
            self.compose.argv(self.action, operands=services),
            timeout=ctx.limits.stop,
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        services = [str(s) for s in _list(check.data.get("services"))]
        up = running(ctx, self.compose, services)
        wrong = up if self.action == "stop" else sorted(set(services) - set(up))
        if wrong:
            state = "running" if self.action == "stop" else "not running"
            params: dict[str, Json] = {
                "stack": self.compose.entry,
                "services": list[Json](wrong),
                "state": state,
            }
            refuse(ctx, "services_up", "failed", params)
        return Verified(
            {
                "stack": self.compose.entry,
                "services": list[Json](services),
                "running": list[Json](up),
            }
        )


class ServiceStart(_ServiceAction):
    name = "service_start"
    title = "Start services"
    action = "start"
    codes: ClassVar[dict[str, str]] = {
        "start": "start {services} of {entry}",
        "failed": "{services} of {stack} after start: {state}",
    }


class ServiceStop(_ServiceAction):
    name = "service_stop"
    title = "Stop services"
    action = "stop"
    codes: ClassVar[dict[str, str]] = {
        "stop": "stop {services} of {entry}",
        "failed": "{services} of {stack} after stop: {state}",
    }


class ServiceRestart(_ServiceAction):
    name = "service_restart"
    title = "Restart services"
    action = "restart"
    codes: ClassVar[dict[str, str]] = {
        "restart": "restart {services} of {entry}",
        "failed": "{services} of {stack} after restart: {state}",
    }


SERVICE_ACTIONS: dict[str, type[_ServiceAction]] = {
    "start": ServiceStart,
    "stop": ServiceStop,
    "restart": ServiceRestart,
}
