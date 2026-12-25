"""A backup of a server: one directory, one ``manifest.json`` (DM-228).

The owner's layout (03.12), the one the machine writes and reads -- by the
button, by its timer, by hand, and of a server without the machine
(``backup seal``)::

    <directory>/
        db-<entry>.dump        pg_dump -Fc of the database of an entry
        volumes/<volume>.tar   tar of a named volume of a persistent entry,
                               its database's not among them
        manifest.json          what is in it: last

The database of an entry is in its dump alone (DM-405): the volume of the
service its ``DATABASE_URL`` names is not archived, and a restore takes no
such archive from a backup made before that -- the files of a running Postgres
are no copy of it, and they open with the password of the box they come from.
The form of the manifest is the same: a volume of it is a file like any other,
read against its size and sha256.

``manifest.json`` names the server, its role, when and by what the backup was
made, the composition of the box, and every file -- its size and sha256, a
dump's alembic revision and number of entries. It is written last, by a
rename: a directory without it is no backup (the steps that dump record their
files in ``.manifest.partial.json`` first). A backup is taken by its manifest
alone -- one the Panel gives, one a person laid by hand: the files are read
against it, size and sha256, before anything on the box is stopped
(``problems``).

``python -m pridem.backup --export`` writes its JSON Schema to
``contract/schema/backup-manifest.v1.json``.
"""

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Annotated, Literal

from pydantic import ConfigDict, Field, ValidationError, model_validator

from pridem.contract import SCHEMA_DIR, ContractSchema, Strict, schema_text
from pridem.report.schema import Moment

MANIFEST = "manifest.json"
PARTIAL = ".manifest.partial.json"
"""What the dumping steps recorded so far; the seal renames it ``MANIFEST``."""
VOLUMES = "volumes"
BACKUP_MANIFEST_SCHEMA = "backup-manifest.v1.json"
MODE = 0o600

Name = Annotated[str, Field(min_length=1, max_length=200)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def dump_file(entry: str) -> str:
    """The file of the database of ``entry`` in a backup."""
    return f"db-{entry}.dump"


def volume_file(volume: str) -> str:
    """The file of a volume in a backup."""
    return f"{VOLUMES}/{volume}.tar"


class DatabaseFile(Strict):
    """The dump of the database of an entry."""

    entry: Name
    stack: Name
    file: Name
    bytes: Annotated[int, Field(ge=0)]
    sha256: Sha256
    toc: Annotated[int, Field(ge=0)] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    """The entries ``pg_restore --list`` reads in it: 0 -- an empty database;
    absent -- a backup of a server without the machine (``made_by:
    foreign``, DM-228 B4): ``pg_restore`` of the restore reads it."""
    release: str | None = Field(default=None, exclude_if=lambda v: v is None)
    commit: str | None = Field(default=None, exclude_if=lambda v: v is None)
    alembic_head: str | None = Field(default=None, exclude_if=lambda v: v is None)
    """The database's alembic revision; absent -- not read (DM-186, E11)."""


class VolumeFile(Strict):
    """The archive of a named volume of an entry."""

    entry: Name
    volume: Name
    file: Name
    bytes: Annotated[int, Field(ge=0)]
    sha256: Sha256
    files: int
    """The files in the volume when it was archived; -1 -- not counted."""


class BackupManifest(Strict):
    """``manifest.json`` of a backup (see the module)."""

    model_config = ConfigDict(serialize_by_alias=True, validate_by_alias=True)

    schema_: Literal[1] = Field(alias="schema")
    server: Name
    role: Literal["test", "prod", "preview", "unknown"]
    made_at: Moment
    made_by: Name
    """``machine <version>``, or ``foreign`` -- dumps of a server without the
    machine, sealed by ``backup seal`` (DM-228 B4)."""
    run_id: str | None = Field(default=None, exclude_if=lambda v: v is None)
    composition: dict[str, str]
    databases: list[DatabaseFile]
    volumes: list[VolumeFile]

    @model_validator(mode="after")
    def _toc_of_the_machine(self) -> "BackupManifest":
        """A dump the machine made carries its table of contents; only a
        backup of a server without the machine may lack it."""
        if self.made_by != FOREIGN and any(d.toc is None for d in self.databases):
            raise ValueError("a dump of the machine carries its toc")
        return self


FOREIGN = "foreign"
"""``made_by`` of a backup of a server without the machine (``backup seal``)."""
DUMP_MAGIC = b"PGDMP"
"""The first bytes of a dump of ``pg_dump -Fc``."""


def sealable(directory: Path) -> tuple[list[str], list[str]]:
    """The entries of the dumps a person laid in ``directory`` -- every
    ``db-<entry>.dump`` -- and what is wrong: a dump not a regular file, empty,
    or not of ``pg_dump -Fc``; nothing to seal. ``([], [...])`` -- not sealed."""
    found: list[str] = []
    wrong: list[str] = []
    for path in sorted(directory.glob("db-*.dump")):
        if path.is_symlink() or not path.is_file():
            wrong.append(f"{path.name}: not a regular file")
            continue
        with path.open("rb") as handle:
            head = handle.read(len(DUMP_MAGIC))
        if head != DUMP_MAGIC:
            wrong.append(f"{path.name}: not a dump of pg_dump -Fc")
            continue
        found.append(path.name.removeprefix("db-").removesuffix(".dump"))
    if not found and not wrong:
        wrong.append("no db-<entry>.dump in it")
    return (found, []) if not wrong else ([], wrong)


def seal_foreign(
    directory: Path, *, server: str, role: str, made_at: str
) -> BackupManifest:
    """``backup seal`` (DM-228 B4): the dumps a person laid -- of a server
    without the machine -- made a backup of the machine's form: each recorded
    by its size and sha256 (no ``toc``, no revision: the restore's
    ``pg_restore`` and ``migrate`` read them), the manifest written last."""
    # the seal is of what lies now: a manifest of before goes first, sealed or
    # not -- a directory that does not seal is no backup
    (directory / MANIFEST).unlink(missing_ok=True)
    (directory / PARTIAL).unlink(missing_ok=True)
    entries, wrong = sealable(directory)
    if wrong:
        raise BackupDamaged("; ".join(wrong))
    for entry in entries:
        path = directory / dump_file(entry)
        record(
            directory,
            DatabaseFile(
                entry=entry,
                stack=entry,
                file=dump_file(entry),
                bytes=path.stat().st_size,
                sha256=sha256_of(path),
            ),
        )
    head: dict[str, object] = {
        "schema": 1,
        "server": server,
        "role": role,
        "made_at": made_at,
        "made_by": FOREIGN,
        "composition": {},
    }
    return seal(directory, head)


class BackupDamaged(ValueError):
    """A manifest that is not one, or none."""


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write(path: Path, text: str) -> None:
    """``text`` into ``path`` 0600 by a rename -- whole or not at all."""
    temp = path.with_name(path.name + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, MODE)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)


def record(directory: Path, item: DatabaseFile | VolumeFile) -> None:
    """``item`` into the partial manifest of ``directory``: one per file."""
    path = directory / PARTIAL
    found: dict[str, list[dict[str, object]]] = {"databases": [], "volumes": []}
    if path.is_file():
        found = json.loads(path.read_text(encoding="utf-8"))
    kind = "databases" if isinstance(item, DatabaseFile) else "volumes"
    kept = [one for one in found[kind] if one.get("file") != item.file]
    found[kind] = [*kept, item.model_dump(mode="json")]
    _write(path, json.dumps(found, indent=2) + "\n")


def seal(directory: Path, head: Mapping[str, object]) -> BackupManifest:
    """``manifest.json`` of ``directory``: ``head`` -- server, role, made_at,
    made_by, run_id, composition -- and every file recorded; the partial one
    goes. The manifest is the last file written. A run that seals twice --
    ``dump_before_migrate`` of two entries into one directory -- keeps the
    files of the first seal."""
    path = directory / PARTIAL
    recorded: dict[str, list[dict[str, object]]] = {"databases": [], "volumes": []}
    if path.is_file():
        recorded = json.loads(path.read_text(encoding="utf-8"))
    files: dict[str, list[dict[str, object]]] = {"databases": [], "volumes": []}
    if (directory / MANIFEST).is_file():  # a second seal of one run: kept, joined
        before = read_manifest(directory)
        files = {
            "databases": [d.model_dump(mode="json") for d in before.databases],
            "volumes": [v.model_dump(mode="json") for v in before.volumes],
        }
    for kind in ("databases", "volumes"):
        new = {str(one["file"]) for one in recorded[kind]}
        files[kind] = [o for o in files[kind] if o["file"] not in new] + recorded[kind]
    # by its JSON: a manifest is a JSON document, its times are strings
    manifest = BackupManifest.model_validate_json(json.dumps({**head, **files}))
    _write(directory / MANIFEST, manifest.model_dump_json(by_alias=True, indent=2))
    path.unlink(missing_ok=True)
    return manifest


def read_manifest(directory: Path) -> BackupManifest:
    """The manifest of a backup; ``BackupDamaged`` -- none, or not one."""
    path = directory / MANIFEST
    try:
        return BackupManifest.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        raise BackupDamaged(f"{directory} has no {MANIFEST}") from None
    except ValidationError as error:
        problems = ", ".join(
            ".".join(str(p) for p in e["loc"]) + f" {e['type']}" for e in error.errors()
        )
        raise BackupDamaged(f"{path} is not a manifest: {problems}") from None


def problems(directory: Path, manifest: BackupManifest) -> list[str]:
    """What of the files is not what the manifest says -- size first, then
    sha256 (a file of another size is never read through); a file of a
    path outside the directory is refused, never read. ``[]`` -- the backup
    is whole."""
    found: list[str] = []
    root = directory.resolve()
    items: list[DatabaseFile | VolumeFile] = [*manifest.databases, *manifest.volumes]
    for item in items:
        path = (directory / item.file).resolve()
        if root not in path.parents:
            found.append(f"{item.file}: outside the backup")
            continue
        if path.is_symlink() or not path.is_file():
            found.append(f"{item.file}: missing")
            continue
        if path.stat().st_size != item.bytes:
            found.append(f"{item.file}: {path.stat().st_size} bytes, not {item.bytes}")
            continue
        if sha256_of(path) != item.sha256:
            found.append(f"{item.file}: sha256 differs")
    return found


# --- what the agent gave the Panel (DM-228) --------------------------------------

GIVEN = Path("agent") / "backups.json"
"""Under the box's home: the runs of ``backup`` given to the Panel -- written by
the agent alone (``pridem/agent/backups.py``), read by ``backup_prune``."""
BY_BACKUP = "backup"


class Given(Strict):
    """``agent/backups.json``: the runs of ``backup`` given to the Panel."""

    given: list[str] = Field(default_factory=list)


def read_given(box_root: Path) -> Given:
    """The runs given; none -- no file, or one that does not read (the
    agent offers again: the Panel answers what it has)."""
    try:
        return Given.model_validate_json((box_root / GIVEN).read_bytes())
    except (FileNotFoundError, ValidationError):
        return Given()


def write_given(box_root: Path, given: Given) -> None:
    path = box_root / GIVEN
    path.parent.mkdir(mode=0o700, exist_ok=True)
    _write(path, given.model_dump_json() + "\n")


def made_by_backup(box_root: Path, run_id: str) -> bool:
    """The run is one of ``backup`` -- the button, the timer: its verdict in
    ``history/`` says so. Another run's backup (``db dump``) is the box's
    own."""
    try:
        verdict = json.loads((box_root / "history" / f"{run_id}.json").read_text())
    except (OSError, ValueError):
        return False
    return isinstance(verdict, dict) and verdict.get("verb") == BY_BACKUP


def rendered_schema() -> str:
    return schema_text(
        BackupManifest.model_json_schema(
            by_alias=True, mode="validation", schema_generator=ContractSchema
        ),
        "backup manifest v1",
    )


def main(argv: Sequence[str]) -> int:
    """``--export`` writes the schema of a manifest to ``contract/schema/``."""
    parser = argparse.ArgumentParser(prog="python -m pridem.backup")
    parser.add_argument("--export", action="store_true", required=True)
    parser.parse_args(argv)
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    target = SCHEMA_DIR / BACKUP_MANIFEST_SCHEMA
    target.write_text(rendered_schema(), encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
