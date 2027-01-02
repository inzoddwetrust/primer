"""The backups of the box, given to the Panel by the agent (DM-228).

A backup the button or the timer made (a run of ``backup``, ``/opt/pridem/
backups/<run_id>/`` with its ``manifest.json``) goes to the Panel, which
keeps it off the server, encrypted by its own key: ``POST backups`` with its
manifest -- the Panel answers its id and the files it holds whole already --
then each other file as a stream, ``PUT backups/<id>/files/<file>`` signed by
its sha256, then ``POST backups/<id>/done``. Only then is the backup given:
its run goes into ``agent/backups.json`` (0600, written whole by a rename, by
the agent alone). A Panel away, a cut, a refusal -- the backup stays not given
and goes again on a later round of the agent's loop of the backups
(``pridem/agent/service.py``, DM-440), the oldest first; the files the Panel
has whole are not sent twice. A ``done`` whose answer was lost: the Panel has
every file and answers ``409`` to the next one -- the backup is complete there,
and is recorded.

What is given is not removed here: the run of ``backup`` removes, under the
box's lock, every backup given but the newest (``backup_prune``). The box keeps
the last backup given and every one not given.

Backups of other runs -- ``db dump``, ``dump_before_migrate`` -- are the
box's own and are not given.
"""

from collections.abc import Callable
from pathlib import Path

from pridem.agent.client import Unread
from pridem.backup import (
    MANIFEST,
    BackupDamaged,
    DatabaseFile,
    Given,
    VolumeFile,
    made_by_backup,
    read_given,
    read_manifest,
    write_given,
)
from pridem.protocol import BackupOffer

BACKUPS = "backups"


def waiting(root: Path) -> list[str]:
    """The backups of ``backup`` not given yet, oldest first."""
    home = root / BACKUPS
    if not home.is_dir():
        return []
    done = set(read_given(root).given)
    return [
        path.name
        for path in sorted(home.iterdir())
        if path.is_dir()
        and not path.is_symlink()
        and (path / MANIFEST).is_file()
        and path.name not in done
        and made_by_backup(root, path.name)
        and _holds(path)
    ]


def _holds(directory: Path) -> bool:
    """A backup with a file: one of nothing (the policy off, no database, no
    volume) is not given -- its run says why."""
    try:
        manifest = read_manifest(directory)
    except BackupDamaged:
        return True  # said, and not given, by give
    return bool(manifest.databases or manifest.volumes)


class Giver:
    """What the agent asks of the Panel to give a backup -- its client."""

    def __init__(
        self,
        offer: Callable[[BackupOffer], tuple[str, list[str]]],
        upload: Callable[[str, str, Path, str], None],
        done: Callable[[str], None],
    ) -> None:
        self.offer = offer
        self.upload = upload
        self.done = done


def record_given(root: Path, run_id: str) -> None:
    """``run_id`` among the backups given."""
    before = read_given(root)
    write_given(root, Given(given=sorted({*before.given, run_id})))


def give(
    root: Path,
    run_id: str,
    giver: Giver,
    say: Callable[[str], None],
    record: Callable[[Path, str], None] = record_given,
) -> bool:
    """One backup to the Panel: offered, every file it has not sent, done --
    then recorded by ``record``. ``False`` -- its manifest does not read: it is
    not given (and said); a failed request, a file that is gone raise to the
    agent's loop."""
    directory = root / BACKUPS / run_id
    try:
        manifest = read_manifest(directory)
    except BackupDamaged as damaged:
        say(f"backup {run_id}: {damaged}: not given")
        return False
    backup_id, have = giver.offer(BackupOffer(run_id=run_id, manifest=manifest))
    files: list[DatabaseFile | VolumeFile] = [*manifest.databases, *manifest.volumes]
    for item in files:
        if item.file in have:
            continue
        giver.upload(backup_id, item.file, directory / item.file, item.sha256)
    try:
        giver.done(backup_id)
    except Unread as answer:
        # the Panel held every file before this offer: its 409 is "complete"
        if answer.status != 409 or any(item.file not in have for item in files):
            raise
    record(root, run_id)
    sent = sum(item.bytes for item in files if item.file not in have)
    say(f"backup {run_id}: given to the Panel as {backup_id} ({sent} bytes sent)")
    return True
