"""The files of a release a container binds, by what they hold (DM-350).

The product's compose is read from its release (``releases/<name>``), so a
bind of a file of the release -- ``./prosody/mod_meet.lua`` -- has another
path on every release, and ``docker compose up`` recreates its service for a
path alone: a new tag of ``app`` restarted ``prosody`` and every meeting on
it. So the machine binds such a file -- or a directory -- from a place named by
what it holds: ``/opt/<stack>/binds/<fingerprint>/<name>``, a copy of it, made
by ``build`` before the override names it. The fingerprint is the sha256 of
its kind, its mode and its content (of a directory: of every entry in it, by
path); one that changes changes the path, and its service is recreated --
that one alone.

Not every bind goes there: one of more than ``LIMIT`` bytes, or a directory
with a link or anything but files and directories in it, stays bound from the
release as before (``kept``, with why) -- it is recreated with every release,
and ``build`` says so in a warning.

``build`` records the fingerprints of its entry's release in
``/opt/<stack>/binds/releases/<release>/<entry>``; ``gc`` keeps those of the
current and the previous release of a stack and what a container mounts, and
removes the rest."""

import hashlib
import os
import shutil
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from pridem.events import Json
from pridem.files import atomic_write

LIMIT = 32 * 1024 * 1024
"""The most bytes a file of a release, or a directory whole, is copied with."""
BINDS = "binds"
"""``/opt/<stack>/binds``: the copies, a directory per fingerprint."""
RECORDS = "releases"
"""``/opt/<stack>/binds/releases/<release>/<entry>``: the fingerprints a
release's entry binds, a line each."""
TEMP = ".tmp"
"""A copy being made: ``.<name>.tmp-<pid>`` beside where it goes."""
_BLOCK = 1 << 20


@dataclass(frozen=True)
class Placed:
    """A bind of the release and where the machine binds it from."""

    source: Path
    """The path in the release, as compose read it."""
    target: Path
    """``/opt/<stack>/binds/<fingerprint>/<name>``."""
    fingerprint: str


@dataclass(frozen=True)
class Kept:
    """A bind of the release that stays bound from the release."""

    service: str
    source: str
    why: str
    """``too-big``, ``link`` or ``special``."""


def home(root: Path, stack: str) -> Path:
    """``/opt/<stack>/binds``."""
    return root / "opt" / stack / BINDS


def _digest(path: Path) -> tuple[str, int]:
    """sha256 of a regular file's bytes, read in blocks, and its size."""
    found = hashlib.sha256()
    size = 0
    with path.open("rb") as file:
        while block := file.read(_BLOCK):
            found.update(block)
            size += len(block)
    return found.hexdigest(), size


def _entries(path: Path) -> Iterator[tuple[str, os.stat_result]]:
    """Every path under the directory ``path``, by its relative name, sorted,
    with its ``lstat``."""
    for entry in sorted(path.rglob("*")):
        yield str(entry.relative_to(path)), entry.lstat()


def fingerprint(path: Path) -> tuple[str, str | None]:
    """The fingerprint of a file or a directory -- or why it has none:
    ``(fingerprint, None)`` or ``("", why)``."""
    mode = path.lstat().st_mode
    found = hashlib.sha256()
    if stat.S_ISREG(mode):
        digest, size = _digest(path)
        if size > LIMIT:
            return "", "too-big"
        found.update(f"file {stat.S_IMODE(mode):o} {digest}\n".encode())
        return found.hexdigest(), None
    if not stat.S_ISDIR(mode):
        return "", "special"
    found.update(f"dir {stat.S_IMODE(mode):o}\n".encode())
    total = 0
    for name, entry in _entries(path):
        if stat.S_ISLNK(entry.st_mode):
            return "", "link"
        if stat.S_ISDIR(entry.st_mode):
            found.update(f"{name}\0dir {stat.S_IMODE(entry.st_mode):o}\n".encode())
            continue
        if not stat.S_ISREG(entry.st_mode):
            return "", "special"
        digest, size = _digest(path / name)
        total += size
        if total > LIMIT:
            return "", "too-big"
        line = f"{name}\0file {stat.S_IMODE(entry.st_mode):o} {digest}\n"
        found.update(line.encode())
    return found.hexdigest(), None


def _within(path: Path, release: Path) -> bool:
    real = Path(os.path.realpath(path))
    base = Path(os.path.realpath(release))
    if not real.is_relative_to(base):
        return False
    return not any(part.lower() == ".git" for part in real.relative_to(base).parts)


def placed(
    root: Path, stack: str, release: Path, document: Mapping[str, Json]
) -> tuple[dict[str, Placed], list[Kept]]:
    """The binds of the release in ``document`` (``config`` of an entry) that
    go by their fingerprint, by their source as ``config`` prints it; and
    those that stay bound from the release, with why."""
    found: dict[str, Placed] = {}
    kept: list[Kept] = []
    services = document.get("services")
    for service, body in sorted(
        (services if isinstance(services, dict) else {}).items()
    ):
        volumes = body.get("volumes") if isinstance(body, dict) else None
        for volume in volumes if isinstance(volumes, list) else []:
            if not isinstance(volume, dict) or volume.get("type") != "bind":
                continue
            source = str(volume.get("source", ""))
            path = Path(source)
            if source in found or not _within(path, release) or not path.exists():
                continue
            real = Path(os.path.realpath(path))
            if real == Path(os.path.realpath(release)):
                kept.append(Kept(service, source, "release"))
                continue
            print_, why = fingerprint(real)
            if why is not None:
                kept.append(Kept(service, source, why))
                continue
            target = home(root, stack) / print_ / path.name
            found[source] = Placed(real, target, print_)
    return found, kept


def place(item: Placed) -> None:
    """The copy of ``item`` at its target, made once: beside it under a
    temporary name, then renamed -- a copy there is never a part of one."""
    if item.target.exists():
        return
    item.target.parent.mkdir(parents=True, exist_ok=True)
    temporary = item.target.parent / f".{item.target.name}{TEMP}-{os.getpid()}"
    if temporary.is_dir():
        shutil.rmtree(temporary)
    temporary.unlink(missing_ok=True)
    if item.source.is_dir():
        shutil.copytree(item.source, temporary, symlinks=True)
        shutil.copystat(item.source, temporary)
    else:
        shutil.copy2(item.source, temporary)
    os.replace(temporary, item.target)


def record(root: Path, stack: str, release: str, entry: str, prints: list[str]) -> None:
    """The fingerprints the entry of ``release`` binds, for ``gc``."""
    path = home(root, stack) / RECORDS / release / entry
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, "".join(f"{p}\n" for p in sorted(set(prints))), 0o644)


def recorded(root: Path, stack: str, release: str) -> set[str]:
    """The fingerprints every entry of ``release`` of ``stack`` binds."""
    directory = home(root, stack) / RECORDS / release
    if not directory.is_dir():
        return set()
    return {
        line.strip()
        for path in directory.iterdir()
        if path.is_file()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }


def is_recorded(
    root: Path, stack: str, release: str, entry: str, prints: list[str]
) -> bool:
    """The record of the entry of ``release`` is the one ``record`` writes."""
    path = home(root, stack) / RECORDS / release / entry
    wanted = "".join(f"{p}\n" for p in sorted(set(prints)))
    return path.is_file() and path.read_text(encoding="utf-8") == wanted
