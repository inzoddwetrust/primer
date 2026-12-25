"""DM-87, part C, tier 1: the archives of ``persistent`` volumes.

- ``volume_dump`` (``backup``): each named volume of the entry's compose
  project, ``tar`` in a throwaway container of ``NGINX_IMAGE``; the archive is
  the box's only as a regular file (``own_copy``) -- a link out of the
  container is removed, unfollowed, and nothing on the box changes.
- ``volume_restore`` (``install --restore``): only into volumes that were not
  there or were empty; ``compose create``, then each archive of the entry into
  its volume; its number of files read back against the manifest.

Changed by DM-405, on the dispatcher's word 25.12: both steps read the compose
of the entry first -- the volume of its database is not theirs; the app here
names no database, and what the tests hold is as it was.

Changed by DM-414, on the dispatcher's word 25.12: ``THROWAWAY`` -- no
``--pull never``: the image is a registry's, by its digest, and a clean server
has to pull it. And ``volume_restore``: a volume with files in it is refused by
``check``, before ``create`` -- after it docker has put the files of the image
there -- and a volume is emptied before its archive.
"""

import hashlib
import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest
from data_support import blank_box
from test_verbs_data import CONFIG, config_call, lines
from test_verbs_data import compose as data_compose

from pridem.backup import PARTIAL, VolumeFile, record, seal
from pridem.events import Code
from pridem.interrupt import Interrupt
from pridem.runner import FakeCall, FakeRunner, OnLine, Result
from pridem.steps.base import StepContext, StepFailed
from pridem.steps.compose import ComposeStack
from pridem.steps.data import VolumeDump, VolumeRestore
from pridem.steps.edge import NGINX_IMAGE

VOLUME = "blank_files"
THROWAWAY = ("docker", "run", "--rm", "--network", "none")
# DM-228: the owner's layout -- volumes/<volume>.tar, no gzip
DUMP_SH = 'tar -cf "/to/$1.tar" -C /from . && find /from -type f | wc -l'
RESTORE_SH = (
    "find /to -mindepth 1 -delete && "
    'tar -xf "/from/$1.tar" -C /to && find /to -type f | wc -l'
)
LOOK_SH = 'found="$(ls -A /from)" || exit 1; [ -z "$found" ] || exit 3'


def _ctx(runner: FakeRunner, mode: str = "command") -> StepContext:
    return StepContext(runner, mode, "test", "x", lambda *_: None, Interrupt())  # type: ignore[arg-type]


def _listed(cs: ComposeStack, *volumes: str) -> FakeCall:
    argv = ("docker", "volume", "ls", "-q", "--filter",
            f"label=com.docker.compose.project={cs.project}")  # fmt: skip
    return FakeCall(argv, lines=lines(*volumes))


def _read(cs: ComposeStack) -> FakeCall:
    """``config`` of the entry, its app naming no ``DATABASE_URL`` (DM-405)."""
    services = dict(CONFIG["services"])  # type: ignore[arg-type]
    services["app"] = {"environment": {"OTHER": "x"}}
    return config_call(cs, {**CONFIG, "services": services})


def _tar_here(code: int = 0) -> FakeCall:
    argv = (*THROWAWAY, "--entrypoint", "sh", NGINX_IMAGE, "-c", "command -v tar")
    return FakeCall(argv, lines=lines("/bin/tar") if code == 0 else (), code=code)


class _Writes(FakeRunner):
    """The strict script; the ``tar`` of ``volume_dump`` leaves what ``make``
    says at the archive's path -- a file, or a link out of the container."""

    def __init__(self, *calls: FakeCall, make: Callable[[], None]) -> None:
        super().__init__(*calls)
        self.make = make

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float | None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        found = super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )
        if DUMP_SH in argv:
            self.make()
        return found


RUN = "2026-11-29T19:07:09Z-fdbe"
"""A run id as the machine makes them -- with colons, which ``-v`` takes for
its own separators ("too many colons", stand of DM-87 B+C): the commands
below are written as docker gets them, by literal, not by the code's form."""


def _dump_call(directory: Path, volume: str = VOLUME) -> FakeCall:
    argv = (*THROWAWAY,
            "--mount", f"type=volume,source={volume},target=/from,readonly",
            "--mount", f"type=bind,source={directory / 'volumes'},target=/to",
            "--entrypoint", "sh", NGINX_IMAGE, "-c", DUMP_SH, "sh", volume)  # fmt: skip
    return FakeCall(argv, lines=lines("2"))


def test_a_volume_is_archived_as_a_regular_file_with_its_manifest(
    tmp_path: Path,
) -> None:
    """The archive of ``blank_files``: a file -- 0600, its size, sha256 and two
    files recorded for the backup's manifest (DM-228: ``volumes/<volume>.tar``,
    one ``manifest.json``). The pair: the ``tar`` leaves a link out of the
    container -- ``container-file``, the link removed, the host's file as it
    was, nothing recorded."""
    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    directory = tmp_path / "opt" / "pridem" / "backups" / RUN
    archive = directory / "volumes" / f"{VOLUME}.tar"
    step = VolumeDump(cs, directory=directory)
    calls = [_read(cs), _listed(cs, VOLUME), _tar_here(), _dump_call(directory)]

    def write() -> None:
        archive.write_bytes(b"\x1f\x8b-archive")

    with _Writes(*calls, make=write) as r:
        found = step.check(_ctx(r))
        step.act(_ctx(r), found)
        fact = step.verify(_ctx(r), found).fact
    [manifest] = json.loads((directory / PARTIAL).read_text())["volumes"]
    digest = hashlib.sha256(b"\x1f\x8b-archive").hexdigest()
    assert manifest == {
        "entry": "blank",
        "volume": VOLUME,
        "file": f"volumes/{VOLUME}.tar",
        "sha256": digest,
        "bytes": 10,
        "files": 2,
    }
    assert fact == {"stack": "blank", "volumes": [manifest]}
    assert archive.stat().st_mode & 0o777 == 0o600
    # the pair: a link out of the container -- nothing on the box changes
    secret = tmp_path / "host-file"
    secret.write_bytes(b"of the host\n")
    secret.chmod(0o644)
    other = tmp_path / "second" / RUN
    archive = other / "volumes" / f"{VOLUME}.tar"
    step = VolumeDump(cs, directory=other)
    calls = [_read(cs), _listed(cs, VOLUME), _tar_here(), _dump_call(other)]
    with _Writes(*calls, make=lambda: os.symlink(secret, archive)) as r:
        found = step.check(_ctx(r))
        with pytest.raises(StepFailed) as failed:
            step.act(_ctx(r), found)
    assert failed.value.reason == Code(
        "container-file", {"stack": "blank", "path": str(archive)}
    )
    assert not os.path.lexists(archive)
    assert not (other / PARTIAL).exists()
    assert secret.read_bytes() == b"of the host\n"
    assert secret.stat().st_mode & 0o777 == 0o644


def test_no_tar_is_said_before_anything(tmp_path: Path) -> None:
    """``tar`` missing from the machine's image: ``no-tar`` in ``check``."""
    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    step = VolumeDump(cs, directory=tmp_path / "d")
    with FakeRunner(_read(cs), _listed(cs, VOLUME), _tar_here(code=1)) as runner:
        with pytest.raises(StepFailed) as failed:
            step.check(_ctx(runner))
    assert failed.value.reason == Code("no-tar", {"stack": "blank"})


def _archived(directory: Path, files: int = 2) -> None:
    """A backup with the archive of one volume and its ``manifest.json``."""
    (directory / "volumes").mkdir(parents=True)
    archive = directory / "volumes" / f"{VOLUME}.tar"
    archive.write_bytes(b"\x1f\x8b-archive")
    record(
        directory,
        VolumeFile(
            entry="blank",
            volume=VOLUME,
            file=f"volumes/{VOLUME}.tar",
            sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            bytes=10,
            files=files,
        ),
    )
    seal(
        directory,
        {
            "schema": 1,
            "server": "box-1",
            "role": "test",
            "made_at": "2026-11-10T21:00:00Z",
            "made_by": "machine 0.0.0.dev0",
            "composition": {},
        },
    )


def _on_the_box(*volumes: str) -> FakeCall:
    return FakeCall(("docker", "volume", "ls", "-q"), lines=lines(*volumes))


def _look_call(code: int) -> FakeCall:
    argv = (*THROWAWAY,
            "--mount", f"type=volume,source={VOLUME},target=/from,readonly",
            "--entrypoint", "sh", NGINX_IMAGE, "-c", LOOK_SH)  # fmt: skip
    return FakeCall(argv, code=code)


def _restore_call(directory: Path, *, files: str = "2") -> FakeCall:
    argv = (*THROWAWAY,
            "--mount", f"type=volume,source={VOLUME},target=/to",
            "--mount",
            f"type=bind,source={directory / 'volumes'},target=/from,readonly",
            "--entrypoint", "sh", NGINX_IMAGE, "-c", RESTORE_SH,
            "sh", VOLUME)  # fmt: skip
    return FakeCall(argv, lines=lines(files))


def test_a_volume_is_restored_only_into_an_empty_one(tmp_path: Path) -> None:
    """``compose create``, then the archive into its volume: two files, as the
    manifest. The pairs: a volume with files -- ``volume-not-empty``, nothing
    made and nothing unpacked; another count -- ``restored-differs``; an
    archive not what its manifest says -- ``archive-drift`` before any
    command."""
    blank_box(tmp_path)
    cs = data_compose(tmp_path)
    directory = tmp_path / "opt" / "pridem" / "backups" / RUN  # a backup of the machine
    _archived(directory)
    create = FakeCall(tuple(cs.argv("create")))
    step = VolumeRestore(cs, directory=directory)
    script = [_read(cs), _tar_here(), _on_the_box(), create, _restore_call(directory)]
    with FakeRunner(*script) as runner:
        found = step.check(_ctx(runner, "install"))
        step.act(_ctx(runner, "install"), found)
        fact = step.verify(_ctx(runner, "install"), found).fact
    assert fact == {"stack": "blank", "volumes": [{"volume": VOLUME, "files": 2}]}
    # a volume that is not empty
    step = VolumeRestore(cs, directory=directory)
    with FakeRunner(
        _read(cs), _tar_here(), _on_the_box(VOLUME), _look_call(3)
    ) as runner:
        with pytest.raises(StepFailed) as failed:
            step.check(_ctx(runner, "install"))
    assert failed.value.reason == Code(
        "volume-not-empty", {"stack": "blank", "volume": VOLUME}
    )
    # another count of files
    step = VolumeRestore(cs, directory=directory)
    with FakeRunner(
        _read(cs),
        _tar_here(),
        _on_the_box(),
        create,
        _restore_call(directory, files="1"),
    ) as runner:
        found = step.check(_ctx(runner, "install"))
        step.act(_ctx(runner, "install"), found)
        with pytest.raises(StepFailed) as failed:
            step.verify(_ctx(runner, "install"), found)
    assert failed.value.reason is not None
    assert failed.value.reason.code == "restored-differs"
    # an archive changed since its manifest
    (directory / "volumes" / f"{VOLUME}.tar").write_bytes(b"other")
    with FakeRunner() as runner, pytest.raises(StepFailed) as failed:
        VolumeRestore(cs, directory=directory).check(_ctx(runner, "install"))
    assert failed.value.reason is not None
    assert failed.value.reason.code == "archive-drift"
