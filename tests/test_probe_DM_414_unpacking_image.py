"""The probes of DM-414 (the owner's word 25.12): ``install --restore`` on a
server with no image and no volume.

The image. The throwaway container that archives and unpacks volumes runs on
``NGINX_IMAGE``, an image of a registry pinned by its digest. On a clean server
nobody has pulled it yet -- ``nginx`` comes later -- so ``docker run`` pulls it
itself; there, it asks no registry (docker 29.10, measured). An image the
machine built is still never one of a registry. The commands are written as
docker gets them, by literal.

The volume. ``compose create`` leaves in a new volume, and in an empty one, what
the image has at the mount (measured): ``_Docker`` below does the same and runs
the scripts of the containers for real, on directories -- what is held here is
what the volumes hold after, not the form of a command.
"""

import ast
import hashlib
import json
import re
import tarfile
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from data_support import STACK
from plan_support import ListSink
from report_support import build
from test_probe_DM_405_database_volume import (
    DUMP_SH,
    FILES,
    NO_VOLUME,
    REPLACE_SH,
    _backup,
    _box,
    _config,
    _ctx,
    _listed,
    _Tars,
)
from test_restore_install_DM_87 import HEAD as MANIFEST
from test_verbs_data import RUN_ID, config_call

import pridem
from pridem.backup import VolumeFile, record, seal
from pridem.events import Code, Json, PlanOutcome, Secrets
from pridem.interrupt import Interrupt
from pridem.plan import Plan, StackSteps
from pridem.report.catalog import ENGLISH, with_steps
from pridem.report.codes import ExitCode
from pridem.report.render import render_report
from pridem.runner import (
    CommandFailed,
    FakeCall,
    FakeRunner,
    OnLine,
    Result,
    Stream,
    SubprocessRunner,
)
from pridem.steps.base import NO_PULL, Step, StepContext, StepFailed
from pridem.steps.compose import ComposeStack
from pridem.steps.data import VolumeDump, VolumeReplace, VolumeRestore, backups_dir

IMAGE = (
    "nginx:1.30.6-alpine@sha256:"
    "47928bf67eb62a1863cb08d9ecb52d3e704304ba614eaee17884204677702951"
)
PULLED = (
    f"Unable to find image '{IMAGE}' locally",
    "94819c408d5e: Pulling fs layer",
    "94819c408d5e: Pull complete",
    "Status: Downloaded newer image for nginx",
    "77",
)
"""What docker says of a pull, on stderr (measured) -- and a line of digits
alone, which the count of files must not take."""
NO_REGISTRY = (
    "docker: Error response from daemon: failed to resolve reference "
    '"docker.io/library/nginx": failed to do request'
)


def _throwaway(script: str, volume: str, *mounts: str) -> tuple[str, ...]:
    binds = [word for mount in mounts for word in ("--mount", mount)]
    return ("docker", "run", "--rm", "--network", "none", *binds,
            "--entrypoint", "sh", IMAGE, "-c", script, "sh", volume)  # fmt: skip


def _said(*stdout: str) -> tuple[tuple[Stream, str], ...]:
    """The answer of a container whose image this command pulled."""
    return (
        *((Stream.STDERR, line) for line in PULLED[:-1]),
        *((Stream.STDOUT, line) for line in stdout),
        (Stream.STDERR, PULLED[-1]),
    )


def _tar(*, registry: bool = True) -> FakeCall:
    argv = ("docker", "run", "--rm", "--network", "none",
            "--entrypoint", "sh", IMAGE, "-c", "command -v tar")  # fmt: skip
    if registry:
        return FakeCall(argv, lines=_said("/bin/tar"))
    return FakeCall(argv, lines=((Stream.STDERR, NO_REGISTRY),), code=125)


# --- 1: the image is pulled when it is not there -----------------------------------


def _dump(cs: ComposeStack, directory: Path) -> tuple[Step, list[FakeCall]]:
    into = f"type=bind,source={directory / 'volumes'},target=/to"
    argv = _throwaway(
        DUMP_SH, FILES, f"type=volume,source={FILES},target=/from,readonly", into
    )
    calls = [_listed(FILES), _tar(), FakeCall(argv, lines=_said("2"))]
    return VolumeDump(cs, directory=directory, dumped=True), calls


def _unpack(script: str, directory: Path) -> FakeCall:
    source = f"type=bind,source={directory / 'volumes'},target=/from,readonly"
    argv = _throwaway(script, FILES, f"type=volume,source={FILES},target=/to", source)
    return FakeCall(argv, lines=_said("2"))


def _restore(cs: ComposeStack, directory: Path) -> tuple[Step, list[FakeCall]]:
    create = FakeCall(tuple(cs.argv("create")))
    calls = [_tar(), NO_VOLUME, create, _unpack(REPLACE_SH, directory)]
    return VolumeRestore(cs, directory=directory), calls


def _replace(cs: ComposeStack, directory: Path) -> tuple[Step, list[FakeCall]]:
    stop, start = (FakeCall(tuple(cs.argv(verb))) for verb in ("stop", "start"))
    calls = [_tar(), stop, _unpack(REPLACE_SH, directory), start]
    return VolumeReplace(cs, directory=directory), calls


Made = Callable[[ComposeStack, Path], tuple[Step, list[FakeCall]]]


@pytest.mark.parametrize("made", [_dump, _restore, _replace])
def test_probe_DM_414_the_image_is_pulled_by_its_digest(
    tmp_path: Path, made: Made
) -> None:
    """``backup``, ``install --restore`` and ``restore``: the container of
    ``NGINX_IMAGE``, by its digest, with no word against a pull -- the script
    is strict, each command written out -- and what docker says of the pull is
    not taken for the number of files."""
    assert re.search(r"@sha256:[0-9a-f]{64}$", IMAGE)
    cs = _box(tmp_path)
    directory = _backup(tmp_path, FILES)
    step, calls = made(cs, directory)
    with _Tars(config_call(cs, _config()), *calls) as runner:
        ctx = _ctx(runner, "install" if made is _restore else "command")
        found = step.check(ctx)
        step.act(ctx, found)
        fact = step.verify(ctx, found).fact
    volumes = fact["volumes"]
    assert isinstance(volumes, list) and len(volumes) == 1
    [volume] = volumes
    assert isinstance(volume, dict)
    assert (volume["volume"], volume["files"]) == (FILES, 2)


# --- 2: the image is there ------------------------------------------------------------


def test_probe_DM_414_an_image_on_the_box_asks_no_registry(tmp_path: Path) -> None:
    """The image there, docker asks no registry -- unless told to: no command
    of the three steps says ``pull`` in any form. That docker keeps its word
    was measured on the live one (no request came to the registry)."""
    cs = _box(tmp_path)
    directory = _backup(tmp_path, FILES)
    for made in (_dump, _restore, _replace):
        step, calls = made(cs, directory)
        with _Tars(config_call(cs, _config()), *calls) as runner:
            ctx = _ctx(runner, "install" if made is _restore else "command")
            step.act(ctx, step.check(ctx))
            ran = [argv for argv in runner.calls if IMAGE in argv]
        assert len(ran) == 2, ran  # the look for tar and the archive
        assert not [word for argv in ran for word in argv if "pull" in word]


# --- 3: no registry, no image ---------------------------------------------------------


def _install(step: Step, runner: FakeRunner) -> tuple[PlanOutcome, ListSink]:
    ticks, sink = count(), ListSink()
    outcome = Plan(
        [StackSteps("blank", [step], root=True)],
        mode="install",
        role="test",
        runner=runner,
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 25, tzinfo=UTC),
    ).run()
    return outcome, sink


def test_probe_DM_414_no_registry_is_red_before_create(tmp_path: Path) -> None:
    """The image is not on the box and the registry does not answer: red on
    the first command of the step -- the script holds no ``create`` and no
    unpacking -- and the report shows docker's own line. The pair: the same
    step again, the registry back -- green, the volume unpacked."""
    cs = _box(tmp_path)
    directory = _backup(tmp_path, FILES)
    config = config_call(cs, _config())
    with FakeRunner(config, _tar(registry=False)) as runner:
        outcome, sink = _install(VolumeRestore(cs, directory=directory), runner)
    assert outcome.code is ExitCode.FAILED
    [step] = outcome.steps
    assert step.reason is not None and step.reason.code == "command-failed"
    assert step.reason.params["exit_code"] == 125
    catalog = with_steps(ENGLISH, [("volume_restore", VolumeRestore.codes)])
    report = render_report(build(outcome), sink.lines(), Secrets(()), catalog)
    assert NO_REGISTRY in report

    again, calls = _restore(cs, directory)
    with FakeRunner(config, *calls) as runner:
        outcome, _ = _install(again, runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = outcome.steps[0].verify
    assert fact == {"stack": "blank", "volumes": [{"volume": FILES, "files": 2}]}


# --- 4: an image the machine built ----------------------------------------------------

BUILT = {
    ("steps/data.py", "_toc"),
    ("steps/env.py", "_derive"),
    ("steps/packages.py", "_validate"),
    ("steps/services.py", "_validate"),
    ("steps/types.py", "_generate"),
}
"""Where a container runs on an image of the box alone: the dump's table of
contents in the database's image, a derived key, a package, a service's data,
the types."""


def _never_pulled() -> set[tuple[str, str]]:
    """The functions of the machine whose command takes in ``NO_PULL``."""
    root = Path(pridem.__file__).parent
    found: set[tuple[str, str]] = set()
    for path in sorted(root.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.FunctionDef):
                continue
            for inner in ast.walk(node):
                if isinstance(inner, ast.Starred) and any(
                    isinstance(name, ast.Name) and name.id == "NO_PULL"
                    for name in ast.walk(inner)
                ):
                    found.add((path.relative_to(root).as_posix(), node.name))
    return found


def test_probe_DM_414_an_image_the_machine_built_is_never_pulled() -> None:
    """``--pull never`` stays in each of its five places, and nowhere is it
    written by hand; ``pull_policy: never`` of a built service is held by
    ``test_release_image.py``."""
    assert NO_PULL == ("--pull", "never")
    assert _never_pulled() == BUILT
    root = Path(pridem.__file__).parent
    by_hand = [
        path.relative_to(root).as_posix()
        for path in sorted(root.rglob("*.py"))
        if '"--pull"' in path.read_text(encoding="utf-8")
    ]
    assert by_hand == ["steps/base.py"]


# --- 5, 6, 7: what a volume holds ---------------------------------------------------

OTHER = "blank_other"
OF_THE_IMAGE = {"index.html": "image", "sub/page.html": "image"}
NOBODY = Interrupt()


def _write(root: Path, files: Mapping[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)


def _tree(root: Path) -> dict[str, str | None]:
    """Everything under ``root``: a file -- its text, a directory -- ``None``."""
    return {
        path.relative_to(root).as_posix(): None if path.is_dir() else path.read_text()
        for path in root.rglob("*")
    }


class _Docker:
    """The volumes of a box as directories: ``compose create`` makes those of
    the entry and copies ``image`` into each that is empty, a container's
    script runs under ``sh`` with its mounts put in. A command it does not know
    is an error."""

    def __init__(self, root: Path, image: Mapping[str, str]) -> None:
        self.root = root
        self.image = image
        self.unlabelled: set[str] = set()
        self.unreadable = False
        self.created = 0
        root.mkdir()

    def volume(self, name: str, files: Mapping[str, str]) -> Path:
        (self.root / name).mkdir()
        _write(self.root / name, files)
        return self.root / name

    def _create(self) -> None:
        self.created += 1
        for name in (FILES, OTHER):
            (self.root / name).mkdir(exist_ok=True)
            if not any((self.root / name).iterdir()):
                _write(self.root / name, self.image)

    def _container(self, argv: Sequence[str], on_line: OnLine) -> int:
        at: dict[str, str] = {}
        flags = [n for n, word in enumerate(argv) if word == "--mount"]
        for mount in (argv[n + 1] for n in flags):
            said = dict(part.partition("=")[::2] for part in mount.split(","))
            source = said["source"]
            if said["type"] == "volume":
                (self.root / source).mkdir(exist_ok=True)
                source = str(self.root / source)
            at[said["target"]] = source + ("/gone" if self.unreadable else "")
        words = list(argv[argv.index("-c") + 1 :])
        script = re.sub(r"/(?:from|to)\b", lambda m: at[m[0]], words[0])
        codes = tuple(range(256))
        ran = SubprocessRunner().run(
            ["sh", "-c", script, *words[1:]], expect=codes, timeout=60, on_line=on_line
        )
        return ran.code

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
        code, said = 0, []
        if "config" in argv:
            document = _config()
            document["volumes"] = {
                **document["volumes"],  # type: ignore[dict-item]
                "other": {"name": OTHER},
            }
            said = [json.dumps(document)]
        elif list(argv[:4]) == ["docker", "volume", "ls", "-q"]:
            said = sorted(path.name for path in self.root.iterdir())
            if len(argv) > 4:  # by a label: those compose made alone
                said = [name for name in said if name not in self.unlabelled]
        elif argv[-1] == "create":
            self._create()
        elif list(argv[:2]) == ["docker", "run"]:
            code = self._container(argv, on_line)
        else:
            raise AssertionError(f"not a command of volume_restore: {argv}")
        for line in said:
            on_line(Stream.STDOUT, line, False)
        if code not in expect:
            raise CommandFailed(tuple(argv), code, expect, ())
        return Result(tuple(argv), code)


def _archives(root: Path, **volumes: Mapping[str, str]) -> Path:
    """A backup with a real archive of each volume, as ``volume_dump`` makes."""
    directory = backups_dir(root / "opt" / "pridem", RUN_ID)
    (directory / "volumes").mkdir(parents=True)
    for volume, files in volumes.items():
        source = root / "source" / volume
        source.mkdir(parents=True)
        _write(source, files)
        archive = directory / "volumes" / f"{volume}.tar"
        with tarfile.open(archive, "w") as tar:
            tar.add(source, ".")
        item = VolumeFile(
            entry=STACK,
            volume=volume,
            file=f"volumes/{volume}.tar",
            sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            bytes=archive.stat().st_size,
            files=len(files),
        )
        record(directory, item)
    seal(directory, MANIFEST)
    return directory


def _restored(
    cs: ComposeStack, directory: Path, docker: _Docker, *off: str
) -> dict[str, Json]:
    ctx = StepContext(
        docker, "install", "test", "x", lambda *_: None, NOBODY, off=frozenset(off)
    )
    step = VolumeRestore(cs, directory=directory)
    found = step.check(ctx)
    step.act(ctx, found)
    return dict(step.verify(ctx, found).fact)


IMAGES = pytest.mark.parametrize(
    "image", [{}, {"events/.keep": "x"}, OF_THE_IMAGE], ids=["none", "one", "files"]
)
ARCHIVED = {"people.txt": "people", "sub/kept.txt": "kept"}


@IMAGES
def test_probe_DM_414_files_of_the_image_give_way_to_the_archive(
    tmp_path: Path, image: Mapping[str, str]
) -> None:
    """No volume on the box: ``create`` makes them with what the image has at
    the mount, and after the step each holds its archive and nothing else --
    one of no file at all too. The pair: ``create`` did leave files there."""
    cs = _box(tmp_path)
    directory = _archives(tmp_path, **{FILES: ARCHIVED, OTHER: {}})
    docker = _Docker(tmp_path / "volumes", image)
    fact = _restored(cs, directory, docker)
    assert docker.created == 1
    assert fact["volumes"] == [
        {"volume": FILES, "files": 2},
        {"volume": OTHER, "files": 0},
    ]
    assert _tree(docker.root / FILES) == _tree(tmp_path / "source" / FILES)
    assert _tree(docker.root / OTHER) == {}
    alone = _Docker(tmp_path / "alone", OF_THE_IMAGE)
    alone._create()
    assert "sub/page.html" in _tree(alone.root / FILES)


@pytest.mark.parametrize("held", [FILES, OTHER])
@pytest.mark.parametrize("labelled", [True, False], ids=["compose", "no-label"])
def test_probe_DM_414_a_volume_with_data_is_left_as_it_is(
    tmp_path: Path, held: str, labelled: bool
) -> None:
    """One of the two volumes -- the first or the second, with compose's label
    or without it -- had files before the run: ``volume-not-empty`` names it,
    nothing is created, and it holds what it held. A directory alone is
    something too, and a volume that cannot be read is not an empty one. The
    pair: the check turned off in the passport -- the archive goes over what is
    there and takes none of it."""
    cs = _box(tmp_path)
    directory = _archives(tmp_path, **{FILES: ARCHIVED, OTHER: ARCHIVED})
    docker = _Docker(tmp_path / "volumes", OF_THE_IMAGE)
    mine = docker.volume(held, {"deep/er/file": "mine"})
    if not labelled:
        docker.unlabelled.add(held)
    before = _tree(mine)
    with pytest.raises(StepFailed) as failed:
        _restored(cs, directory, docker)
    said: dict[str, Json] = {"stack": STACK, "volume": held}
    assert failed.value.reason == Code("volume-not-empty", said)
    assert docker.created == 0
    assert _tree(mine) == before != {}
    assert [path.name for path in docker.root.iterdir()] == [held]

    (mine / "deep/er/file").unlink()  # the directories stay
    with pytest.raises(StepFailed):
        _restored(cs, directory, docker)

    docker.unreadable = True
    with pytest.raises(CommandFailed):
        _restored(cs, directory, docker)
    docker.unreadable = False
    assert docker.created == 0

    _write(mine, {"deep/er/file": "mine"})
    with pytest.raises(StepFailed) as counted:  # more files than the archive's
        _restored(cs, directory, docker, "volume_empty")
    assert counted.value.reason.code == "restored-differs"
    assert _tree(mine) == {**before, **_tree(tmp_path / "source" / held)}


@IMAGES
def test_probe_DM_414_an_empty_volume_takes_the_archive(
    tmp_path: Path, image: Mapping[str, str]
) -> None:
    """The volume was there and empty: ``create`` fills an empty one from the
    image as it does a new one, and after the step it holds its archive and
    nothing else. The step once more -- a repeat -- is refused: the files are
    people's now."""
    cs = _box(tmp_path)
    directory = _archives(tmp_path, **{FILES: ARCHIVED})
    docker = _Docker(tmp_path / "volumes", image)
    mine = docker.volume(FILES, {})
    fact = _restored(cs, directory, docker)
    assert fact["volumes"] == [{"volume": FILES, "files": 2}]
    assert _tree(mine) == _tree(tmp_path / "source" / FILES) != {}
    with pytest.raises(StepFailed) as failed:
        _restored(cs, directory, docker)
    assert failed.value.reason.code == "volume-not-empty"
    assert _tree(mine) == _tree(tmp_path / "source" / FILES)
