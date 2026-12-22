"""Probe of DM-350, tier 1: a deploy recreates only what changed.

The release's labels (``pridem.release``, ``pridem.commit``) are on the
services the machine builds and on the entry's jobs alone: a service of a
registry image -- ``postgres`` -- renders the same on a new commit, and compose
leaves its container. A bind of a file of the release goes by its copy in
``/opt/<stack>/binds/<fingerprint>/<name>``: a new release with the same file
renders the same service; another file -- another path, that service alone.
A bind that cannot go by a copy (a link in it, too big, the release whole)
stays bound from the release, with a warning. ``gc`` keeps the copies the
current and the previous release record, and what a container mounts.

That compose recreates a service for a changed label or bind path and leaves
it for none -- measured before the code (compose v5.8.1, docker 29.10.1; the
report has the measure); tier 3 measures it on the box. The fixture is
``compose_support``'s; ``build``'s strict script is ``test_steps_build``'s."""

import copy
import json
import os
from pathlib import Path

import pytest
from compose_support import (
    APP_IMAGE,
    CONFIG,
    FRONT_IMAGE,
    OLD_SHA,
    SHA,
    build_call,
    compose,
    config_call,
    executable_calls,
    image_call,
    placed,
    raw_config_call,
    run,
)
from test_probe_DM_22_forms import JOBBED, cs_of, jobbed

from pridem.events import Json
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner
from pridem.steps import release_files
from pridem.steps.build import Build
from pridem.steps.compose import ComposeStack, override_text
from pridem.steps.gc import Gc, _Known
from pridem.steps.passport import Fetched

TARGET = "/etc/prosody/mod_meet.lua"


def _bound(read_only: bool = False) -> dict[str, Json]:
    """``CONFIG`` with ``postgres`` binding a file of the release, as
    ``config`` prints a short bind."""
    document = copy.deepcopy(CONFIG)
    services = document["services"]
    assert isinstance(services, dict)
    postgres = services["postgres"]
    assert isinstance(postgres, dict)
    volume: dict[str, Json] = {
        "type": "bind",
        "source": "/r/prosody/mod_meet.lua",
        "target": TARGET,
        "bind": {"create_host_path": True},
    }
    if read_only:
        volume["read_only"] = True
    postgres["volumes"] = [*list(postgres.get("volumes") or []), volume]  # type: ignore[arg-type]
    return document


def _in(cs: ComposeStack, document: dict[str, Json]) -> dict[str, Json]:
    text = json.dumps(document).replace('"/r/', json.dumps(f"{cs.release}/")[:-1])
    found = json.loads(text)
    assert isinstance(found, dict)
    return found


def _release(cs: ComposeStack, content: str) -> None:
    (cs.release / "prosody").mkdir(parents=True, exist_ok=True)
    (cs.release / "prosody" / "mod_meet.lua").write_text(content)


def _rendered(cs: ComposeStack, document: dict[str, Json]) -> str:
    found = _in(cs, document)
    copies, _ = release_files.placed(cs.root, cs.stack.name, cs.release, found)
    return override_text(
        cs,
        found,
        proxy=False,
        references=found,
        placed={source: item.target for source, item in copies.items()},
    )


def _at(root: Path, release: str, commit: str) -> ComposeStack:
    base = compose(root, commit=commit)
    return ComposeStack(
        base.stack, base.entry, root / "releases" / release, base.ref, commit, root,
        staged=True,
    )  # fmt: skip


def test_probe_DM_350_release_labels_on_built_services_and_jobs_alone(
    tmp_path: Path,
) -> None:
    """The release's labels on ``app`` and ``frontend`` (built) and on the job
    ``init``; ``postgres`` -- the stack's alone. Two commits: ``postgres``
    renders the same, the built ones and the job do not."""
    old, new = cs_of(jobbed(), tmp_path, OLD_SHA), cs_of(jobbed(), tmp_path, SHA)
    renders = [
        json.loads(override_text(cs, JOBBED, proxy=False, references=JOBBED))
        for cs in (old, new)
    ]
    services = renders[1]["services"]
    release = {"pridem.stack": "blank", "pridem.release": "main", "pridem.commit": SHA}
    for name in ("app", "frontend", "init"):
        assert services[name]["labels"] == release, name
    assert services["postgres"]["labels"] == {"pridem.stack": "blank"}
    assert renders[0]["services"]["postgres"] == renders[1]["services"]["postgres"]
    for name in ("app", "frontend", "init"):
        assert renders[0]["services"][name] != renders[1]["services"][name], name


@pytest.mark.parametrize("read_only", [False, True])
def test_probe_DM_350_a_release_file_is_bound_by_what_it_holds(
    tmp_path: Path, read_only: bool
) -> None:
    """Two releases with the same file: ``postgres`` renders the same -- its
    bind from ``/opt/<stack>/binds/<fingerprint>/mod_meet.lua``, read-only
    (written so by the product or not). A third with the file changed, a
    fourth with its mode changed: another fingerprint, ``postgres`` alone
    differs."""
    document = _bound(read_only)
    one, two, three = (_at(tmp_path, r, SHA) for r in ("r1", "r2", "r3"))
    _release(one, "module meet v1\n")
    _release(two, "module meet v1\n")
    _release(three, "module meet v2\n")
    first, second, third = (
        json.loads(_rendered(cs, document)) for cs in (one, two, three)
    )
    assert first["services"]["postgres"] == second["services"]["postgres"]
    [bind] = [
        v for v in first["services"]["postgres"]["volumes"] if v["target"] == TARGET
    ]
    home = release_files.home(tmp_path, "blank")
    assert bind["read_only"] is True
    assert Path(bind["source"]).parent.parent == home
    assert Path(bind["source"]).name == "mod_meet.lua"
    assert third["services"]["postgres"] != first["services"]["postgres"]
    assert third["services"]["app"] == first["services"]["app"]  # same commit
    four = _at(tmp_path, "r4", SHA)  # the same bytes, another mode
    _release(four, "module meet v1\n")
    (four.release / "prosody" / "mod_meet.lua").chmod(0o600)
    fourth = json.loads(_rendered(four, document))
    assert fourth["services"]["postgres"] != first["services"]["postgres"]


def test_a_bind_that_cannot_go_by_a_copy_stays_on_the_release(tmp_path: Path) -> None:
    """A directory with a link in it, a file over ``LIMIT``, a FIFO, the
    release whole: each stays bound from the release, with why."""
    cs = _at(tmp_path, "r1", SHA)
    (cs.release / "linked").mkdir(parents=True)
    (cs.release / "linked" / "to").symlink_to("../elsewhere")
    with (cs.release / "big.bin").open("wb") as file:
        file.truncate(release_files.LIMIT + 1)
    os.mkfifo(cs.release / "pipe")
    document = copy.deepcopy(CONFIG)
    services = document["services"]
    assert isinstance(services, dict)
    volumes: list[Json] = [
        {"type": "bind", "source": f"{cs.release}/{name}", "target": f"/x/{name}"}
        for name in ("linked", "big.bin", "pipe")
    ]
    volumes.append({"type": "bind", "source": str(cs.release), "target": "/all"})
    services["postgres"] = {**services["postgres"], "volumes": volumes}  # type: ignore[dict-item]
    copies, kept = release_files.placed(tmp_path, "blank", cs.release, document)
    assert copies == {}
    assert sorted((Path(k.source).name, k.why) for k in kept) == [
        ("big.bin", "too-big"),
        ("linked", "link"),
        ("pipe", "special"),
        ("r1", "release"),
    ]


def _green(cs: ComposeStack, document: dict[str, Json]) -> list[FakeCall]:
    """``test_steps_build.green_build`` with ``document``."""
    return [
        raw_config_call(cs, document),
        config_call(cs, document),
        *executable_calls(cs, document, document),
        raw_config_call(cs, document),
        config_call(cs, document),
        *executable_calls(cs, document, document),
        build_call(cs),
        raw_config_call(cs, document),
        config_call(cs, document),
        *executable_calls(cs, document, document),
        image_call(cs, "app", APP_IMAGE),
        image_call(cs, "frontend", FRONT_IMAGE),
    ]


def _again(cs: ComposeStack, document: dict[str, Json]) -> list[FakeCall]:
    """``check`` finds the override as rendered and the images there, then
    what DM-350 asks; ``act`` and ``verify`` as ``_green``."""
    green = _green(cs, document)
    head = len([raw_config_call(cs), config_call(cs), *executable_calls(cs)])
    images = [image_call(cs, "app", APP_IMAGE), image_call(cs, "frontend", FRONT_IMAGE)]
    return [*green[:head], *images, *green[head:]]


def _build(cs: ComposeStack) -> Build:
    return Build(
        cs.stack, cs.entry, release=cs.release, ref=cs.ref, commit=cs.commit,
        root=cs.root,
    )  # fmt: skip


def test_probe_DM_350_build_places_the_copy_and_records_it(tmp_path: Path) -> None:
    """``build``: the copy of the file at its fingerprint before the override
    names it, the release's record of the entry, the fact names where the
    bind is from. The file's mode and bytes are the release's."""
    cs = compose(tmp_path)
    _release(cs, "module meet v1\n")
    (cs.release / "prosody" / "mod_meet.lua").chmod(0o640)
    document = _bound()
    with FakeRunner(*_green(cs, document)) as runner:
        outcome, _ = run([_build(cs)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    rendered = json.loads(cs.override.read_text())
    [bind] = [
        v for v in rendered["services"]["postgres"]["volumes"] if v["target"] == TARGET
    ]
    copy_ = Path(bind["source"])
    assert copy_.read_text() == "module meet v1\n"
    assert copy_.stat().st_mode & 0o777 == 0o640
    fingerprint = copy_.parent.name
    assert release_files.recorded(tmp_path, "blank", cs.release.name) == {fingerprint}
    fact = outcome.steps[0].verify
    assert fact is not None
    assert fact["release_files"] == [
        {"source": f"{cs.release}/prosody/mod_meet.lua", "bound": str(copy_)}
    ]
    assert outcome.warnings == ()


def test_a_bind_kept_on_the_release_is_a_warning_of_build(tmp_path: Path) -> None:
    """A directory of the release with a link in it: bound from the release
    as before, ``build:release-bind-kept`` names it."""
    cs = compose(tmp_path)
    (cs.release / "plugins").mkdir(parents=True)
    (cs.release / "plugins" / "latest").symlink_to("v1")
    document = copy.deepcopy(CONFIG)
    services = document["services"]
    assert isinstance(services, dict)
    plugins: list[Json] = [
        {"type": "bind", "source": "/r/plugins", "target": "/plugins"}
    ]
    services["postgres"] = {**services["postgres"], "volumes": plugins}  # type: ignore[dict-item]
    with FakeRunner(*_green(cs, document)) as runner:
        outcome, _ = run([_build(cs)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    [warning] = outcome.warnings
    assert warning.reason.code == "build:release-bind-kept"
    assert warning.reason.params == {
        "service": "postgres",
        "source": f"{cs.release}/plugins",
        "why": "link",
    }
    rendered = json.loads(cs.override.read_text())
    assert rendered["services"]["postgres"]["volumes"] == [
        {
            "type": "bind",
            "source": f"{cs.release}/plugins",
            "target": "/plugins",
            "read_only": True,
        }
    ]


def test_probe_DM_350_gc_keeps_the_copies_of_the_current_and_the_previous(
    tmp_path: Path,
) -> None:
    """``gc``: the copies the current and the previous release record stay,
    and one a container mounts; the others go, and the records of other
    releases."""
    home = release_files.home(tmp_path, "blank")
    for name in ("aa", "bb", "cc", "dd", "ee"):
        (home / name).mkdir(parents=True)
        (home / name / "mod_meet.lua").write_text(name)
    release_files.record(tmp_path, "blank", "r2", "blank", ["aa"])
    release_files.record(tmp_path, "blank", "r1", "blank", ["bb"])
    release_files.record(tmp_path, "blank", "r0", "blank", ["cc"])
    known = _Known(
        current={"blank": tmp_path / "opt" / "blank" / "releases" / "r2"},
        previous={"blank": "r1"},
        commits=set(),
        names=set(),
        damaged=0,
    )
    gc = Gc(box=None, run_id="r", fetched=Fetched(), root=tmp_path)  # type: ignore[arg-type]
    mounted = [home / "dd" / "mod_meet.lua"]
    gone = gc._binds_gone("blank", known, mounted)
    assert gone == [
        home / "cc",
        home / "ee",
        home / release_files.RECORDS / "r0",
    ]


def test_a_copy_gone_makes_build_act_again(tmp_path: Path) -> None:
    """The override as rendered and the images there, but the copy gone (or
    the release's record): ``build`` acts -- the copy back, the record too."""
    cs = compose(tmp_path)
    _release(cs, "module meet v1\n")
    document = _bound()
    with FakeRunner(*_green(cs, document)) as runner:
        run([_build(cs)], runner)
    placed(cs)
    [copy_] = list(release_files.home(tmp_path, "blank").glob("*/mod_meet.lua"))
    copy_.unlink()
    with FakeRunner(*_again(cs, document)) as runner:  # a build in the script
        outcome, _ = run([_build(cs)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert copy_.read_text() == "module meet v1\n"
    record = release_files.home(tmp_path, "blank") / release_files.RECORDS
    for path in record.rglob("*"):
        if path.is_file():
            path.unlink()
    with FakeRunner(*_again(cs, document)) as runner:
        outcome, _ = run([_build(cs)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert release_files.recorded(tmp_path, "blank", cs.release.name) == {
        copy_.parent.name
    }
