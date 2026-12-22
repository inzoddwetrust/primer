"""Probe of DM-354, tier 1: on a test server a part stands on any commit --
a package (``packages.<slot>.commit``, roles test and preview) and a service
(``services.<stack>.commit``, role test alone) -- not only on a branch or a
tag: brands are edited every day, a tag for each typo is bad practice.

A package by commit: its release ``<repo>@<commit12>``, no link, the commit
fetched by its hash when no branch or tag of the remote holds it. A service
by commit: the lock's entry on that commit, the product's range not asked,
its release the commit; ``check_lock`` names it, ``state.json`` and
``declared`` say the hex. Prod as it was: ``R9.package-commit``,
``R20.service-version-role``.

Real repositories reached by ``file://``, every git through
``SubprocessRunner`` -- ``test_steps_sources``'s."""

from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from plan_support import ListSink
from test_probe_DM_326_service_version import (
    NAME,
    PRODUCT,
    TAGS,
    _check_lock,
    _lock,
    _passport_data,
)
from test_steps_sources import SERVICE, git, product, remote, run

from pridem.events import Code, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import SubprocessRunner
from pridem.stacks.passport import PASSPORT, Package, _check, rule_problems
from pridem.steps.git import repo
from pridem.steps.sources import Hold, source_steps
from pridem.verbs.state import _components

FAR = "f" * 40
"""A commit no repository has."""


def _package_repo(tmp: Path) -> tuple[str, str]:
    """``velo-look`` with two commits on ``main``, the first tagged
    ``v1.4.2``: the first's hex and the second's -- neither a branch's head
    is asked of, nor a tag."""
    bare = remote(
        tmp,
        "velo-look",
        {
            "theme/primer-package.yaml": "schema: 1\ncontract: '1.3'\n",
            "theme/tokens.json": '{"look": 1}\n',
        },
        tags=("v1.4.2",),
    )
    first = git(bare, "rev-parse", "main")[0]
    work = tmp / "work" / "velo-look"
    (work / "theme" / "tokens.json").write_text('{"look": 2}\n')
    git(work, "commit", "-q", "-am", "the brand edited")
    (work / "theme" / "tokens.json").write_text('{"look": 3}\n')
    git(work, "commit", "-q", "-am", "the brand edited again")
    second = git(work, "rev-parse", "HEAD~1")[0]
    git(work, "push", "-q", str(bare), "main")
    return first, second


def _packages(tmp: Path, package: Package) -> tuple[PlanOutcome, Path]:
    remote(tmp, "aivis", {"primer.yaml": product(tmp, dependency=False, packages=True)})
    root = tmp / "box"
    _, steps = source_steps(
        root,
        stack="aivis",
        address=f"file://{tmp}/aivis.git",
        ref="main",
        tag=False,
        packages={"skin": package},
    )
    return run(root, steps), root


def test_probe_DM_354_a_package_stands_on_a_commit(tmp_path: Path) -> None:
    """``commit`` of a package -- a commit of ``main`` that is no head and no
    tag: fetched, its release ``velo-look@<commit12>`` holds that commit's
    files; the verdict's fact names the release and the commit, the warning
    of the contract names the package by its commit. The pair: a commit the
    remote has not -- red ``missing-commit``, nothing materialized."""
    _, second = _package_repo(tmp_path)
    given = Package(
        repo=f"file://{tmp_path}/velo-look.git", commit=second, subpath="theme"
    )
    outcome, root = _packages(tmp_path, given)
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = {r.name: r for r in outcome.steps}["fetch_packages"].verify
    assert fact is not None and isinstance(fact["packages"], list)
    [said] = fact["packages"]
    release = f"velo-look@{second[:12]}"
    assert isinstance(said, dict)
    assert (said["slot"], said["release"], said["head"]) == ("skin", release, second)
    tokens = root / "opt" / "aivis" / "releases" / release / "theme" / "tokens.json"
    assert tokens.read_text() == '{"look": 2}\n'
    assert not (root / "opt" / "aivis" / "releases" / "velo-look@main").exists()
    # the pair: a commit nobody has
    far = Package(repo=f"file://{tmp_path}/velo-look.git", commit=FAR, subpath="theme")
    outcome, root = _packages(tmp_path / "far", far)
    assert outcome.code is ExitCode.FAILED
    red = {r.name: r for r in outcome.steps}["fetch_packages"]
    assert red.reason == Code(
        "fetch_packages:missing-commit",
        {"slot": "skin", "commit": FAR, "repo": far.repo},
    )
    assert not (root / "opt" / "aivis" / "releases" / f"velo-look@{FAR[:12]}").exists()


def _far_package(tmp: Path) -> Package:
    """A package by a commit no ref of its remote holds after the push: the
    commit stays in the bare repository, unreachable from a branch or a tag."""
    bare = remote(
        tmp, "velo-look", {"theme/primer-package.yaml": "schema: 1\ncontract: '1.3'\n"}
    )
    work = tmp / "work" / "velo-look"
    git(work, "checkout", "-q", "-b", "draft")
    (work / "theme" / "draft.txt").write_text("draft\n")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "a draft")
    draft = git(work, "rev-parse", "HEAD")[0]
    git(work, "push", "-q", str(bare), "draft")
    git(bare, "branch", "-D", "draft")  # the branch gone, the commit stays
    git(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
    return Package(repo=f"file://{bare}", commit=draft, subpath="theme")


def test_a_commit_on_no_ref_is_asked_by_its_hash(tmp_path: Path) -> None:
    """A commit no branch or tag holds -- a pull request's, say: the fetch of
    branches and tags misses it, the fetch by its hash brings it."""
    given = _far_package(tmp_path)
    outcome, root = _packages(tmp_path, given)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert given.commit is not None
    release = root / "opt" / "aivis" / "releases" / f"velo-look@{given.commit[:12]}"
    assert (release / "theme" / "draft.txt").read_text() == "draft\n"


def test_probe_DM_354_a_service_stands_on_a_commit(tmp_path: Path) -> None:
    """``services.<stack>.commit``: ``check_lock`` takes the commit -- no tag,
    the product's range not asked, no ``lock-reached`` -- and names it in its
    fact (``by_passport``); ``fetch_services`` makes the release of the
    commit, ``primer.yaml`` read from it. The pair: a commit the remote has
    not -- red ``missing-commit``."""
    bare = remote(tmp_path, NAME, {"primer.yaml": SERVICE}, tags=TAGS)
    work = tmp_path / "work" / NAME
    (work / "fix.txt").write_text("a fix not released\n")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "a fix")
    fix = git(work, "rev-parse", "HEAD")[0]
    git(work, "push", "-q", str(bare), "main")
    outcome, root = _service_run(tmp_path, {NAME: fix})
    assert outcome.code is ExitCode.OK, outcome.steps
    by = {r.name: r for r in outcome.steps}
    assert by["check_lock"].verify == {
        "services": [{"service": NAME, "commit": fix}],
        "by_passport": [NAME],
    }
    assert outcome.warnings == ()
    services = by["fetch_services"].verify
    assert services is not None and isinstance(services["services"], list)
    [fetched] = services["services"]
    assert isinstance(fetched, dict)
    assert (fetched["release"], fetched["head"]) == (fix, fix)
    release = root / "opt" / NAME / "releases" / fix
    assert (release / "fix.txt").read_text() == "a fix not released\n"
    outcome, root = _service_run(tmp_path / "far", {NAME: FAR})
    red = {r.name: r for r in outcome.steps}["fetch_services"]
    assert red.reason is not None and red.reason.code == "fetch_services:missing-commit"
    assert not (root / "opt" / NAME / "releases" / FAR).exists()


def _service_run(tmp: Path, pins: dict[str, str]) -> tuple[PlanOutcome, Path]:
    """The sources of a test box whose service the passport pins: the lock at
    ``0.8.0``, the range ``>=0.8,<1``."""
    if not (tmp / f"{NAME}.git").exists():
        remote(tmp, NAME, {"primer.yaml": SERVICE}, tags=TAGS)
    head = git(tmp / f"{NAME}.git", "rev-parse", "v0.8.0^{commit}")[0]
    data = yaml.safe_load(product(tmp, dependency=True))
    data["dependencies"][NAME]["version"] = ">=0.8,<1"
    remote(
        tmp,
        PRODUCT,
        {
            "primer.yaml": yaml.safe_dump(data, sort_keys=False),
            "primer.lock": _lock(head, "0.8.0"),
        },
    )
    root = tmp / "box"
    _, steps = source_steps(
        root,
        stack=PRODUCT,
        address=f"file://{tmp}/{PRODUCT}.git",
        ref="main",
        tag=False,
        pins=pins,
    )
    ticks = count()
    outcome = Plan(
        [StackSteps("pridem-sources", steps[:3], root=True)],
        mode="install",
        role="test",
        runner=SubprocessRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 22, tzinfo=UTC),
    ).run()
    return outcome, root


def test_a_service_running_a_commit_stays_on_it_when_held(tmp_path: Path) -> None:
    """``update <component>`` of a brand (``Hold.services``): a service whose
    ``current`` is a commit stays on it -- not the lock's tag, as a tried tag
    stays (DM-237)."""
    held = "d" * 40
    outcome = _check_lock(tmp_path, {}, hold=Hold(services=True), running=held)
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = {r.name: r for r in outcome.steps}["check_lock"].verify
    assert fact["services"] == [{"service": NAME, "commit": held}]
    assert "by_passport" not in fact


def test_a_commit_out_of_the_lock_s_reach_is_never_reached(tmp_path: Path) -> None:
    """A commit of the passport against a lock above any version: no
    ``lock-reached`` -- a lock never reaches a commit; ``check_lock`` on the
    commit all the same."""
    outcome = _check_lock(tmp_path, {NAME: "a" * 40}, locked="0.10.0")
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = {r.name: r for r in outcome.steps}["check_lock"].verify
    assert fact["services"] == [{"service": NAME, "commit": "a" * 40}]
    assert fact["by_passport"] == [NAME]
    assert outcome.warnings == ()


@pytest.mark.parametrize(
    ("role", "codes"),
    [("test", []), ("preview", []), ("prod", ["R9.package-commit"])],
)
def test_probe_DM_354_a_package_s_commit_by_role(role: str, codes: list[str]) -> None:
    """``packages.<slot>.commit`` on test and preview; prod -- as it was,
    ``R9.package-commit``."""
    data = _passport_data(role, {})
    data["packages"] = {"skin": {"repo": "git@github.com:o/b.git", "commit": "c" * 40}}
    found = [p.code for p in rule_problems(PASSPORT.validate_python(data))]
    assert found == codes


@pytest.mark.parametrize(
    ("role", "codes"),
    [
        ("test", []),
        ("preview", ["R20.service-version-role"]),
        ("prod", ["R20.service-version-role"]),
    ],
)
def test_probe_DM_354_a_service_s_commit_by_role(role: str, codes: list[str]) -> None:
    """``services.<stack>.commit`` on test alone: rule 20 as it is."""
    data = _passport_data(role, {NAME: {"commit": "c" * 40}})
    found = [p.code for p in rule_problems(PASSPORT.validate_python(data))]
    assert found == codes


@pytest.mark.parametrize(
    ("packages", "services", "code"),
    [
        ({"version": "1.0.0", "commit": "c" * 40}, None, "value_error"),
        ({"branch": "main", "commit": "c" * 40}, None, "value_error"),
        ({"commit": "c" * 39}, None, "string_pattern_mismatch"),
        ({"commit": "C" * 40}, None, "string_pattern_mismatch"),
        (None, {"version": "0.9.0", "commit": "c" * 40}, "value_error"),
        (None, {"commit": "abc1234"}, "string_pattern_mismatch"),
        (None, {}, "missing"),
    ],
)
def test_a_part_has_one_ref_and_a_commit_is_whole(
    packages: dict[str, str] | None, services: dict[str, str] | None, code: str
) -> None:
    """Exactly one ref of a part; a commit is its 40 hex, lower case."""
    data = _passport_data("test", {NAME: services} if services is not None else {})
    if packages is not None:
        data["packages"] = {"skin": {"repo": "git@github.com:o/b.git", **packages}}
    passport, problems = _check(data)
    assert passport is None
    assert [p.code for p in problems] == [code]


def test_probe_DM_354_the_snapshot_names_the_commit(tmp_path: Path) -> None:
    """``state``: a package by commit is ``kind: commit``, its ref the hex,
    its release ``<repo>@<commit12>`` once on the box; a service on the
    passport's commit -- its release the hex, ``tried`` and ``by_passport``
    (``declared`` says the release ``state.json`` holds: the hex)."""
    data = _passport_data("test", {NAME: {"commit": "b" * 40}})
    data["packages"] = {
        "skin": {"repo": "git@github.com:o/velo-look.git", "commit": "c" * 40}
    }
    passport = PASSPORT.validate_python(data)
    name = repo(passport.product.repo).name
    releases = tmp_path / "opt" / name / "releases"
    (releases / "r1").mkdir(parents=True)
    (releases / "r1" / "primer.lock").write_text(_lock("a" * 40, "0.8.0"))
    (releases / f"velo-look@{'c' * 12}").mkdir()
    (tmp_path / "opt" / name / "current").symlink_to("releases/r1")
    home = tmp_path / "opt" / NAME
    home.mkdir(parents=True)
    (home / ".pridem").write_text(f"{NAME}\n")
    (home / "current").symlink_to(f"releases/{'b' * 40}")
    ctx = SimpleNamespace(fs_root=tmp_path, root=tmp_path, runner=SubprocessRunner())
    found = _components(ctx, passport)  # type: ignore[arg-type]
    [brand] = found.brand
    assert (brand.kind, brand.ref, brand.release) == (
        "commit",
        "c" * 40,
        f"velo-look@{'c' * 12}",
    )
    services = found.services
    assert isinstance(services, list)
    [service] = services
    assert (service.release, service.tried, service.by_passport) == (
        "b" * 40,
        True,
        True,
    )
