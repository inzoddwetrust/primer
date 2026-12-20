"""Probes of DM-326: a service's version on a test server is the passport's
(contract 1 rule 20, ``services.<stack>.version``).

The deploy runs that version in place of the lock's while the lock is below
it; a lock that reached it is run with a warning; on prod and preview the
loader refuses the field. Under it: a version of the run (``--try``,
``update <service>=X``) and a held one (``update brand``); the strict lock of
everything else as it is. ``check_lock`` runs on real git repositories
(``file://``), as in ``test_steps_sources``; the service is the fixture's,
named by its own ``primer.yaml``."""

from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from contract_support import example
from passport_support import passport_example, section, write_passport
from plan_support import ListSink
from test_steps_sources import SERVICE, git, product, remote

from pridem.events import PlanOutcome, Secrets
from pridem.plan import Deferred, Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import SubprocessRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.passport import PASSPORT, _check, load_passport
from pridem.stacks.schema import Product
from pridem.state import Box
from pridem.steps.git import repo
from pridem.steps.passport import Fetched
from pridem.steps.sources import CheckLock, FetchRoot, Hold, source_steps
from pridem.verbs.plans import Source, Wanted, deploy_plan
from pridem.verbs.run import Session
from pridem.verbs.state import _components

NAME = str(yaml.safe_load(SERVICE)["name"])
"""The fixture's service, by the name its ``primer.yaml`` gives it."""
PRODUCT = str(example("product.yaml")["name"])
TAGS = ("v0.8.0", "v0.9.0", "v0.10.0")


def _lock(commit: str, version: str) -> str:
    """``primer.lock`` of the product: the service at ``version``."""
    entry = {"version": version, "tag": f"v{version}", "commit": commit}
    return yaml.safe_dump(
        {
            "schema": 1,
            "resolved_at": datetime(2026, 12, 1, tzinfo=UTC),
            "dependencies": {NAME: entry},
        }
    )


def _check_lock(
    tmp: Path,
    pins: dict[str, str],
    *,
    locked: str = "0.8.0",
    tries: dict[str, str] | None = None,
    hold: Hold | None = None,
    running: str | None = None,
    installs: bool = True,
    commit: str | None = None,
) -> PlanOutcome:
    """``check_lock`` of a test box: the service with releases ``TAGS``, the
    product's range ``>=0.8,<1``, its lock at ``locked``; ``running`` -- the
    release of the service's ``current``; ``installs`` -- the box installs
    the service; ``commit`` -- the lock's commit, the tag's by default."""
    bare = remote(tmp, NAME, {"primer.yaml": SERVICE}, tags=TAGS)
    head = git(bare, "rev-parse", f"v{locked}^{{commit}}")[0]
    data = yaml.safe_load(product(tmp, dependency=True))
    data["dependencies"][NAME]["version"] = ">=0.8,<1"
    remote(
        tmp,
        PRODUCT,
        {
            "primer.yaml": yaml.safe_dump(data, sort_keys=False),
            "primer.lock": _lock(commit or head, locked),
        },
    )
    root = tmp / "box"
    if running is not None:
        current = root / "opt" / NAME / "current"
        current.parent.mkdir(parents=True)
        current.symlink_to(f"releases/{running}")
        (current.parent / ".pridem").write_text(f"{NAME}\n")  # the machine's

    def chosen(found: Product) -> list[str]:
        return list(found.dependencies) if installs else []

    _, steps = source_steps(
        root,
        stack=PRODUCT,
        address=f"file://{tmp}/{PRODUCT}.git",
        ref="main",
        tag=False,
        tries=tries,
        hold=hold,
        pins=pins,
        chosen=chosen,
    )
    ticks = count()
    return Plan(
        [StackSteps("pridem-sources", steps[:2], root=True)],
        mode="install",
        role="test",
        runner=SubprocessRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    ).run()


def _ran(outcome: PlanOutcome) -> tuple[list[str], dict[str, object]]:
    """The tags ``check_lock`` pinned and its fact; the run green."""
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = {r.name: r for r in outcome.steps}["check_lock"].verify
    services = fact["services"]
    assert isinstance(services, list)
    return [str(s["tag"]) for s in services if isinstance(s, dict)], dict(fact)


def _warned(outcome: PlanOutcome) -> list[str]:
    """Each warning of ``check_lock`` in its words."""
    out: list[str] = []
    for warned in outcome.warnings:
        assert warned.name == "check_lock"
        code = warned.reason.code.removeprefix("check_lock:")
        out.append(CheckLock.codes[code].format(**warned.reason.params))
    return out


def _passport_data(role: str, pins: object) -> dict[str, object]:
    data = passport_example()
    section(data, "server")["role"] = role
    if role != "test":  # contract 1 rule 4: a release tag there
        section(data, "product")["ref"] = "v1.0.0"
    if role == "preview":
        section(data, "server")["expires_at"] = datetime(2027, 1, 1, tzinfo=UTC)
    data["services"] = pins
    return data


# --- the probes of the card -------------------------------------------------------


def test_probe_DM_326_a_test_box_runs_the_passport_s_version(tmp_path: Path) -> None:
    """The lock at ``0.8.0``, the passport ``0.9.0``: ``v0.9.0`` is run, its
    commit the tag's, the fact names it; no warning. The pair: no version in
    the passport -- the lock's ``v0.8.0``."""
    outcome = _check_lock(tmp_path / "a", {NAME: "0.9.0"})
    tags, fact = _ran(outcome)
    assert tags == ["v0.9.0"]
    assert fact["by_passport"] == [NAME]
    assert outcome.warnings == ()
    commit = git(tmp_path / "a" / f"{NAME}.git", "rev-parse", "v0.9.0^{commit}")[0]
    services = fact["services"]
    assert isinstance(services, list)
    assert [s["commit"] for s in services] == [commit]
    outcome = _check_lock(tmp_path / "b", {})
    tags, fact = _ran(outcome)
    assert tags == ["v0.8.0"]
    assert "by_passport" not in fact
    assert outcome.warnings == ()


@pytest.mark.parametrize("locked", ["0.9.0", "0.10.0"])
def test_probe_DM_326_the_lock_caught_up(tmp_path: Path, locked: str) -> None:
    """The lock reached the passport's ``0.9.0`` -- equal, or above it
    (``0.10.0``, below ``0.9.0`` as text): the lock's tag, and the warning
    in the card's words."""
    outcome = _check_lock(tmp_path, {NAME: "0.9.0"}, locked=locked)
    tags, fact = _ran(outcome)
    assert tags == [f"v{locked}"]
    assert "by_passport" not in fact
    assert _warned(outcome) == [
        f"the lock reached {NAME} {locked}; the passport's version is not needed"
    ]


@pytest.mark.parametrize("role", ["prod", "preview"])
def test_probe_DM_326_prod_refuses_the_field(tmp_path: Path, role: str) -> None:
    """On prod and preview the loader refuses the field in words: the
    product's release sets a service's version there. The pair: the same
    passport on test loads, the version held."""
    file = write_passport(tmp_path, _passport_data(role, {NAME: {"version": "0.9.0"}}))
    with pytest.raises(ContractError) as refused:
        load_passport(file)
    [problem] = refused.value.problems
    assert (problem.path, problem.code) == (
        f"services.{NAME}",
        "R20.service-version-role",
    )
    assert problem.message == (
        "passport rule 20: a service's version in the passport is a test "
        "server's: on prod and preview the product's release sets it: "
        f"role {role} with {NAME} 0.9.0"
    )
    test = write_passport(
        tmp_path, _passport_data("test", {NAME: {"version": "0.9.0"}})
    )
    assert load_passport(test).services[NAME].version == "0.9.0"


# --- the order and the rest of the grid -----------------------------------------


def test_a_version_of_the_run_is_above_the_passport_s(tmp_path: Path) -> None:
    """``update <service>=0.10.0`` with the passport at ``0.9.0``: the run's
    version, not said as the passport's, no warning."""
    outcome = _check_lock(tmp_path, {NAME: "0.9.0"}, tries={NAME: "0.10.0"})
    tags, fact = _ran(outcome)
    assert tags == ["v0.10.0"]
    assert "by_passport" not in fact
    assert outcome.warnings == ()


@pytest.mark.parametrize("running", ["v0.8.0", "v0.10.0"])
def test_a_held_service_is_above_the_passport_s(tmp_path: Path, running: str) -> None:
    """``update brand`` (services held) with the passport at ``0.9.0``: the
    service as it runs -- the lock's release or another one -- never the
    passport's. The pair: the product updated (no hold of services) -- the
    passport's."""
    held = Hold(services=True)
    outcome = _check_lock(tmp_path / "a", {NAME: "0.9.0"}, hold=held, running=running)
    tags, _ = _ran(outcome)
    assert tags == [running]
    assert outcome.warnings == ()
    product_only = Hold(packages=True)
    outcome = _check_lock(
        tmp_path / "b", {NAME: "0.9.0"}, hold=product_only, running=running
    )
    assert _ran(outcome)[0] == ["v0.9.0"]


def test_a_version_of_a_service_the_box_has_not_is_a_warning(tmp_path: Path) -> None:
    """A service the product has not, and one the box does not install: the
    lock as it is, a warning each, and no repository is asked for them."""
    outcome = _check_lock(tmp_path / "a", {"absent": "1.0.0"})
    assert _ran(outcome)[0] == ["v0.8.0"]
    assert _warned(outcome) == [
        "the passport holds absent 1.0.0: the box installs no such service; "
        "the version is not used"
    ]
    outcome = _check_lock(tmp_path / "b", {NAME: "0.9.0"}, installs=False)
    tags, fact = _ran(outcome)
    assert tags == []
    assert "by_passport" not in fact
    assert _warned(outcome) == [
        f"the passport holds {NAME} 0.9.0: the box installs no such service; "
        "the version is not used"
    ]


def test_a_version_in_the_passport_of_a_product_with_no_services_is_a_warning(
    tmp_path: Path,
) -> None:
    """A product with no dependencies, the passport holding a service's
    version: green, the version a warning."""
    remote(tmp_path, PRODUCT, {"primer.yaml": product(tmp_path, dependency=False)})
    _, steps = source_steps(
        tmp_path / "box",
        stack=PRODUCT,
        address=f"file://{tmp_path}/{PRODUCT}.git",
        ref="main",
        tag=False,
        pins={NAME: "0.9.0"},
    )
    ticks = count()
    outcome = Plan(
        [StackSteps("pridem-sources", steps[:2], root=True)],
        mode="install",
        role="test",
        runner=SubprocessRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    ).run()
    assert _ran(outcome)[0] == []
    assert _warned(outcome) == [
        f"the passport holds {NAME} 0.9.0: the box installs no such service; "
        "the version is not used"
    ]


def test_the_strict_lock_stands_where_the_passport_s_version_is_not_run(
    tmp_path: Path,
) -> None:
    """The lock reached the passport's version and its commit is not the
    tag's: refused as before (``lock-commit``) -- the strict lock is not
    loosened by a version in the passport."""
    outcome = _check_lock(tmp_path, {NAME: "0.8.0"}, commit="f" * 40)
    assert outcome.code is not ExitCode.OK
    reason = {r.name: r for r in outcome.steps}["check_lock"].reason
    assert reason is not None and reason.code == "check_lock:lock-commit"


def test_a_tag_of_the_passport_s_version_missing_is_refused(tmp_path: Path) -> None:
    """The passport names ``0.9.1``, no such tag: ``missing-tag``, never the
    lock's in its place."""
    outcome = _check_lock(tmp_path, {NAME: "0.9.1"})
    assert outcome.code is not ExitCode.OK
    reason = {r.name: r for r in outcome.steps}["check_lock"].reason
    assert reason is not None and reason.code == "check_lock:missing-tag"
    assert reason.params["tag"] == "v0.9.1"


def test_the_plan_gives_the_passport_s_versions_to_the_sources(tmp_path: Path) -> None:
    """The deploy plan, once the passport is read, hands its versions to
    ``check_lock``."""
    data = _passport_data("test", {NAME: {"version": "0.9.0"}})
    file = write_passport(tmp_path, data)
    box = Box(tmp_path / "opt" / "pridem")
    wanted = Wanted(mode="deploy", source=Source(file=tmp_path / "x"))
    session = Session(box, "r1", Fetched(), Secrets(()))
    planned = deploy_plan(session, tmp_path, wanted, None)
    assert planned.fetched is not None
    planned.fetched.passport = load_passport(file)
    [sources] = [
        s
        for s in planned.stacks
        if isinstance(s, Deferred) and s.name == "pridem-sources"
    ]
    made = sources.build()
    assert made is not None
    [own] = [part for part in made if part.name == "pridem-sources"]
    [fetch] = [step for step in own.steps if isinstance(step, FetchRoot)]
    assert fetch.resolved.pins == {NAME: "0.9.0"}


@pytest.mark.parametrize(
    ("pins", "code"),
    [
        ({NAME: {"version": "v0.9.0"}}, "R20.service-version"),
        ({NAME: {"version": "0.9"}}, "R20.service-version"),
        ({NAME: {"version": "0.09.0"}}, "R20.service-version"),
        ({NAME: {"version": ""}}, "R20.service-version"),
        ({NAME: {"version": 0.9}}, "string_type"),
        ({NAME: {}}, "missing"),
        ({NAME: "0.9.0"}, "model_type"),
    ],
)
def test_the_field_s_form(pins: object, code: str) -> None:
    """``X.Y.Z`` as the lock writes it, without ``v``; the version required.
    The pair: no field and ``{}`` -- the lock's, one value of the model."""
    passport, problems = _check(_passport_data("test", pins))
    assert passport is None
    assert [p.code for p in problems] == [code]
    nothing: tuple[dict[str, object], None] = ({}, None)
    for none in nothing:
        data = _passport_data("test", none)
        if none is None:
            del data["services"]
        assert PASSPORT.validate_python(data).services == {}


def test_the_snapshot_says_a_service_on_the_passport_s_version(tmp_path: Path) -> None:
    """``state``: a service on the passport's tag is ``tried`` and
    ``by_passport``; on another tried tag -- ``tried`` alone; on the lock's --
    neither, the lock at the passport's version too. The passport's versions
    reach the snapshot from the box's passport."""
    passport = PASSPORT.validate_python(
        _passport_data("test", {NAME: {"version": "0.9.0"}})
    )
    product_name = repo(passport.product.repo).name
    releases = tmp_path / "opt" / product_name / "releases"
    for release, locked in (("r1", "0.8.0"), ("r2", "0.9.0")):
        (releases / release).mkdir(parents=True)
        (releases / release / "primer.lock").write_text(_lock("a" * 40, locked))
    home = tmp_path / "opt" / NAME
    home.mkdir(parents=True)
    (home / ".pridem").write_text(f"{NAME}\n")
    ctx = SimpleNamespace(fs_root=tmp_path, root=tmp_path, runner=SubprocessRunner())
    seen = []
    for release, running in (
        ("r1", "v0.9.0"),
        ("r1", "v0.10.0"),
        ("r1", "v0.8.0"),
        ("r2", "v0.9.0"),
    ):
        for link, to in (
            (tmp_path / "opt" / product_name / "current", f"releases/{release}"),
            (home / "current", f"releases/{running}"),
        ):
            link.unlink(missing_ok=True)
            link.symlink_to(to)
        found = _components(ctx, passport).services  # type: ignore[arg-type]
        assert isinstance(found, list)
        [service] = found
        seen.append((service.release, service.tried, service.by_passport))
    assert seen == [
        ("v0.9.0", True, True),
        ("v0.10.0", True, False),
        ("v0.8.0", False, False),
        ("v0.9.0", False, False),
    ]
