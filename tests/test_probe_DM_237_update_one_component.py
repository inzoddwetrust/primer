"""Probe of DM-237: ``update <component>`` updates the one named and leaves
the rest as the box runs it -- the brand on the product's running commit, the
product with its services by the lock and the brand as it runs, a service on
a test box (its version or the newest in the range) with the rest held.

What stays is decided by what is on the disk: the ``current`` of the product
and of each service, the link of each package by branch."""

import os
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from passport_support import EXAMPLE
from plan_support import ListSink
from test_steps_sources import SERVICE, commit, git, lock, product, remote, run

from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import SubprocessRunner
from pridem.stacks.passport import PASSPORT, Package, Passport
from pridem.steps.sources import NEXT, Hold, package_link, source_steps, switch_link
from pridem.verbs.base import Refused
from pridem.verbs.deploy import UpdateArgs, _component

SHA = "a" * 40


def _passport(role: str = "test", packages: bool = True) -> Passport:
    data = yaml.safe_load(EXAMPLE.read_text())
    data["server"]["role"] = role
    if role != "test":
        data["product"]["ref"] = "v1.0.0"
    data["packages"] = (
        {"skin": {"repo": "git@github.com:o/velo-brand.git", "branch": "main"}}
        if packages
        else {}
    )
    if role != "test" and packages:
        data["packages"] = {
            "skin": {"repo": "git@github.com:o/velo-brand.git", "version": "1.0.0"}
        }
    return PASSPORT.validate_python(data)


def _box(tmp: Path, passport: Passport, running: str = SHA) -> SimpleNamespace:
    from pridem.steps.git import repo

    product_dir = tmp / "opt" / repo(passport.product.repo).name
    (product_dir / "releases" / running).mkdir(parents=True)
    (product_dir / "current").symlink_to(product_dir / "releases" / running)
    return SimpleNamespace(fs_root=tmp)


def test_probe_DM_237_update_one_component(tmp_path: Path) -> None:
    """What each component keeps: ``brand`` -- the product at its running
    commit, the services as they run, the packages taken fresh; the product
    -- itself fresh, the services by its lock (no hold), the brand held; a
    service -- the product at its commit, the brand held, the other services
    held, itself tried (its version, or none: the newest in the range). The
    pair: ``update`` with no component holds nothing.

    Changed by DM-309 (the owner's word 14.12): the hold names the release
    ``current`` names (``Hold.release``) -- a commit here; a tag is the probe of
    DM-309."""
    passport = _passport()
    ctx = _box(tmp_path, passport)
    name = "aivis"  # the example product's repository
    assert _component(ctx, "brand", passport) == (  # type: ignore[arg-type]
        Hold(release=SHA, services=True),
        {},
    )
    assert _component(ctx, name, passport) == (Hold(packages=True), {})  # type: ignore[arg-type]
    assert _component(ctx, "comms=4.3.0", passport) == (  # type: ignore[arg-type]
        Hold(release=SHA, packages=True, services=True),
        {"comms": "4.3.0"},
    )
    assert _component(ctx, "comms", passport) == (  # type: ignore[arg-type]
        Hold(release=SHA, packages=True, services=True),
        {"comms": ""},
    )
    assert UpdateArgs().component is None  # the pair: the whole server


@pytest.mark.parametrize(
    ("given", "role", "packages", "installed", "said"),
    [
        ("comms", "prod", True, True, "a service goes by the product's lock"),
        ("brand", "test", False, True, "the passport gives no package"),
        ("brand", "test", True, False, "is not installed"),
        ("comms", "test", True, False, "is not installed"),
        ("aivis=1.0.0", "test", True, True, "the product goes by its passport"),
        ("brand=1.0.0", "test", True, True, "a brand goes by its passport"),
    ],
)
def test_a_component_update_is_refused_before_the_plan(
    tmp_path: Path, given: str, role: str, packages: bool, installed: bool, said: str
) -> None:
    passport = _passport(role, packages)
    ctx = _box(tmp_path, passport) if installed else SimpleNamespace(fs_root=tmp_path)
    with pytest.raises(Refused, match=said):
        _component(ctx, given, passport)  # type: ignore[arg-type]
    with pytest.raises(Refused, match="no passport"):
        _component(ctx, given, None)  # type: ignore[arg-type]


def test_the_component_s_form() -> None:
    for good in ("brand", "aivis", "comms", "comms=4.3.0"):
        assert UpdateArgs(component=good).component == good
    for bad in ("Comms", "comms=4.3", "comms=>4", "-x", "comms 4"):
        with pytest.raises(ValueError, match="pattern"):
            UpdateArgs(component=bad)


def _brand_repo(tmp: Path) -> None:
    remote(
        tmp,
        "velo-brand",
        {
            "theme/primer-package.yaml": "schema: 1\ncontract: '1.3'\n",
            "theme/tokens.json": '{"one": 1}\n',
        },
    )


def test_the_brand_updated_leaves_the_product_on_its_commit(tmp_path: Path) -> None:
    """The product's branch moved: a brand update (``Hold(release=…)``) takes
    the product at the commit it runs, no newer one -- and the brand's newest
    commit. The pair: no hold -- the product's new head.

    Changed by DM-309 (the owner's word 14.12): the hold names the release
    ``current`` names (``Hold.release``) -- a commit here; a tag is the probe of
    DM-309."""
    _brand_repo(tmp_path)
    yaml_text = product(tmp_path, dependency=False, packages=True)
    remote(tmp_path, "aivis", {"primer.yaml": yaml_text})
    first = git(tmp_path / "work" / "aivis", "rev-parse", "HEAD")[0]
    second = commit(tmp_path, "aivis", {"primer.yaml": yaml_text + "\n"})
    assert first != second
    package = Package(
        repo=f"file://{tmp_path}/velo-brand.git", branch="main", subpath="theme"
    )

    def fetched_root(hold: Hold | None) -> str:
        root = tmp_path / f"box-{hold is not None}"
        _, steps = source_steps(
            root,
            stack="aivis",
            address=f"file://{tmp_path}/aivis.git",
            ref="main",
            tag=False,
            packages={"skin": package},
            hold=hold,
        )
        outcome = run(root, steps)
        assert outcome.code is ExitCode.OK, outcome.steps
        fact = {r.name: r for r in outcome.steps}["fetch_root"].verify
        assert isinstance(fact, dict)
        return str(fact["head"])

    assert fetched_root(Hold(release=first, services=True)) == first
    assert fetched_root(None) == second


def test_the_product_updated_holds_the_brand_at_its_link(tmp_path: Path) -> None:
    """The brand's branch moved; the product (or a service) updated holds the
    brand at the commit of its link: no waiting link, the release the link's.
    The pair: the brand updated -- the new commit waits."""
    _brand_repo(tmp_path)
    yaml_text = product(tmp_path, dependency=False, packages=True)
    remote(tmp_path, "aivis", {"primer.yaml": yaml_text})
    package = Package(
        repo=f"file://{tmp_path}/velo-brand.git", branch="main", subpath="theme"
    )
    root = tmp_path / "box"
    releases = root / "opt" / "aivis" / "releases"

    def fetch(hold: Hold | None) -> None:
        _, steps = source_steps(
            root,
            stack="aivis",
            address=f"file://{tmp_path}/aivis.git",
            ref="main",
            tag=False,
            packages={"skin": package},
            hold=hold,
        )
        outcome = run(root, steps)
        assert outcome.code is ExitCode.OK, outcome.steps

    fetch(None)
    link = package_link(package)
    first = os.readlink(releases / f"{link}{NEXT}")
    switch_link(releases, link, first)
    (releases / f"{link}{NEXT}").unlink()
    commit(tmp_path, "velo-brand", {"theme/tokens.json": '{"two": 2}\n'})
    fetch(Hold(packages=True))
    assert os.readlink(releases / link) == first
    assert not (releases / f"{link}{NEXT}").is_symlink()
    fetch(None)  # the pair
    assert os.readlink(releases / f"{link}{NEXT}") != first


def _services(
    tmp: Path, tries: dict[str, str], hold: Hold | None, running: str | None = None
) -> tuple[str, Path]:
    """comms with releases v3.0.0 (the lock's), v3.1.0 and v4.0.0 (out of the
    product's range >=3.0,<4); ``running`` -- the release of comms' current."""
    bare = remote(
        tmp, "comms", {"primer.yaml": SERVICE}, tags=("v3.0.0", "v3.1.0", "v4.0.0")
    )
    head = git(bare, "rev-parse", "v3.0.0^{commit}")[0]
    remote(
        tmp,
        "aivis",
        {
            "primer.yaml": product(tmp, dependency=True),
            "primer.lock": lock(head, "3.0.0"),
        },
    )
    root = tmp / "box"
    if running is not None:
        current = root / "opt" / "comms" / "current"
        current.parent.mkdir(parents=True)
        current.symlink_to(f"releases/{running}")
        (current.parent / ".pridem").write_text("comms\n")  # the machine's
    _, steps = source_steps(
        root,
        stack="aivis",
        address=f"file://{tmp}/aivis.git",
        ref="main",
        tag=False,
        tries=tries,
        hold=hold,
    )
    ticks = count()
    outcome = Plan(
        [StackSteps("pridem-sources", steps, root=True)],
        mode="install",
        role="test",
        runner=SubprocessRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 11, 29, tzinfo=UTC),
    ).run()
    assert outcome.code is ExitCode.OK, outcome.steps
    by = {r.name: r for r in outcome.steps}
    services = by["check_lock"].verify["services"]
    assert isinstance(services, list)
    [pinned] = services
    assert isinstance(pinned, dict)
    return str(pinned["tag"]), root


def test_a_service_updated_alone_is_the_newest_in_range_and_a_tried_one_stays(
    tmp_path: Path,
) -> None:
    """``update comms`` on a test box: the newest release in the product's
    range, ``v3.1.0`` -- never ``v4.0.0`` out of it. A brand updated after
    it (``Hold(services=True)``): comms stays at ``v3.1.0`` its current
    names, not the lock's ``v3.0.0``. The pair: the product updated (no
    hold of services) -- the lock's again."""
    hold = Hold(packages=True, services=True)
    assert _services(tmp_path / "a", {"comms": ""}, hold)[0] == "v3.1.0"
    held = Hold(services=True)
    assert _services(tmp_path / "b", {}, held, running="v3.1.0")[0] == "v3.1.0"
    assert _services(tmp_path / "c", {}, Hold(packages=True), running="v3.1.0")[0] == (
        "v3.0.0"
    )
