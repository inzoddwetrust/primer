"""DM-237: the link of a package by branch moves once -- in the product's last
entry, after every entry's ``validate`` was green; a red ``validate`` of any
entry leaves the link on the commit the box runs and drops the waiting link.

The example product has two entries, its own (``aivis``) first in the plan,
``storage`` last. ``validate`` and the reading of compose are the step's own
(``_mounts``, ``stale``, ``_validate``), stood in for here: what is under
test is the switch."""

import os
from pathlib import Path

import pytest
import yaml
from contract_support import example
from passport_support import EXAMPLE

from pridem.events import Code
from pridem.stacks.passport import PASSPORT, Package
from pridem.stacks.schema import PRIMER_YAML, Product
from pridem.steps import packages as packages_step
from pridem.steps import sources as sources_step
from pridem.steps.base import StepContext, StepFailed
from pridem.steps.packages import PackageMount, Packages
from pridem.steps.passport import Fetched
from pridem.steps.sources import NEXT, package_link


def passport_example() -> dict[str, object]:
    found = yaml.safe_load(EXAMPLE.read_text())
    assert isinstance(found, dict)
    return found


OLD, NEW = "velo-brand@aaaaaaaaaaaa", "velo-brand@bbbbbbbbbbbb"


def _product() -> Product:
    stack = PRIMER_YAML.validate_python(example("product.yaml"))
    assert isinstance(stack, Product) and list(stack.stacks) == ["aivis", "storage"]
    return stack


def _fetched(tmp: Path) -> tuple[Fetched, Package]:
    data = passport_example()
    data["packages"] = {
        "skin": {"repo": "git@github.com:o/velo-brand.git", "branch": "main"},
    }
    passport = PASSPORT.validate_python(data)
    return Fetched(passport=passport), passport.packages["skin"]


def _box(tmp: Path, package: Package) -> Path:
    releases = tmp / "opt" / "aivis" / "releases"
    (releases / OLD).mkdir(parents=True)
    (releases / NEW).mkdir()
    link = package_link(package)
    (releases / link).symlink_to(OLD)
    (releases / f"{link}{NEXT}").symlink_to(NEW)
    return releases


def _step(tmp: Path, entry: str, fetched: Fetched) -> Packages:
    return Packages(
        _product(),
        entry,
        release=tmp / "release",
        ref="main",
        commit="c" * 40,
        fetched=fetched,
        root=tmp,
    )


def _stand_in(monkeypatch: pytest.MonkeyPatch, red: set[str], ran: list[str]) -> None:
    """Each entry mounts the package and is behind; ``validate`` of the
    entries in ``red`` is red."""

    def mounts(
        self: Packages, ctx: StepContext
    ) -> tuple[list[PackageMount], dict[str, object]]:
        mount = PackageMount(
            "skin", NEW, "frontend", Path("/x"), "/srv/skin", Path("/x")
        )
        return [mount], {}

    def validate(self: Packages, ctx: StepContext) -> None:
        ran.append(self.compose.entry)
        if self.compose.entry in red:
            raise StepFailed("validate-failed", {"slot": "skin"})

    monkeypatch.setattr(Packages, "_mounts", mounts)
    monkeypatch.setattr(Packages, "_validate", validate)
    monkeypatch.setattr(packages_step, "stale", lambda ctx, compose: {"frontend"})


def _ctx() -> StepContext:
    return None  # type: ignore[return-value]  # the stand-ins read none


def _run(step: Packages) -> None:
    check = step.check(_ctx())
    if check.needed:
        step.act(_ctx(), check)


def test_probe_DM_237_the_link_moves_once_after_every_validate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both entries green: after the first entry the link is still on the
    old commit (its validate green, the waiting link there); after the last
    -- on the new one, the waiting link gone. One switch."""
    fetched, package = _fetched(tmp_path)
    releases = _box(tmp_path, package)
    link = package_link(package)
    ran: list[str] = []
    _stand_in(monkeypatch, set(), ran)
    _run(_step(tmp_path, "aivis", fetched))
    assert os.readlink(releases / link) == OLD
    assert os.readlink(releases / f"{link}{NEXT}") == NEW
    _run(_step(tmp_path, "storage", fetched))
    assert ran == ["aivis", "storage"]
    assert os.readlink(releases / link) == NEW
    assert not (releases / f"{link}{NEXT}").is_symlink()


def test_a_red_validate_of_the_second_entry_leaves_the_link_on_the_old(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second (last) entry's validate red: the link stays on the commit
    the box runs, the waiting link is dropped -- the first entry is not
    switched to the new commit (its containers come up only in the plan's
    second half, which a red validate never reaches)."""
    fetched, package = _fetched(tmp_path)
    releases = _box(tmp_path, package)
    link = package_link(package)
    ran: list[str] = []
    _stand_in(monkeypatch, {"storage"}, ran)
    _run(_step(tmp_path, "aivis", fetched))
    with pytest.raises(StepFailed):
        _run(_step(tmp_path, "storage", fetched))
    assert os.readlink(releases / link) == OLD
    assert not (releases / f"{link}{NEXT}").is_symlink()


def test_a_red_validate_of_the_first_entry_drops_the_waiting_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fetched, package = _fetched(tmp_path)
    releases = _box(tmp_path, package)
    link = package_link(package)
    _stand_in(monkeypatch, {"aivis"}, [])
    with pytest.raises(StepFailed):
        _run(_step(tmp_path, "aivis", fetched))
    assert os.readlink(releases / link) == OLD
    assert not (releases / f"{link}{NEXT}").is_symlink()


def test_with_nothing_to_validate_the_last_entry_switches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A package of no mount (nothing to validate): the last entry's check
    is ``switch``; the first entry's is no act."""
    fetched, package = _fetched(tmp_path)
    releases = _box(tmp_path, package)
    monkeypatch.setattr(Packages, "_mounts", lambda self, ctx: ([], {}))
    first = _step(tmp_path, "aivis", fetched).check(_ctx())
    assert not first.needed
    last = _step(tmp_path, "storage", fetched)
    check = last.check(_ctx())
    assert check.would == Code("switch", {"slots": ["skin"]})
    last.act(_ctx(), check)
    assert os.readlink(releases / package_link(package)) == NEW


def test_the_passport_of_a_branch_by_role() -> None:
    """``branch`` on test and preview, never on prod (``R9.package-branch``);
    exactly one of ``version`` and ``branch``; ``instance`` on test alone
    (``R19.instance-role``).

    Changed by DM-354: a package's ref is one of three -- ``version``,
    ``branch``, ``commit`` -- and the refusal names the three."""
    from pridem.stacks.passport import rule_problems

    data = passport_example()
    data["packages"] = {"skin": {"repo": "git@github.com:o/b.git", "branch": "main"}}
    for role, codes in (("test", []), ("prod", ["R9.package-branch"])):
        data["server"]["role"] = role  # type: ignore[index]
        if role == "prod":
            data["product"]["ref"] = "v1.0.0"  # type: ignore[index]
        passport = PASSPORT.validate_python(data)
        assert [p.code for p in rule_problems(passport)] == codes, role
    for bad in ({"version": "1.0.0", "branch": "main"}, {}):
        data["packages"] = {"skin": {"repo": "git@github.com:o/b.git", **bad}}
        with pytest.raises(
            ValueError, match="exactly one of version, branch and commit"
        ):
            PASSPORT.validate_python(data)
    data["packages"] = {}
    data["instance"] = "goodo"
    data["server"]["role"] = "prod"  # type: ignore[index]
    assert [p.code for p in rule_problems(PASSPORT.validate_python(data))] == [
        "R19.instance-role"
    ]
    data["server"]["role"] = "test"  # type: ignore[index]
    data["product"]["ref"] = "main"  # type: ignore[index]
    assert rule_problems(PASSPORT.validate_python(data)) == []


# --- DM-237 FIX: one link, two slots ----------------------------------------------

OTHER_OLD, OTHER_NEW = "velo-texts@aaaaaaaaaaaa", "velo-texts@bbbbbbbbbbbb"


def _shared(tmp: Path, other_repo: str | None) -> tuple[Fetched, list[Package]]:
    """``skin`` and ``texts`` by branch: of one package (``other_repo`` --
    ``None``), each by its ``subpath``, or of two."""
    data = passport_example()
    brand = "git@github.com:o/velo-brand.git"
    data["packages"] = {
        "skin": {"repo": brand, "branch": "main", "subpath": "skin"},
        "texts": {"repo": other_repo or brand, "branch": "main", "subpath": "texts"},
    }
    passport = PASSPORT.validate_python(data)
    given = passport.packages
    return Fetched(passport=passport), [given["skin"], given["texts"]]


def _counted(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """Every switch of a link ``packages`` makes: ``(link, target)``."""
    switched: list[tuple[str, str]] = []
    real = sources_step.switch_link

    def switch(releases: Path, link: str, target: str) -> None:
        switched.append((link, target))
        real(releases, link, target)

    monkeypatch.setattr(packages_step, "switch_link", switch)
    return switched


def test_probe_DM_237_fix_two_slots_of_one_package_switch_its_link_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``skin`` and ``texts`` of one package by one branch -- one link: the
    last entry switches it once and drops its ``.next`` once (the second slot
    read the dropped ``.next`` before the fix: ``FileNotFoundError``); the
    check names both slots. The pair: two packages by branch -- two links,
    each switched once."""
    fetched, (skin, texts) = _shared(tmp_path, None)
    assert package_link(skin) == package_link(texts)
    releases = _box(tmp_path, skin)
    link = package_link(skin)
    _stand_in(monkeypatch, set(), [])
    switched = _counted(monkeypatch)
    _run(_step(tmp_path, "aivis", fetched))
    last = _step(tmp_path, "storage", fetched)
    monkeypatch.setattr(Packages, "_mounts", lambda self, ctx: ([], {}))
    check = last.check(_ctx())
    assert check.would == Code("switch", {"slots": ["skin", "texts"]})
    last.act(_ctx(), check)
    assert switched == [(link, NEW)]
    assert os.readlink(releases / link) == NEW
    assert not (releases / f"{link}{NEXT}").is_symlink()
    # the pair: two packages by branch, two links
    two = tmp_path / "two"
    fetched, (skin, texts) = _shared(two, "git@github.com:o/velo-texts.git")
    assert package_link(skin) != package_link(texts)
    releases = _box(two, skin)
    (releases / OTHER_OLD).mkdir()
    (releases / OTHER_NEW).mkdir()
    (releases / package_link(texts)).symlink_to(OTHER_OLD)
    (releases / f"{package_link(texts)}{NEXT}").symlink_to(OTHER_NEW)
    switched.clear()
    last = _step(two, "storage", fetched)
    last.act(_ctx(), last.check(_ctx()))
    assert sorted(switched) == sorted(
        [(package_link(skin), NEW), (package_link(texts), OTHER_NEW)]
    )
    for given, target in ((skin, NEW), (texts, OTHER_NEW)):
        assert os.readlink(releases / package_link(given)) == target
        assert not (releases / f"{package_link(given)}{NEXT}").is_symlink()


def test_a_validate_that_could_not_run_drops_a_shared_waiting_link_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last entry's ``validate`` could not run: the one ``.next`` of the
    link two slots share is dropped once -- no ``FileNotFoundError`` in place
    of the step's own reason -- and the link stays on the commit the box
    runs."""
    fetched, (skin, _) = _shared(tmp_path, None)
    releases = _box(tmp_path, skin)
    link = package_link(skin)
    _stand_in(monkeypatch, {"storage"}, [])
    with pytest.raises(StepFailed) as caught:
        _run(_step(tmp_path, "storage", fetched))
    assert caught.value.reason.code == "validate-failed"
    assert os.readlink(releases / link) == OLD
    assert not (releases / f"{link}{NEXT}").is_symlink()
