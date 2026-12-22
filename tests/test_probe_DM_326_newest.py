"""Probe of DM-326, the newest version: a service in the box's state says
``newest`` -- the newest release ``vX.Y.Z`` of the box's mirror of it
(``/opt/<service>/git``) within the range the product's current release
gives it, ``X.Y.Z`` without ``v``; ``null`` -- none found."""

import shutil
from pathlib import Path
from types import SimpleNamespace

import yaml
from test_probe_DM_326_service_version import NAME, _lock, _passport_data
from test_steps_sources import product, remote

from pridem.runner import SubprocessRunner
from pridem.stacks.passport import PASSPORT
from pridem.steps.git import repo
from pridem.verbs.state import _components


def _newest(
    tmp: Path, tags: tuple[str, ...], *, wanted: str | None = ">=0.8,<1"
) -> object:
    """``newest`` of the one service: its mirror with ``tags`` (none -- no
    mirror), the product's range ``wanted`` (``None`` -- not a dependency).

    Changed by DM-364 (the dispatcher's word, 22.12): the service has a release
    in place. The passport's edition does not install it here, and a service the
    box does not install with no ``current`` is not in the snapshot."""
    passport = PASSPORT.validate_python(_passport_data("test", {}))
    name = repo(passport.product.repo).name
    data = yaml.safe_load(product(tmp / "work", dependency=True))
    if wanted is None:
        del data["dependencies"][NAME]
    else:
        data["dependencies"][NAME]["version"] = wanted
    release = tmp / "opt" / name / "releases" / "r1"
    release.mkdir(parents=True)
    (release / "primer.yaml").write_text(yaml.safe_dump(data, sort_keys=False))
    (release / "primer.lock").write_text(_lock("a" * 40, "0.8.0"))
    (tmp / "opt" / name / "current").symlink_to("releases/r1")
    home = tmp / "opt" / NAME
    home.mkdir(parents=True)
    (home / ".pridem").write_text(f"{NAME}\n")
    (home / "current").symlink_to("releases/v0.8.0")
    if tags:
        bare = remote(tmp / "work", NAME, {"a": "1\n"}, tags=tags)
        shutil.copytree(bare, home / "git")
    ctx = SimpleNamespace(fs_root=tmp, root=tmp, runner=SubprocessRunner())
    found = _components(ctx, passport).services  # type: ignore[arg-type]
    assert isinstance(found, list)
    [service] = found
    return service.newest


def test_probe_DM_326_the_snapshot_says_the_newest_release_in_range(
    tmp_path: Path,
) -> None:
    """``0.9.0`` and ``0.9.1`` in the range, ``1.0.0`` above it, ``0.7.0``
    below: ``0.9.1``. The pair: ``0.10.0`` there too -- newer by version,
    older as text -- is the newest."""
    tags = ("v0.7.0", "v0.9.0", "v0.9.1", "v1.0.0")
    assert _newest(tmp_path / "a", tags) == "0.9.1"
    assert _newest(tmp_path / "b", (*tags, "v0.10.0")) == "0.10.0"


def test_none_found_is_null(tmp_path: Path) -> None:
    """None in the range, a tag not of a release, no mirror, a service the
    product does not depend on: ``null``."""
    assert _newest(tmp_path / "a", ("v1.0.0", "v0.7.0")) is None
    assert _newest(tmp_path / "b", ("v0.9.x", "release-0.9.2")) is None
    assert _newest(tmp_path / "c", ()) is None
    assert _newest(tmp_path / "d", ("v0.9.0",), wanted=None) is None
