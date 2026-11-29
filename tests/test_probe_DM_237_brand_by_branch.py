"""Probe of DM-237: the brand of a test server (and of a preview) is the last
commit of its branch, on prod a tag; the box holds the commit's release and a
link ``<repo>@<branch>`` the step ``packages`` moves once, after every entry's
``validate`` was green.

Real git (the harness of ``test_steps_sources.py``): a package repository with
a branch ``feature/x`` -- a slash in the path of the link, percent-encoded."""

import os
from pathlib import Path

import pytest
from test_steps_sources import commit, git, product, remote, run

from pridem.report.codes import ExitCode
from pridem.stacks.passport import Package
from pridem.steps.sources import (
    NEXT,
    branch_path,
    package_dir,
    package_held,
    package_link,
    package_release,
    source_steps,
    switch_link,
)

BRANCH = "feature/x"


def _brand(tmp: Path) -> None:
    remote(
        tmp,
        "velo-brand",
        {
            "theme/primer-package.yaml": "schema: 1\ncontract: '1.3'\n",
            "theme/tokens.json": '{"one": 1}\n',
        },
    )
    git(tmp / "work" / "velo-brand", "checkout", "-q", "-b", BRANCH)
    git(tmp / "work" / "velo-brand", "push", "-q", str(tmp / "velo-brand.git"), BRANCH)


def _fetch(tmp: Path, root: Path, package: Package) -> dict[str, object]:
    _, steps = source_steps(
        root,
        stack="aivis",
        address=f"file://{tmp}/aivis.git",
        ref="main",
        tag=False,
        packages={"skin": package},
    )
    outcome = run(root, steps)
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = {r.name: r for r in outcome.steps}["fetch_packages"].verify
    assert isinstance(fact, dict)
    [one] = fact["packages"]
    assert isinstance(one, dict)
    return one


def test_probe_DM_237_brand_by_branch_on_test(tmp_path: Path) -> None:
    """``branch: feature/x``: ``fetch_packages`` takes the head of the branch
    into ``velo-brand@<commit12>`` and makes it wait under the link
    ``velo-brand@feature%2Fx.next`` (the slash percent-encoded); the link
    itself is not there until ``packages``. The branch moves on: the next
    fetch takes the new commit, a new release beside the old. The pair: a
    package by tag -- ``velo-brand@1.4.2``, no link."""
    _brand(tmp_path)
    remote(
        tmp_path,
        "aivis",
        {"primer.yaml": product(tmp_path, dependency=False, packages=True)},
    )
    root = tmp_path / "box"
    package = Package(
        repo=f"file://{tmp_path}/velo-brand.git", branch=BRANCH, subpath="theme"
    )
    releases = root / "opt" / "aivis" / "releases"
    link = package_link(package)
    assert link == "velo-brand@feature%2Fx" and branch_path("a%b/c") == "a%25b%2Fc"
    first = _fetch(tmp_path, root, package)
    head = first["head"]
    assert isinstance(head, str) and len(head) == 40
    assert first["release"] == f"velo-brand@{head[:12]}"
    assert os.readlink(releases / f"{link}{NEXT}") == f"velo-brand@{head[:12]}"
    assert not (releases / link).is_symlink()
    assert package_release(package, root, "aivis") == f"velo-brand@{head[:12]}"
    assert (package_dir(root, "aivis", package) / "theme" / "tokens.json").is_file()
    # the link moves (as packages does), then the branch moves on
    switch_link(releases, link, f"velo-brand@{head[:12]}")
    (releases / f"{link}{NEXT}").unlink()
    newer = commit(tmp_path, "velo-brand", {"theme/tokens.json": '{"two": 2}\n'})
    assert newer != head
    git(
        tmp_path / "work" / "velo-brand",
        "push",
        "-q",
        "--force",
        str(tmp_path / "velo-brand.git"),
        BRANCH,
    )
    second = _fetch(tmp_path, root, package)
    assert (
        second["release"]
        == f"velo-brand@{str(second['head'])[:12]}"
        != first["release"]
    )
    assert os.readlink(releases / link) == first["release"]  # the box's, until packages
    assert os.readlink(releases / f"{link}{NEXT}") == second["release"]
    assert package_held(root, "aivis", package) == {
        releases / str(first["release"]),
        releases / str(second["release"]),
    }
    # the pair: by tag
    with pytest.raises(ValueError, match="by tag has no link"):
        package_link(Package(repo=package.repo, version="1.4.2"))
    tagged = Package(repo=package.repo, version="1.4.2")
    assert package_release(tagged) == "velo-brand@1.4.2"
    assert package_held(root, "aivis", tagged) == {releases / "velo-brand@1.4.2"}


def test_a_link_switches_by_a_rename_beside_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The link changes at once: a new link ``<link>.tmp`` beside it, renamed
    over it -- never a moment without one, a stale temp of an interrupted
    switch replaced."""
    releases = tmp_path
    (releases / "a@111").mkdir()
    (releases / "a@222").mkdir()
    renamed: list[tuple[str, str]] = []
    real = os.replace

    def spy(source: object, target: object) -> None:
        renamed.append((Path(str(source)).name, Path(str(target)).name))
        real(source, target)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", spy)
    switch_link(releases, "a@main", "a@111")
    assert os.readlink(releases / "a@main") == "a@111"
    # the form of the switch: a rename of the new link over the old one
    assert renamed == [("a@main.tmp", "a@main")]
    (releases / "a@main.tmp").symlink_to("a@999")  # left by an interrupted switch
    switch_link(releases, "a@main", "a@222")
    assert os.readlink(releases / "a@main") == "a@222"
    assert not (releases / "a@main.tmp").is_symlink()
