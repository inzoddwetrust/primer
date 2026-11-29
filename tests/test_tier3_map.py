"""DM-233, part 2: the map "module of pridem/ -> groups" a push runs by, and the
images tier 3 takes from GHCR -- the functions of ``tier3/groups.py`` the
workflow calls."""

import json
import sys
from pathlib import Path

import pytest

from pridem.steps.edge import CERTBOT_IMAGE, NGINX_IMAGE
from pridem.steps.egress import SQUID_IMAGE

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tier3"))
import groups  # noqa: E402 -- tier 3's module, by its directory

ALL = list(groups.ALL)
MODULE = "pridem/steps/ssl.py"
GOOD: dict[str, object] = {
    "form": 1,
    "commit": "abc",
    "modules": {MODULE: ["i", "c"], "pridem/cli.py": ALL, "pridem/steps/gc.py": ["h"]},
}


def test_a_module_in_the_map_runs_its_groups_alone() -> None:
    """The pair of every case below: a module of the map -- its groups, in
    the order of ``ALL``; two modules -- both; a file of tier 3 beside it --
    its groups too; a test of tier 1 beside it -- nothing more."""
    files = groups.groups_of_files()
    modules = groups.read_map(GOOD)
    assert modules is not None
    assert groups.affected([MODULE], files, modules) == ["c", "i"]
    assert groups.affected([MODULE, "pridem/steps/gc.py"], files, modules) == [
        "c",
        "h",
        "i",
    ]
    assert groups.affected([MODULE, "tests/test_x.py"], files, modules) == ["c", "i"]
    restore = groups.affected(["tier3/test_tier3_restore.py"], files, modules)
    assert groups.affected([MODULE, "tier3/test_tier3_restore.py"], files, modules) == [
        g for g in ALL if g in {"c", "i", *restore}
    ]


@pytest.mark.parametrize(
    ("paths", "deleted"),
    [
        (["pridem/steps/new.py"], []),  # a module the map does not know
        (["pridem/contract/schema.json"], []),  # a file of pridem/ no .py
        ([MODULE], [MODULE]),  # deleted, or renamed away
        (["install.sh"], []),
        (["requirements.lock"], []),
        ([".github/workflows/tier3.yml"], []),
        (["tier3/groups.py"], []),
        (["tier3/images.txt"], []),
        (["somewhere/else"], []),
    ],
)
def test_anything_the_map_does_not_hold_runs_every_group(
    paths: list[str], deleted: list[str]
) -> None:
    files = groups.groups_of_files()
    assert groups.affected(paths, files, groups.read_map(GOOD), deleted) == ALL


def test_no_map_runs_every_group_for_a_module() -> None:
    files = groups.groups_of_files()
    assert groups.affected([MODULE], files, None) == ALL
    assert groups.affected(None, files, groups.read_map(GOOD)) == ALL
    assert groups.affected(["tests/test_x.py"], files, None) == []


@pytest.mark.parametrize(
    "document",
    [
        None,
        [],
        {**GOOD, "form": 2},
        {**GOOD, "modules": {}},
        {**GOOD, "modules": {MODULE: []}},
        {**GOOD, "modules": {MODULE: ["z"], "pridem/cli.py": ALL}},
        {**GOOD, "modules": {MODULE: "i", "pridem/cli.py": ALL}},
        {**GOOD, "modules": {"tier3/groups.py": ALL}},
        {**GOOD, "modules": {"pridem/x.txt": ALL}},
        {**GOOD, "modules": {MODULE: ["i"], "pridem/cli.py": ALL[:-1]}},
    ],
    ids=[
        "none",
        "a list",
        "another form",
        "no module",
        "a module with no group",
        "a group not of ALL",
        "groups not a list",
        "a path out of pridem/",
        "a file no .py",
        "a group with no module",
    ],
)
def test_a_map_not_of_its_form_is_none(document: object) -> None:
    """Twins EMPTINESS and SHORTAGE: none of these is believed -- ``None``,
    every group for a module of the machine."""
    assert groups.read_map(document) is None


def _report(*files: tuple[str, dict[str, list[int]]]) -> dict[str, object]:
    return {
        "files": {
            name: {
                "executed_lines": sorted({n for lines in fn.values() for n in lines}),
                "functions": {
                    key: {"executed_lines": lines} for key, lines in fn.items()
                },
            }
            for name, fn in files
        }
    }


def test_a_module_ran_when_a_function_of_it_ran_not_when_it_was_imported() -> None:
    """Measured: ``pridem version`` imports 92 modules and runs a function of
    15. A module whose import alone ran -- its module-level region, ``""`` --
    is not a module the group ran; a method counts as a function. The paths
    of the machine's venv and of the probes' checkout are the repository's."""
    report = _report(
        ("pridem/cli.py", {"": [1, 2], "main": [10]}),
        ("pridem/steps/ssl.py", {"": [1, 2, 3], "read_cert": []}),
        (
            "/opt/pridem/versions/v1/venv/lib/python3.12/site-packages/pridem/steps/gc.py",
            {"": [1], "Gc.check": [40]},
        ),
        ("/home/runner/work/primer/primer/tier3/groups.py", {"main": [5]}),
    )
    assert groups.modules_of(report) == ["pridem/cli.py", "pridem/steps/gc.py"]
    with pytest.raises(ValueError, match="without its files"):
        groups.modules_of({})
    with pytest.raises(ValueError, match="without functions"):
        groups.modules_of({"files": {"pridem/cli.py": {"executed_lines": [1]}}})


def test_the_map_of_a_full_run_holds_every_group() -> None:
    """Every group with its modules -- the map, read back as it was written;
    a group missing or with none -- no map (a measure that did not happen is
    not "this group runs nothing")."""
    per = {g: ["pridem/cli.py"] for g in ALL}
    per["i"] = ["pridem/cli.py", MODULE]
    made = groups.build_map(per, "abc")
    assert made["form"] == 1 and made["commit"] == "abc"
    read = groups.read_map(json.loads(json.dumps(made)))
    assert read == {"pridem/cli.py": set(ALL), MODULE: {"i"}}
    for broken in ({**per, "q": []}, {g: m for g, m in per.items() if g != "q"}):
        with pytest.raises(ValueError, match="no modules of group"):
            groups.build_map(broken, "abc")


def test_the_command_line_writes_a_group_and_the_map(tmp_path: Path) -> None:
    """``--modules-of`` and ``--map-of``, as the workflow calls them."""
    report = tmp_path / "coverage.json"
    out = tmp_path / "out"
    out.mkdir()
    for g in ALL:
        report.write_text(json.dumps(_report(("pridem/cli.py", {"main": [1]}))))
        args = ["--modules-of", g, str(report), str(out / f"coverage-{g}.json")]
        assert groups.main(args) == 0
    target = tmp_path / "tier3-map.json"
    assert groups.main(["--map-of", str(out), str(target), "c0ffee"]) == 0
    assert groups.read_map(json.loads(target.read_text())) == {
        "pridem/cli.py": set(ALL)
    }


def test_the_images_of_tier3_hold_the_machine_s_pins() -> None:
    """``tier3/images.txt``: every image the machine pins, as it pins it --
    a pin moved without its line is a group red on a closed Docker Hub, here
    before it. Six images: with the blank's (its own test, tier 3 group a)."""
    found = groups.images(groups.IMAGES.read_text(encoding="utf-8"))
    for pin in (NGINX_IMAGE, CERTBOT_IMAGE, SQUID_IMAGE):
        assert pin in found, pin
    assert len(found) == 6


@pytest.mark.parametrize(
    "text",
    [
        "nginx:1@sha256:" + "a" * 63,
        "nginx@sha256:" + "a" * 64,
        "nginx:1",
        "NGINX:1@sha256:" + "a" * 64,
        "nginx:1@sha256:" + "a" * 64 + "\nnginx:1@sha256:" + "a" * 64,
    ],
    ids=["short digest", "no tag", "no digest", "upper case", "twice"],
)
def test_a_line_of_the_images_not_of_its_form_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="images.txt, line"):
        groups.images(text)


def test_a_comment_and_a_blank_line_are_no_image() -> None:
    line = "nginx:1@sha256:" + "a" * 64
    assert groups.images(f"# a comment\n\n{line}\n") == [line]


def test_the_groups_of_a_fixture_take_the_images_from_ghcr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """DM-233, FIX: ``--needs-box`` -- the groups whose box a fixture installs,
    in the order of ``ALL``: docker before their probes, the images from
    GHCR, Docker Hub closed. b and d (their first test installs on a clean
    runner) and a (no box) are not among them."""
    assert groups.main(["--needs-box"]) == 0
    found = json.loads(capsys.readouterr().out)
    assert found == ["c", "e", "f", "g", "h", "i", "j", "n", "p", "q"]
    assert not {"a", "b", "d"} & set(found)
    assert set(found) == set(groups.NEEDS_BOX)
