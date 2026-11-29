"""DM-236: tier 1 in shards cut by recorded duration (``tests/shards.py``) --
every test in exactly one shard, a test with no record too; the check of the
job ``report``; the plugin of each shard's job."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
import shards

TESTS = [f"tests/test_m.py::test_{n}" for n in range(10)]


@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_every_test_lands_in_exactly_one_shard(count: int) -> None:
    durations = {t: float(i + 1) for i, t in enumerate(TESTS[:7])}
    cut = shards.assign(TESTS, durations, count)
    assert len(cut) == count
    flat = [t for part in cut for t in part]
    assert sorted(flat) == sorted(TESTS) and len(flat) == len(set(flat))
    for part in cut:  # each part in the order collected
        assert part == [t for t in TESTS if t in part]


def test_the_cut_is_by_the_recorded_time_not_by_the_count() -> None:
    """One test of 100 s and nine of 1 s: the long one alone in its shard,
    the nine in the others -- by count they would be 4, 3, 3."""
    durations = {t: 1.0 for t in TESTS}
    durations[TESTS[4]] = 100.0
    cut = shards.assign(TESTS, durations, 3)
    assert [TESTS[4]] in cut
    assert sorted(len(part) for part in cut) == [1, 4, 5]


def test_a_test_with_no_record_goes_to_the_shortest_shard() -> None:
    """A test newer than the record: no time -- to the shard with the least
    time then, never out of every shard."""
    durations = {TESTS[0]: 10.0, TESTS[1]: 10.0, TESTS[2]: 3.0}
    cut = shards.assign(TESTS[:4], durations, 3)
    assert TESTS[3] in cut[2] and TESTS[2] in cut[2]


def test_no_record_is_the_cut_by_count_and_the_same_in_every_job() -> None:
    cut = shards.assign(TESTS, {}, 3)
    assert sorted(len(part) for part in cut) == [3, 3, 4]
    assert cut == shards.assign(list(TESTS), {}, 3)


def test_no_shard_is_an_error() -> None:
    with pytest.raises(ValueError, match="no shard"):
        shards.assign(TESTS, {}, 0)


@pytest.mark.parametrize(
    ("text", "found"),
    [
        (json.dumps({"form": 1, "tests": {"a": 1.5, "b": 2}}), {"a": 1.5, "b": 2.0}),
        (json.dumps({"form": 1, "tests": {"a": "x", "b": True, "c": 1}}), {"c": 1.0}),
        (json.dumps({"form": 2, "tests": {"a": 1}}), {}),
        (json.dumps({"form": 1, "tests": []}), {}),
        ("not json", {}),
        (json.dumps([1]), {}),
    ],
)
def test_the_record_read_or_nothing(tmp_path: Path, text: str, found: object) -> None:
    path = tmp_path / "tier1-durations.json"
    path.write_text(text)
    assert shards.read_durations(path) == found
    assert shards.read_durations(tmp_path / "none.json") == {}
    assert shards.read_durations(None) == {}


def _junit(path: Path, cases: dict[str, float]) -> None:
    rows = "".join(
        f'<testcase classname="{t.split(".py::")[0].replace("/", ".")}" '
        f'name="{t.split(".py::")[1]}" time="{seconds}"/>'
        for t, seconds in cases.items()
    )
    path.write_text(
        f'<testsuites><testsuite name="pytest">{rows}</testsuite></testsuites>'
    )


def _shards_dir(tmp_path: Path, parts: list[list[str]], collected: list[str]) -> Path:
    for i, part in enumerate(parts, start=1):
        (tmp_path / f"tier1-shard-{i}").mkdir(parents=True)
        _junit(tmp_path / f"tier1-shard-{i}" / f"junit-{i}.xml", {t: 0.5 for t in part})
        (tmp_path / f"tier1-shard-{i}" / f"collected-{i}.txt").write_text(
            "\n".join(collected) + "\n"
        )
    return tmp_path


def test_report_finds_each_planted_defect(tmp_path: Path) -> None:
    """The check of ``report``: the pair -- every test once -- is green; a
    test in no shard, one in two, one that ran not collected, a shard missing
    -- red with its name."""
    good = shards.assign(TESTS, {}, 3)
    assert shards.main(["check", str(_shards_dir(tmp_path / "good", good, TESTS))]) == 0
    planted = {
        "in no shard": [good[0][1:], good[1], good[2]],
        "in two shards": [good[0] + [good[1][0]], good[1], good[2]],
    }
    for name, parts in planted.items():
        assert (
            shards.main(
                [
                    "check",
                    str(_shards_dir(tmp_path / name.replace(" ", "-"), parts, TESTS)),
                ]
            )
            == 1
        ), name
    extra = [good[0] + ["tests/test_m.py::test_ghost"], good[1], good[2]]
    assert shards.problems(TESTS, [dict.fromkeys(p, 0.1) for p in extra]) == [
        "tests/test_m.py::test_ghost: ran, not collected"
    ]
    assert shards.problems([], []) == ["no test collected"]
    two = _shards_dir(tmp_path / "two", good[:2], TESTS)
    with pytest.raises(ValueError, match="not 3"):
        shards.main(["check", str(two)])


def test_the_record_of_a_run_is_every_test_and_its_time(tmp_path: Path) -> None:
    good = shards.assign(TESTS, {}, 3)
    directory = _shards_dir(tmp_path / "s", good, TESTS)
    out = tmp_path / "tier1-durations.json"
    assert shards.main(["durations", str(directory), str(out)]) == 0
    assert shards.read_durations(out) == dict.fromkeys(TESTS, 0.5)


def test_a_node_id_of_junit() -> None:
    assert shards.node_id("tests.fences.test_x", "test_y[a.b::c]") == (
        "tests/fences/test_x.py::test_y[a.b::c]"
    )


def _items(ids: list[str]) -> list[object]:
    return [SimpleNamespace(nodeid=t) for t in ids]


def test_the_plugin_keeps_its_share_and_writes_the_collected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``TIER1_SHARD=2/3``: the second part of the cut, the rest deselected;
    the first worker writes every collected id. No ``TIER1_SHARD``: every
    test, nothing written. A shard out of range is an error."""
    record = tmp_path / "record.json"
    record.write_text(json.dumps({"form": 1, "tests": {TESTS[0]: 9.0}}))
    listed = tmp_path / "out" / "collected-2.txt"
    monkeypatch.setenv("TIER1_SHARD", "2/3")
    monkeypatch.setenv("TIER1_DURATIONS", str(record))
    monkeypatch.setenv("TIER1_COLLECTED", str(listed))
    dropped: list[object] = []
    config = SimpleNamespace(
        hook=SimpleNamespace(pytest_deselected=lambda items: dropped.extend(items))
    )
    items = _items(TESTS)
    shards.pytest_collection_modifyitems(None, config, items)  # type: ignore[arg-type]
    kept = [i.nodeid for i in items]  # type: ignore[attr-defined]
    assert kept == shards.assign(TESTS, {TESTS[0]: 9.0}, 3)[1]
    assert len(kept) + len(dropped) == len(TESTS)
    assert listed.read_text().split() == TESTS
    # a child pytest of a test (DM-1) inherits no cut
    for name in ("TIER1_SHARD", "TIER1_COLLECTED", "TIER1_DURATIONS", "PYTEST_PLUGINS"):
        assert name not in os.environ, name
    monkeypatch.setenv("TIER1_SHARD", "2/3")
    monkeypatch.delenv("TIER1_SHARD")
    items = _items(TESTS)
    shards.pytest_collection_modifyitems(None, config, items)  # type: ignore[arg-type]
    assert len(items) == len(TESTS)
    monkeypatch.setenv("TIER1_SHARD", "4/3")
    with pytest.raises(ValueError, match="no such shard"):
        shards.pytest_collection_modifyitems(None, config, _items(TESTS))  # type: ignore[arg-type]
