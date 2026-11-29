"""Tier 1 in shards cut by recorded duration (DM-236; the CI of velo).

``ci.yml`` runs tier 1 as ``SHARDS`` parallel jobs. Each job collects every
test and keeps its share -- this module is the job's pytest plugin
(``PYTEST_PLUGINS=shards``, ``PYTHONPATH`` with ``tests/``), by
``TIER1_SHARD`` (``<i>/<n>``) and the record ``TIER1_DURATIONS``; it writes
every collected node id to ``TIER1_COLLECTED``. Without ``TIER1_SHARD`` -- a
local run, the release's tier 1 -- it is inert. The
tests with a recorded duration go, longest first, to the shard with the least
time so far; a test with no record -- one newer than the record -- to the
shard with the least time then. Every test lands in exactly one shard. The
job ``report`` checks it on the stand: the tests the shards ran are the tests
they collected, no fewer, none twice. It also writes the durations of this
run (``tier1-durations``) for the next cut.

Standard library alone: ``report`` runs it with the runner's Python, no venv.
The command line:

    python3 tests/shards.py check DIR      -- every shard's junit and lists
    python3 tests/shards.py durations DIR OUT -- the record of this run
"""

from __future__ import annotations

import json
import os
import sys
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

SHARDS = 3
FORM = 1


def assign(
    tests: Sequence[str], durations: Mapping[str, float], shards: int
) -> list[list[str]]:
    """``tests`` (node ids, in the order collected) cut into ``shards``
    lists by ``durations``: the recorded ones longest first, each to the
    shard with the least time; the rest, in their order, each to the shard
    with the least time then (a test with no record counts as the mean of the
    record, or 1 s with none). Deterministic: the same tests and record give
    the same cut in every job."""
    if shards < 1:
        raise ValueError("no shard")
    known = [t for t in tests if t in durations]
    unknown = [t for t in tests if t not in durations]
    mean = sum(durations[t] for t in known) / len(known) if known else 1.0
    out: list[list[str]] = [[] for _ in range(shards)]
    load = [0.0] * shards
    order = {test: index for index, test in enumerate(tests)}
    for test in sorted(known, key=lambda t: (-durations[t], order[t])):
        at = min(range(shards), key=lambda i: (load[i], i))
        out[at].append(test)
        load[at] += durations[test]
    for test in unknown:
        at = min(range(shards), key=lambda i: (load[i], i))
        out[at].append(test)
        load[at] += mean
    return [sorted(part, key=order.__getitem__) for part in out]


def read_durations(path: Path | None) -> dict[str, float]:
    """The record of a full run (``tier1-durations.json``), or nothing: no
    file, another form, a value no number -- an empty record (the cut by
    count, every test a mean)."""
    if path is None or not path.is_file():
        return {}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}
    if not isinstance(document, dict) or document.get("form") != FORM:
        return {}
    tests = document.get("tests")
    if not isinstance(tests, dict):
        return {}
    return {
        str(test): float(seconds)
        for test, seconds in tests.items()
        if isinstance(seconds, (int, float)) and not isinstance(seconds, bool)
    }


def node_id(classname: str, name: str) -> str:
    """The node id of a test case of junit: tier 1 has no test classes, so
    the class name is the module's dotted path."""
    return classname.replace(".", "/") + ".py::" + name


def junit_cases(path: Path) -> dict[str, float]:
    """The test cases of a junit file: node id -> seconds."""
    found: dict[str, float] = {}
    root = ElementTree.parse(path).getroot()  # noqa: S314 -- the shards' own junit
    for case in root.iter("testcase"):
        test = node_id(case.get("classname", ""), case.get("name", ""))
        found[test] = found.get(test, 0.0) + float(case.get("time") or 0.0)
    return found


def problems(collected: Iterable[str], ran: Sequence[Mapping[str, float]]) -> list[str]:
    """What breaks "every test collected ran, in exactly one shard"."""
    out: list[str] = []
    seen: dict[str, int] = {}
    for shard in ran:
        for test in shard:
            seen[test] = seen.get(test, 0) + 1
    wanted = list(collected)
    if not wanted:
        out.append("no test collected")
    out += [f"{test}: in no shard" for test in wanted if test not in seen]
    out += [f"{test}: in {n} shards" for test, n in seen.items() if n > 1]
    known = set(wanted)
    out += [f"{test}: ran, not collected" for test in seen if test not in known]
    return out


def _shard_files(directory: Path) -> tuple[list[str], list[dict[str, float]]]:
    """Every shard's files under ``directory``: ``collected-<i>.txt`` (the
    same in each: one is read) and ``junit-<i>.xml``."""
    lists = sorted(directory.rglob("collected-*.txt"))
    junits = sorted(directory.rglob("junit-*.xml"))
    if len(junits) != SHARDS or len(lists) != SHARDS:
        raise ValueError(
            f"{len(junits)} junit and {len(lists)} lists of shards, not {SHARDS}"
        )
    collected = [line for line in lists[0].read_text().splitlines() if line]
    return collected, [junit_cases(path) for path in junits]


def _shard() -> tuple[int, int] | None:
    given = os.environ.get("TIER1_SHARD", "")
    if not given:
        return None
    index, _, count = given.partition("/")
    shard, shards = int(index), int(count)
    if not 1 <= shard <= shards:
        raise ValueError(f"TIER1_SHARD={given}: no such shard")
    return shard, shards


def pytest_collection_modifyitems(
    session: pytest.Session, config: pytest.Config, items: list[pytest.Item]
) -> None:
    """The plugin: the job's share of the tests. Under ``pytest-xdist`` every
    worker collects and cuts alike; the first worker, or a run with no
    workers, writes the list of the collected."""
    cut = _shard()
    if cut is None:
        return
    shard, shards = cut
    ids = [item.nodeid for item in items]
    worker = getattr(config, "workerinput", {}).get("workerid", "gw0")
    listed = os.environ.get("TIER1_COLLECTED")
    if listed and worker == "gw0":
        Path(listed).parent.mkdir(parents=True, exist_ok=True)
        Path(listed).write_text("\n".join(ids) + "\n")
    record = os.environ.get("TIER1_DURATIONS")
    durations = read_durations(Path(record) if record else None)
    keep = set(assign(ids, durations, shards)[shard - 1])
    dropped = [item for item in items if item.nodeid not in keep]
    items[:] = [item for item in items if item.nodeid in keep]
    config.hook.pytest_deselected(items=dropped)
    # the job's own cut only: a test that runs pytest in a child (the probe of
    # DM-1) runs it whole -- the child inherits no shard and no plugin
    for name in ("TIER1_SHARD", "TIER1_COLLECTED", "TIER1_DURATIONS", "PYTEST_PLUGINS"):
        os.environ.pop(name, None)


def main(argv: Sequence[str]) -> int:
    if len(argv) == 2 and argv[0] == "check":
        collected, ran = _shard_files(Path(argv[1]))
        found = problems(collected, ran)
        for line in found[:50]:
            print(line, file=sys.stderr)
        total = sum(len(shard) for shard in ran)
        print(f"tier 1: {len(collected)} collected, {total} ran in {len(ran)} shards")
        return 1 if found else 0
    if len(argv) == 3 and argv[0] == "durations":
        _, ran = _shard_files(Path(argv[1]))
        tests: dict[str, float] = {}
        for shard in ran:
            tests.update(shard)
        document = {"form": FORM, "tests": dict(sorted(tests.items()))}
        Path(argv[2]).write_text(json.dumps(document, indent=0))
        print(f"tier1-durations: {len(tests)} tests, {sum(tests.values()):.0f} s")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
