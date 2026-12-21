"""v0.1.31, item 1 (DM-324, DM-344): ``declared`` says, for each service of
the ref's lock the box installs, the release the lock pins (``locked``) and
the one ``state.json`` says the box runs (``installed``, ``null`` -- none),
both without ``v`` -- the Panel writes "0.9.0 -> 0.9.1" and warns of a step
back. No ``state.json`` -- every ``installed`` is ``null``; one the machine
cannot read -- red ``state-unread``, never a guess."""

import json
from pathlib import Path

import pytest
from test_probe_DM_324_declared import _box, _run
from test_probe_DM_326_service_version import NAME

from pridem import __version__
from pridem.events import Code
from pridem.report.codes import ExitCode
from pridem.stacks.declared import DECLARED
from pridem.state import STATE, Box, BoxState
from pridem.steps.declared import Declared

PRODUCT = "product-a"
"""The product's key in the composition: not read by ``declared``."""


def _runs(root: Path, service: str | None) -> Box:
    """``state.json`` of a box that runs the product and, if given, the
    service at ``service``."""
    box = Box(root / "opt" / "pridem")
    composition = {PRODUCT: "abc123", "pridem": __version__}
    if service is not None:
        composition[NAME] = service
    with box.lock("setup"):
        box.write_state(
            BoxState.model_validate(
                {
                    "composition": composition,
                    "passport_version": 7,
                    "current": {PRODUCT: "releases/abc123"},
                    "last_run": {},
                }
            )
        )
    return box


def test_probe_DM_324_declared_names_the_locked_and_the_installed_version(
    tmp_path: Path,
) -> None:
    """The lock of the ref pins the service at 3.0.0, the box runs 2.9.0:
    the fact holds both, without ``v``, in the lock's order."""
    root, fetched, _ = _box(tmp_path)
    _runs(root, "v2.9.0")
    outcome = _run(Declared(fetched=fetched, ref="v1.0.0", root=root))
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    assert fact.services is not None
    assert [s.model_dump() for s in fact.services] == [
        {"stack": NAME, "locked": "3.0.0", "installed": "2.9.0"}
    ]


@pytest.mark.parametrize("state", ["none", "without-the-service"])
def test_a_service_the_box_does_not_run_is_installed_null(
    tmp_path: Path, state: str
) -> None:
    """No ``state.json`` (a box before its first deploy), or one without the
    service: ``installed`` is ``null``, ``locked`` is the lock's."""
    root, fetched, _ = _box(tmp_path)
    if state != "none":
        _runs(root, None)
    outcome = _run(Declared(fetched=fetched, ref="v1.0.0", root=root))
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    assert fact.services is not None
    assert [s.model_dump() for s in fact.services] == [
        {"stack": NAME, "locked": "3.0.0", "installed": None}
    ]


@pytest.mark.parametrize(
    ("text", "why"),
    [("{not json", "damaged"), (json.dumps({"schema": 99}), "another schema")],
)
def test_a_state_the_machine_cannot_read_is_red(
    tmp_path: Path, text: str, why: str
) -> None:
    """A ``state.json`` that is no JSON, or of another schema: red
    ``state-unread`` with why, the file left as it is."""
    root, fetched, _ = _box(tmp_path)
    path = root / "opt" / "pridem" / STATE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    outcome = _run(Declared(fetched=fetched, ref="v1.0.0", root=root))
    assert outcome.code is ExitCode.FAILED, outcome.steps
    assert outcome.steps[0].reason == Code("declared:state-unread", {"why": why})
    assert path.read_text(encoding="utf-8") == text


def test_an_older_box_s_fact_without_services_is_read() -> None:
    """The field is optional (the rule of releases, 24.11): the fact of a
    machine before 0.1.31 -- no ``services`` -- is read, ``null``."""
    fact = {
        "ref": "v1.0.0",
        "commit": "a" * 40,
        "domains": [],
        "options": [],
        "asked": [],
        "params": [],
        "verbs": [],
    }
    assert DECLARED.validate_python(fact).services is None
    assert DECLARED.validate_python({**fact, "services": None}).services is None


def test_every_service_of_the_lock_is_named(tmp_path: Path) -> None:
    """Two services of the lock the box installs (edition ``full``), the box
    running neither: both are in the fact, each by its own name."""
    from services_support import TAG, passport_file, remotes

    from pridem.stacks.passport import load_passport
    from pridem.steps.passport import Fetched

    remotes(tmp_path)
    passport = load_passport(passport_file(tmp_path, "full"))
    root = tmp_path / "box"
    outcome = _run(Declared(fetched=Fetched(passport=passport), ref="main", root=root))
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    assert fact.services is not None
    assert [(s.locked, s.installed) for s in fact.services] == [
        (TAG.removeprefix("v"), None)
    ] * 2, fact.services
    assert len({s.stack for s in fact.services}) == 2
