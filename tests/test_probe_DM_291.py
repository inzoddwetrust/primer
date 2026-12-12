"""DM-291: a package of the passport never stops the run (the owner's word
11.12: the product, a service and a package are updated apart and in any
order).

What does not match is a warning: ``report.warnings`` of the verdict --
``{stack, name, code, ...}``, the code the step refused with before and its
text -- and the run goes on, green, exit 0. Nothing stands in for what is not
there: a section a package lacks is neither copied, bound nor named by its
variable. The product's own data, code, services, lock, passport and schema
are checked as before. The probe is on tier 3; here the grid, row by row.
"""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from compose_support import image_call
from compose_support import run as run_steps
from env_support import COMMS_REPO, box, passport_data
from plan_support import ScriptedStep
from report_support import build
from test_probe_DM_81_data import _box, _validate
from test_steps_frontend import config_call, made, skin_box, skin_product
from test_steps_services import ACCEPTS, IMAGE, _product, _service
from test_steps_sources import _package_repo, product, remote
from test_steps_sources import run as run_sources

from pridem.events import Code, PlanOutcome, Secrets, StepRecord, Warned
from pridem.report.catalog import ENGLISH, with_steps
from pridem.report.codes import ExitCode
from pridem.report.render import closing, render_report
from pridem.report.schema import Verdict
from pridem.runner import FakeRunner
from pridem.stacks.passport import Package
from pridem.stacks.schema import parse_primer_yaml
from pridem.steps.packages import Packages, mounts_missing, package_mounts
from pridem.steps.services import DataCopy, data_items, sections_missing
from pridem.steps.sources import package_contract, source_steps

TEXTS = {"validate": "t <dir>", "env": "OV"}
SECTION = {"dependency": "comms", "from": "comms", "env": "OV"}
PASSPORT_TEXTS = {"repo": "git@github.com:p/t.git", "version": "1.0.0"}
NAMED = "git@github.com:p/t.git@1.0.0"


# --- fetch_packages and pridem check: the manifest ------------------------------


def test_a_package_out_of_step_with_its_slot_is_a_warning(tmp_path: Path) -> None:
    """``package_contract`` never refuses: no manifest, a broken one, a
    contract out of range -- each its code, the package named; the pair: in
    range -- no warning, the contract read."""
    data = {
        "schema": 1,
        "name": "product-a",
        "kind": "product",
        "stacks": {
            "product-a": {
                "compose": "docker-compose.yml",
                "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
            }
        },
        "env": {},
        "packages": {
            "cfg": {
                "contract": ">=1,<2",
                "validate": "v <dir>",
                "mount": [{"service": "app", "path": "/srv/cfg"}],
            }
        },
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    made_ = parse_primer_yaml(json.dumps(data), "primer.yaml")
    assert not isinstance(made_, type(None))

    def read(text: str | None) -> tuple[str | None, Code | None]:
        found = package_contract(
            made_,  # type: ignore[arg-type]
            "cfg",
            text,
            "primer-package.yaml",
            "v1.0.0",
            "repo-a@1.0.0",
        )
        return found.contract, found.warning

    named = {"slot": "cfg", "package": "repo-a@1.0.0"}
    where = {"path": "primer-package.yaml", "tag": "v1.0.0"}
    assert read(None) == (None, Code("no-manifest", {**named, **where}))
    contract, warning = read("schema: 1\n")
    assert contract is None and warning is not None
    assert (warning.code, warning.params["slot"]) == ("invalid-manifest", "cfg")
    out = read('schema: 1\ncontract: "2.0"\n')
    assert out == (
        "2.0",
        Code("contract", {**named, "found": "2.0", "wanted": ">=1,<2"}),
    )
    assert read('schema: 1\ncontract: "1.3"\n') == ("1.3", None)


def test_a_package_of_a_slot_the_product_dropped_is_not_fetched(tmp_path: Path) -> None:
    """The passport gives ``extra`` too, a slot the product does not declare
    (it dropped it first): green, ``extra`` not fetched, the warning
    ``undeclared`` names it; ``skin`` is fetched as before."""
    _package_repo(tmp_path, "1.3")
    remote(
        tmp_path,
        "aivis",
        {"primer.yaml": product(tmp_path, dependency=False, packages=True)},
    )
    root = tmp_path / "box"
    skin = Package(
        repo=f"file://{tmp_path}/velo-look.git", version="1.4.2", subpath="theme"
    )
    extra = Package(repo=f"file://{tmp_path}/nowhere.git", version="9.9.9")
    _, steps = source_steps(
        root,
        stack="aivis",
        address=f"file://{tmp_path}/aivis.git",
        ref="main",
        tag=False,
        packages={"skin": skin, "extra": extra},
    )
    outcome = run_sources(root, steps)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [(w.name, w.reason) for w in outcome.warnings] == [
        (
            "fetch_packages",
            Code(
                "fetch_packages:undeclared",
                {"slot": "extra", "package": f"file://{tmp_path}/nowhere.git@9.9.9"},
            ),
        )
    ]
    fact = {r.name: r for r in outcome.steps}["fetch_packages"].verify["packages"]
    assert isinstance(fact, list)
    assert [e["slot"] for e in fact if isinstance(e, dict)] == ["skin"]
    assert not (root / "opt" / "aivis" / "releases" / "nowhere@9.9.9").exists()


# --- a section a package lacks: for a service, for the product's own ------------


def _texts_product(tmp: Path, *, data: bool) -> object:
    return _product(
        tmp,
        dependencies={
            "comms": {
                **COMMS_REPO,
                **({"data": {"profile": "comms-profile"}} if data else {}),
            }
        },
        packages={"texts": {"contract": ">=1,<2", "mount": [SECTION]}},
    )


def test_a_section_a_package_lacks_is_no_item_and_a_warning(tmp_path: Path) -> None:
    """No ``comms/`` in the package: no item -- nothing copied, bound or
    named -- and ``data_copy`` warns ``data-missing`` with the package; the
    pair: the section there -- an item, no warning; the product's own data
    with no directory is an item still, ``data-missing`` red as before."""
    made_ = _texts_product(tmp_path, data=True)
    comms = _service(tmp_path, accepts={**ACCEPTS, "texts": TEXTS})
    data = passport_data()
    data["packages"] = {"texts": PASSPORT_TEXTS}
    root, fetched = box(tmp_path, data)
    assert fetched.passport is not None
    where = {
        "release_dir": tmp_path / "rel",
        "release": "v2",
        "passport": fetched.passport,
        "root": root,
    }
    items = data_items(made_, comms, **where)  # type: ignore[arg-type]
    missing = sections_missing(made_, comms, **where)  # type: ignore[arg-type]
    assert [i.kind for i in items] == ["profile"]  # the product's own, absent too
    assert [(i.kind, i.package) for i in missing] == [("texts", NAMED)]
    step = DataCopy(
        comms,
        "comms",
        release=root / "r",
        ref="v1",
        commit="c" * 40,
        items=[],
        root=root,
        missing=missing,
    )
    outcome, _ = run_steps([step], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    [warned] = outcome.warnings
    assert warned.reason == Code(
        "data_copy:data-missing",
        {
            "service": "comms",
            "kind": "texts",
            "path": str(missing[0].source),
            "package": NAMED,
        },
    )
    # the pair: the section there -- an item, nothing missing
    missing[0].source.mkdir(parents=True)
    assert [i.kind for i in data_items(made_, comms, **where)] == ["profile", "texts"]  # type: ignore[arg-type]
    assert sections_missing(made_, comms, **where) == []  # type: ignore[arg-type]
    # the product's own data, no directory: red, as before
    own = [i for i in items if i.kind == "profile"]
    red = DataCopy(
        comms,
        "comms",
        release=root / "r",
        ref="v1",
        commit="c" * 40,
        items=own,
        root=root,
    )
    outcome, _ = run_steps([red], FakeRunner())
    assert outcome.steps[0].reason is not None
    assert outcome.steps[0].reason.code == "data_copy:data-missing"
    assert outcome.warnings == ()


def test_a_section_for_the_products_own_service_is_no_bind_and_a_warning(
    tmp_path: Path,
) -> None:
    """``mount: {service: frontend, from: ui}``, the package has no ``ui/``:
    no bind (``package_mounts``), ``packages`` green with the warning
    ``missing-release``; the pair: ``from: css``, which it has -- a bind, no
    warning."""
    stack = made(tmp_path, skin_product("ui"))
    root, fetched, package = skin_box(tmp_path)
    assert fetched.passport is not None
    assert package_mounts(stack, "blank", fetched.passport, root) == []
    assert [m.slot for m in mounts_missing(stack, "blank", fetched.passport, root)] == [
        "skin"
    ]
    step = Packages(
        stack,
        "blank",
        release=root / "release",
        ref="main",
        commit="a" * 40,
        fetched=fetched,
        root=root,
    )
    with FakeRunner(config_call(root, stack)) as runner:
        outcome, _ = run_steps([step], runner)  # nothing bound: nothing to validate
    assert outcome.code is ExitCode.OK, outcome.steps
    [warned] = outcome.warnings
    assert warned.reason == Code(
        "packages:missing-release",
        {
            "slot": "skin",
            "path": str(package / "ui"),
            "package": "git@github.com:partner/velo-look.git@1.4.2",
        },
    )
    (tmp_path / "css").mkdir()
    css = made(tmp_path / "css", skin_product("css"))
    assert [m.slot for m in package_mounts(css, "blank", fetched.passport, root)] == [
        "skin"
    ]
    assert mounts_missing(css, "blank", fetched.passport, root) == []


# --- a section the service refuses ----------------------------------------------


def test_a_section_the_service_refuses_is_copied_with_a_warning(tmp_path: Path) -> None:
    """The service's ``validate`` red on a section of a package: copied all
    the same, green, the warning ``validate-failed`` with the package; the
    pair -- the product's own data refused: red, as before (DM-81)."""
    step, compose, item, _ = _box(tmp_path / "package")
    section = replace(item, package=NAMED)
    step.items = [section]
    script = [image_call(compose, "comms-app", IMAGE), _validate(compose, section, 3)]
    with FakeRunner(*script) as runner:
        outcome, _ = run_steps([step], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert section.target.is_dir()  # copied
    [warned] = outcome.warnings
    assert warned.reason == Code(
        "data_copy:validate-failed",
        {"service": compose.name, "kind": "profile", "exit_code": 3, "package": NAMED},
    )
    step, compose, item, _ = _box(tmp_path / "own")
    script = [image_call(compose, "comms-app", IMAGE), _validate(compose, item, 3)]
    with FakeRunner(*script) as runner:
        outcome, _ = run_steps([step], runner)
    assert outcome.code is ExitCode.FAILED
    assert outcome.warnings == ()


# --- the verdict ------------------------------------------------------------------


CATALOG = with_steps(ENGLISH, [("x", ScriptedStep.codes)])


def _outcome(*warned: Warned) -> PlanOutcome:
    record = StepRecord("aivis", "x", 1, "ok", verify={"done": True})
    return PlanOutcome("deploy", ExitCode.OK, (record,), warnings=tuple(warned))


def test_the_verdict_names_each_warning_and_stays_green(tmp_path: Path) -> None:
    """``report.warnings`` -- ``{stack, name, code, ...}`` in order; result
    green, exit 0; the report has a section, the console a line each. The
    pair: no warning -- no key (never an empty list), no section."""
    one = Warned("aivis", "x", Code("x:left", {"thing": "the skin"}))
    verdict = build(_outcome(one), catalog=CATALOG)
    assert (verdict.result, verdict.exit_code) == ("green", 0)
    dumped = json.loads(verdict.model_dump_json())
    assert dumped["report"]["warnings"] == [
        {"stack": "aivis", "name": "x", "code": "x:left", "thing": "the skin"}
    ]
    text = render_report(verdict, None, Secrets(()), CATALOG)
    assert "## Warnings" in text and "- aivis · x — left the skin undone" in text
    assert "  ! left the skin undone" in closing(verdict, CATALOG)
    plain = build(_outcome(), catalog=CATALOG)
    assert "warnings" not in json.loads(plain.model_dump_json())["report"]
    assert "## Warnings" not in render_report(plain, None, Secrets(()), CATALOG)


def test_a_warning_without_text_or_of_another_step_is_refused() -> None:
    """A code with no text in the catalog -- refused (rule 6); an entry whose
    code is another step's, or an empty list -- the model refuses it."""
    with pytest.raises(ValueError, match="no text"):
        build(_outcome(Warned("aivis", "x", Code("x:nowhere"))), catalog=CATALOG)
    verdict = json.loads(
        build(
            _outcome(Warned("aivis", "x", Code("x:left", {"thing": "t"}))),
            catalog=CATALOG,
        ).model_dump_json()
    )
    for bad in ([{"stack": "aivis", "name": "y", "code": "x:left"}], []):
        broken = {**verdict, "report": {**verdict["report"], "warnings": bad}}
        with pytest.raises(ValueError):
            Verdict.model_validate_json(json.dumps(broken))
