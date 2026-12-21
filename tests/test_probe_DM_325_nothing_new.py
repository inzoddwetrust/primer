"""Package 21.12, item 1 (DM-325, ``fetch_root.new``): an ``update`` by the
passport with nothing new -- the product, the services, the packages, the
passport and the machine as the last green deploy left them -- ends green at
``nothing_new``, before anything is built, stopped or tested; ``finally``
runs. 20.12 on GooDo a second such ``update`` ran two minutes."""

import io
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from contract_support import example
from history_support import deploy_verdict, history
from passport_support import passport_example, write_passport
from plan_support import Journal, ListSink, ScriptedStep
from report_support import build
from test_probe_DM_237_brand_by_branch import BRANCH, _brand
from test_steps_sources import product, remote
from test_steps_sources import run as run_sources

from pridem import __version__
from pridem.events import PlanOutcome, Secrets
from pridem.plan import Deferred, Plan, StackSteps
from pridem.report.catalog import ENGLISH
from pridem.report.codes import ExitCode
from pridem.report.render import render_llm
from pridem.runner import FakeRunner
from pridem.stacks import names as machine
from pridem.stacks.passport import PASSPORT, Package
from pridem.state import Box, BoxState
from pridem.steps.git import repo
from pridem.steps.nothing_new import NothingNew
from pridem.steps.passport import Fetched
from pridem.steps.sources import NEXT, package_link, source_steps, switch_link
from pridem.verbs import deploy as deploy_verbs
from pridem.verbs.plans import Source, Wanted, deploy_plan
from pridem.verbs.run import Session

PRODUCT = "product-a"
SERVICE = "service-b"
LEFT = {PRODUCT: "abc123", SERVICE: "v1.0.0", "pridem": __version__}
"""What the last green deploy left in ``state.json``."""


def _box(root: Path, *, runs: Sequence[str] = ("green",)) -> Box:
    """A box whose ``state.json`` holds ``LEFT`` and the passport's version 7,
    its history the runs of ``update`` given, the last one last."""
    box = Box(root / "opt" / "pridem")
    with box.lock("setup"):
        box.write_state(
            BoxState.model_validate(
                {
                    "composition": LEFT,
                    "passport_version": 7,
                    "current": {PRODUCT: "releases/abc123"},
                    "last_run": {},
                }
            )
        )
    verdicts = [
        deploy_verdict(n + 1, verb="update", result=result)
        for n, result in enumerate(runs)
    ]
    history(box.root, *verdicts)
    return box


def _fetched(version: int = 7) -> Fetched:
    data = passport_example()
    data["version"] = version
    return Fetched(passport=PASSPORT.validate_python(data))


def _run(
    box: Box,
    *,
    composition: dict[str, str] | None = None,
    fetched: Fetched | None = None,
    packages: Sequence[str] = (),
    kept: list[PlanOutcome] | None = None,
) -> tuple[list[str], dict[str, tuple[str, str | None]], ExitCode, list[str]]:
    """``nothing_new`` before the steps of a deploy -- a build and an up of
    the product, a deferred stack of its entries -- and ``finally``: what
    ran (the journal), each step's status and reason, the run's code and
    what ``nothing_new`` found new; ``kept`` -- the outcome appended."""
    journal = Journal()
    step = NothingNew(
        box=box,
        fetched=fetched or _fetched(),
        composition=lambda: dict(LEFT if composition is None else composition),
        packages=lambda: list(packages),
    )

    def made(name: str, step: str) -> Callable[[], list[StackSteps]]:
        return lambda: [StackSteps(name, [ScriptedStep(step, 1, journal)])]

    # every stack after the compare deferred, as in the plan of a deploy (FIX
    # of the package 21.12: the twin had whole stacks, the box deferred ones)
    plan = Plan(
        [
            StackSteps(machine.SAME, [step]),
            Deferred("build-a", made("build-a", "build"), after="nothing_new"),
            Deferred("entry-a", made("entry-a", "migrate"), after="nothing_new"),
            Deferred(
                machine.FINALIZE,
                made(machine.FINALIZE, "finalize"),
                after="nothing_new",
                root=True,
            ),
        ],
        mode="deploy",
        role="test",
        runner=FakeRunner(),
        sink=ListSink(),
        finally_=[StackSteps("pridem-box", [ScriptedStep("gc", 1, journal)])],
    )
    outcome = plan.run()
    if kept is not None:
        kept.append(outcome)
    status: dict[str, tuple[str, str | None]] = {
        r.name: (r.status, None if r.reason is None else r.reason.code)
        for r in outcome.steps
    }
    [same] = [r for r in outcome.steps if r.name == "nothing_new"]
    new = same.verify.get("new", []) if same.verify else []
    assert isinstance(new, list)
    return list(journal), status, outcome.code, [str(n) for n in new]


def test_probe_DM_325_a_second_update_of_the_same_passport_ends_at_the_compare(
    tmp_path: Path,
) -> None:
    """Nothing new: green, no step after the compare ran -- the journal holds
    none of them, each is skipped with ``nothing-new`` -- and ``finally`` ran.

    Changed by the FIX of the package 21.12: every stack after the compare is
    deferred, as on the box; each is made and its steps are skipped by name
    (before, the deferred ones were not made and the verdict had none)."""
    ran, status, code, new = _run(_box(tmp_path))
    assert code is ExitCode.OK
    assert new == []
    assert ran == ["pridem-box/gc:check", "pridem-box/gc:act", "pridem-box/gc:verify"]
    assert status["nothing_new"] == ("ok", None)
    assert status["build"] == ("skipped", "nothing-new")
    assert status["finalize"] == ("skipped", "nothing-new")
    assert status["migrate"] == ("skipped", "nothing-new")


def test_probe_DM_325_the_report_of_nothing_new_is_green(tmp_path: Path) -> None:
    """The steps skipped with ``nothing-new`` are green in the report for a
    chat: no row of them, no count of steps skipped after a failure."""
    kept: list[PlanOutcome] = []
    _run(_box(tmp_path), kept=kept)
    verdict = build(kept[0], secrets=Secrets(()), catalog=ENGLISH)
    assert verdict.result == "green"
    llm = render_llm(verdict, None, Secrets(()), ENGLISH)
    assert "| build |" not in llm and "| finalize |" not in llm, llm
    assert "skipped after the failure" not in llm, llm


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"composition": {**LEFT, PRODUCT: "def456"}}, [PRODUCT]),
        ({"composition": {**LEFT, SERVICE: "v1.1.0"}}, [SERVICE]),
        ({"composition": {**LEFT, "pridem": "9.9.9"}}, ["pridem"]),
        ({"composition": {PRODUCT: "abc123", "pridem": __version__}}, [SERVICE]),
        ({"fetched": "version 8"}, ["passport"]),
        ({"packages": ["skin"]}, ["package skin"]),
        ({"runs": ("green", "red")}, ["last-run"]),
        ({"runs": ()}, ["last-run"]),
    ],
    ids=[
        "product",
        "service",
        "machine",
        "service-dropped",
        "passport",
        "package",
        "last-red",
        "no-run",
    ],
)
def test_anything_new_runs_the_update_whole(
    tmp_path: Path, change: dict[str, object], said: list[str]
) -> None:
    """Each thing new on its own: the step green, naming it; every step
    after it runs, ``finalize`` too."""
    runs = change.pop("runs", ("green",))
    box = _box(tmp_path, runs=runs)  # type: ignore[arg-type]
    if change.pop("fetched", None):
        change["fetched"] = _fetched(8)
    ran, status, code, new = _run(box, **change)  # type: ignore[arg-type]
    assert code is ExitCode.OK
    assert new == said
    assert status["build"] == ("ok", None)
    assert status["migrate"] == ("ok", None)
    assert status["finalize"] == ("ok", None)
    assert "build-a/build:act" in ran


def test_a_box_without_state_runs_whole(tmp_path: Path) -> None:
    box = Box(tmp_path / "opt" / "pridem")
    _, status, _, new = _run(box)
    assert new == ["state"]
    assert status["build"] == ("ok", None)


# --- the plan of the verbs ---------------------------------------------------------


def _wanted(tmp_path: Path, argv: list[str], monkeypatch: pytest.MonkeyPatch) -> Wanted:
    """The ``Wanted`` the verb hands the deploy plan."""
    data = passport_example()
    file = write_passport(tmp_path, data)
    product = repo(PASSPORT.validate_python(data).product.repo).name
    argv = [product if word == "<product>" else word for word in argv]
    seen: list[Wanted] = []

    def plan(session: object, fs_root: Path, wanted: Wanted, preread: object) -> None:
        seen.append(wanted)

    def run(ctx: object, **given: object) -> int:
        given["make"](None)  # type: ignore[operator]
        return 0

    monkeypatch.setattr(deploy_verbs, "deploy_plan", plan)
    monkeypatch.setattr(deploy_verbs, "run_plan_verb", run)
    from pridem.cli import run as cli

    with FakeRunner() as runner:
        code = cli(
            [*argv, "--passport", str(file)],
            root=tmp_path / "opt" / "pridem",
            out=io.StringIO(),
            err=io.StringIO(),
            runner=runner,
            fs_root=tmp_path,
        )
    assert code == 0
    [wanted] = seen
    return wanted


@pytest.mark.parametrize(
    ("argv", "ends"),
    [
        (["update"], True),
        (["update", "<product>"], False),
        (["update", "--try", f"{SERVICE}=3.1.0"], False),
        (["deploy", "main"], False),
    ],
    ids=["update", "update-product", "update-try", "deploy"],
)
def test_only_an_update_by_the_passport_may_end_on_nothing_new(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], ends: bool
) -> None:
    assert _wanted(tmp_path, argv, monkeypatch).nothing_new is ends


@pytest.mark.parametrize("nothing_new", [True, False])
def test_the_ladder_holds_the_compare_after_the_services_when_asked(
    tmp_path: Path, nothing_new: bool
) -> None:
    """``nothing_new`` stands right after the services are read, before the
    fit of the passport -- before anything is built; not asked -- none."""
    file = write_passport(tmp_path, passport_example())
    box = Box(tmp_path / "opt" / "pridem")
    wanted = Wanted(mode="deploy", source=Source(file=file), nothing_new=nothing_new)
    session = Session(box, "2026-12-21T10:00:00Z-a3f9", Fetched(), Secrets(()))
    planned = deploy_plan(session, tmp_path, wanted, None)
    names = [s.name for s in planned.stacks]
    if nothing_new:
        at = names.index(machine.SAME)
        assert names[at - 1] == machine.DEPENDENCIES
        assert names[at + 1] == machine.FIT
        [same] = [s for s in planned.stacks if s.name == machine.SAME]
        assert isinstance(same, Deferred) and same.after == "fetch_services"
    else:
        assert machine.SAME not in names


def test_a_package_by_a_branch_whose_link_is_not_at_its_head_is_new(
    tmp_path: Path,
) -> None:
    """``fetch_packages`` says which package by a branch is not at the
    commit it took (``packages_new``): the first fetch -- no link yet -- it
    is; the link moved to that commit (as ``packages`` does) -- none."""
    _brand(tmp_path)  # the package's repository of DM-237's probe
    [brand] = tmp_path.glob("*.git")
    name = str(example("product.yaml")["name"])
    remote(
        tmp_path,
        name,
        {"primer.yaml": product(tmp_path, dependency=False, packages=True)},
    )
    root = tmp_path / "box"
    package = Package(repo=f"file://{brand}", branch=BRANCH, subpath="theme")

    def fetched() -> tuple[list[str], str]:
        resolved, steps = source_steps(
            root,
            stack=name,
            address=f"file://{tmp_path}/{name}.git",
            ref="main",
            tag=False,
            packages={"skin": package},
        )
        outcome = run_sources(root, steps)
        assert outcome.code is ExitCode.OK, outcome.steps
        fact = {r.name: r for r in outcome.steps}["fetch_packages"].verify
        assert isinstance(fact, dict)
        [one] = fact["packages"]
        return list(resolved.packages_new), str(one["release"])

    new, release = fetched()
    assert new == ["skin"]
    releases = root / "opt" / name / "releases"
    switch_link(releases, package_link(package), release)
    (releases / f"{package_link(package)}{NEXT}").unlink()
    assert fetched() == ([], release)
