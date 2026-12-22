"""FIX2 DM-309 (the owner's word 16.12: the strict checks are right, the admin
is the master): every check of the machine is a switch of the passport --
``policies.checks.<name>: off``; absent or ``on`` -- the check as it was. A
check off goes on and says so, one line, with what it would have stopped on;
the run's passport decides, read at each step; a name the machine does not
know is a warning of ``fetch_passport``; the names are exported beside the
passport's schema; and a fence: every ``refuse`` names a check of ``CHECKS``
its step declares -- with the defects it must catch planted (its selftest).
The probes of ``dns`` and of the certificate are in ``test_steps_ssl.py``."""

import ast
import os
from collections.abc import Callable
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest
from env_support import box, passport_data
from plan_support import ListSink
from report_support import SECRETS
from test_steps_host import box as host_box
from test_steps_host import preflight_calls
from test_steps_passport import file_steps, write_file
from test_steps_passport import passport as passport_file
from test_steps_passport import run as run_passport_steps

from pridem.contract import SCHEMA_DIR
from pridem.events import Code, Json, PlanOutcome
from pridem.plan import CHECK_OFF, CHECK_OFF_SAW, Plan, StackSteps
from pridem.report.catalog import text as words_of
from pridem.report.codes import ExitCode
from pridem.report.schema import build_verdict
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks.passport import (
    CHECKS,
    CHECKS_SCHEMA,
    Passport,
    off_of,
    rendered_checks,
)
from pridem.steps.base import (
    CheckResult,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.host import Preflight
from pridem.steps.passport import Fetched
from pridem.verbs.run import run_passport

REPO = Path(__file__).resolve().parents[1]


class _After(Step):
    """A step after the one that refuses: ``ok`` -- the plan went on."""

    name = "after"
    order = 9
    modes = frozenset({"install", "deploy", "reinstall"})
    codes: ClassVar[dict[str, str]] = {"do": "act"}

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(True, local_code("do"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        """Nothing: ``ok`` says the plan reached it."""

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"after": True})


def _plan(
    steps: list[Step],
    calls: list[FakeCall],
    off: frozenset[str] | None = None,
    *,
    checks: Callable[[], frozenset[str]] | None = None,
) -> tuple[Plan, PlanOutcome]:
    ticks = count()
    switches = checks if checks is not None else (lambda: off or frozenset())
    runner = FakeRunner(*calls)
    plan = Plan(
        [StackSteps("pridem-host", steps, root=True)],
        mode="install",
        role="test",
        runner=runner,
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 16, tzinfo=UTC),
        checks=switches,
    )
    with runner:  # every command scripted is asked, none other
        outcome = plan.run()
    return plan, outcome


def _foreign_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A host that is no Ubuntu 24.04 and has no byte free."""
    root = host_box(tmp_path)
    (root / "etc" / "os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    monkeypatch.setattr(
        os, "statvfs", lambda path: SimpleNamespace(f_bavail=0, f_frsize=1)
    )
    return root


def test_probe_DM_309_a_check_off_goes_on_and_says_what_it_saw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``os`` and ``disk`` off: on a Debian with no byte free ``preflight`` is
    green, the step after it acts, and each check is one warning of the step
    with what it would have stopped on -- in the catalog's words, its codes
    beside; the verdict keeps them (to the Panel as every warning, DM-291).
    The pair: the same host with the checks on -- red ``not-ubuntu``, nothing
    after it; and a check off that saw nothing is one line of its own."""
    root = _foreign_host(tmp_path, monkeypatch)
    plan, outcome = _plan(
        [Preflight(root), _After()], preflight_calls(), frozenset({"os", "disk"})
    )
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [r.status for r in outcome.steps] == ["ok", "ok"]
    assert outcome.steps[0].verify["os"] == "debian 12"
    disk, os_ = outcome.warnings
    assert (disk.stack, disk.name) == ("pridem-host", "preflight")
    assert disk.reason.code == f"preflight:{CHECK_OFF_SAW}"
    assert disk.reason.params["check"] == "disk"
    assert disk.reason.params["codes"] == ["preflight:disk-low"]
    assert disk.reason.params["saw"] == f"0 bytes free on {root}, needs 1"
    assert os_.reason.params == {
        "check": "os",
        "saw": "needs Ubuntu 24.04, found debian 12",
        "codes": ["preflight:not-ubuntu"],
    }
    said = words_of(plan.catalog, disk.reason.code, disk.reason.params)
    assert said.startswith("the check disk is off by the passport; it would")
    verdict = build_verdict(
        outcome,
        run_id="2026-12-16T00:00:00Z-a3f9",
        verb="install",
        args={},
        actor={"type": "engineer", "via": "local"},
        started=datetime(2026, 12, 16, tzinfo=UTC),
        finished=datetime(2026, 12, 16, tzinfo=UTC),
        passport_version=None,
        composition_before={"pridem": "0.0.0"},
        composition_after={"pridem": "0.0.0"},
        secrets=SECRETS,
        catalog=plan.catalog,
    )
    assert verdict.result != "red"
    assert [w.code for w in verdict.report.warnings or []] == [
        f"preflight:{CHECK_OFF_SAW}",
        f"preflight:{CHECK_OFF_SAW}",
    ]
    # the pair: on -- red before anything acts
    _, outcome = _plan([Preflight(root), _After()], [])
    first, after = outcome.steps
    assert first.reason == Code("preflight:not-ubuntu", {"found": "debian 12"})
    assert after.status == "skipped"
    # a check off that saw nothing: one line, no words of a refusal
    ubuntu = host_box(tmp_path / "ubuntu")
    monkeypatch.setattr(
        os, "statvfs", lambda path: SimpleNamespace(f_bavail=2**40, f_frsize=1)
    )
    _, outcome = _plan([Preflight(ubuntu)], preflight_calls(), frozenset({"os"}))
    assert [w.reason for w in outcome.warnings] == [
        Code(f"preflight:{CHECK_OFF}", {"check": "os"})
    ]


class _Fetch(Step):
    """``fetch_passport`` as the plan sees it: the run's passport in
    ``Fetched`` from here on."""

    name = "fetch"
    order = 2
    modes = frozenset({"install", "deploy", "reinstall"})
    codes: ClassVar[dict[str, str]] = {"fetch": "fetch"}

    def __init__(self, read: Fetched, passport: Passport) -> None:
        self.read = read
        self.passport = passport

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(True, local_code("fetch"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.read.passport = self.passport

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"fetched": True})


class _Low(Step):
    """A step whose check ``disk`` always sees too little."""

    checks: ClassVar[frozenset[str]] = frozenset({"disk"})
    modes = frozenset({"install", "deploy", "reinstall"})
    codes: ClassVar[dict[str, str]] = {"low": "too little"}

    def __init__(self, name: str, order: int) -> None:
        self.name = name
        self.order = order

    def check(self, ctx: StepContext) -> CheckResult:
        refuse(ctx, "disk", "low")
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"low": True})


def _passport(tmp: Path, checks: dict[str, str] | None) -> Passport:
    data = passport_data()
    if checks is not None:
        policies = data["policies"]
        assert isinstance(policies, dict)
        policies["checks"] = checks
    _, fetched = box(tmp, data)
    assert fetched.passport is not None
    return fetched.passport


def test_probe_DM_309_the_runs_passport_decides(tmp_path: Path) -> None:
    """The box's copy turns ``disk`` off, the passport of the run does not:
    the step before ``fetch_passport`` goes by the copy -- green, its
    warning; the step after it by the run's -- red. The pair: the copy says
    nothing, the run's passport turns ``disk`` off -- the step after the
    fetch is green, its warning (the switches are read at each step, as the
    limits are)."""
    off = _passport(tmp_path / "off", {"disk": "off"})
    plain = _passport(tmp_path / "plain", None)
    copy, read = Fetched(passport=off), Fetched()
    assert run_passport(read, copy) is off  # no run's passport yet: the copy
    _, outcome = _plan(
        [_Low("before", 1), _Fetch(read, plain), _Low("past", 3)],
        [],
        checks=lambda: off_of(run_passport(read, copy)),
    )
    before, _, past = outcome.steps
    assert before.status == "ok"
    assert past.reason == Code("past:low", {})
    assert [w.name for w in outcome.warnings] == ["before"]
    assert run_passport(read, copy) is plain
    # the pair: the copy on, the run's passport off
    copy, read = Fetched(passport=plain), Fetched()
    _, outcome = _plan(
        [_Fetch(read, off), _Low("past", 3)],
        [],
        checks=lambda: off_of(run_passport(read, copy)),
    )
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [(w.name, w.reason.code) for w in outcome.warnings] == [
        ("past", f"past:{CHECK_OFF_SAW}")
    ]
    assert run_passport(None, None) is None


def test_on_is_the_check_as_it_is_and_off_of_reads_off_alone(tmp_path: Path) -> None:
    """``on`` and an absent key are the same: the check stands; only ``off``
    switches one off."""
    assert off_of(_passport(tmp_path / "a", {"disk": "on", "os": "off"})) == {"os"}
    assert off_of(_passport(tmp_path / "b", None)) == frozenset()
    assert off_of(None) == frozenset()


def test_an_unknown_check_is_a_warning_of_fetch_passport_never_a_refusal(
    tmp_path: Path,
) -> None:
    """``policies.checks`` names a check the machine does not know: the
    passport is taken, ``fetch_passport`` green with one warning naming it.
    The pair: only known names -- no warning; a value that is neither ``on``
    nor ``off`` -- the passport is refused."""
    data = passport_file(version=4)
    policies = data["policies"]
    assert isinstance(policies, dict)
    policies["checks"] = {"dns": "off", "no_such_check": "off"}
    _, steps = file_steps(tmp_path / "box", write_file(tmp_path, data))
    outcome, _ = run_passport_steps(steps, FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [w.reason for w in outcome.warnings] == [
        Code("fetch_passport:checks-unknown", {"names": ["no_such_check"]})
    ]
    # the pair: known names only -- nothing to say
    policies["checks"] = {"dns": "off"}
    _, steps = file_steps(tmp_path / "known", write_file(tmp_path, data, "k.yaml"))
    outcome, _ = run_passport_steps(steps, FakeRunner())
    assert outcome.code is ExitCode.OK and outcome.warnings == ()
    policies["checks"] = {"dns": "maybe"}
    _, steps = file_steps(tmp_path / "bad", write_file(tmp_path, data, "b.yaml"))
    outcome, _ = run_passport_steps(steps, FakeRunner())
    assert outcome.code is ExitCode.FAILED


def test_the_checks_are_exported_beside_the_passport_schema() -> None:
    """``passport-checks.v1.json`` is the export of ``CHECKS``: a property for
    each check with what it holds -- the Panel's switches."""
    on_disk = (SCHEMA_DIR / CHECKS_SCHEMA).read_text(encoding="utf-8")
    assert on_disk == rendered_checks(), (
        f"{CHECKS_SCHEMA} differs from CHECKS; "
        "run: python -m pridem.stacks.passport --export"
    )
    assert "dns" in CHECKS and "os" in CHECKS and "disk" in CHECKS


# --- the fence: every refusal of a check is declared ----------------------------


def _literal_names(node: ast.AST) -> set[str]:
    return {
        c.value
        for c in ast.walk(node)
        if isinstance(c, ast.Constant) and isinstance(c.value, str)
    }


def scan(source: str) -> tuple[list[str], dict[str, set[str]], set[str]]:
    """The problems of one module, the checks each class declares and the
    checks its ``refuse`` calls name. A problem: a check that is no literal,
    one not in ``CHECKS``, one its step class (or a base in the module) does
    not declare, one in a helper -- a function, or a class that declares no
    check (``Checkout``) -- no class of the module declares."""
    tree = ast.parse(source)
    declared: dict[str, set[str]] = {}
    bases: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            bases[node.name] = [b.id for b in node.bases if isinstance(b, ast.Name)]
            for item in node.body:
                target = item.target if isinstance(item, ast.AnnAssign) else None
                if isinstance(target, ast.Name) and target.id == "checks":
                    declared[node.name] = _literal_names(item)

    def of(name: str) -> set[str]:
        found = set(declared.get(name, set()))
        for base in bases.get(name, []):
            found |= of(base)
        return found

    every = set().union(*declared.values()) if declared else set()
    problems: list[str] = []
    used: set[str] = set()

    def visit(node: ast.AST, owner: str | None) -> None:
        for child in ast.iter_child_nodes(node):
            inside = child.name if isinstance(child, ast.ClassDef) else owner
            if isinstance(child, ast.Call) and getattr(child.func, "id", None) in (
                "refuse",
                "asked",
            ):
                named = child.args[1] if len(child.args) > 1 else None
                if not isinstance(named, ast.Constant) or not isinstance(
                    named.value, str
                ):
                    problems.append(f"line {child.lineno}: the check is no literal")
                else:
                    check = named.value
                    used.add(check)
                    if check not in CHECKS:
                        problems.append(f"line {child.lineno}: {check} not in CHECKS")
                    elif owner is not None and of(owner) and check not in of(owner):
                        problems.append(
                            f"line {child.lineno}: {owner} does not declare {check}"
                        )
                    elif not (owner and of(owner)) and check not in every:
                        problems.append(
                            f"line {child.lineno}: no class declares {check}"
                        )
            visit(child, inside)

    visit(tree, None)
    return problems, declared, used


def test_every_refusal_of_a_check_is_declared_by_its_step() -> None:
    """Over ``pridem/``: every ``refuse`` names a check of ``CHECKS`` its
    step declares; every check of ``CHECKS`` is refused somewhere; every
    check a step declares is refused in its module -- a switch of nothing
    would be a lie to the Panel.

    Changed by DM-353 (the Master's word, 22.12): a check that warns and never
    stops a run -- ``time_sync`` -- is ``asked(ctx, <check>)`` before what it
    checks; the fence takes it as a ``refuse``: a literal, of ``CHECKS``,
    declared by its step."""
    problems: list[str] = []
    used: set[str] = set()
    for path in sorted((REPO / "pridem").rglob("*.py")):
        found, declared, refused = scan(path.read_text(encoding="utf-8"))
        problems += [f"{path.relative_to(REPO)}: {p}" for p in found]
        used |= refused
        for cls, names in declared.items():
            problems += [
                f"{path.relative_to(REPO)}: {cls} declares {n}, refuses it nowhere"
                for n in sorted(names - refused)
            ]
            problems += [
                f"{path.relative_to(REPO)}: {cls} declares {n}, not in CHECKS"
                for n in sorted(names - set(CHECKS))
            ]
    assert problems == []
    assert used == set(CHECKS)


PLANTED = {
    "undeclared": """
class A(Step):
    checks = frozenset({"os"})
    def check(self, ctx):
        refuse(ctx, "disk", "low")
""",
    "unknown": """
class A(Step):
    checks = frozenset({"no_such"})
    def check(self, ctx):
        refuse(ctx, "no_such", "low")
""",
    "not a literal": """
NAME = "os"
class A(Step):
    checks = frozenset({"os"})
    def check(self, ctx):
        refuse(ctx, NAME, "low")
""",
    "a function no class declares for": """
def helper(ctx):
    refuse(ctx, "disk", "low")
class A(Step):
    checks = frozenset({"os"})
""",
    "asked, undeclared": """
class A(Step):
    checks = frozenset({"os"})
    def verify(self, ctx):
        if asked(ctx, "disk"):
            pass
""",
}


@pytest.mark.parametrize("defect", sorted(PLANTED))
def test_the_fence_catches_what_is_planted(defect: str) -> None:
    """The fence's selftest: each planted defect is a problem; the pair --
    the same class declaring what it refuses, through its base -- none."""
    source = PLANTED[defect].replace("checks =", "checks: X =")
    problems, _, _ = scan(source)
    assert problems, defect
    clean = """
class Base(Step):
    checks: X = frozenset({"disk"})
class A(Base):
    def check(self, ctx):
        refuse(ctx, "disk", "low")
"""
    assert scan(clean)[0] == []


def test_refuse_raises_on_a_name_outside_checks() -> None:
    """``refuse`` with a check the machine does not know is the machine's
    defect, never a switch: ``ValueError``. On -- ``StepFailed`` with the
    code; off -- a record of what it saw."""
    ctx = StepContext(FakeRunner(), "deploy", "test", "s", lambda *_: None)
    with pytest.raises(ValueError, match="no_such"):
        refuse(ctx, "no_such", "low")
    with pytest.raises(StepFailed) as refused:
        refuse(ctx, "disk", "low", {"bytes": 1})
    assert refused.value.reason == Code("low", {"bytes": 1})
    off = StepContext(
        FakeRunner(), "deploy", "test", "s", lambda *_: None, off=frozenset({"disk"})
    )
    refuse(off, "disk", "low", {"bytes": 1})
    found: list[Json] = [c.code for c in off.seen["disk"]]
    assert found == ["low"]
