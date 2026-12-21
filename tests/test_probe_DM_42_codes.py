"""Probes DM-42: the verdict keeps codes and parameters, the words come from a
catalog (contract 2 v1.6).

The scenarios below make the machine write every code it can write today --
every reason, every incomplete entry but ``journal/quarantined`` (its writer is
the CLI, DM-16), ``journal/cut`` (the CLI too, DM-24) and ``run/unbuildable``
(the fallback of the CLI, DM-92, on the dispatcher's word), a step's own codes
and a doctor entry -- through the plan, the builder and the box's recovery,
never by hand. Each entry of each verdict must
be exactly a listed code with exactly its parameters, or a step's code; the pair
renders each entry into words. The second probe swaps the catalog and finds the
report, ``--llm`` and the console speak it while the data stays the same.
"""

import ast
import errno
import io
import re
import signal
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from string import Formatter

import pytest
from plan_support import NOW, Journal, ListSink, ScriptedStep, plan
from pydantic import BaseModel, SecretStr, ValidationError
from report_support import build, example, items, load, section
from state_support import header, run_id, state

from pridem.events import (
    Code,
    ConsoleSink,
    DoctorItem,
    Event,
    Incomplete,
    Json,
    LogLine,
    PlanOutcome,
    Secrets,
    StepFinished,
    StepRecord,
    StepStarted,
    role_skip,
)
from pridem.interrupt import Interrupt
from pridem.plan import Deferred, Plan, StackSteps
from pridem.report.catalog import ENGLISH, Catalog, Value, text, with_steps
from pridem.report.codes import (
    INCOMPLETE_CODES,
    REASON_CODES,
    STEP_CODE,
    ExitCode,
    catalog_key,
)
from pridem.report.render import (
    duration,
    render_llm,
    render_report,
    summary_line,
    words,
)
from pridem.report.schema import INCOMPLETE_MODELS, REASON_MODELS, Verdict
from pridem.runner import TAIL_LINES, CommandNotStarted, FakeCall, FakeRunner, Stream
from pridem.stacks import passport, schema
from pridem.state import Box
from pridem.steps.base import StepFailed, local_code

REPO = Path(__file__).resolve().parents[1]
NO_SECRETS = Secrets(())
NAMES = (
    "tests",
    "migrate",
    "build",
    "up",
    "gc",
    "timers",
    "wait",
    "x",
    "probe",
    "ssl",
    "env",
    "a",
    "b",
    "c",
)
CATALOG = with_steps(ENGLISH, ((name, ScriptedStep.codes) for name in NAMES))
NOT_WRITTEN_HERE = {
    "journal/quarantined",  # written by the CLI (DM-16)
    "journal/cut",  # written by the CLI (DM-24, on the dispatcher's word)
    "run/unbuildable",  # written by the fallback of the CLI (DM-92)
}


class _FullOnce(ListSink):
    """A sink whose disk is full while it writes the first finished step."""

    def __init__(self) -> None:
        super().__init__()
        self.fired = False

    def emit(self, event: Event) -> None:
        if isinstance(event, StepFinished) and not self.fired:
            self.fired = True
            raise OSError(28, "No space left on device")
        super().emit(event)


def _root(*steps: ScriptedStep) -> list[StackSteps]:
    return [StackSteps("aivis", list(steps), root=True)]


def _plan_verdicts() -> list[Verdict]:
    out: list[PlanOutcome] = []
    journal = Journal()

    runner = FakeRunner(FakeCall(("make", "build"), code=1))
    with runner:
        run, _ = plan(
            _root(
                ScriptedStep("tests", 1, journal, roles=frozenset({"test"})),
                ScriptedStep("migrate", 2, journal, point_of_no_return=True),
                ScriptedStep("build", 3, journal, act_argv=["make", "build"]),
                ScriptedStep("up", 4, journal),
            ),
            role="prod",
            runner=runner,
            finally_=[
                StackSteps(
                    "aivis",
                    [
                        ScriptedStep("gc", 1, journal, check_raises=RuntimeError("x")),
                        ScriptedStep(
                            "timers",
                            2,
                            journal,
                            verify_raises=StepFailed("wrong-state", {"seen": "y"}),
                        ),
                    ],
                )
            ],
        )
        out.append(run.run())

    # DM-132: past the point of no return over an empty database -- nothing
    # to restore (restore/empty), the same plan as above with no data crossed
    runner = FakeRunner(FakeCall(("make", "build"), code=1))
    with runner:
        empty, _ = plan(
            _root(
                ScriptedStep(
                    "migrate", 1, journal, point_of_no_return=True, crossed_data=False
                ),
                ScriptedStep("build", 2, journal, act_argv=["make", "build"]),
            ),
            runner=runner,
        )
        out.append(empty.run())

    runner = FakeRunner(FakeCall(("make", "wait"), outcome="timeout"))
    with runner:
        step = ScriptedStep("wait", 1, journal, act_argv=["make", "wait"])
        out.append(plan(_root(step), runner=runner)[0].run())

    missing = CommandNotStarted(("x",), "No such file or directory")
    missing.__cause__ = FileNotFoundError(errno.ENOENT, "No such file or directory")
    out.append(plan(_root(ScriptedStep("x", 1, journal, act_raises=missing)))[0].run())

    runner = FakeRunner(FakeCall(("b",), outcome="not_started"))
    with runner:
        step = ScriptedStep("b", 1, journal, act_argv=["b"])
        out.append(plan(_root(step), runner=runner)[0].run())

    out.append(plan(_root(ScriptedStep("probe", 1, journal, fact={})))[0].run())
    left = local_code("left", {"thing": "certificate"})
    out.append(plan(_root(ScriptedStep("ssl", 1, journal, incomplete=left)))[0].run())

    # package 21.12: a step that says last -- the one after it nothing-new
    same, _ = plan(
        _root(
            ScriptedStep("same", 1, journal, last=True),
            ScriptedStep("c", 2, journal),
        )
    )
    out.append(same.run())

    # DM-45: an interrupt is a flag; the run returns its outcome
    cut, _ = plan(
        _root(
            ScriptedStep("a", 1, journal, signal_in="act"),
            ScriptedStep("c", 2, journal),
        )
    )
    out.append(cut.run())

    # DM-190: the step a signal kept from starting is interrupted, the one
    # after it is skipped after-interrupt
    between, _ = plan(
        _root(
            ScriptedStep("a", 1, journal, signal_in="verify", signal_stops=False),
            ScriptedStep("c", 2, journal),
            ScriptedStep("e", 3, journal),
        )
    )
    out.append(between.run())

    # DM-190: a signal before main whose stack is not made yet (a product's
    # entries are made when the ladder reaches them) -- no step to say it:
    # run/interrupted
    early = Interrupt()
    early.receive(signal.SIGTERM)
    unmade = Deferred(
        "blank", lambda: _root(ScriptedStep("a", 1, journal)), "a", root=True
    )
    empty, _ = plan([unmade], interrupt=early)
    out.append(empty.run())

    # DM-45: an interrupt no longer cuts a write; a full disk still does
    ticks = count()
    full = Plan(
        _root(ScriptedStep("a", 1, journal)),
        mode="deploy",
        role="test",
        runner=FakeRunner(),
        sink=_FullOnce(),
        clock=lambda: float(next(ticks)),
        now=lambda: NOW,
    )
    out.append(full.run())

    verdicts = [build(outcome, catalog=CATALOG) for outcome in out]
    doctor, _ = plan(_root(ScriptedStep("env", 1, journal)), "doctor")
    verdicts.append(build(doctor.run(), verb="doctor", args={}, catalog=CATALOG))
    return verdicts


def _recovered_verdicts(root: Path) -> list[Verdict]:
    box = Box(root)
    with box.lock("dying"):  # DM-45: one hold of the lock, one journal
        box.write_state(state())
        box.open_journal(header(run_id(1)), NO_SECRETS).close()
    with box.lock("dying 2"):
        sink = box.open_journal(header(run_id(2)), NO_SECRETS)
        at = datetime(2026, 10, 15, 10, 43, tzinfo=UTC)
        skipped = StepRecord("aivis", "tests", 1, "skipped", role_skip("prod"))
        sink.emit(StepFinished("main", skipped))
        sink.emit(StepStarted("main", "aivis", "up", 2, at))
        sink.close()
    with box.lock("dying 3"):
        damaged = box.open_journal(header(run_id(3)), NO_SECRETS)
        damaged.emit(StepStarted("main", "aivis", "up", 2, at))
        damaged.close()
    path = root / "journal" / f"{run_id(3)}.jsonl"
    path.write_text(path.read_text() + "{oops\n")
    (root / "state.json").write_bytes(b"{")
    with box.lock("next"):
        return list(box.recover(NO_SECRETS, "0.3.1", CATALOG).verdicts)


def _entries(verdict: Verdict) -> list[tuple[str, BaseModel]]:
    out: list[tuple[str, BaseModel]] = [
        ("reason", step.reason) for step in verdict.steps if step.reason is not None
    ]
    out += [("incomplete", item) for item in verdict.report.incomplete]
    out += [("doctor", item) for item in verdict.report.doctor_diff or []]
    return out


def test_probe_DM_42_verdict_carries_no_prose(tmp_path: Path) -> None:
    """Changed by DM-132, on the dispatcher's word 24.11: one plan more --
    ``migrate`` over an empty database, then a red ``build`` -- writes the new
    code ``restore/empty``; the assertions are as they were: every code of the
    machine is written.

    Changed by DM-190, on the dispatcher's word 24.11: the scenario of
    a signal between steps has a step after the interrupted one, so
    ``after-interrupt`` is still made; a signal before an empty ``main``
    makes ``run/interrupted`` -- a red verdict always has its reason. What
    the test holds is as it was.

    Changed by the package 21.12: one plan more -- a step that says
    ``last`` and one after it -- writes the new code ``nothing-new``; the
    assertions are as they were."""
    verdicts = [*_plan_verdicts(), *_recovered_verdicts(tmp_path)]
    seen: set[str] = set()
    for verdict in verdicts:
        for kind, item in _entries(verdict):
            data = item.model_dump()
            code = str(data["code"])
            if kind == "reason" and code in REASON_CODES:
                assert set(data) == {"code", *REASON_CODES[code]}, data
                seen.add(code)
            elif kind == "incomplete" and f"{data['what']}/{code}" in INCOMPLETE_CODES:
                key = f"{data['what']}/{code}"
                assert set(data) == {"what", "code", *INCOMPLETE_CODES[key]}, data
                seen.add(key)
            else:
                assert re.fullmatch(STEP_CODE, code), data
                seen.add("step:" + kind)
            # the pair: every entry has words, and they are not the code
            said = words(CATALOG, item)
            assert said.strip() and "{" not in said, (code, said)
    # the journal keeps a reason as the same object: the skip read back as written
    (second,) = [v for v in verdicts if v.run_id == run_id(2)]
    assert [s.reason.model_dump() for s in second.steps if s.reason] == [
        {"code": "role", "role": "prod"}
    ]
    assert second.report.incomplete[0].model_dump() == {
        "what": "run",
        "code": "no-verdict",
        "ended_at": {"phase": "main", "stack": "aivis", "name": "up"},
    }
    machine = set(REASON_CODES) | set(INCOMPLETE_CODES)
    assert seen >= machine - NOT_WRITTEN_HERE, sorted(machine - seen)
    assert {"step:reason", "step:incomplete", "step:doctor"} <= seen
    errnos = {
        step.reason.model_dump()["errno"]
        for verdict in verdicts
        for step in verdict.steps
        if step.reason is not None and step.reason.code == "command-not-started"
    }
    assert errnos == {"ENOENT", None}


def _swapped(catalog: Catalog) -> dict[str, str]:
    """Every text replaced by ``§n§`` and its fields: no word of ``catalog`` left."""
    out: dict[str, str] = {}
    for n, (key, template) in enumerate(sorted(catalog.items())):
        fields = [f for _, f, _, _ in Formatter().parse(template) if f]
        out[key] = f"§{n}§" + "".join(" {" + f + "}" for f in fields)
    return out


def _catalog_texts(catalog: Catalog) -> set[str]:
    """The literal pieces of every template: what a reader sees of the catalog."""
    pieces = {
        literal.strip()
        for template in catalog.values()
        for literal, _, _, _ in Formatter().parse(template)
    }
    return {p for p in pieces if any(c.isalpha() or c in "→—·✓✗–…" for c in p)}


def _english_left(said: str, data: str) -> list[str]:
    """Pieces of the default catalog in ``said``, but those that are data too
    (a status ``skipped`` is data, the word of a heading is not)."""
    return sorted(p for p in _catalog_texts(CATALOG) if p not in data and p in said)


def _rich_verdicts(tmp_path: Path) -> list[tuple[Verdict, list[LogLine] | None]]:
    """The scenarios, one with a journal long enough to be cut, and the contract's
    example with a failed test and ``junit`` -- every section a report has."""
    plans = _plan_verdicts()
    first = plans[0]
    lines = [
        LogLine("main", "aivis", "build", Stream.STDERR, f"line {n}")
        for n in range(TAIL_LINES + 2)
    ]
    data = example()
    section(data, "report")["failures"] = [
        {
            "test": "tests/test_api.py::test_login",
            "file": "tests/test_api.py",
            "line": 42,
            "message": "assert 1 == 2",
            "traceback_project_frames": ["app/api.py:10 in login"],
            "request_ids": ["r-1", "r-2"],
        }
    ]
    rich: list[tuple[Verdict, list[LogLine] | None]] = [
        (first, lines),
        (load(data), None),
    ]
    rich += [(verdict, None) for verdict in plans[1:]]
    rich += [(verdict, None) for verdict in _recovered_verdicts(tmp_path)]
    return rich


def test_probe_DM_42_render_text_comes_from_catalog(tmp_path: Path) -> None:
    """A swapped catalog changes every word the renderers print, and the data not.

    FIX DM-42: not only the texts of codes -- headings, labels, units, the summary
    line and the console's marks are the catalog's too; under a swapped catalog
    no piece of the default one is left in any output.
    """
    swapped = _swapped(CATALOG)
    marks = {key: value.split(" ", 1)[0] for key, value in swapped.items()}
    for verdict, journal in _rich_verdicts(tmp_path):
        data = verdict.model_dump_json()
        seen = data + "".join(line.line for line in journal or [])
        english = render_report(verdict, journal, NO_SECRETS, CATALOG)
        outputs = {
            "summary": summary_line(verdict, swapped),
            "report": render_report(verdict, journal, NO_SECRETS, swapped),
            "llm": render_llm(verdict, journal, NO_SECRETS, swapped),
        }
        assert "§" not in english
        assert _english_left(english, seen), "the check sees the default catalog"
        for name, said in outputs.items():
            assert _english_left(said, seen) == [], name
        if any(step.duration_s is not None for step in verdict.steps):
            assert marks["@seconds"] in outputs["report"]  # a unit, too short to seek
        for kind, item in _entries(verdict):
            dump = item.model_dump()
            what = dump.get("what") if kind == "incomplete" else None
            mark = marks[catalog_key(str(dump["code"]), what)]
            assert mark in outputs["report"], (kind, mark)
            if kind != "reason":
                assert mark in outputs["llm"]
        assert verdict.model_dump_json() == data  # the data does not follow
    # units are single letters, too short to look for in text: checked directly
    assert duration(42, swapped) == f"{marks['@duration.s']} 42"
    assert duration(432, swapped) == f"{marks['@duration.m']} 7 12"
    assert duration(3903, swapped) == f"{marks['@duration.h']} 1 05 03"
    out = io.StringIO()
    run, sink = plan(
        _root(
            ScriptedStep("tests", 1, Journal(), roles=frozenset({"prod"})),
            ScriptedStep("build", 2, Journal(), fact={"id": "x"}),
            ScriptedStep("probe", 3, Journal(), fact={}),
        )
    )
    run.run()
    console = ConsoleSink(out, NO_SECRETS, swapped)
    for event in sink.events:
        console.emit(event)
    printed = out.getvalue()
    assert marks["no-fact"] in printed and marks["@mark.failed"] in printed
    assert marks["@seconds"] in printed
    facts = "".join(str(e) for e in sink.events)
    assert _english_left(printed, facts) == []


def test_every_machine_code_has_a_text_for_every_parameter() -> None:
    samples: dict[str, Value] = {
        "role": "prod",
        "phase": "main",
        "stack": "aivis",
        "name": "up",
        "argv": ["make", "up"],
        "exit_code": 1,
        "timeout_s": 5.0,
        "errno": None,
        "type": "OSError",
        "ended_at": None,
        "line": 3,
        "run_id": run_id(1),
        "limit": 209715200,  # journal/cut (DM-24, on the dispatcher's word)
    }
    for key, params in {**REASON_CODES, **INCOMPLETE_CODES}.items():
        fields = {f for _, f, _, _ in Formatter().parse(ENGLISH[key]) if f}
        assert fields <= set(params), key
        what, _, code = key.rpartition("/")
        said = text(ENGLISH, code, {p: samples[p] for p in params}, what or None)
        assert said and "{" not in said, key
    nowhere = text(ENGLISH, "no-verdict", {"ended_at": None}, "run")
    assert nowhere.endswith("the start")
    at: dict[str, Value] = {"phase": "main", "stack": "aivis", "name": "up"}
    assert "main aivis · up" in text(ENGLISH, "no-verdict", {"ended_at": at}, "run")
    assert "make up" in text(
        ENGLISH, "command-failed", {"argv": ["make", "up"], "exit_code": 1}
    )


def test_models_and_lists_name_the_same_parameters() -> None:
    for code, params in REASON_CODES.items():
        assert set(REASON_MODELS[code].model_fields) == {"code", *params}, code
    for key, params in INCOMPLETE_CODES.items():
        fields = set(INCOMPLETE_MODELS[key].model_fields)
        assert fields == {"what", "code", *params}, key


def _step(data: dict[str, Json], index: int) -> dict[str, Json]:
    step = items(data, "steps")[index]
    assert isinstance(step, dict)
    return step


@pytest.mark.parametrize(
    "reason",
    [
        {"code": "bogus"},
        {"code": "role"},
        {"code": "role", "role": "prod", "extra": 1},
        {"code": "interrupted", "role": "prod"},
        {"code": "command-not-started", "argv": ["x"], "errno": "no such file"},
        {"code": "after-failure", "stack": "aivis", "name": "up"},
        {"code": "ssl:deferred", "what": "x"},
        {"code": "ssl:deferred", "seen": {"nested": 1}},
        {"code": "role", "role": None},
        "role prod",
    ],
)
def test_model_refuses_a_reason_outside_the_contract(reason: Json) -> None:
    data = example()
    _step(data, 2)["reason"] = reason
    with pytest.raises(ValidationError):
        load(data)


def test_model_keeps_a_removed_step_code_and_the_nulls() -> None:
    data = example()
    _step(data, 2)["reason"] = {"code": "gone:old", "n": 1, "l": ["a"]}
    data["exit_code"], data["result"] = 1, "red"
    section(data, "report")["incomplete"] = [
        {"what": "run", "code": "no-verdict", "ended_at": None}
    ]
    verdict = load(data)
    assert verdict.steps[2].reason is not None
    assert verdict.steps[2].reason.model_dump() == {
        "code": "gone:old",
        "n": 1,
        "l": ["a"],
    }
    assert '"ended_at":null' in verdict.model_dump_json()


def test_build_refuses_a_code_without_text() -> None:
    outcome = PlanOutcome(
        "deploy",
        ExitCode.FAILED,
        (StepRecord("aivis", "up", 1, "failed", Code("up:unknown")),),
    )
    with pytest.raises(ValueError, match="no text in the catalog"):
        build(outcome, catalog=ENGLISH)
    drift = PlanOutcome(
        "doctor",
        ExitCode.INCOMPLETE,
        (),
        doctor_diff=(DoctorItem("a", "env", Code("env:do", {"stack": "x"})),),
    )
    with pytest.raises(ValueError, match="doctor entry"):
        build(drift, verb="doctor", args={}, catalog=CATALOG)
    with pytest.raises(ValueError, match="taken"):
        Incomplete("ssl", Code("ssl:left", {"what": "x"}))


def test_llm_counts_skips_by_code(tmp_path: Path) -> None:
    """Changed by DM-190, on the dispatcher's word 24.11: the scenario of
    a signal between steps has a step after the interrupted one, so
    ``after-interrupt`` is still made; a signal before an empty ``main``
    makes ``run/interrupted`` -- a red verdict always has its reason. What
    the test holds is as it was."""
    verdicts = _plan_verdicts()
    for verdict in verdicts:
        skipped = [
            s
            for s in verdict.steps
            if s.reason is not None
            and s.reason.code in ("after-failure", "after-interrupt")
        ]
        if skipped:
            llm = render_llm(verdict, None, NO_SECRETS, CATALOG)
            assert f"{len(skipped)} steps skipped after the failure." in llm
    codes = {s.reason.code for v in verdicts for s in v.steps if s.reason is not None}
    assert {"after-failure", "after-interrupt"} <= codes


def test_secret_in_argv_is_cleaned_everywhere() -> None:
    marker = "argv-secret-value-6f3a"
    secrets = Secrets([SecretStr(marker)])
    runner = FakeRunner(FakeCall(("make", f"T={marker}"), code=1))
    with runner:
        step = ScriptedStep("up", 1, Journal(), act_argv=["make", f"T={marker}"])
        run, sink = plan(_root(step), runner=runner)
        outcome = run.run()
    verdict = build(outcome, secrets=secrets, catalog=CATALOG)
    out = io.StringIO()
    console = ConsoleSink(out, secrets, run.catalog)
    for event in sink.events:
        console.emit(event)
    for said in (
        verdict.model_dump_json(),
        render_report(verdict, None, secrets, CATALOG),
        out.getvalue(),
    ):
        assert marker not in said and "[redacted]" in said


def test_rules_tables_are_the_one_source_of_rule_texts() -> None:
    """Every ``R<n>.<name>``/``S.<name>`` used in a loader is in its table, and
    every entry of a table is used (DM-42, work 4)."""

    def used(files: list[str]) -> set[str]:
        found: set[str] = set()
        for file in files:
            tree = ast.parse((REPO / file).read_text())
            table: set[int] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "RULES" for t in node.targets
                ):
                    table |= {id(n) for n in ast.walk(node)}
            for node in ast.walk(tree):
                if (
                    id(node) not in table
                    and isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and re.fullmatch(r"(R\d+|S)\.[a-z0-9-]+", node.value)
                ):
                    found.add(node.value)
        return found

    stacks = [
        "pridem/stacks/schema.py",
        "pridem/stacks/lock.py",
        "pridem/stacks/stack.py",
    ]
    for table, files in (
        (schema.RULES, stacks),
        (passport.RULES, ["pridem/stacks/passport.py"]),
    ):
        codes = used(files)
        assert codes and codes == set(table)
