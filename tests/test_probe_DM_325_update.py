"""DM-325 (the owner's word 17.12; BE-388): a test box brought to the head of
its branch. The head in place -- nothing acts, and ``fetch_root`` says the
commit and that nothing is new; a commit the passport does not fit --
``product_fit`` refuses it before anything is built or stopped, naming what
is lacking, the release in place untouched; a second ``update`` while a run
holds the box -- refused at once by the agent, never run after it."""

import os
from collections.abc import Sequence
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import ClassVar

import yaml
from agent_support import AgentPanel, Clock, PridemInProcess
from contract_support import example
from env_support import box, passport_data
from identity_support import box_root
from plan_support import ListSink
from test_agent import Pauses, _agent, _held
from test_agent import fs_root as fs_root  # noqa: F401 -- the fixture
from test_steps_sources import commit, product, remote
from test_steps_sources import run as run_sources

from pridem.events import Code, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner
from pridem.stacks.schema import Product, parse_primer_yaml
from pridem.steps.base import CheckResult, Step, StepContext, Verified, local_code
from pridem.steps.declared import ProductFit
from pridem.steps.sources import FetchRoot, Resolved, source_steps

# --- nothing new ---------------------------------------------------------------------


def test_probe_DM_325_the_same_head_acts_on_nothing_and_says_its_commit(
    tmp_path: Path,
) -> None:
    """``update`` of a branch whose head is the release in place: ``fetch_root``
    acts on nothing, its fact names the head (``head``), what ran (``current``)
    and ``new: false``. The pair: a commit pushed on the branch -- it acts,
    ``new: true``, the new head."""
    remote(tmp_path, "aivis", {"primer.yaml": product(tmp_path, dependency=False)})
    root = tmp_path / "box"
    address = f"file://{tmp_path}/aivis.git"

    def fetch() -> tuple[PlanOutcome, FetchRoot]:
        _, steps = source_steps(
            root, stack="aivis", address=address, ref="main", tag=None
        )
        outcome = run_sources(root, steps, mode="deploy")
        [step] = [s for s in steps if isinstance(s, FetchRoot)]
        return outcome, step

    outcome, step = fetch()
    assert outcome.code is ExitCode.OK
    assert step.target is not None
    head = step.target.commit
    current = root / "opt" / "aivis" / "current"
    os.symlink(root / "opt" / "aivis" / "releases" / head, current)
    outcome, _ = fetch()
    [record] = [r for r in outcome.steps if r.name == "fetch_root"]
    assert outcome.acted == ()
    assert record.verify is not None
    assert (record.verify["head"], record.verify["current"]) == (head, head)
    assert record.verify["new"] is False
    # the pair: a new head on the branch
    later = commit(
        tmp_path, "aivis", {"primer.yaml": product(tmp_path, dependency=False) + "\n"}
    )
    outcome, _ = fetch()
    [record] = [r for r in outcome.steps if r.name == "fetch_root"]
    assert record.verify is not None
    assert (record.verify["head"], record.verify["new"]) == (later, True)
    assert record.verify["current"] == head
    assert any("fetch_root" in name for name in outcome.acted)


# --- product_fit ---------------------------------------------------------------------


class _Stop(Step):
    """The first step that would touch the running product: it acts."""

    name = "stop_for_migrate"
    order = 2
    modes = frozenset({"deploy"})
    codes: ClassVar[dict[str, str]] = {"stop": "stop"}
    acted = False

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(True, local_code("stop"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        _Stop.acted = True

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"stopped": True})


def _product(**changes: object) -> Product:
    data = example("product.yaml")
    data.update(changes)
    data["dependencies"] = {}
    data["editions"] = {"full": {"services": []}}
    env = data["env"]
    assert isinstance(env, dict)
    data["env"] = {
        k: v
        for k, v in env.items()
        if not (isinstance(v, dict) and v.get("source") in ("seam",))
    }
    data.pop("provides", None)
    data.pop("replay", None)
    data.pop("packages", None)
    found = parse_primer_yaml(yaml.safe_dump(data), "primer.yaml")
    assert isinstance(found, Product)
    return found


def _fit(
    tmp: Path,
    made: Product,
    *,
    domains: dict[str, str],
    params: dict[str, dict[str, str]] | None = None,
    options: Sequence[str] | None = None,
    asking: bool = False,
    off: frozenset[str] = frozenset(),
) -> PlanOutcome:
    _Stop.acted = False
    data = passport_data(domains=domains, params=params, options=options)
    _, fetched = box(tmp, data)
    step = ProductFit(
        Resolved(product=made), fetched, ref=lambda: "main", asking=asking
    )
    ticks = count()
    with FakeRunner() as runner:  # no command at all: it reads
        return Plan(
            [
                StackSteps("pridem-fit", [step]),
                StackSteps("aivis", [_Stop()], root=True),
            ],
            mode="deploy",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 17, tzinfo=UTC),
            checks=lambda: off,
        ).run()


DOMAINS = {"frontend": "a.example.org", "api": "api.example.org"}
PARAMS = {"aivis": {"SUPPORT_LANGUAGE": "en"}}


def test_probe_DM_325_a_passport_without_the_new_domain_is_refused_before_any_stop(
    tmp_path: Path,
) -> None:
    """The new commit routes a domain the passport lacks (``api``): red at
    ``product_fit`` naming it, the step after it -- the first that would stop
    the product -- never acts (before DM-325 ``nginx`` found it after ``up``,
    the release in place already taken down). The pair: the passport with the
    domain -- the plan goes on."""
    outcome = _fit(
        tmp_path / "a", _product(), domains={"frontend": "a.example.org"}, params=PARAMS
    )
    fit, stop = outcome.steps
    assert fit.reason == Code(
        "product_fit:product-fit",
        {"ref": "main", "domains": ["api"], "options": [], "asked": [], "params": []},
    )
    assert stop.status == "skipped" and _Stop.acted is False
    outcome = _fit(tmp_path / "b", _product(), domains=DOMAINS, params=PARAMS)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _Stop.acted is True


def test_probe_DM_325_an_option_a_param_with_nobody_to_ask(tmp_path: Path) -> None:
    """An option the product needs, a param it reads: with nobody to ask --
    the Panel's passport -- both named. The pair: a person at the terminal --
    the param is ``render_env``'s to ask, the option still named."""
    made = _product(options=["login"], options_required=["login"])
    outcome = _fit(tmp_path / "a", made, domains=DOMAINS)
    reason = outcome.steps[0].reason
    assert reason is not None
    assert (reason.params["options"], reason.params["params"]) == (
        ["login"],
        ["aivis.SUPPORT_LANGUAGE"],
    )
    outcome = _fit(tmp_path / "b", made, domains=DOMAINS, asking=True)
    reason = outcome.steps[0].reason
    assert reason is not None
    assert (reason.params["options"], reason.params["params"]) == (["login"], [])
    outcome = _fit(
        tmp_path / "c", made, domains=DOMAINS, params=PARAMS, options=["login"]
    )
    assert outcome.code is ExitCode.OK, outcome.steps


def test_probe_DM_325_product_fit_off_goes_on(tmp_path: Path) -> None:
    """``policies.checks.product_fit: off``: the plan goes on, the warning
    says what was lacking."""
    outcome = _fit(
        tmp_path,
        _product(),
        domains={"frontend": "a.example.org"},
        params=PARAMS,
        off=frozenset({"product_fit"}),
    )
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _Stop.acted is True
    [warned] = outcome.warnings
    assert warned.reason.code == "product_fit:check-off-saw"
    assert warned.reason.params["codes"] == ["product_fit:product-fit"]


# --- one update at a time ------------------------------------------------------------


def test_probe_DM_325_a_second_update_is_refused_at_once(fs_root: Path) -> None:  # noqa: F811
    """A run holds the box; ``update`` taken by the stop's loop: refused at
    once -- ``refused-before-run``, its reason the machine's ``box-busy``
    naming the run that holds it -- the machine never asked, nothing handed
    to the queue, no pause. The pair: ``status`` taken then waits for the
    box, as ever (handed over, not refused)."""
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    said: list[str] = []
    machine = PridemInProcess(fs_root)
    agent = _agent(fs_root, panel, machine, pauses, said)
    panel.queue += [{"verb": "update", "args": {}}, {"verb": "status", "args": {}}]
    with _held(box_root(fs_root)):
        agent.watch()
        assert panel.refusals == {"cmd-1": "refused-before-run"}
        reason = panel.reasons["cmd-1"]
        assert reason["refused"] == "box-busy"
        # what the lock says, as the machine says it: a holder of no form
        assert reason["holder_unread"] == "unreadable" and reason["processes"]
        assert machine.calls == [] and pauses.seen == []
        assert not agent._has_handed()
        agent.watch()  # status: handed over, waits
        assert set(panel.refusals) == {"cmd-1"} and agent._has_handed()


def test_an_update_the_box_refuses_busy_in_the_queue_is_refused_at_once(
    fs_root: Path,  # noqa: F811
) -> None:
    """``update`` taken by the queue, the box busy by the time it runs (a run
    of the console in between): the machine refuses it ``box-busy`` and the
    agent says so to the Panel at once -- one call, no pause, no second run.
    The pair is ``test_a_run_a_busy_box_refuses_runs_again_when_it_is_free``
    of ``test_agent.py``: ``status`` runs again once the box is free."""
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    said: list[str] = []
    machine = PridemInProcess(fs_root)
    agent = _agent(fs_root, panel, machine, pauses, said)
    panel.queue.append({"verb": "update", "args": {}})
    with _held(box_root(fs_root)):
        command = agent.client.next_command()
        assert command is not None
        agent.handle(command)
    assert len(machine.calls) == 1 and pauses.seen == []
    assert panel.refusals == {"cmd-1": "refused-before-run"}
    assert panel.reasons["cmd-1"]["refused"] == "box-busy"
