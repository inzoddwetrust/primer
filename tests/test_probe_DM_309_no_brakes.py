"""Probes of DM-309, tier 1: the machine without brakes (the owner's word
14.12). Each probe is one row of the gate's table, with its pair; what
9b771c6 did is said in its docstring.

- no number of the machine stops or holds back a run: every limit is a key of
  ``policies.limits`` -- absent, none; the thresholds of the host default to
  none (disk: only when no byte is free; memory: never a stop);
- no plan has a final check (``test_steps_finalize.py``,
  ``test_probe_DM_309_no_plan_has_a_final_check``; here: no plan names it);
- the product's tests are run by the command ``test``, never by a deploy;
- a key is looked at once: no wait, ``key-check`` on a person's word;
- ``update brand`` keeps the product as ``current`` runs it, a tag too;
- ``logs-find`` and ``logs-tail`` read the containers of the machine;
- the output of a verb of the product is in its report;
- ``stop-run`` stops the run that holds the box, through the agent too.
"""

import io
import json
import os
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from agent_support import AgentPanel, Clock, PridemInProcess
from data_support import blank_box
from env_support import context
from identity_support import box_root
from passport_support import EXAMPLE
from plan_support import ListSink
from services_support import planned
from test_agent import Pauses, _agent, _held
from test_agent import fs_root as fs_root  # noqa: F401 -- the fixture
from test_probe_DM_132_host_policy import fetched_with, fstab, meminfo, swapon
from test_probe_DM_132_host_policy import run as run_policy
from test_steps_host import box as host_box
from test_steps_host import call, preflight_calls
from test_steps_host import run as run_host
from test_steps_keys import ADDRESS, PUBLIC, _KeygenRunner, keygen, lsremote
from test_steps_sources import commit, git, product, remote
from test_steps_sources import run as run_sources
from test_verbs_data import _cli, _verdict, running_call

from pridem.cli import run as cli
from pridem.events import KeyNeeded, Secrets
from pridem.plan import Deferred, Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.report.render import render_report
from pridem.runner import (
    FakeCall,
    FakeRunner,
    Result,
    Stream,
    SubprocessRunner,
    UnplannedCommand,
)
from pridem.stacks.passport import NO_LIMITS, PASSPORT, Limits, Package, limits_of
from pridem.state import LOCK, LockHolder
from pridem.steps.host import Preflight
from pridem.steps.host_policy import Memory, Swap
from pridem.steps.keys import DeployKey, KeyCheck, keys_page
from pridem.steps.logs import ROW, LogsFind, LogsTail
from pridem.steps.sources import Hold, source_steps
from pridem.steps.tests import TestReport, Tests
from pridem.verbs import panel as panel_verbs
from pridem.verbs.deploy import _component
from pridem.verbs.panel import Stopped
from pridem.verbs.plans import _min_free

GIB = 2**30


def _passport(host: dict[str, str] | None = None, limits: dict[str, int] | None = None):  # type: ignore[no-untyped-def]
    data = yaml.safe_load(EXAMPLE.read_text())
    if host is not None:
        data["policies"]["host"] = host
    if limits is not None:
        data["policies"]["limits"] = limits
    return PASSPORT.validate_python(data)


# --- 1. thresholds default to no brakes ----------------------------------------------


def _free(monkeypatch: pytest.MonkeyPatch, free: int) -> None:
    monkeypatch.setattr(
        os,
        "statvfs",
        lambda path: SimpleNamespace(f_bavail=free, f_frsize=1),
    )


def test_probe_DM_309_thresholds_default_to_no_brakes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """9.5 GiB free and no threshold in the passport: ``preflight`` green (at
    9b771c6: red, ``MIN_FREE_DISK_GIB`` 10). The pair: no byte free -- red
    ``disk-low``; ``disk_min_free: 2G`` with 1.5 GiB free -- red, in bytes."""
    root = host_box(tmp_path)
    plain = _min_free(_passport())
    assert plain == 0
    _free(monkeypatch, int(9.5 * GIB))
    outcome = run_host([Preflight(root, min_free=plain)], preflight_calls())
    assert outcome.code is ExitCode.OK, outcome.steps
    _free(monkeypatch, 0)
    outcome = run_host(
        [Preflight(root, min_free=plain)], [call("id", "-u", lines=("0",))]
    )
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "preflight:disk-low"
    assert reason.params["free_bytes"] == 0 and reason.params["needs_bytes"] == 1
    kept = _min_free(_passport({"disk_min_free": "2G"}))
    assert kept == 2 * GIB
    _free(monkeypatch, int(1.5 * GIB))
    outcome = run_host(
        [Preflight(root, min_free=kept)], [call("id", "-u", lines=("0",))]
    )
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "preflight:disk-low"
    assert reason.params["needs_bytes"] == 2 * GIB


def test_a_swap_that_does_not_fit_is_a_warning_and_memory_never_stops(
    tmp_path: Path,
) -> None:
    """A swap of the passport bigger than the free disk: no file, a warning,
    the run green (at 9b771c6: red ``swap:disk-low``). 2 GiB of RAM and no
    swap: green with no ``memory_min`` (at 9b771c6: red, 3.5 GiB of RAM and
    7.5 GiB in all). The pair: below ``memory_min`` -- a warning, still
    green."""
    root, fetched = fetched_with(tmp_path / "s", {"swap": "999999G"})
    fstab(root)
    with FakeRunner(swapon(), swapon()) as runner:
        outcome = run_policy([Swap(fetched=fetched, root=root)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [w.reason.code for w in outcome.warnings] == ["swap:disk-low"]
    meminfo(tmp_path, 2, 0)
    _, plain = fetched_with(tmp_path / "m", None)
    with FakeRunner() as runner:
        outcome = run_policy([Memory(tmp_path, fetched=plain)], runner)
    assert outcome.code is ExitCode.OK and outcome.warnings == ()
    _, floor = fetched_with(tmp_path / "f", {"memory_min": "4G"})
    with FakeRunner() as runner:
        outcome = run_policy([Memory(tmp_path, fetched=floor)], runner)
    assert outcome.code is ExitCode.OK
    assert [w.reason.code for w in outcome.warnings] == ["memory:memory-low"]


def test_every_limit_is_a_key_of_the_passport_and_none_without_it() -> None:
    """``policies.limits``: seconds by name, absent -- no limit; a limit of 0
    is no form. The pair: a key given is the run's limit."""
    assert limits_of(None) == NO_LIMITS == Limits()
    assert limits_of(_passport()).command is None
    given = limits_of(_passport(limits={"command": 30, "up": 600, "validate": 5}))
    assert (given.command, given.up, given.validate_) == (30, 600, 5)
    with pytest.raises(ValueError, match="greater than or equal to 1"):
        _passport(limits={"command": 0})
    with pytest.raises(ValueError, match="Extra inputs"):
        _passport(limits={"wait": 5})


def test_a_command_with_no_limit_runs_until_it_ends() -> None:
    """The runner takes ``None``: no deadline. The pair: a limit stops the
    command (``command-timed-out``)."""
    from pridem.runner import CommandTimedOut

    lines: list[str] = []
    result = SubprocessRunner().run(
        [sys.executable, "-c", "import time; time.sleep(0.3); print('done')"],
        timeout=None,
        on_line=lambda stream, line, cut: lines.append(line),
    )
    assert result.code == 0 and lines == ["done"]
    with pytest.raises(CommandTimedOut):
        SubprocessRunner().run(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.2,
            on_line=lambda stream, line, cut: None,
        )


# --- 2. no plan has a final check ----------------------------------------------------


def _names(stacks: object) -> set[str]:
    """Every step of ``stacks``; a stack deferred on the sources is built
    as the plan builds it -- the sources and dependencies already ran
    (``planned``)."""
    found: set[str] = set()
    for stack in stacks:  # type: ignore[attr-defined]
        if isinstance(stack, Deferred):
            if stack.name in ("pridem-sources", "pridem-dependencies"):
                continue  # ran: built again they would know nothing
            made = stack.build()
            assert made is not None, stack.name
        else:
            made = [stack]
        for each in made:
            found |= {step.name for step in each.steps}
    return found


def test_no_plan_names_a_final_check(tmp_path: Path) -> None:
    """The plan of ``install``, every stack the run knows by the sources:
    ``finalize`` is in it, ``final_check`` nowhere (at 9b771c6: in the stack
    of ``finalize``). Nor ``tests``, though the product declares them."""
    made, _ = planned(tmp_path, "full")
    names = _names(made.stacks) | _names(made.finally_)
    assert {"finalize", "migrate", "up", "build"} <= names
    assert "final_check" not in names and "tests" not in names


# --- 3. the tests run by the command, not by a deploy --------------------------------


def test_probe_DM_309_tests_run_by_command_not_by_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``test`` on a box of the role ``test``: one step ``tests`` of the
    entry, on the release ``current`` runs (not the deploy's ``next``), run
    again whatever an earlier run of the commit said (at 9b771c6: no such
    command; the tests were a step of every deploy on ``test``). The pair:
    on ``prod`` it is refused before the run -- nothing ran."""
    blank_box(tmp_path / "prod", role="prod")
    with FakeRunner() as runner:
        code, out, err = _cli(tmp_path / "prod", ["test"], runner)
    assert code == 1
    assert json.loads(out)["refused"] == "test-role"
    assert "runs on the role test only, the box is prod" in err
    blank_box(tmp_path / "test")
    made: list[object] = []

    def capture(ctx, *, verb, mode, make, args, before=None):  # type: ignore[no-untyped-def]
        assert (verb, mode, args) == ("test", "command", {})
        before(None)
        made.append(make(SimpleNamespace(secrets=Secrets(()))))
        return 0

    monkeypatch.setattr(panel_verbs, "run_plan_verb", capture)
    with FakeRunner() as runner:
        code, _, _ = _cli(tmp_path / "test", ["test"], runner)
    assert code == 0
    [plan] = made
    [stack] = plan.stacks  # type: ignore[attr-defined]
    [step] = stack.steps
    assert isinstance(step, Tests) and step.again
    assert step.compose.staged is False
    assert step.modes == frozenset({"command"})


def _tests_of_current(root: Path, name: str) -> Tests:
    """``tests`` of the blank's entry as the command ``test`` makes it: on
    the release ``current`` names, ``name`` its directory (``compose_of``)."""
    from data_support import FIXTURE

    from pridem.stacks.schema import Product, load_primer_yaml

    made = load_primer_yaml(FIXTURE / "primer.yaml")
    assert isinstance(made, Product)
    release = root / "opt" / made.name / "releases" / name
    release.mkdir(parents=True)
    return Tests(
        made,
        made.name,
        release=release,
        ref=name,
        commit=name,
        report=TestReport(),
        secrets=Secrets(()),
        root=root,
        staged=False,
        again=True,
    )


def _released_ps(entry: str, commit: str, *names: str) -> FakeCall:
    return FakeCall(
        ("docker", "ps", "-a", "--filter", f"label=pridem.stack={entry}",
         "--filter", f"label=pridem.commit={commit}",
         "--format", '{{.Label "pridem.release"}}'),
        lines=tuple((Stream.STDOUT, name) for name in names),
    )  # fmt: skip


def test_the_tests_image_of_the_command_is_named_as_the_install_named_it(
    tmp_path: Path,
) -> None:
    """DM-309 FIX (tier 3, group ``b``: the image of the tests carried the
    commit as ``pridem.release``, every image of the install ``main``): the
    command ``test`` names the release as its install did -- a branch's
    release, whose directory is its commit, by the branch the containers of
    that commit carry; a tag's, whose directory is the tag, by its commit
    read from the checkout. The pair: no container of the release -- the
    directory's name, and a label of the commit is what the probe refuses."""
    from pridem.steps.git import git_env

    sha = "c" * 40
    step = _tests_of_current(tmp_path / "a", sha)
    entry = step.compose.entry
    runner = FakeRunner(_released_ps(entry, sha, "main", "main"))
    with pytest.raises(UnplannedCommand):  # what check asks next: no matter here
        step.check(context(runner))  # the step reads the release in its check
    labels = step.compose.release_labels()
    assert (labels["pridem.release"], labels["pridem.commit"]) == ("main", sha)
    # a tag's release: the commit from the checkout, the name the containers'
    step = _tests_of_current(tmp_path / "b", "v1.0.0")
    head = FakeCall(
        ("git", "-C", str(step.compose.release), "rev-parse", "HEAD"),
        lines=((Stream.STDOUT, sha),),
        env=git_env(tmp_path / "b"),
    )
    with FakeRunner(head, _released_ps(entry, sha, "v1.0.0")) as runner:
        step._as_released(context(runner))
    labels = step.compose.release_labels()
    assert (labels["pridem.release"], labels["pridem.commit"]) == ("v1.0.0", sha)
    assert step.image_name.endswith(f"-test:{sha[:12]}")
    # the pair: nothing of the release runs -- the directory's name
    step = _tests_of_current(tmp_path / "c", sha)
    with FakeRunner(_released_ps(entry, sha)) as runner:
        step._as_released(context(runner))
    assert step.compose.release_labels()["pridem.release"] == sha


# --- 4. a key looked at once ---------------------------------------------------------


def _key_plan(
    root: Path, step: object, calls: list[FakeCall]
) -> tuple[object, list[object]]:
    got: list[object] = []
    ticks = count()
    with _KeygenRunner(*calls) as runner:
        outcome = Plan(
            [StackSteps("pridem-sources", [step], root=True)],  # type: ignore[list-item]
            mode="install" if isinstance(step, DeployKey) else "command",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            notice=got.append,
        ).run()
    return outcome, got


def test_probe_DM_309_key_is_checked_at_once(tmp_path: Path) -> None:
    """A key minted in the run: shown once, the run red ``no-access`` at once
    with the key and what to do -- no ``ls-remote`` after the block (at
    9b771c6: a wait of 30 minutes, a look every few seconds). The pair:
    ``key-check`` -- one look a repository: a key added is green, one not
    added is red with the server's words, the fact whole."""
    outcome, got = _key_plan(tmp_path, DeployKey(ADDRESS, tmp_path), [keygen(tmp_path)])
    record = outcome.steps[0]  # type: ignore[attr-defined]
    assert record.reason.code == "deploy_key:no-access"
    assert record.reason.params == {"repo": ADDRESS, "public_key": PUBLIC.strip()}
    assert got == [KeyNeeded(ADDRESS, PUBLIC.strip(), keys_page(ADDRESS), False, None)]
    other = "git@github.com:partner-x/other.git"
    looks = [lsremote(tmp_path, 0), _other_look(tmp_path, other, 128)]
    outcome, _ = _key_plan(tmp_path, KeyCheck([ADDRESS, other], tmp_path), looks)
    record = outcome.steps[0]  # type: ignore[attr-defined]
    assert record.reason.code == "key_check:no-access"
    assert record.reason.params == {"repos": [other]}
    looks = [lsremote(tmp_path, 0)]
    outcome, _ = _key_plan(tmp_path, KeyCheck([ADDRESS], tmp_path), looks)
    assert outcome.code is ExitCode.OK  # type: ignore[attr-defined]
    assert outcome.steps[0].verify == {  # type: ignore[attr-defined]
        "repos": [{"repo": ADDRESS, "access": True, "answer": []}],
        "ok": 1,
        "total": 1,
    }


def _other_look(root: Path, address: str, code: int) -> FakeCall:
    from pridem.steps.git import git_env, repo

    lines = (
        ((Stream.STDERR, "git@github.com: Permission denied (publickey)."),)
        if code
        else ()
    )
    return FakeCall(
        ("git", "ls-remote", "--heads", repo(address).url()),
        code=code,
        lines=lines,
        env=git_env(root),
    )


# --- 5. update brand keeps the product as it runs ------------------------------------


def test_probe_DM_309_update_brand_keeps_the_product_as_it_runs(tmp_path: Path) -> None:
    """The box runs the product's tag ``v1.0.0`` (``current`` names the tag),
    the passport's branch moved on: ``update brand`` holds the release
    ``current`` names and fetches the tag's commit -- not the head of the
    branch (at 9b771c6: a ``current`` by tag held nothing, ``fetch_root``
    took the branch's head: the incident of 14.12). The pair: with no hold
    the branch's head is taken."""
    remote(
        tmp_path,
        "brand-pkg",
        {
            "theme/primer-package.yaml": "schema: 1\ncontract: '1.3'\n",
            "theme/tokens.json": '{"one": 1}\n',
        },
    )
    text = product(tmp_path, dependency=False, packages=True)
    remote(tmp_path, "aivis", {"primer.yaml": text}, tags=("v1.0.0",))
    first = git(tmp_path / "work" / "aivis", "rev-parse", "HEAD")[0]
    second = commit(tmp_path, "aivis", {"primer.yaml": text + "\n"})
    package = Package(
        repo=f"file://{tmp_path}/brand-pkg.git", branch="main", subpath="theme"
    )
    root = tmp_path / "box"

    def head(ref: str, tag: bool, hold: Hold | None) -> str:
        _, steps = source_steps(
            root,
            stack="aivis",
            address=f"file://{tmp_path}/aivis.git",
            ref=ref,
            tag=tag,
            packages={"skin": package},
            hold=hold,
        )
        outcome = run_sources(root, steps)
        assert outcome.code is ExitCode.OK, outcome.steps
        fact = {r.name: r for r in outcome.steps}["fetch_root"].verify
        return str(fact["head"])

    assert head("v1.0.0", True, None) == first  # the release the box runs
    releases = root / "opt" / "aivis" / "releases"
    (root / "opt" / "aivis" / "current").symlink_to(releases / "v1.0.0")
    passport = _passport()
    ctx = SimpleNamespace(fs_root=root)
    data = yaml.safe_load(EXAMPLE.read_text())
    data["packages"] = {"skin": {"repo": package.repo, "branch": "main"}}
    data["product"]["repo"] = f"file://{tmp_path}/aivis.git"
    passport = PASSPORT.validate_python(data)
    hold, _ = _component(ctx, "brand", passport)  # type: ignore[arg-type]
    assert hold == Hold(release="v1.0.0", services=True)
    assert head("main", False, hold) == first
    # the pair: no hold -- the branch's head
    assert head("main", False, None) == second


# --- 6. the logs of the box ----------------------------------------------------------


def _docker(*argv: str, lines: tuple[str, ...] = ()) -> FakeCall:
    return FakeCall(
        ("docker", *argv), lines=tuple((Stream.STDOUT, line) for line in lines)
    )


def _logs_plan(step: object, calls: list[FakeCall]) -> object:
    ticks = count()
    with FakeRunner(*calls) as runner:
        return Plan(
            [StackSteps("pridem-logs", [step], root=True)],  # type: ignore[list-item]
            mode="command",
            role="prod",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
        ).run()


PS = ("ps", "-a", "--filter", "label=pridem.stack", "--format", ROW)


def test_probe_DM_309_logs_find_reads_every_stack(tmp_path: Path) -> None:
    """``logs-find`` reads every container of the machine -- a product's and a
    service's -- since the window given and keeps the lines with the text, by
    container, up to ``--lines`` (at 9b771c6: no such command). The pair:
    more lines than ``--lines`` -- ``truncated``.

    Changed by DM-322: the text is a pattern (``grep -E``'s), the argument
    ``pattern``; the fact says it as ``pattern`` and names the containers
    asked for that the box does not run (``missing``, none here)."""
    ps = _docker(*PS, lines=("svc-b-app-1\tsvc-b\tapp", "dep-a-api-1\tdep-a\tapi"))
    since = ("logs", "--timestamps", "--since", "10m")
    calls = [
        ps,
        _docker(*since, "dep-a-api-1", lines=("2026-12-14T10:00:00Z boom 1", "t ok")),
        _docker(*since, "svc-b-app-1", lines=("2026-12-14T10:00:01Z boom 2",)),
    ]
    outcome = _logs_plan(LogsFind(pattern="boom", since="10m", lines=5), calls)
    assert outcome.code is ExitCode.OK  # type: ignore[attr-defined]
    fact = outcome.steps[0].verify  # type: ignore[attr-defined]
    assert fact == {
        "pattern": "boom",
        "found": 2,
        "lines": [
            {"time": "2026-12-14T10:00:00Z", "stack": "dep-a", "service": "api",
             "line": "boom 1"},
            {"time": "2026-12-14T10:00:01Z", "stack": "svc-b", "service": "app",
             "line": "boom 2"},
        ],
        "truncated": False,
        "missing": [],
    }  # fmt: skip
    outcome = _logs_plan(LogsFind(pattern="boom", since="10m", lines=1), calls)
    fact = outcome.steps[0].verify  # type: ignore[attr-defined]
    assert fact["found"] == 1 and fact["truncated"] is True
    tail = [
        ps,
        _docker("logs", "--timestamps", "--tail", "2", "svc-b-app-1",
                lines=("t1 a", "t2 b")),
    ]  # fmt: skip
    outcome = _logs_plan(LogsTail(entry="svc-b", service="app", lines=2), tail)
    assert outcome.steps[0].verify == {  # type: ignore[attr-defined]
        "entry": "svc-b",
        "service": "app",
        "count": 2,
        "lines": [{"time": "t1", "line": "a"}, {"time": "t2", "line": "b"}],
    }


# --- 7. the output of a verb -------------------------------------------------------


def test_probe_DM_309_verb_output_is_in_the_report(tmp_path: Path) -> None:
    """A verb of the product: its output whole is the fact of its step and a
    block of the report (at 9b771c6: "done", the output only in the run's
    log). The pair: a verb that prints nothing -- an empty output."""
    from test_verbs_project import _box, _exec

    cs = _box(tmp_path)
    count_argv = (
        "psql", "-U", "blank", "-d", "blank", "-tAc",
        "SELECT count(*) FROM app_settings",
    )  # fmt: skip
    said = FakeCall(
        _exec(cs, "postgres", *count_argv).argv,
        lines=((Stream.STDOUT, " 42"), (Stream.STDERR, "NOTICE: x")),
    )
    calls = [running_call(cs, "postgres", "c-pg"), said]
    with FakeRunner(*calls) as runner:
        code, out, _ = _cli(tmp_path, ["verb", "count-settings"], runner)
    assert code == 0
    verdict = _verdict(out)
    fact = verdict.steps[0].verify
    assert fact is not None and fact["output"] == [" 42", "NOTICE: x"]
    report = render_report(verdict, None, Secrets(()))
    assert "## Output of count-settings" in report and " 42" in report
    calls = [running_call(cs, "postgres", "c-pg"), _exec(cs, "postgres", *count_argv)]
    with FakeRunner(*calls) as runner:
        code, out, _ = _cli(tmp_path, ["verb", "count-settings"], runner)
    fact = _verdict(out).steps[0].verify
    assert fact is not None and fact["output"] == []


# --- 8. stop-run ---------------------------------------------------------------------


RUN = "2026-12-14T10:00:00Z-ab12"


@contextmanager
def _holding(root: Path) -> Iterator[int]:
    """A process that holds the box's lock, as a run does (``_held``), and
    the lock's file naming it -- its ``pid`` (DM-309)."""
    with _held(root) as pid:
        holder = LockHolder.model_validate(
            {
                "run_id": RUN,
                "verb": "deploy",
                "actor": {"type": "owner", "via": "local"},
                "since": datetime(2026, 12, 14, 10, tzinfo=UTC),
                "pid": pid,
            }
        )
        (root / LOCK).write_text(holder.model_dump_json())
        yield pid


def _ended(pid: int) -> bool:
    end = time.monotonic() + 10
    while time.monotonic() < end:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split()[2]
        except OSError:
            return True
        if state == "Z":
            return True
        time.sleep(0.02)
    return False


def _stop(fs_root: Path, run_id: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli(
        ["--json", "stop-run", run_id],
        root=fs_root / "opt" / "pridem",
        out=out,
        err=err,
        runner=FakeRunner(),
        fs_root=fs_root,
    )
    return code, out.getvalue(), err.getvalue()


def test_probe_DM_309_stop_run_signals_the_run_that_holds_the_box(
    fs_root: Path,
) -> None:
    """``stop-run <run_id>``: SIGTERM to the process the lock's file names --
    the run stops as at Ctrl-C (at 9b771c6: no such command; a run that hung
    held the box until the agent's day was over). The pair: another run's
    id, or no run at all -- refused, nothing signalled."""
    root = box_root(fs_root)
    with _holding(root) as pid:
        code, _, err = _stop(fs_root, "2026-12-14T10:00:00Z-ffff")
        assert code == 1 and "holds the box no more" in err
        assert Path(f"/proc/{pid}").exists()  # the pair: not signalled
        code, out, _ = _stop(fs_root, RUN)
        assert code == 0
        assert json.loads(out) == {"stopped": RUN, "pid": pid}
        assert _ended(pid)
    code, _, err = _stop(fs_root, RUN)
    assert code == 1 and "no run holds the box" in err


class _StopMachine(PridemInProcess):
    """The machine in process -- but ``stop-run``, which says what the
    machine says when it signalled a run: a real signal would stop the
    test's own process."""

    def run(self, argv, *, expect=(0,), timeout, cwd=None, env=None, on_line):  # type: ignore[no-untyped-def]
        if list(argv[1:3]) == ["--json", "stop-run"]:
            self.calls.append(tuple(argv))
            said = Stopped(stopped=argv[3], pid=4242).model_dump_json()
            on_line(Stream.STDOUT, said, False)
            return Result(tuple(argv), 0)
        return super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )


def test_the_agent_runs_stop_run_while_the_box_is_busy(fs_root: Path) -> None:
    """While a run holds the box the agent asks the queue still (its stop's
    loop): ``stop-run`` is run at once, without ``--command``, and the Panel
    hears it (``commands/<id>/stopped``); another command taken then goes to
    the queue's turn and no more is asked meanwhile (at 9b771c6: no command
    was asked while the box was busy). The pair: a ``stop-run`` the machine
    refuses -- no run holds the box -- is ``refused-before-run`` with its
    reason; a free box asks nothing in the stop's loop."""
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    said: list[str] = []
    machine = _StopMachine(fs_root)
    agent = _agent(fs_root, panel, machine, pauses, said)
    panel.queue += [
        {"verb": "stop-run", "args": {"run_id": RUN}},
        {"verb": "status", "args": {}},
    ]
    with _held(box_root(fs_root)):
        agent.watch()
        assert machine.calls == [("pridem", "--json", "stop-run", RUN)]
        assert panel.stopped == {"cmd-1": RUN} and panel.refusals == {}
        agent.watch()  # status: taken, handed over, not run
        assert len(machine.calls) == 1 and set(panel.given) == {"cmd-1", "cmd-2"}
        asked = len(panel.requests)
        agent.watch()  # one handed over: nothing asked
        assert len(panel.requests) == asked
    agent.watch()  # the box free: the stop's loop asks nothing
    assert len(panel.requests) == asked
    agent.turn()  # the queue's turn runs the command handed over
    assert machine.calls[-1][:4] == ("pridem", "--json", "--command", "cmd-2")
    assert len(panel.verdicts) == 1
    # the pair: the machine refuses -- no run holds the box
    plain = PridemInProcess(fs_root)
    other = _agent(fs_root, panel, plain, pauses, said, past_held=False)
    panel.queue.append({"verb": "stop-run", "args": {"run_id": RUN}})
    command = other.client.next_command()
    assert command is not None
    other.handle(command)
    assert panel.refusals == {"cmd-3": "refused-before-run"}
    assert panel.reasons["cmd-3"]["refused"] == "stop-no-run"
    assert plain.calls == [("pridem", "--json", "stop-run", RUN)]
    panel.assert_consumed()


def test_stop_run_is_the_one_verb_with_no_verdict_the_agent_takes() -> None:
    """``checked``: ``stop-run`` and its run id go on the command line; another
    verb with no verdict is still ``verb-unknown``; a run id of no form is
    ``args-refused``. Changed by DM-377 (the owner's word 23.12): ``key-look``
    is the other one, beside the run that holds the box as well."""
    from test_agent import NOW, _command

    from pridem.agent.command import checked

    found = checked(_command("stop-run", {"run_id": RUN}), NOW)
    assert not isinstance(found, str) and (found[0].name, found[1]) == (
        "stop-run",
        [RUN],
    )
    found = checked(_command("key-look", {"run_id": RUN}), NOW)
    assert not isinstance(found, str) and found[1] == [RUN]
    assert checked(_command("version", {}), NOW) == "verb-unknown"
    assert checked(_command("stop-run", {"run_id": "x"}), NOW) == "args-refused"
