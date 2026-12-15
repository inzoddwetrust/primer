"""Probes of DM-248, tier 1: a test server allows everything -- any ref (a
branch, a tag, a commit by its hex, a commit only a pull request reaches),
``rollback`` to any ref without measuring the database, no ``--confirm``, a
tried service out of the product's range; prod and preview as before. And the
debt of DM-247: a refusal's words keep its last five lines, in order.

The product's repository is a real bare repository reached by ``file://``
(``test_steps_sources``); the verbs run through the CLI on a box of the blank
or of ``history_support``, the plan the verb would run captured.
"""

import io
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from data_support import blank_box
from history_support import NEW, OLD, STACK, release_box, released
from passport_support import passport_example, section, write_passport
from plan_support import Journal, ListSink, ScriptedStep
from test_probe_DM_247 import _ls_remote
from test_steps_sources import (
    SERVICE,
    git,
    lock,
    product,
    remote,
    run,
)

from pridem.cli import run as cli
from pridem.events import PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner, Stream, SubprocessRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.passport import load_passport
from pridem.state import Box
from pridem.steps.base import StepFailed
from pridem.steps.sources import FetchRoot, source_steps
from pridem.verbs import deploy as deploy_verbs
from pridem.verbs.plans import Wanted
from pridem.verbs.run import Planned, Session
from pridem.verbs.state import _kind

# --- any ref ----------------------------------------------------------------------


def _product_repo(tmp: Path) -> dict[str, str]:
    """``aivis``: a first commit tagged ``v1.0.0``, a second on ``main``, a
    third a pull request alone reaches. Their hexes, by name."""
    remote(tmp, "aivis", {"primer.yaml": product(tmp, dependency=False)}, ("v1.0.0",))
    work = tmp / "work" / "aivis"
    first = git(work, "rev-parse", "HEAD")[0]
    (work / "README").write_text("second\n")
    git(work, "add", "README")
    git(work, "commit", "-q", "-m", "second")
    second = git(work, "rev-parse", "HEAD")[0]
    git(work, "push", "-q", str(tmp / "aivis.git"), "main")
    (work / "README").write_text("pull request\n")
    git(work, "commit", "-q", "-am", "a pull request")
    pull = git(work, "rev-parse", "HEAD")[0]
    git(work, "push", "-q", str(tmp / "aivis.git"), "HEAD:refs/pull/1/head")
    return {"first": first, "second": second, "pull": pull}


def _fetch(tmp: Path, ref: str) -> tuple[PlanOutcome, FetchRoot]:
    root = tmp / "box"
    _, steps = source_steps(
        root, stack="aivis", address=f"file://{tmp}/aivis.git", ref=ref, tag=None
    )
    [fetch] = [step for step in steps if isinstance(step, FetchRoot)]
    return run(root, steps), fetch


def test_probe_DM_248_test_takes_any_ref(tmp_path: Path) -> None:
    """A test box stands on a tag, a branch, a commit by its whole hex or its
    first seven, a commit only a pull request reaches (fetched by its hash);
    the passport takes each on ``test``. The pairs: a hex no commit has is
    ``missing-ref``; prod and preview take a release tag alone."""
    hexes = _product_repo(tmp_path)
    cases = [
        ("v1.0.0", "v1.0.0", True, False),
        ("main", hexes["second"], False, False),
        (hexes["first"], hexes["first"], False, True),
        (hexes["second"][:7], hexes["second"], False, True),
        (hexes["pull"], hexes["pull"], False, True),
    ]
    for ref, release, tag, pinned in cases:
        outcome, fetch = _fetch(tmp_path, ref)
        assert outcome.code is ExitCode.OK, (ref, outcome.steps)
        assert fetch.target is not None
        assert (fetch.target.tag, fetch.target.pinned) == (tag, pinned), ref
        assert fetch.target.release == release, ref
        assert (tmp_path / "box" / "opt" / "aivis" / "releases" / release).is_dir()
    outcome, _ = _fetch(tmp_path, "f" * 40)
    [record] = [r for r in outcome.steps if r.name == "fetch_root"]
    assert record.reason is not None and record.reason.code == "fetch_root:missing-ref"
    # the passport: any ref on test, a release tag on prod and preview
    for role, ref, refused in [
        ("test", "v1.0.0", None),
        ("test", hexes["first"], None),
        ("test", "a..b", "R4.ref-name"),
        ("prod", "main", "R4.ref-tag"),
        ("preview", hexes["first"], "R4.ref-tag"),
    ]:
        data = passport_example()
        section(data, "server")["role"] = role
        section(data, "product")["ref"] = ref
        if role == "preview":
            section(data, "server")["expires_at"] = datetime(2026, 12, 31, tzinfo=UTC)
        where = tmp_path / role / ref.replace(".", "_")
        where.mkdir(parents=True)
        file = write_passport(where, data)
        if refused is None:
            assert load_passport(file).product.ref == ref
            continue
        with pytest.raises(ContractError) as caught:
            load_passport(file)
        assert [p.code for p in caught.value.problems] == [refused]


def test_a_hex_more_than_one_commit_starts_is_refused_with_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two commits start with the same hex: ``ambiguous-commit``, both named."""
    _product_repo(tmp_path)
    _, fetch = _fetch(tmp_path, "main")  # the bare repository is there
    one, two = "abcdef1" + "0" * 33, "abcdef1" + "1" * 33

    def answered(ctx: object, *args: str, expect: tuple[int, ...] = (0,)):  # type: ignore[no-untyped-def]
        if args[0] == "rev-parse":
            return 0, [one, two]
        return 0, ["commit"]

    probe = FetchRoot(
        fetch.resolved,
        tmp_path / "box",
        stack="aivis",
        address=f"file://{tmp_path}/aivis.git",
        ref="abcdef1",
        tag=None,
    )
    monkeypatch.setattr(probe.checkout, "git", answered)
    with pytest.raises(StepFailed) as caught:
        probe._commit(object())  # type: ignore[arg-type]
    assert caught.value.reason.code.endswith("ambiguous-commit")
    assert caught.value.reason.params == {"ref": "abcdef1", "commits": [one, two]}


def test_the_heartbeat_says_what_the_ref_is() -> None:
    """A tag when the release is named by the ref, a commit when the release
    is the commit the hex starts, else a branch; prod and preview -- a tag."""
    sha = "abcdef1" + "2" * 33
    assert _kind("test", "v1.0.0", "v1.0.0") == "tag"
    assert _kind("test", "abcdef1", sha) == "commit"
    assert _kind("test", sha, sha) == "tag"  # named by the ref: one form
    assert _kind("test", "main", sha) == "branch"
    assert _kind("test", "deadbee", sha) == "branch"  # a hex that is not it
    assert _kind("prod", "v1.0.0", "v1.0.0") == "tag"


# --- rollback ---------------------------------------------------------------------


def _rollback(
    fs_root: Path, file: Path, argv: list[str], monkeypatch: pytest.MonkeyPatch
) -> tuple[int, str, list[Wanted]]:
    """``rollback`` through the CLI, the plan it would run captured."""
    wanted: list[Wanted] = []

    def plan(session: Session, root: Path, given: Wanted, preread: object) -> Planned:
        wanted.append(given)
        step = ScriptedStep("planned", 1, Journal(), needed=False)
        return Planned([StackSteps(STACK, [step], root=True)])

    monkeypatch.setattr(deploy_verbs, "deploy_plan", plan)
    out, err = io.StringIO(), io.StringIO()
    box = Box(fs_root / "opt" / "pridem")
    code = cli(
        ["rollback", *argv, "--passport", str(file)],
        root=box.root,
        out=out,
        err=err,
        runner=FakeRunner(),
        fs_root=fs_root,
    )
    return code, err.getvalue(), wanted


def test_probe_DM_248_rollback_on_test_goes_anywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On a test box ``rollback <ref>`` plans the deploy of that ref -- a
    commit back to the first of the history -- and ``rollback`` with none the
    previous release; neither measures the database (no ``rollback_check``).
    The pairs: on prod a ref is refused before the lock, and with none the
    previous release is measured, as before."""
    test = tmp_path / "test"
    file = release_box(test, "test", NEW, released(1, OLD), released(2, NEW))
    first = "1" * 40
    code, err, [wanted] = _rollback(test, file, [first], monkeypatch)
    assert code == 0, err
    assert (wanted.ref, wanted.rollback) == (first, False)
    code, err, [wanted] = _rollback(test, file, [], monkeypatch)
    assert code == 0, err
    assert (wanted.ref, wanted.rollback) == (OLD, False)
    # the pairs: prod
    prod = tmp_path / "prod"
    file = release_box(prod, "prod", NEW, released(1, OLD), released(2, NEW))
    code, err, planned = _rollback(prod, file, [first], monkeypatch)
    assert (code, planned) == (1, [])
    assert "a ref is a test box's" in err, err
    code, err, [wanted] = _rollback(prod, file, [], monkeypatch)
    assert (wanted.ref, wanted.rollback) == (OLD, True)


# --- no --confirm on test ------------------------------------------------------------


class _Refusing:
    """Every command refused: the plan runs and its verdict is written."""

    def run(self, argv, **kw):  # type: ignore[no-untyped-def]
        from pridem.runner import CommandNotStarted

        raise CommandNotStarted(tuple(argv), "refused by the test")


def _destroy(fs_root: Path, argv: list[str]) -> tuple[int, str, int]:
    out, err = io.StringIO(), io.StringIO()
    root = fs_root / "opt" / "pridem"
    code = cli(
        argv,
        root=root,
        out=out,
        err=err,
        runner=_Refusing(),
        fs_root=fs_root,
        ask=lambda question: None,
    )
    history = root / "history"
    return code, err.getvalue(), len(list(history.iterdir())) if history.exists() else 0


@pytest.mark.parametrize(
    "argv",
    [["destroy"], ["destroy", "--all"], ["db", "reset", "blank"]],
    ids=" ".join,
)
def test_probe_DM_248_test_asks_no_confirm(tmp_path: Path, argv: list[str]) -> None:
    """A verb that wipes data, on a test box without ``--confirm``: not
    refused -- it goes on to its plan and a verdict. Another server's name is
    still refused. The pair: on prod (``db reset`` is a test box's alone) the
    same line without the name is refused before the lock, no verdict."""
    test = tmp_path / "test"
    blank_box(test, role="test", name="box-1")
    code, err, verdicts = _destroy(test, argv)
    assert "confirm" not in err and verdicts == 1, err
    code, err, verdicts = _destroy(test, [*argv, "--confirm", "box-2"])
    assert code == 1 and "--confirm box-1" in err, err
    if argv[0] == "db":
        return
    prod = tmp_path / "prod"
    blank_box(prod, role="prod", name="box-1")
    code, err, verdicts = _destroy(prod, argv)
    assert (code, verdicts) == (1, 0) and "--confirm box-1" in err, err


# --- a tried service out of the range -------------------------------------------


def _tried(tmp: Path, role: str) -> PlanOutcome:
    bare = remote(tmp, "comms", {"primer.yaml": SERVICE}, tags=("v3.0.0",))
    head = git(bare, "rev-parse", "v3.0.0^{commit}")[0]
    work = tmp / "work" / "comms"
    git(work, "tag", "v4.0.0")  # out of the product's >=3.0,<4
    git(work, "push", "-q", "--tags", str(bare))
    remote(
        tmp,
        "aivis",
        {
            "primer.yaml": product(tmp, dependency=True),
            "primer.lock": lock(head, "3.0.0"),
        },
    )
    root = tmp / "box"
    _, steps = source_steps(
        root,
        stack="aivis",
        address=f"file://{tmp}/aivis.git",
        ref="main",
        tag=False,
        tries={"comms": "4.0.0"},
    )
    ticks = count()
    return Plan(
        [StackSteps("pridem-sources", steps, root=True)],
        mode="install",
        role=role,  # type: ignore[arg-type]
        runner=SubprocessRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 3, tzinfo=UTC),
    ).run()


def test_probe_DM_248_try_out_of_range_on_test(tmp_path: Path) -> None:
    """``--try comms=4.0.0`` out of the product's ``>=3.0,<4`` on a test box:
    it is taken, the fact says so. The pair: on prod ``--try`` is refused."""
    outcome = _tried(tmp_path / "test", "test")
    assert outcome.code is ExitCode.OK, outcome.steps
    by = {r.name: r for r in outcome.steps}
    assert by["check_lock"].verify["out_of_range"] == ["comms"]
    services = by["check_lock"].verify["services"]
    assert isinstance(services, list) and isinstance(services[0], dict)
    assert services[0]["tag"] == "v4.0.0"
    outcome = _tried(tmp_path / "prod", "prod")
    by = {r.name: r for r in outcome.steps}
    assert by["check_lock"].reason is not None
    assert by["check_lock"].reason.code == "check_lock:try-off-test"


# --- the debt of DM-247 ---------------------------------------------------------------


def test_a_refusal_keeps_its_last_five_lines_in_order(tmp_path: Path) -> None:
    """A refusal of seven lines: ``answer`` is its last five, in their order --
    never the first five (the mutation of the dispatcher, 02.12).

    Changed by DM-309 (the owner's word 14.12): no run waits for a key, so
    no ``key_attempt`` carries the answer -- the fact of ``key-check`` does."""
    from plan_support import ListSink
    from test_steps_keys import ADDRESS

    from pridem.plan import Plan, StackSteps
    from pridem.runner import FakeRunner
    from pridem.steps.keys import KeyCheck

    said = [f"line {i} of what the server said" for i in range(1, 8)]
    lines = tuple((Stream.STDERR, line) for line in said)
    ticks = count()
    with FakeRunner(_ls_remote(tmp_path, 128, lines)) as runner:
        outcome = Plan(
            [StackSteps("pridem-keys", [KeyCheck([ADDRESS], tmp_path)], root=True)],
            mode="command",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
        ).run()
    fact = outcome.steps[0].verify
    assert fact is not None
    assert fact["repos"] == [{"repo": ADDRESS, "access": False, "answer": said[-5:]}]
