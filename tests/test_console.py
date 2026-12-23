"""The console for a person (DM-107; the form of velo's old install).

Literal lines: a step by its title, its fact in one sentence (``said``),
commits short, the reason in the catalog's words; a live line on a terminal
only, its ticker ended with the step, on an interrupted step and on
``close``; colors only on a terminal and never under ``NO_COLOR``; the block
of a key to add; the closing; ``status`` and ``logs``. The JSON of the
events and the verdict is not this file's: its tests are unchanged.
"""

import io
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from data_support import blank_box
from history_support import deploy_verdict, sha
from pydantic import SecretStr
from test_probe_DM_54_recover import STATE_PARTS
from test_verbs_admin import LOGS, _out
from test_verbs_project import _box

from pridem.events import (
    INTERNAL_STACKS,
    Code,
    ConsoleSink,
    Json,
    KeyAttempt,
    KeyNeeded,
    RecipientNeeded,
    Secrets,
    StepFinished,
    StepRecord,
    StepStarted,
)
from pridem.report.catalog import ENGLISH
from pridem.report.render import closing, said_args
from pridem.report.schema import Verdict
from pridem.runner import FakeCall, FakeRunner, Stream
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    Verified,
    local_code,
)
from pridem.steps.keys import keys_page
from pridem.steps.passport import AGE_KEY

TEN = datetime(2026, 11, 16, 10, 0, 0)
SECRET = "s3cr3t-value-that-is-long-enough-0001"  # noqa: S105 -- a test value
CATALOG = {
    **ENGLISH,
    "@title.build": "Build images",
    "@title.preflight": "Check the server",
    "@said.build": "release {release}",
    "@said.preflight": "{os} with {token}",
}


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def _console(stream: io.StringIO, **extra: object) -> ConsoleSink:
    return ConsoleSink(
        stream,
        Secrets((SecretStr(SECRET),)),
        CATALOG,
        now=lambda: TEN,
        **extra,  # type: ignore[arg-type]
    )


def _started(stack: str, name: str) -> StepStarted:
    return StepStarted("main", stack, name, 1, datetime.now(UTC))


def _finished(
    stack: str, name: str, status: str = "ok", **more: object
) -> StepFinished:
    if status == "ok" and "verify" not in more:
        more["verify"] = {"x": 1}
    record = StepRecord(stack, name, 1, status, duration_s=72.0, **more)  # type: ignore[arg-type]
    return StepFinished("main", record)


def test_a_step_is_its_title_its_time_and_its_fact_in_one_sentence() -> None:
    """Off a terminal: a line when a step begins, its line when it ends --
    the title, the stack only for a product's, the time in the catalog's
    words, the fact by ``said`` with the commit short; a machine stack's step
    by its title alone; a failed step with its reason."""
    out = io.StringIO()
    console = _console(out)
    console.emit(_started("velo", "build"))
    console.emit(_finished("velo", "build", verify={"release": sha("a")}))
    console.emit(
        _finished("pridem-host", "preflight", "failed", reason=Code("interrupted"))
    )
    assert out.getvalue().splitlines() == [
        "[10:00:00] → velo · Build images…",
        f"[10:00:00] ✓ velo · Build images · 1m12s · release {sha('a')[:7]}",
        "[10:00:00] ✗ Check the server · 1m12s — interrupted",
    ]


def test_a_secret_in_a_said_sentence_is_cleaned() -> None:
    """``said`` puts a fact's values in a sentence: they are cleaned first, as
    the journal's (contract 2 rule 2). The pair: the other value is seen."""
    out = io.StringIO()
    _console(out).emit(
        _finished(
            "pridem-host", "preflight", verify={"os": "ubuntu 24.04", "token": SECRET}
        )
    )
    printed = out.getvalue()
    assert SECRET not in printed and "ubuntu 24.04 with [redacted]" in printed


def test_the_live_line_is_a_terminal_s_and_ends_with_its_step() -> None:
    """On a terminal the running step is redrawn by a ticker; the ticker ends
    with the step (ok, and interrupted), and ``close`` ends one left -- no
    redraw after."""
    for status, reason in (("ok", None), ("failed", Code("interrupted"))):
        out = Terminal()
        console = _console(out, tick_s=0.01)
        console.emit(_started("velo", "build"))
        time.sleep(0.05)
        assert "\r\x1b[2K" in out.getvalue() and "Build images" in out.getvalue()
        console.emit(_finished("velo", "build", status, reason=reason))
        assert console._ticker is None
        size = len(out.getvalue())
        time.sleep(0.05)
        assert len(out.getvalue()) == size  # nothing drawn after the step
    out = Terminal()
    console = _console(out, tick_s=0.01)
    console.emit(_started("velo", "build"))
    console.close()
    size = len(out.getvalue())
    time.sleep(0.05)
    assert len(out.getvalue()) == size


def test_off_a_terminal_there_is_no_redraw_and_no_color() -> None:
    out = io.StringIO()
    console = _console(out)
    console.emit(_started("velo", "build"))
    console.emit(_finished("velo", "build"))
    assert "\r" not in out.getvalue() and "\x1b[" not in out.getvalue()
    assert console._ticker is None


def test_colors_on_a_terminal_and_never_under_no_color() -> None:
    painted = Terminal()
    _console(painted, environ={}).emit(_finished("velo", "build"))
    assert "\x1b[32m✓\x1b[0m" in painted.getvalue()
    for environ in ({"NO_COLOR": "1"}, {"TERM": "dumb"}):
        plain = Terminal()
        _console(plain, environ=environ).emit(_finished("velo", "build"))
        assert "\x1b[3" not in plain.getvalue(), environ


def test_a_key_to_add_is_a_block_with_its_page_its_rights_and_what_next() -> None:
    """The key whole, where it goes, read-only in green words or write with its
    reason, and what to run once it is added.

    Changed by DM-309 (the owner's word 14.12): the box does not wait for the
    key -- the block says to run ``key-check``, then the deploy again.

    Changed by DM-377 (the owner's word 23.12): a run a person started waits
    for their press -- the block says where to press, with its run id; a run
    of a timer waits for none -- the deploy again. A look's answer is one
    line."""
    out = io.StringIO()
    _console(out).notice(
        KeyNeeded(
            repo="git@github.com:VELO2026-app/velo.git",
            key="ssh-ed25519 AAAA velo",
            page=keys_page("git@github.com:VELO2026-app/velo.git"),
            write=False,
            why=None,
        )
    )
    printed = out.getvalue()
    assert (
        "Deploy key — add this key to git@github.com:VELO2026-app/velo.git" in printed
    )
    assert "\nssh-ed25519 AAAA velo\n" in printed
    assert "Go to: https://github.com/VELO2026-app/velo/settings/keys" in printed
    assert "READ-ONLY is enough: do NOT tick 'Allow write access'." in printed
    assert "Added it? Run the deploy again." in printed
    assert "key-check" not in printed
    out = io.StringIO()
    _console(out).notice(KeyNeeded("x", "k", None, False, None, "R1"))
    assert "'Check the key'" in out.getvalue()
    assert "pridem key-look R1" in out.getvalue()
    assert "deploy again" not in out.getvalue()
    out = io.StringIO()
    _console(out).notice(KeyAttempt("x", 1, "refused", ("first", "denied")))
    _console(out).notice(KeyAttempt("x", 2, "access"))
    assert out.getvalue() == (
        "The key does not work yet: denied\nThe key works: going on.\n"
    )
    out = io.StringIO()
    _console(out).notice(
        KeyNeeded("x", "k", None, True, "the box pushes the generated types")
    )
    assert (
        "IMPORTANT: tick 'Allow write access' — the box pushes the generated types."
        in (out.getvalue())
    )
    assert "Go to:" not in out.getvalue()


def test_the_keys_page_of_a_github_address() -> None:
    for address in (
        "git@github.com:aivis-one/comms.git",
        "ssh://git@github.com/aivis-one/comms.git",
        "https://github.com/aivis-one/comms",
    ):
        assert keys_page(address) == "https://github.com/aivis-one/comms/settings/keys"
    assert keys_page("git@gitlab.com:o/r.git") is None


def test_the_closing_green_and_red() -> None:
    """Green: done in, the versions short with a spaced arrow; red: the failed
    step and its reason, the log and what to run next; arguments as typed."""
    green = deploy_verdict(1, result="green", head=sha("a")).model_copy(
        update={
            "composition_before": {"pridem": "0.1.0", "velo": sha("b")},
            "composition_after": {"pridem": "0.1.0", "velo": sha("c")},
        }
    )
    lines = closing(green, ENGLISH)
    assert lines[2].startswith("deploy main: done in ") and lines[2].endswith(".")
    assert f"Versions: velo {sha('b')[:7]} → {sha('c')[:7]}" in lines
    red = deploy_verdict(2, head=sha("a"))
    lines = closing(red, ENGLISH)
    assert lines[2].startswith("deploy main: failed in ")
    assert " at build — command failed" in lines[2]
    assert lines[-2:] == [
        f"Full log: /opt/pridem/{red.log_ref}",
        f"Next: pridem report {red.run_id}",
    ]
    assert said_args({"confirm": "velo-dev", "all": True, "dry_run": False}) == (
        "--confirm velo-dev --all"
    )


def test_status_says_each_stack_running_or_not() -> None:
    """``status``: after its verdict, the box's state -- each stack of the
    machine with its release, each entry with its services, running or not
    -- read outside the plan, the verdict's JSON as it was.

    Changed by DM-136: the state of the box (``pridem state``) replaces the
    lines of ``docker compose ls`` (DM-107), which named compose's projects,
    not the entries; the stack is found by the machine's mark, its services
    by ``config --services`` and their containers by docker's labels."""
    import tempfile

    from pridem.stacks.schema import load_primer_yaml
    from pridem.steps.compose import ComposeStack

    root = Path(tempfile.mkdtemp())
    blank_box(root)
    (root / "opt" / "blank" / ".pridem").write_text("blank\n")
    release = (root / "opt" / "blank" / "current").resolve()
    made = load_primer_yaml(release / "primer.yaml")
    services = ComposeStack(made, "blank", release, release.name, release.name, root)
    ps = ("docker", "ps", "-a", "-q", "--no-trunc", "--filter", "label=pridem.stack")
    df = ("docker", "system", "df", "--format", "json")
    app = {
        "Config": {
            "Labels": {"pridem.stack": "blank", "com.docker.compose.service": "app"}
        },
        "State": {"Status": "running", "Health": {"Status": "healthy"}},
    }
    calls = [
        FakeCall(ps, lines=((Stream.STDOUT, "c1"),)),
        FakeCall(
            ("docker", "inspect", "--", "c1"),
            lines=((Stream.STDOUT, json.dumps([app])),),
        ),
        FakeCall(
            tuple(services.argv("config", "--services")),
            lines=((Stream.STDOUT, "app"), (Stream.STDOUT, "frontend")),
        ),
        # Changed by DM-231 and DM-237: the full heartbeat measures the parts
        # of the machine and the database of each entry
        FakeCall(
            tuple(services.argv("config", "--format", "json")),
            lines=((Stream.STDOUT, '{"services": {"app": {}}}'),),
        ),
        FakeCall(df),
        *STATE_PARTS,
    ]
    with FakeRunner(*calls) as runner:
        code, out, _ = _out(root, ["status"], runner)
    assert code == 0
    assert f"blank · {release.name}" in out
    assert "  blank — app running (healthy), frontend absent" in out


def test_logs_merge_the_services_by_time_filter_and_tail_in_all(tmp_path: Path) -> None:
    """Three services' lines, out of order: the stamp is taken off before the
    filter by JSON fields, the lines are put in time order, ``--tail 2`` is
    two in all; a filter nothing matches says so."""
    cs = _box(tmp_path)
    lines = (
        (Stream.STDOUT, '2026-11-16T10:00:03.000000000Z {"level": "error", "n": 3}'),
        (Stream.STDOUT, '2026-11-16T10:00:01.000000000Z {"level": "error", "n": 1}'),
        (Stream.STDOUT, '2026-11-16T10:00:02.000000000Z {"level": "info", "n": 2}'),
        (Stream.STDOUT, '2026-11-16T10:00:04.000000000Z {"level": "error", "n": 4}'),
    )
    argv = tuple(cs.argv(*LOGS, "--tail", "2"))
    with FakeRunner(FakeCall(argv, lines=lines)) as runner:
        code, out, err = _out(
            tmp_path, ["logs", "blank", "level=error", "--tail", "2"], runner
        )
    assert code == 0, err
    assert [json.loads(line)["n"] for line in out.splitlines()] == [3, 4]
    with FakeRunner(FakeCall(tuple(cs.argv(*LOGS)), lines=lines)) as runner:
        _, out, err = _out(tmp_path, ["logs", "blank", "level=fatal"], runner)
    assert out == "" and "logs: no lines match level=fatal" in err


def _steps(base: type) -> list[type]:
    found: list[type] = []
    subs: list[type] = base.__subclasses__()
    for sub in subs:
        found.append(sub)
        found += _steps(sub)
    return found


def test_every_step_of_the_machine_has_a_title() -> None:
    import pridem.verbs  # noqa: F401 -- every verb: every step a plan has

    untitled = sorted(
        getattr(step, "name", step.__name__)
        for step in _steps(Step)
        if step.__module__.startswith("pridem.")
        and not getattr(step, "title", "")
        and isinstance(getattr(step, "name", None), str)
    )
    assert untitled == []
    assert "pridem-host" not in INTERNAL_STACKS  # machine stacks: by their prefix


def test_the_key_step_hands_the_console_its_block(tmp_path: Path) -> None:
    """The ceremony of a key (``deploy_key``): minted, not yet working -- the
    step tells the console the key whole, its page, read-only; the journal
    keeps its lines as before. The pair: a key that works tells the console
    nothing.

    Changed by DM-126: the key of the pair is one a run saw work steadily.
    Changed by DM-309 (the owner's word 14.12): no wait and no look after the
    block -- the run is red ``no-access`` at once; the key once added, the
    next run's one look finds it and says nothing."""
    from itertools import count

    from plan_support import ListSink
    from test_steps_keys import ADDRESS, PUBLIC, _KeygenRunner, keygen, lsremote

    from pridem.plan import Plan, StackSteps
    from pridem.steps.keys import DeployKey

    def plan(step: DeployKey, calls: list[FakeCall], got: list[object]) -> str:
        ticks = count()
        with _KeygenRunner(*calls) as runner:  # it writes the key files keygen would
            outcome = Plan(
                [StackSteps("pridem-sources", [step], root=True)],
                mode="install",
                role="test",
                runner=runner,
                sink=ListSink(),
                clock=lambda: float(next(ticks)),
                notice=got.append,
            ).run()
        return outcome.code.name

    got: list[object] = []
    assert plan(DeployKey(ADDRESS, tmp_path), [keygen(tmp_path)], got) == "FAILED"
    assert got == [
        KeyNeeded(
            repo=ADDRESS,
            key=PUBLIC.strip(),
            page=keys_page(ADDRESS),
            write=False,
            why=None,
        )
    ]
    again: list[object] = []
    assert (
        plan(
            DeployKey(ADDRESS, tmp_path),
            [lsremote(tmp_path, 0), lsremote(tmp_path, 0)],
            again,
        )
        == "OK"
    )
    assert again == []


def test_the_box_s_age_key_is_a_block_once_and_a_sentence_after(tmp_path: Path) -> None:
    """DM-107 FIX, changed by DM-241 on the dispatcher's word 30.11: the box's
    public age key goes to the Panel with the registration -- nobody adds it by
    hand, so minting it shows no block; every run says the key in the step's
    line (``said``)."""
    from itertools import count

    from plan_support import ListSink
    from test_steps_passport import Recording

    from pridem.plan import Plan, StackSteps
    from pridem.steps.passport import AgeKey

    root = tmp_path / "box"

    def once() -> tuple[list[object], str]:
        got: list[object] = []
        out = io.StringIO()
        ticks = count()
        plan = Plan(
            [StackSteps("pridem-identity", [AgeKey(root)], root=True)],
            mode="command",
            role="test",
            runner=Recording(),
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            notice=got.append,
        )
        console = ConsoleSink(out, Secrets(()), plan.catalog, now=lambda: TEN)
        outcome = plan.run()
        for record in outcome.steps:
            console.emit(StepFinished("main", record))
        return got, out.getvalue()

    got, printed = once()
    key = (root / AGE_KEY).read_text().split("public key: ")[1].split()[0]
    assert got == [] and f"public key {key}" in printed
    again, printed = once()
    assert again == [] and f"public key {key}" in printed


def test_the_recipient_block_says_where_the_key_goes() -> None:
    """Changed by DM-241: the block says the Panel gives the passport.
    Changed by DM-309 (the owner's word 14.12): no wait, no waiting line --
    the block says to run the deploy again."""
    out = io.StringIO()
    _console(out).notice(RecipientNeeded("age1abc"))
    printed = out.getvalue()
    assert "Passport of this box — the Panel gives it" in printed
    assert "\nage1abc\n" in printed
    assert "drop the server's passport into the Panel" in printed
    assert "Then run the deploy again: the box reads its passport." in printed
    assert "ops repository" not in printed
    assert "Waiting" not in printed


def test_a_box_not_a_recipient_is_a_block_and_red_at_once(tmp_path: Path) -> None:
    """DM-107 FIX, changed by DM-241: ``fetch_passport`` tells the console the
    box's key when the Panel's passport is not for it; the pair: a passport
    there tells nothing.

    Changed by DM-309 (the owner's word 14.12): no wait -- the block once, the
    run red ``fetch_passport:not-recipient`` at once."""
    from itertools import count

    from plan_support import ListSink
    from test_steps_passport import (
        PassportPanel,
        Recording,
        box_key,
        encrypt,
        mint,
        panel_steps,
        passport,
    )

    from pridem.plan import Plan, StackSteps

    def run(steps: list[object], got: list[object]) -> str | None:
        ticks = count()
        outcome = Plan(
            [StackSteps("pridem-passport", steps, root=True)],  # type: ignore[arg-type]
            mode="install",
            role="test",
            runner=Recording(),
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            notice=got.append,
        ).run()
        reason = outcome.steps[0].reason
        return None if reason is None else reason.code

    root = tmp_path / "box"
    public = box_key(root)
    owner = mint(tmp_path / "owner.key")
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), owner))
    _, steps = panel_steps(root, panel)
    got: list[object] = []
    assert run(list(steps), got) == "fetch_passport:not-recipient"
    assert got == [RecipientNeeded(key=public)]
    panel.put(encrypt(tmp_path, passport(), owner, public))
    _, steps = panel_steps(root, panel)
    again: list[object] = []
    assert run(list(steps), again) is None
    assert [n for n in again if isinstance(n, RecipientNeeded)] == []


class _Waits(Step):
    """A step that waits for the Panel's passport: the block, as
    ``fetch_passport`` gives it (DM-241)."""

    name = "wait_passport"
    title = "Wait for the passport"
    order = 3
    modes: frozenset[Mode] = frozenset({"install", "deploy"})
    codes: ClassVar[dict[str, str]] = {"wait": "wait for the passport"}

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(True, local_code("wait"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        ctx.notice(RecipientNeeded(key="age1pridemconsolekey"))

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"version": 1})


def _as_tier3_builds_it(root: Path, catalog: dict[str, str] | None = None) -> str:
    """A plan built as the scripts of tier 3 build it -- not through
    ``run.py``: a console with no catalog, no ``notice`` given (DM-107 FIX 2).
    Changed by DM-241: the step that shows the block is the wait for the
    Panel's passport (``_Waits``); the age key shows none."""
    from itertools import count

    from test_steps_passport import Recording

    from pridem.plan import Plan, StackSteps

    out = io.StringIO()
    ticks = count()
    console = (
        ConsoleSink(out, Secrets(()), now=lambda: TEN)
        if catalog is None
        else ConsoleSink(out, Secrets(()), catalog, now=lambda: TEN)
    )
    Plan(
        [StackSteps("passport", [_Waits()], root=True)],
        mode="install",
        role="test",
        runner=Recording(),
        sink=console,
        clock=lambda: float(next(ticks)),
    ).run()
    return out.getvalue()


def test_a_plan_built_as_tier_3_builds_it_attaches_its_console(tmp_path: Path) -> None:
    """F1 (DM-107 FIX 2): the plan connects its console itself -- its catalog
    (the title) and ``notice``: the block and the key, then the step's line."""
    first = _as_tier3_builds_it(tmp_path / "box")
    assert "Passport of this box — the Panel gives it" in first
    assert "\nage1pridemconsolekey\n" in first
    assert "[10:00:00] ✓ Wait for the passport · 1 s" in first


def test_a_catalog_given_to_the_console_is_kept(tmp_path: Path) -> None:
    """F3: the plan attaches its catalog only to a console given none."""
    printed = _as_tier3_builds_it(
        tmp_path / "box", {**ENGLISH, "@title.wait_passport": "MINE"}
    )
    assert "✓ MINE" in printed and "Wait for the passport ·" not in printed


def test_the_cli_s_console_is_attached_through_its_sinks(
    tmp_path: Path, monkeypatch: object
) -> None:
    """F4: through ``run.py`` -- the journal and the console in one sink --
    the console gets the plan's catalog and the block. Changed by DM-241: the block
    comes from the wait for the Panel's passport."""
    import pytest as _pytest
    from test_steps_passport import Recording

    from pridem.cli import run
    from pridem.plan import StackSteps
    from pridem.verbs import deploy as deploy_verbs
    from pridem.verbs.run import Planned

    assert isinstance(monkeypatch, _pytest.MonkeyPatch)
    blank_box(tmp_path)

    def make(*_: object) -> Planned:
        return Planned([StackSteps("pridem-passport", [_Waits()], root=True)])

    monkeypatch.setattr(deploy_verbs, "deploy_plan", make)
    out, err = io.StringIO(), io.StringIO()
    code = run(
        ["update"],
        root=tmp_path / "opt" / "pridem",
        out=out,
        err=err,
        runner=Recording(),
        fs_root=tmp_path,
    )
    assert code == 0, err.getvalue()
    assert "Passport of this box — the Panel gives it" in out.getvalue()
    assert "✓ Wait for the passport ·" in out.getvalue()
    assert "\nage1pridemconsolekey\n" in out.getvalue()


def _doctor(diff: list[Json]) -> Verdict:
    from report_support import example, load

    data = example()
    data.pop("junit", None)
    data.update({"verb": "doctor", "args": {}, "steps": []})
    data["exit_code"], data["result"] = (2, "incomplete") if diff else (0, "green")
    report = data["report"]
    assert isinstance(report, dict)
    report.update({"failures": [], "incomplete": [], "doctor_diff": diff})
    return load(data)


def test_an_empty_doctor_says_there_is_nothing_to_fix() -> None:
    """DM-112: a green ``doctor`` says in words the box is as its passport
    says; the pair: a ``doctor`` with work to do does not."""
    clean = closing(_doctor([]), ENGLISH)
    assert clean[2].startswith("doctor: done in ")
    assert clean[3] == "Nothing to fix: the box is as its passport says."
    entry: Json = {"stack": "sources", "name": "fetch_root", "code": "fetch_root:fetch"}
    work = closing(_doctor([entry]), ENGLISH)
    assert "Nothing to fix: the box is as its passport says." not in work


def test_the_certificate_steps_have_two_names() -> None:
    from pridem.steps.ssl import Ssl, TlsFiles

    assert (TlsFiles.title, Ssl.title) == (
        "Place the certificate files",
        "Issue the TLS certificate",
    )


IDLE = {
    **ENGLISH,
    "@title.types": "Generate the types",
    "@idle.types": "types",
    "@title.build": "Build images",
}


def test_a_step_with_nothing_to_do_says_so_by_its_fact() -> None:
    """DM-112: ``types`` with no types (its fact ``types: none``) -- one line,
    nothing to do. The pairs: ``types`` that did generate is its usual line;
    ``build`` with nothing new to build is no idle step -- its fact says what
    is in place; a failed step with ``idle`` is its failure, with the cause of
    DM-111.

    Changed by DM-124: the cause -- up to three lines -- is on rows of its own
    under the step's line."""
    out = io.StringIO()
    console = ConsoleSink(out, Secrets(()), IDLE, now=lambda: TEN)
    console.emit(_finished("aivis", "types", verify={"types": "none"}))
    console.emit(_finished("aivis", "types", verify={"types": "current", "path": "x"}))
    console.emit(_finished("aivis", "build", verify={"release": "main", "images": {}}))
    console.emit(
        StepStarted("main", "aivis", "types", 1, datetime.now(UTC)),
    )
    from pridem.events import LogLine

    console.emit(LogLine("main", "aivis", "types", Stream.STDERR, "error: no openapi"))
    console.emit(
        _finished(
            "aivis",
            "types",
            "failed",
            reason=Code("command-failed", {"argv": ["gen"], "exit_code": 1}),
        )
    )
    lines = out.getvalue().splitlines()
    assert lines[0] == "[10:00:00] – aivis · Generate the types · nothing to do"
    assert lines[1] == "[10:00:00] ✓ aivis · Generate the types · 1m12s"
    assert lines[2] == "[10:00:00] ✓ aivis · Build images · 1m12s"
    assert lines[-2].startswith("[10:00:00] ✗ aivis · Generate the types · 1m12s — ")
    assert lines[-1] == "           error: no openapi"
