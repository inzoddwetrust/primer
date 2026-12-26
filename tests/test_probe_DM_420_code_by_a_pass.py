"""The probes of DM-420, the first half: the code of the product, its packages
and its services by an hour's pass of the Panel (the owner's word 25.12).

git is the real one and GitHub is a server of the loopback that opens to a pass
alone (``closed_github.py``): what is held here is what the box has after and
what anybody could read meanwhile, not the form of a command. The names are
invented, and so is every pass.
"""

import io
import json
import os
import shutil
import signal
import sys
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

import pytest
import yaml
from closed_github import (
    ClosedGithub,
    CodePanel,
    ProcessArguments,
    holders_of,
    networked,
    refusal,
    register_box,
)
from compose_support import blank
from passport_support import (
    Data,
    passport_example,
    passport_problems,
    section,
    write_passport,
)
from plan_support import Journal, ListSink, ScriptedStep, red
from pydantic import SecretStr
from test_steps_sources import SERVICE, commit, git, lock, product, remote

import pridem
from pridem.cli import run as command_line
from pridem.contract import SCHEMA_DIR
from pridem.events import PlanOutcome, Secrets
from pridem.plan import Plan, StackSteps
from pridem.protocol import (
    MESSAGES,
    CodeToken,
    CodeTokenRequest,
    Heartbeat,
    Refusal,
    RegisterRequest,
)
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner, Stream, SubprocessRunner
from pridem.stacks.passport import Package, Passport, load_passport
from pridem.state import Box
from pridem.steps import code_pass
from pridem.steps.base import Mode, Step, StepContext, StepFailed
from pridem.steps.code_access import CodeAccess, CodeAhead, DropReadKeys
from pridem.steps.code_pass import FRESH, TRIES, CodePasses, on_github
from pridem.steps.declared import Declared
from pridem.steps.git import KEYS, git_env, repo
from pridem.steps.identity import Cause
from pridem.steps.keys import DeployKey, KeyCheck, look_access, write_ssh_config
from pridem.steps.passport import Fetched
from pridem.steps.sources import (
    Checkout,
    FetchRoot,
    Resolved,
    Target,
    have_commit,
    remote_target,
    source_steps,
)
from pridem.verbs import run as run_verbs
from pridem.verbs.plans import Source, Wanted, deploy_plan
from pridem.verbs.run import Planned, Session

ROOT_REPO = "git@github.com:Acc-One/aivis.git"
SERVICE_REPO = "git@github.com:acc-two/comms.git"
PACKAGE_REPO = "ssh://git@ssh.github.com:443/acc-three/skin.git"
"""Three accounts, and each form of an address GitHub has."""
NAMES = ("acc-one/aivis", "acc-two/comms", "acc-three/skin")


@dataclass
class World:
    """A box, its Panel and a closed GitHub with three repositories."""

    tmp: Path
    root: Path
    github: ClosedGithub
    panel: CodePanel
    secrets: Secrets
    domains: list[str]
    minutes: float = 0
    """How far the box's clock went on."""

    @property
    def passes(self) -> CodePasses:
        return CodePasses(
            self.root / "opt" / "pridem",
            owner=os.geteuid(),
            requests=lambda: self.panel,
            now=lambda: datetime.now(UTC) + timedelta(minutes=self.minutes),
            secrets=self.secrets,
            domains=lambda: self.domains,
        )

    def published(self, name: str, repo: str) -> None:
        """The bare repository ``<name>.git`` of the fixtures, on GitHub."""
        where = self.github.repos / f"{repo}.git"
        where.parent.mkdir(exist_ok=True)
        if not where.exists():
            where.symlink_to(self.tmp / f"{name}.git")


def _product(tmp: Path) -> str:
    data = yaml.safe_load(product(tmp, dependency=True, packages=True))
    data["dependencies"]["comms"]["repo"] = SERVICE_REPO
    return yaml.safe_dump(data, sort_keys=False)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    github = ClosedGithub(tmp_path)
    monkeypatch.setattr(code_pass, "git_env", networked(git_env, github))
    monkeypatch.setattr(code_pass, "PAUSE_S", 0.0)
    root = tmp_path / "box"
    public = register_box(root / "opt" / "pridem")
    made = World(
        tmp_path, root, github, CodePanel(github, public), Secrets(()), ["app.x.org"]
    )
    bare = remote(tmp_path, "comms", {"primer.yaml": SERVICE}, tags=("v3.0.0",))
    head = git(bare, "rev-parse", "v3.0.0^{commit}")[0]
    files = {"primer.yaml": _product(tmp_path), "primer.lock": lock(head)}
    remote(tmp_path, "aivis", files, tags=("v1.0.0",))
    manifest = "schema: 1\ncontract: '1.4'\n"
    remote(tmp_path, "skin", {"primer-package.yaml": manifest}, tags=("v1.2.0",))
    for name, where in zip(("aivis", "comms", "skin"), NAMES, strict=True):
        made.published(name, where)
    yield made
    github.go.set()
    github.server.shutdown()


def _packages() -> dict[str, Package]:
    given = {"repo": PACKAGE_REPO, "version": "1.2.0"}
    return {"skin": Package.model_validate(given)}


def _sources(
    world: World, *, ref: str = "main", on_disk: bool = False, access: bool = True
) -> list[Step]:
    """The steps of ``sources`` and ``dependencies`` as ``deploy_plan`` puts
    them, in one stack."""
    _, steps = source_steps(
        world.root,
        stack="aivis",
        address=ROOT_REPO,
        ref=ref,
        tag=ref.startswith("v"),
        packages=_packages(),
        on_disk=on_disk,
    )
    reach = CodeAccess([ROOT_REPO, PACKAGE_REPO, SERVICE_REPO], world.root)
    return [reach, *steps] if access else list(steps)


def _run(
    world: World,
    steps: Sequence[Step],
    *,
    mode: Mode = "install",
    by_pass: bool = True,
    runner: SubprocessRunner | FakeRunner | None = None,
    passes: CodePasses | None = None,
) -> tuple[PlanOutcome, ListSink]:
    ticks, sink = count(), ListSink()
    held = passes or world.passes
    outcome = Plan(
        [StackSteps("pridem-sources", steps, root=True)],
        mode=mode,
        role="test",
        runner=runner or SubprocessRunner(),
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 25, tzinfo=UTC),
        code=lambda: held if by_pass else None,
    ).run()
    return outcome, sink


def _reason(outcome: PlanOutcome) -> str:
    failed = [step for step in outcome.steps if step.status == "failed"]
    assert len(failed) == 1, outcome.steps
    assert failed[0].reason is not None
    return failed[0].reason.code.rsplit(":", 1)[-1]


# --- 1: the protocol ------------------------------------------------------------------


def test_probe_DM_420_messages_of_today_are_the_same_bytes() -> None:
    """The two messages of a pass are in the contract; the token is a secret
    but on the wire; the codes of ``Refusal`` grew by three. What was there is
    there, byte for byte, as ``v0.1.37`` wrote it."""
    assert {CodeTokenRequest, CodeToken} <= set(MESSAGES)
    given = {
        "repo": "acc/one",
        "token": "ghs_invented_value_01",
        "expires_at": "2026-12-25T11:00:00Z",
    }
    token = CodeToken.model_validate(given)
    assert json.loads(token.model_dump_json()) == given
    assert "ghs_invented" not in repr(token) + str(token.model_dump())
    with pytest.raises(ValueError, match="expires_at") as failed:
        CodeToken.model_validate_json(json.dumps({**given, "expires_at": "soon"}))
    assert "ghs_invented" not in str(failed.value)
    assert "soon" not in str(failed.value)  # no input of this model in an error
    for repo_name in ("one", "acc/one/two", "acc/", "https://github.com/acc/one"):
        with pytest.raises(ValueError, match="repo"):
            CodeTokenRequest(repo=repo_name)
    beat = Heartbeat(
        measured_at="2026-12-25T10:00:00Z",
        machine_version="0.1.37",
        lock_open_by=[],
        journals_without_verdict=[],
    )
    assert beat.model_dump_json() == (
        '{"measured_at":"2026-12-25T10:00:00Z","machine_version":"0.1.37",'
        '"lock_open_by":[],"journals_without_verdict":[]}'
    )
    register = RegisterRequest(
        token=SecretStr("t" * 16),
        machine_version="0.1.37",
        box_key_public="AAAA",
        age_key_public=f"age1{'q' * 58}",
    )
    assert register.model_dump_json() == (
        f'{{"token":"{"t" * 16}","machine_version":"0.1.37",'
        f'"box_key_public":"AAAA","age_key_public":"age1{"q" * 58}"}}'
    )
    assert Refusal(code="passport-none").model_dump_json() == '{"code":"passport-none"}'
    schema = json.loads((SCHEMA_DIR / "agent-protocol.v1.json").read_text())["$defs"]
    codes = schema["Refusal"]["properties"]["code"]["enum"]
    assert codes[-4:] == [
        "passport-none",
        "code-repo-foreign",
        "code-app-absent",
        "code-github-down",
    ]
    assert {"CodeTokenRequest", "CodeToken"} <= set(schema)


# --- 2: the passport ------------------------------------------------------------------


def test_probe_DM_420_the_passport_takes_both_modes(tmp_path: Path) -> None:
    """``github-app`` beside ``deploy-keys``; any other word is refused as it
    was, and the schema says both."""
    for mode in ("deploy-keys", "github-app"):
        data = passport_example()
        section(data, "access")["mode"] = mode
        found = load_passport(write_passport(tmp_path, data))
        assert found.access.mode == mode
    data = passport_example()
    section(data, "access")["mode"] = "token"
    assert passport_problems(tmp_path, data)
    schema = json.loads((SCHEMA_DIR / "passport.v1.json").read_text())
    mode_schema = schema["$defs"]["Access"]["properties"]["mode"]
    assert mode_schema["enum"] == ["deploy-keys", "github-app"]


# --- 3: install and update ------------------------------------------------------------


def _ladder(
    root: Path, verb: str, mode: str, *, from_disk: bool = False
) -> dict[str, list[str]]:
    """The names of the steps of ``deploy_plan``, by stack, every deferred one
    made: the blank with a service and a package."""
    root.mkdir(parents=True, exist_ok=True)
    data = passport_example()
    section(data, "access")["mode"] = mode
    section(data, "product")["repo"] = "git@github.com:acc-one/blank.git"
    data["packages"] = {"skin": {"repo": PACKAGE_REPO, "version": "1.2.0"}}
    data["edition"] = "core"
    file = write_passport(root, data)
    wanted = Wanted(
        mode="deploy" if verb in ("update", "rollback") else verb,
        source=Source(file=file),
        from_disk=from_disk,
    )
    box = Box(root / "opt" / "pridem")
    session = Session(box, "2026-12-25T10:00:00Z-a3f9", Fetched(), Secrets(()))
    planned = deploy_plan(session, root, wanted, None)
    assert planned.fetched is not None
    planned.fetched.passport = load_passport(file)
    made: dict[str, list[str]] = {}
    for stack in planned.stacks:
        built = [stack] if isinstance(stack, StackSteps) else stack.build() or []
        for part in built:
            made[part.name] = [type(step).__name__ for step in part.steps]
            for step in part.steps:
                if isinstance(step, FetchRoot):
                    step.target = Target("main", False, "a" * 40)
                    step.resolved.product = blank()
                    step.resolved.releases[step.stack] = root / "release"
    return made


@pytest.mark.parametrize("verb", ["install", "update", "reinstall"])
def test_probe_DM_420_closed_repositories_without_a_key(
    world: World, verb: str
) -> None:
    """The product, a service and a package of three accounts, all closed: by a
    pass each, once a repository; no key made, nobody waited for, ``origin``
    with no pass in it. ``declared`` and ``key-check`` go the same way. The
    ladder of each verb has no step that makes a key to read. The pair: the
    same repositories do not open without a pass, and under ``deploy-keys`` the
    keys are in the ladder."""
    outcome, sink = _run(world, _sources(world))
    assert outcome.code is ExitCode.OK, (outcome.steps, sink.lines())
    assert sorted(world.panel.asked) == sorted(
        ["Acc-One/aivis", "acc-two/comms", "acc-three/skin"]
    )
    opt = world.root / "opt"
    assert (opt / "aivis" / "releases" / "skin@1.2.0").is_dir()
    assert (opt / "comms" / "releases" / "v3.0.0" / "primer.yaml").is_file()
    for bare, url in (
        (opt / "aivis" / "git", "https://github.com/Acc-One/aivis.git"),
        (opt / "comms" / "git", "https://github.com/acc-two/comms.git"),
    ):
        assert git(bare, "remote", "get-url", "origin") == [url]
    assert not (world.root / KEYS).exists()

    passport = load_passport(write_passport(world.tmp, _by_pass_passport()))
    for step in (
        Declared(fetched=Fetched(passport=passport), ref="v1.0.0", root=world.root),
        KeyCheck([ROOT_REPO, SERVICE_REPO], world.root),
    ):
        asked, sink = _run(world, [step], mode="command")
        assert asked.code is ExitCode.OK, (asked.steps, sink.lines())
    assert not (world.root / KEYS).exists()

    made = _ladder(world.tmp / "by-pass", verb, "github-app")
    steps = [name for names in made.values() for name in names]
    assert "DeployKey" not in steps
    assert made["pridem-sources"][0] == "CodeAccess"
    assert made["pridem-dependencies"][0] == "CodeAccess"
    by_keys = _ladder(world.tmp / "by-keys", verb, "deploy-keys")
    steps = [name for names in by_keys.values() for name in names]
    assert steps.count("DeployKey") >= 2
    assert not {"CodeAccess", "CodeAhead", "DropReadKeys"} & set(steps)

    world.panel.always = refusal("code-app-absent")
    closed, _ = _run(world, _sources(world))
    assert _reason(closed) == "code-app-absent"


def _by_pass_passport() -> Data:
    data = passport_example()
    section(data, "access")["mode"] = "github-app"
    section(data, "product")["repo"] = ROOT_REPO
    data["edition"] = "core"
    data["packages"] = {}
    return data


# --- 4: the pass is seen nowhere ------------------------------------------------------

KILLED = """
import os, sys
from datetime import UTC, datetime
from pathlib import Path

sys.path[:0] = [os.environ["TESTS"]]
from closed_github import networked
from pridem.events import Secrets
from pridem.interrupt import Interrupt
from pridem.protocol import CodeToken
from pridem.runner import SubprocessRunner
from pridem.steps import code_pass
from pridem.steps.base import StepContext
from pridem.steps.git import git_env, repo
from pridem.steps.identity import Answer
from pridem.steps.sources import Checkout


class Network:
    proxy = os.environ["PROXY"]
    cert = os.environ["CERT"]


class Panel:
    def request(self, method, url, body, headers, timeout):
        given = {"repo": "Acc-One/aivis", "token": os.environ["GIVEN"],
                 "expires_at": "2099-01-01T00:00:00Z"}
        said = CodeToken.model_validate(given).model_dump_json()
        return Answer(200, said.encode())


root = Path(os.environ["BOX"])
code_pass.git_env = networked(git_env, Network)
passes = code_pass.CodePasses(
    root / "opt/pridem", owner=os.geteuid(), requests=Panel,
    now=lambda: datetime.now(UTC), secrets=Secrets(()), domains=list,
)
ctx = StepContext(
    SubprocessRunner(), "deploy", "test", "x", lambda *_: None, Interrupt(), code=passes
)
Path(os.environ["PID"]).write_text(str(os.getpid()))
Checkout(root, "aivis", repo("git@github.com:Acc-One/aivis.git")).fetch(ctx)
"""


def _declared(world: World, monkeypatch: pytest.MonkeyPatch) -> tuple[int, str]:
    """``pridem declared v1.0.0`` by the command line on the box, its passport
    by passes: a whole run, with its journal and its verdict on the disk."""
    monkeypatch.setattr(run_verbs, "code_requests", lambda: world.panel)
    copy = write_passport(world.tmp, _by_pass_passport())
    shutil.copy(copy, world.root / "opt" / "pridem" / "passport.yaml")
    out, err = io.StringIO(), io.StringIO()
    code = command_line(
        ["--json", "declared", "v1.0.0"],
        root=world.root / "opt" / "pridem",
        fs_root=world.root,
        runner=SubprocessRunner(),
        out=out,
        err=err,
    )
    return code, out.getvalue() + err.getvalue()


def test_probe_DM_420_the_pass_is_seen_nowhere(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A green run, a red one and one killed in the middle of ``fetch``: the
    value is in no argument of any process, no line, no fact, no reason, no
    file of the box -- ``.git/config`` among them; the run's ``Secrets`` clean
    it out of any text. The pairs: git was seen going to GitHub, the passes
    were used, a file with the value is found by the same search."""
    arguments = ProcessArguments()
    with arguments.watched():
        green, said = _run(world, _sources(world))
        red, told = _run(world, _sources(world, ref="absent"))
        text = repr((green, red, said.lines(), told.lines(), said.events, told.events))
        assert (green.code, red.code) == (ExitCode.OK, ExitCode.FAILED)
        assert _reason(red) == "missing-ref"

        mine = list(world.panel.given)
        asked = len(world.panel.asked)
        code, printed = _declared(world, monkeypatch)
        assert code == 0, printed
        assert len(world.panel.asked) == asked + 2  # the product, its service
        text += printed
        home = world.root / "opt" / "pridem"
        assert list((home / "journal").glob("*.jsonl"))
        assert list((home / "history").glob("*.json"))

        killed = world.github.give("Acc-One/aivis")
        box, pid = world.tmp / "killed", world.tmp / "pid"
        register_box(box / "opt" / "pridem")
        script = world.tmp / "killed.py"
        script.write_text(KILLED)
        env = {
            "PATH": os.environ["PATH"],
            "PYTHONPATH": str(Path(pridem.__file__).parent.parent),
            "TESTS": str(Path(__file__).parent),
            "PROXY": world.github.proxy,
            "CERT": str(world.github.cert),
            "GIVEN": killed,
            "BOX": str(box),
            "PID": str(pid),
        }
        world.github.holds.set()
        thread = threading.Thread(
            target=lambda: SubprocessRunner().run(
                ["sh", "-c", '"$1" "$2"; exit 0', "sh", sys.executable, str(script)],
                env=env,
                timeout=300,
                on_line=lambda stream, line, cut: None,
            )
        )
        thread.start()
        assert world.github.held.wait(180), "the fetch never came to the pack"
        os.kill(int(pid.read_text()), signal.SIGKILL)
        assert holders_of(killed, box) == []
        world.github.go.set()
        thread.join(120)
    used = {token for _, token, opened in world.github.asked if opened}
    assert killed in used and len(used) >= 4
    seen = "\n".join(arguments.seen)
    assert "remote-https" in seen and "https://github.com/Acc-One/aivis.git" in seen
    for token in used:
        assert token not in seen
        assert token not in text
    for token in mine:  # the passes of the runs of these secrets
        assert token not in world.secrets.text(f"password={token}")
    assert holders_of("ghs_", world.root, box) == []
    assert code_pass.pass_env(SecretStr("ghs_invented")) == {
        "PRIDEM_CODE_PASS": "ghs_invented",
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "credential.https://github.com.helper",
        "GIT_CONFIG_VALUE_0": '!f() { test "$1" = get && printf '
        "'username=x-access-token\\npassword=%s\\n' \"$PRIDEM_CODE_PASS\"; }; f",
        "GIT_CONFIG_KEY_1": "gc.autoDetach",
        "GIT_CONFIG_VALUE_1": "false",
    }  # to github.com alone, and no git goes on with it in the background
    config = (world.root / "opt" / "aivis" / "git" / "config").read_text()
    assert "https://github.com/Acc-One/aivis.git" in config
    (box / "planted").write_text(killed)
    assert holders_of(killed, box) == [str(box / "planted")]


# --- 5: an hour is over ---------------------------------------------------------------


def _context(world: World, passes: CodePasses) -> StepContext:
    return StepContext(
        SubprocessRunner(), "deploy", "test", "x", lambda *_: None, code=passes
    )


def test_probe_DM_420_an_expired_pass_is_asked_anew(world: World) -> None:
    """A pass serves every command of its repository while it is fresh; with
    less than ten minutes left a new one is asked before the command; one that
    ends between the refs and the pack -- the command once more by a new one,
    and the run goes on. A fetch of a commit by its hash too: a pass over is
    never read as "no such commit". A pass refused twice is red, asked for
    twice and no more."""
    passes = world.passes
    ctx = _context(world, passes)
    checkout = Checkout(world.root, "aivis", repo(ROOT_REPO))
    checkout.fetch(ctx)
    checkout.fetch(ctx)
    assert len(world.panel.asked) == 1
    world.minutes = 60 - FRESH.total_seconds() / 60 + 1
    checkout.fetch(ctx)
    assert len(world.panel.asked) == 2
    assert world.panel.given[0] != world.panel.given[1]
    world.minutes = 0

    world.panel.asked.clear()
    world.github.ends = 1
    outcome, sink = _run(world, _sources(world))
    assert outcome.code is ExitCode.OK, (outcome.steps, sink.lines())
    assert len(world.panel.asked) == len(NAMES) + 1
    assert world.github.ends == 0

    head = commit(world.tmp, "aivis", {"primer.lock": "schema: 1\n"})
    bare = world.tmp / "aivis.git"
    git(bare, "update-ref", "refs/pull/1/head", head)
    git(bare, "update-ref", "refs/heads/main", f"{head}^")
    world.github.ends = 1
    assert have_commit(ctx, checkout, head)
    assert world.github.ends == 0
    assert not have_commit(ctx, checkout, "f" * 40)

    commit(world.tmp, "aivis", {"primer.lock": "schema: 2\n"})
    world.panel.asked.clear()
    world.github.ends = 9
    with pytest.raises(StepFailed) as failed:
        checkout.fetch(_context(world, world.passes))
    assert failed.value.reason.code == "code-pass-refused"
    assert world.panel.asked == ["Acc-One/aivis"] * 2


# --- 6: a refusal ---------------------------------------------------------------------

REFUSALS: list[tuple[str, str, int]] = [
    ("code-repo-foreign", "code-repo-foreign", 1),
    ("code-app-absent", "code-app-absent", 1),
    ("code-github-down", "code-github-down", 1),
    ("a refusal of status 502", "code-github-down", 1),
    ("clock-skew", "code-panel-refused", 1),
    ("answer 422", "code-panel-refused", 1),
    ("answer 404", "code-panel-old", 1),
    ("answer 405", "code-panel-old", 1),
    ("answer 503", "code-panel-down", TRIES),
    ("timed-out", "code-panel-unreachable", TRIES),
    ("another repository", "code-panel-refused", 1),
]
"""What the Panel does, the code of the step, how often it is asked."""


def _said(world: World, what: str) -> tuple[int, bytes] | Cause:
    if what == "timed-out":
        return "timed-out"
    if what == "a refusal of status 502":
        return refusal("code-github-down", 502)
    if what.startswith("answer "):
        return int(what.removeprefix("answer ")), b'{"detail":"Not Found"}'
    if what == "another repository":
        other = CodeToken.model_validate(
            {
                "repo": "acc-two/comms",
                "token": world.github.give("acc-two/comms"),
                "expires_at": "2099-01-01T00:00:00Z",
            }
        )
        return 200, other.model_dump_json().encode()
    return refusal(what, 404)


@pytest.mark.parametrize(("what", "code", "times"), REFUSALS)
def test_probe_DM_420_each_refusal_before_anything_stops(
    world: World, what: str, code: str, times: int
) -> None:
    """Each thing the Panel can do but give a pass: its own code, before a
    single command of git and before the step that would stop anything; eleven
    answers are told apart. A Panel that answers late is asked again. The
    ladder has the passes before the first entry, and ``reinstall`` -- before
    ``destroy``. The pair: the same steps go on once the Panel gives one."""
    stop = ScriptedStep("stop", 9, journal := Journal())
    world.panel.always = _said(world, what)
    outcome, _ = _run(world, [*_sources(world), stop], runner=FakeRunner())
    assert _reason(outcome) == code
    assert outcome.steps[0].name == "code_access"
    assert outcome.steps[0].status == "failed"
    assert len(world.panel.asked) == times
    assert journal == []
    assert not (world.root / "opt" / "aivis").exists()

    world.panel.always = None
    if times > 1:  # late once, then there
        world.panel.says = [_said(world, what)]
    outcome, _ = _run(world, [*_sources(world), stop])
    assert outcome.code is ExitCode.OK, outcome.steps
    assert journal != []

    for verb in ("update", "reinstall"):
        order = list(_ladder(world.tmp / verb, verb, "github-app"))
        first = order.index("pridem-destroy" if verb == "reinstall" else "blank")
        before = order[:first]
        if verb == "reinstall":
            assert before[-1] == "pridem-code"
        else:
            assert {"pridem-sources", "pridem-dependencies"} <= set(before)


def test_probe_DM_420_who_is_given_no_pass_at_all(world: World) -> None:
    """No Panel to ask -- the box is in none; the Panel's own server, by the
    host of the Panel among the domains of its passport: refused with no
    request and no command. The machine's own repository is given to it."""
    world.domains = ["app.x.org", "PANEL.example.org"]
    outcome, _ = _run(world, _sources(world), runner=FakeRunner())
    assert _reason(outcome) == "code-own-panel"
    assert world.panel.asked == []
    passes = world.passes
    token = passes.pass_to(_context(world, passes), "acc-four/machine")
    assert token.get_secret_value() == world.panel.given[0]
    (world.root / "opt" / "pridem" / "agent" / "registration.json").unlink()
    outcome, _ = _run(world, _sources(world), runner=FakeRunner())
    assert _reason(outcome) == "code-no-panel"
    assert len(world.panel.asked) == 1


def test_probe_DM_420_reinstall_knows_the_target_before_it_removes(
    world: World,
) -> None:
    """``code_ahead`` reads ``primer.yaml`` of the target and reaches the
    services it names, a commit the bare repository does not have yet fetched
    by the pass first: one the Panel refuses is said while the product stands.
    Nothing is checked out. The pair: with every pass given it goes on. No bare
    repository -- the step is in nobody's way: the product and the packages
    looked at, nothing made, the install reads the rest."""
    read = FetchRoot(
        Resolved(), world.root, stack="aivis", address=ROOT_REPO, ref="main", tag=False
    )
    own = [ROOT_REPO, PACKAGE_REPO]
    step = CodeAhead(read, own, lambda made: list(made.dependencies), world.root)
    world.panel.foreign = {"acc-two/comms"}
    outcome, _ = _run(world, [step], mode="reinstall")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {"ref": "main", "repos": own}
    assert not (world.root / "opt" / "aivis").exists()

    data = yaml.safe_load(_product(world.tmp))
    files = {"primer.yaml": yaml.safe_dump({**data, "dependencies": {}})}
    before = git(world.tmp / "aivis.git", "rev-parse", "main")[0]
    commit(world.tmp, "aivis", files)
    checkout = Checkout(world.root, "aivis", repo(ROOT_REPO))
    checkout.fetch(_context(world, world.passes))  # the box: a product alone
    target = commit(world.tmp, "aivis", {"primer.yaml": _product(world.tmp)})
    assert before != target
    outcome, _ = _run(world, [step], mode="reinstall")
    assert _reason(outcome) == "code-repo-foreign"
    assert git(checkout.bare, "rev-parse", "main") == [target]
    assert outcome.steps[0].reason is not None
    assert outcome.steps[0].reason.params["repo"] == "acc-two/comms"
    assert not (world.root / "opt" / "aivis" / "releases").exists()
    world.panel.foreign = set()
    outcome, _ = _run(world, [step], mode="reinstall")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {
        "ref": "main",
        "repos": [ROOT_REPO, PACKAGE_REPO, SERVICE_REPO],
    }


def test_probe_DM_420_a_rollback_asks_nobody(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Panel and GitHub away: the release on the disk and what it stands on
    are taken from the disk, no request made; a release taken off is asked for
    as ever. The pair: the same target without the word of ``rollback``."""
    for ref in ("v1.0.0", "main"):
        assert _run(world, _sources(world, ref=ref))[0].code is ExitCode.OK
    release = git(world.root / "opt" / "aivis" / "git", "rev-parse", "main")[0]
    world.panel.asked.clear()
    world.github.asked.clear()
    world.panel.always, world.github.away = "refused", True
    for ref in ("v1.0.0", release):
        steps = _sources(world, ref=ref, on_disk=True, access=False)
        outcome, _ = _run(world, steps, mode="deploy")
        assert outcome.code is ExitCode.OK, outcome.steps
    assert (world.panel.asked, world.github.asked) == ([], [])
    (world.root / "opt" / "aivis" / "releases" / "v1.0.0" / "primer.yaml").unlink()
    steps = _sources(world, ref="v1.0.0", on_disk=True, access=False)
    outcome, _ = _run(world, steps, mode="deploy")  # drifted: put back from git
    assert outcome.code is ExitCode.OK, outcome.steps
    assert world.panel.asked == []

    steps = _sources(world, ref="v1.0.0", access=False)
    assert _reason(_run(world, steps)[0]) == "code-panel-unreachable"
    shutil.rmtree(world.root / "opt" / "comms" / "releases" / "v3.0.0")
    steps = _sources(world, ref="v1.0.0", on_disk=True, access=False)
    assert _reason(_run(world, steps)[0]) == "code-panel-unreachable"
    assert set(world.panel.asked) == {"Acc-One/aivis", "acc-two/comms"}

    ladder = _ladder(world.tmp / "back", "rollback", "github-app", from_disk=True)
    assert "CodeAccess" not in [name for names in ladder.values() for name in names]

    # the verb itself asks for it: what its plan is made of
    asked: list[Wanted] = []

    def seen(
        session: Session, root: Path, wanted: Wanted, was: Passport | None
    ) -> Planned:
        asked.append(wanted)
        return deploy_plan(session, root, wanted, was)

    monkeypatch.setattr("pridem.verbs.deploy.deploy_plan", seen)
    file = write_passport(world.tmp, _by_pass_passport())
    shutil.copy(file, world.root / "opt" / "pridem" / "passport.yaml")
    for argv in (["rollback", "v1.0.0"], ["update"]):
        command_line(
            [*argv, "--passport", str(file)],
            root=world.root / "opt" / "pridem",
            fs_root=world.root,
            runner=FakeRunner(),
            out=io.StringIO(),
            err=io.StringIO(),
        )
    assert [wanted.from_disk for wanted in asked] == [True, False]


# --- 7: the keys to read go -----------------------------------------------------------


def test_probe_DM_420_read_keys_go_after_a_green_run(world: World) -> None:
    """``deploy-keys`` -> ``github-app``: the keys to read and their blocks go
    by the last step of the ladder -- a red run leaves every one. What
    ``DeployKey`` did not make stays: the age key, the key that writes, a file
    and a block of somebody else. A repository whose own name ends with
    ``-write`` has a key to read, and it goes. Back to ``deploy-keys``: the key
    is minted as on a first run."""
    odd = "git@github.com:acc-one/notes-write.git"
    keys = world.root / KEYS
    read = [repo(a) for a in (ROOT_REPO, SERVICE_REPO, PACKAGE_REPO, odd)]
    old = repo("git@github.com:acc-one/dropped-long-ago.git")
    writer = repo(ROOT_REPO, write=True)
    write_ssh_config(world.root, [*read, old, writer])
    for found in (*read, old, writer):
        (keys / found.alias).write_text("private")
        (keys / f"{found.alias}.pub").write_text("public")
    stays = {"age.key": "age", "somebody-elses": "a file", "pridem-notes": "a file"}
    for name, text in stays.items():
        (keys / name).write_text(text)
    config = keys / "ssh_config"
    foreign = "Host pridem-theirs\n  IdentityFile /root/.ssh/theirs\n"
    config.write_text(f"{config.read_text()}\n{foreign}")
    before = {path.name: path.read_text() for path in keys.iterdir()}
    addresses = [ROOT_REPO, SERVICE_REPO, PACKAGE_REPO, odd]

    drop = DropReadKeys(addresses, world.root)
    failing = red("up", 1, Journal())
    outcome, _ = _run(world, [failing, drop])
    assert outcome.code is ExitCode.FAILED
    assert {path.name: path.read_text() for path in keys.iterdir()} == before

    outcome, _ = _run(world, [drop])
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {
        "dropped": [found.alias for found in (*read, old)]
    }
    left = {path.name for path in keys.iterdir()}
    assert left == {
        *stays, "ssh_config", "known_hosts.github", writer.alias, f"{writer.alias}.pub"
    }  # fmt: skip
    blocks = config.read_text()
    assert blocks.count("Host ") == 2
    assert f"Host {writer.alias}\n" in blocks and foreign in blocks
    outcome, _ = _run(world, [drop])
    assert outcome.steps[0].verify == {"dropped": []}

    for verb in ("install", "update", "reinstall"):
        final = _ladder(world.tmp / verb, verb, "github-app")["pridem-finalize"]
        assert final[0] == "Finalize" and final[-1] == "DropReadKeys"
    ctx = StepContext(FakeRunner(), "deploy", "test", "x", lambda *_: None)
    would = DeployKey(ROOT_REPO, world.root).check(ctx).would
    assert would is not None and would.code == "mint"


# --- 8: by keys, as ever --------------------------------------------------------------


def test_probe_DM_420_deploy_keys_run_the_same_commands(tmp_path: Path) -> None:
    """``deploy-keys``: the commands, their environment and the files of a key
    are those of ``v0.1.37``, written out here by literal."""
    keys = tmp_path / "opt/pridem/keys"
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(keys),
        "GIT_SSH_COMMAND": f"ssh -F {keys}/ssh_config",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    alias = "pridem-github.com-acc-one-aivis"
    url = f"{alias}:Acc-One/aivis.git"
    bare = str(tmp_path / "opt/aivis/git")
    at = "a" * 40
    calls = [
        ("git", "ls-remote", "--heads", url),
        ("git", "ls-remote", url, "refs/heads/main", "refs/heads/main^{}"),
        ("git", "init", "--quiet", "--bare", bare),
        ("git", "-C", bare, "remote", "add", "origin", url),
        ("git", "-C", bare, "fetch", "--quiet", "--prune", "--tags", "--force",
         "origin", "+refs/heads/*:refs/heads/*"),
        ("git", "-C", bare, "cat-file", "-t", at),
        ("git", "-C", bare, "fetch", "--quiet", "origin", at),
        ("git", "-C", bare, "cat-file", "-t", at),
    ]  # fmt: skip
    answers = {1: f"{at}\trefs/heads/main", 7: "commit"}
    script = [
        FakeCall(
            argv,
            env=env,
            lines=((Stream.STDOUT, answers[n]),) if n in answers else (),
            code=128 if n == 5 else 0,
        )
        for n, argv in enumerate(calls)
    ]
    found = repo(ROOT_REPO)
    with FakeRunner(*script) as runner:
        ctx = StepContext(runner, "deploy", "test", "x", lambda *_: None)
        assert look_access(ctx, tmp_path, found).ok
        target = remote_target(ctx, tmp_path, found, "main", False)
        assert target is not None and target.commit == at
        checkout = Checkout(tmp_path, "aivis", found)
        checkout.fetch(ctx)
        assert have_commit(ctx, checkout, at)
    write_ssh_config(tmp_path, [found])
    assert (keys / "ssh_config").read_text() == (
        f"Host {alias}\n  HostName github.com\n  User git\n"
        f"  IdentityFile {keys}/{alias}\n  IdentitiesOnly yes\n  BatchMode yes\n"
        "  StrictHostKeyChecking yes\n"
        f"  UserKnownHostsFile {keys}/known_hosts.github\n"
        "  GlobalKnownHostsFile none\n"
    )
    data = passport_example()  # deploy-keys
    root = tmp_path / "reinstall"
    root.mkdir()
    file = write_passport(root, data)
    wanted = Wanted(mode="reinstall", source=Source(file=file))
    session = Session(
        Box(root / "opt" / "pridem"), "2026-12-25T10:00:00Z-a3f9", Fetched(),
        Secrets(()),
    )  # fmt: skip
    planned = deploy_plan(session, root, wanted, None)
    assert planned.fetched is not None
    planned.fetched.passport = load_passport(file)
    [ahead] = [stack for stack in planned.stacks if stack.name == "pridem-code"]
    after = StackSteps("pridem-after", [ScriptedStep("after", 1, Journal())], root=True)
    ticks, sink = count(), ListSink()
    outcome = Plan(
        [ahead, after],
        mode="reinstall",
        role="test",
        runner=FakeRunner(),
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 26, tzinfo=UTC),
    ).run()
    assert [step.stack for step in outcome.steps] == ["pridem-after"]
    assert outcome.plan_steps == 1  # no step of it in the verdict nor in the count
    assert "pridem-code" not in repr(sink.events)
    made = _ladder(tmp_path / "ladder", "update", "deploy-keys")
    assert made["pridem-sources"] == ["DeployKey", "FetchRoot", "FetchPackages"]
    assert made["pridem-package-skin"] == ["DeployKey"]


# --- 9: not GitHub --------------------------------------------------------------------


def test_probe_DM_420_not_github_is_refused_first(world: World) -> None:
    """Under ``github-app`` a repository of another host is refused with its
    own code: no request to the Panel, no command -- whatever the form of its
    address, and a path that is not ``<owner>/<name>`` too. The pairs: the
    forms GitHub has are one name; ``file://`` needs no pass, as ever."""
    others = [
        "git@gitlab.com:acc-one/aivis.git",
        "ssh://git@git.example.org:2222/acc-one/aivis.git",
        "git@github.com.evil.org:acc-one/aivis.git",
        "git@github.com:aivis.git",
        "git@github.com:acc/one/aivis.git",
    ]
    for address in others:
        step = CodeAccess([address], world.root)
        outcome, _ = _run(world, [step], runner=FakeRunner())
        assert _reason(outcome) == "code-not-github", address
        assert not (world.root / KEYS).exists()
    assert world.panel.asked == []
    for address in (
        "git@github.com:Acc-One/aivis.git",
        "ssh://git@github.com/Acc-One/aivis.git",
        "ssh://git@ssh.github.com:443/Acc-One/aivis.git",
        "org-1@GitHub.com:Acc-One/aivis",
    ):
        assert on_github(repo(address)) == "Acc-One/aivis"
    local = CodeAccess([f"file://{world.tmp}/aivis.git"], world.root)
    outcome, _ = _run(world, [local], runner=FakeRunner())
    assert outcome.code is ExitCode.OK
    assert world.panel.asked == []
