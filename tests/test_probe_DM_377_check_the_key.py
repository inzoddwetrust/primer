"""Probes of DM-377, tier 1: a run a person started waits for "Check the key"
under the box's lock and goes on by it; a run of a timer waits for nobody; a
key is named by its server; a part of the machine a server does not need is
not in its state.

The run is ``run_plan_verb`` on a real box -- its lock, its journal and its
verdict are real -- in a process of its own; the press is the agent's: its stop's loop
takes ``key-look`` from the Panel's side (``AgentPanel``) and runs the
machine's command line in this process. Git and ``ssh-keygen`` are a strict
script (``FakeRunner``): a request the script has not is a failure, so "asks
nobody" is measured by it."""

import io
import json
import multiprocessing
import os
import signal
import time
import traceback
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest
from agent_support import AgentPanel, Clock, PridemInProcess
from identity_support import box_root
from test_agent import Pauses, _agent
from test_agent import fs_root as fs_root  # noqa: F401 -- the fixture
from test_probe_DM_63_write_key_on_a_branch import _root_steps
from test_probe_DM_364_state_not_installed import _box as state_box
from test_steps_keys import ADDRESS, PUBLIC, _KeygenRunner, keygen, lsremote
from test_types_after_finalize import _dry, _step, _write_key_in_place

from pridem.cli import run as cli
from pridem.events import Json
from pridem.interrupt import Interrupt
from pridem.plan import StackSteps
from pridem.press import Presses, press
from pridem.report.schema import Verdict
from pridem.runner import FakeCall, Stream
from pridem.stacks.options import open_hosts, switched_on
from pridem.stacks.passport import load_passport
from pridem.stacks.schema import Product, load_primer_yaml
from pridem.state import KEY_WAIT, LOCK, LockHolder, holders
from pridem.steps.base import CheckResult, Mode, Step, StepContext, Verified
from pridem.steps.git import KEYS, git_env, repo
from pridem.steps.host import ECHO_SERVICES
from pridem.steps.keys import DeployKey, WriteKey, write_ssh_config
from pridem.steps.passport import PASSPORT_COPY
from pridem.steps.sources import remote_target
from pridem.verbs import deploy, plans
from pridem.verbs.base import Context
from pridem.verbs.plans import signature_of
from pridem.verbs.run import Planned, run_plan_verb
from pridem.verbs.state import Container, _machine_parts, _own_labels

DENIED = (Stream.STDERR, "git@github.com: Permission denied (publickey).")
NO_ROUTE = (Stream.STDERR, "ssh: connect to host github.com port 22: timed out")
BLOB = " ".join(PUBLIC.split()[:2])
LONG_S = 20.0


def _look(root: Path, *lines: tuple[Stream, str]) -> FakeCall:
    """One look at ``ADDRESS``: it works, or is refused with ``lines``."""
    argv = lsremote(root, 0).argv
    return FakeCall(argv, code=128 if lines else 0, lines=lines, env=git_env(root))


class _Runner(_KeygenRunner):
    """The script of a run, each command it began in the file ``told``."""

    def __init__(self, told: Path, *calls: FakeCall) -> None:
        super().__init__(*calls)
        self.told = told

    def run(self, argv, **given):  # type: ignore[no-untyped-def]
        with self.told.open("a") as file:
            file.write(argv[0] + "\n")
        return super().run(argv, **given)


RUNS: list["_Run"] = []


@pytest.fixture(autouse=True)
def _no_run_left() -> Iterator[None]:
    """A probe that failed leaves no run waiting: a waiting run hears SIGTERM
    as **Stop** alone, so its process is killed."""
    yield
    for run in RUNS:
        run.process.kill()
        run.process.join()
    RUNS.clear()


class _Run:
    """A run of ``steps`` on the box at ``fs_root``, in a process of its own
    that holds the box's lock and hears its signals, as ``pridem install``."""

    def __init__(
        self,
        fs_root: Path,
        steps: Sequence[Step],
        calls: Sequence[FakeCall],
        *,
        timer: bool = False,
    ) -> None:
        self.root = box_root(fs_root)
        self.before = set((self.root / "journal").glob("*.jsonl"))
        self.told = fs_root / f"told-{len(self.before)}"
        self.out = fs_root / f"out-{len(self.before)}"
        self.told.touch()

        def go() -> None:
            made = Planned([StackSteps("pridem-sources", list(steps), root=True)])
            interrupt = Interrupt()
            said = io.StringIO()
            ctx = Context(
                self.root,
                said,
                io.StringIO(),
                json=True,
                runner=_Runner(self.told, *calls),
                fs_root=fs_root,
                timer=timer,
                interrupt=interrupt,
                command=None if timer else "cmd-install",
            )
            try:
                with interrupt.install(), ctx.runner:  # type: ignore[attr-defined]
                    run_plan_verb(
                        ctx, verb="install", mode="install", make=lambda _: made
                    )
            except BaseException:
                self.out.write_text(traceback.format_exc())
            else:
                self.out.write_text(said.getvalue())

        self.process = multiprocessing.get_context("fork").Process(
            target=go, daemon=True
        )
        self.process.start()
        RUNS.append(self)

    def commands(self) -> list[str]:
        return self.told.read_text().split()

    @property
    def mark(self) -> Path:
        return self.root / KEY_WAIT

    def until(self, what: Callable[[], bool]) -> None:
        end = time.monotonic() + LONG_S
        while not what():
            assert self.process.is_alive(), self.out.read_text()
            assert time.monotonic() < end, "the run waits for what does not come"
            time.sleep(0.01)

    def run_id(self) -> str:
        text = (self.root / LOCK).read_text()
        return LockHolder.model_validate_json(text).run_id

    def notices(self) -> list[dict[str, Json]]:
        [path] = set((self.root / "journal").glob("*.jsonl")) - self.before
        lines = [json.loads(raw) for raw in path.read_text().splitlines()]
        return [line["notice"] for line in lines if line["event"] == "notice"]

    def attempts(self) -> list[dict[str, Json]]:
        return [n for n in self.notices() if n["kind"] == "key_attempt"]

    def press(self) -> None:
        """A person's press, once the run waits for one."""
        self.until(self.mark.exists)
        assert press(self.root, self.run_id())

    def verdict(self) -> Verdict:
        self.process.join(LONG_S)
        assert not self.process.is_alive(), "the run still waits"
        said = self.out.read_text()
        assert "Traceback" not in said, said
        return Verdict.model_validate_json(said)


def _in_place(root: Path) -> None:
    key = root / KEYS / repo(ADDRESS).alias
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text("the private part\n")
    key.chmod(0o600)
    key.with_name(key.name + ".pub").write_text(PUBLIC + "\n")
    write_ssh_config(root, [repo(ADDRESS)])


def _minted(root: Path, *more: FakeCall) -> list[FakeCall]:
    return [keygen(root), *more]


# --- row 3: no key -- not red, waits, asks nobody ---------------------------------


def test_probe_DM_377_no_key_waits_and_asks_nobody(fs_root: Path) -> None:
    """No key on the server: it is minted and shown, the step is not red and
    the run holds the box, waiting (at 66499d4: red ``no-access`` at once).
    Until the press the script has no request -- any would fail the run. The
    pair: after the press there is one look, and the run is green."""
    run = _Run(
        fs_root,
        [DeployKey(ADDRESS, fs_root)],
        _minted(fs_root, _look(fs_root), _look(fs_root)),
    )
    run.until(run.mark.exists)
    time.sleep(1.5)  # more than one look at the mark
    assert run.process.is_alive() and holders(run.root / LOCK)
    assert [n["kind"] for n in run.notices()] == ["key_needed"]
    assert run.notices()[0]["key"] == PUBLIC
    assert run.commands() == ["ssh-keygen"]  # no request to the server yet
    run.press()
    verdict = run.verdict()
    assert verdict.result == "green", verdict
    assert not run.mark.exists()


def test_probe_DM_377_a_timer_s_run_waits_for_nobody(fs_root: Path) -> None:
    """A run of a timer without access: nobody is there to press -- red
    ``no-access`` at once, the key said, no mark, the lock free. The pair is
    the probe above: a person's run waits."""
    began = time.monotonic()
    run = _Run(fs_root, [DeployKey(ADDRESS, fs_root)], _minted(fs_root), timer=True)
    verdict = run.verdict()
    assert time.monotonic() - began < 5
    assert verdict.result == "red"
    [step] = verdict.steps
    assert step.reason is not None and step.reason.code == "deploy_key:no-access"
    assert "key-check" not in verdict.model_dump_json()
    assert not run.mark.exists() and not holders(run.root / LOCK)


def test_probe_DM_377_an_automatic_update_waits_for_nobody(
    fs_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Panel's command ``update`` with ``attended: false`` on a server
    whose key does not work: the agent runs it ``--unattended``, it is red
    ``no-access`` at once, its verdict is with the Panel, the box is free --
    ``ssl renew`` of the timer takes the lock after it. The pair: the same
    command with no field is a person's -- its run comes to the wait."""
    waited: list[str] = []

    def wait(self: Presses[StepContext], interrupt: Interrupt) -> None:
        waited.append(self.path.read_text().strip())
        raise RuntimeError("the run waits for a press")  # never in this process

    monkeypatch.setattr(Presses, "wait", wait)
    key = StackSteps("pridem-sources", [DeployKey(ADDRESS, fs_root)], root=True)
    monkeypatch.setattr(deploy, "deploy_plan", lambda *_: Planned([key]))
    copy = fs_root / PASSPORT_COPY
    copy.write_text(copy.read_text().replace("ssl: letsencrypt", "ssl: defer"))
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    script = _KeygenRunner(keygen(fs_root), _look(fs_root, DENIED))
    machine = PridemInProcess(fs_root, machine=script)
    agent = _agent(fs_root, panel, machine, pauses, [])
    panel.queue += [
        {"verb": "update", "args": {}, "attended": False},
        {"verb": "update", "args": {}},
    ]
    agent.turn()
    line = ("pridem", "--json", "--command", "cmd-1", "--unattended", "update")
    assert machine.calls == [line]
    [kept] = panel.verdicts.values()
    [step] = kept.envelope.verdict.steps
    assert step.reason is not None and step.reason.code == "deploy_key:no-access"
    assert waited == [] and not (agent.root / KEY_WAIT).exists()
    assert not holders(agent.root / LOCK)
    renewed = io.StringIO()
    code = cli(
        ["--json", "--timer", "ssl", "renew"],
        root=agent.root,
        out=renewed,
        err=io.StringIO(),
        runner=_KeygenRunner(),
        fs_root=fs_root,
    )
    renewal = Verdict.model_validate_json(renewed.getvalue())  # no box-busy
    assert (code, renewal.verb, renewal.result) == (0, "ssl renew", "green")
    agent.turn()  # the pair
    assert machine.calls[-1] == ("pridem", "--json", "--command", "cmd-2", "update")
    assert len(waited) == 1
    script.assert_consumed()


# --- row 4: "Check the key" ----------------------------------------------------------


def test_probe_DM_377_check_the_key_wakes_the_run(fs_root: Path) -> None:
    """The whole way of the button: the Panel's queue gives ``key-look`` while
    the run holds the box, the agent runs it at once, the run looks at the key
    within 5 s. The key does not work -- the server's words are in the journal
    at once and the run waits on; the press again, the key works -- the same
    run is green. The Panel hears both commands (``key-asked``); a command
    that is not of a run is still handed over, not run."""
    run = _Run(
        fs_root,
        [DeployKey(ADDRESS, fs_root)],
        _minted(fs_root, _look(fs_root, DENIED), _look(fs_root), _look(fs_root)),
    )
    run.until(run.mark.exists)
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    machine = PridemInProcess(fs_root)
    agent = _agent(fs_root, panel, machine, pauses, [], past_held=False)
    run_id = run.run_id()
    took: list[float] = []
    for number, result in ((1, "refused"), (2, "access")):
        panel.queue.append({"verb": "key-look", "args": {"run_id": run_id}})
        pressed = time.monotonic()
        agent.watch()
        run.until(lambda n=number: len(run.attempts()) == n)  # type: ignore[misc]
        took.append(time.monotonic() - pressed)
        said = run.attempts()[-1]
        assert (said["attempt"], said["result"]) == (number, result)
        if result == "refused":
            assert said["answer"] == [DENIED[1]]
            assert run.mark.exists() and run.process.is_alive()
            assert "next_s" not in said  # no next look of its own
    verdict = run.verdict()
    assert verdict.result == "green" and verdict.run_id == run_id
    assert max(took) < 5, took
    print(f"DM-377 measure: from the queue to the answer {took}")
    line = ("pridem", "--json", "key-look", run_id)
    assert machine.calls == [line, line]
    assert panel.key_asked == {"cmd-1": run_id, "cmd-2": run_id}
    assert panel.refusals == {}


def test_a_press_no_run_waits_for_is_refused(fs_root: Path) -> None:
    """``key-not-waiting``: another run's id, a second press while the first
    is looked at, a box no run holds with a mark a dead run left -- refused,
    and what waits is not woken. The pair: the right id wakes it."""
    run = _Run(
        fs_root,
        [DeployKey(ADDRESS, fs_root)],
        _minted(fs_root, _look(fs_root), _look(fs_root)),
    )
    run.until(run.mark.exists)
    run_id = run.run_id()
    other = "2026-12-14T10:00:00Z-ffff"
    code, err = _key_look(fs_root, other)
    assert code == 1 and "waits for no key now" in err
    assert run.mark.exists() and run.process.is_alive()
    assert _key_look(fs_root, run_id) == (0, "")
    assert _key_look(fs_root, run_id)[0] == 1  # looking already
    assert run.verdict().result == "green"
    run.mark.write_text(run_id + "\n")  # a run that died waiting left it
    assert _key_look(fs_root, run_id)[0] == 1
    assert run.mark.exists()
    # a run that holds the box now and has not come to its key: that mark is
    # not its own, and stays
    assert not press(run.root, other) and run.mark.exists()
    assert press(run.root, run_id) and not run.mark.exists()


def _key_look(fs_root: Path, run_id: str) -> tuple[int, str]:
    err = io.StringIO()
    code = cli(
        ["--json", "key-look", run_id],
        root=fs_root / "opt" / "pridem",
        out=io.StringIO(),
        err=err,
        runner=_KeygenRunner(),
        fs_root=fs_root,
    )
    return code, err.getvalue()


def test_a_press_the_network_does_not_answer_is_said_and_waited_on(
    fs_root: Path,
) -> None:
    """ssh that reaches nothing: by a press it is an answer -- its words said,
    the run waits on. The pair: before any wait it is red ``unreachable`` at
    once, as it was."""
    run = _Run(
        fs_root,
        [DeployKey(ADDRESS, fs_root)],
        _minted(fs_root, _look(fs_root, NO_ROUTE), _look(fs_root), _look(fs_root)),
    )
    run.press()
    run.until(lambda: len(run.attempts()) == 1)
    assert run.attempts()[0]["result"] == "refused"
    assert run.attempts()[0]["answer"] == [NO_ROUTE[1]]
    run.press()
    assert run.verdict().result == "green"
    again = _Run(fs_root, [DeployKey(ADDRESS, fs_root)], [_look(fs_root, NO_ROUTE)])
    [step] = again.verdict().steps
    assert step.reason is not None and step.reason.code == "deploy_key:unreachable"


def test_stop_ends_the_wait(fs_root: Path) -> None:
    """**Stop** while the run waits: red ``interrupted`` within a second or
    so, no request to the server, the mark gone and the box free."""
    run = _Run(fs_root, [DeployKey(ADDRESS, fs_root)], _minted(fs_root))
    run.until(run.mark.exists)
    began = time.monotonic()
    assert run.process.pid is not None
    os.kill(run.process.pid, signal.SIGTERM)
    verdict = run.verdict()
    assert time.monotonic() - began < 2
    assert verdict.result == "red"
    reason = verdict.steps[0].reason
    assert reason is not None and reason.code.endswith("interrupted"), reason
    assert not run.mark.exists() and not holders(run.root / LOCK)


class _Target(Step):
    """The next command to the repository, as the sources ask it."""

    name = "target"
    title = "Target"
    order = 2
    modes = frozenset[Mode]({"install"})

    def __init__(self, root: Path) -> None:
        self.root = root

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        found = remote_target(ctx, self.root, repo(ADDRESS), "main", False)
        assert found is not None
        return Verified({"commit": found.commit})


def _target(root: Path, *lines: tuple[Stream, str], code: int = 0) -> FakeCall:
    head = "refs/heads/main"
    argv = ("git", "ls-remote", repo(ADDRESS).url(), head, f"{head}^{{}}")
    return FakeCall(argv, code=code, lines=lines, env=git_env(root))


def test_a_key_not_spread_yet_is_asked_again(fs_root: Path) -> None:
    """GitHub takes the key at the press and refuses the next command by it:
    the key is shown again and the press waited for, the command goes again --
    green. The pair: a key the run did not wait for, refused by the same
    command, is red at once."""
    found = (Stream.STDOUT, "c" * 40 + "\trefs/heads/main")
    run = _Run(
        fs_root,
        [DeployKey(ADDRESS, fs_root), _Target(fs_root)],
        _minted(
            fs_root,
            _look(fs_root),
            _look(fs_root),
            _target(fs_root, DENIED, code=128),
            _look(fs_root),
            _target(fs_root, found),
        ),
    )
    run.press()
    run.until(lambda: len([n for n in run.notices() if "key" in n]) == 2)
    run.press()
    verdict = run.verdict()
    assert verdict.result == "green", verdict
    again = _Run(
        fs_root,
        [DeployKey(ADDRESS, fs_root), _Target(fs_root)],
        [
            _look(fs_root),
            _look(fs_root),
            _target(fs_root, DENIED, code=128),
        ],
    )
    assert again.verdict().result == "red"
    assert not again.mark.exists()


def test_the_write_key_waits_as_every_key(fs_root: Path) -> None:
    """The write key without access: shown with ``write`` and why, waited for,
    looked at by the press with a dry push -- done, nothing left undone."""
    _write_key_in_place(fs_root)
    calls = [
        _dry(fs_root, 128, DENIED),
        _dry(fs_root, 0),
        _dry(fs_root, 0),
    ]
    run = _Run(fs_root, [_step(fs_root)], calls)
    run.until(run.mark.exists)
    assert run.notices()[0]["write"] is True and run.notices()[0]["why"]
    run.press()
    verdict = run.verdict()
    assert verdict.result == "green", verdict


# --- row 5: the key is named by its server ---------------------------------------


def _echo(ip: str) -> list[FakeCall]:
    said = ((Stream.STDOUT, ip),) if ip else ()
    return [
        FakeCall(
            ("curl", "-fsS", "--max-time", "10", url), code=0 if ip else 7, lines=said
        )
        for url in ECHO_SERVICES
    ]


def _named(root: Path, server: str, ip: str, *before: FakeCall) -> str:
    """The key shown by a run on ``server``, whose public IP is ``ip``."""
    step = DeployKey(ADDRESS, root, signature=signature_of(server))
    run = _Run(root, [step], [*before, *_echo(ip)], timer=True)
    assert run.verdict().result == "red"
    key = run.notices()[-1]["key"]
    assert isinstance(key, str)
    return key


def test_probe_DM_377_the_key_is_named_by_its_server(fs_root: Path) -> None:
    """``meet-prod 37.1.223.170`` after the key (at 66499d4: ``pridem
    pridem-github.com-<owner>-<repo>`` on every server of the repository). A
    key made before is the same key, named anew; with no IP known the name
    alone, and a name that has its IP keeps it. The pair: another server's is
    another name."""
    root = fs_root
    key = _named(root, "meet-prod", "37.1.223.170", keygen(root))
    assert key == f"{BLOB} meet-prod 37.1.223.170"
    private = root / KEYS / repo(ADDRESS).alias
    before = private.read_bytes()
    public = private.with_name(private.name + ".pub")
    public.write_text(f"{BLOB} pridem {repo(ADDRESS).alias}\n")  # made before DM-377
    refused = _look(root, DENIED)
    assert _named(root, "meet-prod", "37.1.223.170", refused) == key
    assert public.read_text() == key + "\n" and private.read_bytes() == before
    assert _named(root, "meet-prod", "", refused) == key  # the IP not known now
    other = _named(root, "meet-test", "", refused)
    assert other == f"{BLOB} meet-test"


def test_every_key_of_the_plan_is_named_by_its_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every key the plan makes -- the product's, its services', the write
    key -- is given the name of its server, ``server.name`` of the passport."""
    asked: list[tuple[str, object]] = []
    monkeypatch.setattr(
        plans, "signature_of", lambda name: SimpleNamespace(server=name)
    )
    for kind in (DeployKey, WriteKey):

        def made(*args, kind=kind, **given):  # type: ignore[no-untyped-def]
            asked.append((kind.__name__, given["signature"].server))
            return kind(*args, **given)

        monkeypatch.setattr(plans, kind.__name__, made)
    assert "write_key" in _root_steps(tmp_path, "main")
    assert {kind for kind, _ in asked} == {"DeployKey", "WriteKey"}
    assert {name for _, name in asked} == {"aivis-test"}


# --- row 6: a key that works is asked of nobody --------------------------------------


def test_probe_DM_377_a_working_key_asks_nothing(fs_root: Path) -> None:
    """The server installed again with a key that works: no block, no press,
    no name asked for -- two looks of the step and green. The pair: the same
    key without access is shown once and waited for."""
    _in_place(fs_root)
    step = DeployKey(ADDRESS, fs_root, signature=signature_of("meet-prod"))
    run = _Run(fs_root, [step], [_look(fs_root), _look(fs_root)])
    verdict = run.verdict()
    assert verdict.result == "green" and run.notices() == []
    assert not run.mark.exists()
    calls = [_look(fs_root, DENIED), *_echo("37.1.223.170"), *[_look(fs_root)] * 2]
    again = _Run(fs_root, [step], calls)
    again.press()
    assert again.verdict().result == "green"
    kinds = [n["kind"] for n in again.notices()]
    assert kinds == ["key_needed", "key_attempt"]


# --- row 7: a part the server does not need ------------------------------------------


class _Units:
    """``systemctl`` of the state: every unit active."""

    def run(self, argv, *, on_line, **given):  # type: ignore[no-untyped-def]
        assert argv[0] == "systemctl", argv
        said = "active" if "--value" in argv else "ActiveState=active"
        on_line(Stream.STDOUT, said, False)


def _parts(root: Path, containers: list[Container]) -> dict[str, str]:
    passport = load_passport(root / PASSPORT_COPY)
    labels = _own_labels(root, passport, containers)
    ctx = Context(
        root / "opt" / "pridem",
        io.StringIO(),
        io.StringIO(),
        runner=_Units(),
        fs_root=root,
    )
    found = _machine_parts(ctx, containers, labels)
    assert isinstance(found, list)
    return {part.part: part.state for part in found}


def test_probe_DM_377_a_part_not_needed_is_not_shown(tmp_path: Path) -> None:
    """The product opens no host: no ``egress`` in the parts (at 66499d4:
    ``absent``, red in the Panel -- meet-prod 23.12), the edge there. The
    pair: a host open and no proxy -- ``absent``, as it was; a proxy that runs
    is shown whether it is needed or not; no release of the product yet --
    nothing needs it."""
    import yaml

    root, product = state_box(tmp_path)
    at = root / "opt" / product / "current" / "primer.yaml"
    edge: Container = ("pridem-edge", "nginx", "running", "healthy")
    proxy: Container = ("pridem-egress", "squid", "running", "none")
    made = yaml.safe_load(at.read_text())

    def opened(hosts: list[object]) -> None:
        made["egress"] = hosts
        at.write_text(yaml.safe_dump(made, sort_keys=False))
        stack = load_primer_yaml(at)
        passport = load_passport(root / PASSPORT_COPY)
        assert isinstance(stack, Product)
        assert bool(open_hosts(stack, switched_on(passport))) is (
            hosts == ["api.example.com"]
        )

    opened([{"host": "api.example.com", "when": ["payments"]}])  # its option off
    assert "egress" not in _parts(root, [edge])
    assert _parts(root, [edge])["edge"] == "running"
    assert _parts(root, [edge, proxy])["egress"] == "running"
    opened(["api.example.com"])
    assert _parts(root, [edge])["egress"] == "absent"
    opened([])
    assert "egress" not in _parts(root, [edge])
    at.write_text("not: [a primer.yaml\n")
    assert _parts(root, [edge])["egress"] == "absent"  # nothing says it is not
    (root / "opt" / product / "current").unlink()
    assert "egress" not in _parts(root, [edge])
