"""Probes of DM-241, tier 1: the server gets its passport from the Panel; the
data the Panel did not have; the lock checked against its tags; the rule of
the stand gone.

The Panel of the passport is ``PassportPanel`` of ``test_steps_passport``: it
checks the signature of the box and answers a ``sops`` document encrypted
here, on real ``age`` and ``sops``. The probe of the whole first contact --
one command, the passport from the Panel, the product -- is of tier 3
(``tier3/test_tier3_whole_install.py``).
"""

import json
from pathlib import Path

import pytest
import yaml
from agent_support import AgentPanel, Clock, PridemInProcess
from data_support import STACK
from history_support import deploy_verdict, history, run_of, sha
from report_support import load
from test_agent import Pauses, _agent, fs_root
from test_probe_DM_57_check import _steps, _yaml, check, green_calls, repo
from test_probe_DM_136_state import _box, _cli, _script
from test_steps_passport import (
    PassportPanel,
    Recording,
    box_key,
    encrypt,
    fact,
    failed,
    panel_steps,
    passport,
    run,
)

from pridem.protocol import CommandRefusal
from pridem.report.codes import ExitCode
from pridem.report.schema import Verdict
from pridem.runner import FakeCall, FakeRunner, Stream
from pridem.stacks.passport import RULES
from pridem.state import Box
from pridem.steps.history import instance_set
from pridem.steps.passport import PASSPORT_COPY
from pridem.verbs import VERBS
from pridem.verbs.check import tags_env
from pridem.verbs.report import machine_catalog

__all__ = ["fs_root"]  # the fixture of test_agent

FULL = "b27c57c0f1e2d3c4b5a69788796a5b4c3d2e1f00"
OTHER = "0" * 40
COMMS = "git@github.com:aivis-one/comms.git"


# --- the passport from the Panel ---------------------------------------------------


def test_probe_DM_241_update_takes_the_panel_s_new_version(tmp_path: Path) -> None:
    """The Panel holds v7, the box takes it; the Panel holds v8 (an edit in the
    Panel), the next ``update`` takes v8 -- the copy is v8, the fact says the
    Panel and the version before."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    first, _ = run(steps, Recording(), mode="install")
    assert fact(first, "fetch_passport")["version"] == 7
    panel.put(encrypt(tmp_path, passport(version=8), public))
    fetched, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording(), mode="deploy")
    assert outcome.code is ExitCode.OK, outcome.steps
    said = fact(outcome, "fetch_passport")
    assert (said["source"], said["version"], said["previous"]) == ("panel", 8, 7)
    assert "panel" not in said
    assert yaml.safe_load((root / PASSPORT_COPY).read_text())["version"] == 8
    assert fetched.passport is not None and fetched.passport.version == 8


@pytest.mark.parametrize("away", ["refused", "timed-out", "dns"])
def test_probe_DM_241_without_the_panel_the_copy_is_said(
    tmp_path: Path, away: str
) -> None:
    """The Panel does not answer: a box with its copy works on it -- green,
    the fact names the copy and why; the copy as it was. The pair: a box with
    no copy is red, ``panel-unreachable`` with the cause."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    assert run(steps, Recording())[0].code is ExitCode.OK
    copy = (root / PASSPORT_COPY).read_bytes()
    panel.away = away  # type: ignore[assignment]
    fetched, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording(), mode="deploy")
    assert outcome.code is ExitCode.OK, outcome.steps
    said = fact(outcome, "fetch_passport")
    assert (said["source"], said["panel"], said["version"]) == ("copy", away, 7)
    assert (root / PASSPORT_COPY).read_bytes() == copy
    assert fetched.passport is not None and fetched.passport.version == 7
    # the pair: no copy -- nothing to work on
    bare = tmp_path / "bare"
    box_key(bare)
    nobody = PassportPanel(bare)
    nobody.away = away  # type: ignore[assignment]
    _, steps = panel_steps(bare, nobody)
    outcome, _ = run(steps, Recording())
    assert failed(outcome) == ("fetch_passport:panel-unreachable", {"cause": away})


def test_a_panel_with_no_passport_for_a_box_with_a_copy_is_said(tmp_path: Path) -> None:
    """The Panel answers ``passport-none`` or a 5xx: the box works on its copy
    and says which -- never a wait while it has one.

    Changed by DM-309 (the owner's word 14.12): no run waits for the Panel's
    passport at all -- no wait to give the step."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    run(steps, Recording())
    panel.passport = None
    panel.asked.clear()
    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording(), mode="deploy")
    assert fact(outcome, "fetch_passport")["panel"] == "passport-none"
    assert len(panel.asked) == 1  # check, on the copy: no act, no wait
    from pridem.steps.identity import Answer

    panel.answer = Answer(502, b"<html>bad gateway</html>")
    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording(), mode="deploy")
    assert fact(outcome, "fetch_passport")["panel"] == "down"


def test_the_instance_a_passport_sets_is_in_the_fact(tmp_path: Path) -> None:
    """``instance`` and ``instance_set`` when the passport puts an instance on
    the server; the same instance again -- no ``instance_set``; another --
    ``instance_set`` and the one before."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)

    def take(version: int, instance: str) -> dict[str, object]:
        data = passport(version=version)
        data["instance"] = instance
        panel.put(encrypt(tmp_path, data, public))
        _, steps = panel_steps(root, panel)
        outcome, _ = run(steps, Recording(), mode="deploy")
        return dict(fact(outcome, "fetch_passport"))

    first = take(7, "velo")
    assert (first["instance"], first["instance_set"]) == ("velo", True)
    again = take(8, "velo")
    assert again["instance"] == "velo" and "instance_set" not in again
    other = take(9, "goodo")
    assert (other["instance"], other["instance_set"]) == ("goodo", True)
    assert other["previous_instance"] == "velo"


# --- data for the Panel -----------------------------------------------------------


def test_probe_DM_241_job_names_its_service(tmp_path: Path) -> None:
    """The full state of the box: every job of an entry with the compose
    service it runs as -- the Panel offers no "Start" for it. The pair: the
    job's name is not its service."""
    _box(tmp_path)
    release = tmp_path / "opt" / STACK / "releases" / sha("a") / "primer.yaml"
    if not release.exists():
        [release] = (tmp_path / "opt" / STACK / "releases").glob("*/primer.yaml")
    made = yaml.safe_load(release.read_text())
    made["stacks"][STACK]["jobs"] = {"init": {"service": "migrator"}}
    release.write_text(yaml.safe_dump(made, sort_keys=False))
    with FakeRunner(*_script(tmp_path)) as runner:
        code, printed, _ = _cli(tmp_path, ["--json", "state"], runner)
    assert code == 0
    found = json.loads(printed)
    entries = {
        e["entry"]: e
        for s in found["stacks"]
        if s["stack"] == STACK
        for e in s["entries"]
    }
    assert entries[STACK]["jobs"] == [{"job": "init", "service": "migrator"}]


def test_probe_DM_241_refusal_before_run_has_its_reason(fs_root: Path) -> None:
    """A command the machine refuses before a run: the agent hands the Panel
    the machine's own refusal -- its code and its parameters, the words the
    catalog's. The pair: a command that runs is no refusal."""
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    said: list[str] = []
    machine = PridemInProcess(fs_root)
    agent = _agent(fs_root, panel, machine, pauses, said)
    panel.queue.append({"verb": "update", "args": {"component": "brand"}})
    command = agent.client.next_command()
    assert command is not None
    agent.handle(command)
    assert panel.refusals == {"cmd-1": "refused-before-run"}
    reason = panel.reasons["cmd-1"]
    assert reason == {
        "refused": "update-not-installed",
        "params": {"name": "brand", "product": "aivis"},
    }
    words = machine_catalog()["refused/update-not-installed"].format(
        name="brand", product="aivis"
    )
    assert words == "update brand: the product aivis is not installed"
    assert said[-2] == f"command cmd-1: the machine's refusal {reason['refused']}"
    # the pair
    panel.queue.append({"verb": "status", "args": {}})
    command = agent.client.next_command()
    assert command is not None
    agent.handle(command)
    assert "cmd-2" not in panel.refusals and "cmd-2" not in panel.reasons


def test_a_reason_goes_with_a_refusal_before_a_run_alone() -> None:
    """Contract 4: ``reason`` is the machine's -- with ``refused-before-run``
    alone; without one the refusal is read (an older agent)."""
    reason = {"refused": "no-entry", "params": {"verb": "db", "entry": "x"}}
    CommandRefusal.model_validate({"code": "refused-before-run", "reason": reason})
    CommandRefusal.model_validate({"code": "refused-before-run"})
    with pytest.raises(ValueError, match="refused-before-run alone"):
        CommandRefusal.model_validate({"code": "expired", "reason": reason})
    with pytest.raises(ValueError):
        CommandRefusal.model_validate(
            {"code": "refused-before-run", "reason": {"refused": "nope", "params": {}}}
        )


def _verdict(n: int, *, instance: str | None, set_now: bool, result: str) -> Verdict:
    """A deploy whose ``fetch_passport`` names ``instance``, set now or not."""
    data = json.loads(
        deploy_verdict(n, result=result, head=sha(str(n % 10))).model_dump_json()
    )
    data["actor"] = {"type": "engineer", "via": "panel"}
    data["command"] = f"cmd-{n}"
    fact_: dict[str, object] = {"source": "panel", "server": "box-1", "version": n}
    if instance is not None:
        fact_["instance"] = instance
        if set_now:
            fact_["instance_set"] = True
    data["steps"].insert(
        0,
        {
            "stack": "pridem-passport",
            "name": "fetch_passport",
            "phase": "main",
            "order": 3,
            "status": "ok",
            "verify": fact_,
        },
    )
    return load(data)


def test_probe_DM_241_instance_set_when_and_by_what(tmp_path: Path) -> None:
    """When and by which run the instance came to stand: the newest run that
    went live and set it -- its end, how it was started, the Panel's command;
    a later run on the same instance does not move it, a red one that set it
    is not it. The person is the Panel's, by the command."""
    box = history(
        tmp_path,
        _verdict(1, instance="velo", set_now=True, result="green"),
        _verdict(2, instance="goodo", set_now=True, result="green"),
        _verdict(3, instance="goodo", set_now=False, result="green"),
        _verdict(4, instance="velo", set_now=True, result="red"),
    )
    found = instance_set(box, "goodo")
    assert found is not None
    assert (found.run_id, found.via, found.command) == (run_of(2), "panel", "cmd-2")
    assert found.at.endswith("Z")
    velo = instance_set(box, "velo")
    assert velo is not None and velo.run_id == run_of(1)  # the red one never stood
    assert instance_set(box, "nobody") is None


def test_the_heartbeat_says_when_the_instance_was_set(tmp_path: Path) -> None:
    """The full state of a test box standing as an instance names the run
    that set it; a box whose history says none -- no ``instance_set``."""
    _box(tmp_path)
    copy = tmp_path / PASSPORT_COPY
    data = yaml.safe_load(copy.read_text())
    data["instance"] = "goodo"
    copy.write_text(yaml.safe_dump(data, sort_keys=False))
    with FakeRunner(*_script(tmp_path)) as runner:
        code, printed, _ = _cli(tmp_path, ["--json", "state"], runner)
    assert code == 0
    product = json.loads(printed)["components"]["product"]
    assert product["instance"] == "goodo" and "instance_set" not in product
    box = Box(tmp_path / "opt" / "pridem")
    with box.lock("setup"):
        box.write_verdict(_verdict(5, instance="goodo", set_now=True, result="green"))
    with FakeRunner(*_script(tmp_path)) as runner:
        code, printed, _ = _cli(tmp_path, ["--json", "state"], runner)
    product = json.loads(printed)["components"]["product"]
    assert product["instance_set"]["run_id"] == run_of(5)
    assert product["instance_set"]["command"] == "cmd-5"


def test_the_panel_s_words_of_a_passport_s_faults() -> None:
    """Gate of DM-238 (Kilo): every rule of the passport and every code of its
    loader has words in the machine's catalog -- ``passport/<code>``, with
    ``path``."""
    catalog = machine_catalog()
    for code, (number, _) in RULES.items():
        words = catalog[f"passport/{code}"].format(path="server.name")
        assert words.startswith(f"server.name: passport rule {number}: ")
    assert catalog["passport/missing"].format(path="x") == "x: the field is required"
    assert "{0,62}" in catalog["passport/R18.repo-name"].format(path="p")


def test_only_register_is_no_command_of_the_queue() -> None:
    """Gate of DM-238 (Kilo): the registry says which verb is no button of the
    Panel's queue -- ``register`` alone."""
    assert sorted(name for name, verb in VERBS.items() if not verb.queued) == [
        "register"
    ]


# --- the lock against its tags ----------------------------------------------------


def _lock(tmp: Path, commit: str, version: str = "3.1.0") -> Path:
    root = repo(tmp)
    _yaml(root, {"dependencies": {"comms": {"repo": COMMS, "version": ">=3.0,<4"}}})
    (root / "primer.lock").write_text(
        "schema: 1\nresolved_at: 2026-11-03T00:00:00Z\ndependencies:\n"
        f'  comms: {{version: "{version}", tag: v{version}, commit: {commit}}}\n'
    )
    return root


def _ls_remote(
    lines: tuple[tuple[Stream, str], ...] = (), code: int = 0, tag: str = "v3.1.0"
) -> FakeCall:
    ref = f"refs/tags/{tag}"
    url = "https://github.com/aivis-one/comms.git"
    return FakeCall(
        ("git", "ls-remote", url, ref, f"{ref}^{{}}"),
        code=code,
        lines=lines,
        env=tags_env(),
    )


def test_probe_DM_241_check_refuses_a_short_commit(tmp_path: Path) -> None:
    """A lock with a short commit is refused by the loader, before any
    network. The pair: the full sha is read on."""
    root = _lock(tmp_path / "short", FULL[:7])
    code, verdict, _ = check(root, green_calls(root))
    step = json.loads(json.dumps(_steps(verdict)["blank/primer_lock"]))
    assert code == 1 and step["reason"]["code"] == "primer_lock:invalid"
    assert "R3.lock-commit" in json.dumps(step["reason"]["problems"])
    root = _lock(tmp_path / "full", FULL)
    tagged = _ls_remote(((Stream.STDOUT, f"{FULL}\trefs/tags/v3.1.0"),))
    code, verdict, _ = check(root, [tagged, *green_calls(root)])
    assert code == 0


def test_probe_DM_241_check_refuses_a_commit_of_another_tag(tmp_path: Path) -> None:
    """The tag names another commit than the lock: ``tag-moved``; the peeled
    commit of an annotated tag is the one compared. The pair: the tag on the
    lock's commit is green."""
    root = _lock(tmp_path, FULL)
    moved = _ls_remote(((Stream.STDOUT, f"{OTHER}\trefs/tags/v3.1.0"),))
    code, verdict, _ = check(root, [moved, *green_calls(root)])
    step = json.loads(json.dumps(_steps(verdict)["blank/primer_lock"]))
    assert code == 1 and step["reason"] == {
        "code": "primer_lock:tag-moved",
        "service": "comms",
        "tag": "v3.1.0",
        "found": OTHER,
        "commit": FULL,
    }
    annotated = _ls_remote(
        (
            (Stream.STDOUT, f"{OTHER}\trefs/tags/v3.1.0"),
            (Stream.STDOUT, f"{FULL}\trefs/tags/v3.1.0^{{}}"),
        )
    )
    code, verdict, _ = check(root, [annotated, *green_calls(root)])
    assert code == 0, verdict
    step = json.loads(json.dumps(_steps(verdict)["blank/primer_lock"]))
    assert step["verify"]["tags"] == {"comms": FULL}


def test_a_tag_the_repository_has_not_is_red(tmp_path: Path) -> None:
    root = _lock(tmp_path, FULL)
    code, verdict, _ = check(root, [_ls_remote(), *green_calls(root)])
    step = json.loads(json.dumps(_steps(verdict)["blank/primer_lock"]))
    assert code == 1 and step["reason"]["code"] == "primer_lock:tag-missing"


@pytest.mark.parametrize(
    ("call", "cause"),
    [
        (lambda: _ls_remote(code=128), "unreadable"),
        (
            lambda: FakeCall(_ls_remote().argv, env=tags_env(), outcome="timeout"),
            "no-answer",
        ),
    ],
)
def test_a_repository_that_does_not_answer_is_left_undone(
    tmp_path: Path, call: object, cause: str
) -> None:
    """A private repository (git asks no password: 128) or no answer: the lock
    is checked by its form alone -- ``incomplete``, exit 2, never green."""
    root = _lock(tmp_path, FULL)
    assert callable(call)
    code, verdict, _ = check(root, [call(), *green_calls(root)])
    assert (code, verdict["result"]) == (2, "incomplete")
    report = json.loads(json.dumps(verdict["report"]))
    assert report["incomplete"] == [
        {
            "what": "primer_lock",
            "code": "primer_lock:tags-unread",
            "services": ["comms"],
            "cause": cause,
        }
    ]


def test_a_repository_off_github_is_not_asked(tmp_path: Path) -> None:
    """A host whose repositories the machine has no way to read without a
    key: not asked at all (the empty scenario), ``not-public``."""
    root = repo(tmp_path)
    _yaml(
        root,
        {
            "dependencies": {
                "comms": {"repo": "git@gitlab.com:a/comms.git", "version": ">=3.0,<4"}
            }
        },
    )
    (root / "primer.lock").write_text(
        "schema: 1\nresolved_at: 2026-11-03T00:00:00Z\ndependencies:\n"
        f'  comms: {{version: "3.1.0", tag: v3.1.0, commit: {FULL}}}\n'
    )
    code, verdict, _ = check(root, green_calls(root))
    report = json.loads(json.dumps(verdict["report"]))
    assert code == 2 and report["incomplete"][0]["cause"] == "not-public"


# --- the rule of the stand is gone -------------------------------------------------


def test_probe_DM_241_a_red_stand_blocks_nothing(tmp_path: Path) -> None:
    """The owner's decision of 30.11: after a red deploy the next ``update``
    or ``deploy`` on a test box goes as after a green one -- no step of the
    plan reads the stand, no ``Task`` of the product is read, no code of the
    stand is left in the machine's catalog. The pair: the sources go on to
    ``fetch_root``."""
    from history_support import deploy_verbs_box

    history(tmp_path / "opt" / "pridem", deploy_verdict(1, result="red", head=sha("1")))
    for verb in ("update", "deploy"):
        sources = deploy_verbs_box(tmp_path, verb, "test")
        built = sources.build()  # type: ignore[union-attr]
        assert built is not None
        names = [step.name for part in built for step in part.steps]
        assert "fetch_root" in names and "stand" not in names
    assert not [key for key in machine_catalog() if key.startswith("stand:")]
