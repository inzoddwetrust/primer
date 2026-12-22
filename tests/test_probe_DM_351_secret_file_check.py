"""DM-351: a new value of a secret file passes the product's check before any
service takes it. ``file.check`` -- a command of the product: ``build`` runs it
on the new file in a throwaway container of the first service's image -- no
network, no capabilities, as the service's user, the file read-only at its
path -- and writes the override with the new file only on ``0``. Not ``0``:
red ``secret-file-check`` with the command's output; the override keeps the
file the running release binds, so no ``up`` and no ``finally`` gives a
service the bad one. The check ``secret_file`` off: no command, the value
applied. A secret file with no ``check``: as before (``test_secret_files``).

The box and the product are those of ``test_secret_files.py``; the token of a
new file's name is fixed, so the scenario names the command as docker gets it
(par0 14.2)."""

import json
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from compose_support import (
    APP_IMAGE,
    CONFIG,
    ENTRY,
    build_call,
    config_call,
    executable_calls,
    image_call,
    placed,
    raw_config_call,
    stdout,
)
from env_support import box, passport_data
from plan_support import ListSink
from test_secret_files import ME, PATH, VALUE, _green, _product, _user

from pridem.events import Code, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner
from pridem.steps import secret_files
from pridem.steps.build import Build
from pridem.steps.compose import ComposeStack

CHECK = "python -m app.consumers --check"
TOKEN = "0123456789abcdef"  # noqa: S105 -- a file name's token, no secret
FIRST = "fedcba9876543210"  # noqa: S105 -- a file name's token, no secret
NEW = VALUE + "a new line of the planted value\n"


@pytest.fixture(autouse=True)
def _token(monkeypatch: pytest.MonkeyPatch) -> None:
    """A new file's name is ``<key>@<service>@<token>``: the tokens fixed --
    ``FIRST`` for the running release's file, ``TOKEN`` for the new one."""
    tokens = iter([FIRST, TOKEN])
    monkeypatch.setattr(secrets, "token_hex", lambda _n: next(tokens))


def _setup(tmp: Path, value: str) -> tuple[Build, ComposeStack]:
    stack = _product({"path": PATH, "check": CHECK})
    root, fetched = box(tmp, passport_data(asked={"blank": {"AGE_KEY": value}}))
    cs = ComposeStack(stack, "blank", root / "release", "main", "c" * 40, root,
                      staged=True)  # fmt: skip
    (root / "release").mkdir(parents=True, exist_ok=True)
    cs.env_file.parent.mkdir(parents=True, exist_ok=True)
    cs.env_file.write_text("")
    build = Build(stack, "blank", release=cs.release, ref=cs.ref, commit=cs.commit,
                  root=root, fetched=fetched)  # fmt: skip
    return build, cs


def _run(
    build: Build, runner: FakeRunner, off: frozenset[str] = frozenset()
) -> tuple[PlanOutcome, ListSink]:
    ticks = count()
    sink = ListSink()
    outcome = Plan(
        [StackSteps(ENTRY, [build], root=True)],
        mode="install",
        role="test",
        runner=runner,
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 22, tzinfo=UTC),
        checks=lambda: off,
    ).run()
    return outcome, sink


def _file(cs: ComposeStack) -> Path:
    return secret_files.files_dir(cs) / f"AGE_KEY@app@{TOKEN}"


def _check_call(cs: ComposeStack, code: int, *said: str) -> FakeCall:
    """The product's check of the new file, as docker gets it."""
    argv = (
        "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
        "--user", ME,
        "--mount", f"type=bind,source={_file(cs)},target={PATH},readonly",
        "--", APP_IMAGE, "python", "-m", "app.consumers", "--check",
    )  # fmt: skip
    return FakeCall(argv, code=code, lines=stdout(*said))


def _act(cs: ComposeStack, checked: Sequence[FakeCall]) -> list[FakeCall]:
    """``check`` (the override differs), ``act``: the render, the render with
    the running file, the build, the file under its owner, then ``checked``."""
    return [
        raw_config_call(cs),
        config_call(cs),
        *executable_calls(cs, CONFIG, CONFIG),
        raw_config_call(cs),
        config_call(cs),
        *executable_calls(cs, CONFIG, CONFIG),
        config_call(cs),  # the render with the running release's file
        *executable_calls(cs, CONFIG, CONFIG),
        build_call(cs),
        image_call(cs, "app", APP_IMAGE),
        _user(cs),
        *checked,
    ]


def _verify(cs: ComposeStack) -> list[FakeCall]:
    """``verify`` of a green build: the tail of ``_green`` from its third
    render on -- the images and the file read back."""
    green = _green(cs)
    raws = [i for i, call in enumerate(green) if call == raw_config_call(cs)]
    return green[raws[2] :]


def _bound(cs: ComposeStack) -> list[str]:
    """The secret files the deploy's override binds."""
    override = json.loads(cs.override.read_text())
    return [
        bind["source"]
        for bind in override["services"]["app"].get("volumes", [])
        if isinstance(bind, dict) and bind.get("target") == PATH
    ]


def _running(tmp: Path) -> tuple[Path, ComposeStack]:
    """A green build of ``VALUE`` with no check to pass (``check`` off), put in
    place as ``finalize`` does: the file the running release binds."""
    build, cs = _setup(tmp, VALUE)
    with FakeRunner(*_green(cs)) as runner:
        outcome, _ = _run(build, runner, frozenset({"secret_file"}))
    assert outcome.code is ExitCode.OK, outcome.steps
    placed(cs)
    [first] = sorted(secret_files.files_dir(cs).glob("*"))
    return first, cs


def test_probe_DM_351_a_broken_secret_file_is_red_and_not_applied(
    tmp_path: Path,
) -> None:
    """The running release binds the file of ``VALUE``; the passport brings a
    new value the check refuses (exit 1): red ``secret-file-check`` with the
    key, the service, the exit and the command's lines; the deploy's override
    still binds the old file, never the new one."""
    first, _ = _running(tmp_path)
    build, cs = _setup(tmp_path, NEW)
    said = ["line 3: the client's key is not a key"]
    script = _act(cs, [*_owner(cs), _check_call(cs, 1, *said)])
    with FakeRunner(*script) as runner:
        outcome, _ = _run(build, runner)
    assert outcome.code is ExitCode.FAILED, outcome.steps
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "build:secret-file-check"
    assert reason.params == {
        "key": "AGE_KEY",
        "service": "app",
        "exit": 1,
        "output": said,
    }
    assert _bound(cs) == [str(first)]
    assert _file(cs).read_bytes() == NEW.encode()  # written, bound by nothing


def _owner(cs: ComposeStack) -> list[FakeCall]:
    """The check's image and user: the service's image, its user."""
    return [
        image_call(cs, "app", APP_IMAGE),
        image_call(cs, "app", APP_IMAGE),
        _user(cs),
    ]


def test_probe_DM_351_a_good_secret_file_is_applied(tmp_path: Path) -> None:
    """The check says ``0``: the deploy's override binds the new file."""
    first, _ = _running(tmp_path)
    build, cs = _setup(tmp_path, NEW)
    script = [*_act(cs, [*_owner(cs), _check_call(cs, 0)]), *_verify(cs)]
    with FakeRunner(*script) as runner:
        outcome, _ = _run(build, runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _bound(cs) == [str(_file(cs))] != [str(first)]


def test_probe_DM_351_check_off_applies_without_the_command(tmp_path: Path) -> None:
    """``secret_file`` off: no command (the strict runner holds no ``docker
    run``), the new file bound; the run says the check was off."""
    _running(tmp_path)
    build, cs = _setup(tmp_path, NEW)
    with FakeRunner(*_green(cs)) as runner:
        outcome, _ = _run(build, runner, frozenset({"secret_file"}))
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _bound(cs) == [str(_file(cs))]
    assert [w.reason for w in outcome.warnings] == [
        Code("build:check-off", {"check": "secret_file"})
    ]


def test_probe_DM_351_the_same_value_is_not_checked_again(tmp_path: Path) -> None:
    """The value the running release binds: no new file, no command -- the
    check is of a new value alone."""
    first, _ = _running(tmp_path)
    build, cs = _setup(tmp_path, VALUE)
    with FakeRunner(*_verify(cs), *_verify(cs)) as runner:  # check, verify
        outcome, _ = _run(build, runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _bound(cs) == [str(first)]


def test_a_build_again_does_not_check_the_value_the_release_binds(
    tmp_path: Path,
) -> None:
    """The deploy's override gone, ``build`` acts again with the value the
    running release binds: its file is taken as it is -- no command, no render
    with the running file."""
    first, _ = _running(tmp_path)
    build, cs = _setup(tmp_path, VALUE)
    cs.override.unlink()
    render = [
        raw_config_call(cs),
        config_call(cs),
        *executable_calls(cs, CONFIG, CONFIG),
    ]
    owner = [image_call(cs, "app", APP_IMAGE), _user(cs)]
    script = [*render, *render, build_call(cs), *owner, *_verify(cs)]  # check, act
    with FakeRunner(*script) as runner:
        outcome, _ = _run(build, runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _bound(cs) == [str(first)]
