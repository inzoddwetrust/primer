"""Probes of DM-338 (protocol 1.19): a stack's warnings -- lines of a stack
that works, in ``warnings`` of its ``/health``.

On a deploy ``up`` says each line as a warning of a green verdict, or one
line of its own when the field is not in its form. The state reads the
``/health`` of every entry with an app at its address on the network
``pridem`` (from the ``inspect`` it runs anyway) and puts the lines at the
entry, the box's secrets cleaned out; ``null`` -- not measured, for any
reason; an entry without an app has no key."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from compose_support import LiveApp, health, live
from compose_support import run as run_steps
from data_support import STACK
from test_probe_DM_136_state import (
    CONTAINERS,
    FILES,
    PS,
    SERVICE,
    _box,
    _cli,
    _script,
    out,
)
from test_steps_up import first_up, up

from pridem.conformance.health import (
    FORM_LINE,
    HEALTH_SCHEMA,
    WARNING_LONGEST,
    WARNINGS_MOST,
    Health,
    rendered_schema,
    warnings_of,
)
from pridem.conformance.stack import HEALTH_FIELDS, HEALTH_OPTIONAL, HEALTH_WARNINGS
from pridem.contract import SCHEMA_DIR
from pridem.events import Json
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks.env import MINTED_FILE, env_file, env_text
from pridem.steps.passport import PASSPORT_COPY
from pridem.steps.up import Up

LINE = "The key LEGACY_KEY in the secrets is not used: remove it from the passport."


@pytest.fixture
def app() -> Iterator[LiveApp]:
    yield from live()


def _said(outcome: object) -> list[str]:
    """Each warning of the run in its words."""
    lines: list[str] = []
    for warned in outcome.warnings:  # type: ignore[attr-defined]
        code = warned.reason.code.removeprefix("up:")
        lines.append(Up.codes[code].format(**warned.reason.params))
    return lines


# --- the deploy -------------------------------------------------------------------


def test_probe_DM_338_a_stack_s_warning_is_a_line_of_a_green_verdict(
    tmp_path: Path, app: LiveApp
) -> None:
    """``/health`` ``ok`` with two lines: the run green, each line a warning
    of ``up`` in the stack's words. The pair: no field -- none."""
    app.health = health(warnings=[LINE, "Second: switch the setting on."])
    with FakeRunner(*first_up(tmp_path, app.port)) as runner:
        outcome, _ = run_steps([up(tmp_path, app.port)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _said(outcome) == [
        f"blank warns: {LINE}",
        "blank warns: Second: switch the setting on.",
    ]
    app.health = health()
    with FakeRunner(*first_up(tmp_path / "b", app.port)) as runner:
        outcome, _ = run_steps([up(tmp_path / "b", app.port)], runner)
    assert outcome.code is ExitCode.OK
    assert outcome.warnings == ()


@pytest.mark.parametrize(
    ("said", "problem"),
    [
        ("one line", "not a list"),
        (["a"] * (WARNINGS_MOST + 1), f"{WARNINGS_MOST + 1} lines, over 10"),
        (["ok", "x" * (WARNING_LONGEST + 1)], "line 2 takes 301 characters, over 300"),
        (["ok", 7], "line 2 is not a string"),
        ([""], "line 1 is empty or has a control character"),
        (["  "], "line 1 is empty or has a control character"),
        (["one\ntwo"], "line 1 is empty or has a control character"),
        (["\x1b[31mred"], "line 1 is empty or has a control character"),
    ],
    ids=["text", "eleven", "301", "number", "empty", "spaces", "newline", "escape"],
)
def test_probe_DM_338_warnings_not_in_form_are_one_line_of_the_machine(
    tmp_path: Path, app: LiveApp, said: Json, problem: str
) -> None:
    """Not in its form: the run green, one line of the machine naming what
    is wrong, no line of the stack."""
    app.health = health(warnings=said)
    with FakeRunner(*first_up(tmp_path, app.port)) as runner:
        outcome, _ = run_steps([up(tmp_path, app.port)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _said(outcome) == ["blank: " + FORM_LINE.format(problem=problem)]


def test_the_most_lines_of_the_longest_are_the_stack_s(
    tmp_path: Path, app: LiveApp
) -> None:
    lines = ["x" * WARNING_LONGEST] * WARNINGS_MOST
    app.health = health(warnings=list[Json](lines))
    with FakeRunner(*first_up(tmp_path, app.port)) as runner:
        outcome, _ = run_steps([up(tmp_path, app.port)], runner)
    assert _said(outcome) == [f"blank warns: {line}" for line in lines]


def test_a_degraded_stack_is_red_whatever_it_warns(
    tmp_path: Path, app: LiveApp
) -> None:
    """Warnings change no colour: ``degraded`` stays red (protocol 1.19)."""
    app.health = health(status="degraded", checks={"db": "error"}, warnings=[LINE])
    with FakeRunner(*first_up(tmp_path, app.port)) as runner:
        outcome, _ = run_steps([up(tmp_path, app.port)], runner)
    assert outcome.code is ExitCode.FAILED
    assert outcome.steps[0].reason is not None
    assert outcome.steps[0].reason.code == "up:conformance"


# --- the state --------------------------------------------------------------------


def _port(root: Path, port: int) -> None:
    """The blank's app answers at ``port`` (the live app of the test); the
    service's derived value in its env file -- every secret of the box read
    (the box of DM-136 has none: ``null`` everywhere, the last probe)."""
    env = env_file(root, SERVICE, staged=False)
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text(env_text({"TELEGRAM_BOT_URL": "https://bot.example/abcdefghij"}))
    release = (root / "opt" / STACK / "current").resolve() / "primer.yaml"
    made = yaml.safe_load(release.read_text())
    made["stacks"][STACK]["app"]["port"] = port
    release.write_text(yaml.safe_dump(made, sort_keys=False))


def _with_addresses(root: Path, **addresses: str) -> list[FakeCall]:
    """The state's script of DM-136, its containers with an address on the
    network ``pridem`` by their id."""
    containers = [dict(c) for c in CONTAINERS]
    for container in containers:
        address = addresses.get(str(container["Id"]))
        if address is not None:
            container["NetworkSettings"] = {
                "Networks": {"pridem": {"IPAddress": address}}
            }
    script = _script(root)
    script[0] = FakeCall(PS, lines=out(*(str(c["Id"]) for c in containers)))
    script[1] = FakeCall(
        ("docker", "inspect", "--", *(str(c["Id"]) for c in containers)),
        lines=out(json.dumps(containers)),
    )
    return script


def _entries(root: Path, script: list[FakeCall]) -> dict[str, dict[str, object]]:
    with FakeRunner(*script) as runner:
        code, printed, _ = _cli(root, ["--json", "state"], runner)
    assert code == 0
    return {e["entry"]: e for s in json.loads(printed)["stacks"] for e in s["entries"]}


def _secret(root: Path) -> str:
    """A secret of the box: a value of the passport's ``asked``."""
    copy = yaml.safe_load((root / PASSPORT_COPY).read_text())
    asked = copy["asked"]
    return str(next(iter(next(iter(asked.values())).values())))


def test_probe_DM_338_the_snapshot_cleans_a_secret_from_a_warning(
    tmp_path: Path, app: LiveApp
) -> None:
    """A secret of the box in a line of ``warnings``: the snapshot carries
    the line without it; the console says the line under its entry. The
    pairs: an entry whose app has no address -- ``null``; an entry without an
    app -- no key."""
    _box(tmp_path)
    _port(tmp_path, app.port)
    secret = _secret(tmp_path)
    app.health = health(warnings=[f"The token {secret} is the old one.", LINE])
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    said = entries[STACK]["warnings"]
    assert said == ["The token [redacted] is the old one.", LINE]
    assert secret not in json.dumps(entries)
    assert entries[SERVICE]["warnings"] is None  # its app has no address
    assert "warnings" not in entries[FILES]
    with FakeRunner(*_with_addresses(tmp_path, c1="127.0.0.1")) as runner:
        _, printed, _ = _cli(tmp_path, ["state"], runner)
    assert f"    ! {LINE}" in printed.splitlines()
    assert secret not in printed


def test_none_said_is_an_empty_list_and_a_field_not_in_form_one_line(
    tmp_path: Path, app: LiveApp
) -> None:
    """``[]`` -- the app answered, no warning; a field not in its form -- the
    machine's line, as in the verdict."""
    _box(tmp_path)
    _port(tmp_path, app.port)
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    assert entries[STACK]["warnings"] == []
    app.health = health(warnings=["a"] * 11)
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    assert entries[STACK]["warnings"] == [FORM_LINE.format(problem="11 lines, over 10")]


def test_probe_DM_338_a_stack_that_does_not_answer_has_its_warnings_unmeasured(
    tmp_path: Path, app: LiveApp
) -> None:
    """``null`` for any reason: nothing answers at the address; the answer is
    no JSON; the container stopped (no address taken of it); the secrets of a
    stack could not be read -- then at every entry, the one that answers too.
    The pair: the same box answering -- its lines."""
    _box(tmp_path)
    _port(tmp_path, app.port)
    app.health = health(warnings=[LINE])
    assert _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))[STACK][
        "warnings"
    ] == [LINE]
    assert (
        _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.2"))[STACK]["warnings"]
        is None
    )
    stopped = _with_addresses(tmp_path)
    assert _entries(tmp_path, stopped)[STACK]["warnings"] is None
    release = (tmp_path / "opt" / STACK / "current").resolve() / "primer.yaml"
    made = yaml.safe_load(release.read_text())
    made["stacks"][STACK]["app"]["health"] = "/elsewhere"  # 404 there
    release.write_text(yaml.safe_dump(made, sort_keys=False))
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    assert entries[STACK]["warnings"] is None
    made["stacks"][STACK]["app"]["health"] = "/health"
    release.write_text(yaml.safe_dump(made, sort_keys=False))
    minted = tmp_path / "opt" / SERVICE / "env" / MINTED_FILE
    minted.parent.mkdir(parents=True, exist_ok=True)
    minted.write_text("not: [a mapping\n")
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    assert entries[STACK]["warnings"] is None
    minted.unlink()  # the env file of another form: its values unread too
    env = env_file(tmp_path, SERVICE, staged=False)
    kept = env.read_text()
    env.write_text("TELEGRAM_BOT_URL=x\n")
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    assert entries[STACK]["warnings"] is None
    env.write_text(kept)  # the passport unreadable: its secrets unknown
    (tmp_path / PASSPORT_COPY).write_text("schema: [\n")
    script = _with_addresses(tmp_path, c1="127.0.0.1")
    no_ssl = [c for c in script if c.argv[0] != "openssl"]  # not measured then
    assert _entries(tmp_path, no_ssl)[STACK]["warnings"] is None


def test_an_answer_that_is_no_object_is_unmeasured(
    tmp_path: Path, app: LiveApp
) -> None:
    _box(tmp_path)
    _port(tmp_path, app.port)
    app.health = "an object it is not"  # type: ignore[assignment]
    entries = _entries(tmp_path, _with_addresses(tmp_path, c1="127.0.0.1"))
    assert entries[STACK]["warnings"] is None


def test_a_stopped_container_is_not_read(tmp_path: Path, app: LiveApp) -> None:
    """An address of a container that does not run is never asked: it may
    be another's now."""
    _box(tmp_path)
    _port(tmp_path, app.port)
    script = _with_addresses(tmp_path, c1="127.0.0.1")
    found = json.loads(script[1].lines[0][1])
    found[0]["State"] = {"Status": "exited"}
    script[1] = FakeCall(script[1].argv, lines=out(json.dumps(found)))
    assert _entries(tmp_path, script)[STACK]["warnings"] is None


# --- the form ---------------------------------------------------------------------


def test_the_model_of_health_names_what_the_check_reads() -> None:
    """The fields of the exported model are the ones the live check knows:
    eleven, ``details`` and ``warnings``."""
    assert set(Health.model_fields) == {
        *HEALTH_FIELDS,
        HEALTH_OPTIONAL,
        HEALTH_WARNINGS,
    }


def test_the_exported_schema_of_health_is_the_model_s() -> None:
    on_disk = (SCHEMA_DIR / HEALTH_SCHEMA).read_text(encoding="utf-8")
    assert on_disk == rendered_schema(), "python -m pridem.conformance.health --export"


def test_no_field_and_an_empty_one_are_no_warning() -> None:
    assert warnings_of({}) == ([], None)
    assert warnings_of({"warnings": []}) == ([], None)
