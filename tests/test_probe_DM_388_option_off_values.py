"""The probes of DM-388 (the owner's word 23.12): an option is turned off by
its switch alone.

Contract 3 rule 39: whatever the passport holds on a key of an option that is
off -- a real value, the literal or nothing -- the machine goes on, leaves the
passport as it is and gives the stack the literal; a secret file of the option
is not bound. The option on again takes the values that stand there. One rule
for the product and for every service: ``KINDS``.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from compose_support import (
    APP_IMAGE,
    CONFIG,
    FRONT_IMAGE,
    blank,
    build_call,
    config_call,
    executable_calls,
    image_call,
    raw_config_call,
)
from compose_support import run as run_entry
from env_support import (
    box,
    env_of,
    load,
    passport_data,
    product_data,
    read_env,
    render,
    run,
    service_data,
)
from env_support import context as ctx_of
from plan_support import Journal, ScriptedStep
from report_support import build as verdict_of
from state_support import header, run_id
from test_secret_files import _files, _green
from test_steps_finalize import finalize

from pridem.events import REDACTED, Json, Secrets
from pridem.report.catalog import ENGLISH, with_steps
from pridem.report.codes import ExitCode
from pridem.report.render import render_json, render_llm, render_report, summary_line
from pridem.runner import FakeCall, FakeRunner, Stream
from pridem.stacks.options import LITERAL
from pridem.stacks.passport import load_passport
from pridem.stacks.schema import PRIMER_YAML, Product, Service
from pridem.state import Box
from pridem.steps import secret_files
from pridem.steps.base import StepFailed
from pridem.steps.build import Build
from pridem.steps.compose import ComposeStack
from pridem.steps.passport import PASSPORT_COPY, Fetched

FILE_PATH = "/run/primer/probe.key"
SOURCES = {
    "ASKED": {"source": "asked", "when": "meet"},
    "PARAM": {"source": "param", "when": "meet"},
    "AGE_KEY": {"source": "asked", "when": "meet", "file": {"path": FILE_PATH}},
}
PLANTED = "pridem-planted-option-value-388"
FILE_VALUE = "pridem-planted-option-file-388\nits second planted line\n"
PARAM = "https://probe.example.org/388"
REAL = {"asked": {"ASKED": PLANTED, "AGE_KEY": FILE_VALUE}, "params": {"PARAM": PARAM}}
LITERALS = {
    "asked": {"ASKED": LITERAL, "AGE_KEY": LITERAL},
    "params": {"PARAM": LITERAL},
}
ABSENT: dict[str, dict[str, str]] = {"asked": {}, "params": {}}
KINDS = ["product", "service", "service-undeclared"]
"""The stack of the keys; ``service-undeclared`` -- a service's option its
product does not declare: off on every instance (contract 3 rule 36)."""


def _pair(tmp: Path, kind: str) -> tuple[Product | Service, Product]:
    """The stack whose keys are under the option, and the product."""
    tmp.mkdir(parents=True, exist_ok=True)
    declared = ["meet"] if kind != "service-undeclared" else []
    env = SOURCES if kind == "product" else {}
    owner = load(tmp, product_data(env, options=declared))
    assert isinstance(owner, Product)
    if kind == "product":
        return owner, owner
    return load(tmp, service_data(SOURCES, options=["meet"])), owner


def _data(
    name: str, held: dict[str, dict[str, str]], options: Sequence[str]
) -> dict[str, object]:
    return passport_data(
        asked={name: held["asked"]}, params={name: held["params"]}, options=options
    )


def _never(field: str, schema: object) -> str:
    raise AssertionError(f"asked {field}: an option off asks nothing")


def _wanted(stack: Product | Service, root: Path, fetched: Fetched) -> list[str]:
    """The values of the secret files the stack's own entry binds."""
    cs = ComposeStack(stack, stack.name, root / "release", "main", "c" * 40, root)
    return [item.value for item in secret_files.wanted(cs, fetched.passport)]


def _switch(root: Path, options: Sequence[str]) -> Fetched:
    """The option switched in the box's copy of the passport, nothing else."""
    copy = root / PASSPORT_COPY
    data = yaml.safe_load(copy.read_text(encoding="utf-8"))
    data["options"] = list(options)
    copy.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return Fetched(passport=load_passport(copy))


# --- row 1 ----------------------------------------------------------------------


@pytest.mark.parametrize("asking", [False, True], ids=["update", "install"])
@pytest.mark.parametrize(
    "held", [REAL, LITERALS, ABSENT], ids=["real", "literal", "absent"]
)
@pytest.mark.parametrize("kind", KINDS)
def test_probe_DM_388_an_option_off_leaves_its_values_alone(
    tmp_path: Path, kind: str, held: dict[str, dict[str, str]], asking: bool
) -> None:
    """Off, whatever stands on the keys: green, the literal in ``env``, no
    file and no line of its key, nobody asked, the passport's copy byte for
    byte as it was; a repeat has nothing to do. The pair: the same values with
    the option on reach the stack (row 2)."""
    stack, owner = _pair(tmp_path / "s", kind)
    root, fetched = box(tmp_path, _data(stack.name, held, []))
    before = (root / PASSPORT_COPY).read_bytes()
    ask = _never if asking else None
    step = render(stack, root, fetched, product=owner, ask=ask)
    outcome, _ = run([step], FakeRunner())
    assert outcome.steps[0].reason is None, outcome.steps
    assert read_env(root, stack.name) == {"ASKED": LITERAL, "PARAM": LITERAL}
    text = env_of(root, stack.name).read_text(encoding="utf-8")
    assert PLANTED not in text and PARAM not in text
    assert _wanted(stack, root, fetched) == []
    assert (root / PASSPORT_COPY).read_bytes() == before
    again = render(stack, root, fetched, product=owner, ask=ask)
    assert not again.check(ctx_of(FakeRunner())).needed


# --- row 2 ----------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["product", "service"])
def test_probe_DM_388_an_option_back_on_takes_the_values_it_had(
    tmp_path: Path, kind: str
) -> None:
    """On, off, on by the switch alone, ``update`` and nobody to ask: the
    values of the first ``on`` again, the file's too."""
    stack, owner = _pair(tmp_path / "s", kind)
    root, fetched = box(tmp_path, _data(stack.name, REAL, ["meet"]))
    seen: list[tuple[dict[str, str], list[str]]] = []
    for options in (["meet"], [], ["meet"]):
        fetched = _switch(root, options)
        outcome, _ = run([render(stack, root, fetched, product=owner)], FakeRunner())
        assert outcome.steps[0].reason is None, (options, outcome.steps)
        seen.append((read_env(root, stack.name), _wanted(stack, root, fetched)))
    on = ({"ASKED": PLANTED, "PARAM": PARAM}, [FILE_VALUE])
    assert seen == [on, ({"ASKED": LITERAL, "PARAM": LITERAL}, []), on]


def test_probe_DM_388_an_option_installed_off_is_asked_once_it_is_on(
    tmp_path: Path,
) -> None:
    """``install`` with the option off and no value of it writes nothing on its
    keys; on again, ``install`` asks each of them and ``update`` names them
    missing -- the machine's own literal is never what refuses."""
    stack = load(tmp_path, product_data({"ASKED": SOURCES["ASKED"]}, options=["meet"]))
    assert isinstance(stack, Product)
    root, fetched = box(tmp_path, passport_data(options=[]))
    outcome, _ = run([render(stack, root, fetched, ask=_never)], FakeRunner())
    assert outcome.steps[0].reason is None, outcome.steps

    outcome, _ = run([render(stack, root, _switch(root, ["meet"]))], FakeRunner())
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "render_env:missing"
    assert reason.params == {"fields": ["asked.aivis.ASKED"]}

    asked: list[str] = []

    def ask(field: str, schema: object) -> str:
        asked.append(field)
        return PLANTED

    fetched = _switch(root, ["meet"])
    outcome, _ = run([render(stack, root, fetched, ask=ask)], FakeRunner())
    assert outcome.steps[0].reason is None, outcome.steps
    assert asked == ["asked.aivis.ASKED"]
    assert read_env(root, "aivis") == {"ASKED": PLANTED}


# --- row 3 ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("section", "key"),
    [("asked", "ASKED"), ("asked", "AGE_KEY"), ("params", "PARAM")],
)
@pytest.mark.parametrize("kind", ["product", "service"])
def test_probe_DM_388_a_literal_of_an_option_on_is_refused(
    tmp_path: Path, kind: str, section: str, key: str
) -> None:
    """On, the literal on one key: ``option-literal`` by its name, no env
    file. The pair: the option off -- the same passport is green."""
    stack, owner = _pair(tmp_path / "s", kind)
    held = {name: dict(values) for name, values in REAL.items()}
    held[section][key] = LITERAL
    root, fetched = box(tmp_path, _data(stack.name, held, ["meet"]))
    outcome, _ = run([render(stack, root, fetched, product=owner)], FakeRunner())
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "render_env:option-literal"
    assert reason.params == {"key": f"{section}.{stack.name}.{key}"}
    assert not env_of(root, stack.name).exists()
    fetched = _switch(root, [])
    outcome, _ = run([render(stack, root, fetched, product=owner)], FakeRunner())
    assert outcome.steps[0].reason is None, outcome.steps


# --- row 4 ----------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_probe_DM_388_a_secret_of_an_option_off_is_hidden(
    tmp_path: Path, kind: str
) -> None:
    """A command of the run prints the secrets of an option that is off and a
    step fails with one in its reason: the journal and every render of the
    verdict have ``[redacted]`` in their place."""
    stack, owner = _pair(tmp_path / "s", kind)
    root, fetched = box(tmp_path, _data(stack.name, REAL, []))
    secrets = Secrets(())
    lines = [PLANTED, *FILE_VALUE.splitlines()]
    argv = ("print", "all")
    leak = ScriptedStep(
        "leak",
        8,
        Journal(),
        act_argv=argv,
        verify_raises=StepFailed("wrong-state", {"seen": f"seen {PLANTED}"}),
    )
    pridem = Box(tmp_path / "pridem")
    run_name = run_id(1)
    with pridem.lock("probe"):
        sink = pridem.open_journal(header(run_name), secrets)
        out = tuple((Stream.STDOUT, f"got {line}") for line in lines)
        said = FakeCall(argv, lines=out)
        with FakeRunner(said) as runner:
            step = render(stack, root, fetched, product=owner, secrets=secrets)
            outcome, _ = run([step, leak], runner, sink=sink)
        sink.close()
    assert [s.status for s in outcome.steps] == ["ok", "failed"], outcome.steps
    verdict = verdict_of(outcome, secrets=secrets)
    catalog = with_steps(ENGLISH, [("leak", ScriptedStep.codes)])
    texts = {
        "journal": (pridem.journals / f"{run_name}.jsonl").read_text("utf-8"),
        "dump": verdict.model_dump_json(),
        "json": render_json(verdict),
        "summary": summary_line(verdict),
        "report": render_report(verdict, None, secrets, catalog),
        "llm": render_llm(verdict, None, secrets, catalog),
    }
    for name, text in texts.items():
        assert not [line for line in lines if line in text], name
    assert texts["journal"].count(f"got {REDACTED}") == len(lines)
    assert f"seen {REDACTED}" in texts["dump"]


# --- on -> off: the secret file of the running release ------------------------------


def _off(cs: ComposeStack) -> list[FakeCall]:
    """``build`` of the same commit with the option off: a new override, no
    file to write or to read back."""
    seen = [raw_config_call(cs), config_call(cs), *executable_calls(cs, CONFIG, CONFIG)]
    return [
        *seen,  # check: the override on disk binds the file
        *seen,  # act
        build_call(cs),
        *seen,  # verify
        image_call(cs, "app", APP_IMAGE),
        image_call(cs, "frontend", FRONT_IMAGE),
    ]


def test_probe_DM_388_an_option_turned_off_takes_its_file_from_the_service(
    tmp_path: Path,
) -> None:
    """The live case of 23.12, on -> off: the release that runs binds the
    option's secret file; off by the switch alone, the new override binds
    nothing and ``finalize`` takes the file from the box."""
    data = blank().model_dump(by_alias=True, exclude_none=True)
    data["options"] = ["meet"]
    data["env"] = {"AGE_KEY": SOURCES["AGE_KEY"]}
    stack = PRIMER_YAML.validate_python(data)
    assert isinstance(stack, Product)
    held = {"asked": {"AGE_KEY": FILE_VALUE}, "params": {}}
    root, _ = box(tmp_path, _data("blank", held, ["meet"]))
    pridem = Box(tmp_path / "pridem")
    last, release = finalize(root, pridem)
    cs = ComposeStack(stack, "blank", release, "main", "c" * 40, root, staged=True)

    def deploy(options: list[str], script: list[FakeCall]) -> Json:
        fetched = _switch(root, options)
        made = Build(stack, "blank", release=release, ref=cs.ref, commit=cs.commit,
                     root=root, fetched=fetched)  # fmt: skip
        with FakeRunner(*script) as runner:
            outcome, _ = run_entry([made], runner)
        assert outcome.code is ExitCode.OK, outcome.steps
        with pridem.lock("probe"):
            check = last.check(ctx_of(FakeRunner()))
            last.act(ctx_of(FakeRunner()), check)
            return last.verify(ctx_of(FakeRunner()), check).fact["secret_files_removed"]

    def bound() -> list[str]:
        """What the running release's override binds at the file's path."""
        file = root / "opt" / "blank" / "compose" / "blank.yml"
        services = json.loads(file.read_text(encoding="utf-8"))["services"]
        return [
            volume["source"]
            for service in services.values()
            for volume in service.get("volumes", [])
            if volume.get("target") == FILE_PATH
        ]

    assert deploy(["meet"], _green(cs)) == 0
    [file] = _files(cs)
    assert file.read_bytes() == FILE_VALUE.encode()
    assert bound() == [str(file)]

    assert deploy([], _off(cs)) == 1
    assert bound() == []
    assert _files(cs) == []
