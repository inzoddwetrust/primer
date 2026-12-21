"""Package 21.12, item 3 (DM-322): an env file of a stack in another form is
"the secrets of that stack are not read" (``box_secrets``: ``unread``), never
an exception out of the run; ``logs-find`` and ``logs-tail`` go on and their
journal and console name the stack (law 0.3: a value not cleaned is no stop).
Every other run is still refused in words."""

import json
from pathlib import Path

import pytest
from data_support import STACK
from test_probe_DM_136_state import SERVICE, _box, _cli
from test_probe_DM_322_logs_find import PS

from pridem.runner import FakeCall, FakeRunner, Stream
from pridem.stacks.env import env_file

OTHER_FORM = "TELEGRAM_BOT_URL=x\n"
"""A line of the service's env file in no form the machine writes (unquoted)."""


def _other_form(root: Path) -> None:
    env = env_file(root, SERVICE, staged=False)
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text(OTHER_FORM)


def _notices(root: Path, verdict: dict[str, object]) -> list[object]:
    home = root / "opt" / "pridem"
    lines = [
        json.loads(line)
        for line in (home / str(verdict["log_ref"])).read_text().splitlines()
    ]
    return [line["notice"] for line in lines if line["event"] == "notice"]


@pytest.mark.parametrize(
    "argv",
    [
        ["logs-find", "boom", "--since", "1h", "--lines", "5"],
        ["logs-tail", SERVICE, "app", "--lines", "5"],
    ],
    ids=["logs-find", "logs-tail"],
)
def test_probe_DM_322_logs_find_goes_on_with_an_env_unread(
    tmp_path: Path, argv: list[str]
) -> None:
    """The service's env file in another form: the run is green to its
    verdict, the journal's notice names the stack and the file -- no
    exception, no refusal."""
    _box(tmp_path)
    _other_form(tmp_path)
    rows = (f"{SERVICE}-app-1\t{SERVICE}\tapp",)
    calls = [FakeCall(("docker", *PS), lines=tuple((Stream.STDOUT, r) for r in rows))]
    if argv[0] == "logs-tail":
        calls.append(
            FakeCall(
                ("docker", "logs", "--timestamps", "--tail", "5", f"{SERVICE}-app-1")
            )
        )
    else:
        calls.append(
            FakeCall(
                ("docker", "logs", "--timestamps", "--since", "1h", f"{SERVICE}-app-1")
            )
        )
    with FakeRunner(*calls) as runner:
        code, out, err = _cli(tmp_path, ["--json", *argv], runner)
    assert code == 0, (out, err)
    verdict = json.loads(out)
    assert verdict["result"] == "green"
    assert {"kind": "secrets_unread", "stack": SERVICE, "why": "env"} in _notices(
        tmp_path, verdict
    )


def test_any_other_run_with_an_env_unread_is_refused_in_words(tmp_path: Path) -> None:
    """The pair: ``logs`` is refused before its journal, in words -- the env
    file is read without an exception out of the verb."""
    _box(tmp_path)
    _other_form(tmp_path)
    with FakeRunner() as runner:
        code, out, err = _cli(tmp_path, ["logs", STACK], runner)
    assert code == 1
    assert f"the secrets of {SERVICE} cannot be read (env)" in err
