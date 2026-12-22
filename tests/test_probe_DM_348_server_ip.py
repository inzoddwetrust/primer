"""DM-348: the server's public IPv4 as a value of the machine. A variable of
``env`` with ``{source: host, key: ip}`` gets the address the echo services
give -- the one clients reach the server at, the one the domains of the
passport are checked against (DM-309) -- and the passport never holds it.
None known (no answer, or two answers that differ) -- red
``host-ip-unknown``, never a guess. A stack without such a variable asks no
echo service."""

from pathlib import Path

import pytest
import yaml
from env_support import box, passport_data, product, read_env, render, run
from test_steps_host import call

from pridem.events import Code
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.passport import load_passport
from pridem.steps.host import ECHO_SERVICES

IP = "203.0.113.9"
ENV = {
    "POSTGRES_PASSWORD": {"source": "minted"},
    "PUBLIC_IP": {"source": "host", "key": "ip"},
}


def _echo(*answers: str) -> list[FakeCall]:
    """Each echo service asked once, answering ``answers`` in turn."""
    return [
        call("curl", "-fsS", "--max-time", "10", url, lines=(answer,))
        for url, answer in zip(ECHO_SERVICES, answers, strict=True)
    ]


def test_probe_DM_348_the_server_s_ip_reaches_the_env(tmp_path: Path) -> None:
    """The echo services agree: the env file holds the address."""
    made = product(tmp_path, ENV)
    root, fetched = box(tmp_path, passport_data())
    with FakeRunner(*_echo(IP, IP)) as runner:
        outcome, _ = run([render(made, root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert read_env(root, made.name)["PUBLIC_IP"] == IP


@pytest.mark.parametrize("answers", [(IP, "203.0.113.10"), ("", "")])
def test_an_ip_not_known_is_red(tmp_path: Path, answers: tuple[str, str]) -> None:
    """Two answers that differ, or none: red ``host-ip-unknown`` with the key,
    no env file written."""
    made = product(tmp_path, ENV)
    root, fetched = box(tmp_path, passport_data())
    with FakeRunner(*_echo(*answers)) as runner:
        outcome, _ = run([render(made, root, fetched)], runner)
    assert outcome.code is ExitCode.FAILED, outcome.steps
    assert outcome.steps[0].reason == Code(
        "render_env:host-ip-unknown", {"key": "PUBLIC_IP"}
    )


def test_a_stack_without_the_source_asks_no_echo_service(tmp_path: Path) -> None:
    """The pair: no ``source: host`` -- the strict runner holds no ``curl``."""
    made = product(tmp_path, {"POSTGRES_PASSWORD": {"source": "minted"}})
    root, fetched = box(tmp_path, passport_data())
    with FakeRunner() as runner:
        outcome, _ = run([render(made, root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps


def test_probe_DM_348_the_passport_holds_no_ip(tmp_path: Path) -> None:
    """The value is the machine's: the step asks the passport for nothing of
    it, and a passport giving it as a param of the stack is not read for it --
    the echo services' address is what the env holds."""
    made = product(tmp_path, ENV)
    data = passport_data(params={made.name: {"PUBLIC_IP": "198.51.100.1"}})
    root, fetched = box(tmp_path, data)
    with FakeRunner(*_echo(IP, IP)) as runner:
        outcome, _ = run([render(made, root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert read_env(root, made.name)["PUBLIC_IP"] == IP
    with pytest.raises(ContractError):  # rule 1: no field of the box's IP
        file = tmp_path / "with-ip.yaml"
        file.write_text(yaml.safe_dump({**passport_data(), "ip": IP}))
        load_passport(file)
