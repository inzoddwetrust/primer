"""Probes of DM-374, tier 1: the address of the host nginx of the box holds 80
and 443 on is a setting of the host, ``/opt/pridem/host/edge.json``. No file --
the edge's compose is byte for byte what it was at ``aabd58d``; ``127.0.0.1``
-- both ports on it; anything else is refused before the compose is written.

The machine's own checks of the site -- ``frontend``'s curl and ``ssl``'s
handshake -- ask ``127.0.0.1``, which both values serve."""

import json
import re
import ssl
import threading
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path

import pytest
import yaml
from edge_support import (
    DOMAINS,
    Mixed,
    container_calls,
    exec_call,
    passport,
    product,
    ps_call,
    run,
    self_signed_pair,
)
from plan_support import ListSink
from test_steps_host import box as host_box
from test_steps_host import call, preflight_calls
from test_steps_host import run as host_run
from test_steps_nginx import first_install, step

from pridem.events import Code
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import OnLine, Result, SubprocessRunner
from pridem.steps.edge import argv, compose_file, live_config, write_file
from pridem.steps.frontend import Frontend
from pridem.steps.host import Preflight
from pridem.steps.ssl import cert_path, file_fingerprint, key_path, served_once

HERE = Path(__file__).resolve().parent
SETTING = "opt/pridem/host/edge.json"
AS_BEFORE = HERE / "fixtures" / "edge" / "compose-aabd58d.json"
"""``compose_text(Path("/"))`` of ``main@aabd58d``, before DM-374."""
TIER3 = HERE.parent / ".github" / "workflows" / "tier3.yml"
NOT_THE_KEY = "not an object of the one key address"
NOT_LOOPBACK = "address is not 127.0.0.1"
BAD = {
    "every-address": ('{"address": "0.0.0.0"}', NOT_LOOPBACK),
    "ipv6": ('{"address": "::1"}', NOT_LOOPBACK),
    "another-ipv4": ('{"address": "10.0.0.5"}', NOT_LOOPBACK),
    "a-name": ('{"address": "localhost"}', NOT_LOOPBACK),
    "a-number": ('{"address": 1}', NOT_LOOPBACK),
    "null": ('{"address": null}', NOT_LOOPBACK),
    "another-key": ('{"address": "127.0.0.1", "port": 443}', NOT_THE_KEY),
    "no-key": ("{}", NOT_THE_KEY),
    "not-an-object": ('"127.0.0.1"', NOT_THE_KEY),
    "not-json": ("127.0.0.1\n", "not JSON"),
    "empty": ("", "not JSON"),
    "not-utf8": (b"\xff\xfe", "not JSON"),
}


def _set(root: Path, text: str | bytes) -> Path:
    path = root / SETTING
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    return path


def _ports(text: str) -> object:
    return json.loads(text)["services"]["nginx"]["ports"]


def test_probe_DM_374_edge_without_the_setting_is_byte_for_byte_as_before(
    tmp_path: Path,
) -> None:
    """No file: what the step ``nginx`` writes is the text of ``aabd58d``."""
    root, fetched = passport(tmp_path)
    assert not (root / SETTING).exists()
    with Mixed(*first_install(root)) as runner:
        outcome, _ = run([step(root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    written = compose_file(root).read_text(encoding="utf-8")
    before = AS_BEFORE.read_text(encoding="utf-8")
    assert _ports(before) == ["80:80", "443:443"]
    assert written.replace(f"{root}/opt/", "/opt/") == before


def test_probe_DM_374_edge_on_127_0_0_1(tmp_path: Path) -> None:
    """``127.0.0.1``: both ports on it, nothing else of the compose changed."""
    root, fetched = passport(tmp_path)
    _set(root, '{"address": "127.0.0.1"}\n')
    with Mixed(*first_install(root)) as runner:
        outcome, _ = run([step(root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    written = compose_file(root).read_text(encoding="utf-8")
    assert _ports(written) == ["127.0.0.1:80:80", "127.0.0.1:443:443"]
    plain = written.replace("127.0.0.1:80:80", "80:80")
    plain = plain.replace("127.0.0.1:443:443", "443:443")
    before = AS_BEFORE.read_text(encoding="utf-8")
    assert plain.replace(f"{root}/opt/", "/opt/") == before


def test_the_setting_changed_on_a_live_box_makes_nginx_anew(tmp_path: Path) -> None:
    """nginx runs on every address and the setting appears: ``up -d nginx``,
    no reload. The second run finds the compose the same: nothing acts."""
    root, fetched = passport(tmp_path)
    with Mixed(*first_install(root)) as runner:
        run([step(root, fetched)], runner)
    _set(root, '{"address": "127.0.0.1"}')
    script = first_install(root)  # another compose: docker is not asked first
    with Mixed(*script) as runner:
        outcome, _ = run([step(root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert tuple(argv(root, "up", "-d", "nginx")) in runner.argvs
    same = [
        ps_call(root, running=True),
        *container_calls(root),
        ps_call(root, running=True),
        exec_call(root, "nginx", "-t"),
        *container_calls(root),
    ]
    with Mixed(*same) as runner:  # strict: no up, no reload
        outcome, _ = run([step(root, fetched)], runner)
    assert outcome.code is ExitCode.OK, outcome.steps


@pytest.mark.parametrize(("text", "problem"), BAD.values(), ids=BAD.keys())
def test_probe_DM_374_a_bad_address_is_refused_before_the_compose_is_written(
    tmp_path: Path, text: str | bytes, problem: str
) -> None:
    """Refused ``edge-address`` with the path and why -- by ``preflight``, the
    first step of a run, before it asks anything of docker, and by ``nginx``
    itself: no command, no compose, no config. The pair -- the good value --
    is the probe above."""
    root, fetched = passport(tmp_path / "edge")
    path = _set(root, text)
    with Mixed() as runner:
        outcome, _ = run([step(root, fetched)], runner)
    assert outcome.code is not ExitCode.OK
    params = {"path": str(path), "problem": problem}
    assert outcome.steps[0].reason == Code("nginx:edge-address", params)
    assert not compose_file(root).exists() and not live_config(root).exists()

    host = host_box(tmp_path / "host")
    path = _set(host, text)
    outcome = host_run([Preflight(host)], [call("id", "-u", lines=("0",))])
    assert outcome.code is not ExitCode.OK
    params = {"path": str(path), "problem": problem}
    assert outcome.steps[0].reason == Code("preflight:edge-address", params)


def test_a_setting_that_does_not_read_is_refused(tmp_path: Path) -> None:
    """A directory at the path: the system's word, not a traceback."""
    host = host_box(tmp_path)
    (host / SETTING).mkdir(parents=True)
    outcome = host_run([Preflight(host)], [call("id", "-u", lines=("0",))])
    reason = outcome.steps[0].reason
    assert reason == Code(
        "preflight:edge-address",
        {"path": str(host / SETTING), "problem": "Is a directory"},
    )


@pytest.mark.parametrize("text", [None, '{"address": "127.0.0.1"}'])
def test_preflight_is_green_on_both_values(tmp_path: Path, text: str | None) -> None:
    """The pair of the refusals: no file, and ``127.0.0.1``."""
    host = host_box(tmp_path)
    if text is not None:
        _set(host, text)
    assert host_run([Preflight(host)], preflight_calls()).code is ExitCode.OK


class _At443(SubprocessRunner):
    """The real runner; port 443 of a command is the test's server's port."""

    def __init__(self, port: int) -> None:
        super().__init__()
        self.port = port

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float | None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        given = [word.replace(":443:", f":{self.port}:") for word in argv]
        assert given != list(argv) and given[-1].endswith("/"), argv
        given[-1] = f"{given[-1][:-1]}:{self.port}/"
        return super().run(
            given, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )


class _Site(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        """Nothing on stderr."""


@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1"])  # noqa: S104
def test_the_checks_of_the_machine_reach_the_site_at_both_values(
    tmp_path: Path, address: str
) -> None:
    """A TLS server bound as docker binds nginx -- on every address with no
    setting, on ``127.0.0.1`` with it: ``frontend``'s own curl gets its 200,
    ``ssl``'s own handshake its certificate."""
    root, fetched = passport(tmp_path)
    cert, key = self_signed_pair(tmp_path, list(DOMAINS.values()))
    write_file(cert_path(root), cert.encode(), 0o644)
    write_file(key_path(root), key.encode(), 0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path(root), key_path(root))
    server = ThreadingHTTPServer((address, 0), _Site)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        served = served_once(DOMAINS["frontend"], port, 10)
        ticks = count()
        front = Frontend(product(), fetched=fetched, root=root)
        outcome = Plan(
            [StackSteps("pridem-edge", [front], root=True)],
            mode="install",
            role="test",
            runner=_At443(port),
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 22, tzinfo=UTC),
        ).run()
    finally:
        server.shutdown()
        server.server_close()
    assert served == file_fingerprint(root)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {"domain": DOMAINS["frontend"], "status": 200}


def test_tier_3_sets_the_address_before_install_sh_and_asks_the_site_there() -> None:
    """The workflow writes the setting before the machine is installed, the
    one good value; and no probe asks the site by ``localhost``, which may be
    ``::1``. The pair: the probes name ``SITE``, which is ``127.0.0.1``."""
    steps = yaml.safe_load(TIER3.read_text(encoding="utf-8"))["jobs"]["box"]["steps"]
    script = "\n".join(str(one.get("run", "")) for one in steps)
    written = re.findall(rf"echo '([^']+)' \| sudo tee /{SETTING}\n", script)
    assert [json.loads(said) for said in written] == [{"address": "127.0.0.1"}]
    install = "sudo bash /tmp/tier3/install.sh"
    assert script.count(install) == 1
    assert script.index(f"sudo tee /{SETTING}") < script.index(install)
    probes = (HERE.parent / "tier3" / "test_tier3_whole_install.py").read_text(
        encoding="utf-8"
    )
    assert not re.findall(r"https?://localhost|\"localhost\"", probes)
    assert '\nSITE = "127.0.0.1"\n' in probes and "https://{SITE}/" in probes
