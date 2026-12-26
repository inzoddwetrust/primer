"""Tier 3 of DM-420: the machine itself out of its own closed repository.

GitHub is the runner's own (``_github`` of ``test_tier3_code_pass.py``): the
three names a release is read by are sent to a server that opens to a pass
alone. The Panel is on the loopback: it gives a pass for the registration
token, registers the box and gives a pass to its agent. The box is made clean
for the probe -- ``/opt/pridem`` is put aside -- and given back after it.
"""

import base64
import re
import shutil
import threading
import time
import warnings
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

from test_tier3_code_pass import _github
from test_tier3_whole_install import (
    AGENT_UNIT,
    BOXES,
    FIRST_TOKEN,
    INSTALL_SH,
    PRIDEM,
    _beats_after,
    _release_after,
    _run,
    _stdout,
    _unit_says,
    _VersionPanel,
)

from pridem.protocol import CodeToken, Refusal
from pridem.runner import SubprocessRunner, clean_env
from pridem.steps.self_update import MACHINE, RELEASES

import closed_github as closed  # isort: skip -- the path is of the import above

HOME = Path("/opt/pridem")
ASIDE = Path("/opt/pridem.dm420")


class _MachinePanel(_VersionPanel):
    """The Panel of the first contact that gives passes to the machine's
    repository: for the registration token, and to the agent by the box's
    signature."""

    github: ClassVar[closed.ClosedGithub]
    origin: ClassVar[str] = ""
    given: ClassVar[list[str]] = []

    def _answer(self, body: bytes) -> tuple[int, bytes]:
        if self.path == "/connect/code-token":
            if self.headers.get("X-Primer-Token") not in BOXES or body:
                return 404, Refusal(code="token-unknown").model_dump_json().encode()
            ends = datetime.now(UTC) + timedelta(hours=1)
            made = CodeToken.model_validate(
                {
                    "repo": MACHINE,
                    "token": self.github.give(MACHINE),
                    "expires_at": ends.strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
            self.given.append(made.token.get_secret_value())
            return 200, made.model_dump_json().encode()
        if self.path == "/agent/v1/code-token":
            public = base64.b64encode(self.public).decode()
            panel = closed.CodePanel(self.github, public, self.origin)
            url, headers = self.origin + self.path, dict(self.headers.items())
            answer = panel.request("POST", url, body, headers, None)
            self.given.extend(panel.given)
            return answer.status, answer.body
        return super()._answer(body)


def _pin(script: str, name: str) -> str:
    found = re.search(rf'^{name}="([^"]+)"$', script, re.M)
    assert found is not None, name
    return found[1]


def _published(script: str) -> tuple[str, str, bytes]:
    """``install.sh`` of this run with the addresses of GitHub for its own: its
    tag, its text and the wheel its pin named."""
    tag, wheel = _pin(script, "TAG"), Path(_pin(script, "WHEEL_URL")[7:])
    url = f"{RELEASES}/releases/download/{tag}/{wheel.name}"
    text = script.replace(f'REPO="{_pin(script, "REPO")}"', f'REPO="{RELEASES}"')
    return tag, text.replace(f"file://{wheel}", url), wheel.read_bytes()


def test_probe_DM_420_a_clean_box_gets_a_closed_machine(tmp_path: Path) -> None:
    """DM-420, group ``a``: a box with no ``/opt/pridem``, the machine's
    repository closed. The Panel's one command -- ``install.sh`` with a
    registration token -- installs the machine by a pass, registers the box and
    runs its agent; then the Panel gives ``self-update`` to a higher release of
    the same closed repository, and the agent runs it by a pass of its own.
    Neither the token nor a pass is in an argument, in the install's log or in
    a file of the box. Measured into the run's output (par0 14.3)."""
    [said] = _stdout([PRIDEM, "version"])
    before = said.split()[1]
    first = INSTALL_SH.read_text(encoding="utf-8")
    after, source = _release_after(before)
    second = Path(source.removeprefix("file://")).read_text(encoding="utf-8")
    sops_version = _pin(first, "SOPS_VERSION")
    sops = Path("/usr/local/bin/sops").read_bytes()  # the one install.sh fetched

    HOME.rename(ASIDE)
    began = time.monotonic()
    server: ThreadingHTTPServer | None = None
    arguments = closed.ProcessArguments()
    try:
        with _github(tmp_path, closed.NAMES) as github, arguments.watched():
            (github.repos / "inzoddwetrust").mkdir()
            (github.repos / f"{MACHINE}.git").symlink_to(
                "/tmp/tier3/primer-next.git"  # noqa: S108 -- both releases are in it
            )
            github.public.add("getsops/sops")
            github.releases["getsops/sops", sops_version] = {
                f"sops-{sops_version}.linux.amd64": sops
            }
            for script in (first, second):
                tag, text, wheel = _published(script)
                name = f"pridem-{tag[1:]}-py3-none-any.whl"
                github.releases[MACHINE, tag] = {
                    "install.sh": text.encode(),
                    name: wheel,
                }
            command = tmp_path / "install.sh"
            command.write_text(_published(first)[1], encoding="utf-8")
            handler: type[_MachinePanel] = type(
                "Panel",
                (_MachinePanel,),
                {"used": set(), "queue": [], "seen": [], "lines": {}, "verdicts": {},
                 "beats": [], "versions": [], "given": [], "github": github},
            )  # fmt: skip
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            handler.origin = f"http://127.0.0.1:{server.server_address[1]}"

            screen: list[str] = []
            env = {"PRIDEM_REGISTER_TOKEN": FIRST_TOKEN, "PRIDEM_PANEL": handler.origin}
            code = (
                SubprocessRunner()
                .run(
                    ["bash", str(command)],
                    expect=(0, 1),
                    timeout=600,
                    env={**clean_env(), **env},
                    on_line=lambda stream, line, cut: screen.append(line),
                )
                .code
            )
            assert code == 0, screen
            installed = round(time.monotonic() - began, 1)
            assert _stdout([PRIDEM, "version"]) == [f"pridem {before}"]
            assert _unit_says("ActiveState") == "active"
            assert len(handler.given) == 1
            _beats_after(handler, 0)

            ends = datetime.now(UTC) + timedelta(minutes=10)
            expires = ends.strftime("%Y-%m-%dT%H:%M:%SZ")
            handler.queue.append(
                {"id": "cmd-420", "verb": "self-update", "expires_at": expires,
                 "args": {"tag": after}}
            )  # fmt: skip
            asked = time.monotonic()
            while after[1:] not in handler.versions:
                assert time.monotonic() - asked < 420, (handler.seen, handler.versions)
                time.sleep(1)
            updated = round(time.monotonic() - asked, 1)
            assert _stdout([PRIDEM, "version"]) == [f"pridem {after[1:]}"]
            assert len(handler.given) == 2
            assert github.led == []
            log = Path("/var/log/pridem-install.log")
            seen = "\n".join(arguments.seen)
            assert "remote-https" in seen
            for value in (FIRST_TOKEN, *handler.given):
                assert value not in seen and value not in "\n".join(screen)
                assert closed.holders_of(value, HOME, log) == []
    finally:
        _run(["systemctl", "disable", "--now", AGENT_UNIT], expect=(0, 1, 5))
        Path("/etc/systemd/system", AGENT_UNIT).unlink(missing_ok=True)
        _run(["systemctl", "daemon-reload"])
        if server is not None:
            server.shutdown()
            server.server_close()
        shutil.rmtree(HOME, ignore_errors=True)
        ASIDE.rename(HOME)
    assert _stdout([PRIDEM, "version"]) == [f"pridem {before}"]
    warnings.warn(
        f"DM-420 measure: the first install {installed} s, the self-update "
        f"{updated} s after its command",
        stacklevel=1,
    )
