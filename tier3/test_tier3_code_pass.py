"""Tier 3 of DM-420: the code by an hour's pass of the Panel.

GitHub and the Panel are the runner's own: a server of ``https://github.com``
on ``127.0.0.3:443`` whose repositories open to a pass alone (``tests/
closed_github.py``), its name sent there by ``/etc/hosts`` and its certificate
put among the system's for the time of the probe, and a Panel on the loopback
that gives the passes. The machine is the one of the wheel: it knows of no
test. No key of a real App is here, and every pass is invented.
"""

import json
import os
import shutil
import signal
import sys
import threading
import time
import warnings
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml
from test_tier3_whole_install import (
    MIRROR,
    OPT,
    PRIDEM,
    _copy_of_blank,
    _group_box,
    _group_elapsed_s,
    _mirror_back_at_the_pin,
    _passport,
    _push,
    _replace_once,
    _run,
    _stdout,
    _verdict_of,
    mirror,
)

from pridem.identity import load_seed, public_key
from pridem.runner import SubprocessRunner
from pridem.steps.git import repo
from pridem.steps.identity import PanelUnreachable
from pridem.steps.keys import write_ssh_config

sys.path.append(str(Path(__file__).resolve().parent.parent / "tests"))
from closed_github import (  # noqa: E402 -- the path above
    ClosedGithub,
    CodePanel,
    holders_of,
    register_box,
)

__all__ = [
    "_group_box",
    "_mirror_back_at_the_pin",
    "mirror",
]

HOME = Path("/opt/pridem")
HOSTS = Path("/etc/hosts")
TRUSTED = Path("/usr/local/share/ca-certificates/dm420-github.crt")
ADDRESS = ("127.0.0.3", 443)
PRODUCT = "git@github.com:tier3/primer-blank.git"
SERVICE = "git@github.com:tier3/primer-blank-service.git"
SERVICE_FILE = "file:///srv/tier3/primer-blank-service.git"


@contextmanager
def _github(
    tmp: Path, names: Sequence[str] = ("github.com",)
) -> Iterator[ClosedGithub]:
    """GitHub of the runner's own under ``names``, trusted by the system; taken
    away after, whatever happened."""
    github = ClosedGithub(tmp, ADDRESS)
    hosts = HOSTS.read_text(encoding="utf-8")
    try:
        ours = "".join(f"{ADDRESS[0]} {name}\n" for name in names)
        HOSTS.write_text(ours + hosts, encoding="utf-8")
        shutil.copy(github.cert, TRUSTED)
        _run(["update-ca-certificates"])
        yield github
    finally:
        github.go.set()
        HOSTS.write_text(hosts, encoding="utf-8")
        TRUSTED.unlink(missing_ok=True)
        _run(["update-ca-certificates", "--fresh"])
        github.server.shutdown()
        github.server.server_close()


@contextmanager
def _closed(tmp: Path) -> Iterator[tuple[ClosedGithub, CodePanel]]:
    """GitHub and the Panel up, the box registered in it; all of it taken away
    after, whatever happened."""
    assert not (HOME / "agent").exists(), "the group's box is in no Panel"
    found: list[CodePanel] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            [panel] = found
            url, headers = panel.origin + self.path, dict(self.headers.items())
            try:
                answer = panel.request("POST", url, body, headers, None)
            except PanelUnreachable:
                self.close_connection = True
                return
            self.send_response(answer.status)
            self.send_header("Content-Length", str(len(answer.body)))
            self.end_headers()
            self.wfile.write(answer.body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with _github(tmp) as github:
            register_box(HOME, origin)
            public = public_key(load_seed(HOME, os.geteuid()))
            found.append(CodePanel(github, public, origin))
            yield github, found[0]
    finally:
        shutil.rmtree(HOME / "agent", ignore_errors=True)
        server.shutdown()


def _by_pass(tmp: Path, version: int) -> str:
    """The passport of the box, its code by passes."""
    path = _passport(tmp, version=version)
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document["product"]["repo"] = PRODUCT
    document["access"]["mode"] = "github-app"
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return str(path)


def _containers() -> list[str]:
    return sorted(_stdout(["docker", "ps", "-q", "--no-trunc"]))


def _copy(tmp: Path, blank: Path, name: str) -> Path:
    """A copy of the blank whose service is on GitHub too, pushed."""
    copy = _copy_of_blank(tmp, blank, name)
    _replace_once(copy / "primer.yaml", SERVICE_FILE, SERVICE)
    (copy / "DM-420").write_text(f"{name}\n", encoding="utf-8")
    _push(copy, blank, f"DM-420: {name}")
    return copy


def _no_git_left() -> None:
    end = time.monotonic() + 60
    while time.monotonic() < end:
        running = _run(["pgrep", "-f", "remote-https"], expect=(0, 1))
        if not running:
            return
        time.sleep(1)
    raise AssertionError("a git of the killed run still goes")


def _nowhere(values: list[str]) -> None:
    """None of ``values`` in a file of the box where the machine writes."""
    roots = [HOME, OPT, Path("/opt/primer-blank-service"), Path("/tmp")]  # noqa: S108
    roots.append(Path("/var/log"))
    for value in values:
        assert holders_of(value, *roots) == []


def test_probe_DM_420_a_live_box_goes_over_to_passes(
    tmp_path: Path, mirror: Path
) -> None:
    """DM-420, the first of group ``i``, on the box its install left: the box
    has keys to read of ``deploy-keys`` -- and one that writes. ``update`` of
    the passport with ``access.mode: github-app``, its product and its service
    closed on GitHub:

    - the Panel refuses the service -- red with its code, the same containers
      run, ``current`` is where it was, every key is in place;
    - a pass whose hour ends in the middle of the fetch -- green, on a new one;
      the keys to read are gone, the one that writes is there;
    - ``pridem`` killed with SIGKILL in the middle of a fetch -- no pass in
      ``/opt/pridem``, the product's and the service's directories, ``/tmp``,
      ``/var/log``; the next ``update`` is green;
    - back to ``deploy-keys`` (``file://``: no key asked) -- green.

    Measured into the run's output (par0 14.3): what each run asked the Panel
    and its time."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    read, write = [repo(PRODUCT), repo(SERVICE)], repo(PRODUCT, write=True)
    keys = HOME / "keys"
    write_ssh_config(Path("/"), [*read, write])
    for found in (*read, write):
        (keys / found.alias).write_text("an invented key\n", encoding="utf-8")
        (keys / f"{found.alias}.pub").write_text("invented\n", encoding="utf-8")
    measured: dict[str, object] = {}
    _copy(tmp_path, mirror, "dm420-first")
    with _closed(tmp_path) as (github, panel):
        (github.repos / "tier3").mkdir()
        for name in ("primer-blank", "primer-blank-service"):
            link = github.repos / "tier3" / f"{name}.git"
            link.symlink_to(MIRROR.parent / f"{name}.git")

        before = (_containers(), os.readlink(OPT / "current"))
        panel.foreign = {"tier3/primer-blank-service"}
        verdict, printed = _verdict_of(
            "update", "--passport", _by_pass(tmp_path, version=401)
        )
        [failed] = [s for s in verdict.steps if s.status == "failed"]
        assert failed.reason is not None, printed
        assert failed.reason.code == "code_access:code-repo-foreign", printed
        assert (_containers(), os.readlink(OPT / "current")) == before
        assert all((keys / found.alias).exists() for found in (*read, write))

        _copy(tmp_path, mirror, "dm420-over")  # a pack to fetch
        panel.foreign, panel.asked, github.ends = set(), [], 1
        mark = time.monotonic()
        verdict, printed = _verdict_of(
            "update", "--passport", _by_pass(tmp_path, version=402)
        )
        assert verdict.result == "green", printed
        assert github.ends == 0, "no fetch met an hour that was over"
        measured["update"] = [panel.asked, round(time.monotonic() - mark, 1)]
        assert not any((keys / found.alias).exists() for found in read)
        assert (keys / write.alias).exists()
        [dropped] = [s for s in verdict.steps if s.name == "drop_read_keys"]
        assert dropped.verify is not None
        assert dropped.verify["dropped"] == [found.alias for found in read]
        origin = ["git", "--git-dir", str(OPT / "git"), "remote", "get-url", "origin"]
        assert _stdout(origin) == ["https://github.com/tier3/primer-blank.git"]
        _nowhere(panel.given)

        _copy(tmp_path, mirror, "dm420-killed")
        github.holds.set()
        given = len(panel.given)
        argv = [PRIDEM, "update", "--passport", _by_pass(tmp_path, version=403)]
        script = 'echo $$ >"$0"; exec "$@"'
        pid = tmp_path / "pid"
        thread = threading.Thread(
            target=lambda: SubprocessRunner().run(
                ["sh", "-c", script, str(pid), *argv],
                expect=(-9, 137),
                timeout=600,
                on_line=lambda stream, line, cut: None,
            )
        )
        thread.start()
        assert github.held.wait(300), "the fetch never came to the pack"
        os.kill(int(pid.read_text()), signal.SIGKILL)
        _nowhere(panel.given[given:])
        github.holds.clear()
        github.go.set()
        thread.join(120)
        assert not thread.is_alive()
        _no_git_left()  # it holds the lock of the run that died
        assert len(panel.given) > given
        _nowhere(panel.given)
        verdict, printed = _verdict_of(
            "update", "--passport", _by_pass(tmp_path, version=403)
        )
        assert verdict.result == "green", printed

    copy = _copy_of_blank(tmp_path, mirror, "dm420-back")
    (copy / "DM-420").write_text("dm420-back\n", encoding="utf-8")
    _push(copy, mirror, "DM-420: the service by file:// again")
    verdict, printed = _verdict_of(
        "update", "--passport", str(_passport(tmp_path, version=404))
    )
    assert verdict.result == "green", printed
    for found in (*read, write):
        (keys / found.alias).unlink(missing_ok=True)
        (keys / f"{found.alias}.pub").unlink(missing_ok=True)
    (keys / "ssh_config").unlink(missing_ok=True)
    measured["group"] = round(_group_elapsed_s())
    warnings.warn(f"DM-420 measure: {json.dumps(measured)}", stacklevel=1)
