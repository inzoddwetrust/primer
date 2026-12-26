"""The probes of DM-420, the second half: the machine itself out of its own
closed repository -- ``self-update``, the first install, the tag of a release
(the owner's word 25.12).

git and curl are the real ones, GitHub is a server of the loopback that opens
to a pass alone (``closed_github.py``); what builds a venv is stubbed. Every
token and every pass is invented.
"""

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sys
import threading
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import yaml
from closed_github import (
    PANEL,
    ClosedGithub,
    CodePanel,
    ConnectPanel,
    ProcessArguments,
    holders_of,
    outside,
    refusal,
    register_box,
)
from closed_machine import INSTALL, MACHINE, machine_runner, published
from passport_support import passport_example, section, write_passport
from self_update_support import RELEASES, Release, Spoil, install_machine, tree
from test_steps_sources import commit, git

import pridem
from pridem.cli import run as command_line
from pridem.events import Json
from pridem.runner import Stream, SubprocessRunner
from pridem.steps import code_pass
from pridem.verbs import run as run_verbs

REPO = Path(__file__).resolve().parents[1]
TAG = "v0.1.12"
TOKEN = f"invented-{secrets.token_urlsafe(24)}"


@pytest.fixture
def github(tmp_path: Path) -> Iterator[ClosedGithub]:
    made = ClosedGithub(tmp_path)
    yield made
    made.go.set()
    made.server.shutdown()


# --- 10: self-update ------------------------------------------------------------------


@dataclass
class Box:
    """A box with a machine in use and, unless a test takes it away, its
    registration in a Panel."""

    fs_root: Path
    github: ClosedGithub
    panel: CodePanel
    release: Release
    calls: list[tuple[str, ...]] = field(default_factory=list)
    printed: str = ""

    @property
    def home(self) -> Path:
        return self.fs_root / "opt" / "pridem"

    def update(
        self,
        tag: str = TAG,
        before: Callable[[Sequence[str]], None] = lambda argv: None,
    ) -> tuple[int, dict[str, Json]]:
        runner = machine_runner(self.github, self.release, self.fs_root, before)
        out, err = io.StringIO(), io.StringIO()
        code = command_line(
            ["--json", "self-update", tag],
            root=self.home,
            fs_root=self.fs_root,
            runner=runner,
            out=out,
            err=err,
        )
        self.calls = runner.calls
        self.printed = out.getvalue() + err.getvalue()
        return code, json.loads(out.getvalue()) if out.getvalue() else {}


@pytest.fixture
def box(tmp_path: Path, github: ClosedGithub, monkeypatch: pytest.MonkeyPatch) -> Box:
    fs_root = tmp_path / "box"
    public = register_box(fs_root / "opt" / "pridem")
    panel = CodePanel(github, public)
    monkeypatch.setattr(run_verbs, "code_requests", lambda: panel)
    monkeypatch.setattr(code_pass, "PAUSE_S", 0.0)
    install_machine(fs_root / "opt" / "pridem", "v0.1.11")
    # a helper of root's own git would keep what it is told
    (fs_root / ".gitconfig").write_text("[credential]\n\thelper = store\n")
    return Box(fs_root, github, panel, published(tmp_path, github))


def _reason(verdict: dict[str, Json]) -> dict[str, Json]:
    steps = verdict["steps"]
    assert isinstance(steps, list)
    [failed] = [s for s in steps if isinstance(s, dict) and s["status"] == "failed"]
    reason = failed["reason"]
    assert isinstance(reason, dict)
    return reason


def _passport(box: Box, tmp: Path, mode: str, *, own: bool) -> None:
    """The box's passport copy; ``own`` -- the server the Panel runs on."""
    data = passport_example()
    section(data, "access")["mode"] = mode
    if own:
        section(data, "domains")["api"] = PANEL.removeprefix("https://")
    shutil.copy(write_passport(tmp, data), box.home / "passport.yaml")


@pytest.mark.parametrize(
    "server", ["no passport", "deploy-keys", "github-app", "the Panel's own"]
)
def test_probe_DM_420_self_update_of_a_closed_machine(
    box: Box, tmp_path: Path, server: str
) -> None:
    """The machine's repository closed: the release is installed by one pass,
    asked once and for that repository alone, whatever ``access.mode`` is and
    on the Panel's own server too. The pass is in no argument, no line, no file
    of the box, and is not led to the host of the files."""
    if server != "no passport":
        own = server == "the Panel's own"
        mode = "github-app" if own else server
        _passport(box, tmp_path, mode, own=own)
    arguments = ProcessArguments()
    with arguments.watched():
        code, verdict = box.update()
    assert code == 0, box.printed
    assert tree(box.home) == ["v0.1.11", TAG, f"current={TAG}"]
    assert box.panel.asked == [MACHINE]
    [given] = box.panel.given
    assert (MACHINE, "", False) in box.github.asked  # with none first
    assert {token for _, token, opened in box.github.asked if opened} == {given}
    assert box.github.led == []
    seen = "\n".join([*arguments.seen, *(" ".join(call) for call in box.calls)])
    assert "remote-https" in seen and "https://api.github.com/repos/" in seen
    for text in (seen, box.printed, json.dumps(verdict)):
        assert given not in text
    assert holders_of(given, box.fs_root) == []
    assert list((box.home / "journal").glob("*.jsonl"))


@pytest.mark.parametrize(
    ("spoil", "code", "pin"),
    [
        (Spoil(tag="v0.1.13"), "release:pin-differs", "tag"),
        (Spoil(repo="https://github.com/inzoddwetrust/other"), "release:pin-differs",
         "repo"),
        (Spoil(commit="f" * 40), "release:pin-differs", "commit"),
        (Spoil(), "build:pin-differs", "head"),
        (Spoil(wheel=b"another wheel"), "build:pin-differs", "sha256"),
        (Spoil(version="0.1.99"), "build:pin-differs", "version"),
    ],
    ids=["1 tag", "2 repo", "3 commit of the tag", "4 clone", "5 wheel", "6 version"],
)  # fmt: skip
def test_probe_DM_420_the_six_layers_stand_on_the_way_by_a_pass(
    box: Box, tmp_path: Path, spoil: Spoil, code: str, pin: str
) -> None:
    """Each layer of ``self-update`` with its defect in a closed release:
    refused by its pin, the machine in use as it was. The fourth: the tag moved
    between ``ls-remote`` and the clone."""
    (box.github.repos / f"{MACHINE}.git").unlink()
    shutil.rmtree(tmp_path / "work" / "machine")
    shutil.rmtree(tmp_path / "machine.git")
    box.release = published(tmp_path, box.github, spoil=spoil)

    def before(argv: Sequence[str]) -> None:
        if pin == "head" and argv[1] == "clone":
            commit(tmp_path, "machine", {"requirements.lock": "# next\n"})
            bare = tmp_path / "machine.git"
            git(bare, "tag", "-f", TAG, "main")

    exit_code, verdict = box.update(before=before)
    assert exit_code == 1, box.printed
    reason = _reason(verdict)
    assert (reason["code"], reason["pin"]) == (code, pin)
    assert box.panel.asked == [MACHINE]
    assert tree(box.home) == ["v0.1.11", "current=v0.1.11"]


def test_probe_DM_420_a_pass_that_ends_in_a_self_update(box: Box) -> None:
    """The hour is over in the middle of the clone, then before a file of the
    API: each time one new pass, and the update goes on. A pass GitHub refuses
    anew is ``code-pass-refused``."""
    box.github.ends = 1

    def before(argv: Sequence[str]) -> None:
        if argv[0] == "curl" and "/releases/assets/" in argv[-1]:
            if len(box.panel.given) == 2:
                box.github.open.clear()

    code, _ = box.update(before=before)
    assert code == 0, box.printed
    assert box.panel.asked == [MACHINE] * 3

    shutil.rmtree(box.home / "versions" / TAG)
    (box.home / "current").unlink()
    (box.home / "current").symlink_to(box.home / "versions" / "v0.1.11")
    code, verdict = box.update(before=lambda argv: box.github.open.clear())
    assert (code, _reason(verdict)["code"]) == (1, "release:code-pass-refused")
    assert tree(box.home) == ["v0.1.11", "current=v0.1.11"]


@pytest.mark.parametrize(
    ("said", "code"),
    [
        (refusal("code-repo-foreign"), "code-repo-foreign"),
        (refusal("code-app-absent"), "code-app-absent"),
        (refusal("code-github-down", 502), "code-github-down"),
        (refusal("code-github-down", 409), "code-github-down"),
        ((503, b""), "code-panel-down"),
        ((404, b"<html>"), "code-panel-old"),
        ((418, b"<html>"), "code-panel-refused"),
        ("unreachable", "code-panel-unreachable"),
        (None, "code-no-panel"),
    ],
)
def test_probe_DM_420_why_a_closed_machine_is_not_updated(
    box: Box, said: tuple[int, bytes] | None, code: str
) -> None:
    """The repository is closed and there is no pass: the reason is the pass's,
    and the machine in use is as it was."""
    if said is None:
        shutil.rmtree(box.home / "agent")
    box.panel.always = said
    exit_code, verdict = box.update()
    assert exit_code == 1
    assert _reason(verdict)["code"] == f"release:{code}"
    assert tree(box.home) == ["v0.1.11", "current=v0.1.11"]


def test_probe_DM_420_a_closed_machine_has_no_such_release(box: Box) -> None:
    """A tag the closed repository has not, and a release with no wheel: known
    by the pass, ``not-a-release``."""
    code, verdict = box.update("v0.1.13")
    assert (code, _reason(verdict)["code"]) == (1, "release:not-a-release")
    assert box.panel.asked == [MACHINE]
    del box.github.releases[MACHINE, TAG][f"pridem-{TAG[1:]}-py3-none-any.whl"]
    code, verdict = box.update()
    assert (code, _reason(verdict)["code"]) == (1, "build:not-a-release")
    assert tree(box.home) == ["v0.1.11", "current=v0.1.11"]


# --- 11: the first install ------------------------------------------------------------

STUBS = {
    "uname": "echo x86_64\n",
    "id": "echo 0\n",
    "sleep": "exit 0\n",
    "apt-get": "cut apt\n",
    "git": (
        'case $1 in clone|ls-remote) [ "$GIT_TERMINAL_PROMPT" = 0 ] ||'
        ' echo "git would ask at the terminal" >> "$CALLS";; esac\n'
        'cut "$1"\nexec @GIT@ "$@"\n'
    ),
    "curl": (
        "for last; do :; done\ncase $last in *sops*) cut sops;; */assets/*) cut wheel;;"
        ' */releases/tags/*) cut release;; esac\nexec @CURL@ "$@"\n'
    ),
    "python3": (
        'if [ "$1" != -m ]; then exec @PYTHON@ "$@"; fi\n'
        'cut venv\nmkdir -p "$3/bin"\n'
        "printf '#!/bin/sh\\nexit 0\\n' > \"$3/bin/pip\"\n"
        "cat > \"$3/bin/pridem\" <<'EOF'\n"
        "#!/bin/sh\n"
        '[ "$1" = version ] && { echo "pridem 0.1.12"; exit 0; }\n'
        'echo "$*" >> "$CALLS"\n'
        'if [ "$1" = register ]; then\n'
        '  mkdir -p "$PRIDEM_ROOT/opt/pridem/agent"\n'
        '  echo "token=${PRIDEM_REGISTER_TOKEN:-}" > "$CALLS.env"\n'
        '  echo x > "$PRIDEM_ROOT/opt/pridem/agent/registration.json"\n'
        "fi\n"
        '[ "$CUT" = "$1" ] && kill -9 $PPID\n'
        "exit 0\n"
        "EOF\n"
        'chmod 755 "$3/bin/pip" "$3/bin/pridem"\n'
    ),
}
"""What a first install calls: the network is git's and curl's own; ``cut`` --
the install dies of SIGKILL at the step ``$CUT``."""


@dataclass
class Clean:
    """A clean system the machine is installed on by ``install.sh``."""

    tmp: Path
    github: ClosedGithub
    panel: ConnectPanel
    script: Path
    screen: list[str] = field(default_factory=list)

    @property
    def root(self) -> Path:
        return self.tmp / "root"

    @property
    def log(self) -> str:
        return (self.root / "var" / "log" / "pridem-install.log").read_text()

    @property
    def calls(self) -> list[str]:
        path = self.tmp / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def install(self, cut: str = "", **env: str) -> int:
        self.screen = []
        given = {
            "PATH": f"{self.tmp / 'stubs'}:/usr/bin:/bin",
            "PRIDEM_ROOT": str(self.root),
            "TMPDIR": str(self.tmp / "scratch"),
            "HOME": str(self.tmp / "root-home"),
            "CALLS": str(self.tmp / "calls"),
            "CUT": cut,
            "PRIDEM_REGISTER_TOKEN": TOKEN,
            "PRIDEM_PANEL": self.panel.origin,
            **outside(self.github),
            **env,
        }
        return (
            SubprocessRunner()
            .run(
                ["bash", str(self.script)],
                env={
                    key: value for key, value in given.items() if value or key == "CUT"
                },
                expect=(0, 1, -9, 137),
                timeout=180,
                on_line=lambda stream, line, more: self.screen.append(line),
            )
            .code
        )

    def installed(self) -> bool:
        current = self.root / "opt" / "pridem" / "current"
        return current.is_symlink() and (current / "venv" / "bin" / "pridem").exists()


@pytest.fixture
def clean(tmp_path: Path, github: ClosedGithub) -> Iterator[Clean]:
    release = published(tmp_path, github)
    text = INSTALL.read_text(encoding="utf-8")
    sops = b"sops"
    version = re.search(r'^SOPS_VERSION="(.+)"$', text, re.M)
    assert version is not None
    text = re.sub(
        r'^SOPS_SHA256=".+"$',
        f'SOPS_SHA256="{hashlib.sha256(sops).hexdigest()}"',
        text,
        flags=re.M,
    )
    github.public.add("getsops/sops")
    github.releases["getsops/sops", version[1]] = {
        f"sops-{version[1]}.linux.amd64": sops
    }
    for pin, value in {
        "TAG": TAG,
        "COMMIT": release.commit,
        "WHEEL_SHA256": hashlib.sha256(release.wheel).hexdigest(),
        "REPO": RELEASES,
        "WHEEL_URL": f"{RELEASES}/releases/download/{TAG}/"
        f"pridem-{TAG[1:]}-py3-none-any.whl",
    }.items():
        text = text.replace(f"@PRIDEM_{pin}@", value)
    (tmp_path / "install.sh").write_text(text)
    for name in ("stubs", "scratch", "root-home", "root/etc", "root/usr/local/bin"):
        (tmp_path / name).mkdir(parents=True)
    (tmp_path / "root/etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
    # a helper of the box's own git would keep what it is told
    (tmp_path / "root-home/.gitconfig").write_text("[credential]\n\thelper = store\n")
    tools = {"@GIT@": "git", "@CURL@": "curl", "@PYTHON@": "python3"}
    for name, body in STUBS.items():
        for mark, tool in tools.items():
            body = body.replace(mark, shutil.which(tool, path="/usr/bin:/bin") or tool)
        head = '#!/bin/sh\ncut() { [ "$CUT" != "$1" ] || kill -9 $PPID; }\n'
        (tmp_path / "stubs" / name).write_text(head + body)
        (tmp_path / "stubs" / name).chmod(0o755)
    panel = ConnectPanel(github, TOKEN, MACHINE)
    yield Clean(tmp_path, github, panel, tmp_path / "install.sh")
    panel.server.shutdown()


def test_probe_DM_420_first_contact_of_a_closed_machine(clean: Clean) -> None:
    """``install.sh`` with the registration token of the Panel's command, the
    machine's repository closed: the Panel is asked by the header alone, with
    an empty body; the machine is built and registered by the same token.
    Neither the token nor the pass is in an argument, on the screen, in the
    log or in a file -- looked for while the clone goes, and after."""
    clean.github.holds.set()
    arguments = ProcessArguments()
    codes: list[int] = []
    with arguments.watched():
        thread = threading.Thread(target=lambda: codes.append(clean.install()))
        thread.start()
        assert clean.github.held.wait(120), "the clone never came to the pack"
        [given] = clean.panel.given
        disk = [clean.root, clean.tmp / "scratch", clean.tmp / "root-home"]
        assert holders_of(given, *disk) == [] and holders_of(TOKEN, *disk) == []
        clean.github.go.set()
        thread.join(120)
    assert codes == [0], clean.screen
    assert clean.installed()
    assert clean.panel.asked == [("/connect/code-token", TOKEN, b"")]
    assert clean.calls == [f"register --panel {clean.panel.origin}", "agent install"]
    assert (clean.tmp / "calls.env").read_text() == f"token={TOKEN}\n"
    assert clean.github.led == []
    seen = "\n".join(arguments.seen)
    assert "remote-https" in seen
    for value in (TOKEN, given):
        for text in (seen, clean.log, "\n".join(clean.screen)):
            assert value not in text
        assert holders_of(value, *disk) == []
    assert "the Panel gave a pass to it" in clean.log


@pytest.mark.parametrize(
    ("said", "words"),
    [
        (refusal("token-used", 410), "token-used -- take a new command in the Panel"),
        (refusal("token-expired", 410), "token-expired -- take a new command"),
        (refusal("code-app-absent"), "code-app-absent"),
        (refusal("code-github-down", 502), "code-github-down"),
        ((404, b"<html>"), "it gives no passes yet -- update the Panel first"),
        ((503, b""), "it answers 503"),
        ((200, b"{}"), "its answer is no pass to it"),
        ((418, b""), "it answers 418"),
    ],
)
def test_probe_DM_420_why_a_closed_machine_is_not_installed(
    clean: Clean, said: tuple[int, bytes], words: str
) -> None:
    """The Panel gives no pass: the install stops with its reason on the first
    line, and nothing of the machine is there."""
    clean.panel.always = said
    assert clean.install() == 1
    [line] = [s for s in clean.screen if s.startswith("install.sh: https://")][:1]
    assert line.startswith(f"install.sh: {RELEASES} is closed and the Panel")
    assert words in line
    assert not clean.installed()
    assert TOKEN not in "\n".join(clean.screen) + clean.log


@pytest.mark.parametrize(
    "env",
    [
        {"PRIDEM_REGISTER_TOKEN": ""},
        {"PRIDEM_PANEL": ""},
        {"PRIDEM_PANEL": "http://panel.example.org"},
    ],
    ids=["no token", "no Panel", "a Panel in the clear"],
)
def test_probe_DM_420_a_closed_machine_with_nobody_to_ask(
    clean: Clean, env: dict[str, str]
) -> None:
    """No token, no Panel, or one the token would go to in the clear: said so,
    the token led nowhere."""
    assert clean.install(**env) == 1
    said = "\n".join(clean.screen)
    assert f"{RELEASES} is closed" in said and "PRIDEM_PANEL" in said
    assert clean.panel.asked == [] and not clean.installed()


def test_probe_DM_420_the_pins_stand_on_a_first_contact_by_a_pass(
    clean: Clean,
) -> None:
    """``COMMIT`` and the wheel's sum, each with its defect, by the pass."""
    good = clean.script.read_text()
    spoiled = f'COMMIT="{"f" * 40}"'
    clean.script.write_text(re.sub(r'^COMMIT=".+"$', spoiled, good, flags=re.M))
    assert clean.install() == 1
    assert "the pin is" in "\n".join(clean.screen) and not clean.installed()
    clean.script.write_text(good)
    [wheel] = clean.github.releases[MACHINE, TAG].keys() - {"install.sh"}
    clean.github.releases[MACHINE, TAG][wheel] = b"another wheel"
    assert clean.install() == 1 and not clean.installed()
    assert len(clean.panel.given) == 2


# --- 12: open -------------------------------------------------------------------------


def test_probe_DM_420_an_open_machine_asks_no_pass(box: Box) -> None:
    """The repository open: ``self-update`` asks nobody -- a box in no Panel is
    updated, a tag that is not there is ``not-a-release`` as before, with a
    Panel and with none; no request to GitHub carries a pass."""
    box.github.public.add(MACHINE)
    code, verdict = box.update("v0.1.13")
    assert (code, _reason(verdict)["code"]) == (1, "release:not-a-release")
    shutil.rmtree(box.home / "agent")
    code, verdict = box.update("v0.1.13")
    assert (code, _reason(verdict)["code"]) == (1, "release:not-a-release")
    code, _ = box.update()
    assert code == 0, box.printed
    assert box.panel.asked == []
    assert not any("PRIDEM_CODE_PASS" in " ".join(call) for call in box.calls)
    assert tree(box.home) == ["v0.1.11", TAG, f"current={TAG}"]


def test_probe_DM_420_an_open_machine_is_installed_with_no_pass(clean: Clean) -> None:
    """The pair for ``install.sh``: with a token and with none, a Panel that
    knows of no passes is not even asked."""
    clean.github.public.add(MACHINE)
    clean.panel.always = (404, b"")
    assert clean.install(PRIDEM_REGISTER_TOKEN="", PRIDEM_PANEL="") == 0, clean.screen
    assert clean.installed() and clean.calls == []
    shutil.rmtree(clean.root / "opt")
    assert clean.install() == 0, clean.screen
    assert clean.panel.asked == []


# --- 13: a cut ------------------------------------------------------------------------

CUT = """
import os, sys
from pathlib import Path

sys.path[:0] = [os.environ["TESTS"]]
from closed_machine import MachineRunner
from self_update_support import Release
from pridem.cli import run
from pridem.protocol import CodeToken
from pridem.steps.identity import Answer
from pridem.verbs import run as run_verbs


class Panel:
    def request(self, method, url, body, headers, timeout):
        given = {"repo": "inzoddwetrust/primer", "token": os.environ["GIVEN"],
                 "expires_at": "2099-01-01T00:00:00Z"}
        said = CodeToken.model_validate(given).model_dump_json()
        return Answer(200, said.encode())


run_verbs.code_requests = Panel
root = Path(os.environ["BOX"])
net = {k: os.environ[k] for k in ("https_proxy", "GIT_SSL_CAINFO", "CURL_CA_BUNDLE")}
release = Release("v0.1.12", os.environ["COMMIT"], b"wheel")
runner = MachineRunner(net, release, cut=int(os.environ["AT"]))
run(["self-update", "v0.1.12"], root=root / "opt/pridem", fs_root=root, runner=runner,
    out=sys.stdout, err=sys.stderr)
"""


def test_probe_DM_420_a_cut_self_update_goes_on(box: Box) -> None:
    """``self-update`` of a closed machine killed by SIGKILL at each of its
    commands in turn: the machine in use is whole after every one, no pass is
    left on the disk, and the run after the last is green."""
    given = box.github.give(MACHINE)
    script = box.fs_root / "cut.py"
    script.write_text(CUT)
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONPATH": str(Path(pridem.__file__).parent.parent),
        "TESTS": str(Path(__file__).parent),
        "GIVEN": given,
        "BOX": str(box.fs_root),
        "COMMIT": box.release.commit,
        **outside(box.github),
    }
    said: list[str] = []
    at, codes = 0, list[int]()
    while not codes or codes[-1] in (-9, 137):
        at += 1
        found = SubprocessRunner().run(
            [sys.executable, str(script)],
            env={**env, "AT": str(at)},
            expect=(-9, 137, 0, 1),
            timeout=120,
            on_line=lambda stream, line, more: said.append(line),
        )
        codes.append(found.code)
        assert tree(box.home)[-1] in ("current=v0.1.11", f"current={TAG}"), at
        assert holders_of(given, box.fs_root) == []
    assert codes[-1] == 0, said
    assert len(codes) > 10, "the kill never came to the build"
    assert tree(box.home)[-1] == f"current={TAG}"


@pytest.mark.parametrize(
    "step", ["apt", "sops", "clone", "release", "wheel", "venv", "agent"]
)
def test_probe_DM_420_a_cut_install_goes_on(clean: Clean, step: str) -> None:
    """``install.sh`` of a closed machine killed by SIGKILL at each step: the
    same command again installs it -- a pass spends no registration token. The
    last cut is at the agent's service, after the registration: the token is
    spent then, and the command goes on without it."""
    assert clean.install(cut=step) in (-9, 137), clean.screen
    again = {"PRIDEM_REGISTER_TOKEN": ""} if step == "agent" else {}
    assert clean.install(**again) == 0, clean.screen
    assert clean.installed()
    assert clean.calls[-1] == "agent install"
    for value in (TOKEN, *clean.panel.given):
        assert holders_of(value, clean.root, clean.tmp / "scratch") == []


# --- 14: the release of a closed machine ----------------------------------------------


TOOL = """
import os, runpy, sys

import pridem.runner

real = pridem.runner.clean_env
net = {k: os.environ[k] for k in ("https_proxy", "GIT_SSL_CAINFO")}
pridem.runner.clean_env = lambda: {**real(), **net}
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
"""``tools/release_tag.py`` as the workflows run it, told where the network is."""


def test_probe_DM_420_the_tag_of_a_closed_release(
    tmp_path: Path, github: ClosedGithub
) -> None:
    """``tools/release_tag.py`` on a closed repository by the job's token: the
    tag is read, the token is in no argument and on no line. With no token
    GitHub refuses; an open repository needs none."""
    release = published(tmp_path, github)
    script = tmp_path / "tool.py"
    script.write_text(TOOL)
    out: list[str] = []
    err: list[str] = []

    def keep(stream: Stream, line: str, more: bool) -> None:
        (out if stream is Stream.STDOUT else err).append(line)

    def tool(tag: str, found: str, **env: str) -> tuple[int, str]:
        out.clear()
        err.clear()
        code = (
            SubprocessRunner()
            .run(
                [sys.executable, str(script), str(REPO / "tools" / "release_tag.py"),
                 f"{RELEASES}.git", tag, found],
                env={
                    "PATH": os.environ["PATH"],
                    "PYTHONPATH": str(Path(pridem.__file__).parent.parent),
                    **outside(github),
                    **env,
                },
                expect=(0, 1),
                timeout=60,
                on_line=keep,
            )
            .code
        )  # fmt: skip
        assert token not in "\n".join([*out, *err])
        return code, "\n".join(out)

    token = github.give(MACHINE)
    arguments = ProcessArguments()
    with arguments.watched():
        for _ in range(3):
            assert tool(TAG, release.commit, GH_TOKEN=token) == (0, "same")
        assert tool(TAG, "f" * 40, GH_TOKEN=token) == (1, "moved")
        assert tool("v0.1.13", release.commit, GH_TOKEN=token) == (0, "new")
    seen = "\n".join(arguments.seen)
    assert "ls-remote" in seen and token not in seen
    assert tool(TAG, release.commit) == (1, "")
    assert "CommandFailed" in err[-1] and "ls-remote" in err[-1]
    github.public.add(MACHINE)
    assert tool(TAG, release.commit) == (0, "same")


def _token_problems(text: str) -> list[str]:
    """Every step that reads the tag has the job's token in its environment,
    and its job may read the contents."""
    found: list[str] = []
    readers = 0
    for name, job in yaml.safe_load(text)["jobs"].items():
        for step in job["steps"]:
            if "tools/release_tag.py" not in str(step.get("run", "")):
                continue
            readers += 1
            if step.get("env", {}).get("GH_TOKEN") != "${{ github.token }}":
                found.append(f"{name}: no token")
            if "GH_TOKEN" in str(step["run"]) or "github.token" in str(step["run"]):
                found.append(f"{name}: the token in the command")
            if job["permissions"]["contents"] not in ("read", "write"):
                found.append(f"{name}: may not read")
    return found if readers else ["the tag is not read"]


@pytest.mark.parametrize("workflow", ["release.yml", "tag.yml"])
def test_probe_DM_420_the_workflows_read_the_tag_by_the_job_s_token(
    workflow: str,
) -> None:
    text = (REPO / ".github" / "workflows" / workflow).read_text()
    assert _token_problems(text) == []
    planted = {
        "no token": text.replace("GH_TOKEN:", "OTHER:"),
        "no right": re.sub(r"contents: (read|write)", "contents: none", text),
        "the token in the command": text.replace(
            "tools/release_tag.py", "tools/release_tag.py $GH_TOKEN"
        ),
    }
    for label, defect in planted.items():
        assert _token_problems(defect) != [], label
