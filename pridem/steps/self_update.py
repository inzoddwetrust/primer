"""``pridem self-update <tag>`` (DM-163): the machine installs a release of
itself the way ``install.sh`` does, its pins checked, and turns ``current`` to
it in one ``rename``.

The release is its ``install.sh``, read as text and never run: by default
from the machine's home (``RELEASES``, ``.../releases/download/<tag>/
install.sh``), with ``--from`` from a ``file://`` or loopback ``http://``
address (tier 3, tests). Its pins are checked in six layers before anything
is switched:

1. ``TAG`` in the file is the tag asked;
2. ``REPO`` is ``RELEASES`` -- unless ``--from`` named the file: else a file
   with a repository of its own would vouch for its own commit;
3. the tag's commit in ``REPO`` (``git ls-remote``, the peeled commit of an
   annotated tag) is ``COMMIT``;
4. the clone at the tag is ``COMMIT``;
5. the wheel's sha256 is ``WHEEL_SHA256``;
6. the machine built says ``pridem <version of the tag>``.

There is no signature of a release: the trust is the first contact's -- TLS
to GitHub -- and these cross-checks.

The machine's repository may be closed (DM-420). Every read of it goes first
as it always did, with no pass; one that GitHub refuses -- and a refusal of
``install.sh`` counts only when ``git ls-remote`` is refused too: an open
repository answers 404 to a tag it has not -- goes by a pass of the Panel
(``Home``), and so does every read after it. A pass is asked for the machine's
own repository whatever the box's ``access.mode``, the Panel's own server
included: the Panel runs while its server updates the machine. The files of a
closed release come from GitHub's API by their names; the pins and the six
layers are the same on both ways.

The build goes where ``install.sh`` builds, ``versions/<tag>``: a venv cannot
be moved (``install.sh``), so it is built in place. That directory is no
one's while ``current`` points elsewhere; one that is there and is not
``current`` is the rest of an earlier try or an older install -- removed and
built again. The directory ``current`` points to is never removed: ``release``
refuses at once, before anything is fetched, a tag whose directory is the
machine in use and does not say its version (``current-differs``) -- under the
lock nothing else turns ``current`` between that check and the build.

The point of no return is ``switch``: a symlink ``current.next`` turned into
``current`` by ``os.replace`` -- one ``rename(2)``: before it the machine is
the old one whole, after it the new one whole (``install.sh``'s ``ln -sfn``
is an ``unlink`` and a ``symlink``). ``/usr/local/bin/pridem`` points to
``current/venv/bin/pridem`` and is not touched. The ``finally`` of the plan
removes ``versions/<tag>`` this run built when the switch did not happen; a
hard break leaves an incomplete one no one points to, which the next try
knows by its ``pridem version`` and builds again.

Before the switch the schema of ``state.json`` the release writes is read
from the machine built (``STATE_SCHEMA``; a release before DM-191 has none --
1) and held to the box's: different either way -- ``schema-differs``.

The same version, ``current`` already ``versions/<tag>`` saying it: nothing to
do, no network. A lower one is allowed -- a rollback by the same button -- as
long as the schema holds.

After the switch: run from the console with the agent's service active, the
service is restarted (``agent_restart``) -- the new machine runs it. Run by
the agent as a command of the Panel, it is not: the agent's service would take
this very run down with it (one cgroup); the agent sends the verdict and
exits, and systemd starts the new machine (``pridem/agent/service.py``).
"""

import hashlib
import json
import os
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit

from pridem.events import Json
from pridem.runner import CommandFailed, Stream, clean_env
from pridem.state import STATE
from pridem.steps.agent_service import UNIT
from pridem.steps.base import (
    COMMAND,
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    Way,
    _Command,
    local_code,
    refuse,
)
from pridem.steps.code_pass import (
    CODE_CODES,
    PASS_VARIABLE,
    CodePasses,
    by_pass,
    pass_env,
    refused,
)
from pridem.steps.compose import out
from pridem.steps.git import GITHUB, Repo
from pridem.steps.timers import UNIT_DIR

RELEASES = "https://github.com/inzoddwetrust/primer"
"""The machine's home: its releases and its repository."""
TAG = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")
PINS = ("TAG", "COMMIT", "WHEEL_SHA256", "REPO", "WHEEL_URL")
PIN = re.compile(r'^(TAG|COMMIT|WHEEL_SHA256|REPO|WHEEL_URL)="([^"]*)"$', re.M)
FORMS = {
    "TAG": TAG,
    "COMMIT": re.compile(r"^[0-9a-f]{40}$"),
    "WHEEL_SHA256": re.compile(r"^[0-9a-f]{64}$"),
    "REPO": re.compile(
        r"^(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|file:///\S+)$"
    ),
    "WHEEL_URL": re.compile(r"^(https://github\.com/|file:///)\S+\.whl$"),
}
"""The forms ``install.sh`` holds its pins to (its step 1)."""
MACHINE = RELEASES.removeprefix(f"https://{GITHUB}/")
"""``<owner>/<name>`` of the machine's own repository."""
API = f"https://api.{GITHUB}/repos/{MACHINE}"
API_JSON = "application/vnd.github+json"
API_FILE = "application/octet-stream"
HOME_CODES: dict[str, str] = {
    **{
        code: CODE_CODES[code]
        for code in (
            "code-repo-foreign",
            "code-app-absent",
            "code-github-down",
            "code-panel-refused",
            "code-panel-old",
            "code-panel-down",
            "code-panel-unreachable",
            "code-pass-refused",
            "code-github-unreachable",
            "code-box",
        )
    },
    "code-no-panel": "{repo} is closed and the box is registered in no Panel: "
    "nobody gives it a pass -- connect the box to its Panel",
}
"""The codes of a pass to the machine's own repository."""
MODES: frozenset[Mode] = frozenset({"command"})
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
SCHEMA = "import pridem.state as s; print(getattr(s, 'STATE_SCHEMA', 1))"
"""What the machine built says its ``state.json`` schema is (DM-191)."""


def from_address(value: str) -> str:
    """``--from``: a ``file://`` address or an ``http://`` one on the loopback;
    ``ValueError`` otherwise."""
    parts = urlsplit(value)
    if parts.scheme == "file" and parts.path.startswith("/") and not parts.netloc:
        return value
    if parts.scheme == "http" and parts.hostname in LOOPBACK:
        return value
    raise ValueError("--from is file:// or http:// on the loopback")


def _stderr(failed: CommandFailed) -> list[str]:
    return [line for stream, line in failed.tail if stream is Stream.STDERR]


class Home:
    """The machine's repository, ``RELEASES``, open or closed (see the
    module). ``Passes`` of ``by_pass`` for that repository alone."""

    def __init__(self, passes: CodePasses | None) -> None:
        self.passes = passes
        self.closed = False
        """GitHub refused a read with no pass: the rest goes by one."""

    def way(
        self, ctx: StepContext, root: Path, address: str, *, new: bool = False
    ) -> Way:
        return Way(f"{RELEASES}.git", self._env(ctx, new=new))

    def _env(self, ctx: StepContext, *, new: bool) -> dict[str, str]:
        """The environment of a command with the pass: no git configuration of
        the box -- a credential helper of its own would keep the pass."""
        if self.passes is None:
            raise RuntimeError("self-update runs in a session with its passes")
        return {
            **clean_env(),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            **pass_env(self.passes.pass_to(ctx, MACHINE, new=new)),
        }

    def git(
        self,
        ctx: StepContext,
        remote: str,
        args: Callable[[str], list[str]],
        *,
        timeout: float | None | _Command = COMMAND,
        passed_on: bool = True,
    ) -> list[str]:
        """The lines of ``git <args of the address>`` of ``remote``, the pin
        ``REPO``: with no pass, and with one when it is the machine's own
        repository and GitHub refused."""

        def call(way: Way) -> list[str]:
            argv = ["git", *args(way.url)]
            try:
                return out(
                    ctx, argv, timeout=timeout, passed_on=passed_on, env=way.env
                )[1]
            except CommandFailed as failed:
                way.errors.extend(_stderr(failed))
                raise

        if not self.closed or remote != RELEASES:
            way = Way(f"{remote}.git")
            try:
                return call(way)
            except CommandFailed:
                if remote != RELEASES or not refused(way.errors):
                    raise
            self.closed = True
        return by_pass(ctx, self, Path("/"), Repo(RELEASES, GITHUB, MACHINE), call)

    def is_closed(self, ctx: StepContext) -> bool:
        """GitHub refuses the repository itself with no pass."""
        try:
            out(ctx, ["git", "ls-remote", f"{RELEASES}.git", "HEAD"], passed_on=False)
        except CommandFailed as failed:
            self.closed = refused(_stderr(failed))
        return self.closed

    def file(self, ctx: StepContext, release: "Release", name: str, to: Path) -> bool:
        """The file ``name`` of a closed release, by GitHub's API; ``False`` --
        no such release, or no such file in it."""
        listed = release.work / "release.json"
        if not self._get(ctx, f"releases/tags/{release.tag}", API_JSON, listed):
            return False
        try:
            assets = json.loads(listed.read_text(encoding="utf-8"))["assets"]
            found = [asset["id"] for asset in assets if asset["name"] == name]
        except (ValueError, KeyError, TypeError):
            raise self._away("not a release of its API") from None
        if not found or type(found[0]) is not int:
            return False
        return self._get(ctx, f"releases/assets/{found[0]}", API_FILE, to)

    def _away(self, answer: str) -> StepFailed:
        said: dict[str, Json] = {"repo": RELEASES, "answer": answer}
        return StepFailed("code-github-unreachable", said)

    def _get(self, ctx: StepContext, path: str, accept: str, to: Path) -> bool:
        """``GET`` of the API with the pass, into ``to``; ``False`` -- 404. curl
        makes the header itself from its environment; a redirect to another
        host -- the files are there -- goes without it."""
        for new in (False, True):
            try:
                _, lines = out(
                    ctx,
                    ["curl", "-sSL", "--proto", "=https",
                     "--variable", f"%{PASS_VARIABLE}",
                     "--expand-header",
                     f"Authorization: Bearer {{{{{PASS_VARIABLE}}}}}",
                     "-H", f"Accept: {accept}", "-o", str(to),
                     "-w", "%{http_code}", f"{API}/{path}"],
                    timeout=ctx.limits.self_update,
                    passed_on=False,
                    env=self._env(ctx, new=new),
                )  # fmt: skip
            except CommandFailed as failed:
                raise self._away(f"curl: exit {failed.code}") from None
            status = lines[-1].strip() if lines else ""
            if status == "200":
                return True
            if status == "404":
                return False
            if status not in ("401", "403"):
                raise self._away(f"HTTP {status}")
        said: dict[str, Json] = {"repo": RELEASES, "answer": f"HTTP {status}"}
        raise StepFailed("code-pass-refused", said)


@dataclass
class Release:
    """What the steps of one ``self-update`` share."""

    tag: str
    source: str
    named: bool
    """``--from`` named the file: ``REPO`` is taken from it as it is."""
    work: Path
    home: Home = field(default_factory=lambda: Home(None))
    pins: dict[str, str] = field(default_factory=dict)
    nothing: bool = False
    built: bool = False
    switched: bool = False

    @property
    def version(self) -> str:
        found = TAG.match(self.tag)
        return found[1] if found else ""


def _says(ctx: StepContext, pridem: Path) -> str:
    """What ``pridem version`` of a machine says; empty when it cannot."""
    if not pridem.exists():
        return ""
    code, lines = out(ctx, [str(pridem), "version"], expect=(0, 1, 2), passed_on=False)
    return lines[0].strip() if code == 0 and lines else ""


def _current(root: Path) -> Path | None:
    link = root / "current"
    return link.resolve() if link.is_symlink() else None


class ReleaseOf(Step):
    """The release asked: its ``install.sh``, its pins checked."""

    name = "release"
    title = "The release asked"
    said = "{tag} at {commit}"
    order = 1
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"self_update"})
    codes: ClassVar[dict[str, str]] = {
        **HOME_CODES,
        "fetch": "read the pins of {tag} from {source}",
        "not-a-release": "{tag} is not a release of the machine: {why}",
        "pin-differs": "the pin {pin} of {tag} is {pinned}, found {found}",
        "current-differs": (
            "{path} is the machine in use and does not say {tag}: install.sh "
            "of {tag} builds it again"
        ),
    }

    def __init__(self, root: Path, release: Release) -> None:
        self.root = root
        self.release = release

    def check(self, ctx: StepContext) -> CheckResult:
        tag = self.release.tag
        if not TAG.match(tag):
            raise StepFailed("not-a-release", {"tag": tag, "why": "not vX.Y.Z"})
        target = self.root / "versions" / tag
        if _current(self.root) == target.resolve():
            said = _says(ctx, target / "venv" / "bin" / "pridem")
            if said != f"pridem {self.release.version}":  # never the machine in use
                found = {"path": str(target), "tag": tag}
                refuse(ctx, "self_update", "current-differs", found)
            self.release.nothing = True
            return CheckResult(False)
        return CheckResult(
            True, local_code("fetch", {"tag": tag, "source": self.release.source})
        )

    def _pin_differs(self, what: str, pinned: str, found: str) -> StepFailed:
        params: dict[str, Json] = {
            "tag": self.release.tag, "pin": what, "pinned": pinned, "found": found,
        }  # fmt: skip
        return StepFailed("pin-differs", params)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        release, tag = self.release, self.release.tag
        release.work.mkdir(parents=True, exist_ok=True)
        script = release.work / "install.sh"
        code, _ = out(
            ctx,
            ["curl", "-fsSL", "--proto", "=https,file,http", "-o", str(script),
             release.source],
            expect=(0, 22),
        )  # fmt: skip
        if code == 22 and (
            release.named
            or not release.home.is_closed(ctx)
            or not release.home.file(ctx, release, "install.sh", script)
        ):
            raise StepFailed("not-a-release", {"tag": tag, "why": "no install.sh"})
        pins = dict(PIN.findall(script.read_text(encoding="utf-8")))
        for name in PINS:
            if not FORMS[name].match(pins.get(name, "")):
                why = f"its install.sh has no pin {name}"
                raise StepFailed("not-a-release", {"tag": tag, "why": why})
        if pins["TAG"] != tag:
            raise self._pin_differs("tag", pins["TAG"], tag)
        if not release.named and pins["REPO"] != RELEASES:
            raise self._pin_differs("repo", RELEASES, pins["REPO"])
        lines = release.home.git(
            ctx,
            pins["REPO"],
            lambda url: ["ls-remote", url, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
            passed_on=False,
        )
        refs: dict[str, str] = {}
        for line in lines:
            sha, _, ref = line.partition("\t")
            if ref:
                refs[ref.strip()] = sha.strip()
        commit = refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")
        if commit is None:
            raise StepFailed(
                "not-a-release", {"tag": tag, "why": f"no tag in {pins['REPO']}"}
            )
        if commit != pins["COMMIT"]:
            raise self._pin_differs("commit", pins["COMMIT"], commit)
        release.pins = pins

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if self.release.nothing:
            return Verified({"tag": self.release.tag, "commit": "", "current": True})
        pins = self.release.pins
        return Verified(
            {
                "tag": pins["TAG"],
                "commit": pins["COMMIT"],
                "sha256": pins["WHEEL_SHA256"],
                "repo": pins["REPO"],
                "current": False,
            }
        )


class Build(Step):
    """The machine of the release in ``versions/<tag>``, as ``install.sh``
    builds it."""

    name = "build"
    title = "Build the machine of the release"
    said = "{path}: {version}"
    order = 2
    modes = MODES
    codes: ClassVar[dict[str, str]] = {
        **HOME_CODES,
        "build": "build {path}",
        "not-a-release": ReleaseOf.codes["not-a-release"],
        "pin-differs": ReleaseOf.codes["pin-differs"],
    }

    def __init__(self, root: Path, release: Release) -> None:
        self.root = root
        self.release = release
        self.target = root / "versions" / release.tag

    def check(self, ctx: StepContext) -> CheckResult:
        if self.release.nothing:
            return CheckResult(False)
        return CheckResult(True, local_code("build", {"path": str(self.target)}))

    def _wheel(self, ctx: StepContext, wheel: Path) -> None:
        """The wheel by its pin ``WHEEL_URL``: of a closed release, the file of
        that name by the API."""
        release, address = self.release, self.release.pins["WHEEL_URL"]
        ours = f"{RELEASES}/releases/download/{release.tag}/"
        if not release.home.closed or not address.startswith(ours):
            out(
                ctx,
                ["curl", "-fsSL", "--proto", "=https,file,http", "-o", str(wheel),
                 address],
                timeout=ctx.limits.self_update,
            )  # fmt: skip
            return
        name = address.removeprefix(ours)
        if not release.home.file(ctx, release, name, wheel):
            missing = {"tag": release.tag, "why": f"no {name}"}
            raise StepFailed("not-a-release", dict(missing))

    def _differs(self, what: str, pinned: str, found: str) -> StepFailed:
        params: dict[str, Json] = {
            "tag": self.release.tag, "pin": what, "pinned": pinned, "found": found,
        }  # fmt: skip
        return StepFailed("pin-differs", params)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        release, pins = self.release, self.release.pins
        clone = release.work / "pridem"

        def cloning(url: str) -> list[str]:
            shutil.rmtree(clone, ignore_errors=True)
            return ["clone", "--quiet", "--depth", "1", "--branch", release.tag,
                    url, str(clone)]  # fmt: skip

        release.home.git(ctx, pins["REPO"], cloning, timeout=ctx.limits.self_update)
        _, head = out(
            ctx, ["git", "-C", str(clone), "rev-parse", "HEAD"], passed_on=False
        )
        found = head[0].strip() if head else ""
        if found != pins["COMMIT"]:
            raise self._differs("head", pins["COMMIT"], found)
        wheel = release.work / f"pridem-{release.version}-py3-none-any.whl"
        self._wheel(ctx, wheel)
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        if digest != pins["WHEEL_SHA256"]:
            raise self._differs("sha256", pins["WHEEL_SHA256"], digest)
        release.built = True  # not current: release's check refused that
        shutil.rmtree(self.target, ignore_errors=True)
        venv = self.target / "venv"
        out(ctx, ["python3", "-m", "venv", str(venv)], timeout=ctx.limits.self_update)
        pip = str(venv / "bin" / "pip")
        out(
            ctx,
            [pip, "install", "--no-index", "--find-links", str(clone / "wheels"),
             "--require-hashes", "-r", str(clone / "requirements.lock")],
            timeout=ctx.limits.self_update,
        )  # fmt: skip
        out(
            ctx,
            [pip, "install", "--no-index", "--no-deps", str(wheel)],
            timeout=ctx.limits.self_update,
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        said = _says(ctx, self.target / "venv" / "bin" / "pridem")
        wanted = f"pridem {self.release.version}"
        if said != wanted:
            raise self._differs("version", wanted, said or "nothing")
        return Verified({"path": str(self.target), "version": said})


class Schema(Step):
    """The schema of ``state.json`` the release writes is the box's."""

    name = "schema"
    title = "The schema of state.json"
    said = "{release}"
    order = 3
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"self_update"})
    codes: ClassVar[dict[str, str]] = {
        "schema-differs": (
            "state.json of the box is of schema {box}, the release writes "
            "{release}: no migration between them"
        ),
    }

    def __init__(self, root: Path, release: Release) -> None:
        self.root = root
        self.release = release

    def _box(self) -> int | None:
        path = self.root / STATE
        if not path.exists():
            return None
        found = json.loads(path.read_text(encoding="utf-8")).get("schema", 1)
        return found if isinstance(found, int) else 1

    def _release(self, ctx: StepContext) -> int:
        python = self.root / "versions" / self.release.tag / "venv" / "bin" / "python"
        _, lines = out(ctx, [str(python), "-c", SCHEMA], passed_on=False)
        return int(lines[0].strip())

    def check(self, ctx: StepContext) -> CheckResult:
        if self.release.nothing:
            return CheckResult(False)
        box, release = self._box(), self._release(ctx)
        if box is not None and box != release:
            found = {"box": box, "release": release}
            refuse(ctx, "self_update", "schema-differs", found)
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise RuntimeError("schema never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if self.release.nothing:
            return Verified({"release": "the machine in use"})
        return Verified({"release": self._release(ctx)})


class Switch(Step):
    """``current`` turned to the release: the point of no return."""

    name = "switch"
    title = "Turn current to the release"
    said = "current -> {path}"
    order = 4
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"self_update"})
    codes: ClassVar[dict[str, str]] = {
        "switch": "turn current to {path}",
        "not-switched": "current is {found}, not {path}",
    }

    def __init__(self, root: Path, release: Release) -> None:
        self.root = root
        self.release = release
        self.target = root / "versions" / release.tag

    def check(self, ctx: StepContext) -> CheckResult:
        if _current(self.root) == self.target.resolve():
            return CheckResult(False)
        return CheckResult(True, local_code("switch", {"path": str(self.target)}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        link = self.root / "current"
        following = self.root / "current.next"
        following.unlink(missing_ok=True)
        os.symlink(self.target, following)
        os.replace(following, link)
        self.release.switched = True

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        found = _current(self.root)
        if found != self.target.resolve():
            seen = {"path": str(self.target), "found": str(found)}
            refuse(ctx, "self_update", "not-switched", seen)
        said = _says(ctx, self.root / "current" / "venv" / "bin" / "pridem")
        return Verified({"path": str(self.target), "version": said})


class AgentRestart(Step):
    """The agent's service runs the new machine: restarted when the console
    ran the update; the agent restarts itself when it did.

    The restart waits for the old agent's end -- up to its ``END_S``, 75 s,
    its open request answered (DM-428): under ``limits.self_update``, the
    verb's own limit, none without it; ``limits.command`` holds it no more --
    a shorter one would cut the restart systemd goes on with, the step red
    over a machine replaced."""

    name = "agent_restart"
    title = "The agent runs the new machine"
    said = "{agent}"
    order = 5
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"units"})
    codes: ClassVar[dict[str, str]] = {
        "restart": "restart {unit}",
        "not-active": "{unit} is {state} after its restart",
    }

    def __init__(self, fs_root: Path, release: Release, by_command: bool) -> None:
        self.unit = fs_root / UNIT_DIR / UNIT
        self.release = release
        self.by_command = by_command

    def _active(self, ctx: StepContext) -> str:
        _, lines = out(
            ctx, ["systemctl", "is-active", UNIT], expect=(0, 1, 3, 4), passed_on=False
        )
        return lines[0].strip() if lines else ""

    def check(self, ctx: StepContext) -> CheckResult:
        if self.release.nothing or self.by_command or not self.unit.exists():
            return CheckResult(False)
        if self._active(ctx) != "active":
            return CheckResult(False)
        return CheckResult(True, local_code("restart", {"unit": UNIT}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        out(ctx, ["systemctl", "restart", UNIT], timeout=ctx.limits.self_update)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if not check.needed:
            why = (
                "nothing to do" if self.release.nothing
                else "the agent restarts itself" if self.by_command
                else "no service running"
            )  # fmt: skip
            return Verified({"agent": why})
        state = self._active(ctx)
        if state != "active":
            refuse(ctx, "units", "not-active", {"unit": UNIT, "state": state})
            return Verified({"agent": f"{UNIT} {state or 'in no state'}"})
        return Verified({"agent": f"{UNIT} restarted"})


class Leftover(Step):
    """``finally``: the ``versions/<tag>`` this run built and did not switch
    to is removed; never the machine in use."""

    name = "leftover"
    title = "Remove what was not switched to"
    said = "{removed}"
    order = 1
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"cleanup"})
    codes: ClassVar[dict[str, str]] = {
        "remove": "remove {path}",
        "not-removed": "{path} is still there after its removal",
    }

    def __init__(self, root: Path, release: Release) -> None:
        self.root = root
        self.release = release
        self.target = root / "versions" / release.tag

    def check(self, ctx: StepContext) -> CheckResult:
        shutil.rmtree(self.release.work, ignore_errors=True)
        if (
            not self.release.built
            or self.release.switched
            or _current(self.root) == self.target.resolve()
        ):
            return CheckResult(False)
        return CheckResult(True, local_code("remove", {"path": str(self.target)}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        shutil.rmtree(self.target, ignore_errors=True)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        removed = str(self.target) if check.needed else "nothing"
        if check.needed and self.target.exists():
            refuse(ctx, "cleanup", "not-removed", {"path": str(self.target)})
        return Verified({"removed": removed})
