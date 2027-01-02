"""Steps of the host (TZ sections 6.2 item 5, 7.3; incident III): a clean
Ubuntu 24.04 becomes a box ready for stacks.

The host is shared with other actors -- ``cloud-init``, the ``apt-daily*``
timers, an administrator -- so every step waits instead of breaking: ``apt``
always runs with ``DPkg::Lock::Timeout``, no lock is removed and no process
killed. Every step reads its fact back: a package is installed when
``dpkg-query`` says so, not when ``apt`` exited 0.

- ``preflight`` -- Ubuntu 24.04 (the check ``os``), root, free disk (the
  check ``disk``), a living docker if docker is installed. It has no ``act``;
  it fails before any step acts. DNS is not its: ``ssl`` reads it before
  certbot, by the run's passport (FIX2 DM-309) -- ``dns_table`` is here, the
  host's. The server's clock kept in step (the check ``time_sync``, DM-353):
  ``timedatectl`` says ``NTPSynchronized=yes``, or a warning
  ``clock-not-synced`` names why -- the run goes on; the machine does not set
  the clock up. Off -- the command is not run.
- ``wait_host_quiet`` -- ``cloud-init status --wait`` when cloud-init is
  installed (0 and 2, a recoverable error, go on; 1 is red), the
  ``apt-daily*`` timers stopped for the run, the ``apt-daily*`` services waited
  out -- active, or ``activating`` as a running oneshot is (DM-80). The stopped
  timers are recorded in ``host/paused-timers.json`` before they stop, so a
  run that dies still leaves the record; ``restore_timers`` in ``finally``
  starts exactly them and deletes the record (contract 2 section 3). A record
  that is not a JSON list of the timers this step pauses is ``paused-broken``
  in both steps and stays as it is.
- ``provision_host`` -- the host packages, docker among them, from noble;
  ``apt-get`` runs with ``APT_ENV`` and asks nothing.
- ``daemon_json`` -- docker's log driver ``local`` (TZ section 7.3); docker is
  restarted only by ``install``, see ``DaemonJson``.
- ``ensure_network`` -- the machine's networks ``pridem`` (nginx and the
  applications of the stacks) and ``pridem-egress`` (a product's services and
  the proxy), both internal: no route out of the box goes through either
  (protocol 4.1). ``verify`` reads ``Internal`` back; a network of that name
  that is not internal is red, never recreated -- it is not this machine's.
- ``locale`` -- a UTF-8 locale: the console writes ``→ — ✓ ✗``.

Steps get their inputs from whoever builds the plan (limits) and read host
files under ``root``; the machine's limits are constants. The checks of these
steps (``refuse``) stand before ``fetch_passport``: their switches are the
box's copy of the passport, as the limits are (FIX2 DM-309).
"""

import fcntl
import ipaddress
import json
import math
import os
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import ClassVar

from pridem.events import Json, strings
from pridem.files import atomic_write, private_dir
from pridem.runner import CommandNotStarted, Stream
from pridem.stacks import names as machine
from pridem.stacks.cloudflare import holds
from pridem.steps.base import (
    COMMAND,
    CheckResult,
    Mode,
    StepContext,
    StepFailed,
    Verified,
    _Command,
    asked,
    limit_of,
    local_code,
    refuse,
)
from pridem.steps.base import Step as _Step
from pridem.steps.compose import EGRESS_NETWORK, NETWORK
from pridem.steps.edge import ADDRESS_CODES, published_address

HOST_PACKAGES = (
    "docker.io",
    "docker-compose-v2",
    "docker-buildx",
    "ca-certificates",
    "locales",
)
"""What the machine installs on the host. ``docker-buildx`` is not pulled in by
``docker.io`` (a suggestion only): without it ``docker build`` -- the image of
the tests -- is the classic builder, which reads no
``<Dockerfile>.dockerignore`` (DM-126)."""
APT_TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")
APT_SERVICES = ("apt-daily.service", "apt-daily-upgrade.service")
ECHO_SERVICES = ("https://api.ipify.org", "https://checkip.amazonaws.com")
NETWORKS = (NETWORK, EGRESS_NETWORK)
UTF8_LOCALES = ("C.UTF-8", "en_US.UTF-8")
PAUSED = Path("opt/pridem/host/paused-timers.json")
PAUSED_CODES = {"paused-broken": "{path} is not a JSON list of timer names: {problem}"}
"""The code of a record of paused timers that cannot be read; both steps that
read it say it."""
ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})


APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
"""What ``apt-get`` needs to ask nobody: no debconf dialog, and needrestart
restarts services by itself instead of asking (Ubuntu 24.04 asks)."""


APT_NO_LIMIT = -1
"""apt's own word for a wait with no end: ``DPkg::Lock::Timeout=-1`` waits
until the lock is free (measured, apt 2.8.4: a held ``lock-frontend``
waited for, then the command ran)."""


def apt_get(*args: str, timeout_s: int | None) -> list[str]:
    """``apt-get`` that waits for a held dpkg lock instead of failing on it,
    up to ``policies.limits.apt_lock`` -- ``None``, until it is free (DM-309,
    the owner's word 14.12)."""
    wait = APT_NO_LIMIT if timeout_s is None else timeout_s
    return ["apt-get", "-o", f"DPkg::Lock::Timeout={wait}", *args]


def apt_env() -> dict[str, str]:
    """The environment of ``apt-get``: the machine's whole one and ``APT_ENV``."""
    return {**os.environ, **APT_ENV}


def _out(
    ctx: StepContext,
    argv: Sequence[str],
    *,
    expect: tuple[int, ...] = (0,),
    timeout: float | None | _Command = COMMAND,
    env: Mapping[str, str] | None = None,
) -> tuple[int, list[str]]:
    """Run ``argv``; its stdout lines, and every line to the step's log."""
    lines: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        ctx.on_line(stream, line, cut)
        if stream is Stream.STDOUT:
            lines.append(line)

    result = ctx.runner.run(
        list(argv), expect=expect, timeout=limit_of(ctx, timeout), env=env, on_line=keep
    )
    return result.code, lines


def _j(items: Sequence[str]) -> list[Json]:
    """Strings as a JSON list (a fact or a code's parameter)."""
    return list(items)


def _installed(ctx: StepContext, package: str) -> bool:
    code, lines = _out(
        ctx, ["dpkg-query", "-W", "-f=${Status}", package], expect=(0, 1)
    )
    return code == 0 and lines == ["install ok installed"]


DPKG_LOCKS = ("var/lib/dpkg/lock-frontend", "var/lib/dpkg/lock")
"""The locks dpkg takes, the frontend's first -- what ``apt`` holds while it
works and ``dpkg --configure -a`` would fail on at once (exit 2)."""


def _dpkg_free(root: Path) -> bool:
    """Whether no process holds a lock of dpkg: each taken and let go at once,
    as ``apt`` takes them (``fcntl``). A lock file not there is free."""
    for name in DPKG_LOCKS:
        path = root / name
        try:
            fd = os.open(path, os.O_RDWR)
        except FileNotFoundError:
            continue
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_UN)
        except OSError:
            return False
        finally:
            os.close(fd)
    return True


def wait_dpkg(
    ctx: StepContext,
    root: Path,
    timeout_s: float | None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Wait for the locks of dpkg as ``apt-get -o DPkg::Lock::Timeout`` does:
    up to ``timeout_s`` -- ``None``, until they are free (DM-309) -- a signal
    ending the wait (DM-190 FIX, E12). dpkg has no such wait of its own; past
    the timeout the command runs and says so itself."""
    deadline = math.inf if timeout_s is None else clock() + timeout_s
    while not _dpkg_free(root) and clock() < deadline:
        ctx.interrupt.sleep(1.0)


def _audit(ctx: StepContext) -> list[str]:
    """What ``dpkg --audit`` says is left half done -- nothing on a sound
    host (DM-190, E12)."""
    _, lines = _out(ctx, ["dpkg", "--audit"])
    return [line for line in lines if line.strip()]


BUSY_STATES = frozenset({"activating", "deactivating", "refreshing"})
"""States of a unit at work that ``systemctl is-active`` answers with 3, not 0:
a oneshot such as ``apt-daily.service`` is ``activating`` all the while it
runs (systemd 255, ``systemctl-is-active.c``; DM-80)."""


def _is_active(ctx: StepContext, unit: str) -> tuple[bool, str]:
    """``systemctl is-active <unit>``: 0 -- ``active`` or ``reloading``; 3 --
    any other state; 4 -- no such unit. Whether it is active, and the state it
    printed."""
    code, lines = _out(ctx, ["systemctl", "is-active", unit], expect=(0, 3, 4))
    return code == 0, lines[0].strip() if lines else ""


def _active(ctx: StepContext, unit: str) -> bool:
    """The unit runs: ``active`` or ``reloading``."""
    return _is_active(ctx, unit)[0]


def _busy(ctx: StepContext, unit: str) -> bool:
    """The unit is at work: active, or on its way in or out of it."""
    active, state = _is_active(ctx, unit)
    return active or state in BUSY_STATES


STACK_LABEL = {"pridem.stack": machine.HOST_LABEL}
"""The label of what the host's own steps make in docker: the networks
``pridem`` and ``pridem-egress``."""


class _HostStep(_Step):
    """A host step: runs in every mode, on every role, reads files under ``root``."""

    modes = ALL_MODES

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    def _read(self, relative: str | Path) -> str | None:
        path = self.root / relative
        return path.read_text(encoding="utf-8") if path.exists() else None


CURL_ANY = tuple(range(256))
"""Any exit of ``curl`` asking an echo service: a refusal or a timeout is no
answer (DM-92), the exit is in the step's log."""

UNKNOWN = "unknown"
"""The public IP no echo service gave, in a fact and in ``report.dns``."""


def public_ip(ctx: StepContext) -> str | None:
    """The box's public IPv4 as the echo services that answer give it --
    ``None`` when none answers or two disagree: an echo service out of reach is
    no reason to stop an install (DM-92, R2-E10). The DNS precheck is a
    precheck: Let's Encrypt checks the domain itself."""
    addresses: set[str] = set()
    for url in ECHO_SERVICES:
        code, lines = _out(
            ctx, ["curl", "-fsS", "--max-time", "10", url], expect=CURL_ANY
        )
        answer = lines[0].strip() if code == 0 and lines else ""
        try:
            addresses.add(str(ipaddress.IPv4Address(answer)))
        except ValueError:
            continue
    return addresses.pop() if len(addresses) == 1 else None


def dns_table(
    ctx: StepContext, domains: Sequence[str], proxies: Sequence[str] = ()
) -> tuple[str | None, list[Json], list[str]]:
    """The box's public IP, ``domain -> resolves_to -> expected`` for each
    domain, and the domains that do not resolve to the box (contract 1 rule
    6). ``ssl`` reads DNS by this function, before certbot (DM-17; FIX2
    DM-309: ``preflight`` no longer). A domain whose every address is in
    ``proxies`` -- Cloudflare's networks -- resolves to the box as far as it
    can be seen (DM-435); some there and some elsewhere does not. With no
    public IP known no domain is judged: ``expected`` is ``unknown``."""
    ip = public_ip(ctx)
    table: list[Json] = []
    wrong: list[str] = []
    for domain in domains:
        _, lines = _out(ctx, ["getent", "ahostsv4", domain], expect=(0, 2))
        resolved = sorted({line.split()[0] for line in lines if line.strip()})
        expected = ip if ip is not None else UNKNOWN
        table.append(
            {"domain": domain, "resolves_to": _j(resolved), "expected": expected}
        )
        # every address is the box's, or every one is the proxy's
        if ip is not None and resolved != [ip] and not holds(proxies, resolved):
            wrong.append(domain)
    return ip, table, wrong


class Preflight(_HostStep):
    name = "preflight"
    title = "Check the server"
    said = "{os}, {free_gib} GB free, docker {docker}"
    order = 1
    checks: ClassVar[frozenset[str]] = frozenset({"os", "disk", "time_sync"})
    codes: ClassVar[dict[str, str]] = {
        "clock-not-synced": "the server's clock is not kept in step: {why}",
        "not-ubuntu": "needs Ubuntu 24.04, found {found}",
        "not-root": "needs root, runs as uid {uid}",
        "disk-low": "{free_bytes} bytes free on {path}, needs {needs_bytes}",
        "docker-dead": "docker is installed and does not answer",
        **ADDRESS_CODES,
    }

    def __init__(self, root: Path = Path("/"), *, min_free: int = 0) -> None:
        """``min_free`` -- bytes, ``policies.host.disk_min_free``; 0 -- the
        default: the run stops only when nothing is free (DM-309, the owner's
        word 14.12)."""
        super().__init__(root)
        self.min_free = min_free

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)  # preflight only reads; it never acts

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("preflight has no act")

    def _os(self) -> str:
        pairs = {}
        for line in (self._read("etc/os-release") or "").splitlines():
            key, _, value = line.partition("=")
            pairs[key] = value.strip('"')
        return f"{pairs.get('ID', '')} {pairs.get('VERSION_ID', '')}".strip()

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        found = self._os()
        if found != "ubuntu 24.04":
            refuse(ctx, "os", "not-ubuntu", {"found": found or "none"})
        _, uid = _out(ctx, ["id", "-u"])
        if uid != ["0"]:
            raise StepFailed("not-root", {"uid": uid[0] if uid else "?"})
        published_address(self.root)  # refused here, before anything changes (DM-374)
        disk = os.statvfs(self.root)
        free = disk.f_bavail * disk.f_frsize
        free_gib = round(free / 2**30, 1)  # said, never compared (DM-309)
        needs = max(self.min_free, 1)
        if free < needs:
            params: dict[str, Json] = {
                "free_bytes": free,
                "path": str(self.root),
                "needs_bytes": needs,
            }
            refuse(ctx, "disk", "disk-low", params)
        fact: dict[str, Json] = {
            "os": found or "none",
            "root": True,
            "free_gib": free_gib,
        }
        if _installed(ctx, "docker.io"):
            code, version = _out(
                ctx,
                ["docker", "version", "--format", "{{.Server.Version}}"],
                expect=(0, 1),
            )
            if code != 0:
                raise StepFailed("docker-dead")
            fact["docker"] = version[0] if version else ""
        if not asked(ctx, "time_sync"):  # off: the clock is not asked (DM-353)
            return Verified(fact)
        why = _not_synced(ctx)
        fact["clock_synced"] = why is None
        if why is None:
            return Verified(fact)
        return Verified(fact, warnings=(local_code("clock-not-synced", {"why": why}),))


SYNCED = ["timedatectl", "show", "-p", "NTPSynchronized", "--value"]
"""What systemd says of the clock: ``yes`` -- kept in step by NTP (DM-353)."""


def _not_synced(ctx: StepContext) -> str | None:
    """Why the server's clock is not kept in step, ``None`` when it is: the
    answer of ``timedatectl``, its exit, or that it did not start."""
    try:
        code, lines = _out(ctx, SYNCED, expect=tuple(range(256)))
    except CommandNotStarted as error:
        return f"timedatectl did not start: {error.reason}"
    said = lines[0].strip() if lines else ""
    if code != 0:
        return f"timedatectl exited {code}"
    if said != "yes":
        return f"NTPSynchronized={said or 'nothing'}"
    return None


class WaitHostQuiet(_HostStep):
    """Pauses the apt timers and waits for apt for the time of the run;
    ``restore_timers`` in ``finally`` starts them again (``for_the_run``)."""

    name = "wait_host_quiet"
    title = "Wait for apt to finish"
    order = 2
    for_the_run = True
    checks: ClassVar[frozenset[str]] = frozenset({"host_quiet"})
    codes: ClassVar[dict[str, str]] = {
        "pause": "stop {timers} and wait for {services}",
        "host-busy": "{services} still running",
        "timers-running": "{timers} still active after the pause",
        **PAUSED_CODES,
    }

    def __init__(
        self,
        root: Path = Path("/"),
        *,
        poll_s: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        super().__init__(root)
        self.poll_s = poll_s
        self.clock = clock
        self.sleep = sleep

    def check(self, ctx: StepContext) -> CheckResult:
        timers = [timer for timer in APT_TIMERS if _active(ctx, timer)]
        services = [service for service in APT_SERVICES if _busy(ctx, service)]
        if not timers and not services:
            return CheckResult(False)
        return CheckResult(
            True,
            local_code("pause", {"timers": _j(timers), "services": _j(services)}),
            {"timers": _j(timers)},
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        if _installed(ctx, "cloud-init"):
            # 2 -- a recoverable error: cloud-init is done and the box works
            # (cloud-init 26.2 of Ubuntu 24.04, cmd/status.py); 1 -- a hard
            # error, refused as the command's failure (DM-80)
            _out(
                ctx,
                ["cloud-init", "status", "--wait"],
                expect=(0, 2),
                timeout=ctx.limits.host_quiet,
            )
        timers = strings(check.data.get("timers"))
        if timers:
            _record_paused(
                self.root, timers
            )  # before stopping: a dying run leaves the record
            _out(ctx, ["systemctl", "stop", *timers])
        # policies.limits.host_quiet; without it -- until they end (DM-309)
        limit = ctx.limits.host_quiet
        deadline = math.inf if limit is None else self.clock() + limit
        while busy := [service for service in APT_SERVICES if _busy(ctx, service)]:
            if self.clock() >= deadline:  # off: the run goes on past the limit
                refuse(ctx, "host_quiet", "host-busy", {"services": _j(busy)})
                break
            ctx.interrupt.check()  # a signal ends the wait (DM-45)
            (self.sleep or ctx.interrupt.sleep)(self.poll_s)
            ctx.interrupt.check()

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        paused = _paused(self.root)
        running = [timer for timer in paused if _active(ctx, timer)]
        if running:
            refuse(ctx, "host_quiet", "timers-running", {"timers": _j(running)})
        busy = [service for service in APT_SERVICES if _busy(ctx, service)]
        if busy:
            refuse(ctx, "host_quiet", "host-busy", {"services": _j(busy)})
        return Verified({"paused": _j(paused), "busy": _j(busy)})


def _paused(root: Path) -> list[str]:
    """The timers in the record; a record that is not a JSON list of names is
    ``paused-broken`` and stays as it is: which timers it held is not known."""
    path = root / PAUSED
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        raise StepFailed(
            "paused-broken", {"path": str(path), "problem": "not UTF-8"}
        ) from None
    except json.JSONDecodeError as error:
        raise StepFailed(
            "paused-broken", {"path": str(path), "problem": f"line {error.lineno}"}
        ) from None
    if not isinstance(data, list):
        raise StepFailed("paused-broken", {"path": str(path), "problem": "not a list"})
    timers = [timer for timer in data if isinstance(timer, str)]
    if len(timers) != len(data):
        raise StepFailed(
            "paused-broken", {"path": str(path), "problem": "not a list of strings"}
        )
    # only the timers wait_host_quiet stops: restore_timers starts what the
    # record names, and a record is a file anyone with root can edit (DM-80)
    unknown = [timer for timer in timers if timer not in APT_TIMERS]
    if unknown:
        raise StepFailed(
            "paused-broken",
            {"path": str(path), "problem": f"not a timer it pauses: {unknown[0]}"},
        )
    return timers


def _record_paused(root: Path, timers: Sequence[str]) -> None:
    """Add ``timers`` to the record (0600, ``atomic_write``); a crash keeps the
    old one."""
    path = root / PAUSED
    private_dir(path.parent)
    merged = sorted({*_paused(root), *timers})
    atomic_write(path, json.dumps(merged), 0o600)


class RestoreTimers(_HostStep):
    """``finally``: start exactly the timers ``wait_host_quiet`` recorded."""

    name = "restore_timers"
    quiet = True  # changes nothing that runs (DM-250: report.acted)
    title = "Start the apt timers again"
    idle = "restored"
    order = 1
    checks: ClassVar[frozenset[str]] = frozenset({"host_quiet"})
    codes: ClassVar[dict[str, str]] = {
        "restore": "start {timers}",
        "timers-stopped": "{timers} did not start again",
        **PAUSED_CODES,
    }

    def check(self, ctx: StepContext) -> CheckResult:
        paused = _paused(self.root)
        if not paused:
            return CheckResult(False)
        return CheckResult(
            True, local_code("restore", {"timers": _j(paused)}), {"timers": _j(paused)}
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        timers = _paused(self.root)
        _out(ctx, ["systemctl", "start", *timers])
        (self.root / PAUSED).unlink()

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        timers = strings(check.data.get("timers"))
        stopped = [timer for timer in timers if not _active(ctx, timer)]
        if stopped:
            refuse(ctx, "host_quiet", "timers-stopped", {"timers": _j(stopped)})
        return Verified(
            {"restored": _j(timers), "record": (self.root / PAUSED).exists()}
        )


class ProvisionHost(_HostStep):
    name = "provision_host"
    title = "Install host packages"
    order = 3
    checks: ClassVar[frozenset[str]] = frozenset({"host_packages"})
    codes: ClassVar[dict[str, str]] = {
        "install": "install {packages}",
        "configure": "configure what dpkg left half done",
        "package-missing": "{packages} not installed after apt-get",
        "dpkg-unconfigured": "dpkg still says packages are left half done",
        "docker-dead": "docker is installed and does not run",
    }

    def __init__(
        self,
        root: Path = Path("/"),
        *,
        packages: Sequence[str] = HOST_PACKAGES,
    ) -> None:
        super().__init__(root)
        self.packages = tuple(packages)

    def check(self, ctx: StepContext) -> CheckResult:
        missing = [package for package in self.packages if not _installed(ctx, package)]
        audit = bool(_audit(ctx))
        if not missing and not audit:
            return CheckResult(False)
        code = (
            local_code("install", {"packages": _j(missing)})
            if missing
            else local_code("configure")
        )
        return CheckResult(True, code, {"missing": _j(missing), "audit": audit})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        missing = strings(check.data.get("missing"))
        lock = ctx.limits.apt_lock
        if check.data.get("audit") is True:
            # a dpkg run cut midway (a reboot, a killed apt) leaves packages
            # half done: apt refuses everything until they are configured
            # (DM-190, E12) -- only when dpkg itself says so
            # dpkg fails on a held lock at once: wait as apt does (DM-190 FIX)
            wait_dpkg(ctx, self.root, lock)
            _out(ctx, ["dpkg", "--configure", "-a"], env=apt_env())
        if not missing:
            return
        for args in (
            ("update",),
            ("install", "-y", "--no-install-recommends", *missing),
        ):
            _out(ctx, apt_get(*args, timeout_s=lock), env=apt_env())

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        missing = [package for package in self.packages if not _installed(ctx, package)]
        if missing:
            refuse(ctx, "host_packages", "package-missing", {"packages": _j(missing)})
        if _audit(ctx):
            refuse(ctx, "host_packages", "dpkg-unconfigured")
        if not _active(ctx, "docker"):
            raise StepFailed("docker-dead")
        _, version = _out(ctx, ["docker", "version", "--format", "{{.Server.Version}}"])
        # the plugin answers, not only its package is there: what it says of
        # itself, as it says it (DM-126)
        _, buildx = _out(ctx, ["docker", "buildx", "version"])
        return Verified(
            {
                "packages": _j(self.packages),
                "docker": version[0] if version else "",
                "buildx": buildx[0] if buildx else "",
            }
        )


class DaemonJson(_HostStep):
    """docker logs with ``local``: in ``daemon.json`` and in the running daemon.

    The file is written when it says otherwise (``atomic_write``, 0644; its
    other keys kept). Whether docker must restart is the running daemon's driver
    (``docker info``), not the file: a daemon already on ``local`` needs none.
    ``install`` restarts docker (``systemctl restart docker``) when the running
    daemon is on another driver, and its ``verify`` reads the driver again: a
    daemon still not on ``local`` after the restart is red ``log-driver-wrong``.
    Only ``install`` restarts docker -- on a box that runs its stacks
    (``deploy``, ``reinstall``) a restart would stop every container, so a
    daemon still on another driver is ``incomplete restart-needed`` (exit 2),
    the file waiting for docker's next restart. A ``daemon.json`` that is not
    JSON is refused by its code and never overwritten: its other keys are not
    known.
    """

    name = "daemon_json"
    title = "Configure docker"
    order = 4
    checks: ClassVar[frozenset[str]] = frozenset({"log_driver"})
    codes: ClassVar[dict[str, str]] = {
        "log-driver": "set docker's log driver to local",
        "restart": "set docker's log driver to local and restart docker",
        "log-driver-wrong": "docker logs with {found}, not local",
        "restart-needed": (
            "docker logs with {found} until its next restart; daemon.json says local"
        ),
        "daemon-json-broken": "{path} is not a JSON object: {problem}",
    }
    PATH = Path("etc/docker/daemon.json")

    def _config(self) -> dict[str, Json]:
        text = self._read(self.PATH)
        if text is None or not text.strip():
            return {}
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError as error:
            raise StepFailed(
                "daemon-json-broken",
                {"path": str(self.root / self.PATH), "problem": f"line {error.lineno}"},
            ) from None
        if not isinstance(loaded, dict):
            raise StepFailed(
                "daemon-json-broken",
                {"path": str(self.root / self.PATH), "problem": "not an object"},
            )
        return loaded

    def _running(self, ctx: StepContext) -> str:
        _, lines = _out(ctx, ["docker", "info", "--format", "{{.LoggingDriver}}"])
        return lines[0].strip() if lines else ""

    def check(self, ctx: StepContext) -> CheckResult:
        written = self._config().get("log-driver") == "local"
        running = self._running(ctx)
        if written and running == "local":
            return CheckResult(False)
        restart = running != "local" and ctx.mode == "install"
        code = local_code("restart" if restart else "log-driver")
        return CheckResult(True, code, {"restart": restart})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        config = self._config()
        if config.get("log-driver") != "local":
            config = {**config, "log-driver": "local"}  # other keys are kept
            path = self.root / self.PATH
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(path, json.dumps(config, indent=2) + "\n", 0o644)
        if check.data.get("restart") is True:  # only install decides so
            _out(ctx, ["systemctl", "restart", "docker"])

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        written = self._config().get("log-driver")
        if written != "local":
            refuse(
                ctx, "log_driver", "log-driver-wrong", {"found": str(written or "none")}
            )
        found = self._running(ctx)
        fact: dict[str, Json] = {"log_driver": found or "none", "daemon_json": "local"}
        if found == "local":
            return Verified(fact)
        if ctx.mode == "install":
            refuse(ctx, "log_driver", "log-driver-wrong", {"found": found or "none"})
            return Verified(fact)
        return Verified(
            fact, incomplete=local_code("restart-needed", {"found": found or "none"})
        )


class EnsureNetwork(_HostStep):
    name = "ensure_network"
    title = "Create the networks"
    order = 5
    checks: ClassVar[frozenset[str]] = frozenset({"network"})
    codes: ClassVar[dict[str, str]] = {
        "create": "create the internal docker networks {networks}",
        "missing": "the docker network {network} is missing",
        "not-internal": "the docker network {network} is not internal",
    }

    def _internal(self, ctx: StepContext, network: str) -> bool | None:
        """Whether ``network`` is internal; ``None`` -- there is none."""
        code, lines = _out(
            ctx,
            ["docker", "network", "inspect", "--format", "{{.Internal}}", network],
            expect=(0, 1),
        )
        if code != 0:
            return None
        return lines == ["true"]

    def check(self, ctx: StepContext) -> CheckResult:
        missing: list[str] = []
        for network in NETWORKS:
            internal = self._internal(ctx, network)
            if internal is None:
                missing.append(network)
            elif not internal:  # not this machine's: never recreated
                refuse(ctx, "network", "not-internal", {"network": network})
        if not missing:
            return CheckResult(False)
        return CheckResult(
            True,
            local_code("create", {"networks": _j(missing)}),
            {"missing": _j(missing)},
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        for network in strings(check.data.get("missing")):
            _out(
                ctx,
                [
                    "docker",
                    "network",
                    "create",
                    "--internal",
                    "--label",
                    f"pridem.stack={STACK_LABEL['pridem.stack']}",
                    network,
                ],
            )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        every = True
        for network in NETWORKS:
            internal = self._internal(ctx, network)
            if internal is None:
                refuse(ctx, "network", "missing", {"network": network})
            elif not internal:
                refuse(ctx, "network", "not-internal", {"network": network})
            every = every and internal is True
        return Verified({"networks": _j(NETWORKS), "internal": every})


class Locale(_HostStep):
    name = "locale"
    title = "Set the locale"
    order = 6
    checks: ClassVar[frozenset[str]] = frozenset({"locale"})
    codes: ClassVar[dict[str, str]] = {
        "set": "set LANG={lang}",
        "not-utf8": "LANG is {found}, not UTF-8",
    }
    PATH = Path("etc/default/locale")

    def _lang(self) -> str:
        for line in (self._read(self.PATH) or "").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "LANG":
                return value.strip().strip('"')
        return ""

    def check(self, ctx: StepContext) -> CheckResult:
        if self._lang() in UTF8_LOCALES:
            return CheckResult(False)
        return CheckResult(True, local_code("set", {"lang": UTF8_LOCALES[0]}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        _out(ctx, ["update-locale", f"LANG={UTF8_LOCALES[0]}"])

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        lang = self._lang()
        if lang not in UTF8_LOCALES:
            refuse(ctx, "locale", "not-utf8", {"found": lang or "none"})
        return Verified({"lang": lang or "none"})


def host_steps(
    root: Path = Path("/"),
    *,
    min_free: int = 0,
    network: bool = True,
) -> tuple[list[_Step], list[_Step]]:
    """The host ladder and its ``finally``: what a plan builder puts first.

    ``network=False`` leaves ``ensure_network`` out: the deploy plans put it in
    a stack of its own after where ``destroy`` stands -- ``destroy`` removes
    the machine's networks, and in ``reinstall`` it runs after the host's
    ladder in one plan (DM-86 FIX: the stack after it could not come up)."""
    main: list[_Step] = [
        Preflight(root, min_free=min_free),
        WaitHostQuiet(root),
        ProvisionHost(root),
        DaemonJson(root),
        *([EnsureNetwork(root)] if network else []),
        Locale(root),
    ]
    return main, [RestoreTimers(root)]
