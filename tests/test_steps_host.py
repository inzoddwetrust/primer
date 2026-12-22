"""Host steps (DM-12) on a strict ``FakeRunner``: every command a step runs is
in the scenario, in order, and nothing else. Host files live under a temporary
``root``; the ``FakeRunner`` answers the commands.
"""

import json
import os
import stat
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
from plan_support import ListSink
from report_support import SECRETS

from pridem.events import Code, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.catalog import ENGLISH, with_steps
from pridem.report.catalog import text as words_of
from pridem.report.codes import ExitCode
from pridem.report.schema import build_verdict
from pridem.runner import FakeCall, FakeRunner, Stream
from pridem.steps.base import Step
from pridem.steps.compose import EGRESS_NETWORK, NETWORK
from pridem.steps.host import (
    APT_SERVICES,
    APT_TIMERS,
    ECHO_SERVICES,
    HOST_PACKAGES,
    NETWORKS,
    PAUSED,
    SYNCED,
    UNKNOWN,
    DaemonJson,
    EnsureNetwork,
    Locale,
    Preflight,
    ProvisionHost,
    RestoreTimers,
    WaitHostQuiet,
    dns_table,
    host_steps,
)

IP = "203.0.113.7"
OK = "install ok installed"


def out(*lines: str) -> tuple[tuple[Stream, str], ...]:
    return tuple((Stream.STDOUT, line) for line in lines)


def call(
    *argv: str,
    code: int = 0,
    lines: tuple[str, ...] = (),
    env: dict[str, str] | None = None,
) -> FakeCall:
    return FakeCall(argv, code=code, lines=out(*lines), env=env)


APT_VARIABLES = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}


def apt_get_env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """apt-get's whole environment: the machine's one and the two that make it
    ask nothing (DM-54). The two are taken out of the test's own environment
    first (a sandbox may set ``DEBIAN_FRONTEND``), so only the step can put them
    in; every other command of the host gets no environment of its own."""
    for name in APT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    return {**os.environ, **APT_VARIABLES}


AUDIT = FakeCall(("dpkg", "--audit"))
"""``dpkg --audit`` of a sound host: nothing half done (DM-190, E12)."""


def dpkg(package: str, installed: bool = True) -> FakeCall:
    if installed:
        return call("dpkg-query", "-W", "-f=${Status}", package, lines=(OK,))
    return call("dpkg-query", "-W", "-f=${Status}", package, code=1)


def active(unit: str, on: bool) -> FakeCall:
    return call("systemctl", "is-active", unit, code=0 if on else 3)


def box(tmp_path: Path, lang: str = "C.UTF-8") -> Path:
    (tmp_path / "etc" / "default").mkdir(parents=True)
    (tmp_path / "etc" / "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
    (tmp_path / "etc" / "default" / "locale").write_text(f"LANG={lang}\n")
    return tmp_path


def run(
    steps: list[Step], calls: list[FakeCall], finally_: list[Step] | None = None
) -> PlanOutcome:
    runner = FakeRunner(*calls)
    ticks = count()
    with runner:
        plan = Plan(
            [StackSteps("pridem-host", steps, root=True)],
            mode="install",
            role="test",
            runner=runner,
            sink=ListSink(),
            finally_=[StackSteps("pridem-host", finally_ or [], root=True)]
            if finally_
            else (),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 10, 25, tzinfo=UTC),
        )
        return plan.run()


def preflight_calls(docker: bool = True, synced: str | None = "yes") -> list[FakeCall]:
    """What ``preflight`` asks; ``synced`` -- what ``timedatectl`` says of the
    clock (DM-353), ``None`` -- not asked: the check ``time_sync`` off."""
    calls = [call("id", "-u", lines=("0",)), dpkg("docker.io", docker)]
    if docker:
        calls.append(
            call(
                "docker",
                "version",
                "--format",
                "{{.Server.Version}}",
                lines=("27.5.1",),
            )
        )
    if synced is not None:
        calls.append(call(*SYNCED, lines=(synced,)))
    return calls


def dns_calls(domains: dict[str, str]) -> list[FakeCall]:
    """``dns_table`` asked: both echo services say ``IP``, each domain its
    address."""
    calls = [
        call("curl", "-fsS", "--max-time", "10", url, lines=(IP,))
        for url in ECHO_SERVICES
    ]
    calls += [
        call("getent", "ahostsv4", name, lines=(f"{ip}   STREAM {name}",))
        for name, ip in domains.items()
    ]
    return calls


class _Dns(Step):
    """A step that reads DNS by ``dns_table`` -- as ``ssl`` does before
    certbot (FIX2 DM-309) -- and says what it found: ``wrong`` -- the domains
    that do not resolve to the box."""

    name = "dns_look"
    order = 1
    modes = frozenset({"install", "deploy", "reinstall"})
    codes = {"look": "look"}

    def __init__(self, domains: list[str]) -> None:
        self.domains = domains

    def check(self, ctx):  # type: ignore[no-untyped-def]
        from pridem.steps.base import CheckResult

        return CheckResult(False)

    def act(self, ctx, check):  # type: ignore[no-untyped-def]
        raise AssertionError("no act")

    def verify(self, ctx, check):  # type: ignore[no-untyped-def]
        from pridem.steps.base import Verified

        ip, table, wrong = dns_table(ctx, self.domains)
        return Verified(
            {"public_ip": ip or UNKNOWN, "dns": table, "wrong": list(wrong)}
        )


BUILDX_SAYS = "github.com/docker/buildx 0.30.1 0.30.1-0ubuntu1~24.04.1"
BUILDX = call("docker", "buildx", "version", lines=(BUILDX_SAYS,))
"""``verify`` of ``provision_host``: the plugin answers (DM-126)."""


def ready_calls() -> list[FakeCall]:
    """A ready host: every check finds the fact, every verify reads it back."""
    quiet = [
        active(unit, False) for unit in ("apt-daily.timer", "apt-daily-upgrade.timer")
    ]
    quiet += [
        active(unit, False)
        for unit in ("apt-daily.service", "apt-daily-upgrade.service")
    ]
    quiet += [
        active(unit, False)
        for unit in ("apt-daily.service", "apt-daily-upgrade.service")
    ]
    packages = [dpkg(p) for p in HOST_PACKAGES]
    provision = [*packages, AUDIT, *packages, AUDIT, active("docker", True)]
    provision.append(
        call("docker", "version", "--format", "{{.Server.Version}}", lines=("27.5.1",))
    )
    provision.append(BUILDX)
    info = call("docker", "info", "--format", "{{.LoggingDriver}}", lines=("local",))
    networks = [internal(network) for network in NETWORKS]
    # daemon_json reads the running daemon's driver in check and in verify;
    # ensure_network reads both networks in check and in verify (DM-64)
    return [*preflight_calls(), *quiet, *provision, info, info, *networks, *networks]


def internal(network: str, value: str = "true") -> FakeCall:
    """``Internal`` of an existing machine network (DM-64)."""
    return call(
        "docker",
        "network",
        "inspect",
        "--format",
        "{{.Internal}}",
        network,
        lines=(value,),
    )


def create(network: str) -> FakeCall:
    return call(
        "docker",
        "network",
        "create",
        "--internal",
        "--label",
        "pridem.stack=pridem-host",
        network,
    )


def ready(tmp_path: Path) -> Path:
    root = box(tmp_path)
    (root / "etc" / "docker").mkdir()
    (root / "etc" / "docker" / "daemon.json").write_text(
        json.dumps({"log-driver": "local"})
    )
    return root


def test_probe_DM_12_second_run_calls_no_act(tmp_path: Path) -> None:
    """A ready host: all checks green, no act -- the strict scenario holds only
    check and verify commands. The pair: a host without the network acts.

    The machine has two networks since DM-64, both internal: the scenario reads
    ``Internal`` of each (it read the name of ``pridem`` alone) and the pair
    creates the missing one with ``--internal``.

    Changed by DM-126 (owner's decision of 19.11): ``docker-buildx`` is one
    of the host's packages, and ``verify`` of ``provision_host`` asks the
    plugin its version (``docker buildx version``) after docker's -- the
    scenario holds that command; what the probe asserts is as it was.

    Changed by DM-190, on the dispatcher's word 25.11: provision_host reads
    ``dpkg --audit`` (E12) -- its call is in the scenario, with an empty
    answer, in check and in verify; what the probe asserts is as it was.

    Changed by DM-309 (the owner's word 14.12): no ``min_free_gib`` -- by
    default a run stops only when no byte is free."""
    root = ready(tmp_path)
    main, final = host_steps(root)
    outcome = run(main, ready_calls(), final)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [r.status for r in outcome.steps] == ["ok"] * 6

    missing = ready_calls()
    absent = FakeCall(internal(NETWORK).argv, code=1)
    missing[-4:] = [absent, internal(EGRESS_NETWORK), create(NETWORK), *missing[-2:]]
    main, final = host_steps(root)
    assert run(main, missing, final).code is ExitCode.OK


def test_probe_DM_12_preflight_reads_no_dns_and_the_plan_goes_on(
    tmp_path: Path,
) -> None:
    """``preflight`` asks no echo service and resolves no domain: the strict
    scenario holds none of those commands, and the step after it acts. The
    pair: ``dns_table`` -- what ``ssl`` reads before certbot -- finds a domain
    elsewhere.

    Changed by DM-309 (the owner's word 14.12): no ``min_free_gib`` -- by default
    a run stops only when no byte is free.

    Changed by FIX2 DM-309 (the owner's word 16.12; was
    ``test_probe_DM_12_dns_mismatch_is_red_before_any_act``): a domain behind
    Cloudflare's proxy never resolves to the box, and ``preflight`` stopped
    the run on it; DNS is ``ssl``'s now, before certbot, by the run's
    passport, a check the passport may turn off (``dns``)."""
    root = box(tmp_path)
    outcome = run([Preflight(root), _NeverActs()], preflight_calls())
    assert outcome.code is ExitCode.OK, outcome.steps
    first, after = outcome.steps
    assert "dns" not in first.verify and "public_ip" not in first.verify
    assert (first.status, after.status) == ("ok", "ok")
    # the pair: the same domain read by dns_table -- elsewhere
    outcome = run(
        [_Dns(["app.example.org"])], dns_calls({"app.example.org": "198.51.100.9"})
    )
    found = outcome.steps[0].verify
    assert found["wrong"] == ["app.example.org"]
    assert found["dns"] == [
        {"domain": "app.example.org", "resolves_to": ["198.51.100.9"], "expected": IP}
    ]


def test_echo_services_that_disagree_leave_the_public_ip_unknown(
    tmp_path: Path,
) -> None:
    """Two echo services, two addresses: no public IP is known -- ``preflight``
    goes on, its fact and ``dns`` say ``unknown``, no domain is judged.

    Changed by DM-92 (R2-E10, the gate): disagreeing services were red
    (``preflight:public-ip-unknown``); an echo service is no reason to stop an
    install, the DNS precheck is a precheck.

    Changed by DM-309 (the owner's word 14.12): no ``min_free_gib`` -- by
    default a run stops only when no byte is free.

    Changed by FIX2 DM-309 (the owner's word 16.12): DNS is no longer
    ``preflight``'s -- ``ssl`` reads it before certbot, through
    ``dns_table``; the judgement probed here is ``dns_table``'s, read by a
    step that calls it as ``ssl`` does."""
    calls = [
        call("curl", "-fsS", "--max-time", "10", ECHO_SERVICES[0], lines=(IP,)),
        call(
            "curl",
            "-fsS",
            "--max-time",
            "10",
            ECHO_SERVICES[1],
            lines=("198.51.100.1",),
        ),
        call("getent", "ahostsv4", "a.example.org", lines=(f"{IP}   STREAM a",)),
    ]
    outcome = run([_Dns(["a.example.org"])], calls)
    [record] = outcome.steps
    assert record.status == "ok" and record.verify["wrong"] == []
    assert record.verify["public_ip"] == "unknown"
    assert record.verify["dns"] == [
        {"domain": "a.example.org", "resolves_to": [IP], "expected": "unknown"}
    ]


@pytest.mark.parametrize("code", [6, 7, 28])
def test_an_echo_service_out_of_reach_is_no_answer(tmp_path: Path, code: int) -> None:
    """The first echo service is out of reach (``curl`` 6, 7, 28: no host, no
    connection, timed out): the second's answer is the public IP and the DNS
    is judged by it. The pair: none answers -- ``unknown``, ``preflight`` green.

    Changed by DM-309 (the owner's word 14.12): no ``min_free_gib`` -- by
    default a run stops only when no byte is free.

    Changed by FIX2 DM-309 (the owner's word 16.12): DNS is no longer
    ``preflight``'s -- ``ssl`` reads it before certbot, through
    ``dns_table``; the judgement probed here is ``dns_table``'s, read by a
    step that calls it as ``ssl`` does."""
    calls = [
        call("curl", "-fsS", "--max-time", "10", ECHO_SERVICES[0], code=code),
        call("curl", "-fsS", "--max-time", "10", ECHO_SERVICES[1], lines=(IP,)),
        call("getent", "ahostsv4", "a.example.org", lines=("198.51.100.9   STREAM a",)),
    ]
    outcome = run([_Dns(["a.example.org"])], calls)
    assert outcome.steps[0].verify["public_ip"] == IP
    assert outcome.steps[0].verify["wrong"] == ["a.example.org"]
    calls = [
        call("curl", "-fsS", "--max-time", "10", url, code=code)
        for url in ECHO_SERVICES
    ]
    calls += [call("getent", "ahostsv4", "a.example.org", lines=(f"{IP}   STREAM a",))]
    outcome = run([_Dns(["a.example.org"])], calls)
    [record] = outcome.steps
    assert (record.status, record.verify["public_ip"]) == ("ok", "unknown")
    assert record.verify["wrong"] == []  # no public IP: no domain judged


def test_probe_DM_12_disk_below_threshold_is_red(tmp_path: Path) -> None:
    """A threshold above what is free: red ``disk-low``, in bytes. The pair:
    the default -- no threshold of the passport -- is green.

    Changed by DM-309 (the owner's word 14.12): the threshold is
    ``policies.host.disk_min_free`` in bytes; with none the run stops only
    when nothing is free -- no 5 GiB of the machine."""
    root = box(tmp_path)
    outcome = run([Preflight(root, min_free=2**60)], [call("id", "-u", lines=("0",))])
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "preflight:disk-low"
    assert reason.params["needs_bytes"] == 2**60
    # the pair: no threshold of the passport is green
    assert run([Preflight(root)], preflight_calls()).code is ExitCode.OK


def test_probe_DM_12_apt_always_passes_lock_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every apt-get with the lock timeout. DM-54: the strict scenario holds the
    environment too -- both apt-get calls run with ``apt_get_env``, every other
    command (``dpkg-query``, ``systemctl``, ``docker``) with none of its own.

    Changed by DM-126 (owner's decision of 19.11): ``docker-buildx`` is one
    of the host's packages, and ``verify`` of ``provision_host`` asks the
    plugin its version (``docker buildx version``) after docker's -- the
    scenario holds that command; what the probe asserts is as it was.

    Changed by DM-190, on the dispatcher's word 25.11: provision_host reads
    ``dpkg --audit`` (E12) -- its call is in the scenario, with an empty
    answer, in check and in verify; what the probe asserts is as it was.

    Changed by DM-309 (the owner's word 14.12): with no
    ``policies.limits.apt_lock`` apt waits for the lock with no end (``-1``,
    apt's own word for it) -- the number 600 is gone."""
    root = box(tmp_path)
    env = apt_get_env(monkeypatch)
    timeout = "DPkg::Lock::Timeout=-1"  # no limit in the passport: apt waits
    before = [dpkg(p, p != "docker.io") for p in HOST_PACKAGES]
    apt = [
        call("apt-get", "-o", timeout, "update", env=env),
        call(
            "apt-get",
            "-o",
            timeout,
            "install",
            "-y",
            "--no-install-recommends",
            "docker.io",
            env=env,
        ),
    ]
    after = [dpkg(p) for p in HOST_PACKAGES]
    tail = [
        active("docker", True),
        call("docker", "version", "--format", "{{.Server.Version}}", lines=("27.5.1",)),
        BUILDX,
    ]
    runner = FakeRunner(*before, AUDIT, *apt, *after, AUDIT, *tail)
    with runner:
        outcome = Plan(
            [StackSteps("pridem-host", [ProvisionHost(root)], root=True)],
            mode="install",
            role="test",
            runner=runner,
            sink=ListSink(),
        ).run()
    # the strict scenario was consumed: every apt-get ran with the timeout and
    # the environment, every other command with none
    assert outcome.code is ExitCode.OK
    assert len(apt) == 2 and all(c.argv[1:3] == ("-o", timeout) for c in apt)
    assert all(c.env == env for c in apt)
    assert all(c.env is None for c in (*before, *after, *tail))


def test_probe_DM_12_paused_timers_restored_in_finally(tmp_path: Path) -> None:
    """Timers stopped for the run are recorded first and started in finally --
    after a failure too. The pair: a quiet host records nothing, restores nothing."""
    root = box(tmp_path)
    check = [active("apt-daily.timer", True), active("apt-daily-upgrade.timer", False)]
    check += [
        active(u, False) for u in ("apt-daily.service", "apt-daily-upgrade.service")
    ]
    act = [dpkg("cloud-init", False), call("systemctl", "stop", "apt-daily.timer")]
    act += [
        active(u, False) for u in ("apt-daily.service", "apt-daily-upgrade.service")
    ]
    verify = [active("apt-daily.timer", False)]
    verify += [
        active(u, False) for u in ("apt-daily.service", "apt-daily-upgrade.service")
    ]
    restore = [
        call("systemctl", "start", "apt-daily.timer"),
        active("apt-daily.timer", True),
    ]
    outcome = run(
        [WaitHostQuiet(root), _Fails()],
        [*check, *act, *verify, *restore],
        [RestoreTimers(root)],
    )
    assert outcome.code is ExitCode.FAILED
    assert [r.name for r in outcome.finally_] == ["restore_timers"]
    assert outcome.finally_[0].verify == {
        "restored": ["apt-daily.timer"],
        "record": False,
    }
    assert not (root / PAUSED).exists()

    quiet = [active(u, False) for u in ("apt-daily.timer", "apt-daily-upgrade.timer")]
    quiet += [
        active(u, False) for u in ("apt-daily.service", "apt-daily-upgrade.service")
    ] * 2
    outcome = run([WaitHostQuiet(root)], quiet, [RestoreTimers(root)])
    assert outcome.code is ExitCode.OK and outcome.finally_[0].verify == {
        "restored": [],
        "record": False,
    }


def test_a_record_left_by_a_dead_run_is_restored(tmp_path: Path) -> None:
    root = box(tmp_path)
    (root / PAUSED).parent.mkdir(parents=True)
    (root / PAUSED).write_text(json.dumps(["apt-daily-upgrade.timer"]))
    calls = [
        call("systemctl", "start", "apt-daily-upgrade.timer"),
        active("apt-daily-upgrade.timer", True),
    ]
    outcome = run([RestoreTimers(root)], calls)
    assert outcome.code is ExitCode.OK and not (root / PAUSED).exists()


BROKEN_RECORDS = [
    (b'["apt-daily.timer"', "line 1"),
    (b"\xff\xfe", "not UTF-8"),
    (b'{"timers": ["apt-daily.timer"]}', "not a list"),
    (b'["apt-daily.timer", 7]', "not a list of strings"),
    # DM-80: restore_timers starts what the record names -- only the timers
    # wait_host_quiet pauses
    (b'["apt-daily.timer", "evil.timer"]', "not a timer it pauses: evil.timer"),
    (b'["apt-daily.service"]', "not a timer it pauses: apt-daily.service"),
]


@pytest.mark.parametrize(("data", "problem"), BROKEN_RECORDS)
def test_a_broken_record_of_paused_timers_is_red_by_code_in_both_steps(
    tmp_path: Path, data: bytes, problem: str
) -> None:
    """DM-54: a record that is not a JSON list of timer names is
    ``paused-broken`` with its problem in ``restore_timers`` and in
    ``wait_host_quiet`` -- never an exception -- and stays as it is: which
    timers it held is not known, and writing over it would lose them."""
    root = box(tmp_path)
    record = root / PAUSED
    record.parent.mkdir(parents=True)
    record.write_bytes(data)
    params = {"path": str(record), "problem": problem}
    words = with_steps(
        ENGLISH, ((s.name, s.codes) for s in (WaitHostQuiet, RestoreTimers))
    )
    outcome = run([RestoreTimers(root)], [])  # nothing runs
    assert outcome.steps[0].reason == Code("restore_timers:paused-broken", params)
    said = words_of(words, "restore_timers:paused-broken", params)  # declared
    assert said == f"{record} is not a JSON list of timer names: {problem}"
    quiet = [active(u, False) for u in (*APT_TIMERS, *APT_SERVICES)]
    outcome = run([WaitHostQuiet(root)], quiet)  # verify reads the record
    assert outcome.steps[0].reason == Code("wait_host_quiet:paused-broken", params)
    assert words_of(words, "wait_host_quiet:paused-broken", params) == said
    busy = [active("apt-daily.timer", True), active("apt-daily-upgrade.timer", False)]
    busy += [active(u, False) for u in APT_SERVICES]
    outcome = run([WaitHostQuiet(root)], [*busy, dpkg("cloud-init", False)])
    assert outcome.steps[0].reason == Code("wait_host_quiet:paused-broken", params)
    assert record.read_bytes() == data


def test_an_empty_record_of_paused_timers_starts_nothing(tmp_path: Path) -> None:
    """The pair of the broken record: an empty JSON list is a record that
    holds no timer -- green, nothing runs, the record stays."""
    root = box(tmp_path)
    record = root / PAUSED
    record.parent.mkdir(parents=True)
    record.write_text("[]")
    outcome = run([RestoreTimers(root)], [])
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {"restored": [], "record": True}


def test_probe_DM_12_package_verify_reads_dpkg_not_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """apt-get exits 0 and the package is not there: verify is red.

    Changed by DM-126 (owner's decision of 19.11): ``docker-buildx`` is one
    of the host's packages, and ``verify`` of ``provision_host`` asks the
    plugin its version (``docker buildx version``) after docker's -- the
    scenario holds that command; what the probe asserts is as it was.

    Changed by DM-190, on the dispatcher's word 25.11: provision_host reads
    ``dpkg --audit`` (E12) -- its call is in the scenario, with an empty
    answer, in check and in verify; what the probe asserts is as it was.

    Changed by DM-309 (the owner's word 14.12): with no
    ``policies.limits.apt_lock`` apt waits for the lock with no end (``-1``,
    apt's own word for it) -- the number 600 is gone."""
    root = box(tmp_path)
    env = apt_get_env(monkeypatch)
    timeout = "DPkg::Lock::Timeout=-1"  # no limit in the passport: apt waits
    before = [dpkg(p, p != "docker.io") for p in HOST_PACKAGES]
    apt = [
        call("apt-get", "-o", timeout, "update", env=env),
        call(
            "apt-get",
            "-o",
            timeout,
            "install",
            "-y",
            "--no-install-recommends",
            "docker.io",
            env=env,
        ),
    ]
    after = [
        dpkg(p, p != "docker.io") for p in HOST_PACKAGES
    ]  # apt said 0, dpkg says no
    outcome = run([ProvisionHost(root)], [*before, AUDIT, *apt, *after])
    reason = outcome.steps[0].reason
    assert reason is not None
    assert reason.as_json() == {
        "code": "provision_host:package-missing",
        "packages": ["docker.io"],
    }
    # the pair: dpkg says installed -- green
    good = [dpkg(p) for p in HOST_PACKAGES]
    tail = [
        active("docker", True),
        call("docker", "version", "--format", "{{.Server.Version}}", lines=("27.5.1",)),
        BUILDX,
    ]
    script = [*before, AUDIT, *apt, *good, AUDIT, *tail]
    assert run([ProvisionHost(root)], script).code is ExitCode.OK


def test_daemon_json_keeps_other_keys(tmp_path: Path) -> None:
    root = box(tmp_path)
    (root / "etc" / "docker").mkdir()
    (root / "etc" / "docker" / "daemon.json").write_text(
        json.dumps({"data-root": "/srv/docker"})
    )
    info = ("docker", "info", "--format", "{{.LoggingDriver}}")
    calls = [  # check reads the running daemon (DM-53), install restarts it
        call(*info, lines=("json-file",)),
        call("systemctl", "restart", "docker"),
        call(*info, lines=("local",)),
    ]
    assert run([DaemonJson(root)], calls).code is ExitCode.OK
    config = json.loads((root / "etc" / "docker" / "daemon.json").read_text())
    assert config == {"data-root": "/srv/docker", "log-driver": "local"}


def test_locale_is_set_to_utf8_and_read_back(tmp_path: Path) -> None:
    root = box(tmp_path, lang="POSIX")
    calls = [call("update-locale", "LANG=C.UTF-8")]
    outcome = run([Locale(root)], calls)
    reason = outcome.steps[0].reason  # the fake did not write the file: verify reads it
    assert reason is not None and reason.code == "locale:not-utf8"
    (root / "etc" / "default" / "locale").write_text("LANG=C.UTF-8\n")
    assert run([Locale(root)], []).code is ExitCode.OK


def test_network_is_created_with_the_machine_label(tmp_path: Path) -> None:
    """Both networks, internal, with the machine's label (DM-64: ``pridem``
    alone, not internal, before)."""
    absent = [FakeCall(internal(network).argv, code=1) for network in NETWORKS]
    calls = [
        *absent,
        *[create(network) for network in NETWORKS],
        *[internal(network) for network in NETWORKS],
    ]
    outcome = run([EnsureNetwork(tmp_path)], calls)
    assert outcome.code is ExitCode.OK
    assert outcome.steps[0].verify == {"networks": list(NETWORKS), "internal": True}


def test_a_network_that_is_not_internal_is_red_and_never_recreated(
    tmp_path: Path,
) -> None:
    """A ``pridem`` of another making -- not internal -- is red in check: no
    command acts on it (DM-64). The pair: an internal one is green."""
    calls = [internal(NETWORK, "false")]
    outcome = run([EnsureNetwork(tmp_path)], calls)
    assert outcome.steps[0].reason == Code(
        "ensure_network:not-internal", {"network": NETWORK}
    )
    calls = [internal(n) for n in NETWORKS] * 2
    assert run([EnsureNetwork(tmp_path)], calls).code is ExitCode.OK


def test_a_network_not_internal_after_create_is_red_in_verify(
    tmp_path: Path,
) -> None:
    """``verify`` reads ``Internal`` back, not the exit code of ``create``."""
    calls = [
        FakeCall(internal(NETWORK).argv, code=1),
        internal(EGRESS_NETWORK),
        create(NETWORK),
        internal(NETWORK, "false"),
    ]
    outcome = run([EnsureNetwork(tmp_path)], calls)
    assert outcome.steps[0].reason == Code(
        "ensure_network:not-internal", {"network": NETWORK}
    )


def test_report_dns_comes_from_the_dns_key_of_any_step(tmp_path: Path) -> None:
    """Not the step's name: a step called otherwise with a dns fact fills report.dns.

    Changed by DM-309 (the owner's word 14.12): no ``min_free_gib`` -- by
    default a run stops only when no byte is free.

    Changed by FIX2 DM-309 (the owner's word 16.12): ``preflight`` reads no
    DNS -- ``ssl`` puts the table in its fact; a step called otherwise that
    reads it by ``dns_table`` fills ``report.dns`` the same."""
    step = _Dns(["app.example.org"])
    step.name = "domain_check"
    outcome = run([step], dns_calls({"app.example.org": IP}))
    verdict = build_verdict(
        outcome,
        run_id="2026-10-25T00:00:00Z-a3f9",
        verb="install",
        args={},
        actor={"type": "engineer", "via": "local"},
        started=datetime(2026, 10, 25, tzinfo=UTC),
        finished=datetime(2026, 10, 25, tzinfo=UTC),
        passport_version=None,
        composition_before={"pridem": "0.0.0"},
        composition_after={"pridem": "0.0.0"},
        secrets=SECRETS,
    )
    assert verdict.report.dns is not None
    assert [d.model_dump() for d in verdict.report.dns] == [
        {"domain": "app.example.org", "resolves_to": [IP], "expected": IP}
    ]


class _NeverActs(Step):
    """A step after preflight: acting would be a command the scenario does not have."""

    name = "after"
    order = 9
    modes = frozenset({"install", "deploy", "reinstall"})

    def check(self, ctx):  # type: ignore[no-untyped-def]
        from pridem.steps.base import CheckResult, local_code

        return CheckResult(True, local_code("do"))

    def act(self, ctx, check):  # type: ignore[no-untyped-def]
        """Acting leaves the step ``ok``; skipped means it never acted."""

    def verify(self, ctx, check):  # type: ignore[no-untyped-def]
        from pridem.steps.base import Verified

        return Verified({"after": True})

    codes = {"do": "act"}


class _Fails(_NeverActs):
    name = "fails"

    def check(self, ctx):  # type: ignore[no-untyped-def]
        from pridem.steps.base import StepFailed

        raise StepFailed("boom")

    codes = {"boom": "boom", "do": "act"}


def test_a_domain_with_an_extra_address_is_a_mismatch(tmp_path: Path) -> None:
    """FIX DM-12: the box's IP among others is not enough -- an extra A record (an
    old box after a move) sends traffic and the ACME check elsewhere.

    Changed by DM-309 (the owner's word 14.12): no ``min_free_gib`` -- by
    default a run stops only when no byte is free.

    Changed by FIX2 DM-309 (the owner's word 16.12): DNS is no longer
    ``preflight``'s -- ``ssl`` reads it before certbot, through
    ``dns_table``; the judgement probed here is ``dns_table``'s, read by a
    step that calls it as ``ssl`` does."""
    calls = [
        call("curl", "-fsS", "--max-time", "10", url, lines=(IP,))
        for url in ECHO_SERVICES
    ]
    old = "198.51.100.9"
    calls.append(
        call(
            "getent",
            "ahostsv4",
            "app.example.org",
            lines=(f"{IP}   STREAM app.example.org", f"{old}   STREAM app.example.org"),
        )
    )
    outcome = run([_Dns(["app.example.org"])], calls)
    step = outcome.steps[0]
    assert step.verify["wrong"] == ["app.example.org"]
    assert step.verify["dns"] == [
        {"domain": "app.example.org", "resolves_to": sorted([IP, old]), "expected": IP}
    ]
    # the pair: one record, on the box -- none elsewhere
    outcome = run([_Dns(["app.example.org"])], dns_calls({"app.example.org": IP}))
    assert outcome.steps[0].verify["wrong"] == []


# --- DM-53: docker restarts only in install ------------------------------------

INFO = ("docker", "info", "--format", "{{.LoggingDriver}}")


def daemon_box(tmp_path: Path, config: object | str | None) -> Path:
    root = box(tmp_path)
    if config is not None:
        (root / "etc" / "docker").mkdir()
        text = config if isinstance(config, str) else json.dumps(config)
        (root / "etc" / "docker" / "daemon.json").write_text(text)
    return root


def run_mode(steps: list[Step], calls: list[FakeCall], mode: str) -> PlanOutcome:
    with FakeRunner(*calls) as runner:
        return Plan(
            [StackSteps("pridem-host", steps, root=True)],
            mode=mode,  # type: ignore[arg-type]
            role="test",
            runner=runner,
            sink=ListSink(),
        ).run()


def test_probe_DM_53_deploy_never_restarts_docker(tmp_path: Path) -> None:
    for mode in ("deploy", "reinstall"):
        root = daemon_box(tmp_path / mode, {"data-root": "/srv/docker"})
        calls = [call(*INFO, lines=("json-file",)), call(*INFO, lines=("json-file",))]
        outcome = run_mode([DaemonJson(root)], calls, mode)  # strict: no restart
        assert outcome.code is ExitCode.INCOMPLETE, (mode, outcome.steps)
        [entry] = outcome.incomplete
        assert (entry.what, entry.reason) == (
            "daemon_json",
            Code("daemon_json:restart-needed", {"found": "json-file"}),
        )
        written = json.loads((root / "etc" / "docker" / "daemon.json").read_text())
        assert written == {"data-root": "/srv/docker", "log-driver": "local"}
    # the pair: install restarts docker and is green
    root = daemon_box(tmp_path / "install", {"data-root": "/srv/docker"})
    calls = [
        call(*INFO, lines=("json-file",)),
        call("systemctl", "restart", "docker"),
        call(*INFO, lines=("local",)),
    ]
    outcome = run_mode([DaemonJson(root)], calls, "install")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify == {"log_driver": "local", "daemon_json": "local"}


def test_a_daemon_already_on_local_needs_no_restart_in_any_mode(
    tmp_path: Path,
) -> None:
    for mode in ("install", "deploy"):
        root = daemon_box(tmp_path / mode, None)  # no daemon.json at all
        calls = [call(*INFO, lines=("local",)), call(*INFO, lines=("local",))]
        outcome = run_mode([DaemonJson(root)], calls, mode)
        assert outcome.code is ExitCode.OK, (mode, outcome.steps)
        written = json.loads((root / "etc" / "docker" / "daemon.json").read_text())
        assert written == {"log-driver": "local"}


def test_doctor_names_the_restart_only_install_would_do(tmp_path: Path) -> None:
    root = daemon_box(tmp_path, {})
    outcome = run_mode(
        [DaemonJson(root)], [call(*INFO, lines=("json-file",))], "doctor"
    )
    [item] = outcome.doctor_diff
    assert item.reason.code == "daemon_json:log-driver"  # doctor checks as deploy
    assert json.loads((root / "etc" / "docker" / "daemon.json").read_text()) == {}


def test_a_daemon_json_that_is_not_json_is_refused_and_left(tmp_path: Path) -> None:
    for text, problem in (('{"log-driver": ', "line 1"), ("[1, 2]", "not an object")):
        root = daemon_box(tmp_path / problem.replace(" ", "-"), text)
        outcome = run_mode([DaemonJson(root)], [], "install")  # nothing runs
        path = root / "etc" / "docker" / "daemon.json"
        assert outcome.steps[0].reason == Code(
            "daemon_json:daemon-json-broken", {"path": str(path), "problem": problem}
        )
        assert path.read_text() == text


def test_daemon_json_is_flushed_to_disk_before_it_replaces_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DM-54: the file is fsynced before the rename and its directory after
    it (``atomic_write``); before, the directory was not fsynced, and the test
    counted one fsync."""
    order: list[str] = []
    fsync, replace = os.fsync, os.replace

    def watch_fsync(fd: int) -> None:
        directory = stat.S_ISDIR(os.fstat(fd).st_mode)
        order.append("fsync dir" if directory else "fsync file")
        fsync(fd)

    def watch_replace(src: str, dst: str) -> None:
        order.append(f"replace {Path(dst).name}")
        replace(src, dst)

    monkeypatch.setattr(os, "fsync", watch_fsync)
    monkeypatch.setattr(os, "replace", watch_replace)
    root = daemon_box(tmp_path, {})
    calls = [call(*INFO, lines=("local",)), call(*INFO, lines=("local",))]
    assert run_mode([DaemonJson(root)], calls, "deploy").code is ExitCode.OK
    assert order == ["fsync file", "replace daemon.json", "fsync dir"]
    assert [p.name for p in (root / "etc" / "docker").iterdir()] == ["daemon.json"]


def test_daemon_json_is_written_0644_over_another_mode(tmp_path: Path) -> None:
    """DM-54: ``daemon.json`` is written with 0644 whatever mode the file had
    and whatever the umask -- the mode is the machine's, not inherited."""
    root = daemon_box(tmp_path, {"data-root": "/srv/docker"})
    path = root / "etc" / "docker" / "daemon.json"
    path.chmod(0o600)
    calls = [call(*INFO, lines=("local",)), call(*INFO, lines=("local",))]
    old = os.umask(0o077)
    try:
        assert run_mode([DaemonJson(root)], calls, "deploy").code is ExitCode.OK
    finally:
        os.umask(old)
    assert json.loads(path.read_text()) == {
        "data-root": "/srv/docker",
        "log-driver": "local",
    }
    assert stat.S_IMODE(path.stat().st_mode) == 0o644


def test_the_record_of_paused_timers_is_0600(tmp_path: Path) -> None:
    """DM-54: the record ``wait_host_quiet`` leaves for ``finally`` is the
    machine's alone (contract 2 section 3): 0600, a JSON list of the names."""
    root = box(tmp_path)
    check = [active("apt-daily.timer", True), active("apt-daily-upgrade.timer", False)]
    check += [active(u, False) for u in APT_SERVICES]
    act = [dpkg("cloud-init", False), call("systemctl", "stop", "apt-daily.timer")]
    act += [active(u, False) for u in APT_SERVICES]
    verify = [active("apt-daily.timer", False)]
    verify += [active(u, False) for u in APT_SERVICES]
    outcome = run([WaitHostQuiet(root)], [*check, *act, *verify])
    assert outcome.code is ExitCode.OK, outcome.steps
    record = root / PAUSED
    assert json.loads(record.read_text()) == ["apt-daily.timer"]
    assert stat.S_IMODE(record.stat().st_mode) == 0o600


def test_install_restarts_docker_and_a_daemon_still_not_local_is_red(
    tmp_path: Path,
) -> None:
    """DM-55 FIX: ``install`` restarts docker and ``verify`` reads the driver
    again -- a daemon still on another driver after the restart is red
    ``log-driver-wrong``, never green and never incomplete. The pair: the
    daemon on ``local`` after the restart is green."""
    for after, green in (("json-file", False), ("local", True)):
        root = daemon_box(tmp_path / after, {})
        calls = [
            call(*INFO, lines=("json-file",)),  # check: install decides a restart
            call("systemctl", "restart", "docker"),
            call(*INFO, lines=(after,)),  # verify reads the running daemon
        ]
        outcome = run_mode([DaemonJson(root)], calls, "install")
        [step] = outcome.steps
        if green:
            assert outcome.code is ExitCode.OK and outcome.incomplete == ()
            assert step.verify["log_driver"] == "local"
        else:
            assert step.reason == Code(
                "daemon_json:log-driver-wrong", {"found": "json-file"}
            )


# --- DM-80: a oneshot at work, a unit that is not there, cloud-init's 2 --------


def state(unit: str, printed: str) -> FakeCall:
    """``systemctl is-active``: 0 for ``active``/``reloading``, 3 for any other
    state, 4 for no such unit (systemd 255)."""
    code = 0 if printed in ("active", "reloading") else 4 if printed == "" else 3
    return call(
        "systemctl", "is-active", unit, code=code, lines=(printed,) * bool(printed)
    )


@pytest.mark.parametrize(
    "printed", ["activating", "deactivating", "refreshing", "active", "reloading"]
)
def test_a_service_at_work_is_waited_for(tmp_path: Path, printed: str) -> None:
    """``apt-daily.service`` is ``activating`` all the while the oneshot runs:
    it is waited for like an active one, then the host is quiet.

    Changed by DM-309 (the owner's word 14.12): no ``timeout_s`` -- the wait has no
    end of the machine's (``policies.limits.host_quiet``)."""
    root = box(tmp_path)
    quiet_timers = [active(u, False) for u in APT_TIMERS]
    check = [
        *quiet_timers,
        state("apt-daily.service", printed),
        active("apt-daily-upgrade.service", False),
    ]
    act = [dpkg("cloud-init", False)]
    act += [
        state("apt-daily.service", printed),
        active("apt-daily-upgrade.service", False),
    ]
    act += [active(u, False) for u in APT_SERVICES]  # the second look: done
    verify = [active(u, False) for u in APT_SERVICES]
    sleeps: list[float] = []
    step = WaitHostQuiet(root, poll_s=5, clock=lambda: 0.0, sleep=sleeps.append)
    outcome = run([step], [*check, *act, *verify])
    assert outcome.code is ExitCode.OK, outcome.steps
    assert sleeps == [5]


@pytest.mark.parametrize("printed", ["inactive", "failed", ""])
def test_a_service_at_rest_or_missing_is_not_waited_for(
    tmp_path: Path, printed: str
) -> None:
    """``inactive``, ``failed`` and a unit that is not there (code 4) are not
    at work: nothing to wait for, and code 4 is no exception."""
    root = box(tmp_path)
    looks = [active(u, False) for u in APT_TIMERS]
    looks += [
        state("apt-daily.service", printed),
        active("apt-daily-upgrade.service", False),
    ]
    verify = [
        state("apt-daily.service", printed),
        active("apt-daily-upgrade.service", False),
    ]
    outcome = run([WaitHostQuiet(root)], [*looks, *verify])
    assert outcome.code is ExitCode.OK, outcome.steps


def _cloud_init(root: Path, code: int) -> PlanOutcome:
    busy = [active("apt-daily.timer", True), active("apt-daily-upgrade.timer", False)]
    busy += [active(u, False) for u in APT_SERVICES]
    act = [
        dpkg("cloud-init"),
        call("cloud-init", "status", "--wait", code=code),
        call("systemctl", "stop", "apt-daily.timer"),
        *[active(u, False) for u in APT_SERVICES],
    ]
    verify = [
        active("apt-daily.timer", False),
        *[active(u, False) for u in APT_SERVICES],
    ]
    if code == 1:  # refused at cloud-init: no timer stopped, nothing recorded
        return run([WaitHostQuiet(root)], [*busy, *act[:2]])
    return run([WaitHostQuiet(root)], [*busy, *act, *verify])


def test_cloud_init_done_or_degraded_goes_on_and_failed_is_red(tmp_path: Path) -> None:
    """cloud-init 26.2 of Ubuntu 24.04: 0 -- done; 2 -- a recoverable error, the
    box works; 1 -- a hard error, red as the command's failure."""
    for code in (0, 2):
        outcome = _cloud_init(box(tmp_path / str(code)), code)
        assert outcome.code is ExitCode.OK, (code, outcome.steps)
    outcome = _cloud_init(box(tmp_path / "1"), 1)
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "command-failed", outcome.steps
    assert reason.params["exit_code"] == 1
    assert not (tmp_path / "1" / PAUSED).exists()


def test_the_record_directory_found_wider_is_made_0700(tmp_path: Path) -> None:
    """DM-80: the directory of ``paused-timers.json`` is 0700 whatever it was."""
    root = box(tmp_path)
    (root / PAUSED).parent.mkdir(parents=True)
    (root / PAUSED).parent.chmod(0o755)
    check = [active("apt-daily.timer", True), active("apt-daily-upgrade.timer", False)]
    check += [active(u, False) for u in APT_SERVICES]
    act = [dpkg("cloud-init", False), call("systemctl", "stop", "apt-daily.timer")]
    act += [active(u, False) for u in APT_SERVICES]
    verify = [
        active("apt-daily.timer", False),
        *[active(u, False) for u in APT_SERVICES],
    ]
    outcome = run([WaitHostQuiet(root)], [*check, *act, *verify])
    assert outcome.code is ExitCode.OK, outcome.steps
    assert oct((root / PAUSED).parent.stat().st_mode & 0o777) == oct(0o700)
