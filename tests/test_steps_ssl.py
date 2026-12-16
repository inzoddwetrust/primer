"""``tls_files`` and ``ssl`` (DM-17), ``ssl_renew`` (DM-20): the four modes of
``policies.ssl``. ``openssl`` runs for real; docker and the network follow a
strict script; nginx is ``Edge``, a TLS server on localhost that serves the
pair it loaded at its start and at each scripted reload (DM-185)."""

import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from edge_support import (
    DOMAINS,
    NOW,
    Edge,
    Mixed,
    exec_call,
    issued_pair,
    passport,
    product,
    run,
    self_signed_pair,
    stdout,
)
from env_support import box, passport_data

from pridem.events import Code, Json, Secrets, strings
from pridem.interrupt import Interrupt
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, Stream, SubprocessRunner
from pridem.stacks.passport import Limits, off_of
from pridem.steps.base import (
    CheckResult,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
)
from pridem.steps.edge import (
    CERTBOT_IMAGE,
    argv,
    compose_text,
    letsencrypt_dir,
    mode_of,
    write_file,
)
from pridem.steps.passport import Fetched
from pridem.steps.ssl import (
    Ssl,
    SslRenew,
    TlsFiles,
    cert_path,
    file_fingerprint,
    key_path,
)

NAMES = list(DOMAINS.values())


class NginxUp(Step):
    """The ``nginx`` step between ``tls_files`` and ``ssl`` as the TLS steps
    see it: nginx down -- it starts and reads the pair on disk."""

    name = "nginx"
    title = "Start nginx"
    order = 2
    modes = frozenset({"install", "deploy", "reinstall"})
    codes = {"up": "start nginx"}

    def __init__(self, edge: Edge) -> None:
        self.edge = edge

    def check(self, ctx: StepContext) -> CheckResult:
        if self.edge.context is not None:
            return CheckResult(False)
        return CheckResult(True, local_code("up"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.edge.up()

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"up": self.edge.context is not None})


def ladder(
    root: Path,
    fetched: Fetched,
    secrets: Secrets | None = None,
    *,
    edge: Edge,
    clock: datetime | None = NOW,
) -> list[Step]:
    """``clock`` -- the steps' ``now``: ``NOW`` of the tests, or ``None`` for
    the real clock -- for a test whose certificate is made by ``openssl
    -days`` to end a number of days from today. ``edge`` -- nginx: started
    between the two steps when it is down."""
    made = product()
    return [
        TlsFiles(made, fetched=fetched, root=root, now=clock, port=edge.port),
        NginxUp(edge),
        Ssl(
            made,
            fetched=fetched,
            secrets=secrets or Secrets(()),
            root=root,
            now=clock,
            port=edge.port,
        ),
    ]


# --- probes ---------------------------------------------------------------------


def test_probe_DM_17_defer_gives_exit_2_with_incomplete_ssl(tmp_path: Path) -> None:
    root, fetched = passport(tmp_path, ssl="defer")
    with Edge(root) as edge, Mixed() as runner:  # openssl only: no certbot
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.INCOMPLETE
    [entry] = outcome.incomplete
    assert (entry.what, entry.reason) == ("ssl", Code("ssl:deferred"))
    assert outcome.steps[2].verify["self_signed"] is True
    assert mode_of(key_path(root)) == oct(0o600)
    # the pair: self-signed is the same certificate and exit 0
    root, fetched = passport(tmp_path / "s", ssl="self-signed")
    with Edge(root) as edge, Mixed() as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK and outcome.incomplete == ()


def test_the_certificate_is_0644_and_its_key_0600(tmp_path: Path) -> None:
    """DM-54: ``write_file`` of edge writes the mode each file is given -- the
    certificate world-readable, its key private -- not one mode for both."""
    cert, key = self_signed_pair(tmp_path, [*NAMES])
    root, fetched = passport(tmp_path, ssl="provided", tls=(cert, key))
    with Edge(root) as edge, Mixed() as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert (mode_of(cert_path(root)), mode_of(key_path(root))) == (
        oct(0o644),
        oct(0o600),
    )


def test_probe_DM_17_provided_cert_installed_without_certbot_call(
    tmp_path: Path,
) -> None:
    cert, key = self_signed_pair(tmp_path, ["*.preview.example.org", *NAMES])
    root, fetched = passport(tmp_path, role="preview", ssl="provided", tls=(cert, key))
    runner = Mixed()
    with Edge(root) as edge, runner:  # no docker at all: certbot is never called
        outcome, sink = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).read_text() == cert and key_path(root).read_text() == key
    assert mode_of(key_path(root)) == oct(0o600)
    assert not [a for a in runner.argvs if a[0] != "openssl"]
    body = "".join(line for line in key.splitlines() if "-----" not in line)
    pieces = {body[i : i + 16] for i in range(len(body) - 15)}
    words = [word for a in runner.argvs for word in a]
    printed = "\n".join(e.line for e in sink.lines())
    assert not [w for w in words if any(piece in w for piece in pieces)]
    assert not [piece for piece in pieces if piece in printed]
    # the pair: letsencrypt does call certbot (pinned, DNS green)
    root, fetched = passport(tmp_path / "le", ssl="letsencrypt")
    issued_cert, issued_key = issued_pair(tmp_path, NAMES)
    live = letsencrypt_dir(root) / "live" / "pridem"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text(issued_cert)
    (live / "privkey.pem").write_text(issued_key)
    calls = [*_dns_green(), *_issue(root)]
    with Edge(root) as edge, Mixed(*calls, edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert any("certonly" in a for a in runner.argvs)
    assert outcome.steps[2].verify["self_signed"] is False


# --- letsencrypt ----------------------------------------------------------------


def _dns_green(ip: str = "203.0.113.7") -> list[FakeCall]:
    calls = [
        FakeCall(("curl", "-fsS", "--max-time", "10", url), lines=stdout(ip))
        for url in ("https://api.ipify.org", "https://checkip.amazonaws.com")
    ]
    for name in NAMES:
        calls.append(
            FakeCall(("getent", "ahostsv4", name), lines=stdout(f"{ip} STREAM {name}"))
        )
    return calls


def _issue(root: Path) -> list[FakeCall]:
    words = [w for name in NAMES for w in ("-d", name)]
    return [
        FakeCall(
            tuple(
                argv(
                    root,
                    "run",
                    "--rm",
                    "certbot",
                    "certonly",
                    "--webroot",
                    "-w",
                    "/var/www/acme",
                    "--cert-name",
                    "pridem",
                    "--non-interactive",
                    "--agree-tos",
                    "--register-unsafely-without-email",
                    "--keep-until-expiring",
                    "--expand",
                    *words,
                )
            )
        ),
        exec_call(root, "nginx", "-t"),
        exec_call(root, "nginx", "-s", "reload"),
    ]


REFUSED = (
    "Certbot failed to authenticate some domains (authenticator: webroot).",
    "  Domain: api.blank.example.org",
    "  Detail: 198.51.100.1: Invalid response from /.well-known/acme-challenge/x",
)
"""What certbot says when it issues nothing: words to carry whole."""


def _certbot(root: Path, code: int = 0, said: tuple[str, ...] = ()) -> FakeCall:
    [call, *_] = _issue(root)
    lines = tuple((Stream.STDERR, line) for line in said)
    return FakeCall(call.argv, code=code, lines=lines)


def _elsewhere() -> list[FakeCall]:
    calls = _dns_green()
    calls[-1] = FakeCall(
        ("getent", "ahostsv4", NAMES[-1]), lines=stdout("198.51.100.1 x")
    )
    return calls


def test_letsencrypt_with_dns_elsewhere_is_red_before_certbot(tmp_path: Path) -> None:
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    calls = _dns_green()
    calls[-1] = FakeCall(
        ("getent", "ahostsv4", NAMES[-1]), lines=stdout("198.51.100.1 x")
    )
    with Edge(root) as edge, Mixed(*calls) as runner:  # certbot is not scripted
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.steps[2].reason == Code(
        "ssl:dns-not-ready", {"domains": [NAMES[-1]]}
    )


CHECK_DNS_OFF = Code("ssl:check-off", {"check": "dns"})
"""The warning of ``ssl`` whose check ``dns`` the passport turns off: it saw
nothing -- DNS is not looked at."""


def test_probe_DM_309_dns_off_runs_certbot_its_refusal_a_warning(
    tmp_path: Path,
) -> None:
    """FIX2 DM-309 (the owner's word 16.12: Cloudflare's proxy is on every
    domain, always; the admin is the master): ``policies.checks.dns: off`` --
    ``ssl`` asks no echo service and resolves no domain (the strict scenario
    holds none), certbot runs; it issues nothing -- the step is not red: the
    self-signed pair ``tls_files`` placed stays, it names every domain, nginx
    serves it, and the warning ``ssl:certbot-refused`` carries certbot's
    words whole, beside the line that ``dns`` is off. The pair: certbot
    issues -- as before, the CA's pair placed, the line of ``dns`` alone. The
    check on -- ``test_letsencrypt_with_dns_elsewhere_is_red_before_certbot``
    above."""
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    dns = frozenset({"dns"})
    with Edge(root) as edge, Mixed(_certbot(root, 1, REFUSED), edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner, off=dns)
    assert outcome.code is ExitCode.OK, outcome.steps
    ssl = outcome.steps[2]
    assert (ssl.name, ssl.status) == ("ssl", "ok")
    fact = ssl.verify
    assert fact is not None
    assert fact["precheck"] == "off" and "dns" not in fact
    assert fact["self_signed"] is True
    assert fact["domains"] == sorted(NAMES)  # it names every domain
    assert fact["served"] == file_fingerprint(root)  # nginx serves it
    refused, off = outcome.warnings
    assert refused.reason == Code(
        "ssl:certbot-refused",
        {
            "domains": list[Json](NAMES),
            "said": "\n".join([*REFUSED, "certbot exited 1"]),
        },
    )
    assert off.reason == CHECK_DNS_OFF
    # the pair: certbot issues -- the CA's pair, no word but the switch's
    root, fetched = passport(tmp_path / "issued", ssl="letsencrypt")
    issued_cert, issued_key = issued_pair(tmp_path, NAMES)
    live = letsencrypt_dir(root) / "live" / "pridem"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text(issued_cert)
    (live / "privkey.pem").write_text(issued_key)
    with Edge(root) as edge, Mixed(*_issue(root), edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner, off=dns)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[2].verify["self_signed"] is False
    assert [w.reason for w in outcome.warnings] == [CHECK_DNS_OFF]


def test_probe_DM_309_dns_on_with_its_key_is_as_before(tmp_path: Path) -> None:
    """FIX2 DM-309: ``policies.checks.dns: on`` is the check as it is --
    ``dns-not-ready`` before certbot, which is never asked; the passport
    takes the key. The pair: the domains on the box -- certbot runs."""
    data = passport_data(domains=DOMAINS)
    policies = data["policies"]
    assert isinstance(policies, dict)
    policies["ssl"] = "letsencrypt"
    policies["checks"] = {"dns": "on"}
    root, fetched = box(tmp_path, data)  # the passport loads with the key
    assert fetched.passport is not None
    assert fetched.passport.policies.checks == {"dns": "on"}
    off = off_of(fetched.passport)
    assert off == frozenset()
    with Edge(root) as edge, Mixed(*_elsewhere()) as runner:  # no certbot
        outcome, _ = run(ladder(root, fetched, edge=edge), runner, off=off)
    assert outcome.steps[2].reason == Code(
        "ssl:dns-not-ready", {"domains": [NAMES[-1]]}
    )
    assert outcome.warnings == ()
    # the pair: every domain on the box -- certbot is asked
    root, fetched = box(tmp_path / "green", data)
    calls = [*_dns_green(), _certbot(root, 1, REFUSED)]
    with Edge(root) as edge, Mixed(*calls, edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner, off=off)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[2].verify["precheck"] == "ok"


def test_a_ca_pair_is_never_replaced_when_certbot_issues_nothing(
    tmp_path: Path,
) -> None:
    """FIX DM-309 (the owner's word 16.12): the box holds a CA's pair that
    lacks a new name; certbot asked for every name issues nothing -- the CA's
    pair stays, nginx serves it, no self-signed pair over it (in Cloudflare's
    strict mode it would put the whole site down with 526); the warning says
    certbot's words. The pair: a box with no pair at all gets the self-signed
    one (the probe above)."""
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    cert, key = issued_pair(tmp_path, NAMES[:1])  # the new name is not in it
    cert_path(root).parent.mkdir(parents=True, exist_ok=True)
    cert_path(root).parent.chmod(0o700)
    cert_path(root).write_text(cert)
    key_path(root).write_text(key)
    key_path(root).chmod(0o600)
    calls = [*_dns_green(), _certbot(root, 1, REFUSED)]
    with Edge(root) as edge, Mixed(*calls, edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).read_text() == cert  # the CA's pair, as it was
    assert not [a for a in runner.argvs if "req" in a]  # nothing signed over it
    fact = outcome.steps[2].verify
    assert fact is not None
    assert fact["self_signed"] is False and fact["domains"] == NAMES[:1]
    assert fact["served"] == file_fingerprint(root)
    assert [w.reason.code for w in outcome.warnings] == ["ssl:certbot-refused"]


CERTBOT_60 = Limits(certbot=60)
"""The passport's limit of certbot for the probe of a certbot past it."""


def test_a_certbot_past_its_limit_is_a_warning_too(tmp_path: Path) -> None:
    """FIX DM-309: certbot stopped by ``policies.limits.certbot`` issued
    nothing as well -- a warning with what it said and its limit, not a
    stop."""
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    [call, *_] = _issue(root)
    late = FakeCall(call.argv, outcome="timeout", lines=((Stream.STDOUT, "Saving"),))
    with Edge(root) as edge, Mixed(*_dns_green(), late, edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner, limits=CERTBOT_60)
    assert outcome.code is ExitCode.OK, outcome.steps
    [warned] = outcome.warnings
    assert warned.reason.code == "ssl:certbot-refused"
    assert warned.reason.params["said"] == "Saving\ncertbot did not end within 60 s"


# --- files ----------------------------------------------------------------------


def test_a_key_that_is_not_0600_is_refused_not_remoded(tmp_path: Path) -> None:
    root, fetched = passport(tmp_path)
    edge = Edge(root)
    with edge, Mixed() as runner:
        run(ladder(root, fetched, edge=edge), runner)
        key_path(root).chmod(0o644)
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.steps[0].reason is not None
    assert outcome.steps[0].reason.code == "tls_files:key-mode"
    assert mode_of(key_path(root)) == oct(0o644)


def test_a_fresh_self_signed_pair_is_kept_an_expiring_one_is_made_again(
    tmp_path: Path,
) -> None:
    """Changed by the FIX of DM-126 (by the dispatcher's word): the steps
    judge by the real clock here. The pair that is due is made by ``openssl
    -days 10`` -- ten days from today -- and was judged by the fixed ``NOW``
    of the tests (2026-11-01): from 21.11.2026 on it ended more than
    ``RENEW_BEFORE`` after ``NOW``, the machine rightly kept it, and the test
    was red for good. A certificate made by the real clock is judged by the
    real clock."""
    root, fetched = passport(tmp_path)
    edge = Edge(root)
    with edge:
        with Mixed() as runner:
            run(ladder(root, fetched, edge=edge, clock=None), runner)
        first = cert_path(root).read_text()
        runner = Mixed()
        with runner:
            run(ladder(root, fetched, edge=edge, clock=None), runner)
        assert cert_path(root).read_text() == first
        assert not [a for a in runner.argvs if "req" in a]
        cert, key = self_signed_pair(tmp_path, NAMES, days=10)
        cert_path(root).write_text(cert)
        key_path(root).write_text(key)
        reload = [
            exec_call(root, "nginx", "-t"),
            exec_call(root, "nginx", "-s", "reload"),
        ]
        with Mixed(*reload, edge=edge) as runner:  # nginx runs: reloaded (DM-185)
            outcome, _ = run(ladder(root, fetched, edge=edge, clock=None), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).read_text() not in (first, cert)


def test_status_reports_expiry_and_key_mode(tmp_path: Path) -> None:
    root, fetched = passport(tmp_path)
    with Edge(root) as edge, Mixed() as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    fact = outcome.steps[2].verify
    assert fact["mode"] == "self-signed"
    assert str(fact["cert_expires"]).endswith("Z")
    assert fact["domains"] == sorted(NAMES)


# --- DM-49: certbot pinned by digest -------------------------------------------

READ_BY_TIER_3 = "bc93cb710b413e6b456d622f9b0133b3e109c0a78c2ed9976af43d209b0a1805"
"""The digest tier 3 printed on ``main@c5931be`` (DM-50): the only source."""


def test_probe_DM_49_certbot_image_is_pinned_by_digest(tmp_path: Path) -> None:
    assert re.fullmatch(
        r"certbot/certbot:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}", CERTBOT_IMAGE
    )
    assert CERTBOT_IMAGE.endswith(f"@sha256:{READ_BY_TIER_3}")
    # the edge's compose runs certbot from that image, nothing else
    document = json.loads(compose_text(tmp_path))
    assert document["services"]["certbot"]["image"] == CERTBOT_IMAGE
    # the pair: letsencrypt with DNS on the box calls certbot -- no stand-in image
    root, fetched = passport(tmp_path / "le", ssl="letsencrypt")
    issued_cert, issued_key = issued_pair(tmp_path, NAMES)
    live = letsencrypt_dir(root) / "live" / "pridem"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text(issued_cert)
    (live / "privkey.pem").write_text(issued_key)
    with Edge(root) as edge, Mixed(*_dns_green(), *_issue(root), edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert any("certonly" in argv for argv in runner.argvs)


# --- DM-20: ssl renew, the plan of the verb and of its timer -------------------


def _placed(root: Path, cert: str, key: str) -> None:
    cert_path(root).parent.mkdir(parents=True, exist_ok=True)
    cert_path(root).write_text(cert)
    key_path(root).write_text(key)
    key_path(root).chmod(0o600)


def test_ssl_renew_in_letsencrypt_runs_certbot_copies_and_reloads(
    tmp_path: Path,
) -> None:
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    issued_cert, issued_key = issued_pair(tmp_path, NAMES)
    _placed(root, *self_signed_pair(tmp_path, NAMES))
    live = letsencrypt_dir(root) / "live" / "pridem"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text(issued_cert)
    (live / "privkey.pem").write_text(issued_key)
    renew = argv(root, "run", "--rm", "certbot", "renew", "--webroot", "-w",
                  "/var/www/acme")  # fmt: skip
    edge = Edge(root)
    edge.up()  # nginx serves the placed pair
    with (
        edge,
        Mixed(
            FakeCall(tuple(renew)),
            exec_call(root, "nginx", "-t"),
            exec_call(root, "nginx", "-s", "reload"),
            edge=edge,
        ) as runner,
    ):
        outcome, _ = run([_renew(root, fetched, edge=edge)], runner, mode="renew")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).read_text() == issued_cert
    verify = outcome.steps[0].verify
    assert (verify["mode"], verify["self_signed"], verify["key_mode"]) == (
        "letsencrypt",
        False,
        oct(0o600),
    )


def test_ssl_renew_outside_letsencrypt_never_calls_certbot(tmp_path: Path) -> None:
    for mode in ("self-signed", "defer"):
        root, fetched = passport(tmp_path / mode, ssl=mode)
        cert, key = self_signed_pair(tmp_path, NAMES)
        _placed(root, cert, key)
        edge = Edge(root)
        edge.up()
        with edge, Mixed() as runner:  # openssl only: no docker, no certbot
            outcome, _ = run([_renew(root, fetched, edge=edge)], runner, mode="renew")
        assert outcome.code is ExitCode.OK, outcome.steps
        assert not [a for a in runner.argvs if a[0] != "openssl"]
        verify = outcome.steps[0].verify
        assert (verify["mode"], verify["self_signed"]) == (mode, True)
        assert cert_path(root).read_text() == cert  # nothing replaced


def test_ssl_renew_without_a_passport_refuses(tmp_path: Path) -> None:
    with Mixed() as runner:
        outcome, _ = run(
            [SslRenew(fetched=Fetched(), secrets=Secrets(()), root=tmp_path)],
            runner,
            mode="renew",
        )
    assert outcome.steps[0].reason == Code("ssl_renew:no-passport")


# --- DM-53: a fresh certificate asks nothing outside the box -------------------


def test_a_fresh_certificate_asks_no_echo_service_and_no_dns(tmp_path: Path) -> None:
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    _placed(root, *issued_pair(tmp_path, NAMES))
    edge = Edge(root)
    edge.up()
    step = Ssl(
        product(),
        fetched=fetched,
        secrets=Secrets(()),
        root=root,
        now=NOW,
        port=edge.port,
    )
    with edge, Mixed() as runner:  # openssl only: no curl, no getent, no docker
        outcome, _ = run([step], runner, mode="deploy")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert {argv[0] for argv in runner.argvs} == {"openssl"}
    # the pair: a self-signed one under letsencrypt asks the echo services first
    root, fetched = passport(tmp_path / "self", ssl="letsencrypt")
    _placed(root, *self_signed_pair(tmp_path, NAMES))
    step = Ssl(product(), fetched=fetched, secrets=Secrets(()), root=root, now=NOW)
    runner = Mixed()  # nothing scripted: the first outside call is refused
    outcome, _ = run([step], runner, mode="deploy")
    assert outcome.code is ExitCode.FAILED
    outside = [argv for argv in runner.argvs if argv[0] != "openssl"]
    assert outside and outside[0][0] == "curl"


# --- DM-80: the end of the certificate, a torn pair, renew without an issue ----


def _renew(
    root: Path, fetched: Fetched, now: datetime | None = None, *, edge: Edge
) -> SslRenew:
    return SslRenew(
        fetched=fetched, secrets=Secrets(()), root=root, now=now, port=edge.port
    )


def _ends(root: Path) -> datetime:
    found: list[str] = []
    SubprocessRunner().run(
        ["openssl", "x509", "-in", str(cert_path(root)), "-noout", "-enddate"],
        timeout=30,
        on_line=lambda stream, line, cut: found.append(line),
    )
    text = found[0].partition("=")[2]
    return datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=UTC
    )


def test_probe_DM_80_expired_certificate_is_red_on_renew(tmp_path: Path) -> None:
    """``ssl renew`` judges the end of what nginx serves, in a mode where it
    cannot renew it (``provided``): past its end -- red by ``expired``; the
    pair: the same certificate before its end is green."""
    cert, key = self_signed_pair(tmp_path, NAMES)
    root, fetched = passport(tmp_path, ssl="provided", tls=(cert, key))
    _placed(root, cert, key)
    ends = _ends(root)
    edge = Edge(root)
    edge.up()
    with edge, Mixed() as runner:  # openssl only: provided renews nothing
        late = _renew(root, fetched, ends + timedelta(seconds=1), edge=edge)
        outcome, _ = run([late], runner, mode="renew")
        assert outcome.steps[0].reason == Code(
            "ssl_renew:expired", {"cert_expires": ends.strftime("%Y-%m-%dT%H:%M:%SZ")}
        )
        outcome, _ = run([_renew(root, fetched, NOW, edge=edge)], runner, mode="renew")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert outcome.steps[0].verify["renew_due"] is False


def test_a_week_left_is_red_and_a_month_is_a_fact(tmp_path: Path) -> None:
    """Under 7 days -- ``expiring``; under 30 -- ``renew_due``; the bounds."""
    cert, key = self_signed_pair(tmp_path, NAMES)
    root, fetched = passport(tmp_path, ssl="provided", tls=(cert, key))
    _placed(root, cert, key)
    ends = _ends(root)
    edge = Edge(root)
    edge.up()
    cases = {
        timedelta(days=7) - timedelta(seconds=1): "expiring",
        timedelta(days=7): True,
        timedelta(days=30) - timedelta(seconds=1): True,
        timedelta(days=30): False,
        timedelta(seconds=1): "expiring",
        timedelta(0): "expired",
    }
    for left, judged in cases.items():
        with Mixed() as runner:
            renewal = _renew(root, fetched, ends - left, edge=edge)
            outcome, _ = run([renewal], runner, mode="renew")
        step = outcome.steps[0]
        if isinstance(judged, str):
            assert step.reason is not None and step.reason.code == (
                f"ssl_renew:{judged}"
            ), (left, step)
        else:
            assert step.verify["renew_due"] is judged, (left, step)
    edge.close()


def test_renew_signs_a_self_signed_pair_again_when_it_is_due(tmp_path: Path) -> None:
    """A box without deploys keeps its self-signed certificate fresh: due for
    renewal -- signed again over the names it has, nginx reloaded."""
    for mode in ("self-signed", "defer"):
        root, fetched = passport(tmp_path / mode, ssl=mode)
        cert, key = self_signed_pair(tmp_path, NAMES, days=20)
        _placed(root, cert, key)
        edge = Edge(root)
        edge.up()
        with (
            edge,
            Mixed(
                exec_call(root, "nginx", "-t"),
                exec_call(root, "nginx", "-s", "reload"),
                edge=edge,
            ) as runner,
        ):
            outcome, _ = run([_renew(root, fetched, edge=edge)], runner, mode="renew")
        assert outcome.code is ExitCode.OK, outcome.steps
        assert cert_path(root).read_text() != cert
        verify = outcome.steps[0].verify
        assert sorted(strings(verify["domains"])) == sorted(NAMES)
        assert verify["renew_due"] is False


def test_renew_before_the_issue_calls_no_certbot_and_is_incomplete(
    tmp_path: Path,
) -> None:
    """``letsencrypt`` before certbot issued (``dns-not-ready``): nothing to
    renew -- no certbot, no ``FileNotFoundError``; the placeholder is read
    back and the result says the certificate is not issued yet."""
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    _placed(root, *self_signed_pair(tmp_path, NAMES))
    edge = Edge(root)
    edge.up()
    with edge, Mixed() as runner:  # openssl only
        outcome, _ = run([_renew(root, fetched, edge=edge)], runner, mode="renew")
    assert outcome.code is ExitCode.INCOMPLETE, outcome.steps
    [entry] = outcome.incomplete
    assert (entry.what, entry.reason) == ("ssl_renew", Code("ssl_renew:not-issued"))
    assert not [a for a in runner.argvs if a[0] != "openssl"]


def test_renew_with_nothing_new_copies_nothing_and_reloads_nothing(
    tmp_path: Path,
) -> None:
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    issued_cert, issued_key = issued_pair(tmp_path, NAMES)
    _placed(root, issued_cert, issued_key)
    live = letsencrypt_dir(root) / "live" / "pridem"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text(issued_cert)
    (live / "privkey.pem").write_text(issued_key)
    before = cert_path(root).stat().st_mtime_ns
    renew = argv(root, "run", "--rm", "certbot", "renew", "--webroot", "-w",
                  "/var/www/acme")  # fmt: skip
    edge = Edge(root)
    edge.up()
    with edge, Mixed(FakeCall(tuple(renew))) as runner:  # no nginx -t, no reload
        outcome, _ = run([_renew(root, fetched, edge=edge)], runner, mode="renew")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).stat().st_mtime_ns == before


def test_a_torn_pair_is_placed_again_and_never_green(tmp_path: Path) -> None:
    """A crash between the two renames leaves a certificate of another key:
    ``check`` places the pair again; ``verify`` refuses a pair still torn."""
    root, fetched = passport(tmp_path, ssl="self-signed")
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
    cert, _ = self_signed_pair(tmp_path / "a", NAMES)
    _, other_key = self_signed_pair(tmp_path / "b", NAMES)
    _placed(root, cert, other_key)
    edge = Edge(root)
    with edge, Mixed() as runner:  # a torn pair: nginx does not start on it
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).read_text() != cert  # signed again, a whole pair
    # verify of every step that places the pair refuses a torn one
    _placed(root, cert, other_key)
    made = product()
    for step in (
        TlsFiles(made, fetched=fetched, root=root, now=NOW),
        Ssl(made, fetched=fetched, secrets=Secrets(()), root=root, now=NOW),
        _renew(root, fetched, NOW, edge=edge),
    ):
        with Mixed() as runner:
            ctx = StepContext(
                runner, "install", "test", "x", lambda *_: None, Interrupt()
            )
            try:
                step.verify(ctx, CheckResult(False))
            except StepFailed as failed:
                assert failed.args == ("pair-mismatch",), step.name
            else:
                raise AssertionError(f"{step.name}: a torn pair passed verify")


def test_the_key_is_renamed_before_the_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The order of the pair's two renames: the key, then the certificate."""
    renamed: list[str] = []
    real = os.replace

    def spy(src: object, dst: object) -> None:
        renamed.append(Path(str(dst)).name)
        real(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", spy)
    cert, key = self_signed_pair(tmp_path, NAMES)
    root, fetched = passport(tmp_path, ssl="provided", tls=(cert, key))
    with Edge(root) as edge, Mixed() as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert [n for n in renamed if n.endswith(".pem")] == [
        "privkey.pem",
        "fullchain.pem",
    ]


def test_renew_signs_a_torn_pair_again_even_when_fresh(tmp_path: Path) -> None:
    """The renewal timer repairs what a crash between the two renames left: a
    fresh certificate of another key is signed again as a whole pair."""
    root, fetched = passport(tmp_path, ssl="self-signed")
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
    cert, _ = self_signed_pair(tmp_path / "a", NAMES)
    _, other_key = self_signed_pair(tmp_path / "b", NAMES)
    _placed(root, cert, other_key)
    edge = Edge(root)
    with (
        edge,
        Mixed(
            exec_call(root, "nginx", "-t"),
            exec_call(root, "nginx", "-s", "reload"),
            edge=edge,
        ) as runner,
    ):
        outcome, _ = run([_renew(root, fetched, edge=edge)], runner, mode="renew")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert cert_path(root).read_text() != cert


def test_a_certs_directory_found_wider_is_made_0700(tmp_path: Path) -> None:
    """DM-80: ``mkdir`` with ``exist_ok`` left an existing directory's mode;
    the pair's directory is 0700 whatever it was found as -- for a signed pair
    and for a pair written from the passport alike."""
    root, fetched = passport(tmp_path / "s", ssl="self-signed")
    cert_path(root).parent.mkdir(parents=True)
    cert_path(root).parent.chmod(0o755)
    with Edge(root) as edge, Mixed() as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert mode_of(cert_path(root).parent) == oct(0o700)
    cert, key = self_signed_pair(tmp_path, NAMES)
    root, fetched = passport(tmp_path / "p", ssl="provided", tls=(cert, key))
    cert_path(root).parent.mkdir(parents=True)
    cert_path(root).parent.chmod(0o755)
    with Edge(root) as edge, Mixed() as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert mode_of(cert_path(root).parent) == oct(0o700)


def test_every_file_of_the_edge_goes_into_a_0700_directory(tmp_path: Path) -> None:
    """DM-80: ``write_file`` of the edge (nginx configuration, compose, proxy)
    makes its directory 0700 even when it was found wider."""
    directory = tmp_path / "opt" / "pridem" / "edge" / "nginx"
    directory.mkdir(parents=True)
    directory.chmod(0o755)
    write_file(directory / "live.conf", b"server {}\n", 0o600)
    assert mode_of(directory) == oct(0o700)


def test_install_judges_the_end_in_tls_files_and_in_ssl(tmp_path: Path) -> None:
    """DM-80: one ``expiry`` for the steps: ``ssl`` refuses a certificate with
    under a week left, as ``ssl renew`` does.

    Changed by DM-185 (REVIEW-0006 B8): ``tls_files`` refused it too, and a red
    ``tls_files`` stops the deploy before anything can renew it. A
    ``provided`` certificate in its last week is left undone there -- the
    passport renews it -- ``tls_files:expiring`` in ``incomplete``, not red."""
    cert, key = self_signed_pair(tmp_path, NAMES)
    root, fetched = passport(tmp_path, ssl="provided", tls=(cert, key))
    _placed(root, cert, key)
    ends = _ends(root)
    made = product()
    soon = ends - timedelta(days=1)
    with Edge(root) as edge, Mixed() as runner:
        edge.up()
        ctx = StepContext(runner, "install", "test", "x", lambda *_: None, Interrupt())
        files = TlsFiles(made, fetched=fetched, root=root, now=soon, port=edge.port)
        verified = files.verify(ctx, CheckResult(False))
        issue = Ssl(
            made,
            fetched=fetched,
            secrets=Secrets(()),
            root=root,
            now=soon,
            port=edge.port,
        )
        with pytest.raises(StepFailed) as failed:
            issue.verify(ctx, CheckResult(False))
    assert failed.value.reason.code == "expiring"
    assert verified.incomplete == Code(
        "expiring",
        {"cert_expires": ends.strftime("%Y-%m-%dT%H:%M:%SZ"), "days_left": 1},
    )


# --- DM-80 FIX: the number of days left is checked, not only the bounds -------


def test_days_left_is_the_whole_days_to_the_end(tmp_path: Path) -> None:
    """The fact ``days_left`` of a green ``tls_files``, ``ssl`` and ``ssl renew``
    and the parameter ``days_left`` of ``expiring`` are the whole days to the
    end on known clocks -- a fact is checked by its number (par0 10).

    Changed by DM-185 (B8): under a week, ``tls_files`` of a ``provided``
    certificate leaves ``expiring`` undone with the same parameters instead
    of raising it; ``ssl`` and ``ssl renew`` raise it as before."""
    cert, key = self_signed_pair(tmp_path, NAMES)
    root, fetched = passport(tmp_path, ssl="provided", tls=(cert, key))
    _placed(root, cert, key)
    ends = _ends(root)
    made = product()
    edge = Edge(root)
    edge.up()

    def steps(now: datetime) -> list[Step]:
        return [
            TlsFiles(made, fetched=fetched, root=root, now=now, port=edge.port),
            Ssl(
                made,
                fetched=fetched,
                secrets=Secrets(()),
                root=root,
                now=now,
                port=edge.port,
            ),
            _renew(root, fetched, now, edge=edge),
        ]

    with edge:
        for left, days in (
            (timedelta(days=20, hours=1), 20),
            (timedelta(days=12, hours=23), 12),
            (timedelta(days=7), 7),
        ):
            for step in steps(ends - left):
                with Mixed() as runner:
                    ctx = StepContext(
                        runner, "install", "test", "x", lambda *_: None, Interrupt()
                    )
                    verified = step.verify(ctx, CheckResult(False))
                assert verified.fact["days_left"] == days, (step.name, left)
        for left, days in (
            (timedelta(days=6, hours=23), 6),
            (timedelta(days=1, hours=1), 1),
            (timedelta(hours=5), 0),
        ):
            params: dict[str, Json] = {
                "cert_expires": ends.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "days_left": days,
            }
            for step in steps(ends - left):
                with Mixed() as runner:
                    ctx = StepContext(
                        runner, "install", "test", "x", lambda *_: None, Interrupt()
                    )
                    if step.name == "tls_files":
                        undone = step.verify(ctx, CheckResult(False)).incomplete
                        assert undone == Code("expiring", params), (step.name, left)
                        continue
                    with pytest.raises(StepFailed) as failed:
                        step.verify(ctx, CheckResult(False))
                assert failed.value.reason.code == "expiring", step.name
                assert failed.value.reason.params == params, (step.name, left)


def test_letsencrypt_with_no_public_ip_known_issues_without_the_precheck(
    tmp_path: Path,
) -> None:
    """DM-92 (R2-E10, the gate): no echo service answers -- the DNS precheck
    is skipped, certbot is asked all the same (Let's Encrypt checks the domain
    itself), the fact says ``precheck: skipped``. The pair: an answer -- the
    precheck runs, ``precheck: ok``."""
    for answered, said in ((False, "skipped"), (True, "ok")):
        root, fetched = passport(tmp_path / said, ssl="letsencrypt")
        issued_cert, issued_key = issued_pair(tmp_path, NAMES)
        live = letsencrypt_dir(root) / "live" / "pridem"
        live.mkdir(parents=True)
        (live / "fullchain.pem").write_text(issued_cert)
        (live / "privkey.pem").write_text(issued_key)
        calls = _dns_green()
        if not answered:
            for at in (0, 1):  # no host: curl 6
                calls[at] = FakeCall(calls[at].argv, code=6)
        with Edge(root) as edge, Mixed(*calls, *_issue(root), edge=edge) as runner:
            outcome, _ = run(ladder(root, fetched, edge=edge), runner)
        assert outcome.code is ExitCode.OK, outcome.steps
        assert any("certonly" in a for a in runner.argvs)
        assert outcome.steps[2].verify["precheck"] == said
