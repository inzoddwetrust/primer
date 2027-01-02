"""DM-435: behind Cloudflare a product gets the person's address, and nobody
else's word on it is taken.

Tier 1 holds the config nginx is given, the list it is given from, and the
check ``dns``; commands and lines are literal (``par0`` 14.2). That nginx does
with that config what rows 1-3 ask is proven in tier 3, by real connections.
"""

from pathlib import Path

import pytest
from edge_support import (
    DOMAINS,
    Edge,
    Mixed,
    container_calls,
    exec_call,
    issued_pair,
    passport,
    product,
    ps_call,
    run,
    stdout,
)
from env_support import context
from services_support import deferred, planned
from test_probe_DM_325_nothing_new import LEFT, _box, _fetched
from test_steps_nginx import nginx_t
from test_steps_ssl import ladder

from pridem.events import Code, Json, PlanOutcome, Secrets
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner
from pridem.stacks.cloudflare import INITIAL, NotAList, parsed
from pridem.stacks.routes import render
from pridem.steps.base import Step
from pridem.steps.cloudflare import Cloudflare, networks
from pridem.steps.edge import compose_file, compose_text, live_config, write_file
from pridem.steps.nginx import Nginx
from pridem.steps.nothing_new import NothingNew
from pridem.steps.passport import Fetched

FOUR = ("104.16.0.0/13", "173.245.48.0/20")
SIX = ("2400:cb00::/32",)
NODE = "173.245.48.5"
"""An address of Cloudflare's, in ``FOUR``."""
BOX = "203.0.113.7"
NAMES = list(DOMAINS.values())
FILE = "opt/pridem/edge/cloudflare.txt"


def _list(version: int, *lines: str, code: int = 0) -> FakeCall:
    return FakeCall(
        (
            "curl", "-fsSL", "--proto", "=https", "--max-time", "10",
            "--max-filesize", "65536",
            f"https://www.cloudflare.com/ips-v{version}",
        ),
        code=code,
        lines=stdout(*lines),
    )  # fmt: skip


def _lists(four: tuple[str, ...] = FOUR, six: tuple[str, ...] = SIX) -> list[FakeCall]:
    return [_list(4, *four), _list(6, *six)]


def _keep(root: Path, *lines: str) -> Path:
    path = root / FILE
    write_file(path, "".join(f"{line}\n" for line in lines).encode(), 0o644)
    return path


def _nginx(root: Path, fetched: Fetched) -> Nginx:
    return Nginx(product(), fetched=fetched, secrets=Secrets(()), root=root)


def _config(root: Path) -> list[str]:
    return live_config(root).read_text(encoding="utf-8").splitlines()


def _why(outcome: PlanOutcome) -> list[Json]:
    """The words of ``list-not-taken`` of the run, one for each time said."""
    said = [w.reason for w in outcome.warnings if w.reason is not None]
    assert {code.code for code in said} <= {"cloudflare:list-not-taken"}
    return [code.params["why"] for code in said]


# --- rows 1-3: what nginx is told -------------------------------------------------


def test_probe_DM_435_the_product_gets_the_person_behind_cloudflare(
    tmp_path: Path,
) -> None:
    """The config opens with every network of the box's list, IPv4 and IPv6,
    and the one header the address is read from -- before the first server, so
    for 443 and 80 both; the preview box too. The product still gets
    ``$remote_addr``, the address ``realip`` puts there. The networks are the
    box's file's; with no file, the machine's own."""
    for role, secret in (("test", None), ("preview", "k" * 43)):
        _, fetched = passport(tmp_path / role, role=role)
        assert fetched.passport is not None
        text = render(product(), fetched.passport, secret, None, (*FOUR, *SIX))
        head = text.split("server {")[0].splitlines()
        assert head[1:] == [
            "set_real_ip_from 104.16.0.0/13;",
            "set_real_ip_from 173.245.48.0/20;",
            "set_real_ip_from 2400:cb00::/32;",
            "real_ip_header CF-Connecting-IP;",
        ]
        assert text.count("    proxy_set_header X-Real-IP $remote_addr;") == 2
        assert text.count("    proxy_set_header X-Forwarded-For $remote_addr;") == 2
    root, _ = passport(tmp_path / "box")
    assert networks(root) == INITIAL
    _keep(root, *FOUR, *SIX)
    assert networks(root) == (*FOUR, *SIX)


def test_probe_DM_435_a_forged_header_past_cloudflare_is_not_taken(
    tmp_path: Path,
) -> None:
    """The header is believed from Cloudflare's networks alone: nothing in the
    config trusts anybody else, one header is named, and no list that could
    hold somebody else is a list -- the whole internet, in one network or in
    pieces; docker's own; an address of a test net; a plain address with bits
    of a host; words."""
    _, fetched = passport(tmp_path)
    assert fetched.passport is not None
    lines = render(product(), fetched.passport, None).splitlines()
    trusted = [line for line in lines if "real_ip" in line]
    assert trusted == [
        *(f"set_real_ip_from {network};" for network in INITIAL),
        "real_ip_header CF-Connecting-IP;",
    ]
    for line, why in (
        ("0.0.0.0/0", "line 2 is wider than /12 of IPv4"),
        ("::/0", "line 2 is wider than /28 of IPv6"),
        ("104.0.0.0/11", "line 2 is wider than /12 of IPv4"),
        ("2a06::/27", "line 2 is wider than /28 of IPv6"),
        ("172.16.0.0/12", "line 2 is not a public network"),
        ("192.160.0.0/12", "line 2 is not a public network"),
        ("203.0.113.0/24", "line 2 is not a public network"),
        ("fd00::/32", "line 2 is not a public network"),
        ("104.16.0.1/13", "line 2 is not a network"),
        ("0.0.0.0/0; include /etc/passwd", "line 2 is not a network"),
    ):
        with pytest.raises(NotAList) as caught:
            parsed([FOUR[0], line, *SIX])
        assert str(caught.value) == why, line
    pieces = [f"{n}.0.0.0/12" for n in (4, 5, 6, 7)]  # four /12 are a /10
    assert len(parsed([*pieces, *SIX])) == 5
    with pytest.raises(NotAList, match="IPv4 are wider than /10"):
        parsed([*pieces, "8.0.0.0/20", *SIX])
    many = [f"2a{n:02x}::/28" for n in range(4)]  # four /28 are a /26
    assert len(parsed([FOUR[0], *many])) == 5
    with pytest.raises(NotAList, match="IPv6 are wider than /26"):
        parsed([FOUR[0], *many, *SIX])


def test_probe_DM_435_what_the_person_sent_never_reaches_the_product(
    tmp_path: Path,
) -> None:
    """``X-Real-IP`` and ``X-Forwarded-For`` are written over in every proxied
    location, from ``$remote_addr`` alone; the config reads neither: no
    variable of a header the client sent is in it."""
    _, fetched = passport(tmp_path)
    assert fetched.passport is not None
    text = render(product(), fetched.passport, None)
    proxied = text.count("proxy_pass $upstream;")
    assert proxied == 2
    for name in ("X-Real-IP", "X-Forwarded-For"):
        assert text.count(f"proxy_set_header {name} ") == proxied
        assert text.count(f"proxy_set_header {name} $remote_addr;") == proxied
    assert "$http_" not in text and "$proxy_add_x_forwarded_for" not in text


# --- row 4: the list --------------------------------------------------------------


@pytest.mark.parametrize(
    ("calls", "why"),
    [
        (
            [_list(4, code=28)],
            "https://www.cloudflare.com/ips-v4 did not answer: curl exited 28",
        ),
        (
            [_list(4, *FOUR), _list(6, code=22)],
            "https://www.cloudflare.com/ips-v6 did not answer: curl exited 22",
        ),
        ([_list(4)], "no network of IPv4"),
        ([_list(4, *FOUR), _list(6, "", " ")], "no network of IPv6"),
        ([_list(4, "<html>")], "line 1 is not a network"),
        ([_list(4, *FOUR, "0.0.0.0/0")], "line 3 is wider than /12 of IPv4"),
        (
            [_list(4, *FOUR), _list(6, *SIX, "::/0")],
            "line 2 is wider than /28 of IPv6",
        ),
        ([_list(4, *SIX)], "line 1 is not of IPv4"),
    ],
    ids=["silent", "one-of-two", "empty", "blank", "page", "world", "world-6", "other"],
)
def test_probe_DM_435_a_list_not_taken_leaves_the_one_of_the_box(
    tmp_path: Path, calls: list[FakeCall], why: str
) -> None:
    """Not fetched, empty, damaged, wide, one of the two alone: the file is
    byte for byte what it was, the run is green, and says why once. A box with
    no file, or a damaged one, gets the machine's own list, with the same
    word."""
    root, _ = passport(tmp_path)
    path = _keep(root, *FOUR, *SIX)
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    with FakeRunner(*calls) as runner:
        outcome, _ = run([Cloudflare(root=root)], runner, mode="deploy")
    assert outcome.code is ExitCode.OK
    assert _why(outcome) == [why]
    assert outcome.steps[0].verify == {"path": str(path), "networks": 3, "taken": False}
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
    for damaged in (None, b"0.0.0.0/0\n::/0\n", b"\xff\xfe"):
        path.unlink()
        if damaged is not None:
            path.write_bytes(damaged)
        assert networks(root) == INITIAL  # what nginx and dns read meanwhile
        with FakeRunner(*calls) as runner:
            outcome, _ = run([Cloudflare(root=root)], runner, mode="deploy")
        assert outcome.code is ExitCode.OK
        assert _why(outcome) == [why]
        assert path.read_text().splitlines() == list(INITIAL)


def test_a_list_nginx_refuses_is_not_taken_and_holds_nobody(tmp_path: Path) -> None:
    """The dispatcher's condition 2: the list is good by the machine's check
    and ``nginx -t`` is red on it alone. The file stays, the config is
    rendered from it and nothing is reloaded; the next deploy asks again, and
    is as green -- and takes the list once nginx does. The config red beside a
    good list (the product's own fault): the file is the new one, the live
    config the old one; the next deploy, the fault gone, puts the config in
    place over the same file."""
    root, fetched = passport(tmp_path)
    path = _keep(root, FOUR[0], *SIX)
    _standing(root, fetched)
    before = _config(root)
    steps: list[Step] = [Cloudflare(root=root), _nginx(root, fetched)]
    nothing = [
        ps_call(root, True), *container_calls(root),
        ps_call(root, True), exec_call(root, "nginx", "-t"), *container_calls(root),
    ]  # fmt: skip
    for _ in range(2):
        with FakeRunner(*_lists(), nginx_t(root, 1), *nothing) as runner:
            outcome, _ = run(steps, runner, mode="deploy")
        assert outcome.code is ExitCode.OK, outcome.steps
        assert _why(outcome) == ["nginx -t is red on it"]
        assert path.read_text().splitlines() == [FOUR[0], *SIX]
        assert _config(root) == before
    with FakeRunner(*_lists(), nginx_t(root), nginx_t(root, 1)) as runner:
        outcome, _ = run(steps, runner, mode="deploy")
    assert outcome.steps[1].reason == Code(
        "nginx:config-invalid", {"where": "the candidate"}
    )
    assert path.read_text().splitlines() == [*FOUR, *SIX]
    assert _config(root) == before
    with FakeRunner(*_lists(), *_reloaded(root)) as runner:
        outcome, _ = run(steps, runner, mode="deploy")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert _why(outcome) == []
    assert "set_real_ip_from 173.245.48.0/20;" in _config(root)


# --- rows 5 and 6: the check dns --------------------------------------------------


def _dns(*answers: tuple[str, ...], ip: str = BOX) -> list[FakeCall]:
    """The box's public IP asked, then each domain's addresses."""
    asked = [
        FakeCall(
            ("curl", "-fsS", "--max-time", "10", url),
            code=0 if ip else 7,
            lines=stdout(ip) if ip else (),
        )
        for url in ("https://api.ipify.org", "https://checkip.amazonaws.com")
    ]
    return asked + [
        FakeCall(
            ("getent", "ahostsv4", name),
            code=0 if found else 2,
            lines=stdout(*(f"{address} STREAM {name}" for address in found)),
        )
        for name, found in zip(NAMES, answers, strict=True)
    ]


def _issued(root: Path, tmp: Path) -> list[FakeCall]:
    """certbot issues a certificate over every name."""
    cert, key = issued_pair(tmp, NAMES)
    live = root / "opt/pridem/edge/letsencrypt/live/pridem"
    live.mkdir(parents=True)
    (live / "fullchain.pem").write_text(cert)
    (live / "privkey.pem").write_text(key)
    words = [word for name in NAMES for word in ("-d", name)]
    edge = ("docker", "compose", "-p", "pridem-edge", "-f", str(compose_file(root)))
    certbot = (
        *edge, "run", "--rm", "certbot", "certonly", "--webroot",
        "-w", "/var/www/acme", "--cert-name", "pridem", "--non-interactive",
        "--agree-tos", "--register-unsafely-without-email",
        "--keep-until-expiring", "--expand", *words,
    )  # fmt: skip
    return [
        FakeCall(certbot),
        exec_call(root, "nginx", "-t"),
        exec_call(root, "nginx", "-s", "reload"),
    ]


def test_probe_DM_435_a_domain_behind_cloudflare_reaches_certbot(
    tmp_path: Path,
) -> None:
    """The check ``dns`` on, a new domain all of whose addresses are
    Cloudflare's, beside one on the box: certbot runs and issues. The fact
    names who is behind Cloudflare; the table of ``report.dns`` has the form
    it had. The list is the box's file: a network in it alone is enough, and
    with the file gone the machine's own list answers."""
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    _keep(root, "9.9.0.0/16", *SIX)
    behind = ("9.9.9.1", "9.9.9.2")
    calls = [*_dns((BOX,), behind), *_issued(root, tmp_path)]
    with Edge(root) as edge, Mixed(*calls, edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = outcome.steps[2].verify
    assert fact is not None and fact["self_signed"] is False
    assert fact["behind_cloudflare"] == [NAMES[1]]
    assert fact["dns"] == [
        {"domain": NAMES[0], "resolves_to": [BOX], "expected": BOX},
        {"domain": NAMES[1], "resolves_to": list(behind), "expected": BOX},
    ]
    assert fact["precheck"] == "ok"

    root, fetched = passport(tmp_path / "own", ssl="letsencrypt")
    calls = [*_dns((NODE,), (NODE,)), *_issued(root, tmp_path)]
    with Edge(root) as edge, Mixed(*calls, edge=edge) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert (outcome.steps[2].verify or {})["behind_cloudflare"] == NAMES


@pytest.mark.parametrize(
    "found",
    [("198.51.100.1",), (NODE, "198.51.100.1"), (NODE, BOX), ()],
    ids=["elsewhere", "part-elsewhere", "part-the-box", "nowhere"],
)
def test_probe_DM_435_a_domain_elsewhere_is_not_ready(
    tmp_path: Path, found: tuple[str, ...]
) -> None:
    """Neither on the box nor behind Cloudflare, in part or whole, or nowhere
    at all: ``dns-not-ready`` with its name, before certbot -- which is not
    scripted. The neighbour behind Cloudflare is not named."""
    root, fetched = passport(tmp_path, ssl="letsencrypt")
    with Edge(root) as edge, Mixed(*_dns((NODE,), found)) as runner:
        outcome, _ = run(ladder(root, fetched, edge=edge), runner)
    assert outcome.steps[2].reason == Code("ssl:dns-not-ready", {"domains": [NAMES[1]]})


# --- row 7: a standing box --------------------------------------------------------


def _standing(root: Path, fetched: Fetched) -> None:
    """A box whose nginx is as this machine renders it."""
    assert fetched.passport is not None
    write_file(compose_file(root), compose_text(root).encode(), 0o644)
    text = render(product(), fetched.passport, None, None, networks(root))
    write_file(live_config(root), text.encode(), 0o600)


def _reloaded(root: Path) -> list[FakeCall]:
    """``nginx`` with a config to put in place on a container that stands."""
    return [
        nginx_t(root),
        ps_call(root, True), *container_calls(root),
        exec_call(root, "nginx", "-s", "reload"),
        ps_call(root, True), exec_call(root, "nginx", "-t"), *container_calls(root),
    ]  # fmt: skip


def test_probe_DM_435_a_standing_box_takes_it_once(tmp_path: Path) -> None:
    """A box of the machine before: the same commit, the same passport, its
    config with no word of Cloudflare, no file. ``nothing_new`` lets the run
    on -- the machine's version is new -- and the steps of ``edge`` put the
    list and the config in place by a reload. The next deploy changes nothing,
    and ``doctor`` asks nobody outside and has nothing to say."""
    box = _box(tmp_path / "state")
    for version, last in (("0.0.0", False), (LEFT["pridem"], True)):
        had = {**LEFT, "pridem": version}
        state = box.read_state()
        assert state is not None
        with box.lock("setup"):
            box.write_state(state.model_copy(update={"composition": had}))
        same = NothingNew(
            box=box,
            fetched=_fetched(),
            composition=lambda: dict(LEFT),
            packages=lambda: [],
        )
        with FakeRunner() as runner:
            ctx = context(runner)
            assert same.verify(ctx, same.check(ctx)).last is last

    root, fetched = passport(tmp_path)
    _standing(root, fetched)
    before = [line for line in _config(root) if "real_ip" not in line]
    write_file(live_config(root), ("\n".join(before) + "\n").encode(), 0o600)
    steps: list[Step] = [Cloudflare(root=root), _nginx(root, fetched)]
    with FakeRunner(*_lists(), nginx_t(root), *_reloaded(root)) as runner:
        outcome, _ = run(steps, runner, mode="deploy")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert (root / FILE).read_text().splitlines() == [*FOUR, *SIX]
    after = _config(root)
    assert [line for line in after if "real_ip" not in line] == before
    assert after[1:5] == [
        "set_real_ip_from 104.16.0.0/13;",
        "set_real_ip_from 173.245.48.0/20;",
        "set_real_ip_from 2400:cb00::/32;",
        "real_ip_header CF-Connecting-IP;",
    ]

    stood = (root / FILE).stat().st_mtime_ns, live_config(root).stat().st_mtime_ns
    look = [ps_call(root, True), *container_calls(root)]
    verify = [exec_call(root, "nginx", "-t"), *container_calls(root)]
    turned = _lists(four=(FOUR[1], FOUR[0], FOUR[0]))  # another order is no news
    with FakeRunner(*turned, *look, ps_call(root, True), *verify) as runner:
        outcome, _ = run(steps, runner, mode="deploy")
    assert outcome.code is ExitCode.OK, outcome.steps
    assert ((root / FILE).stat().st_mtime_ns, live_config(root).stat().st_mtime_ns) == (
        stood
    )
    with FakeRunner(*look) as runner:  # no list asked for
        outcome, _ = run(steps, runner, mode="doctor")
    assert outcome.doctor_diff == () and outcome.code is ExitCode.OK
    (root / FILE).unlink()
    write_file(live_config(root), b"", 0o600)
    with FakeRunner() as runner:  # the pair: a box without them says both
        outcome, _ = run(steps, runner, mode="doctor")
    assert outcome.doctor_diff is not None
    assert len(outcome.doctor_diff) == 2


def test_the_edge_takes_the_list_before_nginx_and_ssl(tmp_path: Path) -> None:
    """The plan of a deploy: the list first, then who reads it."""
    made, root = planned(tmp_path, "core")
    [edge] = deferred(made, "pridem-edge")
    ordered = sorted(edge.steps, key=lambda step: step.order)
    assert [s.name for s in ordered] == ["cloudflare", "tls_files", "nginx", "ssl"]
    first = ordered[0]
    assert isinstance(first, Cloudflare) and first.root == root
