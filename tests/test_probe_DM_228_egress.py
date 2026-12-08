"""Probe of DM-228, the addition of 08.12, tier 1: the Panel reaches the
backup server -- by its address, on port 22 -- through the machine's proxy,
and nothing else gets that way.

The list of the machine has a row with its port; the proxy opens a host on
the ports of its rows alone (``acl port_<port>`` beside the host's), an
address by ``dst``, a name by ``dstdomain -n``; ``verify`` asks the host on
its port and, on 443 it has no row for, a refusal. The proxy is the fake
``Proxy`` of ``test_steps_egress`` and its strict script.
"""

from pathlib import Path

from compose_support import run
from test_steps_egress import (
    FETCHED,
    LOGGED,
    PROXY,
    Proxy,
    address,
    call,
    image,
    logs,
    problems,
    product,
    ps,
    up,
)

from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner
from pridem.stacks.egress import listed, ports, unlisted
from pridem.steps.egress import (
    CONTAINER_CONFIG,
    SENTINEL,
    SQUID_IMAGE,
    Egress,
    config_text,
)

BACKUP = "5.45.76.50"
PANEL = ["ssh.github.com", BACKUP]


def test_probe_DM_228_the_panel_reaches_the_backup_server_on_its_port_alone(
    tmp_path: Path,
) -> None:
    """``primer-panel`` lists the backup server's address with port 22: its
    ``egress`` with the address passes, the proxy lets ``CONNECT`` through to
    it on 22 and to ``ssh.github.com`` on 443 -- each on its own port, never
    the other's -- and ``verify`` reads the address refused on 443. The pairs:
    another product with the address -- ``egress-unlisted``; a private
    address -- ``S.egress-private``; a name -- not a ``dst``."""
    assert ports("primer-panel")[BACKUP] == frozenset({22})
    assert BACKUP in listed("primer-panel")
    assert unlisted(product(PANEL, "primer-panel")) == []
    for other in ("primer-blank", "velo"):
        assert unlisted(product([BACKUP], other)) == [BACKUP]
    assert problems(egress=["10.0.0.5"]) == [("egress[0]", "S.egress-private")]
    assert problems(egress=["127.0.0.1"]) == [("egress[0]", "S.egress-private")]
    assert problems(egress=[BACKUP]) == []
    lines = config_text(PANEL, ports("primer-panel")).splitlines()
    assert "acl egress dstdomain -n ssh.github.com" in lines
    assert f"acl egress_ip dst {BACKUP}" in lines
    assert f"acl egress_ip_22 dst {BACKUP}" in lines
    assert "acl egress_443 dstdomain -n ssh.github.com" in lines
    # the port of each acl is the row's: 22 is 22, 443 is 443 (the debt of
    # the acceptance of 08.12: "the acl of a port always 443" lived)
    assert "acl port_22 port 22" in lines
    assert "acl port_443 port 443" in lines
    access = [line for line in lines if line.startswith("http_access")]
    assert access == [
        "http_access deny !egress !ip_host",
        "http_access deny ip_host !egress_ip",
        "http_access deny !CONNECT",
        "http_access deny private",
        "http_access allow egress_ip_22 port_22",
        "http_access allow egress_443 port_443",
        "http_access deny all",
    ]
    assert not any(BACKUP in line for line in lines if "dstdomain -n " in line)
    # verify: each host on its port, the address refused on 443
    proxy = Proxy(["ssh.github.com", f"{BACKUP}:22"])
    seen = call(
        "docker",
        "exec",
        PROXY,
        "cat",
        CONTAINER_CONFIG,
        lines=tuple(config_text(PANEL, ports("primer-panel")).splitlines()),
    )
    script = [up(tmp_path), ps(PROXY), *image(), seen, address(), logs(LOGGED)]
    step = Egress(
        product(PANEL, "primer-panel"),
        fetched=FETCHED,
        root=tmp_path,
        answer=proxy,
        clock=lambda: 0.0,
        sleep=lambda _: None,
    )
    with FakeRunner(*script) as runner:
        outcome, _ = run([step], runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert proxy.asked == [SENTINEL, f"{BACKUP}:443", "ssh.github.com", f"{BACKUP}:22"]
    verified = outcome.steps[0].verify
    assert verified["allowed"] == {"ssh.github.com": 200, f"{BACKUP}:22": 200}
    assert verified["refused"] == {SENTINEL: 403, f"{BACKUP}:443": 403}
    assert verified["image"] == SQUID_IMAGE
    # the pair: a proxy that lets the address through on 443 too -- red
    open_proxy = Proxy(["ssh.github.com", f"{BACKUP}:22", f"{BACKUP}:443"])
    step.answer = open_proxy
    script = [ps(PROXY), *image(), seen, ps(PROXY), *image(), seen, address()]
    with FakeRunner(*script) as runner:
        outcome, _ = run([step], runner)
    [record] = outcome.steps
    assert record.reason is not None and record.reason.code == "egress:proxy-open"
    assert record.reason.params == {"host": f"{BACKUP}:443", "status": 200}
