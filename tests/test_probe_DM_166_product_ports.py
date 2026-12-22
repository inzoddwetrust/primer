"""DM-166: a product with ports of its own. A product declares ``host.ports``
in the form of a service's; the machine publishes them, and each compose
service publishing one keeps every network of its own and joins the open
network of the product's project, ``pridem-open``, too -- not internal: its
ports reach the host and it reaches out. Every other service stays shut,
on internal networks alone. A product without ``host.ports`` and a service
are as before.

The repository is the blank of ``test_probe_DM_57_check.py``: its compose
(``BLANK``) with a port published by ``postgres`` -- any service of it does
as the bridge of a product; ``app`` stays without one.
"""

import json
from pathlib import Path

import yaml
from test_probe_DM_57_check import BLANK, RAW, _reason, _steps, check, green_calls, repo

from pridem.events import Json
from pridem.stacks.schema import load_primer_yaml
from pridem.steps.compose import (
    OPEN_NETWORK,
    ComposeStack,
    forbidden,
    host_ports,
    override_text,
)

BRIDGE = "postgres"
"""The service of the blank that publishes the product's port here."""
PORT: dict[str, Json] = {"target": 10000, "published": "10000", "protocol": "udp"}


def _ports(root: Path, ports: list[dict[str, object]] | None) -> None:
    """``host.ports`` of the blank's ``primer.yaml``; ``None`` -- none."""
    path = root / "primer.yaml"
    data = yaml.safe_load(path.read_text())
    if ports is None:
        data["host"].pop("ports", None)
    else:
        data["host"]["ports"] = ports
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def _published(document: dict[str, Json]) -> dict[str, Json]:
    """``document`` with ``BRIDGE`` publishing ``PORT``."""
    changed = json.loads(json.dumps(document))
    changed["services"][BRIDGE]["ports"] = [PORT]
    assert isinstance(changed, dict)
    return changed


def _override(root: Path) -> str:
    """The override of the blank whose ``BRIDGE`` publishes ``PORT`` and has
    a network of its own, ``back``, beside ``default``."""
    stack = load_primer_yaml(root / "primer.yaml")
    compose = ComposeStack(stack, "blank", root, "check", "", root)
    document = json.loads(json.dumps(_published(BLANK)))
    document["services"][BRIDGE]["networks"] = {"default": None, "back": None}
    document["networks"]["back"] = {"name": "blank_back", "ipam": {}}
    return override_text(compose, document, proxy=False, references=RAW)


def test_probe_DM_166_ports_of_a_product_are_published_on_its_open_network(
    tmp_path: Path,
) -> None:
    """The service publishing ``10000/udp`` keeps ``default`` and ``back`` and
    joins ``pridem-open``; ``app`` has no open network; ``pridem-open`` is the
    project's own, labelled, not internal; ``default`` and ``back`` stay
    internal."""
    root = repo(tmp_path)
    _ports(root, [{"proto": "udp", "port": 10000}])
    found = json.loads(_override(root))
    services = found["services"]
    networks = services[BRIDGE]["networks"]
    assert set(networks) == {"default", "back", OPEN_NETWORK}, networks
    shut = [name for name in services if name != BRIDGE]
    assert shut, services
    for name in shut:
        assert OPEN_NETWORK not in services[name].get("networks", {}), name
    top = found["networks"]
    assert top[OPEN_NETWORK] == {"labels": {"pridem.stack": "blank"}}, top
    assert top["default"]["internal"] is True, top
    assert top["back"]["internal"] is True, top


def test_a_product_without_ports_has_no_open_network(tmp_path: Path) -> None:
    """The pair: the same compose, no ``host.ports`` -- no service on
    ``pridem-open``, no such network; the port is a finding of its service."""
    root = repo(tmp_path)
    _ports(root, None)
    assert OPEN_NETWORK not in _override(root)
    stack = load_primer_yaml(root / "primer.yaml")
    compose = ComposeStack(stack, "blank", root, "check", "", root)
    ports = [line for line in forbidden(compose, _published(BLANK)) if "ports=" in line]
    assert ports == [f"{BRIDGE}: ports=10000/udp"]


def test_probe_DM_166_check_of_a_product_with_ports_is_green(tmp_path: Path) -> None:
    """``pridem check`` of a product (``kind: product``) declaring the port it
    publishes: exit 0. The pair: a port declared and published by none --
    ``host.ports: <port>/<proto> not published``, as of a service."""
    root = repo(tmp_path)
    _ports(root, [{"proto": "udp", "port": 10000}])
    raw, document = _published(RAW), _published(BLANK)
    code, verdict, _ = check(root, green_calls(root, raw, document))
    assert code == 0, _steps(verdict)
    _ports(root, [{"proto": "udp", "port": 10000}, {"proto": "tcp", "port": 3478}])
    code, verdict, _ = check(root, green_calls(root, raw, document))
    assert code == 1, _steps(verdict)
    assert _reason(verdict, "blank/compose") == {
        "code": "compose:compose-forbidden",
        "stack": "blank",
        "found": ["host.ports: 3478/tcp not published"],
    }


def test_the_open_network_is_the_machine_s(tmp_path: Path) -> None:
    """A product's compose naming ``pridem-open`` itself is refused: the key
    is the machine's."""
    root = repo(tmp_path)
    stack = load_primer_yaml(root / "primer.yaml")
    compose = ComposeStack(stack, "blank", root, "check", "", root)
    document = json.loads(json.dumps(BLANK))
    document["networks"][OPEN_NETWORK] = {"name": f"blank_{OPEN_NETWORK}", "ipam": {}}
    assert f"networks.{OPEN_NETWORK}: the machine's" in forbidden(compose, document)


def test_host_ports_of_a_product_both_ways(tmp_path: Path) -> None:
    """``host_ports`` reads a product's ``host.ports`` as a service's."""
    root = repo(tmp_path)
    _ports(root, [{"proto": "udp", "port": 10000}])
    stack = load_primer_yaml(root / "primer.yaml")
    assert host_ports(stack, {"blank": _published(BLANK)}) == []
    assert host_ports(stack, {"blank": BLANK}) == [
        "host.ports: 10000/udp not published"
    ]


def test_a_service_with_a_port_and_no_networks_keeps_default(tmp_path: Path) -> None:
    """A service publishing a port with no ``networks`` key of its own -- the
    media bridge of meet: it stays on ``default`` and joins ``pridem-open``
    (the remark of the acceptance of pack 1: the promise to meet is not to
    live on tier 3 alone)."""
    root = repo(tmp_path)
    _ports(root, [{"proto": "udp", "port": 10000}])
    stack = load_primer_yaml(root / "primer.yaml")
    compose = ComposeStack(stack, "blank", root, "check", "", root)
    document = json.loads(json.dumps(_published(BLANK)))
    document["services"][BRIDGE].pop("networks", None)
    found = json.loads(override_text(compose, document, proxy=False, references=RAW))
    assert set(found["services"][BRIDGE]["networks"]) == {"default", OPEN_NETWORK}
    assert found["networks"]["default"]["internal"] is True, found["networks"]
