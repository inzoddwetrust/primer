"""The networks of Cloudflare (DM-435): who may say a person's address.

Every domain of a box is behind Cloudflare's proxy (the owner's word 30.12):
the connection comes from a node of Cloudflare, and the person's address is in
its header ``CF-Connecting-IP``. nginx takes the header from a connection out
of these networks alone (``stacks/routes.py``), and the check ``dns`` takes a
domain that resolves into them (``steps/ssl.py``). Both read one list.

The list is trust: whoever is in it names any address. So one that could hold
more than Cloudflare is not a list (``parsed``): every line a network exactly
written, public, of its own IP version; both versions there; none wider than
``WIDEST`` -- one bit over the widest of today, ``/13`` and ``/29``; all
together no wider than ``WIDEST_ALL``, or the whole internet would pass in
pieces.
"""

from collections.abc import Iterable, Sequence
from ipaddress import (
    IPv4Network,
    IPv6Network,
    collapse_addresses,
    ip_address,
    ip_network,
)

Network = IPv4Network | IPv6Network

HEADER = "CF-Connecting-IP"
INITIAL: tuple[str, ...] = (
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "108.162.192.0/18",
    "131.0.72.0/22",
    "141.101.64.0/18",
    "162.158.0.0/15",
    "172.64.0.0/13",
    "173.245.48.0/20",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "2400:cb00::/32",
    "2405:8100::/32",
    "2405:b500::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)
"""What Cloudflare published on 31.12.2026 (``ips-v4``, ``ips-v6``): the list
of a box that has taken none yet."""

WIDEST = {4: 12, 6: 28}
"""The shortest prefix of one network, by IP version."""
WIDEST_ALL = {4: 10, 6: 26}
"""All the networks of a version hold no more addresses than one of this."""

_PUBLIC_V6 = IPv6Network("2000::/3")
_NOT_PUBLIC: tuple[Network, ...] = tuple(
    ip_network(text)
    for text in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/3",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    )
)
"""What no list may touch, even in part: docker's own networks are there, and
the gateway of one stands for whoever docker's proxy connects for."""


class NotAList(ValueError):
    """What was read is no list of Cloudflare's networks; says why, never
    quotes what was read."""


def _network(line: str, number: int) -> Network:
    try:
        return ip_network(line)
    except ValueError:
        raise NotAList(f"line {number} is not a network") from None


def _public(network: Network) -> bool:
    if isinstance(network, IPv6Network) and not network.subnet_of(_PUBLIC_V6):
        return False
    return not any(
        network.version == other.version and network.overlaps(other)
        for other in _NOT_PUBLIC
    )


def _size(networks: Iterable[Network], version: int) -> int:
    if version == 4:
        four = [n for n in networks if isinstance(n, IPv4Network)]
        return sum(n.num_addresses for n in collapse_addresses(four))
    six = [n for n in networks if isinstance(n, IPv6Network)]
    return sum(n.num_addresses for n in collapse_addresses(six))


def parsed(lines: Sequence[str], version: int | None = None) -> tuple[str, ...]:
    """The networks of ``lines``, one a line, in one order whatever the order
    there. ``version`` -- the list of one IP version, every line of it;
    ``None`` -- the whole list, both versions there. ``NotAList`` -- refused
    whole: no part of a bad list is taken."""
    found: set[Network] = set()
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        network = _network(line, number)
        if version is not None and network.version != version:
            raise NotAList(f"line {number} is not of IPv{version}")
        if network.prefixlen < WIDEST[network.version]:
            raise NotAList(
                f"line {number} is wider than /{WIDEST[network.version]}"
                f" of IPv{network.version}"
            )
        if not _public(network):
            raise NotAList(f"line {number} is not a public network")
        found.add(network)
    for one in (4, 6) if version is None else (version,):
        size = _size(found, one)
        if size == 0:
            raise NotAList(f"no network of IPv{one}")
        bits = 32 if one == 4 else 128
        if size > 2 ** (bits - WIDEST_ALL[one]):
            wide = f"/{WIDEST_ALL[one]}"
            raise NotAList(f"the networks of IPv{one} are wider than {wide}")
    ordered = sorted(
        found, key=lambda n: (n.version, int(n.network_address), n.prefixlen)
    )
    return tuple(str(network) for network in ordered)


def holds(networks: Sequence[str], addresses: Sequence[str]) -> bool:
    """Every address of ``addresses`` is in ``networks``, and there is one."""
    known = [ip_network(text) for text in networks]
    return bool(addresses) and all(
        any(ip_address(address) in network for network in known)
        for address in addresses
    )
