"""The list of external hosts agreed with Primer (protocol 4.2; DM-64).

A product has no way out to the internet: the networks of its stacks are
internal (protocol 4.1) -- but for a service publishing a port of its
``host.ports``, which joins the open network too (DM-166). In transition it
declares ``egress`` -- the hosts it still reaches itself -- and the machine's
proxy lets it reach exactly those. A host of ``egress`` must be a row of this
list for that product: ``pridem check`` and the box refuse any other by the
same function, ``unlisted`` (protocol 10.1). A host may come from a parameter
of the passport (``{param, when}``, DM-387): there is no passport in ``pridem
check``, so the box alone holds it against the list. The box refuses by
``egress_refusal`` twice: in ``product_fit``, before anything is built or
stopped, and in ``build``, once the terminal was asked for what the passport
lacked.

The list is the machine's data, one for every instance, changed by a release of
the machine: a new host is a row by the owner's word, a channel that moved to
comms or to an external service loses its row. A host is a name (contract of
``egress``, ``stacks/schema.py``); a row of one product admits nothing to
another.
"""

from dataclasses import dataclass

from pridem.events import Json
from pridem.stacks.options import Reached, open_rows, reached, switched_on
from pridem.stacks.passport import Passport
from pridem.stacks.schema import EgressParam, Product, egress_hosts


@dataclass(frozen=True)
class Listed:
    """One row: a host a product may reach, the channel it serves, what ends
    it, and the port the proxy opens to it -- 443, or another the row names
    (DM-228: the backup server's ssh)."""

    host: str
    product: str
    channel: str
    until: str
    port: int = 443


LISTING: tuple[Listed, ...] = (
    Listed("zoom.us", "velo", "Zoom", "velo-meet"),
    Listed("api.zoom.us", "velo", "Zoom", "velo-meet"),
    Listed("oauth.telegram.org", "velo", "sign-in in a browser (OIDC)", "comms v4.x"),
    Listed("claude.ai", "velo", "MCP: CIMD", "comms v4.x"),
    Listed("chatgpt.com", "velo", "MCP: CIMD", "comms v4.x"),
    Listed("api.zzzz.stream", "velo", "meet API", "permanent"),
    Listed("api.github.com", "primer-blank", "tier 3 probe of the proxy", "permanent"),
    Listed(
        "api.ipify.org",
        "primer-blank",
        "tier 3 only: the client half of DM-296, a provider's API under an option",
        "permanent",
    ),
    Listed(
        "ssh.github.com",
        "primer-panel",
        "git over ssh to primer-ops (port 443)",
        "permanent",
    ),
    Listed(
        "5.45.76.50",
        "primer-panel",
        "backups to the backup server (SFTP)",
        "permanent",
        port=22,
    ),
    Listed(
        "api.github.com",
        "primer-panel",
        "the machine's releases for the Panel (DM-293)",
        "permanent",
    ),
)
"""First edition, 03.11, the owner's word (card DM-64); the hosts of velo were
taken by velo from its own code. The blank's row under its own name,
``primer-blank`` (contract 3 rule 32), 06.11, the owner's word (card DM-70).
The Panel's row, ``primer-panel``, 24.11, the owner's word (card DM-146): git to
``primer-ops`` over ssh on port 443 (GitHub answers ssh at
``ssh.github.com:443``). The Panel's backups, 08.12, the owner's word (card
DM-228): SFTP to the backup server, by its address, on port 22 -- the proxy
opens a host on the ports of its rows alone. The Panel's way to the machine's
releases, 13.12, the owner's word (card DM-293): the API of GitHub, so the
Panel offers a new release of the machine (the button of the machine, the
command of a new server) without a release of its own. ``api.github.com`` is
a row of the blank too: a row admits one product, and one host may be a row
of two. velo's way to the API of meet, 22.12, the owner's word (card DM-349):
meet is a product on its own server, velo its consumer as of Zoom -- the host
under velo's option ``meet``. The blank's second row, 22.12, the
dispatcher's answer to the gate of DM-296: a test row, for tier 3 alone -- the
client half of a product calling another's API through the proxy under an
option; the host is an echo service the machine already asks directly
(``ECHO_SERVICES``). Telegram and the Panel's other channels are comms',
which has its own way out."""


UNLISTED = "{hosts} of egress are not in the list agreed with Primer for {product}"
"""The text of ``egress-unlisted``, for ``product_fit``, ``build`` and
``pridem check`` alike."""

UNREAD = (
    "no host of egress is read from the parameter {param} of the passport "
    "({why}): its value must be https://<host> or https://<host>:<port>"
)
"""The text of ``egress-param`` (DM-387). The value is not said: an address may
hold a password somebody wrote into it."""

REFUSALS: dict[str, str] = {"egress-unlisted": UNLISTED, "egress-param": UNREAD}
"""The codes of ``egress_refusal``."""


def listed(product: str) -> frozenset[str]:
    """The hosts of ``LISTING`` for ``product``."""
    return frozenset(row.host for row in LISTING if row.product == product)


def ports(product: str) -> dict[str, frozenset[int]]:
    """The ports of each host of ``LISTING`` for ``product``: the proxy opens a
    host on these alone (DM-228)."""
    found: dict[str, set[int]] = {}
    for row in LISTING:
        if row.product == product:
            found.setdefault(row.host, set()).add(row.port)
    return {host: frozenset(each) for host, each in found.items()}


def unlisted(product: Product) -> list[str]:
    """The hosts of ``product.egress`` that are not rows of ``LISTING`` for this
    product, in the order of ``egress``; empty -- every host is agreed. Every
    host declared, whatever its options: the list is checked statically, the
    proxy of a box opens the hosts of the options on (``stacks/options.py``)."""
    allowed = listed(product.name)
    return [host for host in egress_hosts(product) if host not in allowed]


def egress_refusal(
    product: Product, passport: Passport | None, *, asking: bool = False
) -> tuple[str, dict[str, Json]] | None:
    """Why the product's ``egress`` is refused on this box, a code of
    ``REFUSALS`` and its parameters; ``None`` -- every host is agreed. A
    parameter of a row in force: its value reads as a host (``egress-param``),
    the host is a row of the list and the port one of that row's
    (``egress-unlisted``, the parameter named beside it -- the proxy opens a
    host on its row's ports alone). A row whose options are off is not read.
    ``asking`` -- the terminal will be asked for a value the passport lacks: a
    missing one is not judged yet. No passport -- the names alone."""
    off_list = unlisted(product)
    if passport is not None:
        given = passport.params.get(product.name, {})
        open_on = ports(product.name)
        for entry in open_rows(product, switched_on(passport)):
            if not isinstance(entry, EgressParam):
                continue
            found = reached(given.get(entry.param))
            if not isinstance(found, Reached):
                if found == "missing" and asking:
                    continue
                return "egress-param", {"param": entry.param, "why": found}
            if found.port not in open_on.get(found.host, ()):
                port = "" if found.port == 443 else f":{found.port}"
                off_list.append(f"{found.host}{port} ({entry.param})")
    if not off_list:
        return None
    return "egress-unlisted", {"product": product.name, "hosts": list[Json](off_list)}
