"""Options of an instance (contract 3 rules 36-41, contract 1, protocol 5.2.3).

An option is a capability an instance turns on across editions: a channel of
comms, a module of the product, a channel on transition. A service declares
the options it knows, the product those its instances may have and those it
needs (``options_required``), the passport those on. An option of a service
the product does not declare is off on the product's instances.

A variable under ``when: <option>`` that is off holds the literal
``primer-switched-off``: nothing is asked, minted, derived or read from a seam
for it; a dependency under an option that is off is neither fetched nor
installed; a host of ``egress`` is open when it is a plain name or one of its
options is on. Code learns of an option only by its flag: the source
``passport``, key ``options.<option>`` -- ``true`` or ``false``.
"""

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from pridem.stacks.passport import Passport
from pridem.stacks.schema import (
    EgressEntry,
    EgressHost,
    EgressParam,
    Product,
    Service,
)

LITERAL = "primer-switched-off"
"""The value of a variable of an option that is off -- one for every stack."""

FLAG = "options."
"""The prefix of a flag: the source ``passport``, key ``options.<option>``."""


def switched_on(passport: Passport) -> frozenset[str]:
    """The options on: the passport's. Each is one of the product's --
    ``seams_check`` refuses any other before the first ``act``
    (``option-outside-product``) -- so an option of a service the product
    does not declare is never on (rule 36)."""
    return frozenset(passport.options or ())


def off(when: str | None, on: Collection[str]) -> bool:
    """A variable or a dependency under ``when`` whose option is off."""
    return when is not None and when not in on


def off_keys(stack: Product | Service, on: Collection[str]) -> list[str]:
    """The keys of ``stack.env`` under an option that is off, in its order."""
    return [key for key, var in stack.env.items() if off(var.when, on)]


def flag(key: str, on: Collection[str]) -> str:
    """The value of the flag ``options.<option>``: ``true`` or ``false``."""
    return "true" if key.removeprefix(FLAG) in on else "false"


def open_rows(product: Product, on: Collection[str]) -> list[EgressEntry]:
    """The rows of ``egress`` in force: a plain name, or a row with an option
    on (rule 40); in the order of ``egress``. Any -- the product has a proxy."""
    return [
        entry
        for entry in product.egress
        if isinstance(entry, str) or any(option in on for option in entry.when)
    ]


Unread = Literal["missing", "not-https", "path", "not-a-host"]
"""Why no host is read from a parameter (DM-387)."""


@dataclass(frozen=True)
class Reached:
    """What a parameter's value reaches: ``https://<host>[:<port>]``."""

    host: str
    port: int


_URL = re.compile(r"https://([^/?#]*)(.*)", re.DOTALL)
_PORT = re.compile(r"[0-9]{1,5}")
_HOST = TypeAdapter[str](EgressHost)


def reached(value: str | None) -> Reached | Unread:
    """The host and the port of ``value``, a parameter of ``egress``; 443 when
    it names none, a lone ``/`` is no path. The host is one ``egress`` may
    name; a name and a password before it are no host."""
    if value is None:
        return "missing"
    found = _URL.fullmatch(value)
    if found is None:
        return "not-https"
    if found[2] not in ("", "/"):
        return "path"
    host, colon, port = found[1].partition(":")
    if colon and not (_PORT.fullmatch(port) and 0 < int(port) < 65536):
        return "not-a-host"
    try:
        return Reached(_HOST.validate_python(host), int(port) if colon else 443)
    except ValidationError:
        return "not-a-host"


def open_hosts(
    product: Product, on: Collection[str], params: Mapping[str, str] | None = None
) -> list[str]:
    """The hosts of ``egress`` the proxy lets through, each once: those of the
    rows in force (``open_rows``). ``params`` -- the product's of the passport:
    a row by parameter takes its host there; a value that reads as none opens
    nothing (the deploy refuses it, ``stacks/egress.py``)."""
    hosts: list[str] = []
    for entry in open_rows(product, on):
        if isinstance(entry, EgressParam):
            found = reached((params or {}).get(entry.param))
            if isinstance(found, Reached):
                hosts.append(found.host)
        else:
            hosts.append(entry if isinstance(entry, str) else entry.host)
    return list(dict.fromkeys(hosts))
