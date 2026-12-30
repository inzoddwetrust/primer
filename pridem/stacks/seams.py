"""Seams between the stacks of one box (TZ 7.1, 7.3; contract 3 rules 2, 13).

A seam is a ``provides`` of one stack and a ``seam`` variable of another. The
model allows two directions only: the product takes a seam ``from`` one of its
dependencies, a service takes a seam ``from: product`` (``_r13_seams``). What
a service provides is the value of the variable of the same name in its own
``env``, rendered for it, and it reaches the plan's memory after the
service's health (``SeamMemory.healthy``). What the product provides is a URL
from the passport (``ProvideUrl``: ``https://<domain><path>``) or a verb
(``ProvideVerb``, not a value): known before any health. So the order of
providers is the services of the edition, then the product, and no cycle can
be written; there is no cycle to look for.

A seam under an option that is off has no provider to miss, in either
direction: its value is the literal ``primer-switched-off`` (contract 3 rule
38) -- a seam of the product from a service's variable under ``when: o``, and
a ``requires`` of a service whose own variable is under ``when: o`` (DM-122:
comms takes the product's storage under ``when: llm``; a product with no
storage is no half seam while ``llm`` is off). ``seam_needed`` is that one
predicate, for ``half_seams`` here and for the edges of ``seams_verify``.

``half_seams`` lists every seam with one end missing; a plan with one is
refused before its first ``act`` (``seams_check``), and so is one whose data
for a service (form D, ``given_kinds``) the service does not accept
(``unaccepted``) or whose co-located service declares routes
(``routes_on_co_located``). A package slot of ``apply: runtime`` that mounts
into a dependency the box installs, with no package in the passport
(``slots_missing``, DM-269), is a warning of ``seams_check``, never a refusal
(DM-291).
"""

import hashlib
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from pridem.stacks.options import off
from pridem.stacks.passport import Passport
from pridem.stacks.schema import (
    Address,
    Expose,
    Product,
    ProvideAddress,
    ProvideUrl,
    ProvideVerb,
    Seam,
    Service,
)

PRODUCT = "product"
"""The name a service's ``seam`` uses for the product."""


class SeamNotReady(Exception):
    """A seam was asked of a provider whose health has not been seen."""

    def __init__(self, provider: str, names: list[str]) -> None:
        self.provider = provider
        self.names = names
        super().__init__(f"{provider} is not healthy yet: {', '.join(names)}")


class DomainMissing(Exception):
    """A ``ProvideUrl`` names a domain the passport does not have."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"domains.{name} is not in the passport")


def installed(
    product: Product, edition: str | None, *, on: Collection[str]
) -> list[str]:
    """The dependencies the box installs, in the product's order.

    A dependency under ``when: <option>`` -- when that option is ``on``
    (contract 3 rule 38); any other -- with ``editions`` declared, when it is a
    service of the passport's edition (rule 11), else always. Every dependency
    is on the product's box (rule 13); a service is chosen by an edition or by
    an option, never both (rule 41).
    """
    if product.editions:
        offer = product.editions.get(edition) if edition is not None else None
        chosen = set(offer.services) if offer is not None else set()
    else:
        chosen = set(product.dependencies)
    return [
        name
        for name, dependency in product.dependencies.items()
        if (dependency.when in on if dependency.when is not None else name in chosen)
    ]


def given_kinds(product: Product, service: str) -> dict[str, str | None]:
    """The kinds of data the product gives ``service`` (form D, protocol 4.5):
    ``dependencies.<s>.data`` (no variable of its own) and every package slot
    with a ``mount`` of ``dependency: <s>`` (the variable its ``env`` names)."""
    found: dict[str, str | None] = {}
    dependency = product.dependencies.get(service)
    if dependency is not None:
        found.update(dict.fromkeys(dependency.data))
    for slot, package in product.packages.items():
        for mount in package.mount:
            if mount.dependency == service:
                found[slot] = mount.env
    return found


def unaccepted(
    product: Product,
    services: Mapping[str, Service],
    edition: str | None,
    *,
    on: Collection[str],
) -> list[str]:
    """Every kind of data the product gives an installed service that the
    service does not ``accepts``, or under another variable than its own."""
    out: list[str] = []
    for name in installed(product, edition, on=on):
        accepts = services[name].accepts
        for kind, env in sorted(given_kinds(product, name).items()):
            taken = accepts.get(kind)
            if taken is None:
                out.append(f"{name}.{kind}: not accepted")
            elif env is not None and env != taken.env:
                out.append(f"{name}.{kind}: {env}, the service takes {taken.env}")
    return out


def slots_missing(
    product: Product,
    passport: Passport,
    edition: str | None,
    *,
    on: Collection[str],
) -> list[tuple[str, str]]:
    """``(slot, dependency)`` of every slot of ``apply: runtime`` that is not
    ``optional``, mounts into a dependency the box installs and has no
    package in the passport (DM-269): the dependency comes up without its
    section -- a warning of ``seams_check`` (DM-291). Slots by name, the
    dependencies of a slot in its mounts' order. A dependency the box does not
    install needs nothing; a slot of ``apply: build`` has no mount (rule 10)
    and its own warning (``packages``)."""
    here = set(installed(product, edition, on=on))
    out: list[tuple[str, str]] = []
    for slot, declared in sorted(product.packages.items()):
        if declared.apply != "runtime" or declared.optional:
            continue
        if slot in passport.packages:
            continue
        for mount in declared.mount:
            if mount.dependency is not None and mount.dependency in here:
                out.append((slot, mount.dependency))
    return out


def routes_on_co_located(
    product: Product,
    services: Mapping[str, Service],
    edition: str | None,
    *,
    on: Collection[str],
) -> list[str]:
    """Installed services with ``host.routes``: a co-located service has none
    (protocol 4, form A)."""
    return [
        name
        for name in installed(product, edition, on=on)
        if (host := services[name].host) is not None and host.routes
    ]


def provider_order(
    product: Product, edition: str | None, *, on: Collection[str]
) -> list[str]:
    """Stacks in the order their seams are ready: services, then the product."""
    return [*installed(product, edition, on=on), product.name]


def seam_needed(var: Seam, on: Collection[str]) -> bool:
    """A seam that has to have its other end: its option, if any, is on.
    Off, the variable is the literal and nothing is taken from anyone
    (contract 3 rules 38-39) -- for the product's seam from a service and
    for a service's ``requires`` alike (DM-122)."""
    return not off(var.when, on)


def half_seams(
    product: Product,
    services: Mapping[str, Service],
    edition: str | None,
    *,
    on: Collection[str],
) -> list[str]:
    """Every seam of the box with one end missing, as ``<stack>.<NAME>: why``.
    A seam under an option that is off has no provider to miss: its value is
    the literal -- the product's seam from a service, and a service's
    ``requires`` whose variable is under that option (DM-122). The form of
    the service's own file is checked whatever the options: a ``requires``
    that is no seam of its ``env``, a seam from the product not in
    ``requires``."""
    out: list[str] = []
    here = installed(product, edition, on=on)
    for key, var in product.env.items():
        if not isinstance(var, Seam) or var.from_ not in here:
            continue  # outside the edition: ``outside_edition``
        if not seam_needed(var, on):
            continue
        provider = services[var.from_]
        if key not in provider.provides:
            out.append(f"{product.name}.{key}: {var.from_} does not provide it")
    for name in here:
        service = services[name]
        for provided in service.provides:
            if provided not in service.env:
                out.append(f"{name}.{provided}: provided without an env key")
        for required in service.requires:
            taken = service.env.get(required)
            if isinstance(taken, Seam) and not seam_needed(taken, on):
                continue  # its option is off: the literal, no product's end
            offer = product.provides.get(required)
            if offer is None:
                out.append(f"{name}.{required}: the product does not provide it")
            elif isinstance(offer, ProvideVerb):
                out.append(f"{name}.{required}: the product provides a verb")
            if not isinstance(taken, Seam):
                out.append(f"{name}.{required}: required, not a seam in env")
        for key, var in service.env.items():
            if isinstance(var, Seam) and key not in service.requires:
                out.append(f"{name}.{key}: a seam not in requires")
    return out


def outside_edition(
    product: Product, edition: str | None, *, on: Collection[str]
) -> list[str]:
    """Seams of the product from a co-located service the edition leaves out;
    a service under an option is chosen by it, not by the edition (rule 41)."""
    here = set(installed(product, edition, on=on))
    return [
        f"{product.name}.{key}: {var.from_}"
        for key, var in product.env.items()
        if isinstance(var, Seam)
        and var.from_ not in here
        and product.dependencies[var.from_].when is None
    ]


def seams_under_option(
    product: Product,
    services: Mapping[str, Service],
    edition: str | None,
    *,
    on: Collection[str],
) -> list[str]:
    """Seams of the product from a variable of its provider under ``when: o``
    that the product takes neither under ``when: o`` nor with ``o`` in
    ``options_required`` (contract 3 rule 38): off, the provider holds the
    literal, and the product would take it as a value."""
    out: list[str] = []
    here = installed(product, edition, on=on)
    for key, var in product.env.items():
        if not isinstance(var, Seam) or var.from_ not in here:
            continue
        given = services[var.from_].env.get(key)
        option = None if given is None else given.when
        if option is not None and option != var.when:
            if option not in product.options_required:
                out.append(f"{product.name}.{key}: {var.from_} under when: {option}")
    return out


@dataclass(frozen=True)
class Pair:
    """A point and one stack that takes its address (protocol 4.4, DM-62), or
    a service's ``app`` and the product that takes its address (DM-432).

    ``provider`` -- the compose project of the point (the service's name, an
    entry of the product); ``consumer`` -- the stack whose ``env`` holds the
    address in ``variable`` (the product as a whole, or a service). The point
    is on a network of the pair alone, not on ``pridem``: a stack that did
    not declare it does not reach it.

    ``endpoint`` is ``None`` for the address of the ``app`` (``source:
    address`` with none). The ``app`` is on ``pridem``, and so are the
    product's own ``app`` and the services its routes go to; the pair is for
    the others that name the address -- a worker -- and stands only when there
    is one (``steps.points.PairNetworks``)."""

    provider: str
    endpoint: str | None
    service: str
    consumer: str
    variable: str

    @property
    def alias(self) -> str:
        """The point's name on every network of its pairs: one name, so a link
        signed by one consumer is reached by another (protocol 4.4)."""
        return f"{self.provider}-{self.service}"

    @property
    def point(self) -> str:
        """``<provider>/<endpoint>``; of an ``app`` -- ``<provider>/``: a
        point has a name, so no point is ever called that."""
        return f"{self.provider}/{self.endpoint or ''}"

    @property
    def network(self) -> str:
        key = f"{self.point}/{self.consumer}"
        return f"pridem-pt-{hashlib.sha256(key.encode()).hexdigest()[:8]}"


def pairs(
    product: Product,
    services: Mapping[str, Service],
    edition: str | None,
    *,
    on: Collection[str],
) -> list[Pair]:
    """Every pair of the box: the product takes a point of a service (a seam
    whose provider's variable is an address with ``endpoint``) or of its own
    entry (``address`` with ``stack``); a service takes a point of an entry
    of the product (``ProvideAddress``). A variable of an option off, a
    service not installed -- no pair, no network.

    The address of a service's ``app`` (no ``endpoint``) gives a pair too
    (DM-432), and that one is a pair that may be: whether a service of the
    product needs it is in its compose, which ``pair_networks`` reads."""
    here = set(installed(product, edition, on=on))
    out: list[Pair] = []

    def point(stack: Product | Service, entry: str, endpoint: str) -> Expose:
        return stack.stacks[entry].expose[endpoint]

    for key, var in product.env.items():
        if off(var.when, on):
            continue
        if isinstance(var, Address) and var.endpoint is not None and var.stack:
            found = point(product, var.stack, var.endpoint)
            out.append(Pair(var.stack, var.endpoint, found.service, product.name, key))
        if isinstance(var, Seam) and var.from_ in here:
            given = services[var.from_].env.get(key)
            if isinstance(given, Address) and not off(given.when, on):
                if given.endpoint is not None:
                    found = point(services[var.from_], var.from_, given.endpoint)
                    service = found.service
                elif (app := services[var.from_].stacks[var.from_].app) is not None:
                    service = app.service
                else:
                    continue  # no app, no address: ``address-no-app``
                out.append(Pair(var.from_, given.endpoint, service, product.name, key))
    for name in sorted(here):
        for key, var in services[name].env.items():
            offer = product.provides.get(key)
            if isinstance(var, Seam) and isinstance(offer, ProvideAddress):
                if off(var.when, on):
                    continue
                found = point(product, offer.stack, offer.endpoint)
                out.append(Pair(offer.stack, offer.endpoint, found.service, name, key))
    return out


def network_collisions(found: Sequence[Pair]) -> list[str]:
    """Two pairs with one network name (8 hex of a hash): refused before any
    act -- they would share a network (``seams_check:point-network``)."""
    seen: dict[str, tuple[str, str | None, str]] = {}
    out: list[str] = []
    for pair in found:
        key = (pair.provider, pair.endpoint, pair.consumer)
        if seen.setdefault(pair.network, key) != key:
            out.append(pair.network)
    return sorted(set(out))


def product_value(product: Product, passport: Passport, name: str) -> str:
    """The value of the product's ``provides`` ``name``: a URL from the passport."""
    offer = product.provides[name]
    if isinstance(offer, ProvideAddress):  # a point of an entry (DM-62)
        point = product.stacks[offer.stack].expose[offer.endpoint]
        return f"{offer.stack}-{point.service}:{point.port}"
    if not isinstance(offer, ProvideUrl):
        raise ValueError(f"{name} is a verb of the product, not a value")
    domain = offer.from_.removeprefix("domains.")
    host = passport.domains.get(domain)
    if host is None:
        raise DomainMissing(domain)
    return f"https://{host}{offer.path}"


class SeamMemory:
    """Values of the services' ``provides`` for the time of one plan: a
    provider's are there once its ``next.env`` is read back with no
    placeholder left -- its environment is what it will run on (owner's
    decision of 19.11, DM-126; it was "after its health")."""

    def __init__(self) -> None:
        self._values: dict[str, dict[str, str]] = {}

    def healthy(self, provider: str, values: Mapping[str, str]) -> None:
        """``provider``'s environment is read back whole: its ``provides``
        are ready. Its health is not asked here -- the consumer's ``up``
        comes after the provider's in the ladder."""
        self._values[provider] = dict(values)

    def values(self, provider: str, names: list[str]) -> dict[str, str]:
        """The seams ``names`` of ``provider``; ``SeamNotReady`` before its
        environment is ready."""
        ready = self._values.get(provider)
        if ready is None:
            raise SeamNotReady(provider, names)
        missing = [name for name in names if name not in ready]
        if missing:
            raise SeamNotReady(provider, missing)
        return {name: ready[name] for name in names}
