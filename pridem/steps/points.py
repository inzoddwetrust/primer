"""``pair_networks``: the networks of the pairs of the box, made before any
stack (DM-23, velo-dev 19.11).

A pair is a point and one stack that takes its address (protocol 4.4, DM-62):
its network joins the point's service and the consumer's services, nobody
else. It used to be made by compose on the provider's first command -- its
``up`` -- and a consumer that runs before its provider found none: comms, a
service, takes ``velo-storage``, an entry of the product, and the services'
ladders run first; comms' ``migrate`` (``compose run``) refused the external
network. So the machine makes every network of the box's pairs in one step,
after the sources are read and before the first stack: internal, labelled
``pridem.stack`` (the provider), ``pridem.point`` (``<provider>/<endpoint>``)
and ``pridem.consumer`` -- the labels ``up`` of the provider reads to take the
networks of pairs no more. Both sides declare it ``external`` in their
override (``steps.compose._pair_networks``).

The address of a service's ``app`` makes a pair as well (DM-432, a test box,
27.12): the ``app`` and the routed services of the product reach it on
``pridem``, a worker of the product is not there. The pair stands only when a
service off ``pridem`` names the address, so a box with no such service keeps
its networks and its containers as they are. Who names it is read here, before
the first stack, by the function ``build`` reads it by (``config
--no-interpolate``) -- with no env file: the product's is not written yet, and
without interpolation no value is asked for (measured, compose v5.8.1: the
same document). ``settled`` is told the pairs that stand; the steps made after
this one take them from there.

``pair_networks_left`` -- after the last ``up`` -- takes away the networks of
pairs that are no more.

``check`` inspects each: none -- ``create``; one that is not internal, or with
other labels -- red, never taken over. A network compose made on a box before
this step carries the same labels from the override of then, and is taken as
it is.
"""

import json
from collections.abc import Callable, Sequence
from typing import ClassVar

from pridem.events import Json, strings
from pridem.stacks.seams import Pair
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.compose import (
    REFUSAL_CODES,
    ComposeStack,
    config,
    out,
    takers,
)

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
INSPECT = "{{.Internal}} {{json .Labels}}"
HELD = "{{.Name}} {{len .Containers}}"


def pair_labels(pair: Pair) -> dict[str, str]:
    """The labels of a pair's network: who provides, which point, who takes."""
    return {
        "pridem.stack": pair.provider,
        "pridem.point": pair.point,
        "pridem.consumer": pair.consumer,
    }


class PairNetworks(Step):
    """Every network of the box's pairs, internal and labelled, before any
    stack."""

    name = "pair_networks"
    title = "Create the networks of the points"
    order = 1
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"network"})
    codes: ClassVar[dict[str, str]] = {
        "create": "create the networks of the points {networks}",
        "not-internal": "the network of a point {network} is not internal",
        "labels": "the network of a point {network} has other labels: {labels}",
        "missing": "the network of a point {network} is missing",
        "compose-forbidden": REFUSAL_CODES["compose-forbidden"],
    }

    def __init__(
        self,
        pairs: Sequence[Pair],
        *,
        product: Sequence[ComposeStack] = (),
        settled: Callable[[Sequence[Pair]], None] = lambda pairs: None,
    ) -> None:
        """``product`` -- its entries: who takes the address of an ``app``;
        ``settled`` -- told the pairs that stand once they are known."""
        self.asked = list(pairs)
        self.product = tuple(product)
        self.settled = settled
        self.pairs: list[Pair] = []

    def _settle(self, ctx: StepContext) -> None:
        """The pairs that stand, one of a network, by its name. The compose of
        the product is read only when it takes the address of an ``app``."""
        stand = self.asked
        if any(pair.endpoint is None for pair in stand):
            read = [
                (compose, config(ctx, compose, interpolate=False, values={}))
                for compose in self.product
            ]
            stand = [
                pair
                for pair in stand
                if pair.endpoint is not None
                or any(takers(compose, found, pair) for compose, found in read)
            ]
        self.settled(stand)
        by_name: dict[str, Pair] = {}
        for pair in stand:
            by_name.setdefault(pair.network, pair)
        self.pairs = [by_name[name] for name in sorted(by_name)]

    def _seen(self, ctx: StepContext, pair: Pair) -> bool:
        """The pair's network is there, internal, with its labels; ``False``
        -- there is none. Another network of that name is red."""
        code, lines = out(
            ctx,
            ["docker", "network", "inspect", "--format", INSPECT, "--", pair.network],
            expect=(0, 1),
            timeout=ctx.limits.command,
        )
        if code != 0:
            return False
        internal, _, given = " ".join(lines).partition(" ")
        if internal != "true":  # off: taken as it is, never recreated
            refuse(ctx, "network", "not-internal", {"network": pair.network})
        found = json.loads(given) if given.strip() else {}
        labels = found if isinstance(found, dict) else {}
        wanted = pair_labels(pair)
        if any(labels.get(key) != value for key, value in wanted.items()):
            shown: dict[str, Json] = {key: labels.get(key) for key in wanted}
            refuse(ctx, "network", "labels", {"network": pair.network, "labels": shown})
        return True

    def check(self, ctx: StepContext) -> CheckResult:
        self._settle(ctx)
        missing = [pair.network for pair in self.pairs if not self._seen(ctx, pair)]
        if not missing:
            return CheckResult(False)
        networks = list[Json](missing)
        return CheckResult(
            True,
            local_code("create", {"networks": networks}),
            {"missing": networks},
        )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        missing = set(strings(check.data.get("missing")))
        for pair in self.pairs:
            if pair.network not in missing:
                continue
            labels = [
                word
                for key, value in pair_labels(pair).items()
                for word in ("--label", f"{key}={value}")
            ]
            out(
                ctx,
                [
                    "docker",
                    "network",
                    "create",
                    "--internal",
                    *labels,
                    "--",
                    pair.network,
                ],
                timeout=ctx.limits.command,
            )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        for pair in self.pairs:
            if not self._seen(ctx, pair):
                refuse(ctx, "network", "missing", {"network": pair.network})
        return Verified({"networks": [pair.network for pair in self.pairs]})


class PairNetworksLeft(Step):
    """The networks of pairs that are no more, removed after the last ``up``
    (DM-432): by then a consumer that names the address no longer has left.

    Only a network the machine labelled ``pridem.point``, that is of no pair
    of now and holds no container. An option switched off leaves its network:
    the service's containers run on -- the machine stops none of them -- and
    a network with a container on it is in use. ``destroy`` takes it."""

    name = "pair_networks_left"
    title = "Remove the networks nobody uses"
    idle = "removed"
    order = 16
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"network"})
    codes: ClassVar[dict[str, str]] = {
        "remove": "remove the networks {networks}: of no pair now, empty",
        "left": "the networks {networks} are still there after their removal",
    }

    def __init__(self, pairs: Sequence[Pair]) -> None:
        self.now = {pair.network for pair in pairs}

    def _left(self, ctx: StepContext) -> list[str]:
        _, lines = out(
            ctx,
            [
                "docker", "network", "ls", "--filter", "label=pridem.point",
                "--format", "{{.Name}}",
            ],
            timeout=ctx.limits.command,
        )  # fmt: skip
        others = sorted({line.strip() for line in lines if line.strip()} - self.now)
        if not others:
            return []
        _, lines = out(
            ctx,
            ["docker", "network", "inspect", "--format", HELD, "--", *others],
            timeout=ctx.limits.command,
        )
        held = dict(line.split() for line in lines if line.strip())
        return [name for name in others if held.get(name) == "0"]

    def check(self, ctx: StepContext) -> CheckResult:
        left = list[Json](self._left(ctx))
        if not left:
            return CheckResult(False, None, {"networks": left})
        would = local_code("remove", {"networks": left})
        return CheckResult(True, would, {"networks": left})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        networks = strings(check.data["networks"])
        out(
            ctx,
            ["docker", "network", "rm", "--", *networks],
            timeout=ctx.limits.command,
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        removed = strings(check.data["networks"])
        if removed:
            still = sorted(set(removed) & set(self._left(ctx)))
            if still:
                refuse(ctx, "network", "left", {"networks": list[Json](still)})
        return Verified({"removed": list[Json](removed)})
