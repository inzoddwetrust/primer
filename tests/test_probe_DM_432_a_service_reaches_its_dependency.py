"""DM-432 (a test box, 27.12): any service of the product whose environment
names the address of a dependency reaches it.

The address without ``endpoint`` is that of the dependency's ``app``, which is
on ``pridem``; of the product only its ``app`` and its routed services are
there. A worker given the same address reached nothing. Now a pair stands for
who is off ``pridem`` -- its network made by the machine as those of points --
and only when there is one. Commands and overrides are literal here (``par0``
14.2): that a container reaches another is proven in tier 3 alone.
"""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from compose_support import stdout
from env_support import context
from services_support import deferred, planned

from pridem.events import Json
from pridem.runner import FakeCall, FakeRunner, clean_env
from pridem.stacks.env import address
from pridem.stacks.schema import PRIMER_YAML, Product, Service
from pridem.stacks.seams import Pair, pairs
from pridem.steps.base import StepFailed
from pridem.steps.build import Build
from pridem.steps.compose import ComposeStack, override_text
from pridem.steps.points import PairNetworks, PairNetworksLeft

SHA = "0" * 40
REPORT = {"health": "/health", "ready": "/ready", "logs": "json", "junit": True}
APP = {"service": "app", "port": 8000, "health": "/health", "ready": "/ready"}
API: dict[str, Json] = {"MAILER_URL": "${MAILER_URL:?}"}
NETWORK = "pridem-pt-bff07454"
"""``pridem-pt-`` and 8 hex of sha256 of ``mailer//shop``: the provider, no
name of a point, the consumer."""
KEY = "pt-bff07454"
FIRST = {"gw_priority": 1}
"""A product's own network: asked for a name before the machine's."""


def _mailer(**change: object) -> Service:
    data: dict[str, object] = {
        "schema": 1,
        "name": "mailer",
        "kind": "service",
        "stacks": {
            "mailer": {
                "compose": "m.yml",
                "app": {**APP, "service": "mail-api"},
                "expose": {"queue": {"service": "q", "port": 6379, "scheme": "redis"}},
            }
        },
        "env": {
            "MAILER_URL": {"source": "address"},
            "MAILER_QUEUE": {"source": "address", "endpoint": "queue"},
        },
        "provides": ["MAILER_URL", "MAILER_QUEUE"],
        "requires": [],
        "report": REPORT,
        **change,
    }
    made = PRIMER_YAML.validate_python(data)
    assert isinstance(made, Service)
    return made


def _shop(**change: object) -> Product:
    """A product of two entries: its own -- ``app`` with no route to it,
    ``live`` with one -- and ``jobs`` with no app."""
    dependency = {"repo": "git@h:a/mailer.git", "version": ">=1,<2"}
    data: dict[str, object] = {
        "schema": 1,
        "name": "shop",
        "kind": "product",
        "dependencies": {"mailer": dependency},
        "stacks": {
            "shop": {
                "compose": "s.yml",
                "app": APP,
                "frontend": {"service": "live", "port": 80},
            },
            "jobs": {"compose": "j.yml"},
        },
        "env": {"MAILER_URL": {"source": "seam", "from": "mailer"}},
        "host": {
            "domains": ["live"],
            "routes": {"live": {"to": "live:80"}},
        },
        "provides": {},
        "report": REPORT,
        **change,
    }
    made = PRIMER_YAML.validate_python(data)
    assert isinstance(made, Product)
    return made


def _compose(stack: Product | Service, entry: str, root: Path) -> ComposeStack:
    return ComposeStack(stack, entry, root / "release", "main", SHA, root, staged=True)


def _named(*services: str, environment: Json = None) -> dict[str, Json]:
    """The services of an entry; each of ``services`` with the address."""
    given = API if environment is None else environment
    return {name: {"image": "x", "environment": given} for name in services}


def _read(compose: ComposeStack, services: Mapping[str, Json]) -> FakeCall:
    argv = (
        "docker", "compose", "-p", compose.project, "-f", str(compose.compose_file),
        "config", "--format", "json", "--no-interpolate",
    )  # fmt: skip
    env = {**clean_env(), "COMPOSE_DISABLE_ENV_FILE": "true"}  # no env file yet
    lines = stdout(json.dumps({"services": dict(services)}))
    return FakeCall(argv, env=env, lines=lines)


def _seen(line: str | None = None) -> FakeCall:
    argv = (
        "docker", "network", "inspect", "--format",
        "{{.Internal}} {{json .Labels}}", "--", NETWORK,
    )  # fmt: skip
    if line is None:
        return FakeCall(argv, code=1)
    return FakeCall(argv, lines=stdout(line))


LABELS = json.dumps(
    {"pridem.stack": "mailer", "pridem.point": "mailer/", "pridem.consumer": "shop"}
)
CREATE = FakeCall(
    (
        "docker", "network", "create", "--internal",
        "--label", "pridem.stack=mailer",
        "--label", "pridem.point=mailer/",
        "--label", "pridem.consumer=shop",
        "--", NETWORK,
    )
)  # fmt: skip


def _step(
    root: Path,
    shop: Mapping[str, Json],
    jobs: Mapping[str, Json],
    stand: list[Pair],
    product: Product | None = None,
    services: Mapping[str, Service] | None = None,
    on: frozenset[str] = frozenset(),
) -> tuple[PairNetworks, list[FakeCall]]:
    """``pair_networks`` of the box and its reading of both entries."""
    product = product or _shop()
    services = {"mailer": _mailer()} if services is None else services
    entries = [_compose(product, name, root) for name in ("shop", "jobs")]

    def settle(found: Sequence[Pair]) -> None:
        stand[:] = found

    step = PairNetworks(
        pairs(product, services, None, on=on), product=entries, settled=settle
    )
    return step, [_read(entries[0], shop), _read(entries[1], jobs)]


def _stand(
    root: Path, shop: Mapping[str, Json], jobs: Mapping[str, Json] | None = None
) -> list[Pair]:
    """The pairs that stand on a box with its network made."""
    found: list[Pair] = []
    step, calls = _step(root, shop, jobs or {}, found)
    with FakeRunner(*calls, *[_seen(f"true {LABELS}")]) as runner:
        assert not step.check(context(runner)).needed
    return found


def _override(
    compose: ComposeStack, services: Mapping[str, Json], stand: Sequence[Pair]
) -> dict[str, dict[str, dict[str, Json]]]:
    raw: dict[str, Json] = {"services": dict(services), "networks": {"default": {}}}
    text = override_text(compose, raw, proxy=False, points=stand, references=raw)
    loaded = json.loads(text)
    assert isinstance(loaded, dict)
    return loaded


def _networks(override: dict[str, dict[str, dict[str, Json]]], service: str) -> Json:
    return override["services"].get(service, {}).get("networks", {})


# --- row 1 ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "environment",
    [
        {"MAILER_URL": "${MAILER_URL:?}"},
        {"MAILER_URL": "${MAILER_URL}"},
        {"HOOK": "${MAILER_URL:?}/hook"},
        ["MODE=x", "MAILER_URL=${MAILER_URL:?}"],
    ],
    ids=["required", "plain", "inside", "list"],
)
def test_probe_DM_432_a_background_service_joins_its_dependency(
    tmp_path: Path, environment: Json
) -> None:
    """A service with no route that names the address is on the network of the
    pair, and so is the dependency's ``app`` under the very name the address
    has. However it names it: ``environment`` is a mapping or a list."""
    shop = {**_named("app"), **_named("worker", environment=environment)}
    stand = _stand(tmp_path, shop)
    assert [(p.provider, p.endpoint, p.variable) for p in stand] == [
        ("mailer", None, "MAILER_URL")
    ]
    ours = _override(_compose(_shop(), "shop", tmp_path), shop, stand)
    assert _networks(ours, "worker") == {"default": FIRST, KEY: None}
    mail: dict[str, Json] = {"mail-api": {"image": "x"}, "q": {"image": "r"}}
    theirs = _override(_compose(_mailer(), "mailer", tmp_path), mail, stand)
    given = address(_mailer())
    assert given == "http://mailer-mail-api:8000"
    joined = _networks(theirs, "mail-api")
    assert isinstance(joined, dict)
    same = {"aliases": ["mailer-mail-api"]}
    assert joined == {"default": None, "pridem": same, KEY: same}
    assert KEY not in json.dumps(_networks(theirs, "q"))


def test_an_entry_without_an_app_joins_too(tmp_path: Path) -> None:
    """The one who names the address is a service of another entry of the
    product, one with no ``app``: the pair stands, that entry joins it, the
    first entry does not."""
    shop, jobs = _named("app"), _named("nightly")
    stand = _stand(tmp_path, shop, jobs)
    assert [p.network for p in stand] == [NETWORK]
    other = _override(_compose(_shop(), "jobs", tmp_path), jobs, stand)
    assert _networks(other, "nightly") == {"default": FIRST, KEY: None}
    first = _override(_compose(_shop(), "shop", tmp_path), shop, stand)
    assert KEY not in json.dumps(first)


# --- row 2 ------------------------------------------------------------------------


def test_probe_DM_432_a_service_without_the_address_does_not(tmp_path: Path) -> None:
    """Beside a worker that names the address: one with no environment and one
    that names a longer variable -- neither is on the network, and alone they
    make none. ``app`` and the routed service do not join either."""
    others: dict[str, Json] = {
        "plain": {"image": "x"},
        **_named("longer", environment={"U": "${MAILER_URL_OLD:?}"}),
    }
    shop = {**_named("app", "live", "worker"), **others}
    stand = _stand(tmp_path, shop)
    ours = _override(_compose(_shop(), "shop", tmp_path), shop, stand)
    on = [name for name in shop if KEY in json.dumps(_networks(ours, name))]
    assert on == ["worker"]
    found: list[Pair] = []
    step, calls = _step(tmp_path, {**_named("app"), **others}, {}, found)
    with FakeRunner(*calls) as runner:  # no network asked for
        assert not step.check(context(runner)).needed
    assert found == []


# --- row 3 ------------------------------------------------------------------------


def test_probe_DM_432_the_app_the_routed_and_the_points_are_as_they_were(
    tmp_path: Path,
) -> None:
    """The address named by ``app`` and a routed service alone: no pair, no
    command to docker's networks, and both are on ``pridem`` -- as before.
    Beside a worker that names it both stay there. A point of the same
    dependency keeps its own network, with the name it had, and its consumer
    -- ``app`` too -- joins it."""
    shop = _named("app", "live")
    found: list[Pair] = []
    step, calls = _step(tmp_path, shop, {}, found)
    with FakeRunner(*calls) as runner:
        assert not step.check(context(runner)).needed
    assert found == []
    compose = _compose(_shop(), "shop", tmp_path)
    before = _override(compose, shop, [])
    for name in ("app", "live"):
        there = _networks(before, name)
        assert there == {"default": FIRST, "pridem": {"aliases": [f"shop-{name}"]}}
    with_worker = {**shop, **_named("worker")}
    after = _override(compose, with_worker, _stand(tmp_path, with_worker))
    assert after["services"]["app"] == before["services"]["app"]
    assert after["services"]["live"] == before["services"]["live"]

    env = {
        "MAILER_URL": {"source": "seam", "from": "mailer"},
        "MAILER_QUEUE": {"source": "seam", "from": "mailer"},
    }
    both = pairs(_shop(env=env), {"mailer": _mailer()}, None, on=frozenset())
    names = {p.endpoint: p.network for p in both}
    assert names == {None: NETWORK, "queue": "pridem-pt-91c120f7"}
    queue = [p for p in both if p.endpoint == "queue"]
    takes = _named("app", environment={"Q": "${MAILER_QUEUE:?}"})
    joined = _networks(_override(compose, takes, queue), "app")
    assert joined == {
        "default": FIRST,
        "pridem": {"aliases": ["shop-app"]},
        "pt-91c120f7": None,
    }


OWN = ("default", "back")


def _prioritised(
    services: Mapping[str, Json], stand: Sequence[Pair], root: Path
) -> dict[str, list[str]]:
    """The networks with a ``gw_priority`` of each service in the override."""
    raw: dict[str, Json] = {
        "services": dict(services),
        "networks": dict.fromkeys(OWN),
    }
    text = override_text(
        _compose(_shop(), "shop", root),
        raw,
        proxy=False,
        points=stand,
        references=raw,
    )
    found = json.loads(text)["services"]
    return {
        name: [
            net
            for net, how in found[name].get("networks", {}).items()
            if how is not None and how.get("gw_priority") == 1
        ]
        for name in services
    }


def test_a_product_s_own_networks_are_asked_first(tmp_path: Path) -> None:
    """Two services of one name -- ``app`` of the product and of its
    dependency -- meet on a network of the machine: the product's service gets
    its own, for every own network it is on is asked first. So has each
    service on ``pridem`` with no pair. A service on its own networks alone
    has nothing in the override of them -- compose does not recreate it. No
    network of the machine has a priority; an alias the product gave its own
    network stays."""
    both: dict[str, Json] = {"default": None, "back": {"aliases": ["w"]}}
    services: dict[str, Json] = {
        "app": {"image": "x"},
        "live": {"image": "x", "networks": both},
        "worker": {"image": "x", "environment": API, "networks": both},
        "db": {"image": "x", "networks": both},
    }
    stand = _stand(tmp_path, services)
    assert _prioritised(services, stand, tmp_path) == {
        "app": ["default"],
        "live": sorted(OWN),
        "worker": sorted(OWN),
        "db": [],
    }
    compose = _compose(_shop(), "shop", tmp_path)
    override = _override(compose, services, stand)
    assert "networks" not in override["services"]["db"]
    back = {"aliases": ["w"], "gw_priority": 1}
    joined = {"default": FIRST, "back": back, KEY: None}
    assert _networks(override, "worker") == joined


@pytest.mark.parametrize("proxy", [False, True], ids=["alone", "proxy"])
def test_the_proxy_and_the_open_network_need_no_priority(
    tmp_path: Path, proxy: bool
) -> None:
    """``pridem-egress`` and ``pridem-open`` hold the product's services and
    the proxy alone: the database behind the proxy and a service with a port
    of the box, on one of them or on both, have no priority -- they are not
    recreated for it. The same service on ``pridem`` or on a pair as well has
    it, the proxy on or off."""
    port: Json = {"target": 9, "published": "9", "protocol": "udp"}
    open_: dict[str, Json] = {"image": "x", "ports": [port]}
    services: dict[str, Json] = {
        "app": {"image": "x"},
        "live": open_,
        "worker": {**open_, "environment": API},
        "media": open_,
        "db": {"image": "x"},
    }
    host = {
        "domains": ["live"],
        "routes": {"live": {"to": "live:80"}},
        "ports": [{"proto": "udp", "port": 9}],
    }
    raw: dict[str, Json] = {"services": services, "networks": {"default": {}}}
    text = override_text(
        _compose(_shop(host=host), "shop", tmp_path),
        raw,
        proxy=proxy,
        points=_stand(tmp_path, services),
        references=raw,
    )
    found = json.loads(text)
    more = {"pridem-egress": None} if proxy else {}
    out = {"pridem-open": None, **more}
    live = {"aliases": ["shop-live"]}
    assert _networks(found, "app") == {
        "default": FIRST,
        "pridem": {"aliases": ["shop-app"]},
        **more,
    }
    assert _networks(found, "live") == {"default": FIRST, "pridem": live, **out}
    assert _networks(found, "worker") == {"default": FIRST, KEY: None, **out}
    assert _networks(found, "media") == {"default": None, **out}
    assert _networks(found, "db") == ({"default": None, **more} if proxy else {})


def test_a_point_of_the_product_and_a_service_of_a_dependency(tmp_path: Path) -> None:
    """Points (DM-62), both sides: the product's service that gives a point
    has its own network asked first, as the one that takes it. A dependency's
    network is not internal and is first as it is: it has no priority."""
    stage = {"service": "store", "port": 9000, "scheme": "http"}
    stacks = {
        "shop": {
            "compose": "s.yml",
            "app": APP,
            "frontend": {"service": "live", "port": 80},
            "expose": {"files": stage},
        },
    }
    product = _shop(stacks=stacks)
    pair = Pair("shop", "files", "store", "mailer", "STORE")
    services: dict[str, Json] = {"store": {"image": "x"}, "db": {"image": "x"}}
    ours = _override(_compose(product, "shop", tmp_path), services, [pair])
    key = pair.network.removeprefix("pridem-")
    alias = {"aliases": ["shop-store"]}
    assert _networks(ours, "store") == {"default": FIRST, key: alias}
    assert _networks(ours, "db") == {}
    takes = _named("mail-api", "sender", environment={"S": "${STORE:?}"})
    theirs = _override(_compose(_mailer(), "mailer", tmp_path), takes, [pair])
    assert _networks(theirs, "sender") == {"default": None, key: None}
    assert "gw_priority" not in json.dumps(theirs)


def test_a_box_with_points_alone_reads_no_compose(tmp_path: Path) -> None:
    """No address of an ``app`` is taken: the compose of the product is not
    read by this step, the pairs stand as they are."""
    env = {"MAILER_QUEUE": {"source": "seam", "from": "mailer"}}
    stand: list[Pair] = []
    step, _ = _step(tmp_path, {}, {}, stand, product=_shop(env=env))
    queue = FakeCall(
        (
            "docker", "network", "inspect", "--format",
            "{{.Internal}} {{json .Labels}}", "--", "pridem-pt-91c120f7",
        ),
        code=1,
    )  # fmt: skip
    with FakeRunner(queue) as runner:
        assert step.check(context(runner)).needed
    assert [p.endpoint for p in stand] == ["queue"]


def test_a_dependency_not_on_the_box_gives_no_pair() -> None:
    """The option off, or the service outside the edition: no pair."""
    off = {"MAILER_URL": {"source": "address", "when": "mail"}}
    mailer = _mailer(env=off, provides=["MAILER_URL"], options=["mail"])
    shop, given = _shop(), {"mailer": mailer}
    assert pairs(shop, given, None, on=frozenset()) == []
    assert len(pairs(shop, given, None, on=frozenset({"mail"}))) == 1
    seam = {"MAILER_URL": {"source": "seam", "from": "mailer", "when": "mail"}}
    asked = _shop(env=seam, options=["mail"])
    assert pairs(asked, {"mailer": _mailer()}, None, on=frozenset()) == []
    assert len(pairs(asked, {"mailer": _mailer()}, None, on=frozenset({"mail"}))) == 1
    editions = {"small": {"services": []}, "full": {"services": ["mailer"]}}
    two = _shop(editions=editions)
    assert pairs(two, {"mailer": _mailer()}, "small", on=frozenset()) == []
    assert len(pairs(two, {"mailer": _mailer()}, "full", on=frozenset())) == 1


# --- row 4 ------------------------------------------------------------------------


def test_probe_DM_432_a_standing_box_is_joined_by_its_next_update(
    tmp_path: Path,
) -> None:
    """The plan of the machine on a box with no such network: ``pair_networks``
    has it to make, and the ``build`` of the dependency and of the product --
    made after it -- have the pair, so their overrides change and ``up``
    recreates by itself. The last step of the box looks for networks left, and
    knows this one."""
    made, _ = planned(tmp_path, "core")
    [points] = deferred(made, "pridem-points")
    [step] = points.steps
    assert isinstance(step, PairNetworks)
    worker = _named("worker", environment={"U": "${COMMS_API_URL:?}"})
    calls = [_read(step.product[0], worker), _read(step.product[1], {})]
    [pair] = [p for p in step.asked if p.endpoint is None]
    missing = FakeCall(
        (
            "docker", "network", "inspect", "--format",
            "{{.Internal}} {{json .Labels}}", "--", pair.network,
        ),
        code=1,
    )  # fmt: skip
    with FakeRunner(*calls, missing, *calls, missing) as runner:
        step.check(context(runner))
        check = step.check(context(runner))  # asked twice, the pair is there once
    assert check.needed and check.would is not None
    assert check.would.params == {"networks": [pair.network]}
    services = {s.name: s for s in deferred(made, "pridem-services")}
    product = deferred(made, "pridem-product")
    builds = [
        found
        for stack in [services["comms"], *product]
        for found in stack.steps
        if isinstance(found, Build)
    ]
    assert {b.compose.entry for b in builds} >= {"comms", step.product[0].entry}
    assert all(b.points == [pair] for b in builds)
    left = product[-1].steps[-1]
    assert isinstance(left, PairNetworksLeft) and left.now == {pair.network}


# --- row 5 ------------------------------------------------------------------------


def test_probe_DM_432_the_network_is_internal(tmp_path: Path) -> None:
    """The machine makes it ``--internal`` with its labels, before any stack,
    and reads it back; one of that name that is not internal is refused. The
    override opens no port and declares the network, never makes it."""
    shop = _named("app", "worker")
    found: list[Pair] = []
    step, calls = _step(tmp_path, shop, {}, found)
    line = f"true {LABELS}"
    with FakeRunner(*calls, _seen(), CREATE, _seen(line)) as runner:
        ctx = context(runner)
        check = step.check(ctx)
        step.act(ctx, check)
        assert step.verify(ctx, check).fact == {"networks": [NETWORK]}
    open_ = _seen(f"false {LABELS}")
    with (
        FakeRunner(*calls, open_) as runner,
        pytest.raises(StepFailed, match="not-internal"),
    ):
        step.check(context(runner))
    mail = _named("mail-api", environment={})
    for compose, services in (
        (_compose(_shop(), "shop", tmp_path), shop),
        (_compose(_mailer(), "mailer", tmp_path), mail),
    ):
        override = _override(compose, services, found)
        assert override["networks"][KEY] == {"name": NETWORK, "external": True}
        assert "ports" not in json.dumps(override)


# --- rows 6 and 7 -----------------------------------------------------------------

LS = (
    "docker", "network", "ls", "--filter", "label=pridem.point",
    "--format", "{{.Name}}",
)  # fmt: skip
HELD = ("docker", "network", "inspect", "--format", "{{.Name}} {{len .Containers}}")


def test_probe_DM_432_doctor_is_empty(tmp_path: Path) -> None:
    """The box after its deploy: ``check`` of both steps finds nothing to do
    -- and asked twice it says the same, the pairs once."""
    shop = _named("app", "worker")
    stand: list[Pair] = []
    step, calls = _step(tmp_path, shop, {}, stand)
    line = _seen(f"true {LABELS}")
    with FakeRunner(*calls, line, *calls, line) as runner:
        ctx = context(runner)
        assert not step.check(ctx).needed
        assert not step.check(ctx).needed
    assert [p.network for p in stand] == [NETWORK]
    with FakeRunner(FakeCall(LS, lines=stdout(NETWORK))) as runner:
        assert not PairNetworksLeft(stand).check(context(runner)).needed


def test_probe_DM_432_a_network_nobody_uses_is_removed(tmp_path: Path) -> None:
    """Of the networks the machine labelled: the one of a pair of now stays,
    empty or not; the one that holds a container stays; the empty one of no
    pair is removed and read back. Still there -- red."""
    stand = _stand(tmp_path, _named("worker"))
    gone, busy = "pridem-pt-dead0000", "pridem-pt-held0000"
    seen = [
        FakeCall(LS, lines=stdout(gone, busy, NETWORK)),
        FakeCall((*HELD, "--", gone, busy), lines=stdout(f"{gone} 0", f"{busy} 1")),
    ]
    removed = [
        FakeCall(LS, lines=stdout(busy, NETWORK)),
        FakeCall((*HELD, "--", busy), lines=stdout(f"{busy} 1")),
    ]
    step = PairNetworksLeft(stand)
    take = FakeCall(("docker", "network", "rm", "--", gone))
    with FakeRunner(*seen, take, *removed) as runner:
        ctx = context(runner)
        check = step.check(ctx)
        assert check.needed and check.would is not None
        assert check.would.params == {"networks": [gone]}
        step.act(ctx, check)
        assert step.verify(ctx, check).fact == {"removed": [gone]}
    with (
        FakeRunner(*seen, take, *seen) as runner,
        pytest.raises(StepFailed, match="left"),
    ):
        ctx = context(runner)
        check = step.check(ctx)
        step.act(ctx, check)
        step.verify(ctx, check)
