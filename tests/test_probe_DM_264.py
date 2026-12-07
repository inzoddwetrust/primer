"""Probes of DM-264, tier 1: a route of the product into a service of a
dependency on the box, on a domain of its own; a domain of an option off is
not asked.

The product has a dependency and a domain for a page of it (the example of
a dependency ``dep-a`` with a service ``svc-b`` of its own compose,
not its ``app``); ``render`` sees the dependency's entries as
the box does after they are fetched (``DependencyEntry``).
"""

import json
from pathlib import Path

import pytest
import yaml
from edge_support import passport
from test_steps_services import _service

from pridem.events import Json
from pridem.stacks.loader import ContractError
from pridem.stacks.passport import Passport
from pridem.stacks.routes import (
    HSTS,
    DependencyEntry,
    dependency_routes,
    render,
    route_problems,
    targets,
)
from pridem.stacks.schema import Product, Service, parse_primer_yaml
from pridem.steps.base import StepFailed
from pridem.steps.compose import ComposeStack, override_text

DOMAINS = {
    "frontend": "product-a.example.org",
    "api": "api.product-a.example.org",
    "svc": "svc.product-a.example.org",
}
SHA = "a" * 40


def _primer(
    *, svc_when: str | None = None, dependency_when: str | None = None,
    to: str = "dep-a/svc-b:8080",
) -> str:  # fmt: skip
    dependency: dict[str, object] = {
        "repo": "git@github.com:o/dep-a.git",
        "version": ">=1.0,<2",
    }
    if dependency_when is not None:
        dependency["when"] = dependency_when
    svc: object = "svc" if svc_when is None else {"name": "svc", "when": svc_when}
    data = {
        "schema": 1,
        "name": "product-a",
        "kind": "product",
        "options": ["opt_a"],
        "stacks": {
            "product-a": {
                "compose": "docker-compose.yml",
                "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
                "frontend": {"service": "frontend", "port": 80},
            }
        },
        "dependencies": {"dep-a": dependency},
        "env": {},
        "host": {
            "domains": ["frontend", "api", svc],
            "routes": {
                "frontend": {"to": "frontend:80"},
                "api": {"to": "app:8000"},
                "svc": {"to": to, "max_body": "1M"},
            },
        },
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    return yaml.safe_dump(data)


def _product(
    *,
    svc_when: str | None = None,
    dependency_when: str | None = None,
    to: str = "dep-a/svc-b:8080",
) -> Product:
    made = parse_primer_yaml(
        _primer(svc_when=svc_when, dependency_when=dependency_when, to=to),
        "primer.yaml",
    )
    assert isinstance(made, Product)
    return made


def _passport(tmp: Path, domains: dict[str, str], options: list[str]) -> Passport:
    _, fetched = passport(tmp, domains=domains)
    assert fetched.passport is not None
    return fetched.passport.model_copy(update={"options": options})


def _dependency(tmp: Path) -> Service:
    """A service of the tests under the neutral names: ``dep-a``, its one
    entry ``dep-a``."""
    service = _service(tmp)
    [stage] = service.stacks.values()
    return service.model_copy(update={"name": "dep-a", "stacks": {"dep-a": stage}})


def _server(text: str, domain: str) -> str:
    [block] = [c for c in text.split("server {") if f"server_name {domain};" in c]
    return block


DEP_A = [DependencyEntry("dep-a", frozenset({"app", "svc-b"}), "app", ("/h",))]


def test_probe_DM_264_a_route_goes_to_a_named_service_of_a_dependency(
    tmp_path: Path,
) -> None:
    """``to: dep-a/svc-b:8080``: the server of ``svc.<domain>`` proxies
    to ``dep-a-svc-b:8080`` -- the entry of the dependency whose compose
    has the service -- with all the machine sets on a route: HSTS, the
    headers, ``max_body``. The dependency's build gives the service its alias
    on ``pridem``. The pairs: an entry of another name -- its alias; the
    dependency's ``app`` -- its health closed; a service none of its entries
    has -- ``route-target-unknown``; two -- ``route-ambiguous``."""
    made = _product()
    text = render(made, _passport(tmp_path, DOMAINS, []), None, {"dep-a": DEP_A})
    block = _server(text, "svc.product-a.example.org")
    assert "set $upstream http://dep-a-svc-b:8080;" in block
    assert f'add_header Strict-Transport-Security "{HSTS}" always;' in block
    assert "client_max_body_size 1M;" in block
    assert "location = /h" not in block  # not the app: no health of it here
    # the alias in the dependency's override
    compose = ComposeStack(
        _dependency(tmp_path), "dep-a", tmp_path / "r", "v1.0.0", SHA, tmp_path
    )
    document: dict[str, Json] = {
        "services": {"app": {"image": "a"}, "svc-b": {"image": "a"}}
    }
    routed = dependency_routes(made, [])["dep-a"]
    found = json.loads(
        override_text(
            compose, document, proxy=False, references=document, routed=routed
        )
    )
    aliases = found["services"]["svc-b"]["networks"]["pridem"]["aliases"]
    assert aliases == ["dep-a-svc-b"]
    # an entry of another name: its own alias
    other = [DependencyEntry("entry-x", frozenset({"svc-b"}))]
    [target] = [
        t
        for n, t in targets(made, on=[], dependencies={"dep-a": other}).items()
        if n == "svc"
    ]
    assert target.alias == "entry-x-svc-b"
    # the dependency's app: its health closed
    to_app = _product(to="dep-a/app:9000")
    text = render(
        to_app, _passport(tmp_path / "a", DOMAINS, []), None, {"dep-a": DEP_A}
    )
    assert "location = /h { return 404; }" in _server(text, "svc.product-a.example.org")
    # none, two
    with pytest.raises(StepFailed) as caught:
        targets(
            made,
            on=[],
            dependencies={"dep-a": [DependencyEntry("dep-a", frozenset({"app"}))]},
        )
    assert caught.value.reason.code.endswith("route-target-unknown")
    two = [*DEP_A, DependencyEntry("dep-a-2", frozenset({"svc-b"}))]
    with pytest.raises(StepFailed) as caught:
        targets(made, on=[], dependencies={"dep-a": two})
    assert caught.value.reason.code.endswith("route-ambiguous")


def test_probe_DM_264_a_domain_of_an_option_off_is_not_asked(tmp_path: Path) -> None:
    """``{name: svc, when: opt_a}``: the option off -- the passport
    carries no ``svc``, no server is rendered for it, no alias is given, and
    nothing is refused; on -- the route as any. The pair: the option off and
    the passport carrying ``svc`` all the same -- ``domain-off``."""
    made = _product(svc_when="opt_a", dependency_when="opt_a")
    without = {k: v for k, v in DOMAINS.items() if k != "svc"}
    off = _passport(tmp_path / "off", without, [])
    text = render(made, off, None, {})
    assert "svc.product-a.example.org" not in text
    assert dependency_routes(made, []) == {}
    assert route_problems(made, off, installed=[]) == []
    on = _passport(tmp_path / "on", DOMAINS, ["opt_a"])
    text = render(made, on, None, {"dep-a": DEP_A})
    assert "http://dep-a-svc-b:8080" in _server(text, "svc.product-a.example.org")
    # the pair: off, the domain all the same
    stray = _passport(tmp_path / "stray", DOMAINS, [])
    assert route_problems(made, stray, installed=[]) == [
        ("domain-off", {"domain": "svc", "option": "opt_a"})
    ]


def test_probe_DM_264_a_route_into_a_dependency_switched_off_is_refused(
    tmp_path: Path,
) -> None:
    """A route into a dependency under ``when: opt_a`` on a domain not
    under it -- ``R38.route-when`` (the loader); into a dependency the product
    does not have -- ``R4.route-dependency``; a route on whose dependency
    the box does not install (its edition has none) --
    ``route-dependency-off`` before the plan. The pair: both under the same
    option -- loaded."""
    with pytest.raises(ContractError) as caught:
        _product(dependency_when="opt_a")
    assert [p.code for p in caught.value.problems] == ["R38.route-when"]
    with pytest.raises(ContractError) as caught:
        _product(to="nope/app:80")
    assert [p.code for p in caught.value.problems] == ["R4.route-dependency"]
    made = _product()
    given = _passport(tmp_path, DOMAINS, [])
    assert route_problems(made, given, installed=[]) == [
        ("route-dependency-off", {"route": "svc", "dependency": "dep-a"})
    ]
    assert route_problems(made, given, installed=["dep-a"]) == []
    assert _product(svc_when="opt_a", dependency_when="opt_a").host is not None


def test_a_domain_of_an_option_off_is_no_missing_value(tmp_path: Path) -> None:
    """The environment of the product asks the domains of ``host.domains``
    the passport lacks -- not one of an option off (DM-264). The pair: the
    option on and the passport without it -- ``domains.svc`` missing."""
    from pridem.stacks.env import resolve
    from pridem.stacks.seams import SeamMemory

    made = _product(svc_when="opt_a", dependency_when="opt_a")
    without = {k: v for k, v in DOMAINS.items() if k != "svc"}
    off = _passport(tmp_path / "off", without, [])
    assert "domains.svc" not in resolve(made, made, off, {}, SeamMemory()).missing
    on = _passport(tmp_path / "on", without, ["opt_a"])
    assert "domains.svc" in resolve(made, made, on, {}, SeamMemory()).missing
