"""DM-271: a route with ``only: true`` opens its paths alone.

Every path of ``paths`` is proxied as any path (DM-147, DM-267); ``/`` among
them is the exact root (``location = /``); ``location /`` is a wall -- nginx
answers 404 itself, with the route's response headers, the app never sees the
request; a prefix ``/p/`` without its exact twin gets a wall ``location = /p``
(nginx would redirect it to the prefix with a 301). The preview link, the
closed ``health`` and ``ready``, the ``server`` and the other routes are as
before; without ``only`` the route renders byte for byte as before.

The loader: ``only`` is a knob as ``true`` alone; with it a path may have no
knob and may be ``/``, without it both are ``S.route-path`` as before (the
check moved from the path to its route); ``only: true`` with no path, or on a
route to a frontend without ``/`` (the step ``frontend`` asks ``/``), is
``S.route-only``. The probe is on tier 3; here the lines and the loader.
"""

from collections.abc import Mapping
from pathlib import Path

import pytest
import yaml
from edge_support import DOMAINS, passport, product
from test_probe_DM_267 import (
    HSTS_LINE,
    LINK,
    NOSNIFF_LINE,
    PROXIED,
    location,
    rendered,
    server_lines,
    server_of,
)

from pridem.stacks.loader import ContractError
from pridem.stacks.routes import DependencyEntry, drift, render
from pridem.stacks.schema import Product, parse_primer_yaml

NOINDEX_LINE = '    add_header X-Robots-Tag "noindex, nofollow" always;'
WALL = ["    return 404;", "  }"]
COOKIE = f'    if ($cookie_pridem_preview != "{LINK}") {{ return 404; }}'
PATHS: dict[str, dict[str, object]] = {
    "/": {},
    "/a/": {},
    "/b": {"read_timeout": "120s"},
}
"""The exact root, a prefix without its twin, an exact path with a knob."""


def routes(api: Mapping[str, object]) -> dict[str, dict[str, object]]:
    return {
        "frontend": {"to": "frontend:80"},
        "api": {"to": "app:8000", "max_body": "1M", **api},
    }


def api_of(tmp: Path, api: Mapping[str, object], role: str = "test") -> str:
    return server_of(rendered(tmp, product(routes=routes(api)), role), DOMAINS["api"])


# --- the rendering --------------------------------------------------------------


def test_only_proxies_its_paths_and_walls_the_rest(tmp_path: Path) -> None:
    """``/`` -- ``location = /``, proxied with no knob; ``/a/`` proxied and
    ``/a`` a wall; ``/b`` proxied with its timeout; ``location /`` a wall with
    the route's headers, whole. The pairs: the ``server``'s own lines, the
    closed ``health`` and ``ready`` and the frontend's server are those of the
    route without ``only``, whose ``location /`` is proxied."""
    walled = api_of(tmp_path / "w", {"only": True, "paths": PATHS})
    before = api_of(tmp_path / "b", {})
    assert location(walled, "location = /") == "\n".join(
        ["  location = / {", *PROXIED, HSTS_LINE, NOSNIFF_LINE, "  }"]
    )
    assert location(walled, "location /a/") == "\n".join(
        ["  location /a/ {", *PROXIED, HSTS_LINE, NOSNIFF_LINE, "  }"]
    )
    assert "    proxy_read_timeout 120s;\n" in location(walled, "location = /b")
    assert location(walled, "location = /a") == "\n".join(
        ["  location = /a {", HSTS_LINE, NOSNIFF_LINE, *WALL]
    )
    assert location(walled, "location /") == "\n".join(
        ["  location / {", HSTS_LINE, NOSNIFF_LINE, *WALL]
    )
    assert server_lines(walled) == server_lines(before)
    for closed in (
        "  location = /h { return 404; }",
        "  location = /r { return 404; }",
    ):
        assert closed in walled.splitlines() and closed in before.splitlines()
    assert "proxy_pass" in location(before, "location /")  # the pair
    assert "return 404;" not in location(before, "location /")
    texts = [
        rendered(tmp_path / n, product(routes=routes(a)))
        for n, a in (("x", {"only": True, "paths": PATHS}), ("y", {}))
    ]
    front = DOMAINS["frontend"]
    assert server_of(texts[0], front) == server_of(texts[1], front)


def test_on_preview_the_link_is_as_before_the_wall_has_noindex(tmp_path: Path) -> None:
    """A ``preview`` box: the link's location and its ``302 /`` as on a route
    without ``only``; the wall carries ``noindex`` and no cookie -- it answers
    404 to all; the exact root has the cookie as every proxied path."""
    walled = api_of(tmp_path / "w", {"only": True, "paths": PATHS}, "preview")
    before = api_of(tmp_path / "b", {}, "preview")
    link = "location = /__pridem/preview"
    assert location(walled, link) == location(before, link)
    assert location(walled, "location /") == "\n".join(
        ["  location / {", HSTS_LINE, NOSNIFF_LINE, NOINDEX_LINE, *WALL]
    )
    assert location(walled, "location = /") == "\n".join(
        ["  location = / {", COOKIE, *PROXIED, HSTS_LINE, NOSNIFF_LINE, NOINDEX_LINE]
        + ["  }"]
    )


def test_a_prefix_with_its_exact_twin_has_no_wall_two_prefixes_two(
    tmp_path: Path,
) -> None:
    """``/a/`` and ``/a`` both declared: ``/a`` is proxied, no wall; ``/c/``
    and ``/d/e/`` without twins -- a wall each."""
    paths: dict[str, object] = {"/a": {}, "/a/": {}, "/c/": {}, "/d/e/": {}}
    walled = api_of(tmp_path, {"only": True, "paths": paths})
    assert "proxy_pass" in location(walled, "location = /a")
    for head in ("location = /c", "location = /d/e"):
        assert location(walled, head).endswith("\n".join(WALL)), head


def test_without_only_nothing_of_it_is_written(tmp_path: Path) -> None:
    """The same paths but ``/`` without ``only``: no wall anywhere, no
    ``location = /a``, ``location /`` proxied (and ``/`` itself is the
    loader's refusal, below)."""
    paths = {"/a/": {"read_timeout": "1h"}}
    plain = api_of(tmp_path, {"paths": paths})
    assert "    return 404;\n" not in plain
    assert "location = /a {" not in plain
    assert "proxy_pass" in location(plain, "location /")


def test_a_route_into_a_dependency_walls_the_same(tmp_path: Path) -> None:
    """``to: dep-a/svc-b:8080`` with ``only``: the paths proxy to the
    dependency's service, the rest is a wall, the dependency's app health
    closed as before."""
    domains = {"api": "api.product-a.example.org", "svc": "svc.product-a.example.org"}
    data = {
        "schema": 1,
        "name": "product-a",
        "kind": "product",
        "stacks": {
            "product-a": {
                "compose": "docker-compose.yml",
                "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
            }
        },
        "dependencies": {
            "dep-a": {"repo": "git@github.com:o/dep-a.git", "version": ">=1.0,<2"}
        },
        "env": {},
        "host": {
            "domains": ["api", "svc"],
            "routes": {
                "api": {"to": "app:8000"},
                "svc": {"to": "dep-a/app:8080", "only": True, "paths": {"/": {}}},
            },
        },
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    made = parse_primer_yaml(yaml.safe_dump(data), "primer.yaml")
    assert isinstance(made, Product)
    _, fetched = passport(tmp_path, domains=domains)
    assert fetched.passport is not None
    entries = [DependencyEntry("dep-a", frozenset({"app"}), "app", ("/hd",))]
    svc = server_of(
        render(made, fetched.passport, None, {"dep-a": entries}), domains["svc"]
    )
    assert "    set $upstream http://dep-a-app:8080;\n" in location(svc, "location = /")
    assert location(svc, "location /").endswith("\n".join(WALL))
    assert "  location = /hd { return 404; }" in svc.splitlines()


def test_the_same_file_renders_the_same_config(tmp_path: Path) -> None:
    made = product(routes=routes({"only": True, "paths": PATHS}))
    first = rendered(tmp_path / "a", made)
    assert drift(first, rendered(tmp_path / "b", made)) == []


# --- the loader -----------------------------------------------------------------


def primer_text(api: Mapping[str, object], *, front: bool = False) -> str:
    stage: dict[str, object] = {
        "compose": "docker-compose.yml",
        "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
    }
    if front:
        stage["frontend"] = {"service": "web", "port": 80}
    data = {
        "schema": 1,
        "name": "product-a",
        "kind": "product",
        "stacks": {"product-a": stage},
        "env": {},
        "host": {"domains": ["api"], "routes": {"api": dict(api)}},
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    return yaml.safe_dump(data)


def refused(api: Mapping[str, object], **kw: bool) -> list[tuple[str, str]]:
    with pytest.raises(ContractError) as caught:
        parse_primer_yaml(primer_text(api, **kw), "primer.yaml")
    return [(p.code, p.path) for p in caught.value.problems]


def loads(api: Mapping[str, object], **kw: bool) -> Product:
    made = parse_primer_yaml(primer_text(api, **kw), "primer.yaml")
    assert isinstance(made, Product)
    return made


TO_APP = {"to": "app:8000"}
TO_WEB = {"to": "web:80"}
AT = "host.routes.api.paths"


def test_only_is_a_knob_as_true_alone() -> None:
    """``only: false`` -- one way to say one thing: the field layer refuses
    it; the pair: ``only: true`` loads."""
    assert refused({**TO_APP, "only": False, "paths": {"/a": {}}}) == [
        ("literal_error", "host.routes.api.only")
    ]
    made = loads({**TO_APP, "only": True, "paths": {"/a": {}}})
    assert made.host is not None and made.host.routes["api"].only is True


@pytest.mark.parametrize("paths", [None, {}])
def test_only_with_no_path_is_refused(paths: dict[str, object] | None) -> None:
    api = {**TO_APP, "only": True, **({} if paths is None else {"paths": paths})}
    assert refused(api) == [("S.route-only", AT)]


def test_a_path_with_no_knob_and_the_root_need_only() -> None:
    """Without ``only``: a path with no knob and ``/`` are ``S.route-path`` at
    the path, as before; with it both load."""
    assert refused({**TO_APP, "paths": {"/a/": {}}}) == [("S.route-path", f"{AT}./a/")]
    assert refused({**TO_APP, "paths": {"/": {"read_timeout": "1h"}}}) == [
        ("S.route-path", f"{AT}./")
    ]
    made = loads({**TO_APP, "only": True, "paths": {"/": {}, "/a/": {}}})
    assert made.host is not None
    assert list(made.host.routes["api"].paths) == ["/", "/a/"]


def test_a_route_to_a_frontend_with_only_opens_the_root() -> None:
    """The step ``frontend`` asks ``/`` of the front's domain: ``only`` there
    without ``/`` -- ``S.route-only``; the pair: the same route with ``/``
    loads, and a route to the app without ``/`` loads (the probe's)."""
    assert refused({**TO_WEB, "only": True, "paths": {"/a/": {}}}, front=True) == [
        ("S.route-only", AT)
    ]
    loads({**TO_WEB, "only": True, "paths": {"/": {}, "/a/": {}}}, front=True)
    loads({**TO_APP, "only": True, "paths": {"/a/": {}}}, front=True)
    # the front is its pair (service, port): the service or the port alone is not
    for to in ("web:81", "app:80"):
        loads({"to": to, "only": True, "paths": {"/a/": {}}}, front=True)


def test_a_path_under_what_the_machine_closes_is_refused_under_only_too() -> None:
    """``R4.route-path-closed`` as before: ``only`` opens no closed path."""
    found = refused({**TO_APP, "only": True, "paths": {"/h": {}, "/a": {}}})
    assert found == [("R4.route-path-closed", f"{AT}./h")]
