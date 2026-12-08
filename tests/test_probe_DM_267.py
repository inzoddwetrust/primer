"""DM-267: a path of a route -- its own ``max_body`` and a stream both ways.

A path's ``max_body`` has the route's form (``0`` -- no limit) and goes into the
path's ``location`` as ``client_max_body_size``; without it the path keeps the
``server``'s, the route's. ``buffering: false`` is a stream both ways:
``proxy_buffering off`` and ``proxy_request_buffering off``. The ``server``,
``location /`` and a route without paths render as before. The check
``max-body`` (``limits.max_upload_mb`` of the app) reads the routes alone, never
a path. The probe is on tier 3 (a body over the route's limit through the path
of the real nginx of the machine); here the lines, the loader and the check.
"""

import json
import re
from collections.abc import Mapping
from pathlib import Path

import pytest
import yaml
from edge_support import DOMAINS, passport, product

from pridem.conformance.stack import check_max_body
from pridem.stacks.loader import ContractError
from pridem.stacks.routes import DependencyEntry, drift, render
from pridem.stacks.schema import Product, RoutePath, parse_primer_yaml

LINK = "preview-secret-of-the-test"
HSTS_LINE = (
    '    add_header Strict-Transport-Security "max-age=31536000; '
    'includeSubDomains" always;'
)
NOSNIFF_LINE = '    add_header X-Content-Type-Options "nosniff" always;'
PROXIED = [
    "    set $upstream http://blank-app:8000;",
    "    proxy_pass $upstream;",
    "    proxy_http_version 1.1;",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Real-IP $remote_addr;",
    "    proxy_set_header X-Forwarded-For $remote_addr;",
    "    proxy_set_header X-Forwarded-Proto https;",
    "    proxy_set_header X-Forwarded-Host $host;",
    "    proxy_set_header X-Forwarded-Port 443;",
    '    proxy_set_header X-Forwarded-Prefix "";',
    '    proxy_set_header Forwarded "";',
]
"""The body of every proxied ``location`` before its knobs, as nginx gets it."""
PATHS = {
    "/up/": {"max_body": "0", "buffering": False},
    "/small": {"max_body": "5M"},
    "/sse/": {"buffering": False, "read_timeout": "120s"},
}
"""Three paths whose knobs differ: each line belongs to its own path."""


def routes(**api: object) -> dict[str, dict[str, object]]:
    return {
        "frontend": {"to": "frontend:80"},
        "api": {"to": "app:8000", "max_body": "1M", **api},
    }


def rendered(tmp: Path, made: Product, role: str = "test") -> str:
    _, fetched = passport(tmp, role=role)
    assert fetched.passport is not None
    return render(made, fetched.passport, LINK if role == "preview" else None)


def server_of(text: str, domain: str) -> str:
    [block] = [c for c in text.split("server {") if f"server_name {domain};" in c]
    return block


def location(block: str, head: str) -> str:
    """The ``location`` that opens with ``head``, up to its closing brace."""
    found = re.findall(rf"^  {re.escape(head)} \{{\n.*?\n  \}}$", block, re.S | re.M)
    assert len(found) == 1, (head, found)
    return str(found[0])


def server_lines(block: str) -> list[str]:
    """The lines of the ``server`` itself, outside its locations."""
    out: list[str] = []
    inside = False
    for line in block.splitlines():
        if line.startswith("  location "):
            inside = not line.endswith("}")
            continue
        if inside:
            inside = line != "  }"
            continue
        out.append(line)
    return out


def primer_text(paths: Mapping[str, object], **route: object) -> str:
    data = {
        "schema": 1,
        "name": "blank",
        "kind": "product",
        "stacks": {
            "blank": {
                "compose": "docker-compose.yml",
                "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
                "frontend": {"service": "frontend", "port": 80},
            }
        },
        "env": {},
        "host": {
            "domains": ["api"],
            "routes": {"api": {"to": "app:8000", **route, "paths": paths}},
        },
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    return yaml.safe_dump(data)


def refused(paths: Mapping[str, object]) -> list[tuple[str, str]]:
    with pytest.raises(ContractError) as caught:
        parse_primer_yaml(primer_text(paths), "primer.yaml")
    return [(p.code, p.path) for p in caught.value.problems]


def loaded(paths: Mapping[str, object], **route: object) -> Product:
    made = parse_primer_yaml(primer_text(paths, **route), "primer.yaml")
    assert isinstance(made, Product)
    return made


# --- the rendering --------------------------------------------------------------


def test_a_path_with_no_limit_streams_both_ways_and_the_server_keeps_the_route_s(
    tmp_path: Path,
) -> None:
    """``/up/`` -- ``max_body: 0`` and ``buffering: false``: its ``location``
    whole, line by line. The pairs: the ``server`` keeps the route's ``1M``
    once; ``location /`` is the one rendered without paths -- no stream, no
    limit of its own; the frontend's server is untouched."""
    text = rendered(tmp_path, product(routes=routes(paths=PATHS)))
    before = rendered(tmp_path, product(routes=routes()))
    api, was = server_of(text, DOMAINS["api"]), server_of(before, DOMAINS["api"])
    assert location(api, "location /up/") == "\n".join(
        [
            "  location /up/ {",
            *PROXIED,
            "    proxy_buffering off;",
            "    proxy_request_buffering off;",
            "    client_max_body_size 0;",
            HSTS_LINE,
            NOSNIFF_LINE,
            "  }",
        ]
    )
    limits = [line for line in server_lines(api) if "client_max_body_size" in line]
    assert limits == ["  client_max_body_size 1M;"]
    assert server_lines(api) == server_lines(was)
    root = location(api, "location /")
    assert root == location(was, "location /")
    assert "proxy_request_buffering" not in root and "client_max_body_size" not in root
    front = DOMAINS["frontend"]
    assert server_of(text, front) == server_of(before, front)


def test_each_path_has_its_own_knobs_and_none_of_another_s(tmp_path: Path) -> None:
    """Three paths, three sets of lines: a limit without a stream, a stream
    without a limit -- it keeps the server's -- and both. The cut of the loop
    to its first path, or a knob of one path in another's location, shows."""
    api = server_of(
        rendered(tmp_path, product(routes=routes(paths=PATHS))), DOMAINS["api"]
    )
    small = location(api, "location = /small")
    assert "    client_max_body_size 5M;\n" in small
    assert "proxy_buffering" not in small and "proxy_request_buffering" not in small
    sse = location(api, "location /sse/")
    assert "    proxy_request_buffering off;\n" in sse
    assert "    proxy_buffering off;\n" in sse
    assert "    proxy_read_timeout 120s;\n" in sse
    assert "client_max_body_size" not in sse  # the server's 1M holds
    up = location(api, "location /up/")
    assert "    client_max_body_size 0;\n" in up and "proxy_read_timeout" not in up


def test_on_preview_the_limit_and_the_stream_sit_with_the_cookie(
    tmp_path: Path,
) -> None:
    """A ``preview`` box: the path's ``location`` whole -- the cookie's ``if``
    first, then the upstream, the stream, the limit and the response headers
    with ``noindex``: all inside one ``location``."""
    api = server_of(
        rendered(tmp_path, product(routes=routes(paths=PATHS)), "preview"),
        DOMAINS["api"],
    )
    assert location(api, "location /up/") == "\n".join(
        [
            "  location /up/ {",
            f'    if ($cookie_pridem_preview != "{LINK}") {{ return 404; }}',
            *PROXIED,
            "    proxy_buffering off;",
            "    proxy_request_buffering off;",
            "    client_max_body_size 0;",
            HSTS_LINE,
            NOSNIFF_LINE,
            '    add_header X-Robots-Tag "noindex, nofollow" always;',
            "  }",
        ]
    )


def test_a_route_without_a_limit_has_none_in_its_server_a_path_its_own(
    tmp_path: Path,
) -> None:
    """No ``max_body`` on the route: the ``server`` has no limit (nginx's own
    holds); a path with one has it in its ``location`` alone."""
    made = product(
        routes={
            "frontend": {"to": "frontend:80"},
            "api": {"to": "app:8000", "paths": {"/up/": {"max_body": "200M"}}},
        }
    )
    api = server_of(rendered(tmp_path, made), DOMAINS["api"])
    assert not [line for line in server_lines(api) if "client_max_body_size" in line]
    up = location(api, "location /up/")
    assert "    client_max_body_size 200M;\n" in up
    assert "proxy_request_buffering" not in up  # buffering as it is


def test_a_path_of_a_route_into_a_dependency_has_its_limit_and_stream(
    tmp_path: Path,
) -> None:
    """``to: dep-a/svc-b:8080`` (DM-264): the path's ``location`` proxies to
    the dependency's service with the same lines as a path of the product's
    own entry."""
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
                "svc": {
                    "to": "dep-a/svc-b:8080",
                    "max_body": "1M",
                    "paths": {"/up/": {"max_body": "0", "buffering": False}},
                },
            },
        },
        "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
    }
    made = parse_primer_yaml(yaml.safe_dump(data), "primer.yaml")
    assert isinstance(made, Product)
    _, fetched = passport(tmp_path, domains=domains)
    assert fetched.passport is not None
    entries = [DependencyEntry("dep-a", frozenset({"app", "svc-b"}), "app", ("/h",))]
    text = render(made, fetched.passport, None, {"dep-a": entries})
    svc = server_of(text, domains["svc"])
    up = location(svc, "location /up/")
    assert "    set $upstream http://dep-a-svc-b:8080;\n" in up
    assert "    proxy_request_buffering off;\n    client_max_body_size 0;\n" in up
    assert "  client_max_body_size 1M;" in server_lines(svc)


def test_the_same_file_renders_the_same_config(tmp_path: Path) -> None:
    """Rendered twice -- no drift: a box is not reloaded for nothing."""
    made = product(routes=routes(paths=PATHS))
    first = rendered(tmp_path / "a", made)
    assert drift(first, rendered(tmp_path / "b", made)) == []


# --- the loader -----------------------------------------------------------------


@pytest.mark.parametrize("size", ["0", "1", "512k", "1M", "200m", "2G"])
def test_a_path_with_a_limit_alone_loads(size: str) -> None:
    made = loaded({"/up/": {"max_body": size}})
    assert made.host is not None
    assert made.host.routes["api"].paths == {"/up/": RoutePath(max_body=size)}


@pytest.mark.parametrize("size", ["", "1MB", "1M;", " 1M", "-1", "1.5M", "1T", "M"])
def test_a_limit_of_a_path_has_the_form_of_the_route_s(size: str) -> None:
    where = "host.routes.api.paths./up/.max_body"
    assert refused({"/up/": {"max_body": size}}) == [("string_pattern_mismatch", where)]
    # the pair: the route refuses it the same way
    with pytest.raises(ContractError) as caught:
        parse_primer_yaml(primer_text({}, max_body=size), "primer.yaml")
    assert [p.code for p in caught.value.problems] == ["string_pattern_mismatch"]


def test_a_limit_written_as_a_bare_number_is_refused_quoted_it_loads() -> None:
    """In YAML ``max_body: 0`` is a number, not a size: refused for a path
    as for a route (``string_type``) -- the form is a string; the pair:
    ``"0"`` loads, on both."""
    where = "host.routes.api.paths./up/.max_body"
    assert refused({"/up/": {"max_body": 0}}) == [("string_type", where)]
    with pytest.raises(ContractError) as caught:
        parse_primer_yaml(primer_text({}, max_body=0), "primer.yaml")
    assert [p.code for p in caught.value.problems] == ["string_type"]
    made = loaded({"/up/": {"max_body": "0"}}, max_body="0")
    assert made.host is not None
    assert made.host.routes["api"].max_body == "0"
    assert made.host.routes["api"].paths["/up/"].max_body == "0"


def test_a_path_without_a_knob_is_still_refused() -> None:
    """Three knobs now, none of them: still ``S.route-path``; each alone loads."""
    assert [c for c, _ in refused({"/a/": {}})] == ["S.route-path"]
    for knob, value in (
        ("max_body", "1M"),
        ("buffering", False),
        ("read_timeout", "1h"),
    ):
        made = loaded({"/a/": {knob: value}})
        assert made.host is not None and list(made.host.routes["api"].paths) == ["/a/"]


# --- the check max-body ---------------------------------------------------------


def limits(upload: int) -> bytes:
    return json.dumps({"limits": {"max_upload_mb": upload}}).encode()


def test_the_check_max_body_reads_the_route_never_its_path() -> None:
    """A path with no limit (``0``) and one of ``5M`` under a route equal to
    the app's ``max_upload_mb``: nothing. The pair: the same paths under a
    route of ``2M`` -- ``max-body`` of the route, and only of it."""
    paths = {"/up/": {"max_body": "0"}, "/small": {"max_body": "5M"}}
    assert check_max_body(loaded(paths, max_body="1M"), "blank", limits(1)) == []
    [found] = check_max_body(loaded(paths, max_body="2M"), "blank", limits(1))
    assert (found.code, found.params) == (
        "max-body",
        {"route": "api", "max_body": "2M", "max_upload_mb": 1},
    )
