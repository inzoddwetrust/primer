"""The host of a product as nginx sees it (TZ 7.3; contract 3 rules 4, 15).

``host.routes`` is the whole dictionary of the host: a route is named by a
domain of ``host.domains`` and has exactly ``to``, ``max_body``,
``read_timeout``, ``paths`` and ``only``; a path of ``paths`` has exactly
``read_timeout``, ``buffering: false`` and ``max_body``; ``headers`` has
exactly ``csp``.
The loader refuses any other key (``Strict`` models), so an unknown knob is
red before a step runs.

A path (DM-147) is a ``location`` of its own on the route's domain, for long
connections -- long-poll and server-sent events: one with ``/`` at the end is a
prefix (``location /p/``), one without an exact address (``location = /p``).
It is ``location /`` in all but its knobs: the same upstream, request
headers, preview cookie and response headers -- ``_proxied`` writes both -- its
own ``proxy_read_timeout`` (else the route's: a location inherits none from its
sibling); with ``buffering: false`` a stream both ways (DM-267) --
``proxy_buffering off`` for the response and ``proxy_request_buffering off``
for the request body, which goes to the app as nginx reads it and never into a
temporary file (``proxy_http_version 1.1``: a chunked body is not buffered
either); with ``max_body`` its own ``client_max_body_size`` (``0`` -- none),
else the one of the ``server``, the route's. A path never routes elsewhere (no
``to``) and never opens what the machine closes (``R4.route-path-closed``).

A route with ``only: true`` (DM-271) opens its paths alone: ``location /`` is a
wall -- nginx answers 404 itself, with the route's response headers, and the
app never sees the request. ``/`` among its paths is the exact root
(``location = /``). A prefix ``/p/`` without its exact twin ``/p`` gets a wall
``location = /p`` too: nginx redirects ``/p`` to ``/p/`` with a 301 for a prefix
location that proxies (``auto_redirect``), and a closed domain names no
neighbour. The preview link, the closed ``health`` and ``ready`` and HTTP to
HTTPS stay as on any route; without ``only`` nothing of this is written.

``to: <service>:<port>`` names no stack: its target is the entry of ``stacks``
that declares that pair as its ``app`` or its ``frontend``. None -- the route
leads nowhere; two -- it is ambiguous; both are red before ``act``. The target
is reached at ``<entry>-<service>`` on the network ``pridem`` (``alias``):
two entries with an ``app`` service are two aliases.

``to: <dependency>/<service>:<port>`` (DM-264) goes to a service of a
dependency on the box: the entry of the dependency whose compose has that
service -- known on the box once the dependencies are fetched
(``DependencyEntry``), the port on the route's word. The dependency's
``build`` gives that service its alias ``<entry>-<service>``; ``health`` and
``ready`` are closed when it is the dependency's ``app``. Everything else of
the route is the same. A domain of ``host.domains`` under ``when: <option>``
off has no route and no server: the passport carries no domain for it.

``render`` writes the nginx config of the box from the routes, the passport's
domains and its role. What the machine always sets is not a knob: HTTP to
HTTPS with 301 and the ACME challenge on port 80; HSTS, ``X-Content-Type-
Options``, gzip on every route; a default server that answers no unknown
host. A ``preview`` box (contract 1 rule 10) also sets ``noindex`` on every
route and lets in only a browser that came by the link with the secret: the
link sets a cookie, a request without it is 404. The link's request carries
the secret in its query, so it is never in the access log: its location has
``access_log off`` on 443 and, for a link opened over http, on port 80, where
it is redirected to https.

In front of nginx stands Cloudflare's proxy, on every domain (the owner's word
30.12), or nobody. The person's address is ``$remote_addr`` either way
(DM-435): nginx's module ``realip`` puts there what ``CF-Connecting-IP`` says
when the connection is out of Cloudflare's networks (``real_ip``; the list is
the box's, ``steps/cloudflare.py``) and leaves the address of the connection
when it is not -- a header anybody can send is believed from nobody else. So
``X-Real-IP`` and ``X-Forwarded-For`` are that address alone, and so is the
access log: whatever a client sent in its own never reaches the app. A header
of Cloudflare's that is absent or no address leaves the node's address.

``/health`` and ``/ready`` are not seen from outside (protocol 9.3): a route
to an ``app`` answers 404 itself on that app's ``health`` and ``ready`` paths,
before anything is proxied (``location =``); the machine reads them on the
network ``pridem``. A path that could read as more than a path in the config
(``path-unsafe``) is refused before it is rendered.

``normalized`` is the config as nginx would read it -- comments, empty lines
and runs of blanks are not drift; a domain, a header, an order is.
"""

import difflib
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from pridem.events import Json
from pridem.stacks.cloudflare import HEADER, INITIAL
from pridem.stacks.options import switched_on
from pridem.stacks.passport import Passport
from pridem.stacks.schema import (
    MACHINE_PATHS,
    Product,
    Route,
    domain_when,
    route_target,
)
from pridem.steps.base import StepFailed

CERT = "/etc/pridem/certs/fullchain.pem"
KEY = "/etc/pridem/certs/privkey.pem"
ACME_ROOT = "/var/www/acme"
PREVIEW_PATH = f"{MACHINE_PATHS}/preview"
PREVIEW_COOKIE = "pridem_preview"
HSTS = "max-age=31536000; includeSubDomains"
GZIP_TYPES = "text/css application/javascript application/json image/svg+xml text/plain"
_UNSAFE = re.compile(r'["$\\\n\r]')
_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
_COMMENT = re.compile(r"#.*$")
_BLANKS = re.compile(r"\s+")


@dataclass(frozen=True)
class Target:
    """Where a route goes: an entry of ``stacks`` -- or of a dependency's
    (``dependency``, DM-264) -- its service and port."""

    entry: str
    service: str
    port: int
    closed: tuple[str, ...] = ()
    """Paths nginx answers 404 itself: ``health`` and ``ready`` of an ``app``."""
    dependency: str | None = None

    @property
    def alias(self) -> str:
        return alias(self.entry, self.service)


@dataclass(frozen=True)
class DependencyEntry:
    """An entry of a dependency on the box, as a route sees it (DM-264): the
    services of its compose, and its ``app`` with the paths of its health."""

    entry: str
    services: frozenset[str]
    app: str | None = None
    closed: tuple[str, ...] = ()


def alias(entry: str, service: str) -> str:
    """The name of a stack's service on the network ``pridem`` (TZ 7.3)."""
    return f"{entry}-{service}"


def _declared(product: Product) -> list[Target]:
    found: list[Target] = []
    for entry, stage in product.stacks.items():
        if stage.app is not None:
            app = stage.app
            paths = tuple(dict.fromkeys((app.health, app.ready)))  # one if the same
            found.append(Target(entry, app.service, app.port, paths))
        if stage.frontend is not None:
            found.append(Target(entry, stage.frontend.service, stage.frontend.port))
    return found


def live_routes(product: Product, on: Collection[str] | None) -> dict[str, Route]:
    """The routes of ``product`` whose domain is wanted: one under ``when`` of
    an option off has none (DM-264); ``on`` ``None`` -- every route."""
    host = product.host
    routes: dict[str, Route] = dict(host.routes) if host is not None else {}
    if on is None:
        return routes
    whens = domain_when(host)
    return {n: r for n, r in routes.items() if whens.get(n) in (None, *on)}


def dependency_routes(
    product: Product, on: Collection[str] | None = None
) -> dict[str, set[str]]:
    """The services of each dependency a route of ``product`` goes to."""
    out: dict[str, set[str]] = {}
    for route in live_routes(product, on).values():
        dependency, service, _ = route_target(route)
        if dependency is not None:
            out.setdefault(dependency, set()).add(service)
    return out


def _into(
    name: str,
    route: Route,
    entries: Sequence[DependencyEntry],
) -> Target:
    dependency, service, port = route_target(route)
    found = [e for e in entries if service in e.services]
    if not found:
        raise StepFailed("route-target-unknown", {"route": name, "to": route.to})
    if len(found) > 1:
        names: list[Json] = [e.entry for e in found]
        raise StepFailed(
            "route-ambiguous", {"route": name, "to": route.to, "stacks": names}
        )
    entry = found[0]
    closed = entry.closed if entry.app == service else ()
    return Target(entry.entry, service, port, closed, dependency)


def targets(
    product: Product,
    *,
    on: Collection[str] | None = None,
    dependencies: Mapping[str, Sequence[DependencyEntry]] | None = None,
) -> dict[str, Target]:
    """The target of every route of ``product``, by route (domain) name: the
    routes of the domains wanted (``on``); a route into a dependency only
    with ``dependencies`` known -- on the box, after they are fetched."""
    declared = _declared(product)
    out: dict[str, Target] = {}
    for name, route in live_routes(product, on).items():
        dependency, service, port = route_target(route)
        if dependency is not None:
            if dependencies is not None:
                out[name] = _into(name, route, dependencies.get(dependency, ()))
            continue
        found = [t for t in declared if (t.service, t.port) == (service, port)]
        if not found:
            raise StepFailed("route-target-unknown", {"route": name, "to": route.to})
        if len(found) > 1:
            entries: list[Json] = [t.entry for t in found]
            raise StepFailed(
                "route-ambiguous", {"route": name, "to": route.to, "stacks": entries}
            )
        out[name] = found[0]
    return out


def routed_services(product: Product, entry: str) -> list[str]:
    """The services of ``entry`` some route goes to: they need an alias."""
    return sorted({t.service for t in targets(product).values() if t.entry == entry})


def _closed(name: str, target: Target) -> list[str]:
    """The ``location`` of every path of ``target`` nginx answers itself: a
    path is written into the config as it is, so one that could read as more
    than a path is refused."""
    lines: list[str] = []
    for path in target.closed:
        if not _PATH.fullmatch(path):
            raise StepFailed("path-unsafe", {"route": name, "path": path})
        lines.append(f"  location = {path} {{ return 404; }}")
    return lines


def _proxied(
    head: str,
    target: Target,
    read_timeout: str | None,
    buffering: bool,
    inner: list[str],
    secret: str | None,
    max_body: str | None = None,
) -> list[str]:
    """One proxied ``location`` -- ``location /`` or a path's: what reaches the
    app and what comes back is the same in each (DM-147). ``buffering`` off --
    a stream both ways; ``max_body`` -- a path's own limit of the body
    (DM-267)."""
    lines = [f"  {head} {{"]
    if secret is not None:
        lines.append(
            f'    if ($cookie_{PREVIEW_COOKIE} != "{secret}") {{ return 404; }}'
        )
    lines += [
        f"    set $upstream http://{target.alias}:{target.port};",
        "    proxy_pass $upstream;",
        "    proxy_http_version 1.1;",
        "    proxy_set_header Host $host;",
        "    proxy_set_header X-Real-IP $remote_addr;",
        "    proxy_set_header X-Forwarded-For $remote_addr;",
        "    proxy_set_header X-Forwarded-Proto https;",
        # what the client says of the edge is the edge's to say (DM-93, R2-S11):
        # its own host and port; the prefix and Forwarded never reach the app
        "    proxy_set_header X-Forwarded-Host $host;",
        "    proxy_set_header X-Forwarded-Port 443;",
        '    proxy_set_header X-Forwarded-Prefix "";',
        '    proxy_set_header Forwarded "";',
    ]
    if read_timeout is not None:
        lines.append(f"    proxy_read_timeout {read_timeout};")
    if not buffering:
        lines.append("    proxy_buffering off;")
        lines.append("    proxy_request_buffering off;")
    if max_body is not None:
        lines.append(f"    client_max_body_size {max_body};")
    return [*lines, *inner, "  }"]


def _paths(name: str, route: Route) -> list[tuple[str, str | None, bool, str | None]]:
    """``(head of the location, read timeout, buffering, max body)`` of every
    path of ``route``, in the file's order; a path is written into the config
    as it is, so one that could read as more than a path is refused. No
    ``max_body`` of its own -- ``None``: the ``server``'s holds. ``/`` is a
    path of a route with ``only: true`` alone (the loader's
    ``_r4_route_only``): the exact root."""
    out: list[tuple[str, str | None, bool, str | None]] = []
    for path, knobs in route.paths.items():
        if not _PATH.fullmatch(path):
            raise StepFailed("path-unsafe", {"route": name, "path": path})
        prefix = path.endswith("/") and path != "/"
        head = f"location {path}" if prefix else f"location = {path}"
        timeout = knobs.read_timeout or route.read_timeout
        out.append((head, timeout, knobs.buffering is None, knobs.max_body))
    return out


def _wall(head: str, inner: list[str]) -> list[str]:
    """A ``location`` nginx answers 404 itself, with the route's response
    headers (DM-271): the form of the closed ``health`` and ``ready``."""
    return [f"  {head} {{", *inner, "    return 404;", "  }"]


def _walls(route: Route) -> list[str]:
    """The exact address of every prefix of ``route`` without its exact twin
    (``/p`` of ``/p/``): nginx would answer it 301 to the prefix."""
    return [
        f"location = {path[:-1]}"
        for path in route.paths
        if path.endswith("/") and path != "/" and path[:-1] not in route.paths
    ]


def _quoted(name: str, value: str) -> str:
    if _UNSAFE.search(value):
        raise StepFailed("header-unsafe", {"header": name})
    return f'"{value}"'


def _headers(product: Product, preview: bool) -> list[str]:
    lines = [
        f"add_header Strict-Transport-Security {_quoted('hsts', HSTS)} always;",
        'add_header X-Content-Type-Options "nosniff" always;',
    ]
    headers = product.host.headers if product.host is not None else None
    if headers is not None and headers.csp is not None:
        csp = _quoted("csp", headers.csp)
        lines.append(f"add_header Content-Security-Policy {csp} always;")
    if preview:
        lines.append('add_header X-Robots-Tag "noindex, nofollow" always;')
    return lines


def _server(
    name: str,
    domain: str,
    route: Route,
    target: Target,
    headers: list[str],
    secret: str | None,
) -> list[str]:
    # add_header in a location hides the server's: every location repeats them
    inner = [f"    {line}" for line in headers]
    lines = [
        "server {",
        "  listen 443 ssl;",
        f"  server_name {domain};",
        f"  ssl_certificate {CERT};",
        f"  ssl_certificate_key {KEY};",
        "  gzip on;",
        f"  gzip_types {GZIP_TYPES};",
        "  resolver 127.0.0.11 valid=10s ipv6=off;",
    ]
    if route.max_body is not None:
        lines.append(f"  client_max_body_size {route.max_body};")
    if secret is not None:
        cookie = f"{PREVIEW_COOKIE}={secret}; Path=/; Secure; HttpOnly; SameSite=Lax"
        lines += [
            f"  location = {PREVIEW_PATH} {{",
            "    access_log off;  # the query holds the preview secret",
            f'    if ($arg_k != "{secret}") {{ return 404; }}',
            f'    add_header Set-Cookie "{cookie}" always;',
            *inner,
            "    return 302 /;",
            "  }",
        ]
    # what the machine reads of the app it reads on the network pridem, never
    # here (protocol 9.3); an exact location wins over the prefix / in nginx
    lines += _closed(name, target)
    for head, timeout, buffering, max_body in _paths(name, route):
        lines += _proxied(head, target, timeout, buffering, inner, secret, max_body)
    if route.only:  # the paths alone (DM-271): anything else is a wall
        for head in _walls(route):
            lines += _wall(head, inner)
        lines += _wall("location /", inner)
    else:
        lines += _proxied("location /", target, route.read_timeout, True, inner, secret)
    return [*lines, "}"]


def real_ip(networks: Sequence[str]) -> list[str]:
    """Whose word on the person's address nginx takes (DM-435): of the whole
    ``http``, so of every server on 443 and on 80."""
    return [*(f"set_real_ip_from {n};" for n in networks), f"real_ip_header {HEADER};"]


def render(
    product: Product,
    passport: Passport,
    secret: str | None,
    dependencies: Mapping[str, Sequence[DependencyEntry]] | None = None,
    cloudflare: Sequence[str] = INITIAL,
) -> str:
    """The nginx config of the box. ``cloudflare`` -- Cloudflare's networks as
    the box knows them (DM-435). ``secret`` -- the preview link's, on a
    ``preview`` box; ``None`` elsewhere. ``dependencies`` -- the entries of the
    dependencies on the box, for a route into one (DM-264)."""
    preview = passport.server.role == "preview"
    if preview != (secret is not None):
        raise ValueError("the preview secret goes with the preview role")
    on = switched_on(passport)
    routes = live_routes(product, on)
    found = targets(product, on=on, dependencies=dependencies or {})
    headers = _headers(product, preview)
    lines = [
        "# rendered by pridem from host.routes of primer.yaml; an edit here is drift",
        *real_ip(cloudflare),
        "server {",
        "  listen 80 default_server;",
        "  server_name _;",
        f"  location /.well-known/acme-challenge/ {{ root {ACME_ROOT}; }}",
    ]
    if preview:  # the link opened over http: its query holds the secret
        lines += [
            f"  location = {PREVIEW_PATH} {{ access_log off; "
            "return 301 https://$host$request_uri; }",
        ]
    lines += [
        "  location / { return 301 https://$host$request_uri; }",
        "}",
    ]
    if routes:
        lines += [
            "server {",
            "  listen 443 ssl default_server;",
            "  server_name _;",
            f"  ssl_certificate {CERT};",
            f"  ssl_certificate_key {KEY};",
            "  return 444;",
            "}",
        ]
    for name, route in routes.items():
        domain = passport.domains.get(name)
        if domain is None:
            raise StepFailed("domain-missing", {"route": name})
        lines += _server(name, domain, route, found[name], headers, secret)
    return "\n".join(lines) + "\n"


def normalized(text: str) -> list[str]:
    """The config without comments, empty lines and runs of blanks."""
    out: list[str] = []
    for line in text.splitlines():
        kept = _BLANKS.sub(" ", _COMMENT.sub("", line)).strip()
        if kept:
            out.append(kept)
    return out


def drift(live: str | None, rendered: str) -> list[str]:
    """Unified diff of the normalized texts; empty -- no drift."""
    before = normalized(live) if live is not None else []
    return [
        line.rstrip("\n")
        for line in difflib.unified_diff(
            before, normalized(rendered), "live", "rendered", lineterm="", n=1
        )
    ]


def domains(product: Product, passport: Passport) -> list[str]:
    """The domains the routes answer on, in route order: those of an option
    off are none (DM-264)."""
    names = list(live_routes(product, switched_on(passport)))
    return [passport.domains[name] for name in names if name in passport.domains]


def route_problems(
    product: Product, passport: Passport, installed: Collection[str]
) -> list[tuple[str, dict[str, Json]]]:
    """What of the routes the passport refuses before the plan (DM-264): a
    domain of an option off the passport carries all the same
    (``domain-off``); a route on whose dependency the box does not install --
    its edition has none (``route-dependency-off``)."""
    on = switched_on(passport)
    found: list[tuple[str, dict[str, Json]]] = []
    for name, option in domain_when(product.host).items():
        if option is not None and option not in on and name in passport.domains:
            found.append(("domain-off", {"domain": name, "option": option}))
    for name, route in live_routes(product, on).items():
        dependency, _, _ = route_target(route)
        if dependency is not None and dependency not in installed:
            found.append(
                ("route-dependency-off", {"route": name, "dependency": dependency})
            )
    return found
