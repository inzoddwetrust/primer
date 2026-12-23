"""``egress``: the machine's proxy for a product's ``egress`` (protocol 4.1,
4.2; DM-64).

No container of a product has a route out of the box but a service
publishing a port of ``host.ports`` (DM-166: on ``pridem-open`` too): the
networks of its stacks are internal (the override, ``steps/compose.py``), and
so are
``pridem`` and ``pridem-egress`` (``ensure_network``). A product that declares
``egress`` reaches exactly those hosts through this proxy: squid, from the
image ``SQUID_IMAGE`` pinned by digest, in the compose project
``pridem-egress`` of the machine's file ``/opt/pridem/egress/compose.yml``. The
proxy sits on ``pridem-egress`` under ``PROXY_ALIAS`` -- every service of the
product's stacks joins it and has the address as ``HTTPS_PROXY`` and
``https_proxy`` -- and on its project's own ordinary network ``default``, its
way out. Every object carries ``pridem.stack=pridem-egress``.

The proxy runs as the image's user ``proxy`` from its first instruction, by
``/usr/sbin/squid`` itself in the foreground (``entrypoint``, ``command``), its
own messages on stderr (``-d 1``). squid opens its access log after it drops to
``proxy``, and ``/dev/stdout`` of a container is the pipe runc gives the
container's user: started as root, squid cannot open it and stops (``FATAL:
Cannot open '/dev/stdout' for writing``; measured with squid 6.6 of Ubuntu
24.04, the image's version, DM-45 FIX); started as ``proxy``, the pipe is its
own. It needs no capability: the container drops them all, with
``no-new-privileges`` and a limit on processes (``steps.edge.confined``).

The config (``/opt/pridem/egress/squid.conf``, rendered by ``config_text``) lets
through ``CONNECT`` to a host of ``egress`` on the ports of its rows of the
list -- 443, or another a row names (DM-228: the backup server's 22) -- a name
exactly (``dstdomain -n``, no leading dot: ``zoom.us`` is not ``api.zoom.us``),
a public address by ``dst``, and nothing else: any other method, another port
of the host, any address of a private range (a name that resolves into the box
is refused) and any other host get 403. An address is told from a name by its
form (``dstdom_regex -n``, no lookup) before ``dst`` reads it. The
list is its first rule (``deny !egress``): a name off the list is refused
before any rule that resolves it -- ``private`` is a ``dst`` and asks DNS, so
under it a name off the list was resolved first and refused after (DM-188;
measured with squid 6.14 and a recording resolver). It keeps no cache. Its
access log goes to the container's stdout (the host's docker keeps it, driver
``local``): one line per request, ``LOG_TAG``, the host, the port, the status
sent and squid's result -- ``TCP_TUNNEL`` let through, ``TCP_DENIED`` 403 --
and never a path, a query or a body.

The step runs once per product, in its ladder after ``migrate`` -- the point of
no return: a failed migration leaves the old code on the old list -- and before
``up``: the new application starts with its proxy ready. ``check`` compares the
rendered files with those on disk, the running container with the pinned image
and the config it reads with the rendered one -- what ``verify`` reads, so a
proxy on a config of its own is acted on, never red with nothing to do (DM-81);
``act`` writes the files (``atomic_write``, 0644: squid reads its config as its
own user) and recreates the container (``up -d --force-recreate``). With
``egress`` empty there is no proxy: ``act`` removes the one a previous release
left (``down`` of its project, or ``rm -f`` by label when its file is gone) and
the files. ``verify`` reads the fact back:

- empty ``egress`` -- no container labelled ``pridem.stack=pridem-egress``, running or
  not, and no file;
- otherwise -- the files are the rendered ones; one container runs, on the
  image of ``SQUID_IMAGE``; the config it reads is the rendered one; and the
  behaviour: from the host, at the proxy's address on its own network,
  ``CONNECT`` to ``SENTINEL`` -- a host on no list -- is 403, to a host of
  another port than 443 on 443 is 403 (DM-228: the port is the acl's), and to
  every host of ``egress`` on its port is anything but 403 (200, or a 5xx when
  the host itself does not answer: the list is what is read, not the host's
  health); and the access
  log, read from ``docker logs`` up to ``ready_s``: a line of ``SENTINEL``, port
  443, 403.

A proxy that does not answer, that writes no line of ``SENTINEL``, that the
config cannot be read from (``docker exec``) or that is not running is red with
what docker says of it in the fact (``diagnosis``): the container's ``Status``,
``ExitCode``, ``RestartCount`` and ``Error``, and the last ``LOG_TAIL`` lines of
``docker logs`` -- squid's own messages among them. Those lines go to the run's
journal too. A command of the diagnosis that fails is named in the fact by its
exit code; it never hides the refusal it explains.
"""

import json
import math
import re
import socket
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path
from typing import ClassVar

from pridem.events import Fact, Json
from pridem.runner import CommandFailed, Stream
from pridem.stacks import names as machine
from pridem.stacks.egress import ports as listed_ports
from pridem.stacks.options import open_hosts, switched_on
from pridem.stacks.schema import Product
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.compose import (
    EGRESS_NETWORK,
    PROXY_ALIAS,
    PROXY_PORT,
    anonymous_mounts,
    drop_dangling,
    out,
)
from pridem.steps.edge import confined, write_file
from pridem.steps.passport import NO_PASSPORT, Fetched

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
PROJECT = "pridem-egress"
STACK_LABEL = {"pridem.stack": machine.EGRESS_LABEL}
LABEL_FILTER = f"label=pridem.stack={machine.EGRESS_LABEL}"
OUTSIDE = f"{PROJECT}_default"
"""The proxy's own ordinary network: its way out, and where the host reads it."""

SQUID_IMAGE = (
    "ubuntu/squid:6.6-24.04_beta@sha256:"
    "6a097f68bae708cedbabd6188d68c7e2e7a38cedd05a176e1cc0ba29e3bbe029"
)
"""squid of Canonical on Ubuntu 24.04, pinned by digest: the index digest
Docker Hub shows for the tag ``6.6-24.04_beta`` (DM-64). docker pulls by the
digest; the tag is for people. Tier 3 checks on every run that this tag names
this digest (``tier3/test_tier3_whole_install.py``)."""

CONTAINER_CONFIG = "/etc/squid/squid.conf"
SQUID_USER = "proxy"
"""The user of squid in the image: the container runs as it (above)."""
SQUID_COMMAND = ["-N", "-d", "1", "-f", CONTAINER_CONFIG]
"""``/usr/sbin/squid`` in the foreground, its messages on stderr."""
LOG_TAIL = 40
"""Lines of ``docker logs`` a refusal of the proxy carries in its fact."""
LINE_MAX = 400
STATE_FORMAT = (
    '{"status":{{json .State.Status}},"exit_code":{{.State.ExitCode}},'
    '"restarts":{{.RestartCount}},"error":{{json .State.Error}}}'
)
LOG_TAG = "pridem-egress"
LOG_FORMAT = f"{LOG_TAG} host=%>rd port=%>rP status=%>Hs result=%Ss addr=%<a"
"""squid 6 ``logformat`` codes: the request's domain and port, the status sent
to the client, squid's own result, the address of the server it went to
(``%<a``; ``-`` when it made no connection -- a refusal by ``http_access``
comes before any, DM-84). No ``%ru``: a request that is not ``CONNECT``
carries its path there."""
GETENT_CODES = (0, 1, 2, 3, 125, 126, 127)
"""What ``docker exec <proxy> getent ahosts`` may end with; each is a fact."""
SENTINEL = "refused.pridem.invalid"
"""A host on no list (``.invalid`` never resolves): the proxy must refuse it."""
PRIVATE = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
"""Addresses the proxy never connects to: the box, its networks, the cloud's
metadata (``169.254.0.0/16``), the IETF and benchmark blocks, multicast and
the reserved rest of IPv4, and the IPv6 forms that carry an IPv4 address
inside (``::ffff:0:0/96`` mapped, ``64:ff9b::/96`` NAT64) or mean this host
(``::``)."""
REFUSED = 403

Answer = Callable[[str, int, str], int | None]
"""The status of ``CONNECT <host>:443`` sent to the proxy at ``(address, port)``;
``None`` -- no answer."""


def home(root: Path) -> Path:
    return root / "opt" / "pridem" / "egress"


def config_file(root: Path) -> Path:
    return home(root) / "squid.conf"


def compose_file(root: Path) -> Path:
    return home(root) / "compose.yml"


def argv(root: Path, *args: str) -> list[str]:
    return ["docker", "compose", "-p", PROJECT, "-f", str(compose_file(root)), *args]


IPV4 = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")
IP_HOST = r"^[0-9]+(\.[0-9]+){3}$"


def config_text(
    hosts: Sequence[str], ports: Mapping[str, Collection[int]] | None = None
) -> str:
    """squid's config: ``CONNECT`` to each host of ``hosts`` on its ports
    alone -- 443 unless its rows of the list name others (DM-228) -- a name
    by ``dstdomain -n``, an address by ``dst``; nothing else."""
    found = ports or {}
    by_port: dict[int, list[str]] = {}
    for host in hosts:
        for port in sorted(found.get(host) or (443,)):
            by_port.setdefault(port, []).append(host)
    names = [h for h in hosts if not IPV4.fullmatch(h)]
    addresses = [h for h in hosts if IPV4.fullmatch(h)]
    lines = [
        "# rendered by pridem (protocol 4.2): CONNECT to the product's egress only",
        f"http_port {PROXY_PORT}",
        "acl CONNECT method CONNECT",
        f"acl private dst {' '.join(PRIVATE)}",
    ]
    if names:
        lines.append(f"acl egress dstdomain -n {' '.join(names)}")
    if addresses:
        lines += [
            f"acl ip_host dstdom_regex -n {IP_HOST}",
            f"acl egress_ip dst {' '.join(addresses)}",
        ]
    for port, on in sorted(by_port.items()):
        named = [h for h in on if h in names]
        numbered = [h for h in on if h in addresses]
        lines.append(f"acl port_{port} port {port}")
        if named:
            lines.append(f"acl egress_{port} dstdomain -n {' '.join(named)}")
        if numbered:
            lines.append(f"acl egress_ip_{port} dst {' '.join(numbered)}")
    # the list first: ``private`` is a ``dst`` -- it resolves the name, and a
    # name off the list is never resolved (DM-188, S11; measured); an address
    # is told by its form (no lookup) before ``dst`` reads it
    if names and addresses:
        lines += [
            "http_access deny !egress !ip_host",
            "http_access deny ip_host !egress_ip",
        ]
    elif addresses:
        lines += ["http_access deny !ip_host", "http_access deny !egress_ip"]
    else:
        lines.append("http_access deny !egress")
    lines += ["http_access deny !CONNECT", "http_access deny private"]
    for port, on in sorted(by_port.items()):
        if any(h in names for h in on):
            lines.append(f"http_access allow egress_{port} port_{port}")
        if any(h in addresses for h in on):
            lines.append(f"http_access allow egress_ip_{port} port_{port}")
    lines += [
        "http_access deny all",
        "cache deny all",
        f"logformat pridem {LOG_FORMAT}",
        "access_log stdio:/dev/stdout pridem",
        "shutdown_lifetime 1 seconds",
        "pid_filename none",
    ]
    return "\n".join(lines) + "\n"


def compose_text(root: Path) -> str:
    """The proxy's compose file: one service, on ``pridem-egress`` and its own
    ``default``."""
    labels: dict[str, Json] = dict[str, Json](STACK_LABEL)
    document: dict[str, Json] = {
        "services": {
            "proxy": {
                **confined(()),  # squid runs as proxy: it needs no capability
                "image": SQUID_IMAGE,
                "user": SQUID_USER,
                "entrypoint": ["/usr/sbin/squid"],
                "command": list[Json](SQUID_COMMAND),
                "restart": "unless-stopped",
                "labels": labels,
                "networks": {
                    EGRESS_NETWORK: {"aliases": [PROXY_ALIAS]},
                    "default": None,
                },
                "volumes": [f"{config_file(root)}:{CONTAINER_CONFIG}:ro"],
            },
        },
        "networks": {EGRESS_NETWORK: {"external": True}, "default": {"labels": labels}},
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def connect_status(
    address: str, port: int, host: str, timeout: float | None = None
) -> int | None:
    """``CONNECT <host>:443`` to the proxy at ``(address, port)`` -- or to the
    port ``host`` names, ``<host>:<port>`` (DM-228): the status of its answer,
    ``None`` when it gives none. ``timeout`` -- ``policies.limits.http``;
    ``None`` -- none (DM-309)."""
    target = host if ":" in host else f"{host}:443"
    request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    try:
        with socket.create_connection((address, port), timeout) as conn:
            conn.sendall(request.encode("ascii"))
            line = conn.makefile("rb").readline(256)
    except OSError:
        return None
    parts = line.split()
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/") or not parts[1].isdigit():
        return None
    return int(parts[1])


class Egress(Step):
    """The proxy of one product: there exactly when its ``egress`` is not empty."""

    name = "egress"
    title = "Open the egress proxy"
    idle = "hosts"
    order = 14  # after migrate (13; 13 before DM-87)
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"egress"})
    codes: ClassVar[dict[str, str]] = {
        **NO_PASSPORT,
        "render": "run the proxy for {hosts}",
        "remove": "remove the proxy: no host of egress is open ({found})",
        "drift": "{files} are not the rendered ones",
        "not-running": "{count} proxy containers run, not one",
        "image-wrong": "the proxy runs on {running}, not on {expected}",
        "config-not-seen": "the proxy reads another config than the rendered one",
        "no-address": "the proxy has no address on {network}",
        "log-missing": "the proxy's log in its stdout has no line of {host}",
        "proxy-silent": "the proxy at {address} does not answer for {host}",
        "host-silent": "{hosts} of egress answered nobody through the proxy: "
        "the proxy lets them through, the hosts are silent",
        "proxy-open": "the proxy lets {host} through: {status}, not 403",
        "host-refused": "the proxy refuses {hosts} of egress",
        "proxy-left": "egress is empty and the proxy is left: {found}",
    }

    def __init__(
        self,
        product: Product,
        *,
        fetched: Fetched,
        root: Path = Path("/"),
        answer: Answer | None = None,
        port: int = PROXY_PORT,
        ready_s: float | None = None,
        poll_s: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.product = product
        self.fetched = fetched
        self.root = root
        self.answer = answer
        self.port = port
        self.ready_s = ready_s
        self.poll_s = poll_s
        self.clock = clock
        self.sleep = sleep

    def _ask(self, ctx: StepContext, address: str, host: str) -> int | None:
        """The proxy's answer for ``host``: the given ``answer``, else
        ``connect_status`` within ``policies.limits.http`` (DM-309)."""
        if self.answer is not None:
            return self.answer(address, self.port, host)
        return connect_status(address, self.port, host, ctx.limits.http)

    def _deadline(self, ctx: StepContext) -> float:
        """When the waits for the proxy end: ``ready_s``, else
        ``policies.limits.egress_ready``; without either -- never (DM-309)."""
        limit = self.ready_s if self.ready_s is not None else ctx.limits.egress_ready
        return math.inf if limit is None else self.clock() + limit

    @property
    def ports(self) -> dict[str, frozenset[int]]:
        """The ports of each host of the list for this product (DM-228)."""
        return listed_ports(self.product.name)

    @property
    def hosts(self) -> list[str]:
        """The hosts the proxy lets through: the options on decide (rule 40)."""
        passport = self.fetched.passport
        if passport is None:
            raise StepFailed("no-passport")
        params = passport.params.get(self.product.name)
        return open_hosts(self.product, switched_on(passport), params)

    def _files(self) -> list[Path]:
        return [
            path
            for path in (config_file(self.root), compose_file(self.root))
            if path.exists()
        ]

    def _drift(self) -> list[str]:
        """The machine's files that differ from the rendered ones."""
        wanted = {
            config_file(self.root): config_text(self.hosts, self.ports),
            compose_file(self.root): compose_text(self.root),
        }
        return [
            str(path)
            for path, text in wanted.items()
            if not path.exists() or path.read_text(encoding="utf-8") != text
        ]

    def _containers(self, ctx: StepContext, *, running: bool) -> list[str]:
        args = ["docker", "ps", "-q", "--no-trunc", "--filter", LABEL_FILTER]
        if not running:
            args.insert(2, "-a")
        _, lines = out(ctx, args, passed_on=False)
        return [line.strip() for line in lines if line.strip()]

    def _one(self, ctx: StepContext, argv_: list[str]) -> str:
        _, lines = out(ctx, argv_, passed_on=False)
        return lines[0].strip() if lines else ""

    def _image(self, ctx: StepContext, container: str) -> tuple[str, str]:
        """The image the container was made from, and the one of ``SQUID_IMAGE``."""
        running = self._one(ctx, ["docker", "inspect", "-f", "{{.Image}}", container])
        expected = self._one(
            ctx, ["docker", "image", "inspect", "-f", "{{.Id}}", SQUID_IMAGE]
        )
        return running, expected

    # --- the step ------------------------------------------------------------------

    def check(self, ctx: StepContext) -> CheckResult:
        if not self.hosts:
            found = self._containers(ctx, running=False)
            files = self._files()
            if not found and not files:
                return CheckResult(False)
            params: dict[str, Json] = {
                "found": list[Json]([*found, *(str(path) for path in files)])
            }
            return CheckResult(True, local_code("remove", params), {"remove": True})
        needed = CheckResult(
            True, local_code("render", {"hosts": list[Json](self.hosts)})
        )
        if self._drift():
            return needed
        running = self._containers(ctx, running=True)
        if len(running) != 1:
            return needed
        image, expected = self._image(ctx, running[0])
        if not image or image != expected:
            return needed
        if self._seen(ctx, running[0]) != config_text(self.hosts, self.ports):
            return needed  # the file is right, the proxy reads another (DM-81)
        return CheckResult(False)

    def _seen(self, ctx: StepContext, container: str) -> str | None:
        """The configuration the running proxy reads, as ``verify`` reads it;
        ``None`` -- the container runs nothing to read it with (it restarts).
        The file is bound by its inode: a file written again on the host is
        not what a container made before reads."""
        try:
            _, seen = out(
                ctx,
                ["docker", "exec", container, "cat", CONTAINER_CONFIG],
                passed_on=False,
            )
        except CommandFailed:
            return None
        return "\n".join(seen) + "\n"

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        if check.data.get("remove") is True:
            found = self._containers(ctx, running=False)
            # read before the proxy goes: it is recreated by every ``up``,
            # and the anonymous volume compose handed over is not its own --
            # ``rm -v`` leaves it (DM-106, measured)
            anonymous = anonymous_mounts(ctx, found)
            if compose_file(self.root).exists():
                # the container and its anonymous volumes first, then the
                # project's own network ``default`` -- never ``down -v``,
                # which takes named volumes too (DM-106, measured)
                out(ctx, argv(self.root, "rm", "-s", "-f", "-v"))
                out(ctx, argv(self.root, "down"))
            elif found:
                out(ctx, ["docker", "rm", "-f", "-v", *found])
            drop_dangling(ctx, anonymous)
            for path in self._files():
                path.unlink()
            return
        write_file(
            config_file(self.root), config_text(self.hosts, self.ports).encode(), 0o644
        )
        write_file(compose_file(self.root), compose_text(self.root).encode(), 0o644)
        out(ctx, argv(self.root, "up", "-d", "--force-recreate", "proxy"))

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if not self.hosts:
            found = self._containers(ctx, running=False)
            files = [str(path) for path in self._files()]
            if found or files:
                left: dict[str, Json] = {"found": list[Json]([*found, *files])}
                refuse(ctx, "egress", "proxy-left", left)
                return Verified({"hosts": [], "proxy": "left", **left})
            return Verified({"hosts": [], "proxy": "absent"})
        drift = self._drift()
        if drift:
            refuse(ctx, "egress", "drift", {"files": list[Json](drift)})
        running = self._containers(ctx, running=True)
        if len(running) != 1:
            every = self._containers(ctx, running=False)
            fact = self.diagnosis(ctx, every[0]) if every else {"proxy": "none"}
            refuse(ctx, "egress", "not-running", {"count": len(running)}, fact)
            return Verified({"hosts": list[Json](self.hosts), **fact})  # off
        container = running[0]
        image, expected = self._image(ctx, container)
        if not image or image != expected:
            params = {"running": image or "none", "expected": SQUID_IMAGE}
            refuse(ctx, "egress", "image-wrong", params)
        try:
            _, seen = out(
                ctx,
                ["docker", "exec", container, "cat", CONTAINER_CONFIG],
                passed_on=False,
            )
        except CommandFailed as error:  # a container that restarts runs nothing
            fact = {**self.diagnosis(ctx, container), "exec_exit_code": error.code}
            refuse(ctx, "egress", "not-running", {"count": 0}, fact)
            return Verified({"hosts": list[Json](self.hosts), **fact})  # off
        if "\n".join(seen) + "\n" != config_text(self.hosts, self.ports):
            refuse(ctx, "egress", "config-not-seen")
        address = self._address(ctx, container)
        refused = self._first_answer(ctx, address, container)
        if refused is not None and refused != REFUSED:
            opened: dict[str, Json] = {"host": SENTINEL, "status": refused}
            refuse(ctx, "egress", "proxy-open", opened)
        allowed: dict[str, Json] = {}
        denied: list[str] = []
        silent: list[str] = []
        answered: dict[str, Json] = {SENTINEL: refused}
        ports = self.ports
        # each host on its ports: 443 as before, another as <host>:<port>
        asked = [
            host if port == 443 else f"{host}:{port}"
            for host in self.hosts
            for port in sorted(ports.get(host) or (443,))
        ]
        # a host of another port is no host of 443 (DM-228): the port is the
        # acl's to hold, not the host's to answer
        foreign = [
            f"{host}:443"
            for host in self.hosts
            if 443 not in (ports.get(host) or frozenset({443}))
        ]
        for target in foreign:
            status = self._ask(ctx, address, target)
            answered[target] = status
            if status != REFUSED:
                through: dict[str, Json] = {"host": target, "status": status}
                refuse(ctx, "egress", "proxy-open", through)
        for host in asked:
            status = self._allowed_answer(ctx, address, host)
            if status is None:
                # the proxy answered the sentinel: it runs and reads its config;
                # a host it lets through and that answers nobody is the host's
                # own state -- left undone, never a red deploy (DM-190, E14)
                silent.append(host)
                continue
            if status == REFUSED:
                denied.append(host)
            allowed[host] = status
        if denied:
            # DM-76 FIX: the refusal carries docker's word on the proxy (par0
            # 14.3) -- the reason of a 403 is in squid's log, not in the step
            fact = {
                **self.diagnosis(ctx, container),
                "resolved": self._resolved(ctx, container, denied),
            }
            refuse(ctx, "egress", "host-refused", {"hosts": list[Json](denied)}, fact)
        return Verified(
            {
                "hosts": list[Json](self.hosts),
                "image": SQUID_IMAGE if image == expected else (image or "none"),
                "refused": answered,
                "allowed": allowed,
                "log": self._logged(ctx, container),
            },
            incomplete=(
                local_code("host-silent", {"hosts": list[Json](silent)})
                if silent
                else None
            ),
        )

    def _logged(self, ctx: StepContext, container: str) -> str:
        """The access log's line of the refused ``SENTINEL``, from the
        container's stdout, waiting up to ``ready_s`` for squid to write it."""
        wanted = f"{LOG_TAG} host={SENTINEL} port=443 status={REFUSED} "
        deadline = self._deadline(ctx)
        while True:
            _, lines = out(ctx, ["docker", "logs", container], passed_on=False)
            found = [line.strip() for line in lines if line.startswith(wanted)]
            if found:
                return found[-1]
            if self.clock() >= deadline:
                seen = self.diagnosis(ctx, container)
                refuse(ctx, "egress", "log-missing", {"host": SENTINEL}, seen)
                return "missing"
            ctx.interrupt.check()
            (self.sleep or ctx.interrupt.sleep)(self.poll_s)
            ctx.interrupt.check()

    def _address(self, ctx: StepContext, container: str) -> str:
        """The proxy's address on its own network, where the host reaches it."""
        text = self._one(
            ctx,
            [
                "docker",
                "inspect",
                "-f",
                "{{json .NetworkSettings.Networks}}",
                container,
            ],
        )
        try:
            networks = json.loads(text) if text else {}
        except json.JSONDecodeError:
            networks = {}
        attached = networks.get(OUTSIDE) if isinstance(networks, dict) else None
        address = attached.get("IPAddress") if isinstance(attached, dict) else None
        if not isinstance(address, str) or not address:
            raise StepFailed("no-address", {"network": OUTSIDE})
        return address

    def diagnosis(self, ctx: StepContext, container: str) -> Fact:
        """What docker says of the proxy: its state and the end of its log,
        both streams; each line also goes to the journal. A command here that
        fails is named by its exit code in the fact."""
        fact: dict[str, Json] = {"container": container}
        lines: list[tuple[Stream, str]] = []

        def keep(stream: Stream, line: str, cut: bool) -> None:
            lines.append((stream, line))
            ctx.on_line(stream, line, cut)

        state = ["docker", "inspect", "-f", STATE_FORMAT, container]
        result = ctx.runner.run(
            state, expect=(0, 1), timeout=ctx.limits.command, on_line=keep
        )
        text = "\n".join(line for stream, line in lines if stream is Stream.STDOUT)
        try:
            found = json.loads(text) if result.code == 0 else None
        except json.JSONDecodeError:
            found = None
        fact["state"] = found if isinstance(found, dict) else {"inspect": result.code}
        lines.clear()
        tail = ["docker", "logs", "--tail", str(LOG_TAIL), container]
        result = ctx.runner.run(
            tail, expect=(0, 1), timeout=ctx.limits.command, on_line=keep
        )
        fact["logs"] = [
            f"{'err' if stream is Stream.STDERR else 'out'}: {line[:LINE_MAX]}"
            for stream, line in lines
        ]
        if result.code != 0:
            fact["logs_exit_code"] = result.code
        return fact

    def _allowed_answer(self, ctx: StepContext, address: str, host: str) -> int | None:
        """The answer for a host of the list, asked again while squid refuses
        it, up to ``ready_s`` (DM-84). The config is checked in the container
        and the host is in ``acl egress``: a 403 can come only from ``deny
        private`` -- squid has no address for it yet, or a private one. A
        fresh proxy's first answer comes before its DNS does; a private
        address stays private, and the refusal is red at the deadline, only
        later. Silence is not asked again: that is ``proxy-silent``."""
        deadline = self._deadline(ctx)
        while (status := self._ask(ctx, address, host)) == REFUSED:
            if self.clock() >= deadline:
                return status
            ctx.interrupt.check()  # a signal ends the wait (DM-45)
            (self.sleep or ctx.interrupt.sleep)(self.poll_s)
            ctx.interrupt.check()
        return status

    def _resolved(
        self, ctx: StepContext, container: str, hosts: list[str]
    ) -> dict[str, Json]:
        """What the proxy's container resolves each refused host to now, by
        ``getent ahosts`` -- the same server as squid's (``127.0.0.11``), not
        the same client (libc, not squid's own): near what squid saw, not it.
        ``none`` -- no address; a failed command -- its exit code."""
        out_: dict[str, Json] = {}
        for host in hosts:
            argv = ["docker", "exec", container, "getent", "ahosts", host]
            lines: list[str] = []

            def keep(
                stream: Stream, line: str, cut: bool, into: list[str] = lines
            ) -> None:
                if stream is Stream.STDOUT:
                    into.append(line)

            # getent: 0 found, 2 not found; docker exec: 125-127 no container
            # or no getent in the image -- the code names it, not a crash
            result = ctx.runner.run(
                argv, expect=GETENT_CODES, timeout=ctx.limits.command, on_line=keep
            )
            if result.code not in (0, 2):
                out_[host] = {"getent": result.code}
                continue
            found = sorted({line.split()[0] for line in lines if line.split()})
            out_[host] = list[Json](found) if found else "none"
        return out_

    def _first_answer(
        self, ctx: StepContext, address: str, container: str
    ) -> int | None:
        """The answer for ``SENTINEL``, waiting up to ``ready_s`` for a
        recreated proxy to answer at all; ``None`` -- silent, the check
        ``egress`` off."""
        deadline = self._deadline(ctx)
        while (status := self._ask(ctx, address, SENTINEL)) is None:
            if self.clock() >= deadline:
                params: dict[str, Json] = {"address": address, "host": SENTINEL}
                seen = self.diagnosis(ctx, container)
                refuse(ctx, "egress", "proxy-silent", params, seen)
                return None
            ctx.interrupt.check()  # a signal ends the wait (DM-45)
            (self.sleep or ctx.interrupt.sleep)(self.poll_s)
            ctx.interrupt.check()
        return status
