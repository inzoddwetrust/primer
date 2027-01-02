"""The machine's own stack ``edge``: nginx and certbot (TZ 7.3).

The compose project ``pridem-edge`` from the machine's file
``/opt/pridem/edge/compose.yml``: nginx runs on the network ``pridem``, where it
reaches the applications, and on the project's own network ``default``, an
ordinary bridge: ``pridem`` is internal (protocol 4.1), and the host's ports 80
and 443 nginx holds are published through ``default`` (no application has a
port of its own). The address of the host nginx holds them on is a setting of
the host, ``/opt/pridem/host/edge.json`` (DM-374, ``published_address``): no
file -- every address. certbot runs on ``default`` alone, its way to the ACME
server. nginx reads its
config from ``/opt/pridem/edge/nginx`` and the certificate from
``/opt/pridem/edge/certs``; the ACME webroot is the volume ``acme`` it shares
with certbot. certbot never runs as a service: ``run --rm`` when a
certificate is issued or renewed, writing to ``/opt/pridem/edge/letsencrypt``.
Every object carries ``pridem.stack=pridem-edge``. Images are pinned by digest.

nginx runs confined (``confined``): every capability dropped and only
``NGINX_CAPS`` given back -- its master binds 80 and 443 and drops its
workers to the user ``nginx`` (``SETUID``, ``SETGID``), the image's entrypoint
makes its cache directories theirs (``CHOWN``) -- with ``no-new-privileges``
and a limit on processes. Its log is limited by the host's docker (driver
``local``, ``daemon.json``), not here.
"""

import json
from collections.abc import Sequence
from pathlib import Path

from pridem.events import Json
from pridem.files import atomic_write, private_dir
from pridem.stacks import names as machine
from pridem.steps.base import StepContext, StepFailed
from pridem.steps.compose import NETWORK, out

PROJECT = "pridem-edge"
STACK_LABEL = {"pridem.stack": machine.EDGE_LABEL}

NGINX_IMAGE = (
    "nginx:1.30.6-alpine@sha256:"
    "47928bf67eb62a1863cb08d9ecb52d3e704304ba614eaee17884204677702951"
)
"""The nginx the blank's frontend is built from: pulled on every tier 3 run."""

CERTBOT_IMAGE = (
    "certbot/certbot:v5.9.0@sha256:"
    "bc93cb710b413e6b456d622f9b0133b3e109c0a78c2ed9976af43d209b0a1805"
)
"""certbot, pinned by the digest tier 3 read (DM-49): ``RepoDigests`` of
``certbot/certbot:latest`` pulled on the run of ``main@c5931be``, whose
``--version`` said ``certbot 5.9.0`` -- the tag named here. docker pulls by the
digest; the tag is for people. Tier 3 checks on every run that this tag names
this digest (``tier3/test_tier3_whole_install.py``)."""

ADDRESS_FILE = Path("opt/pridem/host/edge.json")
"""The host's setting, beside the machine's other files of the host: written by
hand -- by tier 3 before ``install.sh`` -- and kept by ``destroy``. It is no
part of the passport, so ``update`` with nothing new ends before nginx is
looked at: the setting is applied by the next run that has something new."""
LOOPBACK = "127.0.0.1"
ADDRESS_CODES = {"edge-address": "{path} does not name the address of nginx: {problem}"}
"""The code of a setting that cannot be used; both steps that read it say it."""

NGINX_CAPS = ("CHOWN", "NET_BIND_SERVICE", "SETGID", "SETUID")
"""The capabilities nginx of the image gets back after ``cap_drop: [ALL]``."""
PIDS_LIMIT = 256
"""The most processes a container of the machine holds: nginx's master and a
worker per core, or squid alone, with room to spare."""


def confined(caps: Sequence[str]) -> dict[str, Json]:
    """The keys of a machine's service that confine it: no capability but
    ``caps``, no gain of privileges, a limit on processes."""
    body: dict[str, Json] = {
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": PIDS_LIMIT,
    }
    if caps:
        body["cap_add"] = list[Json](caps)
    return body


def home(root: Path) -> Path:
    return root / "opt" / "pridem" / "edge"


def compose_file(root: Path) -> Path:
    return home(root) / "compose.yml"


def nginx_dir(root: Path) -> Path:
    return home(root) / "nginx"


def live_config(root: Path) -> Path:
    return nginx_dir(root) / "pridem.conf"


def candidate_dir(root: Path) -> Path:
    return home(root) / "nginx-candidate"


def certs_dir(root: Path) -> Path:
    return home(root) / "certs"


def letsencrypt_dir(root: Path) -> Path:
    return home(root) / "letsencrypt"


def argv(root: Path, *args: str) -> list[str]:
    return ["docker", "compose", "-p", PROJECT, "-f", str(compose_file(root)), *args]


def published_address(root: Path) -> str | None:
    """The address of the host nginx publishes 80 and 443 on, from
    ``ADDRESS_FILE``; ``None`` -- no file, every address. The machine reads the
    file and never writes it. Anything but ``{"address": "127.0.0.1"}`` is
    refused ``edge-address`` with the path and why: ``LOOPBACK`` is where the
    machine's own checks look (``frontend``, ``ssl``), and every address is
    said by no file, in no second way."""
    path = root / ADDRESS_FILE
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except OSError as error:
        raise _bad_address(path, error.strerror or type(error).__name__) from None
    except ValueError:  # not UTF-8, not JSON
        raise _bad_address(path, "not JSON") from None
    if not isinstance(found, dict) or set(found) != {"address"}:
        raise _bad_address(path, "not an object of the one key address")
    if found["address"] != LOOPBACK:
        raise _bad_address(path, f"address is not {LOOPBACK}")
    return LOOPBACK


def _bad_address(path: Path, problem: str) -> StepFailed:
    return StepFailed("edge-address", {"path": str(path), "problem": problem})


def compose_text(root: Path) -> str:
    """The edge compose file: nginx, certbot (run only), the webroot volume.
    nginx's ports are on ``published_address``."""
    labels: dict[str, Json] = dict[str, Json](STACK_LABEL)
    address = published_address(root)
    at = "" if address is None else f"{address}:"
    document: dict[str, Json] = {
        "services": {
            "nginx": {
                **confined(NGINX_CAPS),
                "image": NGINX_IMAGE,
                "restart": "unless-stopped",
                "ports": [f"{at}80:80", f"{at}443:443"],
                "networks": [NETWORK, "default"],
                "labels": labels,
                "volumes": [
                    f"{nginx_dir(root)}:/etc/nginx/conf.d:ro",
                    f"{certs_dir(root)}:/etc/pridem/certs:ro",
                    "acme:/var/www/acme:ro",
                ],
            },
            "certbot": {
                "image": CERTBOT_IMAGE,
                "profiles": ["certbot"],
                "labels": labels,
                "volumes": [
                    "acme:/var/www/acme",
                    f"{letsencrypt_dir(root)}:/etc/letsencrypt",
                ],
            },
        },
        "volumes": {"acme": {"labels": labels}},
        "networks": {NETWORK: {"external": True}, "default": {"labels": labels}},
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def write_file(path: Path, data: bytes, mode: int) -> None:
    """``data`` to ``path`` with ``mode`` by ``atomic_write``; the directory
    0700."""
    private_dir(path.parent)
    atomic_write(path, data, mode)


def candidate_green(ctx: StepContext, root: Path, text: str) -> bool:
    """``nginx -t`` of ``text`` as the box's config, aside: a throwaway
    container of the same image, the candidate where the live config would be.
    Nothing of it is left."""
    candidate = candidate_dir(root) / live_config(root).name
    try:
        write_file(candidate, text.encode("utf-8"), 0o600)
        labels = [w for k, v in STACK_LABEL.items() for w in ("--label", f"{k}={v}")]
        code, _ = out(
            ctx,
            [
                "docker",
                "run",
                "--rm",
                *labels,
                "-v",
                f"{candidate_dir(root)}:/etc/nginx/conf.d:ro",
                "-v",
                f"{certs_dir(root)}:/etc/pridem/certs:ro",
                "--",  # the image is an operand, never an option (DM-93)
                NGINX_IMAGE,
                "nginx",
                "-t",
            ],
            expect=(0, 1),
        )
    finally:
        candidate.unlink(missing_ok=True)
    return code == 0


def mode_of(path: Path) -> str:
    return oct(path.stat().st_mode & 0o777)
