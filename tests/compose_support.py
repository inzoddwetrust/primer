"""A blank-like stack, its compose config, and the commands of build, migrate
and up as a strict ``FakeRunner`` script (DM-18).

``app`` answers over real HTTP on localhost (``LiveApp``): ``observe`` of
DM-15 reaches it at the address ``docker inspect`` reports.
"""

import json
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from itertools import count
from pathlib import Path

from plan_support import ListSink

from pridem.events import Json, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.runner import FakeCall, Runner, Stream
from pridem.stacks.passport import NO_LIMITS, Limits
from pridem.stacks.schema import PRIMER_YAML, Product
from pridem.steps.base import Step
from pridem.steps.compose import RUNNING_HASH_FORMAT, ComposeStack

ENTRY = "blank"
REF = "main"
SHA = "0e82be562d186afc933b8779d91dddcae4278cea"
OLD_SHA = "1" * 40
APP_IMAGE = "sha256:" + "a" * 64
FRONT_IMAGE = "sha256:" + "f" * 64
OLD_IMAGE = "sha256:" + "0" * 64
CONTAINER = "c0ffee"
HEAD = "0001"
HEALTHCHECK: dict[str, Json] = {"test": ["CMD", "true"]}
"""A healthcheck of a service in a compose document (protocol 3.4, DM-22)."""

CONFIG: dict[str, Json] = {
    "name": "blank",
    "services": {
        "app": {
            "build": {"context": "/r/backend", "dockerfile": "Dockerfile"},
            "healthcheck": HEALTHCHECK,
            "networks": {"default": None},
        },
        "frontend": {
            "build": {"context": "/r/frontend", "dockerfile": "Dockerfile"},
            "healthcheck": HEALTHCHECK,
            "networks": {"default": None},
        },
        "postgres": {
            "image": "postgres@sha256:x",
            "healthcheck": HEALTHCHECK,
            "networks": {"default": None},
        },
    },
    "networks": {"default": {"name": "blank_default"}},
    "volumes": {"pgdata": {"name": "blank_pgdata"}},
}


def log_line(service: str) -> str:
    """A log line of protocol 9.4 of the stack ``service`` (DM-72: the line
    names its stack)."""
    return json.dumps(
        {
            "ts": "2026-10-31T00:00:00.000Z",
            "level": "info",
            "service": service,
            "release": REF,
            "request_id": "0123abcd",
            "event": "uvicorn.access",
            "msg": "GET /health 200",
        }
    )


LOG = log_line("blank")


def health(**change: Json) -> dict[str, Json]:
    document: dict[str, Json] = {
        "service": "blank",
        "release": REF,
        "commit": SHA,
        "alembic_head": HEAD,
        "uptime_s": 3,
        "status": "ok",
        "checks": {"db": "ok"},
        "seams": {"provides": [], "requires_satisfied": True},
        "limits": {"max_upload_mb": 1},
        "edition": "core",
        "modules": ["core"],
    }
    document.update(change)
    return document


def blank(port: int = 8000) -> Product:
    made = PRIMER_YAML.validate_python(
        {
            "schema": 1,
            "name": "blank",
            "kind": "product",
            "editions": {"core": {"services": []}},
            "stacks": {
                "blank": {
                    "compose": "docker-compose.yml",
                    "app": {
                        "service": "app",
                        "port": port,
                        "health": "/health",
                        "ready": "/ready",
                    },
                    "frontend": {"service": "frontend", "port": 80},
                    "migrate": "python -m alembic upgrade head",
                }
            },
            "env": {},
            "host": {
                "domains": ["api"],
                "routes": {"api": {"to": f"app:{port}", "max_body": "1M"}},
            },
            "report": {
                "health": "/health",
                "ready": "/ready",
                "logs": "json",
                "junit": True,
            },
        }
    )
    assert isinstance(made, Product)
    return made


def compose(root: Path, port: int = 8000, commit: str = SHA) -> ComposeStack:
    return ComposeStack(
        blank(port), ENTRY, root / "release", REF, commit, root, staged=True
    )


def stdout(*lines: str) -> tuple[tuple[Stream, str], ...]:
    return tuple((Stream.STDOUT, line) for line in lines)


# --- the script of commands -----------------------------------------------------


def in_release(document: Mapping[str, Json], release: Path) -> dict[str, Json]:
    """``document`` with the paths ``/r/...`` in ``release``, as ``config``
    prints them: absolute, resolved from the compose file's directory."""
    text = json.dumps(document).replace('"/r/', json.dumps(f"{release}/")[:-1])
    loaded = json.loads(text)
    assert isinstance(loaded, dict)
    return loaded


def named(cs: ComposeStack, document: Mapping[str, Json]) -> dict[str, Json]:
    """``document`` with the services the entry's ``primer.yaml`` names -- its
    ``app`` and ``frontend`` -- where it has none, each with an image and a
    healthcheck. Changed by DM-220: the compose document names the services of the
    fixture: the rule of DM-220 checks ``app.service`` and ``frontend.service``."""
    stage = cs.stack.stacks[cs.entry]
    out = dict(document)
    services = dict(_services_of(document))
    for part in (stage.app, stage.frontend):
        if part is not None and part.service not in services:
            services[part.service] = {
                "image": f"{part.service}:1",
                "healthcheck": HEALTHCHECK,
            }
    out["services"] = services
    return out


def _services_of(document: Mapping[str, Json]) -> dict[str, Json]:
    services = document.get("services")
    return dict(services) if isinstance(services, dict) else {}


def config_call(cs: ComposeStack, document: Mapping[str, Json] = CONFIG) -> FakeCall:
    """``config`` of ``document``, its ``/r/`` paths in the release (DM-55:
    a build context out of the release is refused)."""
    return FakeCall(
        tuple(cs.product_argv("config", "--format", "json")),
        lines=stdout(json.dumps(in_release(document, cs.release))),
    )


def raw_config_call(
    cs: ComposeStack, document: Mapping[str, Json] = CONFIG
) -> FakeCall:
    """``config --no-interpolate``: what ``build`` checks ``env_file`` on
    (DM-55 FIX); the fixture's services have none."""
    return FakeCall(
        tuple(cs.product_argv("config", "--format", "json", "--no-interpolate")),
        lines=stdout(json.dumps(in_release(document, cs.release))),
    )


class EnvAsRead:
    """What ``config --environment`` prints of the stack's env file when the
    call is made -- its ``KEY='value'`` lines as ``KEY=value`` -- read then,
    not when the script is written: ``render_env`` and ``derive_env`` write
    the file during the run."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def __iter__(self) -> Iterator[tuple[Stream, str]]:
        text = self.path.read_text(encoding="utf-8") if self.path.exists() else ""
        for line in text.splitlines():
            key, _, quoted = line.partition("=")
            yield Stream.STDOUT, f"{key}={quoted[1:-1]}"


def executable_calls(
    cs: ComposeStack,
    document: Mapping[str, Json] = CONFIG,
    raw: Mapping[str, Json] | None = None,
) -> list[FakeCall]:
    """The check of the executable representation (DM-182): the env file as
    compose reads it first, then ``config`` of every profile without and with
    interpolation. Literal argv, as compose gets it -- never built by the
    machine's own functions (par0 14.2). On a box ``render_env`` wrote the env
    file before any of them: a fixture without one gets it empty here."""
    head = (
        "docker",
        "compose",
        "-p",
        cs.project,
        "--env-file",
        str(cs.env_file),
        "-f",
        str(cs.compose_file),
    )
    raw = document if raw is None else raw
    if not cs.env_file.exists():  # the fixture's box: render_env wrote it
        cs.env_file.parent.mkdir(parents=True, exist_ok=True)
        cs.env_file.write_text("", encoding="utf-8")
        cs.env_file.chmod(0o600)
    return [
        FakeCall(
            (*head, "config", "--environment"),
            lines=EnvAsRead(cs.env_file),  # type: ignore[arg-type]
        ),
        FakeCall(
            (*head, "--profile", "*", "config", "--format", "json", "--no-interpolate"),
            lines=stdout(json.dumps(in_release(raw, cs.release))),
        ),
        FakeCall(
            (*head, "--profile", "*", "config", "--format", "json"),
            lines=stdout(json.dumps(in_release(document, cs.release))),
        ),
    ]


def image_call(cs: ComposeStack, service: str, *ids: str) -> FakeCall:
    return FakeCall(
        (
            "docker",
            "image",
            "ls",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"label=pridem.stack={cs.entry}",
            "--filter",
            f"label=pridem.commit={cs.commit}",
            "--filter",
            f"label=pridem.service={service}",
        ),
        lines=stdout(*ids),
    )


def build_call(cs: ComposeStack, code: int = 0) -> FakeCall:
    """DM-45: the build runs on the candidate override (``<entry>.next.yml``)."""
    return FakeCall(
        tuple(
            cs.argv(
                "build",
                "--build-arg",
                f"PRIMER_RELEASE={cs.ref}",
                "--build-arg",
                f"PRIMER_COMMIT={cs.commit}",
            )
        ),
        code=code,
        lines=stdout("built"),
    )


def ps_call(cs: ComposeStack, *ids: str) -> FakeCall:
    return FakeCall(tuple(cs.argv("ps", "-q", operands=("app",))), lines=stdout(*ids))


def inspect_image_call(container: str, image: str) -> FakeCall:
    return FakeCall(
        ("docker", "inspect", "-f", "{{.Image}}", container), lines=stdout(image)
    )


CURRENT_HEADER = "Current revision(s) for postgresql://blank:***@postgres/blank:"


def current_lines(*revisions: str) -> tuple[str, ...]:
    """What ``alembic current --verbose`` prints (alembic 1.14, measured):
    its header, then ``Rev: <revision>`` for each -- ``"<rev> (head)"`` is
    given as the plain answer's form and becomes ``Rev: <rev> (head)``; no
    revision -- the header alone (DM-186, B16)."""
    return (CURRENT_HEADER, *(f"Rev: {revision}" for revision in revisions))


def alembic_call(cs: ComposeStack, what: str, *lines: str, deps: bool) -> FakeCall:
    """``alembic <what>`` in a throwaway app container. ``current`` is read
    ``--verbose`` since DM-186: the lines given are its revisions."""
    throwaway = ("run", "--rm") if deps else ("run", "--rm", "--no-deps")
    args = (what, "--verbose") if what == "current" else (what,)
    printed = current_lines(*lines) if what == "current" else lines
    return FakeCall(
        tuple(cs.argv(*throwaway, operands=("app", "python", "-m", "alembic", *args))),
        lines=stdout(*printed),
    )


APP_ENVIRONMENT = {"DATABASE_URL": "postgresql://blank@postgres/blank", "LEVEL": "1"}
"""The environment of the app ``config`` gives the tests' alembic (DM-124)."""


def app_config_call(cs: ComposeStack) -> FakeCall:
    """``config`` of the stack's files, read for the app's environment."""
    document = {"services": {"app": {"environment": {**APP_ENVIRONMENT}}}}
    return FakeCall(
        tuple(cs.argv("config", "--format", "json")), lines=stdout(json.dumps(document))
    )


def _alembic_argv(cs: ComposeStack, image: str, *args: str) -> tuple[str, ...]:
    """``docker run`` of alembic in the image, no network, the app's
    environment by its file (DM-124), literally."""
    return (
        "docker", "run", "--rm", "--network", "none",
        "--label", f"pridem.stack={cs.entry}",
        "--label", f"pridem.release={cs.ref}",
        "--label", f"pridem.commit={cs.commit}",
        "--env-file", f"{cs.root}/opt/{cs.name}/env/alembic.env",
        "--", image, "python", "-m", "alembic", *args,
    )  # fmt: skip


def show_call(
    cs: ComposeStack, image: str, head: str, *, known: bool = True
) -> list[FakeCall]:
    """``alembic show <head>`` in the image of the release (DM-24): its code
    knows ``head`` (exit 0) or not (exit 255, alembic's line, measured).
    Changed by DM-124: the app's environment is read first (``config``) and
    given by a file."""
    argv = _alembic_argv(cs, image, "show", head)
    if known:
        return [app_config_call(cs), FakeCall(argv, lines=stdout(f"Rev: {head}"))]
    missing = f"FAILED: Can't locate revision identified by '{head}'"
    return [app_config_call(cs), FakeCall(argv, code=255, lines=stdout(missing))]


def heads_call(cs: ComposeStack, image: str, *lines: str) -> list[FakeCall]:
    """``alembic heads`` in the built image, no network (DM-53). Changed by
    DM-124: the app's environment is read first (``config``) and given by a
    file -- comms checks its settings when alembic loads ``env.py``."""
    run = FakeCall(_alembic_argv(cs, image, "heads"), lines=stdout(*lines))
    return [app_config_call(cs), run]


def migrate_call(cs: ComposeStack, code: int = 0) -> FakeCall:
    return FakeCall(
        tuple(
            cs.argv(
                "run",
                "--rm",
                operands=(
                    "app",
                    "python",
                    "-m",
                    "alembic",
                    "upgrade",
                    "head",
                ),
            )
        ),
        code=code,
    )


# the configuration hash of each service of CONFIG, as ``config --hash`` prints
HASHES: dict[str, str] = {
    "app": "a" * 64,
    "frontend": "f" * 64,
    "postgres": "0" * 64,
}


def hash_calls(
    cs: ComposeStack,
    running: Mapping[str, str] | None = None,
    expected: Mapping[str, str] = HASHES,
) -> list[FakeCall]:
    """What ``stale`` runs (DM-58): ``config --hash`` of the file with the
    override, ``ps -q`` of the project, the labels of its containers.
    ``running`` -- the hash on each running container; ``None`` -- every
    service runs on ``expected``; empty -- nothing runs."""
    on = dict(expected) if running is None else dict(running)
    calls = [
        FakeCall(
            tuple(cs.argv("config", "--hash", "*")),
            lines=stdout(*(f"{name} {value}" for name, value in expected.items())),
        ),
        FakeCall(
            tuple(cs.argv("ps", "-q")),
            lines=stdout(*(f"c-{name}" for name in on)),
        ),
    ]
    if on:
        calls.append(
            FakeCall(
                (
                    "docker",
                    "inspect",
                    "-f",
                    RUNNING_HASH_FORMAT,
                    *sorted(f"c-{name}" for name in on),
                ),
                lines=stdout(*(f"{name} {value}" for name, value in on.items())),
            )
        )
    return calls


def up_call(cs: ComposeStack, code: int = 0) -> FakeCall:
    """``up`` of the stack.

    Changed by DM-309 (the owner's word 14.12): no ``--wait-timeout``
    without ``policies.limits.up`` -- the number 300 is gone."""
    return FakeCall(tuple(cs.argv("up", "-d", "--no-build", "--wait")), code=code)


def observe_calls(
    cs: ComposeStack, *, running: bool = True, logs: Sequence[str] = (LOG,)
) -> list[FakeCall]:
    """What ``observe`` of DM-15 runs: config, ps, inspect, logs."""
    own = cs.product_argv()
    calls = [
        config_call(cs),
        FakeCall(
            (*own, "ps", "-q", "app"), lines=stdout(*([CONTAINER] if running else []))
        ),
    ]
    if not running:
        return calls
    networks = {"pridem": {"IPAddress": "127.0.0.1"}}
    return [
        *calls,
        FakeCall(
            (
                "docker",
                "inspect",
                "-f",
                "{{json .NetworkSettings.Networks}}",
                CONTAINER,
            ),
            lines=stdout(json.dumps(networks)),
        ),
        FakeCall(
            (*own, "logs", "--no-color", "--no-log-prefix", "--tail", "50", "app"),
            lines=stdout(*logs),
        ),
    ]


# --- the live app ---------------------------------------------------------------


class LiveApp:
    """A real HTTP app on localhost whose ``/health`` the test sets."""

    def __init__(self) -> None:
        self.health: dict[str, Json] = health()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 -- the stdlib's name
                if self.path == "/health":
                    body = json.dumps(owner.health).encode()
                elif self.path == "/ready":
                    body = b"{}"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def live() -> Iterator[LiveApp]:
    app = LiveApp()
    try:
        yield app
    finally:
        app.close()


def run(
    steps: Sequence[Step],
    runner: Runner,
    *,
    mode: str = "install",
    restore: Sequence[Step] = (),
    limits: Limits = NO_LIMITS,
) -> tuple[PlanOutcome, ListSink]:
    """``steps`` in one stack of the entry; ``limits`` -- the passport's
    ``policies.limits`` (DM-309: none by default)."""
    ticks = count()
    sink = ListSink()
    outcome = Plan(
        [StackSteps(ENTRY, steps, root=True)],
        mode=mode,  # type: ignore[arg-type]
        role="test",
        runner=runner,
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 10, 31, tzinfo=UTC),
        restore=[StackSteps(ENTRY, restore, root=True)] if restore else (),
        limits=lambda: limits,
    ).run()
    return outcome, sink


def placed(cs: ComposeStack) -> None:
    """The deploy's override put in place, as ``finalize`` does at the end of
    a green plan: for a test whose plan has ``build`` alone and runs it again
    on a box where the run went green.

    Changed by DM-89 (by the dispatcher's word, before the change): it was
    ``packages`` that put the candidate in place and removed it (DM-45); now
    ``finalize`` copies the deploy's ``<entry>.next.yml`` to ``<entry>.yml``
    and the deploy's stays, for the next run's ``build`` to compare."""
    running = replace(cs, staged=False)
    running.override.parent.mkdir(parents=True, exist_ok=True)
    running.override.write_text(cs.override.read_text())
