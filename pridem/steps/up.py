"""``up``: the stack entry running on the new images, never by ``down`` (TZ
7.3, 11 item 8; contract 3 rules 4, 9).

``docker compose … up -d --no-build --wait`` with the machine's override: the
project's containers, volumes and network carry ``pridem.*`` labels, ``app``
joins the network ``pridem`` under ``<name>-<app.service>``. Compose recreates
only what changed -- on an update, the application; an unchanged database
stays. No ``down``, no ``rm``, no ``--remove-orphans``: they remove
containers.

``verify`` reads the fact back: the ``app`` container runs on the image built
for this commit, and so does every service of the entry a package is built
into, on the image of its key (``steps.packages.image_key``: edition and
package versions) -- on one commit only those change, so ``check`` acts when
any of them runs on another image (DM-61 FIX); every service of the entry
runs on its configuration -- the hash compose stamps on a container
(``com.docker.compose.config-hash``) is the one ``config --hash`` gives the
product's file with the override now; a package of another version (apply:
runtime) or another environment changes it on the same image (DM-58); the
stack passes
conformance (DM-15: ``/health`` by its form, ``/ready`` 200, JSON logs,
``max_body``, no ``logging``), and ``/health`` says
the release and the commit the build got. ``check`` needs no ``act`` when all
of that already holds. The stack's ``provides`` are not this step's: they
reach the plan's memory with its environment (``steps/env.py``, DM-126).

An entry with ``jobs`` (contract 3 rule 24, DM-22) comes up in the order of
``depends_on`` of its compose: for each job, in that order, the services it
needs (all it depends on, through any but jobs) ``up --no-deps --wait``, then
the job ``run --rm --no-deps`` -- its output goes to the journal, a code but 0
is red and nothing after it runs; last, every service but the jobs ``up
--no-deps --wait``. No service depends on a job in compose (``forbidden``):
the order is the machine's, and compose would run the job again as a
dependency -- under ``--no-deps`` too, and in ``run --rm <app>`` of
``migrate`` (DM-22 FIX, measured on tier 3). A job runs whenever ``up`` of
its entry acts -- on a deploy that changes the entry: a job and every
service the machine builds carry ``pridem.commit`` in their configuration
(the other services do not, DM-350), so a new commit acts, and so does a
changed environment (a value the passport puts in it), new data or a package;
the passport's number alone changes nothing in the entry (FIX 2). An update
with nothing changed does not act, and ``doctor`` has nothing to say.

A job leaves no container to read its outcome from, so the step keeps it: a
job that ended with code 0 has a record, ``/opt/<stack>/jobs/<entry>/<job>``
-- the hash of the configuration it ran on (``config --hash``), written after
its run and removed before it. A job without the record of its configuration
now -- it failed, the run was cut, it never ran -- is run again though every
service of the entry is up as it should be: ``check`` needs ``act`` for it,
``act`` runs such jobs alone, in their order, and ``doctor`` says so
(DM-126: ``storage-init`` failed on a first install, and the repeat was
green without it). ``destroy`` takes the records with ``/opt/<stack>``.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import ClassVar

from pridem.conformance.health import FORM_LINE, warnings_of
from pridem.conformance.stack import (
    Observed,
    check_stack,
    observe,
    problems_param,
)
from pridem.events import Json
from pridem.files import atomic_write
from pridem.runner import Stream
from pridem.stacks.schema import Product, Service
from pridem.stacks.seams import Pair
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    Waiting,
    local_code,
    refuse,
    wait_until,
)
from pridem.steps.compose import (
    REFUSAL_CODES,
    ComposeStack,
    config,
    config_hashes,
    image_of,
    job_services,
    out,
    running_image,
    stale,
)
from pridem.steps.packages import KEY_CODES, image_key
from pridem.steps.passport import NO_PASSPORT, Fetched

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
READY = Waiting(poll_s=2)
"""How ``verify`` reads the live checks again after ``up``: past the
healthcheck ``up --wait`` waited for, what is left is an application without
one -- a cold start of the server and its first connections (DM-80); until
``policies.limits.up``, without it until they answer (DM-309)."""


INSPECT_FORMAT = "{{.Name}} {{len .Containers}}"
JOBS_DIR = "jobs"
"""``/opt/<stack>/jobs``: the records of the jobs that ended well."""


def job_record(compose: ComposeStack, job: str) -> Path:
    """``/opt/<stack>/jobs/<entry>/<job>``: the configuration hash the job
    last ended well on (DM-126)."""
    return compose.root / "opt" / compose.name / JOBS_DIR / compose.entry / job


def _depends(body: Json) -> list[str]:
    """The services ``depends_on`` names in ``config`` (a mapping there)."""
    found = body.get("depends_on") if isinstance(body, dict) else None
    return sorted(found) if isinstance(found, dict) else []


def job_order(document: dict[str, Json], jobs: frozenset[str]) -> list[str]:
    """The jobs of ``document`` in the order of ``depends_on`` (compose has no
    cycle), each tie by name: of the services nothing still waits for, the
    first by name goes first."""
    services = document.get("services")
    graph = {
        name: set(_depends(body))
        for name, body in (services.items() if isinstance(services, dict) else ())
    }
    order: list[str] = []
    while graph:
        ready = sorted(name for name, needs in graph.items() if not needs & set(graph))
        if not ready:  # a cycle: compose refuses it before up runs
            break
        order.append(ready[0])
        del graph[ready[0]]
    return [name for name in order if name in jobs]


def needed_by(document: dict[str, Json], job: str, jobs: frozenset[str]) -> list[str]:
    """Every service but a job that ``job`` depends on, directly or through
    another such service, sorted; the jobs on its way ran before it."""
    services = document.get("services")
    graph = {
        name: _depends(body)
        for name, body in (services.items() if isinstance(services, dict) else ())
    }
    seen: set[str] = set()
    todo = list(graph.get(job, []))
    while todo:
        name = todo.pop()
        if name in seen or name in jobs:
            continue
        seen.add(name)
        todo += graph.get(name, [])
    return sorted(seen)


def _recorded(compose: ComposeStack, job: str) -> str | None:
    """What the record of ``job`` holds; ``None`` without one."""
    record = job_record(compose, job)
    if not record.is_file():
        return None
    return record.read_text(encoding="utf-8").strip()


def _lines(ctx: StepContext, argv: list[str]) -> list[str]:
    found: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        if stream is Stream.STDOUT and line.strip():
            found.append(line.strip())

    ctx.runner.run(argv, timeout=ctx.limits.command, on_line=keep)
    return found


def _json_list(value: Json) -> list[Json]:
    return list(value) if isinstance(value, list) else []


def _document(seen: Observed) -> dict[str, Json]:
    if seen.health is None:
        return {}
    try:
        document = json.loads(seen.health)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return document if isinstance(document, dict) else {}


class Up(Step):
    """One stack entry up on the images of this commit and key, checked live."""

    name = "up"
    title = "Start the containers"
    said = "health {health}"
    order = 15  # after egress (14): the application starts with its proxy ready
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"up", "network"})
    codes: ClassVar[dict[str, str]] = {
        **REFUSAL_CODES,
        **NO_PASSPORT,
        **KEY_CODES,
        "up": "bring {entry} up at {commit}",
        "pair-networks": "remove {networks}: networks of pairs of {entry} no more",
        "pair-networks-left": "networks of pairs no more are still there: {networks}",
        "jobs-undone": "jobs of {entry} have no record of a good run: {jobs}",
        "no-image": "no image of {service} at {commit}: build runs before up",
        "old-image": "{service} runs on {running}, not on {expected}",
        "old-config": "{service} runs on configuration {running}, not on {expected}",
        "conformance": "{stack} does not conform: {problems}",
        "service-warning": "{entry} warns: {warning}",
        "warnings-form": "{entry}: " + FORM_LINE,
        "release-mismatch": (
            "/health says {release} at {commit}, not {expected_release} at "
            "{expected_commit}"
        ),
    }

    def __init__(
        self,
        stack: Product | Service,
        entry: str,
        *,
        release: Path,
        ref: str,
        commit: str,
        root: Path = Path("/"),
        fetched: Fetched | None = None,
        waiting: Waiting = READY,
        points: Sequence[Pair] = (),
    ) -> None:
        self.compose = ComposeStack(
            stack, entry, release, ref, commit, root, staged=True
        )
        self.points = list(points)  # the pairs of the box (DM-62)
        self.fetched = fetched
        self.waiting = waiting
        self._ran: list[str] = []  # the jobs ``act`` ran, in order (DM-22)

    def _watched(self, ctx: StepContext) -> list[str]:
        """The services whose image ``up`` checks: ``app``, and every service
        of this entry a package is built into (``apply: build``) -- on one
        commit only those get a new image, by a new version or edition. Which
        services the entry has is its ``config``, read only when the product
        builds a package in."""
        app = self.compose.app_service
        watched = [] if app is None else [app]
        stack = self.compose.stack
        places = (
            {place.service for slot in stack.packages.values() for place in slot.build}
            if isinstance(stack, Product)
            else set()
        )
        places.discard(app)
        if places:
            services = config(ctx, self.compose).get("services")
            known = set(services) if isinstance(services, dict) else set()
            watched += sorted(places & known)
        return watched

    def _expected(self, ctx: StepContext, service: str) -> str | None:
        """The image ``service`` must run on: the one built for this commit and,
        when a package is built into it, its key."""
        passport = None if self.fetched is None else self.fetched.passport
        key = image_key(self.compose.stack, service, passport, self.compose.root)
        found = image_of(ctx, self.compose, service, key)
        return found[0] if len(found) == 1 else None

    def _problems(self, ctx: StepContext) -> tuple[list[str], dict[str, Json]]:
        seen = observe(
            ctx,
            self.compose.stack,
            self.compose.entry,
            release=self.compose.release,
            project=self.compose.project,
            env_file=self.compose.env_file,
        )
        problems = [
            str(p)
            for p in problems_param(
                check_stack(self.compose.stack, self.compose.entry, seen)
            )
        ]
        return problems, _document(seen)

    def _gone_pairs(self, ctx: StepContext) -> list[str]:
        """The networks of this provider's pairs that are no more: labelled
        ``pridem.point`` with its ``pridem.stack``, not among its pairs now,
        no container on them (DM-62). One still holding a container -- a
        consumer leaving in this very run, started after its provider -- is
        left to the next run. Only an entry that exposes points looks."""
        if not self.compose.stack.stacks[self.compose.entry].expose:
            return []
        mine = f"label=pridem.stack={self.compose.stack_labels()['pridem.stack']}"
        names = _lines(
            ctx,
            [
                "docker", "network", "ls", "--filter", mine,
                "--filter", "label=pridem.point", "--format", "{{.Name}}",
            ],
        )  # fmt: skip
        now = {p.network for p in self.points if p.provider == self.compose.entry}
        others = sorted(set(names) - now)
        if not others:
            return []
        held = _lines(
            ctx,
            ["docker", "network", "inspect", "--format", INSPECT_FORMAT, *others],
        )
        empty = {
            name
            for name, _, count in (line.partition(" ") for line in held)
            if count == "0"
        }
        return [name for name in others if name in empty]

    def _taken(self, ctx: StepContext, check: CheckResult) -> dict[str, Json]:
        """The networks ``act`` took, read back: none of them is still there;
        the fact says how many (``par0`` §10)."""
        gone = _json_list(check.data.get("gone"))
        if not gone:
            return {}
        left = self._gone_pairs(ctx)
        if left:
            found: dict[str, Json] = {"networks": list[Json](left)}
            refuse(ctx, "network", "pair-networks-left", found)
        return {"pair_networks_removed": len(gone) - len(left)}

    def _undone(self, ctx: StepContext) -> list[str]:
        """The jobs of the entry with no record of a good run on their
        configuration now, sorted; an entry without jobs asks compose
        nothing."""
        jobs = job_services(self.compose)
        if not jobs:
            return []
        hashes = config_hashes(ctx, self.compose)
        return sorted(
            job for job in jobs if _recorded(self.compose, job) != hashes.get(job)
        )

    def check(self, ctx: StepContext) -> CheckResult:
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "commit": self.compose.commit,
        }
        gone = self._gone_pairs(ctx)
        needed = CheckResult(True, local_code("up", params), {"gone": list[Json](gone)})
        result = self._check(ctx, needed)
        if result.needed:
            return result
        undone = self._undone(ctx)
        if undone:  # every service is up as it should be: these jobs alone
            return CheckResult(
                True,
                local_code("up", params),
                {"gone": list[Json](gone), "up": False, "jobs": list[Json](undone)},
            )
        if not gone:
            return result
        pairs_only: dict[str, Json] = {
            "entry": self.compose.entry,
            "networks": list[Json](gone),
        }
        return CheckResult(
            True,
            local_code("pair-networks", pairs_only),
            {"gone": list[Json](gone), "up": False},
        )

    def _check(self, ctx: StepContext, needed: CheckResult) -> CheckResult:
        for service in self._watched(ctx):
            expected = self._expected(ctx, service)
            if (
                expected is None
                or running_image(ctx, self.compose, service) != expected
            ):
                return needed
        if stale(ctx, self.compose):
            return needed
        problems, document = self._problems(ctx)
        if problems or not self._same_release(document):
            return needed
        return CheckResult(False)

    def _same_release(self, document: dict[str, Json]) -> bool:
        if self.compose.app_service is None:
            return True
        return (document.get("release"), document.get("commit")) == (
            self.compose.ref,
            self.compose.commit,
        )

    def _up(self, ctx: StepContext, *services: str) -> None:
        argv = ["up", "-d", "--no-build", "--wait"]
        if ctx.limits.up is not None:  # no limit -- compose waits (DM-309)
            argv += ["--wait-timeout", str(ctx.limits.up)]
        if services:  # an entry with jobs names what comes up (DM-22)
            argv.append("--no-deps")
        # compose ends the wait itself, at --wait-timeout
        out(ctx, self.compose.argv(*argv, operands=services), timeout=None)

    def _with_jobs(
        self, ctx: StepContext, jobs: frozenset[str], only: Sequence[str] | None = None
    ) -> list[str]:
        """The jobs, each after what it needs; then every other service.
        ``only`` -- these jobs alone, and no other service: the entry is up,
        and they have no record of a good run (DM-126). A job's record goes
        before its run and comes back after its code 0, with the hash of its
        configuration. The jobs run, in their order -- the fact of
        ``verify``."""
        document = config(ctx, self.compose)
        hashes = config_hashes(ctx, self.compose)
        ran: list[str] = []
        for job in job_order(document, jobs):
            if only is not None and job not in only:
                continue
            needed = needed_by(document, job, jobs)
            if needed:
                self._up(ctx, *needed)
            record = job_record(self.compose, job)
            record.unlink(missing_ok=True)
            out(
                ctx,
                self.compose.argv("run", "--rm", "--no-deps", operands=(job,)),
                timeout=ctx.limits.up,
            )
            record.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(record, hashes[job] + "\n", 0o644)
            ran.append(job)
        if only is not None:
            return ran
        services = document.get("services")
        rest = sorted(set(services) - jobs) if isinstance(services, dict) else []
        if rest:  # an entry of jobs alone has nothing to keep running
            self._up(ctx, *rest)
        return ran

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self._ran = []
        jobs = job_services(self.compose)
        if check.data.get("up", True):
            if jobs:
                self._ran = self._with_jobs(ctx, jobs)
            else:
                self._up(ctx)
        elif check.data.get("jobs"):  # the jobs without a good run, alone
            undone = [str(job) for job in _json_list(check.data.get("jobs"))]
            self._ran = self._with_jobs(ctx, jobs, undone)
        gone = [str(name) for name in _json_list(check.data.get("gone"))]
        if gone:  # exactly the ones check found (DM-62)
            out(ctx, ["docker", "network", "rm", *gone])

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        fact: dict[str, Json] = {"stack": self.compose.entry, **self._taken(ctx, check)}
        if self._ran:  # each one's code 0, read by the runner (DM-22)
            fact["jobs"] = list[Json](self._ran)
        undone = self._undone(ctx)  # read back: every job has its record
        if undone:
            params: dict[str, Json] = {
                "entry": self.compose.entry,
                "jobs": list[Json](undone),
            }
            refuse(ctx, "up", "jobs-undone", params)
        app = self.compose.app_service
        built: dict[str, Json] = {}
        for service in self._watched(ctx):
            expected = self._expected(ctx, service)
            if expected is None:
                raise StepFailed(
                    "no-image", {"service": service, "commit": self.compose.commit}
                )
            running = running_image(ctx, self.compose, service)
            if running != expected:
                old: dict[str, Json] = {
                    "service": service,
                    "expected": expected,
                    "running": running or "none",
                }
                refuse(ctx, "up", "old-image", old)
            if service == app:
                fact["image"] = expected
            else:
                built[service] = expected
        if built:
            fact["built"] = built
        behind = stale(ctx, self.compose)
        if behind:
            service = min(behind)
            expected, running = behind[service]
            config: dict[str, Json] = {
                "service": service,
                "expected": expected,
                "running": running,
            }
            refuse(ctx, "up", "old-config", config)
        # ``up --wait`` waited for a healthcheck the compose file declares; an
        # application without one may still be starting: its live checks are
        # read again until they pass or READY_WAIT_S ends (DM-80)
        seen: list[tuple[list[str], dict[str, Json]]] = []

        def conforms() -> bool:
            seen[:] = [self._problems(ctx)]
            problems, document = seen[0]
            return not problems and self._same_release(document)

        wait_until(ctx, conforms, self.waiting)
        problems, document = seen[0]
        if problems:
            raise StepFailed(
                "conformance",
                {"stack": self.compose.entry, "problems": list[Json](problems)},
            )
        said = {"release": self.compose.ref, "commit": self.compose.commit}
        if not self._same_release(document):
            said = {
                "release": str(document.get("release")),
                "commit": str(document.get("commit")),
            }
            mismatch: dict[str, Json] = {
                **said,
                "expected_release": self.compose.ref,
                "expected_commit": self.compose.commit,
            }
            refuse(ctx, "up", "release-mismatch", mismatch)
        if app is None:
            return Verified(fact)
        fact.update({**said, "health": "ok", "ready": 200})
        # what the stack says it does wrong and still works: lines of a green
        # verdict, the verdict cleans them as every text (protocol 1.19)
        lines, problem = warnings_of(document)
        entry = self.compose.entry
        if problem is not None:
            form = {"entry": entry, "problem": problem}
            return Verified(fact, warnings=(local_code("warnings-form", form),))
        return Verified(
            fact,
            warnings=tuple(
                local_code("service-warning", {"entry": entry, "warning": line})
                for line in lines
            ),
        )
