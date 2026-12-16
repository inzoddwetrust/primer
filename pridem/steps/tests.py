"""``tests``: the stack's tests, in their own database and their own image
(TZ 2, 6.2 item 6; contract 3 rule 20) -- the step of the command ``test``
alone (DM-309, the owner's word 14.12): no deploy runs it, on any role.

The stack is the blank's (TZ 2): the database is Postgres, named in the
``DATABASE_URL`` of the ``app`` service -- its host is the compose service of
the database, its path the live database. The tests get ``<live>_test`` in
the same server; a name that is the live one, or does not end in ``_test``, is
refused before a single command reaches the database (the fence). The live
database is never named in any command of this step.

The database service is brought up first by the same compose command as
``up`` -- the machine's override, its labels on the container and the volume
-- because on a first install nothing runs yet; with it, the services
``test.services`` names (rule 20: Redis, a queue), never the application or
the frontend (the loader refuses those names, a name the compose does not
have is ``test-service-unknown`` -- by ``refuse_unknown_services``, the one
rule of this step and of ``pridem check``, DM-209). ``--no-recreate``: a
container that is
there stays as it is, even when the release changes its image or its
configuration -- recreating the live database before ``migrate`` (the point
of no return) restarts it, and a new major of Postgres on the old data
directory would not start at all (DM-81). The tests then run against the
database server that runs now; ``up``, after ``migrate``, puts it on the
release's image. With no container (a first install) it is created.
``<live>_test`` is created when it is not there.

The tests run from the build target ``test.target`` of the ``app`` service's
Dockerfile, built here with the release's two build arguments, the machine's
labels and the machine's name ``<project>-<app>-test:<commit12>`` beside the
names the machine gives the working images (``<project>-<service>:<commit12>``,
``steps.compose.release_image``, DM-90): the working image carries no tests
(rule 20). The
container gets the test database's ``DATABASE_URL`` through an env file
(0600) -- the password is a secret, never in argv -- and writes its junit to
a directory of the host mounted where ``--junitxml=`` of ``test.run`` points.

The command runs the tests of the release ``current`` runs, on its
configuration (``staged`` off), and runs them again whatever an earlier run of
the commit said (``again``). The junit of a commit that passed stays on the
box. On ``prod`` and ``preview`` the command is refused before its run
(``test-role``); the plan would skip the step with the code ``role``.
"""

import os
import re
import shlex
import shutil
import stat
import xml.etree.ElementTree as ElementTree
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import ClassVar
from urllib.parse import urlsplit, urlunsplit

from pydantic import SecretStr

from pridem.events import Json, Secrets
from pridem.files import private_dir
from pridem.stacks.schema import Product, Service
from pridem.steps.base import (
    CheckResult,
    Mode,
    Role,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.build import build_args, copied_dockerfile
from pridem.steps.compose import (
    REFUSAL_CODES,
    ComposeStack,
    config,
    mount_flag,
    out,
)
from pridem.steps.git import run_git
from pridem.steps.packages import KEY_CODES, context_dir, image_key
from pridem.steps.passport import NO_PASSPORT, Fetched

ALL_MODES: frozenset[Mode] = frozenset({"command"})
_COMMIT = re.compile(r"[0-9a-f]{40}")
"""A commit by its whole hex, as a release of a branch is named."""
TEST_ROLES: frozenset[Role] = frozenset({"test"})
JUNIT_FILE = "junit.xml"
_NAME = "abcdefghijklmnopqrstuvwxyz0123456789_"


@dataclass
class TestReport:
    """What ``tests`` read from junit: for the verdict's ``junit`` and
    ``report.failures`` (the plan builder hands them to ``build_verdict``)."""

    __test__ = False  # not a pytest class

    junit: dict[str, int] | None = None
    failures: list[dict[str, Json]] = field(default_factory=list)


@dataclass(frozen=True)
class Database:
    """The live database of a stack and the one the tests get."""

    service: str
    user: str
    live: str
    test: str
    test_url: str


def database(document: dict[str, Json], app: str) -> Database:
    """From ``DATABASE_URL`` of ``app`` in ``config``; the fence is here."""
    services = document.get("services")
    body = services.get(app) if isinstance(services, dict) else None
    env = body.get("environment") if isinstance(body, dict) else None
    url = env.get("DATABASE_URL") if isinstance(env, dict) else None
    if not isinstance(url, str) or not url:
        raise StepFailed("no-database-url", {"service": app})
    parts = urlsplit(url)
    live = parts.path.lstrip("/")
    test = f"{live}_test"
    if not parts.hostname or not parts.username or not live:
        raise StepFailed("no-database-url", {"service": app})
    if test == live or not test.endswith("_test") or set(test) - set(_NAME):
        raise StepFailed("test-db-is-live", {"live": live, "test": test})
    test_url = urlunsplit(parts._replace(path=f"/{test}"))
    return Database(parts.hostname, parts.username, live, test, test_url)


def junit_dir(run: str) -> str | None:
    """The directory ``--junitxml=`` of ``test.run`` writes to."""
    for word in shlex.split(run):
        if word.startswith("--junitxml="):
            return str(PurePosixPath(word.removeprefix("--junitxml=")).parent)
    return None


def _line(text: str | None) -> int:
    """A failure's line: what the junit says when it is a line, else 1."""
    try:
        line = int(text or "")
    except ValueError:
        return 1
    return line if line >= 1 else 1


def read_junit(path: Path) -> TestReport:
    """Totals and failures of a junit file the stack's tests wrote.

    The file is the product's: a test with no name is ``unnamed``, a line
    that is not one (``0``, negative, a word) is 1, as a missing one; a file
    that is not XML is ``junit-unreadable`` -- never a verdict refused, never an
    exception of the step (DM-92)."""
    # The file is written by the stack's own tests on this box; expat bounds
    # entity expansion, no network is reached.
    try:
        tree = ElementTree.parse(path)  # noqa: S314
    except ElementTree.ParseError:
        raise StepFailed("junit-unreadable", {"path": str(path)}) from None
    root = tree.getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total = failed = skipped = 0
    failures: list[dict[str, Json]] = []
    for suite in suites:
        for case in suite.iter("testcase"):
            total += 1
            bad = case.find("failure")
            if bad is None:
                bad = case.find("error")
            if case.find("skipped") is not None:
                skipped += 1
            elif bad is not None:
                failed += 1
                classname = case.get("classname", "")
                text = bad.text or ""
                frames = list[Json](
                    line.strip()
                    for line in text.splitlines()
                    if ".py:" in line and not line.strip().startswith("/usr")
                )[:20]
                failures.append(
                    {
                        "test": f"{classname}.{case.get('name', '')}".strip(".")
                        or "unnamed",
                        "file": case.get("file") or classname.replace(".", "/") + ".py",
                        "line": _line(case.get("line")),
                        "message": bad.get("message")
                        or (text.splitlines()[0] if text.strip() else ""),
                        "traceback_project_frames": frames,
                        "request_ids": [],
                    }
                )
    return TestReport({"total": total, "failed": failed, "skipped": skipped}, failures)


JUNIT_LIMIT = 16 * 1024 * 1024
"""The most a junit file of the tests may take (DM-78)."""


def _take_junit(produced: Path, kept: Path) -> None:
    """Copy the junit the test container wrote: opened without following a
    symlink and checked on the open descriptor -- the container writes the
    directory in this very run, so a check of the path and a later open are
    not the same file (DM-78)."""
    try:  # O_NONBLOCK: a FIFO put there would hold the open for ever
        fd = os.open(produced, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:  # ELOOP: the name is a symlink
        raise StepFailed(
            "junit-unsafe", {"path": str(produced), "cause": "symlink"}
        ) from None
    found = os.fstat(fd)  # on the descriptor: what was opened is what is read
    cause = None
    if not stat.S_ISREG(found.st_mode):
        cause = "not-a-file"
    elif found.st_size > JUNIT_LIMIT:
        cause = "too-big"
    if cause is not None:
        os.close(fd)
        raise StepFailed("junit-unsafe", {"path": str(produced), "cause": cause})
    with os.fdopen(fd, "rb") as source:
        kept.write_bytes(source.read(JUNIT_LIMIT + 1))


TEST_SERVICE_UNKNOWN = (
    "test.services of {stack} names {services}, not services of its compose"
)
"""The text of ``test-service-unknown``, for the step and for ``pridem check``."""


def unknown_services(names: Sequence[str], document: Mapping[str, Json]) -> list[str]:
    """The names of ``test.services`` that are no service of the compose
    ``document``, in the order written. A service behind ``profiles:`` never
    reaches here: ``profiles`` is no key the machine's lists allow, and
    ``refusal`` -- of ``build`` on a box, of ``compose`` in ``pridem check``
    -- refuses it first (DM-209)."""
    services = document.get("services")
    known = set(services) if isinstance(services, dict) else set()
    return [name for name in names if name not in known]


def refuse_unknown_services(
    entry: str, names: Sequence[str], document: Mapping[str, Json]
) -> None:
    """The one rule of ``test.services`` against the compose of its entry
    (contract 3 item 28), for the step ``tests`` on a box and for ``pridem
    check`` in a repository: ``test-service-unknown`` with every such name."""
    unknown = unknown_services(names, document)
    if unknown:
        raise StepFailed(
            "test-service-unknown",
            {"stack": entry, "services": list[Json](unknown)},
        )


def refuse_junit(junit: bool, run: str) -> None:
    """``report.junit`` on and ``test.run`` with no ``--junitxml=``: the machine
    has no file to read the tests' junit from -- ``junit-path-unknown``. The
    one rule of this step and of ``pridem check`` (DM-220), as
    ``refuse_unknown_services``."""
    if junit and junit_dir(run) is None:
        raise StepFailed("junit-path-unknown")


class Tests(Step):
    """The stack's tests, from the test target, in ``<live>_test``."""

    __test__ = False  # not a pytest class
    name = "tests"
    title = "Run the tests"
    said = "{junit[total]} tests, {junit[failed]} failed"
    order = 10
    modes = ALL_MODES
    roles = TEST_ROLES
    checks: ClassVar[frozenset[str]] = frozenset({"tests"})
    codes: ClassVar[dict[str, str]] = {
        **REFUSAL_CODES,
        **NO_PASSPORT,
        **KEY_CODES,
        "run": "run the tests of {entry} at {commit} in {test_db}",
        "no-database-url": "{service} has no DATABASE_URL to take the database from",
        "test-db-is-live": "the test database {test} would be the live {live}",
        "junit-path-unknown": "report.junit is on and the test run has no --junitxml=",
        "junit-missing": "the tests wrote no junit at {path}",
        "junit-unsafe": "the junit at {path} is not taken: {cause}",
        "junit-unreadable": "the junit at {path} is not XML",
        "no-tests": "the tests ran no test",
        "failed": "{failed} of {total} tests failed",
        "no-test": "{stack} declares no test or no app",
        "test-service-unknown": TEST_SERVICE_UNKNOWN,
    }

    def __init__(
        self,
        stack: Product | Service,
        entry: str,
        *,
        release: Path,
        ref: str,
        commit: str,
        report: TestReport,
        secrets: Secrets,
        root: Path = Path("/"),
        fetched: Fetched | None = None,
        staged: bool = True,
        again: bool = False,
    ) -> None:
        """``staged`` -- on the configuration of a deploy (``next``); off --
        on the release ``current`` runs (the command ``test``, DM-309).
        ``again`` -- the tests run even when the commit passed before: the
        command runs them on a person's word."""
        self.compose = ComposeStack(
            stack, entry, release, ref, commit, root, staged=staged
        )
        self.released = staged
        """The release is named as its install named it: a deploy gives its
        own ref and commit; the command ``test`` reads them (``_as_released``)."""
        self.again = again
        self.fetched = fetched
        stage = stack.stacks[entry]
        if stage.test is None or stage.app is None:
            raise ValueError(f"{entry} declares no test or no app")
        self.run = stage.test.run
        self.target = stage.test.target
        self.services = list(stage.test.services or [])
        self.app = stage.app.service
        self.junit = stack.report.junit
        self.report = report
        self.secrets = secrets
        self.image: str | None = None
        self.failed = False
        """The tests failed and the check ``tests`` is off: no ``passed`` mark
        -- the next run asks them again (FIX2 DM-309)."""

    @property
    def image_name(self) -> str:
        """The machine's name of the test image, beside the working images'
        (``release_image``): ``<project>-<app>-test:<commit12>``."""
        return f"{self.compose.project}-{self.app}-test:{self.compose.commit[:12]}"

    @property
    def _home(self) -> Path:
        return (
            self.compose.root
            / "opt"
            / self.compose.name
            / "tests"
            / self.compose.commit
        )

    def _database(self, ctx: StepContext) -> tuple[Database, dict[str, Json]]:
        document = config(ctx, self.compose)
        found = database(document, self.app)
        self.secrets.add([SecretStr(found.test_url)])
        refuse_unknown_services(self.compose.entry, self.services, document)
        refuse_junit(self.junit, self.run)
        return found, document

    def _as_released(self, ctx: StepContext) -> None:
        """The command ``test`` (DM-309): the release ``current`` names, as
        its install named it -- the commit of its checkout (the directory of
        a tag is named by the tag), and the name its install gave the
        release (``pridem.release`` of the entry's containers at that commit;
        a branch's release is named by the branch, not by its commit). No
        container of the release, or more than one name -- the directory's
        name. The image of the
        tests then carries the labels and ``PRIMER_RELEASE`` the install's
        images carry."""
        if self.released:
            return
        release = self.compose.release
        commit = self.compose.commit
        if not _COMMIT.fullmatch(commit):
            _, lines = run_git(
                ctx, self.compose.root, ["-C", str(release), "rev-parse", "HEAD"]
            )
            commit = lines[0].strip() if lines else commit
        argv = [
            "docker", "ps", "-a",
            "--filter", f"label=pridem.stack={self.compose.entry}",
            "--filter", f"label=pridem.commit={commit}",
            "--format", '{{.Label "pridem.release"}}',
        ]  # fmt: skip
        _, lines = out(ctx, argv)
        names = sorted({line.strip() for line in lines if line.strip()})
        ref = names[0] if len(names) == 1 else release.name
        self.compose = replace(self.compose, ref=ref, commit=commit)
        self.released = True

    def check(self, ctx: StepContext) -> CheckResult:
        self._as_released(ctx)
        found, _ = self._database(ctx)
        params: dict[str, Json] = {
            "entry": self.compose.entry,
            "commit": self.compose.commit,
            "test_db": found.test,
        }
        passed = self._home / "passed"
        if not self.again and passed.is_file() and (self._home / JUNIT_FILE).is_file():
            self.report.junit = read_junit(self._home / JUNIT_FILE).junit
            return CheckResult(False)
        return CheckResult(True, local_code("run", params))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        found, document = self._database(ctx)
        self._database_up(ctx, found)
        self.image = self._build(ctx, document)
        self._run(ctx, found, document)

    def _database_up(self, ctx: StepContext, found: Database) -> None:
        compose = self.compose
        wanted = [found.service, *(s for s in self.services if s != found.service)]
        up = ["up", "-d", "--no-build", "--no-recreate", "--wait"]
        out(ctx, compose.argv(*up, operands=wanted))
        # the name is [a-z0-9_] only: database() refuses anything else
        sql = f"SELECT 1 FROM pg_database WHERE datname = '{found.test}'"  # noqa: S608
        _, lines = out(
            ctx,
            compose.argv(
                "exec",
                "-T",
                operands=(found.service, "psql", "-U", found.user, "-d", "postgres")
                + ("-tAc", sql),
            ),
        )
        if "1" not in [line.strip() for line in lines]:
            out(
                ctx,
                compose.argv(
                    "exec",
                    "-T",
                    operands=(found.service, "createdb", "-U", found.user, found.test),
                ),
            )

    def _build(self, ctx: StepContext, document: dict[str, Json]) -> str:
        services = document.get("services")
        body = services.get(self.app) if isinstance(services, dict) else None
        build = body.get("build") if isinstance(body, dict) else None
        if not isinstance(build, dict) or not isinstance(build.get("context"), str):
            raise StepFailed("no-test", {"stack": self.compose.entry})
        context = Path(str(build["context"]))
        given = str(build.get("dockerfile") or "Dockerfile")
        dockerfile = context / given
        passport = None if self.fetched is None else self.fetched.passport
        key = image_key(self.compose.stack, self.app, passport, self.compose.root)
        edition: list[str] = []
        if key:  # a package is built into app: the context build wrote, as build
            built = context_dir(
                self.compose.root, self.compose.stack.name, self.compose.entry, self.app
            )
            dockerfile = built / copied_dockerfile(context, given)
            context = built
            if "pridem.edition" in key:
                edition = ["--build-arg", f"PRIMER_EDITION={key['pridem.edition']}"]
        private_dir(self._home)
        iidfile = self._home / "image.id"
        iidfile.unlink(missing_ok=True)
        labels = {**self.compose.release_labels(), "pridem.service": f"{self.app}-test"}
        out(
            ctx,
            [
                "docker",
                "build",
                "--target",
                self.target,
                "--iidfile",
                str(iidfile),
                "-t",
                self.image_name,
                *build_args(self.compose),
                *edition,
                *[w for k, v in labels.items() for w in ("--label", f"{k}={v}")],
                "-f",
                str(dockerfile),
                str(context),
            ],
            timeout=ctx.limits.build,
        )
        return iidfile.read_text(encoding="ascii").strip()

    def _network(self, document: dict[str, Json]) -> str:
        networks = document.get("networks")
        default = networks.get("default") if isinstance(networks, dict) else None
        name = default.get("name") if isinstance(default, dict) else None
        return name if isinstance(name, str) else f"{self.compose.project}_default"

    def _run(
        self, ctx: StepContext, found: Database, document: dict[str, Json]
    ) -> None:
        if self.image is None:
            raise RuntimeError("the test image is built before the tests run")
        home = self._home
        (home / "passed").unlink(missing_ok=True)
        junit_host = home / "junit"
        shutil.rmtree(junit_host, ignore_errors=True)
        junit_host.mkdir()
        junit_host.chmod(0o777)  # the tests run as the image's user, not root
        env_file = home / "test.env"
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"DATABASE_URL={found.test_url}\n")
        target = junit_dir(self.run)
        # --mount, not -v: the product's junit path may hold a colon (DM-86 FIX)
        mount = mount_flag(junit_host, target, read_only=False) if target else []
        labels = [
            w
            for k, v in {
                **self.compose.release_labels(),
                "pridem.service": f"{self.app}-test",
            }.items()
            for w in ("--label", f"{k}={v}")
        ]
        try:
            code, _ = out(
                ctx,
                [
                    "docker",
                    "run",
                    "--rm",
                    *labels,
                    "--network",
                    self._network(document),
                    "--env-file",
                    str(env_file),
                    *mount,
                    "--",  # the image is an operand, never an option (DM-93)
                    self.image,
                    *shlex.split(self.run),
                ],
                expect=(0, 1),
                timeout=ctx.limits.tests,
            )
        finally:
            env_file.unlink(missing_ok=True)
        produced = junit_host / JUNIT_FILE
        if self.junit:
            if not os.path.lexists(produced):
                raise StepFailed("junit-missing", {"path": str(produced)})
            _take_junit(produced, home / JUNIT_FILE)
            report = read_junit(home / JUNIT_FILE)
            self.report.junit, self.report.failures = report.junit, report.failures
            totals = report.junit or {}
            if totals.get("total", 0) == 0:
                self.failed = True
                refuse(ctx, "tests", "no-tests")
            elif code != 0 or totals.get("failed", 0):
                self.failed = True
                counted: dict[str, Json] = {
                    "total": totals.get("total", 0),
                    "failed": totals.get("failed", 0),
                }
                refuse(ctx, "tests", "failed", counted)
        elif code != 0:
            self.failed = True
            refuse(ctx, "tests", "failed", {"total": 0, "failed": 1})
        if not self.failed:  # off and failed: no mark, asked again next run
            (home / "passed").write_text(self.compose.commit + "\n", encoding="ascii")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        found, _ = self._database(ctx)
        passed = self._home / "passed"
        if not passed.is_file() and not self.failed:  # failed: said in act
            refuse(ctx, "tests", "failed", {"total": 0, "failed": 0})
        fact: dict[str, Json] = {"test_db": found.test, "target": self.target}
        if not passed.is_file():
            fact["passed"] = False
        if self.report.junit is not None:
            fact["junit"] = dict[str, Json](self.report.junit)
        return Verified(fact)
