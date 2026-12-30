"""``doctor`` on a box whose branch, package or service went on (DM-430): the
new version is a difference ``doctor`` names, not a breakage of the server.
``product_fit`` does not judge what it cannot know without the new commit --
its stack is ``ladder:unresolved``, as its neighbours'; before a rollout it is
as strict as ever.

The harness is this file's own: the plan of ``deploy_plan`` on ``file://``
remotes (``services_support``), its sources run by the plan in the mode under
test with real git; every other command -- docker, the app -- by a strict
script (``GitReal``). The box is ``core``: the product and its service, whose
seams the product's ``render_env`` takes.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

import pytest
import yaml
from compose_support import (
    LiveApp,
    config_call,
    executable_calls,
    health,
    image_call,
    raw_config_call,
)
from contract_support import example
from passport_support import passport_example, section, write_passport
from plan_support import ListSink
from services_support import (
    NO_SECRETS,
    deferred,
    git,
    product_data,
    remote,
    remotes,
    run_stacks,
)
from test_doctor_seams import _doctor_calls
from test_probe_DM_67_derived import APP, ASKED, CONFIG, comms, script

from pridem.events import PlanOutcome
from pridem.plan import Deferred, Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, FakeRunner, OnLine, Result, SubprocessRunner
from pridem.stacks.passport import load_passport
from pridem.state import Box
from pridem.steps.build import Build
from pridem.steps.compose import ComposeStack
from pridem.steps.declared import ProductFit
from pridem.steps.passport import Fetched
from pridem.steps.sources import Resolved
from pridem.verbs.plans import Source, Wanted, deploy_plan
from pridem.verbs.run import Planned, Session

PRODUCT = str(example("product.yaml")["name"])
SERVICE = str(comms(0)["name"])
"""The product and its service of contract 3's examples, by their names there."""


def _params() -> dict[str, str]:
    """``params.<product>`` of the passport: every param the product
    declares, a value each."""
    env = product_data(Path("/r"))["env"]
    assert isinstance(env, dict)
    return {
        key: "https://x.example.org" if key.endswith("_URL") else "ru"
        for key, var in env.items()
        if isinstance(var, dict) and var.get("source") == "param"
    }


PARAMS = _params()
MISSING = sorted(PARAMS)[0]
LACKING = {key: value for key, value in PARAMS.items() if key != MISSING}
"""The same with one param the product declares missing: ``MISSING``."""


class GitReal(FakeRunner):
    """``git`` runs for real -- the sources on ``file://``; every other
    command follows the strict script."""

    def __init__(self, *calls: FakeCall) -> None:
        super().__init__(*calls)
        self._real = SubprocessRunner()

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float | None,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        if argv[0] == "git":
            return self._real.run(
                argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
            )
        return super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )


@dataclass
class World:
    tmp: Path
    app: LiveApp

    @property
    def root(self) -> Path:
        return self.tmp / "box"


def _skin(data: dict[str, object]) -> None:
    """The product takes the package ``skin`` (into its frontend) -- the
    passport may give it or not."""
    packages = example("product.yaml")["packages"]
    assert isinstance(packages, dict)
    data["packages"] = {"skin": packages["skin"]}


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    app = LiveApp()
    try:
        remotes(tmp_path, comms(app.port), product_patch=_skin)
        yield World(tmp_path, app)
    finally:
        app.close()


def _passport(
    world: World,
    *,
    pins: Mapping[str, str] | None = None,
    params: Mapping[str, str] = PARAMS,
    packages: Mapping[str, object] | None = None,
    name: str = "p",
) -> Path:
    """The passport of a test box: ``core``, the service's token asked, ``pins`` --
    the passport's versions of services (rule 20)."""
    data = passport_example()
    data["asked"] = {SERVICE: {"TELEGRAM_BOT_TOKEN": ASKED}}
    data["edition"] = "core"
    data["packages"] = dict(packages or {})
    section(data, "server")["role"] = "test"
    section(data, "product").update(
        {"repo": f"file://{world.tmp}/{PRODUCT}.git", "ref": "main"}
    )
    section(data, "params")[PRODUCT] = dict(params)
    if pins:
        data["services"] = {key: {"version": value} for key, value in pins.items()}
    folder = world.tmp / name
    folder.mkdir(exist_ok=True)
    return write_passport(folder, data)


def _made(world: World, mode: str, file: Path) -> Planned:
    """``deploy_plan`` of ``mode`` on the box, the passport as fetched."""
    session = Session(Box(world.root / "opt" / "pridem"), "r1", Fetched(), NO_SECRETS)
    wanted = Wanted(mode=mode, source=Source(file=file))
    made = deploy_plan(session, world.root, wanted, None)
    assert made.fetched is not None
    made.fetched.passport = load_passport(file)
    return made


def _sources(world: World, file: Path) -> Planned:
    """``install`` of the sources and the dependencies alone: the releases of
    the product and of each service on the box, nothing run."""
    made = _made(world, "install", file)
    for name in ("pridem-sources", "pridem-dependencies"):
        outcome = run_stacks(deferred(made, name))
        assert outcome.code is ExitCode.OK, outcome.steps
    return made


def _service_of(made: Planned) -> ComposeStack:
    build = {s.name: s for s in deferred(made, "pridem-services")}[SERVICE].steps[1]
    assert isinstance(build, Build)
    return build.compose


def _install(world: World, file: Path) -> ComposeStack:
    """``install`` of the box on ``file``: the sources, then the service's ladder and
    the product's ``render_env`` by the DM-67 script; ``/health`` of the service
    says its release."""
    made = _sources(world, file)
    services = {s.name: s for s in deferred(made, "pridem-services")}
    cs = _service_of(made)
    product = deferred(made, "pridem-product")
    [later] = [s for s in product if s.name == SERVICE]
    world.app.health = health(service=SERVICE, release=cs.ref, commit=cs.commit)
    world.app.health["alembic_head"] = None
    ticks = count()
    with FakeRunner(*script(cs, world.root / "opt" / SERVICE / "env")) as runner:
        outcome = Plan(
            [
                services["pridem-seams"],
                services[SERVICE],
                StackSteps(PRODUCT, [product[0].steps[0]]),
                # a second half of an entry is made by a deferred stack
                Deferred("pridem-product", lambda: [later], after="fetch_root"),
                StackSteps("root", [], root=True),
            ],
            mode="install",
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 30, tzinfo=UTC),
        ).run()
    assert outcome.code is ExitCode.OK, outcome.steps
    return cs


def _ladder(made: Planned, *, whole: bool) -> list[StackSteps | Deferred]:
    """The plan's stacks from ``pridem-sources`` on, as ``deploy_plan`` made
    them, each built by the plan when it reaches it. ``whole`` -- every one;
    else the sources, ``product_fit``, the services' and, of the product's
    entries, ``render_env`` and the service's second half: what the strict script of
    ``test_doctor_seams`` holds (no edge, frontend, finalize, pairs)."""
    real = [s for s in made.stacks if isinstance(s, Deferred)]
    if whole:
        return list(real)
    by_name = {s.name: s for s in real}

    def product() -> Sequence[StackSteps] | None:
        built = by_name["pridem-product"].build()
        if built is None:
            return None
        own = built[0]
        later = [s for s in built if s.name == SERVICE]
        return [StackSteps(own.name, [own.steps[0]]), *later]

    return [
        by_name["pridem-sources"],
        by_name["pridem-dependencies"],
        by_name["pridem-fit"],
        by_name["pridem-services"],
        Deferred("pridem-product", product, after="fetch_root"),
    ]


def _run(
    stacks: Sequence[StackSteps | Deferred], mode: str, calls: Sequence[FakeCall]
) -> PlanOutcome:
    ticks = count()
    rooted = any(s.root for s in stacks)  # the plan's own ``finalize``, whole
    root = [] if rooted else [StackSteps("root", [], root=True)]
    with GitReal(*calls) as runner:
        return Plan(
            [*stacks, *root],
            mode=mode,  # type: ignore[arg-type]
            role="test",
            runner=runner,
            sink=ListSink(),
            clock=lambda: float(next(ticks)),
            now=lambda: datetime(2026, 12, 30, tzinfo=UTC),
        ).run()


def _doctor(
    world: World, file: Path, calls: Sequence[FakeCall] = (), *, whole: bool = False
) -> PlanOutcome:
    return _run(_ladder(_made(world, "doctor", file), whole=whole), "doctor", calls)


def _red(outcome: PlanOutcome) -> list[tuple[str, str, str | None]]:
    return [
        (r.stack, r.name, None if r.reason is None else r.reason.code)
        for r in outcome.steps
        if r.status == "failed"
    ]


def _diff(outcome: PlanOutcome) -> set[tuple[str, str, str]]:
    return {(d.stack, d.name, d.reason.code) for d in outcome.doctor_diff}


def _push(world: World, name: str = PRODUCT) -> str:
    """A new commit on ``main`` of ``name``'s remote; its hash."""
    work = world.tmp / "work" / name
    git(work, "commit", "-q", "--allow-empty", "-m", "next")
    git(work, "push", "-q", str(world.tmp / f"{name}.git"), "main")
    return git(work, "rev-parse", "HEAD")[0]


def _tag(world: World, version: str) -> None:
    """A new release of the service, ``v<version>``: a commit and its tag."""
    work = world.tmp / "work" / SERVICE
    (work / "CHANGES").write_text(f"{version}\n", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", version)
    git(work, "tag", f"v{version}")
    git(work, "push", "-q", str(world.tmp / f"{SERVICE}.git"), "main", f"v{version}")


def _snapshot(root: Path) -> dict[str, bytes]:
    """Every file under ``/opt`` of the box but the machine's own run files,
    and its bytes: what ``doctor`` must leave as it was."""
    out: dict[str, bytes] = {}
    for path in sorted((root / "opt").rglob("*")):
        if path.is_symlink():
            out[str(path)] = str(path.readlink()).encode()
        elif path.is_file():
            out[str(path)] = path.read_bytes()
    return out


UNRESOLVED_AFTER_ROOT = {
    ("pridem-dependencies", "ladder", "ladder:unresolved"),
    ("pridem-fit", "ladder", "ladder:unresolved"),
    ("pridem-points", "ladder", "ladder:unresolved"),
    ("pridem-services", "ladder", "ladder:unresolved"),
    ("pridem-product", "ladder", "ladder:unresolved"),
    ("pridem-edge", "ladder", "ladder:unresolved"),
    ("pridem-frontend", "ladder", "ladder:unresolved"),
    ("pridem-finalize", "ladder", "ladder:unresolved"),
}


# --- 5: the branch went on ------------------------------------------------------------


def test_probe_DM_430_doctor_names_a_new_commit_and_is_not_red(world: World) -> None:
    """The case of 27.12: the box installed, a commit comes to its branch,
    ``doctor`` -- the plan's whole ladder from the sources on. No step is red;
    ``fetch_root`` names the new version (``fetch_root:fetch`` on ``main``:
    what the Panel shows as new code), and ``product_fit`` says it does not
    judge without the new commit -- its stack unresolved until
    ``fetch_services``, as its neighbours'. Nothing on the box changed. Red on
    ``primer@2497c53``: ``product_fit`` failed ``product-fit-unread``."""
    file = _passport(world)
    _sources(world, file)
    _push(world)
    before = _snapshot(world.root)
    doctor = _doctor(world, file, whole=True)
    assert _red(doctor) == [], doctor.steps
    assert doctor.code is ExitCode.INCOMPLETE
    diff = _diff(doctor)
    assert diff == {
        ("pridem-sources", "fetch_root", "fetch_root:fetch"),
        *UNRESOLVED_AFTER_ROOT,
    }, doctor.doctor_diff
    [fetch] = [d for d in doctor.doctor_diff if d.name == "fetch_root"]
    assert fetch.reason.params == {"entry": PRODUCT, "ref": "main"}
    [fit] = [d for d in doctor.doctor_diff if d.stack == "pridem-fit"]
    assert fit.reason.params == {"after": "fetch_services"}
    assert _snapshot(world.root) == before


# --- 7: the branch in place -----------------------------------------------------------


def test_probe_DM_430_doctor_with_the_branch_in_place(world: World) -> None:
    """Nothing went on: ``doctor`` is empty, as before DM-430 -- the sources,
    ``product_fit`` judging the commit in place, the service's ladder and the
    product's ``render_env`` with the service's seams. The pair: the passport lacks a
    param the commit in place declares -- ``product_fit`` shows it, red, as
    before (and ``render_env`` of the entry that takes it)."""
    file = _passport(world)
    cs = _install(world, file)
    before = _snapshot(world.root)
    doctor = _doctor(world, file, _doctor_calls(cs))
    assert doctor.code is ExitCode.OK, (doctor.steps, doctor.doctor_diff)
    assert doctor.doctor_diff == () and _red(doctor) == []
    # it judged: the same commit with a param less is red, the pair below
    assert _snapshot(world.root) == before

    lacking = _passport(world, params=LACKING, name="lacking")
    doctor = _doctor(world, lacking, _doctor_calls(cs))
    assert _red(doctor) == [
        ("pridem-fit", "product_fit", "product_fit:product-fit"),
        (PRODUCT, "render_env", "render_env:missing"),  # as before DM-430 too
    ]
    [fit] = [r for r in doctor.steps if r.name == "product_fit"]
    assert fit.reason is not None and MISSING in repr(fit.reason.params)


# --- 9: the passport's version of a service ------------------------------------------


def test_probe_DM_430_doctor_takes_the_passports_version(world: World) -> None:
    """The case of 30.12 (``doctor`` 2026-12-30T03:21:36Z-92f4): the passport
    holds the service at 1.1.0, the product's lock at 1.0.0, the box runs
    1.1.0 and keeps the release of 1.0.0 too. ``doctor`` compares the box with
    what a plain ``update`` would put on it -- the passport's version, by the
    rule of ``check_lock`` -- and is empty: no ``build``, ``derive_env``,
    ``up``; the product's ``render_env`` takes the service's seams. Nothing on
    the box changed. Red on ``primer@2497c53``: ``doctor`` read the lock's
    1.0.0 (its release is on the box), and the service's ladder of 1.0.0 is not
    this script's -- the strict script stops it by the form of the command.

    The pairs: (a) no version in the passport -- the lock's 1.0.0, what a
    plain ``update`` would put back, is a difference, red none; (b) a param
    less -- ``render_env`` still says it, red; (c) ``minted.yaml`` of the
    product damaged -- red: ``doctor`` turns ``seam-before-health`` alone into
    a difference."""
    _tag(world, "1.1.0")
    plain = _passport(world)
    lock = _service_of(_sources(world, plain))  # the lock's release on the box
    assert lock.ref == "v1.0.0"
    pinned = _passport(world, pins={SERVICE: "1.1.0"}, name="pinned")
    cs = _install(world, pinned)
    assert cs.ref == "v1.1.0"
    before = _snapshot(world.root)
    doctor = _doctor(world, pinned, _doctor_calls(cs))
    assert doctor.code is ExitCode.OK, (doctor.steps, doctor.doctor_diff)
    assert doctor.doctor_diff == () and _red(doctor) == []
    assert _snapshot(world.root) == before

    # the pair (a): no version in the passport -- a plain update would put the
    # lock's 1.0.0 back: the service's ladder of 1.0.0 would act, the product's
    # ``render_env`` render after it; red none
    doctor = _doctor(world, plain, _ahead_calls(lock))
    assert _red(doctor) == [], doctor.steps
    assert _diff(doctor) == {
        (SERVICE, "build", "build:build"),
        (SERVICE, "derive_env", "derive_env:derive"),
        (SERVICE, "up", "up:up"),
        (PRODUCT, "render_env", "render_env:render"),
    }, doctor.doctor_diff
    [build] = [d for d in doctor.doctor_diff if d.name == "build"]
    assert build.reason.params["commit"] == lock.commit

    # the pair (b): the passport's version, a param less -- the service's seams are
    # there, so ``render_env`` says what it lacks, red, as before DM-430: the
    # branch of ``doctor`` in it is ``seam-before-health`` alone
    lacking = _passport(world, pins={SERVICE: "1.1.0"}, params=LACKING, name="less")
    doctor = _doctor(world, lacking, _doctor_calls(cs))
    assert _red(doctor) == [
        ("pridem-fit", "product_fit", "product_fit:product-fit"),
        (PRODUCT, "render_env", "render_env:missing"),
    ], doctor.steps
    assert _snapshot(world.root) == before

    # the pair (c): a refusal of reading the environment itself -- a minted
    # value of another form -- is red in ``doctor`` too
    minted = world.root / "opt" / PRODUCT / "env" / "minted.yaml"
    data = yaml.safe_load(minted.read_text(encoding="utf-8"))
    data[sorted(data)[0]] = "short"
    minted.write_text(yaml.safe_dump(data), encoding="utf-8")
    doctor = _doctor(world, pinned, _doctor_calls(cs))
    assert _red(doctor) == [(PRODUCT, "render_env", "render_env:minted-damaged")]


# --- 6: a package or a service went on -----------------------------------------------


def _skin_remote(world: World) -> dict[str, object]:
    """A package release ``v1.0.0`` on its remote, for the passport to give."""
    remote(world.tmp, "skin", {"index.css": "body {}\n"})
    return {"skin": {"repo": f"file://{world.tmp}/skin.git", "version": "1.0.0"}}


def _ahead_calls(cs: ComposeStack) -> list[FakeCall]:
    """the service's ladder of a release whose image is not built: ``build`` reads
    its configuration and finds no image of the commit -- the rest of the
    ladder would act, and asks docker nothing more."""
    return [
        raw_config_call(cs, CONFIG),
        config_call(cs, CONFIG),
        *executable_calls(cs, CONFIG),
        image_call(cs, APP),
    ]


@pytest.mark.parametrize("ahead", ["package", "new", "new-on-the-box", "all"])
def test_probe_DM_430_doctor_with_a_package_or_a_service_ahead_is_not_red(
    world: World, ahead: str
) -> None:
    """The box runs the service at the passport's 1.1.0. Then:

    - ``package``: the passport gives a package the box does not have --
      ``fetch_packages:fetch``; the commit is read whole, ``product_fit``
      judges it and finds nothing; the rest as it runs.
    - ``new``: the passport's version of the service is 1.2.0, not applied, its
      release not on the box -- ``fetch_services:fetch``; the service is not read,
      ``product_fit``, the service's ladder and the product's are unresolved until
      ``fetch_services``: never built over half the services.
    - ``new-on-the-box``: the same, 1.2.0's release on the box already --
      the service is read at 1.2.0: its ladder would ``build``, ``derive_env``, ``up``,
      and the product's ``render_env`` would render after it --
      ``render_env:render``, not ``seam-before-health``. The pair: the passport
      lacks a param the commit declares -- the commit is read whole, so
      ``product_fit`` names it, red, as before DM-430.
    - ``all``: a new commit on the branch with the passport's 1.2.0 -- the
      product is not read: as on a new commit alone.

    No step is red in any of them, and nothing on the box changed. Red on
    ``primer@2497c53``: ``new-on-the-box`` -- ``render_env:seam-before-health``
    and the service read at the lock's version; ``new`` and ``all`` --
    ``product_fit``."""
    _tag(world, "1.1.0")
    _tag(world, "1.2.0")
    pinned = _passport(world, pins={SERVICE: "1.1.0"}, name="pinned")
    cs = _install(world, pinned)
    newer = _passport(world, pins={SERVICE: "1.2.0"}, name="newer")
    calls: list[FakeCall] = []
    if ahead == "package":
        newer = _passport(
            world, pins={SERVICE: "1.1.0"}, packages=_skin_remote(world), name="package"
        )
        calls = _doctor_calls(cs)
    elif ahead == "new-on-the-box":
        cs = _service_of(_sources(world, newer))  # 1.2.0's release on the box
        assert cs.ref == "v1.2.0"
        calls = _ahead_calls(cs)
    elif ahead == "all":
        _push(world)
    before = _snapshot(world.root)
    doctor = _doctor(world, newer, calls)
    assert _red(doctor) == [], doctor.steps
    assert doctor.code is ExitCode.INCOMPLETE
    unresolved = {
        (name, "ladder", "ladder:unresolved")
        for name in ("pridem-fit", "pridem-services", "pridem-product")
    }
    expected = {
        "package": {("pridem-sources", "fetch_packages", "fetch_packages:fetch")},
        "new": {
            ("pridem-dependencies", "fetch_services", "fetch_services:fetch"),
            *unresolved,
        },
        "new-on-the-box": {
            (SERVICE, "build", "build:build"),
            (SERVICE, "derive_env", "derive_env:derive"),
            (SERVICE, "up", "up:up"),
            (PRODUCT, "render_env", "render_env:render"),
        },
        "all": {
            ("pridem-sources", "fetch_root", "fetch_root:fetch"),
            ("pridem-dependencies", "ladder", "ladder:unresolved"),
            *unresolved,
        },
    }[ahead]
    assert _diff(doctor) == expected, doctor.doctor_diff
    if ahead == "new":
        [fetch] = [d for d in doctor.doctor_diff if d.name == "fetch_services"]
        assert fetch.reason.params == {"services": [SERVICE]}
        [fit] = [d for d in doctor.doctor_diff if d.stack == "pridem-fit"]
        assert fit.reason.params == {"after": "fetch_services"}
    if ahead == "new-on-the-box":
        [build] = [d for d in doctor.doctor_diff if d.name == "build"]
        assert build.reason.params["commit"] == cs.commit  # 1.2.0's, named
    assert _snapshot(world.root) == before

    if ahead == "new-on-the-box":  # the pair: a param less, the commit read whole
        lacking = _passport(
            world, pins={SERVICE: "1.2.0"}, params=LACKING, name="lacking"
        )
        doctor = _doctor(world, lacking, _ahead_calls(cs))
        assert _red(doctor) == [
            ("pridem-fit", "product_fit", "product_fit:product-fit")
        ], doctor.steps
        [refused] = [r for r in doctor.steps if r.name == "product_fit"]
        assert refused.reason is not None and MISSING in repr(refused.reason.params)


# --- 8: before a rollout, as strict as ever -------------------------------------------


def _declare(world: World, key: str) -> None:
    """A new commit of the product on ``main`` that declares the param
    ``key``."""
    work = world.tmp / "work" / PRODUCT
    data = yaml.safe_load((work / "primer.yaml").read_text(encoding="utf-8"))
    data["env"][key] = {"source": "param"}
    (work / "primer.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", f"declares {key}")
    git(work, "push", "-q", str(world.tmp / f"{PRODUCT}.git"), "main")


def test_probe_DM_430_product_fit_is_strict_out_of_doctor(world: World) -> None:
    """``update`` to a new commit that declares a param the passport lacks:
    the commit is fetched and read, ``product_fit`` refuses before anything
    is built -- the run ends there, no ladder after it made, no docker
    command (the script is empty). ``doctor`` of the same box names
    the new version and is not red. And ``product_fit`` itself, out of
    ``doctor``, over a commit not read: red ``product-fit-unread``, as
    before -- the plan never builds it so (``fit`` waits for the commit read
    whole), the step keeps its own guard."""
    file = _passport(world)
    _install(world, file)
    _declare(world, "NEW_PARAM")
    doctor = _doctor(world, file)
    assert _red(doctor) == [], doctor.steps
    assert ("pridem-sources", "fetch_root", "fetch_root:fetch") in _diff(doctor)

    update = _run(_ladder(_made(world, "deploy", file), whole=False), "deploy", [])
    red = _red(update)
    assert red == [("pridem-fit", "product_fit", "product_fit:product-fit")], red
    [fit] = [r for r in update.steps if r.name == "product_fit"]
    assert fit.reason is not None and "NEW_PARAM" in repr(fit.reason.params)
    # the last step of the run: no ladder after it is even made
    assert update.steps[-1].name == "product_fit", update.steps
    assert [r.name for r in update.steps if r.status == "ok"][-1] == "fetch_services"

    fetched = Fetched(passport=load_passport(file))
    step = ProductFit(Resolved(), fetched, ref=lambda: "main", asking=False)
    alone = _run([StackSteps("pridem-fit", [step])], "deploy", [])
    assert _red(alone) == [
        ("pridem-fit", "product_fit", "product_fit:product-fit-unread")
    ]
