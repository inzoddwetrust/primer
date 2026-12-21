"""DM-324 (the gate of DM-323): ``declared [<ref>]`` -- what a commit of the
product declares, for the Panel: its domains (with their option), options,
``asked`` and ``params`` of the product and of every service of its lock,
its verbs. The bare repositories are fetched first (the gate's answer 17.12:
a ref the Panel puts in the passport is read before the first deploy of it);
no ref -- the release ``current`` names; a ref nowhere -- red, in words. The
form is exported to ``contract/schema/declared.v1.json``.

Changed by the package 21.12 (item 2): ``declared`` reads the services the
box installs alone; the passport of these tests names the product's edition
``core`` -- with ``full``, an edition the product lacks, the box installs no
service and the service would not be read."""

import os
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

from env_support import box, passport_data
from plan_support import ListSink
from test_steps_sources import commit, git, lock, product, remote, services_lock

from pridem.contract import SCHEMA_DIR
from pridem.events import Code, PlanOutcome
from pridem.plan import Plan, StackSteps
from pridem.report.codes import ExitCode
from pridem.runner import SubprocessRunner
from pridem.stacks.declared import DECLARED, DECLARED_SCHEMA, rendered_schema
from pridem.steps.declared import Declared
from pridem.steps.passport import Fetched


def _run(step: Declared) -> PlanOutcome:
    ticks = count()
    return Plan(
        [StackSteps("pridem-declared", [step], root=True)],
        mode="command",
        role="test",
        runner=SubprocessRunner(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 12, 17, tzinfo=UTC),
    ).run()


def _box(tmp: Path) -> tuple[Path, Fetched, str]:
    """A remote of the product with its lock and its service at ``v3.0.0``,
    a tag ``v1.0.0`` on the first commit, and a box whose passport names it:
    the box's root, its passport, the first commit."""
    head, pinned = services_lock(tmp)
    remote(
        tmp,
        "aivis",
        {"primer.yaml": product(tmp, dependency=True), "primer.lock": pinned},
        tags=("v1.0.0",),
    )
    first = git(tmp / "aivis.git", "rev-parse", "v1.0.0^{commit}")[0]
    data = passport_data(edition="core")  # the product's: the box installs it
    section = data["product"]
    assert isinstance(section, dict)
    section["repo"] = f"file://{tmp}/aivis.git"
    root, fetched = box(tmp / "box", data)
    assert head
    return root, fetched, first


def test_probe_DM_324_declared_reads_the_ref_and_the_services_by_the_lock(
    tmp_path: Path,
) -> None:
    """``declared v1.0.0``: the domains of the product and of the service, its
    param, the service's ``asked`` read at the lock's tag, the verbs with their args and
    roles -- ``null`` where none are named. Then a commit adds an ``asked`` on
    ``main``, pushed after the box's last fetch: ``declared main`` sees it --
    the bare repository is fetched first. The pair: no ref -- the release
    ``current`` names, the first commit, without it."""
    root, fetched, first = _box(tmp_path)
    outcome = _run(Declared(fetched=fetched, ref="v1.0.0", root=root))
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    assert (fact.ref, fact.commit) == ("v1.0.0", first)
    assert [(d.name, d.stack, d.when) for d in fact.domains] == [
        ("frontend", "aivis", None),
        ("api", "aivis", None),
        ("mail", "comms", None),
    ]
    assert [(v.stack, v.key, v.when) for v in fact.params] == [
        ("aivis", "SUPPORT_LANGUAGE", None)
    ]
    assert sorted((v.stack, v.key, v.when) for v in fact.asked) == [
        ("comms", "MAILGUN_API_KEY", None),
        ("comms", "TELEGRAM_BOT_TOKEN", None),
    ]
    verbs = {v.name: (v.stack, v.args, v.roles, v.destructive) for v in fact.verbs}
    assert verbs["setrole"] == ("aivis", ["tg", "role"], ["test", "prod"], False)
    assert verbs["email-status"] == ("aivis", [], None, False)
    said = outcome.steps[0].verify
    assert said is not None
    written = said["verbs"]
    assert isinstance(written, list) and isinstance(written[-1], dict)
    assert written[-1]["roles"] is None  # written as null, never left out
    # a commit on main after the box's fetch: read, the repository fetched
    text = product(tmp_path, dependency=True).replace(
        "  SUPPORT_LANGUAGE:",
        "  NEW_SECRET:\n    source: asked\n  SUPPORT_LANGUAGE:",
        1,
    )
    assert "NEW_SECRET" in text
    pushed = commit(tmp_path, "aivis", {"primer.yaml": text})
    outcome = _run(Declared(fetched=fetched, ref="main", root=root))
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    assert fact.commit == pushed
    assert ("aivis", "NEW_SECRET") in [(v.stack, v.key) for v in fact.asked]
    # the pair: no ref -- the release in place, the first commit
    current = root / "opt" / "aivis" / "current"
    os.symlink(root / "opt" / "aivis" / "releases" / first, current)
    outcome = _run(Declared(fetched=fetched, ref=None, root=root))
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    assert (fact.ref, fact.commit) == (first, first)
    assert "NEW_SECRET" not in [v.key for v in fact.asked]


def test_probe_DM_324_a_ref_nowhere_is_red_in_words(tmp_path: Path) -> None:
    """A ref neither the remote nor the bare repository has -- red,
    ``ref-missing`` naming it and the repository; no release in place and no
    ref -- ``no-current``. The pair: the tag the remote has -- green."""
    root, fetched, _ = _box(tmp_path)
    outcome = _run(Declared(fetched=fetched, ref="v9.9.9", root=root))
    address = f"file://{tmp_path}/aivis.git"
    assert outcome.steps[0].reason == Code(
        "declared:ref-missing", {"ref": "v9.9.9", "repo": address}
    )
    outcome = _run(Declared(fetched=fetched, ref=None, root=root))
    assert outcome.steps[0].reason == Code("declared:no-current", {"stack": "aivis"})
    outcome = _run(Declared(fetched=fetched, ref="v1.0.0", root=root))
    assert outcome.code is ExitCode.OK


def test_a_service_the_lock_names_at_a_tag_its_repository_lacks(
    tmp_path: Path,
) -> None:
    """The lock names the service at a tag its repository does not have:
    red, ``service-missing`` -- never a form without the service's fields."""
    head, _ = services_lock(tmp_path)
    remote(
        tmp_path,
        "aivis",
        {
            "primer.yaml": product(tmp_path, dependency=True),
            "primer.lock": lock(head, "3.1.0"),
        },
    )
    data = passport_data(edition="core")  # the product's: the box installs it
    section = data["product"]
    assert isinstance(section, dict)
    section["repo"] = f"file://{tmp_path}/aivis.git"
    root, fetched = box(tmp_path / "box", data)
    outcome = _run(Declared(fetched=fetched, ref="main", root=root))
    reason = outcome.steps[0].reason
    assert reason is not None and reason.code == "declared:service-missing"
    assert reason.params["tag"] == "v3.1.0"


def test_the_declared_form_is_exported() -> None:
    """``declared.v1.json`` is the export of ``Declared``."""
    on_disk = (SCHEMA_DIR / DECLARED_SCHEMA).read_text(encoding="utf-8")
    assert on_disk == rendered_schema(), (
        f"{DECLARED_SCHEMA} differs from the model; "
        "run: python -m pridem.stacks.declared --export"
    )
