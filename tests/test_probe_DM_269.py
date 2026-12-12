"""DM-269: a package slot mounted into a dependency.

A slot of ``apply: runtime`` whose mounts all go into dependencies has no
``validate``: the product's ``validate`` runs only in a service of its own,
the dependency checks the package by its ``accepts`` -- a ``validate`` there
is never run, so the loader refuses it (``R10.apply``); a slot with a mount
into a service of the product needs one, as before. A slot of ``apply:
runtime`` that mounts into a dependency the box installs, with no package in
the passport, is a warning of ``seams_check`` (``package-missing`` with the
slot and the dependency; DM-291: it was a refusal before anything acted) --
unless the slot is ``optional``; a dependency the box does not install needs
nothing.

The names are neutral: the dependency ``dep-a`` (and ``dep-b``), the slot
``cfg`` (and ``cfg2``), the option ``opt_a``.
"""

from collections.abc import Mapping
from pathlib import Path

import pytest
import yaml
from env_support import box, passport_data, run

from pridem.runner import FakeRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.schema import Product, Service, parse_primer_yaml
from pridem.stacks.seams import slots_missing
from pridem.steps.env import SeamsCheck

REPORT = {"health": "/h", "ready": "/r", "logs": "json", "junit": True}
PACKAGE = {"repo": "git@github.com:o/cfg-a.git", "version": "1.0.0"}
INTO_A = {"dependency": "dep-a", "env": "CFG_DIR"}
INTO_B = {"dependency": "dep-b", "env": "CFG_DIR"}
INTO_APP = {"service": "app", "path": "/srv/cfg"}


def product_text(
    packages: Mapping[str, object],
    *,
    editions: Mapping[str, object] | None = None,
    b_when: str | None = None,
) -> str:
    """``dep-a`` under the option ``opt_a``; ``dep-b`` -- by the edition when
    there are editions, else under ``b_when`` or always."""
    dep_b: dict[str, object] = {
        "repo": "git@github.com:o/dep-b.git",
        "version": ">=1,<2",
    }
    if b_when is not None:
        dep_b["when"] = b_when
    data: dict[str, object] = {
        "schema": 1,
        "name": "product-a",
        "kind": "product",
        "options": ["opt_a", "opt_b"],
        "dependencies": {
            "dep-a": {
                "repo": "git@github.com:o/dep-a.git",
                "version": ">=1,<2",
                "when": "opt_a",
            },
            "dep-b": dep_b,
        },
        **({"editions": dict(editions)} if editions is not None else {}),
        "stacks": {
            "product-a": {
                "compose": "docker-compose.yml",
                "app": {"service": "app", "port": 8000, "health": "/h", "ready": "/r"},
            }
        },
        "env": {},
        "packages": dict(packages),
        "report": REPORT,
    }
    return yaml.safe_dump(data, sort_keys=False)  # the slots in the file's order


def product(packages: Mapping[str, object], **kw: object) -> Product:
    made = parse_primer_yaml(product_text(packages, **kw), "primer.yaml")  # type: ignore[arg-type]
    assert isinstance(made, Product)
    return made


def problems(packages: Mapping[str, object]) -> list[tuple[str, str]]:
    with pytest.raises(ContractError) as caught:
        parse_primer_yaml(product_text(packages), "primer.yaml")
    return [(p.path, p.code) for p in caught.value.problems]


def slot(*mounts: Mapping[str, str], **more: object) -> dict[str, object]:
    # copies: one dict twice in a document is an alias of YAML (rule 16)
    return {"contract": ">=1,<2", "mount": [dict(m) for m in mounts], **more}


def service(name: str) -> Service:
    data = {
        "schema": 1,
        "name": name,
        "kind": "service",
        "stacks": {
            name: {
                "compose": "deploy/docker-compose.yml",
                "app": {"service": "svc", "port": 8000, "health": "/h", "ready": "/r"},
            }
        },
        "env": {},
        "accepts": {
            "cfg": {"validate": "check <dir>", "env": "CFG_DIR"},
            "cfg2": {"validate": "check <dir>", "env": "CFG_DIR"},
        },
        "report": REPORT,
    }
    made = parse_primer_yaml(yaml.safe_dump(data), "primer.yaml")
    assert isinstance(made, Service)
    return made


SERVICES = {"dep-a": service("dep-a"), "dep-b": service("dep-b")}


def seams(
    tmp: Path,
    made: Product,
    *,
    options: list[str],
    packages: Mapping[str, object] | None = None,
    edition: str | None = None,
) -> list[tuple[str, Mapping[str, object]]]:
    """``seams_check`` on a passport with ``options`` and ``packages``: green
    always, its warnings ``(code, params)`` in order.

    Changed by DM-291, the owner's word 11.12: a package of the passport does
    not stop the run -- a slot into a dependency the box installs with no
    package is a warning of ``seams_check``, not its refusal; every pair is
    named, not the first."""
    data = passport_data(edition=edition, options=options)
    data["packages"] = dict(packages or {})
    root, fetched = box(tmp, data)
    outcome, _ = run([SeamsCheck(made, SERVICES, fetched, root)], FakeRunner())
    [step] = outcome.steps
    assert step.status == "ok" and step.reason is None, step
    return [(w.reason.code, w.reason.params) for w in outcome.warnings]


MISSING = "seams_check:package-missing"


# --- the probe ------------------------------------------------------------------


def test_probe_DM_269_a_slot_into_a_dependency_has_no_validate_and_needs_its_package(
    tmp_path: Path,
) -> None:
    """The loader: a slot mounted into ``dep-a`` alone, without ``validate``,
    loads; the pair -- the same slot mounted into a service of the product,
    without ``validate`` -- ``R10.apply``. ``seams_check``: ``opt_a`` on (the
    box installs ``dep-a``), no package of ``cfg`` -- ``package-missing`` of
    ``cfg`` and ``dep-a``; the pair -- ``opt_a`` off -- none.

    Changed by DM-291, the owner's word 11.12: a package of the passport does
    not stop the run -- ``package-missing`` is a warning of a green
    ``seams_check``, no longer its refusal before anything acts."""
    made = product({"cfg": slot(INTO_A)})
    assert problems({"cfg": slot(INTO_APP)}) == [("packages.cfg", "R10.apply")]
    assert seams(tmp_path / "on", made, options=["opt_a"]) == [
        (MISSING, {"slot": "cfg", "dependency": "dep-a"})
    ]
    assert seams(tmp_path / "off", made, options=[]) == []


# --- the loader (rule 10) -------------------------------------------------------


def test_validate_on_a_slot_into_dependencies_alone_is_refused() -> None:
    """It would never run: the dependency checks the package by its
    ``accepts``. The pair: the same ``validate`` on a slot that mounts into a
    service as well -- loads."""
    assert problems({"cfg": slot(INTO_A, INTO_B, validate="check <dir>")}) == [
        ("packages.cfg.validate", "R10.apply")
    ]
    mixed = product({"cfg": slot(INTO_A, INTO_APP, validate="check <dir>")})
    assert mixed.packages["cfg"].validate_ == "check <dir>"


def test_a_mixed_slot_needs_validate_as_before() -> None:
    """A mount into a service anywhere in the list -- first or last -- makes
    ``validate`` needed; two mounts into dependencies alone -- not."""
    for mounts in ((INTO_A, INTO_APP), (INTO_APP, INTO_A)):
        assert problems({"cfg": slot(*mounts)}) == [("packages.cfg", "R10.apply")]
    assert product({"cfg": slot(INTO_A, INTO_B)}).packages["cfg"].validate_ is None


@pytest.mark.parametrize(
    "mount",
    [
        {"service": "app", "dependency": "dep-a", "path": "/srv/x", "env": "CFG_DIR"},
        {"path": "/srv/x"},
    ],
)
def test_a_malformed_mount_is_its_own_problem_alone(mount: dict[str, str]) -> None:
    """A mount with both ``service`` and ``dependency``, or neither, is no
    mount into a dependency: the slot keeps its ``validate`` and the loader
    says only ``R10.mount``, not that ``validate`` is never run."""
    found = problems({"cfg": slot(mount, validate="check <dir>")})
    assert found and {code for _, code in found} == {"R10.mount"}, found


def test_a_slot_with_no_mount_is_refused_as_before() -> None:
    """No mount and no ``validate``: both, as before -- a slot with no mount
    is not one into dependencies alone."""
    assert problems({"cfg": slot()}) == [("packages.cfg", "R10.apply")] * 2


# --- seams_check ----------------------------------------------------------------


def test_an_optional_slot_into_an_installed_dependency_needs_no_package(
    tmp_path: Path,
) -> None:
    """``optional: true``: the dependency comes up without its section. The
    pair: the package given -- green, and without ``optional`` refused (the
    probe)."""
    made = product({"cfg": slot(INTO_A, optional=True)})
    assert seams(tmp_path / "a", made, options=["opt_a"]) == []
    given = product({"cfg": slot(INTO_A)})
    packages = {"cfg": PACKAGE}
    assert seams(tmp_path / "b", given, options=["opt_a"], packages=packages) == []


def test_a_mixed_slot_without_its_package_is_refused_whatever_the_order(
    tmp_path: Path,
) -> None:
    """A slot mounted into a service and into ``dep-a``: ``dep-a`` installed,
    no package -- refused, the mount into it first or second."""
    for index, mounts in enumerate(((INTO_APP, INTO_A), (INTO_A, INTO_APP))):
        made = product({"cfg": slot(*mounts, validate="check <dir>")})
        assert seams(tmp_path / str(index), made, options=["opt_a"]) == [
            (MISSING, {"slot": "cfg", "dependency": "dep-a"})
        ]


def test_a_slot_into_services_alone_needs_no_package_as_before(
    tmp_path: Path,
) -> None:
    made = product({"cfg": slot(INTO_APP, validate="check <dir>")})
    assert seams(tmp_path, made, options=["opt_a"]) == []


def test_the_refusal_names_the_dependency_the_box_installs(tmp_path: Path) -> None:
    """Mounted into ``dep-a`` (``opt_a`` off) and ``dep-b`` (``opt_b`` on):
    the warning names ``dep-b``, the one the box installs; both off -- none
    (DM-291: a warning, not a refusal)."""
    made = product({"cfg": slot(INTO_A, INTO_B)}, b_when="opt_b")
    assert seams(tmp_path / "b", made, options=["opt_b"]) == [
        (MISSING, {"slot": "cfg", "dependency": "dep-b"})
    ]
    assert seams(tmp_path / "none", made, options=[]) == []


def test_a_dependency_of_the_edition_is_installed_one_outside_it_is_not(
    tmp_path: Path,
) -> None:
    """``dep-b`` chosen by the edition: in ``core`` -- refused; in ``lite``,
    which leaves it out -- green."""
    editions = {"core": {"services": ["dep-b"]}, "lite": {"services": []}}
    made = product({"cfg": slot(INTO_B)}, editions=editions)
    assert seams(tmp_path / "core", made, options=[], edition="core") == [
        (MISSING, {"slot": "cfg", "dependency": "dep-b"})
    ]
    assert seams(tmp_path / "lite", made, options=[], edition="lite") == []


def test_the_first_slot_by_name_then_the_next(tmp_path: Path) -> None:
    """Two slots into ``dep-a``, no package: ``cfg``, then ``cfg2`` named;
    ``cfg`` given -- ``cfg2`` named; both given -- none.

    Changed by DM-291: warnings name every pair (the refusal named the
    first), slots by name."""
    made = product({"cfg2": slot(INTO_A), "cfg": slot(INTO_A)})
    on = ["opt_a"]
    assert seams(tmp_path / "a", made, options=on) == [
        (MISSING, {"slot": "cfg", "dependency": "dep-a"}),
        (MISSING, {"slot": "cfg2", "dependency": "dep-a"}),
    ]
    first = {"cfg": PACKAGE}
    assert seams(tmp_path / "b", made, options=on, packages=first) == [
        (MISSING, {"slot": "cfg2", "dependency": "dep-a"})
    ]
    other = {"repo": "git@github.com:o/cfg-b.git", "version": "1.0.0"}
    both = {"cfg": dict(PACKAGE), "cfg2": other}
    assert seams(tmp_path / "c", made, options=on, packages=both) == []


def test_slots_missing_lists_every_pair_in_order(tmp_path: Path) -> None:
    """``seams_check`` names each, in this order (DM-291: every pair a
    warning)."""
    made = product({"cfg2": slot(INTO_A), "cfg": slot(INTO_A, INTO_B)}, b_when="opt_b")
    data = passport_data(edition=None, options=["opt_a", "opt_b"])
    _, fetched = box(tmp_path, data)
    assert fetched.passport is not None
    found = slots_missing(made, fetched.passport, None, on={"opt_a", "opt_b"})
    assert found == [("cfg", "dep-a"), ("cfg", "dep-b"), ("cfg2", "dep-a")]
