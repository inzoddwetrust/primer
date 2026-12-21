"""Package 21.12, item 2 (DM-324): ``declared`` reads the services the box
installs and no other. A service under an option the passport has off, or
out of the passport's edition, is neither read nor fetched: its repository
may be closed to the box (20.12, velo-dev: the mirror of a service switched
off, ``git fetch`` exit 128, every ``declared`` red). Its fields show once
the passport switches it on."""

import shutil
from pathlib import Path

import yaml
from env_support import box, passport_data
from test_probe_DM_324_declared import _run
from test_probe_DM_326_service_version import NAME
from test_steps_sources import git, product, remote, services_lock

from pridem.report.codes import ExitCode
from pridem.stacks.declared import DECLARED
from pridem.steps.declared import Declared
from pridem.steps.passport import Fetched

OPTION = "pay"


def _box(tmp: Path, *, by: str, on: bool) -> tuple[Path, Fetched]:
    """The product with its service chosen ``by`` an option (``option``) or by
    the edition (``edition``), the passport switching it ``on`` or off; the
    service's repository gone when it is off."""
    head, pinned = services_lock(tmp)
    data = yaml.safe_load(product(tmp, dependency=True))
    name = data["name"]
    if by == "option":
        data["options"] = [OPTION]
        data["dependencies"][NAME]["when"] = OPTION
        data["editions"]["core"]["services"] = []
        data["env"] = {  # the product takes no seam of a service it may lack
            k: v
            for k, v in data["env"].items()
            if not (isinstance(v, dict) and v.get("source") == "seam")
        }
    elif not on:
        data["editions"]["core"]["services"] = []
    remote(
        tmp,
        name,
        {"primer.yaml": yaml.safe_dump(data, sort_keys=False), "primer.lock": pinned},
    )
    assert head and git(tmp / f"{name}.git", "rev-parse", "main")
    passport = passport_data()
    section = passport["product"]
    assert isinstance(section, dict)
    section["repo"] = f"file://{tmp}/{name}.git"
    if by == "option":
        passport["options"] = [OPTION] if on else []
    if not on:
        shutil.rmtree(tmp / f"{NAME}.git")  # closed to the box: never asked
    return box(tmp / "box", passport)


def _services(root: Path, fetched: Fetched) -> list[str]:
    outcome = _run(Declared(fetched=fetched, ref="main", root=root))
    assert outcome.code is ExitCode.OK, outcome.steps
    fact = DECLARED.validate_python(outcome.steps[0].verify)
    said = {v.stack for v in (*fact.asked, *fact.params)} | {
        d.stack for d in fact.domains
    }
    return sorted(said & {NAME})


def test_probe_DM_324_declared_skips_a_service_switched_off(tmp_path: Path) -> None:
    """The service's option off, its repository gone: ``declared`` green,
    without the service's fields, its mirror never made. The pair: the option
    on -- the service read, its fields there."""
    root, fetched = _box(tmp_path / "off", by="option", on=False)
    assert _services(root, fetched) == []
    assert not (root / "opt" / NAME / "git").exists()
    root, fetched = _box(tmp_path / "on", by="option", on=True)
    assert _services(root, fetched) == [NAME]


def test_a_service_out_of_the_edition_is_not_read(tmp_path: Path) -> None:
    """The service out of the passport's edition, its repository gone:
    green, without it -- the same list ``product_fit`` takes."""
    root, fetched = _box(tmp_path, by="edition", on=False)
    assert _services(root, fetched) == []
