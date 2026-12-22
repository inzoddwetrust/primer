"""Probes of DM-364, tier 1: a stack the box does not install and with no
release in place is not in the box's state -- neither in ``stacks`` nor in
``components.services``. What the box installs is said by ``installed``: the
``primer.yaml`` of the product's current release, the passport's edition and
options.

The box is velo-dev's of 21.12: the product at a release whose lock pins both
services, ``comms`` of its edition and ``velpay`` under ``when: payments``; the
option is off, and ``/opt/velpay`` holds the mark and a mirror alone. The stack
``stranger`` is no dependency at all."""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from env_support import passport_data
from test_steps_sources import product as product_yaml

from pridem.runner import CommandNotStarted
from pridem.stacks.lock import check_lock, load_primer_lock
from pridem.stacks.schema import Product, load_primer_yaml
from pridem.steps.destroy import machine_stacks
from pridem.steps.git import repo
from pridem.steps.passport import PASSPORT_COPY
from pridem.verbs.state import snapshot

COMMS, VELPAY, STRANGER = "comms", "velpay", "stranger"
RELEASE = "a" * 40
NO_CURRENT = {"unmeasured": "no-current"}
NOW = datetime(2026, 12, 22, tzinfo=UTC)


def _home(root: Path, stack: str, current: str | None = None) -> Path:
    """``/opt/<stack>`` with the machine's mark and a mirror; ``current`` --
    the release in place."""
    home = root / "opt" / stack
    (home / "git").mkdir(parents=True)
    (home / "git" / "HEAD").write_text("ref: refs/heads/main\n")
    (home / ".pridem").write_text(f"{stack}\n")
    if current is not None:
        (home / "releases" / current).mkdir(parents=True)
        (home / "current").symlink_to(f"releases/{current}")
    return home


def _box(
    tmp: Path,
    *,
    options: Sequence[str] = (),
    edition: str = "core",
    current: Mapping[str, str | None] | None = None,
) -> tuple[Path, str]:
    """The box and the product's name; ``current`` -- the releases in place of
    the other stacks, ``comms`` alone has one when not said."""
    root = tmp / "box"
    data = passport_data(edition=edition, options=options)
    part = data["product"]
    assert isinstance(part, dict)
    name = repo(str(part["repo"])).name
    copy = root / PASSPORT_COPY
    copy.parent.mkdir(parents=True)
    copy.write_text(yaml.safe_dump(data, sort_keys=False))
    release = _home(root, name, RELEASE) / "releases" / RELEASE
    made = yaml.safe_load(product_yaml(tmp, dependency=True))
    made["options"] = ["payments"]
    made["editions"]["bare"] = {"services": []}
    made["dependencies"][VELPAY] = {
        "repo": f"file://{tmp}/{VELPAY}.git",
        "version": ">=0.3,<1",
        "when": "payments",
    }
    (release / "primer.yaml").write_text(yaml.safe_dump(made, sort_keys=False))
    pins = {COMMS: "3.0.0", VELPAY: "0.9.0"}
    (release / "primer.lock").write_text(
        yaml.safe_dump(
            {
                "schema": 1,
                "resolved_at": NOW,
                "dependencies": {
                    stack: {"version": v, "tag": f"v{v}", "commit": "b" * 40}
                    for stack, v in pins.items()
                },
            }
        )
    )
    stands = {COMMS: "v3.0.0"} if current is None else current
    for stack in (COMMS, VELPAY, STRANGER):
        _home(root, stack, stands.get(stack))
    return root, name


class _NoCommands:
    """No command starts: the state reads the stacks from files alone."""

    def run(self, argv: Sequence[str], **given: object) -> None:
        raise CommandNotStarted(tuple(argv), "no commands here")


def _state(root: Path) -> tuple[dict[str, object], dict[str, dict[str, object]]]:
    """``stacks`` -- each one's release, and ``components.services`` by stack."""
    ctx = SimpleNamespace(
        fs_root=root, root=root / "opt" / "pridem", runner=_NoCommands()
    )
    text = snapshot(ctx, lambda: NOW).model_dump_json(by_alias=True)  # type: ignore[arg-type]
    found = json.loads(text)
    stacks = {one["stack"]: one["release"] for one in found["stacks"]}
    services = found["components"]["services"]
    if isinstance(services, dict):  # unmeasured: its reason, under no stack
        return stacks, {"": services}
    return stacks, {one["stack"]: one for one in services}


def test_probe_DM_364_a_service_its_option_turns_off_is_not_in_the_snapshot(
    tmp_path: Path,
) -> None:
    """velo-dev: ``velpay`` is in the lock, its option is off, no ``current``
    -- in neither part of the state; nor is the stranger. The pair, in the same
    state: the product and ``comms`` are. ``destroy`` and ``gc`` see all four
    as before (``machine_stacks``)."""
    root, product = _box(tmp_path)
    at = root / "opt" / product / "current"
    made, lock = (
        load_primer_yaml(at / "primer.yaml"),
        load_primer_lock(at / "primer.lock"),
    )
    assert isinstance(made, Product) and check_lock(made, lock) == []
    assert VELPAY in lock.dependencies  # rule 3: the option off or not
    stacks, services = _state(root)
    assert stacks == {product: RELEASE, COMMS: "v3.0.0"}
    assert sorted(services) == [COMMS]
    assert _state(root) == (stacks, services)
    marks = {home.name for home in machine_stacks(root)}
    assert marks == {product, COMMS, VELPAY, STRANGER}


def test_probe_DM_364_a_service_out_of_the_edition_is_not_in_the_snapshot(
    tmp_path: Path,
) -> None:
    """An edition without ``comms``, no release of it in place: no service is
    in the state; the product is."""
    root, product = _box(tmp_path, edition="bare", current={})
    stacks, services = _state(root)
    assert stacks == {product: RELEASE} and services == {}


def test_probe_DM_364_a_service_the_box_installs_without_current_is(
    tmp_path: Path,
) -> None:
    """Both services are the box's -- one by the edition, one by its option on
    -- and neither has a release in place yet: both are in the state and say
    ``no-current``, against the lock's tag. The stranger is not."""
    root, product = _box(tmp_path, options=["payments"], current={})
    stacks, services = _state(root)
    assert stacks == {product: RELEASE, COMMS: NO_CURRENT, VELPAY: NO_CURRENT}
    said = {name: (one["release"], one["locked"]) for name, one in services.items()}
    assert said == {COMMS: (NO_CURRENT, "v3.0.0"), VELPAY: (NO_CURRENT, "v0.9.0")}


def test_probe_DM_364_a_release_in_place_is_shown_whatever_the_passport(
    tmp_path: Path,
) -> None:
    """The option off, the edition without ``comms``, a stack of no dependency:
    each with a release in place stays in the state."""
    stands = {COMMS: "v3.0.0", VELPAY: "v0.9.0", STRANGER: "v1.0.0"}
    root, product = _box(tmp_path, edition="bare", current=stands)
    stacks, services = _state(root)
    assert stacks == {product: RELEASE, **stands}
    assert {name: one["release"] for name, one in services.items()} == stands
    assert services[STRANGER]["locked"] == NO_CURRENT


@pytest.mark.parametrize(
    "gone", ["no-passport", "passport-damaged", "no-current", "primer-yaml", "service"]
)
def test_probe_DM_364_nothing_to_decide_by_keeps_every_stack(
    tmp_path: Path, gone: str
) -> None:
    """No passport or one that does not read, no current release of the
    product, its ``primer.yaml`` damaged or not a product's: every stack with
    the mark is in the state, as before."""
    root, product = _box(tmp_path)
    current = root / "opt" / product / "current"
    copy = root / PASSPORT_COPY
    if gone == "no-passport":
        copy.unlink()
    elif gone == "passport-damaged":
        copy.write_text("schema: [\n")
    elif gone == "no-current":
        current.unlink()
    elif gone == "primer-yaml":
        (current / "primer.yaml").write_text("schema: [\n")
    else:
        text = Path("tests/fixtures/primer/service.yaml").read_text()
        (current / "primer.yaml").write_text(text)
    stacks, services = _state(root)
    assert set(stacks) == {product, COMMS, VELPAY, STRANGER}
    assert stacks[VELPAY] == stacks[STRANGER] == NO_CURRENT
    if gone in ("primer-yaml", "service"):  # the product's release is measured
        assert set(services) == {COMMS, VELPAY, STRANGER}
    else:
        assert "" in services, services  # the part says why it is not measured
