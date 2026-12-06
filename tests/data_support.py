"""A box that runs the blank -- ``state.json`` with its ``current``, the
release on disk, the passport's copy -- for the data verbs (DM-86)."""

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import yaml
from passport_support import passport_example, section

from pridem.state import Box, BoxState
from pridem.steps.passport import PASSPORT_COPY

FIXTURE = Path(__file__).parent / "fixtures" / "check" / "blank"
SHA = "0e82be562d186afc933b8779d91dddcae4278cea"
APP_IMAGE = "blank-app:0e82be562d18"
"""The name the release's override gives the app's image, literally."""
STACK = "blank"


def blank_box(
    fs_root: Path,
    *,
    role: str = "test",
    name: str = "tier1-box",
    backup: bool = True,
) -> Box:
    """``fs_root`` as a box: ``/opt/blank/current`` -> its release (the blank of
    ``tests/fixtures/check``), ``state.json`` naming it, the passport's copy."""
    release = fs_root / "opt" / STACK / "releases" / SHA
    shutil.copytree(FIXTURE, release)
    (fs_root / "opt" / STACK / "current").symlink_to(release)
    # the override of the release, as finalize put it in place: the app's
    # image by the release's name (DM-90)
    override = fs_root / "opt" / STACK / "compose" / f"{STACK}.yml"
    override.parent.mkdir(parents=True)
    override.write_text(json.dumps({"services": {"app": {"image": APP_IMAGE}}}))
    box = Box(fs_root / "opt" / "pridem")
    box.root.mkdir(parents=True, exist_ok=True)
    with box.lock("setup"):
        box.write_state(
            BoxState(
                composition={STACK: SHA[:7], "pridem": "0.0.0"},
                passport_version=1,
                current={STACK: f"releases/{SHA}"},
                last_run={},
            )
        )
    data = passport_example()
    section(data, "server")["role"] = role
    section(data, "server")["name"] = name
    section(data, "policies", "backup")["enabled"] = backup
    if role in ("prod", "preview"):  # passport rule 4: a release tag there
        section(data, "product")["ref"] = "v1.0.0"
    if role == "preview":  # passport rule 10
        section(data, "server")["expires_at"] = datetime(2027, 1, 1, tzinfo=UTC)
    copy = fs_root / PASSPORT_COPY
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    copy.chmod(0o600)
    return box


def recorded(directory: Path, entry: str) -> dict[str, object]:
    """What a backup at ``directory`` says of the dump of ``entry`` (DM-228):
    its ``manifest.json``, else what the dumping step recorded before the
    seal (``.manifest.partial.json``)."""
    from pridem.backup import MANIFEST, PARTIAL, dump_file

    for name in (MANIFEST, PARTIAL):
        path = directory / name
        if path.is_file():
            document = json.loads(path.read_text(encoding="utf-8"))
            for item in document.get("databases", []):
                if item.get("file") == dump_file(entry):
                    return dict(item)
    raise AssertionError(f"no dump of {entry} recorded in {directory}")
