"""``destroy``: what the machine put on the box, taken off it (TZ 7.1, 8;
protocol 3.6). The verb ``destroy`` is this ladder; ``reinstall`` runs it
before the ``install`` ladder, in one plan.

What stays, by design: ``history/`` and ``journal/`` (a verdict lives forever),
``keys/`` (the box's age key is a recipient of its passport, the deploy keys are
in the repositories), the passport's copy, ``env/minted.yaml`` of every stack
(a minted secret is minted once: the database of a persistent volume opens with
it; ``reinstall --new-secrets`` removes it) and the volumes of every stack
entry with ``persistent: true`` -- named in the fact of ``remove_objects``.
Everything else goes, in this order:

- ``remove_objects`` -- the point of no return: every container, network,
  volume and image labelled ``pridem.stack`` (the stacks', the edge's, the
  proxy's, the machine's networks), but the persistent volumes, chosen by
  their label ``pridem.stack=<entry>``. An entry is persistent when a
  ``primer.yaml`` of its stack on the box says so -- of ``current`` of a stack
  ``state.json`` names, or of any release on the disk of a stack with the
  machine's mark (``/opt/<stack>/releases/*``: a first install that stopped
  before ``finalize`` left no ``state.json`` and no ``current``, and its
  volumes are still the entries' of the release it fetched, DM-126) -- or
  ``/opt/pridem/kept-volumes.json`` -- written before the first ``docker rm``
  and kept by ``forget_state`` -- names its volume: a repeat after a failure
  and the next ``destroy`` know what stays. A labelled volume whose entry
  no source names refuses the step before anything is removed
  (``persistent-unknown``): a volume of people's files is never removed by
  guess; where the sources differ, persistent wins. ``--new-secrets`` with a
  volume kept refuses too (``new-secrets-kept``): a new password against the
  old data;
- ``remove_files`` -- ``/opt/<stack>`` of every stack with the machine's mark
  (``/opt/<stack>/.pridem``, ``steps/sources.py``), but ``env/minted.yaml``
  and, while it stays, the mark; ``/opt/pridem/edge`` and
  ``/opt/pridem/egress``. A directory without the mark is not the machine's
  and is left alone; one whose mark names another stack refuses
  (``foreign-marker``), already in ``remove_objects``, before the point of no
  return;
- ``remove_timers`` -- the box's own timers and their services;
- ``forget_state`` -- ``state.json``, last: until here it names what is on the
  box.

``verify`` of each step reads the box back; on a box with nothing to remove
every ``check`` says so and nothing acts.
"""

import json
import shutil
from collections.abc import Iterable
from pathlib import Path
from typing import ClassVar

from pridem.events import Json, strings
from pridem.files import atomic_write
from pridem.stacks import names as machine
from pridem.stacks.loader import ContractError
from pridem.stacks.schema import load_primer_yaml
from pridem.state import STATE, Box
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.compose import anonymous_mounts, drop_dangling, out
from pridem.steps.edge import STACK_LABEL as EDGE_LABEL
from pridem.steps.egress import STACK_LABEL as EGRESS_LABEL
from pridem.steps.finalize import current_link
from pridem.steps.host import STACK_LABEL as HOST_LABEL
from pridem.steps.host import _installed
from pridem.steps.sources import MARKER, marked
from pridem.steps.timers import UNIT_DIR

MODES: frozenset[Mode] = frozenset({"destroy", "reinstall"})
STACK = machine.DESTROY
LABEL = "label=pridem.stack"
MINTED = Path("env") / "minted.yaml"
TIMERS = ("pridem-gc.timer", "pridem-ssl-renew.timer", "pridem-backup.timer")
"""Every timer of the machine -- the backup's on prod alone (DM-228): only
the ones present are removed."""
UNITS = (
    *TIMERS,
    "pridem-gc.service",
    "pridem-ssl-renew.service",
    "pridem-backup.service",
)
KEPT = "kept-volumes.json"
"""``/opt/pridem/kept-volumes.json``: the volumes ``destroy`` keeps and their
entries, ``{"schema": 1, "volumes": {volume: entry}}``."""
RELEASES = "releases"
"""``/opt/<stack>/releases``: the worktrees of a stack (``steps/sources.py``)."""
MACHINE_DIRS = ("edge", "egress")
"""The machine's own stacks' directories under ``/opt/pridem``."""
MACHINE_ENTRIES = frozenset(
    label["pridem.stack"] for label in (EDGE_LABEL, EGRESS_LABEL, HOST_LABEL)
)
"""The ``pridem.stack`` of the machine's own stacks -- the edge, the proxy,
the host's networks: no record of a product names them, and their volumes
(the edge's ACME webroot) are the machine's, not people's -- they go."""


def _j(items: Iterable[str]) -> list[Json]:
    return list[Json](sorted(items))


def _lines(ctx: StepContext, argv: list[str]) -> list[str]:
    _, lines = out(ctx, argv, passed_on=False)
    return sorted({line.strip() for line in lines if line.strip()})


class _Objects:
    """The labelled docker objects of the box, as ``docker`` lists them."""

    def __init__(self, ctx: StepContext) -> None:
        self.containers = _lines(ctx, ["docker", "ps", "-aq", "--filter", LABEL])
        self.networks = _lines(
            ctx,
            ["docker", "network", "ls", "--filter", LABEL, "--format", "{{.Name}}"],
        )
        volumes = _lines(
            ctx,
            [
                "docker",
                "volume",
                "ls",
                "--filter",
                LABEL,
                "--format",
                '{{.Name}}\t{{.Label "pridem.stack"}}',
            ],
        )
        self.volumes = dict(line.partition("\t")[::2] for line in volumes)
        """volume -> its ``pridem.stack``."""
        self.images = _lines(
            ctx, ["docker", "image", "ls", "-q", "--no-trunc", "--filter", LABEL]
        )


def _releases(root: Path, box: Box) -> list[tuple[str, Path]]:
    """Every release of the box a stack's ``primer.yaml`` may be read from,
    with its stack: ``current`` of each stack ``state.json`` names, and each
    release on the disk of each stack with the machine's mark -- the only
    ones a box has whose first install never reached ``finalize`` (DM-126).
    A package of the instance lies among the releases as ``<name>@<version>``
    (``steps.sources.package_release``): it is not the stack's code, and what
    a file ``primer.yaml`` in it would say is never read."""
    state = box.read_state()
    found = [
        (stack, current_link(root, stack)) for stack in (state.current if state else ())
    ]
    for home in machine_stacks(root):
        releases = home / RELEASES
        if not releases.is_dir():
            continue
        found += [
            (home.name, path)
            for path in sorted(releases.iterdir())
            if path.is_dir() and "@" not in path.name
        ]
    return found


def _entries(root: Path, box: Box) -> tuple[set[str], set[str]]:
    """The entries the box's releases name (``_releases``), by ``primer.yaml``
    of each: the persistent ones and the others -- with the machine's own
    stacks (``MACHINE_ENTRIES``) among the others. An entry persistent in one
    release and not in another is persistent. A release that cannot be read,
    or whose ``primer.yaml`` is of another stack than its directory, gives
    nothing -- volumes only it would name stay unplaced."""
    persistent: set[str] = set()
    named: set[str] = set()
    for stack, release in _releases(root, box):
        try:
            config = load_primer_yaml(release / "primer.yaml")
        except (ContractError, OSError):
            continue
        if config.name != stack:
            continue
        for name, entry in config.stacks.items():
            (persistent if entry.persistent else named).add(name)
    return persistent, (named - persistent) | set(MACHINE_ENTRIES)


def read_kept(box: Box) -> dict[str, str]:
    """``kept-volumes.json``: volume -> entry; none -- an empty mapping."""
    path = box.root / KEPT
    if not path.is_file():
        return {}
    document = json.loads(path.read_text(encoding="utf-8"))
    return {str(k): str(v) for k, v in dict(document.get("volumes", {})).items()}


def _foreign(ctx: StepContext, root: Path) -> None:
    """A directory of ``/opt`` whose mark names another stack: refused -- the
    check ``foreign_dirs``."""
    _, astray = marked(root)
    if astray:
        found = {"paths": _j(str(p) for p in astray)}
        refuse(ctx, "foreign_dirs", "foreign-marker", found)


class RemoveObjects(Step):
    """Every labelled docker object but the persistent volumes."""

    name = "remove_objects"
    title = "Remove containers, images and networks"
    order = 1
    modes = MODES
    point_of_no_return = True
    checks: ClassVar[frozenset[str]] = frozenset(
        {"foreign_dirs", "persistent_volumes", "cleanup"}
    )
    codes: ClassVar[dict[str, str]] = {
        "remove": (
            "remove {containers} containers, {networks} networks, {volumes} "
            "volumes, {images} images; keep {kept}"
        ),
        "persistent-unknown": (
            "volumes {volumes} cannot be told persistent or not: no entry of a "
            "readable primer.yaml of a release on the box nor kept-volumes.json "
            "names them"
        ),
        "new-secrets-kept": (
            "--new-secrets with volumes kept {volumes}: a new password against "
            "their data"
        ),
        "foreign-marker": "the mark of {paths} names another stack",
        "left": "still on the box: {objects}",
    }

    def __init__(
        self,
        *,
        box: Box,
        root: Path = Path("/"),
        new_secrets: bool = False,
        everything: bool = False,
    ) -> None:
        self.box = box
        self.root = root
        self.new_secrets = new_secrets
        self.everything = everything
        self.wiped: list[str] = []
        self.anonymous: list[str] = []
        """The anonymous volumes of the removed containers that ``act`` took."""
        self.held: list[str] = []
        """Those another container still mounts: left, named in the fact."""
        """``destroy --all``: the persistent volumes go too, and
        ``kept-volumes.json`` with them -- the one way to wipe people's files
        (contract 3 rule 14, DM-86)."""

    def _seen(self, ctx: StepContext) -> tuple[_Objects, list[str]] | None:
        """The objects and the volumes kept; ``None`` without docker. Every
        refusal of the ladder that can come before the point of no return
        comes here, in ``check``."""
        _foreign(ctx, self.root)
        if not _installed(ctx, "docker.io"):
            return None
        seen = _Objects(ctx)
        persistent, others = _entries(self.root, self.box)
        known = read_kept(self.box)
        kept: list[str] = []
        unknown: list[str] = []
        for name, entry in seen.volumes.items():
            if name in known or entry in persistent:
                kept.append(name)  # persistent wins where the sources differ
            elif entry not in others:
                unknown.append(name)
        if self.everything:
            self.wiped = sorted(kept)  # named in the fact: what --all took
            return seen, []
        if unknown:  # off: taken with the rest
            found = {"volumes": _j(unknown)}
            refuse(ctx, "persistent_volumes", "persistent-unknown", found)
        if kept and self.new_secrets:  # off: kept with the old secrets
            found = {"volumes": _j(kept)}
            refuse(ctx, "persistent_volumes", "new-secrets-kept", found)
        return seen, sorted(kept)

    def check(self, ctx: StepContext) -> CheckResult:
        found = self._seen(ctx)
        if found is None:
            return CheckResult(False, data={"docker": False})
        seen, kept = found
        gone = [name for name in seen.volumes if name not in kept]
        if not (seen.containers or seen.networks or gone or seen.images):
            return CheckResult(False, data={"kept": _j(kept)})
        params: dict[str, Json] = {
            "containers": len(seen.containers),
            "networks": len(seen.networks),
            "volumes": len(gone),
            "images": len(seen.images),
            "kept": _j(kept),
        }
        return CheckResult(True, local_code("remove", params), {"kept": _j(kept)})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        found = self._seen(ctx)
        if found is None:
            return
        seen, kept = found
        gone = sorted(name for name in seen.volumes if name not in kept)
        # what stays is written before the first removal: a repeat after a
        # failure, and the next destroy, still know it (forget_state keeps it)
        document = {"schema": 1, "volumes": {name: seen.volumes[name] for name in kept}}
        atomic_write(self.box.root / KEPT, json.dumps(document, indent=2) + "\n", 0o600)
        if self.everything:  # nothing is kept: the record of the kept goes too
            (self.box.root / KEPT).unlink()
        # a container's anonymous volumes, read before it goes: -v takes its
        # own, not one compose handed over when it recreated it (DM-106)
        anonymous = anonymous_mounts(ctx, seen.containers)
        if seen.containers:
            # -v: a container's anonymous volumes go with it (an image's
            # VOLUME no compose path covers); a named one -- persistent among
            # them -- is never one of them (DM-106, measured: rm -v keeps it)
            out(ctx, ["docker", "rm", "-f", "-v", *seen.containers])
        self.anonymous, self.held = drop_dangling(ctx, anonymous)
        if gone:
            out(ctx, ["docker", "volume", "rm", *gone])
        if seen.networks:
            out(ctx, ["docker", "network", "rm", *seen.networks])
        if seen.images:
            out(ctx, ["docker", "image", "rm", "-f", *seen.images])

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if check.data.get("docker") is False and not _installed(ctx, "docker.io"):
            return Verified({"docker": "absent"})
        seen = _Objects(ctx)
        kept = sorted(seen.volumes)
        expected = strings(check.data.get("kept"))
        left = [*seen.containers, *seen.networks, *seen.images]
        left += [name for name in kept if name not in expected]
        if self.anonymous:  # read back: the anonymous volumes act took are gone
            _, there = out(ctx, ["docker", "volume", "ls", "-q"], passed_on=False)
            left += [name for name in self.anonymous if name in there]
        if left:
            refuse(ctx, "cleanup", "left", {"objects": _j(left)})
        fact: dict[str, Json] = {
            "containers": len(seen.containers),
            "networks": len(seen.networks),
            "images": len(seen.images),
            "kept_volumes": _j(kept),
        }
        if self.anonymous:
            fact["anonymous_volumes"] = _j(self.anonymous)
        if self.held:  # another container mounts them: not the machine's to take
            fact["anonymous_held"] = _j(self.held)
        if self.everything:
            if (self.box.root / KEPT).exists():
                found: dict[str, Json] = {"objects": [str(self.box.root / KEPT)]}
                refuse(ctx, "cleanup", "left", found)
            fact["wiped_volumes"] = _j(self.wiped)
        return Verified(fact)


def machine_stacks(root: Path) -> list[Path]:
    """``/opt/<stack>`` of every stack with the machine's mark."""
    mine, _ = marked(root)
    return mine


class RemoveFiles(Step):
    """``/opt/<stack>`` but ``env/minted.yaml``; the edge's and the proxy's."""

    name = "remove_files"
    title = "Remove the box's files"
    order = 2
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"foreign_dirs", "cleanup"})
    codes: ClassVar[dict[str, str]] = {
        "remove": "remove {paths}",
        "left": "still on the box: {paths}",
        "foreign-marker": "the mark of {paths} names another stack",
    }

    def __init__(
        self,
        *,
        root: Path = Path("/"),
        new_secrets: bool = False,
        everything: bool = False,
    ) -> None:
        self.root = root
        self.new_secrets = new_secrets
        self.everything = everything  # --all: minted.yaml goes, its base is gone

    def _doomed(self) -> list[Path]:
        """What is to go: every path but the minted secrets kept."""
        doomed: list[Path] = []
        for home in machine_stacks(self.root):
            for path in sorted(home.iterdir()):
                if path.name == MARKER:
                    continue  # it goes with the directory, or stays with minted
                if path.name == MINTED.parts[0] and not (
                    self.new_secrets or self.everything
                ):
                    doomed += [
                        p for p in sorted(path.iterdir()) if p.name != MINTED.name
                    ]
                else:
                    doomed.append(path)
        pridem = self.root / "opt" / "pridem"
        doomed += [pridem / name for name in MACHINE_DIRS if (pridem / name).exists()]
        return doomed

    def check(self, ctx: StepContext) -> CheckResult:
        _foreign(ctx, self.root)
        doomed = self._doomed()
        if not doomed:
            return CheckResult(False)
        paths = _j(str(path) for path in doomed)
        return CheckResult(True, local_code("remove", {"paths": paths}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        for path in self._doomed():
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        for home in machine_stacks(self.root):
            if all(path.name == MARKER for path in home.rglob("*")):
                shutil.rmtree(home)  # nothing of the stack left but its mark

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        left = self._doomed()
        if left:
            refuse(ctx, "cleanup", "left", {"paths": _j(str(path) for path in left)})
        kept = [
            str(home / MINTED)
            for home in machine_stacks(self.root)
            if (home / MINTED).is_file()
        ]
        fact: dict[str, Json] = {
            "kept_minted": _j(kept),
            "new_secrets": self.new_secrets,
        }
        if self.everything:
            fact["all"] = True
        return Verified(fact)


class RemoveTimers(Step):
    """The box's own timers and their services."""

    name = "remove_timers"
    title = "Remove the timers"
    order = 3
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"cleanup"})
    codes: ClassVar[dict[str, str]] = {
        "remove": "remove {units}",
        "left": "still on the box: {units}",
    }

    def __init__(self, *, root: Path = Path("/")) -> None:
        self.root = root

    def _present(self) -> list[str]:
        return [unit for unit in UNITS if (self.root / UNIT_DIR / unit).exists()]

    def check(self, ctx: StepContext) -> CheckResult:
        present = self._present()
        if not present:
            return CheckResult(False)
        return CheckResult(True, local_code("remove", {"units": _j(present)}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        timers = [unit for unit in TIMERS if unit in self._present()]
        if timers:
            out(ctx, ["systemctl", "disable", "--now", *timers])
        for unit in self._present():
            (self.root / UNIT_DIR / unit).unlink()
        out(ctx, ["systemctl", "daemon-reload"])

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        present = self._present()
        if present:
            refuse(ctx, "cleanup", "left", {"units": _j(present)})
        return Verified({"units": _j(present)})


class ForgetState(Step):
    """``state.json``, last: the box has no composition left."""

    name = "forget_state"
    title = "Forget the box's state"
    order = 4
    modes = MODES
    checks: ClassVar[frozenset[str]] = frozenset({"cleanup"})
    codes: ClassVar[dict[str, str]] = {
        "forget": "remove state.json",
        "left": "state.json is still on the box",
    }

    def __init__(self, *, box: Box) -> None:
        self.box = box

    def _path(self) -> Path:
        return self.box.root / STATE

    def check(self, ctx: StepContext) -> CheckResult:
        if not self._path().exists():
            return CheckResult(False)
        return CheckResult(True, local_code("forget"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        self.box.remove_state()

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if self._path().exists():
            refuse(ctx, "cleanup", "left")
            return Verified({"state": "present"})
        return Verified({"state": "absent"})


def destroy_steps(
    root: Path,
    *,
    box: Box,
    new_secrets: bool = False,
    everything: bool = False,
) -> list[Step]:
    """The ``destroy`` ladder, as stack ``STACK``."""
    steps: list[Step] = [
        RemoveObjects(
            box=box, root=root, new_secrets=new_secrets, everything=everything
        ),
        RemoveFiles(root=root, new_secrets=new_secrets, everything=everything),
        RemoveTimers(root=root),
        ForgetState(box=box),
    ]
    return steps
