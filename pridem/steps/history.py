"""What the box's ``history/`` says of its releases (TZ 7.3).

Decisions about releases are taken from ``history/``, never from
``state.json``: a record of the box, not a basis of decisions. Two readers
share this module, so that they never disagree:

- ``previous_releases`` -- the previous release of each stack: the newest green
  or incomplete verdict whose ``finalize`` put another release of the stack in
  ``current`` -- a release that went live (DM-92: ``incomplete`` is a frequent
  end of a deploy since DM-63).
  ``gc`` keeps that release's images and worktree; ``rollback`` goes back to
  it (DM-24; on a test box when it is given no ref, DM-248), so the release
  it goes to is one ``gc`` kept.
- ``instance_set`` -- when and by which run the instance of a test server came
  to stand (DM-241): the newest verdict that went live (``finalize`` ok) and
  whose ``fetch_passport`` says it set that instance (``instance_set``). Who
  pressed the button is the Panel's to say, by the run's ``command``.

A damaged verdict is passed over and counted; history is append-only, so it
stays where it is.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field

from pridem.report.schema import Verdict
from pridem.state import Box, VerdictDamaged

DEPLOYS = frozenset({"install", "reinstall", "update", "deploy"})
"""The verbs whose verdicts put a commit of the root stack on the box."""


def finalized(verdict: Verdict) -> dict[str, str] | None:
    """``stack -> release`` that ``finalize`` of ``verdict`` put in ``current``;
    ``None`` when it did not."""
    for step in verdict.steps:
        if (step.phase, step.name, step.status) == ("main", "finalize", "ok"):
            current = (step.verify or {}).get("current")
            if isinstance(current, dict):
                return {k: v for k, v in current.items() if isinstance(v, str)}
    return None


@dataclass
class Releases:
    """The previous release of each stack and the verdicts that named them."""

    previous: dict[str, str] = field(default_factory=dict)
    """``stack -> release``: the release ``current`` named before this one."""
    previous_verdicts: dict[str, Verdict] = field(default_factory=dict)
    """``stack -> verdict`` whose ``finalize`` put the previous release there."""
    current_verdicts: list[Verdict] = field(default_factory=list)
    """Verdicts whose ``finalize`` put the current release of a stack there."""
    damaged: int = 0
    """Verdicts read and found damaged on the way."""


def previous_releases(box: Box, current: Mapping[str, str]) -> Releases:
    """The previous release of each stack of ``current`` (``stack -> release``
    that ``/opt/<stack>/current`` names), newest verdict first; the reading
    stops once every stack has its previous and its current's verdict."""
    found = Releases()
    made: set[str] = set()  # stacks whose current release's verdict is read
    for run_id in reversed(box.history_ids()):
        if not set(current) - set(found.previous) and set(current) <= made:
            break
        try:
            verdict = box.read_verdict(run_id)
        except VerdictDamaged:
            found.damaged += 1
            continue
        # green or incomplete (DM-92): what put the release in current made it
        # live -- after DM-63 a deploy with its types stale is incomplete
        live = verdict.result in ("green", "incomplete")
        switched = finalized(verdict) if live else None
        if switched is None:
            continue
        for stack in sorted(set(current) - made):
            if switched.get(stack) == current[stack]:
                made.add(stack)
                found.current_verdicts.append(verdict)
        for stack in sorted(set(current) - set(found.previous)):
            release = switched.get(stack)
            if release is None or release == current[stack]:
                continue
            found.previous[stack] = release
            found.previous_verdicts[stack] = verdict
    return found


@dataclass(frozen=True)
class InstanceSet:
    """The run that put an instance on the server (DM-241): when it ended, how
    it was started, and the Panel's command when it ran one."""

    run_id: str
    at: str
    via: str
    command: str | None


def instance_set(box: Box, instance: str) -> InstanceSet | None:
    """The newest run that went live and set ``instance``; ``None`` -- none
    did (the instance came with a run that never went live, or history holds
    no such run)."""
    for run_id in reversed(box.history_ids()):
        try:
            verdict = box.read_verdict(run_id)
        except VerdictDamaged:
            continue
        if verdict.verb not in DEPLOYS or finalized(verdict) is None:
            continue
        for step in verdict.steps:
            fact = step.verify
            if step.name != "fetch_passport" or step.status != "ok" or fact is None:
                continue
            if fact.get("instance") == instance and fact.get("instance_set") is True:
                return InstanceSet(
                    run_id,
                    verdict.finished.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    verdict.actor.via,
                    verdict.command,
                )
    return None
