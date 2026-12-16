"""The roll-back: a guard before a deploy acts (DM-24).

``rollback_check`` -- ``rollback`` on prod goes to the previous release; the
database goes only forward (TZ 10.6). Before any step of any stack acts, it
measures every entry that migrates: the alembic head of the target release's
image against the head the running application reports (``/health``). Another
head -- migrations between the releases -- is ``rollback_check:migrated
{entries}``, and the verdict says ``{restore, needed}``: only a restore of a
dump brings an older schema back. An image the box no longer has, or a head the
running application does not say, cannot be measured and is refused as well.
Its fact names ``passport_ref``: the ref the passport still names, which the
next ``update`` brings back.
"""

from collections.abc import Sequence
from typing import ClassVar

from pridem.events import Json
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    Verified,
    refuse,
)
from pridem.steps.migrate import Migrate, running_head

DEPLOY: frozenset[Mode] = frozenset({"deploy"})


ROLLBACK_CHECK = "rollback_check"


class RollbackCheck(Step):
    """``rollback`` refuses before any act when the database moved forward."""

    name = ROLLBACK_CHECK
    title = "Check the roll-back"
    order = 1
    modes = DEPLOY
    checks: ClassVar[frozenset[str]] = frozenset({"rollback_db"})
    codes: ClassVar[dict[str, str]] = {
        **{
            key: text
            for key, text in Migrate.codes.items()
            if key not in ("migrate", "not-at-head")
        },
        "no-image": "no image of {service} at {commit}: the roll-back goes to the "
        "image gc keeps for the previous release",
        "migrated": "migrations ran between the releases on {entries}: the "
        "database goes only forward -- a restore of a dump brings it back",
        "head-unread": "{entry} does not say its alembic head: the roll-back "
        "cannot measure it",
    }

    def __init__(self, migrates: Sequence[Migrate], passport_ref: str) -> None:
        self.migrates = list(migrates)
        self.passport_ref = passport_ref

    def check(self, ctx: StepContext) -> CheckResult:
        heads: dict[str, Json] = {}
        moved: list[Json] = []
        for migrate in self.migrates:
            entry = migrate.compose.entry
            head = migrate.target_head(ctx)
            live = running_head(ctx, migrate.compose)
            if live is None:
                refuse(ctx, "rollback_db", "head-unread", {"entry": entry})
            elif live != head:
                moved.append(entry)
            heads[entry] = head
        if moved:
            refuse(ctx, "rollback_db", "migrated", {"entries": moved})
        return CheckResult(False, data={"heads": heads})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise RuntimeError("rollback_check never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified(
            {"heads": check.data.get("heads", {}), "passport_ref": self.passport_ref}
        )
