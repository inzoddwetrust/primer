"""``nothing_new`` (package 21.12): an ``update`` by the passport that has
nothing new ends green right after its sources are read -- before anything
is built, stopped or tested. 20.12 on GooDo a second ``update`` of the same
passport ran two minutes.

Nothing new is all of these at once, each against ``state.json`` -- what
``finalize`` of the last deploy wrote:

- the composition this run would write is the one there: the product's
  release, the release of every service the box installs (after ``--try``,
  a hold and the passport's versions), and the machine's version -- a new
  machine is something new;
- the passport's version is the one there;
- every package by a branch has its link at the commit this run took, none
  waiting under ``<link>.next``;
- the newest run of the deploying verbs (``install``, ``update``,
  ``deploy``, ``reinstall``, ``rollback``) ended green -- a red one, even
  after ``finalize`` (``ssl``, the types), is run again whole.

Then ``verify`` says ``last``: the plan skips the rest of ``main`` with
``nothing-new`` and runs ``finally`` (the apt timers are given back there).
Anything new -- the step is green and says what, the run goes on. The step
reads files; it runs no command and changes nothing.
"""

from collections.abc import Callable, Mapping

from pridem.events import Json
from pridem.state import Box, StateDamaged, StateSchema, VerdictDamaged
from pridem.steps.base import CheckResult, Mode, Step, StepContext, Verified
from pridem.steps.passport import Fetched

DEPLOYING = frozenset({"install", "update", "deploy", "reinstall", "rollback"})
"""The verbs whose last run decides whether the box is as they left it."""


class NothingNew(Step):
    """Whether the update has anything new to do (package 21.12)."""

    name = "nothing_new"
    title = "Look for anything new"
    said = "{said}"
    order = 1
    modes: frozenset[Mode] = frozenset({"deploy"})
    quiet = True  # reads, changes nothing (DM-250)

    def __init__(
        self,
        *,
        box: Box,
        fetched: Fetched,
        composition: Callable[[], Mapping[str, str] | None],
        packages: Callable[[], list[str]],
    ) -> None:
        self.box = box
        self.fetched = fetched
        self.composition = composition
        """What ``finalize`` would write; ``None`` -- not known yet."""
        self.packages = packages
        """The slots whose package by a branch is not at the commit taken."""

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("nothing_new never acts")

    def _new(self) -> list[str]:
        """What is new, by name; empty -- nothing."""
        try:
            state = self.box.read_state()
        except (StateDamaged, StateSchema, OSError):
            return ["state"]
        if state is None:
            return ["state"]
        new: list[str] = []
        wanted = self.composition()
        if wanted is None:
            return ["composition"]
        had = dict(state.composition)
        new += sorted(
            name for name in set(wanted) | set(had) if wanted.get(name) != had.get(name)
        )
        passport = self.fetched.passport
        if passport is None or passport.version != state.passport_version:
            new.append("passport")
        new += [f"package {slot}" for slot in self.packages()]
        runs = [run for verb, run in state.last_run.items() if verb in DEPLOYING]
        if not runs:
            new.append("last-run")
        else:
            try:
                green = self.box.read_verdict(max(runs)).result == "green"
            except (VerdictDamaged, OSError):
                green = False
            if not green:
                new.append("last-run")
        return new

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        new = self._new()
        if new:
            said = "new: " + ", ".join(new)
            return Verified({"new": list[Json](new), "said": said})
        said = "nothing new: the box runs this already"
        return Verified({"new": [], "said": said}, last=True)
