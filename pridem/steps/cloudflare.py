"""``cloudflare`` (DM-435): the list of Cloudflare's networks of the box.

``/opt/pridem/edge/cloudflare.txt``, a network a line, beside nginx's
``conf.d`` and not in it. ``networks`` is the one way to read it, for nginx
(``set_real_ip_from``) and for the check ``dns`` alike: the file, or the list
the machine carries (``INITIAL``) when there is none or it is damaged.

A run that deploys asks Cloudflare for both lists in ``check``. Fetched whole
and a list (``stacks/cloudflare.py``) -- it is the box's from now on. Else the
list of the box stays and the step says why once, by the warning
``list-not-taken``; the run is as green as without it. Before the file is
written nginx reads the list alone by ``nginx -t``, in the throwaway container
the config is tested in: a list nginx refuses is not taken either, so a file
that stands never holds the next deploy. A config red beside a good list is
the config's: the next deploy renders it over the same file.

``doctor`` asks nobody outside: the news of Cloudflare is no difference of the
box. It sees a file that is not there or is damaged.

KNOWN CEILING -- a box that is not deployed keeps its list.

1. Mechanics: the list is asked for by a deploy that has something new alone
   (``nothing_new`` ends the others before this step). Cloudflare adds a
   network -- connections out of it are not Cloudflare's for this box: the
   product gets the address of Cloudflare's node, every person behind that node
   is one address to a limit of requests and to the log, and a domain that
   resolves into the new network is ``dns-not-ready`` when a certificate is due.
   Nobody is let in by it and no header is believed: the box serves on.
2. Status: acknowledged by design.
3. Card: none -- accepted at the gate of DM-435.
4. Trigger: a node of Cloudflare's in ``X-Real-IP`` or the log of nginx on a
   box that stood without a deploy.
5. The fix agreed: any deploy with something new takes the list; if boxes must
   not wait for one, the same step under a timer.
6. Rejected: the list in the code alone -- the networks change at Cloudflare's
   word, a release at ours; asking in ``doctor`` -- it would be red for a news
   that is not the box's.
"""

from pathlib import Path
from typing import ClassVar

from pridem.events import Json
from pridem.stacks.cloudflare import INITIAL, NotAList, parsed
from pridem.stacks.routes import real_ip
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
)
from pridem.steps.compose import out
from pridem.steps.edge import candidate_green, home, write_file

LISTS = {
    4: "https://www.cloudflare.com/ips-v4",
    6: "https://www.cloudflare.com/ips-v6",
}
ASK_S = 10
"""How long one list is waited for, as an echo service is (``public_ip``)."""
BIGGEST = 65536
CURL_ANY = tuple(range(256))


def list_file(root: Path) -> Path:
    return home(root) / "cloudflare.txt"


def _text(networks: tuple[str, ...]) -> str:
    return "".join(f"{network}\n" for network in networks)


def kept(root: Path) -> tuple[str, ...] | None:
    """The list of the box's file; ``None`` -- no file, or no list in it."""
    try:
        return parsed(list_file(root).read_text(encoding="ascii").splitlines())
    except (OSError, ValueError):  # not ASCII and NotAList are ValueError
        return None


def networks(root: Path) -> tuple[str, ...]:
    """Cloudflare's networks as this box knows them: its file, else the list
    the machine carries."""
    found = kept(root)
    return INITIAL if found is None else found


class Cloudflare(Step):
    """The box's list of Cloudflare's networks: fetched, checked, kept."""

    name = "cloudflare"
    title = "Take the networks of Cloudflare"
    said = "{networks} networks"
    order = 0  # before nginx renders them and ssl reads DNS by them
    modes: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
    codes: ClassVar[dict[str, str]] = {
        "write": "write the list of Cloudflare's networks: {networks} networks",
        "list-not-taken": "the list of Cloudflare's networks is not taken, the "
        "box keeps its own: {why}",
        "not-written": "the list of Cloudflare's networks at {path} does not read back",
    }

    def __init__(self, *, root: Path = Path("/")) -> None:
        self.root = root
        self.wanted: tuple[str, ...] = INITIAL
        self.refused: str | None = None
        """Why the list of Cloudflare was not taken; ``None`` -- it was."""

    def _asked(self, ctx: StepContext, version: int) -> list[str]:
        """The lines of one list. Nobody answering is no failure of the run:
        ``NotAList`` says it as a list that is none."""
        argv = ["curl", "-fsSL", "--proto", "=https", "--max-time", str(ASK_S)]
        argv += ["--max-filesize", str(BIGGEST), LISTS[version]]
        code, lines = out(ctx, argv, expect=CURL_ANY, passed_on=False)
        if code != 0:
            raise NotAList(f"{LISTS[version]} did not answer: curl exited {code}")
        return lines

    def _fetched(self, ctx: StepContext) -> tuple[str, ...] | None:
        """Both lists, each whole; one of them alone is none."""
        try:
            four = parsed(self._asked(ctx, 4), 4)
            return parsed([*four, *parsed(self._asked(ctx, 6), 6)])
        except NotAList as problem:
            self.refused = str(problem)
            return None

    def check(self, ctx: StepContext) -> CheckResult:
        self.refused = None
        standing = kept(self.root)
        fresh = None if ctx.doctor else self._fetched(ctx)
        self.wanted = fresh or standing or INITIAL
        if standing == self.wanted:
            return CheckResult(False)
        return CheckResult(True, local_code("write", {"networks": len(self.wanted)}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        standing = kept(self.root)
        if self.refused is None and not candidate_green(
            ctx, self.root, "\n".join(real_ip(self.wanted)) + "\n"
        ):
            self.refused = "nginx -t is red on it"
            self.wanted = standing or INITIAL
        if standing != self.wanted:
            write_file(list_file(self.root), _text(self.wanted).encode("ascii"), 0o644)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        if kept(self.root) != self.wanted:
            raise StepFailed("not-written", {"path": str(list_file(self.root))})
        fact: dict[str, Json] = {
            "path": str(list_file(self.root)),
            "networks": len(self.wanted),
            "taken": self.refused is None,
        }
        if self.refused is None:
            return Verified(fact)
        return Verified(
            fact, warnings=(local_code("list-not-taken", {"why": self.refused}),)
        )
