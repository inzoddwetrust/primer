"""The pass to the code (DM-420, the owner's word 25.12): with ``access.mode:
github-app`` the box holds no key to read a repository -- the Panel gives it
a pass, a token of its GitHub App for one repository, read alone, an hour.

``CodePasses`` asks for them: ``POST /agent/v1/code-token`` (contract 4),
signed by the box's key as every request of the agent, whoever started the
run -- the Panel or the console. A pass is kept in the memory of the process,
one a repository, and known to the run's ``Secrets`` before it is used: never
a file, never an argument, never in an address.

``through`` is the one door of every command that reaches a repository to read
it (``Checkout.fetch``, ``remote_target``, a key's look): it gives the command
its address and its environment. Under ``deploy-keys`` they are what they
always were -- the ssh alias, the machine's environment -- and a key not
spread yet is waited for (``by_key``). Under ``github-app`` the address is
``https://github.com/<owner>/<name>.git``, made of the one the passport or
``primer.yaml`` gives (it does not change), and the environment carries the
pass to git's credential helper, which is a line of git's configuration given
by the environment too (``GIT_CONFIG_COUNT``): the helper names the variable,
never its value. Read of ``/proc/*/cmdline`` and of the bare repository while
``fetch`` ran: no value (measured, git 2.43).

git asks the helper once a command: a pass that ends between the refs and the
pack is ``HTTP 401`` and code 128, not a second question (measured). So the
door does it: a command refused for its pass runs once more with a new one; a
new one refused is ``code-pass-refused``. A pass with less than ``FRESH`` left
is not used at all.
"""

import http.client
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import SecretStr, ValidationError

from pridem.events import Json, Secrets
from pridem.identity import (
    BaseMismatch,
    KeyDamaged,
    Registration,
    RegistrationDamaged,
    agent_base,
    load_seed,
    read_registration,
    signed_headers,
)
from pridem.protocol import CodeToken, CodeTokenRequest, Refusal
from pridem.runner import CommandFailed
from pridem.steps.base import Passes, StepContext, StepFailed, Way
from pridem.steps.git import GITHUB, GITHUB_443, Repo, git_env, repo
from pridem.steps.identity import PanelUnreachable, Requests

CODE_TOKEN_PATH = "code-token"  # noqa: S105 -- a path, not a token
ANSWER_MAX = 64 * 1024
"""A pass is a few hundred bytes; a longer answer is not of contract 4."""
FRESH = timedelta(minutes=10)
"""A pass with less than this left is asked anew before a command."""
TRIES = 3
PAUSE_S = 2.0
"""A Panel that is silent or down is asked three times, two seconds apart."""

PASS_VARIABLE = "PRIDEM_CODE_PASS"  # noqa: S105 -- a name, not a token
HELPER = (
    '!f() { test "$1" = get && printf '
    f"'username=x-access-token\\npassword=%s\\n' \"${PASS_VARIABLE}\"; }}; f"
)
"""git's credential helper: a line of ``sh`` git runs itself. ``printf`` is a
builtin of the shell: the value is in no process's arguments."""

CODE_CODES: dict[str, str] = {
    "code-repo-foreign": "the Panel gives this server no pass to {repo}: it is not "
    "among the repositories of the server's project",
    "code-app-absent": "the Panel has no GitHub App on {repo}: install the app there, "
    "or set it in the Panel",
    "code-github-down": "GitHub did not answer the Panel: no pass to {repo}",
    "code-panel-refused": "the Panel refused the pass to {repo}: {answer}",
    "code-panel-old": "the Panel {panel} gives no passes yet: update the Panel first",
    "code-panel-down": "the Panel {panel} answers {status}: no pass to {repo}",
    "code-panel-unreachable": "the Panel {panel} does not answer ({cause}): no pass "
    "to {repo}",
    "code-no-panel": "the box is registered in no Panel: nobody gives a pass to "
    "{repo} -- access.mode of its passport is deploy-keys, or the box is "
    "connected first",
    "code-own-panel": "the server runs the Panel {panel} it is registered in: its "
    "product is reached by deploy keys, access.mode github-app is not for it",
    "code-not-github": "{repo} is not a repository of GitHub: a pass opens no other",
    "code-pass-refused": "GitHub refused a new pass to {repo}: {answer}",
    "code-github-unreachable": "GitHub does not answer for {repo}: {answer}",
    "code-box": "the box cannot ask the Panel for a pass: {why}",
}
"""The codes of a repository reached by a pass, in every step that goes to
one."""

_REFUSED = re.compile(
    r"Authentication failed for|could not read (?:Username|Password) for"
    r"|HTTP 40[13]\b|returned error: 40[13]\b|Repository not found"
    r"|repository '[^']*' not found"
)
"""What git says when the server refuses the pass -- 401 and 403; GitHub
answers 404 to one that does not open the repository."""
_AWAY = re.compile(
    r"unable to access|RPC failed|Could not resolve host|early EOF"
    r"|the remote end hung up"
)
"""What git says when the server did not answer, or broke off."""
_GITHUB_PATH = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ANSWER = 200


@dataclass(frozen=True)
class Pass:
    """A pass of one repository and when it ends."""

    token: SecretStr
    expires_at: datetime


def on_github(found: Repo) -> str | None:
    """``<owner>/<name>`` of a repository of GitHub, whatever form its address
    has -- ``github.com`` or ``ssh.github.com`` -- or ``None``."""
    if found.host.lower() not in (GITHUB, GITHUB_443):
        return None
    return found.path if _GITHUB_PATH.fullmatch(found.path) else None


def https_url(name: str) -> str:
    return f"https://{GITHUB}/{name}.git"


def pass_env(token: SecretStr) -> dict[str, str]:
    """What git's environment takes on for a pass: the value, the helper that
    prints it -- for ``https://github.com`` alone, whatever an answer
    redirects to -- and ``gc.autoDetach`` off: no git of the machine outlives
    its command with the pass in its environment."""
    pairs = {
        f"credential.https://{GITHUB}.helper": HELPER,
        "gc.autoDetach": "false",
    }
    env = {PASS_VARIABLE: token.get_secret_value(), "GIT_CONFIG_COUNT": str(len(pairs))}
    for number, (key, value) in enumerate(pairs.items()):
        env[f"GIT_CONFIG_KEY_{number}"] = key
        env[f"GIT_CONFIG_VALUE_{number}"] = value
    return env


def refused(errors: Iterable[str]) -> bool:
    """git's stderr says that the server refused: no pass, or not this one."""
    return _REFUSED.search("\n".join(errors)) is not None


def _refusal(body: bytes) -> str | None:
    """The code of a refusal of contract 4, or ``None``."""
    try:
        return Refusal.model_validate_json(body).code
    except ValidationError:
        return None


def _said(errors: Iterable[str]) -> str:
    """git's last word: one line of its stderr."""
    lines = [line.strip() for line in errors if line.strip()]
    return lines[-1][:_ANSWER] if lines else "no word of git"


class CodePasses:
    """The passes of a run (see the module)."""

    def __init__(
        self,
        home: Path,
        *,
        owner: int,
        requests: Callable[[], Requests],
        now: Callable[[], datetime],
        secrets: Secrets,
        domains: Callable[[], Iterable[str]],
    ) -> None:
        self.home = home
        """``/opt/pridem`` of the box: its key and its registration."""
        self.owner = owner
        self.requests = requests
        self.now = now
        self.secrets = secrets
        self.domains = domains
        """The host names of the server's own passport."""
        self._held: dict[str, Pass] = {}

    # --- the Panel --------------------------------------------------------------

    def _registration(self, name: str) -> Registration:
        try:
            found = read_registration(self.home)
        except RegistrationDamaged:
            raise StepFailed("code-box", {"why": "its registration"}) from None
        if found is None:
            raise StepFailed("code-no-panel", {"repo": name})
        return found

    def not_own_panel(self, repo: str) -> None:
        """The code of a product on the server of the Panel itself: the Panel
        stops while its server updates it, and is not there at all on a clean
        one -- ``code-own-panel``. The machine's own repository is not held to
        this: the Panel runs while the machine updates itself."""
        registration = self._registration(repo)
        host = (urlsplit(registration.panel).hostname or "").lower()
        if host in {domain.lower() for domain in self.domains()}:
            raise StepFailed("code-own-panel", {"panel": registration.panel})

    def pass_to(self, ctx: StepContext, repo: str, *, new: bool = False) -> SecretStr:
        """A pass to ``<owner>/<name>``: the one held, or a new one -- when
        there is none, it ends within ``FRESH``, or ``new`` says so."""
        held = self._held.get(repo.lower())
        if not new and held is not None and held.expires_at - self.now() > FRESH:
            return held.token
        made = self._ask(ctx, repo)
        self.secrets.add([made.token])  # before the first line that could carry it
        self._held[repo.lower()] = made
        return made.token

    def _ask(self, ctx: StepContext, repo: str) -> Pass:
        registration = self._registration(repo)
        panel = registration.panel
        try:
            url = agent_base(registration) + CODE_TOKEN_PATH
        except BaseMismatch:
            raise StepFailed("code-box", {"why": "its registration"}) from None
        try:
            seed = load_seed(self.home, self.owner)
        except (KeyDamaged, FileNotFoundError):
            raise StepFailed("code-box", {"why": "its key"}) from None
        body = CodeTokenRequest(repo=repo).model_dump_json().encode("utf-8")
        failed = StepFailed("code-panel-down", {"panel": panel, "repo": repo})
        for attempt in range(TRIES):
            if attempt:
                ctx.interrupt.sleep(PAUSE_S)
            headers = signed_headers(
                seed,
                registration.box_id,
                "POST",
                urlsplit(url).path,
                body,
                int(self.now().timestamp()),
            )
            headers["Content-Type"] = "application/json"
            try:
                answer = self.requests().request(
                    "POST", url, body, headers, ctx.limits.http
                )
            except PanelUnreachable as away:
                said: dict[str, Json] = {
                    "panel": panel, "repo": repo, "cause": away.cause,
                }  # fmt: skip
                failed = StepFailed("code-panel-unreachable", said)
                continue
            if (
                answer.status >= http.client.INTERNAL_SERVER_ERROR
                and _refusal(answer.body) is None
            ):
                down: dict[str, Json] = {
                    "panel": panel, "repo": repo, "status": answer.status,
                }  # fmt: skip
                failed = StepFailed("code-panel-down", down)
                continue
            return self._read(repo, panel, answer.status, answer.body)
        raise failed

    def _read(self, repo: str, panel: str, status: int, body: bytes) -> Pass:
        """An answer under 500, or a refusal of contract 4 of any status: the
        pass, or why there is none."""
        refused: dict[str, Json] = {"repo": repo, "answer": str(status)}
        if len(body) > ANSWER_MAX:
            raise StepFailed("code-panel-refused", refused)
        if status == http.client.OK:
            try:
                given = CodeToken.model_validate_json(body)
            except ValidationError:
                raise StepFailed("code-panel-refused", refused) from None
            if given.repo.lower() != repo.lower():
                raise StepFailed("code-panel-refused", refused)
            return Pass(given.token, datetime.fromisoformat(given.expires_at))
        code = _refusal(body)
        if code is None:
            if status in (http.client.NOT_FOUND, http.client.METHOD_NOT_ALLOWED):
                raise StepFailed("code-panel-old", {"panel": panel})
            raise StepFailed("code-panel-refused", refused)
        if code in ("code-repo-foreign", "code-app-absent", "code-github-down"):
            raise StepFailed(code, {"repo": repo})
        raise StepFailed("code-panel-refused", {"repo": repo, "answer": code})

    # --- git --------------------------------------------------------------------

    def way(
        self, ctx: StepContext, root: Path, address: str, *, new: bool = False
    ) -> Way:
        name = on_github(repo(address))
        if name is None:
            raise StepFailed("code-not-github", {"repo": address})
        self.not_own_panel(address)
        token = self.pass_to(ctx, name, new=new)
        return Way(https_url(name), {**git_env(root), **pass_env(token)})


def remote_url(ctx: StepContext, found: Repo) -> str:
    """The address ``origin`` of a bare repository keeps: the way's own, with
    no pass in it."""
    name = on_github(found)
    if ctx.code is None or found.local or name is None:
        return found.url()
    return https_url(name)


def by_pass[T](
    ctx: StepContext,
    passes: Passes,
    root: Path,
    found: Repo,
    call: Callable[[Way], T],
) -> T:
    """``call`` with a pass; refused for it -- once more with a new one."""
    for new in (False, True):
        way = passes.way(ctx, root, found.address, new=new)
        failed: CommandFailed | None = None
        given: list[T] = []
        try:
            given.append(call(way))
        except CommandFailed as error:
            failed = error
        text = "\n".join(way.errors)
        if refused(way.errors):
            if new:
                answer: dict[str, Json] = {
                    "repo": found.address, "answer": _said(way.errors),
                }  # fmt: skip
                raise StepFailed("code-pass-refused", answer)
            continue
        if _AWAY.search(text) is not None:
            away: dict[str, Json] = {
                "repo": found.address, "answer": _said(way.errors),
            }  # fmt: skip
            raise StepFailed("code-github-unreachable", away)
        if failed is not None:
            raise failed
        return given[0]
    raise AssertionError("a pass is asked twice at most")
