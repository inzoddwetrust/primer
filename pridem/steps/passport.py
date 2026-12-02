"""The passport of the box (contract 1 section 3; DM-241).

The passport lives in the Panel (the owner's decision of 30.11): a person
drops it into the Panel, the Panel keeps it encrypted -- ``sops`` with ``age``,
its recipients the Panel, the owner and the box -- and gives it to the box
over the agent's protocol: ``GET /agent/v1/passport`` signed by the box's key
(contract 4). The box needs no key to any repository for it. One exception:
the Panel's own server stands on a passport given as a file (``--passport``,
decision R-25), and so does a box that is not registered and holds a copy --
that copy is its passport.

``age_key`` mints the box's age pair under ``/opt/pridem/keys/age.key`` (0600)
when the box registers (``pridem register``): the registration hands the
public part to the Panel (``age_key_public``), and the Panel adds it to the
recipients of the passport of the server the token was issued for -- nobody
types a key anywhere. A key already in place, 0600 and readable as a key,
needs no ``act``. A key with another mode is refused, never ``chmod``-ed:
something changed it, and the step does not guess what.

``fetch_passport`` brings the passport to ``/opt/pridem/passport.yaml``
(0600), the box's copy -- what the box works on when the Panel is away. From
the Panel: the ``sops`` document of its answer is written to a scratch file
0600 beside the copy and decrypted by ``sops`` with the box's key straight into
another scratch file created 0600 beforehand: nothing of the passport passes
through stdout, so nothing of it reaches the console or the journal. sops
gets its whole environment from the machine, ``HOME`` included. The passport
must name the server the Panel named at the registration (``name-mismatch``)
and may not be older than the copy (``version-back``).

What the Panel says decides the source of the run, and the fact says it
(``source``: ``panel``, ``copy``, ``file``):

- the passport -- it is the run's (``panel``);
- no passport for this box yet -- ``Refusal {passport-none}``, or a document
  the box's key does not open (sops 128: the Panel has not added the key
  yet) -- with a copy the run goes on the copy (``panel``: why); with none
  the step waits, printing the box's public key, up to ``RECIPIENT_WAIT_S``,
  asking again every ``poll_s``; then red, ``passport-none`` or
  ``not-recipient``;
- no answer, a 5xx, a refusal of the transport, an answer not of contract 4 --
  the Panel is away: with a copy the run goes on the copy (``panel``: the
  cause), green; with none, red ``panel-unreachable {cause}``.

128 is also sops' code for a key file it cannot read, so the key is read by
``age-keygen -y`` first and only then does 128 mean "not a recipient".

Nobody is asked what a passport of the Panel lacks: its secrets live in the
Panel (DM-241), and a missing field is red, named -- the Panel fills it. A
passport given as a file is asked through ``ask`` as before -- only the leaves
of the schema with a fixed key; ``schema``, ``version`` and the open mappings
(``domains``, ``asked``, ``params``, ``packages``) are never asked, and missing
they are a red step. Answers already in the local copy of the same version are
reused (contract 1 rule 3, DM-131). The version never changes here.

Nothing is written until the passport loads clean and names this server: the
copy is replaced by ``staged_write``, which renames its temporary file only
after the passport is loaded from it and checked. ``check`` reads only -- the
Panel's answer decrypted into a scratch file and compared with the copy -- so
``doctor`` moves nothing.

The step does not write ``state.json``: it leaves ``Fetched`` and its fact, and
``with_passport`` gives the writer of the state its passport version. Its
``verify`` adds the passport's secrets to the run's ``Secrets`` -- the one
growing set the sinks and the verdict hold -- so every later line of the run
is cleaned of them. The fact names the instance the passport sets
(``instance``) and, when it changed, the one before (``previous_instance``):
when and by which run an instance came to stand is read from them (DM-241).
"""

import http.client
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import ClassVar, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import SecretStr, ValidationError

from pridem.contract import SERVER_NAME
from pridem.events import Fact, Json, RecipientNeeded, Secrets
from pridem.files import commit_set, private_dir, staged_write
from pridem.identity import (
    BaseMismatch,
    KeyDamaged,
    Registration,
    agent_base,
    load_seed,
    signed_headers,
)
from pridem.protocol import PassportDelivery, Refusal
from pridem.runner import OnLine, Stream
from pridem.stacks.loader import ContractError, load_yaml_mapping, render_path
from pridem.stacks.passport import PASSPORT, PLACEHOLDER, Passport, load_passport
from pridem.state import BoxState
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
)
from pridem.steps.git import KEYS
from pridem.steps.identity import PanelUnreachable, Requests

AGE_KEY = KEYS / "age.key"
"""The box's age identity (contract 2 section 3, ``keys/``)."""

PASSPORT_COPY = Path("opt/pridem/passport.yaml")
"""The decrypted copy of the passport on the box (contract 1 section 3)."""

BOX_HOME = Path("opt/pridem")
"""The machine's home: ``agent/`` -- the box's key and its registration."""

RECIPIENT_WAIT_S = 1800
"""How long ``fetch_passport`` waits for the Panel to give the box its
passport -- the box's key among its recipients."""

PASSPORT_PATH = "passport"
"""``GET <agent base>passport`` (contract 4)."""

PASSPORT_ANSWER_MAX = 2 * 1024 * 1024
"""The longest answer to ``GET passport`` read, in bytes: the document's
``PASSPORT_MAX`` characters, some of them two bytes, and its JSON."""

PANEL_TIMEOUT_S = 30.0

NOT_RECIPIENT = 128
"""sops 3.13.3: the data key cannot be decrypted with the identities given."""

DAMAGED = (1, 25)
"""sops 3.13.3: not a sops file or bad YAML (1), a tampered value (25)."""

NEVER_ASKED = frozenset({("schema",), ("version",)})

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})

Ask = Callable[[str, Mapping[str, Json]], str | None]
"""``ask(field, schema)``: the answer for a missing field, ``None`` for none."""

Data = dict[str, object]

Source = Literal["panel", "copy", "file"]


@dataclass
class Fetched:
    """What ``fetch_passport`` read back: the passport of the run.

    The passport's secrets (``asked``, ``tls``) are in the run's ``Secrets``
    from ``verify`` of ``fetch_passport`` on: every later line, fact and the
    verdict are cleaned of them. ``render_env`` replaces ``passport`` when an
    answer of ``install`` is written to the local copy.
    """

    passport: Passport | None = None


NO_PASSPORT: dict[str, str] = {
    "no-passport": "the passport is not read: fetch_passport did not reach it",
}
"""The code of a step that needs the passport ``fetch_passport`` did not read
(in ``doctor`` its ``check`` stops before a decryption it cannot do)."""


def with_passport(state: BoxState, fetched: Fetched) -> BoxState:
    """``state`` with the passport version of ``fetched``."""
    if fetched.passport is None:
        raise RuntimeError("no passport fetched: fetch_passport did not run")
    fields: dict[str, object] = {
        "composition": state.composition,
        "passport_version": fetched.passport.version,
        "current": state.current,
        "last_run": state.last_run,
    }
    return BoxState.model_validate(fields)


def passport_secrets(passport: Passport) -> list[SecretStr]:
    """The known secrets of a passport: every ``asked`` value and ``tls``."""
    found = [value for stack in passport.asked.values() for value in stack.values()]
    tls = passport.policies.tls
    if tls is not None:
        found += [tls.cert, tls.key]
    return found


def _keep(ctx: StepContext, out: list[str]) -> OnLine:
    def keep(stream: Stream, line: str, cut: bool) -> None:
        ctx.on_line(stream, line, cut)
        if stream is Stream.STDOUT:
            out.append(line)

    return keep


def public_key(ctx: StepContext, key: Path) -> str | None:
    """The public part of ``key`` by ``age-keygen -y``; ``None`` if not a key."""
    out: list[str] = []
    result = ctx.runner.run(
        ["age-keygen", "-y", str(key)],
        expect=(0, 1),
        timeout=60,
        on_line=_keep(ctx, out),
    )
    return out[0].strip() if result.code == 0 and out else None


def _mode(path: Path) -> str:
    return oct(path.stat().st_mode & 0o777)


def _empty_0600(path: Path) -> None:
    """``path`` empty and 0600, whatever was there and whatever the umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


class AgeKey(Step):
    """The box's age pair: minted once, never re-moded, never replaced.

    In the plan of ``register`` (DM-241): the public part goes to the Panel
    with the registration; the Panel adds it to the passport's recipients
    itself."""

    name = "age_key"
    title = "Passport key"
    said = "public key {public_key}"
    order = 2
    modes: frozenset[Mode] = frozenset({"command"})
    codes: ClassVar[dict[str, str]] = {
        "mint": "mint the box's age key",
        "key-mode": "the age key {path} is {mode}, not 0o600; it is left as it is",
        "key-unreadable": "the age key {path} cannot be read as an age key",
    }

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    @property
    def _key(self) -> Path:
        return self.root / AGE_KEY

    def public(self, ctx: StepContext) -> str:
        """The public part of a key in place: 0600 and a key, or red."""
        mode = _mode(self._key)
        if mode != oct(0o600):
            raise StepFailed("key-mode", {"path": str(self._key), "mode": mode})
        public = public_key(ctx, self._key)
        if public is None:
            raise StepFailed("key-unreadable", {"path": str(self._key)})
        return public

    def check(self, ctx: StepContext) -> CheckResult:
        if not self._key.exists():
            return CheckResult(True, local_code("mint"))
        self.public(ctx)
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        keys = self._key.parent
        private_dir(keys)
        temp = self._key.with_name(self._key.name + ".tmp")
        temp.unlink(missing_ok=True)  # left by a run that died
        try:
            ctx.runner.run(
                ["age-keygen", "-o", str(temp)], timeout=60, on_line=ctx.on_line
            )
            temp.chmod(0o600)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
        # the key's bytes are fsynced before its name (DM-80)
        commit_set([(temp, self._key)])

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        public = self.public(ctx)
        return Verified(
            {"key": str(self._key), "key_mode": oct(0o600), "public_key": public}
        )


def _object(value: object) -> dict[str, Json]:
    """A mapping of the passport's JSON Schema; anything else is a broken schema."""
    if not isinstance(value, dict):
        raise TypeError(f"the passport schema has {type(value).__name__} for a node")
    return value


def _resolve(node: Mapping[str, Json], defs: Mapping[str, Json]) -> dict[str, Json]:
    """A schema node with ``$ref`` followed and an optional's ``null`` dropped."""
    while True:
        ref = node.get("$ref")
        if isinstance(ref, str):
            node = _object(defs[ref.rsplit("/", 1)[-1]])
            continue
        members = node.get("anyOf")
        if isinstance(members, list):
            chosen = [
                m for m in members if isinstance(m, dict) and m != {"type": "null"}
            ]
            node = chosen[0]
            continue
        return dict(node)


def schema_at(path: tuple[str, ...]) -> dict[str, Json]:
    """The passport's schema node at ``path``."""
    root = PASSPORT.json_schema(mode="validation")
    defs = _object(root.get("$defs", {}))
    node = _resolve(root, defs)
    for segment in path:
        properties = node.get("properties")
        if isinstance(properties, dict) and segment in properties:
            child = properties[segment]
        else:
            child = node.get("additionalProperties", {})
        node = _resolve(_object(child), defs)
    return node


def _leaves(path: tuple[str, ...]) -> list[tuple[str, ...]] | None:
    """The askable leaves under a missing ``path``; ``None`` if it is not askable.

    A fixed object is its required fields, recursively; an open mapping, an
    object with no required field, ``schema`` and ``version`` are not asked.
    """
    if path in NEVER_ASKED:
        return None
    node = schema_at(path)
    if node.get("type") != "object":
        return [path]
    properties = node.get("properties")
    required = node.get("required")
    if not isinstance(properties, dict) or not isinstance(required, list):
        return None
    if not required:
        return None
    out: list[tuple[str, ...]] = []
    for name in required:
        found = _leaves((*path, str(name)))
        if found is None:
            return None
        out += found
    return out


def _missing(data: Data) -> list[tuple[str, ...]]:
    """Paths of fields the passport's model reports missing, in its order."""
    try:
        PASSPORT.validate_python(data)
    except ValidationError as error:
        return [
            tuple(str(segment) for segment in item["loc"])
            for item in error.errors(include_url=False)
            if item["type"] == "missing"
        ]
    return []


def _carry(copy: Data, data: Data) -> None:
    """Into ``data``, from the copy of the same version, what ``render_env``
    asks and writes to the copy -- ``asked`` and ``params`` by stack and key,
    ``domains`` by name, ``edition``; the literal of an option that is off is
    one of those values. Only what ``data`` has not: the passport's own word
    wins (contract 1 section 3: the copy is a cache). A passport given again
    as a file of the same version keeps the answers the box was asked once
    (contract 1 rule 3, DM-131); a new version carries nothing."""
    for kind in ("asked", "params"):
        theirs = copy.get(kind)
        if not isinstance(theirs, dict):
            continue
        mine = data.setdefault(kind, {})
        if not isinstance(mine, dict):
            continue
        for stack, keys in theirs.items():
            if not isinstance(keys, dict):
                continue
            target = mine.setdefault(stack, {})
            if isinstance(target, dict):
                for key, value in keys.items():
                    target.setdefault(key, value)
    domains = copy.get("domains")
    if isinstance(domains, dict):
        mine = data.setdefault("domains", {})
        if isinstance(mine, dict):
            for name, value in domains.items():
                mine.setdefault(name, value)
    if data.get("edition") is None and copy.get("edition") is not None:
        data["edition"] = copy["edition"]


def _get(data: object, path: tuple[str, ...]) -> tuple[bool, object]:
    node = data
    for segment in path:
        if not isinstance(node, dict) or segment not in node:
            return False, None
        node = node[segment]
    return True, node


def _put(data: Data, path: tuple[str, ...], value: object) -> None:
    node = data
    for segment in path[:-1]:
        child = node.setdefault(segment, {})
        if not isinstance(child, dict):
            return  # a wrong type here is the model's to report
        node = child
    node[path[-1]] = value


def _answer(text: str, schema: Mapping[str, Json]) -> object:
    """A typed value of an answer: YAML for a non-string leaf, as typed else."""
    if schema.get("type") in ("integer", "boolean", "number"):
        return yaml.safe_load(text)
    return text


def _problems(error: ContractError) -> list[Json]:
    """Where and which check, never what the file says."""
    return [f"{p.path or '<root>'} [{p.code}]" for p in error.problems]


def _load(file: Path) -> Data:
    try:
        return load_yaml_mapping(file)
    except ContractError as error:
        raise StepFailed("invalid", {"problems": _problems(error)}) from None


def _copy_data(copy: Path) -> Data | None:
    """The local copy as data; ``None`` when there is none or it does not read."""
    if not copy.is_file():
        return None
    try:
        return load_yaml_mapping(copy)
    except ContractError:
        return None  # a damaged cache is replaced, not trusted


def _yaml(data: Data) -> str:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def _loaded(path: Path) -> Passport:
    """The passport in ``path`` loaded clean, or ``invalid``."""
    try:
        return load_passport(path)
    except ContractError as error:
        raise StepFailed("invalid", {"problems": _problems(error)}) from None


def _write_checked(scratch: Path, data: Data) -> Passport:
    """``data`` written to the scratch file ``scratch`` (0600) and loaded clean,
    or ``invalid``; the scratch is never renamed."""
    _empty_0600(scratch)
    with scratch.open("w", encoding="utf-8") as handle:
        handle.write(_yaml(data))
        handle.flush()
        os.fsync(handle.fileno())
    return _loaded(scratch)


def copy_data(root: Path) -> Data:
    """The local copy of the passport as data, values in the clear."""
    return _load(root / PASSPORT_COPY)


def rewrite_copy(root: Path, data: Data) -> Passport:
    """The local copy replaced by ``data`` once it loads clean (answers of
    ``install``, contract 1 rule 3); the version is the caller's to keep."""
    with staged_write(root / PASSPORT_COPY, _yaml(data), 0o600) as temp:
        passport = _loaded(temp)
    return passport


@dataclass(frozen=True)
class PanelSource:
    """The Panel the box is registered in: its registration, the box's key
    and how a request reaches it."""

    registration: Registration
    owner: int
    """The user the box's key must belong to."""
    requests: Requests
    now: Callable[[], datetime]


@dataclass(frozen=True)
class _Said:
    """The Panel gave no passport: ``cause`` says why; ``away`` -- the Panel
    is away (no answer, a 5xx, a refusal of the transport, an answer not of
    contract 4), else it answered that it has none for this box yet."""

    cause: str
    away: bool


_WAITED = ("passport-none", NOT_RECIPIENT)


class FetchPassport(Step):
    """The passport from the Panel (``panel``) or from a file (``file``)."""

    name = "fetch_passport"
    title = "Read the passport"
    said = "passport v{version}"
    order = 3
    modes = ALL_MODES
    codes: ClassVar[dict[str, str]] = {
        "fetch": "fetch the passport from the Panel {panel}",
        "copy": "copy the passport from {file}",
        "panel-unreachable": (
            "the Panel gave no passport ({cause}) and the box has no copy to work on"
        ),
        "passport-none": (
            "the Panel has no passport for this box after {wait_s} s: drop the "
            "server's passport into the Panel"
        ),
        "not-recipient": (
            "the Panel's passport is not encrypted for this box's key "
            "{public_key} after {wait_s} s"
        ),
        "damaged": (
            "the Panel's passport is not a sops file this box decrypts — sops "
            "exit code {exit_code}"
        ),
        "version-back": (
            "the Panel's passport is v{found}, older than the box's copy v{copy}"
        ),
        "base-mismatch": (
            "the box's registration names the Panel {panel} and agent_url "
            "{agent_url}: not one address"
        ),
        "invalid": "the passport is rejected: {problems}",
        "name-mismatch": "the passport is for server {found}, not {expected}",
        "missing": (
            "the passport lacks {fields}: add them to the passport, or run on a "
            "terminal to be asked"
        ),
        "missing-panel": "the passport lacks {fields}: fill them in the Panel",
        "no-answer": "no answer for {field}",
        "secret-placeholder": (
            "the answer for {field} is SECRET, the placeholder of a secret, not "
            "its value"
        ),
        "copy-mode": "the passport copy {path} is {mode}, not 0o600",
        "key-unreadable": "the age key {path} cannot be read as an age key",
        "box-key": "the box's key cannot be used ({cause})",
    }

    def __init__(
        self,
        fetched: Fetched,
        root: Path = Path("/"),
        *,
        secrets: Secrets,
        panel: PanelSource | None = None,
        file: Path | None = None,
        ask: Ask | None = None,
        wait_s: float = RECIPIENT_WAIT_S,
        poll_s: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        if (panel is None) == (file is None):
            raise ValueError("a passport comes from the Panel or a file")
        if (
            panel is not None
            and re.fullmatch(SERVER_NAME, panel.registration.server_name) is None
        ):
            raise ValueError("not a server name")
        self.fetched = fetched
        self.root = root
        self.secrets = secrets
        self.panel = panel
        self.file = file
        self.ask = ask if panel is None else None  # the Panel's passport: nobody
        self.wait_s = wait_s
        self.poll_s = poll_s
        self.clock = clock
        self.sleep = sleep
        self.source: Source = "file" if file is not None else "panel"
        """Where the run's passport came from: ``panel``, ``copy``, ``file``."""
        self.away: str | None = None
        """Why the run is on the copy: what the Panel said, or did not."""

    # --- places ---------------------------------------------------------------

    @property
    def _copy(self) -> Path:
        return self.root / PASSPORT_COPY

    @property
    def _key(self) -> Path:
        return self.root / AGE_KEY

    @property
    def _server(self) -> str | None:
        return None if self.panel is None else self.panel.registration.server_name

    def _panel(self) -> PanelSource:
        if self.panel is None:
            raise RuntimeError("the Panel is asked for a passport from a file")
        return self.panel

    # --- the Panel ------------------------------------------------------------

    def _ask_panel(self) -> str | _Said:
        """``GET passport``: the ``sops`` document, or what the Panel said."""
        panel = self._panel()
        registration = panel.registration
        try:
            url = agent_base(registration) + PASSPORT_PATH
        except BaseMismatch:
            raise StepFailed(
                "base-mismatch",
                {"panel": registration.panel, "agent_url": registration.agent_url},
            ) from None
        try:
            seed = load_seed(self.root / BOX_HOME, panel.owner)
        except KeyDamaged as damaged:
            raise StepFailed("box-key", {"cause": damaged.cause}) from None
        except FileNotFoundError:
            raise StepFailed("box-key", {"cause": "missing"}) from None
        moment = int(panel.now().timestamp())
        headers = signed_headers(
            seed, registration.box_id, "GET", urlsplit(url).path, b"", moment
        )
        try:
            answer = panel.requests.request("GET", url, b"", headers, PANEL_TIMEOUT_S)
        except PanelUnreachable as unreachable:
            return _Said(unreachable.cause, away=True)
        if answer.status >= 500:
            return _Said("down", away=True)
        if len(answer.body) > PASSPORT_ANSWER_MAX:
            return _Said("unread", away=True)
        if answer.status == http.client.OK:
            try:
                return PassportDelivery.model_validate_json(answer.body).passport
            except ValidationError:
                return _Said("unread", away=True)
        try:
            refusal = Refusal.model_validate_json(answer.body)
        except ValidationError:
            return _Said("unread", away=True)
        if refusal.code == "passport-none":
            return _Said("passport-none", away=False)
        return _Said(refusal.code, away=True)

    def _decrypt(self, ctx: StepContext, document: str, out: Path) -> int:
        """The Panel's ``document`` decrypted into ``out`` (0600); sops' exit
        code: 0, or ``NOT_RECIPIENT``."""
        cipher = out.with_name(out.name + ".sops")
        _empty_0600(cipher)
        _empty_0600(out)
        try:
            with cipher.open("w", encoding="utf-8") as handle:
                handle.write(document)
            result = ctx.runner.run(
                [
                    "sops",
                    "--decrypt",
                    "--input-type",
                    "yaml",
                    "--output-type",
                    "yaml",
                    "--output",
                    str(out),
                    str(cipher),
                ],
                expect=(0, NOT_RECIPIENT, *DAMAGED),
                timeout=120,
                env=self._sops_env(),
                on_line=ctx.on_line,
            )
        finally:
            cipher.unlink(missing_ok=True)
        if result.code in DAMAGED:
            raise StepFailed("damaged", {"exit_code": result.code})
        return result.code

    def _sops_env(self) -> dict[str, str]:
        """sops' whole environment: the box's key, the machine's ``HOME``."""
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": str(self.root / KEYS),
            "SOPS_AGE_KEY_FILE": str(self._key),
        }

    def _from_panel(self, ctx: StepContext, temp: Path) -> Data | _Said:
        """The passport's data from the Panel, decrypted; or what was said:
        ``not-recipient`` -- the box's key does not open the document."""
        said = self._ask_panel()
        if isinstance(said, _Said):
            return said
        if self._decrypt(ctx, said, temp) == NOT_RECIPIENT:
            if public_key(ctx, self._key) is None:  # sops' 128 for a bad key too
                raise StepFailed("key-unreadable", {"path": str(self._key)})
            return _Said("not-recipient", away=False)
        return _load(temp)

    # --- the passport ---------------------------------------------------------

    def _compose(self, data: Data, *, asking: bool) -> tuple[Data, bool]:
        """``data`` with missing fields from the copy of the same version, then
        asked; whether something is still missing (``asking`` false only)."""
        copy = _copy_data(self._copy)
        if copy is not None and copy.get("version") == data.get("version"):
            _carry(copy, data)  # what render_env asked and wrote there (DM-131)
            for path in _missing(data):
                present, value = _get(copy, path)
                if present:
                    _put(data, path, value)
        missing = _missing(data)
        if not missing:
            return data, False
        leaves: list[tuple[str, ...]] = []
        fields = [render_path(path) for path in missing]
        if self.panel is not None:  # the Panel's passport: its secrets are there
            raise StepFailed("missing-panel", {"fields": list[Json](fields)})
        for path in missing:
            found = _leaves(path)
            if found is None:
                raise StepFailed("missing", {"fields": list[Json](fields)})
            leaves += found
        if not asking:
            return data, True
        if self.ask is None:
            names = [render_path(leaf) for leaf in leaves]
            raise StepFailed("missing", {"fields": list[Json](names)})
        for leaf in leaves:
            schema = schema_at(leaf)
            answer = self.ask(render_path(leaf), schema)
            if not answer:
                raise StepFailed("no-answer", {"field": render_path(leaf)})
            if answer == PLACEHOLDER:  # DM-244: the placeholder is no value
                raise StepFailed("secret-placeholder", {"field": render_path(leaf)})
            _put(data, leaf, _answer(answer, schema))
        return data, False

    def _accept(self, passport: Passport) -> Passport:
        """``passport`` for this server, not older than the copy."""
        server = self._server
        if server is not None and passport.server.name != server:
            raise StepFailed(
                "name-mismatch", {"expected": server, "found": passport.server.name}
            )
        copy = _copy_data(self._copy)
        version = None if copy is None else copy.get("version")
        if (
            self.panel is not None
            and isinstance(version, int)
            and passport.version < version
        ):
            raise StepFailed(
                "version-back", {"found": passport.version, "copy": version}
            )
        return passport

    def _on_copy(self, said: _Said) -> bool:
        """The run goes on the copy, ``said`` named; ``False`` -- no copy."""
        if _copy_data(self._copy) is None:
            return False
        self.source = "copy"
        self.away = said.cause
        return True

    # --- the step -------------------------------------------------------------

    def check(self, ctx: StepContext) -> CheckResult:
        previous = _copy_data(self._copy)
        data: dict[str, Json] = {}
        version = None if previous is None else previous.get("version")
        if isinstance(version, int):
            data["previous"] = version
        instance = None if previous is None else previous.get("instance")
        if isinstance(instance, str):
            data["previous_instance"] = instance
        if self.file is not None:
            would = local_code("copy", {"file": str(self.file)})
        else:
            would = local_code("fetch", {"panel": self._panel().registration.panel})
        needed = CheckResult(True, would, data)
        if self.panel is not None and not self._key.exists():
            return needed  # nothing to decrypt with: act says why
        scratch = self._copy.with_name(self._copy.name + ".check")
        private_dir(self._copy.parent)
        try:
            if self.file is not None:
                source: Data | _Said = _load(self.file)
            else:
                source = self._from_panel(ctx, scratch)
            if isinstance(source, _Said):
                if self._on_copy(source):
                    return CheckResult(False, None, data)
                return needed
            composed, short = self._compose(source, asking=False)
            if not short:
                # what install would apply: the steps after this one see it in
                # doctor, where no verify fills Fetched (DM-50)
                self._take(self._accept(_write_checked(scratch, composed)))
        finally:
            scratch.unlink(missing_ok=True)
        if previous is None or short or composed != previous:
            return needed
        return CheckResult(False, None, data)

    def _take(self, passport: Passport) -> None:
        """``passport`` is the run's: its secrets in the set, it in ``Fetched``."""
        self.secrets.add(passport_secrets(passport))
        self.fetched.passport = passport

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        private_dir(self._copy.parent)
        decrypted = self._copy.with_name(self._copy.name + ".tmp")
        try:
            if self.file is not None:
                data = _load(self.file)
            else:
                waited = self._wait(ctx, decrypted)
                if waited is None:
                    return  # on the copy: nothing to write
                data = waited
            composed, _ = self._compose(data, asking=True)
            with staged_write(self._copy, _yaml(composed), 0o600) as temp:
                self._accept(_loaded(temp))
        finally:
            decrypted.unlink(missing_ok=True)

    def _wait(self, ctx: StepContext, temp: Path) -> Data | None:
        """The Panel's passport; ``None`` -- the run goes on the copy. With no
        copy, a Panel that has none for this box yet is asked again every
        ``poll_s`` until ``wait_s``; a Panel away is red at once."""
        deadline = self.clock() + self.wait_s
        shown: str | None = None
        while True:
            found = self._from_panel(ctx, temp)
            if not isinstance(found, _Said):
                self.source, self.away = "panel", None
                return found
            if self._on_copy(found):
                return None
            if found.away:
                raise StepFailed("panel-unreachable", {"cause": found.cause})
            if shown is None:
                shown = public_key(ctx, self._key)
                if shown is None:
                    raise StepFailed("key-unreadable", {"path": str(self._key)})
                ctx.on_line(
                    Stream.STDOUT,
                    "the Panel has no passport for this box's age key yet:",
                    False,
                )
                ctx.on_line(Stream.STDOUT, shown, False)
                ctx.notice(RecipientNeeded(key=shown, wait_s=self.wait_s))
            if self.clock() >= deadline:
                if found.cause == "not-recipient":
                    raise StepFailed(
                        "not-recipient", {"public_key": shown, "wait_s": self.wait_s}
                    )
                raise StepFailed("passport-none", {"wait_s": self.wait_s})
            ctx.interrupt.check()  # a signal ends the wait (DM-45)
            (self.sleep or ctx.interrupt.sleep)(self.poll_s)
            ctx.interrupt.check()

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        mode = _mode(self._copy) if self._copy.exists() else "none"
        if mode != oct(0o600):
            raise StepFailed("copy-mode", {"path": str(self._copy), "mode": mode})
        try:
            passport = load_passport(self._copy)
        except ContractError as error:
            raise StepFailed("invalid", {"problems": _problems(error)}) from None
        server = self._server
        if server is not None and passport.server.name != server:
            raise StepFailed(
                "name-mismatch", {"expected": server, "found": passport.server.name}
            )
        fact: Fact = {
            "source": self.source,
            "server": passport.server.name,
            "version": passport.version,
            "copy_mode": mode,
        }
        if self.away is not None:
            fact = {**fact, "panel": self.away}
        previous = check.data.get("previous")
        if previous is not None:
            fact = {**fact, "previous": previous}
        before = check.data.get("previous_instance")
        if passport.instance is not None:
            fact = {**fact, "instance": passport.instance}
            if previous is None or before != passport.instance:
                fact = {**fact, "instance_set": True}  # it comes to stand now
        if before is not None and before != passport.instance:
            fact = {**fact, "previous_instance": before}
        # before the fact leaves the step: from here on the run cleans them
        self._take(passport)
        return Verified(fact)


def passport_steps(
    root: Path,
    *,
    secrets: Secrets,
    panel: PanelSource | None = None,
    file: Path | None = None,
    ask: Ask | None = None,
    wait_s: float = RECIPIENT_WAIT_S,
    poll_s: float = 10.0,
) -> tuple[Fetched, list[Step]]:
    """The passport ladder: the passport, from the Panel or from a file."""
    fetched = Fetched()
    fetch = FetchPassport(
        fetched,
        root,
        secrets=secrets,
        panel=panel,
        file=file,
        ask=ask,
        wait_s=wait_s,
        poll_s=poll_s,
    )
    return fetched, [fetch]
