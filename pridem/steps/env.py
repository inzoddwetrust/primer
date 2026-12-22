"""The env steps (TZ 7.1, 7.3; contract 3 section 3, rules 13, 18).

``seams_check`` refuses a plan with a half seam, an edition the product does
not declare, languages of the instance that are not the product's (or are
missing where they are wanted, or a default out of them), data a service does
not accept or routes of a co-located service before the first ``act`` of a
stack: the plan builder puts it ahead of the
services' ladders, once ``fetch_services`` has read their ``primer.yaml`` (the
edition decides which services are installed).

``render_env`` renders a stack's environment from its schema and reads it
back, in two passes around ``build`` (DM-67). The file is the deploy's,
``env/next.env`` (``stacks.env.env_file``): the release that runs keeps
``env/.env`` as it was until ``finalize`` copies the deploy's over it with
``current`` (DM-68) -- a step red before the point of no return leaves it its
own values. Before it (``render_env``), every
source but ``derived``; a ``derived`` key holds its value on disk when it
could be one -- the running release's -- else ``<derived>``, which satisfies
compose's ``${VAR:?}`` for the build and is no value of anything. After it
(``derive_env``, on the stack's own entry), ``derive`` runs in the ``app``
image of this run, the file is written once with every key and read back with
no placeholder left -- before ``packages``, ``data_copy``, ``tests``,
``migrate`` and ``up`` start a container of the stack. Read back so, the file
is what the stack will run on, and its ``provides`` reach the plan's memory
there (``RenderEnv.provide``): from ``render_env`` of a stack with nothing to
derive, else from ``derive_env`` -- before the stack's health, so that the
product is built and tested ahead of any ``migrate`` (owner's decision of
19.11, DM-126). A stack with ``derived``
and no ``app`` in its own entry is refused by ``render_env``'s ``check``,
before the stack's first ``act``.

Every secret enters the run's ``Secrets`` -- the one growing set the sinks and
the verdict hold -- before any line that could carry it: the passport's and
the minted ones in ``check``, an answer of ``install`` once it is written, a
``derived`` value as soon as its command ends or is read from the file. A
secret never goes to an argv: ``derive`` gets the stack's other values through
an env file (0600) that ``docker run`` reads, and its output is kept by the
step -- stdout is the value, nothing of it reaches the console or the journal;
on a non-zero exit only stderr is passed on.

``derive`` runs only in ``act``: ``check`` of either pass reads files and
asks docker which image ``app`` runs on, and runs no container. It runs
``docker run --rm [--network none] --cap-drop ALL --pull never --env-file
<file> <image> <run>`` in a throwaway container of the stack's image, not
``docker compose run``: compose interpolates the whole file. A product's
container has no network (protocol 4.1); a service's has the default one,
its way out.

A missing ``asked``, ``params``, domain or ``edition`` is asked through
``ask`` (contract 1 rule 3, owner's decision of 27.10); with nobody to ask it
is red in ``check``, before ``act`` writes anything. An answer passes the
passport's model and goes to the local copy; the version does not change.
"""

import shlex
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import ClassVar, Protocol

from pydantic import SecretStr

from pridem.contract import SECRET_MIN_LENGTH
from pridem.events import Json, Secrets
from pridem.runner import CommandFailed, Stream
from pridem.stacks.env import (
    DERIVED_PLACEHOLDER,
    MINTED_FILE,
    Resolved,
    env_dir,
    env_file,
    env_keys,
    env_text,
    mint,
    minted_text,
    mode_of,
    own_entry,
    parse_env,
    placeholder,
    read_minted,
    resolve,
    safe,
    write_private,
)
from pridem.stacks.options import LITERAL, off_keys, switched_on
from pridem.stacks.passport import PLACEHOLDER, Passport
from pridem.stacks.routes import route_problems
from pridem.stacks.schema import Derived, FromHost, Minted, Product, Service
from pridem.stacks.schema import Passport as FromPassport
from pridem.stacks.seams import (
    SeamMemory,
    half_seams,
    installed,
    network_collisions,
    outside_edition,
    pairs,
    provider_order,
    routes_on_co_located,
    seams_under_option,
    slots_missing,
    unaccepted,
)
from pridem.steps.base import (
    NO_NETWORK,
    NO_PULL,
    THROWAWAY,
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.compose import (
    REFUSAL_CODES,
    ComposeStack,
    checked,
    executable,
    running_image,
)
from pridem.steps.host import public_ip
from pridem.steps.passport import (
    NO_PASSPORT,
    Ask,
    Fetched,
    copy_data,
    passport_secrets,
    rewrite_copy,
    schema_at,
)

ALL_MODES: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
NO_IMAGE = "{key} is derived, and no image of the stack is given"
SEAM_EARLY = "{names} of {from} are asked before its environment is read back"
"""The text of ``seam-before-health``: the code keeps its name, a seam is
ready with the provider's environment now, not its health (DM-126)."""
OPTION_CODES: dict[str, str] = {
    "option-value": f"{{key}} is of an option that is off: its value is {LITERAL!r}",
    "option-literal": f"{{key}} is {LITERAL!r}, and its option is on or it has none",
}
READ_BACK_CODES: dict[str, str] = {
    "env-mode": "{path} is {mode}, not 0o600; it is left as it is",
    "env-unsafe": "the value of {key} has a quote or a line break",
    "env-unreadable": "line {line} of the env file is not KEY='value'",
    "env-keys": "the env file lacks {missing} and has {extra} beyond the schema",
    "asked-file-missing": "the passport lacks {key}, a secret file: put its value "
    "in the passport as a block (|), the console asks no file",
    "placeholder": "the env file holds placeholders for {keys}",
}
DERIVE_ENV = "derive.env"
LANGUAGE_KEYS = frozenset({"languages", "default_language"})
"""The keys of the source ``passport`` that are the instance's languages."""


def _mode_held(ctx: StepContext, path: Path, code: str) -> None:
    """A file of the stack's environment is 0600 -- the check ``file_modes``
    (FIX2 DM-309); never re-moded."""
    mode = mode_of(path)
    if mode != oct(0o600):
        refuse(ctx, "file_modes", code, {"path": str(path), "mode": mode})


def _passport(fetched: Fetched) -> Passport:
    if fetched.passport is None:
        raise StepFailed("no-passport")
    return fetched.passport


class SeamsCheck(Step):
    """Every seam of the box has both ends, inside the edition; the edition is
    one of the product's; the data the product gives a service is a kind the
    service accepts; a co-located service has no routes. A package slot of
    ``apply: runtime`` that mounts into a dependency the box installs without
    its package in the passport, and not ``optional``, is a warning of
    ``verify`` (DM-269, DM-291: never a refusal). A co-located service
    the edition leaves out and the box still has (``/opt/<s>/current``) is not
    removed: the fact names it (``left``)."""

    name = "seams_check"
    title = "Check the seams"
    idle = "order"
    order = 1
    modes = ALL_MODES
    codes: ClassVar[dict[str, str]] = {
        **NO_PASSPORT,
        "half-seam": "half seams: {seams}",
        "seam-outside-edition": "seams from services outside the edition: {seams}",
        "edition-unknown": "edition {edition} is not in editions",
        "routes-on-co-located": "co-located services declare routes: {services}",
        "domain-off": "the passport carries the domain {domain}, which is the "
        "option {option}'s, and the option is off",
        "route-dependency-off": "the route {route} goes into {dependency}, which "
        "the box does not install",
        "data-not-accepted": "data the services do not accept: {data}",
        "package-missing": "{slot}: the passport gives no package for "
        "{dependency}, which the box installs",
        "languages-missing": "the passport lacks {fields}",
        "language-outside-product": "{languages} are not languages of the product",
        "default-language-outside": "the default {language} is not one of {languages}",
        "option-outside-product": "{options} are not options of the product",
        "option-required-off": "the product needs {options}, the passport has them off",
        "seam-option": "seams of a variable under an option the product takes "
        "without it: {seams}",
        "point-network": "two pairs of points would share the network {networks}",
    }

    def __init__(
        self,
        product: Product,
        services: Mapping[str, Service],
        fetched: Fetched,
        root: Path = Path("/"),
    ) -> None:
        self.product = product
        self.services = dict(services)
        self.fetched = fetched
        self.root = root

    def check(self, ctx: StepContext) -> CheckResult:
        edition = _passport(self.fetched).edition
        if (
            self.product.editions
            and edition is not None
            and edition not in self.product.editions
        ):
            raise StepFailed("edition-unknown", {"edition": edition})
        self._languages(_passport(self.fetched), edition)
        on = self._options(_passport(self.fetched))
        half = half_seams(self.product, self.services, edition, on=on)
        if half:
            raise StepFailed("half-seam", {"seams": list[Json](half)})
        under = seams_under_option(self.product, self.services, edition, on=on)
        if under:
            raise StepFailed("seam-option", {"seams": list[Json](under)})
        shared = network_collisions(pairs(self.product, self.services, edition, on=on))
        if shared:  # 8 hex of a hash: two pairs, one network (DM-62)
            raise StepFailed("point-network", {"networks": list[Json](shared)})
        outside = outside_edition(self.product, edition, on=on)
        if outside:
            raise StepFailed("seam-outside-edition", {"seams": list[Json](outside)})
        routed = routes_on_co_located(self.product, self.services, edition, on=on)
        if routed:
            raise StepFailed("routes-on-co-located", {"services": list[Json](routed)})
        # the routes into dependencies and the domains of options (DM-264)
        for code, params in route_problems(
            self.product,
            _passport(self.fetched),
            installed(self.product, edition, on=on),
        ):
            raise StepFailed(code, params)
        refused = unaccepted(self.product, self.services, edition, on=on)
        if refused:
            raise StepFailed("data-not-accepted", {"data": list[Json](refused)})
        return CheckResult(False)

    def _options(self, passport: Passport) -> frozenset[str]:
        """The options of the instance (contract 3 rules 36-37): each one of
        the product's, each one the product needs on; the options on."""
        given = passport.options or []
        outside = [option for option in given if option not in self.product.options]
        if outside:
            raise StepFailed("option-outside-product", {"options": list[Json](outside)})
        missing = [o for o in self.product.options_required if o not in given]
        if missing:
            raise StepFailed("option-required-off", {"options": list[Json](missing)})
        return switched_on(passport)

    def _languages(self, passport: Passport, edition: str | None) -> None:
        """The instance's languages (protocol 5.2.2): wanted when the product
        declares ``languages`` or a stack of the box takes them from the
        passport, or the passport names some; a subset of the product's, the
        default one of them."""
        stacks: list[Product | Service] = [
            self.product,
            *(
                self.services[n]
                for n in installed(self.product, edition, on=switched_on(passport))
            ),
        ]
        taken = any(
            isinstance(var, FromPassport) and var.key in LANGUAGE_KEYS
            for stack in stacks
            for var in stack.env.values()
        )
        given = passport.languages is not None or passport.default_language is not None
        if not (self.product.languages is not None or taken or given):
            return
        languages, default = passport.languages, passport.default_language
        if languages is None or default is None:
            missing = [
                name
                for name, value in (
                    ("languages", languages),
                    ("default_language", default),
                )
                if value is None
            ]
            raise StepFailed("languages-missing", {"fields": list[Json](missing)})
        own = self.product.languages or []
        outside = [code for code in languages if code not in own]
        if outside:
            raise StepFailed(
                "language-outside-product", {"languages": list[Json](outside)}
            )
        if default not in languages:
            raise StepFailed(
                "default-language-outside",
                {"language": default, "languages": list[Json](languages)},
            )

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise RuntimeError("seams_check never acts")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        passport = _passport(self.fetched)
        edition, on = passport.edition, switched_on(passport)
        order = provider_order(self.product, edition, on=on)
        here = set(installed(self.product, edition, on=on))
        left = [
            name
            for name in self.product.dependencies
            if name not in here and (self.root / "opt" / name / "current").is_symlink()
        ]
        # a slot of apply: runtime into a dependency the box installs, with no
        # package: the dependency comes up without its section -- a warning,
        # never a refusal (DM-291; DM-269 refused it before anything acted)
        missing = slots_missing(self.product, passport, edition, on=on)
        warnings = [
            local_code("package-missing", {"slot": slot, "dependency": dependency})
            for slot, dependency in missing
        ]
        fact: dict[str, Json] = {"order": list[Json](order), "left": list[Json](left)}
        return Verified(fact, warnings=tuple(warnings))


def _put(data: dict[str, object], path: Sequence[str], value: object) -> None:
    node = data
    for segment in path[:-1]:
        child = node.setdefault(segment, {})
        if not isinstance(child, dict):
            raise StepFailed("invalid", {"problems": [f"{'.'.join(path)} [type]"]})
        node = child
    node[path[-1]] = value


class RenderEnv(Step):
    """``/opt/<n>/env/next.env`` of one stack -- the deploy's environment --
    rendered and read back: every source
    but ``derived``, whose keys hold the value on disk or ``<derived>`` until
    ``derive_env`` (below) puts the value of this run's image there."""

    name = "render_env"
    title = "Write the environment"
    order = 2
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"file_modes", "env_file"})
    codes: ClassVar[dict[str, str]] = {
        **NO_PASSPORT,
        **READ_BACK_CODES,
        "render": "render the env of {entry}",
        "missing": (
            "the passport lacks {fields}: add them to the passport, or run on a "
            "terminal to be asked"
        ),
        "no-answer": "no answer for {field}",
        "secret-placeholder": (
            "the answer for {field} is SECRET, the placeholder of a secret, not "
            "its value"
        ),
        "invalid": "the answer is rejected: {problems}",
        "minted-mode": "{path} is {mode}, not 0o600; it is left as it is",
        "minted-length": (
            "{key} was minted with {found} characters, the schema says {length}: "
            "a secret is minted once (reinstall --new-secrets mints anew)"
        ),
        "minted-damaged": "{path} is not a minted file of this machine",
        "edition-unknown": "{key}: edition {edition} is not in editions",
        "passport-key": "{key}: the passport has no source {passport_key}",
        "address-no-app": "{stack} has no app of its own to give an address of",
        "seam-before-health": SEAM_EARLY,
        "derive-no-image": NO_IMAGE,
        "host-ip-unknown": (
            "{key} is the server's public IP, and it is not known: the echo "
            "services gave none, or two different ones"
        ),
        **OPTION_CODES,
    }

    def __init__(
        self,
        stack: Product | Service,
        *,
        product: Product,
        fetched: Fetched,
        secrets: Secrets,
        memory: SeamMemory,
        root: Path = Path("/"),
        ask: Ask | None = None,
    ) -> None:
        self.stack = stack
        self.product = product
        self.fetched = fetched
        self.secrets = secrets
        self.memory = memory
        self.root = root
        self.ask = ask
        self.rendered: dict[str, str] = {}
        self._server_ip: tuple[str | None] | None = None
        """The server's public IPv4, asked once by the step (DM-348)."""
        self.changed = True
        """Whether ``check`` found the file behind the schema, the passport,
        the minted values or the seams -- the inputs of ``derive``."""

    # --- places -----------------------------------------------------------------

    @property
    def _dir(self) -> Path:
        return env_dir(self.root, self.stack.name)

    @property
    def _env(self) -> Path:
        """The deploy's file: the running release's is not written here."""
        return env_file(self.root, self.stack.name, staged=True)

    @property
    def _minted(self) -> Path:
        return self._dir / MINTED_FILE

    def _switched(self) -> list[str]:
        """The keys of an option that is off: the literal, nothing minted,
        derived or asked for them (contract 3 rules 38-39). Keys of the env
        file only: a secret file under an option that is off has no file, no
        bind and no value -- no literal either, and never a line of the env
        file to hold one (DM-145; DM-181: ``read_back`` looked its value up)."""
        written = set(env_keys(self.stack))
        on = switched_on(_passport(self.fetched))
        return [key for key in off_keys(self.stack, on) if key in written]

    def _minted_keys(self) -> list[str]:
        off = set(self._switched())
        return [
            k
            for k, v in self.stack.env.items()
            if isinstance(v, Minted) and k not in off
        ]

    def _length(self, key: str) -> int | None:
        var = self.stack.env[key]
        return var.length if isinstance(var, Minted) else None

    def _lengths_held(self, minted: Mapping[str, str]) -> None:
        """A key minted before its ``length`` was declared, or with another:
        red, never minted again -- a secret is minted once (TZ 7.3, DM-22)."""
        for key in self._minted_keys():
            length = self._length(key)
            if key in minted and length is not None and len(minted[key]) != length:
                found = len(minted[key])
                raise StepFailed(
                    "minted-length", {"key": key, "length": length, "found": found}
                )

    def _derivable(self) -> list[str]:
        off = set(self._switched())
        return [
            k
            for k, v in self.stack.env.items()
            if isinstance(v, Derived) and k not in off
        ]

    # --- sources ----------------------------------------------------------------

    def _known(self, ctx: StepContext) -> tuple[dict[str, str], Resolved]:
        """Minted values on disk and every source but ``derived``; secrets
        among them enter the run's set here, before anything is printed."""
        passport = _passport(self.fetched)
        self.secrets.add(passport_secrets(passport))
        if self._minted.exists():
            _mode_held(ctx, self._minted, "minted-mode")
        minted = read_minted(self._minted, checked=False)
        self.secrets.add(SecretStr(value) for value in minted.values())
        self._lengths_held(minted)
        unminted = {key: "" for key in self._minted_keys() if key not in minted}
        return minted, resolve(
            self.stack,
            self.product,
            passport,
            {**minted, **unminted},
            self.memory,
            server_ip=self._ip(ctx, passport),
        )

    def _ip(self, ctx: StepContext, passport: Passport) -> str | None:
        """The server's public IPv4 when a key on takes it (``source: host``,
        DM-348) -- the echo services asked once; no such key -- none asked."""
        off = set(off_keys(self.stack, switched_on(passport)))
        if not any(
            isinstance(var, FromHost) and key not in off
            for key, var in self.stack.env.items()
        ):
            return None
        if self._server_ip is None:
            self._server_ip = (public_ip(ctx),)
        return self._server_ip[0]

    def _on_disk(self) -> dict[str, str] | None:
        """The values of the deploy's file as they are; ``None`` when there is
        no file or it is not of the machine's form."""
        if not self._env.exists():
            return None
        try:
            return parse_env(self._env.read_text(encoding="utf-8"))
        except StepFailed:  # a file of another form is rendered again
            return None

    def _held(self, on_disk: Mapping[str, str] | None) -> dict[str, str]:
        """What a ``derived`` key holds before ``derive_env``: its value on disk
        when it could be one -- the last deploy's -- else the placeholder.
        Held values are secrets."""
        held: dict[str, str] = {}
        for key in self._derivable():
            value = (on_disk or {}).get(key, "")
            secret = self._secret(key)
            held[key] = value if usable(value, secret) else DERIVED_PLACEHOLDER
            if secret and usable(value):
                self.secrets.add([SecretStr(value)])
        return held

    def _secret(self, key: str) -> bool:
        """The ``derived`` key's value is a secret (DM-91: ``secret: false``
        says it is not)."""
        var = self.stack.env.get(key)
        return not isinstance(var, Derived) or var.secret

    def _app_for_derive(self) -> None:
        """A stack with ``derived`` has an ``app`` in its own entry: ``derive``
        runs in that image. Refused here, before the stack's first ``act``."""
        derivable = self._derivable()
        if derivable and self.stack.stacks[own_entry(self.stack)].app is None:
            raise StepFailed("derive-no-image", {"key": derivable[0]})

    # --- the step ---------------------------------------------------------------

    def check(self, ctx: StepContext) -> CheckResult:
        result = self._check(ctx)
        self.changed = result.needed
        return result

    def _check(self, ctx: StepContext) -> CheckResult:
        needed = CheckResult(True, local_code("render", {"entry": self.stack.name}))
        self._app_for_derive()
        if self._env.exists():
            _mode_held(ctx, self._env, "env-mode")
        minted, resolved = self._known(ctx)
        if resolved.missing_files:  # never asked: a file goes in the passport
            raise StepFailed("asked-file-missing", {"key": resolved.missing_files[0]})
        if resolved.missing:
            if self.ask is None:
                raise StepFailed("missing", {"fields": list[Json](resolved.missing)})
            return needed
        if any(key not in minted for key in self._minted_keys()):
            return needed
        on_disk = self._on_disk()
        if on_disk is None:
            return needed
        # ``check`` reads and runs nothing; ``derived`` keys are compared as
        # ``act`` writes them -- the value on disk or the placeholder
        present = self._env.read_text(encoding="utf-8")
        if env_text({**resolved.values, **self._held(on_disk)}) != present:
            return needed
        if not self._derivable():  # doctor runs check alone (DM-59 FIX)
            self.read_back(ctx, waiting=())
            self.provide()
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        minted, resolved = self._known(ctx)
        new = {
            key: mint(self._length(key))
            for key in self._minted_keys()
            if key not in minted
        }
        if resolved.missing:
            self._answer(resolved.missing)
        if resolved.switched_off and self.ask is not None:
            self._switch_off(resolved.switched_off)
        if new:
            self.secrets.add(SecretStr(value) for value in new.values())
            write_private(self._minted, minted_text({**minted, **new}))
        minted, resolved = self._known(ctx)
        if resolved.missing:
            raise StepFailed("missing", {"fields": list[Json](resolved.missing)})
        held = self._held(self._on_disk())
        write_private(self._env, env_text({**resolved.values, **held}))

    def _switch_off(self, fields: list[str]) -> None:
        """``install`` writes the literal for each field of an option that is
        off, asking nothing (contract 1, additions 1.13)."""
        data = copy_data(self.root)
        for field in fields:
            _put(data, tuple(field.split(".")), LITERAL)
        passport = rewrite_copy(self.root, data)
        self.secrets.add(passport_secrets(passport))
        self.fetched.passport = passport

    def _answer(self, fields: list[str]) -> None:
        """Ask each missing field; the answers go to the local copy at once."""
        if self.ask is None:
            raise StepFailed("missing", {"fields": list[Json](fields)})
        data = copy_data(self.root)
        for field in fields:
            path = tuple(field.split("."))
            answer = self.ask(field, schema_at(path))
            if not answer:
                raise StepFailed("no-answer", {"field": field})
            if answer == PLACEHOLDER:  # DM-244: the placeholder is no value
                raise StepFailed("secret-placeholder", {"field": field})
            _put(data, path, answer)
        passport = rewrite_copy(self.root, data)  # the model checks every answer
        self.secrets.add(passport_secrets(passport))
        self.fetched.passport = passport

    def read_back(self, ctx: StepContext, *, waiting: Sequence[str]) -> Verified:
        """The deploy's file read back: 0600, exactly the schema's keys, no
        placeholder but ``<derived>`` on the keys of ``waiting``; the values become
        ``rendered``."""
        if not self._env.exists():  # nothing written: nothing to go on
            raise StepFailed(
                "env-keys", {"missing": list[Json](env_keys(self.stack)), "extra": []}
            )
        _mode_held(ctx, self._env, "env-mode")
        if self._minted.exists():
            _mode_held(ctx, self._minted, "minted-mode")
        values = parse_env(self._env.read_text(encoding="utf-8"))
        keys = env_keys(self.stack)  # a secret file is never there (DM-145)
        missing = [key for key in keys if key not in values]
        extra = [key for key in values if key not in keys]
        if missing or extra:
            params: dict[str, Json] = {
                "missing": list[Json](missing),
                "extra": list[Json](extra),
            }
            refuse(ctx, "env_file", "env-keys", params)
        switched = set(self._switched())
        astray = [key for key in switched if values.get(key) != LITERAL]
        if astray:
            refuse(ctx, "env_file", "option-value", {"key": astray[0]})
        held = [
            key
            for key, value in values.items()
            if placeholder(value)
            and not (key in waiting and value == DERIVED_PLACEHOLDER)
            and not (key in switched and value == LITERAL)
        ]
        if held:
            refuse(ctx, "env_file", "placeholder", {"keys": list[Json](held)})
        self.rendered = values
        return Verified(
            {
                "path": str(self._env),
                "keys": len(values),
                "mode": mode_of(self._env),
                "dir_mode": mode_of(self._dir),
            }
        )

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        waiting = self._derivable()
        verified = self.read_back(ctx, waiting=waiting)
        if not waiting:  # nothing left to derive: the file is whole
            self.provide()
        return verified

    def provided(self) -> dict[str, str]:
        """The stack's ``provides`` as read back, for ``SeamMemory.healthy``."""
        names = self.stack.provides if isinstance(self.stack, Service) else []
        return {name: self.rendered.get(name, "") for name in names}

    def provide(self) -> None:
        """The stack's ``provides`` to the plan's memory, as just read back
        with no placeholder left (contract 3 rule 21 as decided on 19.11,
        DM-126). Called where the file is whole: by this step for a stack
        with nothing to derive, by ``derive_env`` otherwise -- in ``verify``,
        and in a ``check`` that found nothing to do, which is all ``doctor``
        runs (DM-59 FIX)."""
        self.memory.healthy(self.stack.name, self.provided())


class AppImage(Protocol):
    """What ``derive_env`` takes from ``build`` of the stack's own entry."""

    @property
    def compose(self) -> ComposeStack: ...

    @property
    def app_image(self) -> str | None:
        """The ``app`` image of this commit, once ``build`` found exactly one
        -- in its ``check`` with nothing to build, or in its ``verify``."""
        ...

    @property
    def app_built(self) -> bool | None:
        """Whether the entry builds ``app``; ``None`` before ``build`` read
        its ``config``."""
        ...


class DeriveEnv(Step):
    """The ``derived`` values of one stack, computed in this run's image and
    written to the deploy's ``next.env``, which is read back with no
    placeholder left.

    ``check`` needs ``act`` when a ``derived`` value on disk could not be one
    (none, ``<derived>``, short), when ``render_env`` found the other values
    behind -- they are ``derive``'s input -- or when ``app`` runs on another
    image than ``build`` gives (a new commit, or a run that stopped after
    deriving and before ``up``). It reads that file and asks docker which image
    ``app`` runs on; it runs no container.
    """

    name = "derive_env"
    title = "Derive keys"
    order = 8  # after build (7), before packages, data_copy (9) and the rest
    modes = ALL_MODES
    checks: ClassVar[frozenset[str]] = frozenset({"file_modes", "env_file"})
    codes: ClassVar[dict[str, str]] = {
        **NO_PASSPORT,
        **READ_BACK_CODES,
        "derive": "derive {keys} of {entry}",
        "missing": (
            "the passport lacks {fields}: add them to the passport, or run on a "
            "terminal to be asked"
        ),
        "address-no-app": "{stack} has no app of its own to give an address of",
        "seam-before-health": SEAM_EARLY,
        "derive-no-image": NO_IMAGE,
        "derive-failed": "deriving {key} failed — exit code {exit_code}",
        "derive-empty": "deriving {key} printed {lines} lines, not one value",
        "derive-short": "the derived {key} is shorter than 16 characters",
        **REFUSAL_CODES,
        **OPTION_CODES,
    }

    def __init__(self, render: RenderEnv, build: AppImage) -> None:
        self.render = render
        self.build = build
        self._image: str | None = None

    def _image_of_build(self) -> str:
        image = self.build.app_image
        if image is None or self.build.app_built is False:
            raise StepFailed("derive-no-image", {"key": self.render._derivable()[0]})
        return image

    def check(self, ctx: StepContext) -> CheckResult:
        render = self.render
        keys = render._derivable()
        params: dict[str, Json] = {"keys": list[Json](keys), "entry": render.stack.name}
        needed = CheckResult(True, local_code("derive", params))
        if not keys:  # every derived key is of an option off: nothing to derive
            return CheckResult(False)
        if self.build.app_built is False:
            raise StepFailed("derive-no-image", {"key": keys[0]})
        on_disk = render._on_disk() or {}
        values = {key: on_disk.get(key, "") for key in keys}
        if not all(usable(v, render._secret(k)) for k, v in values.items()):
            return needed
        render.secrets.add(SecretStr(v) for k, v in values.items() if render._secret(k))
        if render.changed:
            return needed
        image = self.build.app_image
        app = self.build.compose.app_service
        if image is None or app is None:
            return needed  # doctor before a build: the image is not known yet
        if running_image(ctx, self.build.compose, app) != image:
            return needed
        self._image = image
        render.read_back(ctx, waiting=())
        render.provide()  # doctor runs check alone (DM-59 FIX)
        return CheckResult(False)

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        render = self.render
        image = self._image_of_build()
        _, resolved = render._known(ctx)
        if resolved.missing:
            raise StepFailed("missing", {"fields": list[Json](resolved.missing)})
        values = dict(resolved.values)
        known = {k: v for k, v in values.items() if k not in resolved.derived}
        for key in resolved.derived:
            values[key] = self._derive(ctx, known, key, image)
        write_private(render._env, env_text(values))  # one write, every key
        self._image = image

    def _derive(
        self, ctx: StepContext, known: Mapping[str, str], key: str, image: str
    ) -> str:
        """The value printed by ``run`` of ``key`` in the stack's container."""
        render = self.render
        var = render.stack.env[key]
        if not isinstance(var, Derived):
            raise TypeError(f"{key} is not derived")
        command = shlex.split(var.run)
        env_file = render._dir / DERIVE_ENV
        lines: list[tuple[Stream, str, bool]] = []

        def keep(stream: Stream, line: str, cut: bool) -> None:
            lines.append((stream, line, cut))

        # a product has no way out (protocol 4.1): its derive gets no network;
        # a service's derive keeps the default one (comms asks Telegram)
        network = NO_NETWORK if isinstance(render.stack, Product) else ()
        try:
            # the docker form of an env file: KEY=value, taken as it is
            write_private(env_file, "".join(f"{k}={v}\n" for k, v in known.items()))
            ctx.runner.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    *network,
                    *THROWAWAY,
                    *NO_PULL,
                    "--label",
                    f"pridem.stack={render.stack.name}",
                    "--env-file",
                    str(env_file),
                    "--",  # the image is an operand, never an option (DM-93)
                    image,
                    *command,
                ],
                timeout=ctx.limits.derive,
                on_line=keep,
            )
        except CommandFailed as error:
            for stream, line, cut in lines:
                if stream is Stream.STDERR:  # stdout may hold part of a value
                    ctx.on_line(stream, line, cut)
            raise StepFailed(
                "derive-failed", {"key": key, "exit_code": error.code}
            ) from None
        finally:
            env_file.unlink(missing_ok=True)
        out = [
            line.strip() for s, line, _ in lines if s is Stream.STDOUT and line.strip()
        ]
        if len(out) != 1:
            raise StepFailed("derive-empty", {"key": key, "lines": len(out)})
        value = out[0]
        if var.secret:
            if len(value) < SECRET_MIN_LENGTH:
                raise StepFailed("derive-short", {"key": key})
            render.secrets.add([SecretStr(value)])
        for stream, line, cut in lines:
            # stderr, cleaned of the value from here on; stdout too when the
            # value is no secret (DM-91): the journal holds it as it is
            if stream is Stream.STDERR or not var.secret:
                ctx.on_line(stream, line, cut)
        safe(key, value)
        return value

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        verified = self.render.read_back(ctx, waiting=())
        self._executable(ctx)  # before the seams go anywhere
        self.render.provide()  # the file is whole: the seams are ready
        fact: dict[str, Json] = {
            **verified.fact,
            "derived": list[Json](self.render._derivable()),
        }
        if self._image is not None:
            fact["image"] = self._image
        return Verified(fact)

    def _executable(self, ctx: StepContext) -> None:
        """The compose of every entry of the stack, checked on what compose
        would execute with the values just derived (DM-182, S3): ``build``
        checked it with ``<derived>`` in their place, and a value stands in
        a volume, a port or a flag of compose as well as anywhere. Every
        entry: the stack's env file is theirs too."""
        built = self.build.compose
        for entry in sorted(built.stack.stacks):
            compose = replace(built, entry=entry)
            refused = checked(compose, executable(ctx, compose))
            if refused is not None:
                raise StepFailed(*refused)


def usable(value: str, secret: bool = True) -> bool:
    """A value ``derive`` could have printed: no placeholder, not empty, and
    -- a secret -- not short. A value that is no secret has no limit of its
    length (DM-91): one of ten digits is the last deploy's own."""
    if placeholder(value) or not value.strip():
        return False
    return not secret or len(value) >= SECRET_MIN_LENGTH
