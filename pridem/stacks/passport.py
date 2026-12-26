"""Contract 1: the passport of a box -- model, rules checked on one passport, schema.

A passport is checked in two layers, as ``primer.yaml`` is. Field layer: the
models, strict and closed, plus the names rule 1 forbids (``minted``, the
composition, derived values), reported with their rule wherever the passport
would hold them, rule 9 (a package is pinned to an exact version), rule 12
(every value of ``asked`` and ``policies.tls`` is not ``SECRET``, the
placeholder, DM-244, and is at least 16 characters), rule 14 (``params`` is
plain strings by stack) and rule 15 (domains are lowercase). Rule
layer, only when the field layer is clean: rule 4 (``product.ref`` by role),
rule 5 (``policies.tls`` exactly when ``ssl: provided``), rule 10
(``server.expires_at`` exactly on ``preview``); each collects every violation.

Rules that need other files are not here: rule 2 and the ``editions`` part of
rule 11 are composition checks, rule 3 is ``install``, rules 6 and 7 are steps.
So are the languages (protocol 5.2.2): ``languages`` -- the instance's subset
of the product's, in the order its stacks get them -- and ``default_language``
are codes of the field layer here (``pridem.contract.Languages``); that the
list is the product's and the default one of it is ``seams_check``'s.

Values of ``asked`` and ``tls`` are secrets: they are ``SecretStr`` in the
model, no message quotes them, and ``ContractError`` is raised outside
``except`` so no traceback prints pydantic's error with its input.

``template_problems`` checks a passport as the Panel gets it (DM-244): every
rule but the values of ``asked`` -- the Panel asks each of its keys -- and
gives their paths.

``python -m pridem.stacks.passport --export`` writes the JSON Schema of the
passport to ``contract/schema/``, and beside it the schema of
``policies.checks`` with every check the machine knows (FIX2 DM-309).
"""

import argparse
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    Field,
    SecretStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from pydantic_core import PydanticCustomError

from pridem.contract import (
    SCHEMA_DIR,
    SECRET_MIN_LENGTH,
    SERVER_NAME,
    ContractSchema,
    Language,
    Languages,
    SchemaVersion,
    Strict,
    schema_text,
)
from pridem.stacks.loader import (
    ContractError,
    Problem,
    field_problems,
    load_yaml_mapping,
    render_path,
)
from pridem.stacks.schema import (
    Name,
    RepoPath,
)

RULES = {
    "R1.minted": (
        1,
        "minted secrets belong to their stack (env/minted.yaml), never to the passport",
    ),
    "R1.composition": (
        1,
        "the composition and exact versions of services live in primer.lock "
        "(a test server alone holds a service's version: services.<stack>.version, "
        "rule 20)",
    ),
    "R1.derived": (1, "derived values (the box IP, values from asked) are never kept"),
    "R4.ref-name": (
        4,
        "on role test product.ref is a branch, a tag or a commit -- a name git takes",
    ),
    "R4.ref-tag": (4, "on roles prod and preview product.ref is a release tag vX.Y.Z"),
    "R5.tls": (5, "policies.tls is present exactly when policies.ssl is provided"),
    "R9.package-version": (9, "a package is pinned to an exact version X.Y.Z"),
    "R9.package-branch": (
        9,
        "a package follows a branch only on roles test and preview: on prod it is "
        "pinned to a tag",
    ),
    "R9.package-commit": (
        9,
        "a package stands on a commit only on roles test and preview: on prod it "
        "is pinned to a tag",
    ),
    "R10.expires": (
        10,
        "server.expires_at is required on role preview and forbidden on other roles",
    ),
    "R15.domain-lowercase": (
        15,
        "a domain is written in lowercase: some clients compare hosts by case",
    ),
    "R17.option-name": (17, "an option of the instance is named ^[a-z][a-z0-9_]*$"),
    "R18.repo-name": (
        18,
        "the name of a repository is ^[a-z0-9][a-z0-9_-]{0,62}$: it names /opt/<stack>",
    ),
    "R17.option-duplicate": (17, "an option of the instance is named once"),
    "R19.instance-role": (
        19,
        "instance names the instance a test server stands as: on role test alone",
    ),
    "R20.service-version": (
        20,
        "a service's version is X.Y.Z, the version of its tag vX.Y.Z",
    ),
    "R20.service-version-role": (
        20,
        "a service's version in the passport is a test server's: on prod and "
        "preview the product's release sets it",
    ),
    "R12.secret-length": (
        12,
        f"a secret of the passport (asked, policies.tls) is at least "
        f"{SECRET_MIN_LENGTH} characters",
    ),
    "R12.secret-placeholder": (
        12,
        "a secret of the passport is SECRET, the placeholder: the Panel asks its "
        "value when the passport is dropped in, never the file",
    ),
}

PLACEHOLDER = "SECRET"
"""The placeholder of a secret in a passport (DM-244): the value of no secret.
The Panel asks every key of ``asked`` and takes no value of it from the file;
the machine refuses a passport that still carries it (``R12.secret-
placeholder``), before the rule of length -- the placeholder never reaches a
box as a value."""


LOADER_TEXTS: dict[str, str] = {
    "Y.size": "the file is too big",
    "Y.syntax": "the file is not YAML in UTF-8",
    "Y.empty": "the file is empty",
    "Y.root": "the top level is not a mapping",
    "Y.missing": "the file is not found",
    "Y.alias": "YAML anchors and aliases are not taken (passport rule 13)",
    "Y.depth": "collections nest deeper than 32 (passport rule 13)",
    "Y.merge": "YAML merge keys are not taken (passport rule 13)",
    "Y.duplicate": "a key is written twice",
    "missing": "the field is required",
    "extra_forbidden": "the field is not a field of the passport",
    "null_forbidden": "a value is given, never null",
    "string_type": "the value is a string",
    "string_pattern_mismatch": "the value is not of its form",
    "string_too_short": "the value is too short",
    "int_type": "the value is a whole number",
    "int_parsing": "the value is a whole number",
    "bool_type": "the value is true or false",
    "float_type": "the value is a number",
    "dict_type": "the value is a mapping",
    "list_type": "the value is a list",
    "literal_error": "the value is not one of those taken",
    "greater_than_equal": "the value is too small",
    "datetime_type": "the value is a date and time",
    "value_error": "the value is refused",
}
"""The loader's own codes and the schema's (pydantic's types) for a passport,
in words: what ``Problem.code`` names besides the rules of ``RULES``."""


def passport_catalog() -> dict[str, str]:
    """The words of every code a passport is refused by (DM-241: the Panel
    checks a dropped passport by the machine's rules and says why in words):
    ``passport/<code>`` with the parameter ``path`` -- where in the file;
    a rule is said with its number."""
    found = {
        f"passport/{code}": "{path}: passport rule "
        + f"{number}: "
        + text.replace("{", "{{").replace("}", "}}")
        for code, (number, text) in RULES.items()
    }
    found.update(
        {f"passport/{code}": "{path}: " + text for code, text in LOADER_TEXTS.items()}
    )
    return found


def rule_message(code: str, detail: str) -> str:
    """The message of a passport-rule problem: rule number, rule text, detail."""
    number, text = RULES[code]
    return f"passport rule {number}: {text}: {detail}"


def problem_at(path: Sequence[int | str], code: str, detail: str) -> Problem:
    return Problem(render_path(path), code, rule_message(code, detail))


_HOST_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_EXACT_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_COMMIT = re.compile(r"[0-9a-f]{7,40}")
_REF_FORBIDDEN = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]")


def _is_host_name(value: str) -> bool:
    labels = value.split(".")
    return (
        len(value) <= 253
        and len(labels) >= 2
        and all(_HOST_LABEL.fullmatch(label) for label in labels)
    )


def _host_name(value: str) -> str:
    """Rule 15 first: a host that is only wrong by case says so with its rule."""
    if not _is_host_name(value):
        if _is_host_name(value.lower()):
            raise PydanticCustomError(
                "R15.domain-lowercase",
                "{message}",
                {"message": rule_message("R15.domain-lowercase", f"{value!r}")},
            )
        raise ValueError(f"not a host name (no scheme, path or port): {value!r}")
    return value


def _not_empty_secret(value: SecretStr) -> SecretStr:
    if not value.get_secret_value():
        raise ValueError("an asked value is empty; omit the key and install asks it")
    return value


_OPTION = re.compile(r"[a-z][a-z0-9_]*")
_REPO_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")


def repo_name(repo: str) -> str:
    """``git@github.com:partner-x/velo-look.git`` -> ``velo-look``."""
    last = repo.rstrip("/").replace(":", "/").rsplit("/", 1)[-1]
    return last.removesuffix(".git")


def _repo_address(value: str) -> str:
    """Rule 18 (DM-78): the repository's name is the stack's name on the box
    -- ``/opt/<name>`` is made from it before any ``primer.yaml`` is read."""
    if not value or not _REPO_NAME.fullmatch(repo_name(value)):
        raise PydanticCustomError(
            "R18.repo-name",
            "{message}",
            {"message": rule_message("R18.repo-name", "not a name of a stack")},
        )
    return value


RepoAddress = Annotated[str, Field(min_length=1), AfterValidator(_repo_address)]


def _options(value: list[str]) -> list[str]:
    """The options on (contract 1, additions 1.13): named by the form, once."""
    for index, name in enumerate(value):
        code = None
        if not _OPTION.fullmatch(name):
            code = "R17.option-name"
        elif name in value[:index]:
            code = "R17.option-duplicate"
        if code is not None:
            raise PydanticCustomError(
                code, "{message}", {"message": rule_message(code, repr(name))}
            )
    return value


def _not_placeholder(value: SecretStr) -> SecretStr:
    """DM-244: ``SECRET`` is the placeholder of a secret, never its value; the
    message names the rule, never the value."""
    if value.get_secret_value() == PLACEHOLDER:
        raise PydanticCustomError(
            "R12.secret-placeholder",
            "{message}",
            {"message": rule_message("R12.secret-placeholder", "the placeholder")},
        )
    return value


def _secret_length(value: SecretStr) -> SecretStr:
    """Rule 12; the message names the rule only, never the value or its length."""
    if len(value.get_secret_value()) < SECRET_MIN_LENGTH:
        raise PydanticCustomError(
            "R12.secret-length",
            "{message}",
            {"message": rule_message("R12.secret-length", "the value is shorter")},
        )
    return value


def _pem(kind: str) -> Callable[[SecretStr], SecretStr]:
    def check(value: SecretStr) -> SecretStr:
        first = value.get_secret_value().lstrip().partition("\n")[0]
        if not (first.startswith("-----BEGIN ") and first.endswith(f"{kind}-----")):
            raise ValueError(f"not a PEM block of {kind}")
        return value

    return check


def _exact_version(value: str) -> str:
    if not _EXACT_VERSION.fullmatch(value):
        raise PydanticCustomError(
            "R9.package-version",
            "{message}",
            {"message": rule_message("R9.package-version", f"{value!r}")},
        )
    return value


HostName = Annotated[str, AfterValidator(_host_name)]
_SECRET_SCHEMA = Field(json_schema_extra={"minLength": SECRET_MIN_LENGTH})
AskedValue = Annotated[
    SecretStr,
    AfterValidator(_not_empty_secret),
    AfterValidator(_not_placeholder),
    AfterValidator(_secret_length),
    _SECRET_SCHEMA,
]
ExactVersion = Annotated[
    str,
    AfterValidator(_exact_version),
    Field(json_schema_extra={"pattern": f"^{_EXACT_VERSION.pattern}$"}),
]


def _service_version(value: str) -> str:
    if not _EXACT_VERSION.fullmatch(value):
        raise PydanticCustomError(
            "R20.service-version",
            "{message}",
            {"message": rule_message("R20.service-version", f"{value!r}")},
        )
    return value


ServiceVersion = Annotated[
    str,
    AfterValidator(_service_version),
    Field(json_schema_extra={"pattern": f"^{_EXACT_VERSION.pattern}$"}),
]


class Server(Strict):
    name: Annotated[str, Field(pattern=SERVER_NAME)]
    role: Literal["test", "prod", "preview"]
    os: Literal["ubuntu-24.04"]
    expires_at: AwareDatetime | None = None


class ProductRef(Strict):
    repo: RepoAddress
    ref: Name


class Access(Strict):
    """How the box reaches the repositories of its product, its packages and
    its services: ``deploy-keys`` -- a key a repository, minted on the box and
    added in GitHub by a person; ``github-app`` (DM-420) -- a pass of the Panel
    for an hour, no key to read on the box."""

    mode: Literal["deploy-keys", "github-app"]


# Length before PEM: a value under 16 characters is never PEM, so the rule-12
# code would be unreachable if PEM were checked first.
class Tls(Strict):
    cert: Annotated[
        SecretStr,
        AfterValidator(_not_placeholder),
        AfterValidator(_secret_length),
        AfterValidator(_pem("CERTIFICATE")),
        _SECRET_SCHEMA,
    ]
    key: Annotated[
        SecretStr,
        AfterValidator(_not_placeholder),
        AfterValidator(_secret_length),
        AfterValidator(_pem("PRIVATE KEY")),
        _SECRET_SCHEMA,
    ]


Size = Annotated[str, Field(pattern=r"^[1-9][0-9]*[KMG]$")]
_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3}


def size_bytes(size: str) -> int:
    """``200M`` -> bytes; binary units. ``gc`` gives docker the number of
    bytes itself (``--max-used-space``)."""
    return int(size[:-1]) * _UNITS[size[-1]]


class Gc(Strict):
    keep_releases: Annotated[int, Field(ge=1)]
    builder_cache_budget: Size
    journal_budget: Size


class Backup(Strict):
    enabled: bool


class Timers(Strict):
    gc: Literal["daily"]


class HostPolicy(Strict):
    """What the machine makes of the host itself (DM-132), each optional.

    ``swap`` -- the size of a swap the machine makes when the box has none
    switched on at all (a hand-made one is kept as it is); absent -- the
    machine makes none. The memory the box needs is judged whether or not the
    field is there. ``password_login: closed`` -- the machine closes the login
    by password, only when root has a key it can read; absent -- it touches
    nothing. There is no ``open``: the machine never opens a login.
    """

    swap: Size | None = None
    password_login: Literal["closed"] | None = None
    disk_min_free: Size | None = None
    """Free space the root file system needs before a run builds (DM-309);
    absent -- none: ``preflight`` stops only when nothing is free at all
    (the owner's word 14.12). A swap that does not fit is no file and a
    warning."""
    memory_min: Size | None = None
    """RAM and the swap switched on together (DM-309); below it -- a warning,
    never a stop; absent -- no threshold at all."""


Seconds = Annotated[int, Field(ge=1)]


class Limits(Strict):
    """Every limit of a run, by name (DM-309, the owner's word 14.12: no
    number in the machine's code stops or holds back a run). Absent -- no
    limit: a command runs until it ends, a wait waits until it is over, and
    ``migrate`` is tried once; a run that hangs is stopped by a person
    (``stop-run``). Seconds, but ``migrate_tries`` -- a count."""

    command: Seconds | None = None
    """A command of the machine none of the others names (docker, git, apt)."""
    build: Seconds | None = None
    """``docker build`` of a release, of the tests' image."""
    up: Seconds | None = None
    """``up --wait``: the services healthy; a job of ``up``."""
    stop: Seconds | None = None
    """Services stopped or started (``stop_for_migrate``, ``start``)."""
    migrate: Seconds | None = None
    migrate_tries: Annotated[int, Field(ge=1)] | None = None
    migrate_pause: Seconds | None = None
    tests: Seconds | None = None
    validate_: Seconds | None = Field(default=None, alias="validate")
    """The product's ``validate`` of a package; a service's of its data."""
    derive: Seconds | None = None
    certbot: Seconds | None = None
    dump: Seconds | None = None
    """A dump, a restore, a copy of a volume."""
    seed: Seconds | None = None
    verb: Seconds | None = None
    """A verb of the product (``pridem verb``)."""
    types: Seconds | None = None
    http: Seconds | None = None
    """One request or connection: the Panel, the front's check, TLS, the
    proxy's answer."""
    prune: Seconds | None = None
    self_update: Seconds | None = None
    egress_ready: Seconds | None = None
    """The proxy of the box answering after its container started."""
    ssl_served: Seconds | None = None
    """nginx serving the certificate it was given."""
    apt_lock: Seconds | None = None
    """The locks of dpkg another actor holds."""
    host_quiet: Seconds | None = None
    """The apt-daily services and cloud-init of the host."""
    run: Seconds | None = None
    """A whole run the agent started for a command of the Panel."""


NO_LIMITS = Limits()


CHECKS: dict[str, str] = {
    "dns": "every domain resolves to the box before certbot is asked (ssl)",
    "secret_file": "a new value of a secret file passes the product's check "
    "command before any service takes it (build, DM-351)",
    "product_fit": "the passport holds what the commit to deploy declares -- "
    "its domains, the options it needs, and with nobody to ask its asked and "
    "params -- before anything is built or stopped (product_fit, DM-325)",
    "os": "the host is Ubuntu 24.04 (preflight)",
    "disk": "free disk is policies.host.disk_min_free at least (preflight)",
    "time_sync": "the server's clock is kept in step by NTP; not -- a warning, "
    "the run goes on (preflight, DM-353)",
    "host_quiet": "apt's services and timers are quiet for the run, and their "
    "timers run again after it (wait_host_quiet, restore_timers)",
    "host_packages": "the packages apt installed are there and dpkg is "
    "configured (provision_host)",
    "log_driver": "docker logs with the local driver (daemon_json)",
    "network": "the machine's networks and the networks of the seams exist, "
    "internal, with their labels; none of them left after up",
    "locale": "the host's locale is UTF-8 (locale)",
    "swap": "the swap file made is on and in fstab (swap)",
    "ssh_password": "ssh password login is closed when the passport asks so",
    "units": "the machine's systemd units are as written, loaded, enabled and "
    "active (timers, the agent)",
    "backup_integrity": "a backup, a dump and an archive are what their "
    "manifest says, before and after they are written or read",
    "volume_empty": "a volume a restore fills is empty before it",
    "services_up": "the services stopped and started by the machine are as asked",
    "database": "the database after a migrate, a reset, a restore, a swap: at "
    "the head, swapped, reset",
    "database_busy": "no session holds the database a restore swaps",
    "db_ahead": "the database is at no head the release does not know",
    "image_current": "the image a verb runs in is of the release in place",
    "cleanup": "what the machine removed is gone (destroy, gc, the proxy, "
    "backups pruned, the old machine)",
    "foreign_dirs": "a directory of /opt the machine writes or removes is its own",
    "persistent_volumes": "destroy takes no persistent volume it does not know, "
    "and none of a stack whose secrets are new",
    "egress": "the proxy of the box runs its config, refuses every host not "
    "listed and lets the listed ones through",
    "finalize": "the release switched is read back: links, env, overrides, "
    "secret files, state.json",
    "frontend": "the front answers 200 on its domain",
    "volumes_kept": "gc took no volume",
    "registration": "a box registered is not registered again, a box with a "
    "product is not reconnected, a registration has its key",
    "ssh_config": "the ssh config of a deploy key is as written",
    "nginx": "nginx runs the config written, in its image and networks",
    "file_modes": "a key and the passport's copy are 0600",
    "server_name": "the passport is of this server",
    "passport_version": "the Panel's passport is not older than the copy",
    "rollback_db": "rollback finds the database at the head of the release it "
    "goes back to",
    "self_update": "the machine's release in place is what it says, its state "
    "schema is the release's, the switch is read back",
    "data_copy": "a copy of a product's or a service's data is what its source holds",
    "release_tree": "a release directory is its commit",
    "cert_served": "nginx serves the certificate on disk",
    "cert_pair": "the certificate and the key are one pair; a provided pair is "
    "the passport's",
    "cert_expiry": "the certificate has not expired and is not in its last week",
    "tests": "the product's tests ran, some, and passed",
    "types": "the types in a release are not stale off a test box",
    "up": "every service runs the release's image and config, its jobs done, "
    "and says the release",
    "env_file": "the env file written holds the schema's keys, no placeholder",
}
"""Every check of the machine a run may stop on, by its name in
``policies.checks``, and what it holds (FIX2 DM-309, the owner's word 16.12:
the admin is the master -- each one is on unless the passport turns it off).
Exported beside the passport's schema (``passport-checks.v1.json``): the
Panel shows each as a switch."""

Switch = Literal["on", "off"]


class Policies(Strict):
    ssl: Literal["letsencrypt", "self-signed", "defer", "provided"]
    tls: Tls | None = None
    gc: Gc
    backup: Backup
    timers: Timers
    host: HostPolicy | None = None
    limits: Limits | None = None
    checks: dict[str, Switch] | None = None
    """``{<check>: off}`` -- a check of ``CHECKS`` the run does not stop on;
    absent or ``on`` -- the check as it is. A name the machine does not know
    is a warning of ``fetch_passport``, never a refusal (FIX2 DM-309)."""


def off_of(passport: "Passport | None") -> frozenset[str]:
    """The checks a run on this passport does not stop on (FIX2 DM-309)."""
    if passport is None or passport.policies.checks is None:
        return frozenset()
    found = passport.policies.checks.items()
    return frozenset(name for name, switch in found if switch == "off")


def limits_of(passport: "Passport | None") -> Limits:
    """The limits of a run on this passport; none without one (DM-309)."""
    if passport is None or passport.policies.limits is None:
        return NO_LIMITS
    return passport.policies.limits


def _package_branch(value: str) -> str:
    if not _is_branch(value):
        raise PydanticCustomError(
            "R9.package-branch",
            "{message}",
            {"message": rule_message("R9.package-branch", f"{value!r} is no branch")},
        )
    return value


FullCommit = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
"""A commit of a part on a test server (DM-354): its whole hex, 40 digits --
the part stands on it, no branch moves it."""


class Package(Strict):
    """A package of the instance (rule 9): exactly one of ``version`` -- the tag
    ``v<version>`` --, ``branch`` -- the newest commit of the branch -- and
    ``commit`` -- that commit (DM-354); a branch and a commit on roles test and
    preview alone (TZ 0.7.47 R, DM-237: the brand of a test server is the last
    commit of its branch)."""

    repo: RepoAddress
    version: ExactVersion | None = None
    branch: Annotated[Name, AfterValidator(_package_branch)] | None = None
    commit: FullCommit | None = None
    subpath: RepoPath | None = None

    @model_validator(mode="after")
    def _one_ref(self) -> Self:
        given = [self.version, self.branch, self.commit]
        if sum(each is not None for each in given) != 1:
            raise ValueError("a package has exactly one of version, branch and commit")
        return self

    @property
    def ref(self) -> str:
        """The package's ref as the passport gives it: its version, branch or
        commit."""
        return self.version or self.branch or self.commit or ""


class ServicePin(Strict):
    """A service's version on a test server (rule 20, DM-326): the deploy runs
    it in place of the lock's until the lock reaches it -- or a commit of the
    service (DM-354): the deploy runs it whatever the lock says, the product's
    range not asked. Exactly one of the two. The Panel's update of a service
    writes it; the machine never edits the passport."""

    version: ServiceVersion | None = None
    commit: FullCommit | None = None

    @model_validator(mode="after")
    def _one_ref(self) -> Self:
        if self.version is None and self.commit is None:  # as when it was required
            raise PydanticCustomError("missing", "version or commit is required")
        if self.version is not None and self.commit is not None:
            raise ValueError("a service has exactly one of version and commit")
        return self

    @property
    def ref(self) -> str:
        """The service's version or commit, as the passport gives it."""
        return self.version or self.commit or ""


class Cloud(Strict):
    """A socket: its fields arrive with the first provider; until then, empty."""


class Passport(Strict):
    schema_: SchemaVersion = Field(alias="schema")
    version: Annotated[int, Field(ge=1)]
    server: Server
    edition: Name | None = None
    languages: Languages | None = None
    default_language: Language | None = None
    options: Annotated[list[str], AfterValidator(_options)] | None = None
    """The options on; none -- no option is on (contract 3 rule 36)."""
    product: ProductRef
    domains: dict[Name, HostName]
    access: Access
    asked: dict[Name, dict[Name, AskedValue]]
    # rule 14: plain strings by stack, no length rule, never among the secrets
    params: dict[Name, dict[Name, str]]
    policies: Policies
    packages: dict[Name, Package]
    cloud: Cloud
    instance: Annotated[str, Field(pattern=SERVER_NAME)] | None = None
    """The instance a test server stands as (rule 19, DM-237): the bot of the
    Panel copies its brand and edition here and names it; the verdict and the
    heartbeat say it. Role test alone."""
    services: dict[Name, ServicePin] = {}
    """The versions of services a test server holds (rule 20, DM-326), by the
    service's key in the lock; none -- the lock's. Role test alone."""


PASSPORT: TypeAdapter[Passport] = TypeAdapter(Passport)

# Rule 1 by the places a passport would hold the value; any other unknown key
# is a plain extra_forbidden. ``asked.<stack>.minted`` is matched by shape.
_R1_PATHS: dict[tuple[str, ...], str] = {
    ("minted",): "R1.minted",
    ("composition",): "R1.composition",
    ("lock",): "R1.composition",
    ("dependencies",): "R1.composition",
    ("product", "commit"): "R1.composition",
    ("ip",): "R1.derived",
    ("server", "ip"): "R1.derived",
}


def _r1_problems(data: Mapping[str, object]) -> list[Problem]:
    out: list[Problem] = []
    for path, code in _R1_PATHS.items():
        node: object = data
        for segment in path[:-1]:
            node = node.get(segment) if isinstance(node, Mapping) else None
        if isinstance(node, Mapping) and path[-1] in node:
            out.append(problem_at(path, code, f"{path[-1]!r} is not a passport field"))
    asked = data.get("asked")
    if isinstance(asked, Mapping):
        for stack, answers in asked.items():
            if isinstance(answers, Mapping) and "minted" in answers:
                out.append(
                    problem_at(
                        ("asked", str(stack), "minted"),
                        "R1.minted",
                        "'minted' is not an asked answer",
                    )
                )
    return out


def _under(path: str, roots: Sequence[Problem]) -> bool:
    return any(
        path == root.path or path.startswith((f"{root.path}.", f"{root.path}["))
        for root in roots
    )


def _is_branch(ref: str) -> bool:
    """A short git branch name, not a tag or a commit (subset of check-ref-format)."""
    if _RELEASE_TAG.fullmatch(ref) or _COMMIT.fullmatch(ref):
        return False
    return _is_ref_name(ref)


def _is_ref_name(ref: str) -> bool:
    """A name git takes for a ref -- a branch, a tag or a commit's hex (subset
    of check-ref-format): what a test server may stand on (DM-248)."""
    if _REF_FORBIDDEN.search(ref) or ".." in ref or "@{" in ref or "//" in ref:
        return False
    if ref == "@" or ref.startswith(("-", "/")) or ref.endswith(("/", ".")):
        return False
    return not any(
        part.startswith(".") or part.endswith(".lock") for part in ref.split("/")
    )


def _r4_ref(passport: Passport) -> list[Problem]:
    role, ref = passport.server.role, passport.product.ref
    if role == "test":  # anything the test server is given (DM-248)
        if _is_ref_name(ref):
            return []
        code = "R4.ref-name"
    else:
        if _RELEASE_TAG.fullmatch(ref):
            return []
        code = "R4.ref-tag"
    return [problem_at(("product", "ref"), code, f"role {role} with ref {ref!r}")]


def _r5_tls(passport: Passport) -> list[Problem]:
    ssl, tls = passport.policies.ssl, passport.policies.tls
    if ssl == "provided" and tls is None:
        detail = "ssl is provided and tls is missing"
    elif ssl != "provided" and tls is not None:
        detail = f"ssl is {ssl} and tls is present"
    else:
        return []
    return [problem_at(("policies", "tls"), "R5.tls", detail)]


def _r10_expires(passport: Passport) -> list[Problem]:
    role, expires = passport.server.role, passport.server.expires_at
    if role == "preview" and expires is None:
        detail = "role preview without expires_at"
    elif role != "preview" and expires is not None:
        detail = f"role {role} with expires_at"
    else:
        return []
    return [problem_at(("server", "expires_at"), "R10.expires", detail)]


def _r9_branch(passport: Passport) -> list[Problem]:
    if passport.server.role in ("test", "preview"):
        return []
    return [
        problem_at(
            ("packages", slot, "branch"),
            "R9.package-branch",
            f"role {passport.server.role} with branch {package.branch!r}",
        )
        for slot, package in sorted(passport.packages.items())
        if package.branch is not None
    ] + [
        problem_at(
            ("packages", slot, "commit"),
            "R9.package-commit",
            f"role {passport.server.role} with commit {package.commit!r}",
        )
        for slot, package in sorted(passport.packages.items())
        if package.commit is not None
    ]


def _r19_instance(passport: Passport) -> list[Problem]:
    if passport.instance is None or passport.server.role == "test":
        return []
    return [
        problem_at(
            ("instance",),
            "R19.instance-role",
            f"role {passport.server.role} with instance {passport.instance!r}",
        )
    ]


def _r20_services(passport: Passport) -> list[Problem]:
    if passport.server.role == "test":
        return []
    return [
        problem_at(
            ("services", stack),
            "R20.service-version-role",
            f"role {passport.server.role} with {stack} {pin.ref}",
        )
        for stack, pin in sorted(passport.services.items())
    ]


RULE_CHECKS: tuple[Callable[[Passport], list[Problem]], ...] = (
    _r4_ref,
    _r5_tls,
    _r9_branch,
    _r10_expires,
    _r19_instance,
    _r20_services,
)


def rule_problems(passport: Passport) -> list[Problem]:
    """Every rule violation of a field-valid passport."""
    return [problem for check in RULE_CHECKS for problem in check(passport)]


def _check(data: dict[str, object]) -> tuple[Passport | None, list[Problem]]:
    """Both layers; returns problems instead of raising, so nothing is chained."""
    forbidden = _r1_problems(data)
    try:
        passport = PASSPORT.validate_python(data)
    except ValidationError as error:
        fields = [
            p for p in field_problems(data, error) if not _under(p.path, forbidden)
        ]
        return None, forbidden + fields
    if forbidden:
        return None, forbidden
    return passport, rule_problems(passport)


def load_passport(file: Path) -> Passport:
    """Load and check a passport; raise ``ContractError`` with every problem."""
    passport, problems = _check(load_yaml_mapping(file))
    if problems or passport is None:
        raise ContractError(file, problems)
    return passport


STAND_IN = "x" * SECRET_MIN_LENGTH
"""What a value of ``asked`` is taken as when a passport is checked as the
Panel gets it (``template_problems``): any value, the placeholder included."""


def template_problems(data: dict[str, object]) -> tuple[list[str], list[Problem]]:
    """A passport as it is dropped into the Panel (DM-244): every rule of
    ``load_passport`` but the values of ``asked`` -- the Panel asks each of its
    keys and takes no value from the file. The keys of ``asked`` are checked
    where they stand (``asked.<stack>.<key>``, names of their form,
    ``minted`` not among them); every other part, ``policies.tls`` with its
    placeholder rule included, as on a box.

    Returns the paths of ``asked`` -- ``asked.<stack>.<key>``, in the order of
    the file -- and the problems; with a problem the paths are none."""
    asked = data.get("asked")
    stood = dict(data)
    if isinstance(asked, Mapping):
        stood["asked"] = {
            stack: (
                dict.fromkeys(answers, STAND_IN)
                if isinstance(answers, Mapping)
                else answers
            )
            for stack, answers in asked.items()
        }
    passport, problems = _check(stood)
    if problems or passport is None:
        return [], problems
    paths = [
        f"asked.{stack}.{key}"
        for stack, answers in passport.asked.items()
        for key in answers
    ]
    return paths, []


def load_passport_template(file: Path) -> list[str]:
    """``template_problems`` of a file; ``ContractError`` with every problem."""
    paths, problems = template_problems(load_yaml_mapping(file))
    if problems:
        raise ContractError(file, problems)
    return paths


PASSPORT_SCHEMA = "passport.v1.json"


def rendered_schema() -> str:
    """The JSON Schema text of the passport, exported from the model."""
    return schema_text(
        PASSPORT.json_schema(mode="validation", schema_generator=ContractSchema),
        "passport v1",
    )


CHECKS_SCHEMA = "passport-checks.v1.json"


def rendered_checks() -> str:
    """The JSON Schema text of ``policies.checks``: a property for each check
    of ``CHECKS`` with what it holds -- the list the Panel shows as switches;
    any other name is a switch too, said by the run as unknown."""
    switch: dict[str, object] = {"enum": ["on", "off"], "type": "string"}
    properties: dict[str, object] = {
        name: {**switch, "description": holds} for name, holds in CHECKS.items()
    }
    schema: dict[str, object] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": switch,
    }
    return schema_text(schema, "passport checks v1")


def main(argv: Sequence[str]) -> int:
    """``--export`` writes the passport schema to ``contract/schema/``, and the
    schema of its checks beside it."""
    parser = argparse.ArgumentParser(prog="python -m pridem.stacks.passport")
    parser.add_argument("--export", action="store_true", required=True)
    parser.parse_args(argv)
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    target = SCHEMA_DIR / PASSPORT_SCHEMA
    target.write_text(rendered_schema(), encoding="utf-8")
    print(f"wrote {target}")
    checks = SCHEMA_DIR / CHECKS_SCHEMA
    checks.write_text(rendered_checks(), encoding="utf-8")
    print(f"wrote {checks}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
