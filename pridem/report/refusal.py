"""A refusal before execution, as ``--json`` prints it (DM-138, DM-241).

A refusal is not a command: exit 1, no verdict (contract 2). The console gets
a line on stderr, as ever; with ``--json`` stdout gets this object too, for
the agent that ran the verb for the Panel's queue: what refused the run and
why, in a form a program reads -- and the agent hands it to the Panel as the
reason of ``refused-before-run`` (contract 4, ``CommandRefusal.reason``).

Every refusal has a code of a closed list, ``REFUSALS``, and its parameters;
the words are the catalog's -- the template of its code filled with its
parameters, by ``str.format``. The console's line is those words; the Panel
says them in its own language from the same code and parameters (the
machine's catalog, ``refused/<code>``). Parameters carry no secret: a refusal
names options, verbs, entries, stacks, paths of the box -- never a value of
the passport.

``box-busy`` -- another command holds the box: ``holder`` is what the lock's
file says of it (its run, its verb, who ran it, since when, the Panel's
command), or ``holder_unread`` says why there is none to name: ``starting``
-- the lock was just taken and its file is being written; ``unreadable`` --
the file says something else. ``processes`` -- the processes that hold the
lock's descriptor now. Every other code -- ``{refused, params}``.

``python -m pridem.report.refusal --export`` writes its JSON Schema to
``contract/schema/cli-refusal.v1.json``.
"""

import argparse
import sys
from collections.abc import Mapping, Sequence
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, TypeAdapter, model_validator

from pridem.contract import SCHEMA_DIR, ContractSchema, Strict, schema_text
from pridem.events import Json
from pridem.state import BoxBusy, LockHolder

CLI_REFUSAL_SCHEMA = "cli-refusal.v1.json"

BUSY = "box-busy"

REFUSALS: Mapping[str, str] = {
    # --- the command line -----------------------------------------------------
    "command-line": "{message}",
    "unknown-verb": "unknown verb {verb!r}; verbs: {verbs}",
    "unknown-option": "{verb}: unknown option {word}",
    "needs-value": "{verb}: {word} needs a value",
    "given-twice": "{verb}: {word} is given twice",
    "unexpected-arguments": "{verb}: unexpected arguments {tail}",
    "invalid-arguments": "{verb}: {count} invalid arguments",
    "agent-arguments": "agent takes no arguments and no flags",
    "no-verdict-json": "{verb} writes no verdict: --json has nothing to print",
    "not-a-timer-verb": "{verb} is not run by a timer: --timer does not apply",
    "unattended-alone": "--unattended goes with --command: the console is a person",
    "command-and-timer": "--command and --timer: a run comes from one of them",
    "no-verdict-command": ("{verb} writes no verdict: --command has nothing to carry"),
    "command-id": (
        "--command: an id of letters, digits and . _ : -, at most 128, a letter "
        "or a digit first"
    ),
    # --- the box before the lock ----------------------------------------------
    BUSY: "the box is busy: {busy}",
    "interrupted": "interrupted",
    "contract-invalid": "{error}",
    "run-id-taken": "run-id-taken: the run id of this second is taken; run again",
    "state-damaged": "state-damaged: state.json cannot be read; nothing is changed",
    "state-schema": (
        "state-schema: state.json is of schema {found}, this machine reads schema "
        "{reads}; nothing is changed"
    ),
    "verdict-damaged": "verdict-damaged: a verdict of history/ cannot be read",
    "journal-damaged": "journal-damaged: a journal cannot be read",
    "composition-collision": "composition-collision: two stacks give the same name",
    "short-secret": "short-secret: a secret is shorter than 16 characters",
    "os-error": "os-error: {name}{where}",
    "secrets-unread": "{verb}: the secrets of {stack} cannot be read ({why})",
    # --- the passport ---------------------------------------------------------
    "no-passport-source": (
        "where is the passport? the box is not registered in the Panel: run the "
        "Panel's command, or --passport <file> on the Panel's own server"
    ),
    "registration-damaged": (
        "the box's registration (agent/registration.json) cannot be read"
    ),
    "no-passport": "{verb}: the box has no passport",
    "no-passport-role": "{verb}: the box has no passport to read its role",
    "no-passport-policy": "{verb}: the box has no passport to read its policy",
    # --- confirmation ---------------------------------------------------------
    "confirm-no-passport": "{verb}: the box has no passport to confirm against",
    "confirm-on-terminal": "{verb}: --confirm {name}, or answer on a terminal",
    "not-confirmed": "{verb}: not confirmed",
    "confirm-wrong": (
        "{verb}: {confirm!r} is not the server's name — --confirm {name}"
    ),
    "confirm-missing": "{verb}: --confirm {name} to go on",
    # --- deploy ---------------------------------------------------------------
    "try-twice": "--try {service} is given twice",
    "update-and-try": "update <service> and --try are one thing: give one",
    "update-product-version": (
        "update {name}: the product goes by its passport, no version"
    ),
    "update-not-installed": "update {name}: the product {product} is not installed",
    "update-brand-version": "update brand: a brand goes by its passport, no version",
    "update-brand-none": "update brand: the passport gives no package",
    "update-service-role": (
        "update {name}: a service goes by the product's lock on role {role}; "
        "update {product}"
    ),
    "restore-not-dumps": "install --restore: {given} is no directory of dumps",
    "restore-not-a-backup": "{given} is not a whole backup -- {problems}",
    "seal-form": (
        "backup seal <dir> --server <name> --role <test|prod|preview>: all three "
        "go together, and with seal alone"
    ),
    "seal-not-a-directory": "backup seal: {given} is no directory",
    "seal-not-dumps": "backup seal: {given} holds no backup to seal -- {wrong}",
    "restore-not-clean": (
        "install --restore: the box is not clean -- it has a composition "
        "({state}); restore a dump into it with pridem db restore"
    ),
    "rollback-ref-off-test": (
        "rollback {ref}: a ref is a test box's; on {role} rollback goes to the "
        "previous release"
    ),
    "rollback-no-current": "rollback: {stack} has no current release",
    "rollback-no-previous": "rollback: no previous green release of {stack}",
    # --- register -------------------------------------------------------------
    "token-missing": (
        "register: no token -- set {env} to the one-time token of the Panel"
    ),
    "token-short": (
        "register: {env} is shorter than {length} characters: not a token of the Panel"
    ),
    # --- check, report --------------------------------------------------------
    "check-not-a-directory": "check: {path!r} is not a directory",
    "check-pair": "check: {pair!r} is not <slot>=<directory>",
    "check-package-directory": (
        "check: the package directory {directory!r} is not one"
    ),
    "check-slot-unknown": "check: no slot {slots} in packages of primer.yaml",
    "report-no-verdict": "no verdict of {run_id} in history",
    "report-verdict-damaged": "the verdict is damaged: {error}",
    # --- data -----------------------------------------------------------------
    "backup-primer-yaml": "backup: primer.yaml of {stack} cannot be read",
    "backup-compose": "backup: the compose of {entry} cannot be read",
    "no-database-url": "{verb}: {entry} has no DATABASE_URL in its app",
    "no-entry": "{verb}: the box runs no entry {entry}",
    "dump-not-found": "db restore: {given} is no dump of {entry} in {home}",
    "dump-no-manifest": "db restore: {given} has no manifest beside it",
    "dump-of-another": "db restore: {given} is a dump of another entry",
    "entry-alone": "{verb}: takes the entry alone",
    "entry-and-confirm-alone": "{verb}: takes the entry and --confirm alone",
    "dump-not-named": "db restore: names the dump to restore",
    "test-role-only": "{verb}: runs on the role test only",
    "test-role": "test: runs on the role test only, the box is {role}",
    "test-none": "test: {entry} declares no tests",
    "test-no-product": "test: the box runs no product",
    "stop-no-run": "stop-run: no run holds the box",
    "stop-no-process": "stop-run: the lock of {run_id} names no process of it",
    "stop-not-holder": "stop-run: {run_id} holds the box no more",
    "key-not-waiting": "key-look: {run_id} waits for no key now",
    "no-migrate-back": "{verb}: {entry} has no migrate to bring its schema back",
    "no-migrate": "{verb}: {entry} has no migrate",
    "seed-list-alone": "seed --list: takes nothing else",
    "seed-two-resets": "seed: {resets} -- one reset at a time",
    "seed-dry-run-reset": "seed --dry-run: runs nothing, so resets nothing",
    "seed-confirm-missing": "seed {flag}: --confirm <server.name> to go on",
    "seed-confirm-unasked": (
        "seed: --confirm goes with --reset, --reset-only or --reset-all"
    ),
    "seed-reset-all-form": "seed --reset-all: names the entry, and no --profile",
    "seed-form": "seed: names the entry and --profile, or --list",
    "seed-no-profile": "seed: {entry} has no profile {profile}",
    "seed-install-only": "seed: {profile} runs at install only (when: install)",
    "seed-no-reset": (
        "seed {flag}: {owner} declares no {field} -- to wipe the whole database: "
        "pridem db reset {entry}; to reset seeds: declare {field} in primer.yaml"
    ),
    "seed-role": "seed: {profile} is not for the role {role}",
    "seed-reset-all-role": (
        "seed --reset-all: a seed of {entry} is not for the role {role}"
    ),
    "verb-pair": "verb {verb}: {pair!r} is not <arg>=<value>",
    "verb-no-argument": "verb {verb}: no argument {name}",
    "verb-argument-twice": "verb {verb}: {name} is given twice",
    "verb-argument-empty": "verb {verb}: {name} is empty",
    "verb-arguments-missing": "verb {verb}: {names} not given",
    "verb-no-product": "verb: the box runs no product",
    "verb-unknown": "verb: the product has no verb {verb}",
    "verb-confirm-unasked": "verb {verb}: --confirm is for a destructive verb",
    "verb-role": "verb {verb}: not for the role {role}",
    "verb-secret": "verb {verb}: {name} is a secret of the box",
    "verb-no-service": "verb {verb}: no service of the product's entry {entry}",
    "logs-pair": "logs: {pair!r} is not <field>=<value>",
    "logs-find-pattern": "logs-find: {pattern!r} is no pattern: {error}",
    "logs-tail": "logs: --tail is a number of lines",
    "logs-failed": "logs: {error}",
    "service-without-entry": "{verb}: a service is named with its entry",
    "connect-confirm-unasked": "db connect: --confirm is asked on prod only",
    "connect-no-terminal": "db connect: this runner hands no terminal",
    "connect-database-down": "db connect: the database {service} does not run",
    "connect-database-unknown": ("db connect: the database cannot be found ({error})"),
    # --- the agent ------------------------------------------------------------
    "unread": "the machine refused the command and its refusal could not be read",
    "handed-unread": (
        "the agent before this one took the command and left it in a form "
        "this machine cannot read"
    ),
    "agent-registration-damaged": "agent: the box's registration cannot be read",
    "agent-not-registered": "agent: the box is not registered -- pridem register first",
    "agent-key-damaged": "agent: the box's key cannot be read",
    "agent-base-mismatch": "agent: {mismatch}",
    "agent-running": "agent: another agent runs{held}",
}
"""Every refusal before execution: its code and the template of its words."""


def _known(code: str) -> str:
    if code == BUSY or code not in REFUSALS:
        raise ValueError(f"not a refusal of this machine: {code!r}")
    return code


RefusalCode = Annotated[
    str,
    AfterValidator(_known),
    Field(json_schema_extra={"enum": sorted(set(REFUSALS) - {BUSY})}),
]


class Busy(Strict):
    """The box is busy (DM-138): its holder, or why it cannot be named."""

    refused: Literal["box-busy"]
    holder: LockHolder | None = Field(default=None, exclude_if=lambda v: v is None)
    holder_unread: Literal["starting", "unreadable"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    processes: list[str]

    @model_validator(mode="after")
    def _holder_or_why(self) -> Self:
        if (self.holder is None) == (self.holder_unread is None):
            raise ValueError("box-busy names its holder or why it cannot")
        return self


class Coded(Strict):
    """Any other refusal: its code and its parameters (DM-241)."""

    refused: RefusalCode
    params: dict[str, Json]

    @model_validator(mode="after")
    def _said_by_its_template(self) -> Self:
        try:
            words(self.refused, self.params)
        except (KeyError, IndexError):  # a parameter its template names is missing
            raise ValueError(f"{self.refused}: parameters its words lack") from None
        return self


Refusal = Busy
"""The refusal of a busy box -- its name since DM-138."""

AnyRefusal = Busy | Coded
"""A refusal as ``--json`` prints it: ``box-busy`` or a coded one -- told
apart by ``refused``: ``Coded`` takes no ``box-busy``."""

REFUSAL: TypeAdapter[Busy | Coded] = TypeAdapter(AnyRefusal)


def words(code: str, params: Mapping[str, Json]) -> str:
    """The words of a refusal: its template filled with its parameters.
    ``KeyError`` -- a parameter the template names is missing."""
    return REFUSALS[code].format(**params)


def busy(refused: BoxBusy) -> Busy:
    """The refusal of a busy box, from what the lock said."""
    fields: dict[str, object] = {
        "refused": BUSY,
        "processes": list(refused.processes),
    }
    if refused.holder is not None:  # one of the two, never a null
        fields["holder"] = refused.holder
    if refused.unread is not None:
        fields["holder_unread"] = refused.unread
    return Busy.model_validate(fields)


def rendered(refusal: Busy | Coded) -> str:
    """The refusal as ``--json`` prints it: one object."""
    return refusal.model_dump_json(by_alias=True)


def rendered_schema() -> str:
    return schema_text(
        REFUSAL.json_schema(mode="validation", schema_generator=ContractSchema),
        "cli refusal v1",
    )


def main(argv: Sequence[str]) -> int:
    """``--export`` writes the schema of a refusal to ``contract/schema/``."""
    parser = argparse.ArgumentParser(prog="python -m pridem.report.refusal")
    parser.add_argument("--export", action="store_true", required=True)
    parser.parse_args(argv)
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    target = SCHEMA_DIR / CLI_REFUSAL_SCHEMA
    target.write_text(rendered_schema(), encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
