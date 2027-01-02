"""Command-line entry point: the command line turned into a verb's arguments.

``pridem [--json] [--timer | --command <id> [--unattended]] <verb> [arguments]
[--option [value] ...]``. Parsing is all this module does; a verb's schema and run live
in ``pridem.verbs``. ``--timer`` says a timer of the box started the verb (its
actor is the machine), and only a verb a timer runs takes it. ``--command``
names the command of the Panel's queue the agent runs the verb for (DM-138):
its id goes to the journal's header, the lock and the verdict, the actor is
the Panel; a run that ends with no verdict is refused it -- which one is the
registry's to say (``Verb.without_verdict``, DM-198: a verb with none, and
``ssl status``, ``db connect``). ``--unattended`` says no person started that
command (DM-377): its run waits for no press. ``--json`` may also follow the verb.
``pridem agent`` runs the box's agent (DM-141): it takes no argument
and is no verb of ``VERBS``; ``pridem agent install`` makes it the box's
service (DM-143). Anything refused before a run -- an unknown verb,
option or argument, a busy box, a contract file its loader rejects, a state of
the box -- exits 1 with a message on stderr and no verdict; with ``--json``
stdout gets the refusal's object too, its code and parameters
(``pridem/report/refusal.py``, DM-241): the agent hands it to the Panel. 2 is
never a parse error here, it means "not all done".

A contract file a loader rejects (``ContractError``) is a message on stderr --
the file and its problems by path and rule, never a traceback: the loaders
carry no input in the error, and nothing here prints a chain of exceptions.

``main`` holds the command's interrupt for the whole run: SIGINT, SIGTERM,
SIGHUP and SIGQUIT -- a terminal's Ctrl-C, systemd stopping a timer's service,
``kill``, an ssh session dropped -- only set its flag (``pridem/interrupt.py``);
the plan reads it between steps, its ``restore`` and ``finally`` run and the
verb writes its verdict. A signal that stops a command outside a plan
(``check``) is the refusal ``interrupted``, exit 1, never a traceback (DM-92);
``logs -f`` ends by it with 0. A console that is gone mid-run goes silent
(``events.said``); the journal and the verdict are written.
"""

import errno
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

import click
from pydantic import TypeAdapter, ValidationError

from pridem.agent.install import install_service
from pridem.agent.service import run_agent
from pridem.events import ShortSecret, said
from pridem.interrupt import Interrupt, Interrupted
from pridem.report.refusal import rendered as rendered_refusal
from pridem.report.schema import CommandId
from pridem.runner import Runner, SubprocessRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.stack import CompositionCollision
from pridem.state import (
    STATE_SCHEMA,
    HistoryExists,
    JournalDamaged,
    JournalTaken,
    RunIdTaken,
    StateDamaged,
    StateSchema,
    VerdictDamaged,
)
from pridem.verbs import VERBS, Context, Refused, Verb
from pridem.verbs.base import BOX_ROOT, ask_terminal


@click.command(
    context_settings={
        "help_option_names": [],
        "ignore_unknown_options": True,
        "allow_interspersed_args": False,
    }
)
@click.option("--json", "as_json", is_flag=True)
@click.option("--timer", "by_timer", is_flag=True)
@click.option("--command", "command", default=None)
@click.option("--unattended", "unattended", is_flag=True)
@click.argument("verb")
@click.argument("rest", nargs=-1, type=click.UNPROCESSED)
def _command(
    as_json: bool,
    by_timer: bool,
    command: str | None,
    unattended: bool,
    verb: str,
    rest: tuple[str, ...],
) -> tuple[str, bool, bool, str | None, bool, tuple[str, ...]]:
    return verb, as_json, by_timer, command, unattended, rest


_COMMAND_ID: TypeAdapter[str] = TypeAdapter(CommandId)

AGENT = "agent"
"""``pridem agent`` -- the agent of the box (``pridem/agent/service.py``):
not a verb of ``VERBS``, so never a command of the Panel's queue."""
INSTALL = "install"
"""``pridem agent install`` -- the agent's service (``pridem/agent/install.py``,
DM-143), a plan with its verdict; ``--json`` prints it."""


def _arguments(
    verb: Verb, rest: Sequence[str]
) -> tuple[dict[str, str | bool | list[str]], bool]:
    """The verb's arguments from what follows it, and whether ``--json`` did."""
    given: dict[str, str | bool | list[str]] = {}
    positional: list[str] = []
    as_json = False
    tokens = list(rest)
    while tokens:
        word = tokens.pop(0)
        if word == "--json":
            as_json = True
            continue
        if not word.startswith("--") and word not in verb.options:
            positional.append(word)  # a short option only as the verb declares it
            continue
        known = verb.options.get(word)
        if known is None:
            raise Refused("unknown-option", {"verb": verb.name, "word": word})
        name, kind = known
        if kind == "flag":
            given[name] = True
            continue
        if not tokens or tokens[0].startswith("--"):
            raise Refused("needs-value", {"verb": verb.name, "word": word})
        value = tokens.pop(0)
        if kind == "list":
            listed = given.get(name)
            values = listed if isinstance(listed, list) else []
            given[name] = [*values, value]
        elif name in given:
            raise Refused("given-twice", {"verb": verb.name, "word": word})
        else:
            given[name] = value
    given.update(zip(verb.positionals, positional, strict=False))
    tail = positional[len(verb.positionals) :]
    if tail and verb.rest is None:
        raise Refused("unexpected-arguments", {"verb": verb.name, "tail": str(tail)})
    if verb.rest is not None:
        given[verb.rest] = tail
    return given, as_json


def run(
    argv: Sequence[str],
    *,
    root: Path = BOX_ROOT,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
    runner: Runner | None = None,
    fs_root: Path = Path("/"),
    interrupt: Interrupt | None = None,
    ask: Callable[[str], str | None] = ask_terminal,
) -> int:
    """Parse ``argv``, run the verb, return the exit code; ``ask`` -- the
    question to the person at the terminal (DM-110)."""
    interrupt = interrupt if interrupt is not None else Interrupt()
    # a refusal before the command line is read is printed with --json too
    wanted_json = "--json" in argv
    try:
        try:
            name, as_json, by_timer, command, unattended, rest = _command.main(
                list(argv), prog_name="pridem", standalone_mode=False
            )
        except click.ClickException as error:
            raise Refused("command-line", {"message": error.format_message()}) from None
        if unattended and command is None:  # the console is a person (DM-377)
            raise Refused("unattended-alone")
        if name == AGENT:  # the agent of the box: no verb of VERBS (DM-141)
            if list(rest) == [INSTALL] and not by_timer and command is None:
                return install_service(  # its service (DM-143)
                    Context(
                        root,
                        out,
                        err,
                        as_json,
                        runner if runner is not None else SubprocessRunner(interrupt),
                        fs_root,
                        False,
                        interrupt,
                        ask,
                    )
                )
            if as_json or by_timer or command is not None or rest:
                raise Refused("agent-arguments")
            return run_agent(
                root,
                out,
                lambda: interrupt.count > 0,
                fs_root=fs_root,
                runner=runner,
                stopped_at=lambda: interrupt.since,  # DM-428
            )
        verb = VERBS.get(name)
        if verb is None:
            raise Refused(
                "unknown-verb", {"verb": name, "verbs": ", ".join(sorted(VERBS))}
            )
        given, json_after = _arguments(verb, rest)
        as_json = as_json or json_after
        wanted_json = as_json
        if as_json and not verb.takes_json:
            raise Refused("no-verdict-json", {"verb": name})
        if by_timer and not verb.timer:
            raise Refused("not-a-timer-verb", {"verb": name})
        if command is not None:  # a command of the Panel's queue (DM-138)
            if by_timer:
                raise Refused("command-and-timer")
            silent = verb.without_verdict(given)  # the registry's mark (DM-198)
            if silent is not None:
                raise Refused("no-verdict-command", {"verb": silent})
            try:
                _COMMAND_ID.validate_python(command)
            except ValidationError:
                raise Refused("command-id") from None
        try:
            args = verb.args.model_validate(given)
        except ValidationError as error:
            raise Refused(
                "invalid-arguments", {"verb": name, "count": error.error_count()}
            ) from None
        context = Context(
            root,
            out,
            err,
            as_json,
            runner if runner is not None else SubprocessRunner(interrupt),
            fs_root,
            by_timer,
            interrupt,
            ask,
            command=command,
            unattended=unattended,
        )
        return verb.run(args, context)
    except Refused as refused:
        return _refuse(refused, out, err, wanted_json)
    except Interrupted:  # a signal outside a plan (check): no traceback (DM-92)
        return _refuse(Refused("interrupted"), out, err, wanted_json)
    except ContractError as error:  # the loaders quote no input (DM-43)
        return _refuse(
            Refused("contract-invalid", {"error": str(error)}), out, err, wanted_json
        )
    except MACHINE_ERRORS as error:
        # DM-77: a code and fixed words, never ``str(error)`` -- a pydantic
        # message quotes its input_value; an error not in the list is a defect
        # of the machine and keeps its traceback, to be seen
        return _refuse(_said(error), out, err, wanted_json)


def _refuse(refused: Refused, out: TextIO, err: TextIO, as_json: bool) -> int:
    """Exit 1, the refusal's words on stderr; with ``--json`` its object on
    stdout too -- what the agent hands to the Panel (DM-138, DM-241)."""
    if as_json:
        said(out, rendered_refusal(refused.refusal) + "\n")
    said(err, f"pridem: {refused}\n")
    return 1


MACHINE_ERRORS = (
    OSError,
    JournalTaken,
    StateDamaged,
    StateSchema,
    VerdictDamaged,
    JournalDamaged,
    CompositionCollision,
    ShortSecret,
)
"""What the machine raises that reaches ``run`` and is a state of the box,
not a defect: each is said by a code. ``RunIdTaken`` and ``HistoryExists`` are
``OSError`` (``FileExistsError``) and are told apart first."""


def _said(
    error: OSError
    | JournalTaken
    | StateDamaged
    | StateSchema
    | VerdictDamaged
    | JournalDamaged
    | CompositionCollision
    | ShortSecret,
) -> Refused:
    """The refusal of ``error``: a code with no value the error may carry."""
    if isinstance(error, RunIdTaken | HistoryExists | JournalTaken):
        return Refused("run-id-taken")
    if isinstance(error, StateDamaged):
        return Refused("state-damaged")
    if isinstance(error, StateSchema):  # DM-191: another release's state.json
        return Refused("state-schema", {"found": error.found, "reads": STATE_SCHEMA})
    if isinstance(error, VerdictDamaged):
        return Refused("verdict-damaged")
    if isinstance(error, JournalDamaged):
        return Refused("journal-damaged")
    if isinstance(error, CompositionCollision):
        return Refused("composition-collision")
    if isinstance(error, ShortSecret):
        return Refused("short-secret")
    name = errno.errorcode.get(error.errno or 0, "unknown")
    where = f" {error.filename}" if error.filename is not None else ""
    return Refused("os-error", {"name": name, "where": where})


def main() -> None:
    """The ``pridem`` console script, under the command's interrupt."""
    interrupt = Interrupt()
    with interrupt.install():
        code = run(sys.argv[1:], interrupt=interrupt)
    raise SystemExit(code)
