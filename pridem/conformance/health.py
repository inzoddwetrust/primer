"""The ``/health`` document of protocol 9.1 and its additions 1.19 as a model:
the form exported to ``contract/schema/health.v1.json`` (DM-338).

The live check (``conformance.stack.check_health``) names each problem by its
field and is the one the machine runs; this model is the form it checks, and
its names are held equal to the check's (a test). ``warnings`` (1.19) is read
by ``warnings_of``: a field not in its form is one line of the machine,
never a refusal.

``python -m pridem.conformance.health --export`` writes the schema.
"""

import argparse
import sys
from collections.abc import Mapping, Sequence
from typing import Annotated, ClassVar, Literal

from pydantic import (
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    TypeAdapter,
    WithJsonSchema,
)

from pridem.contract import SCHEMA_DIR, ContractSchema, Strict, schema_text

HEALTH_SCHEMA = "health.v1.json"

WARNINGS_MOST = 10
"""The most lines ``warnings`` may hold (protocol 1.19)."""
WARNING_LONGEST = 300
"""The most characters a line of ``warnings`` may take (protocol 1.19)."""
_CONTROL = "\x00-\x1f\x7f"
WARNING_PATTERN = f"^[^{_CONTROL}]*[^\\s{_CONTROL}][^{_CONTROL}]*$"
"""A line: something to read, no control character -- a newline, an escape
of the terminal -- since the console prints it as it is."""

WarningLine = Annotated[
    str,
    StringConstraints(
        min_length=1, max_length=WARNING_LONGEST, pattern=WARNING_PATTERN
    ),
]


CheckState = Literal["ok", "error"]
Checks = Annotated[dict[str, CheckState], Field(min_length=1)]
"""Only what the stack does not work without (the database, Redis)."""


class Seams(Strict):
    provides: list[str]
    requires_satisfied: bool


class Limits(Strict):
    """``{max_upload_mb, ...}``: the stack's other limits are its own."""

    model_config = ConfigDict(extra="allow")
    max_upload_mb: Annotated[int, Field(ge=0)]


class Health(Strict):
    """``GET /health`` of a stack's app: always 200, this document."""

    service: Annotated[str, Field(min_length=1)]
    release: Annotated[str, Field(min_length=1)]
    commit: Annotated[str, Field(min_length=1)]
    alembic_head: Annotated[
        str | None,
        WithJsonSchema(
            {"anyOf": [{"type": "string", "minLength": 1}, {"type": "null"}]}
        ),
    ]
    """``null`` only of a stack without migrations."""
    uptime_s: Annotated[int, Field(ge=0)]
    status: Literal["ok", "degraded"]
    checks: Checks
    seams: Seams
    limits: Limits
    edition: Annotated[str, Field(min_length=1)]
    modules: list[str]
    details: dict[str, JsonValue] | None = None
    """The stack's free object, at most 8 KB of compact JSON."""
    warnings: Annotated[list[WarningLine], Field(max_length=WARNINGS_MOST)] | None = (
        None
    )
    """What the stack does not as the server's owner meant, and still works:
    lines for the server's administrator; it changes neither ``status`` nor
    ``/ready`` (protocol 1.19)."""

    NULLABLE: ClassVar[frozenset[str]] = frozenset({"alembic_head"})


_LINE = TypeAdapter(WarningLine)

FORM_LINE = (
    "the warnings of its /health are not in the protocol's form ({problem}); "
    "none of them is shown"
)
"""The machine's one line for ``warnings`` not in their form (protocol 1.19)."""


def warnings_of(document: Mapping[str, object]) -> tuple[list[str], str | None]:
    """The lines of ``warnings`` and, when the field is not in its form,
    what is wrong -- then no line of the stack is taken (protocol 1.19:
    one line of the machine, never a refusal). No field -- none."""
    if "warnings" not in document:
        return [], None
    found = document["warnings"]
    if not isinstance(found, list):
        return [], "not a list"
    if len(found) > WARNINGS_MOST:
        return [], f"{len(found)} lines, over {WARNINGS_MOST}"
    lines: list[str] = []
    for number, line in enumerate(found, start=1):
        if not isinstance(line, str):
            return [], f"line {number} is not a string"
        if len(line) > WARNING_LONGEST:
            return (
                [],
                f"line {number} takes {len(line)} characters, over {WARNING_LONGEST}",
            )
        try:
            _LINE.validate_python(line)
        except ValueError:
            return [], f"line {number} is empty or has a control character"
        lines.append(line)
    return lines, None


def rendered_schema() -> str:
    """The JSON Schema text of ``/health``, exported from the model."""
    schema = TypeAdapter(Health).json_schema(
        mode="validation", schema_generator=ContractSchema
    )
    return schema_text(schema, "health v1")


def main(argv: Sequence[str]) -> int:
    """``--export`` writes the schema of ``/health`` to ``contract/schema/``."""
    parser = argparse.ArgumentParser(prog="python -m pridem.conformance.health")
    parser.add_argument("--export", action="store_true", required=True)
    parser.parse_args(argv)
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    target = SCHEMA_DIR / HEALTH_SCHEMA
    target.write_text(rendered_schema(), encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
