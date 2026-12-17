"""What a commit of the product declares, for the Panel and for the passport
(DM-324, DM-325).

``declared_of`` reads ``primer.yaml`` of the product and of its services (by
the commit's lock) into one form, ``Declared`` -- the fact of ``declared
[<ref>]``, exported to ``contract/schema/declared.v1.json``: the domains (each
with its option, ``when``, or ``null``), the options and which of them the
product needs, the ``asked`` and the ``params`` of every stack with their
option, and the product's verbs. Names are the stacks' own, as the passport
keys them; nothing of the machine's is in it.

``lacking`` is the same reading held against a passport (``product_fit``,
DM-325): what the commit needs that the passport does not hold -- a domain
the product routes with its option on, an option the product needs, and (when
nobody is there to ask) an ``asked`` or a ``param`` of a stack the box
installs with its option on. Its names, whole, are the refusal's words.

``python -m pridem.stacks.declared --export`` writes the schema.
"""

import argparse
import sys
from collections.abc import Collection, Sequence
from typing import Annotated, ClassVar

from pydantic import TypeAdapter, WithJsonSchema, model_validator
from pydantic_core import PydanticCustomError

from pridem.contract import SCHEMA_DIR, ContractSchema, Strict, schema_text
from pridem.stacks.options import off, switched_on
from pridem.stacks.passport import Passport
from pridem.stacks.routes import live_routes
from pridem.stacks.schema import (
    Asked,
    Param,
    Product,
    Service,
    domain_when,
)

DECLARED_SCHEMA = "declared.v1.json"

OrNull = WithJsonSchema({"anyOf": [{"type": "string"}, {"type": "null"}]})
"""A string or ``null`` in the exported schema: the generator drops plain nulls."""


class _Form(Strict):
    """A row of the form whose ``NULLABLE`` keys are written, ``null`` when
    they say nothing -- the form of the Panel's gate (DM-323, DM-324)."""

    NULLABLE: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="before")
    @classmethod
    def _no_explicit_null(cls, data: object) -> object:
        if isinstance(data, dict):
            nulls = sorted(
                str(key)
                for key, value in data.items()
                if value is None and key not in cls.NULLABLE
            )
            if nulls:
                raise PydanticCustomError(
                    "null_forbidden",
                    "explicit null is not allowed (omit the key instead): {keys}",
                    {"keys": ", ".join(nulls)},
                )
        return data


class DeclaredDomain(_Form):
    NULLABLE: ClassVar[frozenset[str]] = frozenset({"when"})
    name: str
    stack: str
    when: Annotated[str | None, OrNull]
    """The option the domain is wanted under (DM-264); ``null`` -- always."""


class DeclaredOption(Strict):
    name: str
    required: bool
    """The product does not work without it (``options_required``)."""


class DeclaredVar(_Form):
    NULLABLE: ClassVar[frozenset[str]] = frozenset({"when"})
    stack: str
    key: str
    when: Annotated[str | None, OrNull]
    """The option the variable is read under; ``null`` -- always."""


class DeclaredVerb(_Form):
    NULLABLE: ClassVar[frozenset[str]] = frozenset({"roles"})
    stack: str
    """The entry whose service runs it."""
    name: str
    args: list[str]
    roles: Annotated[
        list[str] | None,
        WithJsonSchema(
            {
                "anyOf": [
                    {"items": {"type": "string"}, "type": "array"},
                    {"type": "null"},
                ]
            }
        ),
    ]
    """The roles it runs on; ``null`` -- every one."""
    destructive: bool


class Declared(Strict):
    """What a commit of the product declares (DM-324): the fact of
    ``declared``."""

    ref: str
    commit: str
    domains: list[DeclaredDomain]
    options: list[DeclaredOption]
    asked: list[DeclaredVar]
    params: list[DeclaredVar]
    verbs: list[DeclaredVerb]


DECLARED: TypeAdapter[Declared] = TypeAdapter(Declared)


def _vars(
    stack: Product | Service, kind: type[Asked] | type[Param]
) -> list[DeclaredVar]:
    return [
        DeclaredVar(stack=stack.name, key=key, when=var.when)
        for key, var in stack.env.items()
        if isinstance(var, kind)
    ]


def declared_of(
    product: Product, services: Sequence[Service], *, ref: str, commit: str
) -> Declared:
    """The form of ``product`` at ``commit`` with ``services`` -- every one of
    its lock, in the lock's order."""
    stacks: list[Product | Service] = [product, *services]
    domains = [
        DeclaredDomain(name=name, stack=stack.name, when=when)
        for stack in stacks
        for name, when in domain_when(stack.host).items()
    ]
    required = set(product.options_required)
    options = [
        DeclaredOption(name=name, required=name in required) for name in product.options
    ]
    verbs = [
        DeclaredVerb(
            stack=verb.entry or product.name,
            name=name,
            args=list(verb.args),
            roles=None if verb.roles is None else list(verb.roles),
            destructive=verb.destructive,
        )
        for name, verb in product.verbs.items()
    ]
    return Declared(
        ref=ref,
        commit=commit,
        domains=domains,
        options=options,
        asked=[v for stack in stacks for v in _vars(stack, Asked)],
        params=[v for stack in stacks for v in _vars(stack, Param)],
        verbs=verbs,
    )


def lacking(
    product: Product,
    installed: Collection[Service],
    passport: Passport,
    *,
    variables: bool,
) -> dict[str, list[str]]:
    """What the commit needs that ``passport`` lacks, by kind -- empty lists
    when it fits: ``domains`` the product routes with their option on (the
    ones ``nginx`` reads, after ``up`` -- DM-325: caught before it);
    ``options`` the product needs; with ``variables``, ``asked`` and
    ``params`` (``<stack>.<key>``) of the product and of ``installed`` whose
    option is on."""
    on = switched_on(passport)
    given = set(passport.options or ())
    domains = [  # the domains nginx routes: what it reads from the passport
        name for name in live_routes(product, on) if name not in passport.domains
    ]
    options = [name for name in product.options_required if name not in given]
    asked: list[str] = []
    params: list[str] = []
    if variables:
        for stack in [product, *installed]:
            held_asked = passport.asked.get(stack.name, {})
            held_params = passport.params.get(stack.name, {})
            for key, var in stack.env.items():
                if off(var.when, on):
                    continue
                if isinstance(var, Asked) and key not in held_asked:
                    asked.append(f"{stack.name}.{key}")
                elif isinstance(var, Param) and key not in held_params:
                    params.append(f"{stack.name}.{key}")
    return {"domains": domains, "options": options, "asked": asked, "params": params}


def rendered_schema() -> str:
    """The JSON Schema text of ``Declared``, exported from the model."""
    return schema_text(
        DECLARED.json_schema(mode="validation", schema_generator=ContractSchema),
        "declared v1",
    )


def main(argv: Sequence[str]) -> int:
    """``--export`` writes the schema of ``Declared`` to ``contract/schema/``."""
    parser = argparse.ArgumentParser(prog="python -m pridem.stacks.declared")
    parser.add_argument("--export", action="store_true", required=True)
    parser.parse_args(argv)
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    target = SCHEMA_DIR / DECLARED_SCHEMA
    target.write_text(rendered_schema(), encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
