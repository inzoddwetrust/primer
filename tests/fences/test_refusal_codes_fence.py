"""Fence: every refusal of the machine is a code of its catalog (DM-241).

A refusal before execution is ``Refused(code, params)`` -- the code a string
literal of ``REFUSALS``, the words its template's: the agent hands the code
and the parameters to the Panel, which says them in its own language. A
refusal of free words (``Refused(f"...")``), a code the catalog has not, or a
code given by a variable is a refusal the Panel cannot say.

The AST of every module of ``pridem/``: a call of ``Refused`` or of a name it
is imported as. A fence that cannot fail is no fence (par0 9): planted forms
are caught, clean ones pass.
"""

import ast
from pathlib import Path

import pytest

from pridem.report.refusal import REFUSALS

PACKAGE = Path(__file__).resolve().parents[2] / "pridem"


def _names(tree: ast.AST) -> set[str]:
    """The names ``Refused`` of ``pridem.verbs.base`` goes by in a module."""
    found = {"Refused"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in (
            "pridem.verbs.base",
            "pridem.verbs",
        ):
            for alias in node.names:
                if alias.name == "Refused":
                    found.add(alias.asname or alias.name)
    return found


def _imported_elsewhere(tree: ast.AST) -> set[str]:
    """Names called ``Refused`` that are another module's (the agent's
    client keeps its own ``Refused`` of the Panel's refusals)."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module not in (
            "pridem.verbs.base",
            "pridem.verbs",
        ):
            for alias in node.names:
                if alias.name == "Refused" and alias.asname is None:
                    found.add("Refused")
        if isinstance(node, ast.ClassDef) and node.name == "Refused":
            found.add("Refused")
    return found


def hits(source: str, where: str = "<planted>") -> list[str]:
    """Every call of the machine's ``Refused`` whose code is not a literal of
    ``REFUSALS``."""
    tree = ast.parse(source)
    names = _names(tree) - _imported_elsewhere(tree)
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Name) and func.id in names):
            continue
        first = node.args[0] if node.args else None
        if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
            out.append(f"{where}:{node.lineno}: a code that is no literal")
        elif first.value not in REFUSALS:
            out.append(f"{where}:{node.lineno}: {first.value!r} is not in REFUSALS")
    return out


def test_every_refusal_of_the_machine_is_a_code_of_its_catalog() -> None:
    found: list[str] = []
    calls = 0
    for path in sorted(PACKAGE.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        found += hits(source, str(path.relative_to(PACKAGE.parent)))
        calls += source.count("Refused(") + source.count("Refusal(")
    assert found == []
    assert calls > 100  # the pair: the fence read the refusals there are


@pytest.mark.parametrize(
    ("planted", "said"),
    [
        ('raise Refused(f"check: {path} is no directory")', "no literal"),
        ('raise Refused("check: no directory")', "is not in REFUSALS"),
        ("code = 'no-entry'\nraise Refused(code, {})", "no literal"),
        ("raise Refused()", "no literal"),
        (
            "from pridem.verbs.base import Refused as No\nraise No('nope')",
            "is not in REFUSALS",
        ),
    ],
)
def test_selftest_a_planted_form_is_caught(planted: str, said: str) -> None:
    found = hits(planted)
    assert found and said in found[0], (planted, found)


@pytest.mark.parametrize(
    "clean",
    [
        'raise Refused("no-entry", {"verb": "db", "entry": "x"})',
        'raise Refused("command-and-timer")',
        "from pridem.agent.client import Refused\nraise Refused(code, 409)",
    ],
)
def test_selftest_a_clean_form_passes(clean: str) -> None:
    assert hits(clean) == []
