"""A minted secret never starts with ``-`` (DM-429): an argument of a command
that starts with it is read as an option (27.12: ``unexpected argument '-S'``).
Its length is as before; a secret on the box that starts with ``-`` -- minted
before -- is read as it is and kept."""

import random
import re
from collections.abc import Sequence
from pathlib import Path

import pytest
import yaml
from edge_support import passport as edge_passport
from edge_support import product as edge_product
from env_support import box, minted_of, passport_data, product, read_env, render
from env_support import run as run_env

import pridem.stacks.env as stacks_env
from pridem.events import Secrets
from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner
from pridem.stacks.env import MINT_ALPHABET, mint
from pridem.steps.nginx import PREVIEW_SECRET, Nginx

FORM = re.compile(r"[A-Za-z0-9_-]+")
OLD_43 = "-S" + "a1" * 20 + "b"
"""A value minted before DM-429 with ``-`` first: 43 characters."""
OLD_40 = "-x" + "Z9" * 19
"""The same with ``length: 40``."""


class DashFirst:
    """A random source that gives ``-`` whenever it may: ``mint`` cannot be
    lucky -- the first character is ``-`` unless its alphabet has none."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def choice(self, seq: Sequence[str]) -> str:
        self.asked.append("".join(seq))
        return "-" if "-" in seq else seq[0]


@pytest.fixture
def dash_first(monkeypatch: pytest.MonkeyPatch) -> DashFirst:
    source = DashFirst()
    monkeypatch.setattr(stacks_env, "token", source)
    return source


def _keys() -> dict[str, object]:
    return {
        "SECRET_KEY": {"source": "minted"},
        "STORAGE_SECRET_KEY": {"source": "minted", "length": 40},
    }


def test_probe_DM_429_no_secret_starts_with_a_dash(
    tmp_path: Path, dash_first: DashFirst
) -> None:
    """Both paths of ``mint`` -- no ``length`` and ``length`` -- with a source
    that gives ``-`` first: the first character is not ``-``, the rest are of
    the whole alphabet (``-`` among them). The same through the callers:
    ``render_env`` of a stack and the secret of a preview box (``nginx``)."""
    for value, length in ((mint(), 43), (mint(32), 32), (mint(40), 40)):
        assert value[0] != "-" and value[0] in MINT_ALPHABET, value
        assert value[1:] == "-" * (length - 1), value  # the rest: the whole one
    assert dash_first.asked[0] == MINT_ALPHABET.replace("-", "")

    stack = product(tmp_path, _keys())
    root, fetched = box(tmp_path, passport_data())
    outcome, _ = run_env([render(stack, root, fetched)], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    minted = yaml.safe_load(minted_of(root, stack.name).read_text())
    values = read_env(root, stack.name)
    assert sorted(minted) == ["SECRET_KEY", "STORAGE_SECRET_KEY"]
    for key, value in minted.items():
        assert not value.startswith("-") and values[key] == value, key

    edge_root, edge_fetched = edge_passport(tmp_path / "edge", role="preview")
    nginx = Nginx(
        edge_product(),
        fetched=edge_fetched,
        secrets=Secrets(()),
        root=edge_root,
    )
    secret = nginx._secret(mint_if_absent=True)
    assert secret is not None and secret[0] != "-" and len(secret) == 43
    assert (edge_root / PREVIEW_SECRET).read_text(encoding="ascii") == secret


@pytest.mark.parametrize("seed", range(4))
def test_probe_DM_429_the_length_is_as_before(
    seed: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """43 characters with no ``length``; exactly ``length`` with one -- the
    smallest, 32, and longer than 43. Each of the alphabet, the first never
    ``-``; the rest still draw ``-`` (the pair: nothing was cut). A source of
    its own, not ``secrets``: the probe holds the form, not luck."""
    rng = random.Random(seed)  # noqa: S311 -- a test's draws, no secret
    values: dict[int | None, list[str]] = {length: [] for length in (None, 32, 40, 64)}
    monkeypatch.setattr(stacks_env, "token", rng)
    for length in values:
        values[length] = [mint(length) for _ in range(200)]
    monkeypatch.undo()  # the machine's own source again
    for length, drawn in values.items():
        size = 43 if length is None else length
        assert all(len(v) == size and FORM.fullmatch(v) for v in drawn), length
        assert not any(v.startswith("-") for v in drawn), length
        assert any("-" in v[1:] for v in drawn), length
    assert len(mint()) == 43 and len(mint(32)) == 32 and len(mint(64)) == 64


def test_probe_DM_429_a_secret_on_the_box_that_starts_with_a_dash_stays(
    tmp_path: Path, dash_first: DashFirst
) -> None:
    """``minted.yaml`` holds secrets minted before DM-429 that start with ``-``
    (43 and ``length: 40``): ``render_env`` reads them, mints none of them
    again and writes them to ``.env`` as they are. A key new to the schema,
    beside them, is minted -- without ``-`` first, though the source gives it.
    The pair: with no ``minted.yaml`` both are minted, ``-`` first none."""
    env = {**_keys(), "NEW_KEY": {"source": "minted"}}
    stack = product(tmp_path, env)
    root, fetched = box(tmp_path, passport_data())
    file = minted_of(root, stack.name)
    file.parent.mkdir(parents=True, mode=0o700)
    file.parent.chmod(0o700)
    file.write_text(
        yaml.safe_dump({"SECRET_KEY": OLD_43, "STORAGE_SECRET_KEY": OLD_40}),
        encoding="utf-8",
    )
    file.chmod(0o600)
    outcome, _ = run_env([render(stack, root, fetched)], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    minted = yaml.safe_load(file.read_text())
    values = read_env(root, stack.name)
    assert minted["SECRET_KEY"] == OLD_43 == values["SECRET_KEY"]
    assert minted["STORAGE_SECRET_KEY"] == OLD_40 == values["STORAGE_SECRET_KEY"]
    assert len(minted["NEW_KEY"]) == 43 and minted["NEW_KEY"][0] != "-"
    assert values["NEW_KEY"] == minted["NEW_KEY"]

    # the same run again: nothing to do, the old ones as they were
    outcome, _ = run_env([render(stack, root, fetched)], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert yaml.safe_load(file.read_text()) == minted

    # the pair: no file -- every key minted, ``-`` first none
    (tmp_path / "fresh").mkdir()
    fresh = product(tmp_path / "fresh", env)
    other, fetched = box(tmp_path / "fresh", passport_data())
    outcome, _ = run_env([render(fresh, other, fetched)], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    made = yaml.safe_load(minted_of(other, fresh.name).read_text())
    assert sorted(made) == ["NEW_KEY", "SECRET_KEY", "STORAGE_SECRET_KEY"]
    assert not any(value.startswith("-") for value in made.values())
