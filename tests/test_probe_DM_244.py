"""Probes of DM-244, tier 1: ``SECRET`` is the placeholder of a secret in a
passport, never its value -- the machine's loader refuses it before the rule
of length, on every secret; an install with it changes nothing; an answer
``SECRET`` at the terminal is refused by the step that asked; the Panel checks
a passport as dropped in, its ``asked`` values aside, and gets their paths.
"""

import io
import json
from collections.abc import Mapping
from pathlib import Path

import pytest
import yaml
from identity_support import box_root
from test_steps_passport import (
    PassportPanel,
    Recording,
    box_key,
    encrypt,
    failed,
    panel_steps,
    passport,
    run,
    write_file,
)

from pridem.cli import run as cli
from pridem.events import Json
from pridem.report.codes import ExitCode
from pridem.runner import FakeRunner
from pridem.stacks.loader import ContractError
from pridem.stacks.passport import (
    PLACEHOLDER,
    load_passport,
    load_passport_template,
    template_problems,
)
from pridem.steps.passport import PASSPORT_COPY
from pridem.verbs.report import machine_catalog

CODE = "R12.secret-placeholder"


def _with_tls(data: dict[str, object], cert: str, key: str) -> dict[str, object]:
    policies = data["policies"]
    assert isinstance(policies, dict)
    policies["ssl"] = "provided"
    policies["tls"] = {"cert": cert, "key": key}
    return data


def _codes(error: ContractError) -> dict[str, str]:
    return {problem.path: problem.code for problem in error.problems}


def test_probe_DM_244_secret_is_refused_by_the_loader(tmp_path: Path) -> None:
    """``SECRET`` on every secret -- a value of ``asked``, ``policies.tls``
    ``cert`` and ``key`` -- is ``R12.secret-placeholder`` at its path, before
    the rule of length; the machine's catalog says it in words. The pair:
    what only looks like it is the rule of length, as before."""
    data = passport()
    asked = data["asked"]
    assert isinstance(asked, dict)
    [(stack, values)] = list(asked.items())[:1]
    assert isinstance(values, dict)
    key = next(iter(values))
    values[key] = PLACEHOLDER
    _with_tls(data, PLACEHOLDER, PLACEHOLDER)
    with pytest.raises(ContractError) as caught:
        load_passport(write_file(tmp_path, data))
    found = _codes(caught.value)
    for path in (f"asked.{stack}.{key}", "policies.tls.cert", "policies.tls.key"):
        assert found[path] == CODE, found
    words = machine_catalog()[f"passport/{CODE}"].format(path=f"asked.{stack}.{key}")
    assert words.startswith(f"asked.{stack}.{key}: passport rule 12: ")
    assert "placeholder" in words
    # the pair: not the placeholder -- the rule of length
    for near in ("secret", " SECRET", "SECRETS", "SECRET\n"):
        values[key] = near
        _with_tls(data, "x" * 16, "y" * 16)
        with pytest.raises(ContractError) as caught:
            load_passport(write_file(tmp_path, data))
        assert _codes(caught.value)[f"asked.{stack}.{key}"] == "R12.secret-length"


def test_probe_DM_244_install_with_secret_changes_nothing(tmp_path: Path) -> None:
    """A passport file with ``SECRET``: ``install`` is refused before the lock
    -- no journal, no ``history/``, no command, the copy as it was -- by the
    rule's code in the refusal's object. From the Panel: ``fetch_passport``
    is red ``invalid`` with the rule, before the copy is written."""
    data = passport()
    asked = data["asked"]
    assert isinstance(asked, dict)
    for values in asked.values():
        assert isinstance(values, dict)
        for key in values:
            values[key] = PLACEHOLDER
    given = write_file(tmp_path, data)
    out, err = io.StringIO(), io.StringIO()
    with FakeRunner() as runner:  # no command may run
        code = cli(
            ["--json", "install", "--passport", str(given)],
            root=box_root(tmp_path),
            out=out,
            err=err,
            runner=runner,
            fs_root=tmp_path,
        )
    assert code == 1
    refusal = json.loads(out.getvalue())
    assert refusal["refused"] == "contract-invalid"
    assert CODE in str(refusal["params"]["error"])
    assert not (box_root(tmp_path) / "history").exists()
    assert not (tmp_path / PASSPORT_COPY).exists()
    # from the Panel: red before the copy is written
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    assert run(steps, Recording())[0].code is ExitCode.OK
    copy = (root / PASSPORT_COPY).read_bytes()
    bad = passport(version=8)
    bad_asked = bad["asked"]
    assert isinstance(bad_asked, dict)
    first = next(iter(bad_asked.values()))
    assert isinstance(first, dict)
    first[next(iter(first))] = PLACEHOLDER
    panel.put(encrypt(tmp_path, bad, public))
    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording())
    reason, params = failed(outcome)
    assert reason == "fetch_passport:invalid"
    assert CODE in json.dumps(params)
    assert (root / PASSPORT_COPY).read_bytes() == copy


def test_probe_DM_244_secret_typed_at_the_terminal_is_refused(tmp_path: Path) -> None:
    """``render_env`` asks a secret the passport lacks: the answer ``SECRET``
    is refused by its own code, the field named, the copy not written. The
    pair: a value is taken."""
    from env_support import box, passport_data, render, service
    from env_support import product as product_of
    from env_support import run as run_env

    from pridem.events import Secrets

    comms = service(tmp_path, {"TELEGRAM_BOT_TOKEN": {"source": "asked"}})
    made = product_of(tmp_path, {})
    root, fetched = box(tmp_path, passport_data(asked={}))
    copy = (root / PASSPORT_COPY).read_bytes()
    answers = [PLACEHOLDER]

    def ask(field: str, schema: Mapping[str, Json]) -> str | None:
        return answers[0]

    step = render(comms, root, fetched, product=made, ask=ask, secrets=Secrets(()))
    outcome, _ = run_env([step], FakeRunner())
    [record] = [s for s in outcome.steps if s.name == "render_env"]
    assert record.reason is not None
    assert record.reason.code == "render_env:secret-placeholder"
    assert record.reason.params == {"field": "asked.comms.TELEGRAM_BOT_TOKEN"}
    assert (root / PASSPORT_COPY).read_bytes() == copy
    answers[0] = "tok-" + "a" * 28  # the pair
    step = render(comms, root, fetched, product=made, ask=ask, secrets=Secrets(()))
    outcome, _ = run_env([step], FakeRunner())
    assert outcome.code.value == 0, outcome.steps


def test_the_panel_checks_a_passport_as_dropped_in(tmp_path: Path) -> None:
    """The Panel's check of a passport as it is dropped in: the values of
    ``asked`` aside -- ``SECRET``, a short one, a number, none -- every key of
    ``asked`` given as a path; the rest checked as on a box (``tls`` with
    ``SECRET`` is still refused, an empty key of ``asked`` and ``minted``
    among them too)."""
    data = passport()
    data["asked"] = {
        "comms": {"TELEGRAM_BOT_TOKEN": PLACEHOLDER, "LLM_KEY": "short"},
        "blank": {"SESSION_SECRET": 42, "EMPTY": None},
    }
    paths, problems = template_problems(data)
    assert problems == []
    assert paths == [
        "asked.comms.TELEGRAM_BOT_TOKEN",
        "asked.comms.LLM_KEY",
        "asked.blank.SESSION_SECRET",
        "asked.blank.EMPTY",
    ]
    assert load_passport_template(write_file(tmp_path, data)) == paths
    # the rest as on a box
    _with_tls(data, PLACEHOLDER, PLACEHOLDER)
    paths, problems = template_problems(data)
    assert paths == []
    assert {p.path: p.code for p in problems} == {
        "policies.tls.cert": CODE,
        "policies.tls.key": CODE,
    }
    data = passport()
    data["asked"] = {"comms": {"": PLACEHOLDER}}
    _, problems = template_problems(data)
    assert [p.path for p in problems] == ["asked.comms."]
    data = passport()
    data["asked"] = {"comms": {"minted": PLACEHOLDER}}
    _, problems = template_problems(data)
    assert [p.code for p in problems] == ["R1.minted"]
    assert yaml.safe_dump(data)  # nothing of data was changed in place
    assert data["asked"] == {"comms": {"minted": PLACEHOLDER}}


def test_an_answer_secret_to_the_passport_s_question_is_refused(
    tmp_path: Path,
) -> None:
    """``fetch_passport`` of a passport file asks what it lacks: the answer
    ``SECRET`` is refused by its own code, the field named, no copy written."""
    from test_steps_passport import file_steps

    data = passport(version=5)
    product = data["product"]
    assert isinstance(product, dict)
    del product["repo"]
    given = write_file(tmp_path, data)

    def ask(field: str, schema: Mapping[str, Json]) -> str | None:
        return PLACEHOLDER

    root = tmp_path / "box"
    _, steps = file_steps(root, given, ask=ask)
    outcome, _ = run(steps, FakeRunner())
    assert failed(outcome) == (
        "fetch_passport:secret-placeholder",
        {"field": "product.repo"},
    )
    assert not (root / PASSPORT_COPY).exists()
