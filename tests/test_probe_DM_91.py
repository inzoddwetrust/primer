"""Probe of DM-91, tier 1: a ``derived`` value that is no secret
(``secret: false``) -- no limit of its length, never cleaned, the journal
holds it as it is, the box's known secrets never name it; the same value of
a ``derived`` that is a secret (by default) is ``derive-short``.

The box of ``test_stacks_env`` (its service and passport); its derived key is
made ``secret: false`` here. ``derive`` prints a value of ten digits.
"""

from pathlib import Path

import yaml
from env_support import (
    COMMS_REPO,
    IMAGE,
    box,
    checked_calls,
    product,
    read_env,
    run,
    running_calls,
    service,
)
from test_stacks_env import (
    DERIVE_ARGV,
    Reading,
    comms_env,
    comms_passport,
    passes,
)

from pridem.events import Secrets
from pridem.report.codes import ExitCode
from pridem.runner import FakeCall, Stream
from pridem.state import JournalSink
from pridem.steps.env import usable

VALUE = "1234567890"
"""A numeric id, ten digits: shorter than any secret the machine takes."""


def _box(tmp: Path, *, secret: bool):  # type: ignore[no-untyped-def]
    tmp.mkdir(parents=True)
    env = comms_env(derived=True)
    [key] = [
        k for k, v in env.items() if isinstance(v, dict) and v["source"] == "derived"
    ]
    if not secret:
        env[key] = {**env[key], "secret": False}  # type: ignore[dict-item]
    made = product(tmp, {}, dependencies={"comms": COMMS_REPO})
    stack = service(tmp, env)
    root, fetched = box(tmp, comms_passport())
    return key, made, stack, root, fetched


def _derive(env_file: Path, value: str) -> FakeCall:
    [call_argv] = [DERIVE_ARGV]
    return FakeCall(
        (*call_argv, str(env_file), "--", IMAGE, "comms", "derive", "bot-url"),
        lines=((Stream.STDOUT, value),),
    )


def test_probe_DM_91_a_derived_value_that_is_no_secret(tmp_path: Path) -> None:
    """``secret: false`` and ten digits: ``derive_env`` green, the value in
    the stack's env file and in the journal as it is; the run's secrets do
    not name it. The pair: no flag, the same value -- ``derive-short``, and a
    value of a secret is cleaned from the journal."""
    key, made, stack, root, fetched = _box(tmp_path / "plain", secret=False)
    env_file = root / "opt" / stack.name / "env" / "derive.env"
    secrets = Secrets(())
    journal = tmp_path / "plain.jsonl"
    journal.touch()
    sink = JournalSink(journal, secrets)
    steps = passes(stack, root, fetched, made, secrets=secrets)
    with Reading(_derive(env_file, VALUE), *checked_calls(root)) as runner:
        outcome, _ = run(steps, runner, sink=sink)
    sink.close()
    assert outcome.code is ExitCode.OK, outcome.steps
    assert read_env(root, stack.name)[key] == VALUE
    assert VALUE in journal.read_text()
    assert secrets.text(VALUE) == VALUE  # no secret of the run
    # a second deploy takes it from the file: nothing derived again
    steps = passes(stack, root, fetched, made)
    with Reading(*running_calls(steps[1], IMAGE), *checked_calls(root)) as runner:
        outcome, _ = run(steps, runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert ("docker", "run") not in [a[:2] for a in runner.argvs]
    # the pair: a secret (no flag) -- the same value is short
    key, made, stack, root, fetched = _box(tmp_path / "secret", secret=True)
    env_file = root / "opt" / stack.name / "env" / "derive.env"
    with Reading(_derive(env_file, VALUE)) as runner:
        outcome, _ = run(passes(stack, root, fetched, made), runner)
    [record] = [s for s in outcome.steps if s.name == "derive_env"]
    assert record.reason is not None
    assert record.reason.code == "derive_env:derive-short"
    # and a long secret's value is cleaned from the journal
    long = "s" * 32
    key, made, stack, root, fetched = _box(tmp_path / "long", secret=True)
    env_file = root / "opt" / stack.name / "env" / "derive.env"
    secrets = Secrets(())
    journal = tmp_path / "long.jsonl"
    journal.touch()
    sink = JournalSink(journal, secrets)
    steps = passes(stack, root, fetched, made, secrets=secrets)
    with Reading(_derive(env_file, long), *checked_calls(root)) as runner:
        outcome, _ = run(steps, runner, sink=sink)
    sink.close()
    assert outcome.code is ExitCode.OK, outcome.steps
    assert long not in journal.read_text()
    assert secrets.text(long) == "[redacted]"


def test_a_value_on_disk_is_usable_by_its_flag() -> None:
    """A value of the last deploy is taken by its key's flag: ten digits are
    a value of no secret, never one of a secret; the placeholder and nothing
    are none of either."""
    assert usable(VALUE, secret=False) and not usable(VALUE)
    assert usable("s" * 16) and usable("s" * 16, secret=False)
    for none in ("", "   ", "<derived>"):
        assert not usable(none, secret=False) and not usable(none)


def test_the_flag_is_derived_s_alone(tmp_path: Path) -> None:
    """``secret`` is a key of ``derived`` alone: another source with it is
    refused by the schema; ``secret: true`` is the default said aloud."""
    from pridem.stacks.loader import ContractError
    from pridem.stacks.schema import parse_primer_yaml

    for source in ({"source": "minted"}, {"source": "param"}):
        env = {**comms_env(), "X": {**source, "secret": False}}
        text = yaml.safe_dump(
            {
                "schema": 1,
                "name": "svc",
                "kind": "service",
                "stacks": {
                    "svc": {
                        "compose": "c.yml",
                        "app": {
                            "service": "app",
                            "port": 80,
                            "health": "/h",
                            "ready": "/r",
                        },
                    }
                },
                "env": env,
            }
        )
        try:
            parse_primer_yaml(text, "primer.yaml")
        except ContractError as error:
            assert any("secret" in p.path for p in error.problems), error
        else:
            raise AssertionError(f"{source} took secret")


def test_the_box_knows_no_derived_value_that_is_no_secret(tmp_path: Path) -> None:
    """``box_secrets`` -- what every run cleans and what the arguments of a
    verb are checked against (DM-86) -- takes the value of a ``derived`` key
    of a secret and never one of ``secret: false``."""
    import io

    from data_support import STACK
    from test_probe_DM_183_secrets import DERIVED, _secrets_on_the_box
    from test_verbs_project import _box as project_box

    from pridem.verbs.base import Context
    from pridem.verbs.run import box_secrets

    project_box(tmp_path)
    _secrets_on_the_box(tmp_path)
    release = (tmp_path / "opt" / STACK / "current").resolve()
    primer = yaml.safe_load((release / "primer.yaml").read_text())
    primer["env"]["MARKER_PLAIN"] = {
        "source": "derived",
        "run": "app derive id",
        "secret": False,
    }
    (release / "primer.yaml").write_text(yaml.safe_dump(primer, sort_keys=False))
    env = tmp_path / "opt" / STACK / "env" / ".env"
    plain = "plain-0123456789abcdef"  # long: only the flag tells it is none
    env.write_text(f"MARKER_DERIVED='{DERIVED}'\nMARKER_PLAIN='{plain}'\n")
    ctx = Context(
        root=tmp_path / "opt" / "pridem",
        out=io.StringIO(),
        err=io.StringIO(),
        fs_root=tmp_path,
    )
    found = box_secrets(ctx, None)
    values = [v.get_secret_value() for v in found.values]
    assert DERIVED in values and DERIVED in found.every
    assert plain not in values and plain not in found.every
