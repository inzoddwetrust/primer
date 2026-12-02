"""The passport steps (DM-13, DM-241) on real ``age`` and ``sops``.

The Panel is ``PassportPanel``: the Panel's side of ``GET passport``
(contract 4) -- it checks the request's signature by the box's key and
answers the passport it holds, a ``sops`` document encrypted here for age
keys minted here, so "not a recipient", a tampered file and a passport for
another server are what sops and the loader say, not what a script says. The
box is ``tmp_path/box``, registered (``registered``). Every command goes
through a runner that records argv and environment and then runs it. A file
passport runs on an empty strict ``FakeRunner``: no command at all.

Changed by DM-241, on the dispatcher's word 30.11: the ops repository is no
source of a passport any more -- its tests are the Panel's now; the probes of
DM-13 keep what they hold (not a recipient, the version, the file with no
command, the key's mode, the questions of a file).
"""

import base64
import io
import os
import stat
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from passport_support import passport_example
from plan_support import ListSink
from pydantic import ValidationError
from state_support import state

from pridem import identity
from pridem.events import ConsoleSink, Event, Json, PlanOutcome, Secrets
from pridem.identity import Registration
from pridem.interrupt import Interrupt
from pridem.plan import Plan, StackSteps
from pridem.protocol import (
    PassportDelivery,
    Refusal,
    signed_headers,
    signing_string,
)
from pridem.report.catalog import ENGLISH, with_steps
from pridem.report.codes import ExitCode
from pridem.report.schema import Verdict, build_verdict
from pridem.runner import FakeRunner, OnLine, Result, Runner, Stream, SubprocessRunner
from pridem.stacks.passport import Passport
from pridem.stacks.schema import PRIMER_YAML, Product
from pridem.stacks.seams import SeamMemory
from pridem.state import Box, BoxState, JournalSink
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    Verified,
    local_code,
)
from pridem.steps.env import RenderEnv
from pridem.steps.git import KEYS
from pridem.steps.identity import Answer, Cause, PanelUnreachable
from pridem.steps.nginx import Nginx
from pridem.steps.passport import (
    AGE_KEY,
    BOX_HOME,
    PASSPORT_COPY,
    AgeKey,
    Ask,
    Fetched,
    FetchPassport,
    PanelSource,
    copy_data,
    passport_steps,
    rewrite_copy,
    with_passport,
)

SERVER = "box-one"
SECRET_VALUES = {
    "comms": {
        "TELEGRAM_BOT_TOKEN": "invented-telegram-token-0001",
        "MAILGUN_API_KEY": "invented-mailgun-key-000002",
    },
    "payments": {"STRIPE_SECRET_KEY": "invented-stripe-key-0000003"},
    "aivis": {"MEET_JWT_SECRET": "invented-meet-secret-000004"},
}
SECRETS = [value for stack in SECRET_VALUES.values() for value in stack.values()]
GIT_ENV = {
    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    "HOME": "/nonexistent",
    "LANG": "C.UTF-8",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.org",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.org",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}

Data = dict[str, object]


class Recording:
    """Runs every command for real and keeps its argv and environment."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], Mapping[str, str] | None]] = []
        self._runner = SubprocessRunner()

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        self.calls.append((tuple(argv), env))
        return self._runner.run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )

    def programs(self) -> list[str]:
        return [argv[0] for argv, _ in self.calls]

    def has(self, *words: str) -> bool:
        return any(all(word in argv for word in words) for argv, _ in self.calls)


def _out(argv: list[str], env: Mapping[str, str] | None = None) -> str:
    out: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        if stream is Stream.STDOUT:
            out.append(line)

    SubprocessRunner().run(argv, env=env, timeout=60, on_line=keep)
    return "\n".join(out)


def git(cwd: Path, *args: str) -> str:
    return _out(["git", "-C", str(cwd), *args], GIT_ENV)


def mint(path: Path) -> str:
    """An age key at ``path`` (0600); its public part."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    SubprocessRunner().run(
        ["age-keygen", "-o", str(path)],
        timeout=60,
        on_line=lambda stream, line, cut: None,
    )
    path.chmod(0o600)
    return _out(["age-keygen", "-y", str(path)])


def box_key(root: Path) -> str:
    return mint(root / AGE_KEY)


def passport(version: int = 7, server: str = SERVER) -> Data:
    data = passport_example()
    data["version"] = version
    server_part = data["server"]
    assert isinstance(server_part, dict)
    server_part["name"] = server
    data["asked"] = {stack: dict(values) for stack, values in SECRET_VALUES.items()}
    return data


def encrypt(tmp: Path, data: Data, *publics: str) -> str:
    plain = tmp / "plain.yaml"
    plain.write_text(yaml.safe_dump(data, sort_keys=False))
    try:
        return _out(["sops", "--encrypt", "--age", ",".join(publics), str(plain)])
    finally:
        plain.unlink()


PANEL = "https://panel.test"


def registered(root: Path, server: str = SERVER) -> Registration:
    """The box at ``root`` registered in ``PANEL`` as ``server``: its key and
    its registration, as ``pridem register`` leaves them."""
    home = root / BOX_HOME
    if not identity.key_path(home).exists():
        identity.mint_key(home)
    registration = Registration(
        box_id="box-1",
        server_name=server,
        agent_url=f"{PANEL}/agent/v1/",
        heartbeat_s=30,
        full_state_s=300,
        poll_s=60,
        panel=PANEL,
        registered_at="2026-10-27T00:00:00Z",
    )
    if identity.read_registration(home) is None:
        identity.write_registration(home, registration)
    return registration


class PassportPanel:
    """The Panel's side of ``GET passport`` for the box at ``root``: the
    signature checked by the box's public half, then the passport it holds
    (``put``), ``passport-none`` when it holds none, or what a test planted --
    an answer of its own (``answer``) or no answer (``away``)."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.passport: str | None = None
        self.answer: Answer | None = None
        self.away: Cause | None = None
        self.asked: list[tuple[str, str]] = []

    def put(self, text: str) -> None:
        self.passport = text

    def request(
        self,
        method: str,
        url: str,
        body: bytes,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Answer:
        self.asked.append((method, url))
        if self.away is not None:
            raise PanelUnreachable(self.away)
        seed = identity.load_seed(self.root / BOX_HOME, os.geteuid())
        found = signed_headers(headers)
        message = signing_string(method, urlsplit(url).path, found.time, body)
        public = base64.b64decode(identity.public_key(seed))
        Ed25519PublicKey.from_public_bytes(public).verify(
            base64.b64decode(found.signature), message.encode("utf-8")
        )
        assert found.box == "box-1" and urlsplit(url).path == "/agent/v1/passport"
        if self.answer is not None:
            return self.answer
        if self.passport is None:
            refusal = Refusal(code="passport-none").model_dump_json()
            return Answer(404, refusal.encode())
        delivery = PassportDelivery(passport=self.passport).model_dump_json()
        return Answer(200, delivery.encode())


def run(
    steps: Sequence[Step], runner: Runner, mode: str = "install"
) -> tuple[PlanOutcome, ListSink]:
    ticks = count()
    sink = ListSink()
    outcome = Plan(
        [StackSteps("pridem-passport", steps, root=True)],
        mode=mode,  # type: ignore[arg-type]
        role="test",
        runner=runner,
        sink=sink,
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 10, 27, tzinfo=UTC),
    ).run()
    return outcome, sink


def panel_steps(
    root: Path,
    panel: PassportPanel,
    *,
    server: str = SERVER,
    wait_s: float = 0,
    sleep: Callable[[float], None] = lambda s: None,
    secrets: Secrets | None = None,
) -> tuple[Fetched, list[Step]]:
    """``fetch_passport`` of a box registered in ``panel`` as ``server``."""
    fetched = Fetched()
    fetch = FetchPassport(
        fetched,
        root,
        secrets=Secrets(()) if secrets is None else secrets,
        panel=PanelSource(
            registered(root, server),
            owner=os.geteuid(),
            requests=panel,
            now=lambda: datetime.now(UTC),
        ),
        wait_s=wait_s,
        poll_s=1,
        clock=iter(range(10**6)).__next__,
        sleep=sleep,
    )
    return fetched, [fetch]


def file_steps(
    root: Path, file: Path, *, ask: Ask | None = None
) -> tuple[Fetched, list[Step]]:
    fetched = Fetched()
    fetch = FetchPassport(fetched, root, secrets=Secrets(()), file=file, ask=ask)
    return fetched, [fetch]


def write_file(tmp: Path, data: Data, name: str = "given.yaml") -> Path:
    file = tmp / name
    file.write_text(yaml.safe_dump(data, sort_keys=False))
    return file


def failed(outcome: PlanOutcome) -> tuple[str, Mapping[str, Json]]:
    [record] = [r for r in outcome.steps if r.status == "failed"]
    assert record.reason is not None
    return record.reason.code, record.reason.params


def fact(outcome: PlanOutcome, name: str) -> Mapping[str, Json]:
    [record] = [r for r in outcome.steps if r.name == name]
    assert record.status == "ok", record.reason
    return record.verify


def mode_of(path: Path) -> str:
    return oct(path.stat().st_mode & 0o777)


def printed(sink: ListSink) -> str:
    return "\n".join(event.line for event in sink.lines())


def verdict_of(
    outcome: PlanOutcome,
    steps: Sequence[Step],
    fetched: Fetched,
    secrets: Secrets | None = None,
    verb: str = "install",
) -> Verdict:
    return build_verdict(
        outcome,
        run_id="2026-10-27T00:00:00Z-ab12",
        verb=verb,
        args={},
        actor={"type": "machine", "via": "local"},
        started=datetime(2026, 10, 27, tzinfo=UTC),
        finished=datetime(2026, 10, 27, tzinfo=UTC),
        passport_version=None if fetched.passport is None else fetched.passport.version,
        composition_before={"pridem": "0.0.0"},
        composition_after={"pridem": "0.0.0"},
        secrets=Secrets(()) if secrets is None else secrets,
        catalog=with_steps(ENGLISH, [(step.name, step.codes) for step in steps]),
    )


def never_ask(field: str, schema: Mapping[str, Json]) -> str | None:
    raise AssertionError(f"asked {field} of a complete passport")


# --- probes ---------------------------------------------------------------------


def test_probe_DM_13_passport_not_for_this_key_is_red_with_reason(
    tmp_path: Path,
) -> None:
    """Changed by DM-241: the passport comes from the Panel; not encrypted for
    the box's key, it is waited for and then red -- the box's key named, and
    shown. The pair: encrypted for the box as well, the same step is green."""
    root = tmp_path / "box"
    public = box_key(root)
    other = mint(tmp_path / "owner.key")
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), other))

    _, steps = panel_steps(root, panel)
    outcome, sink = run(steps, Recording())

    code, params = failed(outcome)
    assert code == "fetch_passport:not-recipient"
    assert params == {"public_key": public, "wait_s": 0}
    assert public in printed(sink)  # the box's key is shown
    assert not (root / PASSPORT_COPY).exists()
    # the pair: encrypted for the box as well, the same step is green
    panel.put(encrypt(tmp_path, passport(), other, public))
    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert fact(outcome, "fetch_passport")["source"] == "panel"


def test_probe_DM_13_verdict_version_is_the_passport_field_ops_commit_in_state(
    tmp_path: Path,
) -> None:
    """Changed by DM-241: the ops repository and its commit are gone; the
    version of the verdict and of ``state.json`` is still the passport's own
    field, and the state carries no ``ops_commit``."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=9), public))
    assert state().passport_version != 9  # the version comes from the passport

    fetched, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording())

    assert outcome.code is ExitCode.OK, outcome.steps
    assert fact(outcome, "fetch_passport")["version"] == 9
    assert "ops_commit" not in fact(outcome, "fetch_passport")
    verdict = verdict_of(outcome, steps, fetched)
    assert verdict.passport_version == 9
    box = Box(tmp_path / "pridem")
    with box.lock("probe"):
        box.write_state(with_passport(state(), fetched))
        written = box.read_state()
    assert written is not None
    assert written.passport_version == 9
    assert "ops_commit" not in written.model_dump_json()


def test_probe_DM_13_file_path_bypasses_ops_repo(tmp_path: Path) -> None:
    """A passport given as a file runs no command. Changed by DM-241: the pair
    is the Panel's passport -- it takes ``sops``, and nothing of git."""
    root = tmp_path / "box"
    given = write_file(tmp_path, passport(version=4))

    fetched, steps = file_steps(root, given)
    with FakeRunner() as runner:  # no command may run
        outcome, _ = run(steps, runner)

    assert outcome.code is ExitCode.OK, outcome.steps
    assert fact(outcome, "fetch_passport")["source"] == "file"
    assert mode_of(root / PASSPORT_COPY) == oct(0o600)
    assert fetched.passport is not None
    # the pair: from the Panel the same passport takes sops, never git
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=4), public))
    recording = Recording()
    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, recording)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert "sops" in recording.programs() and "git" not in recording.programs()


def test_a_copy_with_another_mode_is_red_and_left_as_it_is(tmp_path: Path) -> None:
    """DM-54: ``verify`` reads the copy's mode; a copy that is not 0600 is
    ``copy-mode`` and is never re-moded. The pair: the same copy at 0600 is
    green with no act."""
    root = tmp_path / "box"
    given = write_file(tmp_path, passport(version=4))
    _, steps = file_steps(root, given)
    with FakeRunner() as runner:
        assert run(steps, runner)[0].code is ExitCode.OK
    copy = root / PASSPORT_COPY
    copy.chmod(0o644)
    _, steps = file_steps(root, given)
    with FakeRunner() as runner:
        outcome, _ = run(steps, runner)
    assert failed(outcome) == (
        "fetch_passport:copy-mode",
        {"path": str(copy), "mode": oct(0o644)},
    )
    assert mode_of(copy) == oct(0o644)
    copy.chmod(0o600)
    _, steps = file_steps(root, given)
    with FakeRunner() as runner:
        outcome, _ = run(steps, runner)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert fact(outcome, "fetch_passport")["source"] == "file"


def test_probe_DM_13_install_asks_only_missing_fields(tmp_path: Path) -> None:
    root = tmp_path / "box"
    data = passport(version=5)
    product = data["product"]
    policies = data["policies"]
    assert isinstance(product, dict) and isinstance(policies, dict)
    del product["repo"]
    del policies["backup"]
    given = write_file(tmp_path, data)
    asked: list[str] = []
    answers = {
        "product.repo": "git@github.com:acme/app.git",
        "policies.backup.enabled": "false",
    }

    def ask(field: str, schema: Mapping[str, Json]) -> str | None:
        asked.append(field)
        return answers[field]

    _, steps = file_steps(root, given, ask=ask)
    outcome, _ = run(steps, FakeRunner())

    assert outcome.code is ExitCode.OK, outcome.steps
    assert asked == ["product.repo", "policies.backup.enabled"]
    copy = yaml.safe_load((root / PASSPORT_COPY).read_text())
    assert copy["product"]["repo"] == "git@github.com:acme/app.git"
    assert copy["policies"]["backup"] == {"enabled": False}
    assert copy["version"] == 5  # answers never change the version
    # the same version again: the answers come from the copy, nothing is asked
    _, steps = file_steps(root, given, ask=never_ask)
    outcome, _ = run(steps, FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    # the pair: a complete passport -- not one question
    _, steps = file_steps(
        tmp_path / "box2", write_file(tmp_path, passport(), "full.yaml"), ask=never_ask
    )
    outcome, _ = run(steps, FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps


def test_probe_DM_13_private_key_mode_0600_or_refuse(tmp_path: Path) -> None:
    """Changed by DM-241: the age key is minted at the registration
    (``age_key`` in the plan of ``register``); its mode is checked there --
    refused, never re-moded. The pair: 0600 is used as it is, no new key."""
    root = tmp_path / "box"
    box_key(root)
    key = root / AGE_KEY
    key.chmod(0o644)
    before = key.read_bytes()

    recording = Recording()
    outcome, _ = run([AgeKey(root)], recording, mode="command")

    code, params = failed(outcome)
    assert code == "age_key:key-mode"
    assert params == {"path": str(key), "mode": oct(0o644)}
    assert mode_of(key) == oct(0o644) and key.read_bytes() == before
    assert recording.calls == []  # refused before any command
    # the pair: 0600 is used as it is, no new key
    key.chmod(0o600)
    recording = Recording()
    outcome, _ = run([AgeKey(root)], recording, mode="command")
    assert fact(outcome, "age_key")["key_mode"] == oct(0o600)
    assert key.read_bytes() == before
    assert not recording.has("-o")


# --- the age key ----------------------------------------------------------------


def test_age_key_is_minted_once_and_its_public_part_printed(tmp_path: Path) -> None:
    """Changed by DM-241: the key is minted at the registration and its public
    half goes to the Panel with it -- printed once, as the age-keygen of the
    mint says; nobody adds it by hand, so no block asks for it."""
    root = tmp_path / "box"
    recording = Recording()
    outcome, _ = run([AgeKey(root)], recording, mode="command")
    key = root / AGE_KEY
    public = fact(outcome, "age_key")["public_key"]
    assert isinstance(public, str) and public.startswith("age1")
    assert mode_of(key) == oct(0o600) and mode_of(key.parent) == oct(0o700)
    assert recording.has("age-keygen", "-o")
    first = key.read_bytes()
    recording = Recording()
    outcome, _ = run([AgeKey(root)], recording, mode="command")
    assert fact(outcome, "age_key")["public_key"] == public
    assert key.read_bytes() == first and not recording.has("-o")


def test_age_key_bytes_are_fsynced_before_its_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DM-80: what ``age-keygen`` wrote is fsynced before the rename gives it
    its name, and the directory after it -- a power loss keeps no empty key."""
    order: list[str] = []
    fsync, replace = os.fsync, os.replace

    def watch_fsync(fd: int) -> None:
        order.append("fsync dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "fsync")
        fsync(fd)

    def watch_replace(src: object, dst: object) -> None:
        order.append(f"replace {Path(str(dst)).name}")
        replace(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "fsync", watch_fsync)
    monkeypatch.setattr(os, "replace", watch_replace)
    root = tmp_path / "box"
    outcome, _ = run([AgeKey(root)], Recording(), mode="command")
    assert fact(outcome, "age_key")["key_mode"] == oct(0o600)
    at = order.index(f"replace {AGE_KEY.name}")
    assert order[at - 1 : at + 2] == ["fsync", f"replace {AGE_KEY.name}", "fsync dir"]


def test_age_key_that_is_not_a_key_is_red(tmp_path: Path) -> None:
    root = tmp_path / "box"
    key = root / AGE_KEY
    key.parent.mkdir(parents=True)
    key.write_text("")
    key.chmod(0o600)
    outcome, _ = run([AgeKey(root)], Recording(), mode="command")
    assert failed(outcome) == ("age_key:key-unreadable", {"path": str(key)})
    assert key.read_text() == ""


# --- fetching -------------------------------------------------------------------


def test_waits_until_the_owner_adds_the_box(tmp_path: Path) -> None:
    """Changed by DM-241: the Panel adds the box's key (the registration gave
    it) -- until then the box waits, its key shown; a Panel that holds no
    passport for it yet is waited for the same way."""
    root = tmp_path / "box"
    public = box_key(root)
    owner = mint(tmp_path / "owner.key")
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), owner))
    polls: list[float] = []

    def panel_adds_the_box(seconds: float) -> None:
        polls.append(seconds)
        panel.put(encrypt(tmp_path, passport(), owner, public))

    _, steps = panel_steps(root, panel, wait_s=100, sleep=panel_adds_the_box)
    outcome, sink = run(steps, Recording())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert polls == [1]
    assert public in printed(sink)
    assert len(panel.asked) == 3  # check, act, act again after the pause
    # no passport at all yet: waited for as well
    second = tmp_path / "second"
    public = box_key(second)
    empty = PassportPanel(second)

    def panel_gets_it(seconds: float) -> None:
        empty.put(encrypt(tmp_path, passport(), public))

    _, steps = panel_steps(second, empty, wait_s=100, sleep=panel_gets_it)
    outcome, _ = run(steps, Recording())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert fact(outcome, "fetch_passport")["source"] == "panel"


def test_no_value_of_the_passport_leaves_the_step(tmp_path: Path) -> None:
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), public))
    recording = Recording()
    fetched, steps = panel_steps(root, panel)
    outcome, sink = run(steps, recording)
    seen = printed(sink) + verdict_of(outcome, steps, fetched).model_dump_json()
    seen += repr(recording.calls)
    assert not [secret for secret in SECRETS if secret in seen]
    assert outcome.code is ExitCode.OK, outcome.steps
    # the pair: the copy holds them all
    copy = (root / PASSPORT_COPY).read_text()
    assert all(secret in copy for secret in SECRETS)


def test_sops_runs_with_the_machines_whole_environment(tmp_path: Path) -> None:
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), public))
    recording = Recording()
    _, steps = panel_steps(root, panel)
    run(steps, recording)
    found = [env for argv, env in recording.calls if argv[0] == "sops"]
    assert len(found) == 2  # DM-241: check decrypts too, then act
    for env in found:
        assert env is not None
        assert env["HOME"] == str(root / KEYS)  # never root's ~/.ssh
        assert env["SOPS_AGE_KEY_FILE"] == str(root / AGE_KEY)
        assert set(env) == {"PATH", "LANG", "LC_ALL", "HOME", "SOPS_AGE_KEY_FILE"}
    sops = [argv for argv, _ in recording.calls if argv[0] == "sops"][0]
    assert "--output" in sops and str(root / AGE_KEY) not in sops


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("server", "name-mismatch"),
        ("rule", "invalid"),
        ("older", "version-back"),
        ("tampered", "damaged"),
        ("plain", "damaged"),
    ],
)
def test_a_bad_passport_leaves_the_copy_as_it_was(
    tmp_path: Path, change: str, code: str
) -> None:
    """Changed by DM-241: a passport of the Panel -- not in an ops repository
    (``not-in-ops`` and ``path-outside`` are gone with it); a version older
    than the copy is refused (``version-back``)."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    assert run(steps, Recording())[0].code is ExitCode.OK
    copy = (root / PASSPORT_COPY).read_bytes()
    bad = passport(version=6 if change == "older" else 8)
    if change == "server":
        bad = passport(version=8, server="box-two")
    if change == "rule":
        product = bad["product"]
        assert isinstance(product, dict)
        product["ref"] = "a..b"  # no name git takes: rule 4 (DM-248: a tag is one)
    text = encrypt(tmp_path, bad, public)
    if change == "tampered":
        text = text.replace("data:", "data:A", 1)
    if change == "plain":
        text = yaml.safe_dump(bad)
    panel.put(text)

    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording())

    assert failed(outcome)[0] == f"fetch_passport:{code}"
    assert (root / PASSPORT_COPY).read_bytes() == copy
    assert mode_of(root / PASSPORT_COPY) == oct(0o600)
    assert not list((root / PASSPORT_COPY).parent.glob("passport.yaml.*"))


def test_a_new_version_replaces_the_copy_and_names_the_previous(tmp_path: Path) -> None:
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    first = run(steps, Recording())[0]
    assert "previous" not in fact(first, "fetch_passport")
    panel.put(encrypt(tmp_path, passport(version=8), public))
    fetched, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording())
    assert fact(outcome, "fetch_passport")["previous"] == 7
    assert fact(outcome, "fetch_passport")["version"] == 8
    assert fetched.passport is not None and fetched.passport.version == 8


def test_the_same_passport_again_needs_no_act(tmp_path: Path) -> None:
    """Changed by DM-241: the Panel is asked and the answer decrypted in
    ``check``; the same passport -- no ``act``, so one request."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), public))
    _, steps = panel_steps(root, panel)
    run(steps, Recording())
    panel.asked.clear()
    recording = Recording()
    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, recording)
    assert outcome.code is ExitCode.OK, outcome.steps
    assert len(panel.asked) == 1 and recording.has("sops", "--decrypt")


def test_doctor_writes_no_copy(tmp_path: Path) -> None:
    """Replaces ``test_doctor_moves_no_head_of_the_ops_repository`` (DM-241):
    ``doctor`` reads the Panel's newer passport and names the fetch, the copy
    stays; the pair: install writes it."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(version=7), public))
    _, steps = panel_steps(root, panel)
    run(steps, Recording())
    before = (root / PASSPORT_COPY).read_bytes()
    panel.put(encrypt(tmp_path, passport(version=8), public))

    _, steps = panel_steps(root, panel)
    outcome, _ = run(steps, Recording(), mode="doctor")

    assert [item.reason.code for item in outcome.doctor_diff] == [
        "fetch_passport:fetch"
    ]
    assert (root / PASSPORT_COPY).read_bytes() == before
    # the pair: install writes it
    _, steps = panel_steps(root, panel)
    run(steps, Recording())
    assert yaml.safe_load((root / PASSPORT_COPY).read_text())["version"] == 8


def test_missing_open_mapping_is_red_without_a_question(tmp_path: Path) -> None:
    data = passport()
    del data["domains"]
    _, steps = file_steps(tmp_path / "box", write_file(tmp_path, data), ask=never_ask)
    outcome, _ = run(steps, FakeRunner())
    assert failed(outcome) == ("fetch_passport:missing", {"fields": ["domains"]})


def test_missing_fields_without_ask_are_red_with_the_list(tmp_path: Path) -> None:
    data = passport()
    server_part = data["server"]
    assert isinstance(server_part, dict)
    del server_part["role"]
    _, steps = file_steps(tmp_path / "box", write_file(tmp_path, data))
    outcome, _ = run(steps, FakeRunner())
    assert failed(outcome) == ("fetch_passport:missing", {"fields": ["server.role"]})
    assert not (tmp_path / "box" / PASSPORT_COPY).exists()


def test_an_empty_answer_is_red(tmp_path: Path) -> None:
    data = passport()
    product = data["product"]
    assert isinstance(product, dict)
    del product["repo"]
    _, steps = file_steps(
        tmp_path / "box", write_file(tmp_path, data), ask=lambda field, schema: ""
    )
    outcome, _ = run(steps, FakeRunner())
    assert failed(outcome) == ("fetch_passport:no-answer", {"field": "product.repo"})


def test_box_state_reads_without_the_ops_commit() -> None:
    """Changed by DM-241: ``state.json`` has no ``ops_commit`` at all -- one
    written with it is not of this machine's form."""
    raw = state().model_dump_json()
    assert "ops_commit" not in raw
    assert "ops_commit" not in BoxState.model_fields
    with pytest.raises(ValidationError):
        BoxState.model_validate_json(raw[:-1] + ', "ops_commit": "' + "a" * 40 + '"}')


def test_passport_steps_are_the_fetch_only(tmp_path: Path) -> None:
    """From a file or from the Panel: ``fetch_passport`` alone (DM-241: the
    age key is the registration's, the ops repository's key is gone)."""
    _, steps = passport_steps(tmp_path, secrets=Secrets(()), file=tmp_path / "p.yaml")
    assert [step.name for step in steps] == ["fetch_passport"]
    _, steps = panel_steps(tmp_path, PassportPanel(tmp_path))
    assert [step.name for step in steps] == ["fetch_passport"]
    modes: set[Mode] = {"install", "deploy", "reinstall"}
    assert all(step.modes == modes for step in steps)


def test_sops_128_with_a_key_that_does_not_read_is_not_waited_for(
    tmp_path: Path,
) -> None:
    root = tmp_path / "box"
    owner = mint(tmp_path / "owner.key")
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), owner))
    key = root / AGE_KEY
    key.parent.mkdir(parents=True)
    key.write_text("not a key\n")
    key.chmod(0o600)
    _, steps = panel_steps(root, panel, wait_s=100)
    outcome, _ = run(steps, Recording())
    assert failed(outcome) == ("fetch_passport:key-unreadable", {"path": str(key)})


class _ModeAfterSops(Recording):
    """Notes the mode of sops' ``--output`` file the moment sops is done."""

    def __init__(self) -> None:
        super().__init__()
        self.modes: list[str] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        expect: tuple[int, ...] = (0,),
        timeout: float,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        on_line: OnLine,
    ) -> Result:
        result = super().run(
            argv, expect=expect, timeout=timeout, cwd=cwd, env=env, on_line=on_line
        )
        if argv[0] == "sops":
            self.modes.append(mode_of(Path(argv[list(argv).index("--output") + 1])))
        return result


def test_the_decrypted_file_is_0600_from_the_start(tmp_path: Path) -> None:
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), public))
    old = os.umask(0o022)
    try:
        runner = _ModeAfterSops()
        _, steps = panel_steps(root, panel)
        outcome, _ = run(steps, runner)
    finally:
        os.umask(old)
    assert outcome.code is ExitCode.OK, outcome.steps
    # DM-241: decrypted in check and in act, 0600 both times
    assert runner.modes == [oct(0o600)] * 2


def test_fetch_passport_puts_the_passports_secrets_in_the_runs_set(
    tmp_path: Path,
) -> None:
    """DM-14: the run's one growing set knows the passport's secrets from
    ``verify`` of ``fetch_passport`` on; every later line is cleaned of them."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, passport(), public))
    secrets = Secrets(())
    assert all(secrets.text(secret) == secret for secret in SECRETS)
    _, steps = panel_steps(root, panel, secrets=secrets)
    outcome, _ = run(steps, Recording())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert all(secrets.text(secret) == "[redacted]" for secret in SECRETS)


TLS_CERT_BODY = "MIIBinventedTier1CertificateBody0001"
TLS_KEY_BODY = "MIIEinventedTier1PrivateKeyBody00002"
TLS_CERT = f"-----BEGIN CERTIFICATE-----\n{TLS_CERT_BODY}\n-----END CERTIFICATE-----\n"
TLS_KEY = f"-----BEGIN PRIVATE KEY-----\n{TLS_KEY_BODY}\n-----END PRIVATE KEY-----\n"


class _Echo(Step):
    """A later step of the run that prints the passport's TLS and puts it in
    its fact: what every sink must clean."""

    name = "echo"
    order = 4
    modes: frozenset[Mode] = frozenset({"install"})
    codes: ClassVar[dict[str, str]] = {"echo": "print the passport's TLS"}

    def check(self, ctx: StepContext) -> CheckResult:
        return CheckResult(True, local_code("echo"))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        for text in (TLS_CERT, TLS_KEY):
            ctx.on_line(Stream.STDOUT, text, False)
            for line in text.splitlines():
                ctx.on_line(Stream.STDERR, line, False)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        return Verified({"cert": TLS_CERT, "key_body": TLS_KEY_BODY})


def test_fetch_passport_puts_the_passports_tls_in_the_runs_set(tmp_path: Path) -> None:
    """DM-14 fix: ``policies.tls`` of a passport with ``ssl: provided`` enters
    the run's set at ``fetch_passport``; a later step that prints it leaves it
    neither in the console, nor in the journal, nor in the verdict."""
    data = passport()
    policies = data["policies"]
    assert isinstance(policies, dict)
    policies["ssl"] = "provided"
    policies["tls"] = {"cert": TLS_CERT, "key": TLS_KEY}
    secrets = Secrets(())
    fetched = Fetched()
    fetch = FetchPassport(
        fetched,
        tmp_path / "box",
        secrets=secrets,
        file=write_file(tmp_path, data),
    )
    steps: list[Step] = [fetch, _Echo()]
    console = io.StringIO()
    journal = tmp_path / "journal.jsonl"
    journal.touch()
    to_console, to_journal = (
        ConsoleSink(console, secrets),
        JournalSink(journal, secrets),
    )
    raw = ListSink()

    class All:
        def emit(self, event: Event) -> None:
            raw.emit(event)
            to_console.emit(event)
            to_journal.emit(event)

    ticks = count()
    outcome = Plan(
        [StackSteps("pridem-passport", steps, root=True)],
        mode="install",
        role="test",
        runner=FakeRunner(),
        sink=All(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 10, 31, tzinfo=UTC),
    ).run()
    to_journal.close()

    assert outcome.code is ExitCode.OK, outcome.steps
    verdict = verdict_of(outcome, steps, fetched, secrets).model_dump_json()
    pieces = (TLS_CERT, TLS_KEY, TLS_CERT_BODY, TLS_KEY_BODY)
    for seen in (console.getvalue(), journal.read_text(), verdict):
        assert not [piece for piece in pieces if piece in seen]
    # the pair: the values were there to clean, and they are in the run's set
    assert TLS_KEY_BODY in printed(raw) and TLS_CERT_BODY in printed(raw)
    assert all(secrets.text(piece) == "[redacted]" for piece in pieces)


# --- DM-50 fix: doctor sees the passport install would apply -------------------


def _web_product() -> Product:
    made = PRIMER_YAML.validate_python(
        {
            "schema": 1,
            "name": "blank",
            "kind": "product",
            "stacks": {
                "blank": {
                    "compose": "docker-compose.yml",
                    "app": {
                        "service": "app",
                        "port": 8000,
                        "health": "/h",
                        "ready": "/r",
                    },
                    "frontend": {"service": "frontend", "port": 80},
                }
            },
            "env": {"API_BASE_URL": {"source": "passport", "key": "domains.api"}},
            "host": {
                "domains": ["frontend", "api"],
                "routes": {
                    "frontend": {"to": "frontend:80"},
                    "api": {"to": "app:8000"},
                },
            },
            "report": {"health": "/h", "ready": "/r", "logs": "json", "junit": True},
        }
    )
    assert isinstance(made, Product)
    return made


def _web_passport(version: int, api: str) -> Data:
    data = passport(version=version)
    data["domains"] = {"frontend": "blank.example.org", "api": api}
    return data


def _ladder(
    root: Path, panel: PassportPanel, secrets: Secrets, depth: int = 3
) -> tuple[Fetched, list[StackSteps]]:
    """The first ``depth`` stacks of passport -> render_env -> nginx."""
    fetched, first = panel_steps(root, panel, secrets=secrets)
    made = _web_product()
    render = RenderEnv(
        made,
        product=made,
        fetched=fetched,
        secrets=secrets,
        memory=SeamMemory(),
        root=root,
    )
    nginx = Nginx(made, fetched=fetched, secrets=secrets, root=root)
    rendering: list[Step] = [render]
    serving: list[Step] = [nginx]
    parts = [("passport", first), ("blank", rendering), ("edge", serving)][:depth]
    stacks = [
        StackSteps(name, steps, root=index == len(parts) - 1)
        for index, (name, steps) in enumerate(parts)
    ]
    return fetched, stacks


def _plan(stacks: list[StackSteps], mode: str) -> PlanOutcome:
    ticks = count()
    return Plan(
        stacks,
        mode=mode,  # type: ignore[arg-type]
        role="test",
        runner=Recording(),
        sink=ListSink(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 11, 1, tzinfo=UTC),
    ).run()


def test_doctor_after_fetch_passport_records_no_exception(tmp_path: Path) -> None:
    """DM-50 fix: in doctor no verify fills ``Fetched``; ``check`` of
    ``fetch_passport`` does, so the steps after it check, not crash."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, _web_passport(7, "api.blank.example.org"), public))
    _, stacks = _ladder(root, panel, Secrets(()), depth=1)
    assert _plan(stacks, "install").code is ExitCode.OK  # the copy is on the box

    fetched, stacks = _ladder(root, panel, Secrets(()))
    outcome = _plan(stacks, "doctor")

    assert [r for r in outcome.steps if r.reason is not None] == []
    assert sorted(d.reason.code for d in outcome.doctor_diff) == [
        "nginx:render",
        "render_env:render",
    ]
    assert fetched.passport is not None and fetched.passport.version == 7


def test_doctor_sees_the_newer_ops_passport_not_the_copy(tmp_path: Path) -> None:
    """The pair: a newer passport in the Panel (not yet applied): doctor
    renders what install would -- the new one. Changed by DM-241: from the
    Panel, not the ops repository."""
    root = tmp_path / "box"
    public = box_key(root)
    panel = PassportPanel(root)
    panel.put(encrypt(tmp_path, _web_passport(7, "api.blank.example.org"), public))
    _, stacks = _ladder(root, panel, Secrets(()), depth=2)
    assert _plan(stacks, "install").code is ExitCode.OK  # copy and .env of v7
    panel.put(encrypt(tmp_path, _web_passport(8, "api.new.example.org"), public))

    fetched, stacks = _ladder(root, panel, Secrets(()), depth=2)
    outcome = _plan(stacks, "doctor")

    assert [r for r in outcome.steps if r.reason is not None] == []
    assert fetched.passport is not None and fetched.passport.version == 8
    assert fetched.passport.domains["api"] == "api.new.example.org"
    # the .env of v7 is not what v8 renders: render_env would act
    assert [d.reason.code for d in outcome.doctor_diff] == [
        "fetch_passport:fetch",
        "render_env:render",
    ]


def test_doctor_without_a_decryption_is_red_by_code_not_by_exception(
    tmp_path: Path,
) -> None:
    """``check`` that reaches no decryption leaves ``Fetched`` empty: the steps
    after it are red with their own code. Changed by DM-241: the Panel holds
    no passport for the box yet."""
    root = tmp_path / "box"
    box_key(root)
    panel = PassportPanel(root)
    _, stacks = _ladder(root, panel, Secrets(()))
    outcome = _plan(stacks, "doctor")  # nothing fetched, no copy yet
    codes = [r.reason.code for r in outcome.steps if r.reason is not None]
    assert codes == ["render_env:no-passport", "nginx:no-passport"]


# --- DM-50 fix 3: in doctor the passport's secrets are in the set from check ---


class _PrintsInCheck(Step):
    """A later step whose ``check`` prints the passport's ``asked`` and ``tls``
    and names one in what it would do -- in doctor nothing else adds them."""

    name = "echo_check"
    order = 4
    modes: frozenset[Mode] = frozenset({"install", "deploy", "reinstall"})
    codes: ClassVar[dict[str, str]] = {"would": "would use {value}"}

    def __init__(self, fetched: Fetched) -> None:
        self.fetched = fetched

    def check(self, ctx: StepContext) -> CheckResult:
        passport = self.fetched.passport
        assert passport is not None, "fetch_passport's check filled Fetched"
        asked = [
            v.get_secret_value() for s in passport.asked.values() for v in s.values()
        ]
        tls = passport.policies.tls
        assert tls is not None
        for value in [*asked, tls.cert.get_secret_value(), tls.key.get_secret_value()]:
            ctx.on_line(Stream.STDOUT, value, False)
        return CheckResult(True, local_code("would", {"value": asked[0]}))

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        raise AssertionError("doctor runs no act")

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        raise AssertionError("doctor runs no verify")


def test_doctor_cleans_the_passports_secrets_read_in_check(tmp_path: Path) -> None:
    data = passport()
    policies = data["policies"]
    assert isinstance(policies, dict)
    policies["ssl"] = "provided"
    policies["tls"] = {"cert": TLS_CERT, "key": TLS_KEY}
    secrets = Secrets(())
    fetched = Fetched()
    fetch = FetchPassport(
        fetched,
        tmp_path / "box",
        secrets=secrets,
        file=write_file(tmp_path, data),
    )
    steps: list[Step] = [fetch, _PrintsInCheck(fetched)]
    console = io.StringIO()
    journal = tmp_path / "journal.jsonl"
    journal.touch()
    to_console, to_journal = (
        ConsoleSink(console, secrets),
        JournalSink(journal, secrets),
    )
    raw = ListSink()

    class All:
        def emit(self, event: Event) -> None:
            raw.emit(event)
            to_console.emit(event)
            to_journal.emit(event)

    ticks = count()
    outcome = Plan(
        [StackSteps("pridem-passport", steps, root=True)],
        mode="doctor",
        role="test",
        runner=FakeRunner(),
        sink=All(),
        clock=lambda: float(next(ticks)),
        now=lambda: datetime(2026, 11, 1, tzinfo=UTC),
    ).run()
    to_journal.close()

    assert [d.reason.code for d in outcome.doctor_diff] == [
        "fetch_passport:copy",
        "echo_check:would",
    ]
    verdict = verdict_of(outcome, steps, fetched, secrets, "doctor").model_dump_json()
    pieces = (*SECRETS, TLS_CERT_BODY, TLS_KEY_BODY)
    for seen in (console.getvalue(), journal.read_text(), verdict):
        assert not [piece for piece in pieces if piece in seen]
    # the pair: the raw lines carried them -- there was something to clean
    assert all(piece in printed(raw) for piece in (*SECRETS, TLS_KEY_BODY))


# --- DM-52: the server's name ---------------------------------------------------


@pytest.mark.parametrize(
    "server", ["../x", "a/b", "Box-one", "", "-a", "a-", "a" * 64, "box one", "box.one"]
)
def test_a_server_name_that_is_not_a_label_is_refused_before_any_command(
    tmp_path: Path, server: str
) -> None:
    """Changed by DM-241: the name is the registration's -- one that is not a
    label is no registration (the model refuses it), and no step is made."""
    with pytest.raises(ValidationError):
        registered(tmp_path, server)


@pytest.mark.parametrize("server", ["box-one", "a", "a" * 63, "0", "aivis-test"])
def test_a_label_is_a_server_name(tmp_path: Path, server: str) -> None:
    _, [fetch] = panel_steps(tmp_path, PassportPanel(tmp_path), server=server)
    assert isinstance(fetch, FetchPassport) and fetch.panel is not None
    assert fetch.panel.registration.server_name == server
    # the pair: a passport from a file names no server beforehand
    assert (
        FetchPassport(
            Fetched(), tmp_path, secrets=Secrets(()), file=tmp_path / "f"
        ).panel
        is None
    )


def test_fetch_passport_declares_the_codes_of_the_panel() -> None:
    """Changed by DM-241: was the code of a remote commit of the ops
    repository; the Panel's codes now."""
    for code in ("panel-unreachable", "passport-none", "version-back"):
        assert code in FetchPassport.codes
    assert "not-a-commit" not in FetchPassport.codes


def test_age_key_directory_found_wider_is_made_0700(tmp_path: Path) -> None:
    """DM-80: ``keys/`` of the age key is 0700 whatever it was found as."""
    root = tmp_path / "box"
    (root / AGE_KEY).parent.mkdir(parents=True)
    (root / AGE_KEY).parent.chmod(0o755)
    outcome, _ = run([AgeKey(root)], Recording(), mode="command")
    assert fact(outcome, "age_key")["key_mode"] == oct(0o600)
    assert mode_of((root / AGE_KEY).parent) == oct(0o700)


# --- DM-80 FIX: the copy's directory is 0700 in check and in act alike --------


def _wide_home(root: Path) -> Path:
    home = (root / PASSPORT_COPY).parent
    home.mkdir(parents=True)
    home.chmod(0o755)
    return home


def test_check_makes_the_copy_directory_0700(tmp_path: Path) -> None:
    """``check`` writes its scratch beside the copy: the directory is 0700
    whatever it was found as, before anything is written there."""
    root = tmp_path / "box"
    home = _wide_home(root)
    given = write_file(tmp_path, passport(version=4))
    _, [step] = file_steps(root, given)
    with FakeRunner() as runner:
        ctx = StepContext(runner, "install", "test", "x", lambda *_: None, Interrupt())
        step.check(ctx)
    assert mode_of(home) == oct(0o700)


def test_act_makes_the_copy_directory_0700(tmp_path: Path) -> None:
    root = tmp_path / "box"
    home = _wide_home(root)
    given = write_file(tmp_path, passport(version=4))
    _, [step] = file_steps(root, given)
    with FakeRunner() as runner:
        ctx = StepContext(runner, "install", "test", "x", lambda *_: None, Interrupt())
        step.act(ctx, CheckResult(True, local_code("copy", {"file": str(given)})))
    assert mode_of(home) == oct(0o700)
    assert mode_of(root / PASSPORT_COPY) == oct(0o600)


# --- DM-131: a passport file of the same version keeps the answers ------------


ANSWER = "invented-meet-secret-answered"
OWNERS = "invented-meet-secret-owner-01"
TELEGRAM = SECRET_VALUES["comms"]["TELEGRAM_BOT_TOKEN"]
"""What render_env asked and wrote to the copy (16+ characters, no form of a
real key)."""


def _answered(root: Path, **more: object) -> None:
    """The box answered: what render_env writes to the copy (``rewrite_copy``)."""
    data = copy_data(root)
    asked = data["asked"]
    assert isinstance(asked, dict)
    asked.setdefault("aivis", {})["MEET_JWT_SECRET"] = ANSWER
    asked["comms"]["MAILGUN_API_KEY"] = "primer-switched-off"  # an option off
    for path, value in more.items():
        node: dict[str, object] = data
        *parents, leaf = path.split("__")
        for part in parents:
            child = node.setdefault(part, {})
            assert isinstance(child, dict)
            node = child
        node[leaf] = value
    rewrite_copy(root, data)


def _source(version: int) -> Data:
    """The owner's file: no answer to what the box was asked."""
    data = passport(version=version)
    asked = data["asked"]
    assert isinstance(asked, dict)
    del asked["aivis"]["MEET_JWT_SECRET"]
    del asked["comms"]["MAILGUN_API_KEY"]
    return data


def _render_env_asks(passport_: Passport, tmp: Path) -> list[str]:
    """What render_env would ask: the stack's keys its passport has not."""
    from env_support import product

    from pridem.stacks.env import resolve
    from pridem.stacks.seams import SeamMemory

    tmp.mkdir(parents=True, exist_ok=True)
    stack = product(tmp, {"MEET_JWT_SECRET": {"source": "asked"}})
    return resolve(stack, stack, passport_, {}, SeamMemory()).missing


def test_probe_DM_131_a_passport_file_of_the_same_version_keeps_the_answers(
    tmp_path: Path,
) -> None:
    """DM-131 (found on goodo-test 22.11): the box asked a secret and wrote it to
    its copy; ``install``/``update --passport`` with the same file of the same
    version keeps it -- in the copy, in the run's passport, nothing for
    render_env to ask, ``doctor`` has nothing to do; the literal of an option
    that is off stays too. The pair: a new version asks again."""
    root = tmp_path / "box"
    given = write_file(tmp_path, _source(5))
    outcome, _ = run(file_steps(root, given)[1], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    _answered(root)
    fetched, steps = file_steps(root, given, ask=never_ask)
    outcome, _ = run(steps, FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    copy = yaml.safe_load((root / PASSPORT_COPY).read_text())
    assert copy["asked"]["aivis"]["MEET_JWT_SECRET"] == ANSWER
    assert copy["asked"]["comms"]["MAILGUN_API_KEY"] == "primer-switched-off"
    assert fetched.passport is not None
    assert _render_env_asks(fetched.passport, tmp_path / "p1") == []
    doctor, _ = run(file_steps(root, given)[1], FakeRunner(), mode="doctor")
    assert doctor.doctor_diff == (), doctor.doctor_diff
    # the pair: a new version -- the answer is not carried, render_env asks
    fetched, steps = file_steps(root, write_file(tmp_path, _source(6), "v6.yaml"))
    outcome, _ = run(steps, FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    assert fetched.passport is not None
    assert _render_env_asks(fetched.passport, tmp_path / "p2") == [
        "asked.aivis.MEET_JWT_SECRET"
    ]


def test_the_passport_s_word_wins_over_the_copy_s(tmp_path: Path) -> None:
    """M3: the same key in the file and in the copy, other values -- the file's
    (the copy is a cache); M4: by key -- a stack with some answers in the file
    keeps the copy's others."""
    root = tmp_path / "box"
    source = _source(5)
    asked = source["asked"]
    assert isinstance(asked, dict)
    asked["aivis"]["MEET_JWT_SECRET"] = OWNERS
    given = write_file(tmp_path, source)
    run(
        file_steps(root, write_file(tmp_path, _source(5), "first.yaml"))[1],
        FakeRunner(),
    )
    _answered(root)
    outcome, _ = run(file_steps(root, given, ask=never_ask)[1], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    copy = yaml.safe_load((root / PASSPORT_COPY).read_text())
    assert copy["asked"]["aivis"]["MEET_JWT_SECRET"] == OWNERS
    assert copy["asked"]["comms"]["MAILGUN_API_KEY"] == "primer-switched-off"
    assert copy["asked"]["comms"]["TELEGRAM_BOT_TOKEN"] == TELEGRAM


def test_params_domains_and_edition_render_env_wrote_are_kept(tmp_path: Path) -> None:
    """M5: what render_env asks besides ``asked`` -- a parameter, a domain, the
    edition -- is kept from the copy of the same version too."""
    root = tmp_path / "box"
    source = _source(5)
    del source["edition"]  # the box was asked it
    given = write_file(tmp_path, source)
    run(file_steps(root, given)[1], FakeRunner())
    _answered(
        root,
        params__aivis__ASKED_PARAM="an answered parameter",
        domains__extra="extra.example.org",
        edition="full",
    )
    outcome, _ = run(file_steps(root, given, ask=never_ask)[1], FakeRunner())
    assert outcome.code is ExitCode.OK, outcome.steps
    copy = yaml.safe_load((root / PASSPORT_COPY).read_text())
    assert copy["params"]["aivis"]["ASKED_PARAM"] == "an answered parameter"
    assert copy["domains"]["extra"] == "extra.example.org"
    assert copy["edition"] == "full"
