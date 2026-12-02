"""Probes of DM-242, tier 1: the Panel's command on a box connected before
connects it anew -- ``register --reconnect``.

The Panel is ``FakePanel`` of ``identity_support``: one server per token.
``age-keygen`` runs for real (``AgeRunner``); ``systemctl`` of the agent's
service is a strict scenario: a command it does not name fails the test.
"""

import json
from pathlib import Path

import pytest
from identity_support import (
    OTHER_TOKEN,
    SERVER_NAME,
    TOKEN,
    FakePanel,
    box_root,
    register,
    with_passport,
)
from state_support import state

from pridem import identity
from pridem.identity import Cursor, agent_lock, read_cursor, write_cursor
from pridem.runner import FakeCall, Stream
from pridem.steps.agent_service import UNIT
from pridem.steps.git import KEYS
from pridem.steps.identity import Register
from pridem.steps.passport import AGE_KEY, PASSPORT_COPY

NEW = "payments-dev"
"""The server the new token was issued for: another than the old one."""

RUNS = ("2026-11-20T10:00:00Z-aaaa", "2026-11-21T10:00:00Z-bbbb")


def _state(answer: str, code: int) -> FakeCall:
    return FakeCall(
        ("systemctl", "is-active", UNIT),
        code=code,
        lines=((Stream.STDOUT, answer),),
    )


STOP = FakeCall(("systemctl", "stop", UNIT))
RUNNING = (_state("active", 0), STOP)
STOPPED = (_state("inactive", 3),)


def _connected(fs_root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A box connected before: its registration, the agent's cursor, the
    passport's copy, an ops repository of ``--ops`` and runs in history."""
    with_passport(fs_root)
    ran = register(fs_root, monkeypatch, FakePanel())
    assert ran.code == 0, ran.err
    home = box_root(fs_root)
    for run in RUNS:  # older than the register's own run of today
        (home / "history" / f"{run}.json").write_text("{}")
    write_cursor(home, Cursor(through=RUNS[0]))
    ops = home / "ops" / "git"
    ops.mkdir(parents=True)
    (ops / "HEAD").write_text("ref: refs/heads/main\n")
    keys = fs_root / KEYS  # the age key is there: the registration minted it
    for name in OLD_KEYS:
        (keys / name).write_text(f"{name} -- a key of the old product\n")
    (keys / "ssh_config").write_text(
        "".join(
            f"Host {alias}\n  HostName github.com\n  IdentityFile {keys / alias}\n"
            for alias in ("github.com-aivis-one-velo", "github.com-acme-ops")
        )
    )
    (keys / "known_hosts.github").write_text("github.com ssh-ed25519 AAAA\n")
    return home


OLD_KEYS = (
    "github.com-aivis-one-velo",
    "github.com-aivis-one-velo.pub",
    "github.com-acme-ops",  # ops_key of a box of --ops
    "github.com-acme-ops.pub",
)
"""The deploy keys of the old product and the ops repository's key."""


def _newest_before(home: Path) -> str:
    return sorted(p.stem for p in (home / "history").glob("*.json"))[-1]


def _panel() -> FakePanel:
    """The Panel of the new token -- the old server's record is gone."""
    return FakePanel(servers={OTHER_TOKEN: NEW})


def test_probe_DM_242_reconnect_forgets_the_old_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new token registers the box; at the Panel's 201 the old
    connection goes -- the running agent stopped, the passport's copy and the
    ops repository removed, every key of access to a repository and its block
    of ``ssh_config`` removed (the owner's word 02.12), the cursor ``through``
    the newest run before -- and the new registration takes the old one's
    place. The box's key and its age key stay."""
    home = _connected(tmp_path, monkeypatch)
    key = identity.key_path(home).read_bytes()
    age = (tmp_path / AGE_KEY).read_bytes()
    through = _newest_before(home)
    panel = _panel()

    ran = register(
        tmp_path,
        monkeypatch,
        panel,
        token=OTHER_TOKEN,
        argv=("--reconnect",),
        calls=RUNNING,
    )

    assert ran.code == 0, ran.err
    kept = identity.read_registration(home)
    assert kept is not None and (kept.box_id, kept.server_name) == ("box-1", NEW)
    fact = ran.fact("register")
    assert fact["server_name"] == NEW
    assert fact["forgot"] == {
        "agent": "active",
        "copy": True,
        "ops": True,
        "keys": sorted([*OLD_KEYS, "known_hosts.github", "ssh_config"]),
        "through": through,
    }
    assert sorted(p.name for p in (tmp_path / KEYS).iterdir()) == ["age.key"]
    assert "a key of the old product" not in ran.out  # names only, no text
    assert not (tmp_path / PASSPORT_COPY).exists()
    assert not (home / "ops").exists()
    assert read_cursor(home) == Cursor(through=through)
    assert identity.key_path(home).read_bytes() == key
    assert (tmp_path / AGE_KEY).read_bytes() == age
    sent = panel.received[0].json()
    assert str(sent["age_key_public"]).startswith("age1")


def test_probe_DM_242_an_old_registration_without_age_key_reconnects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A box of a machine before DM-241: a registration of the old form (no
    ``server_name``), no age key, the agent stopped. It is forgotten unread;
    the age key is minted and goes to the Panel; the box is the new
    server's."""
    home = box_root(tmp_path)
    identity.mint_key(home)
    identity.registration_path(home).write_text(
        json.dumps(
            {
                "box_id": "velo-dev-old",
                "agent_url": "https://api.primer.team/agent/v1/",
                "heartbeat_s": 30,
                "full_state_s": 300,
                "poll_s": 60,
                "panel": "https://api.primer.team",
                "registered_at": "2026-11-10T00:00:00Z",
            }
        )
    )
    with pytest.raises(identity.RegistrationDamaged):
        identity.read_registration(home)  # this machine does not read it
    assert not (tmp_path / AGE_KEY).exists()
    panel = _panel()

    ran = register(
        tmp_path,
        monkeypatch,
        panel,
        token=OTHER_TOKEN,
        argv=("--reconnect",),
        calls=STOPPED,
    )

    assert ran.code == 0, ran.err
    assert (tmp_path / AGE_KEY).exists()
    assert (
        ran.fact("age_key")["public_key"] == panel.received[0].json()["age_key_public"]
    )
    kept = identity.read_registration(home)
    assert kept is not None and kept.server_name == NEW
    assert ran.fact("register")["forgot"] == {
        "agent": "inactive",
        "copy": False,
        "ops": False,
        "keys": [],  # the age key, just minted, stays
    }


@pytest.mark.parametrize("found", ["state.json", "kept-volumes.json", "stack"])
def test_probe_DM_242_a_box_with_its_product_does_not_reconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, found: str
) -> None:
    """A product on the box -- ``state.json``, the volumes ``destroy`` kept,
    an ``/opt/<stack>`` with the machine's mark -- each alone: red
    ``product-on-box`` before any request, nothing forgotten. The pair: the
    same box after ``destroy --all`` connects anew."""
    home = _connected(tmp_path, monkeypatch)
    registration = identity.registration_path(home).read_bytes()
    if found == "stack":
        stack = tmp_path / "opt" / "blank"
        stack.mkdir(parents=True)
        (stack / ".pridem").write_text("blank\n")
        planted = stack
    else:
        planted = home / found
        planted.write_text(
            state().model_dump_json(by_alias=True) if found == "state.json" else "{}"
        )
    panel = _panel()

    ran = register(
        tmp_path, monkeypatch, panel, token=OTHER_TOKEN, argv=("--reconnect",)
    )

    assert ran.code == 1 and ran.reason("register") == "register:product-on-box"
    reason = ran.step("register")["reason"]
    assert isinstance(reason, dict)
    assert reason["found"] == ([str(planted)] if found == "stack" else [found])
    assert "destroy --all first" in Register.codes["product-on-box"]
    assert panel.received == []
    assert identity.registration_path(home).read_bytes() == registration
    assert (tmp_path / PASSPORT_COPY).exists() and (home / "ops").exists()
    # the pair: what destroy --all takes off is gone
    if planted.is_dir():
        (planted / ".pridem").unlink()
        planted.rmdir()
    else:
        planted.unlink()
    ran = register(
        tmp_path,
        monkeypatch,
        panel,
        token=OTHER_TOKEN,
        argv=("--reconnect",),
        calls=RUNNING,
    )
    assert ran.code == 0, ran.err


def test_a_refused_new_token_forgets_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The point of no return is the Panel's 201: a token it refuses leaves
    the old connection whole -- the agent not stopped (no ``systemctl`` at
    all), the copy, the ops repository, the cursor and the registration as
    they were."""
    home = _connected(tmp_path, monkeypatch)
    registration = identity.registration_path(home).read_bytes()
    panel = FakePanel(servers={})  # the token is no token of this Panel

    ran = register(
        tmp_path, monkeypatch, panel, token=OTHER_TOKEN, argv=("--reconnect",)
    )

    assert ran.code == 1 and "register:token-unknown" in ran.out
    assert identity.registration_path(home).read_bytes() == registration
    assert (tmp_path / PASSPORT_COPY).exists() and (home / "ops").exists()
    assert read_cursor(home) == Cursor(through=RUNS[0])


def test_an_agent_that_holds_its_lock_after_its_stop_is_red(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The agent's lock still held after the service's stop: red
    ``agent-running`` -- the cursor is the agent's to write while it runs;
    the old registration stays, nothing more is removed."""
    home = _connected(tmp_path, monkeypatch)
    registration = identity.registration_path(home).read_bytes()
    with agent_lock(home):
        ran = register(
            tmp_path,
            monkeypatch,
            _panel(),
            token=OTHER_TOKEN,
            argv=("--reconnect",),
            calls=RUNNING,
        )
    assert ran.code == 1 and "register:agent-running" in ran.out
    assert identity.registration_path(home).read_bytes() == registration
    assert (tmp_path / PASSPORT_COPY).exists()


def test_without_reconnect_a_registered_box_is_already(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``pridem register`` by hand on a registered box: ``already``, the way
    to connect it anew named; the Panel not asked."""
    _connected(tmp_path, monkeypatch)
    panel = _panel()
    ran = register(tmp_path, monkeypatch, panel, token=OTHER_TOKEN)
    assert ran.code == 1 and ran.reason("register") == "register:already"
    assert "register --reconnect" in Register.codes["already"]
    assert panel.received == []


def test_a_box_never_registered_registers_with_reconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--reconnect`` on a box with no registration is a first registration:
    no guard, nothing forgotten, no ``systemctl``."""
    with_passport(tmp_path)
    ran = register(
        tmp_path, monkeypatch, FakePanel(), token=TOKEN, argv=("--reconnect",)
    )
    assert ran.code == 0, ran.err
    assert "forgot" not in ran.fact("register")
    assert ran.fact("register")["server_name"] == SERVER_NAME
    assert (tmp_path / PASSPORT_COPY).exists()
