"""The sixth step of ``install.sh``, the agent (DM-143), on the stubs of
``test_install_output``: the installed ``pridem`` is a stub that keeps the
arguments of every call but ``version`` and the token it got in its
environment.

The one-time token comes in the environment alone: it reaches ``pridem
register`` through it, and no argument, no line of the screen, no line of the
install's log carries it.
"""

from pathlib import Path

from test_install_output import _install

TOKEN = "first-contact-token-0f9e8d7c6b5a"  # noqa: S105 -- a marker


def _box(tmp: Path, *files: str) -> Path:
    """The box before the command: ``files`` under ``/opt/pridem``."""
    home = tmp / "root" / "opt" / "pridem"
    for name in files:
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n")
    return home


def _calls(tmp: Path) -> list[str]:
    path = tmp / "calls"
    return path.read_text().splitlines() if path.exists() else []


def _tokens(tmp: Path) -> list[str]:
    path = tmp / "calls.env"
    return path.read_text().splitlines() if path.exists() else []


def test_no_token_installs_the_machine_and_says_why(tmp_path: Path) -> None:
    _box(tmp_path, "passport.yaml")
    code, screen, errors, _ = _install(tmp_path)
    assert code == 0, errors
    assert screen[-1] == (
        "6/6 agent: not registered -- no PRIDEM_REGISTER_TOKEN; "
        "the machine works without the Panel"
    )
    assert _calls(tmp_path) == []


def test_a_bare_box_registers_and_the_panel_installs(tmp_path: Path) -> None:
    """Changed by DM-241, on the dispatcher's word 30.11: a bare box registers
    -- it has no passport and needs none: the Panel issued the token for the
    server whose passport it holds, and installs the product by a command."""
    code, screen, errors, _ = _install(tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN)
    assert code == 0, errors
    assert screen[-1] == (
        "6/6 agent: registered; its service runs -- the Panel installs the product"
    )
    assert _calls(tmp_path) == ["register", "agent install"]


def test_a_token_and_a_passport_register_then_run_the_service(tmp_path: Path) -> None:
    _box(tmp_path, "passport.yaml")
    code, screen, errors, _ = _install(
        tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN, PRIDEM_PANEL="http://127.0.0.1:8080"
    )
    assert code == 0, errors
    assert _calls(tmp_path) == [
        "register --panel http://127.0.0.1:8080",
        "agent install",
    ]
    assert screen[-1] == (  # DM-241: the product is the Panel's command
        "6/6 agent: registered; its service runs -- the Panel installs the product"
    )


def test_without_a_panel_the_machine_s_own_is_asked(tmp_path: Path) -> None:
    _box(tmp_path, "passport.yaml")
    code, _, errors, _ = _install(tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN)
    assert code == 0, errors
    assert _calls(tmp_path) == ["register", "agent install"]


def test_the_token_is_in_no_argument_no_screen_and_no_log(tmp_path: Path) -> None:
    """The fence of the marker; the pair -- ``pridem register`` got it in its
    environment."""
    _box(tmp_path, "passport.yaml")
    code, screen, errors, log = _install(tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN)
    assert code == 0, errors
    assert f"token={TOKEN}" in _tokens(tmp_path)
    for text in (*_calls(tmp_path), *screen, *errors, log.read_text()):
        assert TOKEN not in text


def test_a_registration_refused_is_a_refusal_with_no_service(tmp_path: Path) -> None:
    """``pridem register`` red (a used token): ``install.sh`` refuses with the
    reason and the log's tail; the service is not installed."""
    _box(tmp_path, "passport.yaml")
    code, _, errors, log = _install(
        tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN, REGISTER_EXIT="1"
    )
    assert code == 1
    assert errors[0] == "install.sh: the box is not registered: see above"
    assert "pridem: register says its own lines" in errors
    assert errors[-1] == f"Full log: {log}"
    assert _calls(tmp_path) == ["register"]


def test_a_box_registered_already_makes_sure_of_its_service(tmp_path: Path) -> None:
    """Changed by DM-242, on the dispatcher's word 02.12: the Panel's command
    with a token on a box registered before connects it anew --
    ``register --reconnect``, then the service; the pair: without a token the
    registration is kept and the service made sure of, no registration."""
    _box(tmp_path, "passport.yaml", "agent/registration.json")
    code, screen, errors, _ = _install(tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN)
    assert code == 0, errors
    assert _calls(tmp_path) == ["register --reconnect", "agent install"]
    assert screen[-1] == (
        "6/6 agent: registered anew; its service runs -- the Panel installs the product"
    )
    again = tmp_path / "again"
    _box(again, "agent/registration.json")
    code, screen, errors, _ = _install(again)
    assert code == 0, errors
    assert _calls(again) == ["agent install"]
    assert screen[-1] == "6/6 agent: registered already; its service runs"


def test_a_refused_reconnect_says_it_was_not_registered_anew(tmp_path: Path) -> None:
    """DM-242: ``register --reconnect`` refused (a product on the box) --
    the command fails, the service is not touched."""
    _box(tmp_path, "agent/registration.json")
    code, _, errors, _ = _install(
        tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN, REGISTER_EXIT="1"
    )
    assert code == 1
    assert errors[0] == "install.sh: the box is not registered anew: see above"
    assert _calls(tmp_path) == ["register --reconnect"]


def test_a_service_that_does_not_start_is_a_refusal(tmp_path: Path) -> None:
    _box(tmp_path, "passport.yaml")
    code, _, errors, _ = _install(
        tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN, SERVICE_EXIT="1"
    )
    assert code == 1
    assert errors[0] == "install.sh: the agent's service did not start: see above"
    assert _calls(tmp_path) == ["register", "agent install"]


def test_an_empty_token_is_no_token(tmp_path: Path) -> None:
    """``PRIDEM_REGISTER_TOKEN=`` (empty): no registration, no service, said
    why, exit 0 -- as with none. The pair: the same box with a token of one
    letter or more asks ``pridem register``."""
    _box(tmp_path, "passport.yaml")
    code, screen, errors, _ = _install(tmp_path, PRIDEM_REGISTER_TOKEN="")
    assert code == 0, errors
    assert screen[-1] == (
        "6/6 agent: not registered -- no PRIDEM_REGISTER_TOKEN; "
        "the machine works without the Panel"
    )
    assert _calls(tmp_path) == []
    other = tmp_path / "other"
    other.mkdir()
    _box(other, "passport.yaml")
    code, _, errors, _ = _install(other, PRIDEM_REGISTER_TOKEN=TOKEN[:1])
    assert code == 0, errors
    assert _calls(other) == ["register", "agent install"]


def test_an_empty_panel_is_the_machine_s_own(tmp_path: Path) -> None:
    """``PRIDEM_PANEL=`` (empty): ``register`` with no ``--panel`` -- the
    machine's Panel -- never ``--panel ''``."""
    _box(tmp_path, "passport.yaml")
    code, _, errors, _ = _install(
        tmp_path, PRIDEM_REGISTER_TOKEN=TOKEN, PRIDEM_PANEL=""
    )
    assert code == 0, errors
    assert _calls(tmp_path) == ["register", "agent install"]
