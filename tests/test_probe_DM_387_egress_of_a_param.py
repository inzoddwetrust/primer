"""Probes of DM-387, tier 1: a row of ``egress`` takes its host from a
parameter of the passport -- ``{param: MEET_API_URL, when: [meet]}``.

velo reads ``MEET_API_URL`` from the passport, and its host was a row of
``egress`` written out: a passport with another host went through the deploy,
and the proxy shut the calls. Now the box holds the value's host and port
against the list agreed with Primer before anything is built or stopped
(``product_fit``), and again in ``build``."""

import json
from pathlib import Path

import pytest
import yaml
from compose_support import ENTRY, REF, SHA, blank, run
from env_support import passport_data
from test_probe_DM_57_check import _steps, _yaml, check, green_calls, repo
from test_probe_DM_325_update import _fit, _Stop
from test_probe_DM_364_state_not_installed import _box as state_box
from test_probe_DM_377_check_the_key import _parts
from test_steps_egress import problems

from pridem.events import Code, Json
from pridem.runner import FakeRunner
from pridem.stacks.options import Reached, open_hosts, reached
from pridem.stacks.passport import PASSPORT
from pridem.stacks.schema import PRIMER_YAML, Product
from pridem.steps.build import Build
from pridem.steps.egress import Egress
from pridem.steps.passport import PASSPORT_COPY, Fetched

KEY = "MEET_API_URL"
HOST = "api.zzzz.stream"
"""velo's row of the list, on 443 (DM-349)."""
ROW: dict[str, object] = {"param": KEY, "when": ["meet"]}
ENV: dict[str, object] = {KEY: {"source": "param", "when": "meet"}}
DOMAINS = {"frontend": "a.example.org", "api": "api.example.org"}


def _velo(*egress: object, env: dict[str, object] | None = None) -> Product:
    """The blank of the tests under velo's name, ``egress`` its rows."""
    data = json.loads(blank().model_dump_json(by_alias=True, exclude_defaults=True))
    data.update(
        name="velo", options=["meet"], env=env or ENV, egress=list(egress) or [ROW]
    )
    made = PRIMER_YAML.validate_python(data)
    assert isinstance(made, Product)
    return made


def _said(
    tmp: Path, value: str | None, made: Product | None = None, **given: object
) -> Code | None:
    """What ``product_fit`` says of the passport's ``MEET_API_URL``; ``None``
    -- the plan went on to the step that stops the product."""
    params = {} if value is None else {"velo": {KEY: value}}
    outcome = _fit(
        tmp,
        made or _velo(),
        domains=DOMAINS,
        params=params,
        **{"options": ["meet"], **given},  # type: ignore[arg-type]
    )
    reason = outcome.steps[0].reason
    assert _Stop.acted is (reason is None or reason.code.endswith("check-off-saw"))
    return reason


def _fetched(value: str | None, options: list[str]) -> Fetched:
    params = {} if value is None else {"velo": {KEY: value}}
    data = passport_data(params=params, options=options)
    return Fetched(passport=PASSPORT.validate_python(data))


# --- row 1: the form ----------------------------------------------------------------


def test_probe_DM_387_the_form_loads_and_names_a_param(tmp_path: Path) -> None:
    """``pridem check`` of a product with ``{param, when}`` exits 0; its fact
    names the parameter, not a host -- there is no passport to read one from.
    The pair: a key ``env`` has not, or one that is no ``param`` -- a secret of
    ``asked`` among them -- is the loader's refusal, ``S.egress-param``."""
    root = repo(tmp_path)
    key = "API_BASE_URL"  # one the compose file of the repository reads
    env = yaml.safe_load((root / "primer.yaml").read_text())["env"]
    env[key] = {"source": "param", "when": "meet"}
    row = {"param": key, "when": ["meet"]}
    change = {"name": "velo", "options": ["meet"], "env": env}
    _yaml(root, {**change, "egress": ["zoom.us", row]})
    code, verdict, _ = check(root, green_calls(root))
    assert code == 0, verdict
    fact = _steps(verdict)["blank/primer_yaml"]["verify"]
    assert isinstance(fact, dict)
    assert (fact["egress"], fact["egress_params"]) == (["zoom.us"], [key])
    at = [("egress[0].param", "S.egress-param")]
    for var in (None, {"source": "asked", "when": "meet"}, {"source": "minted"}):
        given = {} if var is None else {KEY: var}
        assert problems(options=["meet"], env=given, egress=[ROW]) == at, var


def test_a_row_by_param_stands_under_the_param_s_own_option() -> None:
    """The parameter under ``meet`` alone: a row under another option, or more
    than it, would open while the value is the literal of an option off. A
    parameter with no option takes any; ``when`` is not left out, a host is
    not named beside it, one parameter is one row."""
    options = ["meet", "zoom"]
    at = [("egress[0].param", "S.egress-param")]

    def row(*when: str) -> dict[str, object]:
        return {"param": KEY, "when": list(when)}

    def said(env: dict[str, object], *rows: object) -> list[tuple[str, str]]:
        return problems(options=options, env=env, egress=list(rows))

    assert said(ENV, row("meet")) == []
    assert said(ENV, row("zoom")) == at
    assert said(ENV, row("meet", "zoom")) == at
    free: dict[str, object] = {KEY: {"source": "param"}}
    assert said(free, row("meet", "zoom")) == []
    assert said(free, row("other")) == [("egress[0].when", "R36.when-outside")]
    assert said(ENV, ROW, ROW) == [("egress[1]", "S.egress-duplicate")]
    # the row after a parameter's keeps its own place
    assert said(ENV, ROW, "zoom.us", "zoom.us") == [("egress[2]", "S.egress-duplicate")]
    for bad in ({"param": KEY}, row(), {**ROW, "host": HOST}):
        assert said(ENV, bad), bad


# --- row 2: the product's own host ----------------------------------------------------


def test_probe_DM_387_the_host_of_the_param_is_let_through(tmp_path: Path) -> None:
    """The passport with ``https://api.zzzz.stream`` and the option on: the
    plan goes on past ``product_fit``, and the proxy's config lets the host
    through on 443, the product's services get the proxy."""
    values = (HOST, f"{HOST}/", f"{HOST}:443", f"{HOST}:443/")
    for index, value in enumerate(values):
        assert _said(tmp_path / str(index), f"https://{value}") is None, value
    fetched = _fetched(f"https://{HOST}", ["meet"])
    step = Egress(_velo(), fetched=fetched, root=tmp_path)
    assert step.hosts == [HOST]
    # beside its own row by name the host is opened once
    both = _velo({"host": HOST, "when": ["meet"]}, ROW)
    assert Egress(both, fetched=fetched, root=tmp_path).hosts == [HOST]
    with pytest.raises(AssertionError, match="'config'"), FakeRunner() as runner:
        run([_build(tmp_path, f"https://{HOST}")], runner)  # on to compose
    # what the override renders the proxy's variables by: on, and off
    assert _build(tmp_path, f"https://{HOST}")._proxied() is True
    assert _build(tmp_path, f"https://{HOST}", ())._proxied() is False


def _build(
    root: Path, value: str | None, options: tuple[str, ...] = ("meet",)
) -> Build:
    return Build(
        _velo(),
        ENTRY,
        release=root / "r",
        ref=REF,
        commit=SHA,
        root=root,
        fetched=_fetched(value, list(options)),
    )


# --- row 3: a host off the list -------------------------------------------------------


def _unread(step: str, why: str) -> Code:
    return Code(f"{step}:egress-param", {"param": KEY, "why": why})


def _unlisted(*hosts: str) -> dict[str, Json]:
    return {"product": "velo", "hosts": list[Json](hosts)}


def test_probe_DM_387_a_host_off_the_list_stops_before_any_build(
    tmp_path: Path,
) -> None:
    """A host of the passport that is no row of velo's: red at ``product_fit``
    with the host and the parameter, no command run, nothing stopped. So is a
    port the row does not open -- the proxy would shut it -- and a host written
    in ``primer.yaml`` (it was found by ``build`` alone, the services already
    updated). The pair: the listed host, above."""
    code = "product_fit:egress-unlisted"
    assert _said(tmp_path / "a", "https://meet.example.org") == Code(
        code, _unlisted(f"meet.example.org ({KEY})")
    )
    assert _said(tmp_path / "b", f"https://{HOST}:8443") == Code(
        code, _unlisted(f"{HOST}:8443 ({KEY})")
    )
    named = _velo("example.org", ROW)
    assert _said(tmp_path / "c", "https://meet.example.org/", named) == Code(
        code, _unlisted("example.org", f"meet.example.org ({KEY})")
    )
    # a check of the passport's does not turn the list off
    off = frozenset({"product_fit"})
    assert _said(tmp_path / "d", "https://meet.example.org", off=off) == Code(
        code, _unlisted(f"meet.example.org ({KEY})")
    )


def test_a_value_the_terminal_gave_is_held_by_build(tmp_path: Path) -> None:
    """At the terminal the parameter is asked for after ``product_fit``: a
    missing one goes on, and ``build`` holds the answer, before any command."""
    assert _said(tmp_path / "a", None, asking=True) is None
    for value, reason in (
        (
            "https://meet.example.org",
            Code("build:egress-unlisted", _unlisted(f"meet.example.org ({KEY})")),
        ),
        ("http://x.org", _unread("build", "not-https")),
        (None, _unread("build", "missing")),
    ):
        with FakeRunner() as runner:  # nothing runs
            outcome, _ = run([_build(tmp_path, value)], runner)
        assert outcome.steps[0].reason == reason


# --- row 4: a value that is no address ------------------------------------------------


@pytest.mark.parametrize(
    ("value", "why"),
    [
        (f"http://{HOST}", "not-https"),
        (HOST, "not-https"),
        ("", "not-https"),
        (f"HTTPS://{HOST}", "not-https"),
        (f"https://{HOST}/v1", "path"),
        (f"https://{HOST}//", "path"),
        (f"https://{HOST}?a=b", "path"),
        (f"https://{HOST}#a", "path"),
        ("https://", "not-a-host"),
        (f"https://bo:hunter2@{HOST}", "not-a-host"),
        ("https://API.zzzz.stream", "not-a-host"),
        ("https://*.zzzz.stream", "not-a-host"),
        ("https://10.0.0.5", "not-a-host"),
        (f"https://{HOST}:", "not-a-host"),
        (f"https://{HOST}:0", "not-a-host"),
        (f"https://{HOST}:65536", "not-a-host"),
        (f"https://{HOST}\n", "not-a-host"),
        (f" https://{HOST}", "not-https"),
    ],
)
def test_probe_DM_387_a_bad_value_says_why(
    tmp_path: Path, value: str, why: str
) -> None:
    """A value that is not ``https://<host>[:<port>]``: red at ``product_fit``
    with the parameter and why; the value is not said -- an address may hold a
    password. The pair: the values of row 2 go on."""
    reason = _said(tmp_path, value)
    assert reason == _unread("product_fit", why)


def test_a_missing_value_is_the_passport_s_lack(tmp_path: Path) -> None:
    """The option on and no value, nobody to ask: ``product-fit`` names the
    parameter as any other; with that check off -- ``egress-param``."""
    reason = _said(tmp_path / "a", None)
    assert reason is not None and reason.code == "product_fit:product-fit"
    assert reason.params["params"] == [f"velo.{KEY}"]
    reason = _said(tmp_path / "b", None, off=frozenset({"product_fit"}))
    assert reason == _unread("product_fit", "missing")


def test_an_address_reads_as_its_host_and_port() -> None:
    assert reached("https://5.45.76.50:22") == Reached("5.45.76.50", 22)
    assert reached(f"https://{HOST}/") == Reached(HOST, 443)


# --- row 5: the option off ------------------------------------------------------------


def test_probe_DM_387_an_option_off_opens_nothing(tmp_path: Path) -> None:
    """The option off: the row is not in force -- its value, any, is not read,
    the proxy lets nothing through. The pair: the option on -- the host."""
    free = _velo(env={KEY: {"source": "param"}})  # a value stands, option or no
    assert _said(tmp_path / "a", "http://any", free, options=[]) is None
    assert _said(tmp_path / "b", "http://any", free) is not None
    fetched = _fetched(f"https://{HOST}", [])
    assert Egress(free, fetched=fetched, root=tmp_path).hosts == []
    given = {KEY: f"https://{HOST}"}
    assert open_hosts(free, frozenset(), given) == []
    assert open_hosts(free, frozenset({"meet"}), given) == [HOST]


# --- the state of the box -------------------------------------------------------------


def test_a_proxy_wanted_by_a_param_alone_is_a_part_of_the_box(tmp_path: Path) -> None:
    """A product whose one row is by parameter: with its option on and no proxy
    ``egress`` is ``absent``, red as before -- whatever the value; with the
    option off it is not named."""
    root, product = state_box(tmp_path)
    at = root / "opt" / product / "current" / "primer.yaml"
    made = yaml.safe_load(at.read_text())
    option = made["options"][0]
    made.setdefault("env", {})[KEY] = {"source": "param"}
    made["egress"] = [{"param": KEY, "when": [option]}]
    at.write_text(yaml.safe_dump(made, sort_keys=False))
    copy = root / PASSPORT_COPY
    passport = yaml.safe_load(copy.read_text())
    passport["options"] = []
    copy.write_text(yaml.safe_dump(passport, sort_keys=False))
    assert "egress" not in _parts(root, [])
    passport["options"] = [option]
    copy.write_text(yaml.safe_dump(passport, sort_keys=False))
    assert _parts(root, [])["egress"] == "absent"
