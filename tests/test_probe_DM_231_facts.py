"""Probe of DM-231: the facts the Panel tells the truth by -- the machine of a
verdict's composition is the one that ran it, not the one of the last
deploy; ``ssl renew`` says whether certbot renewed the pair or found it not
due, the certificate standing until ``cert_expires`` either way."""

from types import SimpleNamespace

import pytest

from pridem import __version__
from pridem.events import Code, Secrets
from pridem.steps import ssl as ssl_step
from pridem.steps.base import CheckResult
from pridem.steps.ssl import SslRenew
from pridem.verbs.run import _after


def test_probe_DM_231_facts_the_machine_that_ran_is_in_the_composition() -> None:
    """``state.json`` names the machine of the last deploy, 0.1.8: the
    composition after a run names the machine that ran it; ``self-update``
    names the machine it put in place (its state's). The pair: no state --
    the machine that ran."""
    state = SimpleNamespace(composition={"pridem": "0.1.8", "velo": "abc"})
    assert _after(state, "seed") == {"pridem": __version__, "velo": "abc"}  # type: ignore[arg-type]
    assert _after(state, "self-update")["pridem"] == "0.1.8"  # type: ignore[arg-type]
    assert _after(None, "seed") == {"pridem": __version__}


@pytest.mark.parametrize("renewed", [True, False])
def test_ssl_renew_says_whether_it_renewed(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch, renewed: bool
) -> None:
    """certbot renewed the pair, or said it is not due yet: the fact
    ``renewed`` says which; ``cert_expires`` beside it is the end either way.
    The pair: no renew ran (a self-signed pair signed again) -- no fact.

    Changed by FIX2 DM-309: ``key_mode`` and ``expiry`` take the step's
    context -- their checks (``file_modes``, ``cert_expiry``) refuse through
    it; the stand-ins take it too."""
    calls: list[str] = []
    monkeypatch.setattr(ssl_step, "renew", lambda ctx, root, secrets: renewed)
    monkeypatch.setattr(
        ssl_step, "reload_nginx", lambda ctx, root: calls.append("reload")
    )
    monkeypatch.setattr(ssl_step, "key_mode", lambda ctx, root: None)
    monkeypatch.setattr(ssl_step, "pair_matches", lambda ctx, root: True)
    monkeypatch.setattr(
        ssl_step,
        "status",
        lambda ctx, root: {
            "cert_expires": "2027-01-01T00:00:00Z",
            "self_signed": False,
        },
    )
    monkeypatch.setattr(
        ssl_step, "expiry", lambda ctx, found, now: {"renew_due": False}
    )
    monkeypatch.setattr(ssl_step, "issued", lambda root: True)
    passport = SimpleNamespace(policies=SimpleNamespace(ssl="letsencrypt"))
    monkeypatch.setattr(ssl_step, "_passport", lambda fetched: passport)
    step = SslRenew(fetched=None, secrets=Secrets(()), root=tmp_path, port=1)  # type: ignore[arg-type]
    monkeypatch.setattr(SslRenew, "_placed", lambda self: True)
    monkeypatch.setattr(SslRenew, "_name", lambda self: None)
    check = CheckResult(True, Code("renew"), {"act": "renew"})
    step.act(None, check)  # type: ignore[arg-type]
    fact = step.verify(None, check).fact  # type: ignore[arg-type]
    assert fact["renewed"] is renewed
    assert fact["cert_expires"] == "2027-01-01T00:00:00Z"
    assert calls == (["reload"] if renewed else [])
    # the pair: no renew ran -- no fact
    fresh = SslRenew(fetched=None, secrets=Secrets(()), root=tmp_path, port=1)  # type: ignore[arg-type]
    assert "renewed" not in fresh.verify(None, CheckResult(False)).fact  # type: ignore[arg-type]
