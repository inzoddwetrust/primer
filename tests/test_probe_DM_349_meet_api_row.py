"""Probe of DM-349, tier 1: velo reaches the API of meet by a row of the list
agreed with Primer -- ``api.zzzz.stream`` on 443, the channel ``meet API``.

velo declares the host under its option ``meet``; ``pridem check`` of the
product passes it for velo and names it ``egress-unlisted`` for any other.
The check is ``test_probe_DM_57_check``'s, its strict script of a green
repository."""

from pathlib import Path

from test_probe_DM_57_check import _reason, _steps, _yaml, check, green_calls, repo

from pridem.stacks.egress import LISTING, Listed, ports

MEET_API = "api.zzzz.stream"
EGRESS = [{"host": MEET_API, "when": ["meet"]}]


def test_probe_DM_349_velo_reaches_the_api_of_meet_and_no_other_product(
    tmp_path: Path,
) -> None:
    """``egress: [{host: api.zzzz.stream, when: [meet]}]``: ``pridem check`` of
    velo exits 0 and names the host in its fact; of another product -- exit 1,
    ``egress-unlisted`` with the host. The row: port 443, the channel ``meet
    API``, velo's alone."""
    assert Listed(MEET_API, "velo", "meet API", "permanent") in LISTING
    assert ports("velo")[MEET_API] == frozenset({443})
    assert [row.product for row in LISTING if row.host == MEET_API] == ["velo"]
    root = repo(tmp_path / "velo")
    _yaml(root, {"name": "velo", "options": ["meet"], "egress": EGRESS})
    code, verdict, _ = check(root, green_calls(root))
    assert code == 0, verdict
    fact = _steps(verdict)["blank/primer_yaml"]["verify"]
    assert isinstance(fact, dict) and fact["egress"] == [MEET_API], fact
    root = repo(tmp_path / "other")
    _yaml(root, {"name": "primer-blank", "options": ["meet"], "egress": EGRESS})
    code, verdict, _ = check(root, green_calls(root))
    assert code == 1
    assert _reason(verdict, "blank/primer_yaml") == {
        "code": "primer_yaml:egress-unlisted",
        "product": "primer-blank",
        "hosts": [MEET_API],
    }
