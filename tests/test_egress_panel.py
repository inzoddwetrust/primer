"""DM-146: the way out of the Panel.

The Panel, as a product (``primer-panel``), reaches ``ssh.github.com`` -- git
to ``primer-ops`` over ssh on port 443 -- through the machine's proxy, and
nothing else: a host not in its rows, a row of another product, port 22, an
address of a private range stay closed as before (protocol 4.1, 4.2). The
proxy's config is compared literally (``par0`` 14.2).
"""

import pytest
from compose_support import blank

from pridem.stacks.egress import listed, ports, unlisted
from pridem.stacks.schema import PRIMER_YAML, Product
from pridem.steps.compose import PROXY_PORT
from pridem.steps.egress import PRIVATE, config_text


def _product(name: str, *hosts: str) -> Product:
    data = blank().model_dump(by_alias=True, exclude_none=True)
    data["name"] = name
    data["egress"] = list(hosts)
    made = PRIMER_YAML.validate_python(data)
    assert isinstance(made, Product)
    return made


def test_probe_DM_146_the_panel_reaches_its_host_not_another() -> None:
    """``ssh.github.com`` is a row of ``primer-panel``: its ``egress`` passes,
    and the proxy rendered for it lets ``CONNECT`` through to that name on
    443 alone. The pair: ``github.com`` of the Panel and ``ssh.github.com`` of
    another product are refused before any build.

    Changed by DM-188 (S11), the dispatcher's word on its gate: squid does not
    resolve a name before it checks the list -- ``deny !egress`` is the first
    rule of ``http_access``, the order is a literal still.

    Changed by DM-228 (the owner's word 08.12): the Panel has a second row,
    the backup server by its address on port 22; the proxy opens each host on
    the ports of its rows alone -- ``acl port_<port>`` beside the host's.

    Changed by DM-293 (the owner's word 13.12): the Panel reaches the API of
    GitHub for the machine's releases -- ``api.github.com`` is a row of
    ``primer-panel`` too, beside the blank's.

    Changed by DM-420 (the owner's word 26.12): the files of the machine's
    releases -- ``release-assets.githubusercontent.com`` is a row of
    ``primer-panel`` alone."""
    assert listed("primer-panel") == frozenset(
        {
            "ssh.github.com",
            "5.45.76.50",
            "api.github.com",
            "release-assets.githubusercontent.com",
        }
    )
    assert unlisted(_product("primer-panel", "ssh.github.com")) == []
    assert unlisted(_product("primer-panel", "github.com")) == ["github.com"]
    for other in ("primer-blank", "velo"):
        assert unlisted(_product(other, "ssh.github.com")) == ["ssh.github.com"]
    text = config_text(["ssh.github.com"], ports("primer-panel")).splitlines()
    assert text[1:12] == [
        f"http_port {PROXY_PORT}",
        "acl CONNECT method CONNECT",
        f"acl private dst {' '.join(PRIVATE)}",
        "acl egress dstdomain -n ssh.github.com",
        "acl port_443 port 443",
        "acl egress_443 dstdomain -n ssh.github.com",
        "http_access deny !egress",
        "http_access deny !CONNECT",
        "http_access deny private",
        "http_access allow egress_443 port_443",
        "http_access deny all",
    ]


@pytest.mark.parametrize("host", ["api.telegram.org", "github.com"])
def test_the_panel_has_no_other_row(host: str) -> None:
    """Telegram is comms'; the page of a key is a link in a browser (DM-159):
    no row for them (the owner's word, 24.11).

    Changed by DM-293 (the owner's word 13.12): the Panel reaches the API of
    GitHub for the machine's releases -- ``api.github.com`` is a row of
    ``primer-panel`` too, beside the blank's. It left this list
    (``test_probe_DM_293_…``)."""
    assert unlisted(_product("primer-panel", host)) == [host]


def test_probe_DM_293_the_panel_reaches_the_api_of_github() -> None:
    """DM-293: the Panel takes the machine's releases from the API of GitHub
    (the owner's word 13.12). ``primer-panel`` with ``egress: [api.github.com]``
    loads, nothing of it is unlisted, and the proxy rendered for it lets
    ``CONNECT`` through to that name on 443. The pair: the same host of a
    product with no row for it is unlisted, as before; the blank keeps its
    own row of the same host (tier 3 reads it)."""
    panel = _product("primer-panel", "api.github.com")
    assert panel.egress == ["api.github.com"]
    assert unlisted(panel) == []
    text = config_text(["api.github.com"], ports("primer-panel")).splitlines()
    assert "acl egress dstdomain -n api.github.com" in text
    assert "acl egress_443 dstdomain -n api.github.com" in text
    assert "http_access allow egress_443 port_443" in text
    for other in ("velo", "product-a"):
        assert unlisted(_product(other, "api.github.com")) == ["api.github.com"]
    assert unlisted(_product("primer-blank", "api.github.com")) == []
