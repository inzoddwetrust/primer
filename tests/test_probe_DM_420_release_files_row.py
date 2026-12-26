"""A probe of DM-420 (the owner's word 26.12): the Panel reaches the files of
the machine's releases. The repository of the machine is closed, and the API of
GitHub answers for a file of a release with a 302 to
``release-assets.githubusercontent.com``: a row of ``primer-panel``, port 443.
"""

import pytest
from compose_support import blank

from pridem.stacks.egress import LISTING, ports, unlisted
from pridem.stacks.schema import PRIMER_YAML, Product
from pridem.steps.egress import config_text

ASSETS = "release-assets.githubusercontent.com"


def _product(name: str, *hosts: str) -> Product:
    data = blank().model_dump(by_alias=True, exclude_none=True)
    data["name"] = name
    data["egress"] = list(hosts)
    made = PRIMER_YAML.validate_python(data)
    assert isinstance(made, Product)
    return made


def test_probe_DM_420_the_files_of_a_release_are_the_panels_alone() -> None:
    """The host is one row, the Panel's, permanent: its ``egress`` passes and
    the proxy opens that name on 443 and no other port. The pairs: every other
    product of the list, and one of no row, is refused the host; the Panel is
    refused its neighbours of the same domain."""
    [row] = [row for row in LISTING if row.host == ASSETS]
    assert (row.product, row.port, row.until) == ("primer-panel", 443, "permanent")
    assert unlisted(_product("primer-panel", ASSETS)) == []
    assert ports("primer-panel")[ASSETS] == frozenset({443})
    text = config_text([ASSETS], ports("primer-panel")).splitlines()
    assert f"acl egress dstdomain -n {ASSETS}" in text
    assert "http_access allow egress_443 port_443" in text
    assert [line for line in text if line.startswith("http_access allow")] == [
        "http_access allow egress_443 port_443"
    ]
    others = {row.product for row in LISTING} - {"primer-panel"}
    assert others  # products that have rows of their own
    for name in sorted({*others, "somebody-else"}):
        assert unlisted(_product(name, ASSETS)) == [ASSETS]


@pytest.mark.parametrize(
    "host", ["raw.githubusercontent.com", "objects.githubusercontent.com"]
)
def test_the_neighbours_of_the_host_stay_closed(host: str) -> None:
    assert unlisted(_product("primer-panel", host)) == [host]
