"""v0.1.31, item 2 (DM-63): a ``test`` box gets ``write_key`` only when it
deploys a branch. ``types`` pushes to the branch alone -- a tag or a pinned
commit is ``not-a-branch`` -- so a key to write with is asked for nothing
there. The pair: the branch keeps it."""

from pathlib import Path

import pytest
from env_support import passport_data  # noqa: F401 -- the box of services_support
from services_support import (
    NO_SECRETS,
    TAG,
    deferred,
    passport_file,
    remotes,
    run_stacks,
)
from test_steps_sources import git

from pridem.report.codes import ExitCode
from pridem.stacks.passport import load_passport
from pridem.state import Box
from pridem.steps.passport import Fetched
from pridem.verbs.plans import Source, Wanted, deploy_plan
from pridem.verbs.run import Session


def _root_steps(tmp: Path, ref: str) -> list[str]:
    """The steps of the root stack of ``deploy <ref>`` on a ``test`` box whose
    product declares ``types``."""
    remotes(tmp, None, None, None)
    [name] = [p.name.removesuffix(".git") for p in tmp.glob("*.git") if _product(p)]
    product = tmp / f"{name}.git"
    git(product, "tag", TAG, "main")
    [commit] = git(product, "rev-parse", "main")
    file = passport_file(tmp, "core", None, None)
    root = tmp / "box"
    made = deploy_plan(
        Session(Box(root / "opt" / "pridem"), "r1", Fetched(), NO_SECRETS),
        root,
        Wanted(
            mode="deploy",
            source=Source(file=file),
            ref=commit if ref == "commit" else ref,
        ),
        None,
    )
    assert made.fetched is not None
    made.fetched.passport = load_passport(file)
    assert made.fetched.passport.server.role == "test"
    for stack in ("pridem-sources", "pridem-dependencies"):
        assert run_stacks(deferred(made, stack)).code is ExitCode.OK
    [finalize] = deferred(made, "pridem-finalize")
    return [step.name for step in finalize.steps]


def _product(bare: Path) -> bool:
    """The bare repository that holds a lock: the product's."""
    return "primer.lock" in git(bare, "ls-tree", "--name-only", "main")


@pytest.mark.parametrize("ref", [TAG, "commit"])
def test_probe_DM_63_no_write_key_on_a_tag_or_a_commit(
    tmp_path: Path, ref: str
) -> None:
    steps = _root_steps(tmp_path, ref)
    assert "types" in steps, steps  # the product declares types: the step is there
    assert "write_key" not in steps, steps


def test_probe_DM_63_a_branch_keeps_its_write_key(tmp_path: Path) -> None:
    assert _root_steps(tmp_path, "main") == ["finalize", "write_key", "types"]
