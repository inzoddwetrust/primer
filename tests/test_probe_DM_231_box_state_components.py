"""Probe of DM-231 (and DM-237): the full heartbeat says what stands on the
server by component -- the machine, the product (its release, ref, instance,
and what the box's mirror holds of it), the brand by slot, the services
against the lock -- the parts of the machine with their state, and of each
entry its database and its jobs. Every new part is absent, never null."""

import json
from pathlib import Path
from types import SimpleNamespace

import yaml
from data_support import STACK
from test_probe_DM_136_state import FILES, SERVICE, _box, _cli, _script
from test_steps_sources import commit, git, remote

from pridem.report.box_snapshot import TAGS, Remote, Unmeasured
from pridem.runner import FakeCall, FakeRunner, Stream, SubprocessRunner
from pridem.steps.passport import PASSPORT_COPY
from pridem.verbs.state import _jobs, _remote, _systemd_utc


def test_probe_DM_231_box_state_components(tmp_path: Path) -> None:
    """The box of DM-136: the components -- the machine's version, the
    product at its release with its passport's ref (a test box: a branch),
    no mirror (``no-key``), the service against the product's lock; the
    parts -- the agent and the timers as systemd says, the edge and the
    proxy by their containers; the blank's entry has a database, the files'
    entry none (no app). The pair: a fresh box -- the product not measured,
    ``no-passport``."""
    _box(tmp_path)
    with FakeRunner(*_script(tmp_path)) as runner:
        code, printed, _ = _cli(tmp_path, ["--json", "state"], runner)
    assert code == 0
    found = json.loads(printed)
    components = found["components"]
    assert components["machine"]["version"]
    product = components["product"]
    # the passport's product (the example's repository) is not the box's
    # blank: named by the passport, its release not on the box
    assert product["stack"] == "aivis" and product["kind"] == "branch"
    assert product["release"] == {"unmeasured": "no-current"}
    assert product["remote"] == {"unmeasured": "no-key"}
    assert "instance" not in product  # absent, never null
    assert components["services"] == {"unmeasured": "no-current"}
    parts = {p["part"]: p for p in found["machine_parts"]}
    # changed by DM-377 (the owner's word 23.12): the proxy is a part of a
    # server that needs one; this one, with no release of its product, does not
    assert set(parts) == {"agent", "timer:gc", "timer:ssl_renew", "edge"}
    assert parts["agent"]["state"] == "inactive" and "next_at" not in parts["timer:gc"]
    entries = {
        e["entry"]: e
        for s in found["stacks"]
        if s["stack"] == STACK
        for e in s["entries"]
    }
    assert entries[STACK]["database"] is True
    assert entries[FILES]["database"] is False
    assert entries[STACK]["jobs"] == [] or isinstance(entries[STACK]["jobs"], list)


def test_the_mirror_of_the_box_gives_the_head_and_the_tags(tmp_path: Path) -> None:
    """What the box sees in its own mirror: the head of the passport's
    branch with its date, the release tags newest first by version (v1.10.0
    before v1.9.0), annotated and light alike, none but ``vX.Y.Z``, at most
    ``TAGS``. No mirror -- ``no-key``."""
    bare = remote(tmp_path, "aivis", {"a": "1\n"}, tags=("v1.9.0",))
    work = tmp_path / "work" / "aivis"
    git(work, "tag", "-a", "-m", "release", "v1.10.0")
    git(work, "tag", "not-a-release")
    git(work, "tag", "v1.x")  # a tag of the release pattern's glob, not a release
    second = commit(tmp_path, "aivis", {"a": "2\n"})
    git(work, "push", "-q", "--tags", str(bare))
    ctx = SimpleNamespace(runner=SubprocessRunner())
    found = _remote(ctx, bare, "main")  # type: ignore[arg-type]
    assert isinstance(found, Remote)
    assert found.head is not None and found.head.commit == second
    assert found.head.committed_at.endswith("Z")
    assert [t.tag for t in found.tags] == ["v1.10.0", "v1.9.0"]
    first = git(work, "rev-parse", "v1.9.0^{commit}")[0]
    assert {t.tag: t.commit for t in found.tags}["v1.10.0"] == first
    assert TAGS == 20
    assert _remote(ctx, tmp_path / "none.git", "main") == Unmeasured(  # type: ignore[arg-type]
        unmeasured="no-key"
    )


def test_a_job_s_last_good_end_is_its_record(tmp_path: Path) -> None:
    """Changed by DM-241: a job comes with its compose service, which the
    part says (``JobPart.service``)."""
    record = tmp_path / "opt" / "blank" / "jobs" / "blank" / "init"
    record.parent.mkdir(parents=True)
    record.write_text("hash\n")
    found = _jobs(tmp_path, "blank", "blank", {"init": "migrator", "never": "seeder"})
    assert [(part.job, part.service) for part in found] == [
        ("init", "migrator"),
        ("never", "seeder"),
    ]
    assert found[0].job == "init" and found[0].last is not None
    assert found[0].last.result == "ok"
    assert found[1].job == "never" and found[1].last is None
    assert "last" not in found[1].model_dump()


def test_systemd_s_next_run() -> None:
    assert _systemd_utc("Sun 2026-11-30 02:00:00 UTC") == "2026-11-30T02:00:00Z"
    assert _systemd_utc("") is None and _systemd_utc("n/a") is None


def test_the_instance_and_an_app_without_a_database(tmp_path: Path) -> None:
    """The passport names the instance the test server stands as: the
    heartbeat says it. The service's app names no ``DATABASE_URL``: its entry
    has no database. The pair: the blank's entry has one."""
    _box(tmp_path)
    copy = tmp_path / PASSPORT_COPY
    data = yaml.safe_load(copy.read_text())
    data["instance"] = "goodo"
    copy.write_text(yaml.safe_dump(data, sort_keys=False))
    calls = []
    for call in _script(tmp_path):
        if "--format" in call.argv and SERVICE in str(call.argv):
            document = {"services": {"comms-app": {"environment": {"X": "1"}}}}
            call = FakeCall(call.argv, lines=((Stream.STDOUT, json.dumps(document)),))
        calls.append(call)
    with FakeRunner(*calls) as runner:
        code, printed, _ = _cli(tmp_path, ["--json", "state"], runner)
    assert code == 0
    found = json.loads(printed)
    assert found["components"]["product"]["instance"] == "goodo"
    by = {s["stack"]: s["entries"] for s in found["stacks"]}
    assert by[SERVICE][0]["database"] is False
    assert {e["entry"]: e for e in by[STACK]}[STACK]["database"] is True
