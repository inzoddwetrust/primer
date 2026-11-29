"""Tier 3 of DM-87 -- ``install --restore``, the dump before ``migrate``, the
archives of ``persistent`` volumes -- group ``q`` (later parts: theirs too).

A file of its own (the dispatcher's word, FIX of part A): a change here runs
group ``q`` alone (``tier3/groups.py`` ``affected``), not every group that a
change of ``test_tier3_whole_install.py`` runs. Its box comes from the same
preparation as every group of ``NEEDS_BOX``: the fixtures of
``test_tier3_whole_install.py`` are taken in here by name -- pytest finds a
module's fixtures by its names, and the autouse ones (``_group_box``,
``_mirror_back_at_the_pin``) apply to this module's tests too.
"""

import time
import warnings
from datetime import datetime
from pathlib import Path

from test_tier3_whole_install import (  # noqa: F401 -- fixtures, by name
    OPT,
    STACK,
    _container,
    _group_box,
    _group_elapsed_s,
    _mirror_back_at_the_pin,
    _passport,
    _psql,
    _run,
    _stdout,
    _verdict_of,
    mirror,
)


def test_probe_DM_87_an_old_schema_restores_and_migrates(tmp_path: Path) -> None:
    """DM-87 (A), group q, on the box of the group's preparation.

    The blank's migrations are one (``<base> -> 0001``, measured on stand
    #191): the "revision below the head" of the blank is the empty schema
    -- ``downgrade -1`` leaves no revision. So the probe holds what the blank
    can show: a table of data the code does not know (``dm87_kept``) in that
    empty schema, its database dumped (``db dump`` -- one database, as the old
    prod's dump comes; ``backup`` follows the passport's policy, off on this
    box), the manifest of the blank's dump gone (the old prod's has none),
    ``destroy``, ``install --restore`` of that directory: the database alone
    up, the dump restored (``foreign``), ``migrate`` brings the schema to the
    head, the data is there, the ``app`` started after ``migrate`` ended. A
    move over ten migrations is the rehearsal of velo, not this probe.

    Measured into the run's log first (par0 14.3): the composition of the box
    and what ``db dump`` says of each of its stacks, the head, what
    ``downgrade -1`` did, the time of each step; busybox ``tar`` of
    ``NGINX_IMAGE`` was measured on #191 (part C)."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    started = time.monotonic()
    measured: dict[str, object] = {}
    app = _container(STACK, "app")
    head = _psql("SELECT version_num FROM alembic_version")
    measured["head"] = head
    _psql("CREATE TABLE dm87_kept (v text)")
    _psql("INSERT INTO dm87_kept VALUES ('kept')")
    measured["downgrade"] = _run(
        ["docker", "exec", app, "python", "-m", "alembic", "downgrade", "-1"],
        expect=tuple(range(256)),
    )[-4:]
    measured["old"] = _psql(
        "SELECT CASE WHEN to_regclass('alembic_version') IS NULL THEN 'none' "
        "ELSE coalesce((SELECT max(version_num) FROM alembic_version), 'none') END"
    )
    # every stack of the box with a database: install --restore wants each
    composition = [
        name
        for name in _stdout(["ls", "/opt"])
        if name != "pridem" and (Path("/opt") / name / "current").is_symlink()
    ]
    measured["composition"] = composition
    steps: dict[str, float] = {}
    directory: Path | None = None
    dumped: dict[str, object] = {}
    for name in composition:
        mark = time.monotonic()
        verdict, printed = _verdict_of("db", "dump", name)
        steps[f"db dump {name}"] = round(time.monotonic() - mark, 1)
        found = [s for s in verdict.steps if s.name == "db_dump"]
        dumped[name] = [(verdict.result, s.reason, s.verify) for s in found]
        for dump in found:
            if not dump.verify or "path" not in dump.verify:
                continue
            path = Path(str(dump.verify["path"]))
            if directory is None:
                directory = path.parent
            elif path.parent != directory:  # one directory for install --restore
                path.rename(directory / path.name)
                path.with_suffix(".json").rename(directory / f"{path.stem}.json")
    measured["dumped"] = dumped
    warnings.warn(f"DM-87 A measure: {measured}", stacklevel=1)
    assert directory is not None, "no dump of the blank's database"
    (directory / f"{STACK}.json").unlink()  # the old prod's: no manifest

    mark = time.monotonic()
    verdict, printed = _verdict_of("destroy", "--confirm", "tier3-env")
    steps["destroy"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    passport = _passport(tmp_path, version=187)
    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "install", "--passport", str(passport), "--restore", str(directory)
    )
    steps["install --restore"] = round(time.monotonic() - mark, 1)
    facts = {(s.stack, s.name): s for s in verdict.steps}
    mine = [(n, s.status, s.duration_s) for (st, n), s in facts.items() if st == STACK]
    warnings.warn(f"DM-87 A run: {steps}, the steps of {STACK}: {mine}", stacklevel=1)
    warnings.warn(f"group time so far: {_group_elapsed_s():.0f} s", stacklevel=1)
    assert verdict.result in ("green", "incomplete"), printed
    restore = facts[(STACK, "db_restore")]
    assert restore.verify is not None and restore.verify.get("foreign") is True
    migrate = facts[(STACK, "migrate")]
    assert migrate.status == "ok", printed
    assert _psql("SELECT version_num FROM alembic_version") == head
    assert _psql("SELECT v FROM dm87_kept") == ["kept"]
    # the app saw no database before migrate: it started after migrate ended
    assert migrate.started is not None and migrate.duration_s is not None
    ended = migrate.started.timestamp() + migrate.duration_s
    [app_started] = _stdout(
        ["docker", "inspect", "-f", "{{.State.StartedAt}}", _container(STACK, "app")]
    )
    when = datetime.fromisoformat(app_started.replace("Z", "+00:00")[:26] + "+00:00")
    assert when.timestamp() >= ended - 1, (app_started, migrate.started)
    warnings.warn(f"DM-87 A took {time.monotonic() - started:.0f} s", stacklevel=1)
