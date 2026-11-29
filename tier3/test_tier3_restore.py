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

import yaml
from test_tier3_whole_install import (  # noqa: F401 -- fixtures, by name
    FILES_VOLUME,
    OPT,
    STACK,
    _container,
    _group_box,
    _group_elapsed_s,
    _mirror_back_at_the_pin,
    _passport,
    _pridem,
    _psql,
    _run,
    _stdout,
    _verdict_of,
    mirror,
)

from pridem.report.schema import Verdict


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

    Measured into the run's log first (par0 14.3): the composition of the box,
    which stacks have no ``DATABASE_URL`` (``db dump`` refuses them before its
    plan -- FIX 2: on stand #191 the service of the blank and
    ``primer-blank-files``), the dumps ``install --restore`` will be given --
    the stacks with a database, the ones it expects -- the head, what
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
    # the stacks of the box; a database is what the machine counts as one --
    # DATABASE_URL of the app (FIX 2): db dump refuses the others before its
    # plan, and install --restore asks no dump of them either
    composition = [
        name
        for name in _stdout(["ls", "/opt"])
        if name != "pridem" and (Path("/opt") / name / "current").is_symlink()
    ]
    measured["composition"] = composition
    steps: dict[str, float] = {}
    directory: Path | None = None
    dumped: dict[str, object] = {}
    no_database: list[str] = []
    for name in composition:
        mark = time.monotonic()
        code, out, err = _pridem("--json", "db", "dump", name)
        steps[f"db dump {name}"] = round(time.monotonic() - mark, 1)
        if code == 1 and any("has no DATABASE_URL" in line for line in err):
            no_database.append(name)  # no database: said, not a failure
            continue
        verdict = Verdict.model_validate_json("\n".join(out))  # a database: dumped
        assert verdict.result == "green", "\n".join(err)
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
    measured["no DATABASE_URL"] = no_database
    measured["install --restore expects"] = sorted(
        p.name
        for p in (directory.iterdir() if directory else [])
        if p.suffix == ".dump"
    )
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


def _box_passport(tmp_path: Path, *, backup: bool) -> Path:
    """The tier-3 passport, its backup policy as asked: ``backup`` archives
    nothing with the policy off (FIX 1 of part A)."""
    path = _passport(tmp_path, version=200)
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document["policies"]["backup"] = {"enabled": backup}
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _in_volume(volume: str, script: str) -> list[str]:
    from pridem.steps.edge import NGINX_IMAGE

    return _stdout(
        ["docker", "run", "--rm", "--network", "none", "-v", f"{volume}:/v",
         "--entrypoint", "sh", NGINX_IMAGE, "-c", script]
    )  # fmt: skip


def test_probe_DM_87_a_move_keeps_data_and_files(tmp_path: Path) -> None:
    """DM-87 (C), group q, after the probe of part A (its box restored): the
    move of the blank. Data in its database (``dm87_moved``) and a file with a
    space in its name in the persistent volume of ``primer-blank-files``;
    ``backup`` (policy on) -- the dumps and the archive of the volume;
    ``destroy``, and the persistent volume removed (``destroy`` keeps it: a
    new box has none); ``install --restore`` of the backup; ``update`` (the
    next deploy). The data and the file are there; the time of each step is
    printed.

    Measured first (par0 14.3, the dispatcher's word on B): ``update`` with
    nothing changed -- ``/health.alembic_head`` of the app, the code's head,
    the fact ``migrate.acted`` and the lines ``alembic upgrade`` of its
    journal: ``acted`` on a database at the head is a defect, asked about."""
    assert (OPT / "current").is_symlink(), "the group's box is installed"
    started = time.monotonic()
    steps: dict[str, float] = {}

    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "update", "--passport", str(_box_passport(tmp_path, backup=True))
    )
    steps["update, backup on"] = round(time.monotonic() - mark, 1)
    assert verdict.result in ("green", "incomplete"), printed
    mark = time.monotonic()
    verdict, printed = _verdict_of("update")
    steps["update, nothing changed"] = round(time.monotonic() - mark, 1)
    migrate = [s for s in verdict.steps if s.stack == STACK and s.name == "migrate"]
    journal = Path("/opt/pridem") / str(verdict.log_ref)
    upgrades = [
        line for line in journal.read_text(encoding="utf-8").splitlines()
        if "alembic" in line and "upgrade" in line
    ]  # fmt: skip
    app = _container(STACK, "app")
    health = _run(
        ["docker", "exec", app, "python", "-c",
         "import json,urllib.request;print(json.load(urllib.request.urlopen("
         "'http://127.0.0.1:8000/health')).get('alembic_head'))"],
        expect=tuple(range(256)),
    )  # fmt: skip
    measured = {
        "health alembic_head": health[-1:],
        "migrate fact": [m.verify for m in migrate],
        "alembic upgrade lines": len(upgrades),
    }
    warnings.warn(f"DM-87 B measure: {measured}", stacklevel=1)
    assert verdict.result in ("green", "incomplete"), printed
    assert [m.verify and m.verify.get("acted") for m in migrate] == [False], (
        "migrate acted on a database at the head: stop, ask"
    )

    _psql("CREATE TABLE dm87_moved (v text)")
    _psql("INSERT INTO dm87_moved VALUES ('moved')")
    _in_volume(FILES_VOLUME, 'echo people > "/v/dm87 a file.txt"')
    mark = time.monotonic()
    verdict, printed = _verdict_of("backup")
    steps["backup"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    archived = [s for s in verdict.steps if s.name == "volume_dump"]
    dumps = [s for s in verdict.steps if s.name == "db_dump"]
    warnings.warn(
        f"DM-87 C backup: {[(s.stack, s.verify) for s in archived]}", stacklevel=1
    )
    assert archived and dumps, printed
    directory = Path(str((dumps[0].verify or {})["path"])).parent

    mark = time.monotonic()
    verdict, printed = _verdict_of("destroy", "--confirm", "tier3-env")
    steps["destroy"] = round(time.monotonic() - mark, 1)
    assert verdict.result == "green", printed
    _run(["docker", "volume", "rm", FILES_VOLUME])  # a new box has none
    mark = time.monotonic()
    verdict, printed = _verdict_of(
        "install",
        "--passport",
        str(_box_passport(tmp_path, backup=True)),
        "--restore",
        str(directory),
    )
    steps["install --restore"] = round(time.monotonic() - mark, 1)
    restored = [s for s in verdict.steps if s.name == "volume_restore"]
    warnings.warn(
        f"DM-87 C restore: {[(s.stack, s.status, s.verify) for s in restored]}",
        stacklevel=1,
    )
    assert verdict.result in ("green", "incomplete"), printed
    mark = time.monotonic()
    verdict, printed = _verdict_of("update")
    steps["update after the move"] = round(time.monotonic() - mark, 1)
    warnings.warn(f"DM-87 C steps: {steps}", stacklevel=1)
    warnings.warn(f"group time so far: {_group_elapsed_s():.0f} s", stacklevel=1)
    assert verdict.result in ("green", "incomplete"), printed
    assert _psql("SELECT v FROM dm87_moved") == ["moved"]
    assert _in_volume(FILES_VOLUME, 'cat "/v/dm87 a file.txt"') == ["people"]
    warnings.warn(f"DM-87 C took {time.monotonic() - started:.0f} s", stacklevel=1)
