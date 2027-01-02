"""``register --reconnect`` (DM-242): a box with a connection before is
connected anew by the Panel's command -- its old connection forgotten.

What of the old connection is in the way of the new one, and goes once the
Panel has said 201 to the new token (``forget``), in this order:

- the agent's service is stopped when it runs: it holds the old registration
  in its memory and would go on with it; ``pridem agent install`` of
  ``install.sh`` starts it with the new one;
- the passport's copy, ``/opt/pridem/passport.yaml``: the old server's -- an
  older version than the new Panel's would be refused (``version-back``), a
  Panel away would put the old server's passport on the box, and it holds the
  old secrets;
- ``/opt/pridem/ops``, the ops repository of a box connected by ``--ops``
  before DM-241: no source of a passport any more, other servers' passports in
  it;
- every key of access to a repository -- ``keys/*`` but ``keys/age.key``: the
  deploy keys of the old product, ``ops_key`` of a box of ``--ops``, their
  blocks of ``ssh_config`` (the file goes whole) and the hosts kept for them
  (the owner's word 02.12: a server of a new purpose keeps no key to the old
  one's repositories). A new install mints the keys it needs anew and draws
  their blocks; the fact names what went, never what was in it;
- ``agent/cursor.json``: ``through`` the newest run of ``history/`` -- the
  runs of the old server are not the new one's to send; this run's own
  verdict, written after, goes to the new Panel. Written under ``agent.lock``
  with the agent stopped: the agent is the cursor's other writer;
- ``agent/handed.json`` (DM-428): a command of the old Panel the agent took
  and left to the next one -- the new Panel knows no such command; removed
  under the same lock. The old Panel ends it by its ``expires_at``.

The registration itself is replaced last, by ``register``.

What stays: the box's key (a failed reconnect would leave the old connection
standing; the Panel gets the same public half anew), its age key,
``history/`` and ``journal/``.

A box with a product on it is not reconnected (``product``): ``destroy --all``
first -- the facts on the disk ``destroy --all`` takes off: ``state.json``,
``kept-volumes.json``, an ``/opt/<stack>`` with the machine's mark.
"""

import shutil
from pathlib import Path

from pridem.events import Json
from pridem.identity import (
    AgentRunning,
    Cursor,
    agent_lock,
    cursor_path,
    handed_path,
    write_cursor,
)
from pridem.state import HISTORY, STATE
from pridem.steps.agent_service import UNIT, unit_state
from pridem.steps.base import StepContext, StepFailed
from pridem.steps.compose import out
from pridem.steps.destroy import KEPT
from pridem.steps.git import KEYS
from pridem.steps.passport import AGE_KEY, BOX_HOME, PASSPORT_COPY
from pridem.steps.sources import marked

OPS = BOX_HOME / "ops"
"""The ops repository of a box of ``--ops`` (0.1.14 and before)."""


def product(fs_root: Path) -> list[str]:
    """What of a product is on the box: nothing -- ``[]``."""
    home = fs_root / BOX_HOME
    found = [name for name in (STATE, KEPT) if (home / name).exists()]
    mine, _ = marked(fs_root)
    return found + [str(path) for path in mine]


def _gone(path: Path) -> bool:
    """``path`` removed; whether there was something."""
    if path.is_symlink() or path.is_file():
        path.unlink()
        return True
    if path.is_dir():
        shutil.rmtree(path)
        return True
    return False


def forget(ctx: StepContext, fs_root: Path) -> dict[str, Json]:
    """The old connection forgotten (see the module); what went."""
    home = fs_root / BOX_HOME
    agent = unit_state(ctx, "is-active")
    if agent in ("active", "activating", "reloading"):
        # the agent's end waits for its open request, up to its END_S (DM-428):
        # systemd holds the stop by its own 90 s, no limit of the passport
        out(ctx, ["systemctl", "stop", UNIT], timeout=None)
    try:
        with agent_lock(home):
            runs = sorted(p.stem for p in (home / HISTORY).glob("*.json"))
            if runs:
                write_cursor(home, Cursor(through=runs[-1]))
            else:
                cursor_path(home).unlink(missing_ok=True)
            handed_path(home).unlink(missing_ok=True)  # the old Panel's (DM-428)
    except AgentRunning:
        raise StepFailed("agent-running") from None
    keys = fs_root / KEYS
    doomed = (
        sorted(p for p in keys.iterdir() if p.name != AGE_KEY.name)
        if keys.is_dir() and not keys.is_symlink()
        else []
    )
    return {
        "agent": agent or "absent",
        "copy": _gone(fs_root / PASSPORT_COPY),
        "ops": _gone(fs_root / OPS),
        "keys": [path.name for path in doomed if _gone(path)],
        **({"through": runs[-1]} if runs else {}),
    }
