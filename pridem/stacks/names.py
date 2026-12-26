"""The names of the machine's own stacks -- of its plans, its journal lines and
its docker objects -- one source of truth (DM-102).

Every one starts with ``pridem-``: the field ``stack`` of a verdict is shared
with a product's entries, and the facts of a run are keyed by ``(stack,
name)``. A product may not take ``pridem`` or the prefix (contract 3 rule 67),
so no entry of a product can be named as a stack of the machine -- and a
product's entry ``frontend``, ``backup`` or ``edge`` is its own.
"""

MACHINE_PREFIX = "pridem-"

PRIDEM = "pridem"
"""The machine itself -- the stack of its own journal lines (the clock):
its name, reserved whole (gate of DM-102)."""

HOST = "pridem-host"
PASSPORT = "pridem-passport"
HOST_POLICY = "pridem-host-policy"
"""``policies.host`` of the passport: swap, memory, password login (DM-132)."""
NETWORK = "pridem-network"
TIMERS = "pridem-timers"
SOURCES = "pridem-sources"
DEPENDENCIES = "pridem-dependencies"
ROLLBACK = "pridem-rollback"
POINTS = "pridem-points"
"""Deferred: the networks of the pairs of the box, before any stack (DM-23)."""
SERVICES = "pridem-services"
"""Deferred: becomes the entries of the services and ``SEAMS``."""
PRODUCT = "pridem-product"
"""Deferred: becomes the entries of the product and ``SEAMS``."""
SEAMS = "pridem-seams"
EDGE = "pridem-edge"
FRONTEND = "pridem-frontend"
FINALIZE = "pridem-finalize"
DESTROY = "pridem-destroy"
STOPPED = "pridem-stopped"
RESTORE = "pridem-restore"
"""``restore`` (DM-228): what the backup puts back, before its entries."""
BOX = "pridem-box"
BACKUP = "pridem-backup"
SEED = "pridem-seed"
IDENTITY = "pridem-identity"
"""The box's key and its registration in the Panel (``register``, DM-139)."""
AGENT = "pridem-agent"
"""The agent's service (``pridem agent install``, DM-143)."""
MACHINE = "pridem-machine"
"""The machine installing a release of itself (``self-update``, DM-163)."""
VERDICT = "pridem-verdict"
"""The stack of a journal line about the verdict itself (its build)."""
KEYS = "pridem-keys"
"""``key-check``: the keys of the box looked at (DM-309)."""
LOGS = "pridem-logs"
"""``logs-find``, ``logs-tail``: the logs of the box read (DM-309)."""
DECLARED = "pridem-declared"
"""``declared [<ref>]``: what a commit of the product declares (DM-324)."""
FIT = "pridem-fit"
"""``product_fit``: the passport against what the commit declares, before
anything is built or stopped (DM-325)."""
CODE = "pridem-code"
"""``code_ahead``: the code reached before ``reinstall`` removes anything
(DM-420)."""
SAME = "pridem-same"
"""``nothing_new``: an update with nothing new ends here (package 21.12)."""

MACHINE_STACKS: frozenset[str] = frozenset(
    {
        HOST, PASSPORT, HOST_POLICY, NETWORK, TIMERS, SOURCES, DEPENDENCIES,
        ROLLBACK, POINTS, SERVICES, PRODUCT, SEAMS, EDGE, FRONTEND, FINALIZE,
        DESTROY, STOPPED, BOX, BACKUP, SEED, IDENTITY, AGENT, MACHINE,
        VERDICT, KEYS, LOGS, DECLARED, FIT, CODE, SAME,
    }
)  # fmt: skip

HOST_LABEL = "pridem-host"
"""``pridem.stack`` of the machine's networks."""
EDGE_LABEL = "pridem-edge"
"""``pridem.stack`` of the edge's objects (its compose project's name)."""
EGRESS_LABEL = "pridem-egress"
"""``pridem.stack`` of the egress proxy's objects (its compose project's name)."""
