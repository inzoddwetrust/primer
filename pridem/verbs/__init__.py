"""The machine's verbs (TZ sections 7.2, 9.1): each an argument schema and a run.

The schema and the run are shared by the CLI and, from P2, the Panel's queue;
``cli.py`` only turns a command line into a verb's arguments. An unknown verb
or argument, and a busy box, are refused before anything runs: exit 1, a
message on stderr, no verdict (contract 2 v1.9).
"""

from pridem.verbs.base import GROUPS, Context, Destructive, Group, Refused, Verb
from pridem.verbs.check import CHECK
from pridem.verbs.data import (
    BACKUP,
    DB,
    LOGS,
    RESTART,
    RESTORE,
    SEED,
    START,
    STOP,
    VERB,
)
from pridem.verbs.deploy import (
    DEPLOY,
    DESTROY,
    DOCTOR,
    INSTALL,
    REINSTALL,
    ROLLBACK,
    UPDATE,
)
from pridem.verbs.gc import GC
from pridem.verbs.panel import (
    DECLARED,
    KEY_CHECK,
    KEY_LOOK,
    LOGS_FIND,
    LOGS_TAIL,
    STOP_RUN,
    TEST,
)
from pridem.verbs.register import REGISTER
from pridem.verbs.report import REPORT
from pridem.verbs.self_update import SELF_UPDATE
from pridem.verbs.ssl import SSL
from pridem.verbs.state import STATE
from pridem.verbs.status import STATUS
from pridem.verbs.version import VERSION

VERBS: dict[str, Verb] = {
    verb.name: verb
    for verb in (
        VERSION,
        STATUS,
        STATE,
        GC,
        REGISTER,
        SELF_UPDATE,
        SSL,
        CHECK,
        INSTALL,
        UPDATE,
        DEPLOY,
        ROLLBACK,
        DOCTOR,
        REINSTALL,
        DESTROY,
        REPORT,
        DB,
        BACKUP,
        RESTORE,
        SEED,
        VERB,
        LOGS,
        START,
        STOP,
        RESTART,
        TEST,
        DECLARED,
        KEY_CHECK,
        LOGS_FIND,
        LOGS_TAIL,
        STOP_RUN,
        KEY_LOOK,
    )
}

__all__ = ["GROUPS", "VERBS", "Context", "Destructive", "Group", "Refused", "Verb"]
