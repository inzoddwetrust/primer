"""A person's press that reaches the step waiting under the box's lock (DM-377).

A run that shows a key to add waits for a person's "Check the key". The step
puts a mark, ``key-wait`` beside the lock, holding its run id; ``pridem
key-look <run_id>`` -- the button's command, which takes no lock -- takes the
mark away; the step looks once a second whether the mark is there and, once it
is gone, looks at the repository once. A press finds the mark or is refused
(``key-not-waiting``): none is left over for a wait that begins later.

``Presses`` is made for a run a person started -- of the Panel or of the
console. A run of a timer, and one the Panel began by itself (``attended:
false``, an automatic update), has none: nobody is there to press, and its
step without access is red at once.
"""

from collections.abc import Callable
from pathlib import Path

from pridem.files import atomic_write
from pridem.interrupt import Interrupt
from pridem.state import KEY_WAIT

LOOK_S = 1.0
"""How often the step looks whether its mark is gone: a file, no request."""


class Presses[C]:
    """The mark of the run ``run_id`` in the machine's directory ``root``;
    ``C`` -- the context of a step."""

    def __init__(self, root: Path, run_id: str) -> None:
        self.path = root / KEY_WAIT
        self.run_id = run_id
        self.waited: dict[str, Callable[[C], None]] = {}
        """The keys this run waited for, by alias, each with its question (of
        the step's context) to ask again: GitHub spreads a new key server by
        server, so the next command may be refused by a key just seen to work
        (DM-111)."""

    def begin(self) -> None:
        """Wait for a press from now on."""
        atomic_write(self.path, self.run_id + "\n", mode=0o600)

    def end(self) -> None:
        """No press is waited for."""
        self.path.unlink(missing_ok=True)

    def wait(self, interrupt: Interrupt) -> None:
        """Until a person presses; a signal ends it (``stop-run``)."""
        while self.path.exists():
            interrupt.sleep(LOOK_S)
        interrupt.check()


def press(root: Path, run_id: str) -> bool:
    """The press: the mark of ``run_id`` taken away; ``False`` -- that run
    waits for none now."""
    path = root / KEY_WAIT
    try:
        if path.read_text(encoding="utf-8").strip() != run_id:
            return False
        path.unlink()
    except (FileNotFoundError, UnicodeDecodeError):
        return False
    return True
