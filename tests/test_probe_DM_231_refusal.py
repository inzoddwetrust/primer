"""DM-231: a command the machine refuses before any run -- its own check of
the box or of the arguments, no journal -- reaches the Panel as the refusal
``refused-before-run``; the Panel no longer waits on "taken" for ever."""

from pathlib import Path

from agent_support import AgentPanel, Clock, PridemInProcess
from test_agent import Pauses, _agent, fs_root

__all__ = ["fs_root"]  # the fixture of test_agent


def test_probe_DM_231_a_refusal_before_a_run_reaches_the_panel(fs_root: Path) -> None:
    """``update brand`` on a box with no passport: the machine refuses it
    before the plan (no journal); the agent refuses the command to the
    Panel, once, and runs it no more. The pair: a command that runs gets its
    verdict, no refusal."""
    clock = Clock()
    panel, pauses = AgentPanel(clock), Pauses(clock)
    said: list[str] = []
    machine = PridemInProcess(fs_root)
    agent = _agent(fs_root, panel, machine, pauses, said)
    panel.queue.append({"verb": "update", "args": {"component": "brand"}})
    command = agent.client.next_command()
    assert command is not None
    agent.handle(command)
    assert panel.refusals == {"cmd-1": "refused-before-run"}
    assert panel.verdicts == {} and len(machine.calls) == 1
    assert said[-1] == "command cmd-1: refused by the machine before a run"
    # the pair
    panel.queue.append({"verb": "status", "args": {}})
    command = agent.client.next_command()
    assert command is not None
    agent.handle(command)
    assert len(panel.verdicts) == 1 and "cmd-2" not in panel.refusals
