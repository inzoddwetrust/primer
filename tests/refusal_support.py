"""A refusal before execution as a test reads it (DM-241).

A refusal prints no verdict; with ``--json`` its object goes to stdout for
the agent (``cli-refusal.v1``). ``no_verdict`` is what the tests of earlier
cards meant by an empty stdout: nothing on it but, with ``--json``, the
refusal's object -- one line, of the schema.
"""

from pridem.report.refusal import REFUSAL


def no_verdict(out: str) -> bool:
    """Nothing on stdout but a refusal's object, if anything."""
    if out == "":
        return True
    lines = out.splitlines()
    if len(lines) != 1:
        return False
    REFUSAL.validate_json(lines[0])
    return True
