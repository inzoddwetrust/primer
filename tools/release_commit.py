"""Whether ``ci.yml`` ran green on a commit, for ``release.yml`` (DM-250).

The button of release (``release.yml``) takes the last commit of the first
parent of ``main`` on which ``ci.yml`` (a push) finished green and a run of
``tier3.yml`` ran every group green (``tier3/groups.py --full-run``): it walks
the first parent from the head and asks both of each commit. This is the
first question: ``python tools/release_commit.py <runs.json>`` reads the
answer of ``GET actions/workflows/ci.yml/runs?head_sha=<commit>&event=push``
and exits 0 when the newest run of the commit finished ``success``; 1 with
the reason otherwise -- no run, one not finished, one that failed.
"""

import json
import sys
from pathlib import Path


def ci_green(runs: object) -> tuple[bool, str]:
    """The newest run of ``runs`` (the ``workflow_runs`` of the answer):
    green, and what to say of it."""
    if not isinstance(runs, list) or not runs:
        return False, "ci.yml has not run on this commit"
    found = [run for run in runs if isinstance(run, dict)]
    if not found:
        return False, "ci.yml has not run on this commit"
    last = max(found, key=lambda run: int(run.get("run_number", 0)))
    status = last.get("status")
    state = last.get("conclusion") if status == "completed" else status
    url = last.get("html_url", "")
    if state != "success":
        return False, f"ci.yml on this commit is {state}: {url}"
    return True, f"ci.yml on this commit is green: {url}"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python tools/release_commit.py <runs.json>")
        return 2
    answer = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    runs = answer.get("workflow_runs") if isinstance(answer, dict) else None
    green, said = ci_green(runs)
    print(said)
    return 0 if green else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
