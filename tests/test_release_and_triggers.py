"""DM-55: a release of the machine needs a green tier 3 on its commit; CI and
tier 3 run on pull requests, without secrets.

DM-82: the release needs ``ci.yml`` green on its commit too, and its tier 1
runs every check of ``ci.yml``; neither the gate nor the release job can be
made conditional or allowed to fail. The secret check reads the parsed
workflow, not a string: a secret is any ``${{ }}`` expression that names
``secrets`` -- ``secrets.X``, ``secrets['X']``, ``toJSON(secrets)`` -- anywhere
in the document, and only the ``env`` of a step that does not run on a pull
request may hold one; ``secrets: inherit``, ``pull_request_target`` and
``workflow_run`` (which run with secrets on code a pull request sent) are
refused in every workflow.

The release gate runs here as the workflow runs it -- its ``run`` text under
``bash`` -- with a stub ``gh`` on ``PATH`` that answers the runs of each
workflow from its own file and records its arguments. The rest is read from
the workflow text; each check is a function of the text, so each planted
defect sits next to the tree it must pass.
"""

import json
import os
import re
import sys
from pathlib import Path

import yaml

from pridem.runner import Stream, SubprocessRunner

REPO = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO / ".github" / "workflows"
GATE = "ci and tier 3 are green on this commit"
GATED = ("ci.yml", "tier3.yml")
SECRET = re.compile(r"\$\{\{[^}]*\bsecrets\b")
NOT_ON_PULL_REQUESTS = "github.event_name != 'pull_request'"
STAND = "github.ref == 'refs/heads/main' && github.event_name != 'pull_request'"
"""The condition of a step with a secret of the stand (DM-187): main, and no
pull request -- the secrets live in the environment stand, main only."""
STAND_ENVIRONMENT = f"${{{{ ({STAND}) && 'stand' || '' }}}}"
UNSAFE_TRIGGERS = ("pull_request_target", "workflow_run")
SHA = "0123456789abcdef0123456789abcdef01234567"
DM_10 = "test_probe_DM_10_blank_is_fetched_by_ref_over_ssh"
STUB = f"""#!{sys.executable}
import json, os, sys
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if "/actions/runs/" in sys.argv[2]:  # the jobs of a run (DM-125)
    run = sys.argv[2].split("/actions/runs/")[1].split("/")[0]
    sys.stdout.write(open(os.path.join(os.environ["STUB_RUNS"], "jobs-" + run)).read())
    raise SystemExit(0)
workflow = sys.argv[2].split("/actions/workflows/")[1].split("/")[0]
sys.stdout.write(open(os.path.join(os.environ["STUB_RUNS"], workflow)).read())
"""
GROUPS = tuple("abcdefghijnpqrstu")  # package 21.12: r, s, t, u cut out of e, g
"""Every group of tier 3: a full run (DM-125; ten groups since DM-162,
fifteen since DM-208, sixteen since DM-163). Changed by the package 21.12: the
seventeen of now -- a run of the seventeen of before lacks r, s, t, u."""


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _document(text: str) -> dict[str, object]:
    loaded = yaml.safe_load(text)
    assert isinstance(loaded, dict)
    return loaded


def _triggers(text: str) -> dict[str, object]:
    loaded = yaml.safe_load(text)
    found = loaded.get("on", loaded.get(True))  # YAML 1.1 reads `on` as true
    assert isinstance(found, dict)
    return found


def _steps(text: str, job: str) -> list[dict[str, object]]:
    jobs = _document(text)["jobs"]
    assert isinstance(jobs, dict)
    steps = jobs[job]["steps"]
    assert isinstance(steps, list)
    return steps


TAG_CLEANUP = "the tag of a failed release goes"


def _tag_cleanup(name: str, job: dict[str, object], key: str) -> object:
    """The one conditional step of a release (DM-187, D7): last, on a failure
    after this run made its tag -- it deletes that tag when it is still its
    own. ``None`` for anything else."""
    steps = job["steps"]
    assert isinstance(steps, list)
    last = steps[-1]
    if (
        name == "release"
        and key == "if"
        and isinstance(last, dict)
        and last.get("name") == TAG_CLEANUP
        and last.get("if") == "failure() && env.TAG_MADE == '1'"
    ):
        return last
    return None


def gate_problems(text: str) -> list[str]:
    """What the release workflow ``text`` lacks to release only a commit with a
    green tier 3."""
    jobs = _document(text)["jobs"]
    assert isinstance(jobs, dict)
    release = jobs["release"]
    problems: list[str] = []
    if release.get("permissions", {}).get("actions") != "read":
        problems.append("release: no actions: read")
    for job_name, job in jobs.items():
        for key in ("if", "continue-on-error"):
            if key in job:
                problems.append(f"{job_name}: the job has {key}:")
            for step in job["steps"]:
                if key in step and step is not _tag_cleanup(job_name, job, key):
                    problems.append(f"{job_name}: a step has {key}:")
    names = [
        str(step.get("name", step.get("run", step.get("uses"))))
        for step in release["steps"]
    ]
    if GATE not in names:
        return [*problems, "release: no gate"]
    gate = names.index(GATE)
    run = str(release["steps"][gate].get("run", ""))
    for workflow in GATED:
        if f"actions/workflows/{workflow}/runs" not in run:
            problems.append(f"release: the gate does not ask {workflow}")
    if "tier3/groups.py --full-run" not in run:  # DM-125: every group green
        problems.append("release: the gate takes a run of some groups of tier 3")
    later = [
        i
        for i, step in enumerate(release["steps"])
        if "gh release create" in str(step.get("run", ""))
        or "pip wheel" in str(step.get("run", ""))
    ]
    if not later or gate > min(later):
        problems.append(
            "release: the tier 3 gate is not before the wheel and the release"
        )
    return problems


def _gate(
    tmp_path: Path,
    runs: list[dict[str, object]],
    ci: list[dict[str, object]] | None = None,
    groups: dict[int, tuple[str, ...]] | None = None,
) -> tuple[int, str, list[list[str]]]:
    """The gate with ``runs`` for tier 3 and ``ci`` for ci.yml (the same runs
    when not given); ``groups`` -- the groups each run of tier 3 ran (every
    group when not given, DM-125)."""
    [step] = [
        s for s in _steps(_text("release.yml"), "release") if s.get("name") == GATE
    ]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    gh = bin_dir / "gh"
    gh.write_text(STUB)
    gh.chmod(0o755)
    answers = tmp_path / "runs"
    answers.mkdir(exist_ok=True)
    for workflow, given in (
        ("tier3.yml", runs),
        ("ci.yml", runs if ci is None else ci),
    ):
        (answers / workflow).write_text(
            json.dumps({"total_count": len(given), "workflow_runs": given})
        )
    for run in runs:
        number = run["run_number"]
        assert isinstance(number, int)
        ran = (groups or {}).get(number, GROUPS)
        jobs = [{"name": "plan", "conclusion": "success"}] + [
            {"name": f"box ({group})", "conclusion": run["conclusion"]} for group in ran
        ]
        (answers / f"jobs-{number}").write_text(json.dumps({"jobs": jobs}))
    log = tmp_path / "gh.log"
    log.write_text("")
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GITHUB_REPOSITORY": "inzoddwetrust/primer",
        "SHA": SHA,  # DM-119: named by the first step of the release job
        "RUNNER_TEMP": str(tmp_path),
        "STUB_RUNS": str(answers),
        "STUB_LOG": str(log),
    }
    said: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        said.append(line)

    done = SubprocessRunner().run(
        ["bash", "-eo", "pipefail", "-c", str(step["run"])],
        expect=(0, 1),
        timeout=60,
        env=env,
        cwd=REPO,  # the workflow's steps run in the clone (tier3/groups.py)
        on_line=keep,
    )
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    return done.code, "\n".join(said), calls


def _run(number: int, status: str, conclusion: str | None) -> dict[str, object]:
    return {
        "id": number,
        "event": "push",
        "run_number": number,
        "status": status,
        "conclusion": conclusion,
        "html_url": f"https://github.com/inzoddwetrust/primer/actions/runs/{number}",
    }


def test_a_release_needs_the_latest_tier_3_of_its_commit_green(tmp_path: Path) -> None:
    """Changed by DM-119: the gate reads the commit as ``SHA`` -- the first step
    of the release job names it for both ways (the button, a pushed tag).

    Changed by DM-125 (on the dispatcher's word): tier 3 runs the groups a
    push touches, so a release takes the newest run of tier 3 where every
    group ran -- by a push or by hand -- and it must be green; the gate asks
    the runs of tier 3 of every event and the jobs of each. Every refusal of
    before and the pair stay, on full runs; a green run of some groups is a
    new refusal. ci.yml as before."""
    code, said, calls = _gate(tmp_path, [_run(7, "completed", "success")])
    assert (code, calls) == (
        0,
        [
            [
                "api",
                f"repos/inzoddwetrust/primer/actions/workflows/ci.yml/runs?head_sha={SHA}&event=push&per_page=100",
            ],
            [
                "api",
                f"repos/inzoddwetrust/primer/actions/workflows/tier3.yml/runs?head_sha={SHA}&per_page=100",
            ],
            ["api", "repos/inzoddwetrust/primer/actions/runs/7/jobs?per_page=100"],
        ],
    )
    assert "ci.yml on this commit is green" in said
    assert "tier3.yml in full on this commit is green" in said
    refused = {
        "red": ([_run(7, "completed", "failure")], "is failure"),
        "running": ([_run(7, "in_progress", None)], "is in_progress"),
        "queued": ([_run(7, "queued", None)], "is queued"),
        "not run": (
            [],
            {
                "ci.yml": "has not run on this commit",
                "tier3.yml": "has no run of every group",
            },
        ),
        "red after green": (
            [_run(7, "completed", "success"), _run(8, "completed", "failure")],
            "is failure",
        ),
    }
    green = [_run(9, "completed", "success")]
    for label, (runs, words) in refused.items():
        # each refusal by each workflow, the other one green
        for workflow, tier3, ci in (
            ("ci.yml", green, runs),
            ("tier3.yml", runs, green),
        ):
            expected = str(words[workflow] if isinstance(words, dict) else words)
            code, said, _ = _gate(tmp_path, tier3, ci=ci)
            [line] = [x for x in said.splitlines() if expected in x]
            assert code == 1 and line.startswith(workflow), (label, workflow, said)
    # the pair of "red after green": green after red is a release
    code, _, _ = _gate(
        tmp_path, [_run(8, "completed", "success"), _run(7, "completed", "failure")]
    )
    assert code == 0
    # DM-125: a green run of some groups is no release; the pair -- a full run
    # older than it, green, is
    code, said, _ = _gate(
        tmp_path, [_run(10, "completed", "success")], ci=green, groups={10: ("a", "c")}
    )
    assert code == 1 and "tier3.yml has no run of every group" in said, said
    code, _, _ = _gate(
        tmp_path,
        [_run(10, "completed", "success"), _run(11, "completed", "success")],
        ci=green,
        groups={11: ("a",)},
    )
    assert code == 0


def test_the_gate_comes_first_with_its_permission() -> None:
    """Changed by DM-125 (on the dispatcher's word): the gate asks ci.yml and
    tier3.yml by their runs' addresses, and decides tier 3 by tier3/groups.py
    --full-run -- a planted gate without it, taking the newest run whatever groups
    it ran, is refused; the defect without ci is planted in the new form.

    Changed by DM-187 (D7): the one conditional step a release may have is the
    last, deleting on a failure the tag this run made; any other is refused,
    and so is that step anywhere but last."""
    text = _text("release.yml")
    assert gate_problems(text) == []
    planted = {
        "no permission": text.replace("      actions: read\n", ""),
        "no gate": text.replace(
            f"      - name: {GATE}\n", "      - name: something else\n"
        ),
    }
    steps = _steps(text, "release")
    [gate] = [s for s in steps if s.get("name") == GATE]
    moved = yaml.safe_load(text)
    moved["jobs"]["release"]["steps"] = [s for s in steps if s is not gate] + [gate]
    planted["after the release"] = yaml.safe_dump(moved)
    gate_line = f"      - name: {GATE}\n"
    planted["the gate conditional"] = text.replace(
        gate_line, gate_line + "        if: github.ref == 'refs/heads/x'\n"
    )
    planted["the gate may fail"] = text.replace(
        gate_line, gate_line + "        continue-on-error: true\n"
    )
    planted["the release job may fail"] = text.replace(  # DM-250: needs choose too
        "    needs: [choose, tier1]\n",
        "    needs: [choose, tier1]\n    continue-on-error: true\n",
    )
    planted["tier 1 conditional"] = text.replace(
        "  tier1:\n", "  tier1:\n    if: github.ref == 'refs/heads/x'\n"
    )
    planted["the gate without ci"] = text.replace(
        "actions/workflows/ci.yml/runs", "actions/workflows/tier3.yml/runs"
    )
    # DM-125: the gate's main risk -- the newest run taken, full or not
    planted["the gate without a full run"] = text.replace(
        "tier3/groups.py --full-run", "tier3/groups.py --affected"
    )
    cleanup = [s for s in steps if s.get("name") == TAG_CLEANUP]
    early = yaml.safe_load(text)
    early["jobs"]["release"]["steps"] = cleanup + [s for s in steps if s not in cleanup]
    planted["the cleanup not last"] = yaml.safe_dump(early)
    for label, defect in planted.items():
        assert defect != text, label
        assert gate_problems(defect) != [], label


def _check_lines(job: dict[str, object]) -> list[str]:
    steps = job["steps"]
    assert isinstance(steps, list)
    return [
        line.strip()
        for step in steps
        if isinstance(step, dict) and isinstance(step.get("run"), str)
        for line in str(step["run"]).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def tier1_problems(ci: str, release: str) -> list[str]:
    """Lines of the Python jobs of ``ci.yml`` that tier 1 of the release does
    not run: every check of CI runs on the commit of a release."""
    ci_jobs = _document(ci)["jobs"]
    release_jobs = _document(release)["jobs"]
    assert isinstance(ci_jobs, dict) and isinstance(release_jobs, dict)
    tier1 = set(_check_lines(release_jobs["tier1"]))
    problems: list[str] = []
    python_jobs = [
        job
        for job in ci_jobs.values()
        if "actions/setup-python@" in json.dumps(job["steps"])
    ]
    if not python_jobs:
        return ["ci.yml: no Python job"]
    for job in python_jobs:
        for line in _check_lines(job):
            if line not in tier1:
                problems.append(f"tier1 of the release does not run: {line}")
    return problems


def test_tier1_of_a_release_runs_every_check_of_ci() -> None:
    ci, release = _text("ci.yml"), _text("release.yml")
    assert tier1_problems(ci, release) == []
    assert "python -m pridem.conformance.stack --selftest" in ci  # the pair
    planted = {
        "no conformance": release.replace(
            "        run: python -m pridem.conformance.stack --selftest\n", ""
        ),
        "no groups": release.replace(
            "          python tier3/groups.py --selftest\n", ""
        ),
        "no mypy": release.replace("      - run: mypy .\n", ""),
    }
    for label, defect in planted.items():
        assert defect != release, label
        assert tier1_problems(ci, defect) != [], label


def secret_problems(text: str) -> list[str]:
    """Secrets the workflow ``text`` could give to code a pull request sent:
    an unsafe trigger, ``secrets: inherit``, or a secret anywhere but the
    ``env`` of a step that does not run on a pull request."""
    document = _document(text)
    problems = [
        f"on: {trigger} runs with secrets on a pull request's code"
        for trigger in UNSAFE_TRIGGERS
        if trigger in _triggers(text)
    ]
    jobs = document["jobs"]
    assert isinstance(jobs, dict)
    allowed: list[object] = []
    for job_name, job in jobs.items():
        if job.get("secrets") == "inherit":
            problems.append(f"{job_name}: secrets: inherit")
        in_stand = job.get("environment") == STAND_ENVIRONMENT
        for step in job.get("steps", []):
            env = step.get("env")
            if isinstance(env, dict) and SECRET.search(json.dumps(env)):
                if not in_stand:
                    problems.append(f"{job_name}: a secret off the environment stand")
                if step.get("if") == STAND:
                    allowed.extend(env.values())

    def walk(node: object, where: str) -> None:
        if any(node is value for value in allowed):
            return
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, f"{where}.{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, f"{where}[{index}]")
        elif isinstance(node, str) and SECRET.search(node):
            problems.append(f"{where}: a secret reaches a pull request")

    walk(document, "")
    return problems


def trigger_problems(text: str) -> list[str]:
    """A workflow that does not run on pull requests to main, or gives a secret
    to one."""
    problems: list[str] = []
    triggers = _triggers(text)
    pull = triggers.get("pull_request")
    if not isinstance(pull, dict) or pull.get("branches") != ["main"]:
        problems.append("no pull_request to main")
    if "push" not in triggers:
        problems.append("no push")
    return problems + secret_problems(text)


def test_ci_and_tier3_run_on_pull_requests_without_secrets() -> None:
    """Changed by DM-164, on the dispatcher's word 24.11: tier 3 holds three
    secrets -- the deploy key of DM-10 and the Docker Hub login's user and
    token, one step each kept from pull requests; it held one. What the test
    holds is as it was.

    Changed by DM-187 (D3): a step with a secret runs on main alone and not on
    a pull request (``STAND``), in a job of the environment stand -- a run off
    main by ``workflow_dispatch`` got them. Planted: the old condition (off
    main), the job without its environment."""
    for name in ("ci.yml", "tier3.yml"):
        assert trigger_problems(_text(name)) == [], name
    assert secret_problems(_text("release.yml")) == []
    tier3 = _text("tier3.yml")
    # the pair: the check has secrets to see -- the deploy key, Docker Hub's two
    assert len(SECRET.findall(tier3)) == 3
    key = "PRIMER_BLANK_DEPLOY_KEY: ${{ secrets.PRIMER_BLANK_DEPLOY_KEY }}"
    on_push = "on:\n  push:\n"
    planted = {
        "ci without pull_request": _text("ci.yml").replace(
            "  pull_request:\n    branches: [main]\n", ""
        ),
        "tier3 without pull_request": tier3.replace(
            "  pull_request:\n    branches: [main]\n", ""
        ),
        "a secret on a pull request": tier3.replace(f"        if: {STAND}\n", "", 1),
        "a secret off main": tier3.replace(
            f"        if: {STAND}\n", f"        if: {NOT_ON_PULL_REQUESTS}\n", 1
        ),
        "a secret off the environment": tier3.replace(
            f"    environment: {STAND_ENVIRONMENT}\n", ""
        ),
        "secrets by index": tier3.replace(
            "          TIER3_GROUP: ${{ matrix.group }}\n",
            "          TIER3_GROUP: ${{ secrets['PRIMER_BLANK_DEPLOY_KEY'] }}\n",
        ),
        "every secret at once": tier3.replace(
            "          TIER3_GROUP: ${{ matrix.group }}\n",
            "          TIER3_GROUP: ${{ toJSON(secrets) }}\n",
        ),
        "a secret in the env of a job": tier3.replace(
            "    runs-on: ubuntu-24.04\n",
            f"    runs-on: ubuntu-24.04\n    env:\n      {key}\n",
        ),
        "a secret in the env of the workflow": tier3.replace(
            "permissions:\n", f"env:\n  {key}\npermissions:\n"
        ),
        "secrets: inherit": tier3.replace(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    secrets: inherit\n",
        ),
        "pull_request_target": tier3.replace(
            on_push, "on:\n  pull_request_target:\n    branches: [main]\n  push:\n"
        ),
        "workflow_run": tier3.replace(
            on_push, "on:\n  workflow_run:\n    workflows: [ci]\n  push:\n"
        ),
    }
    for label, defect in planted.items():
        assert trigger_problems(defect) != [], label


def deselect_problems(text: str) -> list[str]:
    """The tier 3 probes on a pull request must leave out the probe that needs
    the deploy key, by its name, and say so."""
    [probes] = [s for s in _steps(text, "box") if s.get("name") == "tier 3 probes"]
    run = str(probes["run"])
    guarded = re.search(  # DM-187: a run off main is a pull request's
        r'if \[ "\$GITHUB_EVENT_NAME" = pull_request \] '
        r'\|\| \[ "\$GITHUB_REF" != refs/heads/main \]; then\n(.*?)\n\s*fi\n',
        run,
        re.S,
    )
    if guarded is None:
        return ["no pull_request branch in the probes"]
    problems: list[str] = []
    if f'deselect=(-k "not {DM_10}")' not in guarded.group(1):
        problems.append("DM-10 is not left out on a pull request")
    if "echo" not in guarded.group(1):
        problems.append("leaving DM-10 out is not said")
    if '"${deselect[@]}"' not in run.split("pytest", 1)[-1]:
        problems.append("pytest does not get the deselection")
    return problems


def test_a_pull_request_leaves_out_only_the_probe_with_the_key() -> None:
    """Changed by DM-187 (D3): a run off main has no secrets either, so it
    leaves the probe out as a pull request does."""
    text = _text("tier3.yml")
    assert deselect_problems(text) == []
    sources = (REPO / "tier3" / "test_tier3_sources.py").read_text(encoding="utf-8")
    assert f"def {DM_10}(" in sources  # the name left out is the probe's
    planted = {
        "no -k": text.replace(f'deselect=(-k "not {DM_10}")', "deselect=()"),
        "silent": re.sub(r'\n\s*echo "\$GITHUB_EVENT_NAME on .*', "", text),
        "on main only": text.replace(' || [ "$GITHUB_REF" != refs/heads/main ]', ""),
        "not passed": text.replace(' "${deselect[@]}"', ""),
    }
    for label, defect in planted.items():
        assert defect != text, label
        assert deselect_problems(defect) != [], label


def concurrency_problems(text: str) -> list[str]:
    """What breaks "one run of tier 3 at a time, none cancelled" (DM-233)."""
    document = _document(text)
    found: list[str] = []
    group = document.get("concurrency")
    if not isinstance(group, dict) or group.get("group") != "tier3":
        found.append("no one concurrency group of the workflow")
    elif group.get("cancel-in-progress") not in (None, False):
        found.append("a run in progress is cancelled")
    jobs = document["jobs"]
    assert isinstance(jobs, dict)
    for name, job in jobs.items():
        if isinstance(job, dict) and "concurrency" in job:
            found.append(f"job {name} has a concurrency of its own")
    return found


def test_tier3_runs_one_at_a_time_and_cancels_none() -> None:
    """DM-233: one concurrency group on the whole of ``tier3.yml``, no
    ``cancel-in-progress`` -- two runs of tier 3 never at once (26 jobs, over
    the account's 20), and no run in progress cancelled: a full run is what
    the gate of a release waits for. Planted: no group, a group of the event,
    cancel on push, cancel always, a group on a job."""
    tier3 = _text("tier3.yml")
    assert concurrency_problems(tier3) == []
    planted = {
        "no group": tier3.replace("concurrency:\n  group: tier3\n", ""),
        "a group of the event": tier3.replace(
            "  group: tier3\n", "  group: tier3-${{ github.event_name }}\n"
        ),
        "cancel on push": tier3.replace(
            "  group: tier3\n",
            "  group: tier3\n"
            "  cancel-in-progress: ${{ github.event_name == 'push' }}\n",
        ),
        "cancel always": tier3.replace(
            "  group: tier3\n", "  group: tier3\n  cancel-in-progress: true\n"
        ),
        "a group on a job": tier3.replace(
            "  plan:\n    name: plan\n",
            "  plan:\n    name: plan\n    concurrency: plan\n",
        ),
    }
    for label, defect in planted.items():
        assert defect != tier3, label
        assert concurrency_problems(defect) != [], label


def test_tier3_runs_each_night_and_asks_whether_its_commit_ran_in_full() -> None:
    """DM-233: ``schedule`` at 02:00 UTC; the plan of the nightly run asks the
    runs of its commit (``--ran-full``, the job token, ``actions: read``) and
    runs no group when one ran in full; a push still runs its groups."""
    document = _document(_text("tier3.yml"))
    assert _triggers(_text("tier3.yml"))["schedule"] == [{"cron": "0 2 * * *"}]
    jobs = document["jobs"]
    assert isinstance(jobs, dict)
    plan = jobs["plan"]
    assert plan["permissions"] == {"contents": "read", "actions": "read"}
    [step] = [s for s in plan["steps"] if s.get("id") == "affected"]
    run = step["run"]
    assert 'if [ "$GITHUB_EVENT_NAME" = schedule ]; then' in run
    assert (
        '--ran-full "$RUNNER_TEMP/runs.json" "$RUNNER_TEMP/jobs" "$GITHUB_RUN_ID"'
        in run
    )
    assert 'echo "groups=[]" >> "$GITHUB_OUTPUT"' in run
    token = "${{ github.token }}"  # noqa: S105 -- the job token, no secret
    assert step["env"]["GH_TOKEN"] == token
    # the pair: the job of the groups runs only when the plan gives some
    assert jobs["box"]["if"] == "needs.plan.outputs.groups != '[]'"


def _ci_job(name: str) -> dict[str, object]:
    jobs = _document(_text("ci.yml"))["jobs"]
    assert isinstance(jobs, dict)
    job = jobs[name]
    assert isinstance(job, dict)
    return job


def test_ci_is_scope_three_shards_a_report_and_a_gate() -> None:
    """DM-236, as the CI of velo: ``scope`` (the record of the durations),
    ``test`` -- three shards of tier 1, each ``pytest -n auto`` by the
    plugin of ``tests/shards.py``, the checks that are not pytest in shard 1
    alone; ``report`` -- every test collected ran in exactly one shard; and
    ``CI -- gate``, the one status, always answering. A run is cancelled only
    for a pull request."""
    document = _document(_text("ci.yml"))
    jobs = document["jobs"]
    assert isinstance(jobs, dict) and list(jobs) == ["scope", "test", "report", "gate"]
    test = _ci_job("test")
    assert test["needs"] == "scope"
    strategy = test["strategy"]
    assert isinstance(strategy, dict)
    assert strategy["matrix"] == {"shard": [1, 2, 3]} and strategy["fail-fast"] is False
    lines = _check_lines(test)
    for check in (
        "ruff check . && ruff format --check .",
        "mypy .",
        "pytest -n auto",
        "git ls-files -z '*.sh' | xargs -0 shellcheck",
        "python tier3/groups.py --selftest",
    ):
        assert check in lines, check
    steps = test["steps"]
    assert isinstance(steps, list)
    named = {str(s.get("name")): s for s in steps if isinstance(s, dict)}
    for once in (
        "ruff",
        "mypy",
        "conformance --selftest",
        "shellcheck tracked *.sh files",
    ):
        assert str(named[once]["if"]).startswith("matrix.shard == 1"), once
    pytest = named["pytest"]
    assert pytest.get("if") is None  # every shard runs its part
    env = pytest["env"]
    assert isinstance(env, dict)
    assert env["PYTEST_PLUGINS"] == "shards"
    assert env["TIER1_SHARD"] == "${{ matrix.shard }}/3"
    report = _ci_job("report")
    assert report["needs"] == "test" and report["if"] == "always()"
    assert 'tests/shards.py" check "$RUNNER_TEMP/shards"' in " ".join(
        _check_lines(report)
    )
    gate = _ci_job("gate")
    assert gate["needs"] == ["scope", "test", "report"] and gate["if"] == "always()"
    run = " ".join(_check_lines(gate))
    assert (
        ".scope.result" in run
        and 'select(.value.result != "success" and .value.result != "skipped")' in run
    )
    group = document["concurrency"]
    assert group == {
        "group": "ci-${{ github.ref }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }


def _t3_job(name: str) -> dict[str, object]:
    jobs = _document(_text("tier3.yml"))["jobs"]
    assert isinstance(jobs, dict)
    job = jobs[name]
    assert isinstance(job, dict)
    return job


def _t3_steps(job: dict[str, object]) -> list[dict[str, object]]:
    steps = job["steps"]
    assert isinstance(steps, list)
    return [step for step in steps if isinstance(step, dict)]


def _t3_step(job: dict[str, object], start: str) -> dict[str, object]:
    [step] = [s for s in _t3_steps(job) if str(s.get("name", "")).startswith(start)]
    return step


def test_tier3_measures_the_coverage_of_each_group_and_maps_a_full_run() -> None:
    """DM-233 (part 2, back by DM-236): the coverage starts before
    ``install.sh`` (every Python of the runner, from sitecustomize), each
    group sends its modules as ``coverage-<group>``, always; the job ``map``
    -- on main, only when the plan ran every group and every group ran green
    -- makes ``tier3-map``; the plan of a push takes the newest map of main
    and the files a push deleted or renamed."""
    box = _t3_job("box")
    names = [str(s.get("name", "")) for s in _t3_steps(box)]
    start = "the coverage of the probes by module of pridem/ (DM-233)"
    assert names.index(start) < names.index("install.sh with this run's sources")
    run = str(_t3_step(box, start)["run"])
    assert "--require-hashes --target /opt/tier3-coverage" in run
    assert "sudo tee -a /etc/python3.12/sitecustomize.py" in run
    assert "sigterm = True" in run
    group = _t3_step(box, "the coverage of the group")
    assert group["if"] == "always()"
    assert '--modules-of "$TIER3_GROUP"' in str(group["run"])
    mapped = _t3_job("map")
    assert mapped["needs"] == ["plan", "box"]
    sys.path.insert(0, str(REPO / "tier3"))
    import groups

    full = json.dumps(list(groups.ALL))
    assert " ".join(str(mapped["if"]).split()) == (
        "github.ref == 'refs/heads/main' && github.event_name != 'pull_request' "
        f"&& needs.plan.outputs.groups == '{full}'"
    )
    [affected] = [s for s in _t3_steps(_t3_job("plan")) if s.get("id") == "affected"]
    plan = str(affected["run"])
    assert '--deleted "$RUNNER_TEMP/deleted" "${map[@]}"' in plan
    assert "name=$MAP_ARTIFACT" in plan and 'head_branch == "main"' in plan


def test_tier3_pulls_through_a_mirror_that_never_reddens_the_stand() -> None:
    """DM-233 + DM-236: in a group with a box, not a (its tests ask Docker Hub
    itself), a pull-through cache of distribution v3.0.0 by its sha256, and
    registry-mirrors in daemon.json, before the probes; every step of it
    ``continue-on-error`` -- a mirror that does not come up is docker going
    to Docker Hub itself. Its storage is a cache of Actions by the pins;
    saved off pull requests, when it missed. Nothing of the inside of docker:
    no GHCR, no hosts, no ctr."""
    box = _t3_job("box")
    names = [str(s.get("name", "")) for s in _t3_steps(box)]
    mirror = _t3_step(box, "a mirror of Docker Hub for the box's pulls")
    assert mirror["if"] == "matrix.group != 'a'"
    assert mirror["continue-on-error"] is True
    run = str(mirror["run"])
    assert "registry_3.0.0_linux_amd64.tar.gz" in run
    sha = "61c9a2c0d5981a78482025b6b69728521fbc78506d68b223d4a2eb825de5ca3d"
    assert f'echo "{sha}  $mirror/registry.tar.gz" | sha256sum -c --strict' in run
    assert 'c["registry-mirrors"] = ["http://127.0.0.1:5000"]' in run
    assert names.index(str(mirror["name"])) < names.index("tier 3 probes")
    steps = _t3_steps(box)
    restore = [s for s in steps if s.get("id") == "mirror-cache"][0]
    assert (
        restore["continue-on-error"] is True and restore["if"] == "matrix.group != 'a'"
    )
    [save] = [
        s
        for s in steps
        if str(s.get("uses", "")).startswith("actions/cache/save@")
        and "mirror-key" in json.dumps(s)
    ]
    assert save["continue-on-error"] is True
    assert "github.event_name != 'pull_request'" in str(save["if"])
    assert "steps.mirror-cache.outputs.cache-hit != 'true'" in str(save["if"])
    text = _text("tier3.yml")
    for gone in ("ghcr.io", "/etc/hosts", "ctr -n moby", "imagetools"):
        assert gone not in text, gone


def test_tier3_has_one_gate() -> None:
    """DM-236: ``tier3 -- gate`` -- always answers, green only when the plan
    succeeded and every job succeeded or was sized out."""
    gate = _t3_job("gate")
    assert gate["needs"] == ["plan", "box", "map"] and gate["if"] == "always()"
    run = " ".join(_check_lines(gate))
    assert ".plan.result" in run
    assert 'select(.value.result != "success" and .value.result != "skipped")' in run
