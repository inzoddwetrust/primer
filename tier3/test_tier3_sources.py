"""Tier 3 probe (DM-10): ``primer-blank`` fetched over ssh on a clean runner.

The deploy key comes from the CI secret ``PRIMER_BLANK_DEPLOY_KEY``: the
workflow writes it to a 0600 file and passes only the file's path through
``sudo --preserve-env=PRIMER_DEPLOY_KEY_FILE``. The probe puts the key where
the machine keeps keys, so the ceremony finds key and access and does not act.
The plan is built in the machine's venv, as for the host steps.

GitHub's host keys (DM-52): the machine's copy is what ``ssh-keyscan github.com``
reads on the runner, and its fingerprints are what GitHub publishes in
``api.github.com/meta`` -- the DSA fingerprint, of a key GitHub closed down,
aside -- asked with the workflow's own token, through a 0600 header file whose
path alone passes ``sudo``. The clone trusts nothing on first
use: no ``github.com`` line lands in the machine's ``known_hosts``. With the
machine's copy emptied and GitHub's real keys planted in
``/etc/ssh/ssh_known_hosts``, ssh still refuses GitHub -- the global file is not
read for it -- and with the copy back it answers again.
"""

import base64
import hashlib
import json
import os
import shutil
from pathlib import Path

from pridem.report.schema import Verdict
from pridem.runner import Stream, SubprocessRunner
from pridem.steps.git import KEYS, git_env, repo
from pridem.steps.keys import (
    GITHUB_HOST_KEYS,
    PINNED,
    pinned_known_hosts,
    write_ssh_config,
)

PYTHON = "/opt/pridem/current/venv/bin/python"
ADDRESS = "git@github.com:inzoddwetrust/primer-blank.git"
SCRIPT = """
import sys
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex
from pridem import __version__
from pridem.events import ConsoleSink, Secrets
from pridem.plan import Plan, StackSteps
from pridem.report.schema import build_verdict
from pridem.runner import SubprocessRunner
from pridem.state import Box
from pridem.steps.git import repo
from pridem.steps.keys import DeployKey
from pridem.steps.sources import source_steps

root, address = Path("/"), sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else "install"
stack = repo(address).name  # the stack is the repository's, as the machine names it
_, steps = source_steps(root, stack=stack, address=address, ref="main", tag=False)
box, secrets = Box(Path("/opt/pridem")), Secrets(())
key_step = DeployKey(address, root)  # DM-309: no wait -- no-access at once
with box.lock("tier3-sources"):
    started = datetime.now(UTC).replace(microsecond=0)
    outcome = Plan(
        [StackSteps("sources", [key_step, *steps], root=True)],
        mode=mode, role="test", runner=SubprocessRunner(),
        sink=ConsoleSink(sys.stdout, secrets),
    ).run()
    verdict = build_verdict(
        outcome, run_id=f"{started:%Y-%m-%dT%H:%M:%SZ}-{token_hex(2)}",
        verb=mode, args={}, actor={"type": "machine", "via": "local"},
        started=started, finished=datetime.now(UTC).replace(microsecond=0),
        passport_version=None, composition_before={"pridem": __version__},
        composition_after={"pridem": __version__}, secrets=secrets,
    )
    box.write_verdict(verdict)
print("VERDICT " + verdict.model_dump_json())
sys.exit(int(verdict.exit_code))  # the exit code is the verdict's, as a verb's
"""


def _run(argv: list[str], expect: tuple[int, ...] = (0, 1, 2)) -> tuple[int, list[str]]:
    lines: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        lines.append(line)

    runner = SubprocessRunner()
    return runner.run(argv, expect=expect, timeout=900, on_line=keep).code, lines


def _fingerprint(key: str) -> str:
    """``<type> <base64>`` -> its SHA256 fingerprint as ``/meta`` publishes it:
    base64 of the digest of the key blob, no padding, no ``SHA256:`` prefix."""
    blob = base64.b64decode(key.split()[1])
    return base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _stdout(argv: list[str]) -> list[str]:
    lines: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        if stream is Stream.STDOUT:
            lines.append(line)

    SubprocessRunner().run(argv, timeout=120, on_line=keep)
    return lines


def _ls_remote(url: str) -> tuple[int, list[str]]:
    """``git ls-remote`` with the machine's environment: its ssh_config, its keys."""
    lines: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        lines.append(line)

    result = SubprocessRunner().run(
        ["git", "ls-remote", "--heads", url],
        expect=(0, 128),
        timeout=120,
        env=git_env(Path("/")),
        on_line=keep,
    )
    return result.code, lines


def _plan(mode: str = "install") -> tuple[Verdict, list[str]]:
    code, lines = _run([PYTHON, "-c", SCRIPT, ADDRESS, mode])
    [line] = [line for line in lines if line.startswith("VERDICT ")]
    verdict = Verdict.model_validate_json(line.removeprefix("VERDICT "))
    assert int(verdict.exit_code) == code, lines
    return verdict, lines


def test_probe_DM_10_blank_is_fetched_by_ref_over_ssh() -> None:
    """Changed by DM-70 (by the dispatcher's word): the stack is the name of the
    repository, as the machine takes it (``verbs/plans.py``); the blank is
    ``name: primer-blank`` (contract 3 rule 32, DM-70). The probe names no stack
    by hand any more, so the next rename does not touch it.

    Changed by DM-309 (the owner's word 14.12): the key step waits for nothing --
    its script gives it no wait."""
    source = Path(os.environ["PRIMER_DEPLOY_KEY_FILE"])
    assert source.stat().st_size > 0, "the CI secret PRIMER_BLANK_DEPLOY_KEY is empty"
    keys = Path("/") / KEYS
    keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = keys / repo(ADDRESS).alias
    shutil.copyfile(source, key)
    key.chmod(0o600)
    # FIX DM-10: a key without access made the ceremony wait KEY_WAIT_S (1800 s)
    # past the probe's timeout and the reason was lost; the probe first proves
    # the secret is a private key ssh can read (DM-309: no wait at all now --
    # a key without access is no-access at once)
    code, public = _run(["ssh-keygen", "-y", "-f", str(key)], expect=(0, 255))
    assert code == 0, f"the secret is not a private key ssh reads: {public}"
    verdict, lines = _plan()
    assert verdict.result == "green", (public, lines)
    by = {step.name: step for step in verdict.steps}
    fetched = by["fetch_root"].verify or {}
    stack = repo(ADDRESS).name
    assert fetched["config"] == stack and fetched["release"] == fetched["head"]
    release = Path("/opt") / stack / "releases" / str(fetched["head"])
    assert (release / "primer.yaml").exists()
    assert not (Path("/opt") / stack / "current").exists()  # releases/ is inert
    assert "MARKER" not in "".join(lines) and "PRIVATE KEY" not in "".join(lines)
    # the second run acts on nothing: the release is clean and on target
    again, _ = _plan()
    assert again.result == "green"
    assert (again.steps[1].verify or {})["drift_discarded"] == []
    # DM-55: doctor after it finds nothing to do and writes nothing: the
    # machine's ssh_config is the same file, untouched
    ssh_file = Path("/") / KEYS / "ssh_config"
    drawn = (ssh_file.stat().st_ino, ssh_file.stat().st_mtime_ns)
    doctor, doctor_lines = _plan("doctor")
    assert doctor.result == "green", doctor_lines
    assert doctor.report.doctor_diff == [], doctor_lines
    assert (ssh_file.stat().st_ino, ssh_file.stat().st_mtime_ns) == drawn

    # GitHub's host keys (DM-52): the copy is what github.com serves ...
    scanned = _stdout(["ssh-keyscan", "-t", "ed25519,ecdsa,rsa", "github.com"])
    served = {
        line.split(None, 1)[1] for line in scanned if line.startswith("github.com ")
    }
    assert served == set(GITHUB_HOST_KEYS), scanned
    # ... and what GitHub publishes
    header = os.environ["PRIMER_GITHUB_API_HEADER_FILE"]
    meta = json.loads(
        "\n".join(
            _stdout(
                [
                    "curl",
                    "--fail",
                    "--show-error",
                    "--no-progress-meter",
                    "--header",
                    f"@{header}",
                    "https://api.github.com/meta",
                ]
            )
        )
    )
    published = {
        value
        for name, value in meta["ssh_key_fingerprints"].items()
        if name != "SHA256_DSA"  # GitHub's DSA key is gone; no key line pins it
    }
    assert published == {_fingerprint(key) for key in GITHUB_HOST_KEYS}, published
    # the clone trusted nothing on first use
    keys = Path("/") / KEYS
    accepted = keys / "known_hosts"
    lines = accepted.read_text().splitlines() if accepted.exists() else []
    assert not [line for line in lines if "github.com" in line], lines
    config = (keys / "ssh_config").read_text()
    assert (
        "StrictHostKeyChecking yes" in config and "GlobalKnownHostsFile none" in config
    )
    # GitHub's real keys in the global file do not stand in for the machine's copy
    url = repo(ADDRESS).url()
    pinned, global_file = keys / PINNED, Path("/etc/ssh/ssh_known_hosts")
    saved = pinned.read_text()
    had_global = global_file.exists()
    before = global_file.read_text() if had_global else ""
    try:
        pinned.write_text("")
        global_file.write_text(
            before + "".join(f"github.com {k}\n" for k in GITHUB_HOST_KEYS)
        )
        code, said = _ls_remote(url)
        assert code == 128 and "Host key verification failed" in "\n".join(said), said
    finally:
        pinned.write_text(saved)
        if had_global:
            global_file.write_text(before)
        else:
            global_file.unlink()
    # the pair: the copy back, GitHub answers
    code, said = _ls_remote(url)
    assert code == 0, said


ON_443 = "ssh://git@ssh.github.com:443/inzoddwetrust/primer-blank.git"


def test_tier3_ssh_github_on_443_serves_the_pinned_keys(tmp_path: Path) -> None:
    """DM-188: ``ssh.github.com`` on port 443 serves the keys of the machine's
    copy -- ``ssh-keyscan -p 443`` reads them under ``[ssh.github.com]:443``,
    so a rotation turns tier 3 red as for ``github.com`` -- and ssh through the
    machine's ``ssh_config`` takes GitHub's host key there by the copy alone.
    No secret: with a throwaway key GitHub answers ``Permission denied
    (publickey)``, which comes only after the host key is accepted; with the
    copy emptied, ``Host key verification failed`` (the pair), and no line of
    ``ssh.github.com`` lands in the machine's ``known_hosts``. On a root of
    its own (``tmp_path``): the box's ``keys/`` is not touched. Measured into
    the run's log first (par0 14.3)."""
    scanned = _stdout(
        ["ssh-keyscan", "-p", "443", "-t", "ed25519,ecdsa,rsa", "ssh.github.com"]
    )
    found = _Drawn443(tmp_path)
    code, said = _ls_remote_in(tmp_path, found.url)
    found.pinned.write_text("")
    empty_code, empty_said = _ls_remote_in(tmp_path, found.url)
    found.pinned.write_text(pinned_known_hosts())
    print("DM-188 measure:", {"keyscan": scanned, "ls-remote": (code, said),
                              "copy emptied": (empty_code, empty_said)})  # fmt: skip
    served = {
        line.split(None, 1)[1]
        for line in scanned
        if line.startswith("[ssh.github.com]:443 ")
    }
    assert served == set(GITHUB_HOST_KEYS), scanned
    assert code == 128, said
    assert any("Permission denied (publickey)" in line for line in said), said
    assert not any("Host key verification failed" in line for line in said), said
    assert empty_code == 128, empty_said
    assert any("Host key verification failed" in line for line in empty_said)
    accepted = tmp_path / KEYS / "known_hosts"
    lines = accepted.read_text().splitlines() if accepted.exists() else []
    assert not [line for line in lines if "github.com" in line], lines


class _Drawn443:
    """``ON_443`` drawn into the machine's files under ``root`` with a
    throwaway key of its alias: ``ssh_config``, ``known_hosts.github``."""

    def __init__(self, root: Path) -> None:
        found = repo(ON_443)
        assert found.pinned
        write_ssh_config(root, [found])
        key = root / KEYS / found.alias
        _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
        self.url = found.url()
        self.pinned = root / KEYS / PINNED


def _ls_remote_in(root: Path, url: str) -> tuple[int, list[str]]:
    """``git ls-remote`` with the machine's environment under ``root``."""
    lines: list[str] = []

    def keep(stream: Stream, line: str, cut: bool) -> None:
        lines.append(line)

    result = SubprocessRunner().run(
        ["git", "ls-remote", "--heads", url],
        expect=(0, 128),
        timeout=120,
        env=git_env(root),
        on_line=keep,
    )
    return result.code, lines
