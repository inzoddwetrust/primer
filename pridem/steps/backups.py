"""``fetch_backup``: a backup the Panel gives, onto the box (DM-228).

``install --restore panel:<id>`` and ``restore panel:<id>`` take a backup off
the server -- the Panel keeps it encrypted by its key and gives it decrypted
over the agent's protocol, signed by the box's key like every request of the
box: ``GET backups/<id>/manifest``, then ``GET backups/<id>/files/<file>`` of
each file it names, as a stream, into ``/opt/pridem/backups/incoming/<id>/``.

Each file is read no further than the size the manifest says (a longer one is
cut and red); its size and sha256 are checked against the manifest the moment
it is on the disk -- a file of another sha256 is red before anything on the
box is stopped. The manifest is written last, by a rename: a directory without
it is no backup. A backup fetched whole before (the manifest there, every file
what it says) is not fetched again.
"""

import http.client
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import ClassVar
from urllib.parse import quote, urlsplit

from pydantic import ValidationError

from pridem.backup import (
    MANIFEST,
    BackupDamaged,
    BackupManifest,
    DatabaseFile,
    VolumeFile,
    problems,
    read_manifest,
    sha256_of,
)
from pridem.events import Json
from pridem.identity import (
    BaseMismatch,
    KeyDamaged,
    Registration,
    agent_base,
    load_seed,
    signed_headers,
)
from pridem.protocol import Refusal
from pridem.steps.base import (
    CheckResult,
    Mode,
    Step,
    StepContext,
    StepFailed,
    Verified,
    local_code,
    refuse,
)
from pridem.steps.identity import (
    Answer,
    Downloads,
    PanelUnreachable,
    Requests,
)

INCOMING = Path("backups") / "incoming"
"""Under the box's home: the backups the Panel gave, by their id."""
MANIFEST_MAX = 4 * 1024 * 1024


def incoming(box_root: Path, backup_id: str) -> Path:
    return box_root / INCOMING / backup_id


class FetchBackup(Step):
    """The backup ``backup_id`` of the Panel, onto the box (see the module)."""

    name = "fetch_backup"
    title = "Take the backup from the Panel"
    order = 1
    modes: frozenset[Mode] = frozenset({"install", "command"})
    checks: ClassVar[frozenset[str]] = frozenset({"backup_integrity"})
    codes: ClassVar[dict[str, str]] = {
        "fetch": "take the backup {backup_id} from the Panel {panel}",
        "not-registered": "the box is not registered in the Panel: no backup of "
        "it to take",
        "base-mismatch": "the box's registration names the Panel {panel} and "
        "agent_url {agent_url}: not one address",
        "box-key": "the box's key cannot be used ({cause})",
        "panel-unreachable": "the Panel did not answer ({cause})",
        "refused": "the Panel refused the backup {backup_id}: {code}",
        "answer-unread": "the Panel's answer for {what} is not of contract 4 "
        "({status})",
        "outside": "the manifest names {file}, outside the backup",
        "too-big": "{file} is bigger than its manifest says ({bytes} bytes)",
        "sha-differs": "{file} is not the file its manifest says",
        "backup-drift": "the backup {directory} is not what its manifest says: "
        "{problems}",
    }

    def __init__(
        self,
        box_root: Path,
        backup_id: str,
        *,
        registration: Callable[[], Registration | None],
        owner: int,
        requests: Callable[[], Requests],
        downloads: Callable[[], Downloads],
        now: Callable[[], datetime],
    ) -> None:
        self.box_root = box_root
        self.backup_id = backup_id
        self.registration = registration
        self.owner = owner
        self.requests = requests
        self.downloads = downloads
        self.now = now

    @property
    def directory(self) -> Path:
        return incoming(self.box_root, self.backup_id)

    def _whole(self) -> bool:
        try:
            return not problems(self.directory, read_manifest(self.directory))
        except BackupDamaged:
            return False

    def _registered(self) -> Registration:
        found = self.registration()
        if found is None:
            raise StepFailed("not-registered")
        return found

    def check(self, ctx: StepContext) -> CheckResult:
        if self._whole():
            return CheckResult(False, None, {"fetched": "before"})
        registration = self._registered()
        params: dict[str, Json] = {
            "backup_id": self.backup_id,
            "panel": registration.panel,
        }
        return CheckResult(True, local_code("fetch", params), {})

    def _signed(self, registration: Registration, url: str) -> dict[str, str]:
        try:
            seed = load_seed(self.box_root, self.owner)
        except KeyDamaged as damaged:
            raise StepFailed("box-key", {"cause": damaged.cause}) from None
        except FileNotFoundError:
            raise StepFailed("box-key", {"cause": "missing"}) from None
        moment = int(self.now().timestamp())
        return signed_headers(
            seed, registration.box_id, "GET", urlsplit(url).path, b"", moment
        )

    def _refused(self, answer: Answer, what: str) -> StepFailed:
        if answer.status >= 400:
            try:
                code = Refusal.model_validate_json(answer.body).code
            except ValidationError:
                code = None
            if code is not None:
                return StepFailed(
                    "refused", {"backup_id": self.backup_id, "code": code}
                )
        return StepFailed("answer-unread", {"what": what, "status": answer.status})

    def act(self, ctx: StepContext, check: CheckResult) -> None:
        registration = self._registered()
        try:
            base = agent_base(registration)
        except BaseMismatch:
            raise StepFailed(
                "base-mismatch",
                {"panel": registration.panel, "agent_url": registration.agent_url},
            ) from None
        where = f"{base}backups/{quote(self.backup_id, safe='')}/"
        url = where + "manifest"
        try:
            answer = self.requests().request(
                "GET", url, b"", self._signed(registration, url), ctx.limits.http
            )
        except PanelUnreachable as away:
            raise StepFailed("panel-unreachable", {"cause": away.cause}) from None
        if answer.status != http.client.OK or len(answer.body) > MANIFEST_MAX:
            raise self._refused(answer, "manifest")
        try:
            manifest = BackupManifest.model_validate_json(answer.body)
        except ValidationError:
            raise self._refused(Answer(422, b""), "manifest") from None
        directory = self.directory
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        root = directory.resolve()
        files: list[DatabaseFile | VolumeFile] = [
            *manifest.databases,
            *manifest.volumes,
        ]
        for item in files:
            path = (directory / item.file).resolve()
            if root not in path.parents:
                raise StepFailed("outside", {"file": item.file})
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            partial = path.with_name(path.name + ".partial")
            url = where + "files/" + quote(item.file)
            try:
                got = self.downloads().download(
                    url,
                    partial,
                    self._signed(registration, url),
                    ctx.limits.dump,
                    item.bytes,
                )
            except PanelUnreachable as away:
                partial.unlink(missing_ok=True)
                raise StepFailed("panel-unreachable", {"cause": away.cause}) from None
            if got.status == 413:
                partial.unlink(missing_ok=True)
                raise StepFailed("too-big", {"file": item.file, "bytes": item.bytes})
            if got.status != http.client.OK:
                partial.unlink(missing_ok=True)
                raise self._refused(got, item.file)
            if (
                partial.stat().st_size != item.bytes
                or sha256_of(partial) != item.sha256
            ):
                try:  # off: taken as it came (FIX2 DM-309)
                    refuse(ctx, "backup_integrity", "sha-differs", {"file": item.file})
                except StepFailed:
                    partial.unlink(missing_ok=True)
                    raise
            os.replace(partial, path)
        # the manifest last: a directory without it is no backup
        temp = directory / (MANIFEST + ".tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(manifest.model_dump_json(by_alias=True, indent=2))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, directory / MANIFEST)

    def verify(self, ctx: StepContext, check: CheckResult) -> Verified:
        where = str(self.directory)
        try:
            manifest = read_manifest(self.directory)
        except BackupDamaged as damaged:  # no manifest read: nothing to go on
            found: list[Json] = [str(damaged)]
            raise StepFailed(
                "backup-drift", {"directory": where, "problems": found}
            ) from None
        found = list[Json](problems(self.directory, manifest))
        if found:
            params: dict[str, Json] = {"directory": where, "problems": found}
            refuse(ctx, "backup_integrity", "backup-drift", params)
        size = sum(d.bytes for d in manifest.databases) + sum(
            v.bytes for v in manifest.volumes
        )
        return Verified(
            {
                "backup_id": self.backup_id,
                "directory": str(self.directory),
                "from": manifest.server,
                "databases": len(manifest.databases),
                "volumes": len(manifest.volumes),
                "bytes": size,
            }
        )
