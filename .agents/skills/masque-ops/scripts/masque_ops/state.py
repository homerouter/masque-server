from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from .common import (
    DEFAULT_STATE,
    SCHEMA_VERSION,
    OpsError,
    ensure_private_file,
    ensure_private_parent,
    normalize_version,
    require_string,
    utc_now,
)

class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.audit_path = path.with_name("ops-audit.jsonl")

    def _prepare_parent(self) -> None:
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as error:
            raise OpsError(
                f"could not prepare operations state directory: {self.path.parent}"
            ) from error

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": SCHEMA_VERSION, "hosts": {}}
        ensure_private_file(self.path, "operations state")
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise OpsError(f"invalid operations state: {self.path}") from error
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != SCHEMA_VERSION
            or not isinstance(payload.get("hosts"), dict)
        ):
            raise OpsError(f"unsupported operations state schema: {self.path}")
        return payload

    def save_transition(self, host: str, old: str, new: str) -> None:
        payload = self.load()
        payload["hosts"][host] = {
            "current_version": new,
            "rollback_version": old,
            "updated_at": utc_now(),
        }
        self._prepare_parent()
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{self.path.name}.", dir=self.path.parent
            )
        except OSError as error:
            raise OpsError(f"could not create operations state: {self.path}") from error
        temporary = Path(temporary_name)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        except OSError as error:
            raise OpsError(f"could not write operations state: {self.path}") from error
        finally:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass

    def rollback_target(self, host: str, current: str) -> str:
        payload = self.load()
        entry = payload["hosts"].get(host)
        if not isinstance(entry, dict):
            raise OpsError(f"no successful deployment history exists for {host}")
        if entry.get("current_version") != current:
            raise OpsError(
                f"rollback state for {host} expects {entry.get('current_version')}, "
                f"but the server runs {current}"
            )
        return normalize_version(
            require_string(entry.get("rollback_version"), "rollback_version")
        )

    def audit(self, event: str, host: str, **fields: object) -> None:
        self._prepare_parent()
        record = {"timestamp": utc_now(), "event": event, "host": host, **fields}
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NONBLOCK
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.audit_path, flags, 0o600)
        except OSError as error:
            raise OpsError(
                f"could not open operations audit: {self.audit_path}"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise OpsError(
                    f"operations audit is not a regular file: {self.audit_path}"
                )
            if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
                raise OpsError(
                    f"operations audit is not owned by the current user: {self.audit_path}"
                )
            if metadata.st_mode & 0o077:
                raise OpsError(f"operations audit is not private: {self.audit_path}")
            os.write(descriptor, (json.dumps(record, sort_keys=True) + "\n").encode())
            os.fsync(descriptor)
        except OSError as error:
            raise OpsError(
                f"could not write operations audit: {self.audit_path}"
            ) from error
        finally:
            os.close(descriptor)
