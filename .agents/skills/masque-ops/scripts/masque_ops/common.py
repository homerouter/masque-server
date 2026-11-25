from __future__ import annotations

import datetime as dt
import os
import posixpath
import re
import shlex
import shutil
import stat
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_REQUIRED_PROBES = 8
SCRIPT_PATH = Path(__file__).resolve().parent.parent / "masque-ops.py"
SKILL_ROOT = SCRIPT_PATH.parent.parent
INSTALLER_PATH = SKILL_ROOT / "scripts" / "install-latest.sh"
_FACADE_MODULE: Any = None


def protected_source_root() -> Path:
    """Return the checkout root, or the installed Skill root outside a checkout."""
    for candidate in SCRIPT_PATH.parents:
        checkout_skill = candidate / ".agents" / "skills" / "masque-ops"
        if (
            (candidate / ".git").exists()
            and (candidate / "Cargo.toml").is_file()
            and checkout_skill.resolve() == SKILL_ROOT
        ):
            return candidate
    return SKILL_ROOT


PROTECTED_SOURCE_ROOT = protected_source_root()
DEFAULT_INVENTORY = Path(
    os.environ.get(
        "MASQUE_OPS_INVENTORY",
        str(Path.home() / ".config" / "masque-server" / "fleet.toml"),
    )
).expanduser()
DEFAULT_STATE = Path.home() / ".local" / "state" / "masque-server" / "ops-state.json"
DEFAULT_REPOSITORY = "zenith-ent/masque-server"
LEGACY_REPOSITORY = "Vincent-bin/masque-server"
VERSION_RE = re.compile(
    r"^v(?P<major>0|[1-9][0-9]*)\."
    r"(?P<minor>0|[1-9][0-9]*)\."
    r"(?P<patch>0|[1-9][0-9]*)"
    r"(?P<prerelease>-(?:"
    r"0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*"
    r")(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
AUTH_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
REMOTE_SERVICE = "masque.service"
REMOTE_CONFIG = "/etc/masque/masque.toml"
REMOTE_BINARY = "/usr/local/bin/masque-server"
REMOTE_CERT = "/etc/masque/certs/server.crt"
REMOTE_MAINTENANCE = "/usr/local/sbin/masque-maintain"


class OpsError(RuntimeError):
    """A user-facing operational failure."""


def load_ops_version() -> str:
    version_path = SKILL_ROOT / "VERSION"
    try:
        version = version_path.read_text(encoding="ascii").strip()
    except OSError as error:
        raise OpsError(f"bundled operations version is missing: {version_path}") from error
    if VERSION_RE.fullmatch(f"v{version}") is None:
        raise OpsError(f"bundled operations version is invalid: {version_path}")
    return version


def bundled_installer_text() -> str:
    """Load the generic server installer shipped inside this Skill."""
    installer_path = getattr(_FACADE_MODULE, "INSTALLER_PATH", INSTALLER_PATH)
    if not installer_path.is_file():
        raise OpsError(f"bundled bootstrap installer is missing: {installer_path}")
    try:
        return installer_path.read_text(encoding="utf-8")
    except OSError as error:
        raise OpsError(
            f"bundled bootstrap installer could not be read: {installer_path}"
        ) from error


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def require_mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OpsError(f"{label} must be a TOML table")
    return value


def reject_unknown(mapping: dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise OpsError(f"unknown {label} key(s): {', '.join(unknown)}")


def require_string(value: object, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise OpsError(f"{label} must be a non-empty string")
    if any(character in value for character in ("\0", "\n", "\r")):
        raise OpsError(f"{label} must not contain control characters")
    return value


def require_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise OpsError(f"{label} must be true or false")
    return value


def require_int(value: object, label: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OpsError(f"{label} must be an integer")
    if not minimum <= value <= maximum:
        raise OpsError(f"{label} must be between {minimum} and {maximum}")
    return value


def resolve_local_path(value: str, inventory_dir: Path) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = inventory_dir / path
    # Normalize relative components without resolving symlinks. Secret and
    # inventory files are checked with lstat() so a symlink cannot bypass the
    # ownership and mode checks by resolving to its target first.
    return Path(os.path.abspath(path))


def ensure_private_file(path: Path, label: str) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise OpsError(f"{label} does not exist: {path}") from error
    if stat.S_ISLNK(metadata.st_mode):
        raise OpsError(f"{label} must not be a symbolic link: {path}")
    if not stat.S_ISREG(metadata.st_mode):
        raise OpsError(f"{label} is not a regular file: {path}")
    if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
        raise OpsError(f"{label} is not owned by the current user: {path}")
    if metadata.st_mode & 0o077:
        raise OpsError(f"{label} must not be accessible by group or others: {path}")


def ensure_integrity_file(path: Path, label: str) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise OpsError(f"{label} does not exist: {path}") from error
    if stat.S_ISLNK(metadata.st_mode):
        raise OpsError(f"{label} must not be a symbolic link: {path}")
    if not stat.S_ISREG(metadata.st_mode):
        raise OpsError(f"{label} is not a regular file: {path}")
    allowed_owners = {0}
    if hasattr(os, "getuid"):
        allowed_owners.add(os.getuid())
    if metadata.st_uid not in allowed_owners:
        raise OpsError(f"{label} has an untrusted owner: {path}")
    if metadata.st_mode & 0o022:
        raise OpsError(f"{label} must not be writable by group or others: {path}")


def ensure_private_parent(path: Path, label: str) -> None:
    parent = path.parent
    try:
        metadata = parent.lstat()
    except FileNotFoundError as error:
        raise OpsError(f"{label} parent directory does not exist") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise OpsError(f"{label} parent must be a real directory")
    if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
        raise OpsError(f"{label} parent is not owned by the current user")
    if metadata.st_mode & 0o077:
        raise OpsError(f"{label} parent must not be accessible by group or others")
    try:
        resolved_destination = parent.resolve(strict=True) / path.name
    except OSError as error:
        raise OpsError(f"could not resolve {label} parent") from error
    try:
        resolved_destination.relative_to(PROTECTED_SOURCE_ROOT.resolve())
    except ValueError:
        pass
    else:
        raise OpsError(f"{label} must be stored outside the operations tool directory")


def ensure_secret_destination(path: Path, label: str, *, allow_existing: bool) -> None:
    ensure_private_parent(path, label)
    try:
        path.lstat()
    except FileNotFoundError:
        return
    if not allow_existing:
        raise OpsError(f"{label} already exists; refusing to overwrite it")
    ensure_private_file(path, label)


def write_private_file(path: Path, data: bytes, label: str) -> None:
    ensure_secret_destination(path, label, allow_existing=False)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        raise OpsError(f"could not create {label}") from error
    succeeded = False
    try:
        remaining = memoryview(data)
        while remaining:
            written = os.write(descriptor, remaining)
            if written == 0:
                raise OSError("short write")
            remaining = remaining[written:]
        os.fsync(descriptor)
        succeeded = True
    except OSError as error:
        raise OpsError(f"could not write {label}") from error
    finally:
        os.close(descriptor)
        if not succeeded:
            try:
                path.unlink()
            except OSError:
                pass


def read_private_password(path: Path, label: str) -> str:
    ensure_private_file(path, label)
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise OpsError(f"could not read {label}") from error
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not raw or len(raw) > 1024 or b"\0" in raw or b"\n" in raw or b"\r" in raw:
        raise OpsError(f"{label} must contain exactly one non-empty line")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OpsError(f"{label} must be UTF-8") from error


def normalize_version(value: str) -> str:
    tag = value if value.startswith("v") else f"v{value}"
    if not VERSION_RE.fullmatch(tag):
        raise OpsError(f"invalid release version: {value}")
    return tag


def installed_version(value: str | None) -> str | None:
    if not value:
        return None
    match = re.search(
        r"(?<![0-9A-Za-z])([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?)",
        value,
    )
    if not match:
        return None
    try:
        return normalize_version(match.group(1))
    except OpsError:
        return None


def version_order(
    tag: str,
) -> tuple[int, int, int, int, tuple[tuple[int, int, str], ...]]:
    match = VERSION_RE.fullmatch(normalize_version(tag))
    if match is None:
        raise OpsError(f"invalid release version: {tag}")
    prerelease = match.group("prerelease")
    identifiers: tuple[tuple[int, int, str], ...] = tuple(
        (0, int(identifier), "") if identifier.isdigit() else (1, 0, identifier)
        for identifier in (prerelease or "").lstrip("-").split(".")
        if identifier
    )
    return (
        int(match.group("major")),
        int(match.group("minor")),
        int(match.group("patch")),
        1 if prerelease is None else 0,
        identifiers,
    )


def safe_tail(stdout: str, stderr: str) -> str:
    sensitive = re.compile(
        r"password|password_hash|private[_ -]?key|authorization|username|"
        r"client-certificate enrollment|effective server configuration",
        re.IGNORECASE,
    )
    lines: list[str] = []
    for line in (stdout + "\n" + stderr).splitlines():
        if sensitive.search(line):
            continue
        cleaned = line.strip()
        if cleaned:
            lines.append(cleaned[:240])
    return " | ".join(lines[-6:]) or "no non-sensitive remote error was returned"


def sanitize_diagnostics(output: str) -> str:
    """Remove authentication material from otherwise bounded diagnostics."""
    sensitive = re.compile(
        r"password|password_hash|proxy-authorization|authorization:|"
        r"username|(?:client|identity|account)\s*=|private[_ -]?key|"
        r"client[_ -]?key|basic\s+[A-Za-z0-9+/=]+",
        re.IGNORECASE,
    )
    pem_begin = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
    pem_end = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
    redacted: list[str] = []
    inside_private_key = False
    for line in output.splitlines():
        if pem_begin.search(line):
            inside_private_key = True
            redacted.append("[redacted private key material]")
            continue
        if inside_private_key:
            if pem_end.search(line):
                inside_private_key = False
            continue
        if sensitive.search(line):
            redacted.append("[redacted sensitive diagnostic line]")
        else:
            redacted.append(line)
    return "\n".join(redacted) + ("\n" if output.endswith("\n") else "")
