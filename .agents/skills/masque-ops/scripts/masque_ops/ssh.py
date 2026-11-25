from __future__ import annotations

import contextlib
import os
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from pathlib import Path

from .common import (
    OpsError,
    ensure_integrity_file,
    ensure_private_file,
    ensure_private_parent,
    ensure_secret_destination,
    read_private_password,
    safe_tail,
)
from .inventory import Host

def remote_argv(host: Host, arguments: Sequence[str], *, admin: bool) -> str:
    command = list(arguments)
    if admin and host.use_sudo:
        command = ["sudo", "-n", "--", *command]
    return " ".join(shlex.quote(argument) for argument in command)


class SshClient:
    def __init__(self) -> None:
        configured = os.environ.get("MASQUE_OPS_SSH", "ssh")
        resolved = shutil.which(configured) if "/" not in configured else configured
        if not resolved or not os.access(resolved, os.X_OK):
            raise OpsError(f"SSH client is not executable: {configured}")
        self.executable = resolved

    def arguments(self, host: Host, command: str) -> list[str]:
        arguments = [
            self.executable,
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=no" if host.ssh_password_file is not None else "BatchMode=yes",
            "-o",
            "PasswordAuthentication=yes" if host.ssh_password_file is not None else "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "RequestTTY=no",
            "-o",
            "ControlMaster=no",
            "-o",
            "LogLevel=ERROR",
            "-o",
            f"ConnectTimeout={host.connect_timeout_secs}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=2",
            "-p",
            str(host.port),
        ]
        if host.ssh_password_file is not None:
            ensure_private_parent(host.ssh_password_file, "SSH password")
            ensure_private_file(host.ssh_password_file, "SSH password")
            arguments.extend(["-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1"])
        if host.identity_file is not None:
            ensure_private_file(host.identity_file, f"SSH identity for {host.name}")
            arguments.extend(
                ["-o", "IdentitiesOnly=yes", "-i", str(host.identity_file)]
            )
        if host.known_hosts_file is not None:
            ensure_integrity_file(
                host.known_hosts_file, f"known_hosts file for {host.name}"
            )
            arguments.extend(["-o", f"UserKnownHostsFile={host.known_hosts_file}"])
        arguments.extend([f"{host.user}@{host.address}", command])
        return arguments

    @contextlib.contextmanager
    def environment(self, host: Host):
        if host.ssh_password_file is None:
            yield None
            return
        ensure_private_parent(host.ssh_password_file, "SSH password")
        ensure_private_file(host.ssh_password_file, "SSH password")
        with tempfile.TemporaryDirectory(prefix=".masque-askpass-", dir=host.ssh_password_file.parent) as directory:
            helper = Path(directory) / "askpass"
            helper.write_text('#!/bin/sh\nexec /bin/cat "$MASQUE_OPS_SSH_PASSWORD_FILE"\n', encoding="utf-8")
            helper.chmod(0o700)
            environment = os.environ.copy()
            environment.update({
                "SSH_ASKPASS": str(helper),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": environment.get("DISPLAY") or ":masque-ops",
                "MASQUE_OPS_SSH_PASSWORD_FILE": str(host.ssh_password_file),
            })
            yield environment

    def run(
        self,
        host: Host,
        command: str,
        *,
        input_text: str | None = None,
        timeout: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        try:
            with self.environment(host) as environment:
                return subprocess.run(
                    self.arguments(host, command),
                    input=input_text,
                    stdin=subprocess.DEVNULL if input_text is None else None,
                    text=True,
                    capture_output=True,
                    timeout=timeout or host.command_timeout_secs,
                    check=False,
                    env=environment,
                )
        except subprocess.TimeoutExpired as error:
            raise OpsError(f"SSH command timed out on {host.name}") from error
        except OSError as error:
            raise OpsError(f"could not start SSH for {host.name}: {error}") from error

    def download_private(
        self, host: Host, command: str, destination: Path, label: str
    ) -> None:
        """Stream a remote secret directly to a new mode-0600 local file."""
        ensure_secret_destination(destination, label, allow_existing=False)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(destination, flags, 0o600)
        except OSError as error:
            raise OpsError(f"could not create {label}") from error
        succeeded = False
        try:
            with os.fdopen(descriptor, "wb", closefd=True) as output:
                try:
                    with self.environment(host) as environment:
                        completed = subprocess.run(
                            self.arguments(host, command),
                            stdin=subprocess.DEVNULL,
                            stdout=output,
                            stderr=subprocess.PIPE,
                            timeout=host.command_timeout_secs,
                            check=False,
                            env=environment,
                        )
                except subprocess.TimeoutExpired as error:
                    raise OpsError(
                        f"secret retrieval timed out on {host.name}"
                    ) from error
                except OSError as error:
                    raise OpsError(
                        f"could not start SSH for {host.name}: {error}"
                    ) from error
                output.flush()
                os.fsync(output.fileno())
            if completed.returncode != 0:
                stderr = completed.stderr.decode("utf-8", errors="replace")
                raise OpsError(
                    f"could not retrieve {label} from {host.name}: "
                    f"{safe_tail('', stderr)}"
                )
            size = destination.stat().st_size
            if size == 0:
                raise OpsError(f"{host.name} returned an empty {label}")
            if size > 1024 * 1024:
                raise OpsError(f"{host.name} returned an oversized {label}")
            succeeded = True
        finally:
            if not succeeded:
                try:
                    destination.unlink()
                except OSError:
                    pass
