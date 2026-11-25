from __future__ import annotations

import concurrent.futures
import dataclasses
import ipaddress
import json
import re
import secrets
import shlex
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .common import (
    REMOTE_BINARY,
    REMOTE_CERT,
    REMOTE_CONFIG,
    REMOTE_MAINTENANCE,
    REMOTE_SERVICE,
    VERSION_RE,
    OpsError,
    bundled_installer_text,
    ensure_secret_destination,
    installed_version,
    normalize_version,
    read_private_password,
    safe_tail,
    sanitize_diagnostics,
    version_order,
    write_private_file,
)
from .inventory import BootstrapConfig, Host, Inventory, dual_certificate_probe, required_probes
from .probe import ProbeRunner
from .releases import Release, ReleaseClient
from .remote_scripts import (
    BOOTSTRAP_PREFLIGHT_SCRIPT,
    DIAGNOSE_SCRIPT,
    PREPARE_DEPENDENCIES_SCRIPT,
    SELF_SIGNED_CERT_SCRIPT,
    STATUS_SCRIPT,
    BootstrapPreflight,
    HostStatus,
    parse_bootstrap_preflight,
    parse_status,
)
from .ssh import SshClient, remote_argv
from .state import StateStore

class FleetOperator:
    def __init__(self, inventory: Inventory, ssh: SshClient | None = None) -> None:
        self.inventory = inventory
        self.ssh = ssh or SshClient()
        self.probes = ProbeRunner(inventory.probe_binary, inventory.path.parent)
        self.state = StateStore(inventory.state_path)

    def _audit_best_effort(self, event: str, host: str, **fields: object) -> bool:
        try:
            self.state.audit(event, host, **fields)
            return True
        except OpsError:
            return False

    def preflight_probes(
        self, host: Host, *, allow_missing: frozenset[Path] = frozenset()
    ) -> None:
        for profile in required_probes(host):
            self.probes.preflight(profile, allow_missing=allow_missing)

    def run_probes(self, host: Host) -> dict[str, object]:
        profiles = required_probes(host)
        if not profiles:
            return {"status": "not_configured"}
        # Validate every credential before making any external connection. Run
        # sequentially with the existing per-process timeout, never unbounded
        # fan-out or automatic transport expansion.
        self.preflight_probes(host)
        results = []
        for index, profile in enumerate(profiles, 1):
            try:
                results.append(self.probes.run(dataclasses.replace(host, probe=profile)))
            except OpsError as error:
                if len(profiles) == 1:
                    raise
                raise OpsError(f"required probe {index}/{len(profiles)} failed: {error}") from error
        if len(results) == 1:
            return results[0]
        ip_results = [result for profile, result in zip(profiles, results, strict=True) if profile.connect_ip]
        return {
            **results[0],
            "profiles": results,
            "connect_ip_forwarding_verified": all(
                bool(result.get("connect_ip_forwarding_verified")) for result in ip_results
            ) if ip_results else None,
        }

    def _maintenance(
        self, host: Host, *arguments: str, timeout: int | None = None
    ) -> subprocess.CompletedProcess[str]:
        command = remote_argv(host, [host.maintenance_path, *arguments], admin=True)
        return self.ssh.run(host, command, timeout=timeout or host.command_timeout_secs)

    def status(self, host: Host) -> HostStatus:
        maintenance = self._maintenance(host, "status")
        if maintenance.returncode == 0:
            try:
                return parse_status(host.name, maintenance.stdout)
            except OpsError:
                pass
        command = remote_argv(
            host,
            [
                "sh",
                "-s",
                "--",
                host.binary_path,
                host.config_path,
                host.service,
                host.cert_path,
                "1" if host.use_sudo else "0",
            ],
            admin=False,
        )
        completed = self.ssh.run(host, command, input_text=STATUS_SCRIPT)
        if completed.returncode != 0:
            return HostStatus(
                name=host.name,
                reachable=False,
                error=safe_tail(completed.stdout, completed.stderr),
            )
        try:
            return parse_status(host.name, completed.stdout)
        except OpsError as error:
            return HostStatus(name=host.name, reachable=False, error=str(error))

    def bootstrap_preflight(self, host: Host) -> BootstrapPreflight:
        bootstrap = host.bootstrap
        if bootstrap is None:
            return BootstrapPreflight(
                reachable=False, error="bootstrap settings are not configured"
            )
        command = remote_argv(
            host,
            [
                "sh",
                "-s",
                "--",
                bootstrap.tls_cert_path,
                bootstrap.tls_key_path,
                host.binary_path,
                host.config_path,
            ],
            admin=False,
        )
        completed = self.ssh.run(
            host,
            command,
            input_text=BOOTSTRAP_PREFLIGHT_SCRIPT,
            timeout=host.command_timeout_secs,
        )
        if completed.returncode != 0:
            return BootstrapPreflight(
                reachable=False,
                error=safe_tail(completed.stdout, completed.stderr),
            )
        try:
            return parse_bootstrap_preflight(completed.stdout)
        except OpsError as error:
            return BootstrapPreflight(reachable=False, error=str(error))

    def statuses(self, hosts: Sequence[Host]) -> list[HostStatus]:
        results: dict[str, HostStatus] = {}
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(8, len(hosts))
        ) as executor:
            futures = {executor.submit(self.status, host): host for host in hosts}
            for future, host in ((future, futures[future]) for future in futures):
                try:
                    results[host.name] = future.result()
                except OpsError as error:
                    results[host.name] = HostStatus(
                        name=host.name, reachable=False, error=str(error)
                    )
        return [results[host.name] for host in hosts]

    @staticmethod
    def _bootstrap_missing_probe_credentials(host: Host) -> frozenset[Path]:
        bootstrap = host.bootstrap
        if bootstrap is None:
            return frozenset()
        generated = {
            path
            for path in (
                bootstrap.basic_password_file,
                bootstrap.client_config,
                bootstrap.tls_ca_file,
            )
            if path is not None
        }
        return frozenset(
            path
            for probe in required_probes(host)
            for path in (probe.password_file, probe.client_config, probe.ca_cert)
            if path is not None and path in generated and not path.exists()
        )

    def preflight_bootstrap_local(self, host: Host) -> None:
        bootstrap = host.bootstrap
        if bootstrap is None:
            raise OpsError(f"bootstrap settings are not configured for {host.name}")
        if bootstrap.basic_password_file is not None:
            ensure_secret_destination(
                bootstrap.basic_password_file,
                "bootstrap Basic password file",
                allow_existing=True,
            )
            if bootstrap.basic_password_file.exists():
                read_private_password(
                    bootstrap.basic_password_file, "bootstrap Basic password file"
                )
        for path, label in (
            (bootstrap.basic_client_config, "bootstrap Basic client configuration"),
            (bootstrap.client_config, "bootstrap certificate client configuration"),
            (bootstrap.tls_ca_file, "bootstrap CA certificate"),
        ):
            if path is not None:
                ensure_secret_destination(path, label, allow_existing=False)
        self.preflight_probes(
            host,
            allow_missing=self._bootstrap_missing_probe_credentials(host),
        )

    @staticmethod
    def _bootstrap_environment(
        bootstrap: BootstrapConfig,
        version: str,
        repository: str,
        password: str | None,
        remote_basic_config: str | None,
        remote_client_config: str | None,
    ) -> dict[str, str]:
        environment = {
            "MASQUE_VERSION": version,
            "MASQUE_GITHUB_REPOSITORY": repository,
            "MASQUE_START_SERVICE": "1",
            "MASQUE_RUN_HOST_DIAGNOSTICS": "0",
            "MASQUE_PRINT_SECRETS": "0",
            "MASQUE_AUTH_MODE": bootstrap.auth_mode,
            "MASQUE_TRANSPORT": bootstrap.transport,
            "MASQUE_LISTEN_PORT": str(bootstrap.listen_port),
            "MASQUE_TLS_CERT": bootstrap.tls_cert_path,
            "MASQUE_TLS_KEY": bootstrap.tls_key_path,
        }
        if bootstrap.uses_basic:
            if bootstrap.basic_username is None or password is None:
                raise OpsError("internal Basic bootstrap credentials are incomplete")
            environment.update(
                {
                    "MASQUE_AUTH_USERNAME": bootstrap.basic_username,
                    "MASQUE_AUTH_PASSWORD": password,
                    "MASQUE_BASIC_STEALTH": "1",  # Also select 404 on older installers.
                }
            )
            if bootstrap.basic_client_endpoint is not None:
                if remote_basic_config is None:
                    raise OpsError("internal Basic client output is incomplete")
                environment["MASQUE_BASIC_CLIENT_ENDPOINT"] = (
                    bootstrap.basic_client_endpoint
                )
                environment["MASQUE_BASIC_CLIENT_CONFIG_OUT"] = remote_basic_config
                if bootstrap.basic_client_name is not None:
                    environment["MASQUE_BASIC_CLIENT_NAME"] = (
                        bootstrap.basic_client_name
                    )
        if bootstrap.auth_mode == "dual":
            if bootstrap.cert_listen_port is None:
                raise OpsError("internal dual-listener bootstrap is incomplete")
            environment["MASQUE_CERT_LISTEN_PORT"] = str(bootstrap.cert_listen_port)
        if bootstrap.uses_client_certs:
            if (
                bootstrap.client_name is None
                or bootstrap.client_endpoint is None
                or remote_client_config is None
            ):
                raise OpsError("internal certificate bootstrap settings are incomplete")
            environment.update(
                {
                    "MASQUE_CLIENT_NAME": bootstrap.client_name,
                    "MASQUE_CLIENT_ENDPOINT": bootstrap.client_endpoint,
                    "MASQUE_CLIENT_IPV4": bootstrap.client_ipv4 or "none",
                    "MASQUE_CLIENT_IPV6": bootstrap.client_ipv6 or "none",
                    "MASQUE_CLIENT_CONFIG_OUT": remote_client_config,
                }
            )
        return environment

    def _run_fresh_install(
        self, host: Host, version: str, password: str | None
    ) -> tuple[str | None, str | None]:
        bootstrap = host.bootstrap
        if bootstrap is None:
            raise OpsError(f"bootstrap settings are not configured for {host.name}")
        installer_text = bundled_installer_text()

        token = secrets.token_hex(16)
        remote_basic_config = (
            f"/root/.masque-ops-{token}.basic.json"
            if bootstrap.basic_client_config is not None
            else None
        )
        remote_client_config = (
            f"/root/.masque-ops-{token}.client.json"
            if bootstrap.client_config is not None
            else None
        )
        environment = self._bootstrap_environment(
            bootstrap,
            version,
            self.inventory.repository,
            password,
            remote_basic_config,
            remote_client_config,
        )
        prefix = "\n".join(
            f"export {name}={shlex.quote(value)}" for name, value in environment.items()
        )
        # Values, including the Basic password, travel only in encrypted SSH
        # standard input. They never appear in local or remote process argv.
        payload = f"{prefix}\n{installer_text}"
        command = remote_argv(host, ["sh", "-s"], admin=False)
        completed = self.ssh.run(
            host,
            command,
            input_text=payload,
            timeout=host.deploy_timeout_secs,
        )
        if completed.returncode != 0:
            for remote_path in (remote_basic_config, remote_client_config):
                if remote_path is not None:
                    self._remove_remote_secret_best_effort(host, remote_path)
            raise OpsError(
                f"fresh installer failed on {host.name}: "
                f"{safe_tail(completed.stdout, completed.stderr)}"
            )
        return remote_basic_config, remote_client_config

    def _remove_remote_secret_best_effort(self, host: Host, path: str) -> bool:
        command = remote_argv(host, ["rm", "-f", "--", path], admin=False)
        try:
            completed = self.ssh.run(host, command)
        except OpsError:
            return False
        return completed.returncode == 0

    def _retrieve_bootstrap_secret(
        self, host: Host, remote_path: str, destination: Path, label: str
    ) -> None:
        command = remote_argv(
            host, ["head", "-c", "1048577", "--", remote_path], admin=False
        )
        self.ssh.download_private(host, command, destination, label)
        if not self._remove_remote_secret_best_effort(host, remote_path):
            raise OpsError(
                f"{label} was saved, but its remote temporary file could not be removed"
            )

    def verify_bootstrap(self, host: Host, expected: str) -> HostStatus:
        last: HostStatus | None = None
        for attempt in range(4):
            if attempt:
                time.sleep(1)
            maintenance = self._maintenance(host, "status")
            if maintenance.returncode != 0:
                continue
            try:
                last = parse_status(host.name, maintenance.stdout)
            except OpsError:
                continue
            if last.healthy and last.version == expected:
                return last
        if last is None:
            raise OpsError(
                f"post-install verification could not run the maintenance helper on {host.name}"
            )
        raise OpsError(
            f"post-install verification failed for {host.name}: expected {expected}, "
            f"got version={last.version or 'unknown'} active={last.service_active or 'unknown'} "
            f"config={last.config_check or 'unknown'}"
        )

    def prepare_self_signed_certificate(self, host: Host) -> None:
        bootstrap = host.bootstrap
        if bootstrap is None or bootstrap.tls_mode != "self_signed":
            raise OpsError("self-signed bootstrap settings are not configured")
        if bootstrap.tls_name is None or bootstrap.tls_ca_file is None:
            raise OpsError("self-signed bootstrap settings are incomplete")
        try:
            ipaddress.ip_address(bootstrap.tls_name)
            san = "IP:" + bootstrap.tls_name
        except ValueError:
            san = "DNS:" + bootstrap.tls_name
        values = {
            "MASQUE_CERT_PATH": bootstrap.tls_cert_path,
            "MASQUE_KEY_PATH": bootstrap.tls_key_path,
            "MASQUE_CERT_SAN": san,
            # CN is limited to 64 characters; hostname/IP verification uses
            # the complete SAN. Do not advertise a product name in the cert.
            "MASQUE_CERT_COMMON_NAME": bootstrap.tls_name[:64],
        }
        payload = "\n".join(
            f"export {key}={shlex.quote(value)}" for key, value in values.items()
        ) + "\n" + SELF_SIGNED_CERT_SCRIPT
        result = self.ssh.run(
            host, remote_argv(host, ["sh", "-s"], admin=False),
            input_text=payload, timeout=host.command_timeout_secs,
        )
        if result.returncode:
            raise OpsError("self-signed certificate preparation failed")
        self.ssh.download_private(
            host,
            remote_argv(host, ["head", "-c", "1048577", "--", bootstrap.tls_cert_path], admin=False),
            bootstrap.tls_ca_file,
            "bootstrap CA certificate",
        )

    def prepare_bootstrap_dependencies(self, host: Host) -> None:
        remote = self.bootstrap_preflight(host)
        if (
            not remote.reachable
            or remote.os != "Linux"
            or remote.binary_exists
            or remote.config_exists
            or remote.package_manager not in {"apt", "dnf"}
            or "systemctl" in remote.missing_commands
        ):
            raise OpsError("empty-host dependency preflight failed")
        command = remote_argv(host, ["sh", "-s", "--", remote.package_manager], admin=False)
        result = self.ssh.run(host, command, input_text=PREPARE_DEPENDENCIES_SCRIPT,
                              timeout=host.deploy_timeout_secs)
        if result.returncode:
            raise OpsError("empty-host dependency installation failed")
        after = self.bootstrap_preflight(host)
        if not after.reachable or after.missing_commands:
            raise OpsError("empty-host dependencies remain unavailable")

    def bootstrap_one(self, host: Host, release: Release) -> dict[str, object]:
        plan = plan_bootstrap(self, host, release)
        if not plan["ready"]:
            blockers = plan.get("blockers", [])
            raise OpsError(f"bootstrap preflight failed: {'; '.join(blockers)}")
        bootstrap = host.bootstrap
        if bootstrap is None:
            raise OpsError(f"bootstrap settings are not configured for {host.name}")

        self.state.audit("bootstrap_started", host.name, to_version=release.tag)
        password = None
        password_created = False
        try:
            if plan.get("install_dependencies"):
                self.prepare_bootstrap_dependencies(host)
            if bootstrap.tls_mode == "self_signed":
                self.prepare_self_signed_certificate(host)
            if bootstrap.basic_password_file is not None:
                if bootstrap.basic_password_file.exists():
                    password = read_private_password(
                        bootstrap.basic_password_file,
                        "bootstrap Basic password file",
                    )
                else:
                    password = secrets.token_urlsafe(32)
                    write_private_file(
                        bootstrap.basic_password_file,
                        f"{password}\n".encode(),
                        "bootstrap Basic password file",
                    )
                    password_created = True
            remote_basic, remote_client = self._run_fresh_install(
                host, release.tag, password
            )
            if remote_basic is not None and bootstrap.basic_client_config is not None:
                self._retrieve_bootstrap_secret(
                    host,
                    remote_basic,
                    bootstrap.basic_client_config,
                    "bootstrap Basic client configuration",
                )
            if remote_client is not None and bootstrap.client_config is not None:
                self._retrieve_bootstrap_secret(
                    host,
                    remote_client,
                    bootstrap.client_config,
                    "bootstrap certificate client configuration",
                )
            after = self.verify_bootstrap(host, release.tag)
            probe = self.run_probes(host)
            certificate_probe = None
            if bootstrap.verify_dual:
                certificate_index = required_probes(host).index(dual_certificate_probe(host))
                certificate_probe = probe["profiles"][certificate_index]
        except OpsError as error:
            self._audit_best_effort(
                "bootstrap_failed",
                host.name,
                to_version=release.tag,
                error=type(error).__name__,
            )
            raise OpsError(
                f"bootstrap did not complete cleanly on {host.name}; inspect status "
                "before retrying because a first install has no previous release to restore"
            ) from error
        try:
            self.state.audit(
                "bootstrap_succeeded",
                host.name,
                to_version=release.tag,
                config_sha256=after.config_sha256,
                probe=probe.get("status"),
            )
        except OpsError as audit_error:
            raise OpsError(
                f"bootstrap succeeded on {host.name}, but audit finalization failed; "
                "stop further operations"
            ) from audit_error
        return {
            "host": host.name,
            "status": "installed",
            "version": release.tag,
            "probe": probe,
            "certificate_probe": certificate_probe,
            "connect_ip_forwarding_verified": probe.get("connect_ip_forwarding_verified"),
            "basic_password_created": password_created,
            "credential_files_saved": sum(
                path is not None
                for path in (
                    bootstrap.basic_password_file,
                    bootstrap.basic_client_config,
                    bootstrap.client_config,
                )
            ),
        }

    def diagnose(self, host: Host, lines: int) -> str:
        completed = self._maintenance(host, "diagnose", str(lines))
        if completed.returncode == 0:
            return sanitize_diagnostics(completed.stdout)
        command = remote_argv(
            host,
            [
                "sh",
                "-s",
                "--",
                host.binary_path,
                host.config_path,
                host.service,
                host.cert_path,
                "1" if host.use_sudo else "0",
                str(lines),
            ],
            admin=False,
        )
        fallback = self.ssh.run(host, command, input_text=DIAGNOSE_SCRIPT)
        if fallback.returncode != 0:
            raise OpsError(
                f"diagnostics failed on {host.name}: "
                f"{safe_tail(fallback.stdout, fallback.stderr)}"
            )
        return sanitize_diagnostics(fallback.stdout)

    def verify_remote(
        self, host: Host, expected: str, expected_config_sha256: str
    ) -> HostStatus:
        last: HostStatus | None = None
        for attempt in range(4):
            if attempt:
                time.sleep(1)
            last = self.status(host)
            if (
                last.healthy
                and last.version == expected
                and last.config_sha256 == expected_config_sha256
            ):
                return last
        if last is None:
            raise OpsError(f"post-deploy verification did not run for {host.name}")
        raise OpsError(
            f"post-deploy verification failed for {host.name}: expected {expected}, "
            f"got version={last.version or 'unknown'} active={last.service_active or 'unknown'} "
            f"config={last.config_check or 'unknown'} "
            f"config_unchanged={last.config_sha256 == expected_config_sha256}"
        )

    @staticmethod
    def ensure_release(host: Host, status: HostStatus, release: Release) -> None:
        if not status.reachable:
            raise OpsError(f"{host.name} is unreachable: {status.error}")
        if not status.healthy:
            raise OpsError(
                f"{host.name} is not healthy before deployment: "
                f"active={status.service_active or 'unknown'} "
                f"config={status.config_check or 'unknown'}"
            )
        if status.arch is None or not release.supports(status.arch):
            raise OpsError(
                f"release {release.tag} has no verified archive and checksum for "
                f"{host.name} architecture {status.arch or 'unknown'}"
            )

    def _run_upgrade(self, host: Host, target: str, *, bootstrap: bool) -> None:
        if bootstrap:
            if host.user != "root" or host.use_sudo:
                raise OpsError(
                    "--bootstrap is restricted to an explicit root SSH inventory entry"
                )
            installer_text = bundled_installer_text()
            command = remote_argv(
                host,
                [
                    "env",
                    f"MASQUE_VERSION={target}",
                    f"MASQUE_GITHUB_REPOSITORY={self.inventory.repository}",
                    "MASQUE_START_SERVICE=1",
                    "MASQUE_RUN_HOST_DIAGNOSTICS=0",
                    "sh",
                    "-s",
                ],
                admin=False,
            )
            completed = self.ssh.run(
                host,
                command,
                input_text=installer_text,
                timeout=host.deploy_timeout_secs,
            )
        else:
            completed = self._maintenance(
                host, "upgrade", target, timeout=host.deploy_timeout_secs
            )
        if completed.returncode != 0:
            raise OpsError(
                f"installer failed on {host.name}: "
                f"{safe_tail(completed.stdout, completed.stderr)}"
            )

    def _restore(
        self,
        host: Host,
        version: str,
        expected_config_sha256: str,
        *,
        bootstrap: bool,
    ) -> None:
        self._run_upgrade(host, version, bootstrap=bootstrap)
        self.verify_remote(host, version, expected_config_sha256)
        self.run_probes(host)

    def deploy_one(
        self,
        host: Host,
        release: Release,
        releases: ReleaseClient,
        *,
        bootstrap: bool = False,
    ) -> dict[str, object]:
        before = self.status(host)
        self.ensure_release(host, before, release)
        previous_version = before.version
        config_sha256 = before.config_sha256
        if previous_version is None or config_sha256 is None:
            raise OpsError(
                f"installed version or configuration hash is unknown on {host.name}"
            )
        if previous_version == release.tag:
            probe = self.run_probes(host)
            return {
                "host": host.name,
                "status": "already_current",
                "version": release.tag,
                "probe": probe,
            }
        previous_release = releases.fetch(previous_version)
        self.ensure_release(host, before, previous_release)
        self.preflight_probes(host)
        self.state.audit(
            "deploy_started",
            host.name,
            from_version=previous_version,
            to_version=release.tag,
        )
        try:
            self._run_upgrade(host, release.tag, bootstrap=bootstrap)
            after = self.verify_remote(host, release.tag, config_sha256)
            probe = self.run_probes(host)
            self.state.save_transition(host.name, previous_version, release.tag)
        except OpsError as deploy_error:
            audit_ok = self._audit_best_effort(
                "deploy_failed",
                host.name,
                from_version=previous_version,
                to_version=release.tag,
                error=type(deploy_error).__name__,
            )
            try:
                current = self.status(host)
                if not (
                    current.healthy
                    and current.version == previous_version
                    and current.config_sha256 == config_sha256
                ):
                    self._restore(
                        host,
                        previous_version,
                        config_sha256,
                        bootstrap=bootstrap,
                    )
                else:
                    # Even an installer that restored the old release itself
                    # has not established external authentication/transport health.
                    self.run_probes(host)
            except OpsError as rollback_error:
                self._audit_best_effort(
                    "automatic_rollback_failed",
                    host.name,
                    intended_version=previous_version,
                    error=type(rollback_error).__name__,
                )
                suffix = "" if audit_ok else "; audit logging also failed"
                raise OpsError(
                    f"deployment and automatic rollback both failed on {host.name}; "
                    f"manual recovery is required{suffix}"
                ) from rollback_error
            audit_ok = (
                self._audit_best_effort(
                    "automatic_rollback_succeeded",
                    host.name,
                    restored_version=previous_version,
                )
                and audit_ok
            )
            suffix = "" if audit_ok else "; audit logging also failed"
            raise OpsError(
                f"deployment failed on {host.name}; {previous_version} was restored: "
                f"{deploy_error}{suffix}"
            ) from deploy_error
        try:
            self.state.audit(
                "deploy_succeeded",
                host.name,
                from_version=previous_version,
                to_version=release.tag,
                config_sha256=after.config_sha256,
                probe=probe.get("status"),
            )
        except OpsError as audit_error:
            raise OpsError(
                f"deployment succeeded on {host.name} and local state was recorded, "
                "but audit finalization failed; stop the rollout"
            ) from audit_error
        return {
            "host": host.name,
            "status": "deployed",
            "from_version": previous_version,
            "version": release.tag,
            "probe": probe,
        }

    def rollback_one(self, host: Host, releases: ReleaseClient) -> dict[str, object]:
        before = self.status(host)
        if not before.healthy or before.version is None or before.config_sha256 is None:
            raise OpsError(f"{host.name} is not healthy enough to roll back safely")
        config_sha256 = before.config_sha256
        target = self.state.rollback_target(host.name, before.version)
        release = releases.fetch(target)
        self.ensure_release(host, before, release)
        self.preflight_probes(host)
        self.state.audit(
            "rollback_started",
            host.name,
            from_version=before.version,
            to_version=target,
        )
        try:
            self._run_upgrade(host, target, bootstrap=False)
            self.verify_remote(host, target, config_sha256)
            probe = self.run_probes(host)
            self.state.save_transition(host.name, before.version, target)
        except OpsError as rollback_error:
            audit_ok = self._audit_best_effort(
                "rollback_failed",
                host.name,
                from_version=before.version,
                to_version=target,
                error=type(rollback_error).__name__,
            )
            try:
                self._restore(host, before.version, config_sha256, bootstrap=False)
            except OpsError as recovery_error:
                self._audit_best_effort(
                    "rollback_recovery_failed",
                    host.name,
                    intended_version=before.version,
                    error=type(recovery_error).__name__,
                )
                suffix = "" if audit_ok else "; audit logging also failed"
                raise OpsError(
                    f"rollback and recovery both failed on {host.name}; "
                    f"manual recovery is required{suffix}"
                ) from recovery_error
            audit_ok = (
                self._audit_best_effort(
                    "rollback_recovery_succeeded",
                    host.name,
                    restored_version=before.version,
                )
                and audit_ok
            )
            suffix = "" if audit_ok else "; audit logging also failed"
            raise OpsError(
                f"rollback failed on {host.name}; {before.version} was restored: "
                f"{rollback_error}{suffix}"
            ) from rollback_error
        try:
            self.state.audit(
                "rollback_succeeded",
                host.name,
                from_version=before.version,
                to_version=target,
                probe=probe.get("status"),
            )
        except OpsError as audit_error:
            raise OpsError(
                f"rollback succeeded on {host.name} and local state was recorded, "
                "but audit finalization failed; stop further operations"
            ) from audit_error
        return {
            "host": host.name,
            "status": "rolled_back",
            "from_version": before.version,
            "version": target,
            "probe": probe,
        }


def plan_bootstrap(
    operator: FleetOperator, host: Host, release: Release
) -> dict[str, object]:
    blockers: list[str] = []
    install_dependencies = False
    if host.bootstrap is None:
        blockers.append("bootstrap settings are not configured")
    elif host.bootstrap.transport == "http2":
        version = VERSION_RE.fullmatch(release.tag)
        if version is None or tuple(int(version.group(part)) for part in ("major", "minor", "patch")) < (0, 14, 4):
            blockers.append("HTTP/2 bootstrap requires a release containing transport-aware installation (v0.14.4 or newer)")
    if host.user != "root" or host.use_sudo:
        blockers.append("fresh bootstrap requires an explicit root SSH inventory entry")
    try:
        operator.preflight_bootstrap_local(host)
    except OpsError as error:
        blockers.append(str(error))

    remote = operator.bootstrap_preflight(host)
    if not remote.reachable:
        blockers.append(
            f"remote bootstrap preflight failed: {remote.error or 'unknown'}"
        )
    else:
        if remote.os != "Linux":
            blockers.append("target host is not Linux")
        if remote.binary_exists or remote.config_exists:
            blockers.append("MASQUE is already installed or partially configured")
        if host.bootstrap is not None and host.bootstrap.tls_mode == "self_signed":
            if remote.tls_cert_exists or remote.tls_key_exists:
                blockers.append("self-signed TLS destination already exists")
        elif not remote.tls_cert_readable or not remote.tls_key_readable:
            blockers.append("configured remote TLS material is not readable")
        if remote.missing_commands:
            if (
                host.bootstrap is not None
                and host.bootstrap.install_dependencies
                and remote.package_manager in {"apt", "dnf"}
                and "systemctl" not in remote.missing_commands
            ):
                install_dependencies = True
            else:
                blockers.append(
                    "target is missing required commands: "
                    + ", ".join(remote.missing_commands)
                )
        if remote.arch is None or not release.supports(remote.arch):
            blockers.append(
                "target release assets are missing for the remote architecture"
            )
    return {
        "host": host.name,
        "target_version": release.tag,
        "action": "fresh_install",
        "ready": not blockers,
        "blockers": blockers,
        "probe_configured": bool(required_probes(host)),
        "required_probe_count": len(required_probes(host)),
        "install_dependencies": install_dependencies,
        "certificate_mode": host.bootstrap.tls_mode if host.bootstrap else None,
    }


def plan_upgrade(
    operator: FleetOperator,
    hosts: Sequence[Host],
    release: Release,
    releases: ReleaseClient,
) -> dict[str, object]:
    statuses = operator.statuses(hosts)
    plans: list[dict[str, object]] = []
    previous_cache: dict[str, bool] = {}
    for host, status in zip(hosts, statuses, strict=True):
        blockers: list[str] = []
        if not status.reachable:
            blockers.append("unreachable")
        elif not status.healthy:
            blockers.append("pre-deploy health check failed")
        if status.arch is None or not release.supports(status.arch):
            blockers.append("target release assets missing for architecture")
        if status.version is None:
            blockers.append("installed version is unknown")
        elif status.version != release.tag:
            if status.version not in previous_cache:
                try:
                    old_release = releases.fetch(status.version)
                    previous_cache[status.version] = bool(
                        status.arch and old_release.supports(status.arch)
                    )
                except OpsError:
                    previous_cache[status.version] = False
            if not previous_cache[status.version]:
                blockers.append("current release is unavailable for automatic rollback")
        if required_probes(host):
            try:
                operator.preflight_probes(host)
            except OpsError as error:
                blockers.append(str(error))
        if status.version == release.tag:
            action = "verify"
        elif status.version and version_order(status.version) > version_order(
            release.tag
        ):
            action = "downgrade"
        else:
            action = "upgrade"
        plans.append(
            {
                "host": host.name,
                "current_version": status.version,
                "target_version": release.tag,
                "action": action,
                "canary": host.canary,
                "probe_configured": bool(required_probes(host)),
                "required_probe_count": len(required_probes(host)),
                "ready": not blockers,
                "blockers": blockers,
            }
        )
    return {
        "target_version": release.tag,
        "prerelease": release.prerelease,
        "published_at": release.published_at,
        "ready": all(plan["ready"] for plan in plans),
        "hosts": plans,
    }
