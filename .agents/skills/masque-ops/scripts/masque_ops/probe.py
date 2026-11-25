from __future__ import annotations

import dataclasses
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import tomllib

from .common import (
    SCHEMA_VERSION,
    OpsError,
    ensure_integrity_file,
    ensure_private_file,
    ensure_private_parent,
    read_private_password,
    resolve_local_path,
    safe_tail,
    write_private_file,
)
from .inventory import (
    Host,
    Inventory,
    ProbeConfig,
    load_inventory,
    parse_probe,
    required_probes,
    require_endpoint,
)

class ProbeRunner:
    def __init__(self, configured_binary: str, inventory_dir: Path) -> None:
        self.configured_binary = configured_binary
        self.inventory_dir = inventory_dir

    def resolve_binary(self) -> str:
        configured = self.configured_binary
        if "/" in configured:
            candidate = resolve_local_path(configured, self.inventory_dir)
            if not candidate.is_file() or not os.access(candidate, os.X_OK):
                raise OpsError(f"masque-probe is not executable: {candidate}")
            return str(candidate)
        resolved = shutil.which(configured)
        if resolved is None and configured == "masque-probe":
            local_candidate = Path.home() / ".local" / "bin" / configured
            if local_candidate.is_file() and os.access(local_candidate, os.X_OK):
                resolved = str(local_candidate)
        if resolved is None:
            raise OpsError(
                "masque-probe was not found; run the Skill's bundled "
                "scripts/install-probe.sh or set probe_binary"
            )
        return resolved

    def preflight(
        self, probe: ProbeConfig | None, *, allow_missing: frozenset[Path] = frozenset()
    ) -> None:
        if probe is None:
            return
        self.resolve_binary()
        if probe.password_file is not None and (
            probe.password_file not in allow_missing or probe.password_file.exists()
        ):
            ensure_private_file(probe.password_file, "probe password file")
        if probe.client_config is not None and (
            probe.client_config not in allow_missing or probe.client_config.exists()
        ):
            ensure_private_file(probe.client_config, "probe client configuration")
        if probe.ca_cert is not None and (
            probe.ca_cert not in allow_missing or probe.ca_cert.exists()
        ):
            ensure_integrity_file(probe.ca_cert, "probe CA certificate")

    def run(self, host: Host) -> dict[str, object]:
        probe = host.probe
        if probe is None:
            return {"status": "not_configured"}
        self.preflight(probe)
        command = [
            self.resolve_binary(),
            probe.endpoint,
            "--transport",
            probe.transport,
            "--timeout",
            str(probe.timeout_secs),
            "--udp-mode",
            probe.udp_mode,
            "--json",
        ]
        for option, value in (
            ("--server-name", probe.server_name),
            ("--resolve", probe.resolve),
            ("--interface", probe.interface),
            ("--tcp-target", probe.tcp_target),
            ("--udp-target", probe.udp_target),
        ):
            if value is not None:
                command.extend([option, value])
        if not probe.skip_tcp and probe.tcp_mode != "tls":
            command.extend(["--tcp-mode", probe.tcp_mode])
        if probe.connect_ip:
            command.append("--connect-ip")
            if probe.ip_target is not None:
                command.extend(["--ip-target", probe.ip_target])
            if probe.ip_mode != "dns":
                command.extend(["--ip-mode", probe.ip_mode])
            if probe.ip_setup_only:
                command.append("--ip-setup-only")
        if probe.skip_tcp:
            command.append("--skip-tcp")
        if probe.skip_udp:
            command.append("--skip-udp")
        if probe.ca_cert is not None:
            command.extend(["--ca-cert", str(probe.ca_cert)])
        stdin_handle: Any = subprocess.DEVNULL
        password_handle = None
        if probe.username is not None:
            command.extend(["--username", probe.username, "--password-stdin"])
            if probe.password_file is None:
                raise OpsError(f"probe password file is missing for {host.name}")
            try:
                password_handle = probe.password_file.open("rb")
            except OSError as error:
                raise OpsError(
                    f"could not open probe password file for {host.name}"
                ) from error
            stdin_handle = password_handle
        elif probe.client_config is not None:
            command.extend(["--client-config", str(probe.client_config)])
        try:
            completed = subprocess.run(
                command,
                stdin=stdin_handle,
                capture_output=True,
                timeout=probe.timeout_secs * 6 + 15,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise OpsError(
                f"external MASQUE probe timed out for {host.name}"
            ) from error
        except OSError as error:
            raise OpsError(
                f"could not start masque-probe for {host.name}: {error}"
            ) from error
        finally:
            if password_handle is not None:
                password_handle.close()
        try:
            report = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise OpsError(
                f"masque-probe returned invalid JSON for {host.name}"
            ) from error
        if not isinstance(report, dict):
            raise OpsError(f"masque-probe returned invalid JSON for {host.name}")
        checks = report.get("checks", [])
        if not isinstance(checks, list) or type(report.get("success")) is not bool:
            raise OpsError(f"masque-probe returned invalid JSON for {host.name}")
        failed_codes = [
            check.get("code", "UNKNOWN")
            for check in checks
            if isinstance(check, dict) and check.get("status") == "fail"
        ]
        summary: dict[str, object] = {
            "status": "passed" if report.get("success") else "failed",
            "transport": report.get("selected_transport"),
            "failed_codes": failed_codes,
            "connect_ip_forwarding_verified": any(
                isinstance(check, dict) and check.get("name") == "connect_ip"
                and check.get("status") == "pass"
                and check.get("code") == "CONNECT_IP_ROUND_TRIP"
                for check in checks
            ) if probe.connect_ip else None,
        }
        if completed.returncode != 0 or not report.get("success"):
            codes = ", ".join(str(code) for code in failed_codes) or "UNKNOWN"
            raise OpsError(f"external MASQUE probe failed for {host.name}: {codes}")
        if probe.transport != "auto" and summary["transport"] != probe.transport:
            raise OpsError("external MASQUE probe did not verify the required transport")
        if probe.connect_ip and not probe.ip_setup_only and not summary["connect_ip_forwarding_verified"]:
            raise OpsError("CONNECT-IP forwarding was not verified; upgrade masque-probe or explicitly select ip_setup_only")
        return summary


def configure_probe(
    inventory: Inventory,
    host: Host,
    values: dict[str, object],
    password: str | None,
    runner: ProbeRunner,
) -> dict[str, object]:
    """Test a new probe before atomically adding it to a private inventory."""
    if required_probes(host):
        raise OpsError("a probe is already configured for the selected host")
    ensure_private_parent(inventory.path, "inventory")
    ensure_private_file(inventory.path, "inventory")
    original_stat = inventory.path.lstat()
    original = inventory.path.read_bytes()
    secret: Path | None = None
    committed = False
    candidate: Path | None = None
    try:
        if password is not None:
            if not password or len(password.encode("utf-8")) > 1024 or any(
                c in password for c in ("\0", "\r", "\n")
            ):
                raise OpsError(
                    "password must be one non-empty line of at most 1024 bytes"
                )
            secret_dir = inventory.path.parent / "secrets"
            secret_dir.mkdir(mode=0o700, exist_ok=True)
            destination = secret_dir / f"probe-{secrets.token_hex(12)}.password"
            write_private_file(destination, password.encode("utf-8"), "probe password")
            secret = destination
            values["password_file"] = str(secret)

        probe = parse_probe(values, inventory.path.parent, host.name)
        for path in (probe.password_file, probe.client_config):
            if path is not None:
                ensure_private_parent(path, "probe credential")
        try:
            tested = runner.run(dataclasses.replace(host, probe=probe))
        except OpsError as error:
            raise OpsError(
                f"{error}. Nothing was saved; check authentication, target policy, "
                "and network routing. For private CAs or routing issues, see "
                "--ca-cert, --resolve, and --interface."
            ) from error
        text = original.decode("utf-8")
        starts = list(re.finditer(r"(?m)^[ \t]*\[\[hosts\]\][ \t]*(?:\#.*)?$", text))
        location: int | None = None
        for index, start in enumerate(starts):
            end = starts[index + 1].start() if index + 1 < len(starts) else len(text)
            try:
                section = tomllib.loads(text[start.start() : end])
            except tomllib.TOMLDecodeError as error:
                raise OpsError("cannot safely edit this inventory layout") from error
            hosts = section.get("hosts")
            if (
                set(section) != {"hosts"}
                or not isinstance(hosts, list)
                or len(hosts) != 1
            ):
                raise OpsError("cannot safely edit this inventory layout")
            if hosts[0].get("name") == host.name:
                location = end
        if location is None:
            raise OpsError("cannot safely locate the selected host")
        stanza = "\n[hosts.probe]\n" + "".join(
            f"{key} = {json.dumps(value, ensure_ascii=True)}\n"
            for key, value in values.items()
        )
        updated = text[:location].rstrip() + "\n" + stanza + "\n" + text[location:]
        parsed = tomllib.loads(updated)
        old_data = tomllib.loads(text)
        matching = [h for h in old_data["hosts"] if h.get("name") == host.name]
        if len(matching) != 1:
            raise OpsError("cannot safely locate the selected host")
        matching[0]["probe"] = values
        if parsed != old_data:
            raise OpsError("inventory edit would change unrelated settings")

        descriptor, path = tempfile.mkstemp(
            prefix=".masque-inventory-", dir=inventory.path.parent
        )
        candidate = Path(path)
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(updated.encode("utf-8"))
            output.flush()
            os.fsync(output.fileno())
        load_inventory(candidate)
        ensure_private_file(inventory.path, "inventory")
        current_stat = inventory.path.lstat()
        if (
            (current_stat.st_dev, current_stat.st_ino)
            != (original_stat.st_dev, original_stat.st_ino)
            or inventory.path.read_bytes() != original
        ):
            raise OpsError("inventory changed during probe setup; retry")
        os.replace(candidate, inventory.path)
        committed = True
        return {
            "schema_version": SCHEMA_VERSION,
            "status": "configured",
            "probe": tested,
        }
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)
        if secret is not None and not committed:
            secret.unlink(missing_ok=True)
