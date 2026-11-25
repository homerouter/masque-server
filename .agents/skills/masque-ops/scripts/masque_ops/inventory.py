from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import posixpath
import re
import secrets
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import tomllib

from .common import (
    AUTH_USER_RE,
    DEFAULT_REPOSITORY,
    DEFAULT_STATE,
    HOST_RE,
    LEGACY_REPOSITORY,
    MAX_REQUIRED_PROBES,
    NAME_RE,
    PROTECTED_SOURCE_ROOT,
    REMOTE_BINARY,
    REMOTE_CERT,
    REMOTE_CONFIG,
    REMOTE_MAINTENANCE,
    REMOTE_SERVICE,
    REPOSITORY_RE,
    SCHEMA_VERSION,
    USER_RE,
    OpsError,
    ensure_integrity_file,
    ensure_private_file,
    ensure_private_parent,
    ensure_secret_destination,
    read_private_password,
    reject_unknown,
    require_bool,
    require_int,
    require_mapping,
    require_string,
    resolve_local_path,
    write_private_file,
)

@dataclasses.dataclass(frozen=True)
class ProbeConfig:
    endpoint: str
    transport: str = "auto"
    username: str | None = None
    password_file: Path | None = None
    client_config: Path | None = None
    server_name: str | None = None
    resolve: str | None = None
    interface: str | None = None
    connect_ip: bool = False
    skip_tcp: bool = False
    skip_udp: bool = False
    tcp_target: str | None = None
    udp_target: str | None = None
    udp_mode: str = "dns"
    tcp_mode: str = "tls"
    ip_target: str | None = None
    ip_mode: str = "dns"
    ip_setup_only: bool = False
    timeout_secs: int = 8
    ca_cert: Path | None = None


@dataclasses.dataclass(frozen=True)
class BootstrapConfig:
    auth_mode: str
    listen_port: int
    cert_listen_port: int | None
    tls_cert_path: str
    tls_key_path: str
    basic_username: str | None = None
    basic_stealth: bool = True
    basic_password_file: Path | None = None
    basic_client_endpoint: str | None = None
    basic_client_name: str | None = None
    basic_client_config: Path | None = None
    client_name: str | None = None
    client_endpoint: str | None = None
    client_ipv4: str | None = None
    client_ipv6: str | None = None
    client_config: Path | None = None
    tls_mode: str = "existing"
    tls_name: str | None = None
    tls_ca_file: Path | None = None
    install_dependencies: bool = False
    transport: str = "http3"
    verify_dual: bool = False

    @property
    def uses_basic(self) -> bool:
        return self.auth_mode in {"basic", "dual"}

    @property
    def uses_client_certs(self) -> bool:
        return self.auth_mode in {"client_cert", "dual"}


@dataclasses.dataclass(frozen=True)
class Host:
    name: str
    address: str
    user: str
    port: int
    identity_file: Path | None
    known_hosts_file: Path | None
    use_sudo: bool
    service: str
    config_path: str
    binary_path: str
    cert_path: str
    maintenance_path: str
    connect_timeout_secs: int
    command_timeout_secs: int
    deploy_timeout_secs: int
    canary: bool
    probe: ProbeConfig | None
    bootstrap: BootstrapConfig | None
    ssh_password_file: Path | None = None
    probes: tuple[ProbeConfig, ...] = ()


def dual_certificate_probe(host: Host) -> ProbeConfig | None:
    """Retain the certificate check from older dual-bootstrap inventories."""
    bootstrap = host.bootstrap
    if bootstrap is None or not bootstrap.verify_dual:
        return None
    if host.probe is None or bootstrap.client_endpoint is None or bootstrap.client_config is None:
        raise OpsError("dual probe configuration is incomplete")
    return dataclasses.replace(
        host.probe, endpoint=bootstrap.client_endpoint, username=None,
        password_file=None, client_config=bootstrap.client_config,
        ca_cert=None, server_name=None,
    )


def required_probes(host: Host) -> tuple[ProbeConfig, ...]:
    """All configured checks are mandatory; never infer unconfigured endpoints."""
    profiles = ([host.probe] if host.probe is not None else []) + list(host.probes)
    certificate = dual_certificate_probe(host)
    if certificate is not None and certificate not in profiles:
        profiles.append(certificate)
    if len(profiles) > MAX_REQUIRED_PROBES:
        raise OpsError(f"at most {MAX_REQUIRED_PROBES} required probes are allowed per host")
    return tuple(profiles)


@dataclasses.dataclass(frozen=True)
class Inventory:
    path: Path
    repository: str
    state_path: Path
    probe_binary: str
    hosts: tuple[Host, ...]

    def select(
        self, names: Sequence[str], *, require_names: bool = False
    ) -> tuple[Host, ...]:
        if not names:
            if require_names:
                raise OpsError("select an explicit host for this command")
            return self.hosts
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise OpsError(f"host selected more than once: {', '.join(duplicates)}")
        by_name = {host.name: host for host in self.hosts}
        unknown = [name for name in names if name not in by_name]
        if unknown:
            raise OpsError(f"unknown host(s): {', '.join(unknown)}")
        return tuple(by_name[name] for name in names)

    def default_host(self, *, canary_for_fleet: bool = False) -> Host:
        if len(self.hosts) == 1:
            return self.hosts[0]
        if canary_for_fleet:
            canaries = [host for host in self.hosts if host.canary]
            if len(canaries) == 1:
                return canaries[0]
            raise OpsError("select a host or designate exactly one canary")
        raise OpsError("select an explicit host when the inventory contains multiple hosts")


def initialize_inventory(
    path: Path,
    *,
    ssh_host: str,
    endpoint_host: str,
    ssh_port: int = 22,
    listen_port: int = 443,
    identity_file: str | None = None,
    ssh_password_file: str | None = None,
    ssh_password: str | None = None,
    known_hosts_file: str | None = None,
    tls_cert_path: str = "/etc/masque-bootstrap/fullchain.pem",
    tls_key_path: str = "/etc/masque-bootstrap/privkey.pem",
    ca_cert: str | None = None,
    self_signed: bool = False,
    proxy_password: str | None = None,
    add_host: bool = False,
    auth_mode: str = "basic",
    basic_stealth: bool = True,
    transport: str = "http3",
    connect_ip: bool = False,
    cert_listen_port: int = 4443,
    skip_tcp: bool = False,
    skip_udp: bool = False,
) -> dict[str, object]:
    """Create a private first-host template without contacting the server."""
    path = Path(os.path.abspath(path.expanduser()))
    ssh_host = require_string(ssh_host, "SSH host")
    endpoint_host = require_string(endpoint_host, "proxy hostname")
    for value in (ssh_host, endpoint_host):
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if not HOST_RE.fullmatch(value):
                raise OpsError("SSH and proxy hosts must be hostnames or IP addresses")
    require_int(ssh_port, "SSH port", 1, 65535)
    require_int(listen_port, "proxy port", 1, 65535)
    require_bool(basic_stealth, "Basic stealth mode")
    basic_stealth = True  # Legacy input; Basic rejection is always an empty 404.
    if auth_mode not in {"basic", "client_cert", "dual"}:
        raise OpsError("authentication must be basic, client_cert or dual")
    if transport not in {"http2", "http3"}:
        raise OpsError("transport must be http2 or http3")
    require_int(cert_listen_port, "certificate listener port", 1, 65535)
    if auth_mode == "dual" and cert_listen_port == listen_port:
        raise OpsError("Basic and certificate listeners need different ports")
    if auth_mode == "client_cert" and proxy_password is not None:
        raise OpsError("a proxy password is not used with certificate-only authentication")
    if skip_tcp and skip_udp and not connect_ip:
        raise OpsError("select at least one protocol check")
    require_remote_path(tls_cert_path, "TLS certificate path")
    require_remote_path(tls_key_path, "TLS key path")
    try:
        path.parent.resolve().relative_to(PROTECTED_SOURCE_ROOT.resolve())
    except ValueError:
        pass
    else:
        raise OpsError("inventory must be stored outside the operations tool directory")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    ensure_private_parent(path, "inventory")
    existing: Inventory | None = None
    original: bytes | None = None
    original_stat: os.stat_result | None = None
    if add_host:
        existing = load_inventory(path)
        original_stat = path.lstat()
        original = path.read_bytes()
    elif path.exists() or path.is_symlink():
        raise OpsError("inventory already exists; use --add-host to add a node")
    if identity_file is not None:
        ensure_private_file(resolve_local_path(identity_file, path.parent), "SSH identity")
    if ssh_password is not None and (identity_file is not None or ssh_password_file is not None):
        raise OpsError("choose only one SSH authentication method")
    if ssh_password is not None and (
        not ssh_password or len(ssh_password.encode("utf-8")) > 1024
        or any(c in ssh_password for c in ("\0", "\r", "\n"))
    ):
        raise OpsError("SSH password must be one non-empty line of at most 1024 bytes")
    if ssh_password_file is not None:
        if identity_file is not None:
            raise OpsError("choose either an SSH identity or an SSH password file")
        password_source = resolve_local_path(ssh_password_file, path.parent)
        ensure_private_parent(password_source, "SSH password")
        read_private_password(password_source, "SSH password")
    if known_hosts_file is not None:
        ensure_integrity_file(
            resolve_local_path(known_hosts_file, path.parent), "known_hosts file"
        )
    if ca_cert is not None and self_signed:
        raise OpsError("a self-signed certificate generates its own probe CA")
    if ca_cert is not None and auth_mode == "client_cert":
        raise OpsError("certificate enrollment pins the server key and does not use --ca-cert")
    if ca_cert is not None:
        ensure_integrity_file(resolve_local_path(ca_cert, path.parent), "probe CA certificate")

    secret_dir = path.parent / "secrets"
    secret_dir.mkdir(mode=0o700, exist_ok=True)
    password_path = secret_dir / f"bootstrap-{secrets.token_hex(12)}.password"
    client_path = secret_dir / f"client-{secrets.token_hex(12)}.json"
    basic_username = "user-" + secrets.token_hex(12)
    if auth_mode in {"basic", "dual"}:
        ensure_secret_destination(password_path, "bootstrap password", allow_existing=False)
    if auth_mode in {"client_cert", "dual"}:
        ensure_secret_destination(client_path, "client enrollment", allow_existing=False)
    if proxy_password is not None and (
        not proxy_password or len(proxy_password.encode("utf-8")) > 1024
        or any(c in proxy_password for c in ("\0", "\r", "\n"))
    ):
        raise OpsError("proxy password must be one non-empty line of at most 1024 bytes")
    if self_signed:
        remote_tls_dir = f"/etc/masque-bootstrap-{secrets.token_hex(12)}"
        tls_cert_path = remote_tls_dir + "/fullchain.pem"
        tls_key_path = remote_tls_dir + "/privkey.pem"
        ca_path = secret_dir / f"bootstrap-ca-{secrets.token_hex(12)}.pem"
        ensure_secret_destination(ca_path, "bootstrap CA certificate", allow_existing=False)
        ca_cert = str(ca_path)
    generated_ssh_password: Path | None = None
    if ssh_password is not None:
        generated_ssh_password = secret_dir / f"ssh-{secrets.token_hex(12)}.password"
        write_private_file(generated_ssh_password, ssh_password.encode("utf-8"), "SSH password")
        ssh_password_file = str(generated_ssh_password)
    q = lambda value: json.dumps(value, ensure_ascii=True)
    # Brackets are required around an IPv6 literal in a host:port endpoint.
    try:
        addr = ipaddress.ip_address(endpoint_host)
        endpoint = f"[{endpoint_host}]:{listen_port}" if addr.version == 6 else f"{endpoint_host}:{listen_port}"
    except ValueError:
        endpoint = f"{endpoint_host}:{listen_port}"
    cert_port = cert_listen_port if auth_mode == "dual" else listen_port
    cert_endpoint = f"[{endpoint_host}]:{cert_port}" if ":" in endpoint_host else f"{endpoint_host}:{cert_port}"
    name = "node-" + secrets.token_hex(6) if existing else "initial-node"
    canary = existing is None or not any(host.canary for host in existing.hosts)
    lines = [
        "[[hosts]]",
        f"name = {q(name)}",
        f"address = {q(ssh_host)}",
        'user = "root"',
        f"port = {ssh_port}",
        "sudo = false",
        f"canary = {'true' if canary else 'false'}",
    ]
    if identity_file is not None:
        lines.append(f"identity_file = {q(identity_file)}")
    if ssh_password_file is not None:
        lines.append(f"ssh_password_file = {q(ssh_password_file)}")
    if known_hosts_file is not None:
        lines.append(f"known_hosts_file = {q(known_hosts_file)}")
    lines.extend([
        "[hosts.bootstrap]",
        f"auth_mode = {q(auth_mode)}",
        f"transport = {q(transport)}",
        *(["verify_dual = true"] if auth_mode == "dual" else []),
        "install_dependencies = true",
        f"listen_port = {listen_port}",
        f"tls_cert_path = {q(tls_cert_path)}",
        f"tls_key_path = {q(tls_key_path)}",
        *(['tls_mode = "self_signed"', f"tls_name = {q(endpoint_host)}", f"tls_ca_file = {q(ca_cert)}"] if self_signed else []),
    ])
    if auth_mode in {"basic", "dual"}:
        lines.extend([f"basic_username = {q(basic_username)}", f"basic_password_file = {q(str(password_path))}",
                      f"basic_stealth = {'true' if basic_stealth else 'false'}"])
    if auth_mode in {"client_cert", "dual"}:
        if auth_mode == "dual":
            lines.append(f"cert_listen_port = {cert_listen_port}")
        lines.extend(['client_name = "client"', f"client_endpoint = {q(cert_endpoint)}", f"client_config = {q(str(client_path))}"])
    lines.extend(["[hosts.probe]", f"endpoint = {q(cert_endpoint if auth_mode == 'client_cert' else endpoint)}", f"transport = {q(transport)}"])
    if auth_mode == "client_cert":
        lines.append(f"client_config = {q(str(client_path))}")
    else:
        lines.extend([f"username = {q(basic_username)}", f"password_file = {q(str(password_path))}"])
    if connect_ip:
        lines.append("connect_ip = true")
    if skip_tcp:
        lines.append("skip_tcp = true")
    if skip_udp:
        lines.append("skip_udp = true")
    if ca_cert is not None and auth_mode != "client_cert":
        lines.append(f"ca_cert = {q(ca_cert)}")
    if auth_mode == "dual":
        # Persist the certificate check independently of the one-time bootstrap
        # table so removing bootstrap settings cannot silently drop coverage.
        lines.extend(["[[hosts.probes]]", f"endpoint = {q(cert_endpoint)}",
                      f"transport = {q(transport)}", f"client_config = {q(str(client_path))}"])
        for option, enabled in (("connect_ip", connect_ip), ("skip_tcp", skip_tcp), ("skip_udp", skip_udp)):
            if enabled:
                lines.append(f"{option} = true")
    new_host = ("\n".join(lines) + "\n").encode("utf-8")
    content = ((original.rstrip() + b"\n\n") if original else b"schema_version = 1\n") + new_host
    created_inventory = False
    created_proxy_password = False
    candidate: Path | None = None
    try:
        if proxy_password is not None:
            write_private_file(password_path, proxy_password.encode("utf-8"), "proxy password")
            created_proxy_password = True
        if existing is None:
            write_private_file(path, content, "inventory")
            created_inventory = True
            load_inventory(path)
        else:
            descriptor, temporary = tempfile.mkstemp(prefix=".masque-inventory-", dir=path.parent)
            candidate = Path(temporary)
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(content)
                output.flush()
                os.fsync(output.fileno())
            updated = load_inventory(candidate)
            if len(updated.hosts) != len(existing.hosts) + 1 or updated.hosts[:-1] != existing.hosts:
                raise OpsError("inventory update would change existing hosts")
            ensure_private_file(path, "inventory")
            current_stat = path.lstat()
            if (current_stat.st_dev, current_stat.st_ino) != (
                original_stat.st_dev, original_stat.st_ino
            ) or path.read_bytes() != original:
                raise OpsError("inventory changed during setup; retry")
            os.replace(candidate, path)
    except Exception:
        if created_inventory:
            path.unlink(missing_ok=True)
        if generated_ssh_password is not None:
            generated_ssh_password.unlink(missing_ok=True)
        if created_proxy_password:
            password_path.unlink(missing_ok=True)
        raise
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "added" if existing else "created",
        "host": name,
        "canary_selected": canary,
        "probe_configured": True,
        "password": ("not_used" if auth_mode == "client_cert" else
                     "saved_privately" if proxy_password is not None else "generated_during_bootstrap"),
        "tls": "self_signed_on_bootstrap" if self_signed else "existing_remote_files_required",
        "auth_mode": auth_mode,
        "transport": transport,
        "connect_ip_requested": connect_ip,
    }


TOP_LEVEL_KEYS = {
    "schema_version",
    "repository",
    "state_path",
    "probe_binary",
    "defaults",
    "hosts",
}
CONNECTION_KEYS = {
    "user",
    "port",
    "identity_file",
    "ssh_password_file",
    "known_hosts_file",
    "sudo",
    "connect_timeout_secs",
    "command_timeout_secs",
    "deploy_timeout_secs",
}
HOST_KEYS = CONNECTION_KEYS | {"name", "address", "canary", "probe", "probes", "bootstrap"}
PROBE_KEYS = {
    "endpoint",
    "transport",
    "username",
    "password_file",
    "client_config",
    "server_name",
    "resolve",
    "interface",
    "connect_ip",
    "skip_tcp",
    "skip_udp",
    "tcp_target",
    "udp_target",
    "udp_mode",
    "tcp_mode",
    "ip_target",
    "ip_mode",
    "ip_setup_only",
    "timeout_secs",
    "ca_cert",
}
BOOTSTRAP_KEYS = {
    "auth_mode",
    "transport",
    "verify_dual",
    "listen_port",
    "cert_listen_port",
    "tls_cert_path",
    "tls_key_path",
    "tls_mode",
    "tls_name",
    "tls_ca_file",
    "install_dependencies",
    "basic_username",
    "basic_stealth",
    "basic_password_file",
    "basic_client_endpoint",
    "basic_client_name",
    "basic_client_config",
    "client_name",
    "client_endpoint",
    "client_ipv4",
    "client_ipv6",
    "client_config",
}


def optional_path(
    mapping: dict[str, Any], key: str, inventory_dir: Path
) -> Path | None:
    value = mapping.get(key)
    if value is None:
        return None
    return resolve_local_path(require_string(value, key), inventory_dir)


def merged_value(
    host: dict[str, Any], defaults: dict[str, Any], key: str, fallback: object
) -> object:
    if key in host:
        return host[key]
    return defaults.get(key, fallback)


def parse_probe(raw: object, inventory_dir: Path, host_name: str) -> ProbeConfig:
    table = require_mapping(raw, f"hosts[{host_name}].probe")
    reject_unknown(table, PROBE_KEYS, f"hosts[{host_name}].probe")
    endpoint = require_string(
        table.get("endpoint"), f"hosts[{host_name}].probe.endpoint"
    )
    if any(character.isspace() for character in endpoint):
        raise OpsError(f"hosts[{host_name}].probe.endpoint must not contain whitespace")
    transport = require_string(table.get("transport", "auto"), "probe.transport")
    if transport not in {"auto", "http3", "http2"}:
        raise OpsError("probe.transport must be auto, http3, or http2")
    udp_mode = require_string(table.get("udp_mode", "dns"), "probe.udp_mode")
    if udp_mode not in {"dns", "echo"}:
        raise OpsError("probe.udp_mode must be dns or echo")

    tcp_mode = require_string(table.get("tcp_mode", "tls"), "probe.tcp_mode")
    if tcp_mode not in {"tls", "echo"}:
        raise OpsError("probe.tcp_mode must be tls or echo")
    ip_mode = require_string(table.get("ip_mode", "dns"), "probe.ip_mode")
    if ip_mode not in {"dns", "echo"}:
        raise OpsError("probe.ip_mode must be dns or echo")
    ip_setup_only = require_bool(table.get("ip_setup_only", False), "probe.ip_setup_only")
    if (ip_setup_only or "ip_target" in table or "ip_mode" in table) and not table.get("connect_ip", False):
        raise OpsError("IP probe options require probe.connect_ip = true")

    username_raw = table.get("username")
    username = (
        None if username_raw is None else require_string(username_raw, "probe.username")
    )
    if username is not None and (
        ":" in username or any(character.isspace() for character in username)
    ):
        raise OpsError("probe.username must not contain a colon or whitespace")
    password_file = optional_path(table, "password_file", inventory_dir)
    client_config = optional_path(table, "client_config", inventory_dir)
    if (username is None) != (password_file is None):
        raise OpsError(
            "probe.username and probe.password_file must be configured together"
        )
    if client_config is not None and username is not None:
        raise OpsError("probe.client_config cannot be combined with Basic credentials")
    if client_config is not None and table.get("ca_cert") is not None:
        raise OpsError("probe.client_config cannot be combined with ca_cert")

    def optional_text(key: str) -> str | None:
        value = table.get(key)
        return None if value is None else require_string(value, f"probe.{key}")

    return ProbeConfig(
        endpoint=endpoint,
        transport=transport,
        username=username,
        password_file=password_file,
        client_config=client_config,
        server_name=optional_text("server_name"),
        resolve=optional_text("resolve"),
        interface=optional_text("interface"),
        connect_ip=require_bool(table.get("connect_ip", False), "probe.connect_ip"),
        skip_tcp=require_bool(table.get("skip_tcp", False), "probe.skip_tcp"),
        skip_udp=require_bool(table.get("skip_udp", False), "probe.skip_udp"),
        tcp_target=optional_text("tcp_target"),
        udp_target=optional_text("udp_target"),
        udp_mode=udp_mode,
        tcp_mode=tcp_mode,
        ip_target=optional_text("ip_target"),
        ip_mode=ip_mode,
        ip_setup_only=ip_setup_only,
        timeout_secs=require_int(
            table.get("timeout_secs", 8), "probe.timeout_secs", 1, 60
        ),
        ca_cert=optional_path(table, "ca_cert", inventory_dir),
    )


def require_endpoint(value: object, label: str) -> str:
    endpoint = require_string(value, label)
    if any(character.isspace() for character in endpoint):
        raise OpsError(f"{label} must not contain whitespace")
    return endpoint


def require_remote_path(value: object, label: str) -> str:
    path = require_string(value, label)
    if not path.startswith("/") or posixpath.normpath(path) != path:
        raise OpsError(f"{label} must be a normalized absolute path")
    return path


def optional_bootstrap_address(
    table: dict[str, Any], key: str, version: int
) -> str | None:
    raw = table.get(key)
    if raw is None:
        return "10.89.0.2" if version == 4 else "fd00:abcd::2"
    value = require_string(raw, f"bootstrap.{key}")
    if value.lower() in {"none", "-"}:
        return None
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as error:
        raise OpsError(
            f"bootstrap.{key} must be an IPv{version} address or 'none'"
        ) from error
    if parsed.version != version:
        raise OpsError(f"bootstrap.{key} must be an IPv{version} address or 'none'")
    return str(parsed)


def parse_bootstrap(
    raw: object, inventory_dir: Path, host_name: str
) -> BootstrapConfig:
    table = require_mapping(raw, f"hosts[{host_name}].bootstrap")
    reject_unknown(table, BOOTSTRAP_KEYS, f"hosts[{host_name}].bootstrap")
    auth_mode = require_string(
        table.get("auth_mode"), f"hosts[{host_name}].bootstrap.auth_mode"
    )
    if auth_mode not in {"basic", "client_cert", "dual"}:
        raise OpsError("bootstrap.auth_mode must be basic, client_cert, or dual")
    uses_basic = auth_mode in {"basic", "dual"}
    uses_client_certs = auth_mode in {"client_cert", "dual"}
    verify_dual = require_bool(table.get("verify_dual", False), "bootstrap.verify_dual")
    if verify_dual and auth_mode != "dual":
        raise OpsError("bootstrap.verify_dual requires dual authentication")
    transport = require_string(table.get("transport", "http3"), "bootstrap.transport")
    if transport not in {"http3", "http2"}:
        raise OpsError("bootstrap.transport must be http3 or http2")
    listen_port = require_int(
        table.get("listen_port", 443), "bootstrap.listen_port", 1, 65535
    )
    cert_listen_port = None
    if auth_mode == "dual":
        cert_listen_port = require_int(
            table.get("cert_listen_port", 4443),
            "bootstrap.cert_listen_port",
            1,
            65535,
        )
        if cert_listen_port == listen_port:
            raise OpsError("bootstrap listener ports must be different")
    elif "cert_listen_port" in table:
        raise OpsError("bootstrap.cert_listen_port is valid only for dual mode")

    basic_username = None
    basic_password_file = None
    basic_client_endpoint = None
    basic_client_name = None
    basic_client_config = None
    if uses_basic:
        basic_username = require_string(
            table.get("basic_username", "masque"), "bootstrap.basic_username"
        )
        if not AUTH_USER_RE.fullmatch(basic_username):
            raise OpsError(
                "bootstrap.basic_username may contain only letters, digits, '.', '_', and '-'"
            )
        basic_password_file = optional_path(table, "basic_password_file", inventory_dir)
        if basic_password_file is None:
            raise OpsError("bootstrap.basic_password_file is required for Basic mode")
        if "basic_client_endpoint" in table:
            basic_client_endpoint = require_endpoint(
                table["basic_client_endpoint"], "bootstrap.basic_client_endpoint"
            )
        basic_client_name_raw = table.get("basic_client_name")
        if basic_client_name_raw is not None:
            basic_client_name = require_string(
                basic_client_name_raw, "bootstrap.basic_client_name"
            )
        basic_client_config = optional_path(table, "basic_client_config", inventory_dir)
        if (basic_client_endpoint is None) != (basic_client_config is None):
            raise OpsError(
                "bootstrap.basic_client_endpoint and basic_client_config must be configured together"
            )
    elif any(key.startswith("basic_") for key in table):
        raise OpsError("bootstrap Basic settings require basic or dual auth_mode")

    client_name = None
    client_endpoint = None
    client_ipv4 = None
    client_ipv6 = None
    client_config = None
    if uses_client_certs:
        client_name = require_string(
            table.get("client_name", "client"), "bootstrap.client_name"
        )
        client_endpoint = require_endpoint(
            table.get("client_endpoint"), "bootstrap.client_endpoint"
        )
        client_ipv4 = optional_bootstrap_address(table, "client_ipv4", 4)
        client_ipv6 = optional_bootstrap_address(table, "client_ipv6", 6)
        if client_ipv4 is None and client_ipv6 is None:
            raise OpsError(
                "bootstrap certificate client needs at least one pinned address"
            )
        client_config = optional_path(table, "client_config", inventory_dir)
        if client_config is None:
            raise OpsError("bootstrap.client_config is required for certificate mode")
    elif any(key.startswith("client_") for key in table):
        raise OpsError(
            "bootstrap certificate-client settings require client_cert or dual auth_mode"
        )

    tls_mode = require_string(table.get("tls_mode", "existing"), "bootstrap.tls_mode")
    if tls_mode not in {"existing", "self_signed"}:
        raise OpsError("bootstrap.tls_mode must be existing or self_signed")
    cert_path = require_remote_path(table.get("tls_cert_path"), "bootstrap.tls_cert_path")
    key_path = require_remote_path(table.get("tls_key_path"), "bootstrap.tls_key_path")
    tls_name = None
    tls_ca_file = None
    if tls_mode == "self_signed":
        tls_name = require_string(table.get("tls_name"), "bootstrap.tls_name")
        try:
            ipaddress.ip_address(tls_name)
        except ValueError:
            if not HOST_RE.fullmatch(tls_name) or ":" in tls_name:
                raise OpsError("bootstrap.tls_name must be a hostname or IP address")
        if not re.fullmatch(r"/etc/masque-bootstrap-[0-9a-f]{24}/fullchain\.pem", cert_path):
            raise OpsError("self-signed TLS files require a dedicated bootstrap directory")
        if key_path != cert_path.removesuffix("fullchain.pem") + "privkey.pem":
            raise OpsError("self-signed TLS key must be in the bootstrap directory")
        tls_ca_file = optional_path(table, "tls_ca_file", inventory_dir)
        if tls_ca_file is None:
            raise OpsError("bootstrap.tls_ca_file is required for self-signed TLS")
    elif "tls_name" in table or "tls_ca_file" in table:
        raise OpsError("bootstrap.tls_name and tls_ca_file require self_signed mode")

    require_bool(table.get("basic_stealth", True), "bootstrap.basic_stealth")
    return BootstrapConfig(
        auth_mode=auth_mode,
        listen_port=listen_port,
        cert_listen_port=cert_listen_port,
        tls_cert_path=cert_path,
        tls_key_path=key_path,
        basic_username=basic_username,
        basic_stealth=True,
        basic_password_file=basic_password_file,
        basic_client_endpoint=basic_client_endpoint,
        basic_client_name=basic_client_name,
        basic_client_config=basic_client_config,
        client_name=client_name,
        client_endpoint=client_endpoint,
        client_ipv4=client_ipv4,
        client_ipv6=client_ipv6,
        client_config=client_config,
        tls_mode=tls_mode,
        tls_name=tls_name,
        tls_ca_file=tls_ca_file,
        install_dependencies=require_bool(
            table.get("install_dependencies", False), "bootstrap.install_dependencies"
        ),
        transport=transport,
        verify_dual=verify_dual,
    )


def load_inventory(path: Path) -> Inventory:
    path = Path(os.path.abspath(path.expanduser()))
    ensure_private_file(path, "inventory")
    try:
        with path.open("rb") as handle:
            raw = tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        raise OpsError(f"invalid inventory TOML: {error}") from error
    except OSError as error:
        raise OpsError(f"could not read inventory: {path}") from error
    reject_unknown(raw, TOP_LEVEL_KEYS, "top-level inventory")
    if (
        type(raw.get("schema_version")) is not int
        or raw["schema_version"] != SCHEMA_VERSION
    ):
        raise OpsError(f"inventory schema_version must be {SCHEMA_VERSION}")
    repository = require_string(raw.get("repository", DEFAULT_REPOSITORY), "repository")
    if not REPOSITORY_RE.fullmatch(repository):
        raise OpsError("repository must be in owner/name form")
    if repository == LEGACY_REPOSITORY:
        repository = DEFAULT_REPOSITORY
    elif repository != DEFAULT_REPOSITORY:
        raise OpsError(
            f"repository must be {DEFAULT_REPOSITORY}; the remote maintenance "
            "entrypoint is pinned to that release source"
        )
    inventory_dir = path.parent
    state_path_value = require_string(
        raw.get("state_path", str(DEFAULT_STATE)), "state_path"
    )
    state_path = resolve_local_path(state_path_value, inventory_dir)
    probe_binary = require_string(
        raw.get("probe_binary", "masque-probe"), "probe_binary"
    )
    defaults = require_mapping(raw.get("defaults", {}), "defaults")
    reject_unknown(defaults, CONNECTION_KEYS, "defaults")

    raw_hosts = raw.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise OpsError("inventory must contain at least one [[hosts]] entry")
    hosts: list[Host] = []
    seen_names: set[str] = set()
    seen_destinations: set[tuple[str, str, int]] = set()
    for index, raw_host in enumerate(raw_hosts):
        table = require_mapping(raw_host, f"hosts[{index}]")
        reject_unknown(table, HOST_KEYS, f"hosts[{index}]")
        name = require_string(table.get("name"), f"hosts[{index}].name")
        if not NAME_RE.fullmatch(name):
            raise OpsError(f"invalid host name: {name}")
        if name in seen_names:
            raise OpsError(f"duplicate host name: {name}")
        seen_names.add(name)
        address = require_string(table.get("address"), f"hosts[{name}].address")
        if not HOST_RE.fullmatch(address):
            try:
                ipaddress.ip_address(address)
            except ValueError as error:
                raise OpsError(f"invalid SSH address for host {name}") from error
        user = require_string(
            merged_value(table, defaults, "user", "root"), f"hosts[{name}].user"
        )
        if not USER_RE.fullmatch(user):
            raise OpsError(f"invalid SSH user for host {name}: {user}")
        port = require_int(
            merged_value(table, defaults, "port", 22), f"hosts[{name}].port", 1, 65535
        )
        destination = (user, address, port)
        if destination in seen_destinations:
            raise OpsError(f"duplicate SSH destination for host {name}")
        seen_destinations.add(destination)

        identity_raw = (
            None if "ssh_password_file" in table and "identity_file" not in table
            else merged_value(table, defaults, "identity_file", None)
        )
        identity_file = (
            None
            if identity_raw is None
            else resolve_local_path(
                require_string(identity_raw, "identity_file"), inventory_dir
            )
        )
        ssh_password_raw = (
            None if "identity_file" in table and "ssh_password_file" not in table
            else merged_value(table, defaults, "ssh_password_file", None)
        )
        ssh_password_file = (
            None if ssh_password_raw is None else resolve_local_path(
                require_string(ssh_password_raw, "ssh_password_file"), inventory_dir
            )
        )
        if identity_file is not None and ssh_password_file is not None:
            raise OpsError("choose either an SSH identity or an SSH password file")
        known_hosts_raw = merged_value(table, defaults, "known_hosts_file", None)
        known_hosts_file = (
            None
            if known_hosts_raw is None
            else resolve_local_path(
                require_string(known_hosts_raw, "known_hosts_file"), inventory_dir
            )
        )
        use_sudo = require_bool(
            merged_value(table, defaults, "sudo", user != "root"), f"hosts[{name}].sudo"
        )
        probe = None
        if "probe" in table:
            probe = parse_probe(table["probe"], inventory_dir, name)
        raw_probes = table.get("probes", [])
        if not isinstance(raw_probes, list) or len(raw_probes) > MAX_REQUIRED_PROBES:
            raise OpsError(f"hosts[{name}].probes must be a list of at most {MAX_REQUIRED_PROBES} probe tables")
        probes = tuple(parse_probe(value, inventory_dir, name) for value in raw_probes)
        if any(profile.transport == "auto" for profile in probes):
            raise OpsError("hosts.probes entries require explicit http2 or http3 transport")
        bootstrap = None
        if "bootstrap" in table:
            bootstrap = parse_bootstrap(table["bootstrap"], inventory_dir, name)
        if bootstrap is not None and probe is not None:
            if (bootstrap.tls_mode == "self_signed" and probe.client_config is None
                    and probe.ca_cert != bootstrap.tls_ca_file):
                raise OpsError("self-signed bootstrap probe must use the generated CA certificate")
            if probe.transport not in {bootstrap.transport, "auto"}:
                raise OpsError("bootstrap probe transport does not match the listener")
            if probe.password_file is not None and (
                not bootstrap.uses_basic
                or probe.username != bootstrap.basic_username
                or probe.password_file != bootstrap.basic_password_file
            ):
                raise OpsError(
                    f"hosts[{name}] Basic probe must use the bootstrap username and password file"
                )
            if probe.client_config is not None and (
                not bootstrap.uses_client_certs
                or probe.client_config != bootstrap.client_config
            ):
                raise OpsError(
                    f"hosts[{name}] certificate probe must use the bootstrap client configuration"
                )
        if bootstrap is not None and bootstrap.verify_dual and (
            probe is None or probe.username is None or probe.password_file is None
        ):
            raise OpsError("dual verification requires a configured Basic probe")
        hosts.append(
            Host(
                name=name,
                address=address,
                user=user,
                port=port,
                identity_file=identity_file,
                known_hosts_file=known_hosts_file,
                use_sudo=use_sudo,
                service=REMOTE_SERVICE,
                config_path=REMOTE_CONFIG,
                binary_path=REMOTE_BINARY,
                cert_path=REMOTE_CERT,
                maintenance_path=REMOTE_MAINTENANCE,
                connect_timeout_secs=require_int(
                    merged_value(table, defaults, "connect_timeout_secs", 10),
                    f"hosts[{name}].connect_timeout_secs",
                    1,
                    60,
                ),
                command_timeout_secs=require_int(
                    merged_value(table, defaults, "command_timeout_secs", 60),
                    f"hosts[{name}].command_timeout_secs",
                    5,
                    600,
                ),
                deploy_timeout_secs=require_int(
                    merged_value(table, defaults, "deploy_timeout_secs", 900),
                    f"hosts[{name}].deploy_timeout_secs",
                    60,
                    3600,
                ),
                canary=require_bool(
                    table.get("canary", False), f"hosts[{name}].canary"
                ),
                probe=probe,
                bootstrap=bootstrap,
                ssh_password_file=ssh_password_file,
                probes=probes,
            )
        )
        required_probes(hosts[-1])  # Include legacy and derived checks in the bound.
    return Inventory(path, repository, state_path, probe_binary, tuple(hosts))
