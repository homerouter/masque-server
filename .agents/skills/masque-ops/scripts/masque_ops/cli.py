from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import warnings
from collections.abc import Sequence
from pathlib import Path

from .common import (
    DEFAULT_INVENTORY,
    SCHEMA_VERSION,
    OpsError,
    ensure_integrity_file,
    ensure_private_file,
    ensure_private_parent,
    ensure_secret_destination,
    load_ops_version,
    read_private_password,
    write_private_file,
)
from .inventory import initialize_inventory, load_inventory, required_probes
from .operator import FleetOperator, plan_bootstrap, plan_upgrade
from .probe import configure_probe
from .releases import ReleaseClient
from .remote_scripts import HostStatus

def format_statuses(statuses: Sequence[HostStatus]) -> None:
    print(
        f"{'HOST':<18} {'VERSION':<14} {'ACTIVE':<10} {'CONFIG':<9} {'ARCH':<10} {'DISK':<8} CERT"
    )
    for status in statuses:
        if not status.reachable:
            print(
                f"{status.name:<18} {'-':<14} {'-':<10} {'-':<9} {'-':<10} {'-':<8} ERROR"
            )
            continue
        disk = status.disk_used_percent or "-"
        cert = (
            f"{status.cert_days_remaining}d"
            if status.cert_days_remaining is not None
            else "unknown"
        )
        print(
            f"{status.name:<18} {(status.version or 'unknown'):<14} "
            f"{(status.service_active or 'unknown'):<10} "
            f"{(status.config_check or 'unknown'):<9} "
            f"{(status.arch or 'unknown'):<10} {disk:<8} {cert}"
        )


def print_plan(plan: dict[str, object]) -> None:
    print(f"Target release: {plan['target_version']}")
    print(f"Fleet ready:   {'yes' if plan['ready'] else 'no'}")
    print()
    hosts = plan.get("hosts")
    if not isinstance(hosts, list):
        raise OpsError("invalid internal upgrade plan")
    for host in hosts:
        if not isinstance(host, dict):
            raise OpsError("invalid internal host upgrade plan")
        blockers = host["blockers"]
        suffix = "" if not blockers else f" — blocked: {'; '.join(blockers)}"
        marker = "canary" if host["canary"] else "node"
        print(
            f"[{marker}] {host['host']}: {host['current_version'] or 'unknown'} "
            f"-> {host['target_version']} ({host['action']}, "
            f"{host['required_probe_count']} required probes){suffix}"
        )


def emit(payload: object, json_output: bool) -> None:
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="masque-ops",
        description="Inspect and safely operate a masque-server fleet over SSH",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {load_ops_version()}"
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        default=DEFAULT_INVENTORY,
        help=f"private fleet TOML (default: {DEFAULT_INVENTORY})",
    )
    parser.add_argument("--json", action="store_true", help="emit stable JSON output")
    subcommands = parser.add_subparsers(dest="command", required=True)

    subcommands.add_parser(
        "validate", help="validate local inventory and secret file permissions"
    )

    initialize = subcommands.add_parser(
        "init-inventory", help="create a private inventory for an empty Linux host"
    )
    initialize.add_argument("--ssh-host", help="SSH hostname or IP address")
    initialize.add_argument("--endpoint-host", help="proxy hostname; defaults to SSH host")
    initialize.add_argument("--add-host", action="store_true", help="add a node to an existing private inventory")
    initialize.add_argument("--ssh-port", type=int, default=22)
    initialize.add_argument("--listen-port", type=int, default=443)
    initialize.add_argument("--auth-mode", choices=("basic", "client_cert", "dual"), help="authentication required by the peer")
    initialize.add_argument("--transport", choices=("http3", "http2"), help="transport supported by the peer")
    initialize.add_argument("--cert-listen-port", type=int, default=4443, help="second listener port for dual authentication")
    initialize.add_argument("--connect-ip", action="store_true", help="also verify CONNECT-IP packet forwarding")
    initialize.add_argument("--skip-tcp", action="store_true", help="peer does not need CONNECT-TCP")
    initialize.add_argument("--skip-udp", action="store_true", help="peer does not need CONNECT-UDP")
    ssh_auth = initialize.add_mutually_exclusive_group()
    ssh_auth.add_argument("--identity-file", help="existing SSH private key")
    ssh_auth.add_argument("--ssh-password-file", help="existing private SSH password file")
    ssh_auth.add_argument("--ssh-password-prompt", action="store_true", help="enter SSH password privately")
    initialize.add_argument("--proxy-password-prompt", action="store_true", help="enter proxy password privately")
    initialize.add_argument("--known-hosts-file", help="verified SSH known-hosts file")
    initialize.add_argument("--tls-cert-path", default="/etc/masque-bootstrap/fullchain.pem")
    initialize.add_argument("--tls-key-path", default="/etc/masque-bootstrap/privkey.pem")
    initialize.add_argument("--ca-cert", help="local CA certificate for the external probe")
    tls_choice = initialize.add_mutually_exclusive_group()
    tls_choice.add_argument("--self-signed", dest="self_signed", action="store_true", help="generate a self-signed certificate during bootstrap (default)")
    tls_choice.add_argument("--existing-certificate", dest="self_signed", action="store_false", help="use already prepared remote TLS files")
    initialize.set_defaults(self_signed=True)

    status = subcommands.add_parser(
        "status", help="read fleet version and health state"
    )
    status.add_argument("hosts", nargs="*")

    plan = subcommands.add_parser(
        "plan", help="prepare a non-mutating release upgrade plan"
    )
    plan.add_argument("hosts", nargs="*")
    plan.add_argument("--version", help="exact tag; omit for latest stable release")

    configure = subcommands.add_parser(
        "configure-probe", help="test and save an external probe for one host"
    )
    configure.add_argument("host", nargs="?", help="omit for a single host or the fleet canary")
    configure.add_argument("--endpoint", help="proxy hostname and port")
    configure.add_argument("--transport", choices=("http3", "http2", "auto"), default="http3")
    auth = configure.add_mutually_exclusive_group()
    auth.add_argument("--username", help="Basic authentication username")
    auth.add_argument("--client-config", help="existing private certificate enrollment JSON")
    auth.add_argument("--no-auth", action="store_true", help="the listener needs no authentication")
    configure.add_argument("--password-file", help="existing private Basic password file")
    configure.add_argument("--resolve", help="connect to this IP while verifying the endpoint hostname")
    configure.add_argument("--interface", help="bind the HTTP/3 probe to this local interface")
    configure.add_argument("--ca-cert", help="additional trusted CA certificate")
    configure.add_argument("--connect-ip", action="store_true", help="also verify CONNECT-IP packet forwarding")
    configure.add_argument("--tcp-target", help="TCP target allowed by server policy")
    configure.add_argument("--tcp-mode", choices=("tls", "echo"), default="tls")
    configure.add_argument("--ip-target", help="inner IP:port target for CONNECT-IP")
    configure.add_argument("--ip-mode", choices=("dns", "echo"), default="dns")
    configure.add_argument("--ip-setup-only", action="store_true", help="explicitly skip CONNECT-IP forwarding verification")
    configure.add_argument("--udp-target", help="UDP target allowed by server policy")
    configure.add_argument("--udp-mode", choices=("dns", "echo"), default="dns")
    configure.add_argument("--timeout-secs", type=int, default=8, help="timeout per probe step (1-60)")

    export_ca = subcommands.add_parser(
        "export-probe-ca", help="copy the probe's public CA certificate to a private file"
    )
    export_ca.add_argument("host", nargs="?", help="omit for a single host or the fleet canary")
    export_ca.add_argument("--out", required=True, type=Path, help="new local output file")

    deploy = subcommands.add_parser(
        "deploy", help="deploy one exact release to one host"
    )
    deploy.add_argument("host", nargs="?", help="omit when the inventory has one host")
    deploy.add_argument("--version", required=True, help="exact release tag")
    deploy.add_argument(
        "--apply", action="store_true", help="authorize the remote mutation"
    )
    deploy.add_argument(
        "--bootstrap",
        action="store_true",
        help="one-time root install of masque-maintain on a pre-operations release",
    )

    bootstrap = subcommands.add_parser(
        "bootstrap",
        help="preflight or install an exact release on one unconfigured Linux host",
    )
    bootstrap.add_argument("host", nargs="?", help="omit when only one bootstrap host exists")
    bootstrap.add_argument("--version", help="exact tag; omit for a latest-stable preflight")
    bootstrap.add_argument(
        "--apply", action="store_true", help="authorize the fresh installation"
    )

    rollout = subcommands.add_parser(
        "rollout",
        help="upgrade one host or deploy a canary before the rest of a fleet",
    )
    rollout.add_argument("hosts", nargs="*")
    rollout.add_argument("--version", required=True, help="exact release tag")
    rollout.add_argument(
        "--canary", help="override the inventory canary for this rollout"
    )
    rollout.add_argument(
        "--apply", action="store_true", help="authorize remote mutations"
    )
    rollout.add_argument(
        "--allow-no-probe",
        action="store_true",
        help="allow canary verification without an external masque-probe",
    )

    rollback = subcommands.add_parser(
        "rollback", help="restore the prior successful version recorded for one host"
    )
    rollback.add_argument("host", nargs="?", help="omit when the inventory has one host")
    rollback.add_argument(
        "--apply", action="store_true", help="authorize the remote mutation"
    )

    diagnose = subcommands.add_parser(
        "diagnose",
        help="collect bounded read-only diagnostics without reading raw configuration",
    )
    diagnose.add_argument("hosts", nargs="*")
    diagnose.add_argument("--journal-lines", type=int, default=100)
    return parser


def require_apply(enabled: bool) -> None:
    if not enabled:
        raise OpsError(
            "mutation not authorized; inspect the plan, then repeat with --apply"
        )


def main(argv: Sequence[str] | None = None) -> int:
    import masque_ops.common as _common

    _api = _common._FACADE_MODULE or sys.modules.get("masque_ops")
    _initialize_inventory = getattr(_api, "initialize_inventory", initialize_inventory)
    _load_inventory = getattr(_api, "load_inventory", load_inventory)
    _FleetOperator = getattr(_api, "FleetOperator", FleetOperator)
    _ReleaseClient = getattr(_api, "ReleaseClient", ReleaseClient)
    _configure_probe = getattr(_api, "configure_probe", configure_probe)
    _plan_upgrade = getattr(_api, "plan_upgrade", plan_upgrade)
    _plan_bootstrap = getattr(_api, "plan_bootstrap", plan_bootstrap)
    arguments = build_parser().parse_args(argv)
    if arguments.command == "init-inventory":
        ssh_host = arguments.ssh_host
        if not ssh_host:
            if not sys.stdin.isatty():
                raise OpsError("provide --ssh-host or run in a terminal")
            print("SSH hostname or IP: ", end="", file=sys.stderr, flush=True)
            ssh_host = input().strip()
        auth_mode = arguments.auth_mode
        transport = arguments.transport
        connect_ip = arguments.connect_ip
        skip_tcp = arguments.skip_tcp
        skip_udp = arguments.skip_udp
        if not auth_mode:
            if not sys.stdin.isatty():
                raise OpsError("specify --auth-mode after confirming the peer's authentication capabilities")
            print("Peer authentication: [1] Basic, [2] client certificate, [3] both: ", end="", file=sys.stderr, flush=True)
            auth_mode = {"1": "basic", "2": "client_cert", "3": "dual"}.get(input().strip())
            if not auth_mode:
                raise OpsError("select an authentication method supported by the peer")
        if not transport:
            if not sys.stdin.isatty():
                raise OpsError("specify --transport after confirming the peer's protocol support")
            print("Peer transport: [1] HTTP/3, [2] HTTP/2: ", end="", file=sys.stderr, flush=True)
            transport = {"1": "http3", "2": "http2"}.get(input().strip())
            if not transport:
                raise OpsError("select a transport supported by the peer")
        if sys.stdin.isatty() and not skip_tcp:
            print("Test CONNECT-TCP? [Y/n]: ", end="", file=sys.stderr, flush=True)
            response = input().strip().lower()
            if response not in ("", "n", "no", "y", "yes"):
                raise OpsError("answer yes or no")
            skip_tcp = response in ("n", "no")
        if sys.stdin.isatty() and not skip_udp:
            print("Test CONNECT-UDP? [Y/n]: ", end="", file=sys.stderr, flush=True)
            response = input().strip().lower()
            if response not in ("", "n", "no", "y", "yes"):
                raise OpsError("answer yes or no")
            skip_udp = response in ("n", "no")
        if not connect_ip and sys.stdin.isatty():
            print("Test CONNECT-IP negotiation? [y/N]: ", end="", file=sys.stderr, flush=True)
            response = input().strip().lower()
            if response not in ("", "n", "no", "y", "yes"):
                raise OpsError("answer yes or no")
            connect_ip = response in ("y", "yes")
        password_prompt = arguments.ssh_password_prompt
        if not arguments.identity_file and not arguments.ssh_password_file and not password_prompt and sys.stdin.isatty():
            print("SSH authentication: [1] key/agent (default), [2] password: ", end="", file=sys.stderr, flush=True)
            method = input().strip()
            if method == "2":
                password_prompt = True
            elif method not in ("", "1"):
                raise OpsError("unknown SSH authentication choice")
        ssh_password = None
        if password_prompt:
            if not sys.stdin.isatty():
                raise OpsError("SSH password must be entered in a terminal")
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    ssh_password = getpass.getpass("SSH password (hidden): ")
            except (getpass.GetPassWarning, EOFError) as error:
                raise OpsError("cannot read an SSH password securely from the terminal") from error
        proxy_password = None
        if arguments.proxy_password_prompt and auth_mode == "client_cert":
            raise OpsError("a proxy password is not used with certificate-only authentication")
        if arguments.proxy_password_prompt or (auth_mode != "client_cert" and sys.stdin.isatty()):
            if not sys.stdin.isatty():
                raise OpsError("proxy password must be entered in a terminal")
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    proxy_password = getpass.getpass(
                        "Proxy password (hidden; leave blank to generate): "
                    ) or None
            except (getpass.GetPassWarning, EOFError) as error:
                raise OpsError("cannot read a proxy password securely from the terminal") from error
        result = _initialize_inventory(
            arguments.inventory,
            ssh_host=ssh_host,
            endpoint_host=arguments.endpoint_host or ssh_host,
            ssh_port=arguments.ssh_port,
            listen_port=arguments.listen_port,
            identity_file=arguments.identity_file,
            ssh_password_file=arguments.ssh_password_file,
            ssh_password=ssh_password,
            known_hosts_file=arguments.known_hosts_file,
            tls_cert_path=arguments.tls_cert_path,
            tls_key_path=arguments.tls_key_path,
            ca_cert=arguments.ca_cert,
            self_signed=arguments.self_signed,
            proxy_password=proxy_password,
            add_host=arguments.add_host,
            auth_mode=auth_mode,
            transport=transport,
            connect_ip=connect_ip,
            cert_listen_port=arguments.cert_listen_port,
            skip_tcp=skip_tcp,
            skip_udp=skip_udp,
        )
        if not arguments.json:
            print("Private inventory updated. Verify the SSH host key, then run bootstrap preflight.")
        emit(result, arguments.json)
        return 0
    inventory = _load_inventory(arguments.inventory)
    operator = _FleetOperator(inventory)
    releases = _ReleaseClient(inventory.repository)

    if arguments.command == "export-probe-ca":
        if arguments.host:
            host = inventory.select([arguments.host], require_names=True)[0]
        else:
            host = inventory.default_host(canary_for_fleet=True)
        ca_path = host.probe.ca_cert if host.probe else None
        if ca_path is None and host.bootstrap is not None:
            ca_path = host.bootstrap.tls_ca_file
        if ca_path is None:
            raise OpsError("the selected probe has no custom CA certificate")
        ensure_integrity_file(ca_path, "probe CA certificate")
        contents = ca_path.read_bytes()
        if (len(contents) > 1024 * 1024 or b"-----BEGIN CERTIFICATE-----" not in contents
                or b"-----END CERTIFICATE-----" not in contents):
            raise OpsError("probe CA certificate is not a bounded PEM certificate")
        if b"PRIVATE KEY-----" in contents:
            raise OpsError("probe CA certificate must not contain private key material")
        destination = Path(os.path.abspath(arguments.out.expanduser()))
        write_private_file(destination, contents, "exported CA certificate")
        if not arguments.json:
            print("Public CA certificate exported; no private key was copied.")
        emit({"schema_version": SCHEMA_VERSION, "status": "exported"}, arguments.json)
        return 0

    if arguments.command == "configure-probe":
        if arguments.host:
            host = inventory.select([arguments.host], require_names=True)[0]
        else:
            host = inventory.default_host(canary_for_fleet=True)
        if required_probes(host):
            raise OpsError("a probe is already configured for the selected host")
        interactive = sys.stdin.isatty()

        def prompt(message: str) -> str:
            if not interactive:
                raise OpsError("missing setup options; run in a terminal or pass explicit options")
            print(message, end="", file=sys.stderr, flush=True)
            return input().strip()

        endpoint = arguments.endpoint or prompt("Proxy hostname and port: ")
        username = arguments.username
        client_config = arguments.client_config
        no_auth = arguments.no_auth
        if not username and not client_config and not no_auth:
            method = prompt("Authentication: [1] Basic (default), [2] client certificate, [3] none: ")
            if method in ("", "1"):
                username = prompt("Basic username: ")
            elif method == "2":
                client_config = prompt("Client enrollment JSON path: ")
            elif method == "3":
                no_auth = True
            else:
                raise OpsError("unknown authentication choice")
        if arguments.password_file and not username:
            raise OpsError("--password-file requires --username")
        values: dict[str, object] = {"endpoint": endpoint, "transport": arguments.transport}
        password: str | None = None
        if username:
            values["username"] = username
            if arguments.password_file:
                values["password_file"] = arguments.password_file
            else:
                if not interactive:
                    raise OpsError("Basic authentication requires --password-file outside a terminal")
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("error", getpass.GetPassWarning)
                        password = getpass.getpass("Basic password (hidden): ")
                except (getpass.GetPassWarning, EOFError) as error:
                    raise OpsError("cannot read a password securely from the terminal") from error
        elif client_config:
            values["client_config"] = client_config
        elif not no_auth:
            raise OpsError("choose an authentication method")
        for name in ("resolve", "interface", "ca_cert", "tcp_target", "udp_target", "ip_target"):
            value = getattr(arguments, name)
            if value:
                values[name] = value
        if arguments.connect_ip:
            values["connect_ip"] = True
        if arguments.udp_mode != "dns":
            values["udp_mode"] = arguments.udp_mode
        if arguments.tcp_mode != "tls":
            values["tcp_mode"] = arguments.tcp_mode
        if arguments.ip_mode != "dns":
            values["ip_mode"] = arguments.ip_mode
        if arguments.ip_setup_only:
            values["ip_setup_only"] = True
        if arguments.timeout_secs != 8:
            values["timeout_secs"] = arguments.timeout_secs
        result = _configure_probe(inventory, host, values, password, operator.probes)
        if not arguments.json:
            print("Probe tested and saved; no server changes were made.")
        emit(result, arguments.json)
        return 0

    if arguments.command == "validate":
        for host in inventory.hosts:
            if host.identity_file is not None:
                ensure_private_file(host.identity_file, f"SSH identity for {host.name}")
            if host.ssh_password_file is not None:
                ensure_private_parent(host.ssh_password_file, "SSH password")
                read_private_password(host.ssh_password_file, "SSH password")
            if host.known_hosts_file is not None:
                ensure_integrity_file(
                    host.known_hosts_file, f"known_hosts file for {host.name}"
                )
            if host.bootstrap is not None:
                for path, label in (
                    (
                        host.bootstrap.basic_password_file,
                        "bootstrap Basic password file",
                    ),
                    (
                        host.bootstrap.basic_client_config,
                        "bootstrap Basic client configuration",
                    ),
                    (
                        host.bootstrap.client_config,
                        "bootstrap certificate client configuration",
                    ),
                    (host.bootstrap.tls_ca_file, "bootstrap CA certificate"),
                ):
                    if path is not None:
                        ensure_secret_destination(path, label, allow_existing=True)
                if (
                    host.bootstrap.basic_password_file is not None
                    and host.bootstrap.basic_password_file.exists()
                ):
                    read_private_password(
                        host.bootstrap.basic_password_file,
                        "bootstrap Basic password file",
                    )
            operator.preflight_probes(
                host,
                allow_missing=operator._bootstrap_missing_probe_credentials(host),
            )
        payload = {
            "schema_version": SCHEMA_VERSION,
            "repository": inventory.repository,
            "hosts": [host.name for host in inventory.hosts],
            "canaries": [host.name for host in inventory.hosts if host.canary],
            "valid": True,
        }
        if not arguments.json:
            print(
                f"Inventory valid: {len(inventory.hosts)} host(s), "
                f"{len(payload['canaries'])} canary designation(s)"
            )
        emit(payload, arguments.json)
        return 0

    if arguments.command == "status":
        hosts = inventory.select(arguments.hosts)
        statuses = operator.statuses(hosts)
        if not arguments.json:
            format_statuses(statuses)
        emit(
            {
                "schema_version": SCHEMA_VERSION,
                "hosts": [item.public_dict() for item in statuses],
            },
            arguments.json,
        )
        return 0 if all(status.reachable for status in statuses) else 1

    if arguments.command == "plan":
        hosts = inventory.select(arguments.hosts)
        release = releases.fetch(arguments.version)
        plan = _plan_upgrade(operator, hosts, release, releases)
        if not arguments.json:
            print_plan(plan)
        emit(plan, arguments.json)
        return 0 if plan["ready"] else 1

    if arguments.command == "deploy":
        require_apply(arguments.apply)
        host = (
            inventory.select([arguments.host], require_names=True)[0]
            if arguments.host else inventory.default_host()
        )
        release = releases.fetch(arguments.version)
        result = operator.deploy_one(
            host, release, releases, bootstrap=arguments.bootstrap
        )
        if not arguments.json:
            print(f"{host.name}: {result['status']} at {result['version']}")
        emit(result, arguments.json)
        return 0

    if arguments.command == "bootstrap":
        if arguments.host:
            host = inventory.select([arguments.host], require_names=True)[0]
        else:
            candidates = [item for item in inventory.hosts if item.bootstrap is not None]
            if len(candidates) != 1:
                raise OpsError("select a host or configure exactly one bootstrap host")
            host = candidates[0]
        if arguments.apply and not arguments.version:
            raise OpsError("bootstrap --apply requires the exact version from preflight")
        release = releases.fetch(arguments.version)
        plan = _plan_bootstrap(operator, host, release)
        if not arguments.apply:
            if not arguments.json:
                blockers = plan["blockers"]
                suffix = "" if not blockers else f" — blocked: {'; '.join(blockers)}"
                print(
                    f"[fresh] {host.name}: uninstalled -> {release.tag} "
                    f"(fresh_install){suffix}"
                )
                if plan["install_dependencies"]:
                    print("Will install missing base dependencies on the empty host.")
                if plan["certificate_mode"] == "self_signed":
                    print("Will generate a self-signed certificate for the probe and server.")
                if plan["probe_configured"]:
                    print(f"Will verify the installation with {plan['required_probe_count']} required external probes.")
            emit(plan, arguments.json)
            return 0 if plan["ready"] else 1
        if not plan["ready"]:
            raise OpsError("bootstrap preflight failed; the host was not modified")
        result = operator.bootstrap_one(host, release)
        if not arguments.json:
            print(f"{host.name}: installed {result['version']}")
            print(
                f"Credential files saved privately: {result['credential_files_saved']}"
            )
        emit(result, arguments.json)
        return 0

    if arguments.command == "rollout":
        require_apply(arguments.apply)
        hosts = inventory.select(arguments.hosts)
        release = releases.fetch(arguments.version)
        plan = _plan_upgrade(operator, hosts, release, releases)
        if not plan["ready"]:
            if not arguments.json:
                print_plan(plan)
            raise OpsError("rollout preflight failed; no host was modified")
        if arguments.canary:
            selected = [host for host in hosts if host.name == arguments.canary]
            if not selected:
                raise OpsError(
                    "the requested canary is not in the selected rollout hosts"
                )
            canary = selected[0]
        elif len(hosts) == 1:
            canary = hosts[0]
        else:
            selected = [host for host in hosts if host.canary]
            if len(selected) != 1:
                raise OpsError("rollout requires exactly one selected canary")
            canary = selected[0]
        if not required_probes(canary) and not arguments.allow_no_probe:
            raise OpsError(
                "the selected host has no external probe; configure one or explicitly use --allow-no-probe"
            )
        ordered = [canary, *(host for host in hosts if host.name != canary.name)]
        results = []
        for host in ordered:
            result = operator.deploy_one(host, release, releases)
            results.append(result)
            if not arguments.json:
                print(f"{host.name}: {result['status']} at {result['version']}")
        payload = {
            "target_version": release.tag,
            "status": "completed",
            "hosts": results,
        }
        emit(payload, arguments.json)
        return 0

    if arguments.command == "rollback":
        require_apply(arguments.apply)
        host = (
            inventory.select([arguments.host], require_names=True)[0]
            if arguments.host else inventory.default_host()
        )
        result = operator.rollback_one(host, releases)
        if not arguments.json:
            print(f"{host.name}: rolled back to {result['version']}")
        emit(result, arguments.json)
        return 0

    if arguments.command == "diagnose":
        if not 1 <= arguments.journal_lines <= 500:
            raise OpsError("--journal-lines must be between 1 and 500")
        hosts = inventory.select(arguments.hosts)
        results = []
        if not arguments.json:
            print(
                "Warning: diagnostic journals may contain destination metadata; "
                "review before sharing."
            )
        for host in hosts:
            output = operator.diagnose(host, arguments.journal_lines)
            results.append({"host": host.name, "output": output})
            if not arguments.json:
                print(f"\n===== {host.name} =====\n{output.rstrip()}")
        emit({"schema_version": SCHEMA_VERSION, "hosts": results}, arguments.json)
        return 0

    raise AssertionError(f"unhandled command: {arguments.command}")
