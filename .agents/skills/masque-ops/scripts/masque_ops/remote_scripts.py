from __future__ import annotations

import dataclasses
import datetime as dt
import re

from .common import OpsError, installed_version

STATUS_SCRIPT = r"""# MASQUE_OPS_STATUS_V1
set -u
binary=$1
config=$2
service=$3
cert=$4
use_sudo=$5

admin() {
    if [ "$use_sudo" = 1 ]; then
        sudo -n -- "$@"
    else
        "$@"
    fi
}

version=$("$binary" --version 2>/dev/null | sed -n '1p')
arch=$(uname -m 2>/dev/null || true)
active=$(systemctl is-active "$service" 2>/dev/null || true)
enabled=$(systemctl is-enabled "$service" 2>/dev/null || true)
config_exists=no
config_check=missing
config_sha256=
if admin test -f "$config" 2>/dev/null; then
    config_exists=yes
    if admin "$binary" --config "$config" check-config >/dev/null 2>&1; then
        config_check=ok
    else
        config_check=failed
    fi
    config_sha256=$(admin sha256sum "$config" 2>/dev/null | awk 'NR == 1 { print $1 }')
fi
cert_not_after=$(admin openssl x509 -in "$cert" -noout -enddate 2>/dev/null |
    sed -n 's/^notAfter=//p')
disk_available_kb=$(df -Pk / 2>/dev/null | awk 'NR == 2 { print $4 }')
disk_used_percent=$(df -Pk / 2>/dev/null | awk 'NR == 2 { print $5 }')

printf '%s\n' \
    'masque_ops_status=1' \
    "version=$version" \
    "arch=$arch" \
    "service_active=$active" \
    "service_enabled=$enabled" \
    "config_exists=$config_exists" \
    "config_check=$config_check" \
    "config_sha256=$config_sha256" \
    "cert_not_after=$cert_not_after" \
    "disk_available_kb=$disk_available_kb" \
    "disk_used_percent=$disk_used_percent"
"""


DIAGNOSE_SCRIPT = r"""# MASQUE_OPS_DIAGNOSE_V1
set -u
binary=$1
config=$2
service=$3
cert=$4
use_sudo=$5
lines=$6

admin() {
    if [ "$use_sudo" = 1 ]; then
        sudo -n -- "$@"
    else
        "$@"
    fi
}

echo '== version =='
"$binary" --version 2>&1 || true
echo '== service =='
systemctl status "$service" --no-pager -l 2>&1 || true
echo '== configuration check =='
admin "$binary" --config "$config" check-config 2>&1 || true
echo '== host prerequisites =='
admin "$binary" --config "$config" doctor 2>&1 || true
echo '== certificate expiry =='
admin openssl x509 -in "$cert" -noout -enddate 2>&1 || true
echo '== root filesystem =='
df -h / 2>&1 || true
echo '== listening sockets =='
ss -H -lntu 2>&1 || true
echo '== recent warning journal =='
admin journalctl -u "$service" -p warning -n "$lines" --no-pager 2>&1 || true
"""


BOOTSTRAP_PREFLIGHT_SCRIPT = r"""# MASQUE_OPS_BOOTSTRAP_PREFLIGHT_V1
set -u
cert=$1
key=$2
binary=$3
config=$4

missing=
for required in curl tar sha256sum awk grep head mktemp install systemctl openssl getent groupadd useradd; do
    if ! command -v "$required" >/dev/null 2>&1; then
        if [ -n "$missing" ]; then
            missing="$missing,$required"
        else
            missing=$required
        fi
    fi
done
package_manager=none
if command -v apt-get >/dev/null 2>&1; then
    package_manager=apt
elif command -v dnf >/dev/null 2>&1; then
    package_manager=dnf
fi

printf '%s\n' \
    'masque_ops_bootstrap_preflight=1' \
    "os=$(uname -s 2>/dev/null || true)" \
    "arch=$(uname -m 2>/dev/null || true)" \
    "binary_exists=$([ -e "$binary" ] && printf yes || printf no)" \
    "config_exists=$([ -e "$config" ] && printf yes || printf no)" \
    "tls_cert_exists=$([ -e "$cert" ] || [ -L "$cert" ] && printf yes || printf no)" \
    "tls_key_exists=$([ -e "$key" ] || [ -L "$key" ] && printf yes || printf no)" \
    "tls_cert_readable=$([ -r "$cert" ] && printf yes || printf no)" \
    "tls_key_readable=$([ -r "$key" ] && printf yes || printf no)" \
    "package_manager=$package_manager" \
    "missing_commands=$missing"
"""

SELF_SIGNED_CERT_SCRIPT = r"""# MASQUE_OPS_SELF_SIGNED_CERT_V1
set -eu
umask 077
directory=${MASQUE_CERT_PATH%/*}
# The local parser restricts this to a unique /etc/masque-bootstrap-* path.
mkdir -m 0700 -- "$directory"
complete=0
cleanup() {
    if [ "$complete" -ne 1 ]; then
        rm -f -- "$MASQUE_CERT_PATH" "$MASQUE_KEY_PATH"
        rmdir -- "$directory" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 365 -subj "/CN=$MASQUE_CERT_COMMON_NAME" \
    -addext "subjectAltName=$MASQUE_CERT_SAN" \
    -keyout "$MASQUE_KEY_PATH" -out "$MASQUE_CERT_PATH" >/dev/null 2>&1
chmod 0600 "$MASQUE_KEY_PATH" "$MASQUE_CERT_PATH"
complete=1
"""

PREPARE_DEPENDENCIES_SCRIPT = r"""# MASQUE_OPS_PREPARE_DEPENDENCIES_V1
set -eu
[ "$(id -u)" -eq 0 ]
[ ! -e /usr/local/bin/masque-server ] && [ ! -e /etc/masque/masque.toml ]
case "$1" in
    apt)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y curl tar coreutils gawk grep openssl libc-bin passwd
        ;;
    dnf)
        dnf install -y curl tar coreutils gawk grep openssl glibc-common shadow-utils
        ;;
    *) exit 2 ;;
esac
"""


@dataclasses.dataclass(frozen=True)
class BootstrapPreflight:
    reachable: bool
    os: str | None = None
    arch: str | None = None
    binary_exists: bool = False
    config_exists: bool = False
    tls_cert_exists: bool = False
    tls_key_exists: bool = False
    tls_cert_readable: bool = False
    tls_key_readable: bool = False
    missing_commands: tuple[str, ...] = ()
    package_manager: str | None = None
    error: str | None = None


def parse_bootstrap_preflight(output: str) -> BootstrapPreflight:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key] = value
    if fields.get("masque_ops_bootstrap_preflight") != "1":
        raise OpsError("remote returned an unsupported bootstrap preflight format")
    missing = tuple(
        item for item in fields.get("missing_commands", "").split(",") if item
    )
    return BootstrapPreflight(
        reachable=True,
        os=fields.get("os") or None,
        arch=fields.get("arch") or None,
        binary_exists=fields.get("binary_exists") == "yes",
        config_exists=fields.get("config_exists") == "yes",
        tls_cert_exists=fields.get("tls_cert_exists") == "yes",
        tls_key_exists=fields.get("tls_key_exists") == "yes",
        tls_cert_readable=fields.get("tls_cert_readable") == "yes",
        tls_key_readable=fields.get("tls_key_readable") == "yes",
        missing_commands=missing,
        package_manager=fields.get("package_manager") or None,
    )


@dataclasses.dataclass(frozen=True)
class HostStatus:
    name: str
    reachable: bool
    version_output: str | None = None
    version: str | None = None
    arch: str | None = None
    service_active: str | None = None
    service_enabled: str | None = None
    config_exists: bool = False
    config_check: str | None = None
    config_sha256: str | None = None
    cert_not_after: str | None = None
    cert_days_remaining: int | None = None
    disk_available_kb: int | None = None
    disk_used_percent: str | None = None
    error: str | None = None

    @property
    def healthy(self) -> bool:
        return (
            self.reachable
            and self.version is not None
            and self.service_active == "active"
            and self.config_exists
            and self.config_check == "ok"
            and self.config_sha256 is not None
            and re.fullmatch(r"[0-9a-fA-F]{64}", self.config_sha256) is not None
        )

    def public_dict(self) -> dict[str, object]:
        return dataclasses.asdict(self)


def parse_cert_days(value: str | None) -> int | None:
    if not value:
        return None
    try:
        expires = dt.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=dt.timezone.utc
        )
    except ValueError:
        return None
    return int((expires - dt.datetime.now(dt.timezone.utc)).total_seconds() // 86400)


def parse_status(name: str, output: str) -> HostStatus:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key] = value
    if fields.get("masque_ops_status") != "1":
        raise OpsError(f"{name} returned an unsupported maintenance status format")

    def optional_int(key: str) -> int | None:
        value = fields.get(key, "")
        try:
            return int(value) if value else None
        except ValueError:
            return None

    version_output = fields.get("version") or None
    cert_not_after = fields.get("cert_not_after") or None
    return HostStatus(
        name=name,
        reachable=True,
        version_output=version_output,
        version=installed_version(version_output),
        arch=fields.get("arch") or None,
        service_active=fields.get("service_active") or None,
        service_enabled=fields.get("service_enabled") or None,
        config_exists=fields.get("config_exists") == "yes",
        config_check=fields.get("config_check") or None,
        config_sha256=fields.get("config_sha256") or None,
        cert_not_after=cert_not_after,
        cert_days_remaining=parse_cert_days(cert_not_after),
        disk_available_kb=optional_int("disk_available_kb"),
        disk_used_percent=fields.get("disk_used_percent") or None,
    )
