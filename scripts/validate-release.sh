#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."

die() {
    echo "release metadata error: $*" >&2
    exit 1
}

release_tag=${1:-}
case "$release_tag" in
    v[0-9]*) ;;
    *) die "expected a tag beginning with 'v' followed by a digit" ;;
esac

release_version=${release_tag#v}
case "$release_version" in
    ""|*[!0-9A-Za-z.+-]*) die "invalid release version: $release_version" ;;
esac

manifest_path=${MASQUE_RELEASE_MANIFEST:-Cargo.toml}
probe_manifest_path=${MASQUE_RELEASE_PROBE_MANIFEST:-tools/masque-probe/Cargo.toml}
ops_version_path=${MASQUE_RELEASE_OPS_VERSION:-.agents/skills/masque-ops/VERSION}
lock_path=${MASQUE_RELEASE_LOCK:-Cargo.lock}
changelog_path=${MASQUE_RELEASE_CHANGELOG:-CHANGELOG.md}

[ -r "$manifest_path" ] || die "cannot read manifest: $manifest_path"
[ -r "$probe_manifest_path" ] || die "cannot read probe manifest: $probe_manifest_path"
[ -r "$ops_version_path" ] || die "cannot read ops version: $ops_version_path"
[ -r "$lock_path" ] || die "cannot read lockfile: $lock_path"
[ -r "$changelog_path" ] || die "cannot read changelog: $changelog_path"

extract_package_version() {
    awk '
        /^\[package\]$/ { in_package=1; next }
        /^\[/ { in_package=0 }
        in_package && /^version[[:space:]]*=/ {
            value=$0
            sub(/^[^=]*=[[:space:]]*"/, "", value)
            sub(/".*$/, "", value)
            print value
            exit
        }
    ' "$1"
}

extract_lock_version() {
    awk -v pkg="$2" '
        /^\[\[package\]\]$/ { target=0; next }
        $0 == ("name = \"" pkg "\"") { target=1; next }
        target && /^version = / {
            value=$3
            gsub(/"/, "", value)
            print value
            exit
        }
    ' "$1"
}

manifest_version=$(extract_package_version "$manifest_path")
[ -n "$manifest_version" ] || die "could not find [package].version in $manifest_path"
[ "$manifest_version" = "$release_version" ] ||
    die "tag $release_tag does not match Cargo version $manifest_version"

probe_version=$(extract_package_version "$probe_manifest_path")
[ -n "$probe_version" ] || die "could not find [package].version in $probe_manifest_path"
[ "$probe_version" = "$release_version" ] ||
    die "tag $release_tag does not match probe Cargo version $probe_version"

ops_version=$(awk 'NF { print $1; exit }' "$ops_version_path")
[ -n "$ops_version" ] || die "could not find version in $ops_version_path"
[ "$ops_version" = "$release_version" ] ||
    die "tag $release_tag does not match masque-ops version $ops_version"

lock_version=$(extract_lock_version "$lock_path" "masque-server")
[ -n "$lock_version" ] || die "could not find masque-server in $lock_path"
[ "$lock_version" = "$release_version" ] ||
    die "tag $release_tag does not match lockfile version $lock_version"

probe_lock_version=$(extract_lock_version "$lock_path" "masque-probe")
[ -n "$probe_lock_version" ] || die "could not find masque-probe in $lock_path"
[ "$probe_lock_version" = "$release_version" ] ||
    die "tag $release_tag does not match probe lockfile version $probe_lock_version"

heading_prefix="## $release_version - "
line_number=0
unreleased_line=0
release_line=0
release_count=0
release_date=
while IFS= read -r line || [ -n "$line" ]; do
    line_number=$((line_number + 1))
    if [ "$line" = "## Unreleased" ] && [ "$unreleased_line" -eq 0 ]; then
        unreleased_line=$line_number
    fi
    case "$line" in
        "$heading_prefix"*)
            release_count=$((release_count + 1))
            release_line=$line_number
            release_date=${line#"$heading_prefix"}
            ;;
    esac
done <"$changelog_path"

[ "$unreleased_line" -gt 0 ] || die "$changelog_path has no Unreleased heading"
[ "$release_count" -eq 1 ] ||
    die "$changelog_path must contain exactly one dated heading for $release_version"
printf '%s\n' "$release_date" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' ||
    die "the $release_version changelog heading has an invalid date"
[ "$unreleased_line" -lt "$release_line" ] ||
    die "the $release_version changelog heading must follow Unreleased"

echo "Release metadata valid: $release_tag ($release_date)"
