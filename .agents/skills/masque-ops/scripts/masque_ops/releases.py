from __future__ import annotations

import dataclasses
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .common import OpsError, normalize_version, require_string


@dataclasses.dataclass(frozen=True)
class Release:
    tag: str
    prerelease: bool
    published_at: str | None
    assets: frozenset[str]

    def required_assets(self, architecture: str) -> tuple[str, str]:
        mapped = {
            "x86_64": "x86_64",
            "amd64": "x86_64",
            "aarch64": "aarch64",
            "arm64": "aarch64",
        }.get(architecture)
        if mapped is None:
            raise OpsError(f"unsupported remote architecture: {architecture}")
        version = self.tag.removeprefix("v")
        archive = f"masque-v{version}-linux-{mapped}.tar.gz"
        return archive, f"{archive}.sha256"

    def supports(self, architecture: str) -> bool:
        try:
            required = self.required_assets(architecture)
        except OpsError:
            return False
        return all(name in self.assets for name in required)


class ReleaseClient:
    def __init__(self, repository: str) -> None:
        self.repository = repository

    def fetch(self, version: str | None) -> Release:
        if version is None:
            suffix = "latest"
            requested_tag = None
        else:
            requested_tag = normalize_version(version)
            suffix = f"tags/{urllib.parse.quote(requested_tag, safe='')}"
        url = f"https://api.github.com/repos/{self.repository}/releases/{suffix}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "masque-ops/1",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, headers=headers)
        try:
            # The origin is a literal and inventory loading fixes the repository
            # to DEFAULT_REPOSITORY, so urlopen cannot receive another scheme.
            with urllib.request.urlopen(request, timeout=20) as response:  # nosec B310
                payload = json.load(response)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            requested = version or "latest stable release"
            raise OpsError(
                f"could not read {requested} metadata from GitHub"
            ) from error
        if not isinstance(payload, dict):
            raise OpsError("GitHub returned malformed release metadata")
        if payload.get("draft"):
            raise OpsError("refusing to deploy a draft GitHub release")
        tag = normalize_version(
            require_string(payload.get("tag_name"), "release tag_name")
        )
        if requested_tag is not None and tag != requested_tag:
            raise OpsError(
                f"GitHub returned release {tag} when {requested_tag} was requested"
            )
        assets_raw = payload.get("assets", [])
        if not isinstance(assets_raw, list):
            raise OpsError(f"GitHub release {tag} has malformed assets")
        assets = frozenset(
            asset.get("name")
            for asset in assets_raw
            if isinstance(asset, dict) and isinstance(asset.get("name"), str)
        )
        return Release(
            tag=tag,
            prerelease=bool(payload.get("prerelease")),
            published_at=payload.get("published_at"),
            assets=assets,
        )
