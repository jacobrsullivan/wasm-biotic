#!/usr/bin/env python3
"""Publish and freshly resolve R5 qualification artifacts via OCI v2 and GitHub Releases.

Implements OCI Distribution Specification v2 blob/manifest upload and clean-directory
HTTPS resolution (`ghcr.io`) paired with GitHub Releases asset upload and HTTPS pull
verification (`github.com`), emitting `wasm-biotic.r5-external-registry-resolution.v1`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request


RESOLUTION_SCHEMA = "wasm-biotic.r5-external-registry-resolution.v1"
PUBLICATION_SCHEMA = "wasm-biotic.r5-external-registry-publication.v1"
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.wasm-biotic.r5-config.v1+json"
OCI_LAYER_MEDIA_TYPE = "application/vnd.wasm-biotic.r5-artifact.v1+octet-stream"
REQUIRED_ARTIFACTS = (
    "precommit",
    "signed-graph-package",
    "live-provider-exchange",
    "tlsn-presentation",
    "tls-provenance-witness",
)


class RegistryError(RuntimeError):
    """Fail-closed R5 external registry publication or resolution error."""


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_hex_digest(field: str, value: str) -> None:
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise RegistryError(f"{field} must be 64 lower-case SHA-256 hex characters")


def fetch_gh_token(gh_user: str | None) -> str:
    cmd = ["gh", "auth", "token"]
    if gh_user:
        cmd.extend(["--user", gh_user])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    token = proc.stdout.strip()
    if proc.returncode != 0 or not token:
        raise RegistryError("could not obtain GitHub token from gh CLI without leaking secrets")
    return token


def http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 60,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = {"User-Agent": "wasm-biotic-r5-registry/1.0"}
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
            return response.status, resp_headers, response.read()
    except urllib.error.HTTPError as err:
        try:
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            err_body = err.read() if err.fp else b""
            return err.code, resp_headers, err_body
        finally:
            err.close()
    except urllib.error.URLError as err:
        raise RegistryError(f"HTTP {method} {url} failed: {err}") from err


def obtain_oci_bearer_token(
    base_url: str,
    repository: str,
    scope_actions: str,
    username: str | None = None,
    password: str | None = None,
    token_url_override: str | None = None,
) -> str:
    parsed = urllib.parse.urlparse(base_url)
    service = parsed.netloc
    token_endpoint = token_url_override or f"{base_url.rstrip('/')}/token"
    query = urllib.parse.urlencode(
        {"service": service, "scope": f"repository:{repository}:{scope_actions}"}
    )
    headers: dict[str, str] = {}
    if username and password:
        raw = f"{username}:{password}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    status, _, payload = http_request(f"{token_endpoint}?{query}", headers=headers)
    if status != 200:
        raise RegistryError(f"OCI token exchange failed with HTTP {status}")
    doc = json.loads(payload.decode("utf-8"))
    token = doc.get("token") or doc.get("access_token")
    if not isinstance(token, str) or not token:
        raise RegistryError("OCI token response omitted token")
    return token


def oci_upload_blob(
    base_url: str,
    repository: str,
    bearer_token: str,
    content: bytes,
) -> str:
    digest = f"sha256:{sha256_hex(content)}"
    auth = {"Authorization": f"Bearer {bearer_token}"}
    head_url = f"{base_url.rstrip('/')}/v2/{repository}/blobs/{digest}"
    status, _, _ = http_request(head_url, method="HEAD", headers=auth)
    if status == 200:
        return digest

    start_url = f"{base_url.rstrip('/')}/v2/{repository}/blobs/uploads/"
    status, headers, _ = http_request(start_url, method="POST", headers=auth, body=b"")
    if status not in (202, 201):
        raise RegistryError(f"OCI blob upload initiation failed with HTTP {status}")
    location = headers.get("location")
    if not location:
        raise RegistryError("OCI blob upload initiation omitted Location header")
    if location.startswith("/"):
        location = f"{base_url.rstrip('/')}{location}"
    sep = "&" if "?" in location else "?"
    put_url = f"{location}{sep}digest={urllib.parse.quote(digest, safe=':')}"
    put_headers = {
        "Authorization": f"Bearer {bearer_token}",
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(content)),
    }
    status, _, resp_body = http_request(put_url, method="PUT", headers=put_headers, body=content)
    if status not in (201, 202):
        detail = resp_body.decode("utf-8", errors="replace")[:240]
        raise RegistryError(f"OCI blob PUT failed with HTTP {status}: {detail}")
    return digest


def parse_artifact_specs(specs: list[str]) -> list[tuple[str, str, Path]]:
    seen_names: set[str] = set()
    seen_filenames: set[str] = set()
    parsed: list[tuple[str, str, Path]] = []
    for spec in specs:
        if "=" not in spec:
            raise RegistryError(f"artifact specification {spec!r} must use NAME=PATH")
        name, raw_path = spec.split("=", 1)
        name = name.strip()
        path = Path(raw_path).resolve()
        if not name or not path.is_file():
            raise RegistryError(f"artifact {name!r} at {path} does not exist or is not a file")
        if name in seen_names:
            raise RegistryError(f"duplicate artifact logical name {name!r}")
        if path.name in seen_filenames:
            raise RegistryError(f"duplicate artifact asset filename {path.name!r}")
        seen_names.add(name)
        seen_filenames.add(path.name)
        parsed.append((name, path.name, path))
    missing = [req for req in REQUIRED_ARTIFACTS if req not in seen_names]
    if missing:
        raise RegistryError(f"missing required R5 artifacts: {', '.join(missing)}")
    parsed.sort(key=lambda item: item[0])
    return parsed


def publish_oci_and_release(
    *,
    oci_base_url: str,
    oci_repository: str,
    oci_tag: str,
    oci_username: str,
    token: str,
    artifacts: list[tuple[str, str, Path]],
    precommit_digest_hex: str,
    graph_manifest_digest: str,
    release_uploader: Callable[[list[Path]], dict[str, str]],
) -> dict[str, Any]:
    validate_hex_digest("precommit_digest_hex", precommit_digest_hex)
    validate_hex_digest("graph_manifest_digest", graph_manifest_digest)

    bearer = obtain_oci_bearer_token(
        oci_base_url,
        oci_repository,
        "pull,push",
        username=oci_username,
        password=token,
    )

    config_bytes = canonical_json_bytes(
        {
            "graph_manifest_digest": graph_manifest_digest,
            "precommit_digest_hex": precommit_digest_hex,
            "schema": "wasm-biotic.r5-oci-config.v1",
        }
    )
    config_digest = oci_upload_blob(oci_base_url, oci_repository, bearer, config_bytes)

    layers: list[dict[str, Any]] = []
    for name, filename, path in artifacts:
        data = path.read_bytes()
        if not data:
            raise RegistryError(f"artifact {name} is empty")
        layer_digest = oci_upload_blob(oci_base_url, oci_repository, bearer, data)
        layers.append(
            {
                "mediaType": OCI_LAYER_MEDIA_TYPE,
                "digest": layer_digest,
                "size": len(data),
                "annotations": {
                    "org.opencontainers.image.title": filename,
                    "io.wasm-biotic.r5.artifact-name": name,
                },
            }
        )

    manifest_obj = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": len(config_bytes),
        },
        "layers": layers,
        "annotations": {
            "io.wasm-biotic.r5.precommit-digest": precommit_digest_hex,
            "io.wasm-biotic.r5.graph-manifest-digest": graph_manifest_digest,
        },
    }
    manifest_bytes = canonical_json_bytes(manifest_obj)
    manifest_digest = f"sha256:{sha256_hex(manifest_bytes)}"
    manifest_url = f"{oci_base_url.rstrip('/')}/v2/{oci_repository}/manifests/{oci_tag}"
    status, headers, resp_body = http_request(
        manifest_url,
        method="PUT",
        headers={
            "Authorization": f"Bearer {bearer}",
            "Content-Type": OCI_MANIFEST_MEDIA_TYPE,
            "Content-Length": str(len(manifest_bytes)),
        },
        body=manifest_bytes,
    )
    if status not in (200, 201):
        detail = resp_body.decode("utf-8", errors="replace")[:240]
        raise RegistryError(f"OCI manifest PUT failed with HTTP {status}: {detail}")
    returned_digest = headers.get("docker-content-digest")
    if returned_digest and returned_digest != manifest_digest:
        raise RegistryError(
            f"OCI registry returned digest {returned_digest}, expected {manifest_digest}"
        )

    asset_urls = release_uploader([path for _, _, path in artifacts])
    return {
        "schema": PUBLICATION_SCHEMA,
        "precommit_digest_hex": precommit_digest_hex,
        "graph_manifest_digest": graph_manifest_digest,
        "oci_manifest_digest": manifest_digest,
        "oci_repository": oci_repository,
        "oci_tag": oci_tag,
        "layers": layers,
        "release_assets": asset_urls,
    }


def github_release_uploader(
    release_repository: str,
    release_tag: str,
    release_title: str,
    paths: list[Path],
) -> dict[str, str]:
    view = subprocess.run(
        ["gh", "release", "view", release_tag, "-R", release_repository],
        capture_output=True,
        text=True,
        check=False,
    )
    if view.returncode != 0:
        notes = (
            "Content-addressed R5 External North-Star qualification artifacts for Wasm-Biotic. "
            "Operational status remains governed exclusively by closure-evaluator."
        )
        create = subprocess.run(
            [
                "gh",
                "release",
                "create",
                release_tag,
                "--prerelease",
                "--title",
                release_title,
                "--notes",
                notes,
                "-R",
                release_repository,
                *[str(p) for p in paths],
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if create.returncode != 0:
            raise RegistryError(f"gh release create failed: {create.stderr.strip()}")
    else:
        upload = subprocess.run(
            [
                "gh",
                "release",
                "upload",
                release_tag,
                "--clobber",
                "-R",
                release_repository,
                *[str(p) for p in paths],
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if upload.returncode != 0:
            raise RegistryError(f"gh release upload failed: {upload.stderr.strip()}")

    meta = subprocess.run(
        ["gh", "api", f"repos/{release_repository}/releases/tags/{release_tag}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if meta.returncode != 0:
        raise RegistryError(f"gh api release lookup failed: {meta.stderr.strip()}")
    doc = json.loads(meta.stdout)
    urls: dict[str, str] = {}
    for asset in doc.get("assets", []):
        name = asset.get("name")
        url = asset.get("browser_download_url")
        if isinstance(name, str) and isinstance(url, str):
            urls[name] = url
    for path in paths:
        if path.name not in urls:
            raise RegistryError(f"uploaded release asset {path.name} missing from release metadata")
    return urls


def resolve_oci_and_release(
    *,
    precommit_digest_hex: str,
    graph_manifest_digest: str,
    oci_base_url: str,
    oci_registry_label: str,
    oci_repository: str,
    oci_reference: str,
    release_api_url: str,
    release_host_label: str,
    release_repository: str,
    release_tag: str,
    work_dir: Path,
    oci_username: str | None = None,
    oci_token: str | None = None,
    release_token: str | None = None,
    require_https_asset_urls: bool = True,
) -> dict[str, Any]:
    validate_hex_digest("precommit_digest_hex", precommit_digest_hex)
    validate_hex_digest("graph_manifest_digest", graph_manifest_digest)

    if work_dir.exists() and any(work_dir.iterdir()):
        raise RegistryError(f"clean-directory pull requires an empty work_dir: {work_dir}")
    oci_dir = work_dir / "oci"
    rel_dir = work_dir / "release"
    oci_dir.mkdir(parents=True, exist_ok=True)
    rel_dir.mkdir(parents=True, exist_ok=True)

    # 1. Obtain OCI pull token (anonymous first; fallback to explicit credentials if needed)
    try:
        bearer = obtain_oci_bearer_token(oci_base_url, oci_repository, "pull")
    except RegistryError:
        if not (oci_username and oci_token):
            raise
        bearer = obtain_oci_bearer_token(
            oci_base_url,
            oci_repository,
            "pull",
            username=oci_username,
            password=oci_token,
        )

    manifest_url = f"{oci_base_url.rstrip('/')}/v2/{oci_repository}/manifests/{oci_reference}"
    status, _, manifest_bytes = http_request(
        manifest_url,
        headers={
            "Authorization": f"Bearer {bearer}",
            "Accept": OCI_MANIFEST_MEDIA_TYPE,
        },
    )
    if status != 200:
        raise RegistryError(f"OCI manifest pull failed with HTTP {status}")
    oci_manifest_digest = f"sha256:{sha256_hex(manifest_bytes)}"
    if oci_reference.startswith("sha256:") and oci_reference != oci_manifest_digest:
        raise RegistryError("OCI manifest bytes did not match requested sha256 reference")
    manifest = json.loads(manifest_bytes.decode("utf-8"))

    # 2. Fetch GitHub Release metadata
    rel_headers = {"Accept": "application/vnd.github+json"}
    if release_token:
        rel_headers["Authorization"] = f"Bearer {release_token}"
    status, _, rel_meta_bytes = http_request(release_api_url, headers=rel_headers)
    if status != 200:
        raise RegistryError(f"Release metadata pull failed with HTTP {status}")
    rel_doc = json.loads(rel_meta_bytes.decode("utf-8"))
    assets_by_filename: dict[str, str] = {}
    for asset in rel_doc.get("assets", []):
        fname = asset.get("name")
        burl = asset.get("browser_download_url")
        if isinstance(fname, str) and isinstance(burl, str):
            assets_by_filename[fname] = burl

    # 3. Pull each OCI layer and corresponding Release asset into clean directories and compare
    resolved_artifacts: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for layer in manifest.get("layers", []):
        annotations = layer.get("annotations") or {}
        logical_name = annotations.get("io.wasm-biotic.r5.artifact-name")
        filename = annotations.get("org.opencontainers.image.title")
        declared_digest = layer.get("digest", "")
        declared_size = layer.get("size", -1)
        if (
            not isinstance(logical_name, str)
            or not isinstance(filename, str)
            or not isinstance(declared_digest, str)
            or not declared_digest.startswith("sha256:")
        ):
            raise RegistryError("OCI layer omitted required R5 annotations or sha256 digest")
        expected_hex = declared_digest[len("sha256:") :]
        validate_hex_digest(f"layer[{logical_name}]", expected_hex)
        if logical_name in seen_names:
            raise RegistryError(f"duplicate logical artifact in OCI manifest: {logical_name}")
        seen_names.add(logical_name)

        blob_url = f"{oci_base_url.rstrip('/')}/v2/{oci_repository}/blobs/{declared_digest}"
        status, _, oci_blob = http_request(
            blob_url, headers={"Authorization": f"Bearer {bearer}"}
        )
        if status != 200:
            raise RegistryError(f"OCI layer pull failed for {logical_name} with HTTP {status}")
        if sha256_hex(oci_blob) != expected_hex or len(oci_blob) != declared_size or len(oci_blob) == 0:
            raise RegistryError(f"OCI layer digest/size mismatch for {logical_name}")
        (oci_dir / filename).write_bytes(oci_blob)

        asset_url = assets_by_filename.get(filename)
        if not asset_url:
            raise RegistryError(f"Release metadata omitted asset {filename} for {logical_name}")
        if require_https_asset_urls and not asset_url.startswith("https://github.com/"):
            raise RegistryError(f"Release asset URL {asset_url!r} is not on https://github.com/")

        dl_headers: dict[str, str] = {}
        if release_token and not asset_url.startswith("https://github.com/"):
            dl_headers["Authorization"] = f"Bearer {release_token}"
        status, _, rel_blob = http_request(asset_url, headers=dl_headers)
        if status != 200:
            raise RegistryError(
                f"Release asset HTTPS download failed for {filename} with HTTP {status}"
            )
        if sha256_hex(rel_blob) != expected_hex or rel_blob != oci_blob:
            raise RegistryError(
                f"Release asset bytes diverged from OCI layer for {logical_name}"
            )
        (rel_dir / filename).write_bytes(rel_blob)

        resolved_artifacts.append(
            {
                "name": logical_name,
                "oci_layer_verified": True,
                "release_asset_url": asset_url,
                "release_https_verified": True,
                "sha256_hex": expected_hex,
                "size_bytes": len(oci_blob),
            }
        )

    resolved_artifacts.sort(key=lambda item: item["name"])
    missing = [req for req in REQUIRED_ARTIFACTS if req not in seen_names]
    if missing:
        raise RegistryError(f"resolved bundle is missing required R5 artifacts: {', '.join(missing)}")

    return {
        "all_digests_verified": True,
        "clean_directory_pull_verified": True,
        "graph_manifest_digest": graph_manifest_digest,
        "oci_manifest_digest": oci_manifest_digest,
        "oci_registry": oci_registry_label,
        "oci_repository": oci_repository,
        "precommit_digest_hex": precommit_digest_hex,
        "release_host": release_host_label,
        "release_repository": release_repository,
        "release_tag": release_tag,
        "resolved_artifacts": resolved_artifacts,
        "schema": RESOLUTION_SCHEMA,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    pub = sub.add_parser("publish", help="Push R5 artifacts to OCI v2 and GitHub Releases")
    pub.add_argument("--precommit-digest-hex", required=True)
    pub.add_argument("--graph-manifest-digest", required=True)
    pub.add_argument("--oci-registry", default="ghcr.io")
    pub.add_argument("--oci-repository", required=True)
    pub.add_argument("--oci-tag", default="r5-qualification")
    pub.add_argument("--oci-username", required=True)
    pub.add_argument("--release-repository", required=True)
    pub.add_argument("--release-tag", default="r5-qualification")
    pub.add_argument(
        "--release-title",
        default="R5 External North-Star Qualification Bundle",
    )
    pub.add_argument("--gh-user", default=None)
    pub.add_argument("--artifact", action="append", default=[], required=True)
    pub.add_argument("--out-publication", required=True, type=Path)

    res = sub.add_parser("resolve", help="Pull and verify R5 artifacts into an empty directory")
    res.add_argument("--precommit-digest-hex", required=True)
    res.add_argument("--graph-manifest-digest", required=True)
    res.add_argument("--oci-registry", default="ghcr.io")
    res.add_argument("--oci-repository", required=True)
    res.add_argument("--oci-reference", default="r5-qualification")
    res.add_argument("--oci-username", default=None)
    res.add_argument("--release-repository", required=True)
    res.add_argument("--release-tag", default="r5-qualification")
    res.add_argument("--gh-user", default=None)
    res.add_argument("--work-dir", required=True, type=Path)
    res.add_argument("--out", required=True, type=Path)
    return parser


def main() -> int:
    try:
        args = build_parser().parse_args()
        if args.command == "publish":
            token = fetch_gh_token(args.gh_user)
            artifacts = parse_artifact_specs(args.artifact)
            oci_base = f"https://{args.oci_registry}"
            receipt = publish_oci_and_release(
                oci_base_url=oci_base,
                oci_repository=args.oci_repository,
                oci_tag=args.oci_tag,
                oci_username=args.oci_username,
                token=token,
                artifacts=artifacts,
                precommit_digest_hex=args.precommit_digest_hex,
                graph_manifest_digest=args.graph_manifest_digest,
                release_uploader=lambda paths: github_release_uploader(
                    args.release_repository,
                    args.release_tag,
                    args.release_title,
                    paths,
                ),
            )
            args.out_publication.parent.mkdir(parents=True, exist_ok=True)
            args.out_publication.write_bytes(canonical_json_bytes(receipt))
            print(f"oci_manifest_digest={receipt['oci_manifest_digest']}")
            print(f"publication_receipt={args.out_publication}")
            return 0

        token = fetch_gh_token(args.gh_user) if args.gh_user else None
        oci_base = f"https://{args.oci_registry}"
        rel_api = (
            f"https://api.github.com/repos/{args.release_repository}/releases/tags/{args.release_tag}"
        )
        resolution = resolve_oci_and_release(
            precommit_digest_hex=args.precommit_digest_hex,
            graph_manifest_digest=args.graph_manifest_digest,
            oci_base_url=oci_base,
            oci_registry_label=args.oci_registry,
            oci_repository=args.oci_repository,
            oci_reference=args.oci_reference,
            release_api_url=rel_api,
            release_host_label="github.com",
            release_repository=args.release_repository,
            release_tag=args.release_tag,
            work_dir=args.work_dir,
            oci_username=args.oci_username,
            oci_token=token,
            release_token=token,
            require_https_asset_urls=True,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = canonical_json_bytes(resolution)
        args.out.write_bytes(payload)
        print(f"registry_resolution_digest=sha256:{sha256_hex(payload)}")
        print(f"registry_resolution_path={args.out}")
        return 0
    except (RegistryError, OSError, ValueError) as err:
        print(f"r5-external-registry: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
