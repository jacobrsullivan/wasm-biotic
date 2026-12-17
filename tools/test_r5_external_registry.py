#!/usr/bin/env python3
"""Unit tests for tools/r5-external-registry.py OCI v2 + Release publication and resolution."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.parse


def load_module():
    path = Path(__file__).resolve().parent / "r5-external-registry.py"
    spec = importlib.util.spec_from_file_location("r5_external_registry", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reg = load_module()


class MockRegistryState:
    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.manifests: dict[str, bytes] = {}
        self.release_assets: dict[str, bytes] = {}
        self.corrupt_release_asset: str | None = None


class MockOciAndReleaseHandler(BaseHTTPRequestHandler):
    state: MockRegistryState

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/token":
            body = json.dumps({"token": "mock-oci-bearer"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if "/manifests/" in parsed.path:
            ref = parsed.path.rsplit("/manifests/", 1)[1]
            data = self.state.manifests.get(ref)
            if data is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", reg.OCI_MANIFEST_MEDIA_TYPE)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if "/blobs/" in parsed.path:
            digest = parsed.path.rsplit("/blobs/", 1)[1]
            data = self.state.blobs.get(digest)
            if data is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/api/release":
            host = f"http://127.0.0.1:{self.server.server_port}"
            assets = [
                {"name": fname, "browser_download_url": f"{host}/download/{fname}"}
                for fname in sorted(self.state.release_assets)
            ]
            body = json.dumps({"tag_name": "r5-qualification", "assets": assets}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path.startswith("/download/"):
            fname = parsed.path[len("/download/") :]
            data = self.state.release_assets.get(fname)
            if data is None:
                self.send_error(404)
                return
            if self.state.corrupt_release_asset == fname:
                data = data + b"tampered"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_error(404)

    def do_HEAD(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if "/blobs/" in parsed.path:
            digest = parsed.path.rsplit("/blobs/", 1)[1]
            if digest in self.state.blobs:
                self.send_response(200)
                self.end_headers()
                return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path.endswith("/blobs/uploads/"):
            self.send_response(202)
            self.send_header("Location", "/upload-session/1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_error(404)

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if parsed.path == "/upload-session/1":
            qs = urllib.parse.parse_qs(parsed.query)
            digest = qs["digest"][0]
            actual = "sha256:" + hashlib.sha256(body).hexdigest()
            if digest != actual:
                self.send_error(400)
                return
            self.state.blobs[digest] = body
            self.send_response(201)
            self.send_header("Docker-Content-Digest", digest)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if "/manifests/" in parsed.path:
            tag = parsed.path.rsplit("/manifests/", 1)[1]
            digest = "sha256:" + hashlib.sha256(body).hexdigest()
            self.state.manifests[tag] = body
            self.state.manifests[digest] = body
            self.send_response(201)
            self.send_header("Docker-Content-Digest", digest)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_error(404)


class R5ExternalRegistryTests(unittest.TestCase):
    def test_publish_and_clean_directory_resolve_verifies_oci_and_release_digests(self) -> None:
        state = MockRegistryState()

        class BoundHandler(MockOciAndReleaseHandler):
            pass

        BoundHandler.state = state
        server = ThreadingHTTPServer(("127.0.0.1", 0), BoundHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                src = root / "src"
                src.mkdir()
                files = {
                    "precommit": ("precommit.json", b'{"schema":"precommit"}'),
                    "signed-graph-package": ("signed-graph-package.tar.gz", b"graph-archive-bytes"),
                    "live-provider-exchange": ("live-provider-exchange.json", b'{"live":true}'),
                    "tlsn-presentation": ("presentation.tlsn", b"tlsn-binary-presentation"),
                    "tls-provenance-witness": ("tls-provenance-witness.json", b'{"tlsn":true}'),
                }
                specs: list[str] = []
                for name, (fname, content) in files.items():
                    fpath = src / fname
                    fpath.write_bytes(content)
                    specs.append(f"{name}={fpath}")

                parsed = reg.parse_artifact_specs(specs)
                precommit_hex = hashlib.sha256(files["precommit"][1]).hexdigest()
                graph_hex = "a" * 64

                def mock_uploader(paths: list[Path]) -> dict[str, str]:
                    urls = {}
                    for path in paths:
                        state.release_assets[path.name] = path.read_bytes()
                        urls[path.name] = f"{base}/download/{path.name}"
                    return urls

                pub = reg.publish_oci_and_release(
                    oci_base_url=base,
                    oci_repository="jacobrsullivan/wasm-biotic",
                    oci_tag="r5-qualification",
                    oci_username="jacobrsullivan",
                    token="ephemeral-test-token",
                    artifacts=parsed,
                    precommit_digest_hex=precommit_hex,
                    graph_manifest_digest=graph_hex,
                    release_uploader=mock_uploader,
                )
                self.assertTrue(pub["oci_manifest_digest"].startswith("sha256:"))

                pull_dir = root / "clean-pull"
                resolved = reg.resolve_oci_and_release(
                    precommit_digest_hex=precommit_hex,
                    graph_manifest_digest=graph_hex,
                    oci_base_url=base,
                    oci_registry_label="ghcr.io",
                    oci_repository="jacobrsullivan/wasm-biotic",
                    oci_reference="r5-qualification",
                    release_api_url=f"{base}/api/release",
                    release_host_label="github.com",
                    release_repository="jacobrsullivan/wasm-biotic",
                    release_tag="r5-qualification",
                    work_dir=pull_dir,
                    require_https_asset_urls=False,
                )
                self.assertEqual(resolved["schema"], reg.RESOLUTION_SCHEMA)
                self.assertTrue(resolved["all_digests_verified"])
                self.assertTrue(resolved["clean_directory_pull_verified"])
                self.assertEqual(len(resolved["resolved_artifacts"]), 5)

                # Non-empty directory must fail closed
                with self.assertRaises(reg.RegistryError):
                    reg.resolve_oci_and_release(
                        precommit_digest_hex=precommit_hex,
                        graph_manifest_digest=graph_hex,
                        oci_base_url=base,
                        oci_registry_label="ghcr.io",
                        oci_repository="jacobrsullivan/wasm-biotic",
                        oci_reference="r5-qualification",
                        release_api_url=f"{base}/api/release",
                        release_host_label="github.com",
                        release_repository="jacobrsullivan/wasm-biotic",
                        release_tag="r5-qualification",
                        work_dir=pull_dir,
                        require_https_asset_urls=False,
                    )

                # Tampered release asset bytes must fail closed
                state.corrupt_release_asset = "presentation.tlsn"
                with self.assertRaises(reg.RegistryError):
                    reg.resolve_oci_and_release(
                        precommit_digest_hex=precommit_hex,
                        graph_manifest_digest=graph_hex,
                        oci_base_url=base,
                        oci_registry_label="ghcr.io",
                        oci_repository="jacobrsullivan/wasm-biotic",
                        oci_reference="r5-qualification",
                        release_api_url=f"{base}/api/release",
                        release_host_label="github.com",
                        release_repository="jacobrsullivan/wasm-biotic",
                        release_tag="r5-qualification",
                        work_dir=root / "clean-pull-2",
                        require_https_asset_urls=False,
                    )
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
