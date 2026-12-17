#!/usr/bin/env python3
"""Build R5 source precommits, External North-Star dossiers, and Wasm negative-control matrices.

All dossier decisions are computed by invoking the compiled `closure-evaluator`
WebAssembly component inside `wasm-biotic-kernel` via
`wasm-biotic-component-graph-package r5-evaluate-dossier`.
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


PRECOMMIT_SCHEMA = "wasm-biotic.r5-source-precommit.v1"
EXTERNAL_DOSSIER_SCHEMA = "wasm-biotic.external-north-star-dossier.v1"
EXTERNAL_DECISION_SCHEMA = "wasm-biotic.external-north-star-decision.v1"
NEGATIVE_CONTROLS_SCHEMA = "wasm-biotic.r5-negative-controls.v1"
FACTORY_WIT_PACKAGE_DIGEST_HEX = (
    "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
)
TLS_WITNESS_DOMAIN = "wasm-biotic.r5-tls-provenance.v1"
CUSTODY_DOMAIN = "wasm-biotic.r5-external-custody.release.v1"
REVIEW_DOMAIN = "wasm-biotic.r5-independent-review.v1"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class DossierToolError(RuntimeError):
    """Fail-closed R5 dossier / negative-control error."""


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


def validate_hex(field: str, value: str, byte_len: int = 32) -> str:
    cleaned = value.strip()
    if cleaned.startswith("sha256:") and byte_len == 32:
        cleaned = cleaned[len("sha256:") :]
    if len(cleaned) != byte_len * 2 or any(c not in "0123456789abcdef" for c in cleaned):
        raise DossierToolError(f"{field} must be {byte_len * 2} lower-case hex characters")
    return cleaned


def blob_pointer(data: bytes) -> dict[str, Any]:
    return {
        "digest": sha256_hex(data),
        "media_type": "application/json",
        "size_bytes": len(data),
    }


def compute_git_tree_digest_hex(repo_root: Path) -> str:
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise DossierToolError(f"git ls-files failed in {repo_root}")
    entries = sorted(
        {
            p.decode("utf-8")
            for p in proc.stdout.split(b"\0")
            if p
            and not p.startswith(b"artifacts/component-complete/r5-qualification/")
            and not p.endswith(b".DS_Store")
        }
    )
    lines: list[bytes] = []
    for rel in entries:
        full = repo_root / rel
        if full.is_file():
            digest = sha256_hex(full.read_bytes())
            lines.append(f"{digest}  {rel}\n".encode("utf-8"))
    return sha256_hex(b"".join(lines))


def build_precommit(
    *,
    repo_root: Path,
    graph_manifest_digest: str,
    native_tcb_digest: str,
    package_certifier_public_key_hex: str,
    http_constraint_digest_hex: str,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    return {
        "graph_manifest_digest": validate_hex("graph_manifest_digest", graph_manifest_digest),
        "http_constraint_digest_hex": validate_hex(
            "http_constraint_digest_hex", http_constraint_digest_hex
        ),
        "native_tcb_digest": validate_hex("native_tcb_digest", native_tcb_digest),
        "package_certifier_public_key_hex": validate_hex(
            "package_certifier_public_key_hex", package_certifier_public_key_hex
        ),
        "precommitted_at_utc": timestamp_utc
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "schema": PRECOMMIT_SCHEMA,
        "source_tree_digest_hex": compute_git_tree_digest_hex(repo_root),
        "wit_package_digest": FACTORY_WIT_PACKAGE_DIGEST_HEX,
    }


def build_external_dossier(
    *,
    graph_manifest_digest: str,
    native_tcb_digest: str,
    package_certifier_public_key_hex: str,
    source_precommit_bytes: bytes,
    live_provider_exchange_bytes: bytes,
    tls_provenance_witness_bytes: bytes,
    external_registry_resolution_bytes: bytes,
    external_custody_attestation_bytes: bytes,
    independent_review_attestation_bytes: bytes,
    unresolved_blockers: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "external_custody_attestation": blob_pointer(external_custody_attestation_bytes),
        "external_registry_resolution": blob_pointer(external_registry_resolution_bytes),
        "graph_manifest_digest": validate_hex("graph_manifest_digest", graph_manifest_digest),
        "independent_review_attestation": blob_pointer(independent_review_attestation_bytes),
        "live_provider_exchange": blob_pointer(live_provider_exchange_bytes),
        "native_tcb_digest": validate_hex("native_tcb_digest", native_tcb_digest),
        "package_certifier_public_key_hex": validate_hex(
            "package_certifier_public_key_hex", package_certifier_public_key_hex
        ),
        "schema": EXTERNAL_DOSSIER_SCHEMA,
        "source_precommit": blob_pointer(source_precommit_bytes),
        "tls_provenance_witness": blob_pointer(tls_provenance_witness_bytes),
        "unresolved_blockers": list(unresolved_blockers or []),
    }


def resolve_openssl() -> str:
    candidate = os.environ.get("WASM_BIOTIC_OPENSSL") or shutil.which("openssl")
    if not candidate:
        raise DossierToolError("OpenSSL 3 is required")
    proc = subprocess.run([candidate, "version"], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.startswith("OpenSSL 3."):
        raise DossierToolError("OpenSSL 3 is required")
    return candidate


def ephemeral_ed25519_keypair(openssl_bin: str, scratch: Path, label: str) -> tuple[Path, str]:
    priv = scratch / f"{label}.pem"
    subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "Ed25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    pub_der = subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    if len(pub_der) != 44 or not pub_der.startswith(ED25519_SPKI_PREFIX):
        raise DossierToolError("unexpected Ed25519 SPKI DER length")
    return priv, pub_der[12:].hex()


def openssl_sign_domain(
    openssl_bin: str,
    priv_pem: Path,
    scratch: Path,
    domain: str,
    statement_digest_hex: str,
) -> str:
    msg_file = scratch / "sign-payload.msg"
    sig_file = scratch / "sign-payload.sig"
    msg_file.write_bytes(f"{domain}\nsha256:{statement_digest_hex}\n".encode("ascii"))
    subprocess.run(
        [
            openssl_bin,
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv_pem),
            "-rawin",
            "-in",
            str(msg_file),
            "-out",
            str(sig_file),
        ],
        check=True,
        capture_output=True,
    )
    return sig_file.read_bytes().hex()


def invoke_wasm_evaluator(
    evaluator_bin: Path,
    package_dir: Path,
    certifier_public_key_hex: str,
    dossier_bytes: bytes,
    blobs: list[bytes],
    scratch: Path,
) -> tuple[bool, dict[str, Any]]:
    case_dir = scratch / "eval"
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True)
    dossier_path = case_dir / "dossier.json"
    out_path = case_dir / "decision.json"
    dossier_path.write_bytes(dossier_bytes)
    cmd = [
        str(evaluator_bin),
        "r5-evaluate-dossier",
        "--package",
        str(package_dir),
        "--certifier-public-key-hex",
        certifier_public_key_hex,
        "--dossier",
        str(dossier_path),
        "--out-decision",
        str(out_path),
    ]
    for idx, blob in enumerate(blobs):
        bpath = case_dir / f"blob-{idx}.json"
        bpath.write_bytes(blob)
        cmd.extend(["--blob", str(bpath)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode == 0 and out_path.is_file():
        return True, json.loads(out_path.read_text(encoding="utf-8"))
    return False, {
        "returncode": proc.returncode,
        "stderr": proc.stderr.strip(),
        "stdout": proc.stdout.strip(),
    }


def flip_first_hex_nibble(hex_str: str) -> str:
    replacement = "1" if hex_str[0] != "1" else "2"
    return replacement + hex_str[1:]


def run_negative_control_matrix(
    *,
    evaluator_fn: Any,
    base_precommit: dict[str, Any],
    base_live_exchange: dict[str, Any],
    base_tls_witness: dict[str, Any],
    base_registry_resolution: dict[str, Any],
) -> dict[str, Any]:
    openssl_bin = resolve_openssl()
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        leaf_pk = base_precommit["package_certifier_public_key_hex"]
        graph_hex = base_precommit["graph_manifest_digest"]
        tcb_hex = base_precommit["native_tcb_digest"]

        notary_priv, notary_pk = ephemeral_ed25519_keypair(openssl_bin, scratch, "notary")
        raw_custodians = [
            ephemeral_ed25519_keypair(openssl_bin, scratch, f"cust-{i}") for i in range(3)
        ]
        raw_custodians.sort(key=lambda item: item[1])
        rev_priv, rev_pk = ephemeral_ed25519_keypair(openssl_bin, scratch, "reviewer")

        def make_coherent_bundle(
            *,
            precommit_mut=None,
            live_mut=None,
            tls_stmt_mut=None,
            tls_sig_mut=None,
            reg_mut=None,
            custody_mut=None,
            review_mut=None,
            dossier_mut=None,
        ) -> tuple[bytes, list[bytes]]:
            pre = copy.deepcopy(base_precommit)
            if precommit_mut:
                precommit_mut(pre)
            pre_bytes = canonical_json_bytes(pre)
            pre_hex = sha256_hex(pre_bytes)

            live = copy.deepcopy(base_live_exchange)
            live["precommit_digest_hex"] = pre_hex
            if live_mut:
                live_mut(live)
            live_bytes = canonical_json_bytes(live)
            live_hex = sha256_hex(live_bytes)

            tls_stmt = copy.deepcopy(base_tls_witness["statement"])
            tls_stmt["precommit_digest_hex"] = pre_hex
            if tls_stmt_mut:
                tls_stmt_mut(tls_stmt)
            tls_stmt_digest = sha256_hex(canonical_json_bytes(tls_stmt))
            tls_sig = openssl_sign_domain(
                openssl_bin, notary_priv, scratch, TLS_WITNESS_DOMAIN, tls_stmt_digest
            )
            tls = {
                "schema": base_tls_witness["schema"],
                "signature_hex": tls_sig,
                "statement": tls_stmt,
                "statement_digest_hex": tls_stmt_digest,
                "witness_signer_public_key_hex": notary_pk,
            }
            if tls_sig_mut:
                tls_sig_mut(tls)
            tls_bytes = canonical_json_bytes(tls)
            tls_hex = sha256_hex(tls_bytes)

            reg = copy.deepcopy(base_registry_resolution)
            reg["precommit_digest_hex"] = pre_hex
            for item in reg["resolved_artifacts"]:
                if item["name"] == "precommit":
                    item["sha256_hex"] = pre_hex
                    item["size_bytes"] = len(pre_bytes)
                elif item["name"] == "live-provider-exchange":
                    item["sha256_hex"] = live_hex
                    item["size_bytes"] = len(live_bytes)
                elif item["name"] == "tls-provenance-witness":
                    item["sha256_hex"] = tls_hex
                    item["size_bytes"] = len(tls_bytes)
                elif item["name"] == "tlsn-presentation":
                    item["sha256_hex"] = tls_stmt["presentation_digest_hex"]
            if reg_mut:
                reg_mut(reg)
            reg_bytes = canonical_json_bytes(reg)
            reg_hex = sha256_hex(reg_bytes)

            c_stmt = {
                "external_registry_resolution_digest_hex": reg_hex,
                "graph_manifest_digest": graph_hex,
                "live_provider_exchange_digest_hex": live_hex,
                "native_tcb_digest": tcb_hex,
                "precommit_digest_hex": pre_hex,
                "threshold": 2,
                "tls_provenance_witness_digest_hex": tls_hex,
                "total_custodians": 3,
            }
            c_stmt_digest = sha256_hex(canonical_json_bytes(c_stmt))
            c_sig0 = openssl_sign_domain(
                openssl_bin, raw_custodians[0][0], scratch, CUSTODY_DOMAIN, c_stmt_digest
            )
            c_sig2 = openssl_sign_domain(
                openssl_bin, raw_custodians[2][0], scratch, CUSTODY_DOMAIN, c_stmt_digest
            )
            custody = {
                "custodian_public_keys_hex": [pk for _, pk in raw_custodians],
                "custody_independence": "external-multi-party",
                "rehearsal_only_not_release_authority": False,
                "schema": "wasm-biotic.r5-external-custody-attestation.v1",
                "signatures": [
                    {
                        "custodian_id": "custodian-1",
                        "public_key_hex": raw_custodians[0][1],
                        "signature_hex": c_sig0,
                    },
                    {
                        "custodian_id": "custodian-3",
                        "public_key_hex": raw_custodians[2][1],
                        "signature_hex": c_sig2,
                    },
                ],
                "statement": c_stmt,
                "statement_digest_hex": c_stmt_digest,
            }
            if custody_mut:
                custody_mut(custody, c_stmt_digest)
            custody_bytes = canonical_json_bytes(custody)

            r_stmt = {
                "external_registry_resolution_digest_hex": reg_hex,
                "graph_manifest_digest": graph_hex,
                "live_provider_exchange_digest_hex": live_hex,
                "native_tcb_digest": tcb_hex,
                "precommit_digest_hex": pre_hex,
                "tls_provenance_witness_digest_hex": tls_hex,
            }
            r_stmt_digest = sha256_hex(canonical_json_bytes(r_stmt))
            r_sig = openssl_sign_domain(
                openssl_bin, rev_priv, scratch, REVIEW_DOMAIN, r_stmt_digest
            )
            review = {
                "rehearsal_only_not_release_authority": False,
                "reviewer_independence": "external-independent-human",
                "reviewer_public_key_hex": rev_pk,
                "schema": "wasm-biotic.r5-independent-review-attestation.v1",
                "signature_hex": r_sig,
                "statement": r_stmt,
                "statement_digest_hex": r_stmt_digest,
                "verdict": "approved",
            }
            if review_mut:
                review_mut(review, r_stmt_digest)
            review_bytes = canonical_json_bytes(review)

            dossier = build_external_dossier(
                graph_manifest_digest=graph_hex,
                native_tcb_digest=tcb_hex,
                package_certifier_public_key_hex=leaf_pk,
                source_precommit_bytes=pre_bytes,
                live_provider_exchange_bytes=live_bytes,
                tls_provenance_witness_bytes=tls_bytes,
                external_registry_resolution_bytes=reg_bytes,
                external_custody_attestation_bytes=custody_bytes,
                independent_review_attestation_bytes=review_bytes,
            )
            blobs = [
                pre_bytes,
                live_bytes,
                tls_bytes,
                reg_bytes,
                custody_bytes,
                review_bytes,
            ]
            if dossier_mut:
                dossier_mut(dossier, blobs)
            return canonical_json_bytes(dossier), blobs

        cases_spec: list[tuple[str, str, Any]] = [
            (
                "isolated-six-key-positive-control",
                "closed",
                lambda: make_coherent_bundle(),
            ),
            (
                "rehearsal-flag-custody-blocked",
                "not-yet:rehearsal-evidence-not-release-authority",
                lambda: make_coherent_bundle(
                    custody_mut=lambda c, _: c.__setitem__(
                        "rehearsal_only_not_release_authority", True
                    )
                ),
            ),
            (
                "rehearsal-flag-review-blocked",
                "not-yet:rehearsal-evidence-not-release-authority",
                lambda: make_coherent_bundle(
                    review_mut=lambda r, _: r.__setitem__(
                        "rehearsal_only_not_release_authority", True
                    )
                ),
            ),
            (
                "single-operator-custody-blocked",
                "not-yet:single-operator-custody-not-independent",
                lambda: make_coherent_bundle(
                    custody_mut=lambda c, _: c.__setitem__(
                        "custody_independence", "single-operator"
                    )
                ),
            ),
            (
                "custodian-quorum-1-of-3-blocked",
                "not-yet:pending-external-custodian-quorum",
                lambda: make_coherent_bundle(
                    custody_mut=lambda c, _: c.__setitem__("signatures", c["signatures"][:1])
                ),
            ),
            (
                "reviewer-verdict-rejected-blocked",
                "not-yet:independent-reviewer-rejected",
                lambda: make_coherent_bundle(
                    review_mut=lambda r, _: r.__setitem__("verdict", "rejected")
                ),
            ),
            (
                "tamper-precommit-wit-digest-rejected",
                "error",
                lambda: make_coherent_bundle(
                    precommit_mut=lambda p: p.__setitem__("wit_package_digest", "0" * 64)
                ),
            ),
            (
                "tamper-live-exchange-secret-leak-rejected",
                "error",
                lambda: make_coherent_bundle(
                    live_mut=lambda l: l.__setitem__("secret_leak_detected", True)
                ),
            ),
            (
                "tamper-live-exchange-restart-replay-rejected",
                "error",
                lambda: make_coherent_bundle(
                    live_mut=lambda l: l.__setitem__("restart_replay_http_entries", 1)
                ),
            ),
            (
                "tamper-tls-witness-same-host-rejected",
                "error",
                lambda: make_coherent_bundle(
                    tls_stmt_mut=lambda s: s.__setitem__("notary_host", s["prover_host"])
                ),
            ),
            (
                "tamper-tls-witness-unredacted-auth-rejected",
                "error",
                lambda: make_coherent_bundle(
                    tls_stmt_mut=lambda s: s.__setitem__("authorization_header_redacted", False)
                ),
            ),
            (
                "tamper-tls-witness-prompt-mismatch-rejected",
                "error",
                lambda: make_coherent_bundle(
                    tls_stmt_mut=lambda s: s.__setitem__(
                        "disclosed_request_body_digest_hex", "f" * 64
                    )
                ),
            ),
            (
                "tamper-tls-witness-signature-rejected",
                "error",
                lambda: make_coherent_bundle(
                    tls_sig_mut=lambda t: t.__setitem__(
                        "signature_hex", flip_first_hex_nibble(t["signature_hex"])
                    )
                ),
            ),
            (
                "tamper-registry-missing-presentation-rejected",
                "error",
                lambda: make_coherent_bundle(
                    reg_mut=lambda r: r.__setitem__(
                        "resolved_artifacts",
                        [
                            a
                            for a in r["resolved_artifacts"]
                            if a["name"] != "tlsn-presentation"
                        ],
                    )
                ),
            ),
            (
                "tamper-key-collision-custodian-reviewer-rejected",
                "error",
                lambda: make_coherent_bundle(
                    review_mut=lambda r, digest: (
                        r.__setitem__("reviewer_public_key_hex", raw_custodians[1][1]),
                        r.__setitem__(
                            "signature_hex",
                            openssl_sign_domain(
                                openssl_bin,
                                raw_custodians[1][0],
                                scratch,
                                REVIEW_DOMAIN,
                                digest,
                            ),
                        ),
                    )
                ),
            ),
            (
                "tamper-reviewer-signature-rejected",
                "error",
                lambda: make_coherent_bundle(
                    review_mut=lambda r, _: r.__setitem__(
                        "signature_hex", flip_first_hex_nibble(r["signature_hex"])
                    )
                ),
            ),
        ]

        results: list[dict[str, Any]] = []
        for case_id, expectation, builder in cases_spec:
            dossier_bytes, blobs = builder()
            ok, payload = evaluator_fn(dossier_bytes, blobs, scratch)
            if expectation == "closed":
                passed = (
                    ok
                    and payload.get("status") == "closed"
                    and payload.get("external_qualification_claimed") is True
                    and payload.get("blockers") == []
                )
            elif expectation.startswith("not-yet:"):
                expected_blocker = expectation.split(":", 1)[1]
                passed = (
                    ok
                    and payload.get("status") == "not-yet"
                    and payload.get("external_qualification_claimed") is False
                    and expected_blocker in payload.get("blockers", [])
                )
            else:
                passed = not ok
            if not passed:
                raise DossierToolError(
                    f"negative-control case {case_id} failed expectation {expectation!r}: {payload}"
                )
            results.append(
                {
                    "case_id": case_id,
                    "expectation": expectation,
                    "passed": True,
                    "wasm_outcome": "decision" if ok else "rejected-fail-closed",
                }
            )

        return {
            "all_passed": True,
            "cases": results,
            "graph_manifest_digest": graph_hex,
            "native_tcb_digest": tcb_hex,
            "rehearsal_keys_destroyed": True,
            "rehearsal_only_not_release_authority": True,
            "schema": NEGATIVE_CONTROLS_SCHEMA,
            "total_cases": len(results),
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    pre = sub.add_parser("precommit", help="Create canonical R5-C0 source precommit JSON")
    pre.add_argument("--repo-root", required=True, type=Path)
    pre.add_argument("--graph-manifest-digest", required=True)
    pre.add_argument("--native-tcb-digest", required=True)
    pre.add_argument("--package-certifier-public-key-hex", required=True)
    pre.add_argument("--http-constraint-digest-hex", required=True)
    pre.add_argument("--timestamp-utc", default=None)
    pre.add_argument("--out", required=True, type=Path)

    dos = sub.add_parser("build-dossier", help="Create canonical R5 External North-Star dossier")
    dos.add_argument("--graph-manifest-digest", required=True)
    dos.add_argument("--native-tcb-digest", required=True)
    dos.add_argument("--package-certifier-public-key-hex", required=True)
    dos.add_argument("--source-precommit", required=True, type=Path)
    dos.add_argument("--live-provider-exchange", required=True, type=Path)
    dos.add_argument("--tls-provenance-witness", required=True, type=Path)
    dos.add_argument("--external-registry-resolution", required=True, type=Path)
    dos.add_argument("--external-custody-attestation", required=True, type=Path)
    dos.add_argument("--independent-review-attestation", required=True, type=Path)
    dos.add_argument("--unresolved-blocker", action="append", default=[])
    dos.add_argument("--out", required=True, type=Path)

    ev = sub.add_parser("evaluate", help="Evaluate R5 dossier via Wasm closure-evaluator in kernel")
    ev.add_argument("--evaluator-bin", required=True, type=Path)
    ev.add_argument("--package", required=True, type=Path)
    ev.add_argument("--package-certifier-public-key-hex", required=True)
    ev.add_argument("--dossier", required=True, type=Path)
    ev.add_argument("--source-precommit", required=True, type=Path)
    ev.add_argument("--live-provider-exchange", required=True, type=Path)
    ev.add_argument("--tls-provenance-witness", required=True, type=Path)
    ev.add_argument("--external-registry-resolution", required=True, type=Path)
    ev.add_argument("--external-custody-attestation", required=True, type=Path)
    ev.add_argument("--independent-review-attestation", required=True, type=Path)
    ev.add_argument("--out-decision", required=True, type=Path)

    neg = sub.add_parser(
        "negative-controls",
        help="Execute 16-case Wasm closure-evaluator rehearsal & tamper matrix",
    )
    neg.add_argument("--evaluator-bin", required=True, type=Path)
    neg.add_argument("--package", required=True, type=Path)
    neg.add_argument("--package-certifier-public-key-hex", required=True)
    neg.add_argument("--source-precommit", required=True, type=Path)
    neg.add_argument("--live-provider-exchange", required=True, type=Path)
    neg.add_argument("--tls-provenance-witness", required=True, type=Path)
    neg.add_argument("--external-registry-resolution", required=True, type=Path)
    neg.add_argument("--out", required=True, type=Path)
    return parser


def main() -> int:
    try:
        args = build_parser().parse_args()
        if args.command == "precommit":
            doc = build_precommit(
                repo_root=args.repo_root,
                graph_manifest_digest=args.graph_manifest_digest,
                native_tcb_digest=args.native_tcb_digest,
                package_certifier_public_key_hex=args.package_certifier_public_key_hex,
                http_constraint_digest_hex=args.http_constraint_digest_hex,
                timestamp_utc=args.timestamp_utc,
            )
            payload = canonical_json_bytes(doc)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(payload)
            print(f"precommit_digest_hex={sha256_hex(payload)}")
            print(f"precommit_path={args.out}")
            return 0

        if args.command == "build-dossier":
            doc = build_external_dossier(
                graph_manifest_digest=args.graph_manifest_digest,
                native_tcb_digest=args.native_tcb_digest,
                package_certifier_public_key_hex=args.package_certifier_public_key_hex,
                source_precommit_bytes=args.source_precommit.read_bytes(),
                live_provider_exchange_bytes=args.live_provider_exchange.read_bytes(),
                tls_provenance_witness_bytes=args.tls_provenance_witness.read_bytes(),
                external_registry_resolution_bytes=args.external_registry_resolution.read_bytes(),
                external_custody_attestation_bytes=args.external_custody_attestation.read_bytes(),
                independent_review_attestation_bytes=args.independent_review_attestation.read_bytes(),
                unresolved_blockers=args.unresolved_blocker,
            )
            payload = canonical_json_bytes(doc)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(payload)
            print(f"dossier_digest_hex={sha256_hex(payload)}")
            print(f"dossier_path={args.out}")
            return 0

        if args.command == "evaluate":
            blobs = [
                args.source_precommit.read_bytes(),
                args.live_provider_exchange.read_bytes(),
                args.tls_provenance_witness.read_bytes(),
                args.external_registry_resolution.read_bytes(),
                args.external_custody_attestation.read_bytes(),
                args.independent_review_attestation.read_bytes(),
            ]
            with tempfile.TemporaryDirectory() as tmp:
                ok, decision = invoke_wasm_evaluator(
                    args.evaluator_bin,
                    args.package,
                    validate_hex(
                        "package_certifier_public_key_hex",
                        args.package_certifier_public_key_hex,
                    ),
                    args.dossier.read_bytes(),
                    blobs,
                    Path(tmp),
                )
            if not ok:
                raise DossierToolError(f"Wasm closure-evaluator rejected dossier: {decision}")
            payload = canonical_json_bytes(decision)
            args.out_decision.parent.mkdir(parents=True, exist_ok=True)
            args.out_decision.write_bytes(payload)
            print(f"decision_status={decision['status']}")
            print(f"external_qualification_claimed={decision['external_qualification_claimed']}")
            print(f"decision_digest_hex={sha256_hex(payload)}")
            return 0

        cert_pk = validate_hex(
            "package_certifier_public_key_hex",
            args.package_certifier_public_key_hex,
        )
        report = run_negative_control_matrix(
            evaluator_fn=lambda dossier_bytes, blobs, scratch: invoke_wasm_evaluator(
                args.evaluator_bin,
                args.package,
                cert_pk,
                dossier_bytes,
                blobs,
                scratch,
            ),
            base_precommit=json.loads(args.source_precommit.read_text(encoding="utf-8")),
            base_live_exchange=json.loads(args.live_provider_exchange.read_text(encoding="utf-8")),
            base_tls_witness=json.loads(args.tls_provenance_witness.read_text(encoding="utf-8")),
            base_registry_resolution=json.loads(
                args.external_registry_resolution.read_text(encoding="utf-8")
            ),
        )
        payload = canonical_json_bytes(report)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(payload)
        print(f"negative_controls_passed={report['total_cases']}")
        print(f"negative_controls_digest_hex={sha256_hex(payload)}")
        return 0
    except (DossierToolError, OSError, KeyError, ValueError) as err:
        print(f"r5-dossier: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
