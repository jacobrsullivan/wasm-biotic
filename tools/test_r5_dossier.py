#!/usr/bin/env python3
"""Unit tests for tools/r5-dossier.py precommit, dossier assembly, and 16-case tamper matrix."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


def load_module(filename: str, mod_name: str):
    path = Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dos = load_module("r5-dossier.py", "r5_dossier")
cer = load_module("r5-ceremony.py", "r5_ceremony")


class R5DossierTests(unittest.TestCase):
    def test_dossier_assembly_and_16_case_negative_control_matrix(self) -> None:
        openssl_bin = dos.resolve_openssl()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, leaf_pk = dos.ephemeral_ed25519_keypair(openssl_bin, root, "leaf")
            graph_hex = "a" * 64
            tcb_hex = "b" * 64
            constraint_hex = "1" * 64
            pres_hex = "9" * 64

            base_precommit = {
                "graph_manifest_digest": graph_hex,
                "http_constraint_digest_hex": constraint_hex,
                "native_tcb_digest": tcb_hex,
                "package_certifier_public_key_hex": leaf_pk,
                "precommitted_at_utc": "2026-12-17T00:00:00Z",
                "schema": dos.PRECOMMIT_SCHEMA,
                "source_tree_digest_hex": "2" * 64,
                "wit_package_digest": dos.FACTORY_WIT_PACKAGE_DIGEST_HEX,
            }
            pre_hex = dos.sha256_hex(dos.canonical_json_bytes(base_precommit))
            base_live = {
                "destination_url": "https://openrouter.ai/api/v1/chat/completions",
                "graph_manifest_digest": graph_hex,
                "http_constraint_digest_hex": constraint_hex,
                "model": "openai/gpt-4o-mini",
                "native_tcb_digest": tcb_hex,
                "operation_count": 12,
                "precommit_digest_hex": pre_hex,
                "proposal_envelope": {
                    "artifact_digest_hex": "5" * 64,
                    "created_at_ms": 1765900000000,
                    "destination_url": "https://openrouter.ai/api/v1/chat/completions",
                    "effect_receipt_digest_hex": "8" * 64,
                    "expires_at_ms": 1893456000000,
                    "external_transport_used": True,
                    "idempotency_key": "c" * 64,
                    "key_id": "sha256:" + "e" * 64,
                    "model": "openai/gpt-4o-mini",
                    "prompt_body_digest_hex": "6" * 64,
                    "proposal_id": "r5-openrouter-proposal-01",
                    "provider": "openrouter-chat-completions-v1",
                    "recommendation": "validate",
                    "request_digest_hex": "3" * 64,
                    "response_body_digest_hex": "7" * 64,
                    "schema": "wasm-biotic.provider-proposal-envelope.v1",
                    "signature_algorithm": "ed25519",
                    "signature_hex": "ab" * 64,
                    "signed_digest": "d" * 64,
                    "tree_digest_hex": "4" * 64,
                },
                "provider": "openrouter-chat-completions-v1",
                "resolved_provider_policy": "openrouter-chat-completions-v1",
                "resolved_work_digest_hex": "0" * 64,
                "restart_replay_http_entries": 0,
                "schema": "wasm-biotic.r5-live-provider-exchange.v1",
                "secret_leak_detected": False,
                "single_dispatch_initial_http_entries": 3,
                "six_worker_job_completed": True,
                "six_worker_job_id": "job-sha256-" + "f" * 64,
            }
            base_tls = {
                "schema": "wasm-biotic.r5-tls-provenance-witness.v1",
                "signature_hex": "00" * 64,
                "statement": {
                    "authorization_header_redacted": True,
                    "bound_artifact_digest_hex": "5" * 64,
                    "bound_request_digest_hex": "3" * 64,
                    "bound_tree_digest_hex": "4" * 64,
                    "disclosed_request_body_digest_hex": "6" * 64,
                    "disclosed_response_body_digest_hex": "7" * 64,
                    "graph_manifest_digest": graph_hex,
                    "http_response_status": 200,
                    "notary_host": "navillus",
                    "notary_verifying_key_hex": "02" + "ab" * 32,
                    "precommit_digest_hex": pre_hex,
                    "presentation_digest_hex": pres_hex,
                    "prover_host": "bobs-mac-mini",
                    "recommendation": "validate",
                    "request_method": "POST",
                    "request_path": "/api/v1/chat/completions",
                    "secret_bytes_disclosed": False,
                    "server_name": "openrouter.ai",
                    "server_port": 443,
                    "session_timestamp_unix": 1765900010,
                    "tlsn_version": "0.1.0-beta.1",
                    "webpki_verified": True,
                },
                "statement_digest_hex": "0" * 64,
                "witness_signer_public_key_hex": "0" * 64,
            }
            base_reg = {
                "all_digests_verified": True,
                "clean_directory_pull_verified": True,
                "graph_manifest_digest": graph_hex,
                "oci_manifest_digest": "sha256:" + "a" * 64,
                "oci_registry": "ghcr.io",
                "oci_repository": "jacobrsullivan/wasm-biotic",
                "precommit_digest_hex": pre_hex,
                "release_host": "github.com",
                "release_repository": "jacobrsullivan/wasm-biotic",
                "release_tag": "r5-qualification",
                "resolved_artifacts": [
                    {
                        "name": name,
                        "oci_layer_verified": True,
                        "release_asset_url": f"https://github.com/jacobrsullivan/wasm-biotic/releases/download/r5-qualification/{name}",
                        "release_https_verified": True,
                        "sha256_hex": "a" * 64,
                        "size_bytes": 128,
                    }
                    for name in (
                        "precommit",
                        "signed-graph-package",
                        "live-provider-exchange",
                        "tlsn-presentation",
                        "tls-provenance-witness",
                    )
                ],
                "schema": "wasm-biotic.r5-external-registry-resolution.v1",
            }

            # Pure-Python reference mirror of closure-evaluator used for fast unit-test validation
            def reference_evaluator(
                dossier_bytes: bytes, blobs: list[bytes], _scratch: Path
            ) -> tuple[bool, dict]:
                by_digest = {dos.sha256_hex(b): b for b in blobs}
                dossier = json.loads(dossier_bytes.decode("utf-8"))
                seen_keys = {dossier["package_certifier_public_key_hex"]}

                def get_doc(ptr: dict) -> dict:
                    raw = by_digest.get(ptr["digest"])
                    if raw is None or len(raw) != ptr["size_bytes"]:
                        raise RuntimeError("blob-mismatch")
                    return json.loads(raw.decode("utf-8"))

                pre = get_doc(dossier["source_precommit"])
                if pre["wit_package_digest"] != dos.FACTORY_WIT_PACKAGE_DIGEST_HEX:
                    return False, {"code": "precommit-binding-mismatch"}
                live = get_doc(dossier["live_provider_exchange"])
                if live["secret_leak_detected"] or live["restart_replay_http_entries"] != 0:
                    return False, {"code": "live-exchange-gate-failed"}
                tls = get_doc(dossier["tls_provenance_witness"])
                stmt = tls["statement"]
                if (
                    stmt["prover_host"] == stmt["notary_host"]
                    or not stmt["authorization_header_redacted"]
                    or stmt["disclosed_request_body_digest_hex"]
                    != live["proposal_envelope"]["prompt_body_digest_hex"]
                ):
                    return False, {"code": "tls-witness-binding-mismatch"}
                if tls["witness_signer_public_key_hex"] in seen_keys:
                    return False, {"code": "key-separation-violation"}
                seen_keys.add(tls["witness_signer_public_key_hex"])
                if not cer.verify_ed25519_openssl(
                    openssl_bin,
                    tls["witness_signer_public_key_hex"],
                    cer.domain_separated_message(
                        dos.TLS_WITNESS_DOMAIN, tls["statement_digest_hex"]
                    ),
                    tls["signature_hex"],
                ):
                    return False, {"code": "invalid-tls-witness-signature"}

                reg = get_doc(dossier["external_registry_resolution"])
                names = {a["name"] for a in reg["resolved_artifacts"]}
                if "tlsn-presentation" not in names:
                    return False, {"code": "missing-registry-artifact"}

                blockers: list[str] = []
                cust = get_doc(dossier["external_custody_attestation"])
                if cust["rehearsal_only_not_release_authority"]:
                    blockers.append("rehearsal-evidence-not-release-authority")
                if cust["custody_independence"] != "external-multi-party":
                    blockers.append("single-operator-custody-not-independent")
                for pk in cust["custodian_public_keys_hex"]:
                    if pk in seen_keys:
                        return False, {"code": "key-separation-violation"}
                    seen_keys.add(pk)
                for sig_item in cust["signatures"]:
                    if not cer.verify_ed25519_openssl(
                        openssl_bin,
                        sig_item["public_key_hex"],
                        cer.domain_separated_message(
                            dos.CUSTODY_DOMAIN, cust["statement_digest_hex"]
                        ),
                        sig_item["signature_hex"],
                    ):
                        return False, {"code": "invalid-custodian-signature"}
                if len(cust["custodian_public_keys_hex"]) != 3 or len(cust["signatures"]) < 2:
                    blockers.append("pending-external-custodian-quorum")

                rev = get_doc(dossier["independent_review_attestation"])
                if rev["rehearsal_only_not_release_authority"]:
                    blockers.append("rehearsal-evidence-not-release-authority")
                rpk = rev["reviewer_public_key_hex"]
                if rpk is not None:
                    if rpk in seen_keys:
                        return False, {"code": "key-separation-violation"}
                    seen_keys.add(rpk)
                if rev["verdict"] == "rejected":
                    blockers.append("independent-reviewer-rejected")
                elif rev["verdict"] == "approved":
                    if not cer.verify_ed25519_openssl(
                        openssl_bin,
                        rpk,
                        cer.domain_separated_message(
                            dos.REVIEW_DOMAIN, rev["statement_digest_hex"]
                        ),
                        rev["signature_hex"],
                    ):
                        return False, {"code": "invalid-reviewer-signature"}

                blockers = sorted(set(blockers))
                closed = len(blockers) == 0 and len(seen_keys) == 6
                return True, {
                    "blockers": blockers,
                    "external_qualification_claimed": closed,
                    "graph_manifest_digest": graph_hex,
                    "native_tcb_digest": tcb_hex,
                    "schema": dos.EXTERNAL_DECISION_SCHEMA,
                    "scope": "external-operational-north-star-cohort",
                    "status": "closed" if closed else "not-yet",
                }

            report = dos.run_negative_control_matrix(
                evaluator_fn=reference_evaluator,
                base_precommit=base_precommit,
                base_live_exchange=base_live,
                base_tls_witness=base_tls,
                base_registry_resolution=base_reg,
            )
            self.assertTrue(report["all_passed"])
            self.assertEqual(report["total_cases"], 16)


if __name__ == "__main__":
    unittest.main()
