#!/usr/bin/env python3
"""Offline cross-act verifier for Project Biotic Genesis (R21-R23 3-Act Finale)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
R21_REPORT = (
    REPO_ROOT
    / "artifacts"
    / "component-complete"
    / "r21-zero-toolchain-foundry"
    / "r21-foundry-evidence.json"
)
R22_REPORT = (
    REPO_ROOT
    / "artifacts"
    / "component-complete"
    / "r22-ship-of-theseus"
    / "r22-ship-of-theseus-lineage.json"
)
R23_DIR = REPO_ROOT / "artifacts" / "component-complete" / "r23-cross-host-genesis"
R23_EVIDENCE = R23_DIR / "r23-cross-host-evidence.json"
R23_DOSSIER = R23_DIR / "biotic-genesis-dossier.json"
R23_DECISION = R23_DIR / "biotic-genesis-decision.json"
R23_NEGATIVES_24 = R23_DIR / "negative-controls-24.json"

FROZEN_NATIVE_TCB_HEX = (
    "17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d"
)
FROZEN_WIT_PACKAGE_HEX = (
    "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
)
COMPILER_TOOL_HEX = (
    "1ef23da52d41c3e15e2435bf23eb0855048890e3e62313a5604180eec99f2bc4"
)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

FORBIDDEN_SENTINELS = (
    "s3-holdout-sentinel-rehash-node-9941",
    "s3-holdout-vault-stream-omega-7723",
    "s3-holdout-gateway-window-delta-5519",
    "s3-theseus-holdout-sentinel-epoch1-4409",
    "s3-holdout-airgap-navillus-x86_64-epoch6-8821",
    "local-r17-non-exportable-bearer-7731",
    "sk-or-v1-",
)

EXPECTED_24_REJECTION_CODES = [
    # Act I (8)
    "native-tcb-drift-detected",
    "wit-package-drift-detected",
    "act1-compiler-tool-mismatch",
    "act1-external-toolchain-used",
    "act1-s3-holdout-leaked",
    "act1-cabi-arena-memory-drift",
    "act1-sentinel-grid-execution-incomplete",
    "act1-cold-replay-network-violation",
    # Act II (8)
    "act2-root-key-not-retired",
    "key-separation-violation",
    "act2-invalid-lineage-chain",
    "act2-majority-threshold-unmet",
    "act2-tls-rotation-violation",
    "act2-warrant-law2-enforcement-failed",
    "act2-simplex-rollback-failed",
    "act2-g6-umbilical-not-severed",
    # Act III (8)
    "act3-invalid-tlsn-witness-signature",
    "act3-tlsn-statement-digest-mismatch",
    "act3-tlsn-secret-redaction-violated",
    "act3-non-disjoint-mpc-hosts",
    "act3-cross-arch-requirement-unmet",
    "act3-airgap-isolation-violated",
    "act3-airgapped-recovery-or-parity-failed",
    "integrity-error",
]


def canonical_json_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_openssl3() -> str | None:
    candidates = [
        os.environ.get("WASM_BIOTIC_OPENSSL", ""),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        shutil.which("openssl") or "",
    ]
    for cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        out = subprocess.run(
            [cand, "version"], capture_output=True, text=True, check=False
        )
        if out.returncode == 0 and out.stdout.startswith("OpenSSL 3."):
            return cand
    return None


def verify_ed25519_signature(
    openssl_bin: str, pubkey_hex: str, message: bytes, signature_hex: str
) -> bool:
    der_spki = ED25519_SPKI_PREFIX + bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(signature_hex)
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        pub_der = tdir / "pub.der"
        pub_pem = tdir / "pub.pem"
        msg_f = tdir / "msg.bin"
        sig_f = tdir / "sig.bin"
        pub_der.write_bytes(der_spki)
        msg_f.write_bytes(message)
        sig_f.write_bytes(sig_bytes)
        conv = subprocess.run(
            [
                openssl_bin,
                "pkey",
                "-pubin",
                "-inform",
                "DER",
                "-in",
                str(pub_der),
                "-out",
                str(pub_pem),
            ],
            capture_output=True,
            check=False,
        )
        if conv.returncode != 0:
            return False
        ver = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_pem),
                "-rawin",
                "-in",
                str(msg_f),
                "-sigfile",
                str(sig_f),
            ],
            capture_output=True,
            check=False,
        )
        return ver.returncode == 0


class TestR21R23BioticGenesisFinale(unittest.TestCase):
    def test_biotic_genesis_3act_closure_and_24_tamper_controls(self) -> None:
        for path in (R21_REPORT, R22_REPORT, R23_EVIDENCE, R23_DOSSIER, R23_DECISION, R23_NEGATIVES_24):
            self.assertTrue(path.is_file(), f"missing retained artifact {path}")
            raw_txt = path.read_text(encoding="utf-8")
            for sentinel in FORBIDDEN_SENTINELS:
                self.assertNotIn(sentinel, raw_txt, f"forbidden sentinel in {path.name}: {sentinel}")

        r21_bytes = R21_REPORT.read_bytes()
        r22_bytes = R22_REPORT.read_bytes()
        r22 = json.loads(r22_bytes.decode("utf-8"))
        ev = json.loads(R23_EVIDENCE.read_text(encoding="utf-8"))
        dossier = json.loads(R23_DOSSIER.read_text(encoding="utf-8"))
        decision = json.loads(R23_DECISION.read_text(encoding="utf-8"))
        neg = json.loads(R23_NEGATIVES_24.read_text(encoding="utf-8"))

        self.assertEqual(ev["schema"], "wasm-biotic.r23-cross-host-evidence.v1")
        self.assertEqual(dossier["schema"], "wasm-biotic.biotic-genesis-dossier.v1")
        self.assertEqual(dossier["native_tcb_digest"], FROZEN_NATIVE_TCB_HEX)
        self.assertEqual(dossier["wit_package_digest"], FROZEN_WIT_PACKAGE_HEX)
        self.assertEqual(dossier["compiler_tool_component_digest"], COMPILER_TOOL_HEX)

        # Verify CAS EvidenceBlobPointers in dossier match canonical JSON bytes of Act I, II, III attestations
        for dossier_key, ev_key in (
            ("act1_foundry", "act1_attestation"),
            ("act2_theseus", "act2_attestation"),
            ("act3_cross_host", "act3_attestation"),
        ):
            cbytes = canonical_json_bytes(ev[ev_key])
            ptr = dossier[dossier_key]
            self.assertEqual(ptr["media_type"], "application/json")
            self.assertEqual(ptr["size_bytes"], len(cbytes))
            self.assertEqual(ptr["digest"], sha256_hex(cbytes))

        # Cross-act continuity with R21 and R22 retained artifacts
        r21 = json.loads(r21_bytes.decode("utf-8"))
        self.assertEqual(
            r21["composed_foundry_proof"]["composed_component_sha256"],
            "9e1d8bee619d9973788a26341f0fbe5c6afc9252e893c7f9150e90271a366d77",
        )
        act1 = ev["act1_attestation"]
        self.assertEqual(act1["r21_evidence_json_sha256"], sha256_hex(r21_bytes))
        self.assertEqual(
            act1["composed_sentinel_grid_sha256"],
            "4bcd4fd12355111396b7744a1c0647aa685d769165be4459050bd93ca0ac4874",
        )
        self.assertEqual(act1["rustc_invocations"], 0)
        self.assertEqual(act1["wasm_tools_invocations"], 0)
        self.assertFalse(act1["s3_holdout_bytes_leaked"])
        self.assertEqual(act1["consecutive_wasmtime_calls"], 128)
        self.assertEqual(act1["memory_growth_bytes"], 0)
        self.assertEqual(act1["merkle_chain_links_verified"], 128)
        self.assertEqual(act1["cold_boot_replay_http_calls"], 0)

        act2 = ev["act2_attestation"]
        self.assertEqual(act2["r22_reference_lineage_json_sha256"], sha256_hex(r22_bytes))
        self.assertTrue(act2["root_private_key_destroyed_before_g1"])
        self.assertEqual(act2["zero_rustc_organ_count"], 13)
        self.assertEqual(act2["total_node_count"], 25)
        self.assertEqual(len(act2["synthesized_13_organ_digests"]), 13)
        # Deterministic 12 non-LLM organs match R22 retained SHA-256 digests bit-for-bit
        for organ_id, surf in r22["synthesized_13_organ_surfaces"].items():
            if organ_id != "admitted-tool-probe":
                self.assertEqual(
                    act2["synthesized_13_organ_digests"][organ_id],
                    surf["g6_synthesized_sha256"],
                    f"organ {organ_id} digest drifted between R22 and R23",
                )

        # Act III 3-host / 2-architecture separation, 2PC tlsn MPC-TLS Ed25519 signature, & air-gap proofs
        act3 = ev["act3_attestation"]
        self.assertEqual(act3["progenitor_host"], "bobs-mac-mini")
        self.assertEqual(act3["progenitor_arch"], "aarch64-apple-darwin")
        self.assertEqual(act3["tlsn_notary_host"], "jacobs-macbook-air")
        self.assertEqual(act3["airgapped_receiver_host"], "navillus")
        self.assertEqual(act3["airgapped_receiver_arch"], "x86_64-unknown-linux-gnu")
        self.assertEqual(
            len({act3["progenitor_host"], act3["tlsn_notary_host"], act3["airgapped_receiver_host"]}),
            3,
        )
        self.assertTrue(act3["network_namespace_isolated_lo_only"])
        self.assertEqual(act3["external_network_interfaces_count"], 0)
        self.assertEqual(ev["airgap_execution_trace"]["observed_os_network_interfaces"], ["lo"])
        self.assertTrue(act3["http_transport_disabled_from_birth"])
        self.assertEqual(act3["succeeded_http_calls_on_receiver"], 0)
        self.assertFalse(act3["secret_env_vars_present_on_receiver"])
        self.assertTrue(act3["independent_substrate_lineage_verified_on_x86_64"])
        self.assertEqual(act3["verified_generations_count"], 6)
        self.assertTrue(act3["state_migration_g0_to_g6_verified_on_x86_64"])
        self.assertTrue(act3["mid_handoff_crash_reopen_drill_recovered"])
        self.assertTrue(act3["pre_crash_jobs_preserved_after_reopen"])
        self.assertTrue(act3["offline_g6_six_worker_job_completed_on_x86_64"])
        self.assertTrue(act3["sentinel_grid_cross_arch_digest_identical"])
        self.assertEqual(
            act3["progenitor_sentinel_grid_output_sha256_hex"],
            act3["receiver_sentinel_grid_output_sha256_hex"],
        )
        self.assertTrue(act3["notarized_component_cross_arch_digest_identical"])
        self.assertEqual(
            act3["progenitor_notarized_output_sha256_hex"],
            act3["receiver_notarized_output_sha256_hex"],
        )

        # Verify 2PC tlsn MPC-TLS witness canonical statement digest, 3-key separation, and Ed25519 signature
        witness = act3["tlsn_synthesis_witness"]
        self.assertEqual(witness["schema"], "wasm-biotic.r23-tlsn-synthesis-witness.v1")
        stmt = witness["statement"]
        self.assertTrue(stmt["authorization_header_redacted"])
        self.assertFalse(stmt["secret_bytes_disclosed"])
        self.assertTrue(stmt["webpki_verified"])
        self.assertEqual(stmt["server_name"], "openrouter.ai")
        self.assertEqual(stmt["prover_host"], "bobs-mac-mini")
        self.assertEqual(stmt["notary_host"], "jacobs-macbook-air")
        expected_stmt_sha = sha256_hex(canonical_json_bytes(stmt))
        self.assertEqual(witness["statement_digest_hex"], expected_stmt_sha)
        self.assertEqual(
            len(
                {
                    dossier["root_certifier_public_key_hex"],
                    dossier["delegated_certifier_public_key_hex"],
                    witness["witness_signer_public_key_hex"],
                }
            ),
            3,
        )

        openssl_bin = find_openssl3()
        if openssl_bin is not None:
            msg = f"wasm-biotic.r23-tlsn-synthesis.v1\nsha256:{expected_stmt_sha}\n".encode(
                "ascii"
            )
            self.assertTrue(
                verify_ed25519_signature(
                    openssl_bin,
                    witness["witness_signer_public_key_hex"],
                    msg,
                    witness["signature_hex"],
                ),
                "OpenSSL 3 Ed25519 verification failed on R23 tlsn synthesis witness",
            )

        # Decision & 24/24 Wasm negative-control tamper matrix
        self.assertEqual(decision["schema"], "wasm-biotic.biotic-genesis-decision.v1")
        self.assertEqual(
            decision["scope"], "biotic-genesis-3act-foundry-theseus-cross-host-r21-r23"
        )
        self.assertEqual(decision["status"], "closed")
        self.assertFalse(decision["external_qualification_claimed"])
        self.assertEqual(decision["blockers"], [])
        self.assertEqual(decision["graph_manifest_digest"], dossier["g6_graph_manifest_digest"])

        self.assertEqual(neg["schema"], "wasm-biotic.biotic-genesis-negative-controls-24.v1")
        self.assertTrue(neg["all_rejected_fail_closed_in_wasm"])
        self.assertEqual(neg["total_controls_executed"], 24)
        self.assertEqual(neg["total_controls_rejected_in_wasm"], 24)
        self.assertEqual(neg["evaluated_on_arch"], "x86_64-unknown-linux-gnu")
        self.assertEqual(neg["evaluated_on_host"], "navillus")
        cases = neg["cases"]
        self.assertEqual(len(cases), 24)
        self.assertTrue(all(c["rejected_in_wasm"] for c in cases))
        self.assertEqual(
            [c["actual_rejection_code"] for c in cases],
            EXPECTED_24_REJECTION_CODES,
        )


if __name__ == "__main__":
    unittest.main()
