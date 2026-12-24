#!/usr/bin/env python3
"""Offline verifier for R24 Continuous Kernel v2 & 120-Hour Open-Ended Evolution Marathon."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
R24_DIR = REPO_ROOT / "artifacts" / "component-complete" / "r24-continuous-kernel-v2"

KERNEL_V2_NATIVE_TCB_HEX = (
    "a399f123b23ed141c68af373c7c65ba143b30bd0663291552fbbf83b3a62f51e"
)
FROZEN_WIT_PACKAGE_HEX = (
    "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
)
REQUIRED_FIVE_DAY_HORIZON_MS = 432_000_000
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

EXPECTED_16_REJECTION_CODES = [
    "native-tcb-v2-drift-detected",
    "wit-package-drift-detected",
    "key-separation-violation",
    "r24-root-key-not-retired",
    "r24-wal-durability-incomplete",
    "r24-cas-blob-gc-failed",
    "r24-warrant-v2-time-or-quota-failed",
    "r24-warrant-v2-time-or-quota-failed",
    "r24-hourly-http-rate-cap-violated",
    "r24-autonomous-wake-loop-or-zero-toolchain-violated",
    "r24-open-ended-curriculum-insufficient",
    "r24-anti-reward-hack-or-arena-violated",
    "r24-anti-reward-hack-or-arena-violated",
    "r24-library-compressor-v3-inactive",
    "r24-lineage-or-nonregression-failed",
    "r24-invalid-cross-arch-witness-signature",
]


def canonical_json_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def resolve_openssl() -> str:
    env_bin = os.environ.get("WASM_BIOTIC_OPENSSL")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl") or "",
    ):
        if cand and Path(cand).is_file():
            return cand
    raise RuntimeError("OpenSSL 3 binary not found")


def verify_ed25519_signature(pub_hex: str, message: bytes, sig_hex: str) -> bool:
    openssl = resolve_openssl()
    der = ED25519_SPKI_PREFIX + bytes.fromhex(pub_hex)
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        pub_der = tdir / "pub.der"
        pub_pem = tdir / "pub.pem"
        msg_path = tdir / "msg.bin"
        sig_path = tdir / "sig.bin"
        pub_der.write_bytes(der)
        subprocess.run(
            [
                openssl,
                "pkey",
                "-pubin",
                "-inform",
                "DER",
                "-in",
                str(pub_der),
                "-out",
                str(pub_pem),
            ],
            check=True,
            capture_output=True,
        )
        msg_path.write_bytes(message)
        sig_path.write_bytes(bytes.fromhex(sig_hex))
        res = subprocess.run(
            [
                openssl,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_pem),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            capture_output=True,
        )
        return res.returncode == 0


class R24ContinuousMarathonTests(unittest.TestCase):
    def _load_canonical(self, path: Path) -> tuple[bytes, dict]:
        self.assertTrue(path.is_file(), f"missing retained R24 artifact: {path}")
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertEqual(
            raw,
            canonical_json_bytes(parsed),
            f"{path.name} must be canonical sorted compact JSON",
        )
        return raw, parsed

    def test_kernel_v2_native_tcb_inventory_is_pinned_and_8_interface_bounded(self) -> None:
        tcb_bytes = (REPO_ROOT / "kernel" / "native-tcb.json").read_bytes()
        self.assertEqual(sha256_hex(tcb_bytes), KERNEL_V2_NATIVE_TCB_HEX)
        tcb = json.loads(tcb_bytes.decode("utf-8"))
        self.assertEqual(tcb["schema"], "wasm-biotic.native-tcb-inventory.v1")
        self.assertEqual(len(tcb["native_boundary"]["allowlisted_interfaces"]), 8)
        self.assertEqual(
            tcb["compiled_wit_package"]["sha256"],
            f"sha256:{FROZEN_WIT_PACKAGE_HEX}",
        )
        self.assertTrue((R24_DIR / "README.md").is_file())

    def test_retained_r24_dossier_attestations_witness_and_16_negative_controls(self) -> None:
        kv2_raw, kv2 = self._load_canonical(R24_DIR / "r24-kernel-v2-durability.json")
        evo_raw, evo = self._load_canonical(R24_DIR / "r24-open-ended-evolution.json")
        wit_raw, wit = self._load_canonical(R24_DIR / "r24-cross-arch-witness.json")
        _, catalog = self._load_canonical(R24_DIR / "r24-niche-catalog.json")
        _, dossier = self._load_canonical(R24_DIR / "r24-continuous-marathon-dossier.json")
        _, decision = self._load_canonical(R24_DIR / "r24-continuous-marathon-decision.json")

        # 1. Verify CAS pointer integrity in dossier
        self.assertEqual(dossier["schema"], "wasm-biotic.r24-continuous-marathon-dossier.v1")
        self.assertEqual(dossier["native_tcb_digest"], KERNEL_V2_NATIVE_TCB_HEX)
        self.assertEqual(dossier["wit_package_digest"], FROZEN_WIT_PACKAGE_HEX)
        self.assertEqual(dossier["kernel_v2_durability"]["digest"], sha256_hex(kv2_raw))
        self.assertEqual(dossier["kernel_v2_durability"]["size_bytes"], len(kv2_raw))
        self.assertEqual(dossier["open_ended_evolution"]["digest"], sha256_hex(evo_raw))
        self.assertEqual(dossier["open_ended_evolution"]["size_bytes"], len(evo_raw))
        self.assertEqual(dossier["cross_arch_witness"]["digest"], sha256_hex(wit_raw))
        self.assertEqual(dossier["cross_arch_witness"]["size_bytes"], len(wit_raw))

        # 2. Pairwise 3-key Ed25519 disjointness (retired root, delegated certifier, x86_64 witness)
        keys = {
            dossier["root_certifier_public_key_hex"],
            dossier["delegated_certifier_public_key_hex"],
            wit["witness_signer_public_key_hex"],
        }
        self.assertEqual(len(keys), 3)
        for k in keys:
            self.assertRegex(k, HEX64_RE)

        # 3. Kernel v2 WAL, CAS Blob GC, WarrantV2 (120h / 100,000 gens), <= 10/hr HTTP Cap, & Wake-Loop
        self.assertTrue(kv2["root_private_key_destroyed_before_g1"])
        self.assertTrue(kv2["wal_o1_replay_verified"])
        self.assertTrue(kv2["wal_torn_tail_power_loss_recovered"])
        self.assertTrue(kv2["wal_mid_log_tamper_rejected_fail_closed"])
        self.assertGreaterEqual(kv2["wal_frames_replayed_before_compaction"], 256)
        self.assertTrue(kv2["cas_blob_gc_preserved_transitive_roots"])
        self.assertGreaterEqual(kv2["cas_blob_gc_reclaimed_orphan_candidates"], 24)
        self.assertLessEqual(
            kv2["post_gc_mechanisms_json_bytes"], kv2["max_steady_state_mechanisms_json_bytes"]
        )
        self.assertGreaterEqual(kv2["warrant_v2_max_delegated_generations"], 100_000)
        self.assertEqual(kv2["warrant_v2_horizon_ms"], REQUIRED_FIVE_DAY_HORIZON_MS)
        self.assertGreater(kv2["high_generation_slot_verified"], 1_024)
        self.assertTrue(kv2["expired_warrant_v2_rejected_fail_closed"])
        self.assertLessEqual(kv2["operator_max_requests_per_hour"], 10)
        self.assertLessEqual(
            kv2["observed_max_http_requests_in_any_hour"], kv2["operator_max_requests_per_hour"]
        )
        self.assertTrue(kv2["excess_hourly_http_rejected_fail_closed"])
        self.assertTrue(kv2["gc_preserved_rolling_http_rate_window"])
        self.assertTrue(kv2["autonomous_wake_loop_ticks_verified"])

        # 4. Open-Ended WIT Ecological Niche Progression & LibrarySnapshotV3
        self.assertEqual(evo["rustc_invocations_during_evolution"], 0)
        self.assertEqual(evo["wasm_tools_invocations_during_evolution"], 0)
        self.assertGreaterEqual(evo["conquered_wit_niches_count"], 8)
        self.assertEqual(evo["distinct_niche_families_covered"], 8)
        self.assertGreaterEqual(evo["multi_component_dag_niches_composed"], 2)
        self.assertTrue(evo["trivial_constant_reward_hack_rejected"])
        self.assertFalse(evo["s3_holdout_bytes_leaked"])
        self.assertEqual(evo["max_cabi_arena_memory_drift_bytes"], 0)
        self.assertGreaterEqual(evo["promoted_v3_procedures_count"], 2)
        self.assertGreaterEqual(evo["promoted_reusable_wasm_subcomponents_count"], 1)
        self.assertTrue(evo["library_assisted_fuel_or_turn_reduction_verified"])
        self.assertGreaterEqual(evo["promoted_v3_generations_verified"], 3)
        self.assertTrue(evo["independent_substrate_v3_lineage_verified"])
        self.assertTrue(evo["g0_and_conquered_niches_non_regression_verified"])
        self.assertEqual(evo["lost_durable_jobs_count"], 0)
        self.assertNotEqual(evo["g0_graph_manifest_digest"], evo["latest_graph_manifest_digest"])

        # 5. Cryptographic OpenSSL 3 Verification of Air-Gapped Linux x86_64 Witness
        stmt = wit["statement"]
        stmt_digest = sha256_hex(canonical_json_bytes(stmt))
        self.assertEqual(wit["statement_digest_hex"], stmt_digest)
        msg = f"wasm-biotic.r24-cross-arch-marathon-witness.v1\nsha256:{stmt_digest}\n".encode(
            "utf-8"
        )
        self.assertTrue(
            verify_ed25519_signature(
                wit["witness_signer_public_key_hex"], msg, wit["signature_hex"]
            ),
            "R24 cross-architecture Ed25519 witness signature failed verification",
        )
        self.assertEqual(stmt["primary_arch"], "aarch64-apple-darwin")
        self.assertEqual(stmt["witness_arch"], "x86_64-unknown-linux-gnu")
        self.assertTrue(stmt["airgapped_lo_only_verified"])
        self.assertEqual(stmt["external_network_interfaces_count"], 0)
        self.assertTrue(stmt["cross_arch_niche_output_digests_identical"])
        self.assertEqual(
            stmt["primary_niche_corpus_output_sha256_hex"],
            stmt["witness_niche_corpus_output_sha256_hex"],
        )
        self.assertEqual(stmt["latest_graph_manifest_digest"], dossier["latest_graph_manifest_digest"])
        self.assertEqual(stmt["warrant_v2_digest_hex"], kv2["warrant_v2_digest_hex"])

        # 6. Decision & 16/16 Wasm Negative Controls
        self.assertEqual(decision["schema"], "wasm-biotic.r24-continuous-marathon-decision.v1")
        self.assertEqual(decision["status"], "closed")
        self.assertFalse(decision["external_qualification_claimed"])
        self.assertEqual(decision["blockers"], [])

        negatives = catalog["negative_controls_16_of_16"]
        self.assertEqual(len(negatives), 16)
        actual_codes = [c["actual_rejection_code"] for c in negatives]
        self.assertEqual(actual_codes, EXPECTED_16_REJECTION_CODES)
        for c in negatives:
            self.assertTrue(c["rejected_in_wasm"])


if __name__ == "__main__":
    unittest.main()
