#!/usr/bin/env python3
"""Offline verifier for Act I (R21) Zero-Toolchain Multi-Component Software Foundry evidence."""

from __future__ import annotations

import json
from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
R21_DIR = REPO_ROOT / "artifacts" / "component-complete" / "r21-zero-toolchain-foundry"
R21_REPORT = R21_DIR / "r21-foundry-evidence.json"
FROZEN_NATIVE_TCB_DIGEST = (
    "sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d"
)
FROZEN_FACTORY_WIT_DIGEST = (
    "sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
)
FORBIDDEN_SENTINELS = (
    "s3-holdout-sentinel-rehash-node-9941",
    "s3-holdout-vault-stream-omega-7723",
    "s3-holdout-gateway-window-delta-5519",
    "sk-or-v1-",
)


class TestR21ZeroToolchainFoundryEvidence(unittest.TestCase):
    def test_r21_foundry_evidence_invariants(self) -> None:
        self.assertTrue(R21_REPORT.is_file(), f"missing {R21_REPORT}")
        raw_text = R21_REPORT.read_text(encoding="utf-8")
        for sentinel in FORBIDDEN_SENTINELS:
            self.assertNotIn(sentinel, raw_text, f"leaked forbidden sentinel: {sentinel}")

        doc = json.loads(raw_text)
        self.assertEqual(doc["schema"], "wasm-biotic.r21-zero-toolchain-foundry-evidence.v1")
        self.assertEqual(doc["act"], "Act I")
        self.assertEqual(doc["milestone"], "R21")
        self.assertEqual(doc["target_wit_package"], "biotic:sentinel-grid@1.0.0")
        self.assertEqual(doc["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(doc["factory_wit_package_digest"], FROZEN_FACTORY_WIT_DIGEST)
        self.assertTrue(doc["zero_wit_drift"])
        self.assertTrue(doc["zero_kernel_drift"])
        self.assertTrue(doc["zero_secret_bytes_leaked"])
        self.assertTrue(doc["zero_holdout_sentinel_bytes_leaked"])

        # Live CA/CT TLS 1.3 egress + zero-network credential-free replay
        self.assertEqual(doc["live_openrouter_leaf_spki_pins_count"], 0)
        self.assertEqual(len(doc["live_openrouter_pinned_issuer_spki_hex"]), 64)
        self.assertGreaterEqual(doc["live_openrouter_verified_sct_log_count"], 2)
        self.assertGreater(doc["live_http_audit_entries_during_synthesis"], 0)
        self.assertEqual(doc["restart_replay_http_audit_entries"], 0)
        self.assertTrue(doc["restart_replay_all_3_envelopes_bit_identical"])

        # 3 unseen synthesized components
        comps = {c["node_id"]: c for c in doc["synthesized_components"]}
        self.assertEqual(
            set(comps.keys()),
            {"anomaly-policy", "audit-vault", "ingest-gateway"},
        )
        self.assertEqual(comps["anomaly-policy"]["imported_callable_interfaces"], [])
        self.assertEqual(
            comps["audit-vault"]["imported_callable_interfaces"],
            ["biotic:sentinel-grid/kv-journal@1.0.0"],
        )
        self.assertEqual(
            len(comps["ingest-gateway"]["exported_interfaces"]),
            2,
        )
        for node_id, entry in comps.items():
            self.assertGreaterEqual(entry["cegis_turns_to_converge"], 1, node_id)
            self.assertTrue(entry["wasm_tools_validated"], node_id)
            self.assertEqual(len(entry["accepted_component_sha256"]), 64, node_id)
            self.assertGreater(entry["accepted_component_size_bytes"], 0, node_id)
            self.assertEqual(entry["turns"][-1]["outcome"], "accepted", node_id)
            self.assertTrue(entry["turns"][-1]["compiled_in_wasm"], node_id)
            self.assertTrue(entry["turns"][-1]["public_suite_passed"], node_id)
            self.assertTrue(entry["turns"][-1]["holdout_suite_passed"], node_id)

        # In-Wasm DAG composition & 128-call cabi_post_* arena stability
        proof = doc["composed_foundry_proof"]
        self.assertEqual(proof["compose_schema"], "wasm-biotic.compose-custom-wit-graph.v2")
        self.assertTrue(proof["composed_inside_compiler_tool_wasm"])
        self.assertTrue(proof["zero_rustc_invocations"])
        self.assertTrue(proof["zero_wasm_tools_compose_invocations"])
        self.assertTrue(proof["wasm_tools_validated"])
        self.assertTrue(proof["unauthorized_outer_import_rejected"])
        self.assertTrue(proof["cyclic_wire_graph_rejected"])
        self.assertEqual(
            proof["topological_instantiation_order"],
            ["anomaly-policy", "audit-vault", "ingest-gateway"],
        )
        self.assertEqual(
            proof["outer_callable_imports"],
            ["biotic:sentinel-grid/kv-journal@1.0.0"],
        )
        self.assertEqual(
            proof["outer_exports"],
            [
                "biotic:sentinel-grid/grid-ingress@1.0.0",
                "biotic:sentinel-grid/grid-health@1.0.0",
            ],
        )
        self.assertEqual(proof["consecutive_wasmtime_calls_executed"], 128)
        self.assertEqual(proof["distinct_hashmap_rehash_sources_tested"], 24)
        self.assertEqual(proof["merkle_chain_links_verified"], 128)
        self.assertEqual(proof["memory_growth_calls_2_to_128_bytes"], 0)
        self.assertTrue(proof["cabi_post_arena_stable"])
        self.assertEqual(len(proof["composed_component_sha256"]), 64)
        self.assertEqual(len(proof["final_merkle_chain_head_hex"]), 64)


if __name__ == "__main__":
    unittest.main()
