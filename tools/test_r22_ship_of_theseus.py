#!/usr/bin/env python3
"""Offline verifier for Act II (R22) 'Ship of Theseus' Warrant-Governed Multi-Organ Self-Replacement."""

from __future__ import annotations

import json
from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
R22_DIR = REPO_ROOT / "artifacts" / "component-complete" / "r22-ship-of-theseus"
R22_REPORT = R22_DIR / "r22-ship-of-theseus-lineage.json"
FROZEN_NATIVE_TCB_DIGEST = (
    "sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d"
)
FROZEN_FACTORY_WIT_DIGEST = (
    "sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
)
FORBIDDEN_SENTINELS = (
    "s3-theseus-holdout-sentinel-epoch1-4409",
    "local-r17-non-exportable-bearer-7731",
    "sk-or-v1-",
)
EXPECTED_13_ORGANS = {
    "admitted-tool-probe",
    "build-service",
    "builder-worker",
    "continuity-worker",
    "packager-worker",
    "planner-worker",
    "review-service",
    "reviewer-worker",
    "scheduling-service",
    "state-migration",
    "supervisor-reducer",
    "validation-service",
    "validator-worker",
}


class TestR22ShipOfTheseusLineage(unittest.TestCase):
    def test_r22_ship_of_theseus_lineage_invariants(self) -> None:
        self.assertTrue(R22_REPORT.is_file(), f"missing {R22_REPORT}")
        raw_text = R22_REPORT.read_text(encoding="utf-8")
        for sentinel in FORBIDDEN_SENTINELS:
            self.assertNotIn(sentinel, raw_text, f"leaked forbidden sentinel: {sentinel}")

        doc = json.loads(raw_text)
        self.assertEqual(doc["schema"], "wasm-biotic.r22-ship-of-theseus-lineage.v1")
        self.assertEqual(doc["native_tcb_inventory_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(doc["wit_package_digest"], FROZEN_FACTORY_WIT_DIGEST)
        self.assertEqual(doc["rustc_invocations_during_organ_synthesis"], 0)
        self.assertEqual(
            doc["wasm_tools_invocations_during_organ_synthesis_or_composition"], 0
        )
        self.assertFalse(doc["secret_or_holdout_bytes_leaked"])
        self.assertTrue(doc["independent_substrate_verified_g0_to_g6"])

        # Delegated warrant & retired offline root private key
        warrant = doc["delegated_warrant"]
        self.assertTrue(warrant["root_private_key_destroyed_before_g1"])
        self.assertEqual(warrant["max_delegated_generations"], 6)
        self.assertEqual(warrant["network_calls_during_delegated_signing"], 0)
        self.assertNotEqual(
            warrant["root_certifier_key_id"], warrant["delegated_certifier_key_id"]
        )

        # Epoch 1 live CA/CT TLS 1.3 OpenRouter CEGIS + 4/4 shadow runs
        cegis = doc["epoch1_live_cegis"]
        self.assertEqual(cegis["leaf_spki_pins_count"], 0)
        self.assertEqual(len(cegis["pinned_intermediate_ca_spki_sha256"]), 64)
        self.assertGreaterEqual(cegis["verified_embedded_sct_log_count"], 2)
        self.assertGreaterEqual(cegis["cegis_turns_executed"], 2)
        self.assertFalse(cegis["cegis_turns"][0]["accepted"])
        self.assertTrue(cegis["cegis_turns"][-1]["accepted"])
        self.assertEqual(cegis["shadow_runs_passed"], 4)
        self.assertEqual(cegis["shadow_runs_total"], 4)

        # Epoch 3 mid-run TLS 1.3 leaf-certificate rotation (Leaf_A -> Leaf_B)
        rot = doc["epoch3_mid_run_tls_rotation"]
        self.assertEqual(rot["leaf_spki_pins_count"], 0)
        self.assertEqual(rot["min_distinct_ct_logs"], 2)
        self.assertTrue(rot["leaf_a_succeeded"])
        self.assertTrue(rot["leaf_b_rotated_succeeded_without_resigning"])
        self.assertNotEqual(rot["leaf_a_spki_sha256"], rot["leaf_b_rotated_spki_sha256"])
        self.assertTrue(rot["rogue_ca_with_cert_stuffing_rejected"])
        self.assertTrue(rot["missing_sct_extension_rejected"])
        self.assertTrue(rot["duplicate_log_scts_rejected"])
        self.assertTrue(rot["untrusted_log_scts_rejected"])

        # Adversarial Crucible (Warrant Law 2 + Byzantine G_fault Simplex rollback)
        crucible = doc["adversarial_crucible"]
        self.assertTrue(crucible["warrant_law2_worker_http_transport_escalation_rejected_in_wasm"])
        self.assertTrue(
            crucible["warrant_law2_worker_http_transport_escalation_rejected_by_kernel"]
        )
        self.assertTrue(crucible["warrant_law2_worker_key_service_escalation_rejected_in_wasm"])
        self.assertTrue(crucible["warrant_law2_worker_key_service_escalation_rejected_by_kernel"])
        self.assertEqual(crucible["byzantine_fault_delegation_generation"], 4)
        self.assertEqual(crucible["byzantine_fault_organ"], "scheduling-service")
        self.assertTrue(crucible["byzantine_fault_dropped_schedule_commit_detected"])
        self.assertTrue(crucible["successor_self_rollback_suppressed"])
        self.assertEqual(
            crucible["simplex_sentinel_atomic_rollback_verdict"], "rolled-back-to-lkg"
        )
        self.assertTrue(crucible["zero_lost_transaction_store_jobs_verified"])

        # 6 healthy generations: G0 -> G1 -> G2 -> G3 -> G5 -> G6
        gens = doc["generations"]
        self.assertEqual([g["generation_id"] for g in gens], ["G0", "G1", "G2", "G3", "G5", "G6"])
        self.assertEqual([g["delegation_generation"] for g in gens], [0, 1, 2, 3, 5, 6])
        self.assertEqual([g["zero_rustc_node_count"] for g in gens], [0, 3, 7, 11, 13, 13])
        self.assertEqual(
            [g["zero_rustc_ratio_pct"] for g in gens], [0.0, 12.0, 28.0, 44.0, 52.0, 52.0]
        )

        manifest_digests = [g["graph_manifest_digest"] for g in gens]
        self.assertEqual(len(set(manifest_digests)), 6)
        self.assertEqual(
            crucible["resulting_active_graph_after_rollback"],
            gens[3]["graph_manifest_digest"],
        )

        for gen in gens:
            self.assertEqual(gen["byte_inventory"]["active_node_count"], 25)
            self.assertTrue(gen["live_job"]["durable_schedule_commit_verified"])
            self.assertTrue(gen["live_job"]["durable_clock_wake_verified"])
            self.assertEqual(len(gen["live_job"]["final_output_sha256"]), 64)
            self.assertEqual(
                len(gen["wasmtime_fuel_profile"]["per_worker_wasmtime_fuel"]), 6
            )

        # Umbilical network severance on G6
        self.assertTrue(gens[4]["external_http_transport_enabled"])
        self.assertFalse(gens[5]["external_http_transport_enabled"])
        self.assertEqual(
            gens[5]["substrate_profile_schema"],
            "wasm-biotic.factory-substrate-profile.v2",
        )
        sev = doc["umbilical_severance"]
        self.assertTrue(sev["g6_http_severed_in_substrate_profile_v2"])
        self.assertTrue(sev["http_materials_deleted_before_g6_boot"])
        self.assertTrue(sev["cold_reboot_durability_verified"])
        self.assertTrue(sev["g6_outbound_http_rejected_fail_closed"])

        # Quantitative G0 -> G6 byte-size & Wasmtime fuel collapse
        collapse = doc["collapse_summary"]
        self.assertEqual(collapse["final_zero_rustc_node_count"], 13)
        self.assertEqual(collapse["total_active_node_count"], 25)
        self.assertEqual(collapse["final_zero_rustc_ratio_pct"], 52.0)
        self.assertTrue(collapse["all_six_healthy_jobs_preserved_across_g0_to_g6"])
        self.assertGreater(collapse["replaced_13_organs_byte_shrinkage_pct"], 85.0)
        self.assertGreater(collapse["total_25_nodes_byte_shrinkage_pct"], 28.0)
        self.assertGreater(collapse["g0_six_worker_wasmtime_fuel"], 0)
        self.assertLessEqual(
            collapse["g6_six_worker_wasmtime_fuel"],
            int(collapse["g0_six_worker_wasmtime_fuel"] * 1.15),
            "expected zero-rustc 6-worker Wasmtime fuel within 15% of rustc -O3 baseline",
        )

        surfaces = doc["synthesized_13_organ_surfaces"]
        self.assertEqual(set(surfaces.keys()), EXPECTED_13_ORGANS)
        for organ_id, s in surfaces.items():
            self.assertNotEqual(
                s["g6_synthesized_sha256"],
                s["g0_rustc_sha256"],
                f"expected distinct synthesized binary for {organ_id}",
            )
            self.assertLess(
                s["g6_synthesized_wasm_bytes"],
                s["g0_rustc_wasm_bytes"],
                f"expected byte shrinkage on replaced organ {organ_id}",
            )


if __name__ == "__main__":
    unittest.main()
