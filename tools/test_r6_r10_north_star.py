#!/usr/bin/env python3
"""Verification tests for retained R6-R10 Architectural Self-Hosting North-Star artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts" / "component-complete" / "north-star-r6-r10"
R5_ARTIFACTS_DIR = REPO_ROOT / "artifacts" / "component-complete" / "r5-qualification"

FROZEN_NATIVE_TCB_DIGEST = "3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0"
FROZEN_WIT_PACKAGE_DIGEST = "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class R6ToR10NorthStarTests(unittest.TestCase):
    def _load_canonical_json(self, path: Path) -> tuple[bytes, dict]:
        self.assertTrue(path.is_file(), f"missing retained artifact: {path}")
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertEqual(
            raw,
            canonical_json_bytes(parsed),
            f"{path.name} must be canonical sorted compact JSON",
        )
        return raw, parsed

    def test_frozen_tcb_and_contracts_exist(self) -> None:
        tcb = json.loads((REPO_ROOT / "kernel" / "native-tcb.json").read_text("utf-8"))
        self.assertEqual(tcb["schema"], "wasm-biotic.native-tcb-inventory.v1")
        self.assertEqual(len(tcb["native_boundary"]["allowlisted_interfaces"]), 8)
        self.assertEqual(
            tcb["compiled_wit_package"]["sha256"],
            f"sha256:{FROZEN_WIT_PACKAGE_DIGEST}",
        )
        self.assertTrue(
            (REPO_ROOT / "contracts" / "component-complete" / "R6_R10_SELF_HOSTING_NORTH_STAR.md").is_file()
        )
        self.assertTrue(
            (
                REPO_ROOT
                / "contracts"
                / "component-complete"
                / "decisions"
                / "CD-0004-r6-r10-self-hosting-north-star-v1.md"
            ).is_file()
        )

    def test_retained_r6_to_r10_dossier_decision_and_evidence_chain(self) -> None:
        r6_raw, r6 = self._load_canonical_json(ARTIFACTS_DIR / "r6-simplex-sentinel.json")
        r7_raw, r7 = self._load_canonical_json(ARTIFACTS_DIR / "r7-in-wasm-synthesis.json")
        r8_raw, r8 = self._load_canonical_json(ARTIFACTS_DIR / "r8-macromolecule-epochs.json")
        r9_raw, r9 = self._load_canonical_json(ARTIFACTS_DIR / "r9-boundary-and-assimilation.json")
        r10_raw, r10 = self._load_canonical_json(ARTIFACTS_DIR / "r10-self-hosting-generations.json")
        dossier_raw, dossier = self._load_canonical_json(
            ARTIFACTS_DIR / "architectural-north-star-dossier.json"
        )
        _, decision = self._load_canonical_json(
            ARTIFACTS_DIR / "architectural-north-star-decision.json"
        )
        _, neg = self._load_canonical_json(ARTIFACTS_DIR / "negative-controls.json")

        # Verify frozen Native TCB and WIT package pins
        self.assertEqual(dossier["schema"], "wasm-biotic.architectural-north-star-dossier.v1")
        self.assertEqual(dossier["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(dossier["wit_package_digest"], FROZEN_WIT_PACKAGE_DIGEST)
        self.assertEqual(dossier["unresolved_blockers"], [])

        # Verify content-addressed SHA-256 pointers in dossier
        pointer_pairs = [
            ("r6_simplex_sentinel", r6_raw),
            ("r7_in_wasm_synthesis", r7_raw),
            ("r8_macromolecule_epochs", r8_raw),
            ("r9_boundary_assimilation", r9_raw),
            ("r10_self_hosting_generations", r10_raw),
        ]
        for field, raw_bytes in pointer_pairs:
            ptr = dossier[field]
            self.assertEqual(ptr["digest"], sha256_hex(raw_bytes), f"digest mismatch for {field}")
            self.assertEqual(ptr["size_bytes"], len(raw_bytes), f"size mismatch for {field}")
            self.assertEqual(ptr["media_type"], "application/json")

        # Verify distinct G0 -> G1 -> G2 self-hosting lineage
        g0 = dossier["g0_graph_manifest_digest"]
        g1 = dossier["g1_graph_manifest_digest"]
        g2 = dossier["g2_graph_manifest_digest"]
        for digest_hex in (g0, g1, g2):
            self.assertRegex(digest_hex, HEX64_RE)
        self.assertEqual(len({g0, g1, g2}), 3)
        self.assertEqual(dossier["graph_manifest_digest"], g2)

        # Gate R6 assertions
        self.assertEqual(r6["schema"], "wasm-biotic.r6-simplex-sentinel-evidence.v1")
        self.assertEqual(r6["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertRegex(r6["pinned_sentinel_component_digest"], HEX64_RE)
        self.assertRegex(r6["pinned_sentinel_principal_seed"], HEX64_RE)
        self.assertEqual(r6["lkg_graph_digest"], g0)
        self.assertEqual(r6["restored_active_graph_digest"], g0)
        self.assertNotEqual(r6["regressed_graph_digest"], g0)
        self.assertNotEqual(r6["tampered_sentinel_graph_digest"], g0)
        self.assertTrue(r6["tampered_sentinel_wasm_precheck_rejected"])
        self.assertTrue(r6["tampered_sentinel_kernel_commit_rejected"])
        self.assertTrue(r6["regressed_successor_booted_without_trap"])
        self.assertTrue(r6["regressed_successor_suppressed_self_rollback"])
        self.assertTrue(r6["hijack_activation_by_root_rejected"])
        self.assertTrue(r6["sentinel_forced_rollback_to_lkg"])
        self.assertTrue(r6["post_rollback_restart_verified"])

        # Gate R7 assertions
        self.assertEqual(r7["schema"], "wasm-biotic.r7-in-wasm-synthesis-evidence.v1")
        species = r7["species_results"]
        self.assertGreaterEqual(len(species), 3)
        self.assertEqual(len({sp["species_id"] for sp in species}), len(species))
        for sp in species:
            self.assertTrue(sp["six_worker_twelve_op_completed"])
            self.assertEqual(sp["operation_count"], 12)
            self.assertTrue(sp["replay_deterministic"])
            self.assertTrue(sp["wasm_tools_component_valid"])
            self.assertTrue(sp["proposer_holdout_access_denied"])
            self.assertTrue(sp["overfit_reward_hack_rejected_by_holdout"])
            self.assertEqual(sp["evolutionary_public_passed"], sp["public_total"])
            self.assertEqual(sp["evolutionary_holdout_passed"], sp["holdout_total"])
            self.assertTrue(sp["pareto_dominates_beam_and_random"])
            for base_prefix in ("beam", "random"):
                evo_hold = sp["evolutionary_holdout_passed"]
                base_hold = sp[f"{base_prefix}_holdout_passed"]
                evo_fuel = sp["evolutionary_wasmtime_fuel"]
                base_fuel = sp[f"{base_prefix}_wasmtime_fuel"]
                evo_bytes = sp["evolutionary_wasm_bytes"]
                base_bytes = sp[f"{base_prefix}_wasm_bytes"]
                evo_nodes = sp["evolutionary_dag_nodes"]
                base_nodes = sp[f"{base_prefix}_dag_nodes"]
                dominates = base_hold < sp["holdout_total"] or (
                    evo_fuel <= base_fuel
                    and evo_bytes <= base_bytes
                    and evo_nodes <= base_nodes
                    and (evo_fuel < base_fuel or evo_bytes < base_bytes or evo_nodes < base_nodes)
                )
                self.assertEqual(evo_hold, sp["holdout_total"])
                self.assertTrue(
                    dominates,
                    f"species {sp['species_id']} failed correctness-gated Pareto dominance over {base_prefix}",
                )

        # Gate R8 assertions
        self.assertEqual(r8["schema"], "wasm-biotic.r8-macromolecule-epoch-evidence.v1")
        epochs = r8["epochs"]
        self.assertEqual([e["epoch"] for e in epochs], [0, 1, 2, 3])
        self.assertGreaterEqual(r8["molecules_promoted"], 1)
        self.assertGreaterEqual(r8["macromolecules_promoted"], 1)
        self.assertTrue(r8["zero_semantic_regressions"])
        self.assertEqual(
            sorted(r8["ecological_niches_verified"]),
            ["balanced-pareto", "min-fuel", "min-wasm-bytes"],
        )
        for ep in epochs:
            self.assertTrue(ep["held_out_all_passed"])
            self.assertLessEqual(ep["macros_in_library"], ep["max_macros_quota"])
        self.assertLess(
            epochs[-1]["avg_held_out_dag_nodes_x100"], epochs[0]["avg_held_out_dag_nodes_x100"]
        )
        self.assertLess(
            epochs[-1]["total_held_out_wasmtime_fuel"], epochs[0]["total_held_out_wasmtime_fuel"]
        )

        # Gate R9 assertions (including binding to retained R5 live & TLSNotary digests)
        self.assertEqual(r9["schema"], "wasm-biotic.r9-boundary-assimilation-evidence.v1")
        self.assertGreaterEqual(r9["unfused_pure_cell_count"], 2)
        self.assertEqual(r9["fused_pure_cell_count"], 1)
        self.assertGreaterEqual(r9["isolated_organelle_count"], 2)
        self.assertTrue(r9["capability_organelles_isolated"])
        self.assertTrue(r9["outputs_identical_across_test_grid"])
        self.assertLess(r9["fused_edge_calls_measured"], r9["unfused_edge_calls_measured"])
        self.assertLess(r9["fused_wasmtime_fuel_measured"], r9["unfused_wasmtime_fuel_measured"])
        self.assertLess(r9["fused_canonical_abi_bytes"], r9["unfused_canonical_abi_bytes"])
        self.assertGreaterEqual(r9["oracle_import_count"], 1)
        self.assertEqual(r9["assimilated_import_count"], 0)
        self.assertTrue(r9["http_transport_dropped"])
        self.assertTrue(r9["wasm_tools_component_valid"])
        self.assertEqual(r9["replay_matched"], r9["replay_total"])
        self.assertEqual(r9["adversarial_holdout_matched"], r9["adversarial_holdout_total"])

        r5_live = json.loads((R5_ARTIFACTS_DIR / "live-provider-exchange.json").read_text("utf-8"))
        r5_tlsn = json.loads((R5_ARTIFACTS_DIR / "tls-provenance-witness.json").read_text("utf-8"))
        self.assertEqual(
            r9["r5_proposal_envelope_signed_digest"],
            r5_live["proposal_envelope"]["signed_digest"],
        )
        self.assertEqual(
            r9["r5_tlsn_witness_statement_digest"],
            r5_tlsn["statement_digest_hex"],
        )

        # Gate R10 assertions
        self.assertEqual(r10["schema"], "wasm-biotic.r10-self-hosting-closure-evidence.v1")
        self.assertEqual(r10["g0_graph_manifest_digest"], g0)
        self.assertEqual(r10["g1_graph_manifest_digest"], g1)
        self.assertEqual(r10["g2_graph_manifest_digest"], g2)
        self.assertEqual(
            r10["pinned_sentinel_component_digest"], r6["pinned_sentinel_component_digest"]
        )
        self.assertLess(r10["tier1_evolved_fuel"], r10["tier1_baseline_fuel"])
        self.assertTrue(r10["tier1_holdout_equivalence_verified"])
        self.assertLess(r10["tier2_evolved_reducer_fuel"], r10["tier2_baseline_reducer_fuel"])
        self.assertLess(
            r10["tier2_evolved_reducer_wasm_bytes"], r10["tier2_baseline_reducer_wasm_bytes"]
        )
        self.assertGreaterEqual(r10["tier2_shadow_corpus_runs"], 4)
        self.assertTrue(r10["tier2_all_shadow_runs_matched"])
        self.assertTrue(r10["g0_synthesized_and_activated_g1"])
        self.assertTrue(r10["g0_to_g1_state_migrated_and_sentinel_verified"])
        self.assertTrue(r10["g1_booted_and_synthesized_g2"])
        self.assertTrue(r10["g1_to_g2_state_migrated_and_sentinel_verified"])
        self.assertTrue(r10["g2_post_activation_job_completed"])
        self.assertTrue(r10["g2_restart_durability_verified"])

        # Decision & Principle 5 epistemic separation assertions
        self.assertEqual(decision["schema"], "wasm-biotic.architectural-north-star-decision.v1")
        self.assertEqual(decision["status"], "closed")
        self.assertEqual(decision["scope"], "architectural-self-hosting-north-star-r6-r10")
        self.assertEqual(decision["blockers"], [])
        self.assertIs(decision["external_qualification_claimed"], False)
        self.assertEqual(decision["graph_manifest_digest"], g2)
        self.assertEqual(decision["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        _ = dossier_raw

        # 12-case adversarial negative-control matrix assertions
        self.assertEqual(neg["schema"], "wasm-biotic.r6-r10-negative-controls.v1")
        self.assertEqual(neg["evaluated_graph_manifest_digest"], g2)
        self.assertEqual(neg["total_cases"], 12)
        self.assertEqual(neg["passed_cases"], 12)
        self.assertTrue(neg["all_rejected_fail_closed"])
        self.assertEqual(len(neg["cases"]), 12)
        for case in neg["cases"]:
            self.assertTrue(case["rejected_in_wasm"], f"case {case['case_id']} not rejected in Wasm")
            self.assertEqual(
                case["actual_rejection_code"],
                case["expected_rejection_code"],
                f"mismatch on {case['case_id']}",
            )


if __name__ == "__main__":
    unittest.main()
