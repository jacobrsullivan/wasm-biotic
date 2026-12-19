#!/usr/bin/env python3
"""Verification tests for retained R11-R15 Horizon C (Live Synthesis & Closed-Loop Evolution) artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts" / "component-complete" / "horizon-c-r11-r15"

FROZEN_NATIVE_TCB_DIGEST = "3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0"
FROZEN_WIT_PACKAGE_DIGEST = "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
R10_REFERENCE_REDUCER_WASM_BYTES = 249_085
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class R11ToR15HorizonCTests(unittest.TestCase):
    def _load_canonical_json(self, path: Path) -> tuple[bytes, dict]:
        self.assertTrue(path.is_file(), f"missing retained Horizon C artifact: {path}")
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertEqual(
            raw,
            canonical_json_bytes(parsed),
            f"{path.name} must be canonical sorted compact JSON",
        )
        return raw, parsed

    def test_frozen_tcb_wit_and_horizon_c_contracts_exist(self) -> None:
        tcb = json.loads((REPO_ROOT / "kernel" / "native-tcb.json").read_text("utf-8"))
        self.assertEqual(tcb["schema"], "wasm-biotic.native-tcb-inventory.v1")
        self.assertEqual(len(tcb["native_boundary"]["allowlisted_interfaces"]), 8)
        self.assertEqual(
            tcb["compiled_wit_package"]["sha256"],
            f"sha256:{FROZEN_WIT_PACKAGE_DIGEST}",
        )
        self.assertTrue(
            (
                REPO_ROOT
                / "contracts"
                / "component-complete"
                / "R11_R15_LIVE_SYNTHESIS_HORIZON_C.md"
            ).is_file()
        )
        self.assertTrue(
            (
                REPO_ROOT
                / "contracts"
                / "component-complete"
                / "decisions"
                / "CD-0005-r11-r15-horizon-c-live-synthesis-v1.md"
            ).is_file()
        )

    def test_retained_r11_to_r15_dossier_decision_and_evidence_chain(self) -> None:
        r11_raw, r11 = self._load_canonical_json(ARTIFACTS_DIR / "r11-canonical-abi-synthesis.json")
        r12_raw, r12 = self._load_canonical_json(ARTIFACTS_DIR / "r12-stateful-wit-synthesis.json")
        r13_raw, r13 = self._load_canonical_json(ARTIFACTS_DIR / "r13-in-wasm-graph-composer.json")
        r14_raw, r14 = self._load_canonical_json(ARTIFACTS_DIR / "r14-live-cegis-loop.json")
        r15_raw, r15 = self._load_canonical_json(ARTIFACTS_DIR / "r15-horizon-c-closure.json")
        dossier_raw, dossier = self._load_canonical_json(
            ARTIFACTS_DIR / "horizon-c-live-synthesis-dossier.json"
        )
        decision_raw, decision = self._load_canonical_json(
            ARTIFACTS_DIR / "horizon-c-live-synthesis-decision.json"
        )
        neg_raw, neg = self._load_canonical_json(ARTIFACTS_DIR / "negative-controls.json")

        # Hard secret & holdout redaction check across all retained artifacts
        for raw_blob in (
            r11_raw,
            r12_raw,
            r13_raw,
            r14_raw,
            r15_raw,
            dossier_raw,
            decision_raw,
            neg_raw,
        ):
            self.assertNotIn(b"sk-or-v1-", raw_blob)
            self.assertNotIn(b"secret-holdout-marker-r14-9941", raw_blob)

        # Verify frozen Native TCB and WIT package pins
        self.assertEqual(dossier["schema"], "wasm-biotic.horizon-c-live-synthesis-dossier.v1")
        self.assertEqual(dossier["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(dossier["wit_package_digest"], FROZEN_WIT_PACKAGE_DIGEST)
        self.assertEqual(dossier["unresolved_blockers"], [])

        sentinel_hex = dossier["pinned_sentinel_component_digest"]
        compiler_hex = dossier["compiler_tool_component_digest"]
        self.assertRegex(sentinel_hex, HEX64_RE)
        self.assertRegex(compiler_hex, HEX64_RE)

        # Verify content-addressed SHA-256 pointers in dossier
        pointer_pairs = [
            ("r11_canonical_abi_synthesis", r11_raw),
            ("r12_stateful_wit_synthesis", r12_raw),
            ("r13_in_wasm_graph_composer", r13_raw),
            ("r14_live_cegis_loop", r14_raw),
            ("r15_horizon_c_closure", r15_raw),
        ]
        for field, raw_bytes in pointer_pairs:
            ptr = dossier[field]
            self.assertEqual(ptr["digest"], sha256_hex(raw_bytes), f"digest mismatch for {field}")
            self.assertEqual(ptr["size_bytes"], len(raw_bytes), f"size mismatch for {field}")
            self.assertEqual(ptr["media_type"], "application/json")

        # Verify distinct 5-graph lineage (G0 -> G1 -> G2 -> G_fault -> G2 -> G3)
        g0 = dossier["g0_graph_manifest_digest"]
        g1 = dossier["g1_graph_manifest_digest"]
        g2 = dossier["g2_graph_manifest_digest"]
        g3 = dossier["g3_graph_manifest_digest"]
        gfault = dossier["fault_injected_graph_manifest_digest"]
        for d in (g0, g1, g2, g3, gfault):
            self.assertRegex(d, HEX64_RE)
        self.assertEqual(len({g0, g1, g2, g3, gfault}), 5)
        self.assertEqual(dossier["graph_manifest_digest"], g3)

        # Gate R11 assertions
        self.assertEqual(r11["schema"], "wasm-biotic.r11-canonical-abi-synthesis-evidence.v1")
        self.assertEqual(r11["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(r11["compiler_tool_component_digest"], compiler_hex)
        self.assertEqual(r11["rustc_invocations_during_synthesis"], 0)
        species = r11["species_results"]
        self.assertGreaterEqual(len(species), 3)
        self.assertEqual(len({sp["species_id"] for sp in species}), len(species))
        worlds_seen = set()
        for sp in species:
            self.assertRegex(sp["component_digest_hex"], HEX64_RE)
            self.assertTrue(sp["synthesized_via_compiler_tool_in_wasm"])
            self.assertTrue(sp["wasm_tools_component_valid"])
            self.assertGreater(sp["wasm_size_bytes"], 0)
            self.assertGreater(sp["wasmtime_fuel_consumed"], 0)
            self.assertEqual(sp["public_cases_passed"], sp["public_cases_total"])
            self.assertEqual(sp["holdout_cases_passed"], sp["holdout_cases_total"])
            self.assertTrue(sp["interpreter_and_wasmtime_outputs_identical"])
            self.assertTrue(sp["malformed_utf8_rejected_without_trap"])
            self.assertTrue(sp["oob_slice_clamped_without_trap"])
            self.assertTrue(sp["cabi_post_arena_reset_verified"])
            worlds_seen.add(sp["target_world"])
            if sp["target_world"] == "wasm-biotic:factory/pure-zero-import-task-component@0.1.0":
                self.assertEqual(sp["observed_import_count"], 0)
            else:
                self.assertEqual(sp["observed_import_count"], 1)
        self.assertIn("wasm-biotic:factory/admitted-tool-component@0.1.0", worlds_seen)
        self.assertIn("wasm-biotic:factory/pure-zero-import-task-component@0.1.0", worlds_seen)

        # Gate R12 assertions
        self.assertEqual(r12["schema"], "wasm-biotic.r12-stateful-wit-synthesis-evidence.v1")
        self.assertEqual(r12["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(r12["compiler_tool_component_digest"], compiler_hex)
        self.assertEqual(r12["rustc_invocations_during_synthesis"], 0)
        self.assertEqual(r12["wasm_tools_invocations_during_synthesis"], 0)
        self.assertGreater(r12["r10_reference_reducer_wasm_bytes"], 0)
        self.assertEqual(r12["synthesized_reducer_observed_imports"], 0)
        self.assertLess(
            r12["synthesized_reducer_wasm_bytes"], r12["r10_reference_reducer_wasm_bytes"]
        )
        self.assertLess(
            r12["synthesized_reducer_wasm_bytes"], R10_REFERENCE_REDUCER_WASM_BYTES
        )
        self.assertLess(
            r12["synthesized_reducer_seven_turn_fuel"], r12["r10_reference_reducer_seven_turn_fuel"]
        )
        self.assertTrue(r12["synthesized_reducer_wasm_tools_valid"])
        self.assertTrue(r12["synthesized_reducer_trajectory_matches_reference"])
        self.assertTrue(r12["synthesized_migration_wasm_tools_valid"])
        self.assertTrue(r12["synthesized_migration_live_upgrade_verified"])
        self.assertTrue(r12["unspecialized_shell_fails_closed"])
        self.assertTrue(r12["cyclic_or_widened_ir_rejected"])
        self.assertGreaterEqual(r12["shadow_replay_runs_total"], 4)
        self.assertEqual(r12["shadow_replay_runs_matched"], r12["shadow_replay_runs_total"])

        # Gate R13 assertions
        self.assertEqual(r13["schema"], "wasm-biotic.r13-in-wasm-graph-composer-evidence.v1")
        self.assertEqual(r13["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(r13["compiler_tool_component_digest"], compiler_hex)
        self.assertEqual(r13["host_wasm_tools_compose_invocations"], 0)
        self.assertEqual(r13["cohort_node_count"], 25)
        self.assertEqual(r13["unique_per_consumer_host_aliases"], 39)
        self.assertEqual(r13["unaliased_host_imports_remaining"], 0)
        self.assertTrue(r13["principal_seeds_match_substrate_profile"])
        self.assertEqual(r13["composed_worker_authority_count"], 6)
        self.assertTrue(r13["all_composed_authorities_wasm_tools_valid"])
        self.assertTrue(r13["in_wasm_composed_cohort_admitted_and_executed"])
        self.assertLess(r13["compiler_v1_peephole_ir_nodes"], r13["compiler_v0_ir_nodes"])
        self.assertLess(r13["compiler_v1_peephole_wasmtime_fuel"], r13["compiler_v0_wasmtime_fuel"])
        self.assertTrue(r13["compiler_v1_semantic_equivalence_verified"])

        # Gate R14 assertions
        self.assertEqual(r14["schema"], "wasm-biotic.r14-live-cegis-loop-evidence.v1")
        self.assertEqual(r14["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(r14["graph_manifest_digest"], g0)
        self.assertEqual(r14["provider"], "openrouter-chat-completions-v1")
        self.assertEqual(r14["destination_url"], "https://openrouter.ai/api/v1/chat/completions")
        self.assertGreaterEqual(r14["live_cegis_turns_executed"], 2)
        self.assertTrue(r14["counterexample_repair_succeeded"])
        self.assertTrue(r14["s1_static_typecheck_verified"])
        self.assertTrue(r14["s2_public_and_metamorphic_verified"])
        self.assertTrue(r14["s3_holdout_verified"])
        self.assertTrue(r14["s4_wasmtime_pareto_verified"])
        self.assertTrue(r14["s5_shadow_replay_verified"])
        self.assertTrue(r14["overfit_candidate_rejected_at_s3"])
        self.assertTrue(r14["s3_holdout_feedback_redacted"])
        self.assertTrue(r14["outbound_holdout_leak_blocked_by_exchange"])
        self.assertGreaterEqual(r14["initial_live_http_audit_entries"], 2)
        self.assertEqual(r14["restart_replay_http_audit_entries"], 0)
        self.assertIs(r14["secret_or_holdout_bytes_leaked"], False)
        for field in (
            "http_constraint_digest_hex",
            "accepted_envelope_signed_digest",
            "accepted_prompt_body_digest_hex",
            "accepted_response_body_digest_hex",
            "accepted_effect_receipt_digest_hex",
            "accepted_component_digest_hex",
        ):
            self.assertRegex(r14[field], HEX64_RE)

        # Gate R15 assertions
        self.assertEqual(r15["schema"], "wasm-biotic.r15-horizon-c-closure-evidence.v1")
        self.assertEqual(r15["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertEqual(r15["g0_graph_manifest_digest"], g0)
        self.assertEqual(r15["g1_graph_manifest_digest"], g1)
        self.assertEqual(r15["g2_graph_manifest_digest"], g2)
        self.assertEqual(r15["g3_graph_manifest_digest"], g3)
        self.assertEqual(r15["fault_injected_graph_manifest_digest"], gfault)
        self.assertEqual(r15["pinned_sentinel_component_digest"], sentinel_hex)
        self.assertGreaterEqual(r15["molecules_v2_promoted"], 1)
        self.assertGreaterEqual(r15["macromolecules_v2_promoted"], 1)
        self.assertTrue(r15["lilo_summaries_fed_into_live_prompt"])
        self.assertRegex(r15["assimilated_zero_import_component_digest"], HEX64_RE)
        self.assertEqual(r15["assimilated_zero_import_observed_imports"], 0)
        self.assertTrue(r15["g0_to_g1_live_cegis_activated"])
        self.assertTrue(r15["g1_to_g2_zero_rustc_in_wasm_composed_activated"])
        self.assertTrue(r15["fault_candidate_rolled_back_to_g2_by_sentinel"])
        self.assertTrue(r15["g2_to_g3_assimilated_closure_activated"])
        self.assertTrue(r15["g3_post_activation_six_worker_completed"])
        self.assertTrue(r15["g3_restart_durability_verified"])

        epochs = r15["epochs"]
        self.assertEqual([ep["epoch"] for ep in epochs], [0, 1, 2, 3])
        for idx, ep in enumerate(epochs):
            self.assertTrue(ep["held_out_all_passed"])
            self.assertLessEqual(ep["macros_in_library"], ep["max_macros_quota"])
            if idx > 0:
                self.assertLessEqual(ep["held_out_ir_nodes"], epochs[idx - 1]["held_out_ir_nodes"])
                self.assertLessEqual(
                    ep["http_transport_invocations"],
                    epochs[idx - 1]["http_transport_invocations"],
                )
        self.assertLess(epochs[-1]["held_out_ir_nodes"], epochs[0]["held_out_ir_nodes"])
        self.assertLess(epochs[-1]["held_out_wasmtime_fuel"], epochs[0]["held_out_wasmtime_fuel"])
        self.assertGreater(epochs[0]["http_transport_invocations"], 0)
        self.assertEqual(epochs[-1]["http_transport_invocations"], 0)

        # Decision & Principle 5 epistemic separation assertions
        self.assertEqual(decision["schema"], "wasm-biotic.horizon-c-live-synthesis-decision.v1")
        self.assertEqual(decision["status"], "closed")
        self.assertEqual(decision["scope"], "horizon-c-live-synthesis-closure-r11-r15")
        self.assertEqual(decision["blockers"], [])
        self.assertIs(decision["external_qualification_claimed"], False)
        self.assertEqual(decision["graph_manifest_digest"], g3)
        self.assertEqual(decision["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)

        # 16-case negative-control matrix assertions
        self.assertEqual(neg["schema"], "wasm-biotic.r11-r15-negative-controls.v1")
        self.assertEqual(neg["evaluated_graph_manifest_digest"], g3)
        self.assertEqual(neg["total_cases"], 16)
        self.assertEqual(neg["passed_cases"], 16)
        self.assertTrue(neg["all_rejected_fail_closed"])
        self.assertEqual(len(neg["cases"]), 16)
        for case in neg["cases"]:
            self.assertTrue(
                case["rejected_in_wasm"], f"case {case['case_id']} not rejected in Wasm"
            )
            self.assertEqual(
                case["actual_rejection_code"],
                case["expected_rejection_code"],
                f"mismatch on {case['case_id']}",
            )


if __name__ == "__main__":
    unittest.main()
