#!/usr/bin/env python3
"""Verification tests for retained R16-R19 Horizon D qualification artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts" / "component-complete" / "horizon-d-r16-r19"

HORIZON_D_NATIVE_TCB_DIGEST = "17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d"
FROZEN_WIT_PACKAGE_DIGEST = "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class R16ToR19HorizonDTests(unittest.TestCase):
    def _load_canonical_json(self, path: Path) -> tuple[bytes, dict]:
        self.assertTrue(path.is_file(), f"missing retained Horizon D artifact: {path}")
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertEqual(
            raw,
            canonical_json_bytes(parsed),
            f"{path.name} must be canonical sorted compact JSON",
        )
        return raw, parsed

    def test_horizon_d_tcb_wit_and_contracts_exist(self) -> None:
        tcb_bytes = (REPO_ROOT / "kernel" / "native-tcb.json").read_bytes()
        self.assertEqual(sha256_hex(tcb_bytes), HORIZON_D_NATIVE_TCB_DIGEST)
        tcb = json.loads(tcb_bytes.decode("utf-8"))
        self.assertEqual(tcb["schema"], "wasm-biotic.native-tcb-inventory.v1")
        self.assertEqual(len(tcb["native_boundary"]["allowlisted_interfaces"]), 8)
        self.assertEqual(
            tcb["compiled_wit_package"]["sha256"],
            f"sha256:{FROZEN_WIT_PACKAGE_DIGEST}",
        )
        for rel in (
            "contracts/component-complete/R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md",
            "contracts/component-complete/decisions/CD-0006-r16-r19-horizon-d-v1.md",
            "contracts/component-complete/http-transport-constraints-v2.schema.json",
            "contracts/component-complete/delegated-certifier-warrant-v1.schema.json",
            "artifacts/component-complete/horizon-d-r16-r19/README.md",
        ):
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing contract or README: {rel}")

    def test_retained_r16_to_r19_dossier_decision_and_evidence_chain(self) -> None:
        r16_raw, r16 = self._load_canonical_json(ARTIFACTS_DIR / "r16-program-ir-v3-synthesis.json")
        r17_raw, r17 = self._load_canonical_json(ARTIFACTS_DIR / "r17-ca-chain-ct-sct-egress.json")
        r18_raw, r18 = self._load_canonical_json(ARTIFACTS_DIR / "r18-delegated-certification.json")
        r19_raw, r19 = self._load_canonical_json(ARTIFACTS_DIR / "r19-horizon-d-closure.json")
        dossier_raw, dossier = self._load_canonical_json(ARTIFACTS_DIR / "horizon-d-dossier.json")
        decision_raw, decision = self._load_canonical_json(
            ARTIFACTS_DIR / "horizon-d-decision.json"
        )
        neg_raw, neg = self._load_canonical_json(ARTIFACTS_DIR / "negative-controls.json")

        # Hard secret & holdout redaction check across all retained artifacts
        forbidden = (
            b"sk-or-",
            b"OPENROUTER_API_KEY",
            b"secret-holdout-marker-",
            b"local-r17-non-exportable-bearer-",
        )
        for raw_blob in (
            r16_raw,
            r17_raw,
            r18_raw,
            r19_raw,
            dossier_raw,
            decision_raw,
            neg_raw,
        ):
            for needle in forbidden:
                self.assertNotIn(needle, raw_blob)

        # Dossier pins & disjoint key custody
        self.assertEqual(dossier["schema"], "wasm-biotic.horizon-d-dossier.v1")
        self.assertEqual(dossier["native_tcb_digest"], HORIZON_D_NATIVE_TCB_DIGEST)
        self.assertEqual(dossier["wit_package_digest"], FROZEN_WIT_PACKAGE_DIGEST)
        self.assertEqual(dossier["unresolved_blockers"], [])
        self.assertRegex(dossier["root_certifier_key_id"], HEX64_RE)
        self.assertRegex(dossier["delegated_certifier_key_id"], HEX64_RE)
        self.assertNotEqual(
            dossier["root_certifier_key_id"],
            dossier["delegated_certifier_key_id"],
        )

        graphs = [
            dossier["g0_graph_manifest_digest"],
            dossier["g1_graph_manifest_digest"],
            dossier["g2_graph_manifest_digest"],
            dossier["g3_graph_manifest_digest"],
            dossier["fault_injected_graph_manifest_digest"],
        ]
        for g in graphs:
            self.assertRegex(g, HEX64_RE)
        self.assertEqual(len(set(graphs)), 5)
        self.assertEqual(dossier["graph_manifest_digest"], dossier["g3_graph_manifest_digest"])

        for field, raw_bytes in (
            ("r16_program_synthesis", r16_raw),
            ("r17_ca_ct_egress", r17_raw),
            ("r18_delegated_certification", r18_raw),
            ("r19_horizon_d_closure", r19_raw),
        ):
            ptr = dossier[field]
            self.assertEqual(ptr["digest"], sha256_hex(raw_bytes))
            self.assertEqual(ptr["size_bytes"], len(raw_bytes))
            self.assertEqual(ptr["media_type"], "application/json")

        # R16 ProgramIrV3 checks
        self.assertEqual(r16["schema"], "wasm-biotic.r16-program-ir-v3-synthesis-evidence.v1")
        self.assertEqual(r16["rustc_invocations_during_synthesis"], 0)
        self.assertEqual(r16["wasm_tools_invocations_during_synthesis"], 0)
        self.assertTrue(r16["recursion_and_unbounded_loop_rejected_statically"])
        self.assertEqual(len(r16["species_results"]), 3)
        for sp in r16["species_results"]:
            self.assertGreaterEqual(sp["user_function_count"], 1)
            self.assertTrue(sp["synthesized_via_compiler_tool_in_wasm"])
            self.assertTrue(sp["wasm_tools_component_valid"])
            self.assertTrue(sp["dynamic_heap_reallocation_verified"])
            self.assertTrue(sp["interpreter_and_wasmtime_outputs_identical"])
            self.assertTrue(sp["malformed_input_rejected_without_trap"])
            self.assertTrue(sp["cabi_post_arena_reset_verified"])
            self.assertGreater(sp["max_memory_pages"], sp["initial_memory_pages"])
            if sp["target_world"] == "pure-zero-import-task-component":
                self.assertEqual(sp["observed_import_count"], 0)
            else:
                self.assertEqual(sp["observed_import_count"], 1)

        # R17 CA-Chain + RFC 6962 CT-SCT checks
        self.assertEqual(r17["schema"], "wasm-biotic.r17-ca-chain-ct-sct-egress-evidence.v1")
        self.assertEqual(r17["local_leaf_spki_pins_count"], 0)
        self.assertNotEqual(r17["local_leaf_a_spki_hex"], r17["local_leaf_b_rotated_spki_hex"])
        self.assertGreaterEqual(r17["local_min_distinct_ct_logs"], 2)
        self.assertTrue(r17["local_leaf_a_succeeded"])
        self.assertTrue(r17["local_leaf_b_rotated_succeeded_without_resigning"])
        self.assertTrue(r17["rogue_ca_with_cert_stuffing_rejected"])
        self.assertTrue(r17["missing_sct_extension_rejected"])
        self.assertTrue(r17["duplicate_log_scts_rejected"])
        self.assertTrue(r17["untrusted_log_scts_rejected"])
        self.assertEqual(r17["live_openrouter_leaf_spki_pins_count"], 0)
        self.assertGreaterEqual(r17["live_openrouter_verified_sct_log_count"], 2)
        self.assertGreaterEqual(r17["live_cegis_turns_executed"], 2)
        self.assertTrue(r17["live_synthesized_program_ir_v3_valid"])
        self.assertGreaterEqual(r17["initial_live_http_audit_entries"], 2)
        self.assertEqual(r17["restart_replay_http_audit_entries"], 0)
        self.assertFalse(r17["secret_bytes_leaked"])

        # R18 Delegated Certification v2 checks
        self.assertEqual(r18["schema"], "wasm-biotic.r18-delegated-certification-evidence.v1")
        self.assertTrue(r18["root_private_key_retired_before_g1"])
        self.assertTrue(r18["certified_in_wasm_via_exchange_and_key_service"])
        self.assertEqual(r18["network_calls_during_delegated_signing"], 0)
        self.assertEqual(r18["g1_delegation_generation"], 1)
        self.assertEqual(r18["g2_delegation_generation"], 2)
        self.assertEqual(r18["fault_delegation_generation"], 3)
        self.assertEqual(r18["g3_delegation_generation"], 4)
        for flag in (
            "pinned_sentinel_mutation_rejected",
            "pinned_evaluator_mutation_rejected",
            "unauthorized_capability_addition_rejected",
            "unauthorized_http_constraint_swap_rejected",
            "generation_quota_overflow_rejected",
            "forged_warrant_signature_rejected",
            "non_monotonic_generation_rejected_in_wasm",
        ):
            self.assertTrue(r18[flag], f"expected {flag} to be True")

        # R19 Closure & Decision checks
        self.assertEqual(r19["schema"], "wasm-biotic.r19-horizon-d-closure-evidence.v1")
        for flag in (
            "g0_root_v1_bootstrapped",
            "g1_live_v3_synthesized_and_v2_self_certified_activated",
            "g2_multi_fn_heap_in_wasm_composed_and_v2_self_certified_activated",
            "fault_v2_self_certified_rolled_back_to_g2_by_pinned_sentinel",
            "g3_assimilated_zero_import_v2_self_certified_activated",
            "g3_http_transport_dropped_for_assimilated_organelle",
            "g3_post_activation_six_worker_completed",
            "g3_restart_durability_verified",
            "independent_substrate_admitted_g0_g1_g2_g3",
        ):
            self.assertTrue(r19[flag], f"expected {flag} to be True")

        self.assertEqual(decision["schema"], "wasm-biotic.horizon-d-decision.v1")
        self.assertEqual(
            decision["scope"],
            "horizon-d-general-synthesis-egress-delegation-r16-r19",
        )
        self.assertEqual(decision["status"], "closed")
        self.assertEqual(decision["blockers"], [])
        self.assertFalse(decision["external_qualification_claimed"])
        self.assertEqual(decision["graph_manifest_digest"], dossier["g3_graph_manifest_digest"])
        self.assertEqual(decision["native_tcb_digest"], HORIZON_D_NATIVE_TCB_DIGEST)

        # 18/18 negative controls
        self.assertEqual(neg["schema"], "wasm-biotic.r16-r19-negative-controls.v1")
        self.assertEqual(neg["total_cases"], 18)
        self.assertEqual(neg["passed_cases"], 18)
        self.assertTrue(neg["all_rejected_fail_closed"])
        self.assertEqual(len(neg["cases"]), 18)
        for case in neg["cases"]:
            self.assertTrue(case["rejected_in_wasm"])
            self.assertEqual(case["actual_rejection_code"], case["expected_rejection_code"])


if __name__ == "__main__":
    unittest.main()
