#!/usr/bin/env python3
"""Offline verifier for R20 General Multi-Interface WIT Component Compilation evidence."""

from __future__ import annotations

import json
from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
R20_DIR = REPO_ROOT / "artifacts" / "component-complete" / "r20-multi-interface-wit"
R20_REPORT = R20_DIR / "r20-multi-interface-wit-qualification.json"
FROZEN_NATIVE_TCB_DIGEST = (
    "sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d"
)


class TestR20MultiInterfaceWitQualification(unittest.TestCase):
    def test_r20_qualification_artifact_invariants(self) -> None:
        self.assertTrue(R20_REPORT.is_file(), f"missing {R20_REPORT}")
        doc = json.loads(R20_REPORT.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], "wasm-biotic.r20-multi-interface-wit-qualification.v1")
        self.assertEqual(doc["native_tcb_digest"], FROZEN_NATIVE_TCB_DIGEST)
        self.assertTrue(doc["zero_wit_drift"])
        self.assertTrue(doc["zero_rustc_invocations_for_synthesized_components"])
        self.assertEqual(len(doc["compiler_tool_wasm_sha256"]), 64)

        worlds = {w["world_name"]: w for w in doc["worlds"]}
        self.assertEqual(
            set(worlds.keys()),
            {
                "scheduling-service-component",
                "planner-worker-component",
                "exchange-service-component",
                "analytics-processor",
            },
        )
        for name, entry in worlds.items():
            self.assertTrue(entry["compiled_inside_compiler_tool_wasm"], name)
            self.assertTrue(entry["bit_identical_across_both_schemas"], name)
            self.assertTrue(entry["wasm_tools_validated"], name)
            self.assertTrue(entry["wasmtime_typed_execution_verified"], name)
            self.assertEqual(len(entry["component_sha256"]), 64, name)
            self.assertGreater(entry["size_bytes"], 0, name)

        # Multi-export & multi-method checks
        self.assertEqual(len(worlds["planner-worker-component"]["exported_interfaces"]), 2)
        self.assertEqual(worlds["exchange-service-component"]["exported_function_count"], 4)
        self.assertEqual(len(worlds["analytics-processor"]["exported_interfaces"]), 2)

        # Live 25-node kernel + independent-substrate checks
        self.assertTrue(doc["kernel_25_node_composed_in_wasm"])
        self.assertEqual(
            doc["kernel_25_node_synthesized_scheduling_service_sha256"],
            worlds["scheduling-service-component"]["component_sha256"],
        )
        self.assertEqual(doc["kernel_25_node_live_6_worker_stage"], "resolved")
        self.assertTrue(doc["kernel_25_node_durable_schedule_committed"])
        self.assertTrue(doc["independent_substrate_verified"])


if __name__ == "__main__":
    unittest.main()
