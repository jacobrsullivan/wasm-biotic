#![forbid(unsafe_code)]

//! Horizon D (`R16`–`R19`) Multi-Function Dynamic-Heap Synthesis, Rotation-Resilient
//! CA/CT Egress & Capability-Attenuated Delegated Self-Certification qualification
//! evaluator inside `#![no_std]` WebAssembly (`closure-evaluator`).

use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    ClosureDecision, ClosureError, DecisionStatus, EvidenceBlobPointer,
    FACTORY_WIT_PACKAGE_DIGEST_HEX, load_verified_json, validate_digest,
};

pub const HORIZON_D_DOSSIER_SCHEMA: &str = "wasm-biotic.horizon-d-dossier.v1";
pub const HORIZON_D_DECISION_SCHEMA: &str = "wasm-biotic.horizon-d-decision.v1";
pub const HORIZON_D_SCOPE: &str = "horizon-d-general-synthesis-egress-delegation-r16-r19";

/// Content-addressed native TCB inventory digest (`kernel/native-tcb.json`)
/// pinning the 8-interface substrate with HTTP v2 CA/CT & Release Certification v2.
pub const HORIZON_D_NATIVE_TCB_DIGEST_HEX: &str =
    "17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d";

pub const R16_PROGRAM_SYNTHESIS_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r16-program-ir-v3-synthesis-evidence.v1";
pub const R17_CA_CT_EGRESS_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r17-ca-chain-ct-sct-egress-evidence.v1";
pub const R18_DELEGATED_CERTIFICATION_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r18-delegated-certification-evidence.v1";
pub const R19_HORIZON_D_CLOSURE_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r19-horizon-d-closure-evidence.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HorizonDDossierV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub g3_graph_manifest_digest: String,
    pub fault_injected_graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub root_certifier_key_id: String,
    pub delegated_certifier_key_id: String,
    pub warrant_digest_hex: String,
    pub pinned_sentinel_component_digest: String,
    pub pinned_closure_evaluator_component_digest: String,
    pub compiler_tool_component_digest: String,
    pub r16_program_synthesis: EvidenceBlobPointer,
    pub r17_ca_ct_egress: EvidenceBlobPointer,
    pub r18_delegated_certification: EvidenceBlobPointer,
    pub r19_horizon_d_closure: EvidenceBlobPointer,
    #[serde(default)]
    pub unresolved_blockers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R16ProgramSpeciesReportV1 {
    pub species_id: String,
    pub target_world: String,
    pub component_digest_hex: String,
    pub user_function_count: u32,
    pub synthesized_via_compiler_tool_in_wasm: bool,
    pub wasm_tools_component_valid: bool,
    pub observed_import_count: u32,
    pub initial_memory_pages: u32,
    pub max_memory_pages: u32,
    pub wasm_size_bytes: u32,
    pub wasmtime_fuel_consumed: u64,
    pub dynamic_heap_reallocation_verified: bool,
    pub public_cases_passed: u32,
    pub public_cases_total: u32,
    pub holdout_cases_passed: u32,
    pub holdout_cases_total: u32,
    pub interpreter_and_wasmtime_outputs_identical: bool,
    pub malformed_input_rejected_without_trap: bool,
    pub cabi_post_arena_reset_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R16ProgramSynthesisEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub compiler_tool_component_digest: String,
    pub rustc_invocations_during_synthesis: u32,
    pub wasm_tools_invocations_during_synthesis: u32,
    pub recursion_and_unbounded_loop_rejected_statically: bool,
    pub species_results: Vec<R16ProgramSpeciesReportV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R17CaChainCtSctEgressEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub local_rotation_constraint_digest_hex: String,
    pub local_pinned_intermediate_ca_spki_hex: String,
    pub local_leaf_a_spki_hex: String,
    pub local_leaf_b_rotated_spki_hex: String,
    pub local_leaf_spki_pins_count: u32,
    pub local_min_distinct_ct_logs: u32,
    pub local_leaf_a_succeeded: bool,
    pub local_leaf_b_rotated_succeeded_without_resigning: bool,
    pub rogue_ca_with_cert_stuffing_rejected: bool,
    pub missing_sct_extension_rejected: bool,
    pub duplicate_log_scts_rejected: bool,
    pub untrusted_log_scts_rejected: bool,
    pub live_openrouter_constraint_v2_digest_hex: String,
    pub live_openrouter_pinned_issuer_spki_hex: String,
    pub live_openrouter_leaf_spki_pins_count: u32,
    pub live_openrouter_verified_sct_log_count: u32,
    pub live_openrouter_provider: String,
    pub live_openrouter_destination_url: String,
    pub live_openrouter_model: String,
    pub live_cegis_turns_executed: u32,
    pub live_synthesized_program_ir_v3_valid: bool,
    pub accepted_proposal_id: String,
    pub accepted_envelope_signed_digest: String,
    pub accepted_prompt_body_digest_hex: String,
    pub accepted_response_body_digest_hex: String,
    pub accepted_effect_receipt_digest_hex: String,
    pub accepted_component_digest_hex: String,
    pub initial_live_http_audit_entries: u64,
    pub restart_replay_http_audit_entries: u64,
    pub secret_bytes_leaked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R18DelegatedCertificationEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub root_certifier_key_id: String,
    pub delegated_certifier_key_id: String,
    pub warrant_digest_hex: String,
    pub lineage_anchor_graph_digest: String,
    pub max_delegated_generations: u32,
    pub root_private_key_retired_before_g1: bool,
    pub certified_in_wasm_via_exchange_and_key_service: bool,
    pub network_calls_during_delegated_signing: u32,
    pub g1_delegation_generation: u32,
    pub g1_certification_v2_digest_hex: String,
    pub g2_delegation_generation: u32,
    pub g2_certification_v2_digest_hex: String,
    pub fault_delegation_generation: u32,
    pub fault_certification_v2_digest_hex: String,
    pub g3_delegation_generation: u32,
    pub g3_certification_v2_digest_hex: String,
    pub pinned_sentinel_mutation_rejected: bool,
    pub pinned_evaluator_mutation_rejected: bool,
    pub unauthorized_capability_addition_rejected: bool,
    pub unauthorized_http_constraint_swap_rejected: bool,
    pub generation_quota_overflow_rejected: bool,
    pub forged_warrant_signature_rejected: bool,
    pub non_monotonic_generation_rejected_in_wasm: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R19HorizonDClosureEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub g3_graph_manifest_digest: String,
    pub fault_injected_graph_manifest_digest: String,
    pub warrant_digest_hex: String,
    pub pinned_sentinel_component_digest: String,
    pub pinned_closure_evaluator_component_digest: String,
    pub g0_root_v1_bootstrapped: bool,
    pub g1_live_v3_synthesized_and_v2_self_certified_activated: bool,
    pub g2_multi_fn_heap_in_wasm_composed_and_v2_self_certified_activated: bool,
    pub fault_v2_self_certified_rolled_back_to_g2_by_pinned_sentinel: bool,
    pub g3_assimilated_zero_import_v2_self_certified_activated: bool,
    pub g3_http_transport_dropped_for_assimilated_organelle: bool,
    pub g3_post_activation_six_worker_completed: bool,
    pub g3_restart_durability_verified: bool,
    pub independent_substrate_admitted_g0_g1_g2_g3: bool,
}

pub fn evaluate_horizon_d_with_resolver<F>(
    bytes: &[u8],
    mut resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let dossier: HorizonDDossierV1 = serde_json::from_slice(bytes).map_err(|error| {
        ClosureError::new(
            "invalid-horizon-d-dossier",
            format!("Horizon D dossier failed schema parse: {error}"),
        )
    })?;
    if dossier.schema != HORIZON_D_DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "unsupported-dossier-schema",
            format!("expected {HORIZON_D_DOSSIER_SCHEMA}"),
        ));
    }

    for (field, value) in [
        (
            "graph_manifest_digest",
            dossier.graph_manifest_digest.as_str(),
        ),
        (
            "g0_graph_manifest_digest",
            dossier.g0_graph_manifest_digest.as_str(),
        ),
        (
            "g1_graph_manifest_digest",
            dossier.g1_graph_manifest_digest.as_str(),
        ),
        (
            "g2_graph_manifest_digest",
            dossier.g2_graph_manifest_digest.as_str(),
        ),
        (
            "g3_graph_manifest_digest",
            dossier.g3_graph_manifest_digest.as_str(),
        ),
        (
            "fault_injected_graph_manifest_digest",
            dossier.fault_injected_graph_manifest_digest.as_str(),
        ),
        ("native_tcb_digest", dossier.native_tcb_digest.as_str()),
        ("wit_package_digest", dossier.wit_package_digest.as_str()),
        (
            "root_certifier_key_id",
            dossier.root_certifier_key_id.as_str(),
        ),
        (
            "delegated_certifier_key_id",
            dossier.delegated_certifier_key_id.as_str(),
        ),
        ("warrant_digest_hex", dossier.warrant_digest_hex.as_str()),
        (
            "pinned_sentinel_component_digest",
            dossier.pinned_sentinel_component_digest.as_str(),
        ),
        (
            "pinned_closure_evaluator_component_digest",
            dossier.pinned_closure_evaluator_component_digest.as_str(),
        ),
        (
            "compiler_tool_component_digest",
            dossier.compiler_tool_component_digest.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }

    if dossier.native_tcb_digest != HORIZON_D_NATIVE_TCB_DIGEST_HEX {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "Horizon D requires the exact content-addressed 8-interface native TCB inventory digest",
        ));
    }
    if dossier.wit_package_digest != FACTORY_WIT_PACKAGE_DIGEST_HEX {
        return Err(ClosureError::new(
            "wit-package-drift-detected",
            "Horizon D requires the frozen wasm-biotic:factory@0.1.0 WIT package digest",
        ));
    }
    if dossier.root_certifier_key_id == dossier.delegated_certifier_key_id {
        return Err(ClosureError::new(
            "non-disjoint-delegated-certifier-key",
            "root_certifier_key_id and delegated_certifier_key_id must be distinct keys",
        ));
    }

    let mut distinct_graphs = BTreeSet::new();
    for g in [
        dossier.g0_graph_manifest_digest.as_str(),
        dossier.g1_graph_manifest_digest.as_str(),
        dossier.g2_graph_manifest_digest.as_str(),
        dossier.g3_graph_manifest_digest.as_str(),
        dossier.fault_injected_graph_manifest_digest.as_str(),
    ] {
        distinct_graphs.insert(g);
    }
    if dossier.graph_manifest_digest != dossier.g3_graph_manifest_digest
        || distinct_graphs.len() != 5
    {
        return Err(ClosureError::new(
            "invalid-horizon-d-lineage",
            "G0, G1, G2, G_fault, and G3 graph digests must be pairwise distinct with G3 as evaluated cohort",
        ));
    }

    let r16: R16ProgramSynthesisEvidenceV1 = load_verified_json(
        "r16_program_synthesis",
        &dossier.r16_program_synthesis,
        &mut resolve_blob,
    )?;
    validate_r16(&dossier, &r16)?;

    let r17: R17CaChainCtSctEgressEvidenceV1 = load_verified_json(
        "r17_ca_ct_egress",
        &dossier.r17_ca_ct_egress,
        &mut resolve_blob,
    )?;
    validate_r17(&dossier, &r17)?;

    let r18: R18DelegatedCertificationEvidenceV1 = load_verified_json(
        "r18_delegated_certification",
        &dossier.r18_delegated_certification,
        &mut resolve_blob,
    )?;
    validate_r18(&dossier, &r18)?;

    let r19: R19HorizonDClosureEvidenceV1 = load_verified_json(
        "r19_horizon_d_closure",
        &dossier.r19_horizon_d_closure,
        &mut resolve_blob,
    )?;
    validate_r19(&dossier, &r19)?;

    let mut blockers = Vec::new();
    for blocker in dossier.unresolved_blockers {
        if blocker.trim().is_empty() {
            return Err(ClosureError::new(
                "invalid-blocker",
                "unresolved_blockers must not contain blank entries",
            ));
        }
        blockers.push(format!("declared:{blocker}"));
    }
    blockers.sort();
    blockers.dedup();

    let decision = ClosureDecision {
        schema: HORIZON_D_DECISION_SCHEMA.to_string(),
        scope: HORIZON_D_SCOPE.to_string(),
        status: if blockers.is_empty() {
            DecisionStatus::Closed
        } else {
            DecisionStatus::NotYet
        },
        graph_manifest_digest: dossier.graph_manifest_digest,
        native_tcb_digest: dossier.native_tcb_digest,
        blockers,
        external_qualification_claimed: false,
    };
    serde_json::to_vec(&decision).map_err(|error| {
        ClosureError::new(
            "decision-serialization-failed",
            format!("cannot serialize Horizon D decision: {error}"),
        )
    })
}

fn validate_r16(
    dossier: &HorizonDDossierV1,
    r16: &R16ProgramSynthesisEvidenceV1,
) -> Result<(), ClosureError> {
    if r16.schema != R16_PROGRAM_SYNTHESIS_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r16-schema",
            format!("expected {R16_PROGRAM_SYNTHESIS_EVIDENCE_SCHEMA}"),
        ));
    }
    if r16.native_tcb_digest != dossier.native_tcb_digest
        || r16.compiler_tool_component_digest != dossier.compiler_tool_component_digest
    {
        return Err(ClosureError::new(
            "r16-binding-mismatch",
            "R16 evidence TCB or compiler-tool digest differs from dossier",
        ));
    }
    if r16.rustc_invocations_during_synthesis != 0
        || r16.wasm_tools_invocations_during_synthesis != 0
        || !r16.recursion_and_unbounded_loop_rejected_statically
    {
        return Err(ClosureError::new(
            "r16-synthesis-toolchain-or-static-verifier-failed",
            "R16 requires 0 rustc/wasm-tools invocations and static recursion/loop rejection",
        ));
    }
    if r16.species_results.len() < 3 {
        return Err(ClosureError::new(
            "r16-insufficient-species",
            "R16 requires at least 3 multi-function dynamic-heap ProgramIrV3 workloads",
        ));
    }
    let mut saw_tool = false;
    let mut saw_zero_import = false;
    let mut seen_ids = BTreeSet::new();
    for sp in &r16.species_results {
        validate_digest("r16.component_digest_hex", &sp.component_digest_hex)?;
        if sp.species_id.trim().is_empty() || !seen_ids.insert(sp.species_id.as_str()) {
            return Err(ClosureError::new(
                "r16-duplicate-species",
                "R16 species_id values must be unique and non-empty",
            ));
        }
        if sp.user_function_count == 0
            || !sp.synthesized_via_compiler_tool_in_wasm
            || !sp.wasm_tools_component_valid
            || sp.initial_memory_pages == 0
            || sp.max_memory_pages <= sp.initial_memory_pages
            || sp.wasm_size_bytes == 0
            || sp.wasmtime_fuel_consumed == 0
            || !sp.dynamic_heap_reallocation_verified
            || sp.public_cases_total == 0
            || sp.public_cases_passed != sp.public_cases_total
            || sp.holdout_cases_total == 0
            || sp.holdout_cases_passed != sp.holdout_cases_total
            || !sp.interpreter_and_wasmtime_outputs_identical
            || !sp.malformed_input_rejected_without_trap
            || !sp.cabi_post_arena_reset_verified
        {
            return Err(ClosureError::new(
                "r16-species-verification-failed",
                format!(
                    "R16 multi-function heap checks failed for '{}'",
                    sp.species_id
                ),
            ));
        }
        match sp.target_world.as_str() {
            "admitted-tool-component" if sp.observed_import_count == 1 => saw_tool = true,
            "pure-zero-import-task-component" if sp.observed_import_count == 0 => {
                saw_zero_import = true;
            }
            _ => {
                return Err(ClosureError::new(
                    "r16-world-import-violation",
                    format!(
                        "species '{}' world '{}' inconsistent with observed_import_count {}",
                        sp.species_id, sp.target_world, sp.observed_import_count
                    ),
                ));
            }
        }
    }
    if !saw_tool || !saw_zero_import {
        return Err(ClosureError::new(
            "r16-world-coverage-incomplete",
            "R16 must cover both admitted-tool-component and pure-zero-import-task-component",
        ));
    }
    Ok(())
}

fn validate_r17(
    dossier: &HorizonDDossierV1,
    r17: &R17CaChainCtSctEgressEvidenceV1,
) -> Result<(), ClosureError> {
    if r17.schema != R17_CA_CT_EGRESS_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r17-schema",
            format!("expected {R17_CA_CT_EGRESS_EVIDENCE_SCHEMA}"),
        ));
    }
    if r17.native_tcb_digest != dossier.native_tcb_digest {
        return Err(ClosureError::new(
            "r17-tcb-mismatch",
            "R17 native_tcb_digest differs from dossier",
        ));
    }
    for (field, val) in [
        (
            "local_rotation_constraint_digest_hex",
            r17.local_rotation_constraint_digest_hex.as_str(),
        ),
        (
            "local_pinned_intermediate_ca_spki_hex",
            r17.local_pinned_intermediate_ca_spki_hex.as_str(),
        ),
        ("local_leaf_a_spki_hex", r17.local_leaf_a_spki_hex.as_str()),
        (
            "local_leaf_b_rotated_spki_hex",
            r17.local_leaf_b_rotated_spki_hex.as_str(),
        ),
        (
            "live_openrouter_constraint_v2_digest_hex",
            r17.live_openrouter_constraint_v2_digest_hex.as_str(),
        ),
        (
            "live_openrouter_pinned_issuer_spki_hex",
            r17.live_openrouter_pinned_issuer_spki_hex.as_str(),
        ),
        (
            "accepted_envelope_signed_digest",
            r17.accepted_envelope_signed_digest.as_str(),
        ),
        (
            "accepted_prompt_body_digest_hex",
            r17.accepted_prompt_body_digest_hex.as_str(),
        ),
        (
            "accepted_response_body_digest_hex",
            r17.accepted_response_body_digest_hex.as_str(),
        ),
        (
            "accepted_effect_receipt_digest_hex",
            r17.accepted_effect_receipt_digest_hex.as_str(),
        ),
        (
            "accepted_component_digest_hex",
            r17.accepted_component_digest_hex.as_str(),
        ),
    ] {
        validate_digest(field, val)?;
    }

    if r17.local_leaf_spki_pins_count != 0
        || r17.local_leaf_a_spki_hex == r17.local_leaf_b_rotated_spki_hex
        || r17.local_min_distinct_ct_logs < 2
        || !r17.local_leaf_a_succeeded
        || !r17.local_leaf_b_rotated_succeeded_without_resigning
        || !r17.rogue_ca_with_cert_stuffing_rejected
        || !r17.missing_sct_extension_rejected
        || !r17.duplicate_log_scts_rejected
        || !r17.untrusted_log_scts_rejected
    {
        return Err(ClosureError::new(
            "r17-ca-ct-rotation-or-negative-control-failed",
            "R17 requires zero-leaf-pin leaf rotation under CA+CT and fail-closed rejection of rogue CA/bad SCTs",
        ));
    }

    if r17.live_openrouter_provider != "openrouter-chat-completions-v1"
        || r17.live_openrouter_destination_url != "https://openrouter.ai/api/v1/chat/completions"
        || r17.live_openrouter_model.trim().is_empty()
        || r17.accepted_proposal_id.trim().is_empty()
        || r17.live_openrouter_leaf_spki_pins_count != 0
        || r17.live_openrouter_verified_sct_log_count < 2
        || r17.live_cegis_turns_executed == 0
        || !r17.live_synthesized_program_ir_v3_valid
        || r17.initial_live_http_audit_entries == 0
        || r17.restart_replay_http_audit_entries != 0
        || r17.secret_bytes_leaked
    {
        return Err(ClosureError::new(
            "r17-live-openrouter-ca-ct-egress-failed",
            "R17 requires live TLS 1.3 OpenRouter ProgramIrV3 synthesis with 0 leaf pins, >=2 CT logs, 0 replay dispatches, and 0 secret leaks",
        ));
    }
    Ok(())
}

fn validate_r18(
    dossier: &HorizonDDossierV1,
    r18: &R18DelegatedCertificationEvidenceV1,
) -> Result<(), ClosureError> {
    if r18.schema != R18_DELEGATED_CERTIFICATION_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r18-schema",
            format!("expected {R18_DELEGATED_CERTIFICATION_EVIDENCE_SCHEMA}"),
        ));
    }
    if r18.native_tcb_digest != dossier.native_tcb_digest
        || r18.root_certifier_key_id != dossier.root_certifier_key_id
        || r18.delegated_certifier_key_id != dossier.delegated_certifier_key_id
        || r18.warrant_digest_hex != dossier.warrant_digest_hex
        || r18.lineage_anchor_graph_digest != dossier.g0_graph_manifest_digest
    {
        return Err(ClosureError::new(
            "r18-dossier-binding-mismatch",
            "R18 warrant, certifier key IDs, or G0 lineage anchor differs from dossier",
        ));
    }
    for (field, val) in [
        (
            "g1_certification_v2_digest_hex",
            r18.g1_certification_v2_digest_hex.as_str(),
        ),
        (
            "g2_certification_v2_digest_hex",
            r18.g2_certification_v2_digest_hex.as_str(),
        ),
        (
            "fault_certification_v2_digest_hex",
            r18.fault_certification_v2_digest_hex.as_str(),
        ),
        (
            "g3_certification_v2_digest_hex",
            r18.g3_certification_v2_digest_hex.as_str(),
        ),
    ] {
        validate_digest(field, val)?;
    }
    if !r18.root_private_key_retired_before_g1
        || !r18.certified_in_wasm_via_exchange_and_key_service
        || r18.network_calls_during_delegated_signing != 0
        || r18.g1_delegation_generation != 1
        || r18.g2_delegation_generation != 2
        || r18.fault_delegation_generation != 3
        || r18.g3_delegation_generation != 4
        || r18.max_delegated_generations < 4
    {
        return Err(ClosureError::new(
            "r18-delegated-custody-or-monotonic-generations-failed",
            "R18 requires retired root key, 0-network in-Wasm signing, and monotonic generations 1..=4",
        ));
    }
    if !r18.pinned_sentinel_mutation_rejected
        || !r18.pinned_evaluator_mutation_rejected
        || !r18.unauthorized_capability_addition_rejected
        || !r18.unauthorized_http_constraint_swap_rejected
        || !r18.generation_quota_overflow_rejected
        || !r18.forged_warrant_signature_rejected
        || !r18.non_monotonic_generation_rejected_in_wasm
    {
        return Err(ClosureError::new(
            "r18-attenuation-negative-controls-failed",
            "R18 requires all 7 capability-attenuation and escalation negative controls to fail closed",
        ));
    }
    Ok(())
}

fn validate_r19(
    dossier: &HorizonDDossierV1,
    r19: &R19HorizonDClosureEvidenceV1,
) -> Result<(), ClosureError> {
    if r19.schema != R19_HORIZON_D_CLOSURE_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r19-schema",
            format!("expected {R19_HORIZON_D_CLOSURE_EVIDENCE_SCHEMA}"),
        ));
    }
    if r19.native_tcb_digest != dossier.native_tcb_digest
        || r19.g0_graph_manifest_digest != dossier.g0_graph_manifest_digest
        || r19.g1_graph_manifest_digest != dossier.g1_graph_manifest_digest
        || r19.g2_graph_manifest_digest != dossier.g2_graph_manifest_digest
        || r19.g3_graph_manifest_digest != dossier.g3_graph_manifest_digest
        || r19.fault_injected_graph_manifest_digest != dossier.fault_injected_graph_manifest_digest
        || r19.warrant_digest_hex != dossier.warrant_digest_hex
        || r19.pinned_sentinel_component_digest != dossier.pinned_sentinel_component_digest
        || r19.pinned_closure_evaluator_component_digest
            != dossier.pinned_closure_evaluator_component_digest
    {
        return Err(ClosureError::new(
            "r19-lineage-or-guardian-mismatch",
            "R19 generational digests or pinned guardian digests differ from dossier",
        ));
    }
    if !r19.g0_root_v1_bootstrapped
        || !r19.g1_live_v3_synthesized_and_v2_self_certified_activated
        || !r19.g2_multi_fn_heap_in_wasm_composed_and_v2_self_certified_activated
        || !r19.fault_v2_self_certified_rolled_back_to_g2_by_pinned_sentinel
        || !r19.g3_assimilated_zero_import_v2_self_certified_activated
        || !r19.g3_http_transport_dropped_for_assimilated_organelle
        || !r19.g3_post_activation_six_worker_completed
        || !r19.g3_restart_durability_verified
        || !r19.independent_substrate_admitted_g0_g1_g2_g3
    {
        return Err(ClosureError::new(
            "r19-autonomous-closure-failed",
            "R19 autonomous self-certified G0 -> G1 -> G2 -> (G_fault rollback) -> G3 closure incomplete",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::sha256_hex;
    use alloc::collections::BTreeMap;

    fn d(ch: char) -> String {
        core::iter::repeat_n(ch, 64).collect()
    }

    fn store_json<T: Serialize>(
        store: &mut BTreeMap<String, Vec<u8>>,
        val: &T,
    ) -> EvidenceBlobPointer {
        let bytes = serde_json::to_vec(val).unwrap();
        let hex = sha256_hex(&bytes);
        let size = bytes.len() as u64;
        store.insert(hex.clone(), bytes);
        EvidenceBlobPointer {
            digest: hex,
            size_bytes: size,
            media_type: "application/json".to_string(),
        }
    }

    #[test]
    fn horizon_d_dossier_closes_when_all_four_gates_pass_and_fails_on_tamper() {
        let mut store = BTreeMap::new();
        let r16 = R16ProgramSynthesisEvidenceV1 {
            schema: R16_PROGRAM_SYNTHESIS_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: HORIZON_D_NATIVE_TCB_DIGEST_HEX.to_string(),
            compiler_tool_component_digest: d('c'),
            rustc_invocations_during_synthesis: 0,
            wasm_tools_invocations_during_synthesis: 0,
            recursion_and_unbounded_loop_rejected_statically: true,
            species_results: alloc::vec![
                R16ProgramSpeciesReportV1 {
                    species_id: "r16-token-frequency-histogram".to_string(),
                    target_world: "admitted-tool-component".to_string(),
                    component_digest_hex: d('1'),
                    user_function_count: 2,
                    synthesized_via_compiler_tool_in_wasm: true,
                    wasm_tools_component_valid: true,
                    observed_import_count: 1,
                    initial_memory_pages: 1,
                    max_memory_pages: 8,
                    wasm_size_bytes: 2800,
                    wasmtime_fuel_consumed: 15000,
                    dynamic_heap_reallocation_verified: true,
                    public_cases_passed: 3,
                    public_cases_total: 3,
                    holdout_cases_passed: 3,
                    holdout_cases_total: 3,
                    interpreter_and_wasmtime_outputs_identical: true,
                    malformed_input_rejected_without_trap: true,
                    cabi_post_arena_reset_verified: true,
                },
                R16ProgramSpeciesReportV1 {
                    species_id: "r16-sliding-window-iqr-detector".to_string(),
                    target_world: "admitted-tool-component".to_string(),
                    component_digest_hex: d('2'),
                    user_function_count: 2,
                    synthesized_via_compiler_tool_in_wasm: true,
                    wasm_tools_component_valid: true,
                    observed_import_count: 1,
                    initial_memory_pages: 1,
                    max_memory_pages: 8,
                    wasm_size_bytes: 2700,
                    wasmtime_fuel_consumed: 14000,
                    dynamic_heap_reallocation_verified: true,
                    public_cases_passed: 3,
                    public_cases_total: 3,
                    holdout_cases_passed: 3,
                    holdout_cases_total: 3,
                    interpreter_and_wasmtime_outputs_identical: true,
                    malformed_input_rejected_without_trap: true,
                    cabi_post_arena_reset_verified: true,
                },
                R16ProgramSpeciesReportV1 {
                    species_id: "r16-pure-dag-toposort-validator".to_string(),
                    target_world: "pure-zero-import-task-component".to_string(),
                    component_digest_hex: d('3'),
                    user_function_count: 1,
                    synthesized_via_compiler_tool_in_wasm: true,
                    wasm_tools_component_valid: true,
                    observed_import_count: 0,
                    initial_memory_pages: 1,
                    max_memory_pages: 4,
                    wasm_size_bytes: 2200,
                    wasmtime_fuel_consumed: 9000,
                    dynamic_heap_reallocation_verified: true,
                    public_cases_passed: 3,
                    public_cases_total: 3,
                    holdout_cases_passed: 3,
                    holdout_cases_total: 3,
                    interpreter_and_wasmtime_outputs_identical: true,
                    malformed_input_rejected_without_trap: true,
                    cabi_post_arena_reset_verified: true,
                },
            ],
        };
        let r17 = R17CaChainCtSctEgressEvidenceV1 {
            schema: R17_CA_CT_EGRESS_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: HORIZON_D_NATIVE_TCB_DIGEST_HEX.to_string(),
            local_rotation_constraint_digest_hex: d('4'),
            local_pinned_intermediate_ca_spki_hex: d('5'),
            local_leaf_a_spki_hex: d('6'),
            local_leaf_b_rotated_spki_hex: d('7'),
            local_leaf_spki_pins_count: 0,
            local_min_distinct_ct_logs: 2,
            local_leaf_a_succeeded: true,
            local_leaf_b_rotated_succeeded_without_resigning: true,
            rogue_ca_with_cert_stuffing_rejected: true,
            missing_sct_extension_rejected: true,
            duplicate_log_scts_rejected: true,
            untrusted_log_scts_rejected: true,
            live_openrouter_constraint_v2_digest_hex: d('8'),
            live_openrouter_pinned_issuer_spki_hex: d('9'),
            live_openrouter_leaf_spki_pins_count: 0,
            live_openrouter_verified_sct_log_count: 2,
            live_openrouter_provider: "openrouter-chat-completions-v1".to_string(),
            live_openrouter_destination_url: "https://openrouter.ai/api/v1/chat/completions"
                .to_string(),
            live_openrouter_model: "openai/gpt-4o-mini".to_string(),
            live_cegis_turns_executed: 1,
            live_synthesized_program_ir_v3_valid: true,
            accepted_proposal_id: "hd-r17-turn-1".to_string(),
            accepted_envelope_signed_digest: d('a'),
            accepted_prompt_body_digest_hex: d('b'),
            accepted_response_body_digest_hex: d('c'),
            accepted_effect_receipt_digest_hex: d('d'),
            accepted_component_digest_hex: d('e'),
            initial_live_http_audit_entries: 1,
            restart_replay_http_audit_entries: 0,
            secret_bytes_leaked: false,
        };
        let r18 = R18DelegatedCertificationEvidenceV1 {
            schema: R18_DELEGATED_CERTIFICATION_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: HORIZON_D_NATIVE_TCB_DIGEST_HEX.to_string(),
            root_certifier_key_id: d('a'),
            delegated_certifier_key_id: d('b'),
            warrant_digest_hex: d('f'),
            lineage_anchor_graph_digest: d('0'),
            max_delegated_generations: 6,
            root_private_key_retired_before_g1: true,
            certified_in_wasm_via_exchange_and_key_service: true,
            network_calls_during_delegated_signing: 0,
            g1_delegation_generation: 1,
            g1_certification_v2_digest_hex: d('1'),
            g2_delegation_generation: 2,
            g2_certification_v2_digest_hex: d('2'),
            fault_delegation_generation: 3,
            fault_certification_v2_digest_hex: d('3'),
            g3_delegation_generation: 4,
            g3_certification_v2_digest_hex: d('4'),
            pinned_sentinel_mutation_rejected: true,
            pinned_evaluator_mutation_rejected: true,
            unauthorized_capability_addition_rejected: true,
            unauthorized_http_constraint_swap_rejected: true,
            generation_quota_overflow_rejected: true,
            forged_warrant_signature_rejected: true,
            non_monotonic_generation_rejected_in_wasm: true,
        };
        let r19 = R19HorizonDClosureEvidenceV1 {
            schema: R19_HORIZON_D_CLOSURE_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: HORIZON_D_NATIVE_TCB_DIGEST_HEX.to_string(),
            g0_graph_manifest_digest: d('0'),
            g1_graph_manifest_digest: d('1'),
            g2_graph_manifest_digest: d('2'),
            g3_graph_manifest_digest: d('3'),
            fault_injected_graph_manifest_digest: d('4'),
            warrant_digest_hex: d('f'),
            pinned_sentinel_component_digest: d('5'),
            pinned_closure_evaluator_component_digest: d('6'),
            g0_root_v1_bootstrapped: true,
            g1_live_v3_synthesized_and_v2_self_certified_activated: true,
            g2_multi_fn_heap_in_wasm_composed_and_v2_self_certified_activated: true,
            fault_v2_self_certified_rolled_back_to_g2_by_pinned_sentinel: true,
            g3_assimilated_zero_import_v2_self_certified_activated: true,
            g3_http_transport_dropped_for_assimilated_organelle: true,
            g3_post_activation_six_worker_completed: true,
            g3_restart_durability_verified: true,
            independent_substrate_admitted_g0_g1_g2_g3: true,
        };
        let p16 = store_json(&mut store, &r16);
        let p17 = store_json(&mut store, &r17);
        let p18 = store_json(&mut store, &r18);
        let p19 = store_json(&mut store, &r19);

        let dossier = HorizonDDossierV1 {
            schema: HORIZON_D_DOSSIER_SCHEMA.to_string(),
            graph_manifest_digest: d('3'),
            g0_graph_manifest_digest: d('0'),
            g1_graph_manifest_digest: d('1'),
            g2_graph_manifest_digest: d('2'),
            g3_graph_manifest_digest: d('3'),
            fault_injected_graph_manifest_digest: d('4'),
            native_tcb_digest: HORIZON_D_NATIVE_TCB_DIGEST_HEX.to_string(),
            wit_package_digest: FACTORY_WIT_PACKAGE_DIGEST_HEX.to_string(),
            root_certifier_key_id: d('a'),
            delegated_certifier_key_id: d('b'),
            warrant_digest_hex: d('f'),
            pinned_sentinel_component_digest: d('5'),
            pinned_closure_evaluator_component_digest: d('6'),
            compiler_tool_component_digest: d('c'),
            r16_program_synthesis: p16,
            r17_ca_ct_egress: p17,
            r18_delegated_certification: p18,
            r19_horizon_d_closure: p19,
            unresolved_blockers: Vec::new(),
        };
        let out_bytes =
            evaluate_horizon_d_with_resolver(&serde_json::to_vec(&dossier).unwrap(), |ptr| {
                Ok(store[&ptr.digest].clone())
            })
            .unwrap();
        let decision: ClosureDecision = serde_json::from_slice(&out_bytes).unwrap();
        assert_eq!(decision.status, DecisionStatus::Closed);
        assert_eq!(decision.schema, HORIZON_D_DECISION_SCHEMA);
        assert!(!decision.external_qualification_claimed);

        let mut bad = dossier;
        bad.delegated_certifier_key_id = bad.root_certifier_key_id.clone();
        let err = evaluate_horizon_d_with_resolver(&serde_json::to_vec(&bad).unwrap(), |ptr| {
            Ok(store[&ptr.digest].clone())
        })
        .unwrap_err();
        assert_eq!(err.code, "non-disjoint-delegated-certifier-key");
    }
}
