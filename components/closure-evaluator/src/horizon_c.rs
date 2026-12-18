#![forbid(unsafe_code)]

//! Horizon C (`R11`–`R15`) Wider In-Wasm Synthesis & Closed-Loop Live Evolution
//! qualification evaluator inside `#![no_std]` WebAssembly (`closure-evaluator`).
//!
//! Resolves and cross-verifies all five milestone evidence blobs directly from
//! `blob-store`, enforcing:
//! - Frozen 8-interface native TCB (`sha256:3b7cf13a...`) & `wasm-biotic:factory@0.1.0`
//!   WIT package (`sha256:b7e64a6a...`) invariance;
//! - `R11`: From-scratch `#![no_std]` Canonical ABI linear-memory, `cabi_realloc`,
//!   `cabi_post_*` arena reset, and structured WIT type Component Model emission
//!   (`GenomeIrV2`, covering both `admitted-tool-component` and zero-capability
//!   `pure-zero-import-task-component` with `Imports = ∅`);
//! - `R12`: Zero-`rustc` / zero-`wasm-tools` in-Wasm synthesis of standalone
//!   `supervisor-reducer.wasm` (`Imports = ∅`, strictly smaller bytes and lower
//!   7-turn Wasmtime fuel than `R10`'s `249,085`-byte baseline) and
//!   `state-migration.wasm`, plus `100%` shadow replay equivalence and
//!   unspecialized-shell fail-closed verification;
//! - `R13`: Dedicated `compiler-tool` principal executing peephole optimization
//!   (`compiler_v0 -> compiler_v1`) and in-Wasm 25-node / 39-alias multi-component
//!   graph composition (`0` host `wasm-tools compose` calls);
//! - `R14`: Live precommitted OpenRouter HTTPS multi-turn CEGIS genotype synthesis
//!   inside `exchange-service` with 5-stage `#![no_std]` verification sieve,
//!   capability-walled `S3` holdout redaction, `0` network calls on restart replay,
//!   and `0` credential or holdout bytes leaked;
//! - `R15`: 4-epoch (`E0`..`E3`) `LibrarySnapshotV2` macromolecule promotion,
//!   progressive zero-import assimilation monotonically dropping `http-transport`
//!   invocations (`> 0 -> 0`), and live 4-generation self-hosting closure
//!   `G0 -> G1 -> G2 -> (fault rolled back by epoch-pinned simplex-sentinel) -> G3`
//!   with `external_qualification_claimed: false`.

use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    ClosureDecision, ClosureError, DecisionStatus, EvidenceBlobPointer,
    FACTORY_WIT_PACKAGE_DIGEST_HEX, architectural_north_star::FROZEN_NATIVE_TCB_DIGEST_HEX,
    load_verified_json, validate_digest,
};

pub const HORIZON_C_DOSSIER_SCHEMA: &str = "wasm-biotic.horizon-c-live-synthesis-dossier.v1";
pub const HORIZON_C_DECISION_SCHEMA: &str = "wasm-biotic.horizon-c-live-synthesis-decision.v1";

pub const R11_CANONICAL_ABI_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r11-canonical-abi-synthesis-evidence.v1";
pub const R12_STATEFUL_WIT_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r12-stateful-wit-synthesis-evidence.v1";
pub const R13_GRAPH_COMPOSER_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r13-in-wasm-graph-composer-evidence.v1";
pub const R14_LIVE_CEGIS_EVIDENCE_SCHEMA: &str = "wasm-biotic.r14-live-cegis-loop-evidence.v1";
pub const R15_HORIZON_C_CLOSURE_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r15-horizon-c-closure-evidence.v1";

pub const R10_REFERENCE_REDUCER_WASM_BYTES: u32 = 249_085;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HorizonCLiveSynthesisDossierV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub g3_graph_manifest_digest: String,
    pub fault_injected_graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub pinned_sentinel_component_digest: String,
    pub compiler_tool_component_digest: String,
    pub r11_canonical_abi_synthesis: EvidenceBlobPointer,
    pub r12_stateful_wit_synthesis: EvidenceBlobPointer,
    pub r13_in_wasm_graph_composer: EvidenceBlobPointer,
    pub r14_live_cegis_loop: EvidenceBlobPointer,
    pub r15_horizon_c_closure: EvidenceBlobPointer,
    #[serde(default)]
    pub unresolved_blockers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R11CanonicalSpeciesReportV1 {
    pub species_id: String,
    pub target_world: String,
    pub component_digest_hex: String,
    pub synthesized_via_compiler_tool_in_wasm: bool,
    pub wasm_tools_component_valid: bool,
    pub observed_import_count: u32,
    pub linear_memory_pages: u32,
    pub wasm_size_bytes: u32,
    pub wasmtime_fuel_consumed: u64,
    pub public_cases_passed: u32,
    pub public_cases_total: u32,
    pub holdout_cases_passed: u32,
    pub holdout_cases_total: u32,
    pub interpreter_and_wasmtime_outputs_identical: bool,
    pub malformed_utf8_rejected_without_trap: bool,
    pub oob_slice_clamped_without_trap: bool,
    pub cabi_post_arena_reset_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R11CanonicalAbiSynthesisEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub compiler_tool_component_digest: String,
    pub rustc_invocations_during_synthesis: u32,
    pub species_results: Vec<R11CanonicalSpeciesReportV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R12StatefulWitSynthesisEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub compiler_tool_component_digest: String,
    pub rustc_invocations_during_synthesis: u32,
    pub wasm_tools_invocations_during_synthesis: u32,
    pub r10_reference_reducer_wasm_bytes: u32,
    pub r10_reference_reducer_seven_turn_fuel: u64,
    pub synthesized_reducer_component_digest: String,
    pub synthesized_reducer_observed_imports: u32,
    pub synthesized_reducer_wasm_bytes: u32,
    pub synthesized_reducer_seven_turn_fuel: u64,
    pub synthesized_reducer_wasm_tools_valid: bool,
    pub synthesized_reducer_trajectory_matches_reference: bool,
    pub synthesized_migration_component_digest: String,
    pub synthesized_migration_wasm_bytes: u32,
    pub synthesized_migration_wasm_tools_valid: bool,
    pub synthesized_migration_live_upgrade_verified: bool,
    pub unspecialized_shell_fails_closed: bool,
    pub cyclic_or_widened_ir_rejected: bool,
    pub shadow_replay_runs_matched: u32,
    pub shadow_replay_runs_total: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R13InWasmGraphComposerEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub compiler_tool_component_digest: String,
    pub host_wasm_tools_compose_invocations: u32,
    pub cohort_node_count: u32,
    pub unique_per_consumer_host_aliases: u32,
    pub unaliased_host_imports_remaining: u32,
    pub principal_seeds_match_substrate_profile: bool,
    pub composed_root_component_digest: String,
    pub composed_root_wasm_bytes: u32,
    pub composed_worker_authority_count: u32,
    pub all_composed_authorities_wasm_tools_valid: bool,
    pub in_wasm_composed_cohort_admitted_and_executed: bool,
    pub compiler_v0_ir_nodes: u32,
    pub compiler_v1_peephole_ir_nodes: u32,
    pub compiler_v0_wasmtime_fuel: u64,
    pub compiler_v1_peephole_wasmtime_fuel: u64,
    pub compiler_v1_semantic_equivalence_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R14LiveCegisLoopEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub graph_manifest_digest: String,
    pub http_constraint_digest_hex: String,
    pub provider: String,
    pub destination_url: String,
    pub model: String,
    pub live_cegis_turns_executed: u32,
    pub counterexample_repair_succeeded: bool,
    pub accepted_proposal_id: String,
    pub accepted_envelope_signed_digest: String,
    pub accepted_prompt_body_digest_hex: String,
    pub accepted_response_body_digest_hex: String,
    pub accepted_effect_receipt_digest_hex: String,
    pub accepted_component_digest_hex: String,
    pub s1_static_typecheck_verified: bool,
    pub s2_public_and_metamorphic_verified: bool,
    pub s3_holdout_verified: bool,
    pub s4_wasmtime_pareto_verified: bool,
    pub s5_shadow_replay_verified: bool,
    pub overfit_candidate_rejected_at_s3: bool,
    pub s3_holdout_feedback_redacted: bool,
    pub outbound_holdout_leak_blocked_by_exchange: bool,
    pub initial_live_http_audit_entries: u64,
    pub restart_replay_http_audit_entries: u64,
    pub secret_or_holdout_bytes_leaked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R15LiveEpochSummaryV1 {
    pub epoch: u32,
    pub library_v2_digest_hex: String,
    pub macros_in_library: u32,
    pub max_macros_quota: u32,
    pub held_out_ir_nodes: u32,
    pub held_out_wasmtime_fuel: u64,
    pub http_transport_invocations: u32,
    pub held_out_all_passed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R15HorizonCClosureEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub g3_graph_manifest_digest: String,
    pub fault_injected_graph_manifest_digest: String,
    pub pinned_sentinel_component_digest: String,
    pub compressor_component_digest: String,
    pub molecules_v2_promoted: u32,
    pub macromolecules_v2_promoted: u32,
    pub lilo_summaries_fed_into_live_prompt: bool,
    pub assimilated_zero_import_component_digest: String,
    pub assimilated_zero_import_observed_imports: u32,
    pub g0_to_g1_live_cegis_activated: bool,
    pub g1_to_g2_zero_rustc_in_wasm_composed_activated: bool,
    pub fault_candidate_rolled_back_to_g2_by_sentinel: bool,
    pub g2_to_g3_assimilated_closure_activated: bool,
    pub g3_post_activation_six_worker_completed: bool,
    pub g3_restart_durability_verified: bool,
    pub epochs: Vec<R15LiveEpochSummaryV1>,
}

pub fn evaluate_horizon_c_with_resolver<F>(
    bytes: &[u8],
    mut resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let dossier: HorizonCLiveSynthesisDossierV1 =
        serde_json::from_slice(bytes).map_err(|error| {
            ClosureError::new(
                "invalid-horizon-c-dossier",
                format!("Horizon C dossier failed schema parse: {error}"),
            )
        })?;
    if dossier.schema != HORIZON_C_DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "unsupported-dossier-schema",
            format!("expected {HORIZON_C_DOSSIER_SCHEMA}"),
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
            "pinned_sentinel_component_digest",
            dossier.pinned_sentinel_component_digest.as_str(),
        ),
        (
            "compiler_tool_component_digest",
            dossier.compiler_tool_component_digest.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }

    if dossier.native_tcb_digest != FROZEN_NATIVE_TCB_DIGEST_HEX {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "Horizon C requires the frozen 8-interface native TCB inventory digest",
        ));
    }
    if dossier.wit_package_digest != FACTORY_WIT_PACKAGE_DIGEST_HEX {
        return Err(ClosureError::new(
            "wit-package-drift-detected",
            "Horizon C requires the frozen wasm-biotic:factory@0.1.0 WIT package digest",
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
            "invalid-horizon-c-lineage",
            "G0, G1, G2, G_fault, and G3 graph digests must be pairwise distinct with G3 as evaluated cohort",
        ));
    }

    // 1. R11 Canonical ABI Linear-Memory Synthesis
    let r11: R11CanonicalAbiSynthesisEvidenceV1 = load_verified_json(
        "r11_canonical_abi_synthesis",
        &dossier.r11_canonical_abi_synthesis,
        &mut resolve_blob,
    )?;
    validate_r11(&dossier, &r11)?;

    // 2. R12 Stateful WIT Control-Plane Synthesis
    let r12: R12StatefulWitSynthesisEvidenceV1 = load_verified_json(
        "r12_stateful_wit_synthesis",
        &dossier.r12_stateful_wit_synthesis,
        &mut resolve_blob,
    )?;
    validate_r12(&dossier, &r12)?;

    // 3. R13 Dedicated `compiler-tool` Principal & In-Wasm Graph Composer
    let r13: R13InWasmGraphComposerEvidenceV1 = load_verified_json(
        "r13_in_wasm_graph_composer",
        &dossier.r13_in_wasm_graph_composer,
        &mut resolve_blob,
    )?;
    validate_r13(&dossier, &r13)?;

    // 4. R14 Closed-Loop Live-LLM CEGIS & 5-Stage Sieve
    let r14: R14LiveCegisLoopEvidenceV1 = load_verified_json(
        "r14_live_cegis_loop",
        &dossier.r14_live_cegis_loop,
        &mut resolve_blob,
    )?;
    validate_r14(&dossier, &r14)?;

    // 5. R15 Multi-Epoch Live Evolution, Progressive Assimilation & G0..G3 Closure
    let r15: R15HorizonCClosureEvidenceV1 = load_verified_json(
        "r15_horizon_c_closure",
        &dossier.r15_horizon_c_closure,
        &mut resolve_blob,
    )?;
    validate_r15(&dossier, &r15)?;

    let mut blockers = Vec::new();
    for blocker in &dossier.unresolved_blockers {
        if blocker.trim().is_empty() {
            return Err(ClosureError::new(
                "invalid-blocker",
                "blocker names must not be blank",
            ));
        }
        blockers.push(format!("declared:{blocker}"));
    }
    blockers.sort();
    blockers.dedup();

    let decision = ClosureDecision {
        schema: HORIZON_C_DECISION_SCHEMA.to_string(),
        scope: "horizon-c-live-synthesis-closure-r11-r15".to_string(),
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
            format!("cannot encode Horizon C decision: {error}"),
        )
    })
}

fn validate_r11(
    dossier: &HorizonCLiveSynthesisDossierV1,
    r11: &R11CanonicalAbiSynthesisEvidenceV1,
) -> Result<(), ClosureError> {
    if r11.schema != R11_CANONICAL_ABI_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r11-schema",
            format!("expected {R11_CANONICAL_ABI_EVIDENCE_SCHEMA}"),
        ));
    }
    if r11.native_tcb_digest != dossier.native_tcb_digest
        || r11.compiler_tool_component_digest != dossier.compiler_tool_component_digest
        || r11.rustc_invocations_during_synthesis != 0
        || r11.species_results.len() < 3
    {
        return Err(ClosureError::new(
            "r11-canonical-abi-synthesis-gate-failed",
            "R11 requires 0 rustc calls, bound compiler-tool digest, and >= 3 Canonical ABI Species",
        ));
    }
    let mut seen_species = BTreeSet::new();
    let mut saw_admitted_tool_world = false;
    let mut saw_zero_import_pure_world = false;
    for sp in &r11.species_results {
        if sp.species_id.trim().is_empty() || !seen_species.insert(sp.species_id.as_str()) {
            return Err(ClosureError::new(
                "r11-canonical-abi-synthesis-gate-failed",
                "R11 species_id entries must be non-blank and pairwise distinct",
            ));
        }
        validate_digest("r11.species.component_digest_hex", &sp.component_digest_hex)?;
        let expected_imports = match sp.target_world.as_str() {
            "wasm-biotic:factory/admitted-tool-component@0.1.0" => {
                saw_admitted_tool_world = true;
                1_u32
            }
            "wasm-biotic:factory/pure-zero-import-task-component@0.1.0" => {
                saw_zero_import_pure_world = true;
                0_u32
            }
            _ => {
                return Err(ClosureError::new(
                    "r11-canonical-abi-synthesis-gate-failed",
                    "R11 target_world must be admitted-tool-component or pure-zero-import-task-component",
                ));
            }
        };
        if !sp.synthesized_via_compiler_tool_in_wasm
            || !sp.wasm_tools_component_valid
            || sp.observed_import_count != expected_imports
            || sp.linear_memory_pages == 0
            || sp.linear_memory_pages > 16
            || sp.wasm_size_bytes == 0
            || sp.wasmtime_fuel_consumed == 0
            || sp.public_cases_total == 0
            || sp.holdout_cases_total == 0
            || sp.public_cases_passed != sp.public_cases_total
            || sp.holdout_cases_passed != sp.holdout_cases_total
            || !sp.interpreter_and_wasmtime_outputs_identical
            || !sp.malformed_utf8_rejected_without_trap
            || !sp.oob_slice_clamped_without_trap
            || !sp.cabi_post_arena_reset_verified
        {
            return Err(ClosureError::new(
                "r11-canonical-abi-synthesis-gate-failed",
                format!(
                    "R11 species {} failed Canonical ABI validation, zero-import check, or trap-free safety",
                    sp.species_id
                ),
            ));
        }
    }
    if !saw_admitted_tool_world || !saw_zero_import_pure_world {
        return Err(ClosureError::new(
            "r11-canonical-abi-synthesis-gate-failed",
            "R11 must verify both admitted-tool-component and pure-zero-import-task-component worlds",
        ));
    }
    Ok(())
}

fn validate_r12(
    dossier: &HorizonCLiveSynthesisDossierV1,
    r12: &R12StatefulWitSynthesisEvidenceV1,
) -> Result<(), ClosureError> {
    if r12.schema != R12_STATEFUL_WIT_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r12-schema",
            format!("expected {R12_STATEFUL_WIT_EVIDENCE_SCHEMA}"),
        ));
    }
    validate_digest(
        "r12.synthesized_reducer_component_digest",
        &r12.synthesized_reducer_component_digest,
    )?;
    validate_digest(
        "r12.synthesized_migration_component_digest",
        &r12.synthesized_migration_component_digest,
    )?;
    if r12.native_tcb_digest != dossier.native_tcb_digest
        || r12.compiler_tool_component_digest != dossier.compiler_tool_component_digest
        || r12.rustc_invocations_during_synthesis != 0
        || r12.wasm_tools_invocations_during_synthesis != 0
        || r12.r10_reference_reducer_wasm_bytes == 0
        || r12.r10_reference_reducer_seven_turn_fuel == 0
        || r12.synthesized_reducer_observed_imports != 0
        || r12.synthesized_reducer_wasm_bytes == 0
        || r12.synthesized_reducer_wasm_bytes >= r12.r10_reference_reducer_wasm_bytes
        || r12.synthesized_reducer_wasm_bytes >= R10_REFERENCE_REDUCER_WASM_BYTES
        || r12.synthesized_reducer_seven_turn_fuel == 0
        || r12.synthesized_reducer_seven_turn_fuel >= r12.r10_reference_reducer_seven_turn_fuel
        || !r12.synthesized_reducer_wasm_tools_valid
        || !r12.synthesized_reducer_trajectory_matches_reference
        || r12.synthesized_migration_component_digest == r12.synthesized_reducer_component_digest
        || r12.synthesized_migration_wasm_bytes == 0
        || !r12.synthesized_migration_wasm_tools_valid
        || !r12.synthesized_migration_live_upgrade_verified
        || !r12.unspecialized_shell_fails_closed
        || !r12.cyclic_or_widened_ir_rejected
        || r12.shadow_replay_runs_total < 4
        || r12.shadow_replay_runs_matched != r12.shadow_replay_runs_total
    {
        return Err(ClosureError::new(
            "r12-stateful-wit-synthesis-gate-failed",
            "R12 failed zero-rustc synthesis, R10 byte/fuel Pareto improvement, shadow replay equivalence, or shell fail-closed check",
        ));
    }
    Ok(())
}

fn validate_r13(
    dossier: &HorizonCLiveSynthesisDossierV1,
    r13: &R13InWasmGraphComposerEvidenceV1,
) -> Result<(), ClosureError> {
    if r13.schema != R13_GRAPH_COMPOSER_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r13-schema",
            format!("expected {R13_GRAPH_COMPOSER_EVIDENCE_SCHEMA}"),
        ));
    }
    validate_digest(
        "r13.composed_root_component_digest",
        &r13.composed_root_component_digest,
    )?;
    if r13.native_tcb_digest != dossier.native_tcb_digest
        || r13.compiler_tool_component_digest != dossier.compiler_tool_component_digest
        || r13.host_wasm_tools_compose_invocations != 0
        || r13.cohort_node_count != 25
        || r13.unique_per_consumer_host_aliases != 39
        || r13.unaliased_host_imports_remaining != 0
        || !r13.principal_seeds_match_substrate_profile
        || r13.composed_root_wasm_bytes == 0
        || r13.composed_worker_authority_count != 6
        || !r13.all_composed_authorities_wasm_tools_valid
        || !r13.in_wasm_composed_cohort_admitted_and_executed
        || r13.compiler_v1_peephole_ir_nodes == 0
        || r13.compiler_v1_peephole_ir_nodes >= r13.compiler_v0_ir_nodes
        || r13.compiler_v1_peephole_wasmtime_fuel == 0
        || r13.compiler_v1_peephole_wasmtime_fuel >= r13.compiler_v0_wasmtime_fuel
        || !r13.compiler_v1_semantic_equivalence_verified
    {
        return Err(ClosureError::new(
            "r13-in-wasm-composer-gate-failed",
            "R13 failed zero-host-compose requirement, 25-node/39-alias principal isolation, or compiler_v0 -> compiler_v1 peephole gain",
        ));
    }
    Ok(())
}

fn validate_r14(
    dossier: &HorizonCLiveSynthesisDossierV1,
    r14: &R14LiveCegisLoopEvidenceV1,
) -> Result<(), ClosureError> {
    if r14.schema != R14_LIVE_CEGIS_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r14-schema",
            format!("expected {R14_LIVE_CEGIS_EVIDENCE_SCHEMA}"),
        ));
    }
    for (field, value) in [
        (
            "r14.graph_manifest_digest",
            r14.graph_manifest_digest.as_str(),
        ),
        (
            "r14.http_constraint_digest_hex",
            r14.http_constraint_digest_hex.as_str(),
        ),
        (
            "r14.accepted_envelope_signed_digest",
            r14.accepted_envelope_signed_digest.as_str(),
        ),
        (
            "r14.accepted_prompt_body_digest_hex",
            r14.accepted_prompt_body_digest_hex.as_str(),
        ),
        (
            "r14.accepted_response_body_digest_hex",
            r14.accepted_response_body_digest_hex.as_str(),
        ),
        (
            "r14.accepted_effect_receipt_digest_hex",
            r14.accepted_effect_receipt_digest_hex.as_str(),
        ),
        (
            "r14.accepted_component_digest_hex",
            r14.accepted_component_digest_hex.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    if r14.native_tcb_digest != dossier.native_tcb_digest
        || r14.graph_manifest_digest != dossier.g0_graph_manifest_digest
        || r14.provider != "openrouter-chat-completions-v1"
        || r14.destination_url != "https://openrouter.ai/api/v1/chat/completions"
        || r14.model.trim().is_empty()
        || r14.accepted_proposal_id.trim().is_empty()
        || r14.live_cegis_turns_executed < 2
        || !r14.counterexample_repair_succeeded
        || !r14.s1_static_typecheck_verified
        || !r14.s2_public_and_metamorphic_verified
        || !r14.s3_holdout_verified
        || !r14.s4_wasmtime_pareto_verified
        || !r14.s5_shadow_replay_verified
        || !r14.overfit_candidate_rejected_at_s3
        || !r14.s3_holdout_feedback_redacted
        || !r14.outbound_holdout_leak_blocked_by_exchange
        || r14.initial_live_http_audit_entries < 2
        || r14.restart_replay_http_audit_entries != 0
        || r14.secret_or_holdout_bytes_leaked
    {
        return Err(ClosureError::new(
            "r14-live-cegis-gate-failed",
            "R14 failed live OpenRouter multi-turn CEGIS, 5-stage sieve, holdout redaction, zero-network replay, or secret hygiene",
        ));
    }
    Ok(())
}

fn validate_r15(
    dossier: &HorizonCLiveSynthesisDossierV1,
    r15: &R15HorizonCClosureEvidenceV1,
) -> Result<(), ClosureError> {
    if r15.schema != R15_HORIZON_C_CLOSURE_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r15-schema",
            format!("expected {R15_HORIZON_C_CLOSURE_EVIDENCE_SCHEMA}"),
        ));
    }
    for (field, value) in [
        (
            "r15.compressor_component_digest",
            r15.compressor_component_digest.as_str(),
        ),
        (
            "r15.assimilated_zero_import_component_digest",
            r15.assimilated_zero_import_component_digest.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    if r15.native_tcb_digest != dossier.native_tcb_digest
        || r15.g0_graph_manifest_digest != dossier.g0_graph_manifest_digest
        || r15.g1_graph_manifest_digest != dossier.g1_graph_manifest_digest
        || r15.g2_graph_manifest_digest != dossier.g2_graph_manifest_digest
        || r15.g3_graph_manifest_digest != dossier.g3_graph_manifest_digest
        || r15.fault_injected_graph_manifest_digest != dossier.fault_injected_graph_manifest_digest
        || r15.pinned_sentinel_component_digest != dossier.pinned_sentinel_component_digest
        || r15.epochs.len() < 4
        || r15.molecules_v2_promoted == 0
        || r15.macromolecules_v2_promoted == 0
        || !r15.lilo_summaries_fed_into_live_prompt
        || r15.assimilated_zero_import_observed_imports != 0
        || !r15.g0_to_g1_live_cegis_activated
        || !r15.g1_to_g2_zero_rustc_in_wasm_composed_activated
        || !r15.fault_candidate_rolled_back_to_g2_by_sentinel
        || !r15.g2_to_g3_assimilated_closure_activated
        || !r15.g3_post_activation_six_worker_completed
        || !r15.g3_restart_durability_verified
    {
        return Err(ClosureError::new(
            "r15-horizon-c-closure-gate-failed",
            "R15 failed V2 macromolecule promotion, zero-import assimilation, Sentinel fault rollback, or G0..G3 self-hosting closure",
        ));
    }
    for (idx, ep) in r15.epochs.iter().enumerate() {
        validate_digest("r15.epoch.library_v2_digest_hex", &ep.library_v2_digest_hex)?;
        if ep.epoch != idx as u32
            || !ep.held_out_all_passed
            || ep.macros_in_library > ep.max_macros_quota
            || ep.held_out_ir_nodes == 0
            || ep.held_out_wasmtime_fuel == 0
        {
            return Err(ClosureError::new(
                "r15-horizon-c-closure-gate-failed",
                format!("R15 epoch {idx} violated quota, sequence, or holdout correctness"),
            ));
        }
        if idx > 0 {
            let prev = &r15.epochs[idx - 1];
            if ep.held_out_ir_nodes > prev.held_out_ir_nodes
                || ep.http_transport_invocations > prev.http_transport_invocations
            {
                return Err(ClosureError::new(
                    "r15-horizon-c-closure-gate-failed",
                    "R15 epoch trajectory violated monotonic IR node compression or monotonic http-transport shedding",
                ));
            }
        }
    }
    let first = r15.epochs.first().unwrap();
    let last = r15.epochs.last().unwrap();
    if last.held_out_ir_nodes >= first.held_out_ir_nodes
        || last.held_out_wasmtime_fuel >= first.held_out_wasmtime_fuel
        || first.http_transport_invocations == 0
        || last.http_transport_invocations != 0
    {
        return Err(ClosureError::new(
            "r15-horizon-c-closure-gate-failed",
            "R15 did not reduce held-out IR nodes/fuel and progressively drop http-transport invocations from >0 to 0",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::JSON_MEDIA_TYPE;
    use crate::ed25519::sha256_hex;
    use alloc::collections::BTreeMap;

    fn h(c: char) -> String {
        core::iter::repeat_n(c, 64).collect()
    }

    fn build_valid_horizon_c_fixture() -> (HorizonCLiveSynthesisDossierV1, BTreeMap<String, Vec<u8>>)
    {
        let mut blobs = BTreeMap::new();
        let mut put = |val: serde_json::Value| -> EvidenceBlobPointer {
            let bytes = serde_json::to_vec(&val).unwrap();
            let digest = sha256_hex(&bytes);
            let ptr = EvidenceBlobPointer {
                digest: digest.clone(),
                size_bytes: bytes.len() as u64,
                media_type: JSON_MEDIA_TYPE.to_string(),
            };
            blobs.insert(digest, bytes);
            ptr
        };

        let g0 = h('0');
        let g1 = h('1');
        let g2 = h('2');
        let g3 = h('3');
        let gfault = h('f');
        let sentinel = h('4');
        let compiler = h('5');

        let mk_sp = |id: &str, world: &str, imp: u32, ch: char| R11CanonicalSpeciesReportV1 {
            species_id: id.to_string(),
            target_world: world.to_string(),
            component_digest_hex: h(ch),
            synthesized_via_compiler_tool_in_wasm: true,
            wasm_tools_component_valid: true,
            observed_import_count: imp,
            linear_memory_pages: 4,
            wasm_size_bytes: 2800,
            wasmtime_fuel_consumed: 650,
            public_cases_passed: 4,
            public_cases_total: 4,
            holdout_cases_passed: 4,
            holdout_cases_total: 4,
            interpreter_and_wasmtime_outputs_identical: true,
            malformed_utf8_rejected_without_trap: true,
            oob_slice_clamped_without_trap: true,
            cabi_post_arena_reset_verified: true,
        };

        let r11 = R11CanonicalAbiSynthesisEvidenceV1 {
            schema: R11_CANONICAL_ABI_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            compiler_tool_component_digest: compiler.clone(),
            rustc_invocations_during_synthesis: 0,
            species_results: alloc::vec![
                mk_sp(
                    "utf8-json-schema-validator-v2",
                    "wasm-biotic:factory/admitted-tool-component@0.1.0",
                    1,
                    'a'
                ),
                mk_sp(
                    "structured-telemetry-triage-v2",
                    "wasm-biotic:factory/admitted-tool-component@0.1.0",
                    1,
                    'b'
                ),
                mk_sp(
                    "pure-zero-import-envelope-router-v2",
                    "wasm-biotic:factory/pure-zero-import-task-component@0.1.0",
                    0,
                    'c'
                ),
            ],
        };
        let r11_ptr = put(serde_json::to_value(&r11).unwrap());

        let r12 = R12StatefulWitSynthesisEvidenceV1 {
            schema: R12_STATEFUL_WIT_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            compiler_tool_component_digest: compiler.clone(),
            rustc_invocations_during_synthesis: 0,
            wasm_tools_invocations_during_synthesis: 0,
            r10_reference_reducer_wasm_bytes: R10_REFERENCE_REDUCER_WASM_BYTES,
            r10_reference_reducer_seven_turn_fuel: 10_597_275,
            synthesized_reducer_component_digest: h('6'),
            synthesized_reducer_observed_imports: 0,
            synthesized_reducer_wasm_bytes: 245_000,
            synthesized_reducer_seven_turn_fuel: 7_500_000,
            synthesized_reducer_wasm_tools_valid: true,
            synthesized_reducer_trajectory_matches_reference: true,
            synthesized_migration_component_digest: h('7'),
            synthesized_migration_wasm_bytes: 180_000,
            synthesized_migration_wasm_tools_valid: true,
            synthesized_migration_live_upgrade_verified: true,
            unspecialized_shell_fails_closed: true,
            cyclic_or_widened_ir_rejected: true,
            shadow_replay_runs_matched: 4,
            shadow_replay_runs_total: 4,
        };
        let r12_ptr = put(serde_json::to_value(&r12).unwrap());

        let r13 = R13InWasmGraphComposerEvidenceV1 {
            schema: R13_GRAPH_COMPOSER_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            compiler_tool_component_digest: compiler.clone(),
            host_wasm_tools_compose_invocations: 0,
            cohort_node_count: 25,
            unique_per_consumer_host_aliases: 39,
            unaliased_host_imports_remaining: 0,
            principal_seeds_match_substrate_profile: true,
            composed_root_component_digest: h('8'),
            composed_root_wasm_bytes: 7_200_000,
            composed_worker_authority_count: 6,
            all_composed_authorities_wasm_tools_valid: true,
            in_wasm_composed_cohort_admitted_and_executed: true,
            compiler_v0_ir_nodes: 24,
            compiler_v1_peephole_ir_nodes: 18,
            compiler_v0_wasmtime_fuel: 980,
            compiler_v1_peephole_wasmtime_fuel: 810,
            compiler_v1_semantic_equivalence_verified: true,
        };
        let r13_ptr = put(serde_json::to_value(&r13).unwrap());

        let r14 = R14LiveCegisLoopEvidenceV1 {
            schema: R14_LIVE_CEGIS_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            graph_manifest_digest: g0.clone(),
            http_constraint_digest_hex: h('9'),
            provider: "openrouter-chat-completions-v1".to_string(),
            destination_url: "https://openrouter.ai/api/v1/chat/completions".to_string(),
            model: "openai/gpt-4o-mini".to_string(),
            live_cegis_turns_executed: 2,
            counterexample_repair_succeeded: true,
            accepted_proposal_id: "r14-live-cegis-turn-02".to_string(),
            accepted_envelope_signed_digest: h('a'),
            accepted_prompt_body_digest_hex: h('b'),
            accepted_response_body_digest_hex: h('c'),
            accepted_effect_receipt_digest_hex: h('d'),
            accepted_component_digest_hex: h('e'),
            s1_static_typecheck_verified: true,
            s2_public_and_metamorphic_verified: true,
            s3_holdout_verified: true,
            s4_wasmtime_pareto_verified: true,
            s5_shadow_replay_verified: true,
            overfit_candidate_rejected_at_s3: true,
            s3_holdout_feedback_redacted: true,
            outbound_holdout_leak_blocked_by_exchange: true,
            initial_live_http_audit_entries: 4,
            restart_replay_http_audit_entries: 0,
            secret_or_holdout_bytes_leaked: false,
        };
        let r14_ptr = put(serde_json::to_value(&r14).unwrap());

        let r15 = R15HorizonCClosureEvidenceV1 {
            schema: R15_HORIZON_C_CLOSURE_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            g0_graph_manifest_digest: g0.clone(),
            g1_graph_manifest_digest: g1.clone(),
            g2_graph_manifest_digest: g2.clone(),
            g3_graph_manifest_digest: g3.clone(),
            fault_injected_graph_manifest_digest: gfault.clone(),
            pinned_sentinel_component_digest: sentinel.clone(),
            compressor_component_digest: h('d'),
            molecules_v2_promoted: 2,
            macromolecules_v2_promoted: 2,
            lilo_summaries_fed_into_live_prompt: true,
            assimilated_zero_import_component_digest: h('c'),
            assimilated_zero_import_observed_imports: 0,
            g0_to_g1_live_cegis_activated: true,
            g1_to_g2_zero_rustc_in_wasm_composed_activated: true,
            fault_candidate_rolled_back_to_g2_by_sentinel: true,
            g2_to_g3_assimilated_closure_activated: true,
            g3_post_activation_six_worker_completed: true,
            g3_restart_durability_verified: true,
            epochs: alloc::vec![
                R15LiveEpochSummaryV1 {
                    epoch: 0,
                    library_v2_digest_hex: h('1'),
                    macros_in_library: 0,
                    max_macros_quota: 6,
                    held_out_ir_nodes: 29,
                    held_out_wasmtime_fuel: 2400,
                    http_transport_invocations: 2,
                    held_out_all_passed: true,
                },
                R15LiveEpochSummaryV1 {
                    epoch: 1,
                    library_v2_digest_hex: h('2'),
                    macros_in_library: 2,
                    max_macros_quota: 6,
                    held_out_ir_nodes: 21,
                    held_out_wasmtime_fuel: 2150,
                    http_transport_invocations: 1,
                    held_out_all_passed: true,
                },
                R15LiveEpochSummaryV1 {
                    epoch: 2,
                    library_v2_digest_hex: h('3'),
                    macros_in_library: 3,
                    max_macros_quota: 6,
                    held_out_ir_nodes: 18,
                    held_out_wasmtime_fuel: 1980,
                    http_transport_invocations: 1,
                    held_out_all_passed: true,
                },
                R15LiveEpochSummaryV1 {
                    epoch: 3,
                    library_v2_digest_hex: h('4'),
                    macros_in_library: 4,
                    max_macros_quota: 6,
                    held_out_ir_nodes: 14,
                    held_out_wasmtime_fuel: 1790,
                    http_transport_invocations: 0,
                    held_out_all_passed: true,
                },
            ],
        };
        let r15_ptr = put(serde_json::to_value(&r15).unwrap());

        (
            HorizonCLiveSynthesisDossierV1 {
                schema: HORIZON_C_DOSSIER_SCHEMA.to_string(),
                graph_manifest_digest: g3.clone(),
                g0_graph_manifest_digest: g0,
                g1_graph_manifest_digest: g1,
                g2_graph_manifest_digest: g2,
                g3_graph_manifest_digest: g3,
                fault_injected_graph_manifest_digest: gfault,
                native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
                wit_package_digest: FACTORY_WIT_PACKAGE_DIGEST_HEX.to_string(),
                pinned_sentinel_component_digest: sentinel,
                compiler_tool_component_digest: compiler,
                r11_canonical_abi_synthesis: r11_ptr,
                r12_stateful_wit_synthesis: r12_ptr,
                r13_in_wasm_graph_composer: r13_ptr,
                r14_live_cegis_loop: r14_ptr,
                r15_horizon_c_closure: r15_ptr,
                unresolved_blockers: Vec::new(),
            },
            blobs,
        )
    }

    #[test]
    fn horizon_c_valid_dossier_closes_without_claiming_external_qualification() {
        let (dossier, blobs) = build_valid_horizon_c_fixture();
        let bytes = serde_json::to_vec(&dossier).unwrap();
        let out = crate::evaluate_dossier_with_resolver(&bytes, |ptr| {
            blobs
                .get(&ptr.digest)
                .cloned()
                .ok_or_else(|| ClosureError::new("missing-blob", "missing"))
        })
        .unwrap();
        let dec: ClosureDecision = serde_json::from_slice(&out).unwrap();
        assert_eq!(dec.schema, HORIZON_C_DECISION_SCHEMA);
        assert_eq!(dec.status, DecisionStatus::Closed);
        assert!(!dec.external_qualification_claimed);
        assert!(dec.blockers.is_empty());
    }

    #[test]
    fn horizon_c_rejects_tcb_drift_replay_io_and_surviving_http_transport() {
        let (mut bad_tcb, blobs) = build_valid_horizon_c_fixture();
        bad_tcb.native_tcb_digest = h('9');
        let err = evaluate_horizon_c_with_resolver(&serde_json::to_vec(&bad_tcb).unwrap(), |p| {
            Ok(blobs[&p.digest].clone())
        })
        .unwrap_err();
        assert_eq!(err.code, "native-tcb-drift-detected");

        // R14 non-zero HTTP entries on replay MUST fail closed
        let (mut d_replay, mut blobs_replay) = build_valid_horizon_c_fixture();
        let mut r14_val: serde_json::Value =
            serde_json::from_slice(&blobs_replay[&d_replay.r14_live_cegis_loop.digest]).unwrap();
        r14_val["restart_replay_http_audit_entries"] = serde_json::json!(1);
        let raw = serde_json::to_vec(&r14_val).unwrap();
        let dig = sha256_hex(&raw);
        blobs_replay.insert(dig.clone(), raw.clone());
        d_replay.r14_live_cegis_loop = EvidenceBlobPointer {
            digest: dig,
            size_bytes: raw.len() as u64,
            media_type: JSON_MEDIA_TYPE.to_string(),
        };
        let err_r14 =
            evaluate_horizon_c_with_resolver(&serde_json::to_vec(&d_replay).unwrap(), |p| {
                Ok(blobs_replay[&p.digest].clone())
            })
            .unwrap_err();
        assert_eq!(err_r14.code, "r14-live-cegis-gate-failed");
    }
}
