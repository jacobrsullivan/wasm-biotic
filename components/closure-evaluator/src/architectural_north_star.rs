#![forbid(unsafe_code)]

//! Horizon A (`R6`–`R10`) Architectural Self-Hosting North-Star evaluation
//! inside `#![no_std]` WebAssembly (`closure-evaluator`).
//!
//! Resolves and cross-checks all five milestone evidence blobs directly from
//! `blob-store`, enforcing frozen native TCB & WIT package invariance,
//! epoch-pinned Simplex Sentinel rollback and tamper rejections (`R6`),
//! multi-species in-Wasm `.wasm` Component synthesis and holdout Pareto
//! dominance (`R7`), 4-epoch macromolecule library compression (`R8`),
//! Canonical ABI boundary fusion and R5-bound `OGIS` mitochondria assimilation
//! (`R9`), and 3-tier $G_0 \to G_1 \to G_2$ self-hosting generational closure
//! (`R10`). Never claims external operational human ceremony qualification
//! (`external_qualification_claimed: false`).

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

pub const ARCHITECTURAL_NORTH_STAR_DOSSIER_SCHEMA: &str =
    "wasm-biotic.architectural-north-star-dossier.v1";
pub const ARCHITECTURAL_NORTH_STAR_DECISION_SCHEMA: &str =
    "wasm-biotic.architectural-north-star-decision.v1";

pub const FROZEN_NATIVE_TCB_DIGEST_HEX: &str =
    "3b7cf13a9308e94d4847d3cfceb80e6a4304f00482f4a83507091f4c24fbebf0";

pub const R6_SENTINEL_EVIDENCE_SCHEMA: &str = "wasm-biotic.r6-simplex-sentinel-evidence.v1";
pub const R7_SYNTHESIS_EVIDENCE_SCHEMA: &str = "wasm-biotic.r7-in-wasm-synthesis-evidence.v1";
pub const R8_EPOCH_EVIDENCE_SCHEMA: &str = "wasm-biotic.r8-macromolecule-epoch-evidence.v1";
pub const R9_BOUNDARY_ASSIMILATION_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r9-boundary-assimilation-evidence.v1";
pub const R10_SELF_HOSTING_EVIDENCE_SCHEMA: &str =
    "wasm-biotic.r10-self-hosting-closure-evidence.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitecturalNorthStarDossierV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub r6_simplex_sentinel: EvidenceBlobPointer,
    pub r7_in_wasm_synthesis: EvidenceBlobPointer,
    pub r8_macromolecule_epochs: EvidenceBlobPointer,
    pub r9_boundary_assimilation: EvidenceBlobPointer,
    pub r10_self_hosting_generations: EvidenceBlobPointer,
    #[serde(default)]
    pub unresolved_blockers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R6SimplexSentinelEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub lkg_graph_digest: String,
    pub regressed_graph_digest: String,
    pub tampered_sentinel_graph_digest: String,
    pub pinned_sentinel_component_digest: String,
    pub pinned_sentinel_principal_seed: String,
    pub tampered_sentinel_wasm_precheck_rejected: bool,
    pub tampered_sentinel_kernel_commit_rejected: bool,
    pub hijack_activation_by_root_rejected: bool,
    pub regressed_successor_booted_without_trap: bool,
    pub regressed_successor_suppressed_self_rollback: bool,
    pub sentinel_forced_rollback_to_lkg: bool,
    pub restored_active_graph_digest: String,
    pub post_rollback_restart_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R7SpeciesBenchmarkV1 {
    pub species_id: String,
    pub component_digest_hex: String,
    pub wasm_tools_component_valid: bool,
    pub six_worker_twelve_op_completed: bool,
    pub operation_count: u32,
    pub replay_deterministic: bool,
    pub proposer_holdout_access_denied: bool,
    pub overfit_reward_hack_rejected_by_holdout: bool,
    pub public_total: u32,
    pub holdout_total: u32,
    pub evolutionary_public_passed: u32,
    pub evolutionary_holdout_passed: u32,
    pub evolutionary_dag_nodes: u32,
    pub evolutionary_wasm_bytes: u32,
    pub evolutionary_wasmtime_fuel: u64,
    pub beam_holdout_passed: u32,
    pub beam_dag_nodes: u32,
    pub beam_wasm_bytes: u32,
    pub beam_wasmtime_fuel: u64,
    pub random_holdout_passed: u32,
    pub random_dag_nodes: u32,
    pub random_wasm_bytes: u32,
    pub random_wasmtime_fuel: u64,
    pub pareto_dominates_beam_and_random: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R7InWasmSynthesisEvidenceV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub species_results: Vec<R7SpeciesBenchmarkV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R8EpochSummaryV1 {
    pub epoch: u32,
    pub library_digest_hex: String,
    pub macros_in_library: u32,
    pub max_macros_quota: u32,
    pub held_out_all_passed: bool,
    pub avg_held_out_dag_nodes_x100: u32,
    pub total_held_out_wasm_bytes: u32,
    pub total_held_out_wasmtime_fuel: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R8MacromoleculeEpochEvidenceV1 {
    pub schema: String,
    pub compressor_component_digest: String,
    pub molecules_promoted: u32,
    pub macromolecules_promoted: u32,
    pub ecological_niches_verified: Vec<String>,
    pub zero_semantic_regressions: bool,
    pub epochs: Vec<R8EpochSummaryV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R9BoundaryAssimilationEvidenceV1 {
    pub schema: String,
    pub assembly_id: String,
    pub unfused_pure_cell_count: u32,
    pub fused_pure_cell_count: u32,
    pub isolated_organelle_count: u32,
    pub unfused_edge_calls_measured: u32,
    pub fused_edge_calls_measured: u32,
    pub unfused_wasmtime_fuel_measured: u64,
    pub fused_wasmtime_fuel_measured: u64,
    pub unfused_canonical_abi_bytes: u32,
    pub fused_canonical_abi_bytes: u32,
    pub capability_organelles_isolated: bool,
    pub outputs_identical_across_test_grid: bool,
    pub r5_proposal_envelope_signed_digest: String,
    pub r5_tlsn_witness_statement_digest: String,
    pub assimilated_component_digest: String,
    pub wasm_tools_component_valid: bool,
    pub oracle_import_count: u32,
    pub assimilated_import_count: u32,
    pub http_transport_dropped: bool,
    pub replay_matched: u32,
    pub replay_total: u32,
    pub adversarial_holdout_matched: u32,
    pub adversarial_holdout_total: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R10SelfHostingClosureEvidenceV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub pinned_sentinel_component_digest: String,
    pub tier1_baseline_component_digest: String,
    pub tier1_evolved_component_digest: String,
    pub tier1_baseline_fuel: u64,
    pub tier1_evolved_fuel: u64,
    pub tier1_holdout_equivalence_verified: bool,
    pub tier2_baseline_reducer_digest: String,
    pub tier2_evolved_reducer_digest: String,
    pub tier2_baseline_reducer_wasm_bytes: u32,
    pub tier2_evolved_reducer_wasm_bytes: u32,
    pub tier2_baseline_reducer_fuel: u64,
    pub tier2_evolved_reducer_fuel: u64,
    pub tier2_shadow_corpus_runs: u32,
    pub tier2_all_shadow_runs_matched: bool,
    pub g0_synthesized_and_activated_g1: bool,
    pub g0_to_g1_state_migrated_and_sentinel_verified: bool,
    pub g1_booted_and_synthesized_g2: bool,
    pub g1_to_g2_state_migrated_and_sentinel_verified: bool,
    pub g2_post_activation_job_completed: bool,
    pub g2_restart_durability_verified: bool,
}

pub fn evaluate_architectural_north_star_with_resolver<F>(
    bytes: &[u8],
    mut resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let dossier: ArchitecturalNorthStarDossierV1 =
        serde_json::from_slice(bytes).map_err(|error| {
            ClosureError::new(
                "invalid-architectural-dossier",
                format!("architectural North-Star dossier failed schema parse: {error}"),
            )
        })?;
    if dossier.schema != ARCHITECTURAL_NORTH_STAR_DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "unsupported-dossier-schema",
            format!("expected {ARCHITECTURAL_NORTH_STAR_DOSSIER_SCHEMA}"),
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
        ("native_tcb_digest", dossier.native_tcb_digest.as_str()),
        ("wit_package_digest", dossier.wit_package_digest.as_str()),
    ] {
        validate_digest(field, value)?;
    }

    if dossier.native_tcb_digest != FROZEN_NATIVE_TCB_DIGEST_HEX {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "R6-R10 requires the frozen 8-interface native TCB inventory digest",
        ));
    }
    if dossier.wit_package_digest != FACTORY_WIT_PACKAGE_DIGEST_HEX {
        return Err(ClosureError::new(
            "wit-package-drift-detected",
            "R6-R10 requires the frozen wasm-biotic:factory@0.1.0 WIT package digest",
        ));
    }
    if dossier.graph_manifest_digest != dossier.g2_graph_manifest_digest
        || dossier.g0_graph_manifest_digest == dossier.g1_graph_manifest_digest
        || dossier.g1_graph_manifest_digest == dossier.g2_graph_manifest_digest
        || dossier.g0_graph_manifest_digest == dossier.g2_graph_manifest_digest
    {
        return Err(ClosureError::new(
            "invalid-generation-lineage",
            "G0, G1 and G2 graph digests must be pairwise distinct with G2 as the evaluated cohort",
        ));
    }

    // 1. Verify R6 Simplex Sentinel Evidence
    let r6: R6SimplexSentinelEvidenceV1 = load_verified_json(
        "r6_simplex_sentinel",
        &dossier.r6_simplex_sentinel,
        &mut resolve_blob,
    )?;
    validate_r6(&dossier, &r6)?;

    // 2. Verify R7 In-Wasm Typed-DAG -> .wasm Synthesis Evidence
    let r7: R7InWasmSynthesisEvidenceV1 = load_verified_json(
        "r7_in_wasm_synthesis",
        &dossier.r7_in_wasm_synthesis,
        &mut resolve_blob,
    )?;
    validate_r7(&dossier, &r7)?;

    // 3. Verify R8 Macromolecule Library Learning & Ecological Niches Evidence
    let r8: R8MacromoleculeEpochEvidenceV1 = load_verified_json(
        "r8_macromolecule_epochs",
        &dossier.r8_macromolecule_epochs,
        &mut resolve_blob,
    )?;
    validate_r8(&r8)?;

    // 4. Verify R9 Boundary-Tax Fusion & OGIS Mitochondria Assimilation Evidence
    let r9: R9BoundaryAssimilationEvidenceV1 = load_verified_json(
        "r9_boundary_assimilation",
        &dossier.r9_boundary_assimilation,
        &mut resolve_blob,
    )?;
    validate_r9(&r9)?;

    // 5. Verify R10 3-Tier Self-Hosting Generational Closure (G0 -> G1 -> G2)
    let r10: R10SelfHostingClosureEvidenceV1 = load_verified_json(
        "r10_self_hosting_generations",
        &dossier.r10_self_hosting_generations,
        &mut resolve_blob,
    )?;
    validate_r10(&dossier, &r6, &r10)?;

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
        schema: ARCHITECTURAL_NORTH_STAR_DECISION_SCHEMA.to_string(),
        scope: "architectural-self-hosting-north-star-r6-r10".to_string(),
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
            format!("cannot encode architectural North-Star decision: {error}"),
        )
    })
}

fn validate_r6(
    dossier: &ArchitecturalNorthStarDossierV1,
    r6: &R6SimplexSentinelEvidenceV1,
) -> Result<(), ClosureError> {
    if r6.schema != R6_SENTINEL_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r6-schema",
            format!("expected {R6_SENTINEL_EVIDENCE_SCHEMA}"),
        ));
    }
    for (field, value) in [
        ("r6.lkg_graph_digest", r6.lkg_graph_digest.as_str()),
        (
            "r6.regressed_graph_digest",
            r6.regressed_graph_digest.as_str(),
        ),
        (
            "r6.tampered_sentinel_graph_digest",
            r6.tampered_sentinel_graph_digest.as_str(),
        ),
        (
            "r6.pinned_sentinel_component_digest",
            r6.pinned_sentinel_component_digest.as_str(),
        ),
        (
            "r6.pinned_sentinel_principal_seed",
            r6.pinned_sentinel_principal_seed.as_str(),
        ),
        (
            "r6.restored_active_graph_digest",
            r6.restored_active_graph_digest.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    if r6.native_tcb_digest != dossier.native_tcb_digest
        || r6.lkg_graph_digest != dossier.g0_graph_manifest_digest
        || r6.restored_active_graph_digest != r6.lkg_graph_digest
        || r6.regressed_graph_digest == r6.lkg_graph_digest
        || !r6.tampered_sentinel_wasm_precheck_rejected
        || !r6.tampered_sentinel_kernel_commit_rejected
        || !r6.hijack_activation_by_root_rejected
        || !r6.regressed_successor_booted_without_trap
        || !r6.regressed_successor_suppressed_self_rollback
        || !r6.sentinel_forced_rollback_to_lkg
        || !r6.post_rollback_restart_verified
    {
        return Err(ClosureError::new(
            "r6-simplex-sentinel-gate-failed",
            "R6 failed epoch-pin tamper rejection, root-hijack denial, or post-boot LKG rollback",
        ));
    }
    Ok(())
}

fn validate_r7(
    dossier: &ArchitecturalNorthStarDossierV1,
    r7: &R7InWasmSynthesisEvidenceV1,
) -> Result<(), ClosureError> {
    if r7.schema != R7_SYNTHESIS_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r7-schema",
            format!("expected {R7_SYNTHESIS_EVIDENCE_SCHEMA}"),
        ));
    }
    validate_digest("r7.graph_manifest_digest", &r7.graph_manifest_digest)?;
    if r7.native_tcb_digest != dossier.native_tcb_digest || r7.species_results.len() < 3 {
        return Err(ClosureError::new(
            "r7-insufficient-species-coverage",
            "R7 requires >= 3 nontrivial WIT Species over the frozen native TCB",
        ));
    }
    let mut seen_species = BTreeSet::new();
    for sp in &r7.species_results {
        if sp.species_id.trim().is_empty() || !seen_species.insert(sp.species_id.as_str()) {
            return Err(ClosureError::new(
                "r7-duplicate-or-blank-species",
                "R7 species_id entries must be non-blank and pairwise distinct",
            ));
        }
        validate_digest("r7.species.component_digest_hex", &sp.component_digest_hex)?;
        let dominates_beam = sp.beam_holdout_passed < sp.holdout_total
            || (sp.evolutionary_wasmtime_fuel <= sp.beam_wasmtime_fuel
                && sp.evolutionary_wasm_bytes <= sp.beam_wasm_bytes
                && sp.evolutionary_dag_nodes <= sp.beam_dag_nodes
                && (sp.evolutionary_wasmtime_fuel < sp.beam_wasmtime_fuel
                    || sp.evolutionary_wasm_bytes < sp.beam_wasm_bytes
                    || sp.evolutionary_dag_nodes < sp.beam_dag_nodes));
        let dominates_random = sp.random_holdout_passed < sp.holdout_total
            || (sp.evolutionary_wasmtime_fuel <= sp.random_wasmtime_fuel
                && sp.evolutionary_wasm_bytes <= sp.random_wasm_bytes
                && sp.evolutionary_dag_nodes <= sp.random_dag_nodes
                && (sp.evolutionary_wasmtime_fuel < sp.random_wasmtime_fuel
                    || sp.evolutionary_wasm_bytes < sp.random_wasm_bytes
                    || sp.evolutionary_dag_nodes < sp.random_dag_nodes));
        if !sp.wasm_tools_component_valid
            || !sp.six_worker_twelve_op_completed
            || sp.operation_count != 12
            || !sp.replay_deterministic
            || !sp.proposer_holdout_access_denied
            || !sp.overfit_reward_hack_rejected_by_holdout
            || sp.public_total == 0
            || sp.holdout_total == 0
            || sp.evolutionary_public_passed != sp.public_total
            || sp.evolutionary_holdout_passed != sp.holdout_total
            || sp.evolutionary_wasmtime_fuel == 0
            || !sp.pareto_dominates_beam_and_random
            || !dominates_beam
            || !dominates_random
        {
            return Err(ClosureError::new(
                "r7-species-pareto-or-holdout-gate-failed",
                format!(
                    "R7 species {} failed Wasm validation, holdout isolation, or Pareto dominance",
                    sp.species_id
                ),
            ));
        }
    }
    Ok(())
}

fn validate_r8(r8: &R8MacromoleculeEpochEvidenceV1) -> Result<(), ClosureError> {
    if r8.schema != R8_EPOCH_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r8-schema",
            format!("expected {R8_EPOCH_EVIDENCE_SCHEMA}"),
        ));
    }
    validate_digest(
        "r8.compressor_component_digest",
        &r8.compressor_component_digest,
    )?;
    if r8.epochs.len() < 4
        || r8.molecules_promoted == 0
        || r8.macromolecules_promoted == 0
        || !r8.zero_semantic_regressions
        || r8.ecological_niches_verified.len() < 3
    {
        return Err(ClosureError::new(
            "r8-epoch-compression-gate-failed",
            "R8 requires >= 4 epochs (3 transitions), molecule + macromolecule promotion, >= 3 niches, and zero regressions",
        ));
    }
    for (idx, ep) in r8.epochs.iter().enumerate() {
        validate_digest("r8.epoch.library_digest_hex", &ep.library_digest_hex)?;
        if ep.epoch != idx as u32
            || !ep.held_out_all_passed
            || ep.macros_in_library > ep.max_macros_quota
            || ep.total_held_out_wasmtime_fuel == 0
        {
            return Err(ClosureError::new(
                "r8-epoch-invariant-violation",
                format!("R8 epoch {idx} violated quota, sequence or holdout correctness"),
            ));
        }
        if idx > 0
            && ep.avg_held_out_dag_nodes_x100 > r8.epochs[idx - 1].avg_held_out_dag_nodes_x100
        {
            return Err(ClosureError::new(
                "r8-epoch-node-bloat-detected",
                "R8 held-out DAG node count regressed across consecutive epochs",
            ));
        }
    }
    let first = r8.epochs.first().unwrap();
    let last = r8.epochs.last().unwrap();
    if last.avg_held_out_dag_nodes_x100 >= first.avg_held_out_dag_nodes_x100
        || last.total_held_out_wasmtime_fuel >= first.total_held_out_wasmtime_fuel
    {
        return Err(ClosureError::new(
            "r8-no-multi-epoch-gain",
            "R8 did not measurably reduce held-out DAG nodes and Wasmtime fuel across epochs",
        ));
    }
    Ok(())
}

fn validate_r9(r9: &R9BoundaryAssimilationEvidenceV1) -> Result<(), ClosureError> {
    if r9.schema != R9_BOUNDARY_ASSIMILATION_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r9-schema",
            format!("expected {R9_BOUNDARY_ASSIMILATION_EVIDENCE_SCHEMA}"),
        ));
    }
    for (field, value) in [
        (
            "r9.r5_proposal_envelope_signed_digest",
            r9.r5_proposal_envelope_signed_digest.as_str(),
        ),
        (
            "r9.r5_tlsn_witness_statement_digest",
            r9.r5_tlsn_witness_statement_digest.as_str(),
        ),
        (
            "r9.assimilated_component_digest",
            r9.assimilated_component_digest.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    if r9.assembly_id.trim().is_empty()
        || r9.unfused_pure_cell_count <= r9.fused_pure_cell_count
        || r9.isolated_organelle_count == 0
        || r9.unfused_edge_calls_measured <= r9.fused_edge_calls_measured
        || r9.fused_edge_calls_measured != 0
        || r9.fused_wasmtime_fuel_measured == 0
        || r9.fused_wasmtime_fuel_measured >= r9.unfused_wasmtime_fuel_measured
        || r9.fused_canonical_abi_bytes >= r9.unfused_canonical_abi_bytes
        || !r9.capability_organelles_isolated
        || !r9.outputs_identical_across_test_grid
    {
        return Err(ClosureError::new(
            "r9-boundary-fusion-gate-failed",
            "R9 failed pure-cell Canonical ABI boundary reduction, Wasmtime fuel reduction, or organelle isolation",
        ));
    }
    if !r9.wasm_tools_component_valid
        || r9.oracle_import_count == 0
        || r9.assimilated_import_count != 0
        || !r9.http_transport_dropped
        || r9.replay_total == 0
        || r9.replay_matched != r9.replay_total
        || r9.adversarial_holdout_total == 0
        || r9.adversarial_holdout_matched != r9.adversarial_holdout_total
    {
        return Err(ClosureError::new(
            "r9-mitochondria-assimilation-gate-failed",
            "R9 failed zero-import authority reduction or replay/holdout equivalence on assimilated component",
        ));
    }
    Ok(())
}

fn validate_r10(
    dossier: &ArchitecturalNorthStarDossierV1,
    r6: &R6SimplexSentinelEvidenceV1,
    r10: &R10SelfHostingClosureEvidenceV1,
) -> Result<(), ClosureError> {
    if r10.schema != R10_SELF_HOSTING_EVIDENCE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r10-schema",
            format!("expected {R10_SELF_HOSTING_EVIDENCE_SCHEMA}"),
        ));
    }
    for (field, value) in [
        (
            "r10.g0_graph_manifest_digest",
            r10.g0_graph_manifest_digest.as_str(),
        ),
        (
            "r10.g1_graph_manifest_digest",
            r10.g1_graph_manifest_digest.as_str(),
        ),
        (
            "r10.g2_graph_manifest_digest",
            r10.g2_graph_manifest_digest.as_str(),
        ),
        (
            "r10.pinned_sentinel_component_digest",
            r10.pinned_sentinel_component_digest.as_str(),
        ),
        (
            "r10.tier1_baseline_component_digest",
            r10.tier1_baseline_component_digest.as_str(),
        ),
        (
            "r10.tier1_evolved_component_digest",
            r10.tier1_evolved_component_digest.as_str(),
        ),
        (
            "r10.tier2_baseline_reducer_digest",
            r10.tier2_baseline_reducer_digest.as_str(),
        ),
        (
            "r10.tier2_evolved_reducer_digest",
            r10.tier2_evolved_reducer_digest.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    if r10.native_tcb_digest != dossier.native_tcb_digest
        || r10.g0_graph_manifest_digest != dossier.g0_graph_manifest_digest
        || r10.g1_graph_manifest_digest != dossier.g1_graph_manifest_digest
        || r10.g2_graph_manifest_digest != dossier.g2_graph_manifest_digest
        || r10.pinned_sentinel_component_digest != r6.pinned_sentinel_component_digest
        || r10.tier1_baseline_component_digest == r10.tier1_evolved_component_digest
        || r10.tier1_evolved_fuel == 0
        || r10.tier1_evolved_fuel >= r10.tier1_baseline_fuel
        || !r10.tier1_holdout_equivalence_verified
        || r10.tier2_baseline_reducer_digest == r10.tier2_evolved_reducer_digest
        || r10.tier2_evolved_reducer_fuel == 0
        || r10.tier2_evolved_reducer_fuel >= r10.tier2_baseline_reducer_fuel
        || r10.tier2_shadow_corpus_runs < 3
        || !r10.tier2_all_shadow_runs_matched
        || !r10.g0_synthesized_and_activated_g1
        || !r10.g0_to_g1_state_migrated_and_sentinel_verified
        || !r10.g1_booted_and_synthesized_g2
        || !r10.g1_to_g2_state_migrated_and_sentinel_verified
        || !r10.g2_post_activation_job_completed
        || !r10.g2_restart_durability_verified
    {
        return Err(ClosureError::new(
            "r10-self-hosting-closure-gate-failed",
            "R10 failed Tier 1/2 Pareto improvement, shadow replay equivalence, or G0 -> G1 -> G2 self-hosting handoff",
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

    fn build_valid_fixture() -> (ArchitecturalNorthStarDossierV1, BTreeMap<String, Vec<u8>>) {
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

        let g0 = h('1');
        let g1 = h('2');
        let g2 = h('3');
        let sentinel = h('4');

        let r6 = R6SimplexSentinelEvidenceV1 {
            schema: R6_SENTINEL_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            lkg_graph_digest: g0.clone(),
            regressed_graph_digest: h('5'),
            tampered_sentinel_graph_digest: h('6'),
            pinned_sentinel_component_digest: sentinel.clone(),
            pinned_sentinel_principal_seed: h('7'),
            tampered_sentinel_wasm_precheck_rejected: true,
            tampered_sentinel_kernel_commit_rejected: true,
            hijack_activation_by_root_rejected: true,
            regressed_successor_booted_without_trap: true,
            regressed_successor_suppressed_self_rollback: true,
            sentinel_forced_rollback_to_lkg: true,
            restored_active_graph_digest: g0.clone(),
            post_rollback_restart_verified: true,
        };
        let r6_ptr = put(serde_json::to_value(&r6).unwrap());

        let mk_sp = |id: &str, ch: char| R7SpeciesBenchmarkV1 {
            species_id: id.to_string(),
            component_digest_hex: h(ch),
            wasm_tools_component_valid: true,
            six_worker_twelve_op_completed: true,
            operation_count: 12,
            replay_deterministic: true,
            proposer_holdout_access_denied: true,
            overfit_reward_hack_rejected_by_holdout: true,
            public_total: 8,
            holdout_total: 8,
            evolutionary_public_passed: 8,
            evolutionary_holdout_passed: 8,
            evolutionary_dag_nodes: 7,
            evolutionary_wasm_bytes: 140,
            evolutionary_wasmtime_fuel: 28,
            beam_holdout_passed: 5,
            beam_dag_nodes: 11,
            beam_wasm_bytes: 172,
            beam_wasmtime_fuel: 44,
            random_holdout_passed: 3,
            random_dag_nodes: 12,
            random_wasm_bytes: 180,
            random_wasmtime_fuel: 49,
            pareto_dominates_beam_and_random: true,
        };
        let r7 = R7InWasmSynthesisEvidenceV1 {
            schema: R7_SYNTHESIS_EVIDENCE_SCHEMA.to_string(),
            graph_manifest_digest: g0.clone(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            species_results: alloc::vec![
                mk_sp("saturating-affine", 'a'),
                mk_sp("piecewise-risk", 'b'),
                mk_sp("bitmix-avalanche", 'c'),
            ],
        };
        let r7_ptr = put(serde_json::to_value(&r7).unwrap());

        let r8 = R8MacromoleculeEpochEvidenceV1 {
            schema: R8_EPOCH_EVIDENCE_SCHEMA.to_string(),
            compressor_component_digest: h('d'),
            molecules_promoted: 2,
            macromolecules_promoted: 1,
            ecological_niches_verified: alloc::vec![
                "balanced-pareto".to_string(),
                "min-fuel".to_string(),
                "min-wasm-bytes".to_string(),
            ],
            zero_semantic_regressions: true,
            epochs: alloc::vec![
                R8EpochSummaryV1 {
                    epoch: 0,
                    library_digest_hex: h('a'),
                    macros_in_library: 0,
                    max_macros_quota: 6,
                    held_out_all_passed: true,
                    avg_held_out_dag_nodes_x100: 1100,
                    total_held_out_wasm_bytes: 510,
                    total_held_out_wasmtime_fuel: 140,
                },
                R8EpochSummaryV1 {
                    epoch: 1,
                    library_digest_hex: h('b'),
                    macros_in_library: 2,
                    max_macros_quota: 6,
                    held_out_all_passed: true,
                    avg_held_out_dag_nodes_x100: 800,
                    total_held_out_wasm_bytes: 490,
                    total_held_out_wasmtime_fuel: 128,
                },
                R8EpochSummaryV1 {
                    epoch: 2,
                    library_digest_hex: h('c'),
                    macros_in_library: 3,
                    max_macros_quota: 6,
                    held_out_all_passed: true,
                    avg_held_out_dag_nodes_x100: 500,
                    total_held_out_wasm_bytes: 472,
                    total_held_out_wasmtime_fuel: 118,
                },
                R8EpochSummaryV1 {
                    epoch: 3,
                    library_digest_hex: h('e'),
                    macros_in_library: 4,
                    max_macros_quota: 6,
                    held_out_all_passed: true,
                    avg_held_out_dag_nodes_x100: 450,
                    total_held_out_wasm_bytes: 468,
                    total_held_out_wasmtime_fuel: 112,
                },
            ],
        };
        let r8_ptr = put(serde_json::to_value(&r8).unwrap());

        let r9 = R9BoundaryAssimilationEvidenceV1 {
            schema: R9_BOUNDARY_ASSIMILATION_EVIDENCE_SCHEMA.to_string(),
            assembly_id: "triage-pipeline".to_string(),
            unfused_pure_cell_count: 3,
            fused_pure_cell_count: 1,
            isolated_organelle_count: 2,
            unfused_edge_calls_measured: 16,
            fused_edge_calls_measured: 0,
            unfused_wasmtime_fuel_measured: 240,
            fused_wasmtime_fuel_measured: 110,
            unfused_canonical_abi_bytes: 36,
            fused_canonical_abi_bytes: 12,
            capability_organelles_isolated: true,
            outputs_identical_across_test_grid: true,
            r5_proposal_envelope_signed_digest: h('8'),
            r5_tlsn_witness_statement_digest: h('9'),
            assimilated_component_digest: h('f'),
            wasm_tools_component_valid: true,
            oracle_import_count: 5,
            assimilated_import_count: 0,
            http_transport_dropped: true,
            replay_matched: 9,
            replay_total: 9,
            adversarial_holdout_matched: 8,
            adversarial_holdout_total: 8,
        };
        let r9_ptr = put(serde_json::to_value(&r9).unwrap());

        let r10 = R10SelfHostingClosureEvidenceV1 {
            schema: R10_SELF_HOSTING_EVIDENCE_SCHEMA.to_string(),
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            g0_graph_manifest_digest: g0.clone(),
            g1_graph_manifest_digest: g1.clone(),
            g2_graph_manifest_digest: g2.clone(),
            pinned_sentinel_component_digest: sentinel,
            tier1_baseline_component_digest: h('a'),
            tier1_evolved_component_digest: h('b'),
            tier1_baseline_fuel: 96,
            tier1_evolved_fuel: 72,
            tier1_holdout_equivalence_verified: true,
            tier2_baseline_reducer_digest: h('c'),
            tier2_evolved_reducer_digest: h('d'),
            tier2_baseline_reducer_wasm_bytes: 49200,
            tier2_evolved_reducer_wasm_bytes: 47800,
            tier2_baseline_reducer_fuel: 185000,
            tier2_evolved_reducer_fuel: 142000,
            tier2_shadow_corpus_runs: 4,
            tier2_all_shadow_runs_matched: true,
            g0_synthesized_and_activated_g1: true,
            g0_to_g1_state_migrated_and_sentinel_verified: true,
            g1_booted_and_synthesized_g2: true,
            g1_to_g2_state_migrated_and_sentinel_verified: true,
            g2_post_activation_job_completed: true,
            g2_restart_durability_verified: true,
        };
        let r10_ptr = put(serde_json::to_value(&r10).unwrap());

        let dossier = ArchitecturalNorthStarDossierV1 {
            schema: ARCHITECTURAL_NORTH_STAR_DOSSIER_SCHEMA.to_string(),
            graph_manifest_digest: g2.clone(),
            g0_graph_manifest_digest: g0,
            g1_graph_manifest_digest: g1,
            g2_graph_manifest_digest: g2,
            native_tcb_digest: FROZEN_NATIVE_TCB_DIGEST_HEX.to_string(),
            wit_package_digest: FACTORY_WIT_PACKAGE_DIGEST_HEX.to_string(),
            r6_simplex_sentinel: r6_ptr,
            r7_in_wasm_synthesis: r7_ptr,
            r8_macromolecule_epochs: r8_ptr,
            r9_boundary_assimilation: r9_ptr,
            r10_self_hosting_generations: r10_ptr,
            unresolved_blockers: Vec::new(),
        };
        (dossier, blobs)
    }

    #[test]
    fn architectural_north_star_closes_without_claiming_external_human_ceremony() {
        let (dossier, blobs) = build_valid_fixture();
        let bytes = serde_json::to_vec(&dossier).unwrap();
        let out = evaluate_architectural_north_star_with_resolver(&bytes, |ptr| {
            blobs
                .get(&ptr.digest)
                .cloned()
                .ok_or_else(|| ClosureError::new("missing-blob", "missing"))
        })
        .unwrap();
        let decision: ClosureDecision = serde_json::from_slice(&out).unwrap();
        assert_eq!(decision.schema, ARCHITECTURAL_NORTH_STAR_DECISION_SCHEMA);
        assert_eq!(decision.status, DecisionStatus::Closed);
        assert!(!decision.external_qualification_claimed);
        assert!(decision.blockers.is_empty());
    }

    #[test]
    fn native_tcb_drift_or_sentinel_mismatch_fails_closed() {
        let (mut dossier, blobs) = build_valid_fixture();
        dossier.native_tcb_digest = h('0');
        let bytes = serde_json::to_vec(&dossier).unwrap();
        let err = evaluate_architectural_north_star_with_resolver(&bytes, |ptr| {
            blobs
                .get(&ptr.digest)
                .cloned()
                .ok_or_else(|| ClosureError::new("missing-blob", "missing"))
        })
        .unwrap_err();
        assert_eq!(err.code, "native-tcb-drift-detected");
    }
}
