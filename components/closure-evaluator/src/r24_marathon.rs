//! R24 Continuous Kernel v2 & 120-Hour Open-Ended Evolution Marathon Closure Evaluator.
//!
//! Evaluates `wasm-biotic.r24-continuous-marathon-dossier.v1` inside `#![no_std]`
//! `closure-evaluator.wasm`, enforcing:
//! - Exact `Kernel v2` native TCB digest (`a399f123...`) & frozen WIT package (`b7e64a6a...`),
//! - Pairwise 3-key Ed25519 separation (retired root, in-Wasm delegated certifier, cross-arch witness),
//! - `O(1)` SHA-256-framed WAL replay, power-loss torn-tail recovery, mid-log tamper fail-closed
//!   rejection, and transitive 64-hex CAS blob GC bounds,
//! - `DelegatedCertifierWarrantV2` (`max_delegated_generations >= 100_000`, `+120h` = `432_000_000 ms`
//!   horizon, high-generation `> 1024` verification, and expired-warrant fail-closed rejection),
//! - Rolling 1-hour `HttpOperatorCapacity` (`<= 10` calls/hour) enforcement across GC cycles,
//! - Open-ended `.wit` ecological niche progression (`>= 8` niches across `>= 6` families + multi-node
//!   custom-`.wit` DAG composition), anti-reward-hacking metamorphic + `S3` holdout + nontriviality gate,
//!   and `LibrarySnapshotV3` `ProgramIrV3` procedure & zero-import `.wasm` sub-component compression,
//! - Monotonic `G0` + conquered-niche non-regression across `SignedReleaseCertificationV3` promotions,
//!   policy-neutral `serve --wake-loop` heartbeat verification (`0` `rustc`, `0` `wasm-tools`), and
//!   RFC 8032 Ed25519 cross-architecture (`aarch64-apple-darwin` == `x86_64-unknown-linux-gnu`) witness.

use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    ClosureError, DecisionStatus, EvidenceBlobPointer, FACTORY_WIT_PACKAGE_DIGEST_HEX,
    canonical_digest,
    ed25519::{decode_hex_exact, is_valid_ed25519_public_key, verify_ed25519},
    validate_digest,
};

pub const R24_MARATHON_DOSSIER_SCHEMA: &str = "wasm-biotic.r24-continuous-marathon-dossier.v1";
pub const R24_MARATHON_DECISION_SCHEMA: &str = "wasm-biotic.r24-continuous-marathon-decision.v1";
pub const R24_MARATHON_SCOPE: &str = "r24-continuous-kernel-v2-and-120h-open-ended-evolution";
pub const R24_KERNEL_V2_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r24-kernel-v2-durability-attestation.v1";
pub const R24_EVOLUTION_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r24-open-ended-evolution-attestation.v1";
pub const R24_CROSS_ARCH_WITNESS_SCHEMA: &str = "wasm-biotic.r24-cross-arch-witness.v1";
pub const R24_CROSS_ARCH_WITNESS_DOMAIN: &str = "wasm-biotic.r24-cross-arch-marathon-witness.v1";

pub const KERNEL_V2_NATIVE_TCB_DIGEST_HEX: &str =
    "a399f123b23ed141c68af373c7c65ba143b30bd0663291552fbbf83b3a62f51e";
pub const REQUIRED_FIVE_DAY_HORIZON_MS: u64 = 432_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R24MarathonDossierV1 {
    pub schema: String,
    pub latest_graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub compiler_tool_component_digest: String,
    pub library_compressor_component_digest: String,
    pub root_certifier_public_key_hex: String,
    pub delegated_certifier_public_key_hex: String,
    pub kernel_v2_durability: EvidenceBlobPointer,
    pub open_ended_evolution: EvidenceBlobPointer,
    pub cross_arch_witness: EvidenceBlobPointer,
    #[serde(default)]
    pub unresolved_blockers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R24KernelV2DurabilityAttestationV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub root_private_key_destroyed_before_g1: bool,
    pub wal_o1_replay_verified: bool,
    pub wal_torn_tail_power_loss_recovered: bool,
    pub wal_mid_log_tamper_rejected_fail_closed: bool,
    pub wal_frames_replayed_before_compaction: u64,
    pub cas_blob_gc_preserved_transitive_roots: bool,
    pub cas_blob_gc_reclaimed_orphan_candidates: u64,
    pub post_gc_mechanisms_json_bytes: u64,
    pub max_steady_state_mechanisms_json_bytes: u64,
    pub warrant_v2_digest_hex: String,
    pub warrant_v2_max_delegated_generations: u64,
    pub warrant_v2_horizon_ms: u64,
    pub high_generation_slot_verified: u64,
    pub expired_warrant_v2_rejected_fail_closed: bool,
    pub operator_max_requests_per_hour: u32,
    pub observed_max_http_requests_in_any_hour: u32,
    pub excess_hourly_http_rejected_fail_closed: bool,
    pub gc_preserved_rolling_http_rate_window: bool,
    pub autonomous_wake_loop_ticks_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R24OpenEndedEvolutionAttestationV1 {
    pub schema: String,
    pub g0_graph_manifest_digest: String,
    pub latest_graph_manifest_digest: String,
    pub compiler_tool_component_digest: String,
    pub library_compressor_component_digest: String,
    pub promoted_v3_generations_verified: u64,
    pub independent_substrate_v3_lineage_verified: bool,
    pub g0_and_conquered_niches_non_regression_verified: bool,
    pub lost_durable_jobs_count: u64,
    pub conquered_wit_niches_count: u64,
    pub distinct_niche_families_covered: u64,
    pub multi_component_dag_niches_composed: u64,
    pub trivial_constant_reward_hack_rejected: bool,
    pub s3_holdout_bytes_leaked: bool,
    pub max_cabi_arena_memory_drift_bytes: u64,
    pub promoted_v3_procedures_count: u64,
    pub promoted_reusable_wasm_subcomponents_count: u64,
    pub library_assisted_fuel_or_turn_reduction_verified: bool,
    pub rustc_invocations_during_evolution: u64,
    pub wasm_tools_invocations_during_evolution: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R24CrossArchWitnessStatementV1 {
    pub primary_host: String,
    pub primary_arch: String,
    pub witness_host: String,
    pub witness_arch: String,
    pub airgapped_lo_only_verified: bool,
    pub external_network_interfaces_count: u32,
    pub latest_graph_manifest_digest: String,
    pub warrant_v2_digest_hex: String,
    pub verified_v3_lineage_generations: u64,
    pub primary_niche_corpus_output_sha256_hex: String,
    pub witness_niche_corpus_output_sha256_hex: String,
    pub cross_arch_niche_output_digests_identical: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R24CrossArchWitnessV1 {
    pub schema: String,
    pub witness_signer_public_key_hex: String,
    pub statement: R24CrossArchWitnessStatementV1,
    pub statement_digest_hex: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R24MarathonDecisionV1 {
    pub schema: String,
    pub scope: String,
    pub status: DecisionStatus,
    pub external_qualification_claimed: bool,
    pub graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub warrant_v2_digest_hex: String,
    pub conquered_wit_niches_count: u64,
    pub promoted_v3_procedures_count: u64,
    pub promoted_reusable_wasm_subcomponents_count: u64,
    pub blockers: Vec<String>,
}

fn canonical_bytes_local<T: Serialize>(field: &str, value: &T) -> Result<Vec<u8>, ClosureError> {
    let sorted = serde_json::to_value(value).map_err(|e| {
        ClosureError::new(
            "serialization-failed",
            format!("cannot normalize canonical {field}: {e}"),
        )
    })?;
    serde_json::to_vec(&sorted).map_err(|e| {
        ClosureError::new(
            "serialization-failed",
            format!("cannot encode canonical {field}: {e}"),
        )
    })
}

fn parse_valid_pubkey(field: &str, hex: &str) -> Result<[u8; 32], ClosureError> {
    let bytes = decode_hex_exact::<32>(hex).ok_or_else(|| {
        ClosureError::new(
            "invalid-ed25519-public-key",
            format!("{field} must be 64 lower-case hex characters"),
        )
    })?;
    if !is_valid_ed25519_public_key(&bytes) {
        return Err(ClosureError::new(
            "invalid-ed25519-public-key",
            format!("{field} is not a valid canonical Ed25519 curve point"),
        ));
    }
    Ok(bytes)
}

fn resolve_verified_json<T, F>(
    label: &str,
    ptr: &EvidenceBlobPointer,
    resolve_blob: &mut F,
) -> Result<T, ClosureError>
where
    T: serde::de::DeserializeOwned,
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    validate_digest(label, &ptr.digest)?;
    if ptr.media_type != crate::JSON_MEDIA_TYPE || ptr.size_bytes == 0 {
        return Err(ClosureError::new(
            "invalid-evidence-pointer",
            format!("{label} pointer media_type or size_bytes is invalid"),
        ));
    }
    let bytes = resolve_blob(ptr)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != ptr.size_bytes
        || crate::ed25519::sha256_hex(&bytes) != ptr.digest
    {
        return Err(ClosureError::new(
            "integrity-error",
            format!("{label} resolved CAS bytes do not match pointer digest or size"),
        ));
    }
    serde_json::from_slice(&bytes).map_err(|e| {
        ClosureError::new(
            "invalid-evidence-json",
            format!("{label} JSON failed closed-schema decoding: {e}"),
        )
    })
}

pub fn evaluate_r24_marathon_with_resolver<F>(
    bytes: &[u8],
    mut resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let dossier: R24MarathonDossierV1 = serde_json::from_slice(bytes).map_err(|e| {
        ClosureError::new(
            "invalid-r24-dossier",
            format!("cannot decode R24 marathon dossier: {e}"),
        )
    })?;
    if dossier.schema != R24_MARATHON_DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "invalid-r24-dossier-schema",
            "unexpected R24 marathon dossier schema",
        ));
    }
    validate_digest(
        "latest_graph_manifest_digest",
        &dossier.latest_graph_manifest_digest,
    )?;
    validate_digest(
        "compiler_tool_component_digest",
        &dossier.compiler_tool_component_digest,
    )?;
    validate_digest(
        "library_compressor_component_digest",
        &dossier.library_compressor_component_digest,
    )?;

    if dossier.native_tcb_digest != KERNEL_V2_NATIVE_TCB_DIGEST_HEX {
        return Err(ClosureError::new(
            "native-tcb-v2-drift-detected",
            "R24 dossier native_tcb_digest does not match certified Kernel v2 inventory",
        ));
    }
    if dossier.wit_package_digest != FACTORY_WIT_PACKAGE_DIGEST_HEX {
        return Err(ClosureError::new(
            "wit-package-drift-detected",
            "R24 dossier wit_package_digest drifted from frozen WIT contract",
        ));
    }

    let root_pk = parse_valid_pubkey(
        "root_certifier_public_key_hex",
        &dossier.root_certifier_public_key_hex,
    )?;
    let delegated_pk = parse_valid_pubkey(
        "delegated_certifier_public_key_hex",
        &dossier.delegated_certifier_public_key_hex,
    )?;
    let mut seen_keys = BTreeSet::new();
    seen_keys.insert(root_pk);
    if !seen_keys.insert(delegated_pk) {
        return Err(ClosureError::new(
            "key-separation-violation",
            "root certifier and delegated certifier public keys must be distinct",
        ));
    }

    let kv2: R24KernelV2DurabilityAttestationV1 = resolve_verified_json(
        "kernel_v2_durability",
        &dossier.kernel_v2_durability,
        &mut resolve_blob,
    )?;
    let evo: R24OpenEndedEvolutionAttestationV1 = resolve_verified_json(
        "open_ended_evolution",
        &dossier.open_ended_evolution,
        &mut resolve_blob,
    )?;
    let wit: R24CrossArchWitnessV1 = resolve_verified_json(
        "cross_arch_witness",
        &dossier.cross_arch_witness,
        &mut resolve_blob,
    )?;

    if kv2.schema != R24_KERNEL_V2_ATTESTATION_SCHEMA
        || kv2.native_tcb_digest != KERNEL_V2_NATIVE_TCB_DIGEST_HEX
    {
        return Err(ClosureError::new(
            "native-tcb-v2-drift-detected",
            "Kernel v2 durability attestation schema or TCB digest mismatch",
        ));
    }
    validate_digest("warrant_v2_digest_hex", &kv2.warrant_v2_digest_hex)?;

    if !kv2.root_private_key_destroyed_before_g1 {
        return Err(ClosureError::new(
            "r24-root-key-not-retired",
            "offline root Ed25519 private key must be destroyed before G1",
        ));
    }
    if !kv2.wal_o1_replay_verified
        || !kv2.wal_torn_tail_power_loss_recovered
        || !kv2.wal_mid_log_tamper_rejected_fail_closed
        || kv2.wal_frames_replayed_before_compaction < 256
    {
        return Err(ClosureError::new(
            "r24-wal-durability-incomplete",
            "WAL O(1) replay, torn-tail recovery, or mid-log tamper rejection check failed",
        ));
    }
    if !kv2.cas_blob_gc_preserved_transitive_roots
        || kv2.cas_blob_gc_reclaimed_orphan_candidates == 0
        || kv2.max_steady_state_mechanisms_json_bytes == 0
        || kv2.post_gc_mechanisms_json_bytes > kv2.max_steady_state_mechanisms_json_bytes
    {
        return Err(ClosureError::new(
            "r24-cas-blob-gc-failed",
            "transitive CAS blob GC or steady-state mechanisms.json size bound failed",
        ));
    }
    if kv2.warrant_v2_max_delegated_generations < 100_000
        || kv2.warrant_v2_horizon_ms != REQUIRED_FIVE_DAY_HORIZON_MS
        || kv2.high_generation_slot_verified <= 1_024
        || !kv2.expired_warrant_v2_rejected_fail_closed
    {
        return Err(ClosureError::new(
            "r24-warrant-v2-time-or-quota-failed",
            "DelegatedCertifierWarrantV2 120h horizon, >1024 generation proof, or expiry rejection failed",
        ));
    }
    if kv2.operator_max_requests_per_hour == 0
        || kv2.operator_max_requests_per_hour > 10
        || kv2.observed_max_http_requests_in_any_hour > kv2.operator_max_requests_per_hour
        || !kv2.excess_hourly_http_rejected_fail_closed
        || !kv2.gc_preserved_rolling_http_rate_window
    {
        return Err(ClosureError::new(
            "r24-hourly-http-rate-cap-violated",
            "rolling 1-hour <=10 HTTP operator rate cap or GC window preservation failed",
        ));
    }
    if !kv2.autonomous_wake_loop_ticks_verified {
        return Err(ClosureError::new(
            "r24-autonomous-wake-loop-or-zero-toolchain-violated",
            "autonomous serve --wake-loop heartbeat ticks were not verified",
        ));
    }

    if evo.schema != R24_EVOLUTION_ATTESTATION_SCHEMA
        || evo.latest_graph_manifest_digest != dossier.latest_graph_manifest_digest
        || evo.compiler_tool_component_digest != dossier.compiler_tool_component_digest
        || evo.library_compressor_component_digest != dossier.library_compressor_component_digest
    {
        return Err(ClosureError::new(
            "r24-lineage-or-nonregression-failed",
            "evolution attestation component or manifest digests do not match dossier",
        ));
    }
    validate_digest("g0_graph_manifest_digest", &evo.g0_graph_manifest_digest)?;
    if evo.rustc_invocations_during_evolution != 0
        || evo.wasm_tools_invocations_during_evolution != 0
    {
        return Err(ClosureError::new(
            "r24-autonomous-wake-loop-or-zero-toolchain-violated",
            "external rustc or wasm-tools toolchain invocations must remain zero",
        ));
    }
    if evo.conquered_wit_niches_count < 8
        || evo.distinct_niche_families_covered < 6
        || evo.multi_component_dag_niches_composed == 0
    {
        return Err(ClosureError::new(
            "r24-open-ended-curriculum-insufficient",
            "open-ended WIT ecological niche ladder requires >=8 conquered niches across >=6 families including multi-component DAGs",
        ));
    }
    if !evo.trivial_constant_reward_hack_rejected
        || evo.s3_holdout_bytes_leaked
        || evo.max_cabi_arena_memory_drift_bytes != 0
    {
        return Err(ClosureError::new(
            "r24-anti-reward-hack-or-arena-violated",
            "anti-reward-hacking nontriviality gate, S3 holdout redaction, or 0-byte arena stability failed",
        ));
    }
    if evo.promoted_v3_procedures_count == 0
        || evo.promoted_reusable_wasm_subcomponents_count == 0
        || !evo.library_assisted_fuel_or_turn_reduction_verified
    {
        return Err(ClosureError::new(
            "r24-library-compressor-v3-inactive",
            "LibrarySnapshotV3 ProgramIrV3 procedure & sub-component extraction was not proven",
        ));
    }
    if evo.promoted_v3_generations_verified < 3
        || !evo.independent_substrate_v3_lineage_verified
        || !evo.g0_and_conquered_niches_non_regression_verified
        || evo.lost_durable_jobs_count != 0
        || evo.g0_graph_manifest_digest == evo.latest_graph_manifest_digest
    {
        return Err(ClosureError::new(
            "r24-lineage-or-nonregression-failed",
            "SignedReleaseCertificationV3 lineage, independent-substrate check, or G0/niche non-regression failed",
        ));
    }

    if wit.schema != R24_CROSS_ARCH_WITNESS_SCHEMA {
        return Err(ClosureError::new(
            "r24-cross-arch-witness-unverified",
            "unexpected cross-architecture witness schema",
        ));
    }
    let witness_pk = parse_valid_pubkey(
        "witness_signer_public_key_hex",
        &wit.witness_signer_public_key_hex,
    )?;
    if !seen_keys.insert(witness_pk) {
        return Err(ClosureError::new(
            "key-separation-violation",
            "cross-arch witness key collides with root or delegated certifier key",
        ));
    }
    validate_digest("witness.statement_digest_hex", &wit.statement_digest_hex)?;
    let expected_stmt_digest = canonical_digest("r24_witness.statement", &wit.statement)?;
    if wit.statement_digest_hex != expected_stmt_digest {
        return Err(ClosureError::new(
            "r24-invalid-cross-arch-witness-signature",
            "cross-arch witness statement_digest_hex does not match canonical statement bytes",
        ));
    }
    let sig_bytes = decode_hex_exact::<64>(&wit.signature_hex).ok_or_else(|| {
        ClosureError::new(
            "r24-invalid-cross-arch-witness-signature",
            "cross-arch witness signature_hex must be 128 lower-case hex characters",
        )
    })?;
    let msg = format!("{R24_CROSS_ARCH_WITNESS_DOMAIN}\nsha256:{expected_stmt_digest}\n");
    if !verify_ed25519(&witness_pk, msg.as_bytes(), &sig_bytes) {
        return Err(ClosureError::new(
            "r24-invalid-cross-arch-witness-signature",
            "Ed25519 verification failed for R24 cross-architecture witness",
        ));
    }

    let st = &wit.statement;
    validate_digest(
        "primary_niche_corpus_output_sha256_hex",
        &st.primary_niche_corpus_output_sha256_hex,
    )?;
    validate_digest(
        "witness_niche_corpus_output_sha256_hex",
        &st.witness_niche_corpus_output_sha256_hex,
    )?;
    if st.primary_host == st.witness_host
        || st.primary_arch != "aarch64-apple-darwin"
        || st.witness_arch != "x86_64-unknown-linux-gnu"
        || !st.airgapped_lo_only_verified
        || st.external_network_interfaces_count != 0
        || st.latest_graph_manifest_digest != dossier.latest_graph_manifest_digest
        || st.warrant_v2_digest_hex != kv2.warrant_v2_digest_hex
        || st.verified_v3_lineage_generations < evo.promoted_v3_generations_verified
        || !st.cross_arch_niche_output_digests_identical
        || st.primary_niche_corpus_output_sha256_hex != st.witness_niche_corpus_output_sha256_hex
    {
        return Err(ClosureError::new(
            "r24-cross-arch-witness-unverified",
            "cross-host air-gapped Linux x86_64 witness parity or isolation invariant failed",
        ));
    }

    let status = if dossier.unresolved_blockers.is_empty() {
        DecisionStatus::Closed
    } else {
        DecisionStatus::NotYet
    };
    let decision = R24MarathonDecisionV1 {
        schema: R24_MARATHON_DECISION_SCHEMA.to_string(),
        scope: R24_MARATHON_SCOPE.to_string(),
        status,
        external_qualification_claimed: false,
        graph_manifest_digest: dossier.latest_graph_manifest_digest,
        native_tcb_digest: dossier.native_tcb_digest,
        wit_package_digest: dossier.wit_package_digest,
        warrant_v2_digest_hex: kv2.warrant_v2_digest_hex,
        conquered_wit_niches_count: evo.conquered_wit_niches_count,
        promoted_v3_procedures_count: evo.promoted_v3_procedures_count,
        promoted_reusable_wasm_subcomponents_count: evo.promoted_reusable_wasm_subcomponents_count,
        blockers: dossier.unresolved_blockers,
    };
    canonical_bytes_local("r24_marathon_decision", &decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::{encode_hex, sha256_hex, test_ed25519_public_key, test_ed25519_sign};
    use alloc::collections::BTreeMap;

    fn sample_fixture() -> (Vec<u8>, BTreeMap<String, Vec<u8>>) {
        let root_seed = [0x11; 32];
        let del_seed = [0x22; 32];
        let wit_seed = [0x33; 32];
        let root_pk = encode_hex(&test_ed25519_public_key(&root_seed));
        let del_pk = encode_hex(&test_ed25519_public_key(&del_seed));
        let wit_pk = encode_hex(&test_ed25519_public_key(&wit_seed));

        let g0 = "10".repeat(32);
        let g3 = "30".repeat(32);
        let warrant_v2 = "40".repeat(32);
        let compiler = "50".repeat(32);
        let compressor = "60".repeat(32);
        let out_sha = "70".repeat(32);

        let kv2 = R24KernelV2DurabilityAttestationV1 {
            schema: R24_KERNEL_V2_ATTESTATION_SCHEMA.to_string(),
            native_tcb_digest: KERNEL_V2_NATIVE_TCB_DIGEST_HEX.to_string(),
            root_private_key_destroyed_before_g1: true,
            wal_o1_replay_verified: true,
            wal_torn_tail_power_loss_recovered: true,
            wal_mid_log_tamper_rejected_fail_closed: true,
            wal_frames_replayed_before_compaction: 300,
            cas_blob_gc_preserved_transitive_roots: true,
            cas_blob_gc_reclaimed_orphan_candidates: 24,
            post_gc_mechanisms_json_bytes: 12_400,
            max_steady_state_mechanisms_json_bytes: 5_000_000,
            warrant_v2_digest_hex: warrant_v2.clone(),
            warrant_v2_max_delegated_generations: 100_000,
            warrant_v2_horizon_ms: REQUIRED_FIVE_DAY_HORIZON_MS,
            high_generation_slot_verified: 2_048,
            expired_warrant_v2_rejected_fail_closed: true,
            operator_max_requests_per_hour: 10,
            observed_max_http_requests_in_any_hour: 2,
            excess_hourly_http_rejected_fail_closed: true,
            gc_preserved_rolling_http_rate_window: true,
            autonomous_wake_loop_ticks_verified: true,
        };
        let evo = R24OpenEndedEvolutionAttestationV1 {
            schema: R24_EVOLUTION_ATTESTATION_SCHEMA.to_string(),
            g0_graph_manifest_digest: g0,
            latest_graph_manifest_digest: g3.clone(),
            compiler_tool_component_digest: compiler.clone(),
            library_compressor_component_digest: compressor.clone(),
            promoted_v3_generations_verified: 3,
            independent_substrate_v3_lineage_verified: true,
            g0_and_conquered_niches_non_regression_verified: true,
            lost_durable_jobs_count: 0,
            conquered_wit_niches_count: 10,
            distinct_niche_families_covered: 8,
            multi_component_dag_niches_composed: 2,
            trivial_constant_reward_hack_rejected: true,
            s3_holdout_bytes_leaked: false,
            max_cabi_arena_memory_drift_bytes: 0,
            promoted_v3_procedures_count: 4,
            promoted_reusable_wasm_subcomponents_count: 2,
            library_assisted_fuel_or_turn_reduction_verified: true,
            rustc_invocations_during_evolution: 0,
            wasm_tools_invocations_during_evolution: 0,
        };
        let stmt = R24CrossArchWitnessStatementV1 {
            primary_host: "bobs-mac-mini".to_string(),
            primary_arch: "aarch64-apple-darwin".to_string(),
            witness_host: "navillus".to_string(),
            witness_arch: "x86_64-unknown-linux-gnu".to_string(),
            airgapped_lo_only_verified: true,
            external_network_interfaces_count: 0,
            latest_graph_manifest_digest: g3.clone(),
            warrant_v2_digest_hex: warrant_v2,
            verified_v3_lineage_generations: 3,
            primary_niche_corpus_output_sha256_hex: out_sha.clone(),
            witness_niche_corpus_output_sha256_hex: out_sha,
            cross_arch_niche_output_digests_identical: true,
        };
        let stmt_digest = canonical_digest("stmt", &stmt).unwrap();
        let msg = format!("{R24_CROSS_ARCH_WITNESS_DOMAIN}\nsha256:{stmt_digest}\n");
        let sig_hex = encode_hex(&test_ed25519_sign(&wit_seed, msg.as_bytes()).1);
        let wit = R24CrossArchWitnessV1 {
            schema: R24_CROSS_ARCH_WITNESS_SCHEMA.to_string(),
            witness_signer_public_key_hex: wit_pk,
            statement: stmt,
            statement_digest_hex: stmt_digest,
            signature_hex: sig_hex,
        };

        let mut store = BTreeMap::new();
        let put = |val_bytes: Vec<u8>, s: &mut BTreeMap<String, Vec<u8>>| -> EvidenceBlobPointer {
            let dig = sha256_hex(&val_bytes);
            let len = val_bytes.len() as u64;
            s.insert(dig.clone(), val_bytes);
            EvidenceBlobPointer {
                digest: dig,
                size_bytes: len,
                media_type: "application/json".to_string(),
            }
        };
        let kv2_ptr = put(canonical_bytes_local("kv2", &kv2).unwrap(), &mut store);
        let evo_ptr = put(canonical_bytes_local("evo", &evo).unwrap(), &mut store);
        let wit_ptr = put(canonical_bytes_local("wit", &wit).unwrap(), &mut store);

        let dossier = R24MarathonDossierV1 {
            schema: R24_MARATHON_DOSSIER_SCHEMA.to_string(),
            latest_graph_manifest_digest: g3,
            native_tcb_digest: KERNEL_V2_NATIVE_TCB_DIGEST_HEX.to_string(),
            wit_package_digest: FACTORY_WIT_PACKAGE_DIGEST_HEX.to_string(),
            compiler_tool_component_digest: compiler,
            library_compressor_component_digest: compressor,
            root_certifier_public_key_hex: root_pk,
            delegated_certifier_public_key_hex: del_pk,
            kernel_v2_durability: kv2_ptr,
            open_ended_evolution: evo_ptr,
            cross_arch_witness: wit_ptr,
            unresolved_blockers: Vec::new(),
        };
        let d_bytes = canonical_bytes_local("dossier", &dossier).unwrap();
        (d_bytes, store)
    }

    #[test]
    fn valid_r24_marathon_dossier_closes_and_tampers_fail_closed() {
        let (dossier_bytes, store) = sample_fixture();
        let out = evaluate_r24_marathon_with_resolver(&dossier_bytes, |ptr| {
            store
                .get(&ptr.digest)
                .cloned()
                .ok_or_else(|| ClosureError::new("not-found", "missing"))
        })
        .unwrap();
        let dec: R24MarathonDecisionV1 = serde_json::from_slice(&out).unwrap();
        assert_eq!(dec.status, DecisionStatus::Closed);
        assert!(!dec.external_qualification_claimed);
        assert_eq!(dec.conquered_wit_niches_count, 10);

        // Tamper TCB digest -> fail closed
        let mut bad_tcb: R24MarathonDossierV1 = serde_json::from_slice(&dossier_bytes).unwrap();
        bad_tcb.native_tcb_digest = "00".repeat(32);
        let err = evaluate_r24_marathon_with_resolver(
            &canonical_bytes_local("bad", &bad_tcb).unwrap(),
            |ptr| Ok(store[&ptr.digest].clone()),
        )
        .unwrap_err();
        assert_eq!(err.code, "native-tcb-v2-drift-detected");
    }
}
