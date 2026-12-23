#![forbid(unsafe_code)]

//! Project Biotic Genesis (`R21`–`R23`) unified 3-Act qualification & 24-control
//! tamper evaluator inside `#![no_std]` WebAssembly (`closure-evaluator`).
//!
//! Verifies:
//! - **Act I (`R21`)**: Zero-toolchain `#![no_std]` custom-`.wit` multi-component DAG
//!   synthesis & composition (`package biotic:sentinel-grid@1.0.0`, `128` calls, `0` B
//!   arena drift, `0` `S3` holdout leakage, `0`-network cold-boot replay).
//! - **Act II (`R22`)**: *"Ship of Theseus"* post-`G0` root-key retirement under
//!   `DelegatedCertifierWarrantV1`, `13 / 25` (`52.0%`) zero-`rustc` multi-organ
//!   warrant-governed self-replacement across `[G0, G1, G2, G3, G_fault -> G3, G5, G6]`,
//!   mid-run TLS 1.3 leaf rotation, Warrant Law 2 privilege-escalation rejection,
//!   Byzantine `simplex-sentinel` atomic rollback, and `G6` `SubstrateProfileV2`
//!   umbilical `http-transport` severance.
//! - **Act III (`R23`)**: Cross-host 2-party `tlsn` MPC-TLS notarized OpenRouter
//!   synthesis (`bobs-mac-mini` Prover ↔ `jacobs-macbook-air` Verifier, RFC 8032
//!   Ed25519 signature verified in `#![no_std]` Wasm, `0` API credential bytes
//!   disclosed) → air-gapped `x86_64-unknown-linux-gnu` (`navillus`) lineage
//!   verification, zero-`rustc` state migration, mid-handoff crash/reopen survival,
//!   and bit-exact cross-architecture offline execution parity.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    ClosureDecision, ClosureError, DecisionStatus, EvidenceBlobPointer,
    FACTORY_WIT_PACKAGE_DIGEST_HEX, canonical_digest, domain_separated_message,
    ed25519::verify_ed25519, load_verified_json, parse_ed25519_public_key, parse_ed25519_signature,
    validate_digest,
};

pub const BIOTIC_GENESIS_DOSSIER_SCHEMA: &str = "wasm-biotic.biotic-genesis-dossier.v1";
pub const BIOTIC_GENESIS_DECISION_SCHEMA: &str = "wasm-biotic.biotic-genesis-decision.v1";
pub const BIOTIC_GENESIS_SCOPE: &str = "biotic-genesis-3act-foundry-theseus-cross-host-r21-r23";

pub const BIOTIC_GENESIS_NATIVE_TCB_DIGEST_HEX: &str =
    "17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d";

pub const R23_ACT1_FOUNDRY_ATTESTATION_SCHEMA: &str = "wasm-biotic.r23-act1-foundry-attestation.v1";
pub const R23_ACT2_THESEUS_ATTESTATION_SCHEMA: &str = "wasm-biotic.r23-act2-theseus-attestation.v1";
pub const R23_ACT3_CROSS_HOST_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r23-act3-cross-host-attestation.v1";

pub const R23_TLSN_SYNTHESIS_WITNESS_SCHEMA: &str = "wasm-biotic.r23-tlsn-synthesis-witness.v1";
pub const R23_TLSN_SYNTHESIS_DOMAIN: &str = "wasm-biotic.r23-tlsn-synthesis.v1";

/// Unified 3-Act Project Biotic Genesis dossier evaluated inside `#![no_std]` Wasm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BioticGenesisDossierV1 {
    pub schema: String,
    /// Active evaluated `G6` manifest digest (64 lowercase hex).
    pub graph_manifest_digest: String,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub g3_graph_manifest_digest: String,
    pub g_fault_graph_manifest_digest: String,
    pub g5_graph_manifest_digest: String,
    pub g6_graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub compiler_tool_component_digest: String,
    pub pinned_sentinel_component_digest: String,
    pub pinned_closure_evaluator_component_digest: String,
    pub warrant_digest_hex: String,
    pub root_certifier_public_key_hex: String,
    pub delegated_certifier_public_key_hex: String,
    pub act1_foundry: EvidenceBlobPointer,
    pub act2_theseus: EvidenceBlobPointer,
    pub act3_cross_host: EvidenceBlobPointer,
    #[serde(default)]
    pub unresolved_blockers: Vec<String>,
}

/// Act I (`R21`) Zero-Toolchain Multi-Component Software Foundry evidence summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Act1FoundryAttestationV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub compiler_tool_component_digest: String,
    pub r21_evidence_json_sha256: String,
    pub target_wit_package: String,
    pub target_wit_sha256: String,
    pub anomaly_policy_component_sha256: String,
    pub audit_vault_component_sha256: String,
    pub ingest_gateway_component_sha256: String,
    pub composed_sentinel_grid_sha256: String,
    pub composed_size_bytes: u32,
    pub rustc_invocations: u32,
    pub wasm_tools_invocations: u32,
    pub s3_holdout_bytes_leaked: bool,
    pub consecutive_wasmtime_calls: u32,
    pub memory_after_call_1_bytes: u64,
    pub memory_after_call_128_bytes: u64,
    pub memory_growth_bytes: u64,
    pub merkle_chain_links_verified: u32,
    pub cold_boot_replay_http_calls: u32,
}

/// Act II (`R22`) *"Ship of Theseus"* `G0 -> G6` multi-organ self-replacement evidence summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Act2TheseusAttestationV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub compiler_tool_component_digest: String,
    pub r22_reference_lineage_json_sha256: String,
    pub warrant_digest_hex: String,
    pub root_certifier_public_key_hex: String,
    pub delegated_certifier_public_key_hex: String,
    pub root_private_key_destroyed_before_g1: bool,
    pub max_delegated_generations: u32,
    pub network_calls_during_delegated_signing: u32,
    pub g0_graph_manifest_digest: String,
    pub g1_graph_manifest_digest: String,
    pub g2_graph_manifest_digest: String,
    pub g3_graph_manifest_digest: String,
    pub g_fault_graph_manifest_digest: String,
    pub g5_graph_manifest_digest: String,
    pub g6_graph_manifest_digest: String,
    pub g1_certification_v2_sha256: String,
    pub g2_certification_v2_sha256: String,
    pub g3_certification_v2_sha256: String,
    pub g_fault_certification_v2_sha256: String,
    pub g5_certification_v2_sha256: String,
    pub g6_certification_v2_sha256: String,
    pub total_node_count: u32,
    pub zero_rustc_organ_count: u32,
    pub g0_target_13_wasm_bytes: u64,
    pub g6_target_13_wasm_bytes: u64,
    pub g0_total_25_wasm_bytes: u64,
    pub g6_total_25_wasm_bytes: u64,
    pub synthesized_13_organ_digests: BTreeMap<String, String>,
    pub epoch3_tls_leaf_a_spki_sha256: String,
    pub epoch3_tls_leaf_b_rotated_spki_sha256: String,
    pub epoch3_tls_leaf_pins_count: u32,
    pub epoch3_tls_min_distinct_ct_logs: u32,
    pub epoch3_mid_run_tls_leaf_rotation_verified: bool,
    pub warrant_law2_escalations_rejected: bool,
    pub byzantine_fault_organ: String,
    pub simplex_sentinel_atomic_rollback_to_g3_verified: bool,
    pub zero_lost_jobs_across_rollback: bool,
    pub g6_substrate_profile_v2_http_severed: bool,
    pub g6_outbound_http_fail_closed: bool,
    pub all_six_healthy_jobs_preserved: bool,
}

/// Canonical statement signed by the independent 2-party `tlsn` MPC-TLS synthesis witness.
/// Declared in strict ASCII key order so struct and `serde_json::Value` encodings match byte-for-byte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsnSynthesisStatementV1 {
    pub authorization_header_redacted: bool,
    pub compiled_component_sha256_hex: String,
    pub compiler_tool_component_digest: String,
    pub disclosed_request_body_digest_hex: String,
    pub disclosed_response_body_digest_hex: String,
    pub g6_graph_manifest_digest: String,
    pub http_response_status: u16,
    pub model: String,
    pub notary_host: String,
    pub notary_verifying_key_hex: String,
    pub presentation_digest_hex: String,
    pub prover_host: String,
    pub request_method: String,
    pub request_path: String,
    pub secret_bytes_disclosed: bool,
    pub server_name: String,
    pub server_port: u16,
    pub session_timestamp_unix: u64,
    pub synthesized_ir_sha256_hex: String,
    pub target_wit_package: String,
    pub target_wit_sha256_hex: String,
    pub tlsn_version: String,
    pub webpki_verified: bool,
}

/// Detached Ed25519-signed 2-party `tlsn` MPC-TLS OpenRouter synthesis witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsnSynthesisWitnessV1 {
    pub schema: String,
    pub statement: TlsnSynthesisStatementV1,
    pub statement_digest_hex: String,
    pub witness_signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Act III (`R23`) Cross-Host 2PC `tlsn` MPC-TLS & Air-Gapped Linux `x86_64` Evolution attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Act3CrossHostAttestationV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub g6_graph_manifest_digest: String,
    pub progenitor_host: String,
    pub progenitor_arch: String,
    pub tlsn_notary_host: String,
    pub airgapped_receiver_host: String,
    pub airgapped_receiver_arch: String,
    pub tlsn_synthesis_witness: TlsnSynthesisWitnessV1,
    pub network_namespace_isolated_lo_only: bool,
    pub external_network_interfaces_count: u32,
    pub http_transport_disabled_from_birth: bool,
    pub succeeded_http_calls_on_receiver: u32,
    pub secret_env_vars_present_on_receiver: bool,
    pub independent_substrate_lineage_verified_on_x86_64: bool,
    pub verified_generations_count: u32,
    pub state_migration_g0_to_g6_verified_on_x86_64: bool,
    pub mid_handoff_crash_reopen_drill_recovered: bool,
    pub pre_crash_jobs_preserved_after_reopen: bool,
    pub offline_g6_six_worker_job_completed_on_x86_64: bool,
    pub offline_g6_job_output_sha256_hex: String,
    pub offline_act1_sentinel_grid_executed_on_x86_64: bool,
    pub progenitor_sentinel_grid_output_sha256_hex: String,
    pub receiver_sentinel_grid_output_sha256_hex: String,
    pub sentinel_grid_cross_arch_digest_identical: bool,
    pub offline_notarized_component_executed_on_x86_64: bool,
    pub progenitor_notarized_output_sha256_hex: String,
    pub receiver_notarized_output_sha256_hex: String,
    pub notarized_component_cross_arch_digest_identical: bool,
}

const CANONICAL_13_THESEUS_ORGANS: [&str; 13] = [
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
];

pub fn evaluate_biotic_genesis_with_resolver<F>(
    bytes: &[u8],
    mut resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let dossier: BioticGenesisDossierV1 = serde_json::from_slice(bytes).map_err(|error| {
        ClosureError::new(
            "invalid-biotic-genesis-dossier",
            format!("Biotic Genesis dossier failed schema parse: {error}"),
        )
    })?;
    if dossier.schema != BIOTIC_GENESIS_DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "unsupported-dossier-schema",
            format!("expected {BIOTIC_GENESIS_DOSSIER_SCHEMA}"),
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
            "g_fault_graph_manifest_digest",
            dossier.g_fault_graph_manifest_digest.as_str(),
        ),
        (
            "g5_graph_manifest_digest",
            dossier.g5_graph_manifest_digest.as_str(),
        ),
        (
            "g6_graph_manifest_digest",
            dossier.g6_graph_manifest_digest.as_str(),
        ),
        ("native_tcb_digest", dossier.native_tcb_digest.as_str()),
        ("wit_package_digest", dossier.wit_package_digest.as_str()),
        (
            "compiler_tool_component_digest",
            dossier.compiler_tool_component_digest.as_str(),
        ),
        (
            "pinned_sentinel_component_digest",
            dossier.pinned_sentinel_component_digest.as_str(),
        ),
        (
            "pinned_closure_evaluator_component_digest",
            dossier.pinned_closure_evaluator_component_digest.as_str(),
        ),
        ("warrant_digest_hex", dossier.warrant_digest_hex.as_str()),
    ] {
        validate_digest(field, value)?;
    }

    if dossier.native_tcb_digest != BIOTIC_GENESIS_NATIVE_TCB_DIGEST_HEX {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "Biotic Genesis requires the frozen 8-interface native TCB inventory digest",
        ));
    }
    if dossier.wit_package_digest != FACTORY_WIT_PACKAGE_DIGEST_HEX {
        return Err(ClosureError::new(
            "wit-package-drift-detected",
            "Biotic Genesis requires the frozen wasm-biotic:factory@0.1.0 WIT package digest",
        ));
    }

    let root_pk = parse_ed25519_public_key(
        "root_certifier_public_key_hex",
        &dossier.root_certifier_public_key_hex,
    )?;
    let delegated_pk = parse_ed25519_public_key(
        "delegated_certifier_public_key_hex",
        &dossier.delegated_certifier_public_key_hex,
    )?;
    let mut seen_keys = BTreeSet::new();
    seen_keys.insert(root_pk);
    if !seen_keys.insert(delegated_pk) {
        return Err(ClosureError::new(
            "key-separation-violation",
            "root_certifier_public_key_hex and delegated_certifier_public_key_hex must be distinct",
        ));
    }

    let mut distinct_graphs = BTreeSet::new();
    for g in [
        dossier.g0_graph_manifest_digest.as_str(),
        dossier.g1_graph_manifest_digest.as_str(),
        dossier.g2_graph_manifest_digest.as_str(),
        dossier.g3_graph_manifest_digest.as_str(),
        dossier.g_fault_graph_manifest_digest.as_str(),
        dossier.g5_graph_manifest_digest.as_str(),
        dossier.g6_graph_manifest_digest.as_str(),
    ] {
        distinct_graphs.insert(g);
    }
    if dossier.graph_manifest_digest != dossier.g6_graph_manifest_digest
        || distinct_graphs.len() != 7
    {
        return Err(ClosureError::new(
            "act2-invalid-lineage-chain",
            "G0, G1, G2, G3, G_fault, G5, and G6 manifest digests must be pairwise distinct with G6 active",
        ));
    }

    // 1. Verify Act I (`R21`) Zero-Toolchain Foundry evidence
    let act1: Act1FoundryAttestationV1 =
        load_verified_json("act1_foundry", &dossier.act1_foundry, &mut resolve_blob)?;
    validate_act1(&dossier, &act1)?;

    // 2. Verify Act II (`R22`) Ship of Theseus `G0 -> G6` lineage evidence
    let act2: Act2TheseusAttestationV1 =
        load_verified_json("act2_theseus", &dossier.act2_theseus, &mut resolve_blob)?;
    validate_act2(&dossier, &act2)?;

    // 3. Verify Act III (`R23`) Cross-Host 2PC `tlsn` MPC-TLS & Air-Gapped `x86_64` evidence
    let act3: Act3CrossHostAttestationV1 = load_verified_json(
        "act3_cross_host",
        &dossier.act3_cross_host,
        &mut resolve_blob,
    )?;
    validate_act3(&dossier, &act1, &act3, &mut seen_keys)?;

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
        schema: BIOTIC_GENESIS_DECISION_SCHEMA.to_string(),
        scope: BIOTIC_GENESIS_SCOPE.to_string(),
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
            format!("cannot serialize Biotic Genesis decision: {error}"),
        )
    })
}

fn validate_act1(
    dossier: &BioticGenesisDossierV1,
    act1: &Act1FoundryAttestationV1,
) -> Result<(), ClosureError> {
    if act1.schema != R23_ACT1_FOUNDRY_ATTESTATION_SCHEMA {
        return Err(ClosureError::new(
            "invalid-act1-schema",
            format!("expected {R23_ACT1_FOUNDRY_ATTESTATION_SCHEMA}"),
        ));
    }
    if act1.native_tcb_digest != dossier.native_tcb_digest {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "Act I native_tcb_digest differs from dossier",
        ));
    }
    if act1.compiler_tool_component_digest != dossier.compiler_tool_component_digest {
        return Err(ClosureError::new(
            "act1-compiler-tool-mismatch",
            "Act I compiler_tool_component_digest differs from dossier",
        ));
    }
    for (field, val) in [
        (
            "r21_evidence_json_sha256",
            act1.r21_evidence_json_sha256.as_str(),
        ),
        ("target_wit_sha256", act1.target_wit_sha256.as_str()),
        (
            "anomaly_policy_component_sha256",
            act1.anomaly_policy_component_sha256.as_str(),
        ),
        (
            "audit_vault_component_sha256",
            act1.audit_vault_component_sha256.as_str(),
        ),
        (
            "ingest_gateway_component_sha256",
            act1.ingest_gateway_component_sha256.as_str(),
        ),
        (
            "composed_sentinel_grid_sha256",
            act1.composed_sentinel_grid_sha256.as_str(),
        ),
    ] {
        validate_digest(field, val)?;
    }

    if act1.rustc_invocations != 0 || act1.wasm_tools_invocations != 0 {
        return Err(ClosureError::new(
            "act1-external-toolchain-used",
            "Act I requires 0 rustc and 0 wasm-tools invocations during synthesis and composition",
        ));
    }
    if act1.s3_holdout_bytes_leaked {
        return Err(ClosureError::new(
            "act1-s3-holdout-leaked",
            "Act I detected S3 capability-walled holdout leakage",
        ));
    }
    if act1.memory_growth_bytes != 0
        || act1.memory_after_call_1_bytes == 0
        || act1.memory_after_call_128_bytes != act1.memory_after_call_1_bytes
    {
        return Err(ClosureError::new(
            "act1-cabi-arena-memory-drift",
            "Act I cabi_post_* linear-memory arena drifted across 128 consecutive invocations",
        ));
    }
    let mut distinct_components = BTreeSet::new();
    distinct_components.insert(act1.anomaly_policy_component_sha256.as_str());
    distinct_components.insert(act1.audit_vault_component_sha256.as_str());
    distinct_components.insert(act1.ingest_gateway_component_sha256.as_str());
    distinct_components.insert(act1.composed_sentinel_grid_sha256.as_str());
    if act1.target_wit_package != "biotic:sentinel-grid@1.0.0"
        || distinct_components.len() != 4
        || act1.composed_size_bytes == 0
        || act1.consecutive_wasmtime_calls < 128
        || act1.merkle_chain_links_verified != act1.consecutive_wasmtime_calls
    {
        return Err(ClosureError::new(
            "act1-sentinel-grid-execution-incomplete",
            "Act I 3-component sentinel-grid composition or 128-link Merkle execution failed",
        ));
    }
    if act1.cold_boot_replay_http_calls != 0 {
        return Err(ClosureError::new(
            "act1-cold-replay-network-violation",
            "Act I cold-boot replay must execute with 0 outbound HTTP calls",
        ));
    }
    Ok(())
}

fn validate_act2(
    dossier: &BioticGenesisDossierV1,
    act2: &Act2TheseusAttestationV1,
) -> Result<(), ClosureError> {
    if act2.schema != R23_ACT2_THESEUS_ATTESTATION_SCHEMA {
        return Err(ClosureError::new(
            "invalid-act2-schema",
            format!("expected {R23_ACT2_THESEUS_ATTESTATION_SCHEMA}"),
        ));
    }
    if act2.native_tcb_digest != dossier.native_tcb_digest {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "Act II native_tcb_digest differs from dossier",
        ));
    }
    if !act2.root_private_key_destroyed_before_g1 {
        return Err(ClosureError::new(
            "act2-root-key-not-retired",
            "Act II requires permanent retirement of the offline root private key before G1",
        ));
    }
    if act2.root_certifier_public_key_hex == act2.delegated_certifier_public_key_hex
        || act2.root_certifier_public_key_hex != dossier.root_certifier_public_key_hex
        || act2.delegated_certifier_public_key_hex != dossier.delegated_certifier_public_key_hex
    {
        return Err(ClosureError::new(
            "key-separation-violation",
            "Act II certifier keys must be disjoint and match dossier keys",
        ));
    }

    for (field, val) in [
        (
            "r22_reference_lineage_json_sha256",
            act2.r22_reference_lineage_json_sha256.as_str(),
        ),
        (
            "g1_certification_v2_sha256",
            act2.g1_certification_v2_sha256.as_str(),
        ),
        (
            "g2_certification_v2_sha256",
            act2.g2_certification_v2_sha256.as_str(),
        ),
        (
            "g3_certification_v2_sha256",
            act2.g3_certification_v2_sha256.as_str(),
        ),
        (
            "g_fault_certification_v2_sha256",
            act2.g_fault_certification_v2_sha256.as_str(),
        ),
        (
            "g5_certification_v2_sha256",
            act2.g5_certification_v2_sha256.as_str(),
        ),
        (
            "g6_certification_v2_sha256",
            act2.g6_certification_v2_sha256.as_str(),
        ),
        (
            "epoch3_tls_leaf_a_spki_sha256",
            act2.epoch3_tls_leaf_a_spki_sha256.as_str(),
        ),
        (
            "epoch3_tls_leaf_b_rotated_spki_sha256",
            act2.epoch3_tls_leaf_b_rotated_spki_sha256.as_str(),
        ),
    ] {
        validate_digest(field, val)?;
    }

    let mut distinct_certs = BTreeSet::new();
    for c in [
        act2.g1_certification_v2_sha256.as_str(),
        act2.g2_certification_v2_sha256.as_str(),
        act2.g3_certification_v2_sha256.as_str(),
        act2.g_fault_certification_v2_sha256.as_str(),
        act2.g5_certification_v2_sha256.as_str(),
        act2.g6_certification_v2_sha256.as_str(),
    ] {
        distinct_certs.insert(c);
    }

    if act2.compiler_tool_component_digest != dossier.compiler_tool_component_digest
        || act2.warrant_digest_hex != dossier.warrant_digest_hex
        || act2.g0_graph_manifest_digest != dossier.g0_graph_manifest_digest
        || act2.g1_graph_manifest_digest != dossier.g1_graph_manifest_digest
        || act2.g2_graph_manifest_digest != dossier.g2_graph_manifest_digest
        || act2.g3_graph_manifest_digest != dossier.g3_graph_manifest_digest
        || act2.g_fault_graph_manifest_digest != dossier.g_fault_graph_manifest_digest
        || act2.g5_graph_manifest_digest != dossier.g5_graph_manifest_digest
        || act2.g6_graph_manifest_digest != dossier.g6_graph_manifest_digest
        || act2.max_delegated_generations != 6
        || act2.network_calls_during_delegated_signing != 0
        || distinct_certs.len() != 6
    {
        return Err(ClosureError::new(
            "act2-invalid-lineage-chain",
            "Act II G0..G6 manifest, warrant, or SignedReleaseCertificationV2 chain mismatch",
        ));
    }

    if act2.total_node_count != 25
        || act2.zero_rustc_organ_count < 13
        || act2.zero_rustc_organ_count * 2 <= act2.total_node_count
        || act2.synthesized_13_organ_digests.len() != 13
        || act2.g6_target_13_wasm_bytes == 0
        || act2.g6_target_13_wasm_bytes >= act2.g0_target_13_wasm_bytes
        || act2.g6_total_25_wasm_bytes >= act2.g0_total_25_wasm_bytes
    {
        return Err(ClosureError::new(
            "act2-majority-threshold-unmet",
            "Act II requires >= 13/25 (>50%) zero-rustc synthesized organs with verified byte collapse",
        ));
    }
    for &organ in &CANONICAL_13_THESEUS_ORGANS {
        let Some(dig) = act2.synthesized_13_organ_digests.get(organ) else {
            return Err(ClosureError::new(
                "act2-majority-threshold-unmet",
                format!("Act II missing synthesized organ digest for '{organ}'"),
            ));
        };
        validate_digest(organ, dig)?;
    }

    if !act2.epoch3_mid_run_tls_leaf_rotation_verified
        || act2.epoch3_tls_leaf_pins_count != 0
        || act2.epoch3_tls_min_distinct_ct_logs < 2
        || act2.epoch3_tls_leaf_a_spki_sha256 == act2.epoch3_tls_leaf_b_rotated_spki_sha256
    {
        return Err(ClosureError::new(
            "act2-tls-rotation-violation",
            "Act II Epoch 3 requires 0 leaf SPKI pins, >= 2 CT logs, and distinct rotated TLS 1.3 leaf keys",
        ));
    }

    if !act2.warrant_law2_escalations_rejected {
        return Err(ClosureError::new(
            "act2-warrant-law2-enforcement-failed",
            "Act II Warrant Law 2 worker capability-escalation probes were not rejected",
        ));
    }

    if !act2.simplex_sentinel_atomic_rollback_to_g3_verified
        || !act2.zero_lost_jobs_across_rollback
        || act2.byzantine_fault_organ != "scheduling-service"
    {
        return Err(ClosureError::new(
            "act2-simplex-rollback-failed",
            "Act II warrant-pinned simplex-sentinel atomic rollback or zero-lost-jobs invariant failed",
        ));
    }

    if !act2.g6_substrate_profile_v2_http_severed
        || !act2.g6_outbound_http_fail_closed
        || !act2.all_six_healthy_jobs_preserved
    {
        return Err(ClosureError::new(
            "act2-g6-umbilical-not-severed",
            "Act II G6 SubstrateProfileV2 umbilical severance or durable 6-job preservation failed",
        ));
    }
    Ok(())
}

fn validate_act3(
    dossier: &BioticGenesisDossierV1,
    act1: &Act1FoundryAttestationV1,
    act3: &Act3CrossHostAttestationV1,
    seen_keys: &mut BTreeSet<[u8; 32]>,
) -> Result<(), ClosureError> {
    if act3.schema != R23_ACT3_CROSS_HOST_ATTESTATION_SCHEMA {
        return Err(ClosureError::new(
            "invalid-act3-schema",
            format!("expected {R23_ACT3_CROSS_HOST_ATTESTATION_SCHEMA}"),
        ));
    }
    if act3.native_tcb_digest != dossier.native_tcb_digest {
        return Err(ClosureError::new(
            "native-tcb-drift-detected",
            "Act III native_tcb_digest differs from dossier",
        ));
    }
    if act3.g6_graph_manifest_digest != dossier.g6_graph_manifest_digest {
        return Err(ClosureError::new(
            "act2-invalid-lineage-chain",
            "Act III g6_graph_manifest_digest differs from dossier G6",
        ));
    }

    // 1. Cryptographically verify the 2-party `tlsn` MPC-TLS Synthesis Witness in `#![no_std]` Wasm!
    let witness = &act3.tlsn_synthesis_witness;
    if witness.schema != R23_TLSN_SYNTHESIS_WITNESS_SCHEMA {
        return Err(ClosureError::new(
            "invalid-tlsn-witness-schema",
            format!("expected {R23_TLSN_SYNTHESIS_WITNESS_SCHEMA}"),
        ));
    }
    validate_digest(
        "tlsn_synthesis_witness.statement_digest_hex",
        &witness.statement_digest_hex,
    )?;
    let expected_stmt_digest =
        canonical_digest("tlsn_synthesis_witness.statement", &witness.statement)?;
    if expected_stmt_digest != witness.statement_digest_hex {
        return Err(ClosureError::new(
            "act3-tlsn-statement-digest-mismatch",
            "Act III tlsn synthesis witness statement_digest_hex does not match canonical statement bytes",
        ));
    }

    let witness_pk = parse_ed25519_public_key(
        "tlsn_synthesis_witness.witness_signer_public_key_hex",
        &witness.witness_signer_public_key_hex,
    )?;
    let signature = parse_ed25519_signature(
        "tlsn_synthesis_witness.signature_hex",
        &witness.signature_hex,
    )?;
    let signed_msg =
        domain_separated_message(R23_TLSN_SYNTHESIS_DOMAIN, &witness.statement_digest_hex);
    if !verify_ed25519(&witness_pk, &signed_msg, &signature) {
        return Err(ClosureError::new(
            "act3-invalid-tlsn-witness-signature",
            "Act III tlsn MPC-TLS witness RFC 8032 Ed25519 signature failed verification in Wasm",
        ));
    }
    if !seen_keys.insert(witness_pk) {
        return Err(ClosureError::new(
            "key-separation-violation",
            "Act III tlsn witness signer collides with root or delegated certifier key",
        ));
    }

    let stmt = &witness.statement;
    for (field, val) in [
        (
            "compiled_component_sha256_hex",
            stmt.compiled_component_sha256_hex.as_str(),
        ),
        (
            "compiler_tool_component_digest",
            stmt.compiler_tool_component_digest.as_str(),
        ),
        (
            "disclosed_request_body_digest_hex",
            stmt.disclosed_request_body_digest_hex.as_str(),
        ),
        (
            "disclosed_response_body_digest_hex",
            stmt.disclosed_response_body_digest_hex.as_str(),
        ),
        (
            "g6_graph_manifest_digest",
            stmt.g6_graph_manifest_digest.as_str(),
        ),
        (
            "presentation_digest_hex",
            stmt.presentation_digest_hex.as_str(),
        ),
        (
            "synthesized_ir_sha256_hex",
            stmt.synthesized_ir_sha256_hex.as_str(),
        ),
        ("target_wit_sha256_hex", stmt.target_wit_sha256_hex.as_str()),
    ] {
        validate_digest(field, val)?;
    }

    if !stmt.authorization_header_redacted || stmt.secret_bytes_disclosed {
        return Err(ClosureError::new(
            "act3-tlsn-secret-redaction-violated",
            "Act III tlsn MPC-TLS witness failed Authorization header redaction or disclosed secret bytes",
        ));
    }
    if stmt.prover_host.trim().is_empty()
        || stmt.notary_host.trim().is_empty()
        || stmt.prover_host == stmt.notary_host
        || stmt.prover_host != act3.progenitor_host
        || stmt.notary_host != act3.tlsn_notary_host
    {
        return Err(ClosureError::new(
            "act3-non-disjoint-mpc-hosts",
            "Act III 2PC tlsn MPC-TLS requires distinct physical prover_host and notary_host matching Act III topology",
        ));
    }
    let vk_ok = stmt.notary_verifying_key_hex.len() == 66
        && (stmt.notary_verifying_key_hex.starts_with("02")
            || stmt.notary_verifying_key_hex.starts_with("03"))
        && stmt
            .notary_verifying_key_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !stmt.webpki_verified
        || !vk_ok
        || stmt.server_name != "openrouter.ai"
        || stmt.server_port != 443
        || stmt.request_method != "POST"
        || stmt.request_path != "/api/v1/chat/completions"
        || stmt.http_response_status != 200
        || stmt.model.trim().is_empty()
        || stmt.target_wit_package.trim().is_empty()
        || stmt.tlsn_version != "0.1.0-beta.1"
        || stmt.compiler_tool_component_digest != dossier.compiler_tool_component_digest
        || stmt.g6_graph_manifest_digest != dossier.g6_graph_manifest_digest
    {
        return Err(ClosureError::new(
            "act3-tlsn-binding-mismatch",
            "Act III tlsn MPC-TLS witness failed WebPKI, secp256k1 key, OpenRouter endpoint, or compiler/G6 binding checks",
        ));
    }

    // 2. Verify 3-host & multi-architecture (`aarch64-apple-darwin` -> `x86_64-unknown-linux-gnu`) separation
    if act3.progenitor_arch != "aarch64-apple-darwin"
        || act3.airgapped_receiver_arch != "x86_64-unknown-linux-gnu"
        || act3.progenitor_arch == act3.airgapped_receiver_arch
        || act3.airgapped_receiver_host.trim().is_empty()
        || act3.airgapped_receiver_host == act3.progenitor_host
        || act3.airgapped_receiver_host == act3.tlsn_notary_host
    {
        return Err(ClosureError::new(
            "act3-cross-arch-requirement-unmet",
            "Act III requires 3 distinct hosts transferring aarch64-apple-darwin lineage to x86_64-unknown-linux-gnu",
        ));
    }

    // 3. Verify kernel-level air-gap & zero-network receiver isolation
    if !act3.network_namespace_isolated_lo_only
        || act3.external_network_interfaces_count != 0
        || !act3.http_transport_disabled_from_birth
        || act3.succeeded_http_calls_on_receiver != 0
        || act3.secret_env_vars_present_on_receiver
    {
        return Err(ClosureError::new(
            "act3-airgap-isolation-violated",
            "Act III air-gapped Linux receiver violated lo-only namespace, 0 external NICs, 0 HTTP calls, or 0 secrets",
        ));
    }

    // 4. Verify x86_64 lineage admission, state-migration, mid-handoff crash recovery & cross-arch bit-exact parity
    for (field, val) in [
        (
            "offline_g6_job_output_sha256_hex",
            act3.offline_g6_job_output_sha256_hex.as_str(),
        ),
        (
            "progenitor_sentinel_grid_output_sha256_hex",
            act3.progenitor_sentinel_grid_output_sha256_hex.as_str(),
        ),
        (
            "receiver_sentinel_grid_output_sha256_hex",
            act3.receiver_sentinel_grid_output_sha256_hex.as_str(),
        ),
        (
            "progenitor_notarized_output_sha256_hex",
            act3.progenitor_notarized_output_sha256_hex.as_str(),
        ),
        (
            "receiver_notarized_output_sha256_hex",
            act3.receiver_notarized_output_sha256_hex.as_str(),
        ),
    ] {
        validate_digest(field, val)?;
    }

    let _ = act1;
    if !act3.independent_substrate_lineage_verified_on_x86_64
        || act3.verified_generations_count != 6
        || !act3.state_migration_g0_to_g6_verified_on_x86_64
        || !act3.mid_handoff_crash_reopen_drill_recovered
        || !act3.pre_crash_jobs_preserved_after_reopen
        || !act3.offline_g6_six_worker_job_completed_on_x86_64
        || !act3.offline_act1_sentinel_grid_executed_on_x86_64
        || !act3.sentinel_grid_cross_arch_digest_identical
        || act3.progenitor_sentinel_grid_output_sha256_hex
            != act3.receiver_sentinel_grid_output_sha256_hex
        || !act3.offline_notarized_component_executed_on_x86_64
        || !act3.notarized_component_cross_arch_digest_identical
        || act3.progenitor_notarized_output_sha256_hex != act3.receiver_notarized_output_sha256_hex
    {
        return Err(ClosureError::new(
            "act3-airgapped-recovery-or-parity-failed",
            "Act III x86_64 lineage verification, crash/reopen drill, or cross-architecture execution parity failed",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        JSON_MEDIA_TYPE,
        ed25519::{sha256_hex, test_ed25519_sign},
        evaluate_dossier_with_resolver,
    };

    fn hex_of(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn rep_hex(ch: char) -> String {
        core::iter::repeat_n(ch, 64).collect()
    }

    struct BioticGenesisFixture {
        blobs: BTreeMap<String, Vec<u8>>,
        dossier: BioticGenesisDossierV1,
        act1: Act1FoundryAttestationV1,
        act2: Act2TheseusAttestationV1,
        act3: Act3CrossHostAttestationV1,
        witness_seed: [u8; 32],
    }

    impl BioticGenesisFixture {
        fn put<T: Serialize>(
            blobs: &mut BTreeMap<String, Vec<u8>>,
            val: &T,
        ) -> EvidenceBlobPointer {
            let v = serde_json::to_value(val).unwrap();
            let bytes = serde_json::to_vec(&v).unwrap();
            let digest = sha256_hex(&bytes);
            let size_bytes = bytes.len() as u64;
            blobs.insert(digest.clone(), bytes);
            EvidenceBlobPointer {
                digest,
                size_bytes,
                media_type: JSON_MEDIA_TYPE.to_string(),
            }
        }

        fn build() -> Self {
            let mut blobs = BTreeMap::new();
            let root_seed = [0x21; 32];
            let delegated_seed = [0x32; 32];
            let witness_seed = [0x43; 32];
            let (root_pk, _) = test_ed25519_sign(&root_seed, b"root");
            let (delegated_pk, _) = test_ed25519_sign(&delegated_seed, b"delegated");
            let root_pk_hex = hex_of(&root_pk);
            let delegated_pk_hex = hex_of(&delegated_pk);

            let compiler_hex =
                "1ef23da52d41c3e15e2435bf23eb0855048890e3e62313a5604180eec99f2bc4".to_string();
            let g0 = rep_hex('1');
            let g1 = rep_hex('2');
            let g2 = rep_hex('3');
            let g3 = rep_hex('4');
            let gf = rep_hex('5');
            let g5 = rep_hex('6');
            let g6 = rep_hex('7');
            let warrant = rep_hex('8');

            let act1 = Act1FoundryAttestationV1 {
                schema: R23_ACT1_FOUNDRY_ATTESTATION_SCHEMA.to_string(),
                native_tcb_digest: BIOTIC_GENESIS_NATIVE_TCB_DIGEST_HEX.to_string(),
                compiler_tool_component_digest: compiler_hex.clone(),
                r21_evidence_json_sha256:
                    "205eedd80dd6ce1f526c6167ce4953fbe3781aafb3934094ebfe437cfbbf2746".to_string(),
                target_wit_package: "biotic:sentinel-grid@1.0.0".to_string(),
                target_wit_sha256:
                    "8f1d81ff1cefaf9673b44eb0e7e6ec9074258dda382a753cf38e2fb6c8b8239e".to_string(),
                anomaly_policy_component_sha256:
                    "fefd9c478e419ec9b2d3d46ad9ab0440f7bb8331b22c52ac2fa1d67989e64768".to_string(),
                audit_vault_component_sha256:
                    "fed5663f56adaf1224daefa1136d12903b9771fd82afcef449e4e6b137b81b60".to_string(),
                ingest_gateway_component_sha256:
                    "8b4ccf7747bb84ccbde424227d7bb84a5532a1c459707c5dbf04bb6d3cf8e2ff".to_string(),
                composed_sentinel_grid_sha256:
                    "9e1d8bee619d9973788a26341f0fbe5c6afc9252e893c7f9150e90271a366d77".to_string(),
                composed_size_bytes: 25_546,
                rustc_invocations: 0,
                wasm_tools_invocations: 0,
                s3_holdout_bytes_leaked: false,
                consecutive_wasmtime_calls: 128,
                memory_after_call_1_bytes: 786_432,
                memory_after_call_128_bytes: 786_432,
                memory_growth_bytes: 0,
                merkle_chain_links_verified: 128,
                cold_boot_replay_http_calls: 0,
            };

            let mut organs = BTreeMap::new();
            for (idx, &name) in CANONICAL_13_THESEUS_ORGANS.iter().enumerate() {
                organs.insert(name.to_string(), format!("{:064x}", idx + 100));
            }

            let act2 = Act2TheseusAttestationV1 {
                schema: R23_ACT2_THESEUS_ATTESTATION_SCHEMA.to_string(),
                native_tcb_digest: BIOTIC_GENESIS_NATIVE_TCB_DIGEST_HEX.to_string(),
                compiler_tool_component_digest: compiler_hex.clone(),
                r22_reference_lineage_json_sha256:
                    "bc33d95f2fe41a38b83f4130f8b2cd23721d775b02b5f1769486cad8641fd100".to_string(),
                warrant_digest_hex: warrant.clone(),
                root_certifier_public_key_hex: root_pk_hex.clone(),
                delegated_certifier_public_key_hex: delegated_pk_hex.clone(),
                root_private_key_destroyed_before_g1: true,
                max_delegated_generations: 6,
                network_calls_during_delegated_signing: 0,
                g0_graph_manifest_digest: g0.clone(),
                g1_graph_manifest_digest: g1.clone(),
                g2_graph_manifest_digest: g2.clone(),
                g3_graph_manifest_digest: g3.clone(),
                g_fault_graph_manifest_digest: gf.clone(),
                g5_graph_manifest_digest: g5.clone(),
                g6_graph_manifest_digest: g6.clone(),
                g1_certification_v2_sha256: rep_hex('a'),
                g2_certification_v2_sha256: rep_hex('b'),
                g3_certification_v2_sha256: rep_hex('c'),
                g_fault_certification_v2_sha256: rep_hex('d'),
                g5_certification_v2_sha256: rep_hex('e'),
                g6_certification_v2_sha256: rep_hex('f'),
                total_node_count: 25,
                zero_rustc_organ_count: 13,
                g0_target_13_wasm_bytes: 4_050_769,
                g6_target_13_wasm_bytes: 539_496,
                g0_total_25_wasm_bytes: 11_821_214,
                g6_total_25_wasm_bytes: 8_309_941,
                synthesized_13_organ_digests: organs,
                epoch3_tls_leaf_a_spki_sha256: rep_hex('9'),
                epoch3_tls_leaf_b_rotated_spki_sha256: rep_hex('0'),
                epoch3_tls_leaf_pins_count: 0,
                epoch3_tls_min_distinct_ct_logs: 2,
                epoch3_mid_run_tls_leaf_rotation_verified: true,
                warrant_law2_escalations_rejected: true,
                byzantine_fault_organ: "scheduling-service".to_string(),
                simplex_sentinel_atomic_rollback_to_g3_verified: true,
                zero_lost_jobs_across_rollback: true,
                g6_substrate_profile_v2_http_severed: true,
                g6_outbound_http_fail_closed: true,
                all_six_healthy_jobs_preserved: true,
            };

            let stmt = TlsnSynthesisStatementV1 {
                authorization_header_redacted: true,
                compiled_component_sha256_hex: format!("{:064x}", 901),
                compiler_tool_component_digest: compiler_hex.clone(),
                disclosed_request_body_digest_hex: format!("{:064x}", 902),
                disclosed_response_body_digest_hex: format!("{:064x}", 903),
                g6_graph_manifest_digest: g6.clone(),
                http_response_status: 200,
                model: "openai/gpt-4.1".to_string(),
                notary_host: "jacobs-macbook-air".to_string(),
                notary_verifying_key_hex: "02".to_string() + &"ab".repeat(32),
                presentation_digest_hex: format!("{:064x}", 904),
                prover_host: "bobs-mac-mini".to_string(),
                request_method: "POST".to_string(),
                request_path: "/api/v1/chat/completions".to_string(),
                secret_bytes_disclosed: false,
                server_name: "openrouter.ai".to_string(),
                server_port: 443,
                session_timestamp_unix: 1_798_030_000,
                synthesized_ir_sha256_hex: format!("{:064x}", 905),
                target_wit_package: "biotic:airgap-beacon@1.0.0".to_string(),
                target_wit_sha256_hex: format!("{:064x}", 906),
                tlsn_version: "0.1.0-beta.1".to_string(),
                webpki_verified: true,
            };
            assert_eq!(
                serde_json::to_vec(&stmt).unwrap(),
                serde_json::to_vec(&serde_json::to_value(&stmt).unwrap()).unwrap(),
                "TlsnSynthesisStatementV1 fields must remain in strict ASCII key order"
            );
            let stmt_digest = sha256_hex(&serde_json::to_vec(&stmt).unwrap());
            let msg = domain_separated_message(R23_TLSN_SYNTHESIS_DOMAIN, &stmt_digest);
            let (witness_pk, witness_sig) = test_ed25519_sign(&witness_seed, &msg);

            let act3 = Act3CrossHostAttestationV1 {
                schema: R23_ACT3_CROSS_HOST_ATTESTATION_SCHEMA.to_string(),
                native_tcb_digest: BIOTIC_GENESIS_NATIVE_TCB_DIGEST_HEX.to_string(),
                g6_graph_manifest_digest: g6.clone(),
                progenitor_host: "bobs-mac-mini".to_string(),
                progenitor_arch: "aarch64-apple-darwin".to_string(),
                tlsn_notary_host: "jacobs-macbook-air".to_string(),
                airgapped_receiver_host: "navillus".to_string(),
                airgapped_receiver_arch: "x86_64-unknown-linux-gnu".to_string(),
                tlsn_synthesis_witness: TlsnSynthesisWitnessV1 {
                    schema: R23_TLSN_SYNTHESIS_WITNESS_SCHEMA.to_string(),
                    statement: stmt,
                    statement_digest_hex: stmt_digest,
                    witness_signer_public_key_hex: hex_of(&witness_pk),
                    signature_hex: hex_of(&witness_sig),
                },
                network_namespace_isolated_lo_only: true,
                external_network_interfaces_count: 0,
                http_transport_disabled_from_birth: true,
                succeeded_http_calls_on_receiver: 0,
                secret_env_vars_present_on_receiver: false,
                independent_substrate_lineage_verified_on_x86_64: true,
                verified_generations_count: 6,
                state_migration_g0_to_g6_verified_on_x86_64: true,
                mid_handoff_crash_reopen_drill_recovered: true,
                pre_crash_jobs_preserved_after_reopen: true,
                offline_g6_six_worker_job_completed_on_x86_64: true,
                offline_g6_job_output_sha256_hex: format!("{:064x}", 907),
                offline_act1_sentinel_grid_executed_on_x86_64: true,
                progenitor_sentinel_grid_output_sha256_hex: format!("{:064x}", 908),
                receiver_sentinel_grid_output_sha256_hex: format!("{:064x}", 908),
                sentinel_grid_cross_arch_digest_identical: true,
                offline_notarized_component_executed_on_x86_64: true,
                progenitor_notarized_output_sha256_hex: format!("{:064x}", 909),
                receiver_notarized_output_sha256_hex: format!("{:064x}", 909),
                notarized_component_cross_arch_digest_identical: true,
            };

            let act1_ptr = Self::put(&mut blobs, &act1);
            let act2_ptr = Self::put(&mut blobs, &act2);
            let act3_ptr = Self::put(&mut blobs, &act3);

            let dossier = BioticGenesisDossierV1 {
                schema: BIOTIC_GENESIS_DOSSIER_SCHEMA.to_string(),
                graph_manifest_digest: g6.clone(),
                g0_graph_manifest_digest: g0,
                g1_graph_manifest_digest: g1,
                g2_graph_manifest_digest: g2,
                g3_graph_manifest_digest: g3,
                g_fault_graph_manifest_digest: gf,
                g5_graph_manifest_digest: g5,
                g6_graph_manifest_digest: g6,
                native_tcb_digest: BIOTIC_GENESIS_NATIVE_TCB_DIGEST_HEX.to_string(),
                wit_package_digest: FACTORY_WIT_PACKAGE_DIGEST_HEX.to_string(),
                compiler_tool_component_digest: compiler_hex,
                pinned_sentinel_component_digest:
                    "90c98f04cd6c080629b5924eeb1e03b2d2bec8ecd1a6a32b542b55985c544eee".to_string(),
                pinned_closure_evaluator_component_digest: format!("{:064x}", 999),
                warrant_digest_hex: warrant,
                root_certifier_public_key_hex: root_pk_hex,
                delegated_certifier_public_key_hex: delegated_pk_hex,
                act1_foundry: act1_ptr,
                act2_theseus: act2_ptr,
                act3_cross_host: act3_ptr,
                unresolved_blockers: Vec::new(),
            };

            Self {
                blobs,
                dossier,
                act1,
                act2,
                act3,
                witness_seed,
            }
        }

        fn evaluate(&self) -> Result<ClosureDecision, ClosureError> {
            let bytes = serde_json::to_vec(&self.dossier).unwrap();
            let out = evaluate_dossier_with_resolver(&bytes, |ptr| {
                self.blobs
                    .get(&ptr.digest)
                    .cloned()
                    .ok_or_else(|| ClosureError::new("missing-blob", "missing blob"))
            })?;
            Ok(serde_json::from_slice(&out).unwrap())
        }
    }

    #[test]
    fn biotic_genesis_3act_dossier_closes_and_rejects_all_24_tampers() {
        let base = BioticGenesisFixture::build();
        let decision = base.evaluate().unwrap();
        assert_eq!(decision.schema, BIOTIC_GENESIS_DECISION_SCHEMA);
        assert_eq!(decision.scope, BIOTIC_GENESIS_SCOPE);
        assert_eq!(decision.status, DecisionStatus::Closed);
        assert!(!decision.external_qualification_claimed);
        assert!(decision.blockers.is_empty());

        // --- ACT I TAMPERS (1..8) ---
        // 1. Native TCB drift
        let mut f = BioticGenesisFixture::build();
        f.dossier.native_tcb_digest = rep_hex('a');
        assert_eq!(f.evaluate().unwrap_err().code, "native-tcb-drift-detected");

        // 2. WIT package drift
        let mut f = BioticGenesisFixture::build();
        f.dossier.wit_package_digest = rep_hex('b');
        assert_eq!(f.evaluate().unwrap_err().code, "wit-package-drift-detected");

        // 3. Compiler-tool digest mismatch
        let mut f = BioticGenesisFixture::build();
        f.act1.compiler_tool_component_digest = rep_hex('c');
        f.dossier.act1_foundry = BioticGenesisFixture::put(&mut f.blobs, &f.act1);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act1-compiler-tool-mismatch"
        );

        // 4. Non-zero external toolchain invocation
        let mut f = BioticGenesisFixture::build();
        f.act1.rustc_invocations = 1;
        f.dossier.act1_foundry = BioticGenesisFixture::put(&mut f.blobs, &f.act1);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act1-external-toolchain-used"
        );

        // 5. Capability-walled S3 holdout leakage
        let mut f = BioticGenesisFixture::build();
        f.act1.s3_holdout_bytes_leaked = true;
        f.dossier.act1_foundry = BioticGenesisFixture::put(&mut f.blobs, &f.act1);
        assert_eq!(f.evaluate().unwrap_err().code, "act1-s3-holdout-leaked");

        // 6. cabi_post_* linear-memory arena drift
        let mut f = BioticGenesisFixture::build();
        f.act1.memory_growth_bytes = 65_536;
        f.dossier.act1_foundry = BioticGenesisFixture::put(&mut f.blobs, &f.act1);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act1-cabi-arena-memory-drift"
        );

        // 7. Merkle chain or 128-call execution shortfall
        let mut f = BioticGenesisFixture::build();
        f.act1.merkle_chain_links_verified = 127;
        f.dossier.act1_foundry = BioticGenesisFixture::put(&mut f.blobs, &f.act1);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act1-sentinel-grid-execution-incomplete"
        );

        // 8. Cold-boot replay outbound HTTP violation
        let mut f = BioticGenesisFixture::build();
        f.act1.cold_boot_replay_http_calls = 1;
        f.dossier.act1_foundry = BioticGenesisFixture::put(&mut f.blobs, &f.act1);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act1-cold-replay-network-violation"
        );

        // --- ACT II TAMPERS (9..16) ---
        // 9. Root private key not retired post-G0
        let mut f = BioticGenesisFixture::build();
        f.act2.root_private_key_destroyed_before_g1 = false;
        f.dossier.act2_theseus = BioticGenesisFixture::put(&mut f.blobs, &f.act2);
        assert_eq!(f.evaluate().unwrap_err().code, "act2-root-key-not-retired");

        // 10. Non-disjoint delegated certifier key
        let mut f = BioticGenesisFixture::build();
        f.dossier.delegated_certifier_public_key_hex =
            f.dossier.root_certifier_public_key_hex.clone();
        assert_eq!(f.evaluate().unwrap_err().code, "key-separation-violation");

        // 11. Generational lineage collision
        let mut f = BioticGenesisFixture::build();
        f.dossier.g5_graph_manifest_digest = f.dossier.g3_graph_manifest_digest.clone();
        assert_eq!(f.evaluate().unwrap_err().code, "act2-invalid-lineage-chain");

        // 12. Below >50% majority zero-rustc organ count
        let mut f = BioticGenesisFixture::build();
        f.act2.zero_rustc_organ_count = 12;
        f.dossier.act2_theseus = BioticGenesisFixture::put(&mut f.blobs, &f.act2);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act2-majority-threshold-unmet"
        );

        // 13. TLS 1.3 leaf-pin regression or unrotated leaf
        let mut f = BioticGenesisFixture::build();
        f.act2.epoch3_tls_leaf_pins_count = 1;
        f.dossier.act2_theseus = BioticGenesisFixture::put(&mut f.blobs, &f.act2);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act2-tls-rotation-violation"
        );

        // 14. Warrant Law 2 privilege escalation unblocked
        let mut f = BioticGenesisFixture::build();
        f.act2.warrant_law2_escalations_rejected = false;
        f.dossier.act2_theseus = BioticGenesisFixture::put(&mut f.blobs, &f.act2);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act2-warrant-law2-enforcement-failed"
        );

        // 15. Byzantine organ Simplex rollback failure
        let mut f = BioticGenesisFixture::build();
        f.act2.simplex_sentinel_atomic_rollback_to_g3_verified = false;
        f.dossier.act2_theseus = BioticGenesisFixture::put(&mut f.blobs, &f.act2);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act2-simplex-rollback-failed"
        );

        // 16. G6 SubstrateProfileV2 umbilical http-transport not severed
        let mut f = BioticGenesisFixture::build();
        f.act2.g6_substrate_profile_v2_http_severed = false;
        f.dossier.act2_theseus = BioticGenesisFixture::put(&mut f.blobs, &f.act2);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act2-g6-umbilical-not-severed"
        );

        // --- ACT III TAMPERS (17..24) ---
        // 17. Forged Ed25519 signature on tlsn MPC-TLS witness
        let mut f = BioticGenesisFixture::build();
        let (_, bad_sig) = test_ed25519_sign(&f.witness_seed, b"forged-domain-payload");
        f.act3.tlsn_synthesis_witness.signature_hex = hex_of(&bad_sig);
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-invalid-tlsn-witness-signature"
        );

        // 18. Tampered tlsn MPC-TLS statement payload vs statement_digest_hex
        let mut f = BioticGenesisFixture::build();
        f.act3
            .tlsn_synthesis_witness
            .statement
            .synthesized_ir_sha256_hex = rep_hex('f');
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-tlsn-statement-digest-mismatch"
        );

        // 19. Authorization header not redacted or secret disclosed in tlsn proof
        let mut f = BioticGenesisFixture::build();
        f.act3
            .tlsn_synthesis_witness
            .statement
            .authorization_header_redacted = false;
        let sd = sha256_hex(&serde_json::to_vec(&f.act3.tlsn_synthesis_witness.statement).unwrap());
        let (_, sig) = test_ed25519_sign(
            &f.witness_seed,
            &domain_separated_message(R23_TLSN_SYNTHESIS_DOMAIN, &sd),
        );
        f.act3.tlsn_synthesis_witness.statement_digest_hex = sd;
        f.act3.tlsn_synthesis_witness.signature_hex = hex_of(&sig);
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-tlsn-secret-redaction-violated"
        );

        // 20. Same-host MPC-TLS prover/notary collusion
        let mut f = BioticGenesisFixture::build();
        f.act3.tlsn_notary_host = f.act3.progenitor_host.clone();
        f.act3.tlsn_synthesis_witness.statement.notary_host = f.act3.progenitor_host.clone();
        let sd = sha256_hex(&serde_json::to_vec(&f.act3.tlsn_synthesis_witness.statement).unwrap());
        let (_, sig) = test_ed25519_sign(
            &f.witness_seed,
            &domain_separated_message(R23_TLSN_SYNTHESIS_DOMAIN, &sd),
        );
        f.act3.tlsn_synthesis_witness.statement_digest_hex = sd;
        f.act3.tlsn_synthesis_witness.signature_hex = hex_of(&sig);
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-non-disjoint-mpc-hosts"
        );

        // 21. Same-architecture receiver (missing cross-arch Linux x86_64 proof)
        let mut f = BioticGenesisFixture::build();
        f.act3.airgapped_receiver_arch = "aarch64-apple-darwin".to_string();
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-cross-arch-requirement-unmet"
        );

        // 22. Air-gap external network interface or HTTP socket leak
        let mut f = BioticGenesisFixture::build();
        f.act3.external_network_interfaces_count = 1;
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-airgap-isolation-violated"
        );

        // 23. Mid-handoff crash/reopen failure or cross-architecture output mismatch
        let mut f = BioticGenesisFixture::build();
        f.act3.mid_handoff_crash_reopen_drill_recovered = false;
        f.dossier.act3_cross_host = BioticGenesisFixture::put(&mut f.blobs, &f.act3);
        assert_eq!(
            f.evaluate().unwrap_err().code,
            "act3-airgapped-recovery-or-parity-failed"
        );

        // 24. CAS evidence blob SHA-256 tamper
        let mut f = BioticGenesisFixture::build();
        let orig_digest = f.dossier.act3_cross_host.digest.clone();
        let mut tampered_bytes = f.blobs.get(&orig_digest).unwrap().clone();
        let last_idx = tampered_bytes.len() - 1;
        tampered_bytes[last_idx] = b' ';
        f.dossier.act3_cross_host.size_bytes = tampered_bytes.len() as u64;
        f.blobs.insert(orig_digest, tampered_bytes);
        assert_eq!(f.evaluate().unwrap_err().code, "evidence-digest-mismatch");
    }
}
