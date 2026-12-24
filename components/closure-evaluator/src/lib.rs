#![cfg_attr(all(target_arch = "wasm32", not(test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Component-owned closure policy over an immutable evidence dossier.

extern crate alloc;

pub mod architectural_north_star;
pub mod biotic_genesis;
pub mod ed25519;
pub mod horizon_c;
pub mod horizon_d;
pub mod r24_marathon;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use ed25519::{decode_hex_exact, is_valid_ed25519_public_key, sha256_hex, verify_ed25519};
use serde::{Deserialize, Serialize};

/// Accepted bounded-local dossier schema.
pub const DOSSIER_SCHEMA: &str = "wasm-biotic.component-complete-dossier.v1";
/// Returned bounded-local decision schema.
pub const DECISION_SCHEMA: &str = "wasm-biotic.component-complete-decision.v1";
/// Accepted R5 External North-Star dossier schema.
pub const EXTERNAL_DOSSIER_SCHEMA: &str = "wasm-biotic.external-north-star-dossier.v1";
/// Returned R5 External North-Star decision schema.
pub const EXTERNAL_DECISION_SCHEMA: &str = "wasm-biotic.external-north-star-decision.v1";
/// Canonical document media type.
pub const JSON_MEDIA_TYPE: &str = "application/json";

/// Normative `wasm-biotic:factory@0.1.0` WIT package digest.
pub const FACTORY_WIT_PACKAGE_DIGEST_HEX: &str =
    "b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633";

/// Evidence schemas resolved from `blob-store` during R5 evaluation.
pub const SOURCE_PRECOMMIT_SCHEMA: &str = "wasm-biotic.r5-source-precommit.v1";
pub const LIVE_PROVIDER_EXCHANGE_SCHEMA: &str = "wasm-biotic.r5-live-provider-exchange.v1";
pub const PROVIDER_PROPOSAL_ENVELOPE_SCHEMA: &str = "wasm-biotic.provider-proposal-envelope.v1";
pub const TLS_PROVENANCE_WITNESS_SCHEMA: &str = "wasm-biotic.r5-tls-provenance-witness.v1";
pub const EXTERNAL_REGISTRY_RESOLUTION_SCHEMA: &str =
    "wasm-biotic.r5-external-registry-resolution.v1";
pub const EXTERNAL_CUSTODY_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r5-external-custody-attestation.v1";
pub const INDEPENDENT_REVIEW_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r5-independent-review-attestation.v1";

/// Detached Ed25519 domain separation tags for R5 external attestations.
pub const TLS_WITNESS_DOMAIN: &str = "wasm-biotic.r5-tls-provenance.v1";
pub const EXTERNAL_CUSTODY_DOMAIN: &str = "wasm-biotic.r5-external-custody.release.v1";
pub const INDEPENDENT_REVIEW_DOMAIN: &str = "wasm-biotic.r5-independent-review.v1";

/// Exact evidence classes required for bounded-local architectural closure.
pub const REQUIRED_EVIDENCE: [&str; 6] = [
    "graph-validation",
    "native-boundary",
    "complete-cycle",
    "restart-recovery",
    "adversarial-isolation",
    "successor-cycle",
];

/// Required external registry artifact names for R5-C3 resolution proof.
pub const REQUIRED_REGISTRY_ARTIFACTS: [&str; 5] = [
    "precommit",
    "signed-graph-package",
    "live-provider-exchange",
    "tlsn-presentation",
    "tls-provenance-witness",
];

#[derive(Deserialize)]
struct SchemaPeek {
    schema: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dossier {
    schema: String,
    graph_manifest_digest: String,
    native_tcb_digest: String,
    evidence: BTreeMap<String, String>,
    #[serde(default)]
    unresolved_blockers: Vec<String>,
}

/// Content-addressed blob pointer used in R5 External North-Star dossiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBlobPointer {
    /// 64 lower-case SHA-256 hex digest of the referenced JSON evidence blob.
    pub digest: String,
    /// Exact byte length of the referenced JSON evidence blob.
    pub size_bytes: u64,
    /// Must be `application/json`.
    pub media_type: String,
}

/// R5 External North-Star dossier resolved and verified inside WebAssembly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalNorthStarDossierV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub package_certifier_public_key_hex: String,
    pub source_precommit: EvidenceBlobPointer,
    pub live_provider_exchange: EvidenceBlobPointer,
    pub tls_provenance_witness: EvidenceBlobPointer,
    pub external_registry_resolution: EvidenceBlobPointer,
    pub external_custody_attestation: EvidenceBlobPointer,
    pub independent_review_attestation: EvidenceBlobPointer,
    #[serde(default)]
    pub unresolved_blockers: Vec<String>,
}

/// R5-C0 frozen source & cohort precommit document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePrecommitV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub wit_package_digest: String,
    pub package_certifier_public_key_hex: String,
    pub http_constraint_digest_hex: String,
    pub source_tree_digest_hex: String,
    pub precommitted_at_utc: String,
}

/// Summary of the signed component-owned OpenRouter proposal envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProposalEnvelopeV1 {
    pub schema: String,
    pub proposal_id: String,
    pub provider: String,
    pub model: String,
    pub destination_url: String,
    pub request_digest_hex: String,
    pub tree_digest_hex: String,
    pub artifact_digest_hex: String,
    pub prompt_body_digest_hex: String,
    pub response_body_digest_hex: String,
    pub effect_receipt_digest_hex: String,
    pub recommendation: String,
    pub external_transport_used: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub idempotency_key: String,
    pub signed_digest: String,
    pub key_id: String,
    pub signature_algorithm: String,
    pub signature_hex: String,
}

/// R5-C1 live external provider proposal & 6-worker cycle completion evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveProviderExchangeEvidenceV1 {
    pub schema: String,
    pub precommit_digest_hex: String,
    pub graph_manifest_digest: String,
    pub native_tcb_digest: String,
    pub http_constraint_digest_hex: String,
    pub provider: String,
    pub destination_url: String,
    pub model: String,
    pub proposal_envelope: VerifiedProposalEnvelopeV1,
    pub single_dispatch_initial_http_entries: u64,
    pub restart_replay_http_entries: u64,
    pub secret_leak_detected: bool,
    pub six_worker_job_id: String,
    pub six_worker_job_completed: bool,
    pub operation_count: u32,
    pub resolved_work_digest_hex: String,
    pub resolved_provider_policy: String,
}

/// Canonical statement signed by the separate `tlsn` MPC-TLS witness verifier.
/// Fields are declared in strict ASCII key order so struct and map canonical
/// JSON encodings are byte-identical across Rust and Python.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsProvenanceStatementV1 {
    pub authorization_header_redacted: bool,
    pub bound_artifact_digest_hex: String,
    pub bound_request_digest_hex: String,
    pub bound_tree_digest_hex: String,
    pub disclosed_request_body_digest_hex: String,
    pub disclosed_response_body_digest_hex: String,
    pub graph_manifest_digest: String,
    pub http_response_status: u16,
    pub notary_host: String,
    pub notary_verifying_key_hex: String,
    pub precommit_digest_hex: String,
    pub presentation_digest_hex: String,
    pub prover_host: String,
    pub recommendation: String,
    pub request_method: String,
    pub request_path: String,
    pub secret_bytes_disclosed: bool,
    pub server_name: String,
    pub server_port: u16,
    pub session_timestamp_unix: u64,
    pub tlsn_version: String,
    pub webpki_verified: bool,
}

/// R5-C2 Ed25519-signed two-party MPC-TLS (`tlsn`) provenance witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsProvenanceWitnessV1 {
    pub schema: String,
    pub statement: TlsProvenanceStatementV1,
    pub statement_digest_hex: String,
    pub witness_signer_public_key_hex: String,
    pub signature_hex: String,
}

/// One external artifact verified via both OCI (`ghcr.io`) and HTTPS release download.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedExternalArtifactV1 {
    pub name: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub oci_layer_verified: bool,
    pub release_asset_url: String,
    pub release_https_verified: bool,
}

/// R5-C3 external OCI registry and GitHub Releases HTTPS resolution report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRegistryResolutionV1 {
    pub schema: String,
    pub precommit_digest_hex: String,
    pub graph_manifest_digest: String,
    pub oci_registry: String,
    pub oci_repository: String,
    pub oci_manifest_digest: String,
    pub release_host: String,
    pub release_repository: String,
    pub release_tag: String,
    pub clean_directory_pull_verified: bool,
    pub all_digests_verified: bool,
    pub resolved_artifacts: Vec<ResolvedExternalArtifactV1>,
}

/// Canonical statement signed by external 2-of-3 human/organisational custodians.
/// Fields are declared in strict ASCII key order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalCustodyStatementV1 {
    pub external_registry_resolution_digest_hex: String,
    pub graph_manifest_digest: String,
    pub live_provider_exchange_digest_hex: String,
    pub native_tcb_digest: String,
    pub precommit_digest_hex: String,
    pub threshold: u8,
    pub tls_provenance_witness_digest_hex: String,
    pub total_custodians: u8,
}

/// Detached Ed25519 signature contributed by one external custodian.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianSignatureV1 {
    pub custodian_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// R5-C4 multi-party external custody attestation (2-of-3 quorum).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalCustodyAttestationV1 {
    pub schema: String,
    pub rehearsal_only_not_release_authority: bool,
    pub custody_independence: String,
    pub statement: ExternalCustodyStatementV1,
    pub statement_digest_hex: String,
    pub custodian_public_keys_hex: Vec<String>,
    pub signatures: Vec<CustodianSignatureV1>,
}

/// Canonical statement signed by an independent human reviewer.
/// Fields are declared in strict ASCII key order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentReviewStatementV1 {
    pub external_registry_resolution_digest_hex: String,
    pub graph_manifest_digest: String,
    pub live_provider_exchange_digest_hex: String,
    pub native_tcb_digest: String,
    pub precommit_digest_hex: String,
    pub tls_provenance_witness_digest_hex: String,
}

/// R5-C5 independent human reviewer attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentReviewAttestationV1 {
    pub schema: String,
    pub rehearsal_only_not_release_authority: bool,
    pub reviewer_independence: String,
    pub verdict: String,
    pub statement: IndependentReviewStatementV1,
    pub statement_digest_hex: String,
    pub reviewer_public_key_hex: Option<String>,
    pub signature_hex: Option<String>,
}

/// Closure evaluation status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DecisionStatus {
    /// All required evidence for the evaluated scope is present and verified.
    Closed,
    /// One or more evidence or external human ceremony gates remain pending.
    NotYet,
}

/// Canonical decision returned by [`evaluate_policy`] and
/// [`evaluate_dossier_with_resolver`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosureDecision {
    /// Decision wire schema.
    pub schema: String,
    /// Explicit bounded architectural or external operational scope.
    pub scope: String,
    /// Closure result.
    pub status: DecisionStatus,
    /// Exact graph evaluated.
    pub graph_manifest_digest: String,
    /// Exact native TCB evaluated.
    pub native_tcb_digest: String,
    /// Missing evidence classes, ceremony gates and declared blockers, sorted.
    pub blockers: Vec<String>,
    /// True iff `schema == EXTERNAL_DECISION_SCHEMA` and `status == Closed`.
    pub external_qualification_claimed: bool,
}

/// Fail-closed policy error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureError {
    /// Stable error code.
    pub code: String,
    /// Human-readable context.
    pub message: String,
}

impl ClosureError {
    /// Constructs a new fail-closed [`ClosureError`].
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Builds the human-auditable, domain-separated ASCII message signed by R5
/// external witnesses, custodians and independent reviewers:
/// `"{domain}\nsha256:{statement_digest_hex}\n"`.
#[must_use]
pub fn domain_separated_message(domain: &str, statement_digest_hex: &str) -> Vec<u8> {
    format!("{domain}\nsha256:{statement_digest_hex}\n").into_bytes()
}

/// Evaluates exact bounded-local dossier JSON without any host decision logic.
pub fn evaluate_policy(bytes: &[u8]) -> Result<Vec<u8>, ClosureError> {
    let dossier: Dossier = serde_json::from_slice(bytes).map_err(|error| {
        ClosureError::new(
            "invalid-dossier",
            format!("dossier is not canonical schema JSON: {error}"),
        )
    })?;
    if dossier.schema != DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "unsupported-dossier-schema",
            format!("expected {DOSSIER_SCHEMA}, received {}", dossier.schema),
        ));
    }
    validate_digest("graph_manifest_digest", &dossier.graph_manifest_digest)?;
    validate_digest("native_tcb_digest", &dossier.native_tcb_digest)?;

    let mut blockers = Vec::new();
    for evidence_class in REQUIRED_EVIDENCE {
        match dossier.evidence.get(evidence_class) {
            Some(digest) => validate_digest(evidence_class, digest)?,
            None => blockers.push(format!("missing-evidence:{evidence_class}")),
        }
    }
    for blocker in dossier.unresolved_blockers {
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
        schema: DECISION_SCHEMA.to_string(),
        scope: "bounded-local-component-complete-architecture".to_string(),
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
            format!("cannot encode decision: {error}"),
        )
    })
}

/// Dispatches either a bounded-local (`component-complete-dossier.v1`) or R5
/// External North-Star (`external-north-star-dossier.v1`) dossier using
/// `resolve_blob` to read referenced immutable evidence blobs.
pub fn evaluate_dossier_with_resolver<F>(
    bytes: &[u8],
    resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let peek: SchemaPeek = serde_json::from_slice(bytes).map_err(|error| {
        ClosureError::new(
            "invalid-dossier",
            format!("dossier is not canonical schema JSON: {error}"),
        )
    })?;
    if peek.schema == EXTERNAL_DOSSIER_SCHEMA {
        evaluate_external_policy_with_resolver(bytes, resolve_blob)
    } else if peek.schema == architectural_north_star::ARCHITECTURAL_NORTH_STAR_DOSSIER_SCHEMA {
        architectural_north_star::evaluate_architectural_north_star_with_resolver(
            bytes,
            resolve_blob,
        )
    } else if peek.schema == horizon_c::HORIZON_C_DOSSIER_SCHEMA {
        horizon_c::evaluate_horizon_c_with_resolver(bytes, resolve_blob)
    } else if peek.schema == horizon_d::HORIZON_D_DOSSIER_SCHEMA {
        horizon_d::evaluate_horizon_d_with_resolver(bytes, resolve_blob)
    } else if peek.schema == biotic_genesis::BIOTIC_GENESIS_DOSSIER_SCHEMA {
        biotic_genesis::evaluate_biotic_genesis_with_resolver(bytes, resolve_blob)
    } else if peek.schema == r24_marathon::R24_MARATHON_DOSSIER_SCHEMA {
        r24_marathon::evaluate_r24_marathon_with_resolver(bytes, resolve_blob)
    } else {
        evaluate_policy(bytes)
    }
}

/// Evaluates an R5 External North-Star dossier, verifying SHA-256 blob digests,
/// cross-artifact lineage, 6-key pairwise disjointness, and RFC 8032 Ed25519
/// detached signatures inside `#![no_std]` WebAssembly.
pub fn evaluate_external_policy_with_resolver<F>(
    bytes: &[u8],
    mut resolve_blob: F,
) -> Result<Vec<u8>, ClosureError>
where
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    let dossier: ExternalNorthStarDossierV1 = serde_json::from_slice(bytes).map_err(|error| {
        ClosureError::new(
            "invalid-external-dossier",
            format!("external dossier does not match schema: {error}"),
        )
    })?;
    if dossier.schema != EXTERNAL_DOSSIER_SCHEMA {
        return Err(ClosureError::new(
            "unsupported-dossier-schema",
            format!(
                "expected {EXTERNAL_DOSSIER_SCHEMA}, received {}",
                dossier.schema
            ),
        ));
    }
    validate_digest("graph_manifest_digest", &dossier.graph_manifest_digest)?;
    validate_digest("native_tcb_digest", &dossier.native_tcb_digest)?;
    let leaf_pk = parse_ed25519_public_key(
        "package_certifier_public_key_hex",
        &dossier.package_certifier_public_key_hex,
    )?;

    let mut seen_keys = BTreeSet::new();
    seen_keys.insert(leaf_pk);

    // 1. R5-C0: Source & Cohort Precommit
    let precommit: SourcePrecommitV1 = load_verified_json(
        "source_precommit",
        &dossier.source_precommit,
        &mut resolve_blob,
    )?;
    validate_precommit(&dossier, &precommit)?;

    // 2. R5-C1: Live External Provider Exchange & 6-Worker Cycle
    let live_exchange: LiveProviderExchangeEvidenceV1 = load_verified_json(
        "live_provider_exchange",
        &dossier.live_provider_exchange,
        &mut resolve_blob,
    )?;
    validate_live_provider_exchange(&dossier, &precommit, &live_exchange)?;

    // 3. R5-C2: Cross-Host 2PC `tlsn` MPC-TLS Provenance Witness
    let tls_witness: TlsProvenanceWitnessV1 = load_verified_json(
        "tls_provenance_witness",
        &dossier.tls_provenance_witness,
        &mut resolve_blob,
    )?;
    let notary_pk = validate_tls_provenance_witness(&dossier, &live_exchange, &tls_witness)?;
    if !seen_keys.insert(notary_pk) {
        return Err(ClosureError::new(
            "key-separation-violation",
            "TLS provenance witness signer collides with package certifier leaf key",
        ));
    }

    // 4. R5-C3: External OCI Registry & GitHub Releases HTTPS Resolution
    let registry_resolution: ExternalRegistryResolutionV1 = load_verified_json(
        "external_registry_resolution",
        &dossier.external_registry_resolution,
        &mut resolve_blob,
    )?;
    validate_external_registry_resolution(&dossier, &tls_witness, &registry_resolution)?;

    let mut blockers = Vec::new();

    // 5. R5-C4: Multi-Party External Custody Attestation (2-of-3 quorum)
    let custody: ExternalCustodyAttestationV1 = load_verified_json(
        "external_custody_attestation",
        &dossier.external_custody_attestation,
        &mut resolve_blob,
    )?;
    let custody_quorum_closed =
        validate_external_custody(&dossier, &custody, &mut seen_keys, &mut blockers)?;

    // 6. R5-C5: Independent Human Reviewer Attestation
    let review: IndependentReviewAttestationV1 = load_verified_json(
        "independent_review_attestation",
        &dossier.independent_review_attestation,
        &mut resolve_blob,
    )?;
    let review_closed =
        validate_independent_review(&dossier, &review, &mut seen_keys, &mut blockers)?;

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

    let closed =
        blockers.is_empty() && custody_quorum_closed && review_closed && seen_keys.len() == 6;

    if blockers.is_empty() && !closed {
        blockers.push("incomplete-six-key-separation-closure".to_string());
    }

    let decision = ClosureDecision {
        schema: EXTERNAL_DECISION_SCHEMA.to_string(),
        scope: "external-operational-north-star-cohort".to_string(),
        status: if closed {
            DecisionStatus::Closed
        } else {
            DecisionStatus::NotYet
        },
        graph_manifest_digest: dossier.graph_manifest_digest,
        native_tcb_digest: dossier.native_tcb_digest,
        blockers,
        external_qualification_claimed: closed,
    };
    serde_json::to_vec(&decision).map_err(|error| {
        ClosureError::new(
            "decision-serialization-failed",
            format!("cannot encode external decision: {error}"),
        )
    })
}

pub(crate) fn load_verified_json<T, F>(
    field: &str,
    pointer: &EvidenceBlobPointer,
    resolve_blob: &mut F,
) -> Result<T, ClosureError>
where
    T: for<'de> Deserialize<'de>,
    F: FnMut(&EvidenceBlobPointer) -> Result<Vec<u8>, ClosureError>,
{
    validate_digest(&format!("{field}.digest"), &pointer.digest)?;
    if pointer.media_type != JSON_MEDIA_TYPE {
        return Err(ClosureError::new(
            "invalid-evidence-media-type",
            format!("{field} must use {JSON_MEDIA_TYPE}"),
        ));
    }
    let bytes = resolve_blob(pointer)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != pointer.size_bytes {
        return Err(ClosureError::new(
            "evidence-size-mismatch",
            format!("{field} byte length does not match pointer size_bytes"),
        ));
    }
    if sha256_hex(&bytes) != pointer.digest {
        return Err(ClosureError::new(
            "evidence-digest-mismatch",
            format!("{field} SHA-256 digest does not match pointer digest"),
        ));
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        ClosureError::new(
            "invalid-evidence-json",
            format!("{field} JSON schema decode failed: {error}"),
        )
    })
}

pub(crate) fn canonical_digest<T: Serialize>(
    field: &str,
    value: &T,
) -> Result<String, ClosureError> {
    let sorted_value = serde_json::to_value(value).map_err(|error| {
        ClosureError::new(
            "serialization-failed",
            format!("cannot normalize canonical {field}: {error}"),
        )
    })?;
    let bytes = serde_json::to_vec(&sorted_value).map_err(|error| {
        ClosureError::new(
            "serialization-failed",
            format!("cannot encode canonical {field}: {error}"),
        )
    })?;
    Ok(sha256_hex(&bytes))
}

pub(crate) fn parse_ed25519_public_key(
    field: &str,
    hex_value: &str,
) -> Result<[u8; 32], ClosureError> {
    let key = decode_hex_exact::<32>(hex_value).ok_or_else(|| {
        ClosureError::new(
            "invalid-public-key",
            format!("{field} must be 64 lower-case hex characters"),
        )
    })?;
    if !is_valid_ed25519_public_key(&key) {
        return Err(ClosureError::new(
            "invalid-public-key",
            format!("{field} is not a canonical non-torsion RFC 8032 Ed25519 public key"),
        ));
    }
    Ok(key)
}

pub(crate) fn parse_ed25519_signature(
    field: &str,
    hex_value: &str,
) -> Result<[u8; 64], ClosureError> {
    decode_hex_exact::<64>(hex_value).ok_or_else(|| {
        ClosureError::new(
            "invalid-signature",
            format!("{field} must be 128 lower-case hex characters"),
        )
    })
}

fn validate_precommit(
    dossier: &ExternalNorthStarDossierV1,
    precommit: &SourcePrecommitV1,
) -> Result<(), ClosureError> {
    if precommit.schema != SOURCE_PRECOMMIT_SCHEMA {
        return Err(ClosureError::new(
            "invalid-precommit-schema",
            format!("expected {SOURCE_PRECOMMIT_SCHEMA}"),
        ));
    }
    validate_digest(
        "precommit.http_constraint_digest_hex",
        &precommit.http_constraint_digest_hex,
    )?;
    validate_digest(
        "precommit.source_tree_digest_hex",
        &precommit.source_tree_digest_hex,
    )?;
    if precommit.graph_manifest_digest != dossier.graph_manifest_digest
        || precommit.native_tcb_digest != dossier.native_tcb_digest
        || precommit.wit_package_digest != FACTORY_WIT_PACKAGE_DIGEST_HEX
        || precommit.package_certifier_public_key_hex != dossier.package_certifier_public_key_hex
        || precommit.precommitted_at_utc.trim().is_empty()
    {
        return Err(ClosureError::new(
            "precommit-binding-mismatch",
            "R5-C0 precommit does not bind the exact dossier graph, TCB, WIT package and leaf certifier",
        ));
    }
    Ok(())
}

fn validate_live_provider_exchange(
    dossier: &ExternalNorthStarDossierV1,
    precommit: &SourcePrecommitV1,
    exchange: &LiveProviderExchangeEvidenceV1,
) -> Result<(), ClosureError> {
    if exchange.schema != LIVE_PROVIDER_EXCHANGE_SCHEMA {
        return Err(ClosureError::new(
            "invalid-live-exchange-schema",
            format!("expected {LIVE_PROVIDER_EXCHANGE_SCHEMA}"),
        ));
    }
    if exchange.precommit_digest_hex != dossier.source_precommit.digest
        || exchange.graph_manifest_digest != dossier.graph_manifest_digest
        || exchange.native_tcb_digest != dossier.native_tcb_digest
        || exchange.http_constraint_digest_hex != precommit.http_constraint_digest_hex
        || exchange.provider != "openrouter-chat-completions-v1"
        || exchange.destination_url != "https://openrouter.ai/api/v1/chat/completions"
        || exchange.model.trim().is_empty()
    {
        return Err(ClosureError::new(
            "live-exchange-binding-mismatch",
            "R5-C1 live provider exchange is not bound to the exact precommit, constraint and OpenRouter endpoint",
        ));
    }
    let env = &exchange.proposal_envelope;
    if env.schema != PROVIDER_PROPOSAL_ENVELOPE_SCHEMA
        || env.provider != "openrouter-chat-completions-v1"
        || env.destination_url != exchange.destination_url
        || env.model != exchange.model
        || env.recommendation != "validate"
        || !env.external_transport_used
        || env.signature_algorithm != "ed25519"
        || env.proposal_id.trim().is_empty()
        || !env.key_id.starts_with("sha256:")
    {
        return Err(ClosureError::new(
            "invalid-proposal-envelope",
            "R5-C1 proposal envelope is missing required external OpenRouter approval semantics",
        ));
    }
    for (field, value) in [
        ("request_digest_hex", env.request_digest_hex.as_str()),
        ("tree_digest_hex", env.tree_digest_hex.as_str()),
        ("artifact_digest_hex", env.artifact_digest_hex.as_str()),
        (
            "prompt_body_digest_hex",
            env.prompt_body_digest_hex.as_str(),
        ),
        (
            "response_body_digest_hex",
            env.response_body_digest_hex.as_str(),
        ),
        (
            "effect_receipt_digest_hex",
            env.effect_receipt_digest_hex.as_str(),
        ),
        ("idempotency_key", env.idempotency_key.as_str()),
        ("signed_digest", env.signed_digest.as_str()),
        (
            "resolved_work_digest_hex",
            exchange.resolved_work_digest_hex.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    let key_hash = env.key_id.strip_prefix("sha256:").unwrap_or("");
    validate_digest("proposal_envelope.key_id", key_hash)?;
    let _ = parse_ed25519_signature("proposal_envelope.signature_hex", &env.signature_hex)?;
    if exchange.secret_leak_detected
        || exchange.single_dispatch_initial_http_entries < 2
        || exchange.restart_replay_http_entries != 0
        || !exchange.six_worker_job_completed
        || exchange.operation_count != 12
        || !exchange.six_worker_job_id.starts_with("job-sha256-")
        || exchange.resolved_provider_policy != "openrouter-chat-completions-v1"
    {
        return Err(ClosureError::new(
            "live-exchange-gate-failed",
            "R5-C1 failed secret confinement, single-dispatch restart replay or 6-worker/12-operation completion",
        ));
    }
    Ok(())
}

fn validate_tls_provenance_witness(
    dossier: &ExternalNorthStarDossierV1,
    live_exchange: &LiveProviderExchangeEvidenceV1,
    witness: &TlsProvenanceWitnessV1,
) -> Result<[u8; 32], ClosureError> {
    if witness.schema != TLS_PROVENANCE_WITNESS_SCHEMA {
        return Err(ClosureError::new(
            "invalid-tls-witness-schema",
            format!("expected {TLS_PROVENANCE_WITNESS_SCHEMA}"),
        ));
    }
    validate_digest(
        "tls_witness.statement_digest_hex",
        &witness.statement_digest_hex,
    )?;
    let expected_statement_digest = canonical_digest("tls_witness.statement", &witness.statement)?;
    if expected_statement_digest != witness.statement_digest_hex {
        return Err(ClosureError::new(
            "tls-witness-statement-digest-mismatch",
            "TLS provenance witness statement_digest_hex does not match canonical statement bytes",
        ));
    }
    let stmt = &witness.statement;
    for (field, value) in [
        (
            "disclosed_request_body_digest_hex",
            stmt.disclosed_request_body_digest_hex.as_str(),
        ),
        (
            "disclosed_response_body_digest_hex",
            stmt.disclosed_response_body_digest_hex.as_str(),
        ),
        (
            "presentation_digest_hex",
            stmt.presentation_digest_hex.as_str(),
        ),
        (
            "bound_request_digest_hex",
            stmt.bound_request_digest_hex.as_str(),
        ),
        ("bound_tree_digest_hex", stmt.bound_tree_digest_hex.as_str()),
        (
            "bound_artifact_digest_hex",
            stmt.bound_artifact_digest_hex.as_str(),
        ),
    ] {
        validate_digest(field, value)?;
    }
    let env = &live_exchange.proposal_envelope;
    if stmt.precommit_digest_hex != dossier.source_precommit.digest
        || stmt.graph_manifest_digest != dossier.graph_manifest_digest
        || stmt.server_name != "openrouter.ai"
        || stmt.server_port != 443
        || stmt.request_method != "POST"
        || stmt.request_path != "/api/v1/chat/completions"
        || stmt.prover_host.trim().is_empty()
        || stmt.notary_host.trim().is_empty()
        || stmt.prover_host == stmt.notary_host
        || stmt.tlsn_version.trim().is_empty()
        || stmt.notary_verifying_key_hex.trim().is_empty()
        || !stmt.webpki_verified
        || !stmt.authorization_header_redacted
        || stmt.secret_bytes_disclosed
        || stmt.http_response_status != 200
        || stmt.recommendation != "validate"
        || stmt.disclosed_request_body_digest_hex != env.prompt_body_digest_hex
        || stmt.bound_request_digest_hex != env.request_digest_hex
        || stmt.bound_tree_digest_hex != env.tree_digest_hex
        || stmt.bound_artifact_digest_hex != env.artifact_digest_hex
    {
        return Err(ClosureError::new(
            "tls-witness-binding-mismatch",
            "R5-C2 MPC-TLS provenance witness failed cross-host, WebPKI, redaction or prompt-binding invariants",
        ));
    }

    let witness_pk = parse_ed25519_public_key(
        "tls_witness.witness_signer_public_key_hex",
        &witness.witness_signer_public_key_hex,
    )?;
    let signature = parse_ed25519_signature("tls_witness.signature_hex", &witness.signature_hex)?;
    let msg = domain_separated_message(TLS_WITNESS_DOMAIN, &witness.statement_digest_hex);
    if !verify_ed25519(&witness_pk, &msg, &signature) {
        return Err(ClosureError::new(
            "invalid-tls-witness-signature",
            "R5-C2 MPC-TLS witness Ed25519 signature did not verify",
        ));
    }
    Ok(witness_pk)
}

fn validate_external_registry_resolution(
    dossier: &ExternalNorthStarDossierV1,
    tls_witness: &TlsProvenanceWitnessV1,
    resolution: &ExternalRegistryResolutionV1,
) -> Result<(), ClosureError> {
    if resolution.schema != EXTERNAL_REGISTRY_RESOLUTION_SCHEMA {
        return Err(ClosureError::new(
            "invalid-registry-resolution-schema",
            format!("expected {EXTERNAL_REGISTRY_RESOLUTION_SCHEMA}"),
        ));
    }
    let oci_manifest_hex = resolution
        .oci_manifest_digest
        .strip_prefix("sha256:")
        .ok_or_else(|| {
            ClosureError::new(
                "invalid-oci-manifest-digest",
                "oci_manifest_digest must start with sha256:",
            )
        })?;
    validate_digest("oci_manifest_digest", oci_manifest_hex)?;
    if resolution.precommit_digest_hex != dossier.source_precommit.digest
        || resolution.graph_manifest_digest != dossier.graph_manifest_digest
        || resolution.oci_registry != "ghcr.io"
        || resolution.oci_repository.trim().is_empty()
        || resolution.release_host != "github.com"
        || resolution.release_repository.trim().is_empty()
        || resolution.release_tag.trim().is_empty()
        || !resolution.clean_directory_pull_verified
        || !resolution.all_digests_verified
    {
        return Err(ClosureError::new(
            "registry-resolution-binding-mismatch",
            "R5-C3 external registry resolution failed ghcr.io / github.com pull verification invariants",
        ));
    }

    let mut by_name = BTreeMap::new();
    for item in &resolution.resolved_artifacts {
        validate_digest("resolved_artifact.sha256_hex", &item.sha256_hex)?;
        if item.size_bytes == 0
            || !item.oci_layer_verified
            || !item.release_https_verified
            || !item.release_asset_url.starts_with("https://github.com/")
        {
            return Err(ClosureError::new(
                "unverified-registry-artifact",
                format!(
                    "artifact {} did not verify across both OCI and HTTPS release",
                    item.name
                ),
            ));
        }
        if by_name.insert(item.name.as_str(), item).is_some() {
            return Err(ClosureError::new(
                "duplicate-registry-artifact",
                format!("duplicate resolved artifact {}", item.name),
            ));
        }
    }
    for required in REQUIRED_REGISTRY_ARTIFACTS {
        if !by_name.contains_key(required) {
            return Err(ClosureError::new(
                "missing-registry-artifact",
                format!("R5-C3 resolution is missing required artifact {required}"),
            ));
        }
    }
    if by_name["precommit"].sha256_hex != dossier.source_precommit.digest
        || by_name["live-provider-exchange"].sha256_hex != dossier.live_provider_exchange.digest
        || by_name["tls-provenance-witness"].sha256_hex != dossier.tls_provenance_witness.digest
        || by_name["tlsn-presentation"].sha256_hex != tls_witness.statement.presentation_digest_hex
    {
        return Err(ClosureError::new(
            "registry-artifact-digest-mismatch",
            "R5-C3 resolved artifacts do not match exact dossier and TLS presentation digests",
        ));
    }
    Ok(())
}

fn validate_external_custody(
    dossier: &ExternalNorthStarDossierV1,
    custody: &ExternalCustodyAttestationV1,
    seen_keys: &mut BTreeSet<[u8; 32]>,
    blockers: &mut Vec<String>,
) -> Result<bool, ClosureError> {
    if custody.schema != EXTERNAL_CUSTODY_ATTESTATION_SCHEMA {
        return Err(ClosureError::new(
            "invalid-custody-schema",
            format!("expected {EXTERNAL_CUSTODY_ATTESTATION_SCHEMA}"),
        ));
    }
    validate_digest(
        "custody.statement_digest_hex",
        &custody.statement_digest_hex,
    )?;
    if canonical_digest("custody.statement", &custody.statement)? != custody.statement_digest_hex {
        return Err(ClosureError::new(
            "custody-statement-digest-mismatch",
            "R5-C4 custody statement_digest_hex does not match canonical statement bytes",
        ));
    }
    let stmt = &custody.statement;
    if stmt.precommit_digest_hex != dossier.source_precommit.digest
        || stmt.graph_manifest_digest != dossier.graph_manifest_digest
        || stmt.native_tcb_digest != dossier.native_tcb_digest
        || stmt.live_provider_exchange_digest_hex != dossier.live_provider_exchange.digest
        || stmt.tls_provenance_witness_digest_hex != dossier.tls_provenance_witness.digest
        || stmt.external_registry_resolution_digest_hex
            != dossier.external_registry_resolution.digest
        || stmt.threshold != 2
        || stmt.total_custodians != 3
    {
        return Err(ClosureError::new(
            "custody-statement-binding-mismatch",
            "R5-C4 custody statement does not bind the exact R5 cohort and 2-of-3 quorum policy",
        ));
    }

    if custody.rehearsal_only_not_release_authority {
        blockers.push("rehearsal-evidence-not-release-authority".to_string());
    }
    if custody.custody_independence != "external-multi-party" {
        blockers.push("single-operator-custody-not-independent".to_string());
    }

    let mut policy_keys = BTreeSet::new();
    let mut prev_hex: Option<&str> = None;
    for key_hex in &custody.custodian_public_keys_hex {
        if prev_hex.is_some_and(|previous| previous >= key_hex.as_str()) {
            return Err(ClosureError::new(
                "unsorted-custodian-keys",
                "custodian_public_keys_hex must be strictly sorted and unique",
            ));
        }
        prev_hex = Some(key_hex);
        let pk = parse_ed25519_public_key("custodian_public_key_hex", key_hex)?;
        if !seen_keys.insert(pk) {
            return Err(ClosureError::new(
                "key-separation-violation",
                "custodian public key collides with another R5 role key",
            ));
        }
        policy_keys.insert(pk);
    }

    let msg = domain_separated_message(EXTERNAL_CUSTODY_DOMAIN, &custody.statement_digest_hex);
    let mut verified_signers = BTreeSet::new();
    for entry in &custody.signatures {
        if entry.custodian_id.trim().is_empty() {
            return Err(ClosureError::new(
                "invalid-custodian-id",
                "custodian_id must not be blank",
            ));
        }
        let pk = decode_hex_exact::<32>(&entry.public_key_hex).ok_or_else(|| {
            ClosureError::new(
                "invalid-ed25519-public-key",
                "custody.signature.public_key_hex must be 64 lower-case hex characters",
            )
        })?;
        if !policy_keys.contains(&pk) {
            return Err(ClosureError::new(
                "unknown-custodian-signer",
                "custodian signature public key is not in custodian_public_keys_hex",
            ));
        }
        if !verified_signers.insert(pk) {
            return Err(ClosureError::new(
                "duplicate-custodian-signature",
                "the same custodian key may not be counted twice toward the 2-of-3 quorum",
            ));
        }
        let sig = parse_ed25519_signature("custody.signature.signature_hex", &entry.signature_hex)?;
        if !verify_ed25519(&pk, &msg, &sig) {
            return Err(ClosureError::new(
                "invalid-custodian-signature",
                format!(
                    "Ed25519 signature verification failed for {}",
                    entry.custodian_id
                ),
            ));
        }
    }

    if policy_keys.len() != 3 || verified_signers.len() < 2 {
        blockers.push("pending-external-custodian-quorum".to_string());
        return Ok(false);
    }
    Ok(!custody.rehearsal_only_not_release_authority
        && custody.custody_independence == "external-multi-party")
}

fn validate_independent_review(
    dossier: &ExternalNorthStarDossierV1,
    review: &IndependentReviewAttestationV1,
    seen_keys: &mut BTreeSet<[u8; 32]>,
    blockers: &mut Vec<String>,
) -> Result<bool, ClosureError> {
    if review.schema != INDEPENDENT_REVIEW_ATTESTATION_SCHEMA {
        return Err(ClosureError::new(
            "invalid-review-schema",
            format!("expected {INDEPENDENT_REVIEW_ATTESTATION_SCHEMA}"),
        ));
    }
    validate_digest("review.statement_digest_hex", &review.statement_digest_hex)?;
    if canonical_digest("review.statement", &review.statement)? != review.statement_digest_hex {
        return Err(ClosureError::new(
            "review-statement-digest-mismatch",
            "R5-C5 review statement_digest_hex does not match canonical statement bytes",
        ));
    }
    let stmt = &review.statement;
    if stmt.precommit_digest_hex != dossier.source_precommit.digest
        || stmt.graph_manifest_digest != dossier.graph_manifest_digest
        || stmt.native_tcb_digest != dossier.native_tcb_digest
        || stmt.live_provider_exchange_digest_hex != dossier.live_provider_exchange.digest
        || stmt.tls_provenance_witness_digest_hex != dossier.tls_provenance_witness.digest
        || stmt.external_registry_resolution_digest_hex
            != dossier.external_registry_resolution.digest
    {
        return Err(ClosureError::new(
            "review-statement-binding-mismatch",
            "R5-C5 independent review statement does not bind the exact R5 cohort",
        ));
    }

    if review.rehearsal_only_not_release_authority {
        blockers.push("rehearsal-evidence-not-release-authority".to_string());
    }
    if review.reviewer_independence != "external-independent-human" {
        blockers.push("reviewer-not-external-independent-human".to_string());
    }

    let parsed_pk = match &review.reviewer_public_key_hex {
        Some(pk_hex) => {
            let pk = parse_ed25519_public_key("reviewer_public_key_hex", pk_hex)?;
            if !seen_keys.insert(pk) {
                return Err(ClosureError::new(
                    "key-separation-violation",
                    "independent reviewer public key collides with another R5 role key",
                ));
            }
            Some(pk)
        }
        None => None,
    };

    match review.verdict.as_str() {
        "pending" => {
            if review.signature_hex.is_some() {
                return Err(ClosureError::new(
                    "unexpected-pending-review-signature",
                    "pending review attestation must not carry a signature",
                ));
            }
            blockers.push("pending-independent-human-reviewer-signature".to_string());
            Ok(false)
        }
        "rejected" => {
            blockers.push("independent-reviewer-rejected".to_string());
            Ok(false)
        }
        "approved" => {
            let pk = parsed_pk.ok_or_else(|| {
                ClosureError::new(
                    "missing-reviewer-public-key",
                    "approved independent review requires reviewer_public_key_hex",
                )
            })?;
            let sig_hex = review.signature_hex.as_ref().ok_or_else(|| {
                ClosureError::new(
                    "missing-reviewer-signature",
                    "approved independent review requires signature_hex",
                )
            })?;
            let sig = parse_ed25519_signature("review.signature_hex", sig_hex)?;
            let msg =
                domain_separated_message(INDEPENDENT_REVIEW_DOMAIN, &review.statement_digest_hex);
            if !verify_ed25519(&pk, &msg, &sig) {
                return Err(ClosureError::new(
                    "invalid-reviewer-signature",
                    "R5-C5 independent reviewer Ed25519 signature did not verify",
                ));
            }
            Ok(!review.rehearsal_only_not_release_authority
                && review.reviewer_independence == "external-independent-human")
        }
        other => Err(ClosureError::new(
            "invalid-review-verdict",
            format!("unsupported review verdict {other}"),
        )),
    }
}

pub(crate) fn validate_digest(field: &str, digest: &str) -> Result<(), ClosureError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ClosureError::new(
            "invalid-digest",
            format!("{field} must be 64 lower-case SHA-256 hex characters"),
        ));
    }
    Ok(())
}

#[cfg(all(target_arch = "wasm32", not(test)))]
#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[cfg(all(target_arch = "wasm32", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(all(target_arch = "wasm32", not(test)))]
#[unsafe(no_mangle)]
unsafe extern "C" fn cabi_realloc(
    old_pointer: *mut u8,
    old_length: usize,
    alignment: usize,
    new_length: usize,
) -> *mut u8 {
    use alloc::alloc::{Layout, alloc, dealloc, handle_alloc_error, realloc};
    let alignment = alignment.max(1);
    if old_pointer.is_null() {
        if new_length == 0 {
            return core::ptr::null_mut();
        }
        let layout = Layout::from_size_align(new_length, alignment)
            .unwrap_or_else(|_| core::arch::wasm32::unreachable());
        let pointer = unsafe { alloc(layout) };
        if pointer.is_null() {
            handle_alloc_error(layout);
        }
        pointer
    } else {
        let old_layout = Layout::from_size_align(old_length.max(1), alignment)
            .unwrap_or_else(|_| core::arch::wasm32::unreachable());
        if new_length == 0 {
            unsafe { dealloc(old_pointer, old_layout) };
            core::ptr::null_mut()
        } else {
            let pointer = unsafe { realloc(old_pointer, old_layout, new_length) };
            if pointer.is_null() {
                let layout = Layout::from_size_align(new_length, alignment)
                    .unwrap_or_else(|_| core::arch::wasm32::unreachable());
                handle_alloc_error(layout);
            }
            pointer
        }
    }
}

#[cfg(all(target_arch = "wasm32", not(test)))]
#[unsafe(no_mangle)]
unsafe extern "C" fn memcmp(left: *const u8, right: *const u8, length: usize) -> i32 {
    for offset in 0..length {
        let left_byte = unsafe { *left.add(offset) };
        let right_byte = unsafe { *right.add(offset) };
        if left_byte != right_byte {
            return i32::from(left_byte) - i32::from(right_byte);
        }
    }
    0
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    wit_bindgen::generate!({
        path: "../../wit/wasm-biotic",
        world: "closure-evaluator-component",
    });

    use exports::wasm_biotic::factory::closure_evaluator::Guest as ClosureGuest;
    use exports::wasm_biotic::factory::component_task::Guest as TaskGuest;
    use wasm_biotic::factory::foundation::{BlobRef, Digest, Failure, HashAlgorithm};

    struct ClosureEvaluatorComponent;

    impl ClosureGuest for ClosureEvaluatorComponent {
        fn evaluate(dossier: BlobRef) -> Result<BlobRef, Failure> {
            evaluate(dossier)
        }
    }

    impl TaskGuest for ClosureEvaluatorComponent {
        fn run(input: BlobRef) -> Result<BlobRef, Failure> {
            evaluate(input)
        }
    }

    fn evaluate(dossier: BlobRef) -> Result<BlobRef, Failure> {
        let bytes = wasm_biotic::factory::blob_store::get(&dossier)?;
        let decision = evaluate_dossier_with_resolver(&bytes, |pointer| {
            let reference = BlobRef {
                content_digest: Digest {
                    algorithm: HashAlgorithm::Sha256,
                    hex: pointer.digest.clone(),
                },
                size_bytes: pointer.size_bytes,
                media_type: pointer.media_type.clone(),
            };
            wasm_biotic::factory::blob_store::get(&reference)
                .map_err(|failure| ClosureError::new(failure.code, failure.message))
        })
        .map_err(policy_failure)?;
        Ok(wasm_biotic::factory::blob_store::put(
            JSON_MEDIA_TYPE,
            &decision,
        )?)
    }

    fn policy_failure(error: ClosureError) -> Failure {
        Failure {
            code: error.code,
            message: error.message,
            retryable: false,
            evidence: None,
        }
    }

    export!(ClosureEvaluatorComponent);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519::{encode_hex, test_ed25519_public_key, test_ed25519_sign};

    fn digest(character: char) -> String {
        core::iter::repeat_n(character, 64).collect()
    }

    fn dossier(evidence: &[&str], blockers: &[&str]) -> Vec<u8> {
        let evidence = evidence
            .iter()
            .map(|name| ((*name).to_string(), digest('c')))
            .collect::<BTreeMap<_, _>>();
        serde_json::to_vec(&serde_json::json!({
            "schema": DOSSIER_SCHEMA,
            "graph_manifest_digest": digest('a'),
            "native_tcb_digest": digest('b'),
            "evidence": evidence,
            "unresolved_blockers": blockers,
        }))
        .unwrap()
    }

    #[test]
    fn complete_evidence_closes_only_the_bounded_architecture_scope() {
        let bytes = evaluate_policy(&dossier(&REQUIRED_EVIDENCE, &[])).unwrap();
        let decision: ClosureDecision = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decision.status, DecisionStatus::Closed);
        assert!(!decision.external_qualification_claimed);
    }

    #[test]
    fn missing_or_declared_blockers_produce_not_yet() {
        let bytes = evaluate_policy(&dossier(
            &REQUIRED_EVIDENCE[..5],
            &["independent-substrate"],
        ))
        .unwrap();
        let decision: ClosureDecision = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decision.status, DecisionStatus::NotYet);
        assert_eq!(decision.blockers.len(), 2);
    }

    #[test]
    fn malformed_digests_and_unknown_schemas_fail_closed() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&dossier(&REQUIRED_EVIDENCE, &[])).unwrap();
        value["graph_manifest_digest"] = serde_json::Value::String("not-a-digest".to_string());
        assert_eq!(
            evaluate_policy(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .code,
            "invalid-digest"
        );
        value["graph_manifest_digest"] = serde_json::Value::String(digest('a'));
        value["schema"] = serde_json::Value::String("unknown".to_string());
        assert_eq!(
            evaluate_policy(&serde_json::to_vec(&value).unwrap())
                .unwrap_err()
                .code,
            "unsupported-dossier-schema"
        );
    }

    struct ExternalFixture {
        blobs: BTreeMap<String, Vec<u8>>,
        dossier: ExternalNorthStarDossierV1,
        custody: ExternalCustodyAttestationV1,
        review: IndependentReviewAttestationV1,
        leaf_seed: [u8; 32],
        notary_seed: [u8; 32],
        custodian_seeds: [[u8; 32]; 3],
        reviewer_seed: [u8; 32],
    }

    impl ExternalFixture {
        fn put<T: Serialize>(&mut self, value: &T) -> EvidenceBlobPointer {
            let bytes = serde_json::to_vec(value).unwrap();
            let digest = sha256_hex(&bytes);
            let ptr = EvidenceBlobPointer {
                digest: digest.clone(),
                size_bytes: bytes.len() as u64,
                media_type: JSON_MEDIA_TYPE.to_string(),
            };
            self.blobs.insert(digest, bytes);
            ptr
        }

        fn build(signed_humans: bool, rehearsal: bool) -> Self {
            let mut blobs = BTreeMap::new();
            let leaf_seed = [0x11; 32];
            let notary_seed = [0x22; 32];
            let raw_custodian_seeds = [[0x33; 32], [0x44; 32], [0x55; 32]];
            let reviewer_seed = [0x66; 32];

            // Sort custodian seeds by resulting public-key hex so `custodian_public_keys_hex` is canonical.
            let mut pairs = raw_custodian_seeds
                .into_iter()
                .map(|seed| (encode_hex(&test_ed25519_public_key(&seed)), seed))
                .collect::<Vec<_>>();
            pairs.sort_by(|left, right| left.0.cmp(&right.0));
            let custodian_seeds = [pairs[0].1, pairs[1].1, pairs[2].1];
            let custodian_pks_hex = [pairs[0].0.clone(), pairs[1].0.clone(), pairs[2].0.clone()];

            let leaf_pk_hex = encode_hex(&test_ed25519_public_key(&leaf_seed));
            let graph_digest = digest('a');
            let tcb_digest = digest('b');
            let constraint_digest = digest('1');
            let presentation_digest = digest('9');

            let precommit = SourcePrecommitV1 {
                schema: SOURCE_PRECOMMIT_SCHEMA.to_string(),
                graph_manifest_digest: graph_digest.clone(),
                native_tcb_digest: tcb_digest.clone(),
                wit_package_digest: FACTORY_WIT_PACKAGE_DIGEST_HEX.to_string(),
                package_certifier_public_key_hex: leaf_pk_hex.clone(),
                http_constraint_digest_hex: constraint_digest.clone(),
                source_tree_digest_hex: digest('2'),
                precommitted_at_utc: "2026-12-17T00:00:00Z".to_string(),
            };
            let precommit_bytes = serde_json::to_vec(&precommit).unwrap();
            let precommit_ptr = EvidenceBlobPointer {
                digest: sha256_hex(&precommit_bytes),
                size_bytes: precommit_bytes.len() as u64,
                media_type: JSON_MEDIA_TYPE.to_string(),
            };
            blobs.insert(precommit_ptr.digest.clone(), precommit_bytes);

            let req_digest = digest('3');
            let tree_digest = digest('4');
            let art_digest = digest('5');
            let prompt_digest = digest('6');
            let resp_digest = digest('7');
            let (_, dummy_sig) = test_ed25519_sign(&[0x77; 32], b"envelope");

            let live_exchange = LiveProviderExchangeEvidenceV1 {
                schema: LIVE_PROVIDER_EXCHANGE_SCHEMA.to_string(),
                precommit_digest_hex: precommit_ptr.digest.clone(),
                graph_manifest_digest: graph_digest.clone(),
                native_tcb_digest: tcb_digest.clone(),
                http_constraint_digest_hex: constraint_digest,
                provider: "openrouter-chat-completions-v1".to_string(),
                destination_url: "https://openrouter.ai/api/v1/chat/completions".to_string(),
                model: "openai/gpt-4o-mini".to_string(),
                proposal_envelope: VerifiedProposalEnvelopeV1 {
                    schema: PROVIDER_PROPOSAL_ENVELOPE_SCHEMA.to_string(),
                    proposal_id: "r5-openrouter-proposal-01".to_string(),
                    provider: "openrouter-chat-completions-v1".to_string(),
                    model: "openai/gpt-4o-mini".to_string(),
                    destination_url: "https://openrouter.ai/api/v1/chat/completions".to_string(),
                    request_digest_hex: req_digest.clone(),
                    tree_digest_hex: tree_digest.clone(),
                    artifact_digest_hex: art_digest.clone(),
                    prompt_body_digest_hex: prompt_digest.clone(),
                    response_body_digest_hex: resp_digest.clone(),
                    effect_receipt_digest_hex: digest('8'),
                    recommendation: "validate".to_string(),
                    external_transport_used: true,
                    created_at_ms: 1_765_900_000_000,
                    expires_at_ms: 1_893_456_000_000,
                    idempotency_key: digest('c'),
                    signed_digest: digest('d'),
                    key_id: format!("sha256:{}", digest('e')),
                    signature_algorithm: "ed25519".to_string(),
                    signature_hex: encode_hex(&dummy_sig),
                },
                single_dispatch_initial_http_entries: 3,
                restart_replay_http_entries: 0,
                secret_leak_detected: false,
                six_worker_job_id: format!("job-sha256-{}", digest('f')),
                six_worker_job_completed: true,
                operation_count: 12,
                resolved_work_digest_hex: digest('0'),
                resolved_provider_policy: "openrouter-chat-completions-v1".to_string(),
            };
            let live_bytes = serde_json::to_vec(&live_exchange).unwrap();
            let live_ptr = EvidenceBlobPointer {
                digest: sha256_hex(&live_bytes),
                size_bytes: live_bytes.len() as u64,
                media_type: JSON_MEDIA_TYPE.to_string(),
            };
            blobs.insert(live_ptr.digest.clone(), live_bytes);

            let tls_stmt = TlsProvenanceStatementV1 {
                precommit_digest_hex: precommit_ptr.digest.clone(),
                graph_manifest_digest: graph_digest.clone(),
                server_name: "openrouter.ai".to_string(),
                server_port: 443,
                request_method: "POST".to_string(),
                request_path: "/api/v1/chat/completions".to_string(),
                prover_host: "bobs-mac-mini".to_string(),
                notary_host: "navillus".to_string(),
                tlsn_version: "0.1.0-beta.1".to_string(),
                notary_verifying_key_hex: "02".to_string() + &"ab".repeat(32),
                session_timestamp_unix: 1_765_900_010,
                webpki_verified: true,
                authorization_header_redacted: true,
                secret_bytes_disclosed: false,
                http_response_status: 200,
                disclosed_request_body_digest_hex: prompt_digest,
                disclosed_response_body_digest_hex: resp_digest,
                presentation_digest_hex: presentation_digest.clone(),
                recommendation: "validate".to_string(),
                bound_request_digest_hex: req_digest,
                bound_tree_digest_hex: tree_digest,
                bound_artifact_digest_hex: art_digest,
            };
            let tls_stmt_digest = sha256_hex(&serde_json::to_vec(&tls_stmt).unwrap());
            let tls_msg = domain_separated_message(TLS_WITNESS_DOMAIN, &tls_stmt_digest);
            let (notary_pk, tls_sig) = test_ed25519_sign(&notary_seed, &tls_msg);
            let tls_witness = TlsProvenanceWitnessV1 {
                schema: TLS_PROVENANCE_WITNESS_SCHEMA.to_string(),
                statement: tls_stmt,
                statement_digest_hex: tls_stmt_digest,
                witness_signer_public_key_hex: encode_hex(&notary_pk),
                signature_hex: encode_hex(&tls_sig),
            };
            let tls_bytes = serde_json::to_vec(&tls_witness).unwrap();
            let tls_ptr = EvidenceBlobPointer {
                digest: sha256_hex(&tls_bytes),
                size_bytes: tls_bytes.len() as u64,
                media_type: JSON_MEDIA_TYPE.to_string(),
            };
            blobs.insert(tls_ptr.digest.clone(), tls_bytes);

            let registry = ExternalRegistryResolutionV1 {
                schema: EXTERNAL_REGISTRY_RESOLUTION_SCHEMA.to_string(),
                precommit_digest_hex: precommit_ptr.digest.clone(),
                graph_manifest_digest: graph_digest.clone(),
                oci_registry: "ghcr.io".to_string(),
                oci_repository: "jacobrsullivan/wasm-biotic".to_string(),
                oci_manifest_digest: format!("sha256:{}", digest('a')),
                release_host: "github.com".to_string(),
                release_repository: "jacobrsullivan/wasm-biotic".to_string(),
                release_tag: "r5-qualification".to_string(),
                clean_directory_pull_verified: true,
                all_digests_verified: true,
                resolved_artifacts: alloc::vec![
                    ResolvedExternalArtifactV1 {
                        name: "precommit".to_string(),
                        sha256_hex: precommit_ptr.digest.clone(),
                        size_bytes: precommit_ptr.size_bytes,
                        oci_layer_verified: true,
                        release_asset_url: "https://github.com/jacobrsullivan/wasm-biotic/releases/download/r5-qualification/precommit.json".to_string(),
                        release_https_verified: true,
                    },
                    ResolvedExternalArtifactV1 {
                        name: "signed-graph-package".to_string(),
                        sha256_hex: digest('b'),
                        size_bytes: 4096,
                        oci_layer_verified: true,
                        release_asset_url: "https://github.com/jacobrsullivan/wasm-biotic/releases/download/r5-qualification/signed-graph-package.tar.gz".to_string(),
                        release_https_verified: true,
                    },
                    ResolvedExternalArtifactV1 {
                        name: "live-provider-exchange".to_string(),
                        sha256_hex: live_ptr.digest.clone(),
                        size_bytes: live_ptr.size_bytes,
                        oci_layer_verified: true,
                        release_asset_url: "https://github.com/jacobrsullivan/wasm-biotic/releases/download/r5-qualification/live-provider-exchange.json".to_string(),
                        release_https_verified: true,
                    },
                    ResolvedExternalArtifactV1 {
                        name: "tlsn-presentation".to_string(),
                        sha256_hex: presentation_digest,
                        size_bytes: 2048,
                        oci_layer_verified: true,
                        release_asset_url: "https://github.com/jacobrsullivan/wasm-biotic/releases/download/r5-qualification/presentation.tlsn".to_string(),
                        release_https_verified: true,
                    },
                    ResolvedExternalArtifactV1 {
                        name: "tls-provenance-witness".to_string(),
                        sha256_hex: tls_ptr.digest.clone(),
                        size_bytes: tls_ptr.size_bytes,
                        oci_layer_verified: true,
                        release_asset_url: "https://github.com/jacobrsullivan/wasm-biotic/releases/download/r5-qualification/tls-provenance-witness.json".to_string(),
                        release_https_verified: true,
                    },
                ],
            };
            let reg_bytes = serde_json::to_vec(&registry).unwrap();
            let reg_ptr = EvidenceBlobPointer {
                digest: sha256_hex(&reg_bytes),
                size_bytes: reg_bytes.len() as u64,
                media_type: JSON_MEDIA_TYPE.to_string(),
            };
            blobs.insert(reg_ptr.digest.clone(), reg_bytes);

            let custody_stmt = ExternalCustodyStatementV1 {
                precommit_digest_hex: precommit_ptr.digest.clone(),
                graph_manifest_digest: graph_digest.clone(),
                native_tcb_digest: tcb_digest.clone(),
                live_provider_exchange_digest_hex: live_ptr.digest.clone(),
                tls_provenance_witness_digest_hex: tls_ptr.digest.clone(),
                external_registry_resolution_digest_hex: reg_ptr.digest.clone(),
                threshold: 2,
                total_custodians: 3,
            };
            let custody_stmt_digest = sha256_hex(&serde_json::to_vec(&custody_stmt).unwrap());
            let custody = if signed_humans {
                let c_msg = domain_separated_message(EXTERNAL_CUSTODY_DOMAIN, &custody_stmt_digest);
                let (pk0, sig0) = test_ed25519_sign(&custodian_seeds[0], &c_msg);
                let (pk2, sig2) = test_ed25519_sign(&custodian_seeds[2], &c_msg);
                ExternalCustodyAttestationV1 {
                    schema: EXTERNAL_CUSTODY_ATTESTATION_SCHEMA.to_string(),
                    rehearsal_only_not_release_authority: rehearsal,
                    custody_independence: "external-multi-party".to_string(),
                    statement: custody_stmt,
                    statement_digest_hex: custody_stmt_digest,
                    custodian_public_keys_hex: custodian_pks_hex.to_vec(),
                    signatures: alloc::vec![
                        CustodianSignatureV1 {
                            custodian_id: "custodian-1".to_string(),
                            public_key_hex: encode_hex(&pk0),
                            signature_hex: encode_hex(&sig0),
                        },
                        CustodianSignatureV1 {
                            custodian_id: "custodian-3".to_string(),
                            public_key_hex: encode_hex(&pk2),
                            signature_hex: encode_hex(&sig2),
                        },
                    ],
                }
            } else {
                ExternalCustodyAttestationV1 {
                    schema: EXTERNAL_CUSTODY_ATTESTATION_SCHEMA.to_string(),
                    rehearsal_only_not_release_authority: false,
                    custody_independence: "external-multi-party".to_string(),
                    statement: custody_stmt,
                    statement_digest_hex: custody_stmt_digest,
                    custodian_public_keys_hex: Vec::new(),
                    signatures: Vec::new(),
                }
            };

            let review_stmt = IndependentReviewStatementV1 {
                precommit_digest_hex: precommit_ptr.digest.clone(),
                graph_manifest_digest: graph_digest.clone(),
                native_tcb_digest: tcb_digest.clone(),
                live_provider_exchange_digest_hex: live_ptr.digest.clone(),
                tls_provenance_witness_digest_hex: tls_ptr.digest.clone(),
                external_registry_resolution_digest_hex: reg_ptr.digest.clone(),
            };
            let review_stmt_digest = sha256_hex(&serde_json::to_vec(&review_stmt).unwrap());
            let review = if signed_humans {
                let r_msg =
                    domain_separated_message(INDEPENDENT_REVIEW_DOMAIN, &review_stmt_digest);
                let (rpk, rsig) = test_ed25519_sign(&reviewer_seed, &r_msg);
                IndependentReviewAttestationV1 {
                    schema: INDEPENDENT_REVIEW_ATTESTATION_SCHEMA.to_string(),
                    rehearsal_only_not_release_authority: rehearsal,
                    reviewer_independence: "external-independent-human".to_string(),
                    verdict: "approved".to_string(),
                    statement: review_stmt,
                    statement_digest_hex: review_stmt_digest,
                    reviewer_public_key_hex: Some(encode_hex(&rpk)),
                    signature_hex: Some(encode_hex(&rsig)),
                }
            } else {
                IndependentReviewAttestationV1 {
                    schema: INDEPENDENT_REVIEW_ATTESTATION_SCHEMA.to_string(),
                    rehearsal_only_not_release_authority: false,
                    reviewer_independence: "external-independent-human".to_string(),
                    verdict: "pending".to_string(),
                    statement: review_stmt,
                    statement_digest_hex: review_stmt_digest,
                    reviewer_public_key_hex: None,
                    signature_hex: None,
                }
            };

            let mut fixture = Self {
                blobs,
                dossier: ExternalNorthStarDossierV1 {
                    schema: EXTERNAL_DOSSIER_SCHEMA.to_string(),
                    graph_manifest_digest: graph_digest,
                    native_tcb_digest: tcb_digest,
                    package_certifier_public_key_hex: leaf_pk_hex,
                    source_precommit: precommit_ptr,
                    live_provider_exchange: live_ptr,
                    tls_provenance_witness: tls_ptr,
                    external_registry_resolution: reg_ptr,
                    external_custody_attestation: EvidenceBlobPointer {
                        digest: digest('0'),
                        size_bytes: 0,
                        media_type: JSON_MEDIA_TYPE.to_string(),
                    },
                    independent_review_attestation: EvidenceBlobPointer {
                        digest: digest('0'),
                        size_bytes: 0,
                        media_type: JSON_MEDIA_TYPE.to_string(),
                    },
                    unresolved_blockers: Vec::new(),
                },
                custody,
                review,
                leaf_seed,
                notary_seed,
                custodian_seeds,
                reviewer_seed,
            };
            fixture.dossier.external_custody_attestation = fixture.put(&fixture.custody.clone());
            fixture.dossier.independent_review_attestation = fixture.put(&fixture.review.clone());
            fixture
        }

        fn evaluate(&self) -> Result<ClosureDecision, ClosureError> {
            let dossier_bytes = serde_json::to_vec(&self.dossier).unwrap();
            let decision_bytes = evaluate_dossier_with_resolver(&dossier_bytes, |ptr| {
                self.blobs
                    .get(&ptr.digest)
                    .cloned()
                    .ok_or_else(|| ClosureError::new("missing-blob", "missing fixture blob"))
            })?;
            Ok(serde_json::from_slice(&decision_bytes).unwrap())
        }
    }

    #[test]
    fn external_north_star_closes_only_with_all_six_distinct_verified_keys() {
        let fixture = ExternalFixture::build(true, false);
        assert_eq!(
            serde_json::to_vec(&fixture.custody.statement).unwrap(),
            serde_json::to_vec(&serde_json::to_value(&fixture.custody.statement).unwrap()).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&fixture.review.statement).unwrap(),
            serde_json::to_vec(&serde_json::to_value(&fixture.review.statement).unwrap()).unwrap()
        );
        let decision = fixture.evaluate().unwrap();
        assert_eq!(decision.schema, EXTERNAL_DECISION_SCHEMA);
        assert_eq!(decision.status, DecisionStatus::Closed);
        assert!(decision.external_qualification_claimed);
        assert!(decision.blockers.is_empty());
    }

    #[test]
    fn unsigned_human_ceremony_returns_not_yet_with_exact_pending_blockers() {
        let fixture = ExternalFixture::build(false, false);
        let decision = fixture.evaluate().unwrap();
        assert_eq!(decision.status, DecisionStatus::NotYet);
        assert!(!decision.external_qualification_claimed);
        assert_eq!(
            decision.blockers,
            alloc::vec![
                "pending-external-custodian-quorum".to_string(),
                "pending-independent-human-reviewer-signature".to_string(),
            ]
        );
    }

    #[test]
    fn rehearsal_flagged_ceremony_never_claims_external_qualification() {
        let fixture = ExternalFixture::build(true, true);
        let decision = fixture.evaluate().unwrap();
        assert_eq!(decision.status, DecisionStatus::NotYet);
        assert!(!decision.external_qualification_claimed);
        assert_eq!(
            decision.blockers,
            alloc::vec!["rehearsal-evidence-not-release-authority".to_string()]
        );
    }

    #[test]
    fn key_collisions_and_tampered_signatures_fail_closed() {
        // Collide reviewer key with leaf certifier key
        let mut collided = ExternalFixture::build(true, false);
        let r_msg = domain_separated_message(
            INDEPENDENT_REVIEW_DOMAIN,
            &collided.review.statement_digest_hex,
        );
        let (leaf_pk, leaf_sig) = test_ed25519_sign(&collided.leaf_seed, &r_msg);
        collided.review.reviewer_public_key_hex = Some(encode_hex(&leaf_pk));
        collided.review.signature_hex = Some(encode_hex(&leaf_sig));
        collided.dossier.independent_review_attestation = collided.put(&collided.review.clone());
        assert_eq!(
            collided.evaluate().unwrap_err().code,
            "key-separation-violation"
        );

        // Collide reviewer key with TLS notary key
        let mut notary_collided = ExternalFixture::build(true, false);
        let (notary_pk, notary_sig) = test_ed25519_sign(&notary_collided.notary_seed, &r_msg);
        notary_collided.review.reviewer_public_key_hex = Some(encode_hex(&notary_pk));
        notary_collided.review.signature_hex = Some(encode_hex(&notary_sig));
        notary_collided.dossier.independent_review_attestation =
            notary_collided.put(&notary_collided.review.clone());
        assert_eq!(
            notary_collided.evaluate().unwrap_err().code,
            "key-separation-violation"
        );

        // Collide reviewer key with custodian key
        let mut cust_collided = ExternalFixture::build(true, false);
        let (cust_pk, cust_sig) = test_ed25519_sign(&cust_collided.custodian_seeds[1], &r_msg);
        cust_collided.review.reviewer_public_key_hex = Some(encode_hex(&cust_pk));
        cust_collided.review.signature_hex = Some(encode_hex(&cust_sig));
        cust_collided.dossier.independent_review_attestation =
            cust_collided.put(&cust_collided.review.clone());
        assert_eq!(
            cust_collided.evaluate().unwrap_err().code,
            "key-separation-violation"
        );

        // Tamper reviewer signature
        let mut bad_sig = ExternalFixture::build(true, false);
        let (_, wrong_sig) = test_ed25519_sign(&bad_sig.reviewer_seed, b"wrong-domain");
        bad_sig.review.signature_hex = Some(encode_hex(&wrong_sig));
        bad_sig.dossier.independent_review_attestation = bad_sig.put(&bad_sig.review.clone());
        assert_eq!(
            bad_sig.evaluate().unwrap_err().code,
            "invalid-reviewer-signature"
        );
    }
}
