#![cfg_attr(all(target_arch = "wasm32", not(test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Component-owned exchange envelope and replay policy.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const TRANSFER_SCHEMA: &str = "wasm-biotic.transfer-request.v1";
pub const ENVELOPE_SCHEMA: &str = "wasm-biotic.exchange-envelope.v1";
pub const REVOCATION_SCHEMA: &str = "wasm-biotic.exchange-revocation.v1";
pub const TRANSPORT_OUTBOX_SCHEMA: &str = "wasm-biotic.exchange-transport-outbox.v1";
pub const PROVIDER_EXCHANGE_REQUEST_SCHEMA: &str = "wasm-biotic.provider-exchange-request.v1";
pub const PROVIDER_PROPOSAL_ENVELOPE_SCHEMA: &str = "wasm-biotic.provider-proposal-envelope.v1";
pub const PROVIDER_TRANSPORT_OUTBOX_SCHEMA: &str = "wasm-biotic.provider-transport-outbox.v1";
pub const OPENROUTER_PROVIDER_POLICY: &str = "openrouter-chat-completions-v1";
pub const OPENROUTER_PROPOSAL_TURN_SCHEMA: &str = "wasm-biotic.openrouter-proposal-turn.v1";
pub const PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA: &str = "wasm-biotic.provider-synthesis-request.v2";
pub const PROVIDER_SYNTHESIS_ENVELOPE_V2_SCHEMA: &str =
    "wasm-biotic.provider-synthesis-envelope.v2";
pub const OPENROUTER_SYNTHESIS_TURN_V2_SCHEMA: &str = "wasm-biotic.openrouter-synthesis-turn.v2";
pub const DELEGATED_RELEASE_CERTIFICATION_REQUEST_V2_SCHEMA: &str =
    "wasm-biotic.delegated-release-certification-request.v2";
pub const DELEGATED_RELEASE_CERTIFICATION_REQUEST_V3_SCHEMA: &str =
    "wasm-biotic.delegated-release-certification-request.v3";
pub const DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA: &str =
    "wasm-biotic.delegated-certifier-warrant.v1";
pub const DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA: &str =
    "wasm-biotic.delegated-certifier-warrant.v2";
pub const RELEASE_CERTIFICATION_V2_SCHEMA: &str = "wasm-biotic.release-certification.v2";
pub const RELEASE_CERTIFICATION_V2_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.release-certification-signing-payload.v2";
pub const RELEASE_CERTIFICATION_V3_SCHEMA: &str = "wasm-biotic.release-certification.v3";
pub const RELEASE_CERTIFICATION_V3_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.release-certification-signing-payload.v3";
pub const MAX_DELEGATED_GENERATIONS_V2_BOUND: u64 = 1_000_000;
pub const PROGRAM_IR_V3_SCHEMA: &str = "wasm-biotic.program-ir.v3";
pub const MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA: &str = "wasm-biotic.multi-interface-program-ir.v3";
pub const JSON_MEDIA_TYPE: &str = "application/json";
pub const TRANSPORT_AUTHORIZATION_HEADER: &str = "authorization";
pub const TRANSPORT_AUTHORIZATION_PREFIX: &[u8] = b"Bearer ";
/// Component-owned dispatch timeout, bounded by the signed R3 transport grant.
pub const TRANSPORT_TIMEOUT_MS: u64 = 10_000;
/// Component-owned live inference timeout, bounded by the signed R5 transport grant.
pub const PROVIDER_TRANSPORT_TIMEOUT_MS: u64 = 25_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPointer {
    pub digest: String,
    pub size_bytes: u64,
    pub media_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferRequest {
    pub schema: String,
    pub transfer_id: String,
    pub sender: String,
    pub receiver: String,
    pub artifact: BlobPointer,
    pub expires_at_ms: u64,
    pub signing_key_handle: String,
    pub destination_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_credential_handle: Option<String>,
    pub idempotency_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportDisposition {
    Prepared,
    Pending,
    Delivered,
    DefiniteFailure,
    RejectedResponse,
    OutcomeUnknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportOutbox {
    pub schema: String,
    pub transfer_id: String,
    pub transfer_request_digest: String,
    pub envelope: BlobPointer,
    pub destination_url: String,
    pub credential_handle: Option<String>,
    pub http_request_id: String,
    pub http_operation_id: Option<String>,
    pub disposition: TransportDisposition,
    pub response_status: Option<u16>,
    pub response_body: Option<BlobPointer>,
    pub response_receipt_digest: Option<String>,
    pub failure_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
struct UnsignedEnvelope {
    schema: String,
    transfer_id: String,
    sender: String,
    receiver: String,
    artifact: BlobPointer,
    created_at_ms: u64,
    expires_at_ms: u64,
    idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    Ed25519,
}

#[derive(Deserialize)]
struct EnvelopeDispatchPeek {
    schema: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderExchangeRequestV1 {
    pub schema: String,
    pub proposal_id: String,
    pub provider: String,
    pub destination_url: String,
    pub transport_credential_handle: String,
    pub signing_key_handle: String,
    pub model: String,
    pub request_digest_hex: String,
    pub tree_digest_hex: String,
    pub artifact_digest_hex: String,
    pub expires_at_ms: u64,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderTransportOutboxV1 {
    pub schema: String,
    pub proposal_id: String,
    pub provider_request_digest: String,
    pub prompt_body: BlobPointer,
    pub destination_url: String,
    pub credential_handle: String,
    pub http_request_id: String,
    pub http_operation_id: Option<String>,
    pub disposition: TransportDisposition,
    pub response_status: Option<u16>,
    pub response_body: Option<BlobPointer>,
    pub response_receipt_digest: Option<String>,
    pub failure_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenrouterResponseFormat {
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenrouterChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenrouterChatRequest {
    pub model: String,
    pub temperature: u8,
    pub max_tokens: u32,
    pub response_format: OpenrouterResponseFormat,
    pub messages: Vec<OpenrouterChatMessage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenrouterProposalTurnV1 {
    pub schema: String,
    pub recommendation: String,
    pub request_digest_hex: String,
    pub tree_digest_hex: String,
    pub artifact_digest_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSynthesisRequestV2 {
    pub schema: String,
    pub proposal_id: String,
    pub provider: String,
    pub destination_url: String,
    pub transport_credential_handle: String,
    pub signing_key_handle: String,
    pub model: String,
    pub epoch: u32,
    pub cegis_turn: u32,
    pub species_id: String,
    pub target_world: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ir_schema: Option<String>,
    pub public_spec_summary: String,
    pub library_lilo_summary: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitized_feedback: Option<String>,
    pub holdout_suite_digest_hex: String,
    pub expires_at_ms: u64,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenrouterSynthesisTurnV2 {
    pub schema: String,
    pub species_id: String,
    pub rationale: String,
    pub candidate_genome: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedProviderSynthesisEnvelopeV2 {
    pub schema: String,
    pub proposal_id: String,
    pub provider: String,
    pub model: String,
    pub destination_url: String,
    pub epoch: u32,
    pub cegis_turn: u32,
    pub species_id: String,
    pub target_world: String,
    pub holdout_suite_digest_hex: String,
    pub prompt_body_digest_hex: String,
    pub response_body_digest_hex: String,
    pub effect_receipt_digest_hex: String,
    pub proposed_genome_blob: BlobPointer,
    pub rationale: String,
    pub external_transport_used: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSynthesisEnvelopeV2 {
    pub schema: String,
    pub proposal_id: String,
    pub provider: String,
    pub model: String,
    pub destination_url: String,
    pub epoch: u32,
    pub cegis_turn: u32,
    pub species_id: String,
    pub target_world: String,
    pub holdout_suite_digest_hex: String,
    pub prompt_body_digest_hex: String,
    pub response_body_digest_hex: String,
    pub effect_receipt_digest_hex: String,
    pub proposed_genome_blob: BlobPointer,
    pub rationale: String,
    pub external_transport_used: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub idempotency_key: String,
    pub signed_digest: String,
    pub key_id: String,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedReleaseCertificationRequestV2 {
    pub schema: String,
    pub certification_request_id: String,
    pub delegated_key_handle: String,
    pub delegation_generation: u32,
    pub warrant_blob: BlobPointer,
    pub candidate_manifest_blob: BlobPointer,
    pub candidate_profile_blob: BlobPointer,
    pub statement_blob: BlobPointer,
    pub admitted_lineage_digests: Vec<String>,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedReleaseCertificationRequestV3 {
    pub schema: String,
    pub certification_request_id: String,
    pub delegated_key_handle: String,
    pub delegation_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_at_ms: Option<u64>,
    pub warrant_blob: BlobPointer,
    pub candidate_manifest_blob: BlobPointer,
    pub candidate_profile_blob: BlobPointer,
    pub statement_blob: BlobPointer,
    pub admitted_lineage_digests: Vec<String>,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeWarrantAllowedGrantV1 {
    pub capability: String,
    pub scope: String,
    pub constraints: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeWarrantCeilingsV1 {
    pub schema: String,
    pub max_blob_bytes: u64,
    pub max_total_blob_bytes: u64,
    pub max_random_bytes: u32,
    pub max_wake_delay_ms: u64,
    pub max_http_timeout_ms: u64,
    pub max_component_fuel: u64,
    pub max_component_memory_bytes: u64,
    pub max_component_output_bytes: u64,
    pub max_component_wall_time_ms: u64,
    pub transaction_namespaces: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeWarrantSignatureV1 {
    pub algorithm: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeDelegatedWarrantV1 {
    pub schema: String,
    pub warrant_id: String,
    pub root_certifier_key_id: String,
    pub delegated_key_id: String,
    pub delegated_public_key_hex: String,
    pub native_tcb_inventory_digest: String,
    pub wit_package_digest: String,
    pub lineage_anchor_graph_digest: String,
    pub max_delegated_generations: u32,
    pub pinned_immutable_nodes: BTreeMap<String, String>,
    pub allowed_consumer_grants: BTreeMap<String, Vec<ExchangeWarrantAllowedGrantV1>>,
    pub max_ceilings: ExchangeWarrantCeilingsV1,
    pub root_signature: ExchangeWarrantSignatureV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeDelegatedWarrantV2 {
    pub schema: String,
    pub warrant_id: String,
    pub root_certifier_key_id: String,
    pub delegated_key_id: String,
    pub delegated_public_key_hex: String,
    pub native_tcb_inventory_digest: String,
    pub wit_package_digest: String,
    pub lineage_anchor_graph_digest: String,
    pub max_delegated_generations: u64,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub pinned_immutable_nodes: BTreeMap<String, String>,
    pub allowed_consumer_grants: BTreeMap<String, Vec<ExchangeWarrantAllowedGrantV1>>,
    pub max_ceilings: ExchangeWarrantCeilingsV1,
    pub root_signature: ExchangeWarrantSignatureV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeReleaseStatementV1 {
    pub schema: String,
    pub graph_manifest_digest: String,
    pub native_tcb_inventory_digest: String,
    pub wit_package_digest: String,
    pub metadata_digest: String,
    pub raw_artifacts: BTreeMap<String, String>,
    pub derived_artifacts: BTreeMap<String, String>,
    pub derivation_descriptor_digest: String,
    pub substrate_profile_digest: String,
    pub wit_world_digests: BTreeMap<String, String>,
    pub composition_configuration_digests: Vec<String>,
    pub constraint_digests: Vec<String>,
    pub validation_report_digest: String,
    pub validator_identity: String,
    pub validator_version: String,
}

#[derive(Deserialize)]
struct OpenrouterCompletionEnvelope {
    choices: Vec<OpenrouterCompletionChoice>,
}

#[derive(Deserialize)]
struct OpenrouterCompletionChoice {
    message: OpenrouterCompletionMessage,
}

#[derive(Deserialize)]
struct OpenrouterCompletionMessage {
    content: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedProviderProposalEnvelopeV1 {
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProposalEnvelopeV1 {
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
    pub signature_algorithm: SignatureAlgorithm,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeEnvelope {
    schema: String,
    transfer_id: String,
    sender: String,
    receiver: String,
    artifact: BlobPointer,
    created_at_ms: u64,
    expires_at_ms: u64,
    idempotency_key: String,
    signed_digest: String,
    key_id: String,
    signature_algorithm: SignatureAlgorithm,
    signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationRequest {
    pub schema: String,
    pub transfer_id: String,
    pub reason: String,
    pub idempotency_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeError {
    pub code: String,
    pub message: String,
}

impl ExchangeError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl core::fmt::Display for ExchangeError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl core::error::Error for ExchangeError {}

/// Component-owned classification of a received envelope identity.
///
/// The native transaction store supplies only an optional previously stored
/// content digest. This policy decides whether the presented envelope is new,
/// a byte-exact idempotent replay, or a conflicting reuse of the transfer id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnvelopeReplayDecision {
    FirstUse,
    ExactReplay,
    Conflict,
}

/// Decodes and validates the transfer document consumed by the component.
pub fn decode_transfer_policy(bytes: &[u8], now_ms: u64) -> Result<TransferRequest, ExchangeError> {
    let request = decode_transfer_document(bytes)?;
    validate_transfer(&request, now_ms)?;
    Ok(request)
}

fn decode_transfer_document(bytes: &[u8]) -> Result<TransferRequest, ExchangeError> {
    serde_json::from_slice(bytes).map_err(|error| {
        ExchangeError::new(
            "invalid-transfer-request",
            format!("cannot parse transfer request: {error}"),
        )
    })
}

/// Decodes the signed envelope's semantic fields before cryptographic and
/// storage checks are delegated to their separately granted primitives.
pub fn decode_envelope_policy(
    bytes: &[u8],
    now_ms: u64,
) -> Result<ExchangeEnvelope, ExchangeError> {
    let envelope: ExchangeEnvelope = serde_json::from_slice(bytes).map_err(|error| {
        ExchangeError::new(
            "invalid-envelope",
            format!("cannot parse envelope: {error}"),
        )
    })?;
    if envelope.schema != ENVELOPE_SCHEMA {
        return Err(ExchangeError::new(
            "unsupported-envelope-schema",
            format!("expected {ENVELOPE_SCHEMA}"),
        ));
    }
    validate_digest("signed_digest", &envelope.signed_digest)?;
    validate_digest("idempotency_key", &envelope.idempotency_key)?;
    validate_digest("artifact.digest", &envelope.artifact.digest)?;
    if envelope.expires_at_ms <= now_ms {
        return Err(ExchangeError::new(
            "envelope-expired",
            "exchange envelope has expired",
        ));
    }
    Ok(envelope)
}

/// Decodes and validates an exchange revocation document.
pub fn decode_revocation_policy(bytes: &[u8]) -> Result<RevocationRequest, ExchangeError> {
    let request: RevocationRequest = serde_json::from_slice(bytes).map_err(|error| {
        ExchangeError::new(
            "invalid-revocation",
            format!("cannot parse revocation: {error}"),
        )
    })?;
    if request.schema != REVOCATION_SCHEMA
        || request.transfer_id.trim().is_empty()
        || request.reason.trim().is_empty()
    {
        return Err(ExchangeError::new(
            "invalid-revocation",
            "revocation schema, transfer id and reason are required",
        ));
    }
    validate_digest("idempotency_key", &request.idempotency_key)?;
    Ok(request)
}

/// Classifies durable replay without granting the host any exchange meaning.
pub fn classify_envelope_replay(
    existing_envelope_digest: Option<&str>,
    presented_envelope_digest: &str,
) -> Result<EnvelopeReplayDecision, ExchangeError> {
    validate_digest("presented_envelope_digest", presented_envelope_digest)?;
    let Some(existing) = existing_envelope_digest else {
        return Ok(EnvelopeReplayDecision::FirstUse);
    };
    validate_digest("existing_envelope_digest", existing)?;
    Ok(if existing == presented_envelope_digest {
        EnvelopeReplayDecision::ExactReplay
    } else {
        EnvelopeReplayDecision::Conflict
    })
}

/// Validates a transfer request before any effect is attempted.
pub fn validate_transfer(request: &TransferRequest, now_ms: u64) -> Result<(), ExchangeError> {
    validate_transfer_intent(request)?;
    if request.expires_at_ms <= now_ms {
        return Err(ExchangeError::new(
            "transfer-expired",
            "transfer expiry must be in the future",
        ));
    }
    Ok(())
}

fn validate_transfer_intent(request: &TransferRequest) -> Result<(), ExchangeError> {
    if request.schema != TRANSFER_SCHEMA {
        return Err(ExchangeError::new(
            "unsupported-transfer-schema",
            format!("expected {TRANSFER_SCHEMA}"),
        ));
    }
    for (field, value) in [
        ("transfer_id", request.transfer_id.as_str()),
        ("sender", request.sender.as_str()),
        ("receiver", request.receiver.as_str()),
        ("signing_key_handle", request.signing_key_handle.as_str()),
        ("artifact.media_type", request.artifact.media_type.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(ExchangeError::new(
                "invalid-transfer-field",
                format!("{field} must not be blank"),
            ));
        }
    }
    validate_digest("artifact.digest", &request.artifact.digest)?;
    validate_digest("idempotency_key", &request.idempotency_key)?;
    if let Some(url) = &request.destination_url
        && !(url.starts_with("https://")
            || url.starts_with("http://127.0.0.1:")
            || url.starts_with("http://localhost:"))
    {
        return Err(ExchangeError::new(
            "forbidden-destination",
            "v1 exchange permits HTTPS or explicit loopback HTTP only",
        ));
    }
    if request
        .transport_credential_handle
        .as_ref()
        .is_some_and(|handle| handle.trim().is_empty())
    {
        return Err(ExchangeError::new(
            "invalid-transport-credential-handle",
            "transport credential handle must not be blank",
        ));
    }
    if request.destination_url.is_none() && request.transport_credential_handle.is_some() {
        return Err(ExchangeError::new(
            "credential-without-destination",
            "transport credential handle requires an explicit destination",
        ));
    }
    Ok(())
}

/// Constructs the durable component-owned intent that must exist before an
/// irreversible transport call is started. The record contains only the
/// opaque credential handle, never credential bytes.
pub fn prepare_transport_outbox(
    request: &TransferRequest,
    envelope: BlobPointer,
) -> Result<Option<TransportOutbox>, ExchangeError> {
    let Some(destination_url) = request.destination_url.clone() else {
        return Ok(None);
    };
    let transfer_request_digest = sha256_hex(&canonical_bytes(request)?);
    Ok(Some(TransportOutbox {
        schema: TRANSPORT_OUTBOX_SCHEMA.to_string(),
        transfer_id: request.transfer_id.clone(),
        transfer_request_digest,
        envelope,
        destination_url,
        credential_handle: request.transport_credential_handle.clone(),
        http_request_id: format!("exchange-send/{}", request.transfer_id),
        http_operation_id: None,
        disposition: TransportDisposition::Prepared,
        response_status: None,
        response_body: None,
        response_receipt_digest: None,
        failure_code: None,
    }))
}

/// Verifies that a replay is byte-identical to the durable outgoing intent.
pub fn validate_transport_outbox_replay(
    stored: &TransportOutbox,
    expected: &TransportOutbox,
) -> Result<(), ExchangeError> {
    if stored.schema != TRANSPORT_OUTBOX_SCHEMA
        || expected.schema != TRANSPORT_OUTBOX_SCHEMA
        || stored.transfer_id != expected.transfer_id
        || stored.transfer_request_digest != expected.transfer_request_digest
        || stored.envelope != expected.envelope
        || stored.destination_url != expected.destination_url
        || stored.credential_handle != expected.credential_handle
        || stored.http_request_id != expected.http_request_id
    {
        return Err(ExchangeError::new(
            "transport-outbox-conflict",
            "transfer id was reused with different transport intent bytes",
        ));
    }
    Ok(())
}

/// Applies only component-owned HTTP status meaning. Native transport returns
/// every status and body unchanged and never calls this function.
pub fn classify_transport_status(status: u16) -> TransportDisposition {
    if (200..300).contains(&status) {
        TransportDisposition::Delivered
    } else {
        TransportDisposition::RejectedResponse
    }
}

/// Constructs the non-secret request headers as component policy. When a
/// credential handle is present, native code may only append the hidden bytes
/// to this exact prefix under the separately signed constraint.
pub fn transport_request_headers(request: &TransferRequest) -> Vec<(String, Vec<u8>)> {
    let mut headers = alloc::vec![(
        "content-type".to_string(),
        JSON_MEDIA_TYPE.as_bytes().to_vec(),
    )];
    if request.transport_credential_handle.is_some() {
        headers.push((
            TRANSPORT_AUTHORIZATION_HEADER.to_string(),
            TRANSPORT_AUTHORIZATION_PREFIX.to_vec(),
        ));
    }
    headers
}

/// Returns `true` when `bytes` is a JSON document declaring the R14
/// `wasm-biotic.provider-synthesis-request.v2` schema.
#[must_use]
pub fn is_provider_synthesis_v2_document(bytes: &[u8]) -> bool {
    serde_json::from_slice::<EnvelopeDispatchPeek>(bytes)
        .ok()
        .and_then(|peek| peek.schema)
        .is_some_and(|schema| schema == PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA)
}

fn contains_holdout_leak_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("holdout-vector")
        || lower.contains("holdout_cases")
        || lower.contains("wasm-biotic.holdout-suite")
        || lower.contains("sk-or-v1-")
}

/// Decodes and validates an R14 live CEGIS synthesis request, enforcing the
/// outbound holdout-redaction and secret-hygiene membrane before HTTP framing.
pub fn decode_provider_synthesis_v2_policy(
    bytes: &[u8],
    now_ms: u64,
) -> Result<ProviderSynthesisRequestV2, ExchangeError> {
    let req: ProviderSynthesisRequestV2 = serde_json::from_slice(bytes).map_err(|error| {
        ExchangeError::new(
            "invalid-provider-synthesis-request",
            format!("cannot parse provider synthesis v2 request: {error}"),
        )
    })?;
    if req.schema != PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA {
        return Err(ExchangeError::new(
            "unsupported-provider-synthesis-schema",
            format!("expected {PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA}"),
        ));
    }
    if req.provider != OPENROUTER_PROVIDER_POLICY {
        return Err(ExchangeError::new(
            "unsupported-provider-policy",
            format!("expected {OPENROUTER_PROVIDER_POLICY}"),
        ));
    }
    for (field, val) in [
        ("proposal_id", req.proposal_id.as_str()),
        (
            "transport_credential_handle",
            req.transport_credential_handle.as_str(),
        ),
        ("signing_key_handle", req.signing_key_handle.as_str()),
        ("model", req.model.as_str()),
        ("species_id", req.species_id.as_str()),
        ("target_world", req.target_world.as_str()),
        ("public_spec_summary", req.public_spec_summary.as_str()),
    ] {
        if val.trim().is_empty() {
            return Err(ExchangeError::new(
                "invalid-provider-synthesis-field",
                format!("{field} must not be blank"),
            ));
        }
    }
    let wants_multi_interface_v3 =
        req.target_ir_schema.as_deref() == Some(MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA);
    if wants_multi_interface_v3 {
        if !req
            .target_world
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ExchangeError::new(
                "unsupported-synthesis-target-world",
                "multi-interface target_world must be a valid kebab-case WIT world identifier",
            ));
        }
    } else if req.target_world != "admitted-tool-component"
        && req.target_world != "pure-zero-import-task-component"
    {
        return Err(ExchangeError::new(
            "unsupported-synthesis-target-world",
            "target_world must be admitted-tool-component or pure-zero-import-task-component",
        ));
    }
    if let Some(ir_schema) = &req.target_ir_schema
        && ir_schema != "wasm-biotic.genome-ir.v2"
        && ir_schema != PROGRAM_IR_V3_SCHEMA
        && ir_schema != MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA
    {
        return Err(ExchangeError::new(
            "unsupported-synthesis-ir-schema",
            "target_ir_schema must be wasm-biotic.genome-ir.v2, wasm-biotic.program-ir.v3, or wasm-biotic.multi-interface-program-ir.v3",
        ));
    }
    if !(req.destination_url.starts_with("https://")
        || req.destination_url.starts_with("http://127.0.0.1:")
        || req.destination_url.starts_with("http://localhost:"))
    {
        return Err(ExchangeError::new(
            "forbidden-destination",
            "provider synthesis permits HTTPS or explicit loopback HTTP fixtures only",
        ));
    }
    if contains_holdout_leak_marker(&req.public_spec_summary)
        || req
            .sanitized_feedback
            .as_deref()
            .is_some_and(contains_holdout_leak_marker)
        || req
            .library_lilo_summary
            .iter()
            .any(|s| contains_holdout_leak_marker(s))
    {
        return Err(ExchangeError::new(
            "outbound-holdout-or-secret-leak-blocked",
            "outbound synthesis prompt contains forbidden holdout vector or credential markers",
        ));
    }
    validate_digest("holdout_suite_digest_hex", &req.holdout_suite_digest_hex)?;
    validate_digest("idempotency_key", &req.idempotency_key)?;
    if req.expires_at_ms <= now_ms {
        return Err(ExchangeError::new(
            "provider-request-expired",
            "provider synthesis expiry must be in the future",
        ));
    }
    Ok(req)
}

/// Builds the deterministic OpenRouter Chat Completions JSON body for an R14
/// `GenomeIrV2` CEGIS synthesis turn inside `#![no_std]` WebAssembly.
pub fn build_openrouter_synthesis_v2_request_body(
    req: &ProviderSynthesisRequestV2,
) -> Result<Vec<u8>, ExchangeError> {
    let wants_multi_interface_v3 =
        req.target_ir_schema.as_deref() == Some(MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA);
    let wants_program_v3 = req.target_ir_schema.as_deref() == Some(PROGRAM_IR_V3_SCHEMA);
    let sys = if wants_multi_interface_v3 {
        "You are a total-IR Multi-Interface WIT Component Model synthesis oracle for Wasm-Biotic. Reply ONLY with one valid JSON object matching schema \"wasm-biotic.openrouter-synthesis-turn.v2\": {\"schema\":\"wasm-biotic.openrouter-synthesis-turn.v2\",\"species_id\":\"...\",\"rationale\":\"...\",\"candidate_genome\":{\"schema\":\"wasm-biotic.multi-interface-program-ir.v3\",\"species_id\":\"...\",\"world_name\":\"...\",\"initial_memory_pages\":2,\"max_memory_pages\":8,\"functions\":[{\"name\":\"helper_fn\",\"params\":[{\"name\":\"p\",\"ty\":MI_TYPE}],\"return_type\":MI_TYPE,\"body\":[STMT,...]}],\"exports\":[{\"interface\":\"iface-short-name\",\"func\":\"kebab-func-name\",\"body\":[STMT,...],\"return_expr\":EXPR_OR_NULL}]}}. Omit custom_wit_sources (the compiler harness attaches the locked package WIT specification). Declare callee helper functions before callers, and end every helper function with an unconditional return statement. CRITICAL RULES: (1) MI_TYPE \"kind\" has ONLY 6 valid tags: \"i32\", \"i64\", \"slice\", \"vec-i32\", \"map-str-i32\", \"wit-box\" (NEVER \"u32\", \"u64\", \"bool\", or \"string\"); (2) side-effect expressions (vec-push, vec-sort-asc, map-add, map-put, call-wit-import) in a statement list MUST be wrapped in {\"stmt\":\"expr\",\"expr\":EXPR}; (3) \"if-else\" is ONLY a STMT (NEVER inside an EXPR — use {\"op\":\"select\",\"cond\":E,\"when_true\":E,\"when_false\":E} for conditional expressions), and there is NO \"continue\" statement (use if-else inside while-bounded). MI_TYPE (\"kind\" tag): {\"kind\":\"i32\"} (bool/u8/s8/u16/s16/u32/s32/char/enum/<=32-bit flags), {\"kind\":\"i64\"} (u64/s64), {\"kind\":\"slice\"} (string/list<u8>), {\"kind\":\"vec-i32\"}, {\"kind\":\"map-str-i32\"}, {\"kind\":\"wit-box\",\"interface\":\"iface-defining-or-using-type\",\"wit_type\":WIT_TYPE} (record/variant/option/result/tuple/non-u8 list). WIT_TYPE (\"kind\" tag): {\"kind\":\"prim\",\"prim\":\"bool\"|\"u8\"|\"s8\"|\"u16\"|\"s16\"|\"u32\"|\"s32\"|\"u64\"|\"s64\"|\"char\"|\"string\"}, {\"kind\":\"named\",\"name\":\"kebab-type\"}, {\"kind\":\"list\",\"elem\":WIT_TYPE}, {\"kind\":\"option\",\"inner\":WIT_TYPE}, {\"kind\":\"result\",\"ok\":WIT_TYPE_OR_NULL,\"err\":WIT_TYPE_OR_NULL}, {\"kind\":\"tuple\",\"items\":[WIT_TYPE,...]}. STMT (\"stmt\" tag, deny_unknown_fields): {\"stmt\":\"let\",\"name\":\"x\",\"ty\":MI_TYPE,\"init\":EXPR}, {\"stmt\":\"set-local\",\"name\":\"x\",\"value\":EXPR}, {\"stmt\":\"expr\",\"expr\":EXPR}, {\"stmt\":\"if-else\",\"cond\":EXPR,\"then_body\":[...],\"else_body\":[...]}, {\"stmt\":\"while-bounded\",\"max_iters\":1024,\"cond\":EXPR,\"body\":[...]}, {\"stmt\":\"break\"}, {\"stmt\":\"return\",\"value\":EXPR}. EXPR (\"op\" tag, deny_unknown_fields; WIT export parameters are bound under their exact WIT kebab-case names): {\"op\":\"var\",\"name\":\"x\"}, {\"op\":\"const-i32\",\"value\":N}, {\"op\":\"const-i64\",\"value\":N}, {\"op\":\"const-bool\",\"value\":true}, {\"op\":\"const-str\",\"value\":\"S\"}, {\"op\":\"const-bytes\",\"bytes\":[...]}, {\"op\":\"add-i32\"|\"sub-i32\"|\"mul-i32\"|\"safe-div-i32\"|\"safe-mod-i32\"|\"bit-and-i32\"|\"bit-or-i32\"|\"bit-xor-i32\"|\"eq-i32\"|\"ne-i32\"|\"lt-i32\"|\"le-i32\"|\"add-i64\"|\"sub-i64\"|\"mul-i64\"|\"eq-i64\"|\"lt-u64\"|\"logic-and\"|\"logic-or\",\"lhs\":E,\"rhs\":E}, {\"op\":\"i64-from-u32\"|\"i32-wrap-i64\"|\"logic-not\",\"arg\":E}, {\"op\":\"select\",\"cond\":E,\"when_true\":E,\"when_false\":E}, {\"op\":\"slice-len\"|\"sha256-hex\",\"src\":E}, {\"op\":\"slice-byte-at\",\"src\":E,\"index\":E}, {\"op\":\"slice-eq\",\"lhs\":E,\"rhs\":E}, {\"op\":\"slice-contains\",\"haystack\":E,\"needle\":E}, {\"op\":\"slice-sub\",\"src\":E,\"start\":E,\"len\":E}, {\"op\":\"concat-slices\",\"parts\":[E,...]}, {\"op\":\"format-i32-dec\"|\"format-u64-dec\",\"value\":E}, {\"op\":\"json-get-str\",\"src\":E,\"key\":\"K\"}, {\"op\":\"json-get-i32\",\"src\":E,\"key\":\"K\",\"default_value\":0}, {\"op\":\"vec-new\"}, {\"op\":\"vec-push\",\"vec\":E,\"value\":E}, {\"op\":\"vec-get\",\"vec\":E,\"index\":E}, {\"op\":\"vec-set\",\"vec\":E,\"index\":E,\"value\":E}, {\"op\":\"vec-len\"|\"vec-sort-asc\",\"vec\":E}, {\"op\":\"map-new\"}, {\"op\":\"map-put\",\"map\":E,\"key\":E,\"value\":E}, {\"op\":\"map-add\",\"map\":E,\"key\":E,\"delta\":E}, {\"op\":\"map-get\",\"map\":E,\"key\":E,\"default_value\":E}, {\"op\":\"map-contains\",\"map\":E,\"key\":E}, {\"op\":\"map-len\",\"map\":E}, {\"op\":\"call-fn\",\"name\":\"helper_fn\",\"args\":[E,...]}, {\"op\":\"call-wit-import\",\"interface\":\"iface\",\"func\":\"kebab-fn\",\"args\":[E,...]}, {\"op\":\"wit-enum\",\"interface\":\"IF\",\"ty_name\":\"TY\",\"case_name\":\"CASE\"}, {\"op\":\"wit-flags\",\"interface\":\"IF\",\"ty_name\":\"TY\",\"active_flags\":[\"f1\"]}, {\"op\":\"wit-record-new\",\"interface\":\"IF\",\"ty_name\":\"TY\",\"fields\":[[\"kebab-field\",E],...]}, {\"op\":\"wit-record-get\",\"interface\":\"IF\",\"ty_name\":\"TY\",\"record\":E,\"field\":\"kebab-field\"}, {\"op\":\"wit-tuple-new\",\"interface\":\"IF\",\"elem_types\":[WT,...],\"items\":[E,...]}, {\"op\":\"wit-tuple-get\",\"interface\":\"IF\",\"elem_types\":[WT,...],\"tuple\":E,\"index\":0}, {\"op\":\"wit-option-none\",\"interface\":\"IF\",\"inner_ty\":WT}, {\"op\":\"wit-option-some\",\"interface\":\"IF\",\"inner_ty\":WT,\"value\":E}, {\"op\":\"wit-option-is-some\"|\"wit-option-unwrap\",\"interface\":\"IF\",\"inner_ty\":WT,\"option\":E}, {\"op\":\"wit-result-ok\"|\"wit-result-err\",\"interface\":\"IF\",\"result_ty\":WT,\"value\":E}, {\"op\":\"wit-result-is-ok\"|\"wit-result-unwrap-ok\"|\"wit-result-unwrap-err\",\"interface\":\"IF\",\"result_ty\":WT,\"result\":E}, {\"op\":\"wit-variant-new\",\"interface\":\"IF\",\"ty_name\":\"TY\",\"case_name\":\"CASE\",\"payload\":E}, {\"op\":\"wit-variant-is-case\"|\"wit-variant-payload\",\"interface\":\"IF\",\"ty_name\":\"TY\",\"variant\":E,\"case_name\":\"CASE\"}, {\"op\":\"wit-list-new\",\"interface\":\"IF\",\"elem_ty\":WT}, {\"op\":\"wit-list-push\",\"interface\":\"IF\",\"elem_ty\":WT,\"list\":E,\"item\":E}, {\"op\":\"wit-list-len\",\"list\":E}, {\"op\":\"wit-list-get\",\"interface\":\"IF\",\"elem_ty\":WT,\"list\":E,\"index\":E}."
    } else if wants_program_v3 {
        "You are a total-IR multi-function compiler synthesis oracle for Wasm-Biotic. Reply ONLY with one valid JSON object matching schema \"wasm-biotic.openrouter-synthesis-turn.v2\": {\"schema\":\"wasm-biotic.openrouter-synthesis-turn.v2\",\"species_id\":\"...\",\"rationale\":\"...\",\"candidate_genome\":{\"schema\":\"wasm-biotic.program-ir.v3\",\"species_id\":\"...\",\"target_world\":\"admitted-tool-component\"|\"pure-zero-import-task-component\",\"initial_memory_pages\":1,\"max_memory_pages\":8,\"functions\":[{\"name\":\"fn_name\",\"params\":[{\"name\":\"p\",\"ty\":\"i32\"|\"slice\"|\"vec-i32\"|\"map-str-i32\"}],\"return_type\":\"i32\"|\"slice\",\"body\":[...]}],\"main_body\":[...],\"output\":{...}}}. Statements (\"stmt\" tag, strict deny_unknown_fields): {\"stmt\":\"let\",\"name\":\"x\",\"ty\":\"i32\"|\"slice\"|\"vec-i32\"|\"map-str-i32\",\"init\":EXPR}, {\"stmt\":\"set-local\",\"name\":\"x\",\"value\":EXPR}, {\"stmt\":\"expr\",\"expr\":EXPR}, {\"stmt\":\"if-else\",\"cond\":EXPR,\"then_body\":[...],\"else_body\":[...]}, {\"stmt\":\"while-bounded\",\"max_iters\":4096,\"cond\":EXPR,\"body\":[...]}, {\"stmt\":\"break\"}, {\"stmt\":\"guard\",\"cond\":EXPR,\"error_code\":\"kebab-code\",\"error_message\":\"msg\"}, {\"stmt\":\"return\",\"value\":EXPR} (every helper function MUST end with an unconditional return). Expressions (\"op\" tag): {\"op\":\"input-payload\"}->slice, {\"op\":\"input-digest-hex\"}->slice, {\"op\":\"input-media-type\"}->slice, {\"op\":\"input-size-i32\"}->i32, {\"op\":\"var\",\"name\":\"x\"}, {\"op\":\"const-i32\",\"value\":N}->i32, {\"op\":\"const-str\",\"value\":\"S\"}->slice, {\"op\":\"add-i32\"|\"sub-i32\"|\"mul-i32\"|\"safe-div-i32\"|\"safe-mod-i32\"|\"bit-and-i32\"|\"bit-or-i32\"|\"bit-xor-i32\"|\"eq-i32\"|\"ne-i32\"|\"lt-i32\"|\"le-i32\"|\"logic-and\"|\"logic-or\",\"lhs\":E,\"rhs\":E}->i32, {\"op\":\"logic-not\",\"arg\":E}->i32, {\"op\":\"select-i32\",\"cond\":E,\"when_true\":E,\"when_false\":E}->i32, {\"op\":\"is-valid-utf8\"|\"byte-len\",\"src\":E}->i32, {\"op\":\"byte-at\",\"src\":E,\"index\":E,\"default_byte\":E}->i32, {\"op\":\"slice-sub\",\"src\":E,\"start\":E,\"end\":E}->slice, {\"op\":\"slice-eq\",\"lhs\":E,\"rhs\":E}->i32, {\"op\":\"trim-ascii\",\"src\":E}->slice, {\"op\":\"parse-ascii-i32\",\"src\":E,\"default_value\":E}->i32, {\"op\":\"format-i32\",\"val\":E}->slice, {\"op\":\"concat-slices\",\"parts\":[E,...]}->slice, {\"op\":\"vec-new\",\"init_cap\":E}->vec-i32, {\"op\":\"vec-push\",\"vec\":E,\"val\":E}->i32, {\"op\":\"vec-get\",\"vec\":E,\"index\":E,\"default_value\":E}->i32, {\"op\":\"vec-set\",\"vec\":E,\"index\":E,\"val\":E}->i32, {\"op\":\"vec-len\",\"vec\":E}->i32, {\"op\":\"vec-sort-asc\",\"vec\":E,\"max_len\":E}->i32, {\"op\":\"map-new\",\"init_cap\":E}->map-str-i32, {\"op\":\"map-put\",\"map\":E,\"key\":E,\"val\":E}->i32, {\"op\":\"map-add\",\"map\":E,\"key\":E,\"delta\":E}->i32, {\"op\":\"map-get\",\"map\":E,\"key\":E,\"default_value\":E}->i32, {\"op\":\"map-contains\",\"map\":E,\"key\":E}->i32, {\"op\":\"map-len\",\"map\":E}->i32, {\"op\":\"call-fn\",\"func\":\"fn_name\",\"args\":[E,...]}. Output (\"kind\" tag): {\"kind\":\"put-blob\",\"media_type\":E,\"payload\":E} (for admitted-tool-component) or {\"kind\":\"pure-blob-ref\",\"digest_hex\":E,\"size_bytes\":E,\"media_type\":E} (for pure-zero-import-task-component, which MUST NOT use input-payload)."
    } else {
        "You are a total-IR compiler synthesis oracle for Wasm-Biotic. Reply ONLY with one valid JSON object matching schema \"wasm-biotic.openrouter-synthesis-turn.v2\": {\"schema\":\"wasm-biotic.openrouter-synthesis-turn.v2\",\"species_id\":\"...\",\"rationale\":\"...\",\"candidate_genome\":{\"schema\":\"wasm-biotic.genome-ir.v2\",\"species_id\":\"...\",\"target_world\":\"...\",\"nodes\":[...],\"guards\":[...],\"output\":{...}}}. Node ops (0-indexed topological SSA, Slice vs I32 sorts, strict deny_unknown_fields): {\"op\":\"input-payload\"}->Slice, {\"op\":\"input-digest-hex\"}->Slice, {\"op\":\"input-media-type\"}->Slice, {\"op\":\"input-size-i32\"}->I32, {\"op\":\"const-i32\",\"value\":N}->I32, {\"op\":\"const-str\",\"value\":\"S\"}->Slice, {\"op\":\"byte-len\",\"src\":idx}->I32, {\"op\":\"is-valid-utf8\",\"src\":idx}->I32, {\"op\":\"trim-ascii\",\"src\":idx}->Slice, {\"op\":\"slice-bounded\",\"src\":idx,\"offset\":idx,\"max_len\":idx}->Slice, {\"op\":\"slice-eq\",\"lhs\":idx,\"rhs\":idx}->I32, {\"op\":\"contains-subslice\",\"haystack\":idx,\"needle\":idx}->I32, {\"op\":\"count-byte-bounded\",\"src\":idx,\"target\":10,\"max_steps\":2048}->I32, {\"op\":\"fold-bytes-bounded\",\"src\":idx,\"init\":0,\"max_steps\":2048,\"mode\":\"json-brace-balance\"|\"fnv1a32\"|\"ascii-digit-sum\"|\"printable-ascii-all\"}->I32, {\"op\":\"json-get-str\",\"src\":idx,\"key\":\"K\"}->Slice, {\"op\":\"json-get-i32\",\"src\":idx,\"key\":\"K\",\"default_value\":D}->I32, {\"op\":\"format-i32\",\"val\":idx}->Slice, {\"op\":\"concat-slices\",\"parts\":[idx,...]}->Slice, {\"op\":\"add-i32\"|\"sub-i32\"|\"mul-i32\"|\"safe-div-i32\"|\"bit-and-i32\"|\"bit-or-i32\"|\"bit-xor-i32\"|\"eq-i32\"|\"lt-i32\"|\"le-i32\"|\"logic-and\"|\"logic-or\",\"lhs\":idx,\"rhs\":idx}->I32, {\"op\":\"logic-not\",\"arg\":idx}->I32, {\"op\":\"clamp-i32\",\"val\":idx,\"lo\":idx,\"hi\":idx}->I32, {\"op\":\"select-i32\"|\"select-slice\",\"cond\":idx,\"when_true\":idx,\"when_false\":idx}, {\"op\":\"macro-call-v2\",\"macro_id\":\"ID\",\"args\":[idx,...]}. Guards (each cond_node MUST evaluate to 1 for valid inputs, or fail with error_code when 0): [{\"cond_node\":idx,\"error_code\":\"kebab-code\",\"error_message\":\"msg\"}]. Output: {\"kind\":\"put-blob\",\"media_type_node\":idx,\"payload_node\":idx} (for admitted-tool-component) or {\"kind\":\"pure-blob-ref\",\"digest_hex_node\":idx,\"size_node\":idx,\"media_type_node\":idx} (for pure-zero-import-task-component, which MUST NOT use input-payload)."
    };
    let lib_text = if req.library_lilo_summary.is_empty() {
        "none (epoch 0 primitive ops only)".to_string()
    } else {
        req.library_lilo_summary.join("; ")
    };
    let fb_text = req
        .sanitized_feedback
        .as_deref()
        .unwrap_or("initial synthesis turn (no prior counterexample)");
    let ir_label = if wants_multi_interface_v3 {
        "MultiInterfaceProgramIrV3"
    } else if wants_program_v3 {
        "ProgramIrV3"
    } else {
        "GenomeIrV2"
    };
    let user = format!(
        "Synthesize {} for species_id=\"{}\", target_world=\"{}\", epoch={}, cegis_turn={}.\nPublic Specification:\n{}\nPromoted LibrarySnapshotV2 Macromolecules:\n{}\nSanitized Prior Turn Diagnostic:\n{}",
        ir_label,
        req.species_id,
        req.target_world,
        req.epoch,
        req.cegis_turn,
        req.public_spec_summary,
        lib_text,
        fb_text
    );
    let max_tokens = if wants_multi_interface_v3 {
        8192
    } else if wants_program_v3 {
        4096
    } else {
        2048
    };

    let payload = OpenrouterChatRequest {
        model: req.model.clone(),
        temperature: 0,
        max_tokens,
        response_format: OpenrouterResponseFormat {
            kind: "json_object".to_string(),
        },
        messages: alloc::vec![
            OpenrouterChatMessage {
                role: "system".to_string(),
                content: sys.to_string(),
            },
            OpenrouterChatMessage {
                role: "user".to_string(),
                content: user,
            },
        ],
    };
    canonical_bytes(&payload)
}

/// Parses and validates an R14 OpenRouter synthesis response inside `#![no_std]` Wasm.
pub fn parse_openrouter_synthesis_v2_completion_policy(
    response_bytes: &[u8],
    req: &ProviderSynthesisRequestV2,
) -> Result<(OpenrouterSynthesisTurnV2, Vec<u8>), ExchangeError> {
    let completion: OpenrouterCompletionEnvelope =
        serde_json::from_slice(response_bytes).map_err(|error| {
            ExchangeError::new(
                "invalid-openrouter-response",
                format!("cannot decode OpenRouter synthesis completion JSON: {error}"),
            )
        })?;
    let content = completion
        .choices
        .first()
        .and_then(|c| c.message.content.as_deref())
        .ok_or_else(|| {
            ExchangeError::new(
                "missing-openrouter-choice-content",
                "OpenRouter synthesis response omitted choices[0].message.content",
            )
        })?;
    let cleaned = strip_optional_json_fences(content);
    let turn: OpenrouterSynthesisTurnV2 = serde_json::from_str(cleaned).map_err(|error| {
        ExchangeError::new(
            "invalid-openrouter-synthesis-turn",
            format!("choices[0].message.content is not OpenrouterSynthesisTurnV2 JSON: {error}"),
        )
    })?;
    if turn.schema != OPENROUTER_SYNTHESIS_TURN_V2_SCHEMA {
        return Err(ExchangeError::new(
            "unsupported-openrouter-synthesis-turn-schema",
            format!("expected {OPENROUTER_SYNTHESIS_TURN_V2_SCHEMA}"),
        ));
    }
    if turn.species_id != req.species_id {
        return Err(ExchangeError::new(
            "openrouter-synthesis-species-mismatch",
            format!(
                "expected species_id {}, got {}",
                req.species_id, turn.species_id
            ),
        ));
    }
    if turn.rationale.trim().is_empty() || !turn.candidate_genome.is_object() {
        return Err(ExchangeError::new(
            "invalid-openrouter-candidate-genome",
            "rationale must be non-empty and candidate_genome must be a JSON object",
        ));
    }
    let genome_bytes = canonical_bytes(&turn.candidate_genome)?;
    Ok((turn, genome_bytes))
}

/// Constructs durable outgoing intent for an R14 synthesis proposal before `http-transport.start`.
pub fn prepare_provider_synthesis_v2_outbox(
    req: &ProviderSynthesisRequestV2,
    prompt_body: BlobPointer,
) -> Result<ProviderTransportOutboxV1, ExchangeError> {
    let provider_request_digest = sha256_hex(&canonical_bytes(req)?);
    Ok(ProviderTransportOutboxV1 {
        schema: PROVIDER_TRANSPORT_OUTBOX_SCHEMA.to_string(),
        proposal_id: req.proposal_id.clone(),
        provider_request_digest,
        prompt_body,
        destination_url: req.destination_url.clone(),
        credential_handle: req.transport_credential_handle.clone(),
        http_request_id: format!("provider-synthesis-v2/{}", req.proposal_id),
        http_operation_id: None,
        disposition: TransportDisposition::Prepared,
        response_status: None,
        response_body: None,
        response_receipt_digest: None,
        failure_code: None,
    })
}

/// Returns `true` when `bytes` is a JSON document declaring the R5
/// `wasm-biotic.provider-exchange-request.v1` schema.
#[must_use]
pub fn is_provider_exchange_document(bytes: &[u8]) -> bool {
    serde_json::from_slice::<EnvelopeDispatchPeek>(bytes)
        .ok()
        .and_then(|peek| peek.schema)
        .is_some_and(|schema| schema == PROVIDER_EXCHANGE_REQUEST_SCHEMA)
}

/// Decodes and validates an R5 OpenRouter provider-exchange request.
pub fn decode_provider_exchange_policy(
    bytes: &[u8],
    now_ms: u64,
) -> Result<ProviderExchangeRequestV1, ExchangeError> {
    let request: ProviderExchangeRequestV1 = serde_json::from_slice(bytes).map_err(|error| {
        ExchangeError::new(
            "invalid-provider-exchange-request",
            format!("cannot parse provider exchange request: {error}"),
        )
    })?;
    validate_provider_exchange_request(&request, now_ms)?;
    Ok(request)
}

/// Validates an R5 OpenRouter provider-exchange request before any effect runs.
pub fn validate_provider_exchange_request(
    request: &ProviderExchangeRequestV1,
    now_ms: u64,
) -> Result<(), ExchangeError> {
    if request.schema != PROVIDER_EXCHANGE_REQUEST_SCHEMA {
        return Err(ExchangeError::new(
            "unsupported-provider-exchange-schema",
            format!("expected {PROVIDER_EXCHANGE_REQUEST_SCHEMA}"),
        ));
    }
    if request.provider != OPENROUTER_PROVIDER_POLICY {
        return Err(ExchangeError::new(
            "unsupported-provider-policy",
            format!("expected {OPENROUTER_PROVIDER_POLICY}"),
        ));
    }
    for (field, value) in [
        ("proposal_id", request.proposal_id.as_str()),
        (
            "transport_credential_handle",
            request.transport_credential_handle.as_str(),
        ),
        ("signing_key_handle", request.signing_key_handle.as_str()),
        ("model", request.model.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(ExchangeError::new(
                "invalid-provider-field",
                format!("{field} must not be blank"),
            ));
        }
    }
    if !(request.destination_url.starts_with("https://")
        || request.destination_url.starts_with("http://127.0.0.1:")
        || request.destination_url.starts_with("http://localhost:"))
    {
        return Err(ExchangeError::new(
            "forbidden-destination",
            "provider exchange permits HTTPS or explicit loopback HTTP test fixtures only",
        ));
    }
    validate_digest("request_digest_hex", &request.request_digest_hex)?;
    validate_digest("tree_digest_hex", &request.tree_digest_hex)?;
    validate_digest("artifact_digest_hex", &request.artifact_digest_hex)?;
    validate_digest("idempotency_key", &request.idempotency_key)?;
    if request.expires_at_ms <= now_ms {
        return Err(ExchangeError::new(
            "provider-request-expired",
            "provider exchange expiry must be in the future",
        ));
    }
    Ok(())
}

/// Builds the exact deterministic OpenRouter Chat Completions JSON request body
/// inside `#![no_std]` WebAssembly. The `tlsn` MPC-TLS witness constructs the
/// byte-for-byte identical body so `closure-evaluator` can verify cross-path
/// prompt equality.
pub fn build_openrouter_request_body(
    request: &ProviderExchangeRequestV1,
) -> Result<Vec<u8>, ExchangeError> {
    let payload = OpenrouterChatRequest {
        model: request.model.clone(),
        temperature: 0,
        max_tokens: 256,
        response_format: OpenrouterResponseFormat {
            kind: "json_object".to_string(),
        },
        messages: alloc::vec![
            OpenrouterChatMessage {
                role: "system".to_string(),
                content: "You are an external proposal oracle for a Wasm-Biotic content-addressed software factory. Reply ONLY with a single compact JSON object matching schema wasm-biotic.openrouter-proposal-turn.v1.".to_string(),
            },
            OpenrouterChatMessage {
                role: "user".to_string(),
                content: format!(
                    "Evaluate bounded candidate proposal_id={} with request_digest_hex={}, tree_digest_hex={}, artifact_digest_hex={}. Return exact JSON keys: {{\"schema\":\"wasm-biotic.openrouter-proposal-turn.v1\",\"recommendation\":\"validate\",\"request_digest_hex\":\"{}\",\"tree_digest_hex\":\"{}\",\"artifact_digest_hex\":\"{}\"}}",
                    request.proposal_id,
                    request.request_digest_hex,
                    request.tree_digest_hex,
                    request.artifact_digest_hex,
                    request.request_digest_hex,
                    request.tree_digest_hex,
                    request.artifact_digest_hex,
                ),
            },
        ],
    };
    canonical_bytes(&payload)
}

fn strip_optional_json_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest).trim_start();
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

/// Parses and validates an OpenRouter Chat Completions JSON response inside
/// `#![no_std]` WebAssembly, verifying exact candidate digest bindings.
pub fn parse_openrouter_completion_policy(
    response_bytes: &[u8],
    request: &ProviderExchangeRequestV1,
) -> Result<OpenrouterProposalTurnV1, ExchangeError> {
    let completion: OpenrouterCompletionEnvelope =
        serde_json::from_slice(response_bytes).map_err(|error| {
            ExchangeError::new(
                "invalid-openrouter-response",
                format!("cannot decode OpenRouter completion JSON: {error}"),
            )
        })?;
    let content = completion
        .choices
        .first()
        .and_then(|choice| choice.message.content.as_deref())
        .ok_or_else(|| {
            ExchangeError::new(
                "missing-openrouter-choice-content",
                "OpenRouter response did not include choices[0].message.content",
            )
        })?;
    let cleaned = strip_optional_json_fences(content);
    let turn: OpenrouterProposalTurnV1 = serde_json::from_str(cleaned).map_err(|error| {
        ExchangeError::new(
            "invalid-openrouter-proposal-turn",
            format!("choices[0].message.content is not closed v1 turn JSON: {error}"),
        )
    })?;
    if turn.schema != OPENROUTER_PROPOSAL_TURN_SCHEMA {
        return Err(ExchangeError::new(
            "unsupported-openrouter-turn-schema",
            format!("expected {OPENROUTER_PROPOSAL_TURN_SCHEMA}"),
        ));
    }
    if turn.recommendation != "validate" && turn.recommendation != "reject" {
        return Err(ExchangeError::new(
            "invalid-openrouter-recommendation",
            "OpenRouter recommendation must be 'validate' or 'reject'",
        ));
    }
    if turn.request_digest_hex != request.request_digest_hex
        || turn.tree_digest_hex != request.tree_digest_hex
        || turn.artifact_digest_hex != request.artifact_digest_hex
    {
        return Err(ExchangeError::new(
            "openrouter-turn-digest-mismatch",
            "OpenRouter turn digests do not match the requested candidate digests",
        ));
    }
    Ok(turn)
}

/// Constructs durable outgoing intent for an R5 provider proposal before
/// `http-transport.start` is invoked.
pub fn prepare_provider_transport_outbox(
    request: &ProviderExchangeRequestV1,
    prompt_body: BlobPointer,
) -> Result<ProviderTransportOutboxV1, ExchangeError> {
    let provider_request_digest = sha256_hex(&canonical_bytes(request)?);
    Ok(ProviderTransportOutboxV1 {
        schema: PROVIDER_TRANSPORT_OUTBOX_SCHEMA.to_string(),
        proposal_id: request.proposal_id.clone(),
        provider_request_digest,
        prompt_body,
        destination_url: request.destination_url.clone(),
        credential_handle: request.transport_credential_handle.clone(),
        http_request_id: format!("provider-proposal/{}", request.proposal_id),
        http_operation_id: None,
        disposition: TransportDisposition::Prepared,
        response_status: None,
        response_body: None,
        response_receipt_digest: None,
        failure_code: None,
    })
}

/// Verifies that a provider outbox replay is byte-identical to the persisted intent.
pub fn validate_provider_outbox_replay(
    stored: &ProviderTransportOutboxV1,
    expected: &ProviderTransportOutboxV1,
) -> Result<(), ExchangeError> {
    if stored.schema != PROVIDER_TRANSPORT_OUTBOX_SCHEMA
        || expected.schema != PROVIDER_TRANSPORT_OUTBOX_SCHEMA
        || stored.proposal_id != expected.proposal_id
        || stored.provider_request_digest != expected.provider_request_digest
        || stored.prompt_body != expected.prompt_body
        || stored.destination_url != expected.destination_url
        || stored.credential_handle != expected.credential_handle
        || stored.http_request_id != expected.http_request_id
    {
        return Err(ExchangeError::new(
            "provider-outbox-conflict",
            "proposal id was reused with different provider transport intent bytes",
        ));
    }
    Ok(())
}

/// Builds the non-secret HTTP headers for a provider exchange call.
#[must_use]
pub fn provider_transport_headers() -> Vec<(String, Vec<u8>)> {
    alloc::vec![
        (
            "content-type".to_string(),
            JSON_MEDIA_TYPE.as_bytes().to_vec(),
        ),
        (
            TRANSPORT_AUTHORIZATION_HEADER.to_string(),
            TRANSPORT_AUTHORIZATION_PREFIX.to_vec(),
        ),
    ]
}

/// Builds the exact unsigned material whose digest is signed.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn unsigned(request: &TransferRequest, created_at_ms: u64) -> UnsignedEnvelope {
    UnsignedEnvelope {
        schema: ENVELOPE_SCHEMA.to_string(),
        transfer_id: request.transfer_id.clone(),
        sender: request.sender.clone(),
        receiver: request.receiver.clone(),
        artifact: request.artifact.clone(),
        created_at_ms,
        expires_at_ms: request.expires_at_ms,
        idempotency_key: request.idempotency_key.clone(),
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn unsigned_from_envelope(envelope: &ExchangeEnvelope) -> UnsignedEnvelope {
    UnsignedEnvelope {
        schema: envelope.schema.clone(),
        transfer_id: envelope.transfer_id.clone(),
        sender: envelope.sender.clone(),
        receiver: envelope.receiver.clone(),
        artifact: envelope.artifact.clone(),
        created_at_ms: envelope.created_at_ms,
        expires_at_ms: envelope.expires_at_ms,
        idempotency_key: envelope.idempotency_key.clone(),
    }
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ExchangeError> {
    serde_json::to_vec(value).map_err(|error| {
        ExchangeError::new(
            "serialization-failed",
            format!("cannot encode exchange document: {error}"),
        )
    })
}

/// Emits strict key-sorted canonical JSON matching `wasm_biotic_kernel::canonical_json_bytes`.
pub fn canonical_sorted_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ExchangeError> {
    let val = serde_json::to_value(value).map_err(|error| {
        ExchangeError::new(
            "canonical-json-failed",
            format!("cannot encode value to JSON AST: {error}"),
        )
    })?;
    let mut out = Vec::new();
    write_sorted_json_value(&val, &mut out)?;
    Ok(out)
}

fn write_sorted_json_value(
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), ExchangeError> {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(v) => out.extend_from_slice(if *v { b"true" } else { b"false" }),
        serde_json::Value::Number(n) => {
            if n.is_f64() {
                return Err(ExchangeError::new(
                    "floating-point-forbidden",
                    "floating-point numbers are outside canonical JSON",
                ));
            }
            out.extend_from_slice(n.to_string().as_bytes());
        }
        serde_json::Value::String(s) => {
            let enc = serde_json::to_vec(s).map_err(|e| {
                ExchangeError::new("string-encode-failed", format!("cannot encode string: {e}"))
            })?;
            out.extend_from_slice(&enc);
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx != 0 {
                    out.push(b',');
                }
                write_sorted_json_value(item, out)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for (idx, k) in keys.into_iter().enumerate() {
                if idx != 0 {
                    out.push(b',');
                }
                let enc_k = serde_json::to_vec(k).map_err(|e| {
                    ExchangeError::new("key-encode-failed", format!("cannot encode key: {e}"))
                })?;
                out.extend_from_slice(&enc_k);
                out.push(b':');
                write_sorted_json_value(&map[k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

#[must_use]
pub fn is_delegated_release_certification_v2_document(bytes: &[u8]) -> bool {
    serde_json::from_slice::<EnvelopeDispatchPeek>(bytes)
        .ok()
        .and_then(|peek| peek.schema)
        .is_some_and(|schema| schema == DELEGATED_RELEASE_CERTIFICATION_REQUEST_V2_SCHEMA)
}

#[must_use]
pub fn is_delegated_release_certification_v3_document(bytes: &[u8]) -> bool {
    serde_json::from_slice::<EnvelopeDispatchPeek>(bytes)
        .ok()
        .and_then(|peek| peek.schema)
        .is_some_and(|schema| schema == DELEGATED_RELEASE_CERTIFICATION_REQUEST_V3_SCHEMA)
}

fn exchange_scope_is_subset(capability: &str, requested: &str, admitted: &str) -> bool {
    match capability {
        "blob-store" => {
            requested == admitted
                || (admitted == "read-write" && matches!(requested, "read" | "write"))
        }
        "audit-log" => {
            requested == admitted
                || (admitted == "append-read" && matches!(requested, "append" | "read"))
        }
        _ => requested == admitted,
    }
}

/// Validates a capability-attenuated delegated certification request inside `#![no_std]`
/// Wasm and computes the exact 64-hex SHA-256 signing digest for `key-service`.
pub fn validate_and_prepare_delegated_release_v2(
    req: &DelegatedReleaseCertificationRequestV2,
    warrant_bytes: &[u8],
    manifest_bytes: &[u8],
    profile_bytes: &[u8],
    statement_bytes: &[u8],
) -> Result<
    (
        ExchangeDelegatedWarrantV1,
        ExchangeReleaseStatementV1,
        String,
    ),
    ExchangeError,
> {
    if req.schema != DELEGATED_RELEASE_CERTIFICATION_REQUEST_V2_SCHEMA
        || req.certification_request_id.trim().is_empty()
        || req.delegated_key_handle.trim().is_empty()
    {
        return Err(ExchangeError::new(
            "invalid-delegated-certification-request",
            "delegated certification request schema or identifiers are invalid",
        ));
    }
    validate_digest("idempotency_key", &req.idempotency_key)?;

    let warrant: ExchangeDelegatedWarrantV1 =
        serde_json::from_slice(warrant_bytes).map_err(|e| {
            ExchangeError::new(
                "invalid-delegated-warrant",
                format!("cannot decode DelegatedCertifierWarrantV1: {e}"),
            )
        })?;
    if warrant.schema != DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA
        || canonical_sorted_json_bytes(&warrant)? != warrant_bytes
    {
        return Err(ExchangeError::new(
            "noncanonical-delegated-warrant",
            "warrant bytes are not canonical sorted JSON",
        ));
    }
    // Factory-owned policy: warrant MUST pin both `simplex-sentinel` and `closure-evaluator`!
    if !warrant
        .pinned_immutable_nodes
        .contains_key("simplex-sentinel")
        || !warrant
            .pinned_immutable_nodes
            .contains_key("closure-evaluator")
    {
        return Err(ExchangeError::new(
            "warrant-missing-mandatory-pinned-guardians",
            "factory policy requires warrant to pin simplex-sentinel and closure-evaluator",
        ));
    }
    if req.delegation_generation == 0
        || req.delegation_generation > warrant.max_delegated_generations
    {
        return Err(ExchangeError::new(
            "delegation-generation-exceeded",
            "delegation_generation is outside 1..=warrant.max_delegated_generations",
        ));
    }

    let statement: ExchangeReleaseStatementV1 =
        serde_json::from_slice(statement_bytes).map_err(|e| {
            ExchangeError::new(
                "invalid-release-statement",
                format!("cannot decode ReleaseCertificationStatement: {e}"),
            )
        })?;
    if statement.schema != "wasm-biotic.release-certification-statement.v1"
        || canonical_sorted_json_bytes(&statement)? != statement_bytes
    {
        return Err(ExchangeError::new(
            "noncanonical-release-statement",
            "release certification statement bytes are not canonical sorted JSON",
        ));
    }

    let actual_manifest_digest = format!("sha256:{}", sha256_hex(manifest_bytes));
    let actual_profile_digest = format!("sha256:{}", sha256_hex(profile_bytes));
    if statement.graph_manifest_digest != actual_manifest_digest
        || statement.substrate_profile_digest != actual_profile_digest
        || statement.native_tcb_inventory_digest != warrant.native_tcb_inventory_digest
        || statement.wit_package_digest != warrant.wit_package_digest
    {
        return Err(ExchangeError::new(
            "delegated-statement-digest-mismatch",
            "statement does not match supplied manifest, profile, TCB, or WIT digest",
        ));
    }

    let manifest_val: serde_json::Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| ExchangeError::new("invalid-candidate-manifest", format!("{e}")))?;
    let prev_graph = manifest_val
        .get("previous_graph")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ExchangeError::new(
                "missing-previous-graph-lineage",
                "delegated candidate manifest must declare non-null previous_graph",
            )
        })?;
    if prev_graph != warrant.lineage_anchor_graph_digest
        && !req.admitted_lineage_digests.iter().any(|d| d == prev_graph)
    {
        return Err(ExchangeError::new(
            "unadmitted-previous-graph-lineage",
            "candidate previous_graph is not anchored in admitted warrant lineage",
        ));
    }

    let nodes = manifest_val
        .get("nodes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ExchangeError::new("invalid-candidate-manifest", "manifest.nodes is missing")
        })?;
    let mut node_digests: BTreeMap<&str, &str> = BTreeMap::new();
    for node in nodes {
        let id = node
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExchangeError::new("invalid-node-id", "missing node.id"))?;
        let comp_digest = node
            .get("component_digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ExchangeError::new("invalid-node-digest", "missing node.component_digest")
            })?;
        node_digests.insert(id, comp_digest);
        if let Some(grants) = node.get("grants").and_then(|v| v.as_array())
            && !grants.is_empty()
        {
            let allowed = warrant.allowed_consumer_grants.get(id).ok_or_else(|| {
                ExchangeError::new(
                    "warrant-consumer-grant-escalation",
                    format!("unauthorized grants on consumer {id}"),
                )
            })?;
            for g in grants {
                let cap = g.get("capability").and_then(|v| v.as_str()).unwrap_or("");
                let scope = g.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                let cdig = g.get("constraints").and_then(|v| v.as_str()).unwrap_or("");
                let ok = allowed.iter().any(|a| {
                    a.capability == cap
                        && exchange_scope_is_subset(cap, scope, &a.scope)
                        && a.constraints == cdig
                });
                if !ok {
                    return Err(ExchangeError::new(
                        "warrant-capability-escalation",
                        format!("consumer {id} escalated grant {cap} beyond warrant ceiling"),
                    ));
                }
            }
        }
    }

    for (pinned_id, pinned_digest) in &warrant.pinned_immutable_nodes {
        if node_digests.get(pinned_id.as_str()) != Some(&pinned_digest.as_str())
            || statement.raw_artifacts.get(pinned_id) != Some(pinned_digest)
        {
            return Err(ExchangeError::new(
                "pinned-immutable-node-mutated",
                format!("pinned immutable node {pinned_id} was modified or removed"),
            ));
        }
    }

    let profile_val: serde_json::Value = serde_json::from_slice(profile_bytes)
        .map_err(|e| ExchangeError::new("invalid-candidate-profile", format!("{e}")))?;
    let ceilings: ExchangeWarrantCeilingsV1 = serde_json::from_value(
        profile_val
            .get("ceilings")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|e| ExchangeError::new("invalid-profile-ceilings", format!("{e}")))?;
    let mc = &warrant.max_ceilings;
    let allowed_ns: BTreeSet<&str> = mc
        .transaction_namespaces
        .iter()
        .map(String::as_str)
        .collect();
    if ceilings.max_blob_bytes > mc.max_blob_bytes
        || ceilings.max_total_blob_bytes > mc.max_total_blob_bytes
        || ceilings.max_random_bytes > mc.max_random_bytes
        || ceilings.max_wake_delay_ms > mc.max_wake_delay_ms
        || ceilings.max_http_timeout_ms > mc.max_http_timeout_ms
        || ceilings.max_component_fuel > mc.max_component_fuel
        || ceilings.max_component_memory_bytes > mc.max_component_memory_bytes
        || ceilings.max_component_output_bytes > mc.max_component_output_bytes
        || ceilings.max_component_wall_time_ms > mc.max_component_wall_time_ms
        || ceilings
            .transaction_namespaces
            .iter()
            .any(|ns| !allowed_ns.contains(ns.as_str()))
    {
        return Err(ExchangeError::new(
            "warrant-ceilings-exceeded",
            "candidate profile ceilings exceed warrant max_ceilings",
        ));
    }

    if let Some(principals) = profile_val.get("principals").and_then(|v| v.as_array()) {
        for p in principals {
            let consumer = p.get("consumer").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(imports) = p.get("host_imports").and_then(|v| v.as_array())
                && !imports.is_empty()
            {
                let allowed = warrant
                    .allowed_consumer_grants
                    .get(consumer)
                    .ok_or_else(|| {
                        ExchangeError::new(
                            "warrant-principal-escalation",
                            format!("unauthorized host imports on principal {consumer}"),
                        )
                    })?;
                for hi in imports {
                    let cap = hi.get("capability").and_then(|v| v.as_str()).unwrap_or("");
                    let scope = hi.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                    let cdig = hi.get("constraints").and_then(|v| v.as_str()).unwrap_or("");
                    let ok = allowed.iter().any(|a| {
                        a.capability == cap
                            && exchange_scope_is_subset(cap, scope, &a.scope)
                            && a.constraints == cdig
                    });
                    if !ok {
                        return Err(ExchangeError::new(
                            "warrant-host-import-escalation",
                            format!("principal {consumer} escalated host import {cap}"),
                        ));
                    }
                }
            }
        }
    }

    let warrant_digest = format!("sha256:{}", sha256_hex(warrant_bytes));
    let signing_payload = serde_json::json!({
        "delegated_key_id": warrant.delegated_key_id,
        "delegation_generation": req.delegation_generation,
        "schema": RELEASE_CERTIFICATION_V2_PAYLOAD_SCHEMA,
        "statement": statement,
        "warrant_digest": warrant_digest,
    });
    let payload_bytes = canonical_sorted_json_bytes(&signing_payload)?;
    let payload_digest_hex = sha256_hex(&payload_bytes);
    Ok((warrant, statement, payload_digest_hex))
}

/// Validates a time- and high-generation-bounded (`<= 1_000_000`) delegated v3 certification
/// request inside `#![no_std]` Wasm and computes the 64-hex SHA-256 signing digest.
pub fn validate_and_prepare_delegated_release_v3(
    req: &DelegatedReleaseCertificationRequestV3,
    certified_at_ms: u64,
    warrant_bytes: &[u8],
    manifest_bytes: &[u8],
    profile_bytes: &[u8],
    statement_bytes: &[u8],
) -> Result<
    (
        ExchangeDelegatedWarrantV2,
        ExchangeReleaseStatementV1,
        String,
    ),
    ExchangeError,
> {
    if req.schema != DELEGATED_RELEASE_CERTIFICATION_REQUEST_V3_SCHEMA
        || req.certification_request_id.trim().is_empty()
        || req.delegated_key_handle.trim().is_empty()
    {
        return Err(ExchangeError::new(
            "invalid-delegated-certification-request",
            "delegated certification v3 request schema or identifiers are invalid",
        ));
    }
    validate_digest("idempotency_key", &req.idempotency_key)?;

    let warrant: ExchangeDelegatedWarrantV2 =
        serde_json::from_slice(warrant_bytes).map_err(|e| {
            ExchangeError::new(
                "invalid-delegated-warrant",
                format!("cannot decode DelegatedCertifierWarrantV2: {e}"),
            )
        })?;
    if warrant.schema != DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA
        || canonical_sorted_json_bytes(&warrant)? != warrant_bytes
    {
        return Err(ExchangeError::new(
            "noncanonical-delegated-warrant",
            "warrant v2 bytes are not canonical sorted JSON",
        ));
    }
    if !warrant
        .pinned_immutable_nodes
        .contains_key("simplex-sentinel")
        || !warrant
            .pinned_immutable_nodes
            .contains_key("closure-evaluator")
    {
        return Err(ExchangeError::new(
            "warrant-missing-mandatory-pinned-guardians",
            "factory policy requires warrant v2 to pin simplex-sentinel and closure-evaluator",
        ));
    }
    if warrant.max_delegated_generations == 0
        || warrant.max_delegated_generations > MAX_DELEGATED_GENERATIONS_V2_BOUND
        || req.delegation_generation == 0
        || req.delegation_generation > warrant.max_delegated_generations
    {
        return Err(ExchangeError::new(
            "delegation-generation-exceeded",
            "delegation_generation is outside 1..=warrant.max_delegated_generations",
        ));
    }
    if warrant.not_after_ms <= warrant.not_before_ms
        || certified_at_ms < warrant.not_before_ms
        || certified_at_ms > warrant.not_after_ms
    {
        return Err(ExchangeError::new(
            "warrant-validity-window-expired",
            "certified_at_ms is outside warrant v2 [not_before_ms, not_after_ms] window",
        ));
    }

    let statement: ExchangeReleaseStatementV1 =
        serde_json::from_slice(statement_bytes).map_err(|e| {
            ExchangeError::new(
                "invalid-release-statement",
                format!("cannot decode ReleaseCertificationStatement: {e}"),
            )
        })?;
    if statement.schema != "wasm-biotic.release-certification-statement.v1"
        || canonical_sorted_json_bytes(&statement)? != statement_bytes
    {
        return Err(ExchangeError::new(
            "noncanonical-release-statement",
            "release certification statement bytes are not canonical sorted JSON",
        ));
    }

    let actual_manifest_digest = format!("sha256:{}", sha256_hex(manifest_bytes));
    let actual_profile_digest = format!("sha256:{}", sha256_hex(profile_bytes));
    if statement.graph_manifest_digest != actual_manifest_digest
        || statement.substrate_profile_digest != actual_profile_digest
        || statement.native_tcb_inventory_digest != warrant.native_tcb_inventory_digest
        || statement.wit_package_digest != warrant.wit_package_digest
    {
        return Err(ExchangeError::new(
            "delegated-statement-digest-mismatch",
            "statement does not match supplied manifest, profile, TCB, or WIT digest",
        ));
    }

    let manifest_val: serde_json::Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| ExchangeError::new("invalid-candidate-manifest", format!("{e}")))?;
    let prev_graph = manifest_val
        .get("previous_graph")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ExchangeError::new(
                "missing-previous-graph-lineage",
                "delegated v3 candidate manifest must declare non-null previous_graph",
            )
        })?;
    if prev_graph != warrant.lineage_anchor_graph_digest
        && !req.admitted_lineage_digests.iter().any(|d| d == prev_graph)
    {
        return Err(ExchangeError::new(
            "unadmitted-previous-graph-lineage",
            "candidate previous_graph is not anchored in admitted warrant v2 lineage",
        ));
    }

    let nodes = manifest_val
        .get("nodes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ExchangeError::new("invalid-candidate-manifest", "manifest.nodes is missing")
        })?;
    let mut node_digests: BTreeMap<&str, &str> = BTreeMap::new();
    for node in nodes {
        let id = node
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExchangeError::new("invalid-node-id", "missing node.id"))?;
        let comp_digest = node
            .get("component_digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ExchangeError::new("invalid-node-digest", "missing node.component_digest")
            })?;
        node_digests.insert(id, comp_digest);
        if let Some(grants) = node.get("grants").and_then(|v| v.as_array())
            && !grants.is_empty()
        {
            let allowed = warrant.allowed_consumer_grants.get(id).ok_or_else(|| {
                ExchangeError::new(
                    "warrant-consumer-grant-escalation",
                    format!("unauthorized grants on consumer {id}"),
                )
            })?;
            for g in grants {
                let cap = g.get("capability").and_then(|v| v.as_str()).unwrap_or("");
                let scope = g.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                let cdig = g.get("constraints").and_then(|v| v.as_str()).unwrap_or("");
                let ok = allowed.iter().any(|a| {
                    a.capability == cap
                        && exchange_scope_is_subset(cap, scope, &a.scope)
                        && a.constraints == cdig
                });
                if !ok {
                    return Err(ExchangeError::new(
                        "warrant-capability-escalation",
                        format!("consumer {id} escalated grant {cap} beyond warrant ceiling"),
                    ));
                }
            }
        }
    }

    for (pinned_id, pinned_digest) in &warrant.pinned_immutable_nodes {
        if node_digests.get(pinned_id.as_str()) != Some(&pinned_digest.as_str())
            || statement.raw_artifacts.get(pinned_id) != Some(pinned_digest)
        {
            return Err(ExchangeError::new(
                "pinned-immutable-node-mutated",
                format!("pinned immutable node {pinned_id} was modified or removed"),
            ));
        }
    }

    let profile_val: serde_json::Value = serde_json::from_slice(profile_bytes)
        .map_err(|e| ExchangeError::new("invalid-candidate-profile", format!("{e}")))?;
    let ceilings: ExchangeWarrantCeilingsV1 = serde_json::from_value(
        profile_val
            .get("ceilings")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|e| ExchangeError::new("invalid-profile-ceilings", format!("{e}")))?;
    let mc = &warrant.max_ceilings;
    let allowed_ns: BTreeSet<&str> = mc
        .transaction_namespaces
        .iter()
        .map(String::as_str)
        .collect();
    if ceilings.max_blob_bytes > mc.max_blob_bytes
        || ceilings.max_total_blob_bytes > mc.max_total_blob_bytes
        || ceilings.max_random_bytes > mc.max_random_bytes
        || ceilings.max_wake_delay_ms > mc.max_wake_delay_ms
        || ceilings.max_http_timeout_ms > mc.max_http_timeout_ms
        || ceilings.max_component_fuel > mc.max_component_fuel
        || ceilings.max_component_memory_bytes > mc.max_component_memory_bytes
        || ceilings.max_component_output_bytes > mc.max_component_output_bytes
        || ceilings.max_component_wall_time_ms > mc.max_component_wall_time_ms
        || ceilings
            .transaction_namespaces
            .iter()
            .any(|ns| !allowed_ns.contains(ns.as_str()))
    {
        return Err(ExchangeError::new(
            "warrant-ceilings-exceeded",
            "candidate profile ceilings exceed warrant max_ceilings",
        ));
    }

    if let Some(principals) = profile_val.get("principals").and_then(|v| v.as_array()) {
        for p in principals {
            let consumer = p.get("consumer").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(imports) = p.get("host_imports").and_then(|v| v.as_array())
                && !imports.is_empty()
            {
                let allowed = warrant
                    .allowed_consumer_grants
                    .get(consumer)
                    .ok_or_else(|| {
                        ExchangeError::new(
                            "warrant-principal-escalation",
                            format!("unauthorized host imports on principal {consumer}"),
                        )
                    })?;
                for hi in imports {
                    let cap = hi.get("capability").and_then(|v| v.as_str()).unwrap_or("");
                    let scope = hi.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                    let cdig = hi.get("constraints").and_then(|v| v.as_str()).unwrap_or("");
                    let ok = allowed.iter().any(|a| {
                        a.capability == cap
                            && exchange_scope_is_subset(cap, scope, &a.scope)
                            && a.constraints == cdig
                    });
                    if !ok {
                        return Err(ExchangeError::new(
                            "warrant-host-import-escalation",
                            format!("principal {consumer} escalated host import {cap}"),
                        ));
                    }
                }
            }
        }
    }

    let warrant_digest = format!("sha256:{}", sha256_hex(warrant_bytes));
    let signing_payload = serde_json::json!({
        "certified_at_ms": certified_at_ms,
        "delegated_key_id": warrant.delegated_key_id,
        "delegation_generation": req.delegation_generation,
        "schema": RELEASE_CERTIFICATION_V3_PAYLOAD_SCHEMA,
        "statement": statement,
        "warrant_digest": warrant_digest,
    });
    let payload_bytes = canonical_sorted_json_bytes(&signing_payload)?;
    let payload_digest_hex = sha256_hex(&payload_bytes);
    Ok((warrant, statement, payload_digest_hex))
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(&Sha256::digest(bytes))
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn decode_hex(value: &str) -> Result<Vec<u8>, ExchangeError> {
    if !value.len().is_multiple_of(2) {
        return Err(ExchangeError::new(
            "invalid-signature",
            "signature hex length must be even",
        ));
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let raw = value.as_bytes();
    for index in (0..raw.len()).step_by(2) {
        let high = decode_nibble(raw[index])?;
        let low = decode_nibble(raw[index + 1])?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
fn decode_nibble(byte: u8) -> Result<u8, ExchangeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ExchangeError::new(
            "invalid-signature",
            "signature must use lower-case hex",
        )),
    }
}

fn validate_digest(field: &str, digest: &str) -> Result<(), ExchangeError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ExchangeError::new(
            "invalid-digest",
            format!("{field} must be lower-case SHA-256 hex"),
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

    const MAX_TRANSPORT_POLLS_PER_CALL: usize = 256;

    wit_bindgen::generate!({ path: "../../wit/wasm-biotic", world: "exchange-service-component" });

    use exports::wasm_biotic::factory::exchange_service::Guest;
    use wasm_biotic::factory::foundation::{BlobRef, Digest, Failure, HashAlgorithm};
    use wasm_biotic::factory::http_transport::{Header, Method, Request as HttpRequest};
    use wasm_biotic::factory::key_service::{
        Signature, SignatureAlgorithm as WitSignatureAlgorithm,
    };
    use wasm_biotic::factory::transaction_store::{Assertion, CommitRequest, Mutation};

    struct ExchangeServiceComponent;

    impl Guest for ExchangeServiceComponent {
        fn create_envelope(transfer_request: BlobRef) -> Result<BlobRef, Failure> {
            let bytes = wasm_biotic::factory::blob_store::get(&transfer_request)?;
            if is_provider_exchange_document(&bytes) {
                return create_provider_proposal_envelope(&bytes);
            }
            if is_provider_synthesis_v2_document(&bytes) {
                return create_provider_synthesis_v2_envelope(&bytes);
            }
            if is_delegated_release_certification_v2_document(&bytes) {
                return create_delegated_release_certification_v2(&bytes);
            }
            if is_delegated_release_certification_v3_document(&bytes) {
                return create_delegated_release_certification_v3(&bytes);
            }
            let request = decode_transfer_document(&bytes).map_err(policy_failure)?;
            let now = wasm_biotic::factory::clock::now_ms();
            validate_transfer(&request, now).map_err(policy_failure)?;
            let transfer_key = format!("transfer/{}", request.transfer_id);
            if let Some(existing) =
                wasm_biotic::factory::transaction_store::read("exchange-v1", &transfer_key)?
            {
                ensure_transfer_request_identity(&request, false)?;
                return Ok(existing.value);
            }
            if let Some(envelope_ref) = resume_transport_outbox(&request)? {
                commit_pointer(
                    &format!("exchange-create/{}", request.transfer_id),
                    &transfer_key,
                    None,
                    envelope_ref.clone(),
                    &request.idempotency_key,
                )?;
                return Ok(envelope_ref);
            }
            let artifact = blob_ref(&request.artifact);
            if !wasm_biotic::factory::blob_store::has(&artifact.content_digest)? {
                return Err(failure(
                    "missing-artifact",
                    "transfer artifact is not present in the content store",
                ));
            }
            ensure_transfer_request_identity(&request, true)?;
            let unsigned = unsigned(&request, now);
            let signed_digest_hex =
                sha256_hex(&canonical_bytes(&unsigned).map_err(policy_failure)?);
            let signed_digest = digest(&signed_digest_hex);
            let signature = wasm_biotic::factory::key_service::sign_digest(
                &request.signing_key_handle,
                &signed_digest,
            )?;
            if signature.algorithm != WitSignatureAlgorithm::Ed25519 {
                return Err(failure(
                    "unsupported-signature-algorithm",
                    "exchange v1 requires deterministic Ed25519",
                ));
            }
            let envelope = ExchangeEnvelope {
                schema: unsigned.schema,
                transfer_id: unsigned.transfer_id,
                sender: unsigned.sender,
                receiver: unsigned.receiver,
                artifact: unsigned.artifact,
                created_at_ms: unsigned.created_at_ms,
                expires_at_ms: unsigned.expires_at_ms,
                idempotency_key: unsigned.idempotency_key,
                signed_digest: signed_digest_hex,
                key_id: signature.key_id,
                signature_algorithm: SignatureAlgorithm::Ed25519,
                signature_hex: encode_hex(&signature.bytes),
            };
            let envelope_bytes = canonical_bytes(&envelope).map_err(policy_failure)?;
            let envelope_ref =
                wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &envelope_bytes)?;

            if request.destination_url.is_some() {
                deliver_transport_outbox(&request, &envelope_ref)?;
            }

            commit_pointer(
                &format!("exchange-create/{}", request.transfer_id),
                &transfer_key,
                None,
                envelope_ref.clone(),
                &request.idempotency_key,
            )?;
            Ok(envelope_ref)
        }

        fn receive_envelope(envelope_ref: BlobRef) -> Result<BlobRef, Failure> {
            let bytes = wasm_biotic::factory::blob_store::get(&envelope_ref)?;
            let envelope = decode_envelope_policy(&bytes, wasm_biotic::factory::clock::now_ms())
                .map_err(policy_failure)?;
            if wasm_biotic::factory::transaction_store::read(
                "exchange-v1",
                &format!("revocation/{}", envelope.transfer_id),
            )?
            .is_some()
            {
                return Err(failure(
                    "transfer-revoked",
                    "exchange authority was revoked",
                ));
            }
            let actual_signed_digest = sha256_hex(
                &canonical_bytes(&unsigned_from_envelope(&envelope)).map_err(policy_failure)?,
            );
            if actual_signed_digest != envelope.signed_digest {
                return Err(failure(
                    "envelope-digest-mismatch",
                    "signed envelope material was modified",
                ));
            }
            let signature = Signature {
                key_id: envelope.key_id.clone(),
                algorithm: WitSignatureAlgorithm::Ed25519,
                bytes: decode_hex(&envelope.signature_hex).map_err(policy_failure)?,
            };
            if !wasm_biotic::factory::key_service::verify_digest(
                &envelope.key_id,
                &digest(&envelope.signed_digest),
                &signature,
            )? {
                return Err(failure(
                    "invalid-envelope-signature",
                    "exchange signature did not verify",
                ));
            }
            let artifact = blob_ref(&envelope.artifact);
            if !wasm_biotic::factory::blob_store::has(&artifact.content_digest)? {
                return Err(failure(
                    "missing-artifact",
                    "received artifact is not present in the content store",
                ));
            }
            let key = format!("received/{}", envelope.transfer_id);
            if let Some(existing) =
                wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
            {
                match classify_envelope_replay(
                    Some(&existing.value.content_digest.hex),
                    &envelope_ref.content_digest.hex,
                )
                .map_err(policy_failure)?
                {
                    EnvelopeReplayDecision::ExactReplay => return Ok(artifact),
                    EnvelopeReplayDecision::Conflict => {
                        return Err(failure(
                            "exchange-replay-conflict",
                            "transfer id was replayed with different envelope bytes",
                        ));
                    }
                    EnvelopeReplayDecision::FirstUse => {
                        return Err(failure(
                            "exchange-replay-state-violation",
                            "durable exchange record was present but replay policy reported first use",
                        ));
                    }
                }
            }
            commit_pointer(
                &format!("exchange-receive/{}", envelope.transfer_id),
                &key,
                None,
                envelope_ref,
                &envelope.idempotency_key,
            )?;
            Ok(artifact)
        }

        fn revoke_authority(revocation_request: BlobRef) -> Result<BlobRef, Failure> {
            let bytes = wasm_biotic::factory::blob_store::get(&revocation_request)?;
            let request = decode_revocation_policy(&bytes).map_err(policy_failure)?;
            let canonical = canonical_bytes(&request).map_err(policy_failure)?;
            let record = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &canonical)?;
            let key = format!("revocation/{}", request.transfer_id);
            if let Some(existing) =
                wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
            {
                if existing.value.content_digest.hex == record.content_digest.hex {
                    return Ok(record);
                }
                return Err(failure(
                    "revocation-conflict",
                    "transfer already has different revocation bytes",
                ));
            }
            commit_pointer(
                &format!("exchange-revoke/{}", request.transfer_id),
                &key,
                None,
                record.clone(),
                &request.idempotency_key,
            )?;
            Ok(record)
        }

        fn inspect_transfer(transfer_id: String) -> Result<BlobRef, Failure> {
            if transfer_id.trim().is_empty() {
                return Err(failure(
                    "invalid-transfer-id",
                    "transfer id must not be blank",
                ));
            }
            for prefix in ["revocation", "received", "transfer"] {
                if let Some(value) = wasm_biotic::factory::transaction_store::read(
                    "exchange-v1",
                    &format!("{prefix}/{transfer_id}"),
                )? {
                    return Ok(value.value);
                }
            }
            Err(failure(
                "unknown-transfer",
                "no exchange record exists for transfer id",
            ))
        }
    }

    fn deliver_transport_outbox(
        request: &TransferRequest,
        envelope_ref: &BlobRef,
    ) -> Result<(), Failure> {
        let expected = prepare_transport_outbox(request, blob_pointer(envelope_ref))
            .map_err(policy_failure)?
            .ok_or_else(|| {
                failure(
                    "missing-transport-destination",
                    "transport outbox requires an explicit destination",
                )
            })?;
        let key = format!("outbox/{}", request.transfer_id);
        let existing = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?;
        let (mut outbox, mut version) = if let Some(existing) = existing {
            let bytes = wasm_biotic::factory::blob_store::get(&existing.value)?;
            let stored: TransportOutbox = serde_json::from_slice(&bytes).map_err(|_| {
                failure(
                    "invalid-transport-outbox",
                    "durable transport outbox is not a closed v1 record",
                )
            })?;
            validate_transport_outbox_replay(&stored, &expected).map_err(policy_failure)?;
            (stored, existing.version)
        } else {
            let (_, version) = persist_transport_outbox(&key, None, &expected)?;
            (expected, version)
        };

        match outbox.disposition {
            TransportDisposition::Delivered => return Ok(()),
            TransportDisposition::RejectedResponse => {
                return Err(failure(
                    "exchange-send-rejected",
                    format!(
                        "destination returned HTTP {}",
                        outbox.response_status.unwrap_or(0)
                    ),
                ));
            }
            TransportDisposition::DefiniteFailure => {
                return Err(failure(
                    outbox
                        .failure_code
                        .clone()
                        .unwrap_or_else(|| "transport-failed".to_string()),
                    "bounded transport attempt failed before a response was available",
                ));
            }
            TransportDisposition::OutcomeUnknown => {
                return Err(failure(
                    "transport-outcome-unknown",
                    "the durable transport journal cannot prove the remote outcome",
                ));
            }
            TransportDisposition::Prepared | TransportDisposition::Pending => {}
        }

        let http = HttpRequest {
            request_id: outbox.http_request_id.clone(),
            method: Method::Post,
            url: outbox.destination_url.clone(),
            headers: transport_request_headers(request)
                .into_iter()
                .map(|(name, value)| Header { name, value })
                .collect(),
            body: Some(envelope_ref.clone()),
            timeout_ms: TRANSPORT_TIMEOUT_MS,
            idempotency_key: digest(&request.idempotency_key),
            credential_handle: outbox.credential_handle.clone(),
        };
        let operation_id = if let Some(operation_id) = outbox.http_operation_id.clone() {
            operation_id
        } else {
            let operation_id = wasm_biotic::factory::http_transport::start(&http)?;
            outbox.http_operation_id = Some(operation_id.clone());
            outbox.disposition = TransportDisposition::Pending;
            (_, version) = persist_transport_outbox(&key, Some(version), &outbox)?;
            operation_id
        };

        for _ in 0..MAX_TRANSPORT_POLLS_PER_CALL {
            let response = match wasm_biotic::factory::http_transport::poll(&operation_id) {
                Ok(Some(response)) => response,
                Ok(None) => continue,
                Err(error) => {
                    outbox.failure_code = Some(error.code.clone());
                    outbox.disposition = if error.code == "transport-outcome-unknown" {
                        TransportDisposition::OutcomeUnknown
                    } else {
                        TransportDisposition::DefiniteFailure
                    };
                    let _ = persist_transport_outbox(&key, Some(version), &outbox)?;
                    return Err(error);
                }
            };
            outbox.response_status = Some(response.status);
            outbox.response_body = response.body.as_ref().map(blob_pointer);
            outbox.response_receipt_digest = Some(effect_receipt_digest(&response.receipt));
            outbox.disposition = classify_transport_status(response.status);
            let _ = persist_transport_outbox(&key, Some(version), &outbox)?;
            return if outbox.disposition == TransportDisposition::Delivered {
                Ok(())
            } else {
                Err(failure(
                    "exchange-send-rejected",
                    format!("destination returned HTTP {}", response.status),
                ))
            };
        }

        let (evidence, _) = persist_transport_outbox(&key, Some(version), &outbox)?;
        Err(Failure {
            code: "exchange-send-pending".to_string(),
            message: "component polling budget ended before transport completion".to_string(),
            retryable: true,
            evidence: Some(evidence),
        })
    }

    fn resume_transport_outbox(request: &TransferRequest) -> Result<Option<BlobRef>, Failure> {
        let key = format!("outbox/{}", request.transfer_id);
        let Some(existing) = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
        else {
            return Ok(None);
        };
        ensure_transfer_request_identity(request, false)?;
        let bytes = wasm_biotic::factory::blob_store::get(&existing.value)?;
        let stored: TransportOutbox = serde_json::from_slice(&bytes).map_err(|_| {
            failure(
                "invalid-transport-outbox",
                "durable transport outbox is not a closed v1 record",
            )
        })?;
        let expected = prepare_transport_outbox(request, stored.envelope.clone())
            .map_err(policy_failure)?
            .ok_or_else(|| {
                failure(
                    "missing-transport-destination",
                    "transport outbox requires an explicit destination",
                )
            })?;
        validate_transport_outbox_replay(&stored, &expected).map_err(policy_failure)?;
        let envelope_ref = blob_ref(&stored.envelope);
        let _ = wasm_biotic::factory::blob_store::get(&envelope_ref)?;
        deliver_transport_outbox(request, &envelope_ref)?;
        Ok(Some(envelope_ref))
    }

    fn ensure_transfer_request_identity(
        request: &TransferRequest,
        allow_create: bool,
    ) -> Result<(), Failure> {
        let bytes = canonical_bytes(request).map_err(policy_failure)?;
        let reference = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &bytes)?;
        let key = format!("request/{}", request.transfer_id);
        if let Some(existing) = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
        {
            return validate_transfer_request_identity(&existing.value, &reference);
        }
        if !allow_create {
            return Err(failure(
                "unverifiable-transfer-replay",
                "a completed transfer has no durable canonical request identity",
            ));
        }
        let marker_idempotency = sha256_hex(
            format!(
                "wasm-biotic.exchange-request-marker.v1|{}|{}",
                request.transfer_id, request.idempotency_key
            )
            .as_bytes(),
        );
        match commit_pointer(
            &format!("exchange-request/{}", request.transfer_id),
            &key,
            None,
            reference.clone(),
            &marker_idempotency,
        ) {
            Ok(()) => Ok(()),
            Err(commit_error) => {
                let Some(existing) =
                    wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
                else {
                    return Err(commit_error);
                };
                validate_transfer_request_identity(&existing.value, &reference)
            }
        }
    }

    fn validate_transfer_request_identity(
        stored: &BlobRef,
        presented: &BlobRef,
    ) -> Result<(), Failure> {
        if stored.content_digest.algorithm == presented.content_digest.algorithm
            && stored.content_digest.hex == presented.content_digest.hex
            && stored.size_bytes == presented.size_bytes
            && stored.media_type == presented.media_type
        {
            Ok(())
        } else {
            Err(failure(
                "transfer-request-conflict",
                "transfer id was reused with different canonical request bytes",
            ))
        }
    }

    fn persist_provider_outbox(
        key: &str,
        expected_version: Option<u64>,
        outbox: &ProviderTransportOutboxV1,
    ) -> Result<(BlobRef, u64), Failure> {
        let bytes = canonical_bytes(outbox).map_err(policy_failure)?;
        let reference = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &bytes)?;
        let material = (
            "wasm-biotic.provider-outbox-commit.v1",
            key,
            expected_version,
            reference.content_digest.hex.as_str(),
        );
        let idempotency = sha256_hex(&canonical_bytes(&material).map_err(policy_failure)?);
        let receipt = wasm_biotic::factory::transaction_store::commit(&CommitRequest {
            transaction_id: format!("provider-outbox/{}/{}", outbox.proposal_id, idempotency),
            assertions: alloc::vec![Assertion {
                namespace: "exchange-v1".to_string(),
                key: key.to_string(),
                expected_version,
            }],
            mutations: alloc::vec![Mutation::Put((
                "exchange-v1".to_string(),
                key.to_string(),
                reference.clone(),
            ))],
            idempotency_key: digest(&idempotency),
        })?;
        if receipt.transaction_id.is_empty() {
            return Err(failure(
                "invalid-outbox-commit-receipt",
                "transaction store returned an empty receipt identity",
            ));
        }
        Ok((reference, receipt.commit_version))
    }

    fn ensure_provider_request_identity(
        request: &ProviderExchangeRequestV1,
        allow_create: bool,
    ) -> Result<(), Failure> {
        let bytes = canonical_bytes(request).map_err(policy_failure)?;
        let reference = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &bytes)?;
        let key = format!("request/{}", request.proposal_id);
        if let Some(existing) = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
        {
            return validate_transfer_request_identity(&existing.value, &reference);
        }
        if !allow_create {
            return Err(failure(
                "unverifiable-transfer-replay",
                "a completed provider proposal has no durable canonical request identity",
            ));
        }
        let marker_idempotency = sha256_hex(
            format!(
                "wasm-biotic.provider-request-marker.v1|{}|{}",
                request.proposal_id, request.idempotency_key
            )
            .as_bytes(),
        );
        match commit_pointer(
            &format!("provider-request/{}", request.proposal_id),
            &key,
            None,
            reference.clone(),
            &marker_idempotency,
        ) {
            Ok(()) => Ok(()),
            Err(commit_error) => {
                let Some(existing) =
                    wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
                else {
                    return Err(commit_error);
                };
                validate_transfer_request_identity(&existing.value, &reference)
            }
        }
    }

    fn deliver_provider_outbox(
        request: &ProviderExchangeRequestV1,
        prompt_ref: &BlobRef,
    ) -> Result<(BlobPointer, String), Failure> {
        let expected = prepare_provider_transport_outbox(request, blob_pointer(prompt_ref))
            .map_err(policy_failure)?;
        let key = format!("outbox/{}", request.proposal_id);
        let existing = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?;
        let (mut outbox, mut version) = if let Some(existing) = existing {
            let bytes = wasm_biotic::factory::blob_store::get(&existing.value)?;
            let stored: ProviderTransportOutboxV1 =
                serde_json::from_slice(&bytes).map_err(|_| {
                    failure(
                        "invalid-provider-outbox",
                        "durable provider outbox is not a closed v1 record",
                    )
                })?;
            validate_provider_outbox_replay(&stored, &expected).map_err(policy_failure)?;
            (stored, existing.version)
        } else {
            let (_, version) = persist_provider_outbox(&key, None, &expected)?;
            (expected, version)
        };

        match outbox.disposition {
            TransportDisposition::Delivered => {
                let body = outbox.response_body.ok_or_else(|| {
                    failure(
                        "missing-provider-response-body",
                        "delivered provider outbox lacks a response body pointer",
                    )
                })?;
                let rcpt = outbox.response_receipt_digest.ok_or_else(|| {
                    failure(
                        "missing-provider-response-receipt",
                        "delivered provider outbox lacks an effect receipt digest",
                    )
                })?;
                return Ok((body, rcpt));
            }
            TransportDisposition::RejectedResponse => {
                return Err(failure(
                    "provider-http-rejected",
                    format!(
                        "OpenRouter endpoint returned HTTP {}",
                        outbox.response_status.unwrap_or(0)
                    ),
                ));
            }
            TransportDisposition::DefiniteFailure => {
                return Err(failure(
                    outbox
                        .failure_code
                        .clone()
                        .unwrap_or_else(|| "transport-failed".to_string()),
                    "bounded provider HTTP attempt failed before a response was available",
                ));
            }
            TransportDisposition::OutcomeUnknown => {
                return Err(failure(
                    "transport-outcome-unknown",
                    "the durable provider transport journal cannot prove the remote outcome",
                ));
            }
            TransportDisposition::Prepared | TransportDisposition::Pending => {}
        }

        let http = HttpRequest {
            request_id: outbox.http_request_id.clone(),
            method: Method::Post,
            url: outbox.destination_url.clone(),
            headers: provider_transport_headers()
                .into_iter()
                .map(|(name, value)| Header { name, value })
                .collect(),
            body: Some(prompt_ref.clone()),
            timeout_ms: PROVIDER_TRANSPORT_TIMEOUT_MS,
            idempotency_key: digest(&request.idempotency_key),
            credential_handle: Some(outbox.credential_handle.clone()),
        };
        let operation_id = if let Some(operation_id) = outbox.http_operation_id.clone() {
            operation_id
        } else {
            let operation_id = wasm_biotic::factory::http_transport::start(&http)?;
            outbox.http_operation_id = Some(operation_id.clone());
            outbox.disposition = TransportDisposition::Pending;
            (_, version) = persist_provider_outbox(&key, Some(version), &outbox)?;
            operation_id
        };

        for _ in 0..MAX_TRANSPORT_POLLS_PER_CALL {
            let response = match wasm_biotic::factory::http_transport::poll(&operation_id) {
                Ok(Some(response)) => response,
                Ok(None) => continue,
                Err(error) => {
                    outbox.failure_code = Some(error.code.clone());
                    outbox.disposition = if error.code == "transport-outcome-unknown" {
                        TransportDisposition::OutcomeUnknown
                    } else {
                        TransportDisposition::DefiniteFailure
                    };
                    let _ = persist_provider_outbox(&key, Some(version), &outbox)?;
                    return Err(error);
                }
            };
            let receipt_digest = effect_receipt_digest(&response.receipt);
            outbox.response_status = Some(response.status);
            outbox.response_body = response.body.as_ref().map(blob_pointer);
            outbox.response_receipt_digest = Some(receipt_digest.clone());
            outbox.disposition = classify_transport_status(response.status);
            let _ = persist_provider_outbox(&key, Some(version), &outbox)?;
            if outbox.disposition != TransportDisposition::Delivered {
                return Err(failure(
                    "provider-http-rejected",
                    format!("OpenRouter endpoint returned HTTP {}", response.status),
                ));
            }
            let body_ptr = outbox.response_body.ok_or_else(|| {
                failure(
                    "missing-provider-response-body",
                    "OpenRouter HTTP 2xx response omitted a JSON body",
                )
            })?;
            return Ok((body_ptr, receipt_digest));
        }

        let (evidence, _) = persist_provider_outbox(&key, Some(version), &outbox)?;
        Err(Failure {
            code: "exchange-send-pending".to_string(),
            message: "component polling budget ended before provider transport completion"
                .to_string(),
            retryable: true,
            evidence: Some(evidence),
        })
    }

    fn create_provider_proposal_envelope(bytes: &[u8]) -> Result<BlobRef, Failure> {
        let now = wasm_biotic::factory::clock::now_ms();
        let request = decode_provider_exchange_policy(bytes, now).map_err(policy_failure)?;
        let transfer_key = format!("transfer/{}", request.proposal_id);
        if let Some(existing) =
            wasm_biotic::factory::transaction_store::read("exchange-v1", &transfer_key)?
        {
            ensure_provider_request_identity(&request, false)?;
            return Ok(existing.value);
        }

        let outbox_key = format!("outbox/{}", request.proposal_id);
        let has_existing_outbox =
            wasm_biotic::factory::transaction_store::read("exchange-v1", &outbox_key)?.is_some();
        ensure_provider_request_identity(&request, !has_existing_outbox)?;

        let prompt_bytes = build_openrouter_request_body(&request).map_err(policy_failure)?;
        let prompt_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &prompt_bytes)?;
        let (response_ptr, effect_receipt_digest_hex) =
            deliver_provider_outbox(&request, &prompt_ref)?;
        let response_ref = blob_ref(&response_ptr);
        let response_bytes = wasm_biotic::factory::blob_store::get(&response_ref)?;
        let turn = parse_openrouter_completion_policy(&response_bytes, &request)
            .map_err(policy_failure)?;

        let completed_now = wasm_biotic::factory::clock::now_ms();
        let unsigned = UnsignedProviderProposalEnvelopeV1 {
            schema: PROVIDER_PROPOSAL_ENVELOPE_SCHEMA.to_string(),
            proposal_id: request.proposal_id.clone(),
            provider: request.provider.clone(),
            model: request.model.clone(),
            destination_url: request.destination_url.clone(),
            request_digest_hex: request.request_digest_hex.clone(),
            tree_digest_hex: request.tree_digest_hex.clone(),
            artifact_digest_hex: request.artifact_digest_hex.clone(),
            prompt_body_digest_hex: prompt_ref.content_digest.hex.clone(),
            response_body_digest_hex: response_ptr.digest,
            effect_receipt_digest_hex,
            recommendation: turn.recommendation,
            external_transport_used: true,
            created_at_ms: completed_now,
            expires_at_ms: request.expires_at_ms,
            idempotency_key: request.idempotency_key.clone(),
        };
        let signed_digest_hex = sha256_hex(&canonical_bytes(&unsigned).map_err(policy_failure)?);
        let signature = wasm_biotic::factory::key_service::sign_digest(
            &request.signing_key_handle,
            &digest(&signed_digest_hex),
        )?;
        if signature.algorithm != WitSignatureAlgorithm::Ed25519 {
            return Err(failure(
                "unsupported-signature-algorithm",
                "provider exchange v1 requires deterministic Ed25519",
            ));
        }
        let envelope = ProviderProposalEnvelopeV1 {
            schema: unsigned.schema,
            proposal_id: unsigned.proposal_id,
            provider: unsigned.provider,
            model: unsigned.model,
            destination_url: unsigned.destination_url,
            request_digest_hex: unsigned.request_digest_hex,
            tree_digest_hex: unsigned.tree_digest_hex,
            artifact_digest_hex: unsigned.artifact_digest_hex,
            prompt_body_digest_hex: unsigned.prompt_body_digest_hex,
            response_body_digest_hex: unsigned.response_body_digest_hex,
            effect_receipt_digest_hex: unsigned.effect_receipt_digest_hex,
            recommendation: unsigned.recommendation,
            external_transport_used: unsigned.external_transport_used,
            created_at_ms: unsigned.created_at_ms,
            expires_at_ms: unsigned.expires_at_ms,
            idempotency_key: unsigned.idempotency_key,
            signed_digest: signed_digest_hex,
            key_id: signature.key_id,
            signature_algorithm: SignatureAlgorithm::Ed25519,
            signature_hex: encode_hex(&signature.bytes),
        };
        let envelope_bytes = canonical_bytes(&envelope).map_err(policy_failure)?;
        let envelope_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &envelope_bytes)?;
        commit_pointer(
            &format!("provider-create/{}", request.proposal_id),
            &transfer_key,
            None,
            envelope_ref.clone(),
            &request.idempotency_key,
        )?;
        Ok(envelope_ref)
    }

    fn ensure_provider_synthesis_v2_identity(
        request: &ProviderSynthesisRequestV2,
        allow_create: bool,
    ) -> Result<(), Failure> {
        let bytes = canonical_bytes(request).map_err(policy_failure)?;
        let reference = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &bytes)?;
        let key = format!("request/{}", request.proposal_id);
        if let Some(existing) = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
        {
            return validate_transfer_request_identity(&existing.value, &reference);
        }
        if !allow_create {
            return Err(failure(
                "unverifiable-transfer-replay",
                "a completed provider synthesis turn has no durable canonical request identity",
            ));
        }
        let marker_idempotency = sha256_hex(
            format!(
                "wasm-biotic.provider-synthesis-v2-marker|{}|{}",
                request.proposal_id, request.idempotency_key
            )
            .as_bytes(),
        );
        match commit_pointer(
            &format!("provider-synthesis-request/{}", request.proposal_id),
            &key,
            None,
            reference.clone(),
            &marker_idempotency,
        ) {
            Ok(()) => Ok(()),
            Err(commit_error) => {
                let Some(existing) =
                    wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?
                else {
                    return Err(commit_error);
                };
                validate_transfer_request_identity(&existing.value, &reference)
            }
        }
    }

    fn deliver_provider_synthesis_v2_outbox(
        request: &ProviderSynthesisRequestV2,
        prompt_ref: &BlobRef,
    ) -> Result<(BlobPointer, String), Failure> {
        let expected = prepare_provider_synthesis_v2_outbox(request, blob_pointer(prompt_ref))
            .map_err(policy_failure)?;
        let key = format!("outbox/{}", request.proposal_id);
        let existing = wasm_biotic::factory::transaction_store::read("exchange-v1", &key)?;
        let (mut outbox, mut version) = if let Some(existing) = existing {
            let bytes = wasm_biotic::factory::blob_store::get(&existing.value)?;
            let stored: ProviderTransportOutboxV1 =
                serde_json::from_slice(&bytes).map_err(|_| {
                    failure(
                        "invalid-provider-outbox",
                        "durable provider synthesis outbox is not a closed record",
                    )
                })?;
            validate_provider_outbox_replay(&stored, &expected).map_err(policy_failure)?;
            (stored, existing.version)
        } else {
            let (_, version) = persist_provider_outbox(&key, None, &expected)?;
            (expected, version)
        };

        match outbox.disposition {
            TransportDisposition::Delivered => {
                let body = outbox.response_body.ok_or_else(|| {
                    failure(
                        "missing-provider-response-body",
                        "delivered provider outbox lacks a response body pointer",
                    )
                })?;
                let rcpt = outbox.response_receipt_digest.ok_or_else(|| {
                    failure(
                        "missing-provider-response-receipt",
                        "delivered provider outbox lacks an effect receipt digest",
                    )
                })?;
                return Ok((body, rcpt));
            }
            TransportDisposition::RejectedResponse => {
                return Err(failure(
                    "provider-http-rejected",
                    format!(
                        "OpenRouter endpoint returned HTTP {}",
                        outbox.response_status.unwrap_or(0)
                    ),
                ));
            }
            TransportDisposition::DefiniteFailure => {
                return Err(failure(
                    outbox
                        .failure_code
                        .clone()
                        .unwrap_or_else(|| "transport-failed".to_string()),
                    "bounded provider HTTP attempt failed before a response was available",
                ));
            }
            TransportDisposition::OutcomeUnknown => {
                return Err(failure(
                    "transport-outcome-unknown",
                    "the durable provider transport journal cannot prove the remote outcome",
                ));
            }
            TransportDisposition::Prepared | TransportDisposition::Pending => {}
        }

        let http = HttpRequest {
            request_id: outbox.http_request_id.clone(),
            method: Method::Post,
            url: outbox.destination_url.clone(),
            headers: provider_transport_headers()
                .into_iter()
                .map(|(name, value)| Header { name, value })
                .collect(),
            body: Some(prompt_ref.clone()),
            timeout_ms: PROVIDER_TRANSPORT_TIMEOUT_MS,
            idempotency_key: digest(&request.idempotency_key),
            credential_handle: Some(outbox.credential_handle.clone()),
        };
        let operation_id = if let Some(operation_id) = outbox.http_operation_id.clone() {
            operation_id
        } else {
            let operation_id = wasm_biotic::factory::http_transport::start(&http)?;
            outbox.http_operation_id = Some(operation_id.clone());
            outbox.disposition = TransportDisposition::Pending;
            (_, version) = persist_provider_outbox(&key, Some(version), &outbox)?;
            operation_id
        };

        for _ in 0..MAX_TRANSPORT_POLLS_PER_CALL {
            let response = match wasm_biotic::factory::http_transport::poll(&operation_id) {
                Ok(Some(response)) => response,
                Ok(None) => continue,
                Err(error) => {
                    outbox.failure_code = Some(error.code.clone());
                    outbox.disposition = if error.code == "transport-outcome-unknown" {
                        TransportDisposition::OutcomeUnknown
                    } else {
                        TransportDisposition::DefiniteFailure
                    };
                    let _ = persist_provider_outbox(&key, Some(version), &outbox)?;
                    return Err(error);
                }
            };
            let receipt_digest = effect_receipt_digest(&response.receipt);
            outbox.response_status = Some(response.status);
            outbox.response_body = response.body.as_ref().map(blob_pointer);
            outbox.response_receipt_digest = Some(receipt_digest.clone());
            outbox.disposition = classify_transport_status(response.status);
            let _ = persist_provider_outbox(&key, Some(version), &outbox)?;
            if outbox.disposition != TransportDisposition::Delivered {
                return Err(failure(
                    "provider-http-rejected",
                    format!("OpenRouter endpoint returned HTTP {}", response.status),
                ));
            }
            let body_ptr = outbox.response_body.ok_or_else(|| {
                failure(
                    "missing-provider-response-body",
                    "OpenRouter HTTP 2xx response omitted a JSON body",
                )
            })?;
            return Ok((body_ptr, receipt_digest));
        }

        let (evidence, _) = persist_provider_outbox(&key, Some(version), &outbox)?;
        Err(Failure {
            code: "exchange-send-pending".to_string(),
            message: "component polling budget ended before provider transport completion"
                .to_string(),
            retryable: true,
            evidence: Some(evidence),
        })
    }

    fn create_provider_synthesis_v2_envelope(bytes: &[u8]) -> Result<BlobRef, Failure> {
        let now = wasm_biotic::factory::clock::now_ms();
        let request = decode_provider_synthesis_v2_policy(bytes, now).map_err(policy_failure)?;
        let transfer_key = format!("transfer/{}", request.proposal_id);
        if let Some(existing) =
            wasm_biotic::factory::transaction_store::read("exchange-v1", &transfer_key)?
        {
            ensure_provider_synthesis_v2_identity(&request, false)?;
            return Ok(existing.value);
        }

        let outbox_key = format!("outbox/{}", request.proposal_id);
        let has_existing_outbox =
            wasm_biotic::factory::transaction_store::read("exchange-v1", &outbox_key)?.is_some();
        ensure_provider_synthesis_v2_identity(&request, !has_existing_outbox)?;

        let prompt_bytes =
            build_openrouter_synthesis_v2_request_body(&request).map_err(policy_failure)?;
        let prompt_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &prompt_bytes)?;
        let (response_ptr, effect_receipt_digest_hex) =
            deliver_provider_synthesis_v2_outbox(&request, &prompt_ref)?;
        let response_ref = blob_ref(&response_ptr);
        let response_bytes = wasm_biotic::factory::blob_store::get(&response_ref)?;
        let (turn, genome_bytes) =
            parse_openrouter_synthesis_v2_completion_policy(&response_bytes, &request)
                .map_err(policy_failure)?;
        let genome_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &genome_bytes)?;

        let completed_now = wasm_biotic::factory::clock::now_ms();
        let unsigned = UnsignedProviderSynthesisEnvelopeV2 {
            schema: PROVIDER_SYNTHESIS_ENVELOPE_V2_SCHEMA.to_string(),
            proposal_id: request.proposal_id.clone(),
            provider: request.provider.clone(),
            model: request.model.clone(),
            destination_url: request.destination_url.clone(),
            epoch: request.epoch,
            cegis_turn: request.cegis_turn,
            species_id: request.species_id.clone(),
            target_world: request.target_world.clone(),
            holdout_suite_digest_hex: request.holdout_suite_digest_hex.clone(),
            prompt_body_digest_hex: prompt_ref.content_digest.hex.clone(),
            response_body_digest_hex: response_ptr.digest,
            effect_receipt_digest_hex,
            proposed_genome_blob: blob_pointer(&genome_ref),
            rationale: turn.rationale,
            external_transport_used: true,
            created_at_ms: completed_now,
            expires_at_ms: request.expires_at_ms,
            idempotency_key: request.idempotency_key.clone(),
        };
        let signed_digest_hex = sha256_hex(&canonical_bytes(&unsigned).map_err(policy_failure)?);
        let signature = wasm_biotic::factory::key_service::sign_digest(
            &request.signing_key_handle,
            &digest(&signed_digest_hex),
        )?;
        if signature.algorithm != WitSignatureAlgorithm::Ed25519 {
            return Err(failure(
                "unsupported-signature-algorithm",
                "provider synthesis v2 requires deterministic Ed25519",
            ));
        }
        let envelope = ProviderSynthesisEnvelopeV2 {
            schema: unsigned.schema,
            proposal_id: unsigned.proposal_id,
            provider: unsigned.provider,
            model: unsigned.model,
            destination_url: unsigned.destination_url,
            epoch: unsigned.epoch,
            cegis_turn: unsigned.cegis_turn,
            species_id: unsigned.species_id,
            target_world: unsigned.target_world,
            holdout_suite_digest_hex: unsigned.holdout_suite_digest_hex,
            prompt_body_digest_hex: unsigned.prompt_body_digest_hex,
            response_body_digest_hex: unsigned.response_body_digest_hex,
            effect_receipt_digest_hex: unsigned.effect_receipt_digest_hex,
            proposed_genome_blob: unsigned.proposed_genome_blob,
            rationale: unsigned.rationale,
            external_transport_used: unsigned.external_transport_used,
            created_at_ms: unsigned.created_at_ms,
            expires_at_ms: unsigned.expires_at_ms,
            idempotency_key: unsigned.idempotency_key,
            signed_digest: signed_digest_hex,
            key_id: signature.key_id,
            signature_algorithm: SignatureAlgorithm::Ed25519,
            signature_hex: encode_hex(&signature.bytes),
        };
        let envelope_bytes = canonical_bytes(&envelope).map_err(policy_failure)?;
        let envelope_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &envelope_bytes)?;
        commit_pointer(
            &format!("provider-synthesis-create/{}", request.proposal_id),
            &transfer_key,
            None,
            envelope_ref.clone(),
            &request.idempotency_key,
        )?;
        Ok(envelope_ref)
    }

    fn create_delegated_release_certification_v2(bytes: &[u8]) -> Result<BlobRef, Failure> {
        let req: DelegatedReleaseCertificationRequestV2 =
            serde_json::from_slice(bytes).map_err(|e| {
                failure(
                    "invalid-delegated-certification-request",
                    format!("cannot decode DelegatedReleaseCertificationRequestV2: {e}"),
                )
            })?;
        let req_canonical = canonical_sorted_json_bytes(&req).map_err(policy_failure)?;
        let req_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &req_canonical)?;
        let req_key = format!("delegated-cert-req/{}", req.certification_request_id);

        let warrant_bytes = wasm_biotic::factory::blob_store::get(&blob_ref(&req.warrant_blob))?;
        let manifest_bytes =
            wasm_biotic::factory::blob_store::get(&blob_ref(&req.candidate_manifest_blob))?;
        let profile_bytes =
            wasm_biotic::factory::blob_store::get(&blob_ref(&req.candidate_profile_blob))?;
        let statement_bytes =
            wasm_biotic::factory::blob_store::get(&blob_ref(&req.statement_blob))?;

        let (warrant, statement, signing_digest_hex) = validate_and_prepare_delegated_release_v2(
            &req,
            &warrant_bytes,
            &manifest_bytes,
            &profile_bytes,
            &statement_bytes,
        )
        .map_err(policy_failure)?;

        let gen_key = format!(
            "warrant-gen/{}/{}",
            warrant.warrant_id, req.delegation_generation
        );
        if let Some(existing_gen) =
            wasm_biotic::factory::transaction_store::read("exchange-v1", &gen_key)?
        {
            let Some(existing_req) =
                wasm_biotic::factory::transaction_store::read("exchange-v1", &req_key)?
            else {
                return Err(failure(
                    "warrant-generation-already-consumed",
                    "warrant generation slot is already consumed by another certification request",
                ));
            };
            validate_transfer_request_identity(&existing_req.value, &req_ref)?;
            return Ok(existing_gen.value);
        }

        if req.delegation_generation > 1 {
            let prev_gen_key = format!(
                "warrant-gen/{}/{}",
                warrant.warrant_id,
                req.delegation_generation - 1
            );
            if wasm_biotic::factory::transaction_store::read("exchange-v1", &prev_gen_key)?
                .is_none()
            {
                return Err(failure(
                    "non-monotonic-warrant-generation",
                    "prior warrant generation slot has not been committed in exchange-v1",
                ));
            }
        }

        let signature = wasm_biotic::factory::key_service::sign_digest(
            &req.delegated_key_handle,
            &digest(&signing_digest_hex),
        )?;
        if signature.algorithm != WitSignatureAlgorithm::Ed25519
            || signature.key_id != warrant.delegated_key_id
        {
            return Err(failure(
                "delegated-key-mismatch",
                "key-service handle did not produce an Ed25519 signature for warrant.delegated_key_id",
            ));
        }

        let cert_v2_json = serde_json::json!({
            "delegated_signature": {
                "algorithm": "ed25519",
                "signature_hex": encode_hex(&signature.bytes),
            },
            "delegation_generation": req.delegation_generation,
            "schema": RELEASE_CERTIFICATION_V2_SCHEMA,
            "statement": statement,
            "warrant": warrant,
        });
        let cert_v2_bytes = canonical_sorted_json_bytes(&cert_v2_json).map_err(policy_failure)?;
        let cert_v2_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &cert_v2_bytes)?;

        let req_marker_idem = sha256_hex(
            format!(
                "wasm-biotic.delegated-cert-req.v2|{}|{}",
                req.certification_request_id, req.idempotency_key
            )
            .as_bytes(),
        );
        commit_pointer(
            &format!("delegated-cert-req/{}", req.certification_request_id),
            &req_key,
            None,
            req_ref,
            &req_marker_idem,
        )?;
        commit_pointer(
            &format!(
                "delegated-cert-gen/{}/{}",
                warrant.warrant_id, req.delegation_generation
            ),
            &gen_key,
            None,
            cert_v2_ref.clone(),
            &req.idempotency_key,
        )?;
        Ok(cert_v2_ref)
    }

    fn create_delegated_release_certification_v3(bytes: &[u8]) -> Result<BlobRef, Failure> {
        let req: DelegatedReleaseCertificationRequestV3 =
            serde_json::from_slice(bytes).map_err(|e| {
                failure(
                    "invalid-delegated-certification-request",
                    format!("cannot decode DelegatedReleaseCertificationRequestV3: {e}"),
                )
            })?;
        let certified_at_ms = req
            .certified_at_ms
            .unwrap_or_else(wasm_biotic::factory::clock::now_ms);
        let req_canonical = canonical_sorted_json_bytes(&req).map_err(policy_failure)?;
        let req_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &req_canonical)?;
        let req_key = format!("delegated-cert-req-v3/{}", req.certification_request_id);

        let warrant_bytes = wasm_biotic::factory::blob_store::get(&blob_ref(&req.warrant_blob))?;
        let manifest_bytes =
            wasm_biotic::factory::blob_store::get(&blob_ref(&req.candidate_manifest_blob))?;
        let profile_bytes =
            wasm_biotic::factory::blob_store::get(&blob_ref(&req.candidate_profile_blob))?;
        let statement_bytes =
            wasm_biotic::factory::blob_store::get(&blob_ref(&req.statement_blob))?;

        let (warrant, statement, signing_digest_hex) = validate_and_prepare_delegated_release_v3(
            &req,
            certified_at_ms,
            &warrant_bytes,
            &manifest_bytes,
            &profile_bytes,
            &statement_bytes,
        )
        .map_err(policy_failure)?;

        let gen_key = format!(
            "warrant-gen-v2/{}/{}",
            warrant.warrant_id, req.delegation_generation
        );
        if let Some(existing_gen) =
            wasm_biotic::factory::transaction_store::read("exchange-v1", &gen_key)?
        {
            let Some(existing_req) =
                wasm_biotic::factory::transaction_store::read("exchange-v1", &req_key)?
            else {
                return Err(failure(
                    "warrant-generation-already-consumed",
                    "warrant v2 generation slot is already consumed by another certification request",
                ));
            };
            validate_transfer_request_identity(&existing_req.value, &req_ref)?;
            return Ok(existing_gen.value);
        }

        if req.delegation_generation > 1 {
            let prev_gen_key = format!(
                "warrant-gen-v2/{}/{}",
                warrant.warrant_id,
                req.delegation_generation - 1
            );
            if wasm_biotic::factory::transaction_store::read("exchange-v1", &prev_gen_key)?
                .is_none()
            {
                return Err(failure(
                    "non-monotonic-warrant-generation",
                    "prior warrant v2 generation slot has not been committed in exchange-v1",
                ));
            }
        }

        let signature = wasm_biotic::factory::key_service::sign_digest(
            &req.delegated_key_handle,
            &digest(&signing_digest_hex),
        )?;
        if signature.algorithm != WitSignatureAlgorithm::Ed25519
            || signature.key_id != warrant.delegated_key_id
        {
            return Err(failure(
                "delegated-key-mismatch",
                "key-service handle did not produce an Ed25519 signature for warrant.delegated_key_id",
            ));
        }

        let cert_v3_json = serde_json::json!({
            "certified_at_ms": certified_at_ms,
            "delegated_signature": {
                "algorithm": "ed25519",
                "signature_hex": encode_hex(&signature.bytes),
            },
            "delegation_generation": req.delegation_generation,
            "schema": RELEASE_CERTIFICATION_V3_SCHEMA,
            "statement": statement,
            "warrant": warrant,
        });
        let cert_v3_bytes = canonical_sorted_json_bytes(&cert_v3_json).map_err(policy_failure)?;
        let cert_v3_ref = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &cert_v3_bytes)?;

        let req_marker_idem = sha256_hex(
            format!(
                "wasm-biotic.delegated-cert-req.v3|{}|{}",
                req.certification_request_id, req.idempotency_key
            )
            .as_bytes(),
        );
        commit_pointer(
            &format!("delegated-cert-req-v3/{}", req.certification_request_id),
            &req_key,
            None,
            req_ref,
            &req_marker_idem,
        )?;
        commit_pointer(
            &format!(
                "delegated-cert-gen-v2/{}/{}",
                warrant.warrant_id, req.delegation_generation
            ),
            &gen_key,
            None,
            cert_v3_ref.clone(),
            &req.idempotency_key,
        )?;
        Ok(cert_v3_ref)
    }

    fn persist_transport_outbox(
        key: &str,
        expected_version: Option<u64>,
        outbox: &TransportOutbox,
    ) -> Result<(BlobRef, u64), Failure> {
        let bytes = canonical_bytes(outbox).map_err(policy_failure)?;
        let reference = wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &bytes)?;
        let material = (
            "wasm-biotic.exchange-outbox-commit.v1",
            key,
            expected_version,
            reference.content_digest.hex.as_str(),
        );
        let idempotency = sha256_hex(&canonical_bytes(&material).map_err(policy_failure)?);
        let receipt = wasm_biotic::factory::transaction_store::commit(&CommitRequest {
            transaction_id: format!("exchange-outbox/{}/{}", outbox.transfer_id, idempotency),
            assertions: alloc::vec![Assertion {
                namespace: "exchange-v1".to_string(),
                key: key.to_string(),
                expected_version,
            }],
            mutations: alloc::vec![Mutation::Put((
                "exchange-v1".to_string(),
                key.to_string(),
                reference.clone(),
            ))],
            idempotency_key: digest(&idempotency),
        })?;
        if receipt.transaction_id.is_empty() {
            return Err(failure(
                "invalid-outbox-commit-receipt",
                "transaction store returned an empty receipt identity",
            ));
        }
        Ok((reference, receipt.commit_version))
    }

    fn blob_pointer(reference: &BlobRef) -> BlobPointer {
        BlobPointer {
            digest: reference.content_digest.hex.clone(),
            size_bytes: reference.size_bytes,
            media_type: reference.media_type.clone(),
        }
    }

    fn effect_receipt_digest(receipt: &wasm_biotic::factory::foundation::EffectReceipt) -> String {
        let material = format!(
            "wasm-biotic.effect-receipt-digest.v1|{}|{}|{}|{}|{}|{}|{}",
            receipt.receipt_id,
            receipt.request_digest.hex,
            receipt.executor_digest.hex,
            receipt.started_at_ms,
            receipt.finished_at_ms,
            receipt.outcome_digest.hex,
            receipt.audit_sequence,
        );
        sha256_hex(material.as_bytes())
    }

    fn commit_pointer(
        transaction_id: &str,
        key: &str,
        expected_version: Option<u64>,
        value: BlobRef,
        idempotency: &str,
    ) -> Result<(), Failure> {
        let request = CommitRequest {
            transaction_id: transaction_id.to_string(),
            assertions: alloc::vec![Assertion {
                namespace: "exchange-v1".to_string(),
                key: key.to_string(),
                expected_version
            }],
            mutations: alloc::vec![Mutation::Put((
                "exchange-v1".to_string(),
                key.to_string(),
                value
            ))],
            idempotency_key: digest(idempotency),
        };
        let _ = wasm_biotic::factory::transaction_store::commit(&request)?;
        Ok(())
    }

    fn blob_ref(pointer: &BlobPointer) -> BlobRef {
        BlobRef {
            content_digest: digest(&pointer.digest),
            size_bytes: pointer.size_bytes,
            media_type: pointer.media_type.clone(),
        }
    }
    fn digest(hex: &str) -> Digest {
        Digest {
            algorithm: HashAlgorithm::Sha256,
            hex: hex.to_string(),
        }
    }
    fn policy_failure(error: ExchangeError) -> Failure {
        failure(error.code, error.message)
    }
    fn failure(code: impl Into<String>, message: impl Into<String>) -> Failure {
        Failure {
            code: code.into(),
            message: message.into(),
            retryable: false,
            evidence: None,
        }
    }

    export!(ExchangeServiceComponent);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(c: char) -> String {
        core::iter::repeat_n(c, 64).collect()
    }
    fn request() -> TransferRequest {
        TransferRequest {
            schema: TRANSFER_SCHEMA.to_string(),
            transfer_id: "transfer-1".to_string(),
            sender: "factory-a".to_string(),
            receiver: "factory-b".to_string(),
            artifact: BlobPointer {
                digest: digest('a'),
                size_bytes: 4,
                media_type: "application/wasm".to_string(),
            },
            expires_at_ms: 2_000,
            signing_key_handle: "exchange-key".to_string(),
            destination_url: None,
            transport_credential_handle: None,
            idempotency_key: digest('b'),
        }
    }

    #[test]
    fn transfer_policy_accepts_local_content_addressed_request() {
        assert!(validate_transfer(&request(), 1_000).is_ok());
    }

    #[test]
    fn expired_bad_digest_and_unsafe_destination_fail_closed() {
        assert_eq!(
            validate_transfer(&request(), 2_000).unwrap_err().code,
            "transfer-expired"
        );
        let mut invalid = request();
        invalid.artifact.digest = "bad".to_string();
        assert_eq!(
            validate_transfer(&invalid, 1_000).unwrap_err().code,
            "invalid-digest"
        );
        let mut unsafe_url = request();
        unsafe_url.destination_url = Some("http://example.com/upload".to_string());
        assert_eq!(
            validate_transfer(&unsafe_url, 1_000).unwrap_err().code,
            "forbidden-destination"
        );
    }

    #[test]
    fn signed_material_is_canonical_and_tamper_evident() {
        let request = request();
        let first = canonical_bytes(&unsigned(&request, 1_000)).unwrap();
        let second = canonical_bytes(&unsigned(&request, 1_000)).unwrap();
        assert_eq!(first, second);
        let digest_before = sha256_hex(&first);
        let mut changed = request;
        changed.receiver = "factory-c".to_string();
        assert_ne!(
            digest_before,
            sha256_hex(&canonical_bytes(&unsigned(&changed, 1_000)).unwrap())
        );
    }

    #[test]
    fn transport_outbox_is_durable_intent_and_exact_replay_only() {
        let mut transfer = request();
        transfer.destination_url = Some("https://exchange.example/v1/envelopes".to_string());
        transfer.transport_credential_handle = Some("exchange-api".to_string());
        let envelope = BlobPointer {
            digest: digest('c'),
            size_bytes: 128,
            media_type: JSON_MEDIA_TYPE.to_string(),
        };

        let expected = prepare_transport_outbox(&transfer, envelope.clone())
            .unwrap()
            .unwrap();
        assert_eq!(expected.disposition, TransportDisposition::Prepared);
        assert_eq!(expected.envelope, envelope);
        assert_eq!(expected.credential_handle.as_deref(), Some("exchange-api"));
        assert!(expected.http_operation_id.is_none());
        validate_transport_outbox_replay(&expected, &expected).unwrap();

        let mut conflicting = expected.clone();
        conflicting.destination_url = "https://other.example/v1/envelopes".to_string();
        assert_eq!(
            validate_transport_outbox_replay(&expected, &conflicting)
                .unwrap_err()
                .code,
            "transport-outbox-conflict"
        );
    }

    #[test]
    fn transport_policy_and_http_status_meaning_remain_component_owned() {
        assert_eq!(
            classify_transport_status(204),
            TransportDisposition::Delivered
        );
        assert_eq!(
            classify_transport_status(302),
            TransportDisposition::RejectedResponse
        );
        assert_eq!(
            classify_transport_status(503),
            TransportDisposition::RejectedResponse
        );

        let mut transfer = request();
        transfer.transport_credential_handle = Some("exchange-api".to_string());
        assert_eq!(
            validate_transfer(&transfer, 1_000).unwrap_err().code,
            "credential-without-destination"
        );
        transfer.destination_url = Some("https://exchange.example/v1/envelopes".to_string());
        assert!(validate_transfer(&transfer, 1_000).is_ok());
        assert_eq!(
            transport_request_headers(&transfer),
            alloc::vec![
                (
                    "content-type".to_string(),
                    JSON_MEDIA_TYPE.as_bytes().to_vec()
                ),
                (
                    TRANSPORT_AUTHORIZATION_HEADER.to_string(),
                    TRANSPORT_AUTHORIZATION_PREFIX.to_vec()
                ),
            ]
        );
    }

    #[test]
    fn signature_hex_round_trips_and_rejects_uppercase() {
        let bytes = alloc::vec![0, 1, 127, 255];
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes);
        assert_eq!(decode_hex("AA").unwrap_err().code, "invalid-signature");
    }

    #[test]
    fn exact_replay_is_idempotent_and_conflicting_transfer_reuse_fails_closed() {
        let first = digest('a');
        let changed = digest('b');
        assert_eq!(
            classify_envelope_replay(None, &first).unwrap(),
            EnvelopeReplayDecision::FirstUse
        );
        assert_eq!(
            classify_envelope_replay(Some(&first), &first).unwrap(),
            EnvelopeReplayDecision::ExactReplay
        );
        assert_eq!(
            classify_envelope_replay(Some(&first), &changed).unwrap(),
            EnvelopeReplayDecision::Conflict
        );
        assert_eq!(
            classify_envelope_replay(Some(&first), "not-a-digest")
                .unwrap_err()
                .code,
            "invalid-digest"
        );
    }

    #[test]
    fn malformed_and_extended_exchange_documents_fail_closed() {
        assert_eq!(
            decode_transfer_policy(b"{", 1_000).unwrap_err().code,
            "invalid-transfer-request"
        );
        let mut extended = serde_json::to_value(request()).unwrap();
        extended["native_policy"] = serde_json::Value::Bool(true);
        assert_eq!(
            decode_transfer_policy(&serde_json::to_vec(&extended).unwrap(), 1_000)
                .unwrap_err()
                .code,
            "invalid-transfer-request"
        );

        assert_eq!(
            decode_envelope_policy(b"{", 1_000).unwrap_err().code,
            "invalid-envelope"
        );
        let revocation = serde_json::json!({
            "schema": REVOCATION_SCHEMA,
            "transfer_id": "transfer-1",
            "reason": "operator revocation",
            "idempotency_key": digest('c'),
            "native_policy": true,
        });
        assert_eq!(
            decode_revocation_policy(&serde_json::to_vec(&revocation).unwrap())
                .unwrap_err()
                .code,
            "invalid-revocation"
        );
    }

    #[test]
    fn openrouter_provider_exchange_builds_deterministic_prompt_and_parses_bound_turn() {
        let req = ProviderExchangeRequestV1 {
            schema: PROVIDER_EXCHANGE_REQUEST_SCHEMA.to_string(),
            proposal_id: "r5-openrouter-proposal-01".to_string(),
            provider: OPENROUTER_PROVIDER_POLICY.to_string(),
            destination_url: "https://openrouter.ai/api/v1/chat/completions".to_string(),
            transport_credential_handle: "openrouter-api".to_string(),
            signing_key_handle: "factory-exchange-signing".to_string(),
            model: "openai/gpt-4o-mini".to_string(),
            request_digest_hex: digest('1'),
            tree_digest_hex: digest('2'),
            artifact_digest_hex: digest('3'),
            expires_at_ms: 5_000,
            idempotency_key: digest('4'),
        };
        let req_bytes = serde_json::to_vec(&req).unwrap();
        assert!(is_provider_exchange_document(&req_bytes));
        assert!(!is_provider_exchange_document(
            &serde_json::to_vec(&request()).unwrap()
        ));
        assert_eq!(
            decode_provider_exchange_policy(&req_bytes, 1_000).unwrap(),
            req
        );

        let body_a = build_openrouter_request_body(&req).unwrap();
        let body_b = build_openrouter_request_body(&req).unwrap();
        assert_eq!(body_a, body_b);

        let turn_json = serde_json::json!({
            "schema": OPENROUTER_PROPOSAL_TURN_SCHEMA,
            "recommendation": "validate",
            "request_digest_hex": digest('1'),
            "tree_digest_hex": digest('2'),
            "artifact_digest_hex": digest('3'),
        })
        .to_string();
        let openrouter_resp = serde_json::to_vec(&serde_json::json!({
            "id": "gen-123",
            "provider": "OpenAI",
            "model": "openai/gpt-4o-mini",
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": format!("```json\n{turn_json}\n```"),
                }
            }],
            "usage": {"prompt_tokens": 64, "completion_tokens": 48, "total_tokens": 112}
        }))
        .unwrap();
        let turn = parse_openrouter_completion_policy(&openrouter_resp, &req).unwrap();
        assert_eq!(turn.recommendation, "validate");

        let wrong_digest_turn = serde_json::json!({
            "schema": OPENROUTER_PROPOSAL_TURN_SCHEMA,
            "recommendation": "validate",
            "request_digest_hex": digest('9'),
            "tree_digest_hex": digest('2'),
            "artifact_digest_hex": digest('3'),
        })
        .to_string();
        let bad_resp = serde_json::to_vec(&serde_json::json!({
            "choices": [{"message": {"content": wrong_digest_turn}}]
        }))
        .unwrap();
        assert_eq!(
            parse_openrouter_completion_policy(&bad_resp, &req)
                .unwrap_err()
                .code,
            "openrouter-turn-digest-mismatch"
        );
    }

    #[test]
    fn r14_provider_synthesis_v2_blocks_outbound_leaks_and_parses_genome_turn() {
        let req = ProviderSynthesisRequestV2 {
            schema: PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA.to_string(),
            proposal_id: "r14-cegis-turn-01".to_string(),
            provider: OPENROUTER_PROVIDER_POLICY.to_string(),
            destination_url: "https://openrouter.ai/api/v1/chat/completions".to_string(),
            transport_credential_handle: "openrouter-api".to_string(),
            signing_key_handle: "factory-exchange-signing".to_string(),
            model: "openai/gpt-4o-mini".to_string(),
            epoch: 1,
            cegis_turn: 0,
            species_id: "pure-zero-import-envelope-router-v2".to_string(),
            target_world: "pure-zero-import-task-component".to_string(),
            target_ir_schema: None,
            public_spec_summary: "Accept application/json envelopes with 1 <= size_bytes <= 65536 and echo BlobRef.".to_string(),
            library_lilo_summary: alloc::vec![
                "mol_clamp_pct_ascii(raw_score: i32) -> slice — Clamps an integer score into [0, 100].".to_string()
            ],
            sanitized_feedback: Some("holdout-suite-regression".to_string()),
            holdout_suite_digest_hex: digest('7'),
            expires_at_ms: 9_000,
            idempotency_key: digest('8'),
        };
        let req_bytes = serde_json::to_vec(&req).unwrap();
        assert!(is_provider_synthesis_v2_document(&req_bytes));
        assert_eq!(
            decode_provider_synthesis_v2_policy(&req_bytes, 1_000).unwrap(),
            req
        );

        // Outbound holdout or secret marker MUST fail-closed before HTTP framing!
        let mut leaky = req.clone();
        leaky.sanitized_feedback = Some("failed on holdout_cases[0]".to_string());
        assert_eq!(
            decode_provider_synthesis_v2_policy(&serde_json::to_vec(&leaky).unwrap(), 1_000)
                .unwrap_err()
                .code,
            "outbound-holdout-or-secret-leak-blocked"
        );

        let body_a = build_openrouter_synthesis_v2_request_body(&req).unwrap();
        let body_b = build_openrouter_synthesis_v2_request_body(&req).unwrap();
        assert_eq!(body_a, body_b);

        let turn_json = serde_json::json!({
            "schema": OPENROUTER_SYNTHESIS_TURN_V2_SCHEMA,
            "species_id": "pure-zero-import-envelope-router-v2",
            "rationale": "Validate media_type == application/json and 1 <= size <= 65536.",
            "candidate_genome": {
                "schema": "wasm-biotic.genome-ir.v2",
                "species_id": "pure-zero-import-envelope-router-v2",
                "target_world": "pure-zero-import-task-component",
                "nodes": [
                    {"op": "input-digest-hex"},
                    {"op": "input-size-i32"},
                    {"op": "input-media-type"}
                ],
                "guards": [],
                "output": {
                    "kind": "pure-blob-ref",
                    "digest_hex_node": 0,
                    "size_node": 1,
                    "media_type_node": 2
                }
            }
        })
        .to_string();
        let openrouter_resp = serde_json::to_vec(&serde_json::json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": format!("```json\n{turn_json}\n```"),
                }
            }]
        }))
        .unwrap();
        let (parsed_turn, genome_bytes) =
            parse_openrouter_synthesis_v2_completion_policy(&openrouter_resp, &req).unwrap();
        assert_eq!(parsed_turn.species_id, req.species_id);
        assert!(
            core::str::from_utf8(&genome_bytes)
                .unwrap()
                .contains("pure-blob-ref")
        );

        let mut v3_req = req;
        v3_req.target_ir_schema = Some(PROGRAM_IR_V3_SCHEMA.to_string());
        let v3_body = build_openrouter_synthesis_v2_request_body(&v3_req).unwrap();
        assert!(
            core::str::from_utf8(&v3_body)
                .unwrap()
                .contains("wasm-biotic.program-ir.v3")
        );

        let mut mi_req = v3_req;
        mi_req.target_ir_schema = Some(MULTI_INTERFACE_PROGRAM_IR_V3_SCHEMA.to_string());
        mi_req.target_world = "anomaly-policy-component".to_string();
        assert_eq!(
            decode_provider_synthesis_v2_policy(&serde_json::to_vec(&mi_req).unwrap(), 1_000)
                .unwrap()
                .target_world,
            "anomaly-policy-component"
        );
        let mi_body = build_openrouter_synthesis_v2_request_body(&mi_req).unwrap();
        let mi_body_str = core::str::from_utf8(&mi_body).unwrap();
        assert!(mi_body_str.contains("wasm-biotic.multi-interface-program-ir.v3"));
        assert!(mi_body_str.contains("wit-record-new"));
    }
}
