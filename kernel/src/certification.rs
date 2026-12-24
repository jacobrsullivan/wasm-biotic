//! Canonical, policy-neutral release-certification envelopes.
//!
//! The native substrate verifies only one exact artifact set, an Ed25519
//! signature and an independently persisted certifier key. It does not parse
//! the semantic validation report whose digest is carried by the statement.

use crate::{KernelError, Sha256Digest};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical envelope schema accepted by this kernel release.
pub const RELEASE_CERTIFICATION_SCHEMA: &str = "wasm-biotic.release-certification.v1";
/// Canonical delegated release-certification v2 envelope schema.
pub const RELEASE_CERTIFICATION_V2_SCHEMA: &str = "wasm-biotic.release-certification.v2";
/// Canonical time- and high-generation-bounded delegated release-certification v3 envelope schema.
pub const RELEASE_CERTIFICATION_V3_SCHEMA: &str = "wasm-biotic.release-certification.v3";
/// Canonical capability-attenuated delegated certifier warrant v1 schema.
pub const DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA: &str =
    "wasm-biotic.delegated-certifier-warrant.v1";
/// Canonical time-bounded, high-generation capability-attenuated delegated certifier warrant v2 schema.
pub const DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA: &str =
    "wasm-biotic.delegated-certifier-warrant.v2";
/// Canonical signed statement schema accepted by this kernel release.
pub const RELEASE_CERTIFICATION_STATEMENT_SCHEMA: &str =
    "wasm-biotic.release-certification-statement.v1";
const RELEASE_CERTIFICATION_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.release-certification-signing-payload.v1";
const RELEASE_CERTIFICATION_V2_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.release-certification-signing-payload.v2";
const RELEASE_CERTIFICATION_V3_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.release-certification-signing-payload.v3";
const DELEGATED_WARRANT_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.delegated-certifier-warrant-signing-payload.v1";
const DELEGATED_WARRANT_V2_PAYLOAD_SCHEMA: &str =
    "wasm-biotic.delegated-certifier-warrant-signing-payload.v2";
const WARRANT_CAPABILITY_CONSTRAINTS_SCHEMA: &str = "wasm-biotic.capability-constraints.v1";
const ED25519_ALGORITHM: &str = "ed25519";
const ED25519_PUBLIC_KEY_BYTES: usize = 32;
const ED25519_SIGNATURE_BYTES: usize = 64;
const MAX_OPAQUE_IDENTITY_BYTES: usize = 512;
const MAX_WARRANT_ID_BYTES: usize = 128;
const MAX_DELEGATED_GENERATIONS_BOUND: u32 = 1024;
/// Upper bound on `DelegatedCertifierWarrantV2::max_delegated_generations` for multi-day continuous evolution.
pub const MAX_DELEGATED_GENERATIONS_V2_BOUND: u64 = 1_000_000;

/// Digest of the machine inventory compiled alongside this kernel source.
#[must_use]
pub fn compiled_native_tcb_inventory_digest() -> Sha256Digest {
    Sha256Digest::from_bytes(include_bytes!("../native-tcb.json"))
}

/// Operator-selected Ed25519 certifier identity persisted outside packages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedCertifier {
    key_id: Sha256Digest,
    public_key_hex: String,
}

impl TrustedCertifier {
    /// Constructs trust from one canonical lowercase raw Ed25519 public key.
    pub fn from_public_key_hex(public_key_hex: &str) -> Result<Self, KernelError> {
        let public_key = decode_lower_hex(
            public_key_hex,
            ED25519_PUBLIC_KEY_BYTES,
            "certifier public key",
        )?;
        Ok(Self {
            key_id: Sha256Digest::from_bytes(&public_key),
            public_key_hex: public_key_hex.to_string(),
        })
    }

    /// SHA-256 identity of the raw public-key bytes.
    #[must_use]
    pub const fn key_id(&self) -> Sha256Digest {
        self.key_id
    }

    fn public_key_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let bytes = decode_lower_hex(
            &self.public_key_hex,
            ED25519_PUBLIC_KEY_BYTES,
            "persisted certifier public key",
        )?;
        if Sha256Digest::from_bytes(&bytes) != self.key_id {
            return Err(KernelError::InvalidConfiguration(
                "persisted certifier key identity does not match its bytes".to_string(),
            ));
        }
        Ok(bytes)
    }
}

/// Exact release artifact set certified by an offline strict checker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCertificationStatement {
    /// Closed statement schema identifier.
    pub schema: String,
    /// Exact authoritative graph manifest digest.
    pub graph_manifest_digest: Sha256Digest,
    /// Exact native inventory compiled into the admitting kernel.
    pub native_tcb_inventory_digest: Sha256Digest,
    /// Exact WIT package evidence digest.
    pub wit_package_digest: Sha256Digest,
    /// Exact manifest-selected metadata digest.
    pub metadata_digest: Sha256Digest,
    /// Raw component digest keyed by opaque graph node identifier.
    pub raw_artifacts: BTreeMap<String, Sha256Digest>,
    /// Instantiated artifact digest keyed by opaque authority identifier.
    pub derived_artifacts: BTreeMap<String, Sha256Digest>,
    /// Exact derivation descriptor digest.
    pub derivation_descriptor_digest: Sha256Digest,
    /// Exact substrate profile digest.
    pub substrate_profile_digest: Sha256Digest,
    /// Exact WIT world evidence digests keyed by opaque world identifier.
    pub wit_world_digests: BTreeMap<String, Sha256Digest>,
    /// Sorted unique exact composition-configuration digests.
    pub composition_configuration_digests: Vec<Sha256Digest>,
    /// Sorted unique exact immutable-constraint digests.
    pub constraint_digests: Vec<Sha256Digest>,
    /// Exact canonical offline validation-report digest.
    pub validation_report_digest: Sha256Digest,
    /// Opaque identity of the offline certifier.
    pub validator_identity: String,
    /// Opaque version of the offline certifier.
    pub validator_version: String,
}

/// Detached Ed25519 signature over a canonical certification payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseCertificationSignature {
    /// Closed signature algorithm identifier.
    pub algorithm: String,
    /// Canonical lowercase detached signature bytes.
    pub signature_hex: String,
}

/// Canonical signed certificate carried by a graph package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseCertification {
    /// Closed certificate envelope schema identifier.
    pub schema: String,
    /// SHA-256 identity of the raw operator-pinned public key.
    pub certifier_key_id: Sha256Digest,
    /// Exact content-set statement covered by the signature.
    pub statement: ReleaseCertificationStatement,
    /// Detached signature metadata and bytes.
    pub signature: ReleaseCertificationSignature,
}

#[derive(Serialize)]
struct SigningPayload<'a> {
    certifier_key_id: Sha256Digest,
    schema: &'static str,
    statement: &'a ReleaseCertificationStatement,
}

impl SignedReleaseCertification {
    /// Builds a certificate from an externally produced signature.
    pub fn assemble(
        certifier_key_id: Sha256Digest,
        statement: ReleaseCertificationStatement,
        signature_hex: String,
    ) -> Result<Self, KernelError> {
        let certificate = Self {
            schema: RELEASE_CERTIFICATION_SCHEMA.to_string(),
            certifier_key_id,
            statement,
            signature: ReleaseCertificationSignature {
                algorithm: ED25519_ALGORITHM.to_string(),
                signature_hex,
            },
        };
        certificate.validate_shape()?;
        Ok(certificate)
    }

    /// Canonical bytes signed by the certifier.
    pub fn signing_payload_bytes(
        statement: &ReleaseCertificationStatement,
        certifier_key_id: Sha256Digest,
    ) -> Result<Vec<u8>, KernelError> {
        validate_statement(statement)?;
        canonical_json_bytes(&SigningPayload {
            certifier_key_id,
            schema: RELEASE_CERTIFICATION_PAYLOAD_SCHEMA,
            statement,
        })
    }

    /// Parses exact canonical certificate bytes and rejects every extension.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KernelError> {
        let certificate: Self = parse_canonical_json(bytes, "release certification")?;
        certificate.validate_shape()?;
        Ok(certificate)
    }

    /// Returns exact canonical certificate bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        canonical_json_bytes(self)
    }

    /// Verifies the key identity and detached Ed25519 signature only.
    pub fn verify_signature(&self, trust: &TrustedCertifier) -> Result<(), KernelError> {
        self.validate_shape()?;
        if self.certifier_key_id != trust.key_id() {
            return Err(KernelError::InvalidConfiguration(
                "release certification signer does not match operator trust".to_string(),
            ));
        }
        let public_key = trust.public_key_bytes()?;
        let signature = decode_lower_hex(
            &self.signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "release certification signature",
        )?;
        let payload = Self::signing_payload_bytes(&self.statement, self.certifier_key_id)?;
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&payload, &signature)
            .map_err(|_| {
                KernelError::InvalidConfiguration(
                    "release certification signature verification failed".to_string(),
                )
            })
    }

    fn validate_shape(&self) -> Result<(), KernelError> {
        if self.schema != RELEASE_CERTIFICATION_SCHEMA
            || self.signature.algorithm != ED25519_ALGORITHM
        {
            return Err(KernelError::InvalidConfiguration(
                "release certification schema or signature algorithm is unsupported".to_string(),
            ));
        }
        validate_statement(&self.statement)?;
        decode_lower_hex(
            &self.signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "release certification signature",
        )?;
        Ok(())
    }
}

/// Upper-bound shared mechanism ceilings authorized by a delegated warrant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarrantMaxCeilingsV1 {
    /// Closed capability-constraints schema identifier.
    pub schema: String,
    /// Maximum single blob byte size.
    pub max_blob_bytes: u64,
    /// Maximum total blob store byte budget.
    pub max_total_blob_bytes: u64,
    /// Maximum single entropy request byte length.
    pub max_random_bytes: u32,
    /// Maximum scheduled wake delay in milliseconds.
    pub max_wake_delay_ms: u64,
    /// Maximum HTTP request timeout in milliseconds.
    pub max_http_timeout_ms: u64,
    /// Maximum Wasm execution fuel ceiling.
    pub max_component_fuel: u64,
    /// Maximum Wasm linear-memory byte ceiling.
    pub max_component_memory_bytes: u64,
    /// Maximum Wasm task output byte ceiling.
    pub max_component_output_bytes: u64,
    /// Maximum Wasm task wall-clock budget in milliseconds.
    pub max_component_wall_time_ms: u64,
    /// Sorted unique allowed transaction namespaces.
    pub transaction_namespaces: Vec<String>,
}

/// Upper-bound per-consumer capability grant triple authorized by a delegated warrant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarrantAllowedGrantV1 {
    /// Closed host primitive name.
    pub capability: String,
    /// Closed or namespace-scoped grant scope.
    pub scope: String,
    /// Exact immutable constraint artifact digest bound to this grant.
    pub constraints: Sha256Digest,
}

/// Offline root-signed capability-attenuated warrant delegating bounded release signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedCertifierWarrantV1 {
    /// Closed warrant schema identifier.
    pub schema: String,
    /// Opaque bounded identifier for this warrant epoch.
    pub warrant_id: String,
    /// SHA-256 identity of the operator-pinned root certifier public key.
    pub root_certifier_key_id: Sha256Digest,
    /// SHA-256 identity of the delegated Ed25519 public key.
    pub delegated_key_id: Sha256Digest,
    /// Canonical lowercase 32-byte raw Ed25519 public key hex of the delegated key.
    pub delegated_public_key_hex: String,
    /// Exact native TCB inventory digest pinned for this warrant epoch.
    pub native_tcb_inventory_digest: Sha256Digest,
    /// Exact WIT package digest pinned for this warrant epoch.
    pub wit_package_digest: Sha256Digest,
    /// Admitted root-certified graph manifest digest anchoring lineage.
    pub lineage_anchor_graph_digest: Sha256Digest,
    /// Maximum generational index permitted under this warrant.
    pub max_delegated_generations: u32,
    /// Non-empty map of node identifiers whose raw component digests are immutable.
    pub pinned_immutable_nodes: BTreeMap<String, Sha256Digest>,
    /// Per-consumer upper-bound host capability grant sets.
    pub allowed_consumer_grants: BTreeMap<String, Vec<WarrantAllowedGrantV1>>,
    /// Upper-bound shared substrate ceilings.
    pub max_ceilings: WarrantMaxCeilingsV1,
    /// Detached root certifier Ed25519 signature over the canonical warrant payload.
    pub root_signature: ReleaseCertificationSignature,
}

#[derive(Serialize)]
struct WarrantSigningPayloadV1<'a> {
    allowed_consumer_grants: &'a BTreeMap<String, Vec<WarrantAllowedGrantV1>>,
    delegated_key_id: Sha256Digest,
    delegated_public_key_hex: &'a str,
    lineage_anchor_graph_digest: Sha256Digest,
    max_ceilings: &'a WarrantMaxCeilingsV1,
    max_delegated_generations: u32,
    native_tcb_inventory_digest: Sha256Digest,
    pinned_immutable_nodes: &'a BTreeMap<String, Sha256Digest>,
    root_certifier_key_id: Sha256Digest,
    schema: &'static str,
    warrant_id: &'a str,
    wit_package_digest: Sha256Digest,
}

impl DelegatedCertifierWarrantV1 {
    /// Canonical bytes signed by the offline root certifier when issuing a warrant.
    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape_unsigned()?;
        canonical_json_bytes(&WarrantSigningPayloadV1 {
            allowed_consumer_grants: &self.allowed_consumer_grants,
            delegated_key_id: self.delegated_key_id,
            delegated_public_key_hex: &self.delegated_public_key_hex,
            lineage_anchor_graph_digest: self.lineage_anchor_graph_digest,
            max_ceilings: &self.max_ceilings,
            max_delegated_generations: self.max_delegated_generations,
            native_tcb_inventory_digest: self.native_tcb_inventory_digest,
            pinned_immutable_nodes: &self.pinned_immutable_nodes,
            root_certifier_key_id: self.root_certifier_key_id,
            schema: DELEGATED_WARRANT_PAYLOAD_SCHEMA,
            warrant_id: &self.warrant_id,
            wit_package_digest: self.wit_package_digest,
        })
    }

    /// Parses exact canonical warrant bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KernelError> {
        let warrant: Self = parse_canonical_json(bytes, "delegated certifier warrant")?;
        warrant.validate_shape()?;
        Ok(warrant)
    }

    /// Returns exact canonical warrant bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        canonical_json_bytes(self)
    }

    /// Content digest of the canonical signed warrant document.
    pub fn content_digest(&self) -> Result<Sha256Digest, KernelError> {
        Ok(Sha256Digest::from_bytes(&self.canonical_bytes()?))
    }

    /// Verifies the root certifier signature and returns the raw 32-byte delegated public key.
    pub fn verify_root_signature(&self, trust: &TrustedCertifier) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        if self.root_certifier_key_id != trust.key_id() {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant root signer does not match operator trust".to_string(),
            ));
        }
        let root_public_key = trust.public_key_bytes()?;
        let root_sig = decode_lower_hex(
            &self.root_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated warrant root signature",
        )?;
        let payload = self.signing_payload_bytes()?;
        UnparsedPublicKey::new(&ED25519, root_public_key)
            .verify(&payload, &root_sig)
            .map_err(|_| {
                KernelError::InvalidConfiguration(
                    "delegated warrant root signature verification failed".to_string(),
                )
            })?;
        decode_lower_hex(
            &self.delegated_public_key_hex,
            ED25519_PUBLIC_KEY_BYTES,
            "delegated public key",
        )
    }

    fn validate_shape_unsigned(&self) -> Result<(), KernelError> {
        if self.schema != DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA
            || self.warrant_id.trim().is_empty()
            || self.warrant_id.len() > MAX_WARRANT_ID_BYTES
            || self.warrant_id.chars().any(char::is_control)
            || self.max_delegated_generations == 0
            || self.max_delegated_generations > MAX_DELEGATED_GENERATIONS_BOUND
            || self.pinned_immutable_nodes.is_empty()
            || self
                .pinned_immutable_nodes
                .keys()
                .any(|node_id| !valid_opaque_identity(node_id))
        {
            return Err(KernelError::InvalidConfiguration(
                "delegated certifier warrant metadata or bounds are invalid".to_string(),
            ));
        }
        let delegated_pub = decode_lower_hex(
            &self.delegated_public_key_hex,
            ED25519_PUBLIC_KEY_BYTES,
            "delegated public key",
        )?;
        if Sha256Digest::from_bytes(&delegated_pub) != self.delegated_key_id {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant key_id does not match delegated_public_key_hex".to_string(),
            ));
        }
        if self.max_ceilings.schema != WARRANT_CAPABILITY_CONSTRAINTS_SCHEMA
            || self.max_ceilings.max_blob_bytes == 0
            || self.max_ceilings.max_total_blob_bytes < self.max_ceilings.max_blob_bytes
            || self.max_ceilings.max_random_bytes == 0
            || self.max_ceilings.max_wake_delay_ms == 0
            || self.max_ceilings.max_http_timeout_ms == 0
            || self.max_ceilings.max_component_fuel == 0
            || self.max_ceilings.max_component_memory_bytes == 0
            || self.max_ceilings.max_component_output_bytes == 0
            || self.max_ceilings.max_component_wall_time_ms == 0
            || self
                .max_ceilings
                .transaction_namespaces
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self
                .max_ceilings
                .transaction_namespaces
                .iter()
                .any(|ns| !valid_opaque_identity(ns))
        {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant max_ceilings are invalid".to_string(),
            ));
        }
        let allowed_primitives: BTreeSet<&str> =
            crate::HOST_INTERFACE_ALLOWLIST.iter().copied().collect();
        for (consumer, grants) in &self.allowed_consumer_grants {
            if !valid_opaque_identity(consumer) {
                return Err(KernelError::InvalidConfiguration(
                    "delegated warrant consumer identifier is invalid".to_string(),
                ));
            }
            if grants.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(KernelError::InvalidConfiguration(
                    "delegated warrant consumer grants must be strictly sorted and unique"
                        .to_string(),
                ));
            }
            for grant in grants {
                if !allowed_primitives.contains(grant.capability.as_str())
                    || !valid_opaque_identity(&grant.scope)
                {
                    return Err(KernelError::InvalidConfiguration(
                        "delegated warrant grant names an unknown primitive or invalid scope"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), KernelError> {
        self.validate_shape_unsigned()?;
        if self.root_signature.algorithm != ED25519_ALGORITHM {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant signature algorithm is unsupported".to_string(),
            ));
        }
        decode_lower_hex(
            &self.root_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated warrant root signature",
        )?;
        Ok(())
    }
}

/// Canonical capability-attenuated delegated release certificate (v2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseCertificationV2 {
    /// Closed v2 certificate envelope schema identifier.
    pub schema: String,
    /// Root-signed capability-attenuated warrant authorizing the delegated key.
    pub warrant: DelegatedCertifierWarrantV1,
    /// 1-based monotonic generation index under `warrant`.
    pub delegation_generation: u32,
    /// Exact content-set statement covered by the delegated signature.
    pub statement: ReleaseCertificationStatement,
    /// Detached Ed25519 signature by `warrant.delegated_key_id` over the SHA-256 signing digest.
    pub delegated_signature: ReleaseCertificationSignature,
}

#[derive(Serialize)]
struct DelegatedSigningPayloadV2<'a> {
    delegated_key_id: Sha256Digest,
    delegation_generation: u32,
    schema: &'static str,
    statement: &'a ReleaseCertificationStatement,
    warrant_digest: Sha256Digest,
}

impl SignedReleaseCertificationV2 {
    /// Computes the canonical JSON bytes whose SHA-256 digest is signed via `key-service`.
    pub fn signing_payload_bytes(
        warrant: &DelegatedCertifierWarrantV1,
        delegation_generation: u32,
        statement: &ReleaseCertificationStatement,
    ) -> Result<Vec<u8>, KernelError> {
        if delegation_generation == 0 || delegation_generation > warrant.max_delegated_generations {
            return Err(KernelError::InvalidConfiguration(
                "delegated release generation is outside the warrant quota".to_string(),
            ));
        }
        validate_statement(statement)?;
        let warrant_digest = warrant.content_digest()?;
        canonical_json_bytes(&DelegatedSigningPayloadV2 {
            delegated_key_id: warrant.delegated_key_id,
            delegation_generation,
            schema: RELEASE_CERTIFICATION_V2_PAYLOAD_SCHEMA,
            statement,
            warrant_digest,
        })
    }

    /// Computes the 32-byte SHA-256 digest signed by `key_service::sign_digest`.
    pub fn signing_payload_digest(
        warrant: &DelegatedCertifierWarrantV1,
        delegation_generation: u32,
        statement: &ReleaseCertificationStatement,
    ) -> Result<Sha256Digest, KernelError> {
        let bytes = Self::signing_payload_bytes(warrant, delegation_generation, statement)?;
        Ok(Sha256Digest::from_bytes(&bytes))
    }

    /// Parses exact canonical v2 certificate bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KernelError> {
        let certificate: Self = parse_canonical_json(bytes, "release certification v2")?;
        certificate.validate_shape()?;
        Ok(certificate)
    }

    /// Returns exact canonical v2 certificate bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        canonical_json_bytes(self)
    }

    /// Verifies both the root certifier signature on `warrant` and the delegated signature on the statement digest.
    pub fn verify_signatures(&self, trust: &TrustedCertifier) -> Result<(), KernelError> {
        self.validate_shape()?;
        let delegated_public_key = self.warrant.verify_root_signature(trust)?;
        let sig_bytes = decode_lower_hex(
            &self.delegated_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated release certification signature",
        )?;
        let payload_digest = Self::signing_payload_digest(
            &self.warrant,
            self.delegation_generation,
            &self.statement,
        )?;
        UnparsedPublicKey::new(&ED25519, delegated_public_key)
            .verify(payload_digest.as_bytes(), &sig_bytes)
            .map_err(|_| {
                KernelError::InvalidConfiguration(
                    "delegated release certification signature verification failed".to_string(),
                )
            })
    }

    fn validate_shape(&self) -> Result<(), KernelError> {
        if self.schema != RELEASE_CERTIFICATION_V2_SCHEMA
            || self.delegated_signature.algorithm != ED25519_ALGORITHM
            || self.delegation_generation == 0
            || self.delegation_generation > self.warrant.max_delegated_generations
        {
            return Err(KernelError::InvalidConfiguration(
                "release certification v2 schema, algorithm or generation bound is invalid"
                    .to_string(),
            ));
        }
        self.warrant.validate_shape()?;
        validate_statement(&self.statement)?;
        decode_lower_hex(
            &self.delegated_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated release certification signature",
        )?;
        Ok(())
    }
}

/// Offline root-signed capability-attenuated warrant (v2) with wall-clock validity window
/// and high-generation quota (`<= 1_000_000`) for multi-day continuous evolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedCertifierWarrantV2 {
    /// Closed warrant v2 schema identifier.
    pub schema: String,
    /// Opaque bounded identifier for this warrant epoch.
    pub warrant_id: String,
    /// SHA-256 identity of the operator-pinned root certifier public key.
    pub root_certifier_key_id: Sha256Digest,
    /// SHA-256 identity of the delegated Ed25519 public key.
    pub delegated_key_id: Sha256Digest,
    /// Canonical lowercase 32-byte raw Ed25519 public key hex of the delegated key.
    pub delegated_public_key_hex: String,
    /// Exact native TCB inventory digest pinned for this warrant epoch.
    pub native_tcb_inventory_digest: Sha256Digest,
    /// Exact WIT package digest pinned for this warrant epoch.
    pub wit_package_digest: Sha256Digest,
    /// Admitted root-certified graph manifest digest anchoring lineage.
    pub lineage_anchor_graph_digest: Sha256Digest,
    /// Maximum 1-based generational index permitted under this warrant (`1..=1_000_000`).
    pub max_delegated_generations: u64,
    /// Inclusive earliest Unix timestamp in milliseconds at which this warrant is valid.
    pub not_before_ms: u64,
    /// Inclusive latest Unix timestamp in milliseconds at which this warrant expires.
    pub not_after_ms: u64,
    /// Non-empty map of node identifiers whose raw component digests are immutable.
    pub pinned_immutable_nodes: BTreeMap<String, Sha256Digest>,
    /// Per-consumer upper-bound host capability grant sets.
    pub allowed_consumer_grants: BTreeMap<String, Vec<WarrantAllowedGrantV1>>,
    /// Upper-bound shared substrate ceilings.
    pub max_ceilings: WarrantMaxCeilingsV1,
    /// Detached root certifier Ed25519 signature over the canonical warrant v2 payload.
    pub root_signature: ReleaseCertificationSignature,
}

#[derive(Serialize)]
struct WarrantSigningPayloadV2<'a> {
    allowed_consumer_grants: &'a BTreeMap<String, Vec<WarrantAllowedGrantV1>>,
    delegated_key_id: Sha256Digest,
    delegated_public_key_hex: &'a str,
    lineage_anchor_graph_digest: Sha256Digest,
    max_ceilings: &'a WarrantMaxCeilingsV1,
    max_delegated_generations: u64,
    native_tcb_inventory_digest: Sha256Digest,
    not_after_ms: u64,
    not_before_ms: u64,
    pinned_immutable_nodes: &'a BTreeMap<String, Sha256Digest>,
    root_certifier_key_id: Sha256Digest,
    schema: &'static str,
    warrant_id: &'a str,
    wit_package_digest: Sha256Digest,
}

impl DelegatedCertifierWarrantV2 {
    /// Canonical bytes signed by the offline root certifier when issuing a v2 warrant.
    pub fn signing_payload_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape_unsigned()?;
        canonical_json_bytes(&WarrantSigningPayloadV2 {
            allowed_consumer_grants: &self.allowed_consumer_grants,
            delegated_key_id: self.delegated_key_id,
            delegated_public_key_hex: &self.delegated_public_key_hex,
            lineage_anchor_graph_digest: self.lineage_anchor_graph_digest,
            max_ceilings: &self.max_ceilings,
            max_delegated_generations: self.max_delegated_generations,
            native_tcb_inventory_digest: self.native_tcb_inventory_digest,
            not_after_ms: self.not_after_ms,
            not_before_ms: self.not_before_ms,
            pinned_immutable_nodes: &self.pinned_immutable_nodes,
            root_certifier_key_id: self.root_certifier_key_id,
            schema: DELEGATED_WARRANT_V2_PAYLOAD_SCHEMA,
            warrant_id: &self.warrant_id,
            wit_package_digest: self.wit_package_digest,
        })
    }

    /// Parses exact canonical v2 warrant bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KernelError> {
        let warrant: Self = parse_canonical_json(bytes, "delegated certifier warrant v2")?;
        warrant.validate_shape()?;
        Ok(warrant)
    }

    /// Returns exact canonical v2 warrant bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        canonical_json_bytes(self)
    }

    /// Content digest of the canonical signed v2 warrant document.
    pub fn content_digest(&self) -> Result<Sha256Digest, KernelError> {
        Ok(Sha256Digest::from_bytes(&self.canonical_bytes()?))
    }

    /// Verifies the root certifier signature and returns the raw 32-byte delegated public key.
    pub fn verify_root_signature(&self, trust: &TrustedCertifier) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        if self.root_certifier_key_id != trust.key_id() {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant v2 root signer does not match operator trust".to_string(),
            ));
        }
        let root_public_key = trust.public_key_bytes()?;
        let root_sig = decode_lower_hex(
            &self.root_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated warrant v2 root signature",
        )?;
        let payload = self.signing_payload_bytes()?;
        UnparsedPublicKey::new(&ED25519, root_public_key)
            .verify(&payload, &root_sig)
            .map_err(|_| {
                KernelError::InvalidConfiguration(
                    "delegated warrant v2 root signature verification failed".to_string(),
                )
            })?;
        decode_lower_hex(
            &self.delegated_public_key_hex,
            ED25519_PUBLIC_KEY_BYTES,
            "delegated public key",
        )
    }

    fn validate_shape_unsigned(&self) -> Result<(), KernelError> {
        if self.schema != DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA
            || self.warrant_id.trim().is_empty()
            || self.warrant_id.len() > MAX_WARRANT_ID_BYTES
            || self.warrant_id.chars().any(char::is_control)
            || self.max_delegated_generations == 0
            || self.max_delegated_generations > MAX_DELEGATED_GENERATIONS_V2_BOUND
            || self.not_after_ms <= self.not_before_ms
            || self.pinned_immutable_nodes.is_empty()
            || self
                .pinned_immutable_nodes
                .keys()
                .any(|node_id| !valid_opaque_identity(node_id))
        {
            return Err(KernelError::InvalidConfiguration(
                "delegated certifier warrant v2 metadata, generation bound, or time window is invalid"
                    .to_string(),
            ));
        }
        let delegated_pub = decode_lower_hex(
            &self.delegated_public_key_hex,
            ED25519_PUBLIC_KEY_BYTES,
            "delegated public key",
        )?;
        if Sha256Digest::from_bytes(&delegated_pub) != self.delegated_key_id {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant v2 key_id does not match delegated_public_key_hex".to_string(),
            ));
        }
        if self.max_ceilings.schema != WARRANT_CAPABILITY_CONSTRAINTS_SCHEMA
            || self.max_ceilings.max_blob_bytes == 0
            || self.max_ceilings.max_total_blob_bytes < self.max_ceilings.max_blob_bytes
            || self.max_ceilings.max_random_bytes == 0
            || self.max_ceilings.max_wake_delay_ms == 0
            || self.max_ceilings.max_http_timeout_ms == 0
            || self.max_ceilings.max_component_fuel == 0
            || self.max_ceilings.max_component_memory_bytes == 0
            || self.max_ceilings.max_component_output_bytes == 0
            || self.max_ceilings.max_component_wall_time_ms == 0
            || self
                .max_ceilings
                .transaction_namespaces
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self
                .max_ceilings
                .transaction_namespaces
                .iter()
                .any(|ns| !valid_opaque_identity(ns))
        {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant v2 max_ceilings are invalid".to_string(),
            ));
        }
        let allowed_primitives: BTreeSet<&str> =
            crate::HOST_INTERFACE_ALLOWLIST.iter().copied().collect();
        for (consumer, grants) in &self.allowed_consumer_grants {
            if !valid_opaque_identity(consumer) {
                return Err(KernelError::InvalidConfiguration(
                    "delegated warrant v2 consumer identifier is invalid".to_string(),
                ));
            }
            if grants.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(KernelError::InvalidConfiguration(
                    "delegated warrant v2 consumer grants must be strictly sorted and unique"
                        .to_string(),
                ));
            }
            for grant in grants {
                if !allowed_primitives.contains(grant.capability.as_str())
                    || !valid_opaque_identity(&grant.scope)
                {
                    return Err(KernelError::InvalidConfiguration(
                        "delegated warrant v2 grant names an unknown primitive or invalid scope"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<(), KernelError> {
        self.validate_shape_unsigned()?;
        if self.root_signature.algorithm != ED25519_ALGORITHM {
            return Err(KernelError::InvalidConfiguration(
                "delegated warrant v2 signature algorithm is unsupported".to_string(),
            ));
        }
        decode_lower_hex(
            &self.root_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated warrant v2 root signature",
        )?;
        Ok(())
    }
}

/// Canonical time- and high-generation-bounded delegated release certificate (v3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseCertificationV3 {
    /// Closed v3 certificate envelope schema identifier.
    pub schema: String,
    /// Root-signed capability-attenuated v2 warrant authorizing the delegated key.
    pub warrant: DelegatedCertifierWarrantV2,
    /// 1-based monotonic generation index under `warrant` (`1..=warrant.max_delegated_generations`).
    pub delegation_generation: u64,
    /// Unix timestamp in milliseconds recorded at delegated signing (`not_before_ms <= certified_at_ms <= not_after_ms`).
    pub certified_at_ms: u64,
    /// Exact content-set statement covered by the delegated signature.
    pub statement: ReleaseCertificationStatement,
    /// Detached Ed25519 signature by `warrant.delegated_key_id` over the SHA-256 signing digest.
    pub delegated_signature: ReleaseCertificationSignature,
}

#[derive(Serialize)]
struct DelegatedSigningPayloadV3<'a> {
    certified_at_ms: u64,
    delegated_key_id: Sha256Digest,
    delegation_generation: u64,
    schema: &'static str,
    statement: &'a ReleaseCertificationStatement,
    warrant_digest: Sha256Digest,
}

impl SignedReleaseCertificationV3 {
    /// Computes the canonical JSON bytes whose SHA-256 digest is signed via `key-service`.
    pub fn signing_payload_bytes(
        warrant: &DelegatedCertifierWarrantV2,
        delegation_generation: u64,
        certified_at_ms: u64,
        statement: &ReleaseCertificationStatement,
    ) -> Result<Vec<u8>, KernelError> {
        if delegation_generation == 0 || delegation_generation > warrant.max_delegated_generations {
            return Err(KernelError::InvalidConfiguration(
                "delegated v3 release generation is outside the warrant quota".to_string(),
            ));
        }
        if certified_at_ms < warrant.not_before_ms || certified_at_ms > warrant.not_after_ms {
            return Err(KernelError::InvalidConfiguration(
                "delegated v3 release certified_at_ms is outside the warrant validity window"
                    .to_string(),
            ));
        }
        validate_statement(statement)?;
        let warrant_digest = warrant.content_digest()?;
        canonical_json_bytes(&DelegatedSigningPayloadV3 {
            certified_at_ms,
            delegated_key_id: warrant.delegated_key_id,
            delegation_generation,
            schema: RELEASE_CERTIFICATION_V3_PAYLOAD_SCHEMA,
            statement,
            warrant_digest,
        })
    }

    /// Computes the 32-byte SHA-256 digest signed by `key_service::sign_digest`.
    pub fn signing_payload_digest(
        warrant: &DelegatedCertifierWarrantV2,
        delegation_generation: u64,
        certified_at_ms: u64,
        statement: &ReleaseCertificationStatement,
    ) -> Result<Sha256Digest, KernelError> {
        let bytes = Self::signing_payload_bytes(
            warrant,
            delegation_generation,
            certified_at_ms,
            statement,
        )?;
        Ok(Sha256Digest::from_bytes(&bytes))
    }

    /// Parses exact canonical v3 certificate bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KernelError> {
        let certificate: Self = parse_canonical_json(bytes, "release certification v3")?;
        certificate.validate_shape()?;
        Ok(certificate)
    }

    /// Returns exact canonical v3 certificate bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_shape()?;
        canonical_json_bytes(self)
    }

    /// Verifies both the root certifier signature on `warrant` and the delegated signature on the statement digest.
    pub fn verify_signatures(&self, trust: &TrustedCertifier) -> Result<(), KernelError> {
        self.validate_shape()?;
        let delegated_public_key = self.warrant.verify_root_signature(trust)?;
        let sig_bytes = decode_lower_hex(
            &self.delegated_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated release certification v3 signature",
        )?;
        let payload_digest = Self::signing_payload_digest(
            &self.warrant,
            self.delegation_generation,
            self.certified_at_ms,
            &self.statement,
        )?;
        UnparsedPublicKey::new(&ED25519, delegated_public_key)
            .verify(payload_digest.as_bytes(), &sig_bytes)
            .map_err(|_| {
                KernelError::InvalidConfiguration(
                    "delegated release certification v3 signature verification failed".to_string(),
                )
            })
    }

    fn validate_shape(&self) -> Result<(), KernelError> {
        if self.schema != RELEASE_CERTIFICATION_V3_SCHEMA
            || self.delegated_signature.algorithm != ED25519_ALGORITHM
            || self.delegation_generation == 0
            || self.delegation_generation > self.warrant.max_delegated_generations
            || self.certified_at_ms < self.warrant.not_before_ms
            || self.certified_at_ms > self.warrant.not_after_ms
        {
            return Err(KernelError::InvalidConfiguration(
                "release certification v3 schema, algorithm, generation bound, or time window is invalid"
                    .to_string(),
            ));
        }
        self.warrant.validate_shape()?;
        validate_statement(&self.statement)?;
        decode_lower_hex(
            &self.delegated_signature.signature_hex,
            ED25519_SIGNATURE_BYTES,
            "delegated release certification v3 signature",
        )?;
        Ok(())
    }
}

/// Version-dispatched release certification envelope (`v1` direct root, `v2` warrant-delegated, or `v3` time-bounded warrant-delegated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseCertificationEnvelope {
    /// Direct offline root-certified package (`v1`).
    V1(SignedReleaseCertification),
    /// Capability-attenuated warrant-delegated package (`v2`).
    V2(SignedReleaseCertificationV2),
    /// Time- and high-generation-bounded capability-attenuated warrant-delegated package (`v3`).
    V3(SignedReleaseCertificationV3),
}

impl ReleaseCertificationEnvelope {
    /// Parses canonical `v1`, `v2`, or `v3` release certification bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KernelError> {
        let peek: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
            KernelError::ManifestDecode(format!("release certification: {error}"))
        })?;
        let schema = peek
            .get("schema")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        match schema {
            RELEASE_CERTIFICATION_SCHEMA => Ok(Self::V1(
                SignedReleaseCertification::from_canonical_bytes(bytes)?,
            )),
            RELEASE_CERTIFICATION_V2_SCHEMA => Ok(Self::V2(
                SignedReleaseCertificationV2::from_canonical_bytes(bytes)?,
            )),
            RELEASE_CERTIFICATION_V3_SCHEMA => Ok(Self::V3(
                SignedReleaseCertificationV3::from_canonical_bytes(bytes)?,
            )),
            _ => Err(KernelError::InvalidConfiguration(
                "release certification schema is unsupported".to_string(),
            )),
        }
    }

    /// Borrows the underlying content-set statement regardless of envelope version.
    #[must_use]
    pub const fn statement(&self) -> &ReleaseCertificationStatement {
        match self {
            Self::V1(cert) => &cert.statement,
            Self::V2(cert) => &cert.statement,
            Self::V3(cert) => &cert.statement,
        }
    }
}

/// Canonical JSON used by both offline evidence emission and native checking.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, KernelError> {
    let value = serde_json::to_value(value)
        .map_err(|error| KernelError::ManifestDecode(error.to_string()))?;
    let mut bytes = Vec::new();
    write_canonical_value(&value, &mut bytes)?;
    Ok(bytes)
}

fn validate_statement(value: &ReleaseCertificationStatement) -> Result<(), KernelError> {
    if value.schema != RELEASE_CERTIFICATION_STATEMENT_SCHEMA
        || value.raw_artifacts.is_empty()
        || value.derived_artifacts.is_empty()
        || value.wit_world_digests.is_empty()
        || value.composition_configuration_digests.is_empty()
        || value.constraint_digests.is_empty()
        || !strictly_sorted(&value.composition_configuration_digests)
        || !strictly_sorted(&value.constraint_digests)
        || !valid_opaque_identity(&value.validator_identity)
        || !valid_opaque_identity(&value.validator_version)
        || value
            .raw_artifacts
            .keys()
            .any(|key| !valid_opaque_identity(key))
        || value
            .derived_artifacts
            .keys()
            .any(|key| !valid_opaque_identity(key))
        || value
            .wit_world_digests
            .keys()
            .any(|key| !valid_opaque_identity(key))
    {
        return Err(KernelError::InvalidConfiguration(
            "release certification statement is empty, non-canonical or out of bounds".to_string(),
        ));
    }
    Ok(())
}

fn valid_opaque_identity(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_OPAQUE_IDENTITY_BYTES
        && !value.chars().any(char::is_control)
}

fn strictly_sorted(values: &[Sha256Digest]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn parse_canonical_json<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    subject: &str,
) -> Result<T, KernelError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| KernelError::ManifestDecode(format!("{subject}: {error}")))?;
    let mut canonical = Vec::new();
    write_canonical_value(&value, &mut canonical)?;
    if canonical != bytes {
        return Err(KernelError::ManifestDecode(format!(
            "{subject} is not canonical JSON"
        )));
    }
    let parsed: T = serde_json::from_value(value)
        .map_err(|error| KernelError::ManifestDecode(format!("{subject}: {error}")))?;
    if canonical_json_bytes(&parsed)? != bytes {
        return Err(KernelError::ManifestDecode(format!(
            "{subject} is not the canonical closed-schema representation"
        )));
    }
    Ok(parsed)
}

fn write_canonical_value(
    value: &serde_json::Value,
    output: &mut Vec<u8>,
) -> Result<(), KernelError> {
    match value {
        serde_json::Value::Null => output.extend_from_slice(b"null"),
        serde_json::Value::Bool(value) => {
            output.extend_from_slice(if *value { b"true" } else { b"false" });
        }
        serde_json::Value::Number(number) => {
            if number.is_f64() {
                return Err(KernelError::ManifestDecode(
                    "floating-point values are outside the certification domain".to_string(),
                ));
            }
            output.extend_from_slice(number.to_string().as_bytes());
        }
        serde_json::Value::String(value) => output.extend_from_slice(
            &serde_json::to_vec(value)
                .map_err(|error| KernelError::ManifestDecode(error.to_string()))?,
        ),
        serde_json::Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_value(value, output)?;
            }
            output.push(b']');
        }
        serde_json::Value::Object(values) => {
            output.push(b'{');
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_value(&serde_json::Value::String(key.clone()), output)?;
                output.push(b':');
                write_canonical_value(&values[key], output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn decode_lower_hex(value: &str, bytes: usize, subject: &str) -> Result<Vec<u8>, KernelError> {
    if value.len() != bytes * 2
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        return Err(KernelError::InvalidConfiguration(format!(
            "{subject} is not canonical lowercase hexadecimal"
        )));
    }
    (0..bytes)
        .map(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| {
                KernelError::InvalidConfiguration(format!("{subject} contains invalid hexadecimal"))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    fn hex_lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn r18_delegated_warrant_and_v2_envelope_roundtrip_and_reject_forgery() {
        let rng = SystemRandom::new();
        let root_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let root_pair = Ed25519KeyPair::from_pkcs8(root_pkcs8.as_ref()).unwrap();
        let root_pub_hex = hex_lower(root_pair.public_key().as_ref());
        let trust = TrustedCertifier::from_public_key_hex(&root_pub_hex).unwrap();

        let del_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let del_pair = Ed25519KeyPair::from_pkcs8(del_pkcs8.as_ref()).unwrap();
        let del_pub_hex = hex_lower(del_pair.public_key().as_ref());
        let del_key_id = Sha256Digest::from_bytes(del_pair.public_key().as_ref());

        let mut warrant = DelegatedCertifierWarrantV1 {
            schema: DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA.to_string(),
            warrant_id: "epoch-warrant-01".to_string(),
            root_certifier_key_id: trust.key_id(),
            delegated_key_id: del_key_id,
            delegated_public_key_hex: del_pub_hex,
            native_tcb_inventory_digest: compiled_native_tcb_inventory_digest(),
            wit_package_digest: Sha256Digest::from_bytes(b"wit-pkg"),
            lineage_anchor_graph_digest: Sha256Digest::from_bytes(b"g0"),
            max_delegated_generations: 4,
            pinned_immutable_nodes: BTreeMap::from([(
                "sentinel-node".to_string(),
                Sha256Digest::from_bytes(b"sentinel-wasm"),
            )]),
            allowed_consumer_grants: BTreeMap::from([(
                "tool-node".to_string(),
                vec![WarrantAllowedGrantV1 {
                    capability: "blob-store".to_string(),
                    scope: "read-write".to_string(),
                    constraints: Sha256Digest::from_bytes(b"ceil"),
                }],
            )]),
            max_ceilings: WarrantMaxCeilingsV1 {
                schema: WARRANT_CAPABILITY_CONSTRAINTS_SCHEMA.to_string(),
                max_blob_bytes: 1024,
                max_total_blob_bytes: 4096,
                max_random_bytes: 64,
                max_wake_delay_ms: 1000,
                max_http_timeout_ms: 1000,
                max_component_fuel: 100_000,
                max_component_memory_bytes: 1_048_576,
                max_component_output_bytes: 1024,
                max_component_wall_time_ms: 1000,
                transaction_namespaces: vec!["ns-a".to_string()],
            },
            root_signature: ReleaseCertificationSignature {
                algorithm: ED25519_ALGORITHM.to_string(),
                signature_hex: "0".repeat(128),
            },
        };
        let warrant_payload = warrant.signing_payload_bytes().unwrap();
        warrant.root_signature.signature_hex = hex_lower(root_pair.sign(&warrant_payload).as_ref());

        // Retire offline root private key before delegated signing!
        drop(root_pair);

        let statement = ReleaseCertificationStatement {
            schema: RELEASE_CERTIFICATION_STATEMENT_SCHEMA.to_string(),
            graph_manifest_digest: Sha256Digest::from_bytes(b"g1"),
            native_tcb_inventory_digest: compiled_native_tcb_inventory_digest(),
            wit_package_digest: Sha256Digest::from_bytes(b"wit-pkg"),
            metadata_digest: Sha256Digest::from_bytes(b"meta"),
            raw_artifacts: BTreeMap::from([(
                "sentinel-node".to_string(),
                Sha256Digest::from_bytes(b"sentinel-wasm"),
            )]),
            derived_artifacts: BTreeMap::from([(
                "root-node".to_string(),
                Sha256Digest::from_bytes(b"root-wasm"),
            )]),
            derivation_descriptor_digest: Sha256Digest::from_bytes(b"desc"),
            substrate_profile_digest: Sha256Digest::from_bytes(b"prof"),
            wit_world_digests: BTreeMap::from([(
                "world-a".to_string(),
                Sha256Digest::from_bytes(b"world-bytes"),
            )]),
            composition_configuration_digests: vec![Sha256Digest::from_bytes(b"cfg")],
            constraint_digests: vec![Sha256Digest::from_bytes(b"ceil")],
            validation_report_digest: Sha256Digest::from_bytes(b"rep"),
            validator_identity: "in-wasm-checker".to_string(),
            validator_version: "0.1.0".to_string(),
        };

        let digest_to_sign =
            SignedReleaseCertificationV2::signing_payload_digest(&warrant, 1, &statement).unwrap();
        let del_sig_hex = hex_lower(del_pair.sign(digest_to_sign.as_bytes()).as_ref());
        let cert_v2 = SignedReleaseCertificationV2 {
            schema: RELEASE_CERTIFICATION_V2_SCHEMA.to_string(),
            warrant: warrant.clone(),
            delegation_generation: 1,
            statement,
            delegated_signature: ReleaseCertificationSignature {
                algorithm: ED25519_ALGORITHM.to_string(),
                signature_hex: del_sig_hex,
            },
        };
        let bytes = cert_v2.canonical_bytes().unwrap();
        let parsed = ReleaseCertificationEnvelope::from_canonical_bytes(&bytes).unwrap();
        match parsed {
            ReleaseCertificationEnvelope::V2(v2) => v2.verify_signatures(&trust).unwrap(),
            ReleaseCertificationEnvelope::V1(_) | ReleaseCertificationEnvelope::V3(_) => {
                panic!("expected V2 envelope")
            }
        }

        // Tamper generation quota -> must fail signature/quota verification
        let mut tampered_gen = cert_v2.clone();
        tampered_gen.delegation_generation = 2;
        assert!(tampered_gen.verify_signatures(&trust).is_err());

        // Rogue untrusted root -> must fail root warrant verification
        let rogue_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let rogue_pair = Ed25519KeyPair::from_pkcs8(rogue_pkcs8.as_ref()).unwrap();
        let rogue_trust =
            TrustedCertifier::from_public_key_hex(&hex_lower(rogue_pair.public_key().as_ref()))
                .unwrap();
        assert!(cert_v2.verify_signatures(&rogue_trust).is_err());

        // Verify Warrant V2 + Certificate V3 beyond the 1024 V1 bound and enforce time window
        let mut warrant_v2 = DelegatedCertifierWarrantV2 {
            schema: DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA.to_string(),
            warrant_id: "warrant-v2-5day-marathon".to_string(),
            root_certifier_key_id: warrant.root_certifier_key_id,
            delegated_key_id: warrant.delegated_key_id,
            delegated_public_key_hex: warrant.delegated_public_key_hex.clone(),
            native_tcb_inventory_digest: warrant.native_tcb_inventory_digest,
            wit_package_digest: warrant.wit_package_digest,
            lineage_anchor_graph_digest: warrant.lineage_anchor_graph_digest,
            max_delegated_generations: 100_000,
            not_before_ms: 1_000_000,
            not_after_ms: 1_000_000 + 432_000_000,
            pinned_immutable_nodes: warrant.pinned_immutable_nodes.clone(),
            allowed_consumer_grants: warrant.allowed_consumer_grants.clone(),
            max_ceilings: warrant.max_ceilings.clone(),
            root_signature: ReleaseCertificationSignature {
                algorithm: ED25519_ALGORITHM.to_string(),
                signature_hex: "00".repeat(ED25519_SIGNATURE_BYTES),
            },
        };
        let root_pair_v2 = Ed25519KeyPair::from_pkcs8(root_pkcs8.as_ref()).unwrap();
        let w2_payload = warrant_v2.signing_payload_bytes().unwrap();
        warrant_v2.root_signature.signature_hex =
            hex_lower(root_pair_v2.sign(&w2_payload).as_ref());

        let v3_digest = SignedReleaseCertificationV3::signing_payload_digest(
            &warrant_v2,
            2_500,
            1_050_000,
            &cert_v2.statement,
        )
        .unwrap();
        let cert_v3 = SignedReleaseCertificationV3 {
            schema: RELEASE_CERTIFICATION_V3_SCHEMA.to_string(),
            warrant: warrant_v2.clone(),
            delegation_generation: 2_500,
            certified_at_ms: 1_050_000,
            statement: cert_v2.statement.clone(),
            delegated_signature: ReleaseCertificationSignature {
                algorithm: ED25519_ALGORITHM.to_string(),
                signature_hex: hex_lower(del_pair.sign(v3_digest.as_bytes()).as_ref()),
            },
        };
        let v3_bytes = cert_v3.canonical_bytes().unwrap();
        match ReleaseCertificationEnvelope::from_canonical_bytes(&v3_bytes).unwrap() {
            ReleaseCertificationEnvelope::V3(v3) => v3.verify_signatures(&trust).unwrap(),
            _ => panic!("expected V3 envelope"),
        }
        assert!(
            SignedReleaseCertificationV3::signing_payload_digest(
                &warrant_v2,
                2_500,
                1_000_000 + 432_000_001,
                &cert_v2.statement,
            )
            .is_err()
        );
    }
}
