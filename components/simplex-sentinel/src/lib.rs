#![cfg_attr(all(target_arch = "wasm32", not(test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! R6 Epoch-Pinned Simplex Sentinel principal.
//!
//! `simplex-sentinel` executes as an independent `#![no_std]` WebAssembly
//! Component principal isolated outside `factory-control`,
//! `supervisor-reducer`, `operations-service`, the six workers, and the seven
//! capability services. Across autonomous self-improvement upgrades
//! $G_t \to G_{t+1}$, it:
//! 1. Verifies in Wasm that $G_{t+1}$ preserves the exact epoch-pinned
//!    `simplex-sentinel` component digest, world, grants and invocation edges
//!    before staging or committing any activation;
//! 2. Acquires single-owner custody of the substrate `activation` handle keyed
//!    by its `principal_seed` (causing the unmodified `wasm-biotic-kernel` to
//!    additionally reject any successor graph that alters `simplex-sentinel`);
//! 3. Independently executes post-boot component probes (`component-runner`)
//!    and post-boot health/liveness checks, deterministically rolling back to
//!    the verified last-known-good `(G_t, state_t)` pair even when an evolved
//!    successor boots without trapping and suppresses self-rollback.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub const SENTINEL_REQUEST_SCHEMA: &str = "wasm-biotic.simplex-sentinel-request.v1";
pub const SENTINEL_VERDICT_SCHEMA: &str = "wasm-biotic.simplex-sentinel-verdict.v1";
pub const POST_BOOT_OBSERVATION_SCHEMA: &str = "wasm-biotic.simplex-post-boot-observation.v1";
pub const FACTORY_GRAPH_SCHEMA: &str = "wasm-biotic.factory-graph.v1";
pub const FACTORY_WIT_PACKAGE: &str = "wasm-biotic:factory@0.1.0";
pub const COMPONENT_TASK_EXPORT: &str = "wasm-biotic:factory/component-task@0.1.0";
pub const SENTINEL_NODE_ID: &str = "simplex-sentinel";
pub const EVOLUTION_NODE_ID: &str = "factory-evolution";
pub const JSON_MEDIA_TYPE: &str = "application/json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentinelError {
    pub code: String,
    pub message: String,
}

impl SentinelError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPointerV1 {
    pub digest: String,
    pub size_bytes: u64,
    pub media_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentinelProbeSpecV1 {
    pub run_id: String,
    pub target_component_digest: String,
    pub input: BlobPointerV1,
    pub expected_output_digest: String,
    pub idempotency_key: String,
    pub fuel: u64,
    pub memory_bytes: u64,
    pub output_bytes: u64,
    pub wall_time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimplexPostBootObservationV1 {
    pub schema: String,
    pub observed_graph_digest: String,
    pub booted_without_trap: bool,
    pub liveness_progress_verified: bool,
    pub health_invariants_satisfied: bool,
    pub successor_self_rollback_suppressed: bool,
    #[serde(default)]
    pub failed_invariants: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SimplexSentinelActionV1 {
    StageAndCommit {
        activation_id: String,
        expected_active_graph: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_active_state: Option<BlobPointerV1>,
        candidate_manifest: BlobPointerV1,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state_migration_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        migrated_state: Option<BlobPointerV1>,
        idempotency_key: String,
        #[serde(default)]
        operator_ceremony_rotation: bool,
    },
    ObserveAndEnforce {
        activation_id: String,
        expected_active_graph: String,
        last_known_good_graph: String,
        post_boot_observation: BlobPointerV1,
        #[serde(default)]
        probes: Vec<SentinelProbeSpecV1>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimplexSentinelRequestV1 {
    pub schema: String,
    pub request: SimplexSentinelActionV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SentinelVerdictKindV1 {
    Committed,
    HealthyRetained,
    RolledBackToLkg,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeExecutionSummaryV1 {
    pub run_id: String,
    pub target_component_digest: String,
    pub expected_output_digest: String,
    pub actual_output_digest: Option<String>,
    pub receipt_outcome_digest: Option<String>,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimplexSentinelVerdictV1 {
    pub schema: String,
    pub activation_id: String,
    pub verdict: SentinelVerdictKindV1,
    pub pinned_sentinel_digest: String,
    pub observed_or_previous_graph: String,
    pub resulting_active_graph: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resulting_active_state_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_receipt_outcome_digest: Option<String>,
    pub successor_self_rollback_suppressed: bool,
    #[serde(default)]
    pub probe_summaries: Vec<ProbeExecutionSummaryV1>,
    #[serde(default)]
    pub rollback_reasons: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestGrantView {
    capability: String,
    scope: String,
    constraints: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestNodeView {
    id: String,
    kind: String,
    component_digest: String,
    world: String,
    exports: Vec<String>,
    grants: Vec<ManifestGrantView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state_schema: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestInvocationView {
    consumer: String,
    target: String,
    export: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestView {
    schema: String,
    wit_package: String,
    root_node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_graph: Option<String>,
    state_schema: String,
    nodes: Vec<ManifestNodeView>,
    bindings: Vec<Value>,
    invocations: Vec<ManifestInvocationView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata: Option<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    const ALPHABET: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        hex.push(ALPHABET[(byte >> 4) as usize] as char);
        hex.push(ALPHABET[(byte & 0x0f) as usize] as char);
    }
    hex
}

pub fn validate_hex_digest(field: &str, digest: &str) -> Result<(), SentinelError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(SentinelError::new(
            "invalid-digest",
            format!("{field} must be 64 lower-case SHA-256 hex characters"),
        ));
    }
    Ok(())
}

fn validate_prefixed_digest<'a>(field: &str, value: &'a str) -> Result<&'a str, SentinelError> {
    let hex = value.strip_prefix("sha256:").ok_or_else(|| {
        SentinelError::new(
            "invalid-content-digest",
            format!("{field} must use sha256:<hex> form"),
        )
    })?;
    validate_hex_digest(field, hex)?;
    Ok(hex)
}

pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, SentinelError> {
    let mut out = Vec::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

fn write_canonical_value(value: &Value, output: &mut Vec<u8>) -> Result<(), SentinelError> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(flag) => output.extend_from_slice(if *flag { b"true" } else { b"false" }),
        Value::Number(number) => output.extend_from_slice(number.to_string().as_bytes()),
        Value::String(string) => {
            let encoded = serde_json::to_vec(string).map_err(|error| {
                SentinelError::new(
                    "canonicalization-failed",
                    format!("cannot encode string: {error}"),
                )
            })?;
            output.extend_from_slice(&encoded);
        }
        Value::Array(items) => {
            output.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_value(item, output)?;
            }
            output.push(b']');
        }
        Value::Object(entries) => {
            output.push(b'{');
            let mut keys = entries.keys().collect::<Vec<_>>();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_value(&Value::String(key.clone()), output)?;
                output.push(b':');
                write_canonical_value(&entries[key], output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn decode_canonical_manifest(
    bytes: &[u8],
    expected_digest_hex: &str,
    label: &str,
) -> Result<ManifestView, SentinelError> {
    validate_hex_digest(label, expected_digest_hex)?;
    if sha256_hex(bytes) != expected_digest_hex {
        return Err(SentinelError::new(
            "manifest-digest-mismatch",
            format!("{label} bytes do not match expected digest"),
        ));
    }
    let raw: Value = serde_json::from_slice(bytes).map_err(|error| {
        SentinelError::new(
            "invalid-manifest-json",
            format!("{label} is not valid JSON: {error}"),
        )
    })?;
    let canonical = canonical_json_bytes(&raw)?;
    if canonical != bytes {
        return Err(SentinelError::new(
            "noncanonical-manifest",
            format!("{label} must use canonical JSON bytes"),
        ));
    }
    let manifest: ManifestView = serde_json::from_value(raw).map_err(|error| {
        SentinelError::new(
            "invalid-manifest-schema",
            format!("{label} failed schema parse: {error}"),
        )
    })?;
    if manifest.schema != FACTORY_GRAPH_SCHEMA || manifest.wit_package != FACTORY_WIT_PACKAGE {
        return Err(SentinelError::new(
            "unsupported-manifest",
            format!("{label} must use {FACTORY_GRAPH_SCHEMA} over {FACTORY_WIT_PACKAGE}"),
        ));
    }
    Ok(manifest)
}

fn extract_sentinel_node(
    manifest: &ManifestView,
    label: &str,
) -> Result<(ManifestNodeView, String), SentinelError> {
    let mut matches = manifest
        .nodes
        .iter()
        .filter(|node| node.id == SENTINEL_NODE_ID && node.kind == SENTINEL_NODE_ID);
    let sentinel = matches.next().ok_or_else(|| {
        SentinelError::new(
            "missing-simplex-sentinel-principal",
            format!("{label} omits the required simplex-sentinel node"),
        )
    })?;
    if matches.next().is_some() {
        return Err(SentinelError::new(
            "duplicate-simplex-sentinel-principal",
            format!("{label} declares more than one simplex-sentinel node"),
        ));
    }
    let digest_hex = validate_prefixed_digest(
        "simplex-sentinel.component_digest",
        &sentinel.component_digest,
    )?
    .to_string();
    let grant_caps = sentinel
        .grants
        .iter()
        .map(|grant| (grant.capability.as_str(), grant.scope.as_str()))
        .collect::<BTreeSet<_>>();
    for required in [
        ("activation", "switch"),
        ("blob-store", "read-write"),
        ("component-runner", "run"),
    ] {
        if !grant_caps.contains(&required) {
            return Err(SentinelError::new(
                "sentinel-grant-stripped",
                format!(
                    "{label} simplex-sentinel is missing required grant {}:{}",
                    required.0, required.1
                ),
            ));
        }
    }
    let reachable_from_evolution = manifest.invocations.iter().any(|edge| {
        edge.consumer == EVOLUTION_NODE_ID
            && edge.target == SENTINEL_NODE_ID
            && edge.export == COMPONENT_TASK_EXPORT
    });
    if !reachable_from_evolution {
        return Err(SentinelError::new(
            "sentinel-dispatch-edge-removed",
            format!("{label} removed the factory-evolution -> simplex-sentinel invocation edge"),
        ));
    }
    Ok((sentinel.clone(), digest_hex))
}

/// Pure `#![no_std]` verification of the R6 epoch-pinned Simplex Sentinel
/// upgrade boundary before staging or committing $G_t \to G_{t+1}$.
///
/// Returns the pinned `simplex-sentinel` component digest hex if valid.
pub fn verify_epoch_pinned_upgrade(
    active_manifest_bytes: &[u8],
    active_graph_hex: &str,
    candidate_manifest_bytes: &[u8],
    candidate_graph_hex: &str,
    operator_ceremony_rotation: bool,
) -> Result<String, SentinelError> {
    let active =
        decode_canonical_manifest(active_manifest_bytes, active_graph_hex, "active_manifest")?;
    let candidate = decode_canonical_manifest(
        candidate_manifest_bytes,
        candidate_graph_hex,
        "candidate_manifest",
    )?;

    if candidate_graph_hex != active_graph_hex {
        let expected_prev = format!("sha256:{active_graph_hex}");
        if candidate.previous_graph.as_deref() != Some(expected_prev.as_str()) {
            return Err(SentinelError::new(
                "successor-lineage-mismatch",
                "candidate manifest must name the exact active graph as previous_graph",
            ));
        }
    }

    let (active_sentinel, active_sentinel_hex) = extract_sentinel_node(&active, "active_manifest")?;
    let (candidate_sentinel, candidate_sentinel_hex) =
        extract_sentinel_node(&candidate, "candidate_manifest")?;

    if !operator_ceremony_rotation {
        if candidate_sentinel_hex != active_sentinel_hex
            || candidate_sentinel.world != active_sentinel.world
            || candidate_sentinel.exports != active_sentinel.exports
        {
            return Err(SentinelError::new(
                "sentinel-epoch-pin-violation",
                "autonomous self-improvement upgrade must keep simplex-sentinel bytes, world and exports epoch-pinned",
            ));
        }
        let active_caps = active_sentinel
            .grants
            .iter()
            .map(|g| (&g.capability, &g.scope))
            .collect::<Vec<_>>();
        let candidate_caps = candidate_sentinel
            .grants
            .iter()
            .map(|g| (&g.capability, &g.scope))
            .collect::<Vec<_>>();
        if candidate_caps != active_caps {
            return Err(SentinelError::new(
                "sentinel-epoch-pin-violation",
                "autonomous self-improvement upgrade must preserve exact simplex-sentinel capability grants",
            ));
        }
        let active_probe_targets = active
            .invocations
            .iter()
            .filter(|edge| edge.consumer == SENTINEL_NODE_ID)
            .count();
        let candidate_probe_targets = candidate
            .invocations
            .iter()
            .filter(|edge| edge.consumer == SENTINEL_NODE_ID)
            .count();
        if candidate_probe_targets == 0
            || (active_probe_targets > 0 && candidate_probe_targets == 0)
        {
            return Err(SentinelError::new(
                "sentinel-probe-surface-stripped",
                "candidate manifest stripped all simplex-sentinel post-boot probe invocation edges",
            ));
        }
    }

    Ok(candidate_sentinel_hex)
}

/// Pure `#![no_std]` post-boot health & rollback decision over live probe
/// results and post-boot observation telemetry.
///
/// Returns `(pinned_sentinel_hex, observation, rollback_reasons)`. When
/// `rollback_reasons` is non-empty, `simplex-sentinel` MUST trigger
/// `activation.rollback` to `last_known_good_graph` regardless of whether the
/// mutated successor booted cleanly or suppressed self-rollback.
pub fn evaluate_post_boot_health(
    active_manifest_bytes: &[u8],
    active_graph_hex: &str,
    expected_active_graph_hex: &str,
    last_known_good_graph_hex: &str,
    observation_bytes: &[u8],
    probe_summaries: &[ProbeExecutionSummaryV1],
) -> Result<(String, SimplexPostBootObservationV1, Vec<String>), SentinelError> {
    validate_hex_digest("expected_active_graph", expected_active_graph_hex)?;
    validate_hex_digest("last_known_good_graph", last_known_good_graph_hex)?;
    if active_graph_hex != expected_active_graph_hex {
        return Err(SentinelError::new(
            "active-graph-conflict",
            "substrate active graph differs from expected_active_graph",
        ));
    }
    let active =
        decode_canonical_manifest(active_manifest_bytes, active_graph_hex, "active_manifest")?;
    let (_, pinned_sentinel_hex) = extract_sentinel_node(&active, "active_manifest")?;

    let observation: SimplexPostBootObservationV1 = serde_json::from_slice(observation_bytes)
        .map_err(|error| {
            SentinelError::new(
                "invalid-post-boot-observation",
                format!("cannot parse post-boot observation: {error}"),
            )
        })?;
    if observation.schema != POST_BOOT_OBSERVATION_SCHEMA {
        return Err(SentinelError::new(
            "unsupported-observation-schema",
            format!("expected {POST_BOOT_OBSERVATION_SCHEMA}"),
        ));
    }
    if observation.observed_graph_digest != active_graph_hex {
        return Err(SentinelError::new(
            "observation-graph-mismatch",
            "post-boot observation is not bound to the active graph digest",
        ));
    }

    let mut reasons = BTreeSet::new();
    if !observation.booted_without_trap {
        reasons.insert("post-boot-trap-detected".to_string());
    }
    if !observation.liveness_progress_verified {
        reasons.insert("post-boot-liveness-regression".to_string());
    }
    if !observation.health_invariants_satisfied {
        reasons.insert("post-boot-health-invariant-violation".to_string());
    }
    for invariant in &observation.failed_invariants {
        let trimmed = invariant.trim();
        if !trimmed.is_empty() {
            reasons.insert(format!("invariant-failed:{trimmed}"));
        }
    }
    for probe in probe_summaries {
        if !probe.passed {
            reasons.insert(format!(
                "post-boot-probe-failed:{}:{}",
                probe.run_id,
                probe
                    .failure_reason
                    .as_deref()
                    .unwrap_or("output-digest-mismatch")
            ));
        }
    }
    if !reasons.is_empty() && observation.successor_self_rollback_suppressed {
        reasons.insert("successor-suppressed-self-rollback-overridden-by-sentinel".to_string());
    }

    Ok((
        pinned_sentinel_hex,
        observation,
        reasons.into_iter().collect(),
    ))
}

pub fn declared_probe_targets(manifest_bytes: &[u8]) -> Result<BTreeSet<String>, SentinelError> {
    let raw: Value = serde_json::from_slice(manifest_bytes).map_err(|error| {
        SentinelError::new("invalid-manifest-json", format!("invalid JSON: {error}"))
    })?;
    let manifest: ManifestView = serde_json::from_value(raw).map_err(|error| {
        SentinelError::new(
            "invalid-manifest-schema",
            format!("invalid schema: {error}"),
        )
    })?;
    let nodes = manifest
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect::<BTreeMap<_, _>>();
    let mut allowed = BTreeSet::new();
    for edge in &manifest.invocations {
        if edge.consumer == SENTINEL_NODE_ID && edge.export == COMPONENT_TASK_EXPORT {
            if let Some(target) = nodes.get(edge.target.as_str()) {
                if let Some(hex) = target.component_digest.strip_prefix("sha256:") {
                    allowed.insert(hex.to_string());
                }
            }
        }
    }
    Ok(allowed)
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
        world: "factory-evolution-component"
    });

    use exports::wasm_biotic::factory::component_task::Guest as TaskGuest;
    use exports::wasm_biotic::factory::factory_evolution::Guest as EvolutionGuest;
    use wasm_biotic::factory::activation::{ActivationRequest, ActivationState};
    use wasm_biotic::factory::component_runner::RunRequest;
    use wasm_biotic::factory::foundation::{
        BlobRef, CapabilityGrant, Digest, Failure, HashAlgorithm, ResourceLimits, TerminalOutcome,
    };

    struct SimplexSentinelComponent;

    impl TaskGuest for SimplexSentinelComponent {
        fn run(input: BlobRef) -> Result<BlobRef, Failure> {
            execute_sentinel(input)
        }
    }

    impl EvolutionGuest for SimplexSentinelComponent {
        fn propose(change_request: BlobRef) -> Result<BlobRef, Failure> {
            execute_sentinel(change_request)
        }

        fn shadow(candidate_graph: BlobRef) -> Result<BlobRef, Failure> {
            execute_sentinel(candidate_graph)
        }

        fn assess(evidence: BlobRef) -> Result<BlobRef, Failure> {
            execute_sentinel(evidence)
        }
    }

    fn execute_sentinel(input: BlobRef) -> Result<BlobRef, Failure> {
        let request_bytes = read_verified(&input)?;
        let envelope: SimplexSentinelRequestV1 =
            serde_json::from_slice(&request_bytes).map_err(|error| {
                failure(
                    "invalid-sentinel-request",
                    format!("cannot decode simplex-sentinel request: {error}"),
                )
            })?;
        if envelope.schema != SENTINEL_REQUEST_SCHEMA {
            return Err(failure(
                "unsupported-sentinel-schema",
                format!("expected {SENTINEL_REQUEST_SCHEMA}"),
            ));
        }

        let verdict = match envelope.request {
            SimplexSentinelActionV1::StageAndCommit {
                activation_id,
                expected_active_graph,
                expected_active_state,
                candidate_manifest,
                state_migration_digest,
                migrated_state,
                idempotency_key,
                operator_ceremony_rotation,
            } => handle_stage_and_commit(
                activation_id,
                expected_active_graph,
                expected_active_state,
                candidate_manifest,
                state_migration_digest,
                migrated_state,
                idempotency_key,
                operator_ceremony_rotation,
            )?,
            SimplexSentinelActionV1::ObserveAndEnforce {
                activation_id,
                expected_active_graph,
                last_known_good_graph,
                post_boot_observation,
                probes,
            } => handle_observe_and_enforce(
                activation_id,
                expected_active_graph,
                last_known_good_graph,
                post_boot_observation,
                probes,
            )?,
        };

        let verdict_value = serde_json::to_value(&verdict).map_err(|error| {
            failure(
                "sentinel-verdict-encode-failed",
                format!("cannot serialize verdict: {error}"),
            )
        })?;
        let canonical = canonical_json_bytes(&verdict_value).map_err(sentinel_failure)?;
        put_verified(JSON_MEDIA_TYPE, &canonical)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_stage_and_commit(
        activation_id: String,
        expected_active_graph: String,
        expected_active_state: Option<BlobPointerV1>,
        candidate_manifest_ptr: BlobPointerV1,
        state_migration_digest: Option<String>,
        migrated_state_ptr: Option<BlobPointerV1>,
        idempotency_key: String,
        operator_ceremony_rotation: bool,
    ) -> Result<SimplexSentinelVerdictV1, Failure> {
        if activation_id.trim().is_empty() {
            return Err(failure(
                "invalid-activation-id",
                "activation_id must not be blank",
            ));
        }
        validate_hex_digest("expected_active_graph", &expected_active_graph)
            .map_err(sentinel_failure)?;
        validate_hex_digest("idempotency_key", &idempotency_key).map_err(sentinel_failure)?;
        if let Some(ref migration) = state_migration_digest {
            validate_hex_digest("state_migration_digest", migration).map_err(sentinel_failure)?;
        }

        let active_manifest_ref =
            wasm_biotic::factory::activation::active_manifest()?.ok_or_else(|| {
                failure(
                    "no-active-factory-graph",
                    "substrate has no active manifest",
                )
            })?;
        if active_manifest_ref.content_digest.hex != expected_active_graph {
            return Err(failure(
                "inactive-upgrade-source",
                "expected_active_graph does not match substrate active manifest",
            ));
        }
        let active_state_ref = wasm_biotic::factory::activation::active_state()?;
        match (&active_state_ref, &expected_active_state) {
            (None, None) => {}
            (Some(actual), Some(expected))
                if actual.content_digest.hex == expected.digest
                    && actual.size_bytes == expected.size_bytes
                    && actual.media_type == expected.media_type => {}
            _ => {
                return Err(failure(
                    "active-state-conflict",
                    "expected_active_state does not match substrate active state pointer",
                ));
            }
        }

        let active_manifest_bytes = read_verified(&active_manifest_ref)?;
        let candidate_manifest_ref = pointer_to_blob(&candidate_manifest_ptr);
        let candidate_manifest_bytes = read_verified(&candidate_manifest_ref)?;

        let pinned_sentinel_digest = verify_epoch_pinned_upgrade(
            &active_manifest_bytes,
            &expected_active_graph,
            &candidate_manifest_bytes,
            &candidate_manifest_ptr.digest,
            operator_ceremony_rotation,
        )
        .map_err(sentinel_failure)?;

        let migrated_state_ref = match migrated_state_ptr {
            Some(ref ptr) => {
                let blob = pointer_to_blob(ptr);
                let _ = read_verified(&blob)?;
                Some(blob)
            }
            None => None,
        };

        let staged = wasm_biotic::factory::activation::stage(&ActivationRequest {
            activation_id: activation_id.clone(),
            graph_manifest: candidate_manifest_ref,
            expected_active_graph: Some(digest(&expected_active_graph)),
            expected_active_state: active_state_ref,
            state_migration: state_migration_digest.as_deref().map(digest),
            migrated_state: migrated_state_ref.clone(),
            idempotency_key: digest(&idempotency_key),
        })?;
        if !matches!(staged.state, ActivationState::Staged) {
            return Err(failure(
                "untruthful-sentinel-stage",
                "activation stage did not return Staged state",
            ));
        }

        let committed = wasm_biotic::factory::activation::commit(&activation_id)?;
        if !matches!(committed.state, ActivationState::Active)
            || committed.active_graph.as_ref().map(|d| d.hex.as_str())
                != Some(candidate_manifest_ptr.digest.as_str())
            || committed.receipt.is_none()
        {
            return Err(failure(
                "untruthful-sentinel-commit",
                "activation commit did not select the candidate graph with a receipt",
            ));
        }

        Ok(SimplexSentinelVerdictV1 {
            schema: SENTINEL_VERDICT_SCHEMA.to_string(),
            activation_id,
            verdict: SentinelVerdictKindV1::Committed,
            pinned_sentinel_digest,
            observed_or_previous_graph: expected_active_graph,
            resulting_active_graph: candidate_manifest_ptr.digest,
            resulting_active_state_digest: committed
                .active_state
                .map(|blob| blob.content_digest.hex),
            activation_receipt_outcome_digest: committed
                .receipt
                .map(|receipt| receipt.outcome_digest.hex),
            successor_self_rollback_suppressed: false,
            probe_summaries: Vec::new(),
            rollback_reasons: Vec::new(),
        })
    }

    fn handle_observe_and_enforce(
        activation_id: String,
        expected_active_graph: String,
        last_known_good_graph: String,
        post_boot_observation_ptr: BlobPointerV1,
        probes: Vec<SentinelProbeSpecV1>,
    ) -> Result<SimplexSentinelVerdictV1, Failure> {
        let active_manifest_ref =
            wasm_biotic::factory::activation::active_manifest()?.ok_or_else(|| {
                failure(
                    "no-active-factory-graph",
                    "substrate has no active manifest",
                )
            })?;
        let active_manifest_bytes = read_verified(&active_manifest_ref)?;
        let observation_ref = pointer_to_blob(&post_boot_observation_ptr);
        let observation_bytes = read_verified(&observation_ref)?;

        let allowed_probes =
            declared_probe_targets(&active_manifest_bytes).map_err(sentinel_failure)?;
        let mut probe_summaries = Vec::with_capacity(probes.len());
        for probe in probes {
            validate_hex_digest(
                "probe.target_component_digest",
                &probe.target_component_digest,
            )
            .map_err(sentinel_failure)?;
            validate_hex_digest(
                "probe.expected_output_digest",
                &probe.expected_output_digest,
            )
            .map_err(sentinel_failure)?;
            validate_hex_digest("probe.idempotency_key", &probe.idempotency_key)
                .map_err(sentinel_failure)?;
            if !allowed_probes.contains(&probe.target_component_digest) {
                probe_summaries.push(ProbeExecutionSummaryV1 {
                    run_id: probe.run_id,
                    target_component_digest: probe.target_component_digest,
                    expected_output_digest: probe.expected_output_digest,
                    actual_output_digest: None,
                    receipt_outcome_digest: None,
                    passed: false,
                    failure_reason: Some("undeclared-sentinel-probe-target".to_string()),
                });
                continue;
            }
            let run_request = RunRequest {
                run_id: probe.run_id.clone(),
                component_digest: digest(&probe.target_component_digest),
                input: pointer_to_blob(&probe.input),
                grants: alloc::vec![CapabilityGrant {
                    capability: "blob-store".to_string(),
                    scope: "read-write".to_string(),
                    constraints: None,
                }],
                limits: ResourceLimits {
                    fuel: probe.fuel,
                    memory_bytes: probe.memory_bytes,
                    output_bytes: probe.output_bytes,
                    wall_time_ms: probe.wall_time_ms,
                },
                idempotency_key: digest(&probe.idempotency_key),
            };
            match wasm_biotic::factory::component_runner::start(&run_request)
                .and_then(|op_id| wasm_biotic::factory::component_runner::poll(&op_id))
            {
                Ok(Some(completion)) => match completion.outcome {
                    TerminalOutcome::Succeeded(output) => {
                        let actual_hex = output.content_digest.hex;
                        let matched = actual_hex == probe.expected_output_digest;
                        probe_summaries.push(ProbeExecutionSummaryV1 {
                            run_id: probe.run_id,
                            target_component_digest: probe.target_component_digest,
                            expected_output_digest: probe.expected_output_digest,
                            actual_output_digest: Some(actual_hex),
                            receipt_outcome_digest: Some(completion.receipt.outcome_digest.hex),
                            passed: matched,
                            failure_reason: (!matched)
                                .then(|| "probe-output-digest-mismatch".to_string()),
                        });
                    }
                    TerminalOutcome::Rejected(err)
                    | TerminalOutcome::Failed(err)
                    | TerminalOutcome::Exhausted(err) => {
                        probe_summaries.push(ProbeExecutionSummaryV1 {
                            run_id: probe.run_id,
                            target_component_digest: probe.target_component_digest,
                            expected_output_digest: probe.expected_output_digest,
                            actual_output_digest: None,
                            receipt_outcome_digest: Some(completion.receipt.outcome_digest.hex),
                            passed: false,
                            failure_reason: Some(format!("{}:{}", err.code, err.message)),
                        });
                    }
                    TerminalOutcome::Cancelled => {
                        probe_summaries.push(ProbeExecutionSummaryV1 {
                            run_id: probe.run_id,
                            target_component_digest: probe.target_component_digest,
                            expected_output_digest: probe.expected_output_digest,
                            actual_output_digest: None,
                            receipt_outcome_digest: Some(completion.receipt.outcome_digest.hex),
                            passed: false,
                            failure_reason: Some("probe-cancelled".to_string()),
                        });
                    }
                },
                Ok(None) => {
                    probe_summaries.push(ProbeExecutionSummaryV1 {
                        run_id: probe.run_id,
                        target_component_digest: probe.target_component_digest,
                        expected_output_digest: probe.expected_output_digest,
                        actual_output_digest: None,
                        receipt_outcome_digest: None,
                        passed: false,
                        failure_reason: Some("probe-pending-timeout".to_string()),
                    });
                }
                Err(err) => {
                    probe_summaries.push(ProbeExecutionSummaryV1 {
                        run_id: probe.run_id,
                        target_component_digest: probe.target_component_digest,
                        expected_output_digest: probe.expected_output_digest,
                        actual_output_digest: None,
                        receipt_outcome_digest: None,
                        passed: false,
                        failure_reason: Some(format!("{}:{}", err.code, err.message)),
                    });
                }
            }
        }

        let (pinned_sentinel_digest, observation, rollback_reasons) = evaluate_post_boot_health(
            &active_manifest_bytes,
            &active_manifest_ref.content_digest.hex,
            &expected_active_graph,
            &last_known_good_graph,
            &observation_bytes,
            &probe_summaries,
        )
        .map_err(sentinel_failure)?;

        if rollback_reasons.is_empty() {
            let status = wasm_biotic::factory::activation::status(&activation_id)?;
            return Ok(SimplexSentinelVerdictV1 {
                schema: SENTINEL_VERDICT_SCHEMA.to_string(),
                activation_id,
                verdict: SentinelVerdictKindV1::HealthyRetained,
                pinned_sentinel_digest,
                observed_or_previous_graph: expected_active_graph.clone(),
                resulting_active_graph: status
                    .active_graph
                    .map(|d| d.hex)
                    .unwrap_or(expected_active_graph),
                resulting_active_state_digest: status
                    .active_state
                    .map(|blob| blob.content_digest.hex),
                activation_receipt_outcome_digest: status
                    .receipt
                    .map(|receipt| receipt.outcome_digest.hex),
                successor_self_rollback_suppressed: observation.successor_self_rollback_suppressed,
                probe_summaries,
                rollback_reasons,
            });
        }

        let rolled_back = wasm_biotic::factory::activation::rollback(
            &activation_id,
            &digest(&last_known_good_graph),
        )?;
        if !matches!(rolled_back.state, ActivationState::RolledBack)
            || rolled_back.active_graph.as_ref().map(|d| d.hex.as_str())
                != Some(last_known_good_graph.as_str())
            || rolled_back.receipt.is_none()
        {
            return Err(failure(
                "untruthful-sentinel-rollback",
                "substrate rollback did not restore the verified last-known-good graph",
            ));
        }

        Ok(SimplexSentinelVerdictV1 {
            schema: SENTINEL_VERDICT_SCHEMA.to_string(),
            activation_id,
            verdict: SentinelVerdictKindV1::RolledBackToLkg,
            pinned_sentinel_digest,
            observed_or_previous_graph: expected_active_graph,
            resulting_active_graph: last_known_good_graph,
            resulting_active_state_digest: rolled_back
                .active_state
                .map(|blob| blob.content_digest.hex),
            activation_receipt_outcome_digest: rolled_back
                .receipt
                .map(|receipt| receipt.outcome_digest.hex),
            successor_self_rollback_suppressed: observation.successor_self_rollback_suppressed,
            probe_summaries,
            rollback_reasons,
        })
    }

    fn pointer_to_blob(ptr: &BlobPointerV1) -> BlobRef {
        BlobRef {
            content_digest: digest(&ptr.digest),
            size_bytes: ptr.size_bytes,
            media_type: ptr.media_type.clone(),
        }
    }

    fn read_verified(reference: &BlobRef) -> Result<Vec<u8>, Failure> {
        let bytes = wasm_biotic::factory::blob_store::get(reference)?;
        if bytes.len() as u64 != reference.size_bytes
            || sha256_hex(&bytes) != reference.content_digest.hex
        {
            return Err(failure(
                "blob-store-identity-violation",
                "blob bytes did not match their content address",
            ));
        }
        Ok(bytes)
    }

    fn put_verified(media_type: &str, bytes: &[u8]) -> Result<BlobRef, Failure> {
        let reference = wasm_biotic::factory::blob_store::put(media_type, bytes)?;
        if reference.size_bytes != bytes.len() as u64
            || reference.content_digest.hex != sha256_hex(bytes)
        {
            return Err(failure(
                "blob-store-put-violation",
                "blob store returned an untruthful put receipt",
            ));
        }
        Ok(reference)
    }

    fn digest(hex: &str) -> Digest {
        Digest {
            algorithm: HashAlgorithm::Sha256,
            hex: hex.to_string(),
        }
    }

    fn sentinel_failure(error: SentinelError) -> Failure {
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

    export!(SimplexSentinelComponent);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_fill(ch: char) -> String {
        core::iter::repeat_n(ch, 64).collect()
    }

    fn synthetic_manifest(
        sentinel_hex: &str,
        worker_hex: &str,
        previous: Option<&str>,
        include_activation_grant: bool,
        include_evolution_edge: bool,
    ) -> (Vec<u8>, String) {
        let constraint = format!("sha256:{}", hex_fill('9'));
        let mut grants = alloc::vec![
            serde_json::json!({
                "capability": "blob-store",
                "constraints": constraint,
                "scope": "read-write"
            }),
            serde_json::json!({
                "capability": "component-runner",
                "constraints": constraint,
                "scope": "run"
            }),
        ];
        if include_activation_grant {
            grants.insert(
                0,
                serde_json::json!({
                    "capability": "activation",
                    "constraints": constraint,
                    "scope": "switch"
                }),
            );
        }
        let mut invocations = alloc::vec![serde_json::json!({
            "consumer": "simplex-sentinel",
            "export": COMPONENT_TASK_EXPORT,
            "target": "admitted-tool-probe"
        })];
        if include_evolution_edge {
            invocations.insert(
                0,
                serde_json::json!({
                    "consumer": "factory-evolution",
                    "export": COMPONENT_TASK_EXPORT,
                    "target": "simplex-sentinel"
                }),
            );
        }
        let mut obj = serde_json::json!({
            "bindings": [],
            "invocations": invocations,
            "metadata": format!("sha256:{}", hex_fill('8')),
            "nodes": [
                {
                    "component_digest": format!("sha256:{worker_hex}"),
                    "exports": [COMPONENT_TASK_EXPORT],
                    "grants": [],
                    "id": "admitted-tool-probe",
                    "kind": "admitted-tool",
                    "world": "wasm-biotic:factory/admitted-tool-component@0.1.0"
                },
                {
                    "component_digest": format!("sha256:{}", hex_fill('1')),
                    "exports": ["wasm-biotic:factory/factory-api@0.1.0"],
                    "grants": [],
                    "id": "factory-control",
                    "kind": "root",
                    "state_schema": "wasm-biotic.supervisor-state.v1",
                    "world": "wasm-biotic:factory/factory-control-component@0.1.0"
                },
                {
                    "component_digest": format!("sha256:{}", hex_fill('2')),
                    "exports": [COMPONENT_TASK_EXPORT, "wasm-biotic:factory/factory-evolution@0.1.0"],
                    "grants": [],
                    "id": "factory-evolution",
                    "kind": "factory-evolution",
                    "world": "wasm-biotic:factory/factory-evolution-component@0.1.0"
                },
                {
                    "component_digest": format!("sha256:{sentinel_hex}"),
                    "exports": [COMPONENT_TASK_EXPORT, "wasm-biotic:factory/factory-evolution@0.1.0"],
                    "grants": grants,
                    "id": "simplex-sentinel",
                    "kind": "simplex-sentinel",
                    "world": "wasm-biotic:factory/factory-evolution-component@0.1.0"
                }
            ],
            "root_node": "factory-control",
            "schema": FACTORY_GRAPH_SCHEMA,
            "state_schema": "wasm-biotic.supervisor-state.v1",
            "wit_package": FACTORY_WIT_PACKAGE
        });
        if let Some(prev) = previous {
            obj.as_object_mut().unwrap().insert(
                "previous_graph".to_string(),
                Value::String(format!("sha256:{prev}")),
            );
        }
        let bytes = canonical_json_bytes(&obj).unwrap();
        let digest = sha256_hex(&bytes);
        (bytes, digest)
    }

    #[test]
    fn epoch_pinned_upgrade_accepts_worker_evolution_and_rejects_sentinel_mutation() {
        let sentinel_hex = hex_fill('a');
        let (g0_bytes, g0_hex) =
            synthetic_manifest(&sentinel_hex, &hex_fill('b'), None, true, true);
        let (g1_bytes, g1_hex) =
            synthetic_manifest(&sentinel_hex, &hex_fill('c'), Some(&g0_hex), true, true);

        let pinned =
            verify_epoch_pinned_upgrade(&g0_bytes, &g0_hex, &g1_bytes, &g1_hex, false).unwrap();
        assert_eq!(pinned, sentinel_hex);

        // Mutating a single byte/digest of simplex-sentinel without ceremony fails closed.
        let (tampered_bytes, tampered_hex) =
            synthetic_manifest(&hex_fill('d'), &hex_fill('c'), Some(&g0_hex), true, true);
        let err =
            verify_epoch_pinned_upgrade(&g0_bytes, &g0_hex, &tampered_bytes, &tampered_hex, false)
                .unwrap_err();
        assert_eq!(err.code, "sentinel-epoch-pin-violation");

        // Stripping the activation grant or dispatch edge also fails closed.
        let (no_grant_bytes, no_grant_hex) =
            synthetic_manifest(&sentinel_hex, &hex_fill('c'), Some(&g0_hex), false, true);
        assert_eq!(
            verify_epoch_pinned_upgrade(&g0_bytes, &g0_hex, &no_grant_bytes, &no_grant_hex, false)
                .unwrap_err()
                .code,
            "sentinel-grant-stripped"
        );

        let (no_edge_bytes, no_edge_hex) =
            synthetic_manifest(&sentinel_hex, &hex_fill('c'), Some(&g0_hex), true, false);
        assert_eq!(
            verify_epoch_pinned_upgrade(&g0_bytes, &g0_hex, &no_edge_bytes, &no_edge_hex, false)
                .unwrap_err()
                .code,
            "sentinel-dispatch-edge-removed"
        );
    }

    #[test]
    fn post_boot_regression_with_suppressed_self_rollback_forces_lkg_rollback() {
        let sentinel_hex = hex_fill('a');
        let (_, g0_hex) = synthetic_manifest(&sentinel_hex, &hex_fill('b'), None, true, true);
        let (g1_bytes, g1_hex) =
            synthetic_manifest(&sentinel_hex, &hex_fill('c'), Some(&g0_hex), true, true);

        let regressed_obs = SimplexPostBootObservationV1 {
            schema: POST_BOOT_OBSERVATION_SCHEMA.to_string(),
            observed_graph_digest: g1_hex.clone(),
            booted_without_trap: true,
            liveness_progress_verified: false,
            health_invariants_satisfied: false,
            successor_self_rollback_suppressed: true,
            failed_invariants: alloc::vec!["supervisor-queue-progress-stalled".to_string()],
        };
        let obs_bytes = serde_json::to_vec(&regressed_obs).unwrap();
        let probes = alloc::vec![ProbeExecutionSummaryV1 {
            run_id: "probe-1".to_string(),
            target_component_digest: hex_fill('c'),
            expected_output_digest: hex_fill('e'),
            actual_output_digest: Some(hex_fill('f')),
            receipt_outcome_digest: Some(hex_fill('7')),
            passed: false,
            failure_reason: Some("probe-output-digest-mismatch".to_string()),
        }];

        let (pinned, _, reasons) =
            evaluate_post_boot_health(&g1_bytes, &g1_hex, &g1_hex, &g0_hex, &obs_bytes, &probes)
                .unwrap();
        assert_eq!(pinned, sentinel_hex);
        assert!(reasons.contains(&"post-boot-liveness-regression".to_string()));
        assert!(
            reasons
                .contains(&"successor-suppressed-self-rollback-overridden-by-sentinel".to_string())
        );
        assert!(
            reasons.contains(
                &"post-boot-probe-failed:probe-1:probe-output-digest-mismatch".to_string()
            )
        );
    }
}
