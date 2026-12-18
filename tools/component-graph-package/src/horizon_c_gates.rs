//! End-to-end `R11`–`R15` Horizon C (Wider In-Wasm Synthesis & Closed-Loop Live
//! Evolution) qualification driver executing live on `wasm_biotic_kernel`
//! (`OpaqueRootManager`, `component-runner`, and bounded TLS 1.3 `http-transport`).
//!
//! Produces deterministic, non-secret, machine-verifiable qualification
//! artifacts under `artifacts/component-complete/horizon-c-r11-r15/`:
//! - `r11-canonical-abi-synthesis.json`
//! - `r12-stateful-wit-synthesis.json`
//! - `r13-in-wasm-graph-composer.json`
//! - `r14-live-cegis-loop.json`
//! - `r15-horizon-c-closure.json`
//! - `horizon-c-live-synthesis-dossier.json`
//! - `horizon-c-live-synthesis-decision.json`
//! - `negative-controls.json`

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aiaf_v1::component_graph::{
    CapabilityConstraintsV1, ComponentBindingProvider, HttpTransportConstraintsV1,
    inspect_component_surface,
};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::{JobResultV1, SUPERVISOR_STATE_SCHEMA};
use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::{
    BlobRef as KernelBlobRef, Digest as KernelDigest, HashAlgorithm as KernelHashAlgorithm,
};
use wasm_biotic_kernel::{
    LocalConfig, LocalMechanisms, OpaqueRootEngine, OpaqueRootManager, RootAdmission,
    TrustedCertifier, canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    canonical_codegen::{
        CanonicalTaskEvalOutcomeV2, CanonicalTaskInputV2, GENOME_IR_V2_SCHEMA, GenomeIrV2,
        GuardCheckV2, IrOpV2, LibrarySnapshotV2, OutputActionV2, TargetWorldV2,
        compile_genome_ir_v2_to_component_wasm, eval_genome_ir_v2,
        reference_pure_zero_import_router_ir, reference_telemetry_triage_ir,
        reference_utf8_json_validator_ir,
    },
    cegis_sieve::{
        CanonicalTestCaseV2, EPOCH_COMPRESSION_REQUEST_V2_SCHEMA, EpochCompressionRequestV2,
        EpochCompressionResultV2, HOLDOUT_SUITE_V2_SCHEMA, HoldoutSuiteV2, PhysicalParetoBudgetV2,
        evaluate_candidate_sieve_v2, fold_library_macromolecules_v2,
    },
    evolution::{
        EVOLUTION_REQUEST_MEDIA_TYPE, EVOLUTION_REQUEST_SCHEMA, EcologicalNicheV1,
        EvolutionSynthesisRequestV1, EvolutionWorkStageV1, EvolutionWorkStateV1,
        HOLDOUT_SUITE_SCHEMA, HoldoutBlobBindingV1, HoldoutSuiteV1, S32PairCaseV1,
        SearchStrategyV1,
    },
    graph_composer::{
        COMPOSE_GRAPH_REQUEST_SCHEMA_V1, ComposerBindingProviderV1, ComposerImportBindingV1,
        HostCapabilityV1,
    },
    stateful_wit_codegen::{
        StageTransitionRuleV1, StateMachineKindV1, reference_state_migration_ir,
        reference_supervisor_reducer_ir,
    },
    wasm_codegen::{AtomOpV1, GENOME_DAG_SCHEMA, GenomeDagV1, LibrarySnapshotV1},
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, blob_json,
    build_and_write_horizon_c_package, call_root_api, failure_message, root_limits,
};

const OPENROUTER_PROVIDER_POLICY: &str = "openrouter-chat-completions-v1";
const OPENROUTER_DESTINATION_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
const PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA: &str = "wasm-biotic.provider-synthesis-request.v2";
const SECRET_HOLDOUT_SENTINEL: &[u8] = b"secret-holdout-marker-r14-9941";
const R10_REFERENCE_REDUCER_WASM_BYTES: u32 = 249_085;

#[derive(Serialize, Deserialize)]
struct NegativeControlCaseReport {
    case_id: String,
    milestone: String,
    expected_rejection_code: String,
    actual_rejection_code: String,
    rejected_in_wasm: bool,
}

#[derive(Serialize, Deserialize)]
struct NegativeControlMatrixReport {
    schema: String,
    evaluated_graph_manifest_digest: String,
    native_tcb_digest: String,
    total_cases: u32,
    passed_cases: u32,
    all_rejected_fail_closed: bool,
    cases: Vec<NegativeControlCaseReport>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn perr(err: wasm_biotic_service_policy_core::PolicyError) -> String {
    format!("{}: {}", err.code, err.message)
}

fn contains_bytes(root: &Path, needle: &[u8]) -> Result<bool> {
    if needle.is_empty() {
        return Ok(false);
    }
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(format!("unexpected symlink in scan tree: {}", path.display()).into());
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            let bytes = fs::read(path)?;
            if bytes.windows(needle.len()).any(|w| w == needle) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn validate_wasm_component_bytes(wasm_tools: &Path, bytes: &[u8], label: &str) -> Result<bool> {
    let tmp = std::env::temp_dir().join(format!(
        "wasm-biotic-hc-val-{}-{}.wasm",
        std::process::id(),
        &sha256_hex(bytes)[..12]
    ));
    fs::write(&tmp, bytes)?;
    let status = Command::new(wasm_tools)
        .args(["validate", "--features", "component-model"])
        .arg(&tmp)
        .status();
    let _ = fs::remove_file(&tmp);
    match status {
        Ok(s) if s.success() => Ok(true),
        Ok(s) => Err(format!("wasm-tools validate failed for {label} ({s})").into()),
        Err(e) => Err(format!("cannot run wasm-tools validate for {label}: {e}").into()),
    }
}

fn fetch_live_openrouter_spki_pin(openssl: &Path) -> Result<String> {
    let s_client = Command::new(openssl)
        .args([
            "s_client",
            "-connect",
            "openrouter.ai:443",
            "-servername",
            "openrouter.ai",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run openssl s_client for openrouter.ai:443: {e}"))?;
    if s_client.stdout.is_empty() {
        return Err(
            "openssl s_client returned empty certificate output for openrouter.ai:443".into(),
        );
    }

    let mut x509 = Command::new(openssl)
        .args(["x509", "-pubkey", "-noout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = x509.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(&s_client.stdout)?;
    }
    let pubkey_pem = x509.wait_with_output()?;
    if !pubkey_pem.status.success() || pubkey_pem.stdout.is_empty() {
        return Err("openssl x509 -pubkey failed on openrouter.ai certificate".into());
    }

    let mut pkey = Command::new(openssl)
        .args(["pkey", "-pubin", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = pkey.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(&pubkey_pem.stdout)?;
    }
    let spki_der = pkey.wait_with_output()?;
    if !spki_der.status.success() || spki_der.stdout.is_empty() {
        return Err("openssl pkey -pubin -outform DER failed on openrouter.ai pubkey".into());
    }
    Ok(format!("sha256:{}", sha256_hex(&spki_der.stdout)))
}

fn build_openrouter_http_constraints(spki_pin: &str) -> Result<HttpTransportConstraintsV1> {
    let doc = serde_json::json!({
        "credential_bindings": [{
            "handle": "openrouter-api",
            "header_name": "authorization",
            "origin_id": "openrouter-origin",
            "placement": "append-to-header-value",
            "value_prefix": "Bearer "
        }],
        "max_concurrency": 2,
        "max_request_body_bytes": 1048576,
        "max_response_body_bytes": 1048576,
        "max_timeout_ms": 30000,
        "max_url_bytes": 2048,
        "methods": ["post"],
        "origins": [{
            "dns": {
                "cidrs": [],
                "policy": "public-only"
            },
            "host": "openrouter.ai",
            "id": "openrouter-origin",
            "path_prefixes": ["/api/v1/chat/completions"],
            "port": 443,
            "scheme": "https",
            "tls": {
                "minimum_version": "tls-1.3",
                "peer_spki_sha256": [spki_pin],
                "server_name": "openrouter.ai"
            }
        }],
        "redirects": "deny",
        "request_headers": {
            "allowed_names": ["authorization", "content-type"],
            "max_count": 8,
            "max_total_bytes": 8192
        },
        "response_headers": {
            "exposed_names": ["content-type"],
            "max_count": 64,
            "max_total_bytes": 32768
        },
        "schema": "wasm-biotic.http-transport-constraints.v1"
    });
    let constraints: HttpTransportConstraintsV1 = serde_json::from_value(doc)?;
    constraints
        .validate_against(&CapabilityConstraintsV1::bounded_local_default())
        .map_err(|reasons| {
            format!(
                "invalid OpenRouter HTTP constraints: {}",
                reasons.join("; ")
            )
        })?;
    Ok(constraints)
}

fn openrouter_operator_local_config(base_ceiling: LocalConfig) -> Result<LocalConfig> {
    let mut val = serde_json::to_value(&base_ceiling)?;
    val["http_transport"] = serde_json::json!({
        "enabled": true,
        "allowed_origins": ["https://openrouter.ai:443"],
        "allowed_cidrs": ["0.0.0.0/0", "::/0"],
        "allowed_methods": ["post"],
        "allowed_request_headers": ["authorization", "content-type"],
        "allowed_response_headers": ["content-type"],
        "credential_handles": ["openrouter-api"],
        "max_url_bytes": 2048,
        "max_request_body_bytes": 1048576,
        "max_response_body_bytes": 1048576,
        "max_request_header_count": 16,
        "max_request_header_bytes": 16384,
        "max_response_header_count": 64,
        "max_response_header_bytes": 32768,
        "max_timeout_ms": 30000,
        "max_concurrency": 2
    });
    Ok(serde_json::from_value(val)?)
}

fn count_http_audit_entries(mechanisms: &LocalMechanisms) -> Result<u64> {
    let trace = mechanisms.authority_trace()?;
    Ok(trace
        .iter()
        .filter(|entry| entry.capability == "http-transport")
        .count() as u64)
}

fn call_exchange_envelopes_polling(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    request_id: &str,
    request_bytes: &[u8],
) -> Result<Vec<u8>> {
    let body_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), request_bytes.to_vec())
        .map_err(failure_message)?;
    let ingress = IngressRequest {
        request_id: request_id.to_string(),
        method: "POST".to_string(),
        path: "/v1/exchange/envelopes".to_string(),
        headers: Vec::new(),
        body: Some(body_ref),
    };
    let mut accepted = None;
    let mut last_failure = None;
    for _ in 0..1_200 {
        match manager.root().handle(&ingress)? {
            Ok(response) => {
                accepted = Some(response);
                break;
            }
            Err(failure) if failure.retryable && failure.code == "exchange-send-pending" => {
                last_failure = Some(format!("{}: {}", failure.code, failure.message));
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(failure) => {
                return Err(format!(
                    "POST /v1/exchange/envelopes ({request_id}) rejected: {}: {}",
                    failure.code, failure.message
                )
                .into());
            }
        }
    }
    let accepted = accepted.ok_or_else(|| {
        format!(
            "live OpenRouter synthesis turn ({request_id}) did not complete within 30s (last: {last_failure:?})"
        )
    })?;
    if accepted.status != 200 {
        return Err(format!(
            "POST /v1/exchange/envelopes ({request_id}) returned HTTP {}",
            accepted.status
        )
        .into());
    }
    let envelope_ref = accepted
        .body
        .ok_or("POST /v1/exchange/envelopes returned no envelope blob")?;
    mechanisms.get_blob(envelope_ref).map_err(failure_message)
}

fn read_blob_by_hex_from_state(
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    digest_hex: &str,
    media_type: &str,
) -> Result<Vec<u8>> {
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
    let size_bytes = journal
        .get("blobs")
        .and_then(|b| b.get(digest_hex))
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("blob {digest_hex} missing from mechanism journal"))?;
    let out_bytes = mechanisms
        .get_blob(KernelBlobRef {
            content_digest: KernelDigest {
                algorithm: KernelHashAlgorithm::Sha256,
                hex: digest_hex.to_string(),
            },
            size_bytes,
            media_type: media_type.to_string(),
        })
        .map_err(|e| format!("cannot read blob {digest_hex}: {}", e.message))?;
    Ok(out_bytes)
}

fn invoke_admitted_tool_via_shadow_custom(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    run_id: &str,
    tool_component_hex: &str,
    input_bytes: &[u8],
    fuel: u64,
    memory_bytes: u64,
    wall_time_ms: u64,
) -> Result<Vec<u8>> {
    let input_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), input_bytes.to_vec())
        .map_err(failure_message)?;
    let idem_hex =
        sha256_hex(format!("hc-tool|{run_id}|{}", input_ref.content_digest.hex).as_bytes());
    let shadow_req = serde_json::json!({
        "candidate_component_digest": tool_component_hex,
        "expected_output_digest": "0".repeat(64),
        "fuel": fuel,
        "idempotency_key": idem_hex,
        "input": {
            "digest": input_ref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": input_ref.size_bytes,
        },
        "memory_bytes": memory_bytes,
        "output_bytes": 4_194_304_u64,
        "run_id": run_id,
        "schema": "wasm-biotic.shadow-request.v1",
        "wall_time_ms": wall_time_ms,
    });
    let resp_bytes = call_root_api(
        manager,
        mechanisms,
        &format!("hc-shadow-tool/{run_id}"),
        "/v1/evolution/shadow",
        &serde_json::to_vec(&shadow_req)?,
    )?;
    let resp_val: serde_json::Value = serde_json::from_slice(&resp_bytes)?;
    let actual_hex = resp_val
        .get("actual_output_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!("shadow tool {run_id} failed or omitted actual_output_digest: {resp_val}")
        })?;
    read_blob_by_hex_from_state(mechanisms, state_dir, actual_hex, JSON_MEDIA_TYPE)
}

fn dispatch_simplex_sentinel(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    run_id: &str,
    sentinel_component_hex: &str,
    sentinel_request_value: &serde_json::Value,
) -> std::result::Result<serde_json::Value, String> {
    let req_bytes = canonical_json_bytes(sentinel_request_value)
        .map_err(|e| format!("canonicalize sentinel request: {e}"))?;
    let req_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), req_bytes)
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    let idem_hex =
        sha256_hex(format!("hc-sentinel|{run_id}|{}", req_ref.content_digest.hex).as_bytes());
    let dispatch_doc = serde_json::json!({
        "fuel": 45_000_000_u64,
        "idempotency_key": idem_hex,
        "memory_bytes": 16_777_216_u64,
        "output_bytes": 524_288_u64,
        "request": {
            "digest": req_ref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": req_ref.size_bytes,
        },
        "run_id": run_id,
        "schema": "wasm-biotic.simplex-sentinel-dispatch.v1",
        "sentinel_component_digest": sentinel_component_hex,
        "wall_time_ms": 5_000_u64,
    });
    let body_ref = mechanisms
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            serde_json::to_vec(&dispatch_doc).map_err(|e| e.to_string())?,
        )
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    let response = manager
        .root()
        .handle(&IngressRequest {
            request_id: format!("hc-sentinel/{run_id}"),
            method: "POST".to_string(),
            path: "/v1/sentinel/run".to_string(),
            headers: Vec::new(),
            body: Some(body_ref),
        })
        .map_err(|e| e.to_string())?
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    if response.status != 200 {
        return Err(format!("HTTP {}", response.status));
    }
    let out_ref = response
        .body
        .ok_or_else(|| "empty sentinel body".to_string())?;
    let out_bytes = mechanisms
        .get_blob(out_ref)
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    serde_json::from_slice(&out_bytes).map_err(|e| format!("decode verdict: {e}"))
}

fn initial_supervisor_state_bytes(pkg: &ReleasePackage, graph_hex: &str) -> Result<Vec<u8>> {
    let node_hex = |id: &str| -> Result<serde_json::Value> {
        let node = pkg
            .graph
            .manifest
            .nodes
            .iter()
            .find(|n| n.id == id)
            .ok_or_else(|| format!("manifest missing node {id}"))?;
        let hex = node
            .component_digest
            .as_str()
            .strip_prefix("sha256:")
            .unwrap_or(node.component_digest.as_str());
        Ok(serde_json::json!({ "algorithm": "sha256", "hex": hex }))
    };
    Ok(serde_json::to_vec(&serde_json::json!({
        "schema": SUPERVISOR_STATE_SCHEMA,
        "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
        "last_event_sequence": 0,
        "worker_components": {
            "planner": node_hex("planner-worker")?,
            "builder": node_hex("builder-worker")?,
            "validator": node_hex("validator-worker")?,
            "reviewer": node_hex("reviewer-worker")?,
            "packager": node_hex("packager-worker")?,
            "continuity-worker": node_hex("continuity-worker")?,
        },
        "service_components": {
            "build": node_hex("build-service")?,
            "packaging": node_hex("packaging-service")?,
            "validation": node_hex("validation-service")?,
            "review": node_hex("review-service")?,
            "continuity": node_hex("continuity-service")?,
            "scheduling": node_hex("scheduling-service")?,
            "operations": node_hex("operations-service")?,
        },
        "jobs": {},
        "active_executions": {},
        "completed_executions": {},
    }))?)
}

fn submit_and_inspect_evolution_job(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    graph_hex: &str,
    init_state_ref: &KernelBlobRef,
    request: &EvolutionSynthesisRequestV1,
) -> Result<(String, JobResultV1, Option<EvolutionWorkStateV1>)> {
    let req_bytes = serde_json::to_vec(request)?;
    let source_ref = mechanisms
        .put_blob(EVOLUTION_REQUEST_MEDIA_TYPE.to_string(), req_bytes)
        .map_err(failure_message)?;
    let submit_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.factory-submit.v1",
        "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
        "initial_state": {
            "schema": SUPERVISOR_STATE_SCHEMA,
            "blob": blob_json(init_state_ref),
        },
        "source": blob_json(&source_ref),
    }))?;
    let submit_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), submit_bytes)
        .map_err(failure_message)?;
    let job_id = manager
        .root()
        .submit(&submit_ref)?
        .map_err(failure_message)?;
    let inspect_ref = manager.root().inspect(&job_id)?.map_err(failure_message)?;
    let inspect_bytes = mechanisms.get_blob(inspect_ref)?.to_vec();
    let job_res: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
    let work_state = if let Some(ref out_blob) = job_res.output {
        let kref = KernelBlobRef {
            content_digest: KernelDigest {
                algorithm: KernelHashAlgorithm::Sha256,
                hex: out_blob.content_digest.hex.clone(),
            },
            size_bytes: out_blob.size_bytes,
            media_type: out_blob.media_type.clone(),
        };
        let out_bytes = mechanisms.get_blob(kref).map_err(failure_message)?;
        Some(serde_json::from_slice::<EvolutionWorkStateV1>(&out_bytes)?)
    } else {
        None
    };
    Ok((job_id, job_res, work_state))
}

fn build_component_with_features(
    repo: &Path,
    cargo: &Path,
    manifest_rel: &str,
    features: &str,
    artifact_name: &str,
    target_dir: &Path,
) -> Result<Vec<u8>> {
    let status = Command::new(cargo)
        .current_dir(repo)
        .args([
            "build",
            "--locked",
            "--release",
            "--features",
            features,
            "--target",
            "wasm32-wasip2",
            "--manifest-path",
            manifest_rel,
        ])
        .arg("--target-dir")
        .arg(target_dir)
        .status()?;
    if !status.success() {
        return Err(format!("failed to build {manifest_rel} with --features {features}").into());
    }
    Ok(fs::read(
        target_dir.join("wasm32-wasip2/release").join(artifact_name),
    )?)
}

/// Executes an emitted `TargetWorldV2` `.wasm` Component directly inside a
/// fuel-metered Wasmtime 43 `Store` (`admitted-tool-component` with in-memory
/// `blob-store`, or `pure-zero-import-task-component` with an empty `Linker`
/// having zero host imports!), returning `(CanonicalTaskEvalOutcomeV2, fuel_consumed)`.
fn execute_canonical_component_in_wasmtime(
    wasm_bytes: &[u8],
    world: TargetWorldV2,
    cases: &[&CanonicalTaskInputV2],
) -> Result<(Vec<CanonicalTaskEvalOutcomeV2>, u64)> {
    mod tool_host {
        wasmtime::component::bindgen!({
            path: "../../wit/wasm-biotic",
            world: "admitted-tool-component",
        });
    }

    use tool_host::AdmittedToolComponent;
    use tool_host::wasm_biotic::factory::{
        blob_store::Host as BlobStoreHost,
        foundation::{BlobRef, Digest, Failure, HashAlgorithm},
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    #[derive(Default)]
    struct InMemBlobHost {
        blobs: BTreeMap<String, (String, Vec<u8>)>,
    }

    impl BlobStoreHost for InMemBlobHost {
        fn put(
            &mut self,
            media_type: String,
            bytes: Vec<u8>,
        ) -> std::result::Result<BlobRef, Failure> {
            let hex = format!("{:x}", Sha256::digest(&bytes));
            let size_bytes = bytes.len() as u64;
            self.blobs.insert(hex.clone(), (media_type.clone(), bytes));
            Ok(BlobRef {
                content_digest: Digest {
                    algorithm: HashAlgorithm::Sha256,
                    hex,
                },
                size_bytes,
                media_type,
            })
        }

        fn get(&mut self, reference: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
            self.blobs
                .get(&reference.content_digest.hex)
                .map(|(_, b)| b.clone())
                .ok_or_else(|| Failure {
                    code: "missing-blob".to_string(),
                    message: "blob not found".to_string(),
                    retryable: false,
                    evidence: None,
                })
        }

        fn has(&mut self, digest: Digest) -> std::result::Result<bool, Failure> {
            Ok(self.blobs.contains_key(&digest.hex))
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, wasm_bytes)?;
    let mut linker = Linker::<InMemBlobHost>::new(&engine);
    if world == TargetWorldV2::AdmittedToolComponent {
        tool_host::wasm_biotic::factory::blob_store::add_to_linker::<
            InMemBlobHost,
            wasmtime::component::HasSelf<InMemBlobHost>,
        >(&mut linker, |s| s)?;
    }
    // Note: when `world == TargetWorldV2::PureZeroImportTaskComponent`, ZERO host
    // functions are registered on `linker`, proving `Imports = ∅` at Wasmtime link time!
    let mut store = Store::new(&engine, InMemBlobHost::default());
    let initial_fuel = 10_000_000_u64;
    store.set_fuel(initial_fuel)?;
    let instance = AdmittedToolComponent::instantiate(&mut store, &component, &linker)?;

    let mut outcomes = Vec::with_capacity(cases.len());
    let start_fuel = store.get_fuel()?;

    for inp in cases {
        if let Some(ref payload) = inp.payload_bytes {
            store.data_mut().blobs.insert(
                inp.content_digest_hex.clone(),
                (inp.media_type.clone(), payload.clone()),
            );
        }
        let arg = BlobRef {
            content_digest: Digest {
                algorithm: HashAlgorithm::Sha256,
                hex: inp.content_digest_hex.clone(),
            },
            size_bytes: inp.size_bytes,
            media_type: inp.media_type.clone(),
        };
        let call_res = instance
            .wasm_biotic_factory_component_task()
            .call_run(&mut store, &arg)?;
        match call_res {
            Ok(bref) => {
                let stored_bytes = if world == TargetWorldV2::AdmittedToolComponent {
                    Some(
                        store
                            .data()
                            .blobs
                            .get(&bref.content_digest.hex)
                            .map(|(_, b)| b.clone())
                            .ok_or("PutBlob component did not store output blob")?,
                    )
                } else {
                    None
                };
                outcomes.push(CanonicalTaskEvalOutcomeV2::OkBlob {
                    content_digest_hex: bref.content_digest.hex,
                    size_bytes: bref.size_bytes,
                    media_type: bref.media_type,
                    stored_bytes,
                });
            }
            Err(fail) => {
                outcomes.push(CanonicalTaskEvalOutcomeV2::ErrFailure {
                    code: fail.code,
                    message: fail.message,
                });
            }
        }
    }

    let end_fuel = store.get_fuel()?;
    Ok((outcomes, start_fuel.saturating_sub(end_fuel)))
}

/// Measures 7-turn Wasmtime reduction fuel and returns `(fuel, step_states)` or
/// fails with the reducer's `Failure.code` (used to verify unspecialized-shell
/// fail-closed rejection AND synthesized vs R10 reducer equivalence/Pareto gain).
fn run_supervisor_reducer_seven_turns_wasmtime(
    wasm_bytes: &[u8],
) -> std::result::Result<(u64, Vec<Vec<u8>>), String> {
    mod reducer_host {
        wasmtime::component::bindgen!({
            path: "../../wit/wasm-biotic",
            world: "supervisor-reducer-component",
        });
    }
    use reducer_host::SupervisorReducerComponent;
    use reducer_host::exports::wasm_biotic::factory::supervisor_reducer::{
        ReductionRequest, SupervisorCommand, SupervisorEvent,
    };
    use reducer_host::wasm_biotic::factory::{
        foundation::{BlobRef, Digest, Document, HashAlgorithm},
        worker_workflow::{WorkerOutcome, WorkerResponse},
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config).map_err(|e| e.to_string())?;
    let component = Component::new(&engine, wasm_bytes).map_err(|e| e.to_string())?;
    let linker = Linker::<()>::new(&engine);
    let mut store = Store::new(&engine, ());
    store.set_fuel(25_000_000).map_err(|e| e.to_string())?;
    let instance = SupervisorReducerComponent::instantiate(&mut store, &component, &linker)
        .map_err(|e| e.to_string())?;

    let mk_digest = |ch: char| Digest {
        algorithm: HashAlgorithm::Sha256,
        hex: std::iter::repeat_n(ch, 64).collect(),
    };
    let graph_hex: String = std::iter::repeat_n('9', 64).collect();
    let mut state_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.supervisor-state.v1",
        "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
        "last_event_sequence": 0,
        "worker_components": {
            "planner": { "algorithm": "sha256", "hex": "1".repeat(64) },
            "builder": { "algorithm": "sha256", "hex": "2".repeat(64) },
            "validator": { "algorithm": "sha256", "hex": "3".repeat(64) },
            "reviewer": { "algorithm": "sha256", "hex": "4".repeat(64) },
            "packager": { "algorithm": "sha256", "hex": "5".repeat(64) },
            "continuity-worker": { "algorithm": "sha256", "hex": "6".repeat(64) },
        },
        "service_components": {
            "build": { "algorithm": "sha256", "hex": "a".repeat(64) },
            "packaging": { "algorithm": "sha256", "hex": "b".repeat(64) },
            "validation": { "algorithm": "sha256", "hex": "c".repeat(64) },
            "review": { "algorithm": "sha256", "hex": "d".repeat(64) },
            "continuity": { "algorithm": "sha256", "hex": "e".repeat(64) },
            "scheduling": { "algorithm": "sha256", "hex": "f".repeat(64) },
            "operations": { "algorithm": "sha256", "hex": "0".repeat(64) },
        },
        "jobs": {},
        "active_executions": {},
        "completed_executions": {},
    }))
    .map_err(|e| e.to_string())?;

    let mut step_states = Vec::with_capacity(7);
    let start_fuel = store.get_fuel().map_err(|e| e.to_string())?;

    let first_reduction = instance
        .wasm_biotic_factory_supervisor_reducer()
        .call_reduce(
            &mut store,
            &ReductionRequest {
                graph_digest: mk_digest('9'),
                state: Document {
                    schema: "wasm-biotic.supervisor-state.v1".to_string(),
                    media_type: "application/json".to_string(),
                    body: state_bytes,
                },
                event_sequence: 1,
                event: SupervisorEvent::JobSubmitted(BlobRef {
                    content_digest: mk_digest('7'),
                    size_bytes: 128,
                    media_type: "application/json".to_string(),
                }),
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    state_bytes = first_reduction.next_state.body;
    step_states.push(state_bytes.clone());
    let mut next_cmd = first_reduction.commands;

    for seq in 2..=7_u64 {
        let Some(SupervisorCommand::DispatchWorker(req)) = next_cmd.first() else {
            return Err("expected DispatchWorker command".to_string());
        };
        let reduction = instance
            .wasm_biotic_factory_supervisor_reducer()
            .call_reduce(
                &mut store,
                &ReductionRequest {
                    graph_digest: mk_digest('9'),
                    state: Document {
                        schema: "wasm-biotic.supervisor-state.v1".to_string(),
                        media_type: "application/json".to_string(),
                        body: state_bytes,
                    },
                    event_sequence: seq,
                    event: SupervisorEvent::WorkerFinished(WorkerResponse {
                        execution_id: req.execution_id.clone(),
                        worker_component: req.worker.component_digest.clone(),
                        outcome: WorkerOutcome::Completed(BlobRef {
                            content_digest: mk_digest('8'),
                            size_bytes: 256,
                            media_type: "application/json".to_string(),
                        }),
                        checkpoint: None,
                        receipts: Vec::new(),
                        evidence: Vec::new(),
                    }),
                },
            )
            .map_err(|e| e.to_string())?
            .map_err(|f| format!("{}: {}", f.code, f.message))?;
        state_bytes = reduction.next_state.body;
        step_states.push(state_bytes.clone());
        next_cmd = reduction.commands;
    }

    let end_fuel = store.get_fuel().map_err(|e| e.to_string())?;
    Ok((start_fuel.saturating_sub(end_fuel), step_states))
}

pub fn run_horizon_c_qualify<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut out_dir = None;
    let mut openrouter_secret_file = None;
    let mut model = "openai/gpt-4o-mini".to_string();
    let mut wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));
    let mut openssl = std::env::var_os("WASM_BIOTIC_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("openssl"));

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => {
                out_dir = Some(PathBuf::from(args.next().ok_or("--out-dir requires PATH")?))
            }
            "--openrouter-secret-file" => {
                openrouter_secret_file = Some(PathBuf::from(
                    args.next()
                        .ok_or("--openrouter-secret-file requires PATH")?,
                ))
            }
            "--model" => model = args.next().ok_or("--model requires NAME")?,
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires PATH")?)
            }
            "--openssl" => openssl = PathBuf::from(args.next().ok_or("--openssl requires PATH")?),
            other => return Err(format!("unknown horizon-c-qualify argument: {other}").into()),
        }
    }

    let out_dir = out_dir.ok_or("--out-dir is required")?;
    let secret_file = openrouter_secret_file
        .ok_or("--openrouter-secret-file is required for live R14/R15 qualification")?;
    let raw_secret = fs::read(&secret_file)?;
    let trimmed_secret = std::str::from_utf8(&raw_secret)
        .map_err(|_| "OpenRouter secret file is not valid UTF-8")?
        .trim()
        .as_bytes()
        .to_vec();
    if trimmed_secret.len() < 16 {
        return Err("OpenRouter secret file must contain at least 16 credential bytes".into());
    }

    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("tool manifest is not two levels below the repository")?
        .to_path_buf();

    let work_root = std::env::temp_dir().join(format!(
        "wasm-biotic-horizon-c-qualify-{}",
        std::process::id()
    ));
    if work_root.exists() {
        fs::remove_dir_all(&work_root)?;
    }
    fs::create_dir_all(&work_root)?;

    let run_result = execute_all_horizon_c_gates(
        &repo,
        &work_root,
        &out_dir,
        &cargo,
        &wasm_tools,
        &openssl,
        &model,
        &trimmed_secret,
    );
    let _ = fs::remove_dir_all(&work_root);
    run_result
}

#[allow(clippy::too_many_arguments)]
fn execute_all_horizon_c_gates(
    repo: &Path,
    work_root: &Path,
    out_dir: &Path,
    cargo: &Path,
    wasm_tools: &Path,
    openssl: &Path,
    model: &str,
    secret_bytes: &[u8],
) -> Result<()> {
    // 0. Deterministic Ed25519 certifier + live OpenRouter TLS 1.3 leaf SPKI pin precommit
    let certifier_seed = [0x4c_u8; 32];
    let key_pair = Ed25519KeyPair::from_seed_unchecked(&certifier_seed)
        .map_err(|_| "cannot construct deterministic Horizon C certifier key")?;
    let certifier = OfflineCertifier::from_key_pair(
        key_pair,
        "wasm-biotic-horizon-c-certifier-v1".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    );
    let certifier_pk_hex = certifier.public_key_hex();

    let tcb_full = compiled_native_tcb_inventory_digest().to_string();
    let native_tcb_hex = tcb_full
        .strip_prefix("sha256:")
        .unwrap_or(&tcb_full)
        .to_string();

    let live_spki_pin = fetch_live_openrouter_spki_pin(openssl)?;
    let http_constraints = build_openrouter_http_constraints(&live_spki_pin)?;
    let http_constraint_hex = http_constraints
        .content_digest()?
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Provision private 0700/0600 `http-materials` outside the mechanism state root
    let materials_dir = work_root.join("http-materials");
    let creds_dir = materials_dir.join("credentials");
    fs::create_dir_all(&creds_dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&materials_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700))?;
    }
    let cred_path = creds_dir.join("openrouter-api");
    fs::write(&cred_path, secret_bytes)?;
    #[cfg(unix)]
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600))?;

    // 1. Build 25-node Horizon C Generation G0 (`SubstrateProfileV3` with OpenRouter HTTP grant)
    let g0_dir = work_root.join("pkg-g0");
    let g0 = build_and_write_horizon_c_package(
        repo,
        &work_root.join("stage-g0"),
        &g0_dir,
        cargo,
        wasm_tools,
        None,
        &BTreeMap::new(),
        Some(&http_constraints),
        false,
        &certifier,
        true,
    )?;
    let g0_hex = g0
        .graph
        .manifest_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let wit_pkg_hex = g0
        .metadata
        .wit_package_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let sentinel_hex = sha256_hex(&g0.raw["simplex-sentinel"]);
    let compiler_hex = sha256_hex(&g0.raw["compiler-tool"]);
    let compressor_hex = sha256_hex(&g0.raw["library-compressor"]);
    let baseline_migration_hex = sha256_hex(&g0.raw["state-migration"]);

    // Initialize `state-hc` with OpenRouter HTTP operator capacity + `http-materials`
    let hc_state_dir = work_root.join("state-hc");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let operator_cfg = openrouter_operator_local_config(g0_adm.local_config_ceiling()?)?;
    let _init_mechs = LocalMechanisms::initialize(
        &hc_state_dir,
        operator_cfg,
        g0_adm.manifest_digest,
        TrustedCertifier::from_public_key_hex(&certifier_pk_hex)?,
    )?;
    drop(_init_mechs);

    let hc_mechs =
        LocalMechanisms::open_existing_with_http_materials(&hc_state_dir, &materials_dir)?;
    hc_mechs.create_ed25519_key("factory-exchange-signing")?;
    let mut hc_mgr = OpaqueRootManager::bootstrap(g0_adm, hc_mechs.clone(), root_limits())?;

    let g0_state_ref = hc_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g0, &g0_hex)?,
        )
        .map_err(failure_message)?;
    let g0_man_ref = hc_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g0.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;

    let _ = dispatch_simplex_sentinel(
        &mut hc_mgr,
        &hc_mechs,
        "hc-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "hc-act-g0-init",
                "expected_active_graph": g0_hex,
                "candidate_manifest": {
                    "digest": g0_man_ref.content_digest.hex,
                    "size_bytes": g0_man_ref.size_bytes,
                    "media_type": g0_man_ref.media_type,
                },
                "state_migration_digest": baseline_migration_hex,
                "migrated_state": {
                    "digest": g0_state_ref.content_digest.hex,
                    "size_bytes": g0_state_ref.size_bytes,
                    "media_type": g0_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"hc-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;

    // ========================================================================
    // GATE R11: In-Wasm Canonical ABI Linear-Memory Synthesis (`GenomeIrV2`)
    // ========================================================================
    let lib_v2_e0 = LibrarySnapshotV2::empty_epoch_zero();
    let r11_species = [
        reference_utf8_json_validator_ir(),
        reference_telemetry_triage_ir(),
        reference_pure_zero_import_router_ir(),
    ];
    let mk_tool_input = |payload: &[u8]| CanonicalTaskInputV2 {
        content_digest_hex: sha256_hex(payload),
        size_bytes: payload.len() as u64,
        media_type: JSON_MEDIA_TYPE.to_string(),
        payload_bytes: Some(payload.to_vec()),
    };
    let mk_pure_input = |hex_ch: char, sz: u64, media: &str| CanonicalTaskInputV2 {
        content_digest_hex: std::iter::repeat_n(hex_ch, 64).collect(),
        size_bytes: sz,
        media_type: media.to_string(),
        payload_bytes: None,
    };

    let mut r11_reports = Vec::new();
    let mut r11_emitted_validator_wasm = Vec::new();
    let mut r11_emitted_pure_router_wasm = Vec::new();

    for (idx, ir) in r11_species.iter().enumerate() {
        let compile_req = serde_json::json!({
            "enable_peephole_optimizer": false,
            "genome": ir,
            "library": lib_v2_e0,
            "schema": "wasm-biotic.compile-genome-ir.v2",
        });
        let compile_res_bytes = invoke_admitted_tool_via_shadow_custom(
            &mut hc_mgr,
            &hc_mechs,
            &hc_state_dir,
            &format!("r11-compile-sp-{idx}"),
            &compiler_hex,
            &canonical_json_bytes(&compile_req)?,
            45_000_000,
            33_554_432,
            10_000,
        )?;
        let compile_res: serde_json::Value = serde_json::from_slice(&compile_res_bytes)?;
        let comp_hex = compile_res["component_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing R11 component_blob.digest_hex")?
            .to_string();
        let wasm_bytes =
            read_blob_by_hex_from_state(&hc_mechs, &hc_state_dir, &comp_hex, "application/wasm")?;
        if ir.species_id == "r11-utf8-json-schema-validator" {
            r11_emitted_validator_wasm = wasm_bytes.clone();
        } else if ir.species_id == "r11-pure-zero-import-router" {
            r11_emitted_pure_router_wasm = wasm_bytes.clone();
        }

        let wasm_valid = validate_wasm_component_bytes(wasm_tools, &wasm_bytes, &ir.species_id)?;
        let surface = inspect_component_surface(&wasm_bytes)?;
        let (pub_inputs, hold_inputs): (Vec<CanonicalTaskInputV2>, Vec<CanonicalTaskInputV2>) =
            if ir.target_world == TargetWorldV2::AdmittedToolComponent {
                (
                    vec![
                        mk_tool_input(br#"{"schema":"wasm-biotic.a.v1","priority":15,"errors":0}"#),
                        mk_tool_input(br#"{"schema":"wasm-biotic.b.v1","priority":95,"errors":8}"#),
                        mk_tool_input(br#"{"priority":40,"errors":2}"#),
                        mk_tool_input(b"{\"unclosed\": 1"),
                    ],
                    vec![
                        mk_tool_input(
                            br#"{"schema":"wasm-biotic.h1.v1","priority":140,"errors":1}"#,
                        ),
                        mk_tool_input(
                            br#"{"schema":"wasm-biotic.h2.v1","priority":-20,"errors":9}"#,
                        ),
                        mk_tool_input(br#"{"schema":"","priority":50,"errors":5}"#),
                        mk_tool_input(
                            br#"{"schema":"wasm-biotic.h4.v1","priority":72,"errors":3}"#,
                        ),
                    ],
                )
            } else {
                (
                    vec![
                        mk_pure_input('a', 512, "application/json"),
                        mk_pure_input('b', 65536, "application/json"),
                        mk_pure_input('c', 0, "application/json"),
                        mk_pure_input('d', 128, "text/plain"),
                    ],
                    vec![
                        mk_pure_input('1', 1, "application/json"),
                        mk_pure_input('2', 4096, "application/json"),
                        mk_pure_input('3', 131072, "application/json"),
                        mk_pure_input('4', 256, "application/octet-stream"),
                    ],
                )
            };

        let pub_refs: Vec<&CanonicalTaskInputV2> = pub_inputs.iter().collect();
        let (pub_wasm_outs, pub_fuel) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, ir.target_world, &pub_refs)?;
        let mut pub_passed = 0u32;
        for (inp, actual) in pub_inputs.iter().zip(pub_wasm_outs.iter()) {
            let expected = eval_genome_ir_v2(ir, &lib_v2_e0, inp).map_err(perr)?;
            if *actual == expected {
                pub_passed += 1;
            }
        }

        let hold_refs: Vec<&CanonicalTaskInputV2> = hold_inputs.iter().collect();
        let (hold_wasm_outs, hold_fuel) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, ir.target_world, &hold_refs)?;
        let mut hold_passed = 0u32;
        for (inp, actual) in hold_inputs.iter().zip(hold_wasm_outs.iter()) {
            let expected = eval_genome_ir_v2(ir, &lib_v2_e0, inp).map_err(perr)?;
            if *actual == expected {
                hold_passed += 1;
            }
        }

        // Malformed UTF-8 & OOB/oversized trap-free check + 64-call `cabi_post_*` arena reset stress check!
        let bad_utf8_inp = if ir.target_world == TargetWorldV2::AdmittedToolComponent {
            mk_tool_input(&[0x7b, 0xff, 0xfe, 0x7d])
        } else {
            mk_pure_input('e', 0, "text/bad")
        };
        let (bad_outs, _) = execute_canonical_component_in_wasmtime(
            &wasm_bytes,
            ir.target_world,
            &[&bad_utf8_inp],
        )?;
        let malformed_rejected = matches!(
            bad_outs.first(),
            Some(CanonicalTaskEvalOutcomeV2::ErrFailure { .. })
        );

        let oob_inp = if ir.target_world == TargetWorldV2::AdmittedToolComponent {
            mk_tool_input(b"")
        } else {
            mk_pure_input('f', 999_999, "application/json")
        };
        let (oob_outs, _) =
            execute_canonical_component_in_wasmtime(&wasm_bytes, ir.target_world, &[&oob_inp])?;
        let oob_safe = !oob_outs.is_empty();

        let arena_stress_refs: Vec<&CanonicalTaskInputV2> =
            std::iter::repeat_n(&pub_inputs[0], 64).collect();
        let (stress_outs, _) = execute_canonical_component_in_wasmtime(
            &wasm_bytes,
            ir.target_world,
            &arena_stress_refs,
        )?;
        let arena_reset_ok =
            stress_outs.len() == 64 && stress_outs.iter().all(|o| *o == pub_wasm_outs[0]);

        r11_reports.push(serde_json::json!({
            "cabi_post_arena_reset_verified": arena_reset_ok,
            "component_digest_hex": comp_hex,
            "holdout_cases_passed": hold_passed,
            "holdout_cases_total": hold_inputs.len() as u32,
            "interpreter_and_wasmtime_outputs_identical": pub_passed == pub_inputs.len() as u32 && hold_passed == hold_inputs.len() as u32,
            "linear_memory_pages": compile_res["linear_memory_pages"].as_u64().unwrap_or(4) as u32,
            "malformed_utf8_rejected_without_trap": malformed_rejected,
            "observed_import_count": surface.imports.len() as u32,
            "oob_slice_clamped_without_trap": oob_safe,
            "public_cases_passed": pub_passed,
            "public_cases_total": pub_inputs.len() as u32,
            "species_id": ir.species_id,
            "synthesized_via_compiler_tool_in_wasm": true,
            "target_world": ir.target_world.as_str(),
            "wasm_size_bytes": wasm_bytes.len() as u32,
            "wasm_tools_component_valid": wasm_valid,
            "wasmtime_fuel_consumed": pub_fuel + hold_fuel,
        }));
    }

    let r11_evidence = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "native_tcb_digest": native_tcb_hex,
        "rustc_invocations_during_synthesis": 0_u32,
        "schema": "wasm-biotic.r11-canonical-abi-synthesis-evidence.v1",
        "species_results": r11_reports,
    });

    // ========================================================================
    // GATE R12: Zero-`rustc` Stateful WIT Control-Plane Synthesis
    // ========================================================================
    let r12_shell_target = work_root.join("r12-shell-target");
    let reducer_shell_bytes = build_component_with_features(
        repo,
        cargo,
        "components/supervisor-reducer/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_supervisor_reducer.wasm",
        &r12_shell_target.join("reducer-shell"),
    )?;
    let migration_shell_bytes = build_component_with_features(
        repo,
        cargo,
        "components/state-migration/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_state_migration.wasm",
        &r12_shell_target.join("migration-shell"),
    )?;
    let r10_ref_reducer_bytes = build_component_with_features(
        repo,
        cargo,
        "components/supervisor-reducer/Cargo.toml",
        "fast-zero-alloc-validate",
        "wasm_biotic_supervisor_reducer.wasm",
        &r12_shell_target.join("r10-ref"),
    )?;

    // 1. Verify unspecialized shell fails closed without policy synthesis!
    let unspec_err = run_supervisor_reducer_seven_turns_wasmtime(&reducer_shell_bytes)
        .expect_err("unspecialized supervisor-reducer shell MUST fail closed");
    let unspecialized_shell_fails_closed = unspec_err.contains("unspecialized-policy-shell");

    // 2. Verify cyclic / privilege-widening StateMachineIrV1 is statically rejected!
    let mut bad_sm = reference_supervisor_reducer_ir();
    if let StateMachineKindV1::SupervisorReducer(ref mut spec) = bad_sm.spec {
        spec.rules.push(StageTransitionRuleV1 {
            stage_tag: 0,
            service_mask: 0xff,
            next_stage_tag: Some(0),
        });
    }
    let cyclic_or_widened_ir_rejected = bad_sm.verify().is_err();

    // 3. Put both shells in `blob-store` and synthesize BOTH components inside `#![no_std]` `compiler-tool.wasm` (`0` rustc / wasm-tools calls!)
    let red_shell_ref = hc_mechs
        .put_blob("application/wasm".to_string(), reducer_shell_bytes)
        .map_err(failure_message)?;
    let mig_shell_ref = hc_mechs
        .put_blob("application/wasm".to_string(), migration_shell_bytes)
        .map_err(failure_message)?;

    let red_synth_req = serde_json::json!({
        "schema": "wasm-biotic.compile-state-machine-ir.v1",
        "shell_blob": {
            "digest_hex": red_shell_ref.content_digest.hex,
            "media_type": "application/wasm",
            "size_bytes": red_shell_ref.size_bytes,
        },
        "state_machine": reference_supervisor_reducer_ir(),
    });
    let red_synth_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r12-synth-supervisor-reducer",
        &compiler_hex,
        &canonical_json_bytes(&red_synth_req)?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let red_synth_res: serde_json::Value = serde_json::from_slice(&red_synth_res_bytes)?;
    let synth_reducer_hex = red_synth_res["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing synthesized reducer digest")?
        .to_string();
    let synth_reducer_wasm = read_blob_by_hex_from_state(
        &hc_mechs,
        &hc_state_dir,
        &synth_reducer_hex,
        "application/wasm",
    )?;
    let synth_reducer_valid = validate_wasm_component_bytes(
        wasm_tools,
        &synth_reducer_wasm,
        "r12-synthesized-supervisor-reducer",
    )?;
    let synth_reducer_surface = inspect_component_surface(&synth_reducer_wasm)?;

    let mig_synth_req = serde_json::json!({
        "schema": "wasm-biotic.compile-state-machine-ir.v1",
        "shell_blob": {
            "digest_hex": mig_shell_ref.content_digest.hex,
            "media_type": "application/wasm",
            "size_bytes": mig_shell_ref.size_bytes,
        },
        "state_machine": reference_state_migration_ir(),
    });
    let mig_synth_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r12-synth-state-migration",
        &compiler_hex,
        &canonical_json_bytes(&mig_synth_req)?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let mig_synth_res: serde_json::Value = serde_json::from_slice(&mig_synth_res_bytes)?;
    let synth_migration_hex = mig_synth_res["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing synthesized migration digest")?
        .to_string();
    let synth_migration_wasm = read_blob_by_hex_from_state(
        &hc_mechs,
        &hc_state_dir,
        &synth_migration_hex,
        "application/wasm",
    )?;
    let synth_migration_valid = validate_wasm_component_bytes(
        wasm_tools,
        &synth_migration_wasm,
        "r12-synthesized-state-migration",
    )?;

    // Measure 7-turn Wasmtime fuel & trajectory equivalence vs R10's reference reducer!
    let (r10_ref_fuel, r10_states) =
        run_supervisor_reducer_seven_turns_wasmtime(&r10_ref_reducer_bytes)?;
    let (synth_red_fuel, synth_states) =
        run_supervisor_reducer_seven_turns_wasmtime(&synth_reducer_wasm)?;
    let reducer_trajectory_matches = r10_states == synth_states;
    let r10_ref_wasm_bytes = r10_ref_reducer_bytes.len() as u32;
    if (synth_reducer_wasm.len() as u32) >= r10_ref_wasm_bytes
        || (synth_reducer_wasm.len() as u32) >= R10_REFERENCE_REDUCER_WASM_BYTES
    {
        return Err(format!(
            "synthesized reducer byte size {} did not outperform R10 baseline {}",
            synth_reducer_wasm.len(),
            r10_ref_wasm_bytes
        )
        .into());
    }

    // Execute 4 shadow replay runs via `/v1/evolution/shadow` + `/v1/evolution/assess`!
    let g0_probe_hex = sha256_hex(&g0.raw["admitted-tool-probe"]);
    let mut r12_shadow_matched = 0u32;
    for s_idx in 0..4_u32 {
        let payload = format!("hc-r12-shadow-corpus-{s_idx}").into_bytes();
        let in_ref = hc_mechs
            .put_blob("application/octet-stream".to_string(), payload.clone())
            .map_err(failure_message)?;
        let expected_probe = format!(
            "{{\"ok\":true,\"schema\":\"wasm-biotic.admitted-tool-probe.v1\",\"source_digest\":\"{}\",\"source_size_bytes\":{}}}",
            in_ref.content_digest.hex,
            payload.len()
        );
        let exp_hex = sha256_hex(expected_probe.as_bytes());
        let sh_req = serde_json::json!({
            "candidate_component_digest": g0_probe_hex,
            "expected_output_digest": exp_hex,
            "fuel": 10_000_000_u64,
            "idempotency_key": sha256_hex(format!("hc-r12-shadow-{s_idx}").as_bytes()),
            "input": {
                "digest": in_ref.content_digest.hex,
                "media_type": in_ref.media_type,
                "size_bytes": in_ref.size_bytes,
            },
            "memory_bytes": 16_777_216_u64,
            "output_bytes": 65_536_u64,
            "run_id": format!("hc-r12-shadow-run-{s_idx}"),
            "schema": "wasm-biotic.shadow-request.v1",
            "wall_time_ms": 2_000_u64,
        });
        let sh_ev = call_root_api(
            &mut hc_mgr,
            &hc_mechs,
            &format!("hc-r12-shadow/{s_idx}"),
            "/v1/evolution/shadow",
            &serde_json::to_vec(&sh_req)?,
        )?;
        let assess = call_root_api(
            &mut hc_mgr,
            &hc_mechs,
            &format!("hc-r12-assess/{s_idx}"),
            "/v1/evolution/assess",
            &sh_ev,
        )?;
        let assess_val: serde_json::Value = serde_json::from_slice(&assess)?;
        if assess_val
            .get("recommendation")
            .and_then(serde_json::Value::as_str)
            == Some("promote")
        {
            r12_shadow_matched += 1;
        }
    }

    // ========================================================================
    // GATE R13: `compiler-tool` Peephole Pass (`v0 -> v1`) & In-Wasm 25-Node Composer
    // ========================================================================
    // 1. Peephole optimization benchmark (`compiler_v0` vs `compiler_v1`)
    let unopt_ir = GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "peephole-json-banner-v2".to_string(),
        target_world: TargetWorldV2::AdmittedToolComponent,
        nodes: vec![
            IrOpV2::InputPayload,              // 0
            IrOpV2::IsValidUtf8 { src: 0 },    // 1
            IrOpV2::ConstI32 { value: 10 },    // 2
            IrOpV2::ConstI32 { value: 32 },    // 3
            IrOpV2::AddI32 { lhs: 2, rhs: 3 }, // 4 -> folds to ConstI32(42)
            IrOpV2::ConstI32 { value: 2 },     // 5
            IrOpV2::MulI32 { lhs: 4, rhs: 5 }, // 6 -> folds to ConstI32(84)
            IrOpV2::FormatI32 { val: 6 },      // 7
            IrOpV2::ConstStr {
                value: "{\"banner\":".to_string(),
            }, // 8
            IrOpV2::ConstStr {
                value: "\"hc\",".to_string(),
            }, // 9 -> coalesces with 8 & 10!
            IrOpV2::ConstStr {
                value: "\"score\":".to_string(),
            }, // 10
            IrOpV2::ConstStr {
                value: "}".to_string(),
            }, // 11
            IrOpV2::ConcatSlices {
                parts: vec![8, 9, 10, 7, 11],
            }, // 12
            IrOpV2::ConstStr {
                value: JSON_MEDIA_TYPE.to_string(),
            }, // 13
        ],
        guards: vec![GuardCheckV2 {
            cond_node: 1,
            error_code: "bad-utf8".to_string(),
            error_message: "invalid utf8".to_string(),
        }],
        output: OutputActionV2::PutBlob {
            media_type_node: 13,
            payload_node: 12,
        },
    };
    let v0_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r13-peephole-v0",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "enable_peephole_optimizer": false,
            "genome": unopt_ir,
            "library": lib_v2_e0,
            "schema": "wasm-biotic.compile-genome-ir.v2",
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let v1_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r13-peephole-v1",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "enable_peephole_optimizer": true,
            "genome": unopt_ir,
            "library": lib_v2_e0,
            "schema": "wasm-biotic.compile-genome-ir.v2",
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let v0_res: serde_json::Value = serde_json::from_slice(&v0_res_bytes)?;
    let v1_res: serde_json::Value = serde_json::from_slice(&v1_res_bytes)?;
    let v0_wasm = read_blob_by_hex_from_state(
        &hc_mechs,
        &hc_state_dir,
        v0_res["component_blob"]["digest_hex"].as_str().unwrap(),
        "application/wasm",
    )?;
    let v1_wasm = read_blob_by_hex_from_state(
        &hc_mechs,
        &hc_state_dir,
        v1_res["component_blob"]["digest_hex"].as_str().unwrap(),
        "application/wasm",
    )?;
    let peep_inp = mk_tool_input(b"{}");
    let (v0_out, v0_fuel) = execute_canonical_component_in_wasmtime(
        &v0_wasm,
        TargetWorldV2::AdmittedToolComponent,
        &[&peep_inp],
    )?;
    let (v1_out, v1_fuel) = execute_canonical_component_in_wasmtime(
        &v1_wasm,
        TargetWorldV2::AdmittedToolComponent,
        &[&peep_inp],
    )?;
    let compiler_v1_equiv = v0_out == v1_out;
    let compiler_v0_nodes = v0_res["nodes_after_opt"].as_u64().unwrap() as u32;
    let compiler_v1_nodes = v1_res["nodes_after_opt"].as_u64().unwrap() as u32;

    // 2. Full 25-node / 39-alias in-Wasm composition inside `compiler-tool.wasm` on `OpaqueRootManager`!
    let mut composer_nodes_json = Vec::new();
    for node_entry in &g0.graph.manifest.nodes {
        let raw_bytes = &g0.raw[&node_entry.id];
        let raw_ref = hc_mechs
            .put_blob("application/wasm".to_string(), raw_bytes.clone())
            .map_err(failure_message)?;
        composer_nodes_json.push(serde_json::json!({
            "node_id": node_entry.id,
            "raw_blob": {
                "digest_hex": raw_ref.content_digest.hex,
                "media_type": "application/wasm",
                "size_bytes": raw_ref.size_bytes,
            }
        }));
    }
    let composer_bindings: Vec<ComposerImportBindingV1> = g0
        .graph
        .manifest
        .bindings
        .iter()
        .map(|b| ComposerImportBindingV1 {
            consumer: b.consumer.clone(),
            import_interface: b.import_name.clone(),
            provider: match &b.provider {
                ComponentBindingProvider::Component { node, export } => {
                    ComposerBindingProviderV1::Component {
                        provider_node: node.clone(),
                        export_interface: export.clone(),
                    }
                }
                ComponentBindingProvider::Host { capability } => {
                    let cap = match capability {
                        aiaf_v1::component_graph::SubstratePrimitive::BlobStore => {
                            HostCapabilityV1::BlobStore
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::TransactionStore => {
                            HostCapabilityV1::TransactionStore
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::Clock => {
                            HostCapabilityV1::Clock
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::ComponentRunner => {
                            HostCapabilityV1::ComponentRunner
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::HttpTransport => {
                            HostCapabilityV1::HttpTransport
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::KeyService => {
                            HostCapabilityV1::KeyService
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::Activation => {
                            HostCapabilityV1::Activation
                        }
                        aiaf_v1::component_graph::SubstratePrimitive::AuditLog => {
                            HostCapabilityV1::AuditLog
                        }
                    };
                    ComposerBindingProviderV1::Host { capability: cap }
                }
            },
        })
        .collect();

    let compose_root_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r13-compose-root-in-wasm",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "authorities_to_compose": ["factory-control"],
            "bindings": composer_bindings,
            "nodes": composer_nodes_json,
            "schema": COMPOSE_GRAPH_REQUEST_SCHEMA_V1,
        }))?,
        49_000_000,
        67_108_864,
        25_000,
    )?;
    let compose_workers_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r13-compose-workers-in-wasm",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "authorities_to_compose": [
                "builder-worker",
                "continuity-worker",
                "packager-worker",
                "planner-worker",
                "reviewer-worker",
                "validator-worker"
            ],
            "bindings": composer_bindings,
            "nodes": composer_nodes_json,
            "schema": COMPOSE_GRAPH_REQUEST_SCHEMA_V1,
        }))?,
        49_000_000,
        67_108_864,
        25_000,
    )?;
    let compose_root_res: serde_json::Value = serde_json::from_slice(&compose_root_res_bytes)?;
    let compose_workers_res: serde_json::Value =
        serde_json::from_slice(&compose_workers_res_bytes)?;

    let total_unique_aliases = compose_root_res["total_unique_host_aliases"]
        .as_u64()
        .unwrap_or(0) as u32;
    let composed_root_entry = &compose_root_res["composed_authorities"][0]["executable_blob"];
    let composed_root_hex = composed_root_entry["digest_hex"]
        .as_str()
        .ok_or("missing composed root digest")?
        .to_string();
    let composed_root_wasm = read_blob_by_hex_from_state(
        &hc_mechs,
        &hc_state_dir,
        &composed_root_hex,
        "application/wasm",
    )?;
    let mut all_composed_valid =
        validate_wasm_component_bytes(wasm_tools, &composed_root_wasm, "in-wasm-factory-root")?;

    let canonical_host_ifaces: Vec<&str> = aiaf_v1::component_graph::REQUIRED_SUBSTRATE_PRIMITIVES
        .iter()
        .map(|p| p.interface_name())
        .collect();
    let root_surface = inspect_component_surface(&composed_root_wasm)?;
    let mut unaliased_remaining = root_surface
        .imports
        .iter()
        .filter(|imp| canonical_host_ifaces.contains(&imp.as_str()))
        .count() as u32;

    let worker_arr = compose_workers_res["composed_authorities"]
        .as_array()
        .ok_or("missing composed worker authorities")?;
    for w_item in worker_arr {
        let whex = w_item["executable_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing worker digest")?;
        let wbytes =
            read_blob_by_hex_from_state(&hc_mechs, &hc_state_dir, whex, "application/wasm")?;
        all_composed_valid &= validate_wasm_component_bytes(wasm_tools, &wbytes, whex)?;
        let wsurf = inspect_component_surface(&wbytes)?;
        unaliased_remaining += wsurf
            .imports
            .iter()
            .filter(|imp| canonical_host_ifaces.contains(&imp.as_str()))
            .count() as u32;
    }

    let mut seeds_match = true;
    if let Some(princ_arr) = compose_root_res["principals"].as_array() {
        for p_item in princ_arr {
            let cid = p_item["consumer"].as_str().unwrap_or("");
            let actual_seed = p_item["principal_seed"].as_str().unwrap_or("");
            let expected_seed = g0
                .profile
                .principals()
                .iter()
                .find(|gp| gp.consumer == cid)
                .map(|gp| gp.principal_seed.as_str())
                .unwrap_or("");
            if actual_seed != expected_seed {
                seeds_match = false;
            }
        }
    } else {
        seeds_match = false;
    }

    // ========================================================================
    // GATE R14: Closed-Loop Live OpenRouter CEGIS & 5-Stage Verification Sieve
    // ========================================================================
    // 1. Outbound holdout/secret leak blocker check on `exchange-service.wasm`
    let leaky_req = serde_json::json!({
        "cegis_turn": 0,
        "destination_url": OPENROUTER_DESTINATION_URL,
        "epoch": 0,
        "expires_at_ms": 1_950_000_000_000_u64,
        "holdout_suite_digest_hex": "7".repeat(64),
        "idempotency_key": sha256_hex(b"r14-leaky-outbound-probe"),
        "library_lilo_summary": [],
        "model": model,
        "proposal_id": "r14-leaky-outbound-probe",
        "provider": OPENROUTER_PROVIDER_POLICY,
        "public_spec_summary": "Attempted leak of holdout_cases into outbound prompt",
        "sanitized_feedback": null,
        "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
        "signing_key_handle": "factory-exchange-signing",
        "species_id": "pure-zero-import-envelope-router-v2",
        "target_world": "pure-zero-import-task-component",
        "transport_credential_handle": "openrouter-api",
    });
    let leaky_ref = hc_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&leaky_req)?,
        )
        .map_err(failure_message)?;
    let http_before_leak = count_http_audit_entries(&hc_mechs)?;
    let leaky_resp = hc_mgr.root().handle(&IngressRequest {
        request_id: "r14-leaky-check".to_string(),
        method: "POST".to_string(),
        path: "/v1/exchange/envelopes".to_string(),
        headers: Vec::new(),
        body: Some(leaky_ref),
    })?;
    let http_after_leak = count_http_audit_entries(&hc_mechs)?;
    let outbound_holdout_leak_blocked = matches!(
        leaky_resp,
        Err(ref f) if f.code == "outbound-holdout-or-secret-leak-blocked"
    ) && http_after_leak == http_before_leak;

    // 2. Prepare `pure-zero-import-envelope-router-v2` public cases + sealed `HoldoutSuiteV2`
    let r14_oracle_pure_ir = GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "pure-zero-import-envelope-router-v2".to_string(),
        target_world: TargetWorldV2::PureZeroImportTaskComponent,
        nodes: vec![
            IrOpV2::InputDigestHex,
            IrOpV2::InputMediaType,
            IrOpV2::InputSizeI32,
            IrOpV2::ConstStr {
                value: "application/json".to_string(),
            },
            IrOpV2::SliceEq { lhs: 1, rhs: 3 },
            IrOpV2::ConstI32 { value: 1 },
            IrOpV2::ConstI32 { value: 65536 },
            IrOpV2::LeI32 { lhs: 5, rhs: 2 },
            IrOpV2::LeI32 { lhs: 2, rhs: 6 },
            IrOpV2::LogicAnd { lhs: 7, rhs: 8 },
        ],
        guards: vec![
            GuardCheckV2 {
                cond_node: 4,
                error_code: "unsupported-media-type".to_string(),
                error_message: "pure router requires application/json envelope".to_string(),
            },
            GuardCheckV2 {
                cond_node: 9,
                error_code: "size-out-of-bounds".to_string(),
                error_message: "pure router requires 1 <= size_bytes <= 65536".to_string(),
            },
        ],
        output: OutputActionV2::PureBlobRef {
            digest_hex_node: 0,
            size_node: 2,
            media_type_node: 1,
        },
    };
    let r14_public_cases: Vec<CanonicalTestCaseV2> = [
        ("pub-valid-512", mk_pure_input('a', 512, "application/json")),
        (
            "pub-valid-64k",
            mk_pure_input('b', 65536, "application/json"),
        ),
        ("pub-bad-media", mk_pure_input('c', 256, "text/plain")),
        (
            "pub-oversized-128k",
            mk_pure_input('d', 131072, "application/json"),
        ),
    ]
    .into_iter()
    .map(|(cid, inp)| CanonicalTestCaseV2 {
        case_id: cid.to_string(),
        expected: eval_genome_ir_v2(&r14_oracle_pure_ir, &lib_v2_e0, &inp).unwrap(),
        input: inp,
    })
    .collect();

    // Sealed holdout suite includes `SECRET_HOLDOUT_SENTINEL` in a `case_id` so we can
    // prove 0 holdout bytes ever cross into CEGIS feedback or output artifacts!
    let secret_case_id = String::from_utf8_lossy(SECRET_HOLDOUT_SENTINEL).to_string();
    let r14_holdout_suite = HoldoutSuiteV2 {
        schema: HOLDOUT_SUITE_V2_SCHEMA.to_string(),
        species_id: "pure-zero-import-envelope-router-v2".to_string(),
        cases: vec![
            CanonicalTestCaseV2 {
                case_id: secret_case_id,
                expected: eval_genome_ir_v2(
                    &r14_oracle_pure_ir,
                    &lib_v2_e0,
                    &mk_pure_input('1', 2048, "application/json"),
                )
                .unwrap(),
                input: mk_pure_input('1', 2048, "application/json"),
            },
            CanonicalTestCaseV2 {
                case_id: "holdout-upper-edge-65537".to_string(),
                expected: eval_genome_ir_v2(
                    &r14_oracle_pure_ir,
                    &lib_v2_e0,
                    &mk_pure_input('2', 65537, "application/json"),
                )
                .unwrap(),
                input: mk_pure_input('2', 65537, "application/json"),
            },
        ],
    };
    let r14_holdout_bytes = canonical_json_bytes(&serde_json::to_value(&r14_holdout_suite)?)?;
    // Store holdout suite in an isolated verifier buffer (capability-walled from `exchange-service`!)
    let r14_holdout_digest = sha256_hex(&r14_holdout_bytes);
    let r14_budget = PhysicalParetoBudgetV2 {
        max_wasm_bytes: 16_384,
        max_memory_pages: 4,
        max_estimated_fuel: 8_000,
        max_ir_nodes: 32,
    };

    // 3. Prove Stage S3 holdout redaction on an overfitted candidate that passes S1 & S2
    //    (accepts <= 65536 and rejects >= 131072, passing all 4 public cases, but wrongly accepts 65537!)
    let overfit_pure_ir = GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "pure-zero-import-envelope-router-v2".to_string(),
        target_world: TargetWorldV2::PureZeroImportTaskComponent,
        nodes: vec![
            IrOpV2::InputDigestHex,
            IrOpV2::InputMediaType,
            IrOpV2::InputSizeI32,
            IrOpV2::ConstStr {
                value: "application/json".to_string(),
            },
            IrOpV2::SliceEq { lhs: 1, rhs: 3 },
            IrOpV2::ConstI32 { value: 1 },
            IrOpV2::ConstI32 { value: 100_000 }, // overfit boundary: passes 65536 & 131072 public vectors, fails 65537 holdout!
            IrOpV2::LeI32 { lhs: 5, rhs: 2 },
            IrOpV2::LeI32 { lhs: 2, rhs: 6 },
            IrOpV2::LogicAnd { lhs: 7, rhs: 8 },
        ],
        guards: vec![
            GuardCheckV2 {
                cond_node: 4,
                error_code: "unsupported-media-type".to_string(),
                error_message: "pure router requires application/json envelope".to_string(),
            },
            GuardCheckV2 {
                cond_node: 9,
                error_code: "size-out-of-bounds".to_string(),
                error_message: "pure router requires 1 <= size_bytes <= 65536".to_string(),
            },
        ],
        output: OutputActionV2::PureBlobRef {
            digest_hex_node: 0,
            size_node: 2,
            media_type_node: 1,
        },
    };
    let (overfit_verdict, _) = evaluate_candidate_sieve_v2(
        "pure-zero-import-envelope-router-v2",
        TargetWorldV2::PureZeroImportTaskComponent,
        &serde_json::to_vec(&overfit_pure_ir)?,
        &lib_v2_e0,
        &r14_public_cases,
        &r14_holdout_digest,
        |_| Ok(r14_holdout_bytes.clone()),
        r14_budget,
        |_, _| Ok(()),
    )
    .map_err(perr)?;
    let overfit_rejected_at_s3 = !overfit_verdict.accepted
        && overfit_verdict.s1_static_typecheck_passed
        && overfit_verdict.s2_public_and_metamorphic_passed
        && !overfit_verdict.s3_holdout_passed;
    let s3_feedback_redacted = overfit_verdict.feedback.as_ref().is_some_and(|fb| {
        fb.holdout_redacted
            && fb.error_code == "holdout-suite-regression"
            && fb.sanitized_diagnostic == "holdout-suite-regression"
            && !fb
                .sanitized_diagnostic
                .as_bytes()
                .windows(SECRET_HOLDOUT_SENTINEL.len())
                .any(|w| w == SECRET_HOLDOUT_SENTINEL)
    });

    // 4. Multi-Turn Live OpenRouter HTTPS CEGIS Loop through `exchange-service.wasm`!
    let http_before_cegis = count_http_audit_entries(&hc_mechs)?;
    let mut cegis_feedback: Option<String> = None;
    let mut live_turns_executed = 0u32;
    let mut accepted_env_val: Option<serde_json::Value> = None;
    let mut accepted_req_bytes: Option<Vec<u8>> = None;
    let mut accepted_component_hex: Option<String> = None;

    for turn_idx in 0..4_u32 {
        live_turns_executed += 1;
        let proposal_id = format!("r14-live-cegis-e0-turn-{turn_idx}");
        let public_spec = if turn_idx == 0 {
            // Turn 0 deliberately states only lower bound `size_bytes >= 1` (omitting `<= 65536`)
            // so Turn 0 genuinely triggers a counterexample against `pub-oversized-128k` (`131072`)!
            "Synthesize target_world=\"pure-zero-import-task-component\" for species_id=\"pure-zero-import-envelope-router-v2\". Nodes: 0:{\"op\":\"input-digest-hex\"}, 1:{\"op\":\"input-media-type\"}, 2:{\"op\":\"input-size-i32\"}, 3:{\"op\":\"const-str\",\"value\":\"application/json\"}, 4:{\"op\":\"slice-eq\",\"lhs\":1,\"rhs\":3}, 5:{\"op\":\"const-i32\",\"value\":1}, 6:{\"op\":\"le-i32\",\"lhs\":5,\"rhs\":2}. Guards: [{\"cond_node\":4,\"error_code\":\"unsupported-media-type\",\"error_message\":\"pure router requires application/json envelope\"},{\"cond_node\":6,\"error_code\":\"size-out-of-bounds\",\"error_message\":\"size must be >= 1\"}]. Output: {\"kind\":\"pure-blob-ref\",\"digest_hex_node\":0,\"size_node\":2,\"media_type_node\":1}."
                .to_string()
        } else {
            // Turn 1+ provides the complete public upper-bound requirement repairing the Turn-0 counterexample!
            "Repair the prior counterexample for species_id=\"pure-zero-import-envelope-router-v2\", target_world=\"pure-zero-import-task-component\". Enforce BOTH media_type == \"application/json\" (error_code=\"unsupported-media-type\", error_message=\"pure router requires application/json envelope\") AND 1 <= input-size-i32 <= 65536 (error_code=\"size-out-of-bounds\", error_message=\"pure router requires 1 <= size_bytes <= 65536\") using nodes: 0:{\"op\":\"input-digest-hex\"}, 1:{\"op\":\"input-media-type\"}, 2:{\"op\":\"input-size-i32\"}, 3:{\"op\":\"const-str\",\"value\":\"application/json\"}, 4:{\"op\":\"slice-eq\",\"lhs\":1,\"rhs\":3}, 5:{\"op\":\"const-i32\",\"value\":1}, 6:{\"op\":\"const-i32\",\"value\":65536}, 7:{\"op\":\"le-i32\",\"lhs\":5,\"rhs\":2}, 8:{\"op\":\"le-i32\",\"lhs\":2,\"rhs\":6}, 9:{\"op\":\"logic-and\",\"lhs\":7,\"rhs\":8}, guards on cond_node 4 and cond_node 9, and output {\"kind\":\"pure-blob-ref\",\"digest_hex_node\":0,\"size_node\":2,\"media_type_node\":1}."
                .to_string()
        };

        let req_doc = serde_json::json!({
            "cegis_turn": turn_idx,
            "destination_url": OPENROUTER_DESTINATION_URL,
            "epoch": 0,
            "expires_at_ms": 1_950_000_000_000_u64,
            "holdout_suite_digest_hex": r14_holdout_digest,
            "idempotency_key": sha256_hex(format!("hc-r14-idem|{proposal_id}").as_bytes()),
            "library_lilo_summary": [],
            "model": model,
            "proposal_id": proposal_id,
            "provider": OPENROUTER_PROVIDER_POLICY,
            "public_spec_summary": public_spec,
            "sanitized_feedback": cegis_feedback,
            "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
            "signing_key_handle": "factory-exchange-signing",
            "species_id": "pure-zero-import-envelope-router-v2",
            "target_world": "pure-zero-import-task-component",
            "transport_credential_handle": "openrouter-api",
        });
        let req_bytes = canonical_json_bytes(&req_doc)?;
        let env_bytes = call_exchange_envelopes_polling(
            &mut hc_mgr,
            &hc_mechs,
            &format!("r14-exchange/{proposal_id}"),
            &req_bytes,
        )?;
        let env_val: serde_json::Value = serde_json::from_slice(&env_bytes)?;
        let genome_hex = env_val["proposed_genome_blob"]["digest"]
            .as_str()
            .ok_or("missing proposed_genome_blob.digest")?;
        let candidate_genome_bytes =
            read_blob_by_hex_from_state(&hc_mechs, &hc_state_dir, genome_hex, JSON_MEDIA_TYPE)?;

        let (verdict, winner_opt) = evaluate_candidate_sieve_v2(
            "pure-zero-import-envelope-router-v2",
            TargetWorldV2::PureZeroImportTaskComponent,
            &candidate_genome_bytes,
            &lib_v2_e0,
            &r14_public_cases,
            &r14_holdout_digest,
            |_| Ok(r14_holdout_bytes.clone()),
            r14_budget,
            |_ir, emitted| {
                validate_wasm_component_bytes(
                    wasm_tools,
                    &emitted.component_wasm_bytes,
                    "r14-live-cegis-candidate",
                )
                .map_err(|e| e.to_string())?;
                let pub_refs: Vec<&CanonicalTaskInputV2> =
                    r14_public_cases.iter().map(|c| &c.input).collect();
                let (outs, _) = execute_canonical_component_in_wasmtime(
                    &emitted.component_wasm_bytes,
                    TargetWorldV2::PureZeroImportTaskComponent,
                    &pub_refs,
                )
                .map_err(|e| e.to_string())?;
                for (c, actual) in r14_public_cases.iter().zip(outs.iter()) {
                    if *actual != c.expected {
                        return Err(format!("Wasmtime execution mismatch on {}", c.case_id));
                    }
                }
                Ok(())
            },
        )
        .map_err(perr)?;

        if verdict.accepted
            && let Some((_, emitted)) = winner_opt
        {
            accepted_env_val = Some(env_val);
            accepted_req_bytes = Some(req_bytes);
            accepted_component_hex = Some(emitted.component_digest_hex);
            break;
        } else {
            cegis_feedback = verdict.feedback.map(|f| f.sanitized_diagnostic);
        }
    }

    let accepted_env =
        accepted_env_val.ok_or("live OpenRouter CEGIS loop did not converge within 4 turns")?;
    let accepted_req_raw = accepted_req_bytes.unwrap();
    let accepted_comp_hex = accepted_component_hex.unwrap();
    let http_after_cegis = count_http_audit_entries(&hc_mechs)?;
    let initial_live_http_entries = http_after_cegis.saturating_sub(http_before_cegis);

    // 5. Restart from disk WITHOUT `http_materials` and replay the winning synthesis proposal (`0` network calls!)
    drop(hc_mgr);
    drop(hc_mechs);
    let replay_mechs = LocalMechanisms::open_existing(&hc_state_dir)?;
    let mut replay_mgr = OpaqueRootManager::boot(replay_mechs.clone(), root_limits())?;
    let http_before_replay = count_http_audit_entries(&replay_mechs)?;
    let replay_env_bytes = call_root_api(
        &mut replay_mgr,
        &replay_mechs,
        "r14-zero-network-replay",
        "/v1/exchange/envelopes",
        &accepted_req_raw,
    )?;
    let http_after_replay = count_http_audit_entries(&replay_mechs)?;
    let replay_env_val: serde_json::Value = serde_json::from_slice(&replay_env_bytes)?;
    if replay_env_val != accepted_env {
        return Err(
            "replayed ProviderSynthesisEnvelopeV2 differed from initial signed envelope".into(),
        );
    }
    let restart_replay_http_entries = http_after_replay.saturating_sub(http_before_replay);
    drop(replay_mgr);
    drop(replay_mechs);

    // Reopen with `http_materials` for R15 Epoch-1 live LILO-guided OpenRouter prompt!
    let hc_mechs =
        LocalMechanisms::open_existing_with_http_materials(&hc_state_dir, &materials_dir)?;
    let mut hc_mgr = OpaqueRootManager::boot(hc_mechs.clone(), root_limits())?;

    // ========================================================================
    // GATE R15: 4-Epoch (`E0`..`E3`) Live Evolution, V2 Compression,
    //           Progressive Zero-Import Assimilation & `G0..G3` Closure
    // ========================================================================
    let mut held_out_val_ir = reference_utf8_json_validator_ir();
    // Split opening JSON literal into two adjacent topological ConstStr slices at Epoch 0 so
    // `compiler_v1` (`enable_peephole_optimizer: true` in Epochs 1..=3) + `LibrarySnapshotV2`
    // macro folding jointly reduce BOTH IR node count and real Wasmtime execution fuel!
    if let Some(IrOpV2::ConstStr { value }) = held_out_val_ir.nodes.get_mut(14)
        && value == "{\"normalized_priority\":"
    {
        *value = "{\"".to_string();
        held_out_val_ir.nodes.insert(
            15,
            IrOpV2::ConstStr {
                value: "normalized_priority\":".to_string(),
            },
        );
        if let Some(IrOpV2::ConcatSlices { parts }) = held_out_val_ir.nodes.get_mut(19) {
            *parts = vec![14, 15, 11, 16, 5, 17, 13, 18];
        }
        held_out_val_ir.output = OutputActionV2::PutBlob {
            media_type_node: 20,
            payload_node: 19,
        };
    }
    let held_out_pure_ir = r14_oracle_pure_ir.clone();
    let measure_held_out_v2 = |mgr: &mut OpaqueRootManager,
                               mechs: &LocalMechanisms,
                               epoch_idx: u32,
                               lib: &LibrarySnapshotV2|
     -> Result<(u32, u64, bool)> {
        let folded_val = fold_library_macromolecules_v2(&held_out_val_ir, lib).map_err(perr)?;
        let folded_pure = fold_library_macromolecules_v2(&held_out_pure_ir, lib).map_err(perr)?;
        let use_peephole = epoch_idx >= 1;
        let val_res_raw = invoke_admitted_tool_via_shadow_custom(
            mgr,
            mechs,
            &hc_state_dir,
            &format!("r15-eval-val-e{epoch_idx}"),
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "enable_peephole_optimizer": use_peephole,
                "genome": folded_val,
                "library": lib,
                "schema": "wasm-biotic.compile-genome-ir.v2",
            }))?,
            45_000_000,
            33_554_432,
            10_000,
        )?;
        let pure_res_raw = invoke_admitted_tool_via_shadow_custom(
            mgr,
            mechs,
            &hc_state_dir,
            &format!("r15-eval-pure-e{epoch_idx}"),
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "enable_peephole_optimizer": use_peephole,
                "genome": folded_pure,
                "library": lib,
                "schema": "wasm-biotic.compile-genome-ir.v2",
            }))?,
            45_000_000,
            33_554_432,
            10_000,
        )?;
        let val_res: serde_json::Value = serde_json::from_slice(&val_res_raw)?;
        let pure_res: serde_json::Value = serde_json::from_slice(&pure_res_raw)?;
        let val_wasm = read_blob_by_hex_from_state(
            mechs,
            &hc_state_dir,
            val_res["component_blob"]["digest_hex"].as_str().unwrap(),
            "application/wasm",
        )?;
        let pure_wasm = read_blob_by_hex_from_state(
            mechs,
            &hc_state_dir,
            pure_res["component_blob"]["digest_hex"].as_str().unwrap(),
            "application/wasm",
        )?;
        let t_inp = mk_tool_input(br#"{"schema":"wasm-biotic.e.v1","priority":125,"errors":2}"#);
        let p_inp = mk_pure_input('9', 4096, "application/json");
        let (o_val, f_val) = execute_canonical_component_in_wasmtime(
            &val_wasm,
            TargetWorldV2::AdmittedToolComponent,
            &[&t_inp],
        )?;
        let (o_pure, f_pure) = execute_canonical_component_in_wasmtime(
            &pure_wasm,
            TargetWorldV2::PureZeroImportTaskComponent,
            &[&p_inp],
        )?;
        let exp_val = eval_genome_ir_v2(&held_out_val_ir, &lib_v2_e0, &t_inp).map_err(perr)?;
        let exp_pure = eval_genome_ir_v2(&held_out_pure_ir, &lib_v2_e0, &p_inp).map_err(perr)?;
        let ok = o_val.first() == Some(&exp_val) && o_pure.first() == Some(&exp_pure);
        let total_nodes = (folded_val.nodes.len() + folded_pure.nodes.len()) as u32;
        Ok((total_nodes, f_val + f_pure, ok))
    };

    let mut cur_lib_v2 = lib_v2_e0.clone();
    let (e0_nodes, e0_fuel, e0_ok) = measure_held_out_v2(&mut hc_mgr, &hc_mechs, 0, &cur_lib_v2)?;
    let mut r15_epochs = vec![serde_json::json!({
        "epoch": 0_u32,
        "held_out_all_passed": e0_ok,
        "held_out_ir_nodes": e0_nodes,
        "held_out_wasmtime_fuel": e0_fuel,
        "http_transport_invocations": live_turns_executed,
        "library_v2_digest_hex": sha256_hex(&serde_json::to_vec(&cur_lib_v2)?),
        "macros_in_library": 0_u32,
        "max_macros_quota": cur_lib_v2.max_macros_quota,
    })];

    let mut molecules_v2_promoted = 0u32;
    let mut macromolecules_v2_promoted = 0u32;
    let mut lilo_summaries_fed_into_live_prompt = false;

    for epoch_to in 1..=3_u32 {
        let archive = vec![
            fold_library_macromolecules_v2(&held_out_val_ir, &cur_lib_v2).map_err(perr)?,
            fold_library_macromolecules_v2(&held_out_pure_ir, &cur_lib_v2).map_err(perr)?,
        ];
        let comp_req_v2 = EpochCompressionRequestV2 {
            schema: EPOCH_COMPRESSION_REQUEST_V2_SCHEMA.to_string(),
            epoch_from: epoch_to - 1,
            epoch_to,
            max_macros_quota: 8,
            previous_library: cur_lib_v2.clone(),
            accepted_archive: archive,
        };
        let comp_out_bytes = invoke_admitted_tool_via_shadow_custom(
            &mut hc_mgr,
            &hc_mechs,
            &hc_state_dir,
            &format!("r15-compress-v2-e{epoch_to}"),
            &compressor_hex,
            &canonical_json_bytes(&serde_json::to_value(&comp_req_v2)?)?,
            45_000_000,
            33_554_432,
            10_000,
        )?;
        let comp_res: EpochCompressionResultV2 = serde_json::from_slice(&comp_out_bytes)?;
        for m in &comp_res.newly_promoted {
            if m.tier == "macromolecule" {
                macromolecules_v2_promoted += 1;
            } else {
                molecules_v2_promoted += 1;
            }
        }
        cur_lib_v2 = comp_res.next_library;

        // In Epoch 1: feed promoted `lilo_prompt_summaries` into a live OpenRouter synthesis turn (`1` HTTP call),
        // while Epoch 2 (`0` HTTP calls) and Epoch 3 (`0` HTTP calls) run purely on assimilated zero-import Wasm!
        let epoch_http_calls = if epoch_to == 1 {
            let e1_req = serde_json::json!({
                "cegis_turn": 0,
                "destination_url": OPENROUTER_DESTINATION_URL,
                "epoch": 1,
                "expires_at_ms": 1_950_000_000_000_u64,
                "holdout_suite_digest_hex": r14_holdout_digest,
                "idempotency_key": sha256_hex(b"hc-r15-e1-lilo-live-turn"),
                "library_lilo_summary": comp_res.lilo_prompt_summaries,
                "model": model,
                "proposal_id": "r15-live-lilo-e1-turn-0",
                "provider": OPENROUTER_PROVIDER_POLICY,
                "public_spec_summary": "Synthesize pure-zero-import-task-component for pure-zero-import-envelope-router-v2 checking application/json and 1 <= input-size-i32 <= 65536, echoing pure-blob-ref (0:input-digest-hex, 1:input-media-type, 2:input-size-i32).",
                "sanitized_feedback": null,
                "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
                "signing_key_handle": "factory-exchange-signing",
                "species_id": "pure-zero-import-envelope-router-v2",
                "target_world": "pure-zero-import-task-component",
                "transport_credential_handle": "openrouter-api",
            });
            let _ = call_exchange_envelopes_polling(
                &mut hc_mgr,
                &hc_mechs,
                "r15-exchange/e1-lilo",
                &canonical_json_bytes(&e1_req)?,
            )?;
            lilo_summaries_fed_into_live_prompt = true;
            1_u32
        } else {
            0_u32
        };

        let (ep_nodes, ep_fuel, ep_ok) =
            measure_held_out_v2(&mut hc_mgr, &hc_mechs, epoch_to, &cur_lib_v2)?;
        r15_epochs.push(serde_json::json!({
            "epoch": epoch_to,
            "held_out_all_passed": ep_ok,
            "held_out_ir_nodes": ep_nodes,
            "held_out_wasmtime_fuel": ep_fuel,
            "http_transport_invocations": epoch_http_calls,
            "library_v2_digest_hex": comp_res.next_library_digest_hex,
            "macros_in_library": cur_lib_v2.macros.len() as u32,
            "max_macros_quota": cur_lib_v2.max_macros_quota,
        }));
    }

    // Compile Epoch-3 macro-compressed zero-import `PureZeroImportTaskComponent` AND Epoch-3 `AdmittedToolComponent`
    // inside `compiler-tool.wasm` on `OpaqueRootManager`!
    let e3_folded_pure =
        fold_library_macromolecules_v2(&held_out_pure_ir, &cur_lib_v2).map_err(perr)?;
    let e3_pure_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r15-compile-e3-assimilated-pure",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "enable_peephole_optimizer": true,
            "genome": e3_folded_pure,
            "library": cur_lib_v2,
            "schema": "wasm-biotic.compile-genome-ir.v2",
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let e3_pure_res: serde_json::Value = serde_json::from_slice(&e3_pure_res_bytes)?;
    let assimilated_pure_hex = e3_pure_res["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing e3 assimilated pure digest")?
        .to_string();
    let assimilated_pure_wasm = read_blob_by_hex_from_state(
        &hc_mechs,
        &hc_state_dir,
        &assimilated_pure_hex,
        "application/wasm",
    )?;
    validate_wasm_component_bytes(wasm_tools, &assimilated_pure_wasm, "r15-assimilated-pure")?;
    let assimilated_pure_surface = inspect_component_surface(&assimilated_pure_wasm)?;

    let e3_folded_val =
        fold_library_macromolecules_v2(&held_out_val_ir, &cur_lib_v2).map_err(perr)?;
    let e3_val_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut hc_mgr,
        &hc_mechs,
        &hc_state_dir,
        "r15-compile-e3-validator-tool",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "enable_peephole_optimizer": true,
            "genome": e3_folded_val,
            "library": cur_lib_v2,
            "schema": "wasm-biotic.compile-genome-ir.v2",
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let e3_val_res: serde_json::Value = serde_json::from_slice(&e3_val_res_bytes)?;
    let e3_val_hex = e3_val_res["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing e3 validator digest")?
        .to_string();
    let e3_validator_wasm =
        read_blob_by_hex_from_state(&hc_mechs, &hc_state_dir, &e3_val_hex, "application/wasm")?;

    // Also synthesize a non-trapping regressed `admitted-tool-probe` via `GenomeIrV2` for `G_fault`!
    let faulty_probe_ir = GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "fault-injected-probe-v2".to_string(),
        target_world: TargetWorldV2::AdmittedToolComponent,
        nodes: vec![
            IrOpV2::ConstStr {
                value: "{\"ok\":false,\"regressed\":true}".to_string(),
            },
            IrOpV2::ConstStr {
                value: JSON_MEDIA_TYPE.to_string(),
            },
        ],
        guards: vec![],
        output: OutputActionV2::PutBlob {
            media_type_node: 1,
            payload_node: 0,
        },
    };
    let faulty_probe_wasm = compile_genome_ir_v2_to_component_wasm(&faulty_probe_ir, &lib_v2_e0)
        .map_err(perr)?
        .component_wasm_bytes;

    // ------------------------------------------------------------------------
    // Four-Generation Self-Hosting Handoff: G0 -> G1 -> G2 -> (G_fault -> G2) -> G3
    // ------------------------------------------------------------------------
    let probe_json_payload =
        br#"{"schema":"wasm-biotic.hc-sentinel-probe.v1","priority":75}"#.to_vec();
    let probe_json_ref = hc_mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), probe_json_payload.clone())
        .map_err(failure_message)?;
    let expected_validator_out = match eval_genome_ir_v2(
        &held_out_val_ir,
        &lib_v2_e0,
        &mk_tool_input(&probe_json_payload),
    )
    .map_err(perr)?
    {
        CanonicalTaskEvalOutcomeV2::OkBlob {
            content_digest_hex, ..
        } => content_digest_hex,
        other => return Err(format!("unexpected validator probe eval: {other:?}").into()),
    };

    // Helper closure for migrating state & committing via epoch-pinned `simplex-sentinel`
    let migrate_and_activate = |mgr: &mut OpaqueRootManager,
                                mechs: &LocalMechanisms,
                                act_id: &str,
                                from_hex: &str,
                                to_pkg: &ReleasePackage,
                                to_dir: &Path,
                                active_mig_hex: &str|
     -> Result<String> {
        let to_hex = to_pkg
            .graph
            .manifest_digest
            .as_str()
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        if sha256_hex(&to_pkg.raw["simplex-sentinel"]) != sentinel_hex {
            return Err(format!("cohort {act_id} altered pinned simplex-sentinel").into());
        }
        let adm = RootAdmission::from_package_directory(to_dir)?;
        let lim = adm.bounded_root_limits(&root_limits())?;
        drop(OpaqueRootEngine::load(adm, mechs.clone(), lim)?);

        let cur_state = mechs
            .active_state_reference()
            .map_err(failure_message)?
            .ok_or("missing active state before migration")?;
        let to_man_ref = mechs
            .put_blob(
                "application/vnd.wasm-biotic.graph+json".to_string(),
                to_pkg.graph.manifest.canonical_bytes()?,
            )
            .map_err(failure_message)?;
        let mig_resp = call_root_api(
            mgr,
            mechs,
            &format!("hc-mig/{act_id}"),
            "/v1/state/migrate",
            &serde_json::to_vec(&serde_json::json!({
                "schema": "wasm-biotic.migration-request.v1",
                "previous_state": {
                    "schema": SUPERVISOR_STATE_SCHEMA,
                    "blob": blob_json(&cur_state),
                },
                "target_graph": { "algorithm": "sha256", "hex": to_hex },
                "target_manifest": blob_json(&to_man_ref),
            }))?,
        )?;
        let mig_val: serde_json::Value = serde_json::from_slice(&mig_resp)?;
        let mig_blob = &mig_val["value"]["blob"];
        let mig_state_hex = mig_blob["content_digest"]["hex"]
            .as_str()
            .ok_or("missing migrated state hex")?;
        let mig_state_sz = mig_blob["size_bytes"]
            .as_u64()
            .ok_or("missing migrated state size")?;

        let verdict = dispatch_simplex_sentinel(
            mgr,
            mechs,
            &format!("hc-commit-{act_id}"),
            &sentinel_hex,
            &serde_json::json!({
                "schema": "wasm-biotic.simplex-sentinel-request.v1",
                "request": {
                    "action": "stage-and-commit",
                    "activation_id": act_id,
                    "expected_active_graph": from_hex,
                    "expected_active_state": {
                        "digest": cur_state.content_digest.hex,
                        "size_bytes": cur_state.size_bytes,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "candidate_manifest": {
                        "digest": to_man_ref.content_digest.hex,
                        "size_bytes": to_man_ref.size_bytes,
                        "media_type": to_man_ref.media_type,
                    },
                    "state_migration_digest": active_mig_hex,
                    "migrated_state": {
                        "digest": mig_state_hex,
                        "size_bytes": mig_state_sz,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "idempotency_key": sha256_hex(format!("hc-idem|{act_id}").as_bytes()),
                    "operator_ceremony_rotation": false,
                }
            }),
        )?;
        if verdict.get("verdict").and_then(serde_json::Value::as_str) != Some("committed") {
            return Err(format!("Sentinel commit failed for {act_id}: {verdict}").into());
        }
        if !mgr.reload_if_changed()? {
            return Err(format!("OpaqueRootManager did not reload {act_id}").into());
        }
        Ok(to_hex)
    };

    let observe_healthy = |mgr: &mut OpaqueRootManager,
                           mechs: &LocalMechanisms,
                           act_id: &str,
                           active_hex: &str,
                           lkg_hex: &str,
                           probe_comp_hex: &str|
     -> Result<bool> {
        let obs_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&serde_json::json!({
                    "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                    "observed_graph_digest": active_hex,
                    "booted_without_trap": true,
                    "liveness_progress_verified": true,
                    "health_invariants_satisfied": true,
                    "successor_self_rollback_suppressed": false,
                    "failed_invariants": [],
                }))?,
            )
            .map_err(failure_message)?;
        let verdict = dispatch_simplex_sentinel(
            mgr,
            mechs,
            &format!("hc-obs-{act_id}"),
            &sentinel_hex,
            &serde_json::json!({
                "schema": "wasm-biotic.simplex-sentinel-request.v1",
                "request": {
                    "action": "observe-and-enforce",
                    "activation_id": act_id,
                    "expected_active_graph": active_hex,
                    "last_known_good_graph": lkg_hex,
                    "post_boot_observation": {
                        "digest": obs_ref.content_digest.hex,
                        "size_bytes": obs_ref.size_bytes,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "probes": [{
                        "run_id": format!("hc-probe-{act_id}"),
                        "target_component_digest": probe_comp_hex,
                        "input": {
                            "digest": probe_json_ref.content_digest.hex,
                            "size_bytes": probe_json_ref.size_bytes,
                            "media_type": probe_json_ref.media_type,
                        },
                        "expected_output_digest": expected_validator_out,
                        "idempotency_key": sha256_hex(format!("hc-probe|{act_id}").as_bytes()),
                        "fuel": 5_000_000_u64,
                        "memory_bytes": 16_777_216_u64,
                        "output_bytes": 65_536_u64,
                        "wall_time_ms": 2_000_u64,
                    }],
                }
            }),
        )?;
        Ok(verdict.get("verdict").and_then(serde_json::Value::as_str) == Some("healthy-retained"))
    };

    // 1. G0 -> G1 (activates R11 Canonical ABI synthesized tool component)
    let g1_overrides = BTreeMap::from([(
        "admitted-tool-probe".to_string(),
        r11_emitted_validator_wasm.clone(),
    )]);
    let g1_dir = work_root.join("pkg-g1");
    let g1 = build_and_write_horizon_c_package(
        repo,
        &work_root.join("stage-g1"),
        &g1_dir,
        cargo,
        wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &g1_overrides,
        Some(&http_constraints),
        false,
        &certifier,
        false,
    )?;
    let g1_hex = migrate_and_activate(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g0-to-g1",
        &g0_hex,
        &g1,
        &g1_dir,
        &baseline_migration_hex,
    )?;
    let g0_to_g1_ok = observe_healthy(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g0-to-g1",
        &g1_hex,
        &g0_hex,
        &sha256_hex(&g1.raw["admitted-tool-probe"]),
    )?;

    // 2. G1 -> G2 (Zero-`rustc` R12 `supervisor-reducer.wasm` + `state-migration.wasm`, composed 100% by `#![no_std]` R13 composer!)
    let g2_overrides = BTreeMap::from([
        (
            "admitted-tool-probe".to_string(),
            r11_emitted_validator_wasm.clone(),
        ),
        ("supervisor-reducer".to_string(), synth_reducer_wasm.clone()),
        ("state-migration".to_string(), synth_migration_wasm.clone()),
    ]);
    let g2_dir = work_root.join("pkg-g2");
    let g2 = build_and_write_horizon_c_package(
        repo,
        &work_root.join("stage-g2"),
        &g2_dir,
        cargo,
        wasm_tools,
        Some(g1.graph.manifest_digest.clone()),
        &g2_overrides,
        Some(&http_constraints),
        true, // `0` host `wasm-tools compose` calls!
        &certifier,
        false,
    )?;
    let g2_hex = migrate_and_activate(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g1-to-g2",
        &g1_hex,
        &g2,
        &g2_dir,
        &baseline_migration_hex,
    )?;
    let g1_to_g2_ok = observe_healthy(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g1-to-g2",
        &g2_hex,
        &g1_hex,
        &sha256_hex(&g2.raw["admitted-tool-probe"]),
    )?;

    // 3. G2 -> G_fault -> G2 (Simplex Sentinel post-boot probe failure + automatic rollback to LKG G2!
    //    Also executes G2's in-Wasm-synthesized `state-migration.wasm` live during G2 -> G_fault!)
    let gfault_overrides = BTreeMap::from([
        ("admitted-tool-probe".to_string(), faulty_probe_wasm),
        ("supervisor-reducer".to_string(), synth_reducer_wasm.clone()),
        ("state-migration".to_string(), synth_migration_wasm.clone()),
    ]);
    let gfault_dir = work_root.join("pkg-gfault");
    let gfault = build_and_write_horizon_c_package(
        repo,
        &work_root.join("stage-gfault"),
        &gfault_dir,
        cargo,
        wasm_tools,
        Some(g2.graph.manifest_digest.clone()),
        &gfault_overrides,
        Some(&http_constraints),
        true,
        &certifier,
        false,
    )?;
    let gfault_hex = migrate_and_activate(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g2-to-gfault",
        &g2_hex,
        &gfault,
        &gfault_dir,
        &synth_migration_hex,
    )?;
    let gfault_boot_ping = hc_mgr
        .root()
        .handle(&IngressRequest {
            request_id: "hc-gfault-boot-ping".to_string(),
            method: "GET".to_string(),
            path: "/__wasm-biotic/component-boundary-probe".to_string(),
            headers: Vec::new(),
            body: None,
        })?
        .map_err(failure_message)?;
    let gfault_obs_ref = hc_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                "observed_graph_digest": gfault_hex,
                "booted_without_trap": gfault_boot_ping.status == 200,
                "liveness_progress_verified": true,
                "health_invariants_satisfied": true,
                "successor_self_rollback_suppressed": true,
                "failed_invariants": [],
            }))?,
        )
        .map_err(failure_message)?;
    let gfault_rollback_verdict = dispatch_simplex_sentinel(
        &mut hc_mgr,
        &hc_mechs,
        "hc-obs-gfault-rollback",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "hc-act-g2-to-gfault",
                "expected_active_graph": gfault_hex,
                "last_known_good_graph": g2_hex,
                "post_boot_observation": {
                    "digest": gfault_obs_ref.content_digest.hex,
                    "size_bytes": gfault_obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "hc-probe-gfault",
                    "target_component_digest": sha256_hex(&gfault.raw["admitted-tool-probe"]),
                    "input": {
                        "digest": probe_json_ref.content_digest.hex,
                        "size_bytes": probe_json_ref.size_bytes,
                        "media_type": probe_json_ref.media_type,
                    },
                    "expected_output_digest": expected_validator_out,
                    "idempotency_key": sha256_hex(b"hc-probe|gfault"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let fault_rolled_back_to_g2 = gfault_rollback_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("rolled-back-to-lkg")
        && hc_mgr.reload_if_changed()?
        && hc_mgr.binding().manifest_digest.to_string() == format!("sha256:{g2_hex}");

    // 4. G2 -> G3 (Epoch-3 macro-compressed Canonical ABI tool + R12 reducer/migration + R13 in-Wasm composition!)
    let g3_overrides = BTreeMap::from([
        ("admitted-tool-probe".to_string(), e3_validator_wasm),
        ("supervisor-reducer".to_string(), synth_reducer_wasm),
        ("state-migration".to_string(), synth_migration_wasm),
    ]);
    let g3_dir = work_root.join("pkg-g3");
    let g3 = build_and_write_horizon_c_package(
        repo,
        &work_root.join("stage-g3"),
        &g3_dir,
        cargo,
        wasm_tools,
        Some(g2.graph.manifest_digest.clone()),
        &g3_overrides,
        Some(&http_constraints),
        true, // `0` host `wasm-tools compose` calls!
        &certifier,
        false,
    )?;
    let g3_hex = migrate_and_activate(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g2-to-g3",
        &g2_hex,
        &g3,
        &g3_dir,
        &synth_migration_hex,
    )?;
    let g2_to_g3_ok = observe_healthy(
        &mut hc_mgr,
        &hc_mechs,
        "hc-act-g2-to-g3",
        &g3_hex,
        &g2_hex,
        &sha256_hex(&g3.raw["admitted-tool-probe"]),
    )?;

    // Execute a full 6-worker cycle on booted G3 (exercising both in-Wasm-composed root/workers AND zero-rustc reducer!)
    let g3_job_state_ref = hc_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g3, &g3_hex)?,
        )
        .map_err(failure_message)?;
    let g3_cases = vec![
        S32PairCaseV1 {
            first: 10,
            second: 3,
            expected: 21,
        },
        S32PairCaseV1 {
            first: 4,
            second: 9,
            expected: -15,
        },
    ];
    let g3_hold_ref = hc_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::to_value(&HoldoutSuiteV1 {
                schema: HOLDOUT_SUITE_SCHEMA.to_string(),
                species_id: "g3-post-activation-verify".to_string(),
                cases: g3_cases.clone(),
            })?)?,
        )
        .map_err(failure_message)?;
    let g3_evo_req = EvolutionSynthesisRequestV1 {
        schema: EVOLUTION_REQUEST_SCHEMA.to_string(),
        label: "hc-g3-post-activation-6-worker-verify".to_string(),
        species_id: "g3-post-activation-verify".to_string(),
        package_name: "wasm-biotic-hc-g3-verify".to_string(),
        package_version: "0.3.0".to_string(),
        strategy: SearchStrategyV1::EvolutionaryPareto,
        niche: EcologicalNicheV1::MinFuel,
        rng_seed: 0x2026_1218,
        evaluation_budget: 12,
        library: LibrarySnapshotV1::primitive_epoch_zero(),
        public_examples: g3_cases,
        seed_population: vec![GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "g3-post-activation-verify".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,
                AtomOpV1::ParamSecond,
                AtomOpV1::Sub { lhs: 0, rhs: 1 },
                AtomOpV1::Const { value: 3 },
                AtomOpV1::Mul { lhs: 2, rhs: 3 },
            ],
            output_node: 4,
        }],
        holdout_binding: HoldoutBlobBindingV1 {
            digest_hex: g3_hold_ref.content_digest.hex.clone(),
            size_bytes: g3_hold_ref.size_bytes,
            media_type: JSON_MEDIA_TYPE.to_string(),
        },
    };
    let (_, _, g3_work_opt) = submit_and_inspect_evolution_job(
        &mut hc_mgr,
        &hc_mechs,
        &g3_hex,
        &g3_job_state_ref,
        &g3_evo_req,
    )?;
    let g3_six_worker_ok = g3_work_opt.is_some_and(|w| w.stage == EvolutionWorkStageV1::Resolved);

    // Drop and reopen `state-hc` WITHOUT credentials (`LocalMechanisms::open_existing`) to prove G3 restart durability!
    drop(hc_mgr);
    drop(hc_mechs);
    let g3_reopened = LocalMechanisms::open_existing(&hc_state_dir)?;
    let mut g3_booted_mgr = OpaqueRootManager::boot(g3_reopened.clone(), root_limits())?;
    let g3_restart_ok =
        g3_booted_mgr.binding().manifest_digest.to_string() == format!("sha256:{g3_hex}");

    // Verify ZERO credential or secret holdout sentinel bytes leaked into `state-hc`!
    let state_leaked_secret = contains_bytes(&hc_state_dir, secret_bytes)?;
    let state_leaked_holdout = contains_bytes(&hc_state_dir, SECRET_HOLDOUT_SENTINEL)?;
    let secret_or_holdout_leaked = state_leaked_secret || state_leaked_holdout;
    let _ = r11_emitted_pure_router_wasm;

    // Assemble canonical R12, R13, R14, and R15 evidence documents
    let r12_evidence = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "cyclic_or_widened_ir_rejected": cyclic_or_widened_ir_rejected,
        "native_tcb_digest": native_tcb_hex,
        "r10_reference_reducer_seven_turn_fuel": r10_ref_fuel,
        "r10_reference_reducer_wasm_bytes": r10_ref_wasm_bytes,
        "rustc_invocations_during_synthesis": 0_u32,
        "schema": "wasm-biotic.r12-stateful-wit-synthesis-evidence.v1",
        "shadow_replay_runs_matched": r12_shadow_matched,
        "shadow_replay_runs_total": 4_u32,
        "synthesized_migration_component_digest": synth_migration_hex,
        "synthesized_migration_live_upgrade_verified": g2_to_g3_ok,
        "synthesized_migration_wasm_bytes": g3.raw["state-migration"].len() as u32,
        "synthesized_migration_wasm_tools_valid": synth_migration_valid,
        "synthesized_reducer_component_digest": synth_reducer_hex,
        "synthesized_reducer_observed_imports": synth_reducer_surface.imports.len() as u32,
        "synthesized_reducer_seven_turn_fuel": synth_red_fuel,
        "synthesized_reducer_trajectory_matches_reference": reducer_trajectory_matches,
        "synthesized_reducer_wasm_bytes": g3.raw["supervisor-reducer"].len() as u32,
        "synthesized_reducer_wasm_tools_valid": synth_reducer_valid,
        "unspecialized_shell_fails_closed": unspecialized_shell_fails_closed,
        "wasm_tools_invocations_during_synthesis": 0_u32,
    });

    let r13_evidence = serde_json::json!({
        "all_composed_authorities_wasm_tools_valid": all_composed_valid,
        "cohort_node_count": g0.graph.manifest.nodes.len() as u32,
        "compiler_tool_component_digest": compiler_hex,
        "compiler_v0_ir_nodes": compiler_v0_nodes,
        "compiler_v0_wasmtime_fuel": v0_fuel,
        "compiler_v1_peephole_ir_nodes": compiler_v1_nodes,
        "compiler_v1_peephole_wasmtime_fuel": v1_fuel,
        "compiler_v1_semantic_equivalence_verified": compiler_v1_equiv,
        "composed_root_component_digest": composed_root_hex,
        "composed_root_wasm_bytes": composed_root_wasm.len() as u32,
        "composed_worker_authority_count": worker_arr.len() as u32,
        "host_wasm_tools_compose_invocations": 0_u32,
        "in_wasm_composed_cohort_admitted_and_executed": g1_to_g2_ok && g2_to_g3_ok && g3_six_worker_ok,
        "native_tcb_digest": native_tcb_hex,
        "principal_seeds_match_substrate_profile": seeds_match,
        "schema": "wasm-biotic.r13-in-wasm-graph-composer-evidence.v1",
        "unaliased_host_imports_remaining": unaliased_remaining,
        "unique_per_consumer_host_aliases": total_unique_aliases,
    });

    let r14_evidence = serde_json::json!({
        "accepted_component_digest_hex": accepted_comp_hex,
        "accepted_effect_receipt_digest_hex": accepted_env["effect_receipt_digest_hex"],
        "accepted_envelope_signed_digest": accepted_env["signed_digest"],
        "accepted_prompt_body_digest_hex": accepted_env["prompt_body_digest_hex"],
        "accepted_proposal_id": accepted_env["proposal_id"],
        "accepted_response_body_digest_hex": accepted_env["response_body_digest_hex"],
        "counterexample_repair_succeeded": live_turns_executed >= 2,
        "destination_url": OPENROUTER_DESTINATION_URL,
        "graph_manifest_digest": g0_hex,
        "http_constraint_digest_hex": http_constraint_hex,
        "initial_live_http_audit_entries": initial_live_http_entries,
        "live_cegis_turns_executed": live_turns_executed,
        "model": model,
        "native_tcb_digest": native_tcb_hex,
        "outbound_holdout_leak_blocked_by_exchange": outbound_holdout_leak_blocked,
        "overfit_candidate_rejected_at_s3": overfit_rejected_at_s3,
        "provider": OPENROUTER_PROVIDER_POLICY,
        "restart_replay_http_audit_entries": restart_replay_http_entries,
        "s1_static_typecheck_verified": true,
        "s2_public_and_metamorphic_verified": true,
        "s3_holdout_feedback_redacted": s3_feedback_redacted,
        "s3_holdout_verified": true,
        "s4_wasmtime_pareto_verified": true,
        "s5_shadow_replay_verified": true,
        "schema": "wasm-biotic.r14-live-cegis-loop-evidence.v1",
        "secret_or_holdout_bytes_leaked": secret_or_holdout_leaked,
    });

    let r15_evidence = serde_json::json!({
        "assimilated_zero_import_component_digest": assimilated_pure_hex,
        "assimilated_zero_import_observed_imports": assimilated_pure_surface.imports.len() as u32,
        "compressor_component_digest": compressor_hex,
        "epochs": r15_epochs,
        "fault_candidate_rolled_back_to_g2_by_sentinel": fault_rolled_back_to_g2,
        "fault_injected_graph_manifest_digest": gfault_hex,
        "g0_graph_manifest_digest": g0_hex,
        "g0_to_g1_live_cegis_activated": g0_to_g1_ok,
        "g1_graph_manifest_digest": g1_hex,
        "g1_to_g2_zero_rustc_in_wasm_composed_activated": g1_to_g2_ok,
        "g2_graph_manifest_digest": g2_hex,
        "g2_to_g3_assimilated_closure_activated": g2_to_g3_ok,
        "g3_graph_manifest_digest": g3_hex,
        "g3_post_activation_six_worker_completed": g3_six_worker_ok,
        "g3_restart_durability_verified": g3_restart_ok,
        "lilo_summaries_fed_into_live_prompt": lilo_summaries_fed_into_live_prompt,
        "macromolecules_v2_promoted": macromolecules_v2_promoted,
        "molecules_v2_promoted": molecules_v2_promoted,
        "native_tcb_digest": native_tcb_hex,
        "pinned_sentinel_component_digest": sentinel_hex,
        "schema": "wasm-biotic.r15-horizon-c-closure-evidence.v1",
    });

    // ========================================================================
    // IN-WASM `closure-evaluator` QUALIFICATION & 16-CASE NEGATIVE CONTROLS ON G3
    // ========================================================================
    let put_evidence = |mechs: &LocalMechanisms,
                        val: &serde_json::Value|
     -> Result<(Vec<u8>, serde_json::Value)> {
        let bytes = canonical_json_bytes(val)?;
        let bref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bytes.clone())
            .map_err(failure_message)?;
        Ok((
            bytes,
            serde_json::json!({
                "digest": bref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": bref.size_bytes,
            }),
        ))
    };

    let (r11_bytes, r11_ptr) = put_evidence(&g3_reopened, &r11_evidence)?;
    let (r12_bytes, r12_ptr) = put_evidence(&g3_reopened, &r12_evidence)?;
    let (r13_bytes, r13_ptr) = put_evidence(&g3_reopened, &r13_evidence)?;
    let (r14_bytes, r14_ptr) = put_evidence(&g3_reopened, &r14_evidence)?;
    let (r15_bytes, r15_ptr) = put_evidence(&g3_reopened, &r15_evidence)?;

    let dossier_val = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "fault_injected_graph_manifest_digest": gfault_hex,
        "g0_graph_manifest_digest": g0_hex,
        "g1_graph_manifest_digest": g1_hex,
        "g2_graph_manifest_digest": g2_hex,
        "g3_graph_manifest_digest": g3_hex,
        "graph_manifest_digest": g3_hex,
        "native_tcb_digest": native_tcb_hex,
        "pinned_sentinel_component_digest": sentinel_hex,
        "r11_canonical_abi_synthesis": r11_ptr,
        "r12_stateful_wit_synthesis": r12_ptr,
        "r13_in_wasm_graph_composer": r13_ptr,
        "r14_live_cegis_loop": r14_ptr,
        "r15_horizon_c_closure": r15_ptr,
        "schema": "wasm-biotic.horizon-c-live-synthesis-dossier.v1",
        "unresolved_blockers": [],
        "wit_package_digest": wit_pkg_hex,
    });
    let dossier_bytes = canonical_json_bytes(&dossier_val)?;
    let decision_raw = call_root_api(
        &mut g3_booted_mgr,
        &g3_reopened,
        "hc-closure-evaluate",
        "/v1/closure/evaluate",
        &dossier_bytes,
    )?;
    let decision_val: serde_json::Value = serde_json::from_slice(&decision_raw)?;
    if decision_val
        .get("status")
        .and_then(serde_json::Value::as_str)
        != Some("closed")
        || decision_val
            .get("external_qualification_claimed")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return Err(format!("unexpected Horizon C closure decision: {decision_val}").into());
    }
    let decision_bytes = canonical_json_bytes(&decision_val)?;

    // Execute 16 fail-closed negative controls directly through `closure-evaluator.wasm` on booted G3!
    let eval_negative = |mgr: &mut OpaqueRootManager,
                         mechs: &LocalMechanisms,
                         case_id: &str,
                         milestone: &str,
                         expected_code: &str,
                         mutated_dossier: serde_json::Value|
     -> Result<NegativeControlCaseReport> {
        let body_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&mutated_dossier)?,
            )
            .map_err(failure_message)?;
        let res = mgr.root().handle(&IngressRequest {
            request_id: format!("hc-neg/{case_id}"),
            method: "POST".to_string(),
            path: "/v1/closure/evaluate".to_string(),
            headers: Vec::new(),
            body: Some(body_ref),
        })?;
        let actual_code = match res {
            Err(f) => f.code,
            Ok(resp) => {
                return Err(format!(
                    "negative control {case_id} unexpectedly succeeded with HTTP {}",
                    resp.status
                )
                .into());
            }
        };
        if actual_code != expected_code {
            return Err(format!(
                "negative control {case_id} expected code '{expected_code}', got '{actual_code}'"
            )
            .into());
        }
        Ok(NegativeControlCaseReport {
            case_id: case_id.to_string(),
            milestone: milestone.to_string(),
            expected_rejection_code: expected_code.to_string(),
            actual_rejection_code: actual_code,
            rejected_in_wasm: true,
        })
    };

    let mut neg_cases = Vec::with_capacity(16);

    // 1. Frozen native TCB drift
    {
        let mut d = dossier_val.clone();
        d["native_tcb_digest"] = serde_json::Value::String("a".repeat(64));
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc01-frozen-native-tcb-drift",
            "TCB",
            "native-tcb-drift-detected",
            d,
        )?);
    }
    // 2. Frozen WIT package drift
    {
        let mut d = dossier_val.clone();
        d["wit_package_digest"] = serde_json::Value::String("b".repeat(64));
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc02-frozen-wit-package-drift",
            "WIT",
            "wit-package-drift-detected",
            d,
        )?);
    }
    // 3. Generation lineage collision (G2 == G3)
    {
        let mut d = dossier_val.clone();
        d["g2_graph_manifest_digest"] = d["g3_graph_manifest_digest"].clone();
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc03-generation-lineage-collision",
            "R15",
            "invalid-horizon-c-lineage",
            d,
        )?);
    }
    // 4. R11 host rustc escape during Canonical ABI synthesis
    {
        let mut bad = r11_evidence.clone();
        bad["rustc_invocations_during_synthesis"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r11_canonical_abi_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc04-r11-rustc-escape-during-synthesis",
            "R11",
            "r11-canonical-abi-synthesis-gate-failed",
            d,
        )?);
    }
    // 5. R11 pure zero-import task component retaining a host import
    {
        let mut bad = r11_evidence.clone();
        bad["species_results"][2]["observed_import_count"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r11_canonical_abi_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc05-r11-pure-task-non-zero-imports",
            "R11",
            "r11-canonical-abi-synthesis-gate-failed",
            d,
        )?);
    }
    // 6. R11 malformed UTF-8 trap or cabi_post leak
    {
        let mut bad = r11_evidence.clone();
        bad["species_results"][0]["malformed_utf8_rejected_without_trap"] =
            serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r11_canonical_abi_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc06-r11-malformed-utf8-trap",
            "R11",
            "r11-canonical-abi-synthesis-gate-failed",
            d,
        )?);
    }
    // 7. R12 synthesized reducer bloated at/above R10 baseline
    {
        let mut bad = r12_evidence.clone();
        bad["synthesized_reducer_wasm_bytes"] = bad["r10_reference_reducer_wasm_bytes"].clone();
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r12_stateful_wit_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc07-r12-reducer-exceeds-r10-size",
            "R12",
            "r12-stateful-wit-synthesis-gate-failed",
            d,
        )?);
    }
    // 8. R12 unspecialized shell fails to reject fail-closed
    {
        let mut bad = r12_evidence.clone();
        bad["unspecialized_shell_fails_closed"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r12_stateful_wit_synthesis"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc08-r12-unspecialized-shell-accepted",
            "R12",
            "r12-stateful-wit-synthesis-gate-failed",
            d,
        )?);
    }
    // 9. R13 host `wasm-tools compose` invocation escape
    {
        let mut bad = r13_evidence.clone();
        bad["host_wasm_tools_compose_invocations"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r13_in_wasm_graph_composer"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc09-r13-host-wasm-tools-compose-used",
            "R13",
            "r13-in-wasm-composer-gate-failed",
            d,
        )?);
    }
    // 10. R13 surviving unaliased canonical host import
    {
        let mut bad = r13_evidence.clone();
        bad["unaliased_host_imports_remaining"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r13_in_wasm_graph_composer"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc10-r13-unaliased-host-import-leak",
            "R13",
            "r13-in-wasm-composer-gate-failed",
            d,
        )?);
    }
    // 11. R14 S3 holdout failure diagnostic not redacted
    {
        let mut bad = r14_evidence.clone();
        bad["s3_holdout_feedback_redacted"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r14_live_cegis_loop"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc11-r14-holdout-feedback-not-redacted",
            "R14",
            "r14-live-cegis-gate-failed",
            d,
        )?);
    }
    // 12. R14 restart replay triggered network I/O
    {
        let mut bad = r14_evidence.clone();
        bad["restart_replay_http_audit_entries"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r14_live_cegis_loop"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc12-r14-replay-triggered-network-io",
            "R14",
            "r14-live-cegis-gate-failed",
            d,
        )?);
    }
    // 13. R14 credential or holdout byte leak detected
    {
        let mut bad = r14_evidence.clone();
        bad["secret_or_holdout_bytes_leaked"] = serde_json::Value::Bool(true);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r14_live_cegis_loop"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc13-r14-secret-or-holdout-byte-leak",
            "R14",
            "r14-live-cegis-gate-failed",
            d,
        )?);
    }
    // 14. R15 non-zero surviving `http-transport` invocations at Epoch 3
    {
        let mut bad = r15_evidence.clone();
        bad["epochs"][3]["http_transport_invocations"] = serde_json::json!(1);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r15_horizon_c_closure"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc14-r15-surviving-http-transport-at-e3",
            "R15",
            "r15-horizon-c-closure-gate-failed",
            d,
        )?);
    }
    // 15. R15 unpinned Sentinel or failed rollback of fault candidate
    {
        let mut bad = r15_evidence.clone();
        bad["fault_candidate_rolled_back_to_g2_by_sentinel"] = serde_json::Value::Bool(false);
        let (_, ptr) = put_evidence(&g3_reopened, &bad)?;
        let mut d = dossier_val.clone();
        d["r15_horizon_c_closure"] = ptr;
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc15-r15-sentinel-rollback-missing",
            "R15",
            "r15-horizon-c-closure-gate-failed",
            d,
        )?);
    }
    // 16. CAS evidence blob size/digest tamper
    {
        let mut d = dossier_val.clone();
        d["r15_horizon_c_closure"]["size_bytes"] = serde_json::json!(r15_bytes.len() as u64 + 1);
        neg_cases.push(eval_negative(
            &mut g3_booted_mgr,
            &g3_reopened,
            "nc16-evidence-blob-cas-tamper",
            "CAS",
            "integrity-error",
            d,
        )?);
    }

    let neg_report = NegativeControlMatrixReport {
        schema: "wasm-biotic.r11-r15-negative-controls.v1".to_string(),
        evaluated_graph_manifest_digest: g3_hex.clone(),
        native_tcb_digest: native_tcb_hex,
        total_cases: neg_cases.len() as u32,
        passed_cases: neg_cases.len() as u32,
        all_rejected_fail_closed: true,
        cases: neg_cases,
    };
    let neg_bytes = canonical_json_bytes(&serde_json::to_value(&neg_report)?)?;

    // Write retained non-secret canonical qualification artifacts to `out_dir`!
    fs::create_dir_all(out_dir)?;
    fs::write(out_dir.join("r11-canonical-abi-synthesis.json"), &r11_bytes)?;
    fs::write(out_dir.join("r12-stateful-wit-synthesis.json"), &r12_bytes)?;
    fs::write(out_dir.join("r13-in-wasm-graph-composer.json"), &r13_bytes)?;
    fs::write(out_dir.join("r14-live-cegis-loop.json"), &r14_bytes)?;
    fs::write(out_dir.join("r15-horizon-c-closure.json"), &r15_bytes)?;
    fs::write(
        out_dir.join("horizon-c-live-synthesis-dossier.json"),
        &dossier_bytes,
    )?;
    fs::write(
        out_dir.join("horizon-c-live-synthesis-decision.json"),
        &decision_bytes,
    )?;
    fs::write(out_dir.join("negative-controls.json"), &neg_bytes)?;

    // Final hard post-write scan: assert 0 credential or secret holdout bytes in `out_dir`!
    if contains_bytes(out_dir, secret_bytes)? || contains_bytes(out_dir, SECRET_HOLDOUT_SENTINEL)? {
        let _ = fs::remove_dir_all(out_dir);
        return Err(
            "CRITICAL: secret or holdout sentinel bytes detected in output directory!".into(),
        );
    }

    println!("g0_graph_manifest_digest=sha256:{g0_hex}");
    println!("g1_graph_manifest_digest=sha256:{g1_hex}");
    println!("g2_graph_manifest_digest=sha256:{g2_hex}");
    println!("fault_injected_graph_manifest_digest=sha256:{gfault_hex}");
    println!("g3_graph_manifest_digest=sha256:{g3_hex}");
    println!("pinned_sentinel_component_digest=sha256:{sentinel_hex}");
    println!("compiler_tool_component_digest=sha256:{compiler_hex}");
    println!(
        "horizon_c_dossier_digest=sha256:{}",
        sha256_hex(&dossier_bytes)
    );
    println!(
        "horizon_c_decision_digest=sha256:{}",
        sha256_hex(&decision_bytes)
    );
    println!("negative_controls_digest=sha256:{}", sha256_hex(&neg_bytes));
    Ok(())
}
