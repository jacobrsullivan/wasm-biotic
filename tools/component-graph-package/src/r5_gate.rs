//! R5 External North-Star live OpenRouter cycle and Wasm dossier evaluation drivers.
//!
//! All provider framing, response parsing, envelope signing, six-worker execution
//! and six-key Ed25519 dossier evaluation execute inside admitted `#![no_std]`
//! WebAssembly components on `wasm_biotic_kernel`.

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::JobResultV1;
use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::{
    BlobRef as KernelBlobRef, Digest as KernelDigest, HashAlgorithm as KernelHashAlgorithm,
};
use wasm_biotic_kernel::{
    LocalMechanisms, OpaqueRootManager, RootAdmission, Sha256Digest, TrustedCertifier,
    canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::r1;

use crate::{Result, blob_json, failure_message};

const PROVIDER_EXCHANGE_REQUEST_SCHEMA: &str = "wasm-biotic.provider-exchange-request.v1";
const LIVE_PROVIDER_EXCHANGE_SCHEMA: &str = "wasm-biotic.r5-live-provider-exchange.v1";
const OPENROUTER_PROVIDER_POLICY: &str = "openrouter-chat-completions-v1";
const OPENROUTER_DESTINATION_URL: &str = "https://openrouter.ai/api/v1/chat/completions";

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn contains_bytes(root: &Path, needle: &[u8]) -> Result<bool> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(
                format!("unexpected symlink in mechanism state: {}", path.display()).into(),
            );
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            let bytes = fs::read(path)?;
            if bytes.windows(needle.len()).any(|window| window == needle) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn initial_supervisor_state_from_package_dir(
    package_dir: &Path,
    graph_hex: &str,
) -> Result<Vec<u8>> {
    let manifest_bytes = fs::read(package_dir.join("manifest.json"))?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)?;
    let nodes = manifest
        .get("nodes")
        .and_then(serde_json::Value::as_array)
        .ok_or("package manifest.json is missing nodes array")?;

    let node_digest = |id: &str| -> Result<serde_json::Value> {
        let node = nodes
            .iter()
            .find(|item| item.get("id").and_then(serde_json::Value::as_str) == Some(id))
            .ok_or_else(|| format!("package manifest missing node {id}"))?;
        let raw = node
            .get("component_digest")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("node {id} missing component_digest"))?;
        let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
        Ok(serde_json::json!({
            "algorithm": "sha256",
            "hex": hex,
        }))
    };

    Ok(serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.supervisor-state.v1",
        "graph_digest": {"algorithm": "sha256", "hex": graph_hex},
        "last_event_sequence": 0,
        "worker_components": {
            "planner": node_digest("planner-worker")?,
            "builder": node_digest("builder-worker")?,
            "validator": node_digest("validator-worker")?,
            "reviewer": node_digest("reviewer-worker")?,
            "packager": node_digest("packager-worker")?,
            "continuity-worker": node_digest("continuity-worker")?,
        },
        "service_components": {
            "build": node_digest("build-service")?,
            "packaging": node_digest("packaging-service")?,
            "validation": node_digest("validation-service")?,
            "review": node_digest("review-service")?,
            "continuity": node_digest("continuity-service")?,
            "scheduling": node_digest("scheduling-service")?,
            "operations": node_digest("operations-service")?,
        },
        "jobs": {},
        "active_executions": {},
        "completed_executions": {},
    }))?)
}

pub fn run_r5_live_cycle<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut package = None;
    let mut state = None;
    let mut http_materials = None;
    let mut precommit_digest = None;
    let mut constraint_digest = None;
    let mut model = "openai/gpt-4o-mini".to_string();
    let mut proposal_id = "r5-openrouter-proposal-01".to_string();
    let mut fixture_label = "r5-openrouter-cohort-01".to_string();
    let mut secret_file = None;
    let mut out_evidence = None;
    let mut out_prompt_body = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--package" => {
                package = Some(PathBuf::from(args.next().ok_or("--package requires PATH")?))
            }
            "--state" => state = Some(PathBuf::from(args.next().ok_or("--state requires PATH")?)),
            "--http-materials" => {
                http_materials = Some(PathBuf::from(
                    args.next().ok_or("--http-materials requires PATH")?,
                ))
            }
            "--precommit-digest" => {
                precommit_digest = Some(args.next().ok_or("--precommit-digest requires HEX")?)
            }
            "--constraint-digest" => {
                constraint_digest = Some(args.next().ok_or("--constraint-digest requires DIGEST")?)
            }
            "--model" => model = args.next().ok_or("--model requires NAME")?,
            "--proposal-id" => proposal_id = args.next().ok_or("--proposal-id requires ID")?,
            "--fixture-label" => {
                fixture_label = args.next().ok_or("--fixture-label requires LABEL")?
            }
            "--secret-file" => {
                secret_file = Some(PathBuf::from(
                    args.next().ok_or("--secret-file requires PATH")?,
                ))
            }
            "--out-evidence" => {
                out_evidence = Some(PathBuf::from(
                    args.next().ok_or("--out-evidence requires PATH")?,
                ))
            }
            "--out-prompt-body" => {
                out_prompt_body = Some(PathBuf::from(
                    args.next().ok_or("--out-prompt-body requires PATH")?,
                ))
            }
            other => return Err(format!("unknown r5-live-cycle argument: {other}").into()),
        }
    }

    let package = package.ok_or("--package is required")?;
    let state = state.ok_or("--state is required")?;
    let http_materials = http_materials.ok_or("--http-materials is required")?;
    let precommit_raw = precommit_digest.ok_or("--precommit-digest is required")?;
    let precommit_hex = precommit_raw
        .strip_prefix("sha256:")
        .unwrap_or(&precommit_raw)
        .to_string();
    let expected_constraint: Sha256Digest = constraint_digest
        .ok_or("--constraint-digest is required")?
        .parse()?;
    let secret_file = secret_file.ok_or("--secret-file is required")?;
    let out_evidence = out_evidence.ok_or("--out-evidence is required")?;

    let secret = fs::read(&secret_file)?;
    if secret.len() < 16 {
        return Err("secret sentinel file must be at least 16 bytes".into());
    }

    let (intent_bytes, intent_digest_hex, tree_digest_hex, artifact_digest_hex) =
        r1::canonical_openrouter_intent_fixture(&fixture_label);
    let idempotency_key = sha256_hex(
        format!(
            "wasm-biotic.r5-provider-idempotency.v1|{proposal_id}|{intent_digest_hex}|{tree_digest_hex}|{artifact_digest_hex}"
        )
        .as_bytes(),
    );

    let provider_request = serde_json::json!({
        "artifact_digest_hex": artifact_digest_hex,
        "destination_url": OPENROUTER_DESTINATION_URL,
        "expires_at_ms": 1_893_456_000_000_u64,
        "idempotency_key": idempotency_key,
        "model": model,
        "proposal_id": proposal_id,
        "provider": OPENROUTER_PROVIDER_POLICY,
        "request_digest_hex": intent_digest_hex,
        "schema": PROVIDER_EXCHANGE_REQUEST_SCHEMA,
        "signing_key_handle": "factory-exchange-signing",
        "transport_credential_handle": "openrouter-api",
        "tree_digest_hex": tree_digest_hex,
    });
    let provider_request_bytes = canonical_json_bytes(&provider_request)?;
    if provider_request_bytes
        .windows(secret.len())
        .any(|window| window == secret)
    {
        return Err("provider request bytes unexpectedly contained secret bytes".into());
    }

    let mechanisms = LocalMechanisms::open_existing_with_http_materials(&state, &http_materials)?;
    mechanisms.create_ed25519_key("factory-exchange-signing")?;
    let request_ref = mechanisms
        .put_blob("application/json".to_string(), provider_request_bytes)
        .map_err(failure_message)?;
    let ingress = IngressRequest {
        request_id: format!("r5-openrouter-exchange/{proposal_id}"),
        method: "POST".to_string(),
        path: "/v1/exchange/envelopes".to_string(),
        headers: Vec::new(),
        body: Some(request_ref),
    };

    let observer = mechanisms.clone();
    let admission = RootAdmission::from_package_directory(&package)?;
    let expected_graph = admission.manifest_digest;
    let graph_hex = expected_graph
        .to_string()
        .strip_prefix("sha256:")
        .unwrap_or("")
        .to_string();
    let operator_capacity = mechanisms.root_runtime_capacity();
    let active = mechanisms
        .active_manifest_reference()
        .map_err(failure_message)?;
    let mut manager = match active {
        None => OpaqueRootManager::bootstrap(admission, mechanisms, operator_capacity)?,
        Some(reference) => {
            let selected: Sha256Digest =
                format!("sha256:{}", reference.content_digest.hex).parse()?;
            if selected != expected_graph {
                return Err(format!(
                    "package manifest {expected_graph} is not active manifest {selected}"
                )
                .into());
            }
            OpaqueRootManager::boot(mechanisms, operator_capacity)?
        }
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
                thread::sleep(Duration::from_millis(25));
            }
            Err(failure) => {
                return Err(format!(
                    "exchange-service rejected live OpenRouter proposal: {}: {}",
                    failure.code, failure.message
                )
                .into());
            }
        }
    }
    let accepted = accepted.ok_or_else(|| {
        format!(
            "live OpenRouter proposal did not complete within 30s (last status: {:?})",
            last_failure
        )
    })?;
    if accepted.status != 200 {
        return Err(format!("exchange route returned HTTP {}", accepted.status).into());
    }
    let envelope_ref = accepted
        .body
        .clone()
        .ok_or("exchange route returned no proposal envelope blob")?;
    let envelope_bytes = observer.get_blob(envelope_ref).map_err(failure_message)?;
    let envelope: r1::ProviderProposalEnvelopeV1 = serde_json::from_slice(&envelope_bytes)?;
    if envelope.recommendation != "validate" || !envelope.external_transport_used {
        return Err(format!(
            "live OpenRouter proposal did not return external 'validate' recommendation: {:?}",
            envelope.recommendation
        )
        .into());
    }

    // Export the exact prompt body blob constructed inside Wasm so the cross-host
    // `tlsn` MPC-TLS witness can prove byte-for-byte prompt equality.
    if let Some(prompt_out_path) = out_prompt_body {
        let mut found_prompt = None;
        for size in 1..65_536_u64 {
            let pref = KernelBlobRef {
                content_digest: KernelDigest {
                    algorithm: KernelHashAlgorithm::Sha256,
                    hex: envelope.prompt_body_digest_hex.clone(),
                },
                size_bytes: size,
                media_type: "application/json".to_string(),
            };
            if let Ok(bytes) = observer.get_blob(pref) {
                found_prompt = Some(bytes);
                break;
            }
        }
        let prompt_bytes = found_prompt.ok_or("could not retrieve Wasm prompt body blob")?;
        if sha256_hex(&prompt_bytes) != envelope.prompt_body_digest_hex {
            return Err("retrieved prompt body digest mismatch".into());
        }
        if let Some(parent) = prompt_out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&prompt_out_path, &prompt_bytes)?;
    }

    let trace = observer.authority_trace()?;
    let http_entries = trace
        .iter()
        .filter(|entry| entry.capability == "http-transport")
        .collect::<Vec<_>>();
    if http_entries.len() < 2
        || !http_entries.iter().any(|entry| entry.method == "start")
        || !http_entries.iter().any(|entry| entry.method == "poll")
    {
        return Err("authority trace did not record both http-transport start and poll".into());
    }
    for entry in &http_entries {
        if entry.graph_manifest_digest != expected_graph
            || entry.constraint_digest != expected_constraint
        {
            return Err(
                "http-transport authority trace entry violated graph or constraint binding".into(),
            );
        }
    }
    let initial_http_count = http_entries.len() as u64;
    let outcome_bytes = canonical_json_bytes(&accepted)?;

    // Reopen durable state and verify exact single-dispatch replay (0 new HTTP calls).
    drop(manager);
    drop(observer);
    let reopened = LocalMechanisms::open_existing_with_http_materials(&state, &http_materials)?;
    let replay_observer = reopened.clone();
    let replay_capacity = reopened.root_runtime_capacity();
    let mut replay_manager = OpaqueRootManager::boot(reopened, replay_capacity)?;
    let replayed = replay_manager
        .root()
        .handle(&ingress)?
        .map_err(failure_message)?;
    if canonical_json_bytes(&replayed)? != outcome_bytes {
        return Err("reopened provider proposal replay returned different response bytes".into());
    }
    let replay_http_count = replay_observer
        .authority_trace()?
        .iter()
        .filter(|entry| entry.capability == "http-transport")
        .count() as u64;
    if replay_http_count != 0 {
        return Err(format!(
            "durable replay unexpectedly performed {replay_http_count} HTTP calls"
        )
        .into());
    }

    // Now submit and complete the full 6-worker, 12-operation factory job consuming
    // the live signed OpenRouter proposal envelope!
    let change_request_bytes =
        r1::attach_openrouter_provider_envelope(&intent_bytes, envelope.clone())
            .map_err(|err| format!("{}: {}", err.code, err.message))?;
    let initial_state_bytes = initial_supervisor_state_from_package_dir(&package, &graph_hex)?;
    let initial_state_ref = replay_observer
        .put_blob("application/json".to_string(), initial_state_bytes)
        .map_err(failure_message)?;
    let source_ref = replay_observer
        .put_blob(
            r1::CHANGE_REQUEST_MEDIA_TYPE.to_string(),
            change_request_bytes,
        )
        .map_err(failure_message)?;
    let submit_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.factory-submit.v1",
        "graph_digest": {"algorithm": "sha256", "hex": graph_hex},
        "initial_state": {
            "schema": "wasm-biotic.supervisor-state.v1",
            "blob": blob_json(&initial_state_ref),
        },
        "source": blob_json(&source_ref),
    }))?;
    let submit_ref = replay_observer
        .put_blob("application/json".to_string(), submit_bytes)
        .map_err(failure_message)?;
    let job_id = replay_manager
        .root()
        .submit(&submit_ref)?
        .map_err(failure_message)?;
    let inspect_ref = replay_manager
        .root()
        .inspect(&job_id)?
        .map_err(failure_message)?;
    let inspect_bytes = replay_observer
        .get_blob(inspect_ref)
        .map_err(failure_message)?;
    let job_result: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
    let output_ptr = job_result
        .output
        .ok_or("6-worker OpenRouter job completed without terminal output blob")?;
    let final_output_ref = KernelBlobRef {
        content_digest: KernelDigest {
            algorithm: KernelHashAlgorithm::Sha256,
            hex: output_ptr.content_digest.hex,
        },
        size_bytes: output_ptr.size_bytes,
        media_type: output_ptr.media_type,
    };
    let final_output_bytes = replay_observer
        .get_blob(final_output_ref)
        .map_err(failure_message)?;
    let summary = r1::verify_resolved_work_state(&final_output_bytes)
        .map_err(|err| format!("{}: {}", err.code, err.message))?;
    if summary.operation_history.len() != 12
        || summary.provider_policy != OPENROUTER_PROVIDER_POLICY
        || !summary.review_approved
        || !summary.package_verified
        || !summary.evidence_resolved
    {
        return Err("6-worker OpenRouter job summary failed semantic closure assertions".into());
    }

    drop(replay_manager);
    let secret_leak_detected = contains_bytes(&state, &secret)?;
    if secret_leak_detected {
        return Err(
            "CRITICAL: secret credential bytes escaped into durable mechanism state".into(),
        );
    }

    let tcb_digest_full = compiled_native_tcb_inventory_digest().to_string();
    let tcb_hex = tcb_digest_full
        .strip_prefix("sha256:")
        .unwrap_or(&tcb_digest_full);
    let constraint_full = expected_constraint.to_string();
    let constraint_hex = constraint_full
        .strip_prefix("sha256:")
        .unwrap_or(&constraint_full);

    let evidence_value = serde_json::json!({
        "destination_url": OPENROUTER_DESTINATION_URL,
        "graph_manifest_digest": graph_hex,
        "http_constraint_digest_hex": constraint_hex,
        "model": model,
        "native_tcb_digest": tcb_hex,
        "operation_count": summary.operation_history.len() as u32,
        "precommit_digest_hex": precommit_hex,
        "proposal_envelope": serde_json::to_value(&envelope)?,
        "provider": OPENROUTER_PROVIDER_POLICY,
        "resolved_provider_policy": summary.provider_policy,
        "resolved_work_digest_hex": summary.resolved_digest_hex,
        "restart_replay_http_entries": replay_http_count,
        "schema": LIVE_PROVIDER_EXCHANGE_SCHEMA,
        "secret_leak_detected": secret_leak_detected,
        "single_dispatch_initial_http_entries": initial_http_count,
        "six_worker_job_completed": true,
        "six_worker_job_id": job_id,
    });
    let evidence_bytes = canonical_json_bytes(&evidence_value)?;
    if evidence_bytes
        .windows(secret.len())
        .any(|window| window == secret)
    {
        return Err("CRITICAL: secret credential bytes appeared in evidence output".into());
    }
    if let Some(parent) = out_evidence.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_evidence, &evidence_bytes)?;
    println!(
        "live_provider_exchange_digest=sha256:{}",
        sha256_hex(&evidence_bytes)
    );
    println!("six_worker_job_id={job_id}");
    Ok(())
}

pub fn run_r5_evaluate_dossier<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut package = None;
    let mut certifier_pk_hex = None;
    let mut dossier_path = None;
    let mut blobs = Vec::new();
    let mut out_decision = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--package" => {
                package = Some(PathBuf::from(args.next().ok_or("--package requires PATH")?))
            }
            "--certifier-public-key-hex" => {
                certifier_pk_hex = Some(
                    args.next()
                        .ok_or("--certifier-public-key-hex requires HEX")?,
                )
            }
            "--dossier" => {
                dossier_path = Some(PathBuf::from(args.next().ok_or("--dossier requires PATH")?))
            }
            "--blob" => blobs.push(PathBuf::from(args.next().ok_or("--blob requires PATH")?)),
            "--out-decision" => {
                out_decision = Some(PathBuf::from(
                    args.next().ok_or("--out-decision requires PATH")?,
                ))
            }
            other => return Err(format!("unknown r5-evaluate-dossier argument: {other}").into()),
        }
    }

    let package = package.ok_or("--package is required")?;
    let certifier_pk_hex = certifier_pk_hex.ok_or("--certifier-public-key-hex is required")?;
    let dossier_path = dossier_path.ok_or("--dossier is required")?;
    let out_decision = out_decision.ok_or("--out-decision is required")?;

    let state_dir = std::env::temp_dir().join(format!(
        "wasm-biotic-r5-eval-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    if state_dir.exists() {
        fs::remove_dir_all(&state_dir)?;
    }

    let result = (|| -> Result<()> {
        let admission = RootAdmission::from_package_directory(&package)?;
        let local_config = admission.local_config_ceiling()?;
        let trusted_manifest = admission.manifest_digest;
        let trusted_certifier = TrustedCertifier::from_public_key_hex(&certifier_pk_hex)?;
        let mechanisms = LocalMechanisms::initialize(
            &state_dir,
            local_config,
            trusted_manifest,
            trusted_certifier,
        )?;
        for blob_path in &blobs {
            let bytes = fs::read(blob_path)?;
            let _ = mechanisms
                .put_blob("application/json".to_string(), bytes)
                .map_err(failure_message)?;
        }
        let dossier_bytes = fs::read(&dossier_path)?;
        let dossier_ref = mechanisms
            .put_blob("application/json".to_string(), dossier_bytes)
            .map_err(failure_message)?;
        let ingress = IngressRequest {
            request_id: "r5-closure-evaluate".to_string(),
            method: "POST".to_string(),
            path: "/v1/closure/evaluate".to_string(),
            headers: Vec::new(),
            body: Some(dossier_ref),
        };

        let capacity = mechanisms.root_runtime_capacity();
        let mut manager = OpaqueRootManager::bootstrap(admission, mechanisms.clone(), capacity)?;
        let first_resp = manager
            .root()
            .handle(&ingress)?
            .map_err(|f| format!("{}: {}", f.code, f.message))?;
        if first_resp.status != 200 {
            return Err(format!("closure route returned HTTP {}", first_resp.status).into());
        }
        let first_ref = first_resp
            .body
            .ok_or("closure route returned no decision blob")?;
        let first_bytes = mechanisms.get_blob(first_ref).map_err(failure_message)?;

        // Reopen mechanism state from disk and re-evaluate through Wasm to verify
        // durable reopen determinism.
        drop(manager);
        drop(mechanisms);
        let reopened = LocalMechanisms::open_existing(&state_dir)?;
        let reopened_cap = reopened.root_runtime_capacity();
        let mut reopened_manager = OpaqueRootManager::boot(reopened.clone(), reopened_cap)?;
        let second_resp = reopened_manager
            .root()
            .handle(&ingress)?
            .map_err(|f| format!("{}: {}", f.code, f.message))?;
        let second_ref = second_resp
            .body
            .ok_or("reopened closure route returned no decision blob")?;
        let second_bytes = reopened.get_blob(second_ref).map_err(failure_message)?;
        if first_bytes != second_bytes {
            return Err("reopened Wasm closure-evaluator decision diverged".into());
        }

        let parsed: serde_json::Value = serde_json::from_slice(&first_bytes)?;
        let canonical = canonical_json_bytes(&parsed)?;
        if let Some(parent) = out_decision.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_decision, &canonical)?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&state_dir);
    result
}
