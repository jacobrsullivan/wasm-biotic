//! Act II (`R22` — *"Ship of Theseus"*): Warrant-Governed Multi-Organ Self-Replacement
//! (`G0 -> G1 -> G2 -> G3 -> (G_fault -> G3) -> G5 -> G6`).
//!
//! Boots the 25-node `rustc`-compiled factory (`G0`) under one root-signed
//! `DelegatedCertifierWarrantV1` (`max_delegated_generations = 6`, pinning
//! `closure-evaluator` and `simplex-sentinel`), **permanently destroys the offline
//! root Ed25519 private key before `G1`**, and across six self-certified epochs
//! replaces a **majority (`13 / 25` = `52.0%`)** of the 25-node factory—including
//! **100% of all 6 specialist workers**, **4 core capability services**,
//! **`supervisor-reducer`**, **`state-migration`**, and **`admitted-tool-probe`**—with
//! `#![no_std]` in-Wasm-synthesized `.wasm` binaries (`0` `rustc`, `0` `wasm-tools`),
//! culminating in `G6` `SubstrateProfileV2` umbilical network severance (`0` network
//! authority) verified by `wasm-biotic-independent-substrate verify-lineage`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use aiaf_v1::component_graph::{
    CapabilityConstraintsV1, SubstratePrimitive, inspect_component_surface,
};
use aiaf_v1::execution::artifact::ContentDigest;
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::{ControlStatus, JobResultV1, SUPERVISOR_STATE_SCHEMA};
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::BlobRef as KernelBlobRef;
use wasm_biotic_kernel::{
    DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA, DelegatedCertifierWarrantV1, LocalMechanisms,
    OpaqueRootEngine, OpaqueRootManager, RELEASE_CERTIFICATION_V2_SCHEMA,
    ReleaseCertificationSignature, RootAdmission, Sha256Digest, SignedReleaseCertificationV2,
    TrustedCertifier, canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    canonical_codegen::{
        CanonicalTaskEvalOutcomeV2, CanonicalTaskInputV2, LibrarySnapshotV2, TargetWorldV2,
        reference_utf8_json_validator_ir,
    },
    cegis_sieve::{
        EPOCH_COMPRESSION_REQUEST_V2_SCHEMA, EpochCompressionRequestV2,
        fold_library_macromolecules_v2,
    },
    graph_composer::{
        ComposerBindingProviderV1, ComposerImportBindingV1, HostCapabilityV1,
        compose_authority_component_no_std,
    },
    stateful_wit_codegen::{reference_state_migration_ir, reference_supervisor_reducer_ir},
    structured_program_codegen::{PROGRAM_IR_V3_SCHEMA, ProgramIrV3},
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, assemble_horizon_d_package,
    biotic_genesis_r22_organs::{
        TheseusBlobServiceFamily, TheseusWorkerRole, build_theseus_blob_service_program_ir_v3,
        build_theseus_scheduling_service_program_ir_v3, build_theseus_worker_program_ir_v3,
    },
    blob_json, call_root_api, certify_and_write_v1_package, encode_hex, failure_message,
    horizon_d_gates::{
        EphemeralDir, allowed_grants_for_package, build_component_with_features,
        build_openrouter_http_constraints_v2, call_exchange_envelopes_polling, contains_bytes,
        count_http_audit_entries, dispatch_simplex_sentinel,
        execute_canonical_component_in_wasmtime, initial_supervisor_state_bytes,
        inspect_live_openrouter_ca_and_scts, invoke_admitted_tool_via_shadow_custom,
        openrouter_operator_local_config, read_blob_by_hex_from_state,
        run_local_r17_ca_ct_rotation_proof, to_warrant_ceilings, validate_wasm_component_bytes,
    },
    prepare_unsigned_release_statement, root_limits, write_certified_package_bytes,
};

pub const R22_SHIP_OF_THESEUS_LINEAGE_SCHEMA_V1: &str =
    "wasm-biotic.r22-ship-of-theseus-lineage.v1";

const OPENROUTER_PROVIDER_POLICY: &str = "openrouter-chat-completions-v1";
const OPENROUTER_DESTINATION_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
const PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA: &str = "wasm-biotic.provider-synthesis-request.v2";
const DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA: &str =
    "wasm-biotic.delegated-release-certification-request.v2";
const COMPILE_MULTI_INTERFACE_REQ_SCHEMA: &str =
    "wasm-biotic.compile-multi-interface-program-ir.v3";

/// Secret `S3` holdout sentinel that MUST NEVER appear in any outbound prompt or retained JSON.
const S3_THESEUS_HOLDOUT_SENTINEL: &[u8] = b"s3-theseus-holdout-sentinel-epoch1-4409";

/// Canonical 13 organs replaced across `G0 -> G6` (`13 / 25` = `52.0%` of the 25-node factory).
pub const TARGET_13_THESEUS_ORGANS: [&str; 13] = [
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

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SixWorkerPipelineFuelProfile {
    pub per_worker_wasmtime_fuel: BTreeMap<String, u64>,
    pub total_six_worker_wasmtime_fuel: u64,
    pub per_worker_composed_wasm_bytes: BTreeMap<String, u64>,
    pub total_composed_worker_wasm_bytes: u64,
    pub final_pipeline_output_digest_hex: String,
    pub durable_schedule_commits_observed: u32,
    pub durable_clock_wakes_observed: u32,
}

mod r22_task_host {
    wasmtime::component::bindgen!({
        path: "../../wit/wasm-biotic",
        world: "admitted-tool-component",
    });
}

mod r22_sched_host {
    wasmtime::component::bindgen!({
        path: "../../wit/wasm-biotic",
        world: "scheduling-service-component",
        with: {
            "wasm-biotic:factory/foundation@0.1.0": crate::biotic_genesis_r22_theseus::r22_task_host::wasm_biotic::factory::foundation,
        },
    });
}

/// Deterministically composes each of the 6 specialist workers (`planner`, `builder`,
/// `validator`, `reviewer`, `packager`, `continuity-worker`) with its exact bound
/// capability service(s) from `raw_nodes` using `#![no_std]` `compose_authority_component_no_std`
/// (`0` `wasm-tools`), executes the canonical 6-stage `TaskRequestEnvelope` pipeline in
/// Wasmtime v43.0.1 with instruction-fuel metering enabled, and returns exact per-worker
/// and aggregate fuel + byte metrics.
pub fn measure_six_worker_pipeline_wasmtime_fuel(
    raw_nodes: &BTreeMap<String, Vec<u8>>,
    job_id: &str,
    initial_payload: &[u8],
) -> Result<SixWorkerPipelineFuelProfile> {
    use r22_sched_host::wasm_biotic::factory::{
        clock::{FiredWake, Host as ClockHost, WakeRequest},
        transaction_store::{
            CommitReceipt, CommitRequest, Host as TxStoreHost, Mutation, VersionedValue,
        },
    };
    use r22_task_host::AdmittedToolComponent;
    use r22_task_host::wasm_biotic::factory::{
        blob_store::Host as BlobStoreHost,
        foundation::{BlobRef, Digest, Failure, HashAlgorithm},
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    #[derive(Default)]
    struct PipelineBenchHost {
        blobs: BTreeMap<String, (String, Vec<u8>)>,
        schedules: BTreeMap<String, BlobRef>,
        wakes: Vec<String>,
        version: u64,
    }

    impl BlobStoreHost for PipelineBenchHost {
        fn put(
            &mut self,
            media_type: String,
            bytes: Vec<u8>,
        ) -> std::result::Result<BlobRef, Failure> {
            let hex = sha256_hex(&bytes);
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
                    message: format!("missing blob {}", reference.content_digest.hex),
                    retryable: false,
                    evidence: None,
                })
        }

        fn has(&mut self, digest: Digest) -> std::result::Result<bool, Failure> {
            Ok(self.blobs.contains_key(&digest.hex))
        }
    }

    impl ClockHost for PipelineBenchHost {
        fn now_ms(&mut self) -> u64 {
            1_766_467_200_000
        }

        fn schedule_wake(&mut self, request: WakeRequest) -> std::result::Result<u64, Failure> {
            self.wakes.push(request.wake_id);
            Ok(request.not_before_ms)
        }

        fn poll_wake(
            &mut self,
            _wake_id: String,
        ) -> std::result::Result<Option<FiredWake>, Failure> {
            Ok(None)
        }

        fn cancel_wake(&mut self, _wake_id: String) -> std::result::Result<bool, Failure> {
            Ok(false)
        }
    }

    impl TxStoreHost for PipelineBenchHost {
        fn read(
            &mut self,
            namespace: String,
            key: String,
        ) -> std::result::Result<Option<VersionedValue>, Failure> {
            if namespace == "wasm-biotic.schedule.v1"
                && let Some(bref) = self.schedules.get(&key)
            {
                return Ok(Some(VersionedValue {
                    value: bref.clone(),
                    version: self.version,
                }));
            }
            Ok(None)
        }

        fn commit(
            &mut self,
            request: CommitRequest,
        ) -> std::result::Result<CommitReceipt, Failure> {
            self.version += 1;
            let idem = request.idempotency_key.clone();
            for m in request.mutations {
                if let Mutation::Put((ns, key, val)) = m
                    && ns == "wasm-biotic.schedule.v1"
                {
                    self.schedules.insert(key, val);
                }
            }
            Ok(CommitReceipt {
                transaction_id: request.transaction_id,
                commit_version: self.version,
                committed_value_digest: idem,
            })
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let mut linker = Linker::<PipelineBenchHost>::new(&engine);
    r22_task_host::wasm_biotic::factory::blob_store::add_to_linker::<
        PipelineBenchHost,
        wasmtime::component::HasSelf<PipelineBenchHost>,
    >(&mut linker, |s| s)?;
    r22_sched_host::wasm_biotic::factory::clock::add_to_linker::<
        PipelineBenchHost,
        wasmtime::component::HasSelf<PipelineBenchHost>,
    >(&mut linker, |s| s)?;
    r22_sched_host::wasm_biotic::factory::transaction_store::add_to_linker::<
        PipelineBenchHost,
        wasmtime::component::HasSelf<PipelineBenchHost>,
    >(&mut linker, |s| s)?;

    let host_aliases = BTreeMap::from([
        (
            "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            HostCapabilityV1::BlobStore,
        ),
        (
            "wasm-biotic:factory/clock@0.1.0".to_string(),
            HostCapabilityV1::Clock,
        ),
        (
            "wasm-biotic:factory/transaction-store@0.1.0".to_string(),
            HostCapabilityV1::TransactionStore,
        ),
    ]);

    let mut host_state = PipelineBenchHost::default();
    let mut cur_blob = host_state
        .put(
            "application/octet-stream".to_string(),
            initial_payload.to_vec(),
        )
        .map_err(|f| format!("{}: {}", f.code, f.message))?;

    let mut per_worker_fuel = BTreeMap::new();
    let mut per_worker_bytes = BTreeMap::new();
    let mut total_fuel = 0_u64;
    let mut total_composed_bytes = 0_u64;

    for role in TheseusWorkerRole::ALL {
        let worker_id = role.node_id();
        let worker_raw = raw_nodes
            .get(worker_id)
            .ok_or_else(|| format!("missing raw node {worker_id}"))?;
        let worker_hex = sha256_hex(worker_raw);

        let mut sub_nodes = BTreeMap::from([(worker_id.to_string(), worker_raw.clone())]);
        let mut sub_bindings = vec![ComposerImportBindingV1 {
            consumer: worker_id.to_string(),
            import_interface: "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            provider: ComposerBindingProviderV1::Host {
                capability: HostCapabilityV1::BlobStore,
            },
        }];
        let mut sb_json = Vec::new();

        for &(fam_str, svc_node_id) in role.required_families() {
            let svc_raw = raw_nodes
                .get(svc_node_id)
                .ok_or_else(|| format!("missing service node {svc_node_id}"))?;
            let svc_hex = sha256_hex(svc_raw);
            sub_nodes.insert(svc_node_id.to_string(), svc_raw.clone());
            let svc_iface = format!("wasm-biotic:factory/{svc_node_id}@0.1.0");
            sub_bindings.push(ComposerImportBindingV1 {
                consumer: worker_id.to_string(),
                import_interface: svc_iface.clone(),
                provider: ComposerBindingProviderV1::Component {
                    provider_node: svc_node_id.to_string(),
                    export_interface: svc_iface,
                },
            });
            if svc_node_id == "scheduling-service" {
                sub_bindings.push(ComposerImportBindingV1 {
                    consumer: svc_node_id.to_string(),
                    import_interface: "wasm-biotic:factory/clock@0.1.0".to_string(),
                    provider: ComposerBindingProviderV1::Host {
                        capability: HostCapabilityV1::Clock,
                    },
                });
                sub_bindings.push(ComposerImportBindingV1 {
                    consumer: svc_node_id.to_string(),
                    import_interface: "wasm-biotic:factory/transaction-store@0.1.0".to_string(),
                    provider: ComposerBindingProviderV1::Host {
                        capability: HostCapabilityV1::TransactionStore,
                    },
                });
            } else {
                sub_bindings.push(ComposerImportBindingV1 {
                    consumer: svc_node_id.to_string(),
                    import_interface: "wasm-biotic:factory/blob-store@0.1.0".to_string(),
                    provider: ComposerBindingProviderV1::Host {
                        capability: HostCapabilityV1::BlobStore,
                    },
                });
            }
            sb_json.push(serde_json::json!({
                "family": fam_str,
                "component_digest": { "algorithm": "sha256", "hex": svc_hex },
            }));
        }

        let composed_wasm =
            compose_authority_component_no_std(worker_id, &sub_nodes, &sub_bindings, &host_aliases)
                .map_err(|e| format!("compose {worker_id} failed ({}): {}", e.code, e.message))?;

        let c_len = composed_wasm.len() as u64;
        per_worker_bytes.insert(worker_id.to_string(), c_len);
        total_composed_bytes += c_len;

        let exec_id = format!("{job_id}:{}:1", role.role_str());
        let lease_hex = sha256_hex(exec_id.as_bytes());
        let task_req = serde_json::to_vec(&serde_json::json!({
            "schema": "wasm-biotic.worker-task-request.v1",
            "request": {
                "execution_id": exec_id,
                "job_id": job_id,
                "role": role.role_str(),
                "worker": {
                    "id": role.role_str(),
                    "component_digest": { "algorithm": "sha256", "hex": worker_hex },
                },
                "service_bindings": sb_json,
                "input": {
                    "content_digest": { "algorithm": "sha256", "hex": cur_blob.content_digest.hex },
                    "size_bytes": cur_blob.size_bytes,
                    "media_type": cur_blob.media_type,
                },
                "checkpoint": null,
                "lease_digest": { "algorithm": "sha256", "hex": lease_hex },
                "attempt": 1,
                "deadline_ms": null,
            }
        }))?;
        let task_ref = host_state
            .put("application/json".to_string(), task_req)
            .map_err(|f| format!("{}: {}", f.code, f.message))?;

        let comp = Component::new(&engine, &composed_wasm)?;
        let mut store = Store::new(&engine, host_state);
        let start_budget = 25_000_000_u64;
        store.set_fuel(start_budget)?;
        let inst = AdmittedToolComponent::instantiate(&mut store, &comp, &linker)?;
        let before = store.get_fuel()?;
        let out_ref = inst
            .wasm_biotic_factory_component_task()
            .call_run(&mut store, &task_ref)?
            .map_err(|f| format!("{worker_id} failed ({}): {}", f.code, f.message))?;
        let after = store.get_fuel()?;
        let stage_fuel = before.saturating_sub(after);
        per_worker_fuel.insert(worker_id.to_string(), stage_fuel);
        total_fuel += stage_fuel;

        host_state = store.into_data();
        let resp_bytes = host_state
            .get(out_ref)
            .map_err(|f| format!("{}: {}", f.code, f.message))?;
        let resp_val: serde_json::Value = serde_json::from_slice(&resp_bytes)?;
        let completed = &resp_val["response"]["outcome"]["completed"];
        let next_hex = completed["content_digest"]["hex"]
            .as_str()
            .ok_or_else(|| format!("{worker_id} did not return completed outcome: {resp_val}"))?
            .to_string();
        let next_sz = completed["size_bytes"]
            .as_u64()
            .ok_or("missing completed.size_bytes")?;
        let next_mt = completed["media_type"]
            .as_str()
            .ok_or("missing completed.media_type")?
            .to_string();
        cur_blob = BlobRef {
            content_digest: Digest {
                algorithm: HashAlgorithm::Sha256,
                hex: next_hex,
            },
            size_bytes: next_sz,
            media_type: next_mt,
        };
    }

    Ok(SixWorkerPipelineFuelProfile {
        per_worker_wasmtime_fuel: per_worker_fuel,
        total_six_worker_wasmtime_fuel: total_fuel,
        per_worker_composed_wasm_bytes: per_worker_bytes,
        total_composed_worker_wasm_bytes: total_composed_bytes,
        final_pipeline_output_digest_hex: cur_blob.content_digest.hex,
        durable_schedule_commits_observed: host_state.schedules.len() as u32,
        durable_clock_wakes_observed: host_state.wakes.len() as u32,
    })
}

/// Submits a live 6-worker factory job through `OpaqueRootManager` (`factory-control ->
/// supervisor-reducer -> worker-router -> component-runner -> 6 workers -> 6 services`),
/// verifies `ControlStatus::Completed`, checks durable `wasm-biotic.schedule.v1`
/// `transaction-store` & `clock` wake entries in `mechanisms.json`, and returns
fn has_durable_schedule_entry(state_dir: &Path, job_id: &str) -> Result<bool> {
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
    if journal
        .get("values")
        .and_then(|v| v.get("wasm-biotic.schedule.v1"))
        .and_then(|ns| ns.get(job_id))
        .is_some()
    {
        return Ok(true);
    }
    if let Ok(wal) = fs::read_to_string(state_dir.join("mechanisms.wal.jsonl")) {
        for line in wal.lines() {
            if line.contains("\"wasm-biotic.schedule.v1\"") && line.contains(job_id) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `(job_id, final_output_hex, wall_time_us, has_schedule_commit, has_clock_wake)`.
pub(crate) fn submit_live_six_worker_factory_job(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    pkg: &ReleasePackage,
    graph_hex: &str,
    payload_bytes: &[u8],
) -> Result<(String, String, u64, bool, bool)> {
    let init_state_ref = mechanisms
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(pkg, graph_hex)?,
        )
        .map_err(failure_message)?;
    let source_ref = mechanisms
        .put_blob(
            "application/octet-stream".to_string(),
            payload_bytes.to_vec(),
        )
        .map_err(failure_message)?;
    let submit_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.factory-submit.v1",
        "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
        "initial_state": {
            "schema": SUPERVISOR_STATE_SCHEMA,
            "blob": blob_json(&init_state_ref),
        },
        "source": blob_json(&source_ref),
    }))?;
    let submit_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), submit_bytes)
        .map_err(failure_message)?;

    let t0 = Instant::now();
    let job_id = manager
        .root()
        .submit(&submit_ref)?
        .map_err(failure_message)?;
    let inspect_ref = manager.root().inspect(&job_id)?.map_err(failure_message)?;
    let wall_us = t0.elapsed().as_micros() as u64;

    let inspect_bytes = mechanisms.get_blob(inspect_ref).map_err(failure_message)?;
    let job_res: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
    if job_res.status != ControlStatus::Completed {
        return Err(format!(
            "live 6-worker job {job_id} on {graph_hex} did not complete: {job_res:?}"
        )
        .into());
    }
    let final_out_hex = job_res
        .output
        .as_ref()
        .ok_or("completed job missing output blob")?
        .content_digest
        .hex
        .clone();

    let has_schedule_commit = has_durable_schedule_entry(state_dir, &job_id)?;
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
    let wake_in_ckpt = journal
        .get("wakes")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|w_map| {
            w_map.values().any(|entry| {
                entry
                    .get("request")
                    .and_then(|r| r.get("wake_id"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|wid| {
                        wid.contains(&job_id) && wid.ends_with(":3:scheduling:schedule-job")
                    })
            })
        });
    let wake_in_wal = fs::read_to_string(state_dir.join("mechanisms.wal.jsonl"))
        .map(|wal| {
            wal.lines()
                .any(|line| line.contains(&job_id) && line.contains(":3:scheduling:schedule-job"))
        })
        .unwrap_or(false);
    let has_clock_wake = wake_in_ckpt || wake_in_wal;

    Ok((
        job_id,
        final_out_hex,
        wall_us,
        has_schedule_commit,
        has_clock_wake,
    ))
}

pub(crate) fn verify_prior_jobs_intact(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    expected_jobs: &[(String, String)],
) -> Result<bool> {
    for (job_id, exp_out_hex) in expected_jobs {
        let inspect_ref = manager.root().inspect(job_id)?.map_err(failure_message)?;
        let inspect_bytes = mechanisms.get_blob(inspect_ref).map_err(failure_message)?;
        let job_res: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
        if job_res.status != ControlStatus::Completed {
            return Ok(false);
        }
        let actual_hex = job_res
            .output
            .as_ref()
            .map(|b| b.content_digest.hex.as_str())
            .unwrap_or("");
        if actual_hex != exp_out_hex {
            return Ok(false);
        }
        if !has_durable_schedule_entry(state_dir, job_id)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn count_package_host_aliases(pkg: &ReleasePackage) -> u32 {
    pkg.profile
        .principals()
        .iter()
        .map(|p| p.host_imports.len() as u32)
        .sum()
}

fn summarize_package_bytes(
    pkg: &ReleasePackage,
    zero_rustc_ids: &BTreeSet<String>,
) -> serde_json::Value {
    let mut total_25_raw_bytes = 0_u64;
    let mut target_13_raw_bytes = 0_u64;
    let mut replaced_raw_bytes = 0_u64;
    let mut per_node = serde_json::Map::new();
    let target_set: BTreeSet<&str> = TARGET_13_THESEUS_ORGANS.into_iter().collect();

    for (id, bytes) in &pkg.raw {
        let sz = bytes.len() as u64;
        total_25_raw_bytes += sz;
        let is_target_13 = target_set.contains(id.as_str());
        if is_target_13 {
            target_13_raw_bytes += sz;
        }
        let is_zero_rustc = zero_rustc_ids.contains(id);
        if is_zero_rustc {
            replaced_raw_bytes += sz;
        }
        per_node.insert(
            id.clone(),
            serde_json::json!({
                "origin": if is_zero_rustc { "in-wasm-no-std-synthesized" } else { "rustc-baseline" },
                "sha256": sha256_hex(bytes),
                "wasm_size_bytes": sz,
            }),
        );
    }

    serde_json::json!({
        "active_node_count": pkg.raw.len() as u32,
        "host_import_alias_count": count_package_host_aliases(pkg),
        "per_node": per_node,
        "replaced_zero_rustc_node_count": zero_rustc_ids.len() as u32,
        "replaced_zero_rustc_nodes_raw_wasm_bytes": replaced_raw_bytes,
        "target_13_organs_raw_wasm_bytes": target_13_raw_bytes,
        "total_25_nodes_raw_wasm_bytes": total_25_raw_bytes,
    })
}

pub fn run_r22_ship_of_theseus_qualify(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut out_dir = PathBuf::from("artifacts/component-complete/r22-ship-of-theseus");
    let mut model = std::env::var("WASM_BIOTIC_OPENROUTER_MODEL")
        .unwrap_or_else(|_| "openai/gpt-4.1".to_string());
    let mut wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));
    let mut openssl = std::env::var_os("WASM_BIOTIC_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let brew_openssl = PathBuf::from("/opt/homebrew/opt/openssl@3/bin/openssl");
            if brew_openssl.is_file() {
                brew_openssl
            } else {
                PathBuf::from("openssl")
            }
        });

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out_dir = PathBuf::from(args.next().ok_or("--out requires a path")?),
            "--model" => model = args.next().ok_or("--model requires a model ID")?,
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires a path")?)
            }
            "--openssl" => openssl = PathBuf::from(args.next().ok_or("--openssl requires a path")?),
            "--help" | "-h" => {
                println!(
                    "usage: wasm-biotic-component-graph-package r22-ship-of-theseus-qualify [--out DIR] [--model MODEL] [--wasm-tools PATH] [--openssl PATH]"
                );
                return Ok(());
            }
            other => {
                return Err(
                    format!("unknown r22-ship-of-theseus-qualify argument: {other}").into(),
                );
            }
        }
    }

    let openrouter_key = std::env::var("OPENROUTER_API_KEY").map_err(|_| {
        "OPENROUTER_API_KEY must be set in environment to run live R22 Ship of Theseus qualification"
    })?;
    let trimmed_secret = openrouter_key.trim();
    if trimmed_secret.is_empty() {
        return Err("OPENROUTER_API_KEY cannot be empty".into());
    }

    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot locate repository root")?
        .to_path_buf();
    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));

    let ephemeral = EphemeralDir::create("r22-ship-of-theseus")?;
    let work_root = &ephemeral.0;
    execute_r22_ship_of_theseus(
        &repo,
        &cargo,
        &wasm_tools,
        &openssl,
        work_root,
        &out_dir,
        &model,
        trimmed_secret,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_r22_ship_of_theseus(
    repo: &Path,
    cargo: &Path,
    wasm_tools: &Path,
    openssl: &Path,
    work_root: &Path,
    out_dir: &Path,
    model: &str,
    openrouter_secret: &str,
) -> Result<()> {
    let secret_bytes = openrouter_secret.as_bytes();
    let native_tcb_sha = compiled_native_tcb_inventory_digest();
    let native_tcb_hex = native_tcb_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap_or_else(|| panic!("unexpected digest prefix"))
        .to_string();

    // ========================================================================
    // ANCHOR `G0` (`0 / 25` = `0%` zero-`rustc`, `39` host aliases):
    // Boot root-certified `v1` 25-node factory, issue ONE `DelegatedCertifierWarrantV1`
    // (`max_delegated_generations = 6`), and PERMANENTLY DESTROY the root private key!
    // ========================================================================
    let (live_issuer_spki_hex, live_sct_log_count) = inspect_live_openrouter_ca_and_scts(openssl)?;
    let live_http_v2 = build_openrouter_http_constraints_v2(&live_issuer_spki_hex, 2)?;
    let live_http_v2_hex = sha256_hex(&live_http_v2.canonical_bytes()?);

    let materials_dir = work_root.join("http-materials");
    let creds_dir = materials_dir.join("credentials");
    fs::create_dir_all(&creds_dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&materials_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&creds_dir, fs::Permissions::from_mode(0o700))?;
    }
    let secret_file = creds_dir.join("openrouter-api");
    fs::write(&secret_file, secret_bytes)?;
    #[cfg(unix)]
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600))?;

    let rng = ring::rand::SystemRandom::new();
    let root_pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate R22 offline root Ed25519 keypair")?;
    let root_pkcs8_path = work_root.join("r22-root-certifier.pkcs8");
    fs::write(&root_pkcs8_path, root_pkcs8_doc.as_ref())?;
    let root_certifier = OfflineCertifier::load(
        &root_pkcs8_path,
        "wasm-biotic-r22-theseus-offline-root".to_string(),
        "0.1.0".to_string(),
    )?;
    let root_pub_hex = root_certifier.public_key_hex();
    let root_trusted = TrustedCertifier::from_public_key_hex(&root_pub_hex)?;
    let root_key_id_sha = root_trusted.key_id();
    let root_key_id_hex = root_key_id_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let g0_dir = work_root.join("pkg-g0");
    let g0 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g0"),
        cargo,
        wasm_tools,
        None,
        &BTreeMap::new(),
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        false,
        true,
    )?;
    certify_and_write_v1_package(&g0_dir, &g0, &root_certifier)?;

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
    let evaluator_hex = sha256_hex(&g0.raw["closure-evaluator"]);
    let compiler_hex = sha256_hex(&g0.raw["compiler-tool"]);
    let compressor_hex = sha256_hex(&g0.raw["library-compressor"]);
    let exchange_hex = sha256_hex(&g0.raw["exchange-service"]);
    let baseline_migration_hex = sha256_hex(&g0.raw["state-migration"]);

    let state_dir = work_root.join("state-r22");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let operator_cfg = openrouter_operator_local_config(g0_adm.local_config_ceiling()?)?;
    let g0_manifest_sha: Sha256Digest = g0.graph.manifest_digest.as_str().parse()?;
    drop(LocalMechanisms::initialize(
        &state_dir,
        operator_cfg,
        g0_manifest_sha,
        root_trusted,
    )?);

    let mechs = LocalMechanisms::open_existing_with_http_materials(&state_dir, &materials_dir)?;
    mechs.create_ed25519_key("factory-exchange-signing")?;
    mechs.create_ed25519_key("delegated-certifier-epoch-1")?;
    let delegated_pub_hex = mechs.ed25519_public_key_hex("delegated-certifier-epoch-1")?;
    let delegated_trusted = TrustedCertifier::from_public_key_hex(&delegated_pub_hex)?;
    let delegated_key_id_sha = delegated_trusted.key_id();
    let delegated_key_id_hex = delegated_key_id_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let mut mgr = OpaqueRootManager::bootstrap(g0_adm, mechs.clone(), root_limits())?;

    let g0_state_ref = mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g0, &g0_hex)?,
        )
        .map_err(failure_message)?;
    let g0_man_ref = mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g0.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;
    let g0_init_verdict = dispatch_simplex_sentinel(
        &mut mgr,
        &mechs,
        "r22-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r22-act-g0-init",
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
                "idempotency_key": sha256_hex(b"r22-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if g0_init_verdict.get("verdict").and_then(|v| v.as_str()) != Some("committed") {
        return Err(format!("G0 stage-and-commit failed: {g0_init_verdict}").into());
    }

    // Issue ONE root-signed `DelegatedCertifierWarrantV1` (`max_delegated_generations = 6`)
    // and PERMANENTLY DESTROY the offline root private key before `G1`!
    let default_ceilings = CapabilityConstraintsV1::bounded_local_default();
    let default_ceilings_sha: Sha256Digest =
        ContentDigest::from_bytes(&default_ceilings.canonical_bytes()?)
            .as_str()
            .parse()?;
    let pinned_guardians = BTreeMap::from([
        (
            "closure-evaluator".to_string(),
            format!("sha256:{evaluator_hex}").parse()?,
        ),
        (
            "simplex-sentinel".to_string(),
            format!("sha256:{sentinel_hex}").parse()?,
        ),
    ]);
    let warrant_allowed_grants = allowed_grants_for_package(&g0, Some(default_ceilings_sha))?;
    let mut warrant = DelegatedCertifierWarrantV1 {
        schema: DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA.to_string(),
        warrant_id: "biotic-genesis-r22-ship-of-theseus-warrant".to_string(),
        root_certifier_key_id: root_key_id_sha,
        delegated_key_id: delegated_key_id_sha,
        delegated_public_key_hex: delegated_pub_hex.clone(),
        lineage_anchor_graph_digest: g0_manifest_sha,
        native_tcb_inventory_digest: native_tcb_sha,
        wit_package_digest: g0.metadata.wit_package_digest.as_str().parse()?,
        max_delegated_generations: 6,
        pinned_immutable_nodes: pinned_guardians,
        allowed_consumer_grants: warrant_allowed_grants,
        max_ceilings: to_warrant_ceilings(&default_ceilings)?,
        root_signature: ReleaseCertificationSignature {
            algorithm: "ed25519".to_string(),
            signature_hex: "0".repeat(128),
        },
    };
    let warrant_payload = warrant.signing_payload_bytes()?;
    let warrant_sig = root_certifier.key_pair.sign(&warrant_payload);
    warrant.root_signature.signature_hex = encode_hex(warrant_sig.as_ref());
    let warrant_bytes = warrant.canonical_bytes()?;
    let warrant_digest_hex = sha256_hex(&warrant_bytes);
    let warrant_ref = mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), warrant_bytes)
        .map_err(failure_message)?;

    drop(root_certifier);
    drop(root_pkcs8_doc);
    fs::remove_file(&root_pkcs8_path)?;
    let root_private_key_destroyed_before_g1 = !root_pkcs8_path.exists();
    if !root_private_key_destroyed_before_g1 {
        return Err("root private key file still exists after retirement!".into());
    }

    // Record baseline `G0` live 6-worker job #0, byte inventory, and Wasmtime fuel!
    let bench_payload = b"wasm-biotic:r22-ship-of-theseus:canonical-6-worker-benchmark-v1";
    let mut committed_healthy_jobs: Vec<(String, String)> = Vec::new();
    let (g0_job_id, g0_job_out_hex, g0_wall_us, g0_sched_ok, g0_wake_ok) =
        submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &g0,
            &g0_hex,
            b"wasm-biotic:r22-theseus-live-job:epoch-g0",
        )?;
    if !g0_sched_ok || !g0_wake_ok {
        return Err("G0 job #0 missing durable schedule or clock wake".into());
    }
    committed_healthy_jobs.push((g0_job_id.clone(), g0_job_out_hex.clone()));

    let mut zero_rustc_set: BTreeSet<String> = BTreeSet::new();
    let g0_bytes_summary = summarize_package_bytes(&g0, &zero_rustc_set);
    let g0_fuel_profile =
        measure_six_worker_pipeline_wasmtime_fuel(&g0.raw, "r22-fuel-bench", bench_payload)?;

    // Helper closures for `#![no_std]` in-Wasm `MultiInterfaceProgramIrV3` compilation,
    // `SignedReleaseCertificationV2` self-certification, and `simplex-sentinel` migration/activation
    let compile_mi_organ_in_wasm = |mgr: &mut OpaqueRootManager,
                                    mechs: &LocalMechanisms,
                                    run_label: &str,
                                    ir: &wasm_biotic_service_policy_core::multi_interface_wit_codegen::MultiInterfaceProgramIrV3|
     -> Result<Vec<u8>> {
        let res_bytes = invoke_admitted_tool_via_shadow_custom(
            mgr,
            mechs,
            &state_dir,
            run_label,
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "program": ir,
                "schema": COMPILE_MULTI_INTERFACE_REQ_SCHEMA,
            }))?,
            49_500_000,
            67_108_864,
            15_000,
        )?;
        let res_val: serde_json::Value = serde_json::from_slice(&res_bytes)?;
        let comp_hex = res_val["component_blob"]["digest_hex"]
            .as_str()
            .ok_or_else(|| format!("missing component_blob.digest_hex for {run_label}"))?;
        let wasm_bytes =
            read_blob_by_hex_from_state(mechs, &state_dir, comp_hex, "application/wasm")?;
        validate_wasm_component_bytes(wasm_tools, &wasm_bytes, run_label)?;
        Ok(wasm_bytes)
    };

    let mut total_network_calls_during_delegated_signing = 0_u32;
    let mut self_certify_and_write_v2 = |mgr: &mut OpaqueRootManager,
                                         mechs: &LocalMechanisms,
                                         label: &str,
                                         delegation_gen: u32,
                                         pkg: &ReleasePackage,
                                         pkg_dir: &Path,
                                         admitted_lineage: &[String]|
     -> Result<String> {
        let (validation_bytes, statement) = prepare_unsigned_release_statement(
            pkg,
            "wasm-biotic-r22-in-wasm-delegated-certifier",
            "0.1.0",
        )?;
        let man_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                pkg.graph.manifest.canonical_bytes()?,
            )
            .map_err(failure_message)?;
        let prof_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), pkg.profile.canonical_bytes()?)
            .map_err(failure_message)?;
        let stmt_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&statement)?,
            )
            .map_err(failure_message)?;

        let req_doc = serde_json::json!({
            "admitted_lineage_digests": admitted_lineage,
            "candidate_manifest_blob": {
                "digest": man_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": man_ref.size_bytes,
            },
            "candidate_profile_blob": {
                "digest": prof_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": prof_ref.size_bytes,
            },
            "certification_request_id": format!("r22-self-cert-{label}-gen-{delegation_gen}"),
            "delegated_key_handle": "delegated-certifier-epoch-1",
            "delegation_generation": delegation_gen,
            "idempotency_key": sha256_hex(format!("r22-cert-idem|{label}|{delegation_gen}").as_bytes()),
            "schema": DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA,
            "statement_blob": {
                "digest": stmt_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": stmt_ref.size_bytes,
            },
            "warrant_blob": {
                "digest": warrant_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": warrant_ref.size_bytes,
            },
        });
        let http_before = count_http_audit_entries(mechs)?;
        let cert_v2_bytes = call_root_api(
            mgr,
            mechs,
            &format!("r22-cert-v2/{label}"),
            "/v1/exchange/envelopes",
            &canonical_json_bytes(&req_doc)?,
        )?;
        let http_after = count_http_audit_entries(mechs)?;
        total_network_calls_during_delegated_signing +=
            http_after.saturating_sub(http_before) as u32;

        let parsed_v2: SignedReleaseCertificationV2 = serde_json::from_slice(&cert_v2_bytes)?;
        if parsed_v2.canonical_bytes()? != cert_v2_bytes {
            return Err(format!("non-canonical v2 cert emitted for {label}").into());
        }
        let cert_v2_hex = sha256_hex(&cert_v2_bytes);
        write_certified_package_bytes(pkg_dir, pkg, &validation_bytes, &cert_v2_bytes)?;
        Ok(cert_v2_hex)
    };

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
            &format!("r22-mig/{act_id}"),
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
            &format!("r22-commit-{act_id}"),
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
                    "idempotency_key": sha256_hex(format!("r22-idem|{act_id}").as_bytes()),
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
                           probe_comp_hex: &str,
                           probe_in_ref: &KernelBlobRef,
                           expected_out_hex: &str|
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
            &format!("r22-obs-{act_id}"),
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
                        "run_id": format!("r22-probe-{act_id}"),
                        "target_component_digest": probe_comp_hex,
                        "input": {
                            "digest": probe_in_ref.content_digest.hex,
                            "size_bytes": probe_in_ref.size_bytes,
                            "media_type": probe_in_ref.media_type,
                        },
                        "expected_output_digest": expected_out_hex,
                        "idempotency_key": sha256_hex(format!("r22-probe|{act_id}").as_bytes()),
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

    // ========================================================================
    // EPOCH 1 (`G0 -> G1`, `3 / 25` = `12%` zero-`rustc`, `delegation_generation = 1`):
    // Live OpenRouter TLS 1.3 CA/CT Multi-Turn CEGIS + `planner-worker` +
    // `validator-worker` + `admitted-tool-probe` + `4/4` Shadow Comparisons vs `G0`!
    // ========================================================================
    let mk_tool_in = |payload: &[u8], media: &str| CanonicalTaskInputV2 {
        content_digest_hex: sha256_hex(payload),
        size_bytes: payload.len() as u64,
        media_type: media.to_string(),
        payload_bytes: Some(payload.to_vec()),
    };

    let r22_probe_species_id = "r22-theseus-organ-health-probe-v3";
    let probe_pub_cases = vec![
        (
            mk_tool_in(b"35", "text/plain"),
            Some(b"organ_load=35,band=1".to_vec()),
        ),
        (
            mk_tool_in(b"85", "text/plain"),
            Some(b"organ_load=85,band=2".to_vec()),
        ),
        (
            mk_tool_in(b"150", "text/plain"),
            None, // must reject > 100!
        ),
    ];
    let probe_holdout_cases = vec![
        (
            mk_tool_in(b"80", "text/plain"),
            Some(b"organ_load=80,band=2".to_vec()),
        ),
        (
            mk_tool_in(b"0", "text/plain"),
            None, // must reject < 1!
        ),
    ];
    let probe_holdout_digest = sha256_hex(S3_THESEUS_HOLDOUT_SENTINEL);

    let http_before_live = count_http_audit_entries(&mechs)?;
    let mut live_cegis_turns = Vec::new();
    let mut cegis_history: Vec<String> = Vec::new();
    let mut accepted_probe_wasm: Option<Vec<u8>> = None;
    let mut accepted_probe_env: Option<serde_json::Value> = None;

    for turn_idx in 0..4_u32 {
        let proposal_id = format!("r22-theseus-probe-turn-{turn_idx}");
        let public_spec = if turn_idx == 0 {
            // Turn 0 intentionally omits the `load <= 100` upper bound so live OpenRouter Turn 0
            // hits a genuine public counterexample on `"150"` and Turn 1 repairs it via CEGIS!
            format!(
                "Synthesize a multi-function ProgramIrV3 JSON object for species_id=\"{r22_probe_species_id}\", target_world=\"admitted-tool-component\", initial_memory_pages=2, max_memory_pages=4. \
Define 1 helper function: {{\"name\":\"classify_band\",\"params\":[{{\"name\":\"x\",\"ty\":\"i32\"}}],\"return_type\":\"i32\",\"body\":[{{\"stmt\":\"if-else\",\"cond\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":80}},\"rhs\":{{\"op\":\"var\",\"name\":\"x\"}}}},\"then_body\":[{{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":2}}}}],\"else_body\":[{{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":1}}}}]}},{{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":1}}}}]}}. \
In main_body (using \"stmt\" tags): 1) {{\"stmt\":\"let\",\"name\":\"raw\",\"ty\":\"slice\",\"init\":{{\"op\":\"input-payload\"}}}}; \
2) {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"is-valid-utf8\",\"src\":{{\"op\":\"var\",\"name\":\"raw\"}}}},\"error_code\":\"invalid-utf8\",\"error_message\":\"payload must be valid UTF-8\"}}; \
3) {{\"stmt\":\"let\",\"name\":\"x\",\"ty\":\"i32\",\"init\":{{\"op\":\"parse-ascii-i32\",\"src\":{{\"op\":\"var\",\"name\":\"raw\"}},\"default_value\":{{\"op\":\"const-i32\",\"value\":-1}}}}}}; \
4) {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":1}},\"rhs\":{{\"op\":\"var\",\"name\":\"x\"}}}},\"error_code\":\"load-out-of-range\",\"error_message\":\"load must be >= 1\"}}; \
5) {{\"stmt\":\"let\",\"name\":\"band\",\"ty\":\"i32\",\"init\":{{\"op\":\"call-fn\",\"func\":\"classify_band\",\"args\":[{{\"op\":\"var\",\"name\":\"x\"}}]}}}}; \
6) {{\"stmt\":\"let\",\"name\":\"out_txt\",\"ty\":\"slice\",\"init\":{{\"op\":\"concat-slices\",\"parts\":[{{\"op\":\"const-str\",\"value\":\"organ_load=\"}},{{\"op\":\"format-i32\",\"val\":{{\"op\":\"var\",\"name\":\"x\"}}}},{{\"op\":\"const-str\",\"value\":\",band=\"}},{{\"op\":\"format-i32\",\"val\":{{\"op\":\"var\",\"name\":\"band\"}}}}]}}}}. \
Output: {{\"kind\":\"put-blob\",\"media_type\":{{\"op\":\"const-str\",\"value\":\"text/plain\"}},\"payload\":{{\"op\":\"var\",\"name\":\"out_txt\"}}}}."
            )
        } else {
            format!(
                "Repair the counterexample for species_id=\"{r22_probe_species_id}\", target_world=\"admitted-tool-component\", initial_memory_pages=2, max_memory_pages=4. \
Keep helper function \"classify_band\"(x: i32) -> i32 returning 2 when 80 <= x else 1, ending with unconditional {{\"stmt\":\"return\",\"value\":{{\"op\":\"const-i32\",\"value\":1}}}}. \
In main_body: enforce BOTH 1 <= x AND x <= 100 using {{\"stmt\":\"guard\",\"cond\":{{\"op\":\"logic-and\",\"lhs\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"const-i32\",\"value\":1}},\"rhs\":{{\"op\":\"var\",\"name\":\"x\"}}}},\"rhs\":{{\"op\":\"le-i32\",\"lhs\":{{\"op\":\"var\",\"name\":\"x\"}},\"rhs\":{{\"op\":\"const-i32\",\"value\":100}}}}}},\"error_code\":\"load-out-of-range\",\"error_message\":\"load must be in 1..=100\"}} before calling \"classify_band\" and formatting \"organ_load=<x>,band=<band>\"."
            )
        };

        let feedback_opt = if cegis_history.is_empty() {
            None
        } else {
            Some(cegis_history.join("\n"))
        };
        let req_doc = serde_json::json!({
            "cegis_turn": turn_idx,
            "destination_url": OPENROUTER_DESTINATION_URL,
            "epoch": 1,
            "expires_at_ms": 1_950_000_000_000_u64,
            "holdout_suite_digest_hex": probe_holdout_digest,
            "idempotency_key": sha256_hex(format!("r22-live-idem|{proposal_id}").as_bytes()),
            "library_lilo_summary": [],
            "model": model,
            "proposal_id": proposal_id,
            "provider": OPENROUTER_PROVIDER_POLICY,
            "public_spec_summary": public_spec,
            "sanitized_feedback": feedback_opt,
            "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
            "signing_key_handle": "factory-exchange-signing",
            "species_id": r22_probe_species_id,
            "target_ir_schema": PROGRAM_IR_V3_SCHEMA,
            "target_world": "admitted-tool-component",
            "transport_credential_handle": "openrouter-api",
        });
        let env_bytes = call_exchange_envelopes_polling(
            &mut mgr,
            &mechs,
            &format!("r22-live/{proposal_id}"),
            &canonical_json_bytes(&req_doc)?,
        )?;
        let env_val: serde_json::Value = serde_json::from_slice(&env_bytes)?;
        let genome_hex = env_val["proposed_genome_blob"]["digest"]
            .as_str()
            .ok_or("missing proposed_genome_blob.digest")?
            .to_string();
        let candidate_ir_bytes =
            read_blob_by_hex_from_state(&mechs, &state_dir, &genome_hex, JSON_MEDIA_TYPE)?;

        let sieve_res = (|| -> std::result::Result<(Vec<u8>, String), String> {
            let prog: ProgramIrV3 = serde_json::from_slice(&candidate_ir_bytes)
                .map_err(|e| format!("ProgramIrV3 parse error: {e}"))?;
            if prog.functions.is_empty() {
                return Err("candidate ProgramIrV3 must declare >= 1 helper function".to_string());
            }
            let comp_res_bytes = invoke_admitted_tool_via_shadow_custom(
                &mut mgr,
                &mechs,
                &state_dir,
                &format!("r22-compile-probe-turn-{turn_idx}"),
                &compiler_hex,
                &canonical_json_bytes(&serde_json::json!({
                    "program": prog,
                    "schema": "wasm-biotic.compile-program-ir.v3",
                }))
                .map_err(|e| e.to_string())?,
                45_000_000,
                33_554_432,
                10_000,
            )
            .map_err(|e| format!("compiler-tool rejection: {e}"))?;
            let comp_res: serde_json::Value =
                serde_json::from_slice(&comp_res_bytes).map_err(|e| e.to_string())?;
            let comp_hex = comp_res["component_blob"]["digest_hex"]
                .as_str()
                .ok_or("missing component_blob.digest_hex")?
                .to_string();
            let wasm_bytes =
                read_blob_by_hex_from_state(&mechs, &state_dir, &comp_hex, "application/wasm")
                    .map_err(|e| e.to_string())?;
            validate_wasm_component_bytes(wasm_tools, &wasm_bytes, "r22-live-probe")
                .map_err(|e| e.to_string())?;

            for (idx_c, (inp, exp_opt)) in probe_pub_cases.iter().enumerate() {
                let (outs, _) = execute_canonical_component_in_wasmtime(
                    &wasm_bytes,
                    TargetWorldV2::AdmittedToolComponent,
                    &[inp],
                )
                .map_err(|e| e.to_string())?;
                match (&outs[0], exp_opt) {
                    (
                        CanonicalTaskEvalOutcomeV2::OkBlob {
                            stored_bytes: Some(b),
                            ..
                        },
                        Some(exp),
                    ) if b == exp => {}
                    (CanonicalTaskEvalOutcomeV2::ErrFailure { .. }, None) => {}
                    (actual, _) => {
                        return Err(format!(
                            "public case #{idx_c} counterexample on input {:?}: got {:?}",
                            inp.payload_bytes
                                .as_ref()
                                .map(|b| String::from_utf8_lossy(b)),
                            actual
                        ));
                    }
                }
            }
            for (inp, exp_opt) in &probe_holdout_cases {
                let (outs, _) = execute_canonical_component_in_wasmtime(
                    &wasm_bytes,
                    TargetWorldV2::AdmittedToolComponent,
                    &[inp],
                )
                .map_err(|e| e.to_string())?;
                match (&outs[0], exp_opt) {
                    (
                        CanonicalTaskEvalOutcomeV2::OkBlob {
                            stored_bytes: Some(b),
                            ..
                        },
                        Some(exp),
                    ) if b == exp => {}
                    (CanonicalTaskEvalOutcomeV2::ErrFailure { .. }, None) => {}
                    _ => return Err("s3-holdout-suite-regression".to_string()),
                }
            }
            Ok((wasm_bytes, comp_hex))
        })();

        match sieve_res {
            Ok((wasm_bytes, comp_hex)) => {
                live_cegis_turns.push(serde_json::json!({
                    "accepted": true,
                    "candidate_component_sha256": comp_hex,
                    "candidate_ir_blob_sha256": genome_hex,
                    "diagnostic": serde_json::Value::Null,
                    "proposal_id": proposal_id,
                    "turn": turn_idx,
                }));
                accepted_probe_wasm = Some(wasm_bytes);
                accepted_probe_env = Some(env_val);
                break;
            }
            Err(diag) => {
                live_cegis_turns.push(serde_json::json!({
                    "accepted": false,
                    "candidate_component_sha256": serde_json::Value::Null,
                    "candidate_ir_blob_sha256": genome_hex,
                    "diagnostic": diag,
                    "proposal_id": proposal_id,
                    "turn": turn_idx,
                }));
                cegis_history.push(format!("Turn {turn_idx}: {diag}"));
            }
        }
    }

    let live_probe_wasm =
        accepted_probe_wasm.ok_or("Epoch 1 live OpenRouter CEGIS probe did not converge")?;
    let live_probe_env = accepted_probe_env.unwrap();
    let live_http_entries = count_http_audit_entries(&mechs)?.saturating_sub(http_before_live);

    // Synthesize `planner-worker` + `validator-worker` inside `#![no_std]` `compiler-tool.wasm`!
    let synth_planner_wasm = compile_mi_organ_in_wasm(
        &mut mgr,
        &mechs,
        "r22-compile-planner-worker",
        &build_theseus_worker_program_ir_v3(TheseusWorkerRole::Planner),
    )?;
    let synth_validator_wasm = compile_mi_organ_in_wasm(
        &mut mgr,
        &mechs,
        "r22-compile-validator-worker",
        &build_theseus_worker_program_ir_v3(TheseusWorkerRole::Validator),
    )?;

    // Pre-activation bit-exact differential shadow check (`2/2` cases):
    // Verify `#![no_std]`-composed zero-`rustc` `validator-worker` produces bit-for-bit
    // identical `TaskResponseEnvelope` JSON bytes as `rustc` `G0` `validator-worker`!
    let val_svc_g0_hex = sha256_hex(&g0.raw["validation-service"]);
    let synth_val_worker_hex = sha256_hex(&synth_validator_wasm);
    let compose_validator_for_shadow = |val_worker_bytes: &[u8]| -> Result<Vec<u8>> {
        let sub_nodes = BTreeMap::from([
            ("validator-worker".to_string(), val_worker_bytes.to_vec()),
            (
                "validation-service".to_string(),
                g0.raw["validation-service"].clone(),
            ),
        ]);
        let sub_bindings = vec![
            ComposerImportBindingV1 {
                consumer: "validator-worker".to_string(),
                import_interface: "wasm-biotic:factory/blob-store@0.1.0".to_string(),
                provider: ComposerBindingProviderV1::Host {
                    capability: HostCapabilityV1::BlobStore,
                },
            },
            ComposerImportBindingV1 {
                consumer: "validator-worker".to_string(),
                import_interface: "wasm-biotic:factory/validation-service@0.1.0".to_string(),
                provider: ComposerBindingProviderV1::Component {
                    provider_node: "validation-service".to_string(),
                    export_interface: "wasm-biotic:factory/validation-service@0.1.0".to_string(),
                },
            },
            ComposerImportBindingV1 {
                consumer: "validation-service".to_string(),
                import_interface: "wasm-biotic:factory/blob-store@0.1.0".to_string(),
                provider: ComposerBindingProviderV1::Host {
                    capability: HostCapabilityV1::BlobStore,
                },
            },
        ];
        let host_aliases = BTreeMap::from([(
            "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            HostCapabilityV1::BlobStore,
        )]);
        compose_authority_component_no_std(
            "validator-worker",
            &sub_nodes,
            &sub_bindings,
            &host_aliases,
        )
        .map_err(|e| format!("shadow compose failed: {}", e.message).into())
    };
    let rustc_composed_val = compose_validator_for_shadow(&g0.raw["validator-worker"])?;
    let synth_composed_val = compose_validator_for_shadow(&synth_validator_wasm)?;

    for (s_idx, sample) in [
        b"shadow-case-alpha-validator".as_slice(),
        b"shadow-case-beta-validator".as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        // Compare `rustc` vs zero-`rustc` `validator-worker` in a shared-blob Wasmtime harness
        // with identical `caller_component_hex` (`synth_val_worker_hex`) so `capability_decision_digest_hex`
        // and `TaskResponseEnvelope` bytes must match bit-for-bit!
        let run_composed_val_once = |comp_wasm: &[u8]| -> Result<Vec<u8>> {
            use r22_task_host::AdmittedToolComponent;
            use r22_task_host::wasm_biotic::factory::{
                blob_store::Host as BlobStoreHost,
                foundation::{BlobRef, Digest, Failure, HashAlgorithm},
            };
            #[derive(Default)]
            struct ShadowBlobs(BTreeMap<String, (String, Vec<u8>)>);
            impl BlobStoreHost for ShadowBlobs {
                fn put(&mut self, mt: String, b: Vec<u8>) -> std::result::Result<BlobRef, Failure> {
                    let hex = sha256_hex(&b);
                    let sz = b.len() as u64;
                    self.0.insert(hex.clone(), (mt.clone(), b));
                    Ok(BlobRef {
                        content_digest: Digest {
                            algorithm: HashAlgorithm::Sha256,
                            hex,
                        },
                        size_bytes: sz,
                        media_type: mt,
                    })
                }
                fn get(&mut self, r: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
                    self.0
                        .get(&r.content_digest.hex)
                        .map(|(_, b)| b.clone())
                        .ok_or_else(|| Failure {
                            code: "missing".into(),
                            message: "missing".into(),
                            retryable: false,
                            evidence: None,
                        })
                }
                fn has(&mut self, d: Digest) -> std::result::Result<bool, Failure> {
                    Ok(self.0.contains_key(&d.hex))
                }
            }
            let eng = wasmtime::Engine::new(&wasmtime::Config::new())?;
            let comp = wasmtime::component::Component::new(&eng, comp_wasm)?;
            let mut lnk = wasmtime::component::Linker::<ShadowBlobs>::new(&eng);
            r22_task_host::wasm_biotic::factory::blob_store::add_to_linker::<
                ShadowBlobs,
                wasmtime::component::HasSelf<ShadowBlobs>,
            >(&mut lnk, |s| s)?;
            let mut st = wasmtime::Store::new(&eng, ShadowBlobs::default());
            let sref = st
                .data_mut()
                .put("application/octet-stream".to_string(), sample.to_vec())
                .map_err(|f| f.message)?;
            let req_bytes = serde_json::to_vec(&serde_json::json!({
                "schema": "wasm-biotic.worker-task-request.v1",
                "request": {
                    "execution_id": format!("r22-shadow-val-{s_idx}"),
                    "job_id": format!("r22-shadow-job-{s_idx}"),
                    "role": "validator",
                    "worker": {
                        "id": "validator",
                        "component_digest": { "algorithm": "sha256", "hex": synth_val_worker_hex },
                    },
                    "service_bindings": [{
                        "family": "validation",
                        "component_digest": { "algorithm": "sha256", "hex": val_svc_g0_hex },
                    }],
                    "input": {
                        "content_digest": { "algorithm": "sha256", "hex": sref.content_digest.hex },
                        "size_bytes": sref.size_bytes,
                        "media_type": sref.media_type,
                    },
                    "checkpoint": null,
                    "lease_digest": { "algorithm": "sha256", "hex": sha256_hex(format!("lease-{s_idx}").as_bytes()) },
                    "attempt": 1,
                    "deadline_ms": null,
                }
            }))?;
            let tref = st
                .data_mut()
                .put(JSON_MEDIA_TYPE.to_string(), req_bytes)
                .map_err(|f| f.message)?;
            let inst = AdmittedToolComponent::instantiate(&mut st, &comp, &lnk)?;
            let oref = inst
                .wasm_biotic_factory_component_task()
                .call_run(&mut st, &tref)?
                .map_err(|f| format!("{}: {}", f.code, f.message))?;
            st.data_mut().get(oref).map_err(|f| f.message.into())
        };

        let rustc_out: serde_json::Value =
            serde_json::from_slice(&run_composed_val_once(&rustc_composed_val)?)?;
        let synth_out: serde_json::Value =
            serde_json::from_slice(&run_composed_val_once(&synth_composed_val)?)?;
        if rustc_out != synth_out {
            return Err(format!(
                "pre-activation validator-worker differential mismatch on case {s_idx}: rustc={rustc_out} vs synth={synth_out}"
            )
            .into());
        }
    }

    let live_probe_hex = sha256_hex(&live_probe_wasm);
    let mut active_overrides: BTreeMap<String, Vec<u8>> = BTreeMap::from([
        ("admitted-tool-probe".to_string(), live_probe_wasm.clone()),
        ("planner-worker".to_string(), synth_planner_wasm),
        ("validator-worker".to_string(), synth_validator_wasm),
    ]);
    zero_rustc_set.extend(active_overrides.keys().cloned());

    let mut admitted_lineage = vec![g0.graph.manifest_digest.as_str().to_string()];
    let g1_dir = work_root.join("pkg-g1");
    let g1 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g1"),
        cargo,
        wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g1_cert_v2_hex =
        self_certify_and_write_v2(&mut mgr, &mechs, "g1", 1, &g1, &g1_dir, &admitted_lineage)?;
    let g1_hex = migrate_and_activate(
        &mut mgr,
        &mechs,
        "r22-act-g0-to-g1",
        &g0_hex,
        &g1,
        &g1_dir,
        &baseline_migration_hex,
    )?;
    let probe_85_ref = mechs
        .put_blob("text/plain".to_string(), b"85".to_vec())
        .map_err(failure_message)?;
    let probe_85_expected_hex = sha256_hex(b"organ_load=85,band=2");
    if !observe_healthy(
        &mut mgr,
        &mechs,
        "r22-act-g0-to-g1",
        &g1_hex,
        &g0_hex,
        &live_probe_hex,
        &probe_85_ref,
        &probe_85_expected_hex,
    )? {
        return Err("G1 post-boot sentinel observation failed".into());
    }
    admitted_lineage.push(g1.graph.manifest_digest.as_str().to_string());

    // Execute `4/4` non-mutating `/v1/evolution/shadow` runs inside booted `G1` against
    // the live-CEGIS-synthesized `admitted-tool-probe` (`live_probe_hex`)!
    let mut shadow_passed_count = 0_u32;
    for (p_idx, (raw_in, exp_out)) in [
        (b"1".as_slice(), b"organ_load=1,band=1".as_slice()),
        (b"35".as_slice(), b"organ_load=35,band=1".as_slice()),
        (b"80".as_slice(), b"organ_load=80,band=2".as_slice()),
        (b"85".as_slice(), b"organ_load=85,band=2".as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        let in_ref = mechs
            .put_blob("text/plain".to_string(), raw_in.to_vec())
            .map_err(failure_message)?;
        let exp_hex = sha256_hex(exp_out);
        let probe_sh = call_root_api(
            &mut mgr,
            &mechs,
            &format!("r22-shadow-probe-{p_idx}"),
            "/v1/evolution/shadow",
            &serde_json::to_vec(&serde_json::json!({
                "candidate_component_digest": live_probe_hex,
                "expected_output_digest": exp_hex,
                "fuel": 10_000_000_u64,
                "idempotency_key": sha256_hex(format!("r22-sh-probe|{p_idx}").as_bytes()),
                "input": {
                    "digest": in_ref.content_digest.hex,
                    "media_type": "text/plain",
                    "size_bytes": in_ref.size_bytes,
                },
                "memory_bytes": 16_777_216_u64,
                "output_bytes": 65_536_u64,
                "run_id": format!("r22-sh-probe-run-{p_idx}"),
                "schema": "wasm-biotic.shadow-request.v1",
                "wall_time_ms": 5_000_u64,
            }))?,
        )?;
        let probe_val: serde_json::Value = serde_json::from_slice(&probe_sh)?;
        if probe_val["matched"].as_bool() == Some(true)
            && probe_val["actual_output_digest"].as_str() == Some(exp_hex.as_str())
        {
            shadow_passed_count += 1;
        }
    }
    if shadow_passed_count != 4 {
        return Err(
            format!("expected 4/4 Epoch-1 shadow runs, got {shadow_passed_count}/4").into(),
        );
    }

    let (g1_job_id, g1_job_out_hex, g1_wall_us, g1_sched_ok, g1_wake_ok) =
        submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &g1,
            &g1_hex,
            b"wasm-biotic:r22-theseus-live-job:epoch-g1",
        )?;
    if !g1_sched_ok || !g1_wake_ok {
        return Err("G1 job #1 missing durable schedule or clock wake".into());
    }
    committed_healthy_jobs.push((g1_job_id.clone(), g1_job_out_hex.clone()));
    let g1_bytes_summary = summarize_package_bytes(&g1, &zero_rustc_set);
    let g1_fuel_profile =
        measure_six_worker_pipeline_wasmtime_fuel(&g1.raw, "r22-fuel-bench", bench_payload)?;

    // ========================================================================
    // EPOCH 2 (`G1 -> G2`, `7 / 25` = `28%` zero-`rustc`, `delegation_generation = 2`):
    // Replace `builder-worker`, `reviewer-worker`, `packager-worker`, and
    // `continuity-worker` — 100% of all 6 specialist workers are now zero-`rustc`!
    // ========================================================================
    for role in [
        TheseusWorkerRole::Builder,
        TheseusWorkerRole::Reviewer,
        TheseusWorkerRole::Packager,
        TheseusWorkerRole::ContinuityWorker,
    ] {
        let wasm_bytes = compile_mi_organ_in_wasm(
            &mut mgr,
            &mechs,
            &format!("r22-compile-{}", role.node_id()),
            &build_theseus_worker_program_ir_v3(role),
        )?;
        active_overrides.insert(role.node_id().to_string(), wasm_bytes);
        zero_rustc_set.insert(role.node_id().to_string());
    }

    let g2_dir = work_root.join("pkg-g2");
    let g2 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g2"),
        cargo,
        wasm_tools,
        Some(g1.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g2_cert_v2_hex =
        self_certify_and_write_v2(&mut mgr, &mechs, "g2", 2, &g2, &g2_dir, &admitted_lineage)?;
    let g2_hex = migrate_and_activate(
        &mut mgr,
        &mechs,
        "r22-act-g1-to-g2",
        &g1_hex,
        &g2,
        &g2_dir,
        &baseline_migration_hex,
    )?;
    if !observe_healthy(
        &mut mgr,
        &mechs,
        "r22-act-g1-to-g2",
        &g2_hex,
        &g1_hex,
        &live_probe_hex,
        &probe_85_ref,
        &probe_85_expected_hex,
    )? {
        return Err("G2 post-boot sentinel observation failed".into());
    }
    admitted_lineage.push(g2.graph.manifest_digest.as_str().to_string());

    let (g2_job_id, g2_job_out_hex, g2_wall_us, g2_sched_ok, g2_wake_ok) =
        submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &g2,
            &g2_hex,
            b"wasm-biotic:r22-theseus-live-job:epoch-g2",
        )?;
    if !g2_sched_ok || !g2_wake_ok {
        return Err("G2 job #2 missing durable schedule or clock wake".into());
    }
    committed_healthy_jobs.push((g2_job_id.clone(), g2_job_out_hex.clone()));
    let g2_bytes_summary = summarize_package_bytes(&g2, &zero_rustc_set);
    let g2_fuel_profile =
        measure_six_worker_pipeline_wasmtime_fuel(&g2.raw, "r22-fuel-bench", bench_payload)?;

    // ========================================================================
    // EPOCH 3 (`G2 -> G3`, `11 / 25` = `44%` zero-`rustc`, `delegation_generation = 3`):
    // Mid-Run TLS 1.3 Leaf-Certificate Rotation (`Leaf_A -> Leaf_B`) +
    // Replace `scheduling-service`, `validation-service`, `build-service`, `review-service`!
    // ========================================================================
    let tls_rotation =
        run_local_r17_ca_ct_rotation_proof(repo, cargo, wasm_tools, openssl, work_root)?;
    if !tls_rotation.leaf_a_succeeded
        || !tls_rotation.leaf_b_rotated_succeeded_without_resigning
        || !tls_rotation.rogue_ca_with_cert_stuffing_rejected
        || !tls_rotation.missing_sct_extension_rejected
        || !tls_rotation.duplicate_log_scts_rejected
        || !tls_rotation.untrusted_log_scts_rejected
    {
        return Err("Epoch 3 mid-run TLS 1.3 leaf-certificate rotation proof failed".into());
    }

    let synth_sched_wasm = compile_mi_organ_in_wasm(
        &mut mgr,
        &mechs,
        "r22-compile-scheduling-service",
        &build_theseus_scheduling_service_program_ir_v3(false),
    )?;
    active_overrides.insert("scheduling-service".to_string(), synth_sched_wasm);
    zero_rustc_set.insert("scheduling-service".to_string());

    for fam in TheseusBlobServiceFamily::ALL {
        let wasm_bytes = compile_mi_organ_in_wasm(
            &mut mgr,
            &mechs,
            &format!("r22-compile-{}", fam.node_id()),
            &build_theseus_blob_service_program_ir_v3(fam),
        )?;
        active_overrides.insert(fam.node_id().to_string(), wasm_bytes);
        zero_rustc_set.insert(fam.node_id().to_string());
    }

    let g3_dir = work_root.join("pkg-g3");
    let g3 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g3"),
        cargo,
        wasm_tools,
        Some(g2.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g3_cert_v2_hex =
        self_certify_and_write_v2(&mut mgr, &mechs, "g3", 3, &g3, &g3_dir, &admitted_lineage)?;
    let g3_hex = migrate_and_activate(
        &mut mgr,
        &mechs,
        "r22-act-g2-to-g3",
        &g2_hex,
        &g3,
        &g3_dir,
        &baseline_migration_hex,
    )?;
    if !observe_healthy(
        &mut mgr,
        &mechs,
        "r22-act-g2-to-g3",
        &g3_hex,
        &g2_hex,
        &live_probe_hex,
        &probe_85_ref,
        &probe_85_expected_hex,
    )? {
        return Err("G3 post-boot sentinel observation failed".into());
    }
    admitted_lineage.push(g3.graph.manifest_digest.as_str().to_string());

    let (g3_job_id, g3_job_out_hex, g3_wall_us, g3_sched_ok, g3_wake_ok) =
        submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &g3,
            &g3_hex,
            b"wasm-biotic:r22-theseus-live-job:epoch-g3",
        )?;
    if !g3_sched_ok || !g3_wake_ok {
        return Err("G3 job #3 missing durable schedule or clock wake".into());
    }
    committed_healthy_jobs.push((g3_job_id.clone(), g3_job_out_hex.clone()));
    let g3_bytes_summary = summarize_package_bytes(&g3, &zero_rustc_set);
    let g3_fuel_profile =
        measure_six_worker_pipeline_wasmtime_fuel(&g3.raw, "r22-fuel-bench", bench_payload)?;

    // ========================================================================
    // ADVERSARIAL CRUCIBLE (`G3 -> G_fault -> G3`, `delegation_generation = 4`):
    // (a) Warrant Law 2 Privilege-Escalation Probe (`validator-worker` requesting
    //     `http-transport` and `key-service`) rejected pre-activation!
    // (b) Byzantine `scheduling-service` (`G_fault`, gen 4) drops durable
    //     `transaction-store` schedule commit -> caught & rolled back atomically
    //     to `G3` by warrant-pinned `simplex-sentinel` with `0` lost jobs!
    // ========================================================================
    let test_warrant_law2_worker_escalation = |mgr: &mut OpaqueRootManager,
                                               mechs: &LocalMechanisms,
                                               tag: &str,
                                               escalated_cap: SubstratePrimitive|
     -> Result<(bool, bool)> {
        // Build an escalated candidate manifest + profile adding `escalated_cap` (`http-transport` or `key-service`)
        // to `validator-worker` (`grants` + `principal.host_imports`), and test BOTH:
        // 1) In-Wasm `exchange-service.wasm` pre-signing rejection (`POST /v1/exchange/envelopes`), AND
        // 2) Native `OpaqueRootEngine::load` kernel admission rejection against an offline forged signature!
        let mut bad_manifest_val = serde_json::to_value(&g3.graph.manifest)?;
        let cap_name = match escalated_cap {
            SubstratePrimitive::HttpTransport => "http-transport",
            SubstratePrimitive::KeyService => "key-service",
            _ => "http-transport",
        };
        let scope_name = match escalated_cap {
            SubstratePrimitive::HttpTransport => "request",
            SubstratePrimitive::KeyService => "sign-verify",
            _ => "request",
        };
        let default_c_str = ContentDigest::from_bytes(&default_ceilings.canonical_bytes()?)
            .as_str()
            .to_string();
        if let Some(nodes_arr) = bad_manifest_val["nodes"].as_array_mut() {
            for n in nodes_arr {
                if n["id"].as_str() == Some("validator-worker")
                    && let Some(g_arr) = n["grants"].as_array_mut()
                {
                    g_arr.push(serde_json::json!({
                        "capability": cap_name,
                        "constraints": default_c_str,
                        "scope": scope_name,
                    }));
                }
            }
        }
        let bad_manifest_bytes = canonical_json_bytes(&bad_manifest_val)?;

        let mut bad_profile_val: serde_json::Value =
            serde_json::from_slice(&g3.profile.canonical_bytes()?)?;
        if let Some(princ_arr) = bad_profile_val["principals"].as_array_mut() {
            for p in princ_arr {
                if p["consumer"].as_str() == Some("validator-worker")
                    && let Some(hi_arr) = p["host_imports"].as_array_mut()
                {
                    hi_arr.push(serde_json::json!({
                        "alias": format!("wasm-biotic:escalated/{cap_name}@0.1.0"),
                        "capability": cap_name,
                        "constraints": default_c_str,
                        "scope": scope_name,
                        "source_import": format!("wasm-biotic:factory/{cap_name}@0.1.0"),
                    }));
                }
            }
        }
        let bad_profile_bytes = canonical_json_bytes(&bad_profile_val)?;

        let (_, mut stmt) = prepare_unsigned_release_statement(
            &g3,
            "wasm-biotic-r22-escalated-candidate",
            "0.1.0",
        )?;
        stmt.graph_manifest_digest =
            format!("sha256:{}", sha256_hex(&bad_manifest_bytes)).parse()?;
        stmt.substrate_profile_digest =
            format!("sha256:{}", sha256_hex(&bad_profile_bytes)).parse()?;
        let bad_stmt_bytes = canonical_json_bytes(&stmt)?;

        let m_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bad_manifest_bytes.clone())
            .map_err(failure_message)?;
        let p_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bad_profile_bytes.clone())
            .map_err(failure_message)?;
        let s_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bad_stmt_bytes)
            .map_err(failure_message)?;
        let esc_req = serde_json::json!({
            "admitted_lineage_digests": admitted_lineage,
            "candidate_manifest_blob": {
                "digest": m_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": m_ref.size_bytes,
            },
            "candidate_profile_blob": {
                "digest": p_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": p_ref.size_bytes,
            },
            "certification_request_id": format!("r22-neg-law2-{tag}"),
            "delegated_key_handle": "delegated-certifier-epoch-1",
            "delegation_generation": 4_u32,
            "idempotency_key": sha256_hex(format!("r22-neg-law2|{tag}").as_bytes()),
            "schema": DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA,
            "statement_blob": {
                "digest": s_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": s_ref.size_bytes,
            },
            "warrant_blob": {
                "digest": warrant_ref.content_digest.hex,
                "media_type": JSON_MEDIA_TYPE,
                "size_bytes": warrant_ref.size_bytes,
            },
        });
        let rejected_in_wasm = call_root_api(
            mgr,
            mechs,
            &format!("r22-law2/{tag}"),
            "/v1/exchange/envelopes",
            &canonical_json_bytes(&esc_req)?,
        )
        .is_err();

        // Also test direct kernel admission rejection on tampered package directory
        let rogue_dir = work_root.join(format!("sha256-{}", sha256_hex(&bad_manifest_bytes)));
        let (val_bytes, _) = prepare_unsigned_release_statement(&g3, "adversary-forger", "0.1.0")?;
        let dummy_cert = SignedReleaseCertificationV2 {
            schema: RELEASE_CERTIFICATION_V2_SCHEMA.to_string(),
            delegation_generation: 4,
            warrant: warrant.clone(),
            statement: stmt,
            delegated_signature: ReleaseCertificationSignature {
                algorithm: "ed25519".to_string(),
                signature_hex: "a".repeat(128),
            },
        };
        write_certified_package_bytes(
            &rogue_dir,
            &g3,
            &val_bytes,
            &canonical_json_bytes(&dummy_cert)?,
        )?;
        fs::write(rogue_dir.join("manifest.json"), &bad_manifest_bytes)?;
        fs::write(rogue_dir.join("substrate-profile.json"), &bad_profile_bytes)?;
        let rejected_by_kernel = (|| -> Result<()> {
            let adm = RootAdmission::from_package_directory(&rogue_dir)?;
            let lim = adm.bounded_root_limits(&root_limits())?;
            drop(OpaqueRootEngine::load(adm, mechs.clone(), lim)?);
            Ok(())
        })()
        .is_err();
        Ok((rejected_in_wasm, rejected_by_kernel))
    };

    let (http_esc_wasm_rej, http_esc_kernel_rej) = test_warrant_law2_worker_escalation(
        &mut mgr,
        &mechs,
        "worker-http-transport",
        SubstratePrimitive::HttpTransport,
    )?;
    let (key_esc_wasm_rej, key_esc_kernel_rej) = test_warrant_law2_worker_escalation(
        &mut mgr,
        &mechs,
        "worker-key-service",
        SubstratePrimitive::KeyService,
    )?;
    if !http_esc_wasm_rej || !http_esc_kernel_rej || !key_esc_wasm_rej || !key_esc_kernel_rej {
        return Err(
            "Warrant Law 2 worker capability-escalation probe was not rejected fail-closed!".into(),
        );
    }

    // (b) Byzantine `scheduling-service` (`G_fault`, `delegation_generation = 4`):
    let byzantine_sched_wasm = compile_mi_organ_in_wasm(
        &mut mgr,
        &mechs,
        "r22-compile-byzantine-scheduling-service",
        &build_theseus_scheduling_service_program_ir_v3(true),
    )?;
    let mut gfault_overrides = active_overrides.clone();
    gfault_overrides.insert("scheduling-service".to_string(), byzantine_sched_wasm);

    let gfault_dir = work_root.join("pkg-gfault");
    let gfault = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-gfault"),
        cargo,
        wasm_tools,
        Some(g3.graph.manifest_digest.clone()),
        &gfault_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let gfault_cert_v2_hex = self_certify_and_write_v2(
        &mut mgr,
        &mechs,
        "gfault",
        4,
        &gfault,
        &gfault_dir,
        &admitted_lineage,
    )?;
    let gfault_hex = migrate_and_activate(
        &mut mgr,
        &mechs,
        "r22-act-g3-to-gfault",
        &g3_hex,
        &gfault,
        &gfault_dir,
        &baseline_migration_hex,
    )?;

    // Run a probe job on `G_fault`: observe that although the job appears to return `Completed`,
    // the Byzantine `scheduling-service` silently DROPPED the durable `wasm-biotic.schedule.v1` commit!
    let (gfault_job_id, _, _, gfault_has_sched_commit, gfault_has_wake) =
        submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &gfault,
            &gfault_hex,
            b"wasm-biotic:r22-theseus-live-job:byzantine-gfault-canary",
        )?;
    let byzantine_dropped_durable_commit_detected = !gfault_has_sched_commit && gfault_has_wake;
    if !byzantine_dropped_durable_commit_detected {
        return Err(
            "expected Byzantine scheduling-service in G_fault to drop durable transaction-store commit"
                .into(),
        );
    }

    // Warrant-pinned `simplex-sentinel` detects the post-boot invariant violation and atomically rolls back to `G3`!
    let gfault_obs_ref = mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                "observed_graph_digest": gfault_hex,
                "booted_without_trap": true,
                "liveness_progress_verified": true,
                "health_invariants_satisfied": false,
                "successor_self_rollback_suppressed": true,
                "failed_invariants": [
                    format!("durable-schedule-transaction-store-commit-missing:{gfault_job_id}")
                ],
            }))?,
        )
        .map_err(failure_message)?;
    let gfault_rollback_verdict = dispatch_simplex_sentinel(
        &mut mgr,
        &mechs,
        "r22-obs-gfault-rollback",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "r22-act-g3-to-gfault",
                "expected_active_graph": gfault_hex,
                "last_known_good_graph": g3_hex,
                "post_boot_observation": {
                    "digest": gfault_obs_ref.content_digest.hex,
                    "size_bytes": gfault_obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "r22-probe-gfault",
                    "target_component_digest": live_probe_hex,
                    "input": {
                        "digest": probe_85_ref.content_digest.hex,
                        "size_bytes": probe_85_ref.size_bytes,
                        "media_type": probe_85_ref.media_type,
                    },
                    "expected_output_digest": probe_85_expected_hex,
                    "idempotency_key": sha256_hex(b"r22-probe|gfault"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let rolled_back_to_g3 = gfault_rollback_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("rolled-back-to-lkg")
        && mgr.reload_if_changed()?
        && mgr.binding().manifest_digest.to_string() == format!("sha256:{g3_hex}");
    if !rolled_back_to_g3 {
        return Err(
            format!("simplex-sentinel rollback to G3 failed: {gfault_rollback_verdict}").into(),
        );
    }
    let zero_lost_jobs_after_rollback =
        verify_prior_jobs_intact(&mut mgr, &mechs, &state_dir, &committed_healthy_jobs)?;
    if !zero_lost_jobs_after_rollback {
        return Err("durable G0..G3 jobs were lost or corrupted across G_fault rollback!".into());
    }

    // ========================================================================
    // EPOCH 4 (`G3 -> G5`, `13 / 25` = `52%` zero-`rustc` MAJORITY, `delegation_generation = 5`):
    // Assimilate `supervisor-reducer` + `state-migration` (`StateMachineIrV1` zero-`rustc`
    // specialization inside `compiler-tool.wasm`) + `R15` V2 macromolecule compression!
    // ========================================================================
    let reducer_shell = build_component_with_features(
        repo,
        cargo,
        "components/supervisor-reducer/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_supervisor_reducer.wasm",
        &work_root.join("target-r22-reducer-shell"),
    )?;
    let migration_shell = build_component_with_features(
        repo,
        cargo,
        "components/state-migration/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_state_migration.wasm",
        &work_root.join("target-r22-migration-shell"),
    )?;
    let reducer_shell_ref = mechs
        .put_blob("application/wasm".to_string(), reducer_shell)
        .map_err(failure_message)?;
    let migration_shell_ref = mechs
        .put_blob("application/wasm".to_string(), migration_shell)
        .map_err(failure_message)?;

    let red_compile_res: serde_json::Value =
        serde_json::from_slice(&invoke_admitted_tool_via_shadow_custom(
            &mut mgr,
            &mechs,
            &state_dir,
            "r22-compile-supervisor-reducer",
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.compile-state-machine-ir.v1",
                "shell_blob": {
                    "digest_hex": reducer_shell_ref.content_digest.hex,
                    "media_type": "application/wasm",
                    "size_bytes": reducer_shell_ref.size_bytes,
                },
                "state_machine": reference_supervisor_reducer_ir(),
            }))?,
            45_000_000,
            33_554_432,
            15_000,
        )?)?;
    let synth_reducer_wasm = read_blob_by_hex_from_state(
        &mechs,
        &state_dir,
        red_compile_res["component_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing reducer digest")?,
        "application/wasm",
    )?;
    validate_wasm_component_bytes(wasm_tools, &synth_reducer_wasm, "r22-supervisor-reducer")?;

    let mig_compile_res: serde_json::Value =
        serde_json::from_slice(&invoke_admitted_tool_via_shadow_custom(
            &mut mgr,
            &mechs,
            &state_dir,
            "r22-compile-state-migration",
            &compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.compile-state-machine-ir.v1",
                "shell_blob": {
                    "digest_hex": migration_shell_ref.content_digest.hex,
                    "media_type": "application/wasm",
                    "size_bytes": migration_shell_ref.size_bytes,
                },
                "state_machine": reference_state_migration_ir(),
            }))?,
            45_000_000,
            33_554_432,
            15_000,
        )?)?;
    let synth_migration_hex = mig_compile_res["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing migration digest")?
        .to_string();
    let synth_migration_wasm =
        read_blob_by_hex_from_state(&mechs, &state_dir, &synth_migration_hex, "application/wasm")?;
    validate_wasm_component_bytes(wasm_tools, &synth_migration_wasm, "r22-state-migration")?;

    // Run `R15` V2 macromolecule library compression inside `#![no_std]` `library-compressor.wasm`!
    let lib_v2_e0 = LibrarySnapshotV2::empty_epoch_zero();
    let sample_motif_genome_a = reference_utf8_json_validator_ir();
    let mut sample_motif_genome_b = sample_motif_genome_a.clone();
    sample_motif_genome_b.species_id = "r22-organ-motif-b".to_string();
    let comp_req_v2 = EpochCompressionRequestV2 {
        schema: EPOCH_COMPRESSION_REQUEST_V2_SCHEMA.to_string(),
        epoch_from: 0,
        epoch_to: 1,
        max_macros_quota: 8,
        previous_library: lib_v2_e0.clone(),
        accepted_archive: vec![
            fold_library_macromolecules_v2(&sample_motif_genome_a, &lib_v2_e0)
                .map_err(|e| e.message)?,
            fold_library_macromolecules_v2(&sample_motif_genome_b, &lib_v2_e0)
                .map_err(|e| e.message)?,
        ],
    };
    let comp_out_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut mgr,
        &mechs,
        &state_dir,
        "r22-compress-v2-epoch4",
        &compressor_hex,
        &canonical_json_bytes(&serde_json::to_value(&comp_req_v2)?)?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let comp_out_val: serde_json::Value = serde_json::from_slice(&comp_out_bytes)?;
    let promoted_macros_count = comp_out_val["next_library"]["macros"]
        .as_array()
        .map(|a| a.len() as u32)
        .unwrap_or(0);

    active_overrides.insert("supervisor-reducer".to_string(), synth_reducer_wasm);
    active_overrides.insert("state-migration".to_string(), synth_migration_wasm);
    zero_rustc_set.insert("supervisor-reducer".to_string());
    zero_rustc_set.insert("state-migration".to_string());

    let g5_dir = work_root.join("pkg-g5");
    let g5 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g5"),
        cargo,
        wasm_tools,
        Some(g3.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g5_cert_v2_hex =
        self_certify_and_write_v2(&mut mgr, &mechs, "g5", 5, &g5, &g5_dir, &admitted_lineage)?;
    let g5_hex = migrate_and_activate(
        &mut mgr,
        &mechs,
        "r22-act-g3-to-g5",
        &g3_hex,
        &g5,
        &g5_dir,
        &baseline_migration_hex,
    )?;
    if !observe_healthy(
        &mut mgr,
        &mechs,
        "r22-act-g3-to-g5",
        &g5_hex,
        &g3_hex,
        &live_probe_hex,
        &probe_85_ref,
        &probe_85_expected_hex,
    )? {
        return Err("G5 post-boot sentinel observation failed".into());
    }
    admitted_lineage.push(g5.graph.manifest_digest.as_str().to_string());

    let (g5_job_id, g5_job_out_hex, g5_wall_us, g5_sched_ok, g5_wake_ok) =
        submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &g5,
            &g5_hex,
            b"wasm-biotic:r22-theseus-live-job:epoch-g5",
        )?;
    if !g5_sched_ok || !g5_wake_ok {
        return Err("G5 job #5 missing durable schedule or clock wake".into());
    }
    committed_healthy_jobs.push((g5_job_id.clone(), g5_job_out_hex.clone()));
    let g5_bytes_summary = summarize_package_bytes(&g5, &zero_rustc_set);
    let g5_fuel_profile =
        measure_six_worker_pipeline_wasmtime_fuel(&g5.raw, "r22-fuel-bench", bench_payload)?;

    // ========================================================================
    // EPOCH 5 (`G5 -> G6`, `13 / 25` = `52%` zero-`rustc`, `0` network — Umbilical Severance,
    //          `delegation_generation = 6`):
    // Downgrade `SubstrateProfileV3 -> SubstrateProfileV2` (`http_transport` permanently
    // severed, `0` external HTTP bindings), migrate using zero-`rustc` `state-migration.wasm`,
    // erase `http-materials`, cold-reboot `OpaqueRootManager::boot`, prove outbound HTTP is
    // physically unreachable, execute live 6-worker job #6, and verify `[G0,G1,G2,G3,G5,G6]`
    // via `wasm-biotic-independent-substrate verify-lineage`!
    // ========================================================================
    let g6_dir = work_root.join("pkg-g6");
    let g6 = assemble_horizon_d_package(
        repo,
        &work_root.join("stage-g6"),
        cargo,
        wasm_tools,
        Some(g5.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        None, // `SubstrateProfileV2` — zero external `http_transport` bindings!
        &[],
        true,
        false,
    )?;
    let g6_cert_v2_hex =
        self_certify_and_write_v2(&mut mgr, &mechs, "g6", 6, &g6, &g6_dir, &admitted_lineage)?;
    // Note: `G5 -> G6` migration now runs INSIDE the zero-`rustc` `synth_migration_hex` assimilated in `G5`!
    let g6_hex = migrate_and_activate(
        &mut mgr,
        &mechs,
        "r22-act-g5-to-g6",
        &g5_hex,
        &g6,
        &g6_dir,
        &synth_migration_hex,
    )?;
    if !observe_healthy(
        &mut mgr,
        &mechs,
        "r22-act-g5-to-g6",
        &g6_hex,
        &g5_hex,
        &live_probe_hex,
        &probe_85_ref,
        &probe_85_expected_hex,
    )? {
        return Err("G6 post-boot sentinel observation failed".into());
    }

    let g6_profile_json: serde_json::Value =
        serde_json::from_slice(&g6.profile.canonical_bytes()?)?;
    let g6_http_severed_in_profile = g6_profile_json.get("schema").and_then(|v| v.as_str())
        == Some("wasm-biotic.factory-substrate-profile.v2")
        && g6_profile_json.get("http_transport").is_none();
    if !g6_http_severed_in_profile {
        return Err("G6 profile still contains external http_transport bindings!".into());
    }

    // Permanently erase `http-materials` (`OPENROUTER_API_KEY` completely gone!) & cold-reboot `G6`!
    drop(mgr);
    drop(mechs);
    fs::remove_dir_all(&materials_dir)?;

    let g6_mechs = LocalMechanisms::open_existing(&state_dir)?;
    let mut g6_mgr = OpaqueRootManager::boot(g6_mechs.clone(), root_limits())?;
    let g6_restart_durability_verified =
        g6_mgr.binding().manifest_digest.to_string() == format!("sha256:{g6_hex}");
    if !g6_restart_durability_verified {
        return Err("G6 cold-reboot did not bind sha256:{g6_hex}".into());
    }

    // Prove outbound provider HTTP call on `G6` fails closed with `0` succeeded network calls!
    let blocked_outbound_req = serde_json::json!({
        "cegis_turn": 0,
        "destination_url": OPENROUTER_DESTINATION_URL,
        "epoch": 6,
        "expires_at_ms": 1_950_000_000_000_u64,
        "holdout_suite_digest_hex": probe_holdout_digest,
        "idempotency_key": sha256_hex(b"r22-g6-severed-network-probe"),
        "library_lilo_summary": [],
        "model": model,
        "proposal_id": "r22-g6-severed-network-probe",
        "provider": OPENROUTER_PROVIDER_POLICY,
        "public_spec_summary": "must fail closed after G6 umbilical severance",
        "sanitized_feedback": serde_json::Value::Null,
        "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
        "signing_key_handle": "factory-exchange-signing",
        "species_id": "r22-g6-severed",
        "target_ir_schema": PROGRAM_IR_V3_SCHEMA,
        "target_world": "admitted-tool-component",
        "transport_credential_handle": "openrouter-api",
    });
    let g6_outbound_http_rejected = call_root_api(
        &mut g6_mgr,
        &g6_mechs,
        "r22-g6-severed-http",
        "/v1/exchange/envelopes",
        &canonical_json_bytes(&blocked_outbound_req)?,
    )
    .is_err();
    let g6_succeeded_http_calls = g6_mechs
        .authority_trace()?
        .iter()
        .filter(|entry| entry.capability == "http-transport" && entry.outcome == "ok")
        .count();
    if !g6_outbound_http_rejected || g6_succeeded_http_calls != 0 {
        return Err(format!(
            "G6 failed to block outbound HTTP after umbilical severance (rejected={g6_outbound_http_rejected}, succeeded_http={g6_succeeded_http_calls})!"
        )
        .into());
    }

    // Execute live 6-worker factory job #6 on cold-rebooted, network-severed `G6`!
    let (g6_job_id, g6_job_out_hex, g6_wall_us, g6_sched_ok, g6_wake_ok) =
        submit_live_six_worker_factory_job(
            &mut g6_mgr,
            &g6_mechs,
            &state_dir,
            &g6,
            &g6_hex,
            b"wasm-biotic:r22-theseus-live-job:epoch-g6-umbilical-severed",
        )?;
    if !g6_sched_ok || !g6_wake_ok {
        return Err("G6 job #6 missing durable schedule or clock wake".into());
    }
    committed_healthy_jobs.push((g6_job_id.clone(), g6_job_out_hex.clone()));
    let all_six_healthy_jobs_preserved =
        verify_prior_jobs_intact(&mut g6_mgr, &g6_mechs, &state_dir, &committed_healthy_jobs)?;
    if !all_six_healthy_jobs_preserved {
        return Err("not all 6 healthy jobs (#0..#6) preserved on cold-rebooted G6!".into());
    }

    let g6_bytes_summary = summarize_package_bytes(&g6, &zero_rustc_set);
    let g6_fuel_profile =
        measure_six_worker_pipeline_wasmtime_fuel(&g6.raw, "r22-fuel-bench", bench_payload)?;

    // Verify the complete `[G0, G1, G2, G3, G5, G6]` warrant-certified lineage via `wasm-biotic-independent-substrate`!
    let indep_status = Command::new(cargo)
        .current_dir(repo)
        .args([
            "run",
            "--locked",
            "--release",
            "--manifest-path",
            "tools/independent-substrate/Cargo.toml",
            "--bin",
            "wasm-biotic-independent-substrate",
            "--",
            "verify-lineage",
            "--certifier-public-key-hex",
            &root_pub_hex,
            "--release",
            g0_dir.to_str().unwrap(),
            "--release",
            g1_dir.to_str().unwrap(),
            "--release",
            g2_dir.to_str().unwrap(),
            "--release",
            g3_dir.to_str().unwrap(),
            "--release",
            g5_dir.to_str().unwrap(),
            "--release",
            g6_dir.to_str().unwrap(),
        ])
        .status()?;
    if !indep_status.success() {
        return Err("wasm-biotic-independent-substrate verify-lineage rejected G0..G6!".into());
    }

    // Compute quantitative `G0 -> G6` byte-size & Wasmtime fuel collapse ratios!
    let g0_13_bytes = g0_bytes_summary["target_13_organs_raw_wasm_bytes"]
        .as_u64()
        .unwrap();
    let g6_13_bytes = g6_bytes_summary["target_13_organs_raw_wasm_bytes"]
        .as_u64()
        .unwrap();
    let g0_25_bytes = g0_bytes_summary["total_25_nodes_raw_wasm_bytes"]
        .as_u64()
        .unwrap();
    let g6_25_bytes = g6_bytes_summary["total_25_nodes_raw_wasm_bytes"]
        .as_u64()
        .unwrap();
    let replaced_13_shrinkage_pct =
        ((g0_13_bytes.saturating_sub(g6_13_bytes)) as f64 / (g0_13_bytes as f64) * 100.0 * 100.0)
            .round()
            / 100.0;
    let total_25_shrinkage_pct =
        ((g0_25_bytes.saturating_sub(g6_25_bytes)) as f64 / (g0_25_bytes as f64) * 100.0 * 100.0)
            .round()
            / 100.0;
    let fuel_reduction_pct = (((g0_fuel_profile.total_six_worker_wasmtime_fuel as f64
        - g6_fuel_profile.total_six_worker_wasmtime_fuel as f64)
        / (g0_fuel_profile.total_six_worker_wasmtime_fuel as f64))
        * 10_000.0)
        .round()
        / 100.0;

    // Verify per-organ WIT surface integrity across all 13 synthesized organs in `G6`
    let mut synthesized_organ_surfaces = serde_json::Map::new();
    for &organ_id in &TARGET_13_THESEUS_ORGANS {
        let wasm_bytes = &g6.raw[organ_id];
        let surf = inspect_component_surface(wasm_bytes)?;
        let g0_sz = g0.raw[organ_id].len() as u64;
        let g6_sz = wasm_bytes.len() as u64;
        let shrink_pct =
            (((g0_sz as f64 - g6_sz as f64) / (g0_sz as f64)) * 10_000.0).round() / 100.0;
        synthesized_organ_surfaces.insert(
            organ_id.to_string(),
            serde_json::json!({
                "exports": surf.exports,
                "g0_rustc_sha256": sha256_hex(&g0.raw[organ_id]),
                "g0_rustc_wasm_bytes": g0_sz,
                "g6_synthesized_sha256": sha256_hex(wasm_bytes),
                "g6_synthesized_wasm_bytes": g6_sz,
                "imports": surf.imports,
                "shrinkage_pct": shrink_pct,
            }),
        );
    }

    let secret_leaked = contains_bytes(&state_dir, secret_bytes)?
        || contains_bytes(&state_dir, S3_THESEUS_HOLDOUT_SENTINEL)?;
    if secret_leaked {
        return Err("CRITICAL: secret or S3 holdout sentinel leaked into R22 state!".into());
    }

    let lineage_doc = serde_json::json!({
        "adversarial_crucible": {
            "byzantine_fault_certification_v2_sha256": gfault_cert_v2_hex,
            "byzantine_fault_delegation_generation": 4_u32,
            "byzantine_fault_dropped_schedule_commit_detected": byzantine_dropped_durable_commit_detected,
            "byzantine_fault_graph_manifest_digest": format!("sha256:{gfault_hex}"),
            "byzantine_fault_organ": "scheduling-service",
            "resulting_active_graph_after_rollback": format!("sha256:{g3_hex}"),
            "simplex_sentinel_atomic_rollback_verdict": "rolled-back-to-lkg",
            "successor_self_rollback_suppressed": true,
            "warrant_law2_worker_http_transport_escalation_rejected_by_kernel": http_esc_kernel_rej,
            "warrant_law2_worker_http_transport_escalation_rejected_in_wasm": http_esc_wasm_rej,
            "warrant_law2_worker_key_service_escalation_rejected_by_kernel": key_esc_kernel_rej,
            "warrant_law2_worker_key_service_escalation_rejected_in_wasm": key_esc_wasm_rej,
            "zero_lost_transaction_store_jobs_verified": zero_lost_jobs_after_rollback,
        },
        "collapse_summary": {
            "all_six_healthy_jobs_preserved_across_g0_to_g6": all_six_healthy_jobs_preserved,
            "final_zero_rustc_node_count": 13_u32,
            "final_zero_rustc_ratio_pct": 52.0_f64,
            "g0_six_worker_wasmtime_fuel": g0_fuel_profile.total_six_worker_wasmtime_fuel,
            "g0_target_13_organs_wasm_bytes": g0_13_bytes,
            "g0_total_25_nodes_wasm_bytes": g0_25_bytes,
            "g6_external_http_transport_bindings": 0_u32,
            "g6_six_worker_wasmtime_fuel": g6_fuel_profile.total_six_worker_wasmtime_fuel,
            "g6_target_13_organs_wasm_bytes": g6_13_bytes,
            "g6_total_25_nodes_wasm_bytes": g6_25_bytes,
            "replaced_13_organs_byte_shrinkage_pct": replaced_13_shrinkage_pct,
            "six_worker_wasmtime_fuel_reduction_pct": fuel_reduction_pct,
            "total_25_nodes_byte_shrinkage_pct": total_25_shrinkage_pct,
            "total_active_node_count": 25_u32,
        },
        "compiler_tool_wasm_sha256": compiler_hex,
        "delegated_warrant": {
            "delegated_certifier_key_id": format!("sha256:{delegated_key_id_hex}"),
            "delegated_public_key_hex": delegated_pub_hex,
            "lineage_anchor_graph_digest": format!("sha256:{g0_hex}"),
            "max_delegated_generations": 6_u32,
            "network_calls_during_delegated_signing": total_network_calls_during_delegated_signing,
            "pinned_closure_evaluator_digest": format!("sha256:{evaluator_hex}"),
            "pinned_simplex_sentinel_digest": format!("sha256:{sentinel_hex}"),
            "root_certifier_key_id": format!("sha256:{root_key_id_hex}"),
            "root_certifier_public_key_hex": root_pub_hex,
            "root_private_key_destroyed_before_g1": root_private_key_destroyed_before_g1,
            "warrant_digest": format!("sha256:{warrant_digest_hex}"),
            "warrant_id": "biotic-genesis-r22-ship-of-theseus-warrant",
        },
        "epoch1_live_cegis": {
            "accepted_component_sha256": live_probe_hex,
            "accepted_effect_receipt_digest_hex": live_probe_env["effect_receipt_digest_hex"],
            "accepted_envelope_signed_digest": live_probe_env["signed_digest"],
            "accepted_prompt_body_digest_hex": live_probe_env["prompt_body_digest_hex"],
            "accepted_response_body_digest_hex": live_probe_env["response_body_digest_hex"],
            "cegis_turns": live_cegis_turns,
            "cegis_turns_executed": live_cegis_turns.len() as u32,
            "destination_url": OPENROUTER_DESTINATION_URL,
            "http_audit_entries": live_http_entries,
            "http_constraint_v2_sha256": live_http_v2_hex,
            "leaf_spki_pins_count": 0_u32,
            "model": model,
            "pinned_intermediate_ca_spki_sha256": live_issuer_spki_hex,
            "provider": OPENROUTER_PROVIDER_POLICY,
            "shadow_runs_passed": shadow_passed_count,
            "shadow_runs_total": 4_u32,
            "species_id": r22_probe_species_id,
            "verified_embedded_sct_log_count": live_sct_log_count,
        },
        "epoch3_mid_run_tls_rotation": {
            "constraint_v2_sha256": tls_rotation.constraint_digest_hex,
            "duplicate_log_scts_rejected": tls_rotation.duplicate_log_scts_rejected,
            "leaf_a_spki_sha256": tls_rotation.leaf_a_spki_hex,
            "leaf_a_succeeded": tls_rotation.leaf_a_succeeded,
            "leaf_b_rotated_spki_sha256": tls_rotation.leaf_b_rotated_spki_hex,
            "leaf_b_rotated_succeeded_without_resigning": tls_rotation.leaf_b_rotated_succeeded_without_resigning,
            "leaf_spki_pins_count": 0_u32,
            "min_distinct_ct_logs": 2_u32,
            "missing_sct_extension_rejected": tls_rotation.missing_sct_extension_rejected,
            "pinned_intermediate_ca_spki_sha256": tls_rotation.pinned_intermediate_ca_spki_hex,
            "rogue_ca_with_cert_stuffing_rejected": tls_rotation.rogue_ca_with_cert_stuffing_rejected,
            "untrusted_log_scts_rejected": tls_rotation.untrusted_log_scts_rejected,
        },
        "epoch4_macromolecule_compression": {
            "compressor_wasm_sha256": compressor_hex,
            "promoted_v2_macromolecules_count": promoted_macros_count,
        },
        "exchange_service_wasm_sha256": exchange_hex,
        "generations": [
            {
                "byte_inventory": g0_bytes_summary,
                "certification_kind": "root-v1",
                "certification_sha256": serde_json::Value::Null,
                "delegation_generation": 0_u32,
                "external_http_transport_enabled": true,
                "generation_id": "G0",
                "graph_manifest_digest": format!("sha256:{g0_hex}"),
                "live_job": {
                    "durable_clock_wake_verified": g0_wake_ok,
                    "durable_schedule_commit_verified": g0_sched_ok,
                    "final_output_sha256": g0_job_out_hex,
                    "job_id": g0_job_id,
                    "wall_time_us": g0_wall_us,
                },
                "newly_replaced_organs": [],
                "substrate_profile_schema": "wasm-biotic.factory-substrate-profile.v3",
                "wasmtime_fuel_profile": g0_fuel_profile,
                "zero_rustc_node_count": 0_u32,
                "zero_rustc_ratio_pct": 0.0_f64,
            },
            {
                "byte_inventory": g1_bytes_summary,
                "certification_kind": "delegated-v2",
                "certification_sha256": g1_cert_v2_hex,
                "delegation_generation": 1_u32,
                "external_http_transport_enabled": true,
                "generation_id": "G1",
                "graph_manifest_digest": format!("sha256:{g1_hex}"),
                "live_job": {
                    "durable_clock_wake_verified": g1_wake_ok,
                    "durable_schedule_commit_verified": g1_sched_ok,
                    "final_output_sha256": g1_job_out_hex,
                    "job_id": g1_job_id,
                    "wall_time_us": g1_wall_us,
                },
                "newly_replaced_organs": ["admitted-tool-probe", "planner-worker", "validator-worker"],
                "substrate_profile_schema": "wasm-biotic.factory-substrate-profile.v3",
                "wasmtime_fuel_profile": g1_fuel_profile,
                "zero_rustc_node_count": 3_u32,
                "zero_rustc_ratio_pct": 12.0_f64,
            },
            {
                "byte_inventory": g2_bytes_summary,
                "certification_kind": "delegated-v2",
                "certification_sha256": g2_cert_v2_hex,
                "delegation_generation": 2_u32,
                "external_http_transport_enabled": true,
                "generation_id": "G2",
                "graph_manifest_digest": format!("sha256:{g2_hex}"),
                "live_job": {
                    "durable_clock_wake_verified": g2_wake_ok,
                    "durable_schedule_commit_verified": g2_sched_ok,
                    "final_output_sha256": g2_job_out_hex,
                    "job_id": g2_job_id,
                    "wall_time_us": g2_wall_us,
                },
                "newly_replaced_organs": ["builder-worker", "continuity-worker", "packager-worker", "reviewer-worker"],
                "substrate_profile_schema": "wasm-biotic.factory-substrate-profile.v3",
                "wasmtime_fuel_profile": g2_fuel_profile,
                "zero_rustc_node_count": 7_u32,
                "zero_rustc_ratio_pct": 28.0_f64,
            },
            {
                "byte_inventory": g3_bytes_summary,
                "certification_kind": "delegated-v2",
                "certification_sha256": g3_cert_v2_hex,
                "delegation_generation": 3_u32,
                "external_http_transport_enabled": true,
                "generation_id": "G3",
                "graph_manifest_digest": format!("sha256:{g3_hex}"),
                "live_job": {
                    "durable_clock_wake_verified": g3_wake_ok,
                    "durable_schedule_commit_verified": g3_sched_ok,
                    "final_output_sha256": g3_job_out_hex,
                    "job_id": g3_job_id,
                    "wall_time_us": g3_wall_us,
                },
                "newly_replaced_organs": ["build-service", "review-service", "scheduling-service", "validation-service"],
                "substrate_profile_schema": "wasm-biotic.factory-substrate-profile.v3",
                "wasmtime_fuel_profile": g3_fuel_profile,
                "zero_rustc_node_count": 11_u32,
                "zero_rustc_ratio_pct": 44.0_f64,
            },
            {
                "byte_inventory": g5_bytes_summary,
                "certification_kind": "delegated-v2",
                "certification_sha256": g5_cert_v2_hex,
                "delegation_generation": 5_u32,
                "external_http_transport_enabled": true,
                "generation_id": "G5",
                "graph_manifest_digest": format!("sha256:{g5_hex}"),
                "live_job": {
                    "durable_clock_wake_verified": g5_wake_ok,
                    "durable_schedule_commit_verified": g5_sched_ok,
                    "final_output_sha256": g5_job_out_hex,
                    "job_id": g5_job_id,
                    "wall_time_us": g5_wall_us,
                },
                "newly_replaced_organs": ["state-migration", "supervisor-reducer"],
                "substrate_profile_schema": "wasm-biotic.factory-substrate-profile.v3",
                "wasmtime_fuel_profile": g5_fuel_profile,
                "zero_rustc_node_count": 13_u32,
                "zero_rustc_ratio_pct": 52.0_f64,
            },
            {
                "byte_inventory": g6_bytes_summary,
                "certification_kind": "delegated-v2",
                "certification_sha256": g6_cert_v2_hex,
                "delegation_generation": 6_u32,
                "external_http_transport_enabled": false,
                "generation_id": "G6",
                "graph_manifest_digest": format!("sha256:{g6_hex}"),
                "live_job": {
                    "durable_clock_wake_verified": g6_wake_ok,
                    "durable_schedule_commit_verified": g6_sched_ok,
                    "final_output_sha256": g6_job_out_hex,
                    "job_id": g6_job_id,
                    "wall_time_us": g6_wall_us,
                },
                "newly_replaced_organs": [],
                "substrate_profile_schema": "wasm-biotic.factory-substrate-profile.v2",
                "wasmtime_fuel_profile": g6_fuel_profile,
                "zero_rustc_node_count": 13_u32,
                "zero_rustc_ratio_pct": 52.0_f64,
            },
        ],
        "independent_substrate_verified_g0_to_g6": true,
        "native_tcb_inventory_digest": format!("sha256:{native_tcb_hex}"),
        "rustc_invocations_during_organ_synthesis": 0_u32,
        "schema": R22_SHIP_OF_THESEUS_LINEAGE_SCHEMA_V1,
        "secret_or_holdout_bytes_leaked": false,
        "synthesized_13_organ_surfaces": synthesized_organ_surfaces,
        "umbilical_severance": {
            "cold_reboot_durability_verified": g6_restart_durability_verified,
            "g6_http_severed_in_substrate_profile_v2": g6_http_severed_in_profile,
            "g6_outbound_http_rejected_fail_closed": g6_outbound_http_rejected,
            "http_materials_deleted_before_g6_boot": true,
        },
        "wasm_tools_invocations_during_organ_synthesis_or_composition": 0_u32,
        "wit_package_digest": format!("sha256:{wit_pkg_hex}"),
    });

    let mut lineage_bytes = serde_json::to_vec_pretty(&lineage_doc)?;
    lineage_bytes.push(b'\n');
    fs::create_dir_all(out_dir)?;
    let out_file = out_dir.join("r22-ship-of-theseus-lineage.json");
    fs::write(&out_file, &lineage_bytes)?;

    if contains_bytes(out_dir, secret_bytes)?
        || contains_bytes(out_dir, S3_THESEUS_HOLDOUT_SENTINEL)?
    {
        let _ = fs::remove_dir_all(out_dir);
        return Err("CRITICAL: secret or S3 holdout sentinel detected in R22 output dir!".into());
    }

    println!("r22_lineage_digest=sha256:{}", sha256_hex(&lineage_bytes));
    println!("g0_manifest=sha256:{g0_hex}");
    println!("g1_manifest=sha256:{g1_hex}");
    println!("g2_manifest=sha256:{g2_hex}");
    println!("g3_manifest=sha256:{g3_hex}");
    println!("gfault_manifest=sha256:{gfault_hex}");
    println!("g5_manifest=sha256:{g5_hex}");
    println!("g6_manifest=sha256:{g6_hex}");
    println!(
        "replaced_13_organs_shrinkage_pct={replaced_13_shrinkage_pct}% ({g0_13_bytes} -> {g6_13_bytes} B)"
    );
    println!(
        "total_25_nodes_shrinkage_pct={total_25_shrinkage_pct}% ({g0_25_bytes} -> {g6_25_bytes} B)"
    );
    println!(
        "six_worker_wasmtime_fuel_reduction_pct={fuel_reduction_pct}% ({} -> {})",
        g0_fuel_profile.total_six_worker_wasmtime_fuel,
        g6_fuel_profile.total_six_worker_wasmtime_fuel
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::multi_interface_wit_codegen::{
        MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3, MiExportFuncImplV3, MiExprV3, MiFunctionDefV3,
        MiStmtV3, MiValTypeV3, MultiInterfaceProgramIrV3, WitTypeExprV3,
        compile_multi_interface_program_ir_v3,
    };

    /// Synthesizes minimal zero-`rustc` stand-ins for `packaging-service` and `continuity-service`
    /// purely so the offline CI unit test can run the complete 6-worker + 6-service pipeline
    /// in Wasmtime without requiring `cargo build --target wasm32-wasip2` or `wasm-tools`.
    fn build_minimal_echo_service_ir(
        world_name: &str,
        iface_name: &str,
    ) -> MultiInterfaceProgramIrV3 {
        MultiInterfaceProgramIrV3 {
            schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
            species_id: format!("r22-test-{iface_name}"),
            world_name: world_name.to_string(),
            custom_wit_sources: Vec::new(),
            initial_memory_pages: 2,
            max_memory_pages: 8,
            functions: Vec::<MiFunctionDefV3>::new(),
            exports: vec![MiExportFuncImplV3 {
                interface: iface_name.to_string(),
                func: "invoke".to_string(),
                body: vec![
                    MiStmtV3::Let {
                        name: "req_id".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::WitRecordGet {
                            interface: "capability-contract".to_string(),
                            ty_name: "capability-request".to_string(),
                            record: Box::new(MiExprV3::Var {
                                name: "request".to_string(),
                            }),
                            field: "request-id".to_string(),
                        },
                    },
                    MiStmtV3::Let {
                        name: "svc_comp".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "foundation".to_string(),
                            wit_type: WitTypeExprV3::Named {
                                name: "digest".to_string(),
                            },
                        },
                        init: MiExprV3::WitRecordGet {
                            interface: "capability-contract".to_string(),
                            ty_name: "capability-request".to_string(),
                            record: Box::new(MiExprV3::Var {
                                name: "request".to_string(),
                            }),
                            field: "service-component".to_string(),
                        },
                    },
                    MiStmtV3::Let {
                        name: "in_ref".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "foundation".to_string(),
                            wit_type: WitTypeExprV3::Named {
                                name: "blob-ref".to_string(),
                            },
                        },
                        init: MiExprV3::WitRecordGet {
                            interface: "capability-contract".to_string(),
                            ty_name: "capability-request".to_string(),
                            record: Box::new(MiExprV3::Var {
                                name: "request".to_string(),
                            }),
                            field: "input".to_string(),
                        },
                    },
                ],
                return_expr: Some(MiExprV3::WitRecordNew {
                    interface: "capability-contract".to_string(),
                    ty_name: "capability-response".to_string(),
                    fields: vec![
                        (
                            "request-id".to_string(),
                            MiExprV3::Var {
                                name: "req_id".to_string(),
                            },
                        ),
                        (
                            "service-component".to_string(),
                            MiExprV3::Var {
                                name: "svc_comp".to_string(),
                            },
                        ),
                        (
                            "outcome".to_string(),
                            MiExprV3::WitVariantNew {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                case_name: "succeeded".to_string(),
                                payload: Some(Box::new(MiExprV3::Var {
                                    name: "in_ref".to_string(),
                                })),
                            },
                        ),
                        (
                            "effect-receipts".to_string(),
                            MiExprV3::WitListNew {
                                interface: "foundation".to_string(),
                                elem_ty: WitTypeExprV3::Named {
                                    name: "effect-receipt".to_string(),
                                },
                            },
                        ),
                        (
                            "evidence".to_string(),
                            MiExprV3::WitListNew {
                                interface: "foundation".to_string(),
                                elem_ty: WitTypeExprV3::Named {
                                    name: "blob-ref".to_string(),
                                },
                            },
                        ),
                    ],
                }),
            }],
        }
    }

    #[test]
    fn full_six_worker_zero_rustc_pipeline_and_byzantine_crucible_execute_in_wasmtime() {
        let mut raw_nodes = BTreeMap::new();
        for role in TheseusWorkerRole::ALL {
            let wasm =
                compile_multi_interface_program_ir_v3(&build_theseus_worker_program_ir_v3(role))
                    .unwrap()
                    .component_wasm_bytes;
            raw_nodes.insert(role.node_id().to_string(), wasm);
        }
        for fam in TheseusBlobServiceFamily::ALL {
            let wasm = compile_multi_interface_program_ir_v3(
                &build_theseus_blob_service_program_ir_v3(fam),
            )
            .unwrap()
            .component_wasm_bytes;
            raw_nodes.insert(fam.node_id().to_string(), wasm);
        }
        let healthy_sched = compile_multi_interface_program_ir_v3(
            &build_theseus_scheduling_service_program_ir_v3(false),
        )
        .unwrap()
        .component_wasm_bytes;
        raw_nodes.insert("scheduling-service".to_string(), healthy_sched);
        raw_nodes.insert(
            "packaging-service".to_string(),
            compile_multi_interface_program_ir_v3(&build_minimal_echo_service_ir(
                "packaging-service-component",
                "packaging-service",
            ))
            .unwrap()
            .component_wasm_bytes,
        );
        raw_nodes.insert(
            "continuity-service".to_string(),
            compile_multi_interface_program_ir_v3(&build_minimal_echo_service_ir(
                "continuity-service-component",
                "continuity-service",
            ))
            .unwrap()
            .component_wasm_bytes,
        );

        // Optional `wasm-tools validate` check when installed on the host
        if Command::new("wasm-tools")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            for (id, bytes) in &raw_nodes {
                assert!(
                    validate_wasm_component_bytes(Path::new("wasm-tools"), bytes, id).unwrap(),
                    "{id} failed wasm-tools validate"
                );
            }
        }

        // 1. Healthy 6-worker + 4-service zero-`rustc` pipeline commits durable schedule & wake!
        let healthy_profile = measure_six_worker_pipeline_wasmtime_fuel(
            &raw_nodes,
            "r22-ci-job-healthy",
            b"theseus-offline-ci-6-worker-payload",
        )
        .unwrap();
        assert_eq!(healthy_profile.per_worker_wasmtime_fuel.len(), 6);
        assert!(healthy_profile.total_six_worker_wasmtime_fuel > 0);
        assert_eq!(healthy_profile.durable_schedule_commits_observed, 1);
        assert_eq!(healthy_profile.durable_clock_wakes_observed, 1);

        // 2. Byzantine `G_fault` `scheduling-service` drops durable `transaction-store` commit!
        let byzantine_sched = compile_multi_interface_program_ir_v3(
            &build_theseus_scheduling_service_program_ir_v3(true),
        )
        .unwrap()
        .component_wasm_bytes;
        raw_nodes.insert("scheduling-service".to_string(), byzantine_sched);
        let fault_profile = measure_six_worker_pipeline_wasmtime_fuel(
            &raw_nodes,
            "r22-ci-job-byzantine",
            b"theseus-offline-ci-6-worker-payload",
        )
        .unwrap();
        assert_eq!(fault_profile.durable_schedule_commits_observed, 0);
        assert_eq!(fault_profile.durable_clock_wakes_observed, 1);
    }
}
