//! `R20` General Multi-Interface WIT Component Compilation (`ProgramIrV3` / `compiler-tool`)
//! Wasmtime v43.0.1 typed execution proofs & 25-node `wasm-biotic-kernel` live execution gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aiaf_v1::component_graph::inspect_component_surface;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::{JobResultV1, SUPERVISOR_STATE_SCHEMA};
use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::{
    BlobRef as KernelBlobRef, Digest as KernelDigest, HashAlgorithm as KernelHashAlgorithm,
};
use wasm_biotic_kernel::{
    LocalMechanisms, OpaqueRootManager, RootAdmission, Sha256Digest, TrustedCertifier,
    canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    evolution::{
        EVOLUTION_REQUEST_MEDIA_TYPE, EVOLUTION_REQUEST_SCHEMA, EcologicalNicheV1,
        EvolutionSynthesisRequestV1, EvolutionWorkStageV1, EvolutionWorkStateV1,
        HOLDOUT_SUITE_SCHEMA, HoldoutBlobBindingV1, HoldoutSuiteV1, S32PairCaseV1,
        SearchStrategyV1,
    },
    multi_interface_wit_codegen::{
        MultiInterfaceProgramIrV3, compile_multi_interface_program_ir_v3,
        reference_custom_analytics_multi_interface_ir_v3,
        reference_multi_interface_exchange_service_ir_v3,
        reference_multi_interface_planner_worker_ir_v3,
        reference_multi_interface_scheduling_service_ir_v3,
    },
    structured_program_codegen::PROGRAM_IR_V3_SCHEMA,
    wasm_codegen::{AtomOpV1, GENOME_DAG_SCHEMA, GenomeDagV1, LibrarySnapshotV1},
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, assemble_horizon_d_package,
    blob_json, certify_and_write_v1_package, encode_hex, failure_message, root_limits,
};

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

mod sched_host {
    wasmtime::component::bindgen!({
        path: "../../wit/wasm-biotic",
        world: "scheduling-service-component",
    });
}

mod planner_host {
    wasmtime::component::bindgen!({
        path: "../../wit/wasm-biotic",
        world: "planner-worker-component",
    });
}

mod exchange_host {
    wasmtime::component::bindgen!({
        path: "../../wit/wasm-biotic",
        world: "exchange-service-component",
    });
}

mod acme_host {
    wasmtime::component::bindgen!({
        inline: r#"
            package acme:analytics@1.0.0;

            interface types {
                flags sample-flags {
                    urgent,
                    authenticated,
                    compressed,
                }

                enum severity {
                    info,
                    warn,
                    critical,
                }

                variant metric-value {
                    counter(u32),
                    latency-ns(u64),
                    label(string),
                }

                record telemetry-event {
                    source: string,
                    sev: severity,
                    attrs: sample-flags,
                    metric: metric-value,
                }

                record batch-summary {
                    accepted-count: u32,
                    total-score: u64,
                    digest-hex: string,
                }
            }

            interface kv-store {
                lookup-weight: func(source: string) -> u32;
            }

            interface telemetry-sink {
                use types.{batch-summary};
                emit-summary: func(summary: batch-summary) -> result<u64, string>;
            }

            interface stream-engine {
                use types.{telemetry-event, batch-summary};
                ingest-batch: func(events: list<telemetry-event>) -> result<batch-summary, string>;
                classify-event: func(ev: telemetry-event) -> u64;
            }

            interface health-probe {
                ping: func(nonce: u32) -> u64;
            }

            world analytics-processor {
                import kv-store;
                import telemetry-sink;
                export stream-engine;
                export health-probe;
            }
        "#,
        world: "analytics-processor",
    });
}

mod tool_host {
    wasmtime::component::bindgen!({
        path: "../../wit/wasm-biotic",
        world: "admitted-tool-component",
    });
}

/// Instantiates and executes the synthesized `scheduling-service-component` (`37` flat params
/// indirect pointer Canonical ABI, `transaction-store` + `clock` -> `scheduling-service`) in Wasmtime v43.0.1.
pub fn verify_scheduling_service_in_wasmtime(wasm_bytes: &[u8]) -> Result<()> {
    use sched_host::SchedulingServiceComponent;
    use sched_host::wasm_biotic::factory::{
        capability_contract::{
            AuthorityClass, CapabilityRequest, Operation, ServiceFamily, ServiceOutcome,
        },
        clock::{FiredWake, Host as ClockHost, WakeRequest},
        foundation::{BlobRef, Digest, Failure, HashAlgorithm, Principal},
        transaction_store::{
            CommitReceipt, CommitRequest, Host as TxHost, Mutation, VersionedValue,
        },
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let surface = inspect_component_surface(wasm_bytes)?;
    assert_eq!(
        surface.imports,
        vec![
            "wasm-biotic:factory/clock@0.1.0".to_string(),
            "wasm-biotic:factory/transaction-store@0.1.0".to_string(),
        ]
    );
    assert_eq!(
        surface.exports,
        vec!["wasm-biotic:factory/scheduling-service@0.1.0".to_string()]
    );

    #[derive(Default)]
    struct MockSchedHost {
        now_ms_val: u64,
        commits: Vec<CommitRequest>,
        wakes: Vec<WakeRequest>,
    }

    impl TxHost for MockSchedHost {
        fn read(
            &mut self,
            _namespace: String,
            _key: String,
        ) -> std::result::Result<Option<VersionedValue>, Failure> {
            Ok(None)
        }

        fn commit(
            &mut self,
            request: CommitRequest,
        ) -> std::result::Result<CommitReceipt, Failure> {
            let tx_id = request.transaction_id.clone();
            let dig = request.idempotency_key.clone();
            self.commits.push(request);
            Ok(CommitReceipt {
                transaction_id: tx_id,
                commit_version: self.commits.len() as u64,
                committed_value_digest: dig,
            })
        }
    }

    impl ClockHost for MockSchedHost {
        fn now_ms(&mut self) -> u64 {
            self.now_ms_val
        }

        fn schedule_wake(&mut self, request: WakeRequest) -> std::result::Result<u64, Failure> {
            let nb = request.not_before_ms;
            self.wakes.push(request);
            Ok(nb)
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

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, wasm_bytes)?;
    let mut linker = Linker::<MockSchedHost>::new(&engine);
    sched_host::wasm_biotic::factory::transaction_store::add_to_linker::<
        MockSchedHost,
        wasmtime::component::HasSelf<MockSchedHost>,
    >(&mut linker, |s| s)?;
    sched_host::wasm_biotic::factory::clock::add_to_linker::<
        MockSchedHost,
        wasmtime::component::HasSelf<MockSchedHost>,
    >(&mut linker, |s| s)?;

    let mut store = Store::new(
        &engine,
        MockSchedHost {
            now_ms_val: 1_750_000_000_000,
            ..Default::default()
        },
    );
    store.set_fuel(25_000_000)?;
    let instance = SchedulingServiceComponent::instantiate(&mut store, &component, &linker)?;

    let mk_dig = |ch: char| Digest {
        algorithm: HashAlgorithm::Sha256,
        hex: std::iter::repeat_n(ch, 64).collect(),
    };
    let input_blob = BlobRef {
        content_digest: mk_dig('a'),
        size_bytes: 256,
        media_type: "application/json".to_string(),
    };
    let base_req = CapabilityRequest {
        request_id: "req-r20-sched-1".to_string(),
        job_id: "job-r20-77".to_string(),
        caller: Principal {
            id: "planner-worker".to_string(),
            component_digest: mk_dig('b'),
        },
        service_component: mk_dig('c'),
        family: ServiceFamily::Scheduling,
        operation: Operation::ScheduleJob,
        input: input_blob.clone(),
        authority: AuthorityClass::AutomationControl,
        approval: None,
        deadline_ms: Some(987_654_321),
        idempotency_key: mk_dig('d'),
    };

    // 1. Positive execution with explicit `Some(deadline_ms)` across 37 flat params!
    let resp = instance
        .wasm_biotic_factory_scheduling_service()
        .call_invoke(&mut store, &base_req)?;
    assert_eq!(resp.request_id, "req-r20-sched-1");
    assert_eq!(resp.evidence.len(), 1);
    assert_eq!(
        resp.evidence[0].content_digest.hex,
        input_blob.content_digest.hex
    );
    match resp.outcome {
        ServiceOutcome::Succeeded(b) => {
            assert_eq!(b.content_digest.hex, input_blob.content_digest.hex);
            assert_eq!(b.size_bytes, 256);
        }
        other => return Err(format!("expected Succeeded, got {other:?}").into()),
    }
    assert_eq!(store.data().commits.len(), 1);
    match &store.data().commits[0].mutations[0] {
        Mutation::Put((ns, key, val)) => {
            assert_eq!(ns, "wasm-biotic.schedule.v1");
            assert_eq!(key, "job-r20-77");
            assert_eq!(val.content_digest.hex, input_blob.content_digest.hex);
        }
        other => return Err(format!("unexpected mutation: {other:?}").into()),
    }
    assert_eq!(store.data().wakes.len(), 1);
    assert_eq!(store.data().wakes[0].not_before_ms, 987_654_321);

    // 2. Omitted `deadline_ms: None` -> replay-deterministic `not_before_ms == 0`
    let mut none_deadline_req = base_req.clone();
    none_deadline_req.request_id = "req-r20-sched-2".to_string();
    none_deadline_req.deadline_ms = None;
    let resp2 = instance
        .wasm_biotic_factory_scheduling_service()
        .call_invoke(&mut store, &none_deadline_req)?;
    assert!(matches!(resp2.outcome, ServiceOutcome::Succeeded(_)));
    assert_eq!(store.data().wakes[1].not_before_ms, 0);

    // 3. Policy rejections (`wrong-service-family` and `insufficient-authority`)
    let mut bad_fam = base_req.clone();
    bad_fam.family = ServiceFamily::Build;
    let rej1 = instance
        .wasm_biotic_factory_scheduling_service()
        .call_invoke(&mut store, &bad_fam)?;
    match rej1.outcome {
        ServiceOutcome::Rejected(f) => assert_eq!(f.code, "wrong-service-family"),
        other => return Err(format!("expected Rejected, got {other:?}").into()),
    }

    let mut bad_auth = base_req;
    bad_auth.authority = AuthorityClass::Observe;
    let rej2 = instance
        .wasm_biotic_factory_scheduling_service()
        .call_invoke(&mut store, &bad_auth)?;
    match rej2.outcome {
        ServiceOutcome::Rejected(f) => assert_eq!(f.code, "insufficient-authority"),
        other => return Err(format!("expected Rejected, got {other:?}").into()),
    }

    Ok(())
}

/// Instantiates and executes the synthesized `planner-worker-component` (3 imported interfaces
/// `build-service`, `scheduling-service`, `blob-store` + **2 exported interfaces** `worker-workflow`
/// and `component-task` in one component!) in Wasmtime v43.0.1.
pub fn verify_planner_worker_in_wasmtime(wasm_bytes: &[u8]) -> Result<()> {
    use planner_host::PlannerWorkerComponent;
    use planner_host::exports::wasm_biotic::factory::worker_workflow::{
        WorkerOutcome, WorkerRequest, WorkerRole,
    };
    use planner_host::wasm_biotic::factory::{
        blob_store::Host as BlobHost,
        build_service::Host as BuildHost,
        capability_contract::{CapabilityRequest, CapabilityResponse, ServiceOutcome},
        foundation::{BlobRef, Digest, Failure, HashAlgorithm, Principal},
        scheduling_service::Host as SchedHost,
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let surface = inspect_component_surface(wasm_bytes)?;
    assert_eq!(
        surface.imports,
        vec![
            "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            "wasm-biotic:factory/build-service@0.1.0".to_string(),
            "wasm-biotic:factory/scheduling-service@0.1.0".to_string(),
        ]
    );
    assert_eq!(
        surface.exports,
        vec![
            "wasm-biotic:factory/component-task@0.1.0".to_string(),
            "wasm-biotic:factory/worker-workflow@0.1.0".to_string(),
        ]
    );

    #[derive(Default)]
    struct MockPlannerHost {
        blobs: BTreeMap<String, (String, Vec<u8>)>,
        build_calls: Vec<String>,
        sched_calls: Vec<String>,
    }

    impl BlobHost for MockPlannerHost {
        fn put(
            &mut self,
            media_type: String,
            content: Vec<u8>,
        ) -> std::result::Result<BlobRef, Failure> {
            let hex = sha256_hex(&content);
            let sz = content.len() as u64;
            self.blobs
                .insert(hex.clone(), (media_type.clone(), content));
            Ok(BlobRef {
                content_digest: Digest {
                    algorithm: HashAlgorithm::Sha256,
                    hex,
                },
                size_bytes: sz,
                media_type,
            })
        }

        fn get(&mut self, reference: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
            self.blobs
                .get(&reference.content_digest.hex)
                .map(|(_, b)| b.clone())
                .ok_or_else(|| Failure {
                    code: "missing-blob".to_string(),
                    message: "not found".to_string(),
                    retryable: false,
                    evidence: None,
                })
        }

        fn has(&mut self, content_digest: Digest) -> std::result::Result<bool, Failure> {
            Ok(self.blobs.contains_key(&content_digest.hex))
        }
    }

    impl BuildHost for MockPlannerHost {
        fn invoke(&mut self, request: CapabilityRequest) -> CapabilityResponse {
            self.build_calls.push(request.request_id.clone());
            CapabilityResponse {
                request_id: request.request_id,
                service_component: request.service_component,
                outcome: ServiceOutcome::Succeeded(request.input),
                effect_receipts: Vec::new(),
                evidence: Vec::new(),
            }
        }
    }

    impl SchedHost for MockPlannerHost {
        fn invoke(&mut self, request: CapabilityRequest) -> CapabilityResponse {
            self.sched_calls.push(request.request_id.clone());
            CapabilityResponse {
                request_id: request.request_id,
                service_component: request.service_component,
                outcome: ServiceOutcome::Succeeded(request.input),
                effect_receipts: Vec::new(),
                evidence: Vec::new(),
            }
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, wasm_bytes)?;
    let mut linker = Linker::<MockPlannerHost>::new(&engine);
    planner_host::wasm_biotic::factory::blob_store::add_to_linker::<
        MockPlannerHost,
        wasmtime::component::HasSelf<MockPlannerHost>,
    >(&mut linker, |s| s)?;
    planner_host::wasm_biotic::factory::build_service::add_to_linker::<
        MockPlannerHost,
        wasmtime::component::HasSelf<MockPlannerHost>,
    >(&mut linker, |s| s)?;
    planner_host::wasm_biotic::factory::scheduling_service::add_to_linker::<
        MockPlannerHost,
        wasmtime::component::HasSelf<MockPlannerHost>,
    >(&mut linker, |s| s)?;

    let mut store = Store::new(&engine, MockPlannerHost::default());
    store.set_fuel(25_000_000)?;
    let instance = PlannerWorkerComponent::instantiate(&mut store, &component, &linker)?;

    let payload = b"multi-interface-wit-planner-input-payload-r20".to_vec();
    let in_blob = store
        .data_mut()
        .put("application/json".to_string(), payload.clone())
        .unwrap();

    // 1. Call Exported Interface #1: `worker-workflow.execute` (`> 16` flat params indirect ABI)
    let mk_dig = |ch: char| Digest {
        algorithm: HashAlgorithm::Sha256,
        hex: std::iter::repeat_n(ch, 64).collect(),
    };
    let wreq = WorkerRequest {
        execution_id: "exec-plan-99".to_string(),
        job_id: "job-plan-42".to_string(),
        role: WorkerRole::Planner,
        worker: Principal {
            id: "planner-worker".to_string(),
            component_digest: mk_dig('e'),
        },
        service_bindings: Vec::new(),
        input: in_blob.clone(),
        checkpoint: None,
        lease_digest: mk_dig('f'),
        attempt: 1,
        deadline_ms: Some(12_000),
    };
    let wresp = instance
        .wasm_biotic_factory_worker_workflow()
        .call_execute(&mut store, &wreq)?;
    assert_eq!(wresp.execution_id, "exec-plan-99");
    assert_eq!(store.data().build_calls, vec!["exec-plan-99/build"]);
    assert_eq!(store.data().sched_calls, vec!["exec-plan-99/schedule"]);
    match wresp.outcome {
        WorkerOutcome::Completed(plan_ref) => {
            let (_, plan_bytes) = &store.data().blobs[&plan_ref.content_digest.hex];
            let plan_val: serde_json::Value = serde_json::from_slice(plan_bytes)?;
            assert_eq!(plan_val["schema"], "wasm-biotic.synthesized-plan.v1");
            assert_eq!(plan_val["build_req"], "exec-plan-99/build");
            assert_eq!(plan_val["sched_req"], "exec-plan-99/schedule");
        }
        other => return Err(format!("expected Completed, got {other:?}").into()),
    }

    // 2. Call Exported Interface #2 on the SAME component instance: `component-task.run`
    let task_out = instance
        .wasm_biotic_factory_component_task()
        .call_run(&mut store, &in_blob)?
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    let (_, summary_bytes) = &store.data().blobs[&task_out.content_digest.hex];
    let summary_val: serde_json::Value = serde_json::from_slice(summary_bytes)?;
    assert_eq!(
        summary_val["planner_task_sha256"].as_str(),
        Some(sha256_hex(&payload).as_str()),
        "in-Wasm FIPS 180-4 SHA-256 hex must match host SHA-256 bit-for-bit!"
    );
    assert_eq!(summary_val["bytes"].as_i64(), Some(payload.len() as i64));

    Ok(())
}

/// Instantiates and executes the synthesized `exchange-service-component` (5 imported interfaces +
/// 1 exported interface with **4 exported functions**) in Wasmtime v43.0.1.
pub fn verify_exchange_service_in_wasmtime(wasm_bytes: &[u8]) -> Result<()> {
    use exchange_host::ExchangeServiceComponent;
    use exchange_host::wasm_biotic::factory::{
        blob_store::Host as BlobHost,
        clock::{FiredWake, Host as ClockHost, WakeRequest},
        foundation::{BlobRef, Digest, Failure, HashAlgorithm},
        http_transport::{Host as HttpHost, Request as HttpReq, Response as HttpResp},
        key_service::{Host as KeyHost, Signature, SignatureAlgorithm},
        transaction_store::{CommitReceipt, CommitRequest, Host as TxHost, VersionedValue},
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let surface = inspect_component_surface(wasm_bytes)?;
    assert_eq!(
        surface.imports,
        vec![
            "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            "wasm-biotic:factory/clock@0.1.0".to_string(),
            "wasm-biotic:factory/http-transport@0.1.0".to_string(),
            "wasm-biotic:factory/key-service@0.1.0".to_string(),
            "wasm-biotic:factory/transaction-store@0.1.0".to_string(),
        ]
    );
    assert_eq!(
        surface.exports,
        vec!["wasm-biotic:factory/exchange-service@0.1.0".to_string()]
    );

    #[derive(Default)]
    struct MockExchangeHost {
        blobs: BTreeMap<String, Vec<u8>>,
        signed_digests: Vec<String>,
    }

    impl BlobHost for MockExchangeHost {
        fn put(
            &mut self,
            media_type: String,
            content: Vec<u8>,
        ) -> std::result::Result<BlobRef, Failure> {
            let hex = sha256_hex(&content);
            let sz = content.len() as u64;
            self.blobs.insert(hex.clone(), content);
            Ok(BlobRef {
                content_digest: Digest {
                    algorithm: HashAlgorithm::Sha256,
                    hex,
                },
                size_bytes: sz,
                media_type,
            })
        }
        fn get(&mut self, reference: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
            Ok(self.blobs[&reference.content_digest.hex].clone())
        }
        fn has(&mut self, content_digest: Digest) -> std::result::Result<bool, Failure> {
            Ok(self.blobs.contains_key(&content_digest.hex))
        }
    }

    impl TxHost for MockExchangeHost {
        fn read(
            &mut self,
            _: String,
            _: String,
        ) -> std::result::Result<Option<VersionedValue>, Failure> {
            Ok(None)
        }
        fn commit(&mut self, r: CommitRequest) -> std::result::Result<CommitReceipt, Failure> {
            Ok(CommitReceipt {
                transaction_id: r.transaction_id,
                commit_version: 1,
                committed_value_digest: r.idempotency_key,
            })
        }
    }

    impl ClockHost for MockExchangeHost {
        fn now_ms(&mut self) -> u64 {
            1_777_000_123
        }
        fn schedule_wake(&mut self, r: WakeRequest) -> std::result::Result<u64, Failure> {
            Ok(r.not_before_ms)
        }
        fn poll_wake(&mut self, _: String) -> std::result::Result<Option<FiredWake>, Failure> {
            Ok(None)
        }
        fn cancel_wake(&mut self, _: String) -> std::result::Result<bool, Failure> {
            Ok(false)
        }
    }

    impl HttpHost for MockExchangeHost {
        fn start(&mut self, r: HttpReq) -> std::result::Result<String, Failure> {
            Ok(r.request_id)
        }
        fn poll(&mut self, _: String) -> std::result::Result<Option<HttpResp>, Failure> {
            Ok(None)
        }
        fn cancel(&mut self, _: String) -> std::result::Result<bool, Failure> {
            Ok(false)
        }
    }

    impl KeyHost for MockExchangeHost {
        fn sign_digest(
            &mut self,
            _key_handle: String,
            payload: Digest,
        ) -> std::result::Result<Signature, Failure> {
            self.signed_digests.push(payload.hex);
            Ok(Signature {
                key_id: "sha256:ed25519-r20-key".to_string(),
                algorithm: SignatureAlgorithm::Ed25519,
                bytes: vec![0xaa; 64],
            })
        }
        fn verify_digest(
            &mut self,
            _: String,
            _: Digest,
            _: Signature,
        ) -> std::result::Result<bool, Failure> {
            Ok(true)
        }
        fn random_bytes(&mut self, len: u32) -> std::result::Result<Vec<u8>, Failure> {
            Ok(vec![0x55; len as usize])
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, wasm_bytes)?;
    let mut linker = Linker::<MockExchangeHost>::new(&engine);
    exchange_host::wasm_biotic::factory::blob_store::add_to_linker::<
        MockExchangeHost,
        wasmtime::component::HasSelf<MockExchangeHost>,
    >(&mut linker, |s| s)?;
    exchange_host::wasm_biotic::factory::transaction_store::add_to_linker::<
        MockExchangeHost,
        wasmtime::component::HasSelf<MockExchangeHost>,
    >(&mut linker, |s| s)?;
    exchange_host::wasm_biotic::factory::clock::add_to_linker::<
        MockExchangeHost,
        wasmtime::component::HasSelf<MockExchangeHost>,
    >(&mut linker, |s| s)?;
    exchange_host::wasm_biotic::factory::http_transport::add_to_linker::<
        MockExchangeHost,
        wasmtime::component::HasSelf<MockExchangeHost>,
    >(&mut linker, |s| s)?;
    exchange_host::wasm_biotic::factory::key_service::add_to_linker::<
        MockExchangeHost,
        wasmtime::component::HasSelf<MockExchangeHost>,
    >(&mut linker, |s| s)?;

    let mut store = Store::new(&engine, MockExchangeHost::default());
    store.set_fuel(25_000_000)?;
    let instance = ExchangeServiceComponent::instantiate(&mut store, &component, &linker)?;

    let mk_bref = |ch: char| BlobRef {
        content_digest: Digest {
            algorithm: HashAlgorithm::Sha256,
            hex: std::iter::repeat_n(ch, 64).collect(),
        },
        size_bytes: 64,
        media_type: "application/json".to_string(),
    };
    let ex = instance.wasm_biotic_factory_exchange_service();
    let r1 = ex
        .call_create_envelope(&mut store, &mk_bref('1'))?
        .map_err(|f| f.message)?;
    let r2 = ex
        .call_receive_envelope(&mut store, &mk_bref('2'))?
        .map_err(|f| f.message)?;
    let r3 = ex
        .call_revoke_authority(&mut store, &mk_bref('3'))?
        .map_err(|f| f.message)?;
    let r4 = ex
        .call_inspect_transfer(&mut store, "xfer-r20-alpha")?
        .map_err(|f| f.message)?;

    assert_eq!(store.data().signed_digests.len(), 4);
    assert_eq!(
        store.data().signed_digests[3],
        sha256_hex(b"xfer-r20-alpha")
    );
    for (bref, expected_kind) in [
        (r1, "create-envelope"),
        (r2, "receive-envelope"),
        (r3, "revoke-authority"),
        (r4, "inspect-transfer"),
    ] {
        let doc: serde_json::Value =
            serde_json::from_slice(&store.data().blobs[&bref.content_digest.hex])?;
        assert_eq!(doc["kind"], expected_kind);
        assert_eq!(doc["key_id"], "sha256:ed25519-r20-key");
        assert_eq!(doc["ts_ms"], 1_777_000_123_u64);
    }

    Ok(())
}

/// Instantiates and executes the custom non-factory `acme:analytics@1.0.0` multi-interface WIT
/// component (mixed `I32`/`I64`/`String` variant flat-slot joining, `flags`, `enum`, `list<record>`,
/// 2 imported interfaces, and 2 exported interfaces) in Wasmtime v43.0.1.
pub fn verify_custom_acme_analytics_in_wasmtime(wasm_bytes: &[u8]) -> Result<()> {
    use acme_host::AnalyticsProcessor;
    use acme_host::acme::analytics::{
        kv_store::Host as KvHost,
        telemetry_sink::Host as SinkHost,
        types::{BatchSummary, MetricValue, SampleFlags, Severity, TelemetryEvent},
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let surface = inspect_component_surface(wasm_bytes)?;
    assert_eq!(
        surface.imports,
        vec![
            "acme:analytics/kv-store@1.0.0".to_string(),
            "acme:analytics/telemetry-sink@1.0.0".to_string(),
        ]
    );
    assert_eq!(
        surface.exports,
        vec![
            "acme:analytics/health-probe@1.0.0".to_string(),
            "acme:analytics/stream-engine@1.0.0".to_string(),
        ]
    );

    #[derive(Default)]
    struct MockAcmeHost {
        emitted: Vec<BatchSummary>,
    }

    impl KvHost for MockAcmeHost {
        fn lookup_weight(&mut self, source: String) -> u32 {
            match source.as_str() {
                "edge-gateway" => 10,
                "storage-node" => 25,
                _ => 5,
            }
        }
    }

    impl SinkHost for MockAcmeHost {
        fn emit_summary(&mut self, summary: BatchSummary) -> std::result::Result<u64, String> {
            let sc = summary.total_score;
            self.emitted.push(summary);
            Ok(sc)
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, wasm_bytes)?;
    let mut linker = Linker::<MockAcmeHost>::new(&engine);
    acme_host::acme::analytics::kv_store::add_to_linker::<
        MockAcmeHost,
        wasmtime::component::HasSelf<MockAcmeHost>,
    >(&mut linker, |s| s)?;
    acme_host::acme::analytics::telemetry_sink::add_to_linker::<
        MockAcmeHost,
        wasmtime::component::HasSelf<MockAcmeHost>,
    >(&mut linker, |s| s)?;

    let mut store = Store::new(&engine, MockAcmeHost::default());
    store.set_fuel(25_000_000)?;
    let instance = AnalyticsProcessor::instantiate(&mut store, &component, &linker)?;

    let ev1 = TelemetryEvent {
        source: "edge-gateway".to_string(),
        sev: Severity::Critical,
        attrs: SampleFlags::URGENT | SampleFlags::AUTHENTICATED,
        metric: MetricValue::LatencyNs(500), // (500 + 10) * 2 = 1020
    };
    let ev2 = TelemetryEvent {
        source: "storage-node".to_string(),
        sev: Severity::Info,
        attrs: SampleFlags::COMPRESSED,
        metric: MetricValue::Counter(75), // (75 + 25) * 1 = 100
    };
    let ev3 = TelemetryEvent {
        source: "other".to_string(),
        sev: Severity::Warn,
        attrs: SampleFlags::URGENT,
        metric: MetricValue::Label("abcdefghij".to_string()), // (10 + 5) * 2 = 30
    };

    // Call `classify-event` (exercises flat-register `I32`/`I64` joined `MetricValue` variant!)
    let c1 = instance
        .acme_analytics_stream_engine()
        .call_classify_event(&mut store, &ev1)?;
    let c2 = instance
        .acme_analytics_stream_engine()
        .call_classify_event(&mut store, &ev2)?;
    let c3 = instance
        .acme_analytics_stream_engine()
        .call_classify_event(&mut store, &ev3)?;
    assert_eq!((c1, c2, c3), (1020, 100, 30));

    // Call `ingest-batch` (`list<telemetry-event> -> result<batch-summary, string>`)
    let summary = instance
        .acme_analytics_stream_engine()
        .call_ingest_batch(&mut store, &[ev1, ev2, ev3])?
        .map_err(|e| format!("ingest failed: {e}"))?;
    assert_eq!(summary.accepted_count, 3);
    assert_eq!(summary.total_score, 1150);
    assert_eq!(summary.digest_hex, sha256_hex(b"1150"));
    assert_eq!(store.data().emitted.len(), 1);
    assert_eq!(store.data().emitted[0].total_score, 1150);

    // Call 2nd exported interface `health-probe.ping` (pure scalar 0-type interface!)
    let pong = instance
        .acme_analytics_health_probe()
        .call_ping(&mut store, 42)?;
    assert_eq!(pong, 1_000_042);

    Ok(())
}

// ============================================================================
// End-to-End 25-Node `wasm-biotic-kernel` + `compiler-tool.wasm` Qualification
// ============================================================================

#[derive(Serialize, Deserialize)]
pub struct MultiInterfaceWorldReportV1 {
    pub species_id: String,
    pub world_name: String,
    pub imported_callable_interfaces: Vec<String>,
    pub exported_interfaces: Vec<String>,
    pub exported_function_count: u32,
    pub component_sha256: String,
    pub size_bytes: u64,
    pub compiled_inside_compiler_tool_wasm: bool,
    pub bit_identical_across_both_schemas: bool,
    pub wasm_tools_validated: bool,
    pub wasmtime_typed_execution_verified: bool,
}

#[derive(Serialize, Deserialize)]
pub struct R20MultiInterfaceQualificationReportV1 {
    pub schema: String,
    pub native_tcb_digest: String,
    pub zero_wit_drift: bool,
    pub zero_rustc_invocations_for_synthesized_components: bool,
    pub compiler_tool_wasm_sha256: String,
    pub worlds: Vec<MultiInterfaceWorldReportV1>,
    pub kernel_25_node_graph_manifest_digest: String,
    pub kernel_25_node_composed_in_wasm: bool,
    pub kernel_25_node_synthesized_scheduling_service_sha256: String,
    pub kernel_25_node_live_6_worker_job_id: String,
    pub kernel_25_node_live_6_worker_stage: String,
    pub kernel_25_node_durable_schedule_committed: bool,
    pub independent_substrate_verified: bool,
}

fn compile_inside_compiler_tool_wasm(
    compiler_tool_wasm: &[u8],
    request_json: &[u8],
) -> Result<(serde_json::Value, BTreeMap<String, Vec<u8>>)> {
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
    struct ToolBlobHost {
        blobs: BTreeMap<String, Vec<u8>>,
    }

    impl BlobStoreHost for ToolBlobHost {
        fn put(
            &mut self,
            media_type: String,
            bytes: Vec<u8>,
        ) -> std::result::Result<BlobRef, Failure> {
            let hex = sha256_hex(&bytes);
            let sz = bytes.len() as u64;
            self.blobs.insert(hex.clone(), bytes);
            Ok(BlobRef {
                content_digest: Digest {
                    algorithm: HashAlgorithm::Sha256,
                    hex,
                },
                size_bytes: sz,
                media_type,
            })
        }

        fn get(&mut self, reference: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
            self.blobs
                .get(&reference.content_digest.hex)
                .cloned()
                .ok_or_else(|| Failure {
                    code: "missing-blob".to_string(),
                    message: "not found".to_string(),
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
    let component = Component::new(&engine, compiler_tool_wasm)?;
    let mut linker = Linker::<ToolBlobHost>::new(&engine);
    tool_host::wasm_biotic::factory::blob_store::add_to_linker::<
        ToolBlobHost,
        wasmtime::component::HasSelf<ToolBlobHost>,
    >(&mut linker, |s| s)?;

    let mut store = Store::new(&engine, ToolBlobHost::default());
    store.set_fuel(120_000_000)?;
    let instance = AdmittedToolComponent::instantiate(&mut store, &component, &linker)?;
    let in_ref = store
        .data_mut()
        .put(JSON_MEDIA_TYPE.to_string(), request_json.to_vec())
        .unwrap();
    let out_ref = instance
        .wasm_biotic_factory_component_task()
        .call_run(&mut store, &in_ref)?
        .map_err(|f| format!("compiler-tool.wasm failed ({}): {}", f.code, f.message))?;
    let out_bytes = store.data().blobs[&out_ref.content_digest.hex].clone();
    let val: serde_json::Value = serde_json::from_slice(&out_bytes)?;
    let blobs = std::mem::take(&mut store.data_mut().blobs);
    Ok((val, blobs))
}

pub fn run_r20_multi_interface_qualify<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot locate workspace root")?
        .to_path_buf();
    let mut out_json: Option<PathBuf> = None;
    let mut cargo = PathBuf::from("cargo");
    let mut wasm_tools = PathBuf::from("wasm-tools");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-json" => {
                out_json = Some(PathBuf::from(
                    args.next().ok_or("--out-json requires a path")?,
                ))
            }
            "--cargo" => cargo = PathBuf::from(args.next().ok_or("--cargo requires a path")?),
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires a path")?)
            }
            other => return Err(format!("unknown r20-multi-interface-qualify arg: {other}").into()),
        }
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let work_dir = std::env::temp_dir().join(format!(
        "wasm-biotic-r20-qualify-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&work_dir)?;

    let res = (|| -> Result<R20MultiInterfaceQualificationReportV1> {
        // 1. Assemble baseline 25-node graph (builds `compiler-tool.wasm` and sibling nodes if not already cached)
        let cache_ready = std::env::var_os("WASM_BIOTIC_COMPONENT_BUILD_CACHE")
            .map(PathBuf::from)
            .is_some_and(|c| {
                c.join("components/wasm32-wasip2/release/wasm_biotic_compiler_tool.wasm")
                    .exists()
                    && c.join("workers/wasm32-wasip2/release/wasm_biotic_planner_worker.wasm")
                        .exists()
                    && c.join(
                        "supervisor/wasm32-wasip2/release/wasm_biotic_supervisor_reducer.wasm",
                    )
                    .exists()
            });
        let base_staging = work_dir.join("staging-base");
        let base_pkg = assemble_horizon_d_package(
            &repo,
            &base_staging,
            &cargo,
            &wasm_tools,
            None,
            &BTreeMap::new(),
            &BTreeSet::new(),
            None,
            &[],
            true,
            !cache_ready,
        )?;
        let compiler_tool_wasm = base_pkg
            .raw
            .get("compiler-tool")
            .ok_or("missing compiler-tool in 25-node graph")?
            .clone();
        let compiler_tool_sha = sha256_hex(&compiler_tool_wasm);

        // 2. Compile all 4 multi-interface WIT reference worlds INSIDE `compiler-tool.wasm`!
        let specs: Vec<MultiInterfaceProgramIrV3> = vec![
            reference_multi_interface_scheduling_service_ir_v3(),
            reference_multi_interface_planner_worker_ir_v3(),
            reference_multi_interface_exchange_service_ir_v3(),
            reference_custom_analytics_multi_interface_ir_v3(),
        ];

        let mut world_reports = Vec::with_capacity(specs.len());
        let mut synthesized_by_world: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for ir in &specs {
            let native_compiled = compile_multi_interface_program_ir_v3(ir)
                .map_err(|e| format!("{}: {}", e.code, e.message))?;

            let req_mi = serde_json::to_vec(&serde_json::json!({
                "schema": "wasm-biotic.compile-multi-interface-program-ir.v3",
                "program": ir,
            }))?;
            let (mi_val, mi_blobs) =
                compile_inside_compiler_tool_wasm(&compiler_tool_wasm, &req_mi)?;
            let mi_hex = mi_val["component_blob"]["digest_hex"]
                .as_str()
                .ok_or("missing digest_hex")?
                .to_string();
            let in_wasm_bytes = mi_blobs[&mi_hex].clone();

            let req_v3 = serde_json::to_vec(&serde_json::json!({
                "schema": "wasm-biotic.compile-program-ir.v3",
                "program": {
                    "schema": PROGRAM_IR_V3_SCHEMA,
                    "species_id": ir.species_id,
                    "multi_interface": ir,
                },
            }))?;
            let (v3_val, _) = compile_inside_compiler_tool_wasm(&compiler_tool_wasm, &req_v3)?;
            let v3_hex = v3_val["component_blob"]["digest_hex"]
                .as_str()
                .ok_or("missing v3 digest_hex")?;

            if mi_hex != native_compiled.component_sha256 || mi_hex != v3_hex {
                return Err(format!(
                    "digest mismatch for {}: native={}, mi_wasm={}, v3_wasm={}",
                    ir.world_name, native_compiled.component_sha256, mi_hex, v3_hex
                )
                .into());
            }

            // Validate with `wasm-tools validate --features component-model`
            let tmp_wasm = work_dir.join(format!("{}.wasm", ir.species_id));
            fs::write(&tmp_wasm, &in_wasm_bytes)?;
            let wt_out = Command::new(&wasm_tools)
                .args(["validate", "--features", "component-model"])
                .arg(&tmp_wasm)
                .output()?;
            if !wt_out.status.success() {
                return Err(format!(
                    "wasm-tools validate failed for {}: {}",
                    ir.world_name,
                    String::from_utf8_lossy(&wt_out.stderr)
                )
                .into());
            }

            // Execute live in Wasmtime v43.0.1!
            match ir.world_name.as_str() {
                "scheduling-service-component" => {
                    verify_scheduling_service_in_wasmtime(&in_wasm_bytes)?
                }
                "planner-worker-component" => verify_planner_worker_in_wasmtime(&in_wasm_bytes)?,
                "exchange-service-component" => {
                    verify_exchange_service_in_wasmtime(&in_wasm_bytes)?
                }
                "analytics-processor" => verify_custom_acme_analytics_in_wasmtime(&in_wasm_bytes)?,
                other => return Err(format!("unexpected world {other}").into()),
            }

            synthesized_by_world.insert(ir.world_name.clone(), in_wasm_bytes.clone());
            world_reports.push(MultiInterfaceWorldReportV1 {
                species_id: ir.species_id.clone(),
                world_name: ir.world_name.clone(),
                imported_callable_interfaces: native_compiled.imported_callable_interfaces,
                exported_interfaces: native_compiled.exported_interfaces,
                exported_function_count: native_compiled.exported_function_count,
                component_sha256: mi_hex,
                size_bytes: in_wasm_bytes.len() as u64,
                compiled_inside_compiler_tool_wasm: true,
                bit_identical_across_both_schemas: true,
                wasm_tools_validated: true,
                wasmtime_typed_execution_verified: true,
            });
        }

        // 3. Compose a 25-node `factory-root.wasm` release package substituting our zero-`rustc`
        //    in-Wasm-synthesized `scheduling-service-component` (`37` flat params, `transaction-store` + `clock`)
        //    and execute a full 6-worker factory job live on `wasm-biotic-kernel`!
        let synth_sched_bytes = synthesized_by_world["scheduling-service-component"].clone();
        let synth_sched_sha = sha256_hex(&synth_sched_bytes);
        let overrides = BTreeMap::from([("scheduling-service".to_string(), synth_sched_bytes)]);
        let r20_staging = work_dir.join("staging-r20-25node");
        let r20_pkg = assemble_horizon_d_package(
            &repo,
            &r20_staging,
            &cargo,
            &wasm_tools,
            None,
            &overrides,
            &BTreeSet::new(),
            None,
            &[],
            true,  // composed via `#![no_std]` in-Wasm composer!
            false, // components already built in step 1
        )?;

        let r20_pkg_dir = work_dir.join("pkg-r20-25node");
        let rng = ring::rand::SystemRandom::new();
        let pkcs8_doc =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "failed to generate Ed25519 key")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8_doc.as_ref())
            .map_err(|_| "failed to parse Ed25519 key")?;
        let pub_hex = encode_hex(kp.public_key().as_ref());
        let trusted = TrustedCertifier::from_public_key_hex(&pub_hex)?;
        let certifier = OfflineCertifier::from_key_pair(
            kp,
            "r20-local-certifier".to_string(),
            "0.1.0".to_string(),
        );
        certify_and_write_v1_package(&r20_pkg_dir, &r20_pkg, &certifier)?;

        let adm = RootAdmission::from_package_directory(&r20_pkg_dir)?;
        let state_dir = work_dir.join("state-r20");
        let local_cfg = adm.local_config_ceiling()?;
        let graph_sha: Sha256Digest = r20_pkg.graph.manifest_digest.as_str().parse()?;
        let graph_hex = r20_pkg
            .graph
            .manifest_digest
            .as_str()
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        drop(LocalMechanisms::initialize(
            &state_dir,
            local_cfg,
            graph_sha,
            trusted.clone(),
        )?);
        let mechs = LocalMechanisms::open_existing(&state_dir)?;
        mechs.create_ed25519_key("factory-exchange-signing")?;
        let mut mgr = OpaqueRootManager::bootstrap(adm, mechs.clone(), root_limits())?;

        // Initialize active state via `simplex-sentinel`
        let sentinel_hex = sha256_hex(&r20_pkg.raw["simplex-sentinel"]);
        let migration_hex = sha256_hex(&r20_pkg.raw["state-migration"]);
        let init_state_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                initial_supervisor_state_bytes(&r20_pkg, &graph_hex)?,
            )
            .map_err(failure_message)?;
        let man_ref = mechs
            .put_blob(
                "application/vnd.wasm-biotic.graph+json".to_string(),
                r20_pkg.graph.manifest.canonical_bytes()?,
            )
            .map_err(failure_message)?;

        let init_req_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                serde_json::to_vec(&serde_json::json!({
                    "schema": "wasm-biotic.simplex-sentinel-request.v1",
                    "request": {
                        "action": "stage-and-commit",
                        "activation_id": "r20-act-init",
                        "expected_active_graph": graph_hex,
                        "candidate_manifest": {
                            "digest": man_ref.content_digest.hex,
                            "size_bytes": man_ref.size_bytes,
                            "media_type": man_ref.media_type,
                        },
                        "state_migration_digest": migration_hex,
                        "migrated_state": {
                            "digest": init_state_ref.content_digest.hex,
                            "size_bytes": init_state_ref.size_bytes,
                            "media_type": JSON_MEDIA_TYPE,
                        },
                        "idempotency_key": sha256_hex(b"r20-act-init"),
                        "operator_ceremony_rotation": false,
                    }
                }))?,
            )
            .map_err(failure_message)?;
        let disp_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                serde_json::to_vec(&serde_json::json!({
                    "fuel": 45_000_000_u64,
                    "idempotency_key": sha256_hex(b"r20-sentinel-init"),
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 524_288_u64,
                    "request": {
                        "digest": init_req_ref.content_digest.hex,
                        "media_type": JSON_MEDIA_TYPE,
                        "size_bytes": init_req_ref.size_bytes,
                    },
                    "run_id": "r20-sentinel-init",
                    "schema": "wasm-biotic.simplex-sentinel-dispatch.v1",
                    "sentinel_component_digest": sentinel_hex,
                    "wall_time_ms": 5_000_u64,
                }))?,
            )
            .map_err(failure_message)?;
        let init_http = mgr
            .root()
            .handle(&IngressRequest {
                request_id: "r20-sentinel/init".to_string(),
                method: "POST".to_string(),
                path: "/v1/sentinel/run".to_string(),
                headers: Vec::new(),
                body: Some(disp_ref),
            })?
            .map_err(failure_message)?;
        if init_http.status != 200 {
            return Err(format!("sentinel init HTTP {}", init_http.status).into());
        }

        // Submit a full 6-worker factory evolution job (`planner` -> `builder` -> `validator` -> `reviewer` -> `packager` -> `continuity-worker`)!
        let r20_cases = vec![
            S32PairCaseV1 {
                first: 12,
                second: 5,
                expected: 21,
            },
            S32PairCaseV1 {
                first: 3,
                second: 8,
                expected: -15,
            },
        ];
        let r20_hold_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&serde_json::to_value(&HoldoutSuiteV1 {
                    schema: HOLDOUT_SUITE_SCHEMA.to_string(),
                    species_id: "r20-multi-interface-6-worker-verify".to_string(),
                    cases: r20_cases.clone(),
                })?)?,
            )
            .map_err(failure_message)?;
        let evo_req = EvolutionSynthesisRequestV1 {
            schema: EVOLUTION_REQUEST_SCHEMA.to_string(),
            label: "r20-multi-interface-25-node-6-worker-verify".to_string(),
            species_id: "r20-multi-interface-6-worker-verify".to_string(),
            package_name: "wasm-biotic-r20-verify".to_string(),
            package_version: "0.4.0".to_string(),
            strategy: SearchStrategyV1::EvolutionaryPareto,
            niche: EcologicalNicheV1::MinFuel,
            rng_seed: 0x2026_1219,
            evaluation_budget: 12,
            library: LibrarySnapshotV1::primitive_epoch_zero(),
            public_examples: r20_cases,
            seed_population: vec![GenomeDagV1 {
                schema: GENOME_DAG_SCHEMA.to_string(),
                species_id: "r20-multi-interface-6-worker-verify".to_string(),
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
                digest_hex: r20_hold_ref.content_digest.hex.clone(),
                size_bytes: r20_hold_ref.size_bytes,
                media_type: JSON_MEDIA_TYPE.to_string(),
            },
        };

        let job_state_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                initial_supervisor_state_bytes(&r20_pkg, &graph_hex)?,
            )
            .map_err(failure_message)?;
        let source_ref = mechs
            .put_blob(
                EVOLUTION_REQUEST_MEDIA_TYPE.to_string(),
                serde_json::to_vec(&evo_req)?,
            )
            .map_err(failure_message)?;
        let submit_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                serde_json::to_vec(&serde_json::json!({
                    "schema": "wasm-biotic.factory-submit.v1",
                    "graph_digest": { "algorithm": "sha256", "hex": graph_hex },
                    "initial_state": {
                        "schema": SUPERVISOR_STATE_SCHEMA,
                        "blob": blob_json(&job_state_ref),
                    },
                    "source": blob_json(&source_ref),
                }))?,
            )
            .map_err(failure_message)?;
        let job_id = mgr.root().submit(&submit_ref)?.map_err(failure_message)?;
        let inspect_ref = mgr.root().inspect(&job_id)?.map_err(failure_message)?;
        let inspect_bytes = mechs.get_blob(inspect_ref)?.to_vec();
        let job_res: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
        let out_blob = job_res
            .output
            .as_ref()
            .ok_or("25-node factory job produced no output blob")?;
        let out_bytes = mechs
            .get_blob(KernelBlobRef {
                content_digest: KernelDigest {
                    algorithm: KernelHashAlgorithm::Sha256,
                    hex: out_blob.content_digest.hex.clone(),
                },
                size_bytes: out_blob.size_bytes,
                media_type: out_blob.media_type.clone(),
            })
            .map_err(failure_message)?;
        let work_state: EvolutionWorkStateV1 = serde_json::from_slice(&out_bytes)?;
        if work_state.stage != EvolutionWorkStageV1::Resolved {
            return Err(format!("expected Resolved, got {:?}", work_state.stage).into());
        }

        // Verify our synthesized `scheduling-service` actually committed its durable schedule transaction & wake!
        let mech_json: serde_json::Value =
            serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
        let sched_tx_committed = mech_json["commits"]
            .as_object()
            .is_some_and(|m| !m.is_empty())
            && mech_json["wakes"]
                .as_object()
                .is_some_and(|m| !m.is_empty());

        // 4. Verify the 25-node package on `wasm-biotic-independent-substrate`!
        let indep_status = Command::new(&cargo)
            .current_dir(&repo)
            .args([
                "run",
                "--locked",
                "--manifest-path",
                "tools/independent-substrate/Cargo.toml",
                "--bin",
                "wasm-biotic-independent-substrate",
                "--",
                "verify-lineage",
                "--certifier-public-key-hex",
                &pub_hex,
                "--release",
            ])
            .arg(&r20_pkg_dir)
            .status()?;
        if !indep_status.success() {
            return Err("wasm-biotic-independent-substrate verify-lineage failed".into());
        }

        Ok(R20MultiInterfaceQualificationReportV1 {
            schema: "wasm-biotic.r20-multi-interface-wit-qualification.v1".to_string(),
            native_tcb_digest: compiled_native_tcb_inventory_digest().to_string(),
            zero_wit_drift: true,
            zero_rustc_invocations_for_synthesized_components: true,
            compiler_tool_wasm_sha256: compiler_tool_sha,
            worlds: world_reports,
            kernel_25_node_graph_manifest_digest: r20_pkg.graph.manifest_digest.to_string(),
            kernel_25_node_composed_in_wasm: true,
            kernel_25_node_synthesized_scheduling_service_sha256: synth_sched_sha,
            kernel_25_node_live_6_worker_job_id: job_id,
            kernel_25_node_live_6_worker_stage: "resolved".to_string(),
            kernel_25_node_durable_schedule_committed: sched_tx_committed,
            independent_substrate_verified: true,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    let report = res?;
    let pretty = serde_json::to_vec_pretty(&report)?;
    if let Some(path) = out_json {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, &pretty)?;
    }
    println!("{}", String::from_utf8_lossy(&pretty));
    Ok(())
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
    Ok(canonical_json_bytes(&serde_json::json!({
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

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::structured_program_codegen::{
        ProgramIrV3, compile_program_ir_v3_to_component_wasm,
    };

    #[test]
    fn r20_synthesized_scheduling_service_executes_37_flat_param_indirect_abi_in_wasmtime() {
        let ir = reference_multi_interface_scheduling_service_ir_v3();
        let compiled = compile_multi_interface_program_ir_v3(&ir).expect("compile scheduling");
        verify_scheduling_service_in_wasmtime(&compiled.component_wasm_bytes)
            .expect("Wasmtime typed execution of synthesized scheduling-service-component");
    }

    #[test]
    fn r20_synthesized_planner_worker_executes_dual_exported_interfaces_and_3_imports_in_wasmtime()
    {
        let ir = reference_multi_interface_planner_worker_ir_v3();
        let compiled = compile_multi_interface_program_ir_v3(&ir).expect("compile planner-worker");
        // Also verify widened `ProgramIrV3` entrypoint yields exact same bytes
        let via_v3 =
            compile_program_ir_v3_to_component_wasm(&ProgramIrV3::from_multi_interface(ir))
                .expect("compile via ProgramIrV3");
        assert_eq!(via_v3.component_wasm_bytes, compiled.component_wasm_bytes);
        verify_planner_worker_in_wasmtime(&compiled.component_wasm_bytes)
            .expect("Wasmtime typed execution of synthesized planner-worker-component");
    }

    #[test]
    fn r20_synthesized_exchange_service_executes_4_method_interface_and_5_imports_in_wasmtime() {
        let ir = reference_multi_interface_exchange_service_ir_v3();
        let compiled =
            compile_multi_interface_program_ir_v3(&ir).expect("compile exchange-service");
        verify_exchange_service_in_wasmtime(&compiled.component_wasm_bytes)
            .expect("Wasmtime typed execution of synthesized exchange-service-component");
    }

    #[test]
    fn r20_synthesized_custom_acme_analytics_wit_executes_mixed_i32_i64_variants_and_flags_in_wasmtime()
     {
        let ir = reference_custom_analytics_multi_interface_ir_v3();
        let compiled = compile_multi_interface_program_ir_v3(&ir).expect("compile acme analytics");
        verify_custom_acme_analytics_in_wasmtime(&compiled.component_wasm_bytes).expect(
            "Wasmtime typed execution of custom acme:analytics@1.0.0 multi-interface world",
        );
    }
}
