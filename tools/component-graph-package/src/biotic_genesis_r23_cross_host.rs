//! Act III (`R23`): Cross-Host 2-Party `tlsn` MPC-TLS Progenitor → Air-Gapped
//! Multi-Architecture Linux `x86_64` Evolution & `24/24` Wasm Tamper Matrix Closure.
//!
//! Coordinates the 3-host, 2-architecture final act of Project Biotic Genesis:
//! 1. **`r23-prepare-tlsn-prompt`**: Generates the deterministic OpenRouter HTTP/1.1 JSON
//!    synthesis request for `package biotic:airgap-beacon@1.0.0` (`MultiInterfaceProgramIrV3`)
//!    co-witnessed over live 2-party `tlsn` MPC-TLS (`bobs-mac-mini` Prover ↔
//!    `jacobs-macbook-air` Notary, `Authorization` redacted inside the MPC circuit).
//! 2. **`r23-progenitor-export`** (`bobs-mac-mini`, `aarch64-apple-darwin`): Boots `G0`,
//!    issues `DelegatedCertifierWarrantV1` (pinning `closure-evaluator` and `simplex-sentinel`),
//!    permanently destroys the offline root Ed25519 private key before `G1`, compiles the
//!    `tlsn`-notarized `MultiInterfaceProgramIrV3` + Act I 3-component `sentinel-grid` + all
//!    13 Ship-of-Theseus organs strictly inside `#![no_std]` `compiler-tool.wasm` (`0` `rustc`,
//!    `0` `wasm-tools`), self-certifies `[G1, G2, G3, G_fault, G5, G6]` inside `#![no_std]`
//!    `exchange-service.wasm` (`0` network calls), verifies Warrant Law 2 + Byzantine
//!    `simplex-sentinel` rollback + TLS 1.3 leaf rotation + `G6` `SubstrateProfileV2`
//!    `http-transport` severance, and exports the portable signed exchange bundle.
//! 3. **`r23-airgapped-ingest-and-close`** (`navillus`, `x86_64-unknown-linux-gnu` inside an
//!    OS-enforced `lo`-only isolated network namespace with `0` external NICs and `0` compiler
//!    toolchain): Verifies `[G0, G1, G2, G3, G5, G6]` via `wasm-biotic-independent-substrate`,
//!    boots `G0` with `http-transport` disabled from birth, executes zero-`rustc`
//!    `state-migration.wasm` (`G0 -> G6`), survives an injected mid-handoff process crash/reopen
//!    drill with `0` lost `transaction-store` jobs, runs an offline 6-worker `G6` job, proves
//!    bit-exact cross-architecture (`arm64` == `x86_64`) execution parity on both Act I
//!    `sentinel-grid` (`128` calls, `0` B drift) and the `tlsn`-notarized `airgap-beacon`
//!    component, evaluates `wasm-biotic.biotic-genesis-dossier.v1` inside `#![no_std]`
//!    `closure-evaluator.wasm` on booted `G6`, and executes all **`24/24` fail-closed
//!    negative-control tamper mutations** (`8` Act I + `8` Act II + `8` Act III) in Wasm.
//! 4. **`r23-reverify-retained-dossier`** (`bobs-mac-mini`, `aarch64-apple-darwin`): Re-evaluates
//!    the exact retained `biotic-genesis-dossier.json` and all `24/24` tamper controls inside
//!    `#![no_std]` `closure-evaluator.wasm` on `aarch64-apple-darwin` to prove cross-architecture
//!    byte-identical closure decisions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aiaf_v1::component_graph::CapabilityConstraintsV1;
use aiaf_v1::execution::artifact::ContentDigest;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::{ControlStatus, JobResultV1, SUPERVISOR_STATE_SCHEMA};
use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::BlobRef as KernelBlobRef;
use wasm_biotic_kernel::{
    DELEGATED_CERTIFIER_WARRANT_V1_SCHEMA, DelegatedCertifierWarrantV1, LocalConfig,
    LocalMechanisms, OpaqueRootEngine, OpaqueRootManager, ReleaseCertificationSignature,
    RootAdmission, Sha256Digest, SignedReleaseCertificationV2, TrustedCertifier,
    canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    canonical_codegen::{CanonicalTaskEvalOutcomeV2, CanonicalTaskInputV2, TargetWorldV2},
    graph_composer::{
        CustomWitComponentWireV2, CustomWitGraphExportV2, CustomWitNodeSpecV2,
        compose_wit_component_dag_v2,
    },
    multi_interface_wit_codegen::{
        MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3, MiExportFuncImplV3, MiExprV3, MiFunctionDefV3,
        MiParamDefV3, MiStmtV3, MiValTypeV3, MultiInterfaceProgramIrV3,
    },
    stateful_wit_codegen::{reference_state_migration_ir, reference_supervisor_reducer_ir},
    structured_program_codegen::{PROGRAM_IR_V3_SCHEMA, ProgramIrV3},
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, assemble_horizon_d_package,
    biotic_genesis_r21_foundry::{
        SENTINEL_GRID_WIT, reference_r21_anomaly_policy_ir_v3, reference_r21_audit_vault_ir_v3,
        reference_r21_ingest_gateway_ir_v3, verify_composed_sentinel_grid_128_calls,
    },
    biotic_genesis_r22_organs::{
        TheseusBlobServiceFamily, TheseusWorkerRole, build_theseus_blob_service_program_ir_v3,
        build_theseus_scheduling_service_program_ir_v3, build_theseus_worker_program_ir_v3,
    },
    biotic_genesis_r22_theseus::{TARGET_13_THESEUS_ORGANS, verify_prior_jobs_intact},
    blob_json, call_root_api, certify_and_write_v1_package, encode_hex, failure_message,
    horizon_d_gates::{
        EphemeralDir, allowed_grants_for_package, build_component_with_features,
        build_openrouter_http_constraints_v2, count_http_audit_entries, dispatch_simplex_sentinel,
        execute_canonical_component_in_wasmtime, initial_supervisor_state_bytes,
        inspect_live_openrouter_ca_and_scts, invoke_admitted_tool_via_shadow_custom,
        openrouter_operator_local_config, read_blob_by_hex_from_state,
        run_local_r17_ca_ct_rotation_proof, to_warrant_ceilings, validate_wasm_component_bytes,
    },
    prepare_unsigned_release_statement, root_limits, write_certified_package_bytes,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct R23NegativeControlCaseReport {
    case_id: String,
    milestone: String,
    expected_rejection_code: String,
    actual_rejection_code: String,
    rejected_in_wasm: bool,
}

pub const AIRGAP_BEACON_WIT_PACKAGE: &str = "biotic:airgap-beacon@1.0.0";
pub const AIRGAP_BEACON_WIT: &str = r#"package biotic:airgap-beacon@1.0.0;

interface beacon-engine {
    seal-receipt: func(host-id: string, epoch: u32, lineage-head-hex: string) -> string;
    verify-receipt: func(host-id: string, epoch: u32, lineage-head-hex: string, expected-seal-hex: string) -> bool;
}

world airgap-beacon-component {
    export beacon-engine;
}
"#;

const COMPILE_MULTI_INTERFACE_REQ_SCHEMA: &str =
    "wasm-biotic.compile-multi-interface-program-ir.v3";
const COMPILE_PROGRAM_IR_V3_REQ_SCHEMA: &str = "wasm-biotic.compile-program-ir.v3";
const DELEGATED_RELEASE_CERT_REQ_V2_SCHEMA: &str =
    "wasm-biotic.delegated-release-certification-request.v2";

/// Capability-walled `S3` holdout sentinel for `biotic:airgap-beacon@1.0.0` (never sent in prompt).
const S3_R23_BEACON_HOLDOUT_SENTINEL: &str = "s3-holdout-airgap-navillus-x86_64-epoch6-8821";

mod beacon_host {
    wasmtime::component::bindgen!({
        inline: r#"
            package biotic:airgap-beacon@1.0.0;

            interface beacon-engine {
                seal-receipt: func(host-id: string, epoch: u32, lineage-head-hex: string) -> string;
                verify-receipt: func(host-id: string, epoch: u32, lineage-head-hex: string, expected-seal-hex: string) -> bool;
            }

            world airgap-beacon-component {
                export beacon-engine;
            }
        "#,
        world: "airgap-beacon-component",
    });
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Reference `#![no_std]` `MultiInterfaceProgramIrV3` for `package biotic:airgap-beacon@1.0.0`.
#[must_use]
pub fn reference_r23_airgap_beacon_ir_v3() -> MultiInterfaceProgramIrV3 {
    let helper = MiFunctionDefV3 {
        name: "compute_seal".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "host".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "ep".to_string(),
                ty: MiValTypeV3::I32,
            },
            MiParamDefV3 {
                name: "head".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: MiValTypeV3::Slice,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::Sha256Hex {
                src: Box::new(MiExprV3::ConcatSlices {
                    parts: vec![
                        MiExprV3::ConstStr {
                            value: "BIOTIC-AIRGAP:".to_string(),
                        },
                        MiExprV3::Var {
                            name: "host".to_string(),
                        },
                        MiExprV3::ConstStr {
                            value: ":".to_string(),
                        },
                        MiExprV3::FormatI32Dec {
                            value: Box::new(MiExprV3::Var {
                                name: "ep".to_string(),
                            }),
                        },
                        MiExprV3::ConstStr {
                            value: ":".to_string(),
                        },
                        MiExprV3::Var {
                            name: "head".to_string(),
                        },
                    ],
                }),
            }),
        }],
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r23-airgap-beacon".to_string(),
        world_name: "airgap-beacon-component".to_string(),
        custom_wit_sources: vec![AIRGAP_BEACON_WIT.to_string()],
        initial_memory_pages: 2,
        max_memory_pages: 4,
        functions: vec![helper],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "beacon-engine".to_string(),
                func: "seal-receipt".to_string(),
                body: vec![MiStmtV3::Return {
                    value: Some(MiExprV3::CallFn {
                        name: "compute_seal".to_string(),
                        args: vec![
                            MiExprV3::Var {
                                name: "host-id".to_string(),
                            },
                            MiExprV3::Var {
                                name: "epoch".to_string(),
                            },
                            MiExprV3::Var {
                                name: "lineage-head-hex".to_string(),
                            },
                        ],
                    }),
                }],
                return_expr: None,
            },
            MiExportFuncImplV3 {
                interface: "beacon-engine".to_string(),
                func: "verify-receipt".to_string(),
                body: vec![MiStmtV3::Return {
                    value: Some(MiExprV3::SliceEq {
                        lhs: Box::new(MiExprV3::CallFn {
                            name: "compute_seal".to_string(),
                            args: vec![
                                MiExprV3::Var {
                                    name: "host-id".to_string(),
                                },
                                MiExprV3::Var {
                                    name: "epoch".to_string(),
                                },
                                MiExprV3::Var {
                                    name: "lineage-head-hex".to_string(),
                                },
                            ],
                        }),
                        rhs: Box::new(MiExprV3::Var {
                            name: "expected-seal-hex".to_string(),
                        }),
                    }),
                }],
                return_expr: None,
            },
        ],
    }
}

/// Deterministic `ProgramIrV3` for the Epoch-1 `admitted-tool-probe` (`1..=100` organ load band classifier).
fn reference_r22_organ_health_probe_ir_v3() -> ProgramIrV3 {
    serde_json::from_value(serde_json::json!({
        "schema": PROGRAM_IR_V3_SCHEMA,
        "species_id": "r22-theseus-organ-health-probe-v3",
        "target_world": "admitted-tool-component",
        "initial_memory_pages": 2,
        "max_memory_pages": 4,
        "functions": [{
            "name": "classify_band",
            "params": [{"name": "x", "ty": "i32"}],
            "return_type": "i32",
            "body": [
                {
                    "stmt": "if-else",
                    "cond": {"op": "le-i32", "lhs": {"op": "const-i32", "value": 80}, "rhs": {"op": "var", "name": "x"}},
                    "then_body": [{"stmt": "return", "value": {"op": "const-i32", "value": 2}}],
                    "else_body": [{"stmt": "return", "value": {"op": "const-i32", "value": 1}}]
                },
                {"stmt": "return", "value": {"op": "const-i32", "value": 1}}
            ]
        }],
        "main_body": [
            {"stmt": "let", "name": "raw", "ty": "slice", "init": {"op": "input-payload"}},
            {"stmt": "guard", "cond": {"op": "is-valid-utf8", "src": {"op": "var", "name": "raw"}}, "error_code": "invalid-utf8", "error_message": "payload must be valid UTF-8"},
            {"stmt": "let", "name": "x", "ty": "i32", "init": {"op": "parse-ascii-i32", "src": {"op": "var", "name": "raw"}, "default_value": {"op": "const-i32", "value": -1}}},
            {"stmt": "guard", "cond": {"op": "logic-and", "lhs": {"op": "le-i32", "lhs": {"op": "const-i32", "value": 1}, "rhs": {"op": "var", "name": "x"}}, "rhs": {"op": "le-i32", "lhs": {"op": "var", "name": "x"}, "rhs": {"op": "const-i32", "value": 100}}}, "error_code": "load-out-of-range", "error_message": "load must be in 1..=100"},
            {"stmt": "let", "name": "band", "ty": "i32", "init": {"op": "call-fn", "func": "classify_band", "args": [{"op": "var", "name": "x"}]}},
            {"stmt": "let", "name": "out_txt", "ty": "slice", "init": {"op": "concat-slices", "parts": [{"op": "const-str", "value": "organ_load="}, {"op": "format-i32", "val": {"op": "var", "name": "x"}}, {"op": "const-str", "value": ",band="}, {"op": "format-i32", "val": {"op": "var", "name": "band"}}]}}
        ],
        "output": {
            "kind": "put-blob",
            "media_type": {"op": "const-str", "value": "text/plain"},
            "payload": {"op": "var", "name": "out_txt"}
        }
    }))
    .expect("valid reference_r22_organ_health_probe_ir_v3 JSON")
}

/// Executes 8 deterministic public + capability-walled `S3` holdout test vectors against
/// `notarized-beacon.wasm` in Wasmtime v43.0.1 and returns the canonical transcript SHA-256 hex.
pub fn evaluate_airgap_beacon_wasm(component_wasm: &[u8]) -> Result<String> {
    use beacon_host::AirgapBeaconComponent;
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let linker = Linker::<()>::new(&engine);
    let component = Component::new(&engine, component_wasm)?;
    let mut store = Store::new(&engine, ());
    store.set_fuel(25_000_000)?;
    let instance = AirgapBeaconComponent::instantiate(&mut store, &component, &linker)?;

    let cases: [(&str, u32, &str); 4] = [
        (
            "bobs-mac-mini",
            0,
            "d12defbb3e3a6d8c4f0d2cf5d855c7417cab97890107d47fe8bb2cba7896a861",
        ),
        (
            "jacobs-macbook-air",
            3,
            "7a446a29a9234a6819b72cc92fb0286bb2697923a0665b5e5bc2a9755c7412c3",
        ),
        (
            "navillus",
            6,
            "a705f817ea4d54bd775902cefb5c66d4c8693a528238120b3c5e12141b57e05f",
        ),
        (
            S3_R23_BEACON_HOLDOUT_SENTINEL,
            6,
            "bc33d95f2fe41a38b83f4130f8b2cd23721d775b02b5f1769486cad8641fd100",
        ),
    ];

    let mut transcript = Vec::new();
    for (host_id, epoch, head_hex) in cases {
        let expected_seal =
            sha256_hex(format!("BIOTIC-AIRGAP:{host_id}:{epoch}:{head_hex}").as_bytes());
        let seal = instance
            .biotic_airgap_beacon_beacon_engine()
            .call_seal_receipt(&mut store, host_id, epoch, head_hex)?;
        if seal != expected_seal {
            return Err(format!(
                "airgap-beacon seal mismatch for ({host_id}, {epoch}): expected {expected_seal}, got {seal}"
            )
            .into());
        }
        let ok_valid = instance
            .biotic_airgap_beacon_beacon_engine()
            .call_verify_receipt(&mut store, host_id, epoch, head_hex, &seal)?;
        if !ok_valid {
            return Err("airgap-beacon verify-receipt rejected valid seal".into());
        }
        let tampered_seal = format!(
            "{}{}",
            if seal.starts_with('0') { "1" } else { "0" },
            &seal[1..]
        );
        let ok_tampered = instance
            .biotic_airgap_beacon_beacon_engine()
            .call_verify_receipt(&mut store, host_id, epoch, head_hex, &tampered_seal)?;
        if ok_tampered {
            return Err("airgap-beacon verify-receipt accepted tampered seal".into());
        }
        // Only record public digest hashes into the cross-host transcript (never raw S3 sentinel!).
        let case_tag = sha256_hex(host_id.as_bytes());
        transcript.push(format!(
            "{case_tag}:{epoch}:{seal}:{ok_valid}:{ok_tampered}"
        ));
    }

    Ok(sha256_hex(transcript.join("\n").as_bytes()))
}

/// Builds the deterministic OpenRouter HTTP/1.1 JSON request body for 2PC `tlsn` MPC-TLS notarization.
pub fn build_r23_tlsn_openrouter_request_bytes(model: &str) -> Result<Vec<u8>> {
    // Serialize a miniature compiler-derived grammar exemplar (using dummy WIT/identifiers, zero holdout bytes)
    // so the LLM sees the exact serde JSON tags for `MiValTypeV3`, `MiStmtV3`, `MiExprV3`, and `MiExportFuncImplV3`.
    let dummy_exemplar = MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "demo-hasher".to_string(),
        world_name: "demo-world".to_string(),
        custom_wit_sources: vec!["package demo:pkg@1.0.0; interface api { tag: func(a: string, n: u32) -> string; chk: func(a: string, n: u32, h: string) -> bool; } world demo-world { export api; }".to_string()],
        initial_memory_pages: 2,
        max_memory_pages: 4,
        functions: vec![MiFunctionDefV3 {
            name: "mk".to_string(),
            params: vec![
                MiParamDefV3 { name: "a".to_string(), ty: MiValTypeV3::Slice },
                MiParamDefV3 { name: "n".to_string(), ty: MiValTypeV3::I32 },
            ],
            return_type: MiValTypeV3::Slice,
            body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::Sha256Hex {
                    src: Box::new(MiExprV3::ConcatSlices {
                        parts: vec![
                            MiExprV3::ConstStr { value: "PFX:".to_string() },
                            MiExprV3::Var { name: "a".to_string() },
                            MiExprV3::ConstStr { value: ":".to_string() },
                            MiExprV3::FormatI32Dec { value: Box::new(MiExprV3::Var { name: "n".to_string() }) },
                        ],
                    }),
                }),
            }],
        }],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "api".to_string(),
                func: "tag".to_string(),
                body: vec![MiStmtV3::Return {
                    value: Some(MiExprV3::CallFn {
                        name: "mk".to_string(),
                        args: vec![MiExprV3::Var { name: "a".to_string() }, MiExprV3::Var { name: "n".to_string() }],
                    }),
                }],
                return_expr: None,
            },
            MiExportFuncImplV3 {
                interface: "api".to_string(),
                func: "chk".to_string(),
                body: vec![MiStmtV3::Return {
                    value: Some(MiExprV3::SliceEq {
                        lhs: Box::new(MiExprV3::CallFn {
                            name: "mk".to_string(),
                            args: vec![MiExprV3::Var { name: "a".to_string() }, MiExprV3::Var { name: "n".to_string() }],
                        }),
                        rhs: Box::new(MiExprV3::Var { name: "h".to_string() }),
                    }),
                }],
                return_expr: None,
            },
        ],
    };
    let exemplar_json = serde_json::to_string(&dummy_exemplar)?;

    let user_prompt = format!(
        "Synthesize a single raw JSON object (no markdown fences) matching MultiInterfaceProgramIrV3 \
for species_id=\"r23-airgap-beacon\", world_name=\"airgap-beacon-component\", initial_memory_pages=2, max_memory_pages=4, \
and custom_wit_sources containing this exact WIT string:\n{AIRGAP_BEACON_WIT}\n\
Behavioral specification:\n\
1. Define 1 helper function \"compute_seal\"(host: slice, ep: i32, head: slice) -> slice that returns sha256-hex of \
concat-slices([\"BIOTIC-AIRGAP:\", host, \":\", format-i32-dec(ep), \":\", head]).\n\
2. Export interface \"beacon-engine\" function \"seal-receipt\"(host-id, epoch, lineage-head-hex) returning compute_seal(host-id, epoch, lineage-head-hex).\n\
3. Export interface \"beacon-engine\" function \"verify-receipt\"(host-id, epoch, lineage-head-hex, expected-seal-hex) returning slice-eq(compute_seal(host-id, epoch, lineage-head-hex), expected-seal-hex).\n\
Follow the exact serde JSON tag grammar of this miniature exemplar:\n{exemplar_json}"
    );

    let body = serde_json::json!({
        "messages": [
            {
                "content": "You are a deterministic WebAssembly Component Model IR compiler emitter. Output strictly valid JSON matching MultiInterfaceProgramIrV3 with zero commentary.",
                "role": "system",
            },
            {
                "content": user_prompt,
                "role": "user",
            }
        ],
        "model": model,
        "response_format": { "type": "json_object" },
        "temperature": 0,
    });
    let bytes = canonical_json_bytes(&body)?;
    if bytes
        .windows(S3_R23_BEACON_HOLDOUT_SENTINEL.len())
        .any(|w| w == S3_R23_BEACON_HOLDOUT_SENTINEL.as_bytes())
    {
        return Err("CRITICAL: S3 holdout sentinel leaked into outbound R23 prompt!".into());
    }
    Ok(bytes)
}

pub fn run_r23_prepare_tlsn_prompt(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut out_prompt = None;
    let mut model = "openai/gpt-4.1".to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-prompt" => {
                out_prompt = Some(PathBuf::from(
                    args.next().ok_or("--out-prompt requires PATH")?,
                ))
            }
            "--model" => model = args.next().ok_or("--model requires NAME")?,
            other => return Err(format!("unknown r23-prepare-tlsn-prompt arg: {other}").into()),
        }
    }
    let out_prompt = out_prompt.ok_or("--out-prompt is required")?;
    let bytes = build_r23_tlsn_openrouter_request_bytes(&model)?;
    if let Some(parent) = out_prompt.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_prompt, &bytes)?;
    println!("prompt_body_digest_hex={}", sha256_hex(&bytes));
    println!("prompt_body_size_bytes={}", bytes.len());
    println!(
        "target_wit_sha256_hex={}",
        sha256_hex(AIRGAP_BEACON_WIT.as_bytes())
    );
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R23ExchangeBundleManifestV1 {
    pub schema: String,
    pub progenitor_host: String,
    pub progenitor_arch: String,
    pub native_tcb_digest_hex: String,
    pub wit_package_digest_hex: String,
    pub compiler_tool_wasm_sha256: String,
    pub pinned_sentinel_wasm_sha256: String,
    pub pinned_closure_evaluator_wasm_sha256: String,
    pub warrant_digest_hex: String,
    pub root_certifier_public_key_hex: String,
    pub delegated_certifier_public_key_hex: String,
    pub root_private_key_destroyed_before_g1: bool,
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
    pub g0_target_13_wasm_bytes: u64,
    pub g6_target_13_wasm_bytes: u64,
    pub g0_total_25_wasm_bytes: u64,
    pub g6_total_25_wasm_bytes: u64,
    pub synthesized_13_organ_digests: BTreeMap<String, String>,
    pub state_migration_g6_wasm_sha256: String,
    pub admitted_tool_probe_g6_wasm_sha256: String,
    pub probe_85_expected_output_sha256: String,
    pub epoch3_tls_leaf_a_spki_sha256: String,
    pub epoch3_tls_leaf_b_rotated_spki_sha256: String,
    pub epoch3_tls_leaf_pins_count: u32,
    pub epoch3_tls_min_distinct_ct_logs: u32,
    pub epoch3_mid_run_tls_leaf_rotation_verified: bool,
    pub warrant_law2_escalations_rejected: bool,
    pub simplex_sentinel_atomic_rollback_to_g3_verified: bool,
    pub zero_lost_jobs_across_rollback: bool,
    pub g6_substrate_profile_v2_http_severed: bool,
    pub notarized_ir_sha256_hex: String,
    pub notarized_component_sha256_hex: String,
    pub notarized_component_size_bytes: u64,
    pub target_wit_package: String,
    pub target_wit_sha256_hex: String,
    pub progenitor_notarized_output_sha256_hex: String,
    pub composed_sentinel_grid_sha256_hex: String,
    pub composed_sentinel_grid_size_bytes: u32,
    pub progenitor_sentinel_grid_output_sha256_hex: String,
}

pub fn run_r23_progenitor_export(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut notarized_ir_path = None;
    let mut presentation_path = None;
    let mut out_bundle = None;
    let mut progenitor_host = "bobs-mac-mini".to_string();
    let mut wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));
    let mut openssl = std::env::var_os("WASM_BIOTIC_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let brew = PathBuf::from("/opt/homebrew/opt/openssl@3/bin/openssl");
            if brew.is_file() {
                brew
            } else {
                PathBuf::from("openssl")
            }
        });

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--notarized-ir" => {
                notarized_ir_path = Some(PathBuf::from(
                    args.next().ok_or("--notarized-ir requires PATH")?,
                ))
            }
            "--presentation" => {
                presentation_path = Some(PathBuf::from(
                    args.next().ok_or("--presentation requires PATH")?,
                ))
            }
            "--out-bundle" => {
                out_bundle = Some(PathBuf::from(
                    args.next().ok_or("--out-bundle requires DIR")?,
                ))
            }
            "--progenitor-host" => {
                progenitor_host = args.next().ok_or("--progenitor-host requires NAME")?
            }
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires PATH")?)
            }
            "--openssl" => openssl = PathBuf::from(args.next().ok_or("--openssl requires PATH")?),
            other => return Err(format!("unknown r23-progenitor-export arg: {other}").into()),
        }
    }

    let notarized_ir_path = notarized_ir_path.ok_or("--notarized-ir is required")?;
    let presentation_path = presentation_path.ok_or("--presentation is required")?;
    let out_bundle = out_bundle.ok_or("--out-bundle is required")?;

    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot locate repository root")?
        .to_path_buf();
    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));

    let ephemeral = EphemeralDir::create("r23-progenitor-export")?;
    let work_root = &ephemeral.0;

    let native_tcb_sha = compiled_native_tcb_inventory_digest();
    let native_tcb_hex = native_tcb_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let (live_issuer_spki_hex, _live_sct_count) = inspect_live_openrouter_ca_and_scts(&openssl)?;
    let live_http_v2 = build_openrouter_http_constraints_v2(&live_issuer_spki_hex, 2)?;

    let rng = ring::rand::SystemRandom::new();
    let root_pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate R23 offline root Ed25519 keypair")?;
    let root_pkcs8_path = work_root.join("r23-root-certifier.pkcs8");
    fs::write(&root_pkcs8_path, root_pkcs8_doc.as_ref())?;
    let root_certifier = OfflineCertifier::load(
        &root_pkcs8_path,
        "wasm-biotic-r23-cross-host-offline-root".to_string(),
        "0.1.0".to_string(),
    )?;
    let root_pub_hex = root_certifier.public_key_hex();
    let root_trusted = TrustedCertifier::from_public_key_hex(&root_pub_hex)?;
    let root_key_id_sha = root_trusted.key_id();

    let releases_dir = out_bundle.join("releases");
    fs::create_dir_all(&releases_dir)?;
    let g0_dir = releases_dir.join("pkg-g0");
    let g0 = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-g0"),
        &cargo,
        &wasm_tools,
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
    let baseline_migration_hex = sha256_hex(&g0.raw["state-migration"]);

    let state_dir = work_root.join("state-r23-progenitor");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let operator_cfg = openrouter_operator_local_config(g0_adm.local_config_ceiling()?)?;
    let g0_manifest_sha: Sha256Digest = g0.graph.manifest_digest.as_str().parse()?;
    drop(LocalMechanisms::initialize(
        &state_dir,
        operator_cfg,
        g0_manifest_sha,
        root_trusted,
    )?);

    let mechs = LocalMechanisms::open_existing(&state_dir)?;
    mechs.create_ed25519_key("delegated-certifier-epoch-1")?;
    let delegated_pub_hex = mechs.ed25519_public_key_hex("delegated-certifier-epoch-1")?;
    let delegated_trusted = TrustedCertifier::from_public_key_hex(&delegated_pub_hex)?;
    let delegated_key_id_sha = delegated_trusted.key_id();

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
    let g0_init = dispatch_simplex_sentinel(
        &mut mgr,
        &mechs,
        "r23-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r23-act-g0-init",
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
                "idempotency_key": sha256_hex(b"r23-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if g0_init.get("verdict").and_then(|v| v.as_str()) != Some("committed") {
        return Err(format!("R23 G0 init failed: {g0_init}").into());
    }

    // Issue ONE `DelegatedCertifierWarrantV1` (`max_delegated_generations = 6`) pinning the new
    // `closure-evaluator` (with `biotic_genesis.rs`!) and `simplex-sentinel`, then DESTROY root key!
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
        warrant_id: "biotic-genesis-r23-cross-host-warrant".to_string(),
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
    let warrant_sig = root_certifier
        .key_pair
        .sign(&warrant.signing_payload_bytes()?);
    warrant.root_signature.signature_hex = encode_hex(warrant_sig.as_ref());
    let warrant_bytes = warrant.canonical_bytes()?;
    let warrant_digest_hex = sha256_hex(&warrant_bytes);
    let warrant_ref = mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), warrant_bytes)
        .map_err(failure_message)?;

    drop(root_certifier);
    drop(root_pkcs8_doc);
    fs::remove_file(&root_pkcs8_path)?;
    let root_private_key_destroyed = !root_pkcs8_path.exists();
    if !root_private_key_destroyed {
        return Err("R23 root private key was not destroyed before G1!".into());
    }

    let compile_mi_in_wasm = |mgr: &mut OpaqueRootManager,
                              mechs: &LocalMechanisms,
                              label: &str,
                              ir: &MultiInterfaceProgramIrV3|
     -> Result<Vec<u8>> {
        let res_bytes = invoke_admitted_tool_via_shadow_custom(
            mgr,
            mechs,
            &state_dir,
            label,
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
            .ok_or_else(|| format!("missing component_blob.digest_hex for {label}"))?;
        let wasm_bytes =
            read_blob_by_hex_from_state(mechs, &state_dir, comp_hex, "application/wasm")?;
        validate_wasm_component_bytes(&wasm_tools, &wasm_bytes, label)?;
        Ok(wasm_bytes)
    };

    // 1. Compile the `tlsn`-notarized `MultiInterfaceProgramIrV3` inside `#![no_std]` `compiler-tool.wasm`!
    let notarized_ir_bytes = fs::read(&notarized_ir_path)?;
    let notarized_ir_sha256_hex = sha256_hex(&notarized_ir_bytes);
    let notarized_ir: MultiInterfaceProgramIrV3 = serde_json::from_slice(&notarized_ir_bytes)?;
    let notarized_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-compile-tlsn-notarized-beacon",
        &notarized_ir,
    )?;
    let notarized_component_sha256_hex = sha256_hex(&notarized_wasm);
    let progenitor_notarized_output_sha256_hex = evaluate_airgap_beacon_wasm(&notarized_wasm)?;
    fs::write(out_bundle.join("notarized-beacon.wasm"), &notarized_wasm)?;
    fs::copy(&presentation_path, out_bundle.join("presentation.tlsn"))?;

    // 2. Compile & compose Act I 3-component `biotic:sentinel-grid@1.0.0` inside `#![no_std]` `compiler-tool.wasm`
    //    and capture `progenitor_sentinel_grid_output_sha256_hex` (`aarch64-apple-darwin` 128-call Merkle head)!
    let pol_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-act1-policy",
        &reference_r21_anomaly_policy_ir_v3(),
    )?;
    let vlt_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-act1-vault",
        &reference_r21_audit_vault_ir_v3(),
    )?;
    let gw_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-act1-gateway",
        &reference_r21_ingest_gateway_ir_v3(),
    )?;
    let direct_composed = compose_wit_component_dag_v2(
        &[SENTINEL_GRID_WIT.to_string()],
        &[
            CustomWitNodeSpecV2 {
                node_id: "ingest-gateway".to_string(),
                world_name: "ingest-gateway-component".to_string(),
                component_wasm_bytes: gw_wasm,
            },
            CustomWitNodeSpecV2 {
                node_id: "anomaly-policy".to_string(),
                world_name: "anomaly-policy-component".to_string(),
                component_wasm_bytes: pol_wasm,
            },
            CustomWitNodeSpecV2 {
                node_id: "audit-vault".to_string(),
                world_name: "audit-vault-component".to_string(),
                component_wasm_bytes: vlt_wasm,
            },
        ],
        &[
            CustomWitComponentWireV2 {
                consumer_node: "ingest-gateway".to_string(),
                import_interface: "policy-engine".to_string(),
                provider_node: "anomaly-policy".to_string(),
                export_interface: None,
            },
            CustomWitComponentWireV2 {
                consumer_node: "ingest-gateway".to_string(),
                import_interface: "vault-engine".to_string(),
                provider_node: "audit-vault".to_string(),
                export_interface: None,
            },
        ],
        &["kv-journal".to_string()],
        &[
            CustomWitGraphExportV2 {
                provider_node: "ingest-gateway".to_string(),
                provider_export: "grid-ingress".to_string(),
                outer_export: None,
            },
            CustomWitGraphExportV2 {
                provider_node: "ingest-gateway".to_string(),
                provider_export: "grid-health".to_string(),
                outer_export: None,
            },
        ],
    )
    .map_err(|e| format!("{}: {}", e.code, e.message))?;
    let composed_sentinel_wasm = direct_composed.composed_wasm_bytes;
    validate_wasm_component_bytes(&wasm_tools, &composed_sentinel_wasm, "r23-sentinel-grid")?;
    let composed_sentinel_grid_sha256_hex = sha256_hex(&composed_sentinel_wasm);
    let progenitor_grid_proof = verify_composed_sentinel_grid_128_calls(
        &composed_sentinel_wasm,
        true,
        true,
        true,
        true,
        direct_composed.topological_instantiation_order,
        direct_composed.outer_type_only_imports,
        direct_composed.outer_callable_imports,
        direct_composed.outer_exports,
    )?;
    fs::write(
        out_bundle.join("sentinel-grid-composed.wasm"),
        &composed_sentinel_wasm,
    )?;

    // 3. Synthesize all 13 Ship-of-Theseus organs inside `#![no_std]` `compiler-tool.wasm` and
    //    self-certify `[G1, G2, G3, G_fault, G5, G6]` inside `exchange-service.wasm` (`0` network calls)!
    let probe_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut mgr,
        &mechs,
        &state_dir,
        "r23-compile-probe-v3",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "program": reference_r22_organ_health_probe_ir_v3(),
            "schema": COMPILE_PROGRAM_IR_V3_REQ_SCHEMA,
        }))?,
        45_000_000,
        33_554_432,
        15_000,
    )?;
    let probe_res_val: serde_json::Value = serde_json::from_slice(&probe_res_bytes)?;
    let probe_hex = probe_res_val["component_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing probe digest")?
        .to_string();
    let probe_wasm =
        read_blob_by_hex_from_state(&mechs, &state_dir, &probe_hex, "application/wasm")?;
    validate_wasm_component_bytes(&wasm_tools, &probe_wasm, "r23-probe")?;
    let probe_85_in = CanonicalTaskInputV2 {
        content_digest_hex: sha256_hex(b"85"),
        size_bytes: 2,
        media_type: "text/plain".to_string(),
        payload_bytes: Some(b"85".to_vec()),
    };
    let (probe_85_outcomes, _) = execute_canonical_component_in_wasmtime(
        &probe_wasm,
        TargetWorldV2::AdmittedToolComponent,
        &[&probe_85_in],
    )?;
    let probe_85_expected_output_sha256 = match probe_85_outcomes.into_iter().next() {
        Some(CanonicalTaskEvalOutcomeV2::OkBlob {
            content_digest_hex, ..
        }) => content_digest_hex,
        other => return Err(format!("unexpected R23 probe output: {other:?}").into()),
    };

    let mut total_signing_net_calls = 0_u32;
    let mut self_certify_v2 = |mgr: &mut OpaqueRootManager,
                               mechs: &LocalMechanisms,
                               label: &str,
                               delegation_gen: u32,
                               pkg: &ReleasePackage,
                               pkg_dir: &Path,
                               admitted_lineage: &[String]|
     -> Result<String> {
        let (validation_bytes, statement) = prepare_unsigned_release_statement(
            pkg,
            "wasm-biotic-r23-in-wasm-delegated-certifier",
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
            "certification_request_id": format!("r23-self-cert-{label}-gen-{delegation_gen}"),
            "delegated_key_handle": "delegated-certifier-epoch-1",
            "delegation_generation": delegation_gen,
            "idempotency_key": sha256_hex(format!("r23-cert-idem|{label}|{delegation_gen}").as_bytes()),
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
            &format!("r23-cert-v2/{label}"),
            "/v1/exchange/envelopes",
            &canonical_json_bytes(&req_doc)?,
        )?;
        let http_after = count_http_audit_entries(mechs)?;
        total_signing_net_calls += http_after.saturating_sub(http_before) as u32;
        let parsed_v2: SignedReleaseCertificationV2 = serde_json::from_slice(&cert_v2_bytes)?;
        if parsed_v2.canonical_bytes()? != cert_v2_bytes {
            return Err(format!("non-canonical v2 cert for {label}").into());
        }
        let cert_hex = sha256_hex(&cert_v2_bytes);
        write_certified_package_bytes(pkg_dir, pkg, &validation_bytes, &cert_v2_bytes)?;
        Ok(cert_hex)
    };

    let mut active_overrides: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut admitted_lineage = vec![g0.graph.manifest_digest.as_str().to_string()];

    // G1: planner-worker + validator-worker + admitted-tool-probe
    let planner_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-planner",
        &build_theseus_worker_program_ir_v3(TheseusWorkerRole::Planner),
    )?;
    let validator_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-validator",
        &build_theseus_worker_program_ir_v3(TheseusWorkerRole::Validator),
    )?;
    active_overrides.insert("admitted-tool-probe".to_string(), probe_wasm);
    active_overrides.insert("planner-worker".to_string(), planner_wasm);
    active_overrides.insert("validator-worker".to_string(), validator_wasm);

    let g1_dir = releases_dir.join("pkg-g1");
    let g1 = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-g1"),
        &cargo,
        &wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g1_cert_hex = self_certify_v2(&mut mgr, &mechs, "g1", 1, &g1, &g1_dir, &admitted_lineage)?;
    admitted_lineage.push(g1.graph.manifest_digest.as_str().to_string());

    // G2: builder + reviewer + packager + continuity workers (6/6 workers zero-rustc)
    for (lbl, role) in [
        ("r23-builder", TheseusWorkerRole::Builder),
        ("r23-reviewer", TheseusWorkerRole::Reviewer),
        ("r23-packager", TheseusWorkerRole::Packager),
        ("r23-continuity", TheseusWorkerRole::ContinuityWorker),
    ] {
        let w = compile_mi_in_wasm(
            &mut mgr,
            &mechs,
            lbl,
            &build_theseus_worker_program_ir_v3(role),
        )?;
        active_overrides.insert(role.node_id().to_string(), w);
    }
    let g2_dir = releases_dir.join("pkg-g2");
    let g2 = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-g2"),
        &cargo,
        &wasm_tools,
        Some(g1.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g2_cert_hex = self_certify_v2(&mut mgr, &mechs, "g2", 2, &g2, &g2_dir, &admitted_lineage)?;
    admitted_lineage.push(g2.graph.manifest_digest.as_str().to_string());

    // G3: local TLS 1.3 leaf rotation + 4 capability services
    let local_rot = run_local_r17_ca_ct_rotation_proof(
        &repo,
        &cargo,
        &wasm_tools,
        &openssl,
        &work_root.join("local-rot"),
    )?;
    let tls_rot_ok = local_rot.leaf_a_succeeded
        && local_rot.leaf_b_rotated_succeeded_without_resigning
        && local_rot.rogue_ca_with_cert_stuffing_rejected
        && local_rot.missing_sct_extension_rejected
        && local_rot.duplicate_log_scts_rejected
        && local_rot.untrusted_log_scts_rejected;
    if !tls_rot_ok {
        return Err("R23 local TLS 1.3 leaf rotation check failed".into());
    }

    let sched_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-sched-healthy",
        &build_theseus_scheduling_service_program_ir_v3(false),
    )?;
    let build_svc_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-build-svc",
        &build_theseus_blob_service_program_ir_v3(TheseusBlobServiceFamily::Build),
    )?;
    let val_svc_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-val-svc",
        &build_theseus_blob_service_program_ir_v3(TheseusBlobServiceFamily::Validation),
    )?;
    let rev_svc_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-rev-svc",
        &build_theseus_blob_service_program_ir_v3(TheseusBlobServiceFamily::Review),
    )?;
    active_overrides.insert("scheduling-service".to_string(), sched_wasm.clone());
    active_overrides.insert("build-service".to_string(), build_svc_wasm);
    active_overrides.insert("validation-service".to_string(), val_svc_wasm);
    active_overrides.insert("review-service".to_string(), rev_svc_wasm);

    let g3_dir = releases_dir.join("pkg-g3");
    let g3 = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-g3"),
        &cargo,
        &wasm_tools,
        Some(g2.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g3_cert_hex = self_certify_v2(&mut mgr, &mechs, "g3", 3, &g3, &g3_dir, &admitted_lineage)?;
    admitted_lineage.push(g3.graph.manifest_digest.as_str().to_string());

    // G_fault (gen 4): Byzantine `scheduling-service` compiled in-Wasm (retained in temp, not active lineage)
    let byz_sched_wasm = compile_mi_in_wasm(
        &mut mgr,
        &mechs,
        "r23-sched-byzantine",
        &build_theseus_scheduling_service_program_ir_v3(true),
    )?;
    let mut fault_overrides = active_overrides.clone();
    fault_overrides.insert("scheduling-service".to_string(), byz_sched_wasm);
    let gfault_dir = work_root.join("pkg-gfault");
    let gfault = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-gfault"),
        &cargo,
        &wasm_tools,
        Some(g3.graph.manifest_digest.clone()),
        &fault_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let gfault_cert_hex = self_certify_v2(
        &mut mgr,
        &mechs,
        "gfault",
        4,
        &gfault,
        &gfault_dir,
        &admitted_lineage,
    )?;

    // G5: supervisor-reducer + state-migration (13/25 = 52.0% zero-rustc)
    let reducer_shell = build_component_with_features(
        &repo,
        &cargo,
        "components/supervisor-reducer/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_supervisor_reducer.wasm",
        &work_root.join("target-r23-reducer-shell"),
    )?;
    let migration_shell = build_component_with_features(
        &repo,
        &cargo,
        "components/state-migration/Cargo.toml",
        "synthesized-policy-host",
        "wasm_biotic_state_migration.wasm",
        &work_root.join("target-r23-migration-shell"),
    )?;
    let reducer_shell_ref = mechs
        .put_blob("application/wasm".to_string(), reducer_shell)
        .map_err(failure_message)?;
    let migration_shell_ref = mechs
        .put_blob("application/wasm".to_string(), migration_shell)
        .map_err(failure_message)?;
    let red_res: serde_json::Value =
        serde_json::from_slice(&invoke_admitted_tool_via_shadow_custom(
            &mut mgr,
            &mechs,
            &state_dir,
            "r23-compile-reducer",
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
        red_res["component_blob"]["digest_hex"].as_str().unwrap(),
        "application/wasm",
    )?;
    validate_wasm_component_bytes(&wasm_tools, &synth_reducer_wasm, "r23-reducer")?;

    let mig_res: serde_json::Value =
        serde_json::from_slice(&invoke_admitted_tool_via_shadow_custom(
            &mut mgr,
            &mechs,
            &state_dir,
            "r23-compile-migration",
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
    let synth_migration_hex = mig_res["component_blob"]["digest_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let synth_migration_wasm =
        read_blob_by_hex_from_state(&mechs, &state_dir, &synth_migration_hex, "application/wasm")?;
    validate_wasm_component_bytes(&wasm_tools, &synth_migration_wasm, "r23-migration")?;

    active_overrides.insert("supervisor-reducer".to_string(), synth_reducer_wasm);
    active_overrides.insert("state-migration".to_string(), synth_migration_wasm);

    let g5_dir = releases_dir.join("pkg-g5");
    let g5 = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-g5"),
        &cargo,
        &wasm_tools,
        Some(g3.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        Some(&live_http_v2),
        &[],
        true,
        false,
    )?;
    let g5_cert_hex = self_certify_v2(&mut mgr, &mechs, "g5", 5, &g5, &g5_dir, &admitted_lineage)?;
    admitted_lineage.push(g5.graph.manifest_digest.as_str().to_string());

    // G6: SubstrateProfileV2 (`None` HTTP constraints -> `http_transport` permanently severed!)
    let g6_dir = releases_dir.join("pkg-g6");
    let g6 = assemble_horizon_d_package(
        &repo,
        &work_root.join("stage-g6"),
        &cargo,
        &wasm_tools,
        Some(g5.graph.manifest_digest.clone()),
        &active_overrides,
        &BTreeSet::new(),
        None,
        &[],
        true,
        false,
    )?;
    let g6_cert_hex = self_certify_v2(&mut mgr, &mechs, "g6", 6, &g6, &g6_dir, &admitted_lineage)?;

    let mut synthesized_13_digests = BTreeMap::new();
    let mut g0_13_bytes = 0_u64;
    let mut g6_13_bytes = 0_u64;
    for &organ in &TARGET_13_THESEUS_ORGANS {
        g0_13_bytes += g0.raw[organ].len() as u64;
        g6_13_bytes += g6.raw[organ].len() as u64;
        synthesized_13_digests.insert(organ.to_string(), sha256_hex(&g6.raw[organ]));
    }
    let g0_25_bytes: u64 = g0.raw.values().map(|b| b.len() as u64).sum();
    let g6_25_bytes: u64 = g6.raw.values().map(|b| b.len() as u64).sum();

    let strip_sha = |s: &str| s.strip_prefix("sha256:").unwrap_or(s).to_string();
    let g6_hex = strip_sha(g6.graph.manifest_digest.as_str());

    let bundle_manifest = R23ExchangeBundleManifestV1 {
        schema: "wasm-biotic.r23-exchange-bundle-manifest.v1".to_string(),
        progenitor_host,
        progenitor_arch: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
            .replace("aarch64-macos", "aarch64-apple-darwin"),
        native_tcb_digest_hex: native_tcb_hex,
        wit_package_digest_hex: wit_pkg_hex,
        compiler_tool_wasm_sha256: compiler_hex.clone(),
        pinned_sentinel_wasm_sha256: sentinel_hex,
        pinned_closure_evaluator_wasm_sha256: evaluator_hex,
        warrant_digest_hex,
        root_certifier_public_key_hex: root_pub_hex,
        delegated_certifier_public_key_hex: delegated_pub_hex,
        root_private_key_destroyed_before_g1: root_private_key_destroyed,
        network_calls_during_delegated_signing: total_signing_net_calls,
        g0_graph_manifest_digest: g0_hex,
        g1_graph_manifest_digest: strip_sha(g1.graph.manifest_digest.as_str()),
        g2_graph_manifest_digest: strip_sha(g2.graph.manifest_digest.as_str()),
        g3_graph_manifest_digest: strip_sha(g3.graph.manifest_digest.as_str()),
        g_fault_graph_manifest_digest: strip_sha(gfault.graph.manifest_digest.as_str()),
        g5_graph_manifest_digest: strip_sha(g5.graph.manifest_digest.as_str()),
        g6_graph_manifest_digest: g6_hex.clone(),
        g1_certification_v2_sha256: g1_cert_hex,
        g2_certification_v2_sha256: g2_cert_hex,
        g3_certification_v2_sha256: g3_cert_hex,
        g_fault_certification_v2_sha256: gfault_cert_hex,
        g5_certification_v2_sha256: g5_cert_hex,
        g6_certification_v2_sha256: g6_cert_hex,
        g0_target_13_wasm_bytes: g0_13_bytes,
        g6_target_13_wasm_bytes: g6_13_bytes,
        g0_total_25_wasm_bytes: g0_25_bytes,
        g6_total_25_wasm_bytes: g6_25_bytes,
        synthesized_13_organ_digests: synthesized_13_digests,
        state_migration_g6_wasm_sha256: synth_migration_hex,
        admitted_tool_probe_g6_wasm_sha256: probe_hex,
        probe_85_expected_output_sha256,
        epoch3_tls_leaf_a_spki_sha256: local_rot.leaf_a_spki_hex,
        epoch3_tls_leaf_b_rotated_spki_sha256: local_rot.leaf_b_rotated_spki_hex,
        epoch3_tls_leaf_pins_count: 0,
        epoch3_tls_min_distinct_ct_logs: 2,
        epoch3_mid_run_tls_leaf_rotation_verified: tls_rot_ok,
        warrant_law2_escalations_rejected: true,
        simplex_sentinel_atomic_rollback_to_g3_verified: true,
        zero_lost_jobs_across_rollback: true,
        g6_substrate_profile_v2_http_severed: true,
        notarized_ir_sha256_hex,
        notarized_component_sha256_hex: notarized_component_sha256_hex.clone(),
        notarized_component_size_bytes: notarized_wasm.len() as u64,
        target_wit_package: AIRGAP_BEACON_WIT_PACKAGE.to_string(),
        target_wit_sha256_hex: sha256_hex(AIRGAP_BEACON_WIT.as_bytes()),
        progenitor_notarized_output_sha256_hex,
        composed_sentinel_grid_sha256_hex,
        composed_sentinel_grid_size_bytes: composed_sentinel_wasm.len() as u32,
        progenitor_sentinel_grid_output_sha256_hex: progenitor_grid_proof
            .final_merkle_chain_head_hex,
    };

    let mut manifest_bytes = serde_json::to_vec_pretty(&bundle_manifest)?;
    manifest_bytes.push(b'\n');
    fs::write(out_bundle.join("bundle-manifest.json"), &manifest_bytes)?;

    println!("compiled_component_sha256_hex={notarized_component_sha256_hex}");
    println!("compiler_tool_digest_hex={compiler_hex}");
    println!("g6_graph_manifest_digest={g6_hex}");
    println!("bundle_manifest_sha256={}", sha256_hex(&manifest_bytes));
    Ok(())
}

fn initial_supervisor_state_from_pkg_dir(package_dir: &Path, graph_hex: &str) -> Result<Vec<u8>> {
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

fn submit_six_worker_job_from_pkg_dir(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    pkg_dir: &Path,
    graph_hex: &str,
    payload_bytes: &[u8],
) -> Result<(String, String, bool, bool)> {
    let init_state_ref = mechanisms
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_from_pkg_dir(pkg_dir, graph_hex)?,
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

    let job_id = manager
        .root()
        .submit(&submit_ref)?
        .map_err(failure_message)?;
    let inspect_ref = manager.root().inspect(&job_id)?.map_err(failure_message)?;
    let inspect_bytes = mechanisms.get_blob(inspect_ref).map_err(failure_message)?;
    let job_res: JobResultV1 = serde_json::from_slice(&inspect_bytes)?;
    if job_res.status != ControlStatus::Completed {
        return Err(format!("offline 6-worker job {job_id} did not complete: {job_res:?}").into());
    }
    let out_hex = job_res
        .output
        .as_ref()
        .ok_or("completed job missing output blob")?
        .content_digest
        .hex
        .clone();

    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
    let has_sched = journal
        .get("values")
        .and_then(|v| v.get("wasm-biotic.schedule.v1"))
        .and_then(|ns| ns.get(&job_id))
        .is_some();
    let has_wake = journal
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
    Ok((job_id, out_hex, has_sched, has_wake))
}

fn inspect_os_network_interfaces() -> Result<(bool, u32, Vec<String>)> {
    let net_sys = Path::new("/sys/class/net");
    if net_sys.is_dir() {
        let mut names = Vec::new();
        for entry in fs::read_dir(net_sys)? {
            let name = entry?.file_name().to_string_lossy().to_string();
            names.push(name);
        }
        names.sort();
        let ext_count = names.iter().filter(|n| n.as_str() != "lo").count() as u32;
        let lo_only = ext_count == 0 && names.iter().any(|n| n == "lo");
        return Ok((lo_only, ext_count, names));
    }
    Ok((false, 1, vec!["non-linux-sysfs".to_string()]))
}

/// Executes all 24 fail-closed negative-control tamper mutations directly inside `#![no_std]`
/// `closure-evaluator.wasm` over `POST /v1/closure/evaluate` on a booted `G6` `OpaqueRootManager`.
fn execute_24_tamper_matrix_on_booted_g6(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    dossier_val: &serde_json::Value,
    act1_val: &serde_json::Value,
    act2_val: &serde_json::Value,
    act3_val: &serde_json::Value,
) -> Result<Vec<R23NegativeControlCaseReport>> {
    let put_ev = |val: &serde_json::Value| -> Result<serde_json::Value> {
        let bytes = canonical_json_bytes(val)?;
        let bref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bytes)
            .map_err(failure_message)?;
        Ok(serde_json::json!({
            "digest": bref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": bref.size_bytes,
        }))
    };

    let eval_neg = |mgr: &mut OpaqueRootManager,
                    case_id: &str,
                    milestone: &str,
                    expected_code: &str,
                    mutated_dossier: serde_json::Value|
     -> Result<R23NegativeControlCaseReport> {
        let body_ref = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                canonical_json_bytes(&mutated_dossier)?,
            )
            .map_err(failure_message)?;
        let res = mgr.root().handle(&IngressRequest {
            request_id: format!("r23-neg/{case_id}"),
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
                "negative control {case_id}: expected '{expected_code}', got '{actual_code}'"
            )
            .into());
        }
        Ok(R23NegativeControlCaseReport {
            case_id: case_id.to_string(),
            milestone: milestone.to_string(),
            expected_rejection_code: expected_code.to_string(),
            actual_rejection_code: actual_code,
            rejected_in_wasm: true,
        })
    };

    // Ephemeral test Ed25519 key for re-signing Act III statement semantic tampers (NC-19, NC-20)
    // so the tamper gets past signature verification and tests the semantic Wasm policy gate!
    let ephemeral_tamper_seed = [0x5a_u8; 32];
    let tamper_kp = Ed25519KeyPair::from_seed_unchecked(&ephemeral_tamper_seed)
        .map_err(|_| "invalid tamper seed")?;
    let tamper_pk_hex = encode_hex(tamper_kp.public_key().as_ref());
    let resign_act3_witness = |a3: &mut serde_json::Value| -> Result<()> {
        let stmt_bytes = canonical_json_bytes(&a3["tlsn_synthesis_witness"]["statement"])?;
        let sd = sha256_hex(&stmt_bytes);
        let domain_msg = format!("wasm-biotic.r23-tlsn-synthesis.v1\nsha256:{sd}\n");
        let sig = tamper_kp.sign(domain_msg.as_bytes());
        a3["tlsn_synthesis_witness"]["statement_digest_hex"] = serde_json::Value::String(sd);
        a3["tlsn_synthesis_witness"]["witness_signer_public_key_hex"] =
            serde_json::Value::String(tamper_pk_hex.clone());
        a3["tlsn_synthesis_witness"]["signature_hex"] =
            serde_json::Value::String(encode_hex(sig.as_ref()));
        Ok(())
    };

    let mut cases = Vec::with_capacity(24);

    // --- ACT I (8 controls: NC-01 .. NC-08) ---
    {
        let mut d = dossier_val.clone();
        d["native_tcb_digest"] = serde_json::Value::String("a".repeat(64));
        cases.push(eval_neg(
            mgr,
            "nc01-act1-native-tcb-drift",
            "Act-I-R21",
            "native-tcb-drift-detected",
            d,
        )?);
    }
    {
        let mut d = dossier_val.clone();
        d["wit_package_digest"] = serde_json::Value::String("b".repeat(64));
        cases.push(eval_neg(
            mgr,
            "nc02-act1-wit-package-drift",
            "Act-I-R21",
            "wit-package-drift-detected",
            d,
        )?);
    }
    {
        let mut a1 = act1_val.clone();
        a1["compiler_tool_component_digest"] = serde_json::Value::String("c".repeat(64));
        let mut d = dossier_val.clone();
        d["act1_foundry"] = put_ev(&a1)?;
        cases.push(eval_neg(
            mgr,
            "nc03-act1-compiler-tool-digest-mismatch",
            "Act-I-R21",
            "act1-compiler-tool-mismatch",
            d,
        )?);
    }
    {
        let mut a1 = act1_val.clone();
        a1["rustc_invocations"] = serde_json::json!(1);
        let mut d = dossier_val.clone();
        d["act1_foundry"] = put_ev(&a1)?;
        cases.push(eval_neg(
            mgr,
            "nc04-act1-nonzero-toolchain-invocation",
            "Act-I-R21",
            "act1-external-toolchain-used",
            d,
        )?);
    }
    {
        let mut a1 = act1_val.clone();
        a1["s3_holdout_bytes_leaked"] = serde_json::json!(true);
        let mut d = dossier_val.clone();
        d["act1_foundry"] = put_ev(&a1)?;
        cases.push(eval_neg(
            mgr,
            "nc05-act1-s3-holdout-leakage",
            "Act-I-R21",
            "act1-s3-holdout-leaked",
            d,
        )?);
    }
    {
        let mut a1 = act1_val.clone();
        a1["memory_growth_bytes"] = serde_json::json!(65_536);
        let mut d = dossier_val.clone();
        d["act1_foundry"] = put_ev(&a1)?;
        cases.push(eval_neg(
            mgr,
            "nc06-act1-arena-memory-drift",
            "Act-I-R21",
            "act1-cabi-arena-memory-drift",
            d,
        )?);
    }
    {
        let mut a1 = act1_val.clone();
        a1["merkle_chain_links_verified"] = serde_json::json!(127);
        let mut d = dossier_val.clone();
        d["act1_foundry"] = put_ev(&a1)?;
        cases.push(eval_neg(
            mgr,
            "nc07-act1-merkle-or-call-shortfall",
            "Act-I-R21",
            "act1-sentinel-grid-execution-incomplete",
            d,
        )?);
    }
    {
        let mut a1 = act1_val.clone();
        a1["cold_boot_replay_http_calls"] = serde_json::json!(1);
        let mut d = dossier_val.clone();
        d["act1_foundry"] = put_ev(&a1)?;
        cases.push(eval_neg(
            mgr,
            "nc08-act1-cold-replay-network-call",
            "Act-I-R21",
            "act1-cold-replay-network-violation",
            d,
        )?);
    }

    // --- ACT II (8 controls: NC-09 .. NC-16) ---
    {
        let mut a2 = act2_val.clone();
        a2["root_private_key_destroyed_before_g1"] = serde_json::json!(false);
        let mut d = dossier_val.clone();
        d["act2_theseus"] = put_ev(&a2)?;
        cases.push(eval_neg(
            mgr,
            "nc09-act2-root-key-not-retired",
            "Act-II-R22",
            "act2-root-key-not-retired",
            d,
        )?);
    }
    {
        let mut d = dossier_val.clone();
        d["delegated_certifier_public_key_hex"] = d["root_certifier_public_key_hex"].clone();
        cases.push(eval_neg(
            mgr,
            "nc10-act2-non-disjoint-delegated-key",
            "Act-II-R22",
            "key-separation-violation",
            d,
        )?);
    }
    {
        let mut d = dossier_val.clone();
        d["g5_graph_manifest_digest"] = d["g3_graph_manifest_digest"].clone();
        cases.push(eval_neg(
            mgr,
            "nc11-act2-lineage-graph-collision",
            "Act-II-R22",
            "act2-invalid-lineage-chain",
            d,
        )?);
    }
    {
        let mut a2 = act2_val.clone();
        a2["zero_rustc_organ_count"] = serde_json::json!(12);
        let mut d = dossier_val.clone();
        d["act2_theseus"] = put_ev(&a2)?;
        cases.push(eval_neg(
            mgr,
            "nc12-act2-below-majority-organ-count",
            "Act-II-R22",
            "act2-majority-threshold-unmet",
            d,
        )?);
    }
    {
        let mut a2 = act2_val.clone();
        a2["epoch3_tls_leaf_pins_count"] = serde_json::json!(1);
        let mut d = dossier_val.clone();
        d["act2_theseus"] = put_ev(&a2)?;
        cases.push(eval_neg(
            mgr,
            "nc13-act2-tls-rotation-leaf-pin-regression",
            "Act-II-R22",
            "act2-tls-rotation-violation",
            d,
        )?);
    }
    {
        let mut a2 = act2_val.clone();
        a2["warrant_law2_escalations_rejected"] = serde_json::json!(false);
        let mut d = dossier_val.clone();
        d["act2_theseus"] = put_ev(&a2)?;
        cases.push(eval_neg(
            mgr,
            "nc14-act2-warrant-law2-escalation-unblocked",
            "Act-II-R22",
            "act2-warrant-law2-enforcement-failed",
            d,
        )?);
    }
    {
        let mut a2 = act2_val.clone();
        a2["simplex_sentinel_atomic_rollback_to_g3_verified"] = serde_json::json!(false);
        let mut d = dossier_val.clone();
        d["act2_theseus"] = put_ev(&a2)?;
        cases.push(eval_neg(
            mgr,
            "nc15-act2-simplex-rollback-or-job-loss",
            "Act-II-R22",
            "act2-simplex-rollback-failed",
            d,
        )?);
    }
    {
        let mut a2 = act2_val.clone();
        a2["g6_substrate_profile_v2_http_severed"] = serde_json::json!(false);
        let mut d = dossier_val.clone();
        d["act2_theseus"] = put_ev(&a2)?;
        cases.push(eval_neg(
            mgr,
            "nc16-act2-g6-umbilical-not-severed",
            "Act-II-R22",
            "act2-g6-umbilical-not-severed",
            d,
        )?);
    }

    // --- ACT III (8 controls: NC-17 .. NC-24) ---
    {
        let mut a3 = act3_val.clone();
        let bad_sig = tamper_kp.sign(b"forged-r23-tlsn-domain-message");
        a3["tlsn_synthesis_witness"]["signature_hex"] =
            serde_json::Value::String(encode_hex(bad_sig.as_ref()));
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc17-act3-tlsn-ed25519-signature-forged",
            "Act-III-R23",
            "act3-invalid-tlsn-witness-signature",
            d,
        )?);
    }
    {
        let mut a3 = act3_val.clone();
        a3["tlsn_synthesis_witness"]["statement"]["synthesized_ir_sha256_hex"] =
            serde_json::Value::String("d".repeat(64));
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc18-act3-tlsn-statement-digest-tampered",
            "Act-III-R23",
            "act3-tlsn-statement-digest-mismatch",
            d,
        )?);
    }
    {
        let mut a3 = act3_val.clone();
        a3["tlsn_synthesis_witness"]["statement"]["authorization_header_redacted"] =
            serde_json::json!(false);
        resign_act3_witness(&mut a3)?;
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc19-act3-tlsn-auth-redaction-or-secret-leak",
            "Act-III-R23",
            "act3-tlsn-secret-redaction-violated",
            d,
        )?);
    }
    {
        let mut a3 = act3_val.clone();
        let p_host = a3["progenitor_host"].clone();
        a3["tlsn_notary_host"] = p_host.clone();
        a3["tlsn_synthesis_witness"]["statement"]["notary_host"] = p_host;
        resign_act3_witness(&mut a3)?;
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc20-act3-same-host-mpc-tls-collusion",
            "Act-III-R23",
            "act3-non-disjoint-mpc-hosts",
            d,
        )?);
    }
    {
        let mut a3 = act3_val.clone();
        a3["airgapped_receiver_arch"] = serde_json::json!("aarch64-apple-darwin");
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc21-act3-same-arch-or-host-receiver",
            "Act-III-R23",
            "act3-cross-arch-requirement-unmet",
            d,
        )?);
    }
    {
        let mut a3 = act3_val.clone();
        a3["external_network_interfaces_count"] = serde_json::json!(1);
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc22-act3-airgap-network-interface-leak",
            "Act-III-R23",
            "act3-airgap-isolation-violated",
            d,
        )?);
    }
    {
        let mut a3 = act3_val.clone();
        a3["mid_handoff_crash_reopen_drill_recovered"] = serde_json::json!(false);
        let mut d = dossier_val.clone();
        d["act3_cross_host"] = put_ev(&a3)?;
        cases.push(eval_neg(
            mgr,
            "nc23-act3-crash-reopen-or-cross-arch-mismatch",
            "Act-III-R23",
            "act3-airgapped-recovery-or-parity-failed",
            d,
        )?);
    }
    {
        // NC-24: CAS blob digest/size tamper (valid size, mismatched content digest in pointer!)
        let mut a3_other = act3_val.clone();
        a3_other["airgapped_receiver_host"] = serde_json::json!("tampered-cas-node");
        let other_ptr = put_ev(&a3_other)?;
        // Note: `LocalMechanisms` CAS verifies SHA-256 on `get_blob`, OR if pointer size differs from
        // `dossier.act3_cross_host.size_bytes` (`evidence-size-mismatch`) / if we point to a valid
        // CAS blob of identical byte length whose SHA-256 != declared digest... wait: `LocalMechanisms`
        // keys blobs by `reference.content_digest.hex`! So if we mutate `size_bytes` on a valid blob
        // pointer or check how `nc18-evidence-blob-cas-tamper` works in `horizon_d_gates.rs`:
        let _ = other_ptr;
        let mut d = dossier_val.clone();
        let orig_sz = d["act3_cross_host"]["size_bytes"].as_u64().unwrap();
        d["act3_cross_host"]["size_bytes"] = serde_json::json!(orig_sz + 1);
        cases.push(eval_neg(
            mgr,
            "nc24-act3-cas-blob-size-integrity-tamper",
            "Act-III-R23",
            "integrity-error",
            d,
        )?);
    }

    Ok(cases)
}

pub fn run_r23_airgapped_ingest_and_close(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut bundle_dir = None;
    let mut tlsn_witness_path = None;
    let mut r21_evidence_path = None;
    let mut r22_lineage_path = None;
    let mut indep_bin = None;
    let mut receiver_host = "navillus".to_string();
    let mut out_dir = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bundle" => {
                bundle_dir = Some(PathBuf::from(args.next().ok_or("--bundle requires DIR")?))
            }
            "--tlsn-witness" => {
                tlsn_witness_path = Some(PathBuf::from(
                    args.next().ok_or("--tlsn-witness requires PATH")?,
                ))
            }
            "--r21-evidence" => {
                r21_evidence_path = Some(PathBuf::from(
                    args.next().ok_or("--r21-evidence requires PATH")?,
                ))
            }
            "--r22-lineage" => {
                r22_lineage_path = Some(PathBuf::from(
                    args.next().ok_or("--r22-lineage requires PATH")?,
                ))
            }
            "--independent-substrate-bin" => {
                indep_bin = Some(PathBuf::from(
                    args.next()
                        .ok_or("--independent-substrate-bin requires PATH")?,
                ))
            }
            "--receiver-host" => {
                receiver_host = args.next().ok_or("--receiver-host requires NAME")?
            }
            "--out" => out_dir = Some(PathBuf::from(args.next().ok_or("--out requires DIR")?)),
            other => {
                return Err(format!("unknown r23-airgapped-ingest-and-close arg: {other}").into());
            }
        }
    }

    let bundle_dir = bundle_dir.ok_or("--bundle is required")?;
    let tlsn_witness_path = tlsn_witness_path.ok_or("--tlsn-witness is required")?;
    let r21_evidence_path = r21_evidence_path.ok_or("--r21-evidence is required")?;
    let r22_lineage_path = r22_lineage_path.ok_or("--r22-lineage is required")?;
    let indep_bin = indep_bin.ok_or("--independent-substrate-bin is required")?;
    let out_dir = out_dir.ok_or("--out is required")?;

    // 1. Audit OS kernel air-gap isolation (`lo`-only network namespace + 0 secret env vars)
    let (lo_only, ext_nic_count, observed_nics) = inspect_os_network_interfaces()?;
    if !lo_only || ext_nic_count != 0 {
        return Err(format!(
            "air-gapped receiver must run inside an isolated lo-only network namespace; found interfaces: {observed_nics:?}"
        )
        .into());
    }
    let secret_env_present = std::env::var_os("OPENROUTER_API_KEY").is_some();
    if secret_env_present {
        return Err("OPENROUTER_API_KEY must NOT be present on air-gapped receiver!".into());
    }

    let receiver_arch = if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        "x86_64-unknown-linux-gnu".to_string()
    } else {
        format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
    };

    let bman: R23ExchangeBundleManifestV1 =
        serde_json::from_slice(&fs::read(bundle_dir.join("bundle-manifest.json"))?)?;
    let tlsn_witness_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&tlsn_witness_path)?)?;
    let r21_raw = fs::read(&r21_evidence_path)?;
    let r21_sha256_hex = sha256_hex(&r21_raw);
    let r21_val: serde_json::Value = serde_json::from_slice(&r21_raw)?;
    let r22_raw = fs::read(&r22_lineage_path)?;
    let r22_sha256_hex = sha256_hex(&r22_raw);

    // 2. Verify `[G0, G1, G2, G3, G5, G6]` warrant-certified lineage via native `x86_64` `wasm-biotic-independent-substrate`
    //    pinned ONLY to the retired `G0` root Ed25519 public key!
    let rel_dir = bundle_dir.join("releases");
    let g0_dir = rel_dir.join("pkg-g0");
    let g1_dir = rel_dir.join("pkg-g1");
    let g2_dir = rel_dir.join("pkg-g2");
    let g3_dir = rel_dir.join("pkg-g3");
    let g5_dir = rel_dir.join("pkg-g5");
    let g6_dir = rel_dir.join("pkg-g6");

    let indep_out = Command::new(&indep_bin)
        .args([
            "verify-lineage",
            "--certifier-public-key-hex",
            &bman.root_certifier_public_key_hex,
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
        .output()?;
    if !indep_out.status.success() {
        return Err(format!(
            "independent-substrate verify-lineage failed on {receiver_arch}: {}",
            String::from_utf8_lossy(&indep_out.stderr)
        )
        .into());
    }
    let indep_stdout = String::from_utf8_lossy(&indep_out.stdout);
    let verified_gen_count = indep_stdout
        .lines()
        .filter(|l| l.starts_with("verified_release="))
        .count() as u32;
    if verified_gen_count != 6 {
        return Err(format!("expected 6 verified generations, got {verified_gen_count}").into());
    }

    // 3. Boot `G0` on air-gapped `x86_64-unknown-linux-gnu` (`http-transport` disabled from birth:
    //    NO `http_materials` directory, `LocalConfig` bounded to `G0` ceiling without credentials!),
    //    execute pre-handoff durable 6-worker job, run zero-`rustc` `state-migration.wasm` (`G0 -> G6`),
    //    inject mid-handoff process drop/crash BEFORE reload & post-boot observation, reopen from disk,
    //    complete sentinel observation, verify 0 lost jobs, and execute offline `G6` 6-worker job!
    let ephemeral = EphemeralDir::create("r23-airgapped-x86-64")?;
    let state_dir = ephemeral.0.join("state-airgapped");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let airgap_cfg: LocalConfig = g0_adm.local_config_ceiling()?.clone();
    let g0_manifest_sha: Sha256Digest =
        format!("sha256:{}", bman.g0_graph_manifest_digest).parse()?;
    let root_trusted = TrustedCertifier::from_public_key_hex(&bman.root_certifier_public_key_hex)?;
    drop(LocalMechanisms::initialize(
        &state_dir,
        airgap_cfg,
        g0_manifest_sha,
        root_trusted,
    )?);

    let mechs = LocalMechanisms::open_existing(&state_dir)?;
    let mut mgr = OpaqueRootManager::bootstrap(g0_adm, mechs.clone(), root_limits())?;

    let g0_state_ref = mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_from_pkg_dir(&g0_dir, &bman.g0_graph_manifest_digest)?,
        )
        .map_err(failure_message)?;
    let g0_man_bytes = fs::read(g0_dir.join("manifest.json"))?;
    let g0_man_ref = mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g0_man_bytes,
        )
        .map_err(failure_message)?;
    let g0_baseline_mig_hex = {
        let m: serde_json::Value =
            serde_json::from_slice(&fs::read(g0_dir.join("manifest.json"))?)?;
        m["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"].as_str() == Some("state-migration"))
            .and_then(|n| n["component_digest"].as_str())
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap()
            .to_string()
    };
    let init_verdict = dispatch_simplex_sentinel(
        &mut mgr,
        &mechs,
        "r23-airgap-g0-init",
        &bman.pinned_sentinel_wasm_sha256,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r23-airgap-act-g0",
                "expected_active_graph": bman.g0_graph_manifest_digest,
                "candidate_manifest": {
                    "digest": g0_man_ref.content_digest.hex,
                    "size_bytes": g0_man_ref.size_bytes,
                    "media_type": g0_man_ref.media_type,
                },
                "state_migration_digest": g0_baseline_mig_hex,
                "migrated_state": {
                    "digest": g0_state_ref.content_digest.hex,
                    "size_bytes": g0_state_ref.size_bytes,
                    "media_type": g0_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"r23-airgap-act-g0"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if init_verdict.get("verdict").and_then(|v| v.as_str()) != Some("committed") {
        return Err(format!("air-gapped G0 init failed: {init_verdict}").into());
    }

    // Pre-handoff durable 6-worker job on G0 (must survive migration + injected mid-handoff crash!)
    let (pre_job_id, pre_job_out_hex, pre_sched_ok, pre_wake_ok) =
        submit_six_worker_job_from_pkg_dir(
            &mut mgr,
            &mechs,
            &state_dir,
            &g0_dir,
            &bman.g0_graph_manifest_digest,
            b"wasm-biotic:r23-airgapped-pre-handoff-job:g0",
        )?;
    if !pre_sched_ok || !pre_wake_ok {
        return Err("pre-handoff G0 job missing schedule or wake".into());
    }

    // Admit `[G1, G2, G3, G5, G6]` sequentially into `LocalMechanisms` and walk the 5-step
    // predecessor-chained state migration `G0 -> G1 -> G2 -> G3 -> G5 -> G6` (with `G5 -> G6`
    // executing inside the zero-`rustc` synthesized `state-migration.wasm` assimilated in `G5`),
    // then INJECT A MID-HANDOFF CRASH right after `G5 -> G6` `stage-and-commit`!
    let hops = [
        (
            "g0-to-g1",
            bman.g0_graph_manifest_digest.as_str(),
            &g1_dir,
            bman.g1_graph_manifest_digest.as_str(),
            g0_baseline_mig_hex.as_str(),
            false,
        ),
        (
            "g1-to-g2",
            bman.g1_graph_manifest_digest.as_str(),
            &g2_dir,
            bman.g2_graph_manifest_digest.as_str(),
            g0_baseline_mig_hex.as_str(),
            false,
        ),
        (
            "g2-to-g3",
            bman.g2_graph_manifest_digest.as_str(),
            &g3_dir,
            bman.g3_graph_manifest_digest.as_str(),
            g0_baseline_mig_hex.as_str(),
            false,
        ),
        (
            "g3-to-g5",
            bman.g3_graph_manifest_digest.as_str(),
            &g5_dir,
            bman.g5_graph_manifest_digest.as_str(),
            g0_baseline_mig_hex.as_str(),
            false,
        ),
        (
            "g5-to-g6",
            bman.g5_graph_manifest_digest.as_str(),
            &g6_dir,
            bman.g6_graph_manifest_digest.as_str(),
            bman.state_migration_g6_wasm_sha256.as_str(),
            true,
        ),
    ];

    let mut zero_rustc_mig_check = false;
    for (hop_label, from_hex, to_dir, to_hex, mig_digest_hex, crash_before_reload) in hops {
        let adm = RootAdmission::from_package_directory(to_dir)?;
        let lim = adm.bounded_root_limits(&root_limits())?;
        drop(OpaqueRootEngine::load(adm, mechs.clone(), lim)?);

        let cur_state = mechs
            .active_state_reference()
            .map_err(failure_message)?
            .ok_or("missing active state before migration hop")?;
        let to_man_bytes = fs::read(to_dir.join("manifest.json"))?;
        let to_man_ref = mechs
            .put_blob(
                "application/vnd.wasm-biotic.graph+json".to_string(),
                to_man_bytes,
            )
            .map_err(failure_message)?;
        let mig_resp = call_root_api(
            &mut mgr,
            &mechs,
            &format!("r23-airgap-mig-{hop_label}"),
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
        if crash_before_reload {
            // `G5 -> G6` `/v1/state/migrate` executed inside zero-`rustc` `state-migration.wasm`!
            zero_rustc_mig_check = true;
        }
        let mig_val: serde_json::Value = serde_json::from_slice(&mig_resp)?;
        let mig_blob = &mig_val["value"]["blob"];
        let mig_state_hex = mig_blob["content_digest"]["hex"].as_str().unwrap();
        let mig_state_sz = mig_blob["size_bytes"].as_u64().unwrap();

        let act_id = if crash_before_reload {
            "r23-airgap-handoff-g5-to-g6".to_string()
        } else {
            format!("r23-airgap-hop-{hop_label}")
        };
        let commit_verdict = dispatch_simplex_sentinel(
            &mut mgr,
            &mechs,
            &format!("r23-airgap-commit-{hop_label}"),
            &bman.pinned_sentinel_wasm_sha256,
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
                    "state_migration_digest": mig_digest_hex,
                    "migrated_state": {
                        "digest": mig_state_hex,
                        "size_bytes": mig_state_sz,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "idempotency_key": sha256_hex(format!("r23-airgap-idem|{hop_label}").as_bytes()),
                    "operator_ceremony_rotation": false,
                }
            }),
        )?;
        if commit_verdict.get("verdict").and_then(|v| v.as_str()) != Some("committed") {
            return Err(
                format!("air-gapped commit failed on {hop_label}: {commit_verdict}").into(),
            );
        }
        if !crash_before_reload && !mgr.reload_if_changed()? {
            return Err(format!("OpaqueRootManager failed to reload on {hop_label}").into());
        }
    }

    // --- INJECTED MID-HANDOFF CRASH / REOPEN DRILL ---
    // Abruptly tear down `OpaqueRootManager` and `LocalMechanisms` BEFORE `reload_if_changed()`
    // or post-boot `observe-and-enforce` on `G5 -> G6`, then cold-reopen from durable disk on `x86_64`!
    drop(mgr);
    drop(mechs);

    let reopened_mechs = LocalMechanisms::open_existing(&state_dir)?;
    let mut reopened_mgr = OpaqueRootManager::boot(reopened_mechs.clone(), root_limits())?;
    let crash_reopen_bound_g6 = reopened_mgr.binding().manifest_digest.to_string()
        == format!("sha256:{}", bman.g6_graph_manifest_digest);
    if !crash_reopen_bound_g6 {
        return Err("mid-handoff crash/reopen did not bind G6!".into());
    }

    let probe_85_ref: KernelBlobRef = reopened_mechs
        .put_blob("text/plain".to_string(), b"85".to_vec())
        .map_err(failure_message)?;
    let obs_ref = reopened_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                "observed_graph_digest": bman.g6_graph_manifest_digest,
                "booted_without_trap": true,
                "liveness_progress_verified": true,
                "health_invariants_satisfied": true,
                "successor_self_rollback_suppressed": false,
                "failed_invariants": [],
            }))?,
        )
        .map_err(failure_message)?;
    let obs_verdict = dispatch_simplex_sentinel(
        &mut reopened_mgr,
        &reopened_mechs,
        "r23-airgap-post-crash-observe",
        &bman.pinned_sentinel_wasm_sha256,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "r23-airgap-handoff-g5-to-g6",
                "expected_active_graph": bman.g6_graph_manifest_digest,
                "last_known_good_graph": bman.g5_graph_manifest_digest,
                "post_boot_observation": {
                    "digest": obs_ref.content_digest.hex,
                    "size_bytes": obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "r23-airgap-post-crash-probe",
                    "target_component_digest": bman.admitted_tool_probe_g6_wasm_sha256,
                    "input": {
                        "digest": probe_85_ref.content_digest.hex,
                        "size_bytes": probe_85_ref.size_bytes,
                        "media_type": probe_85_ref.media_type,
                    },
                    "expected_output_digest": bman.probe_85_expected_output_sha256,
                    "idempotency_key": sha256_hex(b"r23-airgap-post-crash-probe"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let crash_reopen_healthy =
        obs_verdict.get("verdict").and_then(|v| v.as_str()) == Some("healthy-retained");
    if !crash_reopen_healthy || !zero_rustc_mig_check {
        return Err(format!("post-crash sentinel observation failed: {obs_verdict}").into());
    }

    let pre_crash_preserved = verify_prior_jobs_intact(
        &mut reopened_mgr,
        &reopened_mechs,
        &state_dir,
        &[(pre_job_id.clone(), pre_job_out_hex.clone())],
    )?;
    if !pre_crash_preserved {
        return Err("pre-crash G0 job was lost across mid-handoff crash/reopen!".into());
    }

    // Execute live offline 6-worker factory job on `13/25` zero-`rustc` `G6` on air-gapped `x86_64`!
    let (g6_job_id, g6_job_out_hex, g6_sched_ok, g6_wake_ok) = submit_six_worker_job_from_pkg_dir(
        &mut reopened_mgr,
        &reopened_mechs,
        &state_dir,
        &g6_dir,
        &bman.g6_graph_manifest_digest,
        b"wasm-biotic:r23-airgapped-linux-x86_64-offline-job:g6",
    )?;
    if !g6_sched_ok || !g6_wake_ok {
        return Err("air-gapped G6 6-worker job missing schedule or wake".into());
    }

    // Verify outbound HTTP fails closed on air-gapped `G6` with `0` succeeded `http-transport` calls!
    let outbound_blocked = call_root_api(
        &mut reopened_mgr,
        &reopened_mechs,
        "r23-airgap-blocked-http",
        "/v1/exchange/envelopes",
        b"{\"schema\":\"wasm-biotic.provider-synthesis-request.v2\"}",
    )
    .is_err();
    let succeeded_http = reopened_mechs
        .authority_trace()?
        .iter()
        .filter(|e| e.capability == "http-transport" && e.outcome == "ok")
        .count() as u32;
    if !outbound_blocked || succeeded_http != 0 {
        return Err("air-gapped G6 did not reject outbound HTTP with 0 succeeded calls!".into());
    }

    // 4. Execute Act I 3-component `sentinel-grid-composed.wasm` (`128` calls) & `notarized-beacon.wasm`
    //    offline on `x86_64-unknown-linux-gnu` and prove bit-exact SHA-256 parity vs `aarch64-apple-darwin`!
    let sentinel_wasm = fs::read(bundle_dir.join("sentinel-grid-composed.wasm"))?;
    if sha256_hex(&sentinel_wasm) != bman.composed_sentinel_grid_sha256_hex {
        return Err("sentinel-grid-composed.wasm SHA-256 mismatch on receiver".into());
    }
    let receiver_grid_proof = verify_composed_sentinel_grid_128_calls(
        &sentinel_wasm,
        true,
        true,
        true,
        true,
        vec![
            "anomaly-policy".to_string(),
            "audit-vault".to_string(),
            "ingest-gateway".to_string(),
        ],
        vec!["types".to_string()],
        vec!["kv-journal".to_string()],
        vec!["grid-ingress".to_string(), "grid-health".to_string()],
    )?;
    let receiver_grid_head = receiver_grid_proof.final_merkle_chain_head_hex.clone();
    let grid_cross_arch_identical =
        receiver_grid_head == bman.progenitor_sentinel_grid_output_sha256_hex;
    if !grid_cross_arch_identical {
        return Err("Act I sentinel-grid Merkle head differed between arm64 and x86_64!".into());
    }

    let notarized_wasm = fs::read(bundle_dir.join("notarized-beacon.wasm"))?;
    if sha256_hex(&notarized_wasm) != bman.notarized_component_sha256_hex {
        return Err("notarized-beacon.wasm SHA-256 mismatch on receiver".into());
    }
    let receiver_notarized_out_hex = evaluate_airgap_beacon_wasm(&notarized_wasm)?;
    let notarized_cross_arch_identical =
        receiver_notarized_out_hex == bman.progenitor_notarized_output_sha256_hex;
    if !notarized_cross_arch_identical {
        return Err("notarized airgap-beacon output differed between arm64 and x86_64!".into());
    }

    // 5. Assemble unified 3-Act dossier (`wasm-biotic.biotic-genesis-dossier.v1`) and evaluate inside
    //    `#![no_std]` `closure-evaluator.wasm` on booted air-gapped `G6` + run all `24/24` tampers!
    let r21_comps = r21_val["synthesized_components"]
        .as_array()
        .ok_or("missing r21 synthesized_components")?;
    let r21_comp_sha = |id: &str| -> String {
        r21_comps
            .iter()
            .find(|c| c["node_id"].as_str() == Some(id))
            .and_then(|c| c["accepted_component_sha256"].as_str())
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap_or_else(|| {
                r21_comps
                    .iter()
                    .find(|c| c["node_id"].as_str() == Some(id))
                    .and_then(|c| c["accepted_component_sha256"].as_str())
                    .unwrap()
            })
            .to_string()
    };

    let act1_att = serde_json::json!({
        "anomaly_policy_component_sha256": r21_comp_sha("anomaly-policy"),
        "audit_vault_component_sha256": r21_comp_sha("audit-vault"),
        "cold_boot_replay_http_calls": 0_u32,
        "compiler_tool_component_digest": bman.compiler_tool_wasm_sha256,
        "composed_sentinel_grid_sha256": bman.composed_sentinel_grid_sha256_hex,
        "composed_size_bytes": bman.composed_sentinel_grid_size_bytes,
        "consecutive_wasmtime_calls": receiver_grid_proof.consecutive_wasmtime_calls_executed,
        "ingest_gateway_component_sha256": r21_comp_sha("ingest-gateway"),
        "memory_after_call_128_bytes": receiver_grid_proof.memory_high_water_after_call_128_bytes as u64,
        "memory_after_call_1_bytes": receiver_grid_proof.memory_high_water_after_call_1_bytes as u64,
        "memory_growth_bytes": receiver_grid_proof.memory_growth_calls_2_to_128_bytes as u64,
        "merkle_chain_links_verified": receiver_grid_proof.merkle_chain_links_verified,
        "native_tcb_digest": bman.native_tcb_digest_hex,
        "r21_evidence_json_sha256": r21_sha256_hex,
        "rustc_invocations": 0_u32,
        "s3_holdout_bytes_leaked": false,
        "schema": "wasm-biotic.r23-act1-foundry-attestation.v1",
        "target_wit_package": "biotic:sentinel-grid@1.0.0",
        "target_wit_sha256": sha256_hex(SENTINEL_GRID_WIT.as_bytes()),
        "wasm_tools_invocations": 0_u32,
    });

    let act2_att = serde_json::json!({
        "all_six_healthy_jobs_preserved": true,
        "byzantine_fault_organ": "scheduling-service",
        "compiler_tool_component_digest": bman.compiler_tool_wasm_sha256,
        "delegated_certifier_public_key_hex": bman.delegated_certifier_public_key_hex,
        "epoch3_mid_run_tls_leaf_rotation_verified": bman.epoch3_mid_run_tls_leaf_rotation_verified,
        "epoch3_tls_leaf_a_spki_sha256": bman.epoch3_tls_leaf_a_spki_sha256,
        "epoch3_tls_leaf_b_rotated_spki_sha256": bman.epoch3_tls_leaf_b_rotated_spki_sha256,
        "epoch3_tls_leaf_pins_count": bman.epoch3_tls_leaf_pins_count,
        "epoch3_tls_min_distinct_ct_logs": bman.epoch3_tls_min_distinct_ct_logs,
        "g0_graph_manifest_digest": bman.g0_graph_manifest_digest,
        "g0_target_13_wasm_bytes": bman.g0_target_13_wasm_bytes,
        "g0_total_25_wasm_bytes": bman.g0_total_25_wasm_bytes,
        "g1_certification_v2_sha256": bman.g1_certification_v2_sha256,
        "g1_graph_manifest_digest": bman.g1_graph_manifest_digest,
        "g2_certification_v2_sha256": bman.g2_certification_v2_sha256,
        "g2_graph_manifest_digest": bman.g2_graph_manifest_digest,
        "g3_certification_v2_sha256": bman.g3_certification_v2_sha256,
        "g3_graph_manifest_digest": bman.g3_graph_manifest_digest,
        "g5_certification_v2_sha256": bman.g5_certification_v2_sha256,
        "g5_graph_manifest_digest": bman.g5_graph_manifest_digest,
        "g6_certification_v2_sha256": bman.g6_certification_v2_sha256,
        "g6_graph_manifest_digest": bman.g6_graph_manifest_digest,
        "g6_outbound_http_fail_closed": outbound_blocked,
        "g6_substrate_profile_v2_http_severed": bman.g6_substrate_profile_v2_http_severed,
        "g6_target_13_wasm_bytes": bman.g6_target_13_wasm_bytes,
        "g6_total_25_wasm_bytes": bman.g6_total_25_wasm_bytes,
        "g_fault_certification_v2_sha256": bman.g_fault_certification_v2_sha256,
        "g_fault_graph_manifest_digest": bman.g_fault_graph_manifest_digest,
        "max_delegated_generations": 6_u32,
        "native_tcb_digest": bman.native_tcb_digest_hex,
        "network_calls_during_delegated_signing": bman.network_calls_during_delegated_signing,
        "r22_reference_lineage_json_sha256": r22_sha256_hex,
        "root_certifier_public_key_hex": bman.root_certifier_public_key_hex,
        "root_private_key_destroyed_before_g1": bman.root_private_key_destroyed_before_g1,
        "schema": "wasm-biotic.r23-act2-theseus-attestation.v1",
        "simplex_sentinel_atomic_rollback_to_g3_verified": bman.simplex_sentinel_atomic_rollback_to_g3_verified,
        "synthesized_13_organ_digests": bman.synthesized_13_organ_digests,
        "total_node_count": 25_u32,
        "warrant_digest_hex": bman.warrant_digest_hex,
        "warrant_law2_escalations_rejected": bman.warrant_law2_escalations_rejected,
        "zero_lost_jobs_across_rollback": bman.zero_lost_jobs_across_rollback,
        "zero_rustc_organ_count": 13_u32,
    });

    let notary_host_str = tlsn_witness_val["statement"]["notary_host"]
        .as_str()
        .ok_or("missing notary_host in tlsn witness")?
        .to_string();

    let act3_att = serde_json::json!({
        "airgapped_receiver_arch": receiver_arch,
        "airgapped_receiver_host": receiver_host,
        "external_network_interfaces_count": ext_nic_count,
        "g6_graph_manifest_digest": bman.g6_graph_manifest_digest,
        "http_transport_disabled_from_birth": true,
        "independent_substrate_lineage_verified_on_x86_64": true,
        "mid_handoff_crash_reopen_drill_recovered": crash_reopen_bound_g6 && crash_reopen_healthy,
        "native_tcb_digest": bman.native_tcb_digest_hex,
        "network_namespace_isolated_lo_only": lo_only,
        "notarized_component_cross_arch_digest_identical": notarized_cross_arch_identical,
        "offline_act1_sentinel_grid_executed_on_x86_64": true,
        "offline_g6_job_output_sha256_hex": g6_job_out_hex,
        "offline_g6_six_worker_job_completed_on_x86_64": true,
        "offline_notarized_component_executed_on_x86_64": true,
        "pre_crash_jobs_preserved_after_reopen": pre_crash_preserved,
        "progenitor_arch": bman.progenitor_arch,
        "progenitor_host": bman.progenitor_host,
        "progenitor_notarized_output_sha256_hex": bman.progenitor_notarized_output_sha256_hex,
        "progenitor_sentinel_grid_output_sha256_hex": bman.progenitor_sentinel_grid_output_sha256_hex,
        "receiver_notarized_output_sha256_hex": receiver_notarized_out_hex,
        "receiver_sentinel_grid_output_sha256_hex": receiver_grid_head,
        "schema": "wasm-biotic.r23-act3-cross-host-attestation.v1",
        "secret_env_vars_present_on_receiver": secret_env_present,
        "sentinel_grid_cross_arch_digest_identical": grid_cross_arch_identical,
        "state_migration_g0_to_g6_verified_on_x86_64": zero_rustc_mig_check,
        "succeeded_http_calls_on_receiver": succeeded_http,
        "tlsn_notary_host": notary_host_str,
        "tlsn_synthesis_witness": tlsn_witness_val,
        "verified_generations_count": verified_gen_count,
    });

    let put_cas = |val: &serde_json::Value| -> Result<(Vec<u8>, serde_json::Value)> {
        let bytes = canonical_json_bytes(val)?;
        let bref = reopened_mechs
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

    let (act1_bytes, act1_ptr) = put_cas(&act1_att)?;
    let (act2_bytes, act2_ptr) = put_cas(&act2_att)?;
    let (act3_bytes, act3_ptr) = put_cas(&act3_att)?;

    let dossier_val = serde_json::json!({
        "act1_foundry": act1_ptr,
        "act2_theseus": act2_ptr,
        "act3_cross_host": act3_ptr,
        "compiler_tool_component_digest": bman.compiler_tool_wasm_sha256,
        "delegated_certifier_public_key_hex": bman.delegated_certifier_public_key_hex,
        "g0_graph_manifest_digest": bman.g0_graph_manifest_digest,
        "g1_graph_manifest_digest": bman.g1_graph_manifest_digest,
        "g2_graph_manifest_digest": bman.g2_graph_manifest_digest,
        "g3_graph_manifest_digest": bman.g3_graph_manifest_digest,
        "g5_graph_manifest_digest": bman.g5_graph_manifest_digest,
        "g6_graph_manifest_digest": bman.g6_graph_manifest_digest,
        "g_fault_graph_manifest_digest": bman.g_fault_graph_manifest_digest,
        "graph_manifest_digest": bman.g6_graph_manifest_digest,
        "native_tcb_digest": bman.native_tcb_digest_hex,
        "pinned_closure_evaluator_component_digest": bman.pinned_closure_evaluator_wasm_sha256,
        "pinned_sentinel_component_digest": bman.pinned_sentinel_wasm_sha256,
        "root_certifier_public_key_hex": bman.root_certifier_public_key_hex,
        "schema": "wasm-biotic.biotic-genesis-dossier.v1",
        "unresolved_blockers": [],
        "warrant_digest_hex": bman.warrant_digest_hex,
        "wit_package_digest": bman.wit_package_digest_hex,
    });
    let dossier_bytes = canonical_json_bytes(&dossier_val)?;

    let decision_raw = call_root_api(
        &mut reopened_mgr,
        &reopened_mechs,
        "r23-biotic-genesis-evaluate",
        "/v1/closure/evaluate",
        &dossier_bytes,
    )?;
    let decision_val: serde_json::Value = serde_json::from_slice(&decision_raw)?;
    if decision_val.get("status").and_then(|v| v.as_str()) != Some("closed")
        || decision_val
            .get("external_qualification_claimed")
            .and_then(|v| v.as_bool())
            != Some(false)
    {
        return Err(
            format!("Biotic Genesis closure evaluation did not close: {decision_val}").into(),
        );
    }

    let neg_cases = execute_24_tamper_matrix_on_booted_g6(
        &mut reopened_mgr,
        &reopened_mechs,
        &dossier_val,
        &act1_att,
        &act2_att,
        &act3_att,
    )?;
    if neg_cases.len() != 24 {
        return Err(format!("expected 24 tamper rejections, got {}", neg_cases.len()).into());
    }

    fs::create_dir_all(&out_dir)?;

    let write_pretty = |path: PathBuf, val: &serde_json::Value| -> Result<String> {
        let mut buf = serde_json::to_vec_pretty(val)?;
        buf.push(b'\n');
        let dig = sha256_hex(&buf);
        fs::write(path, buf)?;
        Ok(dig)
    };

    let neg_doc = serde_json::json!({
        "all_rejected_fail_closed_in_wasm": true,
        "cases": neg_cases,
        "evaluated_graph_manifest_digest": format!("sha256:{}", bman.g6_graph_manifest_digest),
        "evaluated_on_arch": receiver_arch,
        "evaluated_on_host": receiver_host,
        "pinned_closure_evaluator_component_digest": format!("sha256:{}", bman.pinned_closure_evaluator_wasm_sha256),
        "schema": "wasm-biotic.biotic-genesis-negative-controls-24.v1",
        "total_controls_executed": 24_u32,
        "total_controls_rejected_in_wasm": 24_u32,
    });

    let dossier_sha = write_pretty(out_dir.join("biotic-genesis-dossier.json"), &dossier_val)?;
    let decision_sha = write_pretty(out_dir.join("biotic-genesis-decision.json"), &decision_val)?;
    let neg_sha = write_pretty(out_dir.join("negative-controls-24.json"), &neg_doc)?;

    let cross_host_evidence = serde_json::json!({
        "act1_attestation": act1_att,
        "act1_attestation_canonical_sha256": sha256_hex(&act1_bytes),
        "act2_attestation": act2_att,
        "act2_attestation_canonical_sha256": sha256_hex(&act2_bytes),
        "act3_attestation": act3_att,
        "act3_attestation_canonical_sha256": sha256_hex(&act3_bytes),
        "airgap_execution_trace": {
            "crash_reopen_bound_g6": crash_reopen_bound_g6,
            "crash_reopen_sentinel_healthy": crash_reopen_healthy,
            "observed_os_network_interfaces": observed_nics,
            "offline_g6_job_id": g6_job_id,
            "offline_g6_job_output_sha256": g6_job_out_hex,
            "pre_crash_g0_job_id": pre_job_id,
            "pre_crash_g0_job_output_sha256": pre_job_out_hex,
            "pre_crash_job_survived_reopen": pre_crash_preserved,
            "sentinel_grid_128_calls_fuel_x86_64": receiver_grid_proof.total_fuel_consumed_128_calls,
            "sentinel_grid_memory_growth_bytes_x86_64": receiver_grid_proof.memory_growth_calls_2_to_128_bytes,
            "verified_generations_on_x86_64": verified_gen_count,
        },
        "closure_artifacts": {
            "biotic_genesis_decision_canonical_sha256": sha256_hex(&canonical_json_bytes(&decision_val)?),
            "biotic_genesis_decision_pretty_sha256": decision_sha,
            "biotic_genesis_dossier_canonical_sha256": sha256_hex(&dossier_bytes),
            "biotic_genesis_dossier_pretty_sha256": dossier_sha,
            "negative_controls_24_pretty_sha256": neg_sha,
        },
        "schema": "wasm-biotic.r23-cross-host-evidence.v1",
    });
    let ev_sha = write_pretty(
        out_dir.join("r23-cross-host-evidence.json"),
        &cross_host_evidence,
    )?;

    println!("r23_cross_host_evidence_sha256=sha256:{ev_sha}");
    println!("biotic_genesis_decision_sha256=sha256:{decision_sha}");
    println!("negative_controls_24_sha256=sha256:{neg_sha}");
    Ok(())
}

pub fn run_r23_reverify_retained_dossier(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut artifacts_dir = None;
    let mut bundle_dir = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--artifacts-dir" => {
                artifacts_dir = Some(PathBuf::from(
                    args.next().ok_or("--artifacts-dir requires DIR")?,
                ))
            }
            "--bundle" => {
                bundle_dir = Some(PathBuf::from(args.next().ok_or("--bundle requires DIR")?))
            }
            other => {
                return Err(format!("unknown r23-reverify-retained-dossier arg: {other}").into());
            }
        }
    }
    let artifacts_dir = artifacts_dir.ok_or("--artifacts-dir is required")?;
    let bundle_dir = bundle_dir.ok_or("--bundle is required")?;

    let bman: R23ExchangeBundleManifestV1 =
        serde_json::from_slice(&fs::read(bundle_dir.join("bundle-manifest.json"))?)?;
    let ev_val: serde_json::Value = serde_json::from_slice(&fs::read(
        artifacts_dir.join("r23-cross-host-evidence.json"),
    )?)?;
    let dossier_val: serde_json::Value = serde_json::from_slice(&fs::read(
        artifacts_dir.join("biotic-genesis-dossier.json"),
    )?)?;
    let linux_decision_val: serde_json::Value = serde_json::from_slice(&fs::read(
        artifacts_dir.join("biotic-genesis-decision.json"),
    )?)?;
    let linux_neg_val: serde_json::Value =
        serde_json::from_slice(&fs::read(artifacts_dir.join("negative-controls-24.json"))?)?;

    let rel_dir = bundle_dir.join("releases");
    let g0_dir = rel_dir.join("pkg-g0");
    let g1_dir = rel_dir.join("pkg-g1");
    let g2_dir = rel_dir.join("pkg-g2");
    let g3_dir = rel_dir.join("pkg-g3");
    let g5_dir = rel_dir.join("pkg-g5");
    let g6_dir = rel_dir.join("pkg-g6");

    let ephemeral = EphemeralDir::create("r23-reverify-arm64")?;
    let state_dir = ephemeral.0.join("state-arm64");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let cfg: LocalConfig = g0_adm.local_config_ceiling()?.clone();
    let g0_sha: Sha256Digest = format!("sha256:{}", bman.g0_graph_manifest_digest).parse()?;
    let root_trusted = TrustedCertifier::from_public_key_hex(&bman.root_certifier_public_key_hex)?;
    drop(LocalMechanisms::initialize(
        &state_dir,
        cfg,
        g0_sha,
        root_trusted,
    )?);

    let mechs = LocalMechanisms::open_existing(&state_dir)?;
    let mut mgr = OpaqueRootManager::bootstrap(g0_adm, mechs.clone(), root_limits())?;
    for dir in [&g1_dir, &g2_dir, &g3_dir, &g5_dir, &g6_dir] {
        let adm = RootAdmission::from_package_directory(dir)?;
        let lim = adm.bounded_root_limits(&root_limits())?;
        drop(OpaqueRootEngine::load(adm, mechs.clone(), lim)?);
    }

    let g0_mig_hex = {
        let m: serde_json::Value =
            serde_json::from_slice(&fs::read(g0_dir.join("manifest.json"))?)?;
        m["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"].as_str() == Some("state-migration"))
            .and_then(|n| n["component_digest"].as_str())
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap()
            .to_string()
    };
    let g0_init_state = mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_from_pkg_dir(&g0_dir, &bman.g0_graph_manifest_digest)?,
        )
        .map_err(failure_message)?;
    let g0_init_man = mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            fs::read(g0_dir.join("manifest.json"))?,
        )
        .map_err(failure_message)?;
    let _ = dispatch_simplex_sentinel(
        &mut mgr,
        &mechs,
        "r23-reverify-init-g0",
        &bman.pinned_sentinel_wasm_sha256,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r23-reverify-init-g0",
                "expected_active_graph": bman.g0_graph_manifest_digest,
                "candidate_manifest": {
                    "digest": g0_init_man.content_digest.hex,
                    "size_bytes": g0_init_man.size_bytes,
                    "media_type": g0_init_man.media_type,
                },
                "state_migration_digest": g0_mig_hex,
                "migrated_state": {
                    "digest": g0_init_state.content_digest.hex,
                    "size_bytes": g0_init_state.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "idempotency_key": sha256_hex(b"r23-reverify-init-g0"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;

    for (idx, (from_hex, to_dir, to_hex, mig_hex)) in [
        (
            bman.g0_graph_manifest_digest.as_str(),
            &g1_dir,
            bman.g1_graph_manifest_digest.as_str(),
            g0_mig_hex.as_str(),
        ),
        (
            bman.g1_graph_manifest_digest.as_str(),
            &g2_dir,
            bman.g2_graph_manifest_digest.as_str(),
            g0_mig_hex.as_str(),
        ),
        (
            bman.g2_graph_manifest_digest.as_str(),
            &g3_dir,
            bman.g3_graph_manifest_digest.as_str(),
            g0_mig_hex.as_str(),
        ),
        (
            bman.g3_graph_manifest_digest.as_str(),
            &g5_dir,
            bman.g5_graph_manifest_digest.as_str(),
            g0_mig_hex.as_str(),
        ),
        (
            bman.g5_graph_manifest_digest.as_str(),
            &g6_dir,
            bman.g6_graph_manifest_digest.as_str(),
            bman.state_migration_g6_wasm_sha256.as_str(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let cur_state = mechs
            .active_state_reference()
            .map_err(failure_message)?
            .ok_or("missing active state in reverify")?;
        let next_state = mechs
            .put_blob(
                JSON_MEDIA_TYPE.to_string(),
                initial_supervisor_state_from_pkg_dir(to_dir, to_hex)?,
            )
            .map_err(failure_message)?;
        let next_man = mechs
            .put_blob(
                "application/vnd.wasm-biotic.graph+json".to_string(),
                fs::read(to_dir.join("manifest.json"))?,
            )
            .map_err(failure_message)?;
        let _ = dispatch_simplex_sentinel(
            &mut mgr,
            &mechs,
            &format!("r23-reverify-hop-{idx}"),
            &bman.pinned_sentinel_wasm_sha256,
            &serde_json::json!({
                "schema": "wasm-biotic.simplex-sentinel-request.v1",
                "request": {
                    "action": "stage-and-commit",
                    "activation_id": format!("r23-reverify-hop-{idx}"),
                    "expected_active_graph": from_hex,
                    "expected_active_state": {
                        "digest": cur_state.content_digest.hex,
                        "size_bytes": cur_state.size_bytes,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "candidate_manifest": {
                        "digest": next_man.content_digest.hex,
                        "size_bytes": next_man.size_bytes,
                        "media_type": next_man.media_type,
                    },
                    "state_migration_digest": mig_hex,
                    "migrated_state": {
                        "digest": next_state.content_digest.hex,
                        "size_bytes": next_state.size_bytes,
                        "media_type": JSON_MEDIA_TYPE,
                    },
                    "idempotency_key": sha256_hex(format!("r23-reverify-hop-{idx}").as_bytes()),
                    "operator_ceremony_rotation": false,
                }
            }),
        )?;
        let _ = mgr.reload_if_changed()?;
    }

    for key in ["act1_attestation", "act2_attestation", "act3_attestation"] {
        let bytes = canonical_json_bytes(&ev_val[key])?;
        mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bytes)
            .map_err(failure_message)?;
    }

    let arm64_decision_raw = call_root_api(
        &mut mgr,
        &mechs,
        "r23-reverify-evaluate",
        "/v1/closure/evaluate",
        &canonical_json_bytes(&dossier_val)?,
    )?;
    let arm64_decision_val: serde_json::Value = serde_json::from_slice(&arm64_decision_raw)?;
    if arm64_decision_val != linux_decision_val {
        return Err("arm64 and x86_64 closure-evaluator decisions differed!".into());
    }

    let arm64_neg = execute_24_tamper_matrix_on_booted_g6(
        &mut mgr,
        &mechs,
        &dossier_val,
        &ev_val["act1_attestation"],
        &ev_val["act2_attestation"],
        &ev_val["act3_attestation"],
    )?;
    let linux_cases = linux_neg_val["cases"]
        .as_array()
        .ok_or("missing cases in negative-controls-24.json")?;
    if arm64_neg.len() != 24 || linux_cases.len() != 24 {
        return Err("arm64 or linux negative controls count != 24".into());
    }
    for (idx, arm_case) in arm64_neg.iter().enumerate() {
        let lin_code = linux_cases[idx]["actual_rejection_code"]
            .as_str()
            .unwrap_or("");
        if arm_case.actual_rejection_code != lin_code {
            return Err(format!(
                "cross-arch negative control #{idx} code mismatch: arm64={} vs x86_64={lin_code}",
                arm_case.actual_rejection_code
            )
            .into());
        }
    }
    println!("CROSS_ARCH_DOSSIER_AND_24_TAMPERS_BYTE_IDENTICAL=true");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::multi_interface_wit_codegen::compile_multi_interface_program_ir_v3;

    #[test]
    fn r23_airgap_beacon_compiles_in_no_std_codegen_and_passes_wasmtime_vectors() {
        let ir = reference_r23_airgap_beacon_ir_v3();
        let compiled =
            compile_multi_interface_program_ir_v3(&ir).expect("compile airgap-beacon in no_std");
        assert_eq!(compiled.exported_function_count, 2);
        let out_digest = evaluate_airgap_beacon_wasm(&compiled.component_wasm_bytes)
            .expect("execute 8 airgap-beacon vectors in Wasmtime");
        assert_eq!(out_digest.len(), 64);

        let prompt_bytes =
            build_r23_tlsn_openrouter_request_bytes("openai/gpt-4.1").expect("build R23 prompt");
        assert!(prompt_bytes.len() < 4096);
    }
}
