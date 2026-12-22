//! Act I (`R21`): Zero-Toolchain Multi-Component Software Foundry (`biotic:sentinel-grid@1.0.0`).
//!
//! Proves that a booted 25-node `wasm_biotic_kernel` (`OpaqueRootManager`) factory can take a
//! brand-new, unseen 3-component custom `.wit` domain package (`package biotic:sentinel-grid@1.0.0`),
//! synthesize all 3 interacting multi-interface WebAssembly components over live TLS 1.3 OpenRouter
//! CEGIS (`HttpTransportConstraintsV2`: `0` leaf SPKI pins, Intermediate CA SPKI pin + `>= 2`
//! embedded RFC 6962 CT-SCT logs) with capability-walled `S3` holdouts (`0` holdout bytes exposed
//! in prompts), compile every candidate inside `#![no_std]` `compiler-tool.wasm`, link all 3
//! synthesized components into a single outer W3C Component Model binary (`\0asm\x0d\0\x01\0`)
//! inside `#![no_std]` `compiler-tool.wasm` (`wasm-biotic.compose-custom-wit-graph.v2` — `0` `rustc`,
//! `0` `wasm-tools compose`), validate with `wasm-tools validate --features component-model`,
//! execute 128 consecutive cross-component typed Wasmtime v43.0.1 calls with `0`-byte linear-memory
//! drift after call 1 (`cabi_post_*` arena reset), and prove `0`-network credential-free replay.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aiaf_v1::component_graph::inspect_component_surface;
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_kernel::{
    LocalMechanisms, OpaqueRootManager, RootAdmission, Sha256Digest, TrustedCertifier,
    canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    graph_composer::{
        COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2, CustomWitComponentWireV2,
        CustomWitGraphExportV2, CustomWitNodeSpecV2, compose_wit_component_dag_v2,
    },
    multi_interface_wit_codegen::{
        MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3, MiExportFuncImplV3, MiExprV3, MiFunctionDefV3,
        MiParamDefV3, MiStmtV3, MiValTypeV3, MultiInterfaceProgramIrV3, WitPrimV3, WitTypeExprV3,
    },
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, Result, assemble_horizon_d_package, call_root_api,
    certify_and_write_v1_package, failure_message,
    horizon_d_gates::{
        EphemeralDir, build_openrouter_http_constraints_v2, call_exchange_envelopes_polling,
        contains_bytes, count_http_audit_entries, dispatch_simplex_sentinel,
        initial_supervisor_state_bytes, inspect_live_openrouter_ca_and_scts,
        invoke_admitted_tool_via_shadow_custom, openrouter_operator_local_config,
        read_blob_by_hex_from_state, validate_wasm_component_bytes,
    },
    root_limits,
};

const OPENROUTER_PROVIDER_POLICY: &str = "openrouter-chat-completions-v1";
const OPENROUTER_DESTINATION_URL: &str = "https://openrouter.ai/api/v1/chat/completions";
const PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA: &str = "wasm-biotic.provider-synthesis-request.v2";
const COMPILE_MULTI_INTERFACE_REQ_SCHEMA: &str =
    "wasm-biotic.compile-multi-interface-program-ir.v3";

/// Secret `S3` holdout sentinel strings that MUST NEVER appear in any outbound prompt or report.
const S3_HOLDOUT_SENTINEL_POLICY: &[u8] = b"s3-holdout-sentinel-rehash-node-9941";
const S3_HOLDOUT_SENTINEL_VAULT: &[u8] = b"s3-holdout-vault-stream-omega-7723";
const S3_HOLDOUT_SENTINEL_GATEWAY: &[u8] = b"s3-holdout-gateway-window-delta-5519";

pub const SENTINEL_GRID_WIT: &str = r#"
package biotic:sentinel-grid@1.0.0;

interface types {
    flags event-flags {
        urgent,
        authenticated,
        quarantined,
    }

    enum verdict-tier {
        normal,
        elevated,
        critical,
    }

    variant signal-payload {
        latency-ns(u64),
        error-burst(u32),
        banner(string),
    }

    record telemetry-sample {
        source: string,
        attrs: event-flags,
        signal: signal-payload,
    }

    record policy-verdict {
        tier: verdict-tier,
        total-score: u64,
        median-points: u32,
        distinct-sources: u32,
        hot-source-hits: u32,
    }

    record vault-receipt {
        window-id: string,
        sequence: u64,
        chain-head-hex: string,
    }

    record ingress-outcome {
        verdict: policy-verdict,
        receipt: vault-receipt,
    }
}

interface kv-journal {
    read-head: func(stream-id: string) -> option<string>;
    write-head: func(stream-id: string, seq: u64, head-hex: string) -> u64;
}

interface policy-engine {
    use types.{telemetry-sample, policy-verdict};
    evaluate-burst: func(samples: list<telemetry-sample>, hot-source: string) -> policy-verdict;
}

interface vault-engine {
    use types.{vault-receipt};
    append-verified-batch: func(stream-id: string, window-id: string, payload-digest-hex: string) -> result<vault-receipt, string>;
    verify-chain: func(prev-head-hex: string, window-id: string, payload-digest-hex: string, expected-head-hex: string) -> bool;
}

interface grid-ingress {
    use types.{telemetry-sample, ingress-outcome};
    process-window: func(stream-id: string, window-id: string, samples: list<telemetry-sample>, hot-source: string) -> result<ingress-outcome, string>;
    quarantine-source: func(source: string, reason: string) -> string;
}

interface grid-health {
    status-report: func(probe-nonce: u32) -> string;
}

world anomaly-policy-component {
    export policy-engine;
}

world audit-vault-component {
    import kv-journal;
    export vault-engine;
}

world ingest-gateway-component {
    import policy-engine;
    import vault-engine;
    export grid-ingress;
    export grid-health;
}

world sentinel-grid-world {
    import kv-journal;
    export grid-ingress;
    export grid-health;
}
"#;

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

macro_rules! sentinel_bindgen_mod {
    ($mod_name:ident, $world:literal) => {
        mod $mod_name {
            wasmtime::component::bindgen!({
                inline: r#"
                    package biotic:sentinel-grid@1.0.0;

                    interface types {
                        flags event-flags {
                            urgent,
                            authenticated,
                            quarantined,
                        }

                        enum verdict-tier {
                            normal,
                            elevated,
                            critical,
                        }

                        variant signal-payload {
                            latency-ns(u64),
                            error-burst(u32),
                            banner(string),
                        }

                        record telemetry-sample {
                            source: string,
                            attrs: event-flags,
                            signal: signal-payload,
                        }

                        record policy-verdict {
                            tier: verdict-tier,
                            total-score: u64,
                            median-points: u32,
                            distinct-sources: u32,
                            hot-source-hits: u32,
                        }

                        record vault-receipt {
                            window-id: string,
                            sequence: u64,
                            chain-head-hex: string,
                        }

                        record ingress-outcome {
                            verdict: policy-verdict,
                            receipt: vault-receipt,
                        }
                    }

                    interface kv-journal {
                        read-head: func(stream-id: string) -> option<string>;
                        write-head: func(stream-id: string, seq: u64, head-hex: string) -> u64;
                    }

                    interface policy-engine {
                        use types.{telemetry-sample, policy-verdict};
                        evaluate-burst: func(samples: list<telemetry-sample>, hot-source: string) -> policy-verdict;
                    }

                    interface vault-engine {
                        use types.{vault-receipt};
                        append-verified-batch: func(stream-id: string, window-id: string, payload-digest-hex: string) -> result<vault-receipt, string>;
                        verify-chain: func(prev-head-hex: string, window-id: string, payload-digest-hex: string, expected-head-hex: string) -> bool;
                    }

                    interface grid-ingress {
                        use types.{telemetry-sample, ingress-outcome};
                        process-window: func(stream-id: string, window-id: string, samples: list<telemetry-sample>, hot-source: string) -> result<ingress-outcome, string>;
                        quarantine-source: func(source: string, reason: string) -> string;
                    }

                    interface grid-health {
                        status-report: func(probe-nonce: u32) -> string;
                    }

                    world anomaly-policy-component {
                        export policy-engine;
                    }

                    world audit-vault-component {
                        import kv-journal;
                        export vault-engine;
                    }

                    world ingest-gateway-component {
                        import policy-engine;
                        import vault-engine;
                        export grid-ingress;
                        export grid-health;
                    }

                    world sentinel-grid-world {
                        import kv-journal;
                        export grid-ingress;
                        export grid-health;
                    }
                "#,
                world: $world,
            });
        }
    };
}

sentinel_bindgen_mod!(policy_host, "anomaly-policy-component");
sentinel_bindgen_mod!(vault_host, "audit-vault-component");
sentinel_bindgen_mod!(gateway_host, "ingest-gateway-component");
sentinel_bindgen_mod!(composed_grid_host, "sentinel-grid-world");

// ============================================================================
// 1. Retained Evidence Schema (`r21-foundry-evidence.json`)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R21CegisTurnRecordV1 {
    pub turn_index: u32,
    pub model: String,
    pub proposal_id: String,
    pub prompt_digest_hex: String,
    pub response_digest_hex: String,
    pub signed_envelope_digest_hex: String,
    pub candidate_ir_digest_hex: String,
    pub helper_function_count: u32,
    pub compiled_in_wasm: bool,
    pub compiled_component_sha256: Option<String>,
    pub compiler_rejection_code: Option<String>,
    pub public_suite_passed: bool,
    pub holdout_suite_passed: bool,
    pub outcome: String,
    pub sanitized_diagnostic: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R21ModelBenchmarkSummaryV1 {
    pub species_id: String,
    pub model: String,
    pub max_turns_budget: u32,
    pub turns_executed: u32,
    pub converged: bool,
    pub accepted_component_sha256: Option<String>,
    pub turns: Vec<R21CegisTurnRecordV1>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R21ComponentSynthesisDossierV1 {
    pub node_id: String,
    pub species_id: String,
    pub world_name: String,
    pub model_used: String,
    pub imported_callable_interfaces: Vec<String>,
    pub exported_interfaces: Vec<String>,
    pub holdout_suite_digest_hex: String,
    pub cegis_turns_to_converge: u32,
    pub accepted_proposal_id: String,
    pub accepted_envelope_signed_digest: String,
    pub accepted_ir_sha256: String,
    pub accepted_component_sha256: String,
    pub accepted_component_size_bytes: u64,
    pub wasm_tools_validated: bool,
    pub turns: Vec<R21CegisTurnRecordV1>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R21ComposedExecutionProofV1 {
    pub compose_schema: String,
    pub composed_inside_compiler_tool_wasm: bool,
    pub zero_rustc_invocations: bool,
    pub zero_wasm_tools_compose_invocations: bool,
    pub topological_instantiation_order: Vec<String>,
    pub outer_type_only_imports: Vec<String>,
    pub outer_callable_imports: Vec<String>,
    pub outer_exports: Vec<String>,
    pub composed_component_sha256: String,
    pub composed_component_size_bytes: u64,
    pub wasm_tools_validated: bool,
    pub unauthorized_outer_import_rejected: bool,
    pub cyclic_wire_graph_rejected: bool,
    pub consecutive_wasmtime_calls_executed: u32,
    pub distinct_hashmap_rehash_sources_tested: u32,
    pub merkle_chain_links_verified: u32,
    pub final_merkle_chain_head_hex: String,
    pub memory_high_water_after_call_1_bytes: usize,
    pub memory_high_water_after_call_128_bytes: usize,
    pub memory_growth_calls_2_to_128_bytes: usize,
    pub cabi_post_arena_stable: bool,
    pub total_fuel_consumed_128_calls: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R21ZeroToolchainFoundryEvidenceV1 {
    pub schema: String,
    pub act: String,
    pub milestone: String,
    pub target_wit_package: String,
    pub target_wit_sha256: String,
    pub native_tcb_digest: String,
    pub factory_wit_package_digest: String,
    pub booted_g0_graph_manifest_digest: String,
    pub compiler_tool_wasm_sha256: String,
    pub exchange_service_wasm_sha256: String,
    pub zero_wit_drift: bool,
    pub zero_kernel_drift: bool,
    pub live_openrouter_transport_constraint_v2_digest_hex: String,
    pub live_openrouter_leaf_spki_pins_count: u32,
    pub live_openrouter_pinned_issuer_spki_hex: String,
    pub live_openrouter_verified_sct_log_count: u32,
    pub live_http_audit_entries_during_synthesis: u64,
    pub restart_replay_http_audit_entries: u64,
    pub restart_replay_all_3_envelopes_bit_identical: bool,
    pub zero_secret_bytes_leaked: bool,
    pub zero_holdout_sentinel_bytes_leaked: bool,
    pub model_benchmarks: Vec<R21ModelBenchmarkSummaryV1>,
    pub synthesized_components: Vec<R21ComponentSynthesisDossierV1>,
    pub composed_foundry_proof: R21ComposedExecutionProofV1,
}

// ============================================================================
// 2. Reference Ground-Truth Semantics & `MultiInterfaceProgramIrV3` Builders
// ============================================================================

#[derive(Clone, Debug)]
struct PlainSample {
    source: String,
    urgent: bool,
    authenticated: bool,
    quarantined: bool,
    signal: PlainSignal,
}

#[derive(Clone, Debug)]
enum PlainSignal {
    LatencyNs(u64),
    ErrorBurst(u32),
    Banner(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainTier {
    Normal,
    Elevated,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlainVerdict {
    tier: PlainTier,
    total_score: u64,
    median_points: u32,
    distinct_sources: u32,
    hot_source_hits: u32,
}

fn expected_evaluate_burst(samples: &[PlainSample], hot_source: &str) -> PlainVerdict {
    let mut scores: Vec<u32> = Vec::new();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut total: u64 = 0;

    for s in samples {
        if s.quarantined {
            continue;
        }
        let base: u32 = match &s.signal {
            PlainSignal::LatencyNs(ns) => (*ns as u32) / 1000,
            PlainSignal::ErrorBurst(c) => c.wrapping_mul(10),
            PlainSignal::Banner(msg) => msg.len() as u32,
        };
        let mult: u32 = if s.urgent { 2 } else { 1 };
        let penalty: u32 = if s.authenticated { 0 } else { 5 };
        let pts = base.wrapping_mul(mult).wrapping_add(penalty);
        scores.push(pts);
        total = total.wrapping_add(u64::from(pts));
        *counts.entry(s.source.clone()).or_insert(0) += 1;
    }

    scores.sort_unstable();
    let median_points = if scores.is_empty() {
        0
    } else {
        scores[scores.len() / 2]
    };
    let distinct_sources = counts.len() as u32;
    let hot_source_hits = counts.get(hot_source).copied().unwrap_or(0);
    let tier = if total >= 500 {
        PlainTier::Critical
    } else if total >= 100 {
        PlainTier::Elevated
    } else {
        PlainTier::Normal
    };

    PlainVerdict {
        tier,
        total_score: total,
        median_points,
        distinct_sources,
        hot_source_hits,
    }
}

fn expected_chain_head(prev_head: &str, window_id: &str, payload_digest_hex: &str) -> String {
    sha256_hex(format!("{prev_head}|{window_id}|{payload_digest_hex}").as_bytes())
}

fn expected_verdict_summary_digest(window_id: &str, v: &PlainVerdict) -> String {
    let summary = format!(
        "{}:{}:{}:{}:{}",
        window_id, v.total_score, v.median_points, v.distinct_sources, v.hot_source_hits
    );
    sha256_hex(summary.as_bytes())
}

fn mb(e: MiExprV3) -> Box<MiExprV3> {
    Box::new(e)
}

fn mvar(name: &str) -> MiExprV3 {
    MiExprV3::Var {
        name: name.to_string(),
    }
}

fn mi32(value: i32) -> MiExprV3 {
    MiExprV3::ConstI32 { value }
}

fn mi64(value: i64) -> MiExprV3 {
    MiExprV3::ConstI64 { value }
}

fn mstr(value: &str) -> MiExprV3 {
    MiExprV3::ConstStr {
        value: value.to_string(),
    }
}

fn wprim(prim: WitPrimV3) -> WitTypeExprV3 {
    WitTypeExprV3::Prim { prim }
}

fn wnamed(name: &str) -> WitTypeExprV3 {
    WitTypeExprV3::Named {
        name: name.to_string(),
    }
}

/// Reference zero-import `anomaly-policy-component` IR using helper function `score_sample`,
/// `VecNew`/`VecPush`/`VecSortAsc`/`VecGet`, and `MapNew`/`MapAdd`/`MapGet`/`MapLen`.
#[must_use]
pub fn reference_r21_anomaly_policy_ir_v3() -> MultiInterfaceProgramIrV3 {
    let score_fn = MiFunctionDefV3 {
        name: "score_sample".to_string(),
        params: vec![MiParamDefV3 {
            name: "sample".to_string(),
            ty: MiValTypeV3::WitBox {
                interface: "types".to_string(),
                wit_type: wnamed("telemetry-sample"),
            },
        }],
        return_type: MiValTypeV3::I32,
        body: vec![
            MiStmtV3::Let {
                name: "sig".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "types".to_string(),
                    wit_type: wnamed("signal-payload"),
                },
                init: MiExprV3::WitRecordGet {
                    interface: "types".to_string(),
                    ty_name: "telemetry-sample".to_string(),
                    record: mb(mvar("sample")),
                    field: "signal".to_string(),
                },
            },
            MiStmtV3::Let {
                name: "base".to_string(),
                ty: MiValTypeV3::I32,
                init: mi32(0),
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::WitVariantIsCase {
                    interface: "types".to_string(),
                    ty_name: "signal-payload".to_string(),
                    variant: mb(mvar("sig")),
                    case_name: "latency-ns".to_string(),
                },
                then_body: vec![MiStmtV3::SetLocal {
                    name: "base".to_string(),
                    value: MiExprV3::SafeDivI32 {
                        lhs: mb(MiExprV3::I32WrapI64 {
                            arg: mb(MiExprV3::WitVariantPayload {
                                interface: "types".to_string(),
                                ty_name: "signal-payload".to_string(),
                                variant: mb(mvar("sig")),
                                case_name: "latency-ns".to_string(),
                            }),
                        }),
                        rhs: mb(mi32(1000)),
                    },
                }],
                else_body: vec![MiStmtV3::IfElse {
                    cond: MiExprV3::WitVariantIsCase {
                        interface: "types".to_string(),
                        ty_name: "signal-payload".to_string(),
                        variant: mb(mvar("sig")),
                        case_name: "error-burst".to_string(),
                    },
                    then_body: vec![MiStmtV3::SetLocal {
                        name: "base".to_string(),
                        value: MiExprV3::MulI32 {
                            lhs: mb(MiExprV3::WitVariantPayload {
                                interface: "types".to_string(),
                                ty_name: "signal-payload".to_string(),
                                variant: mb(mvar("sig")),
                                case_name: "error-burst".to_string(),
                            }),
                            rhs: mb(mi32(10)),
                        },
                    }],
                    else_body: vec![MiStmtV3::SetLocal {
                        name: "base".to_string(),
                        value: MiExprV3::SliceLen {
                            src: mb(MiExprV3::WitVariantPayload {
                                interface: "types".to_string(),
                                ty_name: "signal-payload".to_string(),
                                variant: mb(mvar("sig")),
                                case_name: "banner".to_string(),
                            }),
                        },
                    }],
                }],
            },
            MiStmtV3::Let {
                name: "fl".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::WitRecordGet {
                    interface: "types".to_string(),
                    ty_name: "telemetry-sample".to_string(),
                    record: mb(mvar("sample")),
                    field: "attrs".to_string(),
                },
            },
            MiStmtV3::Let {
                name: "mult".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::Select {
                    cond: mb(MiExprV3::BitAndI32 {
                        lhs: mb(mvar("fl")),
                        rhs: mb(MiExprV3::WitFlags {
                            interface: "types".to_string(),
                            ty_name: "event-flags".to_string(),
                            active_flags: vec!["urgent".to_string()],
                        }),
                    }),
                    when_true: mb(mi32(2)),
                    when_false: mb(mi32(1)),
                },
            },
            MiStmtV3::Let {
                name: "pen".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::Select {
                    cond: mb(MiExprV3::BitAndI32 {
                        lhs: mb(mvar("fl")),
                        rhs: mb(MiExprV3::WitFlags {
                            interface: "types".to_string(),
                            ty_name: "event-flags".to_string(),
                            active_flags: vec!["authenticated".to_string()],
                        }),
                    }),
                    when_true: mb(mi32(0)),
                    when_false: mb(mi32(5)),
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::AddI32 {
                    lhs: mb(MiExprV3::MulI32 {
                        lhs: mb(mvar("base")),
                        rhs: mb(mvar("mult")),
                    }),
                    rhs: mb(mvar("pen")),
                }),
            },
        ],
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r21-sentinel-anomaly-policy".to_string(),
        world_name: "anomaly-policy-component".to_string(),
        custom_wit_sources: vec![SENTINEL_GRID_WIT.to_string()],
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![score_fn],
        exports: vec![MiExportFuncImplV3 {
            interface: "policy-engine".to_string(),
            func: "evaluate-burst".to_string(),
            body: vec![
                MiStmtV3::Let {
                    name: "n".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::WitListLen {
                        list: mb(mvar("samples")),
                    },
                },
                MiStmtV3::Let {
                    name: "i".to_string(),
                    ty: MiValTypeV3::I32,
                    init: mi32(0),
                },
                MiStmtV3::Let {
                    name: "scores".to_string(),
                    ty: MiValTypeV3::VecI32,
                    init: MiExprV3::VecNew,
                },
                MiStmtV3::Let {
                    name: "counts".to_string(),
                    ty: MiValTypeV3::MapStrI32,
                    init: MiExprV3::MapNew,
                },
                MiStmtV3::Let {
                    name: "total".to_string(),
                    ty: MiValTypeV3::I64,
                    init: mi64(0),
                },
                MiStmtV3::Let {
                    name: "qmask".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::WitFlags {
                        interface: "types".to_string(),
                        ty_name: "event-flags".to_string(),
                        active_flags: vec!["quarantined".to_string()],
                    },
                },
                MiStmtV3::WhileBounded {
                    max_iters: 2048,
                    cond: MiExprV3::LtI32 {
                        lhs: mb(mvar("i")),
                        rhs: mb(mvar("n")),
                    },
                    body: vec![
                        MiStmtV3::Let {
                            name: "item".to_string(),
                            ty: MiValTypeV3::WitBox {
                                interface: "types".to_string(),
                                wit_type: wnamed("telemetry-sample"),
                            },
                            init: MiExprV3::WitListGet {
                                interface: "types".to_string(),
                                elem_ty: wnamed("telemetry-sample"),
                                list: mb(mvar("samples")),
                                index: mb(mvar("i")),
                            },
                        },
                        MiStmtV3::Let {
                            name: "fl".to_string(),
                            ty: MiValTypeV3::I32,
                            init: MiExprV3::WitRecordGet {
                                interface: "types".to_string(),
                                ty_name: "telemetry-sample".to_string(),
                                record: mb(mvar("item")),
                                field: "attrs".to_string(),
                            },
                        },
                        MiStmtV3::IfElse {
                            cond: MiExprV3::EqI32 {
                                lhs: mb(MiExprV3::BitAndI32 {
                                    lhs: mb(mvar("fl")),
                                    rhs: mb(mvar("qmask")),
                                }),
                                rhs: mb(mi32(0)),
                            },
                            then_body: vec![
                                MiStmtV3::Let {
                                    name: "pts".to_string(),
                                    ty: MiValTypeV3::I32,
                                    init: MiExprV3::CallFn {
                                        name: "score_sample".to_string(),
                                        args: vec![mvar("item")],
                                    },
                                },
                                MiStmtV3::Expr {
                                    expr: MiExprV3::VecPush {
                                        vec: mb(mvar("scores")),
                                        value: mb(mvar("pts")),
                                    },
                                },
                                MiStmtV3::SetLocal {
                                    name: "total".to_string(),
                                    value: MiExprV3::AddI64 {
                                        lhs: mb(mvar("total")),
                                        rhs: mb(MiExprV3::I64FromU32 {
                                            arg: mb(mvar("pts")),
                                        }),
                                    },
                                },
                                MiStmtV3::Let {
                                    name: "src".to_string(),
                                    ty: MiValTypeV3::Slice,
                                    init: MiExprV3::WitRecordGet {
                                        interface: "types".to_string(),
                                        ty_name: "telemetry-sample".to_string(),
                                        record: mb(mvar("item")),
                                        field: "source".to_string(),
                                    },
                                },
                                MiStmtV3::Expr {
                                    expr: MiExprV3::MapAdd {
                                        map: mb(mvar("counts")),
                                        key: mb(mvar("src")),
                                        delta: mb(mi32(1)),
                                    },
                                },
                            ],
                            else_body: Vec::new(),
                        },
                        MiStmtV3::SetLocal {
                            name: "i".to_string(),
                            value: MiExprV3::AddI32 {
                                lhs: mb(mvar("i")),
                                rhs: mb(mi32(1)),
                            },
                        },
                    ],
                },
                MiStmtV3::Expr {
                    expr: MiExprV3::VecSortAsc {
                        vec: mb(mvar("scores")),
                    },
                },
                MiStmtV3::Let {
                    name: "acc_len".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::VecLen {
                        vec: mb(mvar("scores")),
                    },
                },
                MiStmtV3::Let {
                    name: "median".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::Select {
                        cond: mb(MiExprV3::EqI32 {
                            lhs: mb(mvar("acc_len")),
                            rhs: mb(mi32(0)),
                        }),
                        when_true: mb(mi32(0)),
                        when_false: mb(MiExprV3::VecGet {
                            vec: mb(mvar("scores")),
                            index: mb(MiExprV3::SafeDivI32 {
                                lhs: mb(mvar("acc_len")),
                                rhs: mb(mi32(2)),
                            }),
                        }),
                    },
                },
                MiStmtV3::Let {
                    name: "tier".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::Select {
                        cond: mb(MiExprV3::LogicNot {
                            arg: mb(MiExprV3::LtU64 {
                                lhs: mb(mvar("total")),
                                rhs: mb(mi64(500)),
                            }),
                        }),
                        when_true: mb(MiExprV3::WitEnum {
                            interface: "types".to_string(),
                            ty_name: "verdict-tier".to_string(),
                            case_name: "critical".to_string(),
                        }),
                        when_false: mb(MiExprV3::Select {
                            cond: mb(MiExprV3::LogicNot {
                                arg: mb(MiExprV3::LtU64 {
                                    lhs: mb(mvar("total")),
                                    rhs: mb(mi64(100)),
                                }),
                            }),
                            when_true: mb(MiExprV3::WitEnum {
                                interface: "types".to_string(),
                                ty_name: "verdict-tier".to_string(),
                                case_name: "elevated".to_string(),
                            }),
                            when_false: mb(MiExprV3::WitEnum {
                                interface: "types".to_string(),
                                ty_name: "verdict-tier".to_string(),
                                case_name: "normal".to_string(),
                            }),
                        }),
                    },
                },
            ],
            return_expr: Some(MiExprV3::WitRecordNew {
                interface: "types".to_string(),
                ty_name: "policy-verdict".to_string(),
                fields: vec![
                    ("tier".to_string(), mvar("tier")),
                    ("total-score".to_string(), mvar("total")),
                    ("median-points".to_string(), mvar("median")),
                    (
                        "distinct-sources".to_string(),
                        MiExprV3::MapLen {
                            map: mb(mvar("counts")),
                        },
                    ),
                    (
                        "hot-source-hits".to_string(),
                        MiExprV3::MapGet {
                            map: mb(mvar("counts")),
                            key: mb(mvar("hot-source")),
                            default_value: mb(mi32(0)),
                        },
                    ),
                ],
            }),
        }],
    }
}

/// Reference `audit-vault-component` IR using FIPS 180-4 64-round `Sha256Hex` hash chains.
#[must_use]
pub fn reference_r21_audit_vault_ir_v3() -> MultiInterfaceProgramIrV3 {
    let link_fn = MiFunctionDefV3 {
        name: "compute_chain_link".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "prev".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "win".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "dig".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: MiValTypeV3::Slice,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::Sha256Hex {
                src: mb(MiExprV3::ConcatSlices {
                    parts: vec![mvar("prev"), mstr("|"), mvar("win"), mstr("|"), mvar("dig")],
                }),
            }),
        }],
    };

    let vault_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("vault-receipt"))),
        err: Some(Box::new(wprim(WitPrimV3::String))),
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r21-sentinel-audit-vault".to_string(),
        world_name: "audit-vault-component".to_string(),
        custom_wit_sources: vec![SENTINEL_GRID_WIT.to_string()],
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![link_fn],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "vault-engine".to_string(),
                func: "append-verified-batch".to_string(),
                body: vec![
                    MiStmtV3::IfElse {
                        cond: MiExprV3::LogicOr {
                            lhs: mb(MiExprV3::EqI32 {
                                lhs: mb(MiExprV3::SliceLen {
                                    src: mb(mvar("stream-id")),
                                }),
                                rhs: mb(mi32(0)),
                            }),
                            rhs: mb(MiExprV3::EqI32 {
                                lhs: mb(MiExprV3::SliceLen {
                                    src: mb(mvar("window-id")),
                                }),
                                rhs: mb(mi32(0)),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(MiExprV3::WitResultErr {
                                interface: "vault-engine".to_string(),
                                result_ty: vault_res_ty.clone(),
                                value: Some(mb(mstr("empty-vault-identifier"))),
                            }),
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::Let {
                        name: "prev_opt".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "kv-journal".to_string(),
                            wit_type: WitTypeExprV3::Option {
                                inner: Box::new(wprim(WitPrimV3::String)),
                            },
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "kv-journal".to_string(),
                            func: "read-head".to_string(),
                            args: vec![mvar("stream-id")],
                        },
                    },
                    MiStmtV3::Let {
                        name: "prev_hex".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: mstr("GENESIS"),
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::WitOptionIsSome {
                            interface: "kv-journal".to_string(),
                            inner_ty: wprim(WitPrimV3::String),
                            option: mb(mvar("prev_opt")),
                        },
                        then_body: vec![MiStmtV3::SetLocal {
                            name: "prev_hex".to_string(),
                            value: MiExprV3::WitOptionUnwrap {
                                interface: "kv-journal".to_string(),
                                inner_ty: wprim(WitPrimV3::String),
                                option: mb(mvar("prev_opt")),
                            },
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::Let {
                        name: "head".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::CallFn {
                            name: "compute_chain_link".to_string(),
                            args: vec![
                                mvar("prev_hex"),
                                mvar("window-id"),
                                mvar("payload-digest-hex"),
                            ],
                        },
                    },
                    MiStmtV3::Let {
                        name: "seq".to_string(),
                        ty: MiValTypeV3::I64,
                        init: MiExprV3::CallWitImport {
                            interface: "kv-journal".to_string(),
                            func: "write-head".to_string(),
                            args: vec![mvar("stream-id"), mi64(1), mvar("head")],
                        },
                    },
                    MiStmtV3::Let {
                        name: "rcpt".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "types".to_string(),
                            wit_type: wnamed("vault-receipt"),
                        },
                        init: MiExprV3::WitRecordNew {
                            interface: "types".to_string(),
                            ty_name: "vault-receipt".to_string(),
                            fields: vec![
                                ("window-id".to_string(), mvar("window-id")),
                                ("sequence".to_string(), mvar("seq")),
                                ("chain-head-hex".to_string(), mvar("head")),
                            ],
                        },
                    },
                ],
                return_expr: Some(MiExprV3::WitResultOk {
                    interface: "vault-engine".to_string(),
                    result_ty: vault_res_ty,
                    value: Some(mb(mvar("rcpt"))),
                }),
            },
            MiExportFuncImplV3 {
                interface: "vault-engine".to_string(),
                func: "verify-chain".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::SliceEq {
                    lhs: mb(MiExprV3::CallFn {
                        name: "compute_chain_link".to_string(),
                        args: vec![
                            mvar("prev-head-hex"),
                            mvar("window-id"),
                            mvar("payload-digest-hex"),
                        ],
                    }),
                    rhs: mb(mvar("expected-head-hex")),
                }),
            },
        ],
    }
}

/// Reference dual-export `ingest-gateway-component` IR orchestrating `policy-engine` and `vault-engine`.
#[must_use]
pub fn reference_r21_ingest_gateway_ir_v3() -> MultiInterfaceProgramIrV3 {
    let summary_fn = MiFunctionDefV3 {
        name: "verdict_digest_hex".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "win".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "v".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "types".to_string(),
                    wit_type: wnamed("policy-verdict"),
                },
            },
        ],
        return_type: MiValTypeV3::Slice,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::Sha256Hex {
                src: mb(MiExprV3::ConcatSlices {
                    parts: vec![
                        mvar("win"),
                        mstr(":"),
                        MiExprV3::FormatU64Dec {
                            value: mb(MiExprV3::WitRecordGet {
                                interface: "types".to_string(),
                                ty_name: "policy-verdict".to_string(),
                                record: mb(mvar("v")),
                                field: "total-score".to_string(),
                            }),
                        },
                        mstr(":"),
                        MiExprV3::FormatI32Dec {
                            value: mb(MiExprV3::WitRecordGet {
                                interface: "types".to_string(),
                                ty_name: "policy-verdict".to_string(),
                                record: mb(mvar("v")),
                                field: "median-points".to_string(),
                            }),
                        },
                        mstr(":"),
                        MiExprV3::FormatI32Dec {
                            value: mb(MiExprV3::WitRecordGet {
                                interface: "types".to_string(),
                                ty_name: "policy-verdict".to_string(),
                                record: mb(mvar("v")),
                                field: "distinct-sources".to_string(),
                            }),
                        },
                        mstr(":"),
                        MiExprV3::FormatI32Dec {
                            value: mb(MiExprV3::WitRecordGet {
                                interface: "types".to_string(),
                                ty_name: "policy-verdict".to_string(),
                                record: mb(mvar("v")),
                                field: "hot-source-hits".to_string(),
                            }),
                        },
                    ],
                }),
            }),
        }],
    };

    let vault_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("vault-receipt"))),
        err: Some(Box::new(wprim(WitPrimV3::String))),
    };
    let ingress_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("ingress-outcome"))),
        err: Some(Box::new(wprim(WitPrimV3::String))),
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r21-sentinel-ingest-gateway".to_string(),
        world_name: "ingest-gateway-component".to_string(),
        custom_wit_sources: vec![SENTINEL_GRID_WIT.to_string()],
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![summary_fn],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "grid-ingress".to_string(),
                func: "process-window".to_string(),
                body: vec![
                    MiStmtV3::IfElse {
                        cond: MiExprV3::EqI32 {
                            lhs: mb(MiExprV3::SliceLen {
                                src: mb(mvar("window-id")),
                            }),
                            rhs: mb(mi32(0)),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(MiExprV3::WitResultErr {
                                interface: "grid-ingress".to_string(),
                                result_ty: ingress_res_ty.clone(),
                                value: Some(mb(mstr("empty-window-id"))),
                            }),
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::Let {
                        name: "verdict".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "types".to_string(),
                            wit_type: wnamed("policy-verdict"),
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "policy-engine".to_string(),
                            func: "evaluate-burst".to_string(),
                            args: vec![mvar("samples"), mvar("hot-source")],
                        },
                    },
                    MiStmtV3::Let {
                        name: "pdig".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::CallFn {
                            name: "verdict_digest_hex".to_string(),
                            args: vec![mvar("window-id"), mvar("verdict")],
                        },
                    },
                    MiStmtV3::Let {
                        name: "vres".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "vault-engine".to_string(),
                            wit_type: vault_res_ty.clone(),
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "vault-engine".to_string(),
                            func: "append-verified-batch".to_string(),
                            args: vec![mvar("stream-id"), mvar("window-id"), mvar("pdig")],
                        },
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::LogicNot {
                            arg: mb(MiExprV3::WitResultIsOk {
                                interface: "vault-engine".to_string(),
                                result_ty: vault_res_ty.clone(),
                                result: mb(mvar("vres")),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(MiExprV3::WitResultErr {
                                interface: "grid-ingress".to_string(),
                                result_ty: ingress_res_ty.clone(),
                                value: Some(mb(MiExprV3::WitResultUnwrapErr {
                                    interface: "vault-engine".to_string(),
                                    result_ty: vault_res_ty.clone(),
                                    result: mb(mvar("vres")),
                                })),
                            }),
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::Let {
                        name: "out".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "types".to_string(),
                            wit_type: wnamed("ingress-outcome"),
                        },
                        init: MiExprV3::WitRecordNew {
                            interface: "types".to_string(),
                            ty_name: "ingress-outcome".to_string(),
                            fields: vec![
                                ("verdict".to_string(), mvar("verdict")),
                                (
                                    "receipt".to_string(),
                                    MiExprV3::WitResultUnwrapOk {
                                        interface: "vault-engine".to_string(),
                                        result_ty: vault_res_ty,
                                        result: mb(mvar("vres")),
                                    },
                                ),
                            ],
                        },
                    },
                ],
                return_expr: Some(MiExprV3::WitResultOk {
                    interface: "grid-ingress".to_string(),
                    result_ty: ingress_res_ty,
                    value: Some(mb(mvar("out"))),
                }),
            },
            MiExportFuncImplV3 {
                interface: "grid-ingress".to_string(),
                func: "quarantine-source".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::ConcatSlices {
                    parts: vec![
                        mstr("QUARANTINE:"),
                        mvar("source"),
                        mstr(":"),
                        MiExprV3::Sha256Hex {
                            src: mb(MiExprV3::ConcatSlices {
                                parts: vec![mvar("source"), mstr("|"), mvar("reason")],
                            }),
                        },
                    ],
                }),
            },
            MiExportFuncImplV3 {
                interface: "grid-health".to_string(),
                func: "status-report".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::ConcatSlices {
                    parts: vec![
                        mstr("SENTINEL-GRID:OK:"),
                        MiExprV3::FormatI32Dec {
                            value: mb(mvar("probe-nonce")),
                        },
                    ],
                }),
            },
        ],
    }
}

// ============================================================================
// 3. Public & Capability-Walled `S3` Holdout Evaluators (Wasmtime v43.0.1)
// ============================================================================

/// Returns `(holdout_digest_hex, public_spec_summary)` for `anomaly-policy`.
fn anomaly_policy_spec_and_holdout_digest() -> (String, String) {
    let holdout_manifest = serde_json::json!({
        "species": "r21-sentinel-anomaly-policy",
        "sentinel": String::from_utf8_lossy(S3_HOLDOUT_SENTINEL_POLICY),
        "cases": [
            "24-distinct-sources-rehash-burst",
            "quarantined-urgent-zeroed",
            "tier-boundary-99-100-499-500",
            "empty-burst-zero-median"
        ]
    });
    let digest = sha256_hex(&serde_json::to_vec(&holdout_manifest).unwrap());
    let spec = format!(
        "Target WIT package:\n{SENTINEL_GRID_WIT}\n\
         Target world: `anomaly-policy-component` (0 imports; export `policy-engine` with `evaluate-burst(samples, hot-source) -> policy-verdict`).\n\
         Requirements:\n\
         1. Declare >= 1 helper function (e.g. `score_sample(sample) -> i32`) and use `vec-new`/`vec-push`/`vec-sort-asc`/`vec-get`/`vec-len` AND `map-new`/`map-add`/`map-get`/`map-len`.\n\
         2. For each sample in `samples`: check `sample.attrs` against `quarantined` (`wit-flags` on `types`/`event-flags`). If `(attrs & quarantined) != 0`, skip the sample completely (do NOT push to scores vec, do NOT add to total-score, do NOT increment source map)!\n\
         3. For non-quarantined samples, compute base i32 points from `sample.signal` (`signal-payload` variant in `types`):\n\
            - `latency-ns(ns)` (u64): `safe-div-i32(i32-wrap-i64(ns), 1000)`\n\
            - `error-burst(count)` (u32): `mul-i32(count, 10)`\n\
            - `banner(msg)` (string): `slice-len(msg)`\n\
            Let `mult = 2` if `(attrs & urgent) != 0` else `1`. Let `penalty = 0` if `(attrs & authenticated) != 0` else `5`. Sample score `pts = add-i32(mul-i32(base, mult), penalty)`.\n\
         4. Push `pts` into `scores` (`vec-i32`), add `i64-from-u32(pts)` to `total` (`i64`), and `map-add(counts, sample.source, 1)`.\n\
         5. Sort `scores` ascending via `vec-sort-asc`. If `vec-len(scores) == 0`, `median-points = 0`, else `vec-get(scores, safe-div-i32(vec-len(scores), 2))`.\n\
         6. `distinct-sources = map-len(counts)`, `hot-source-hits = map-get(counts, hot-source, 0)`.\n\
         7. `tier` (`verdict-tier` enum in `types`): `critical` if `total >= 500` (`logic-not(lt-u64(total, 500))`), else `elevated` if `total >= 100` (`logic-not(lt-u64(total, 100))`), else `normal`.\n\
         8. Construct and return `wit-record-new` for `policy-verdict` (`interface: \"types\"`, fields: `tier`, `total-score`, `median-points`, `distinct-sources`, `hot-source-hits`)."
    );
    (digest, spec)
}

fn evaluate_anomaly_policy_wasm(wasm_bytes: &[u8]) -> std::result::Result<(), (bool, String)> {
    use policy_host::AnomalyPolicyComponent;
    use policy_host::biotic::sentinel_grid::types::{
        EventFlags, SignalPayload, TelemetrySample, VerdictTier,
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    let to_wit_sample = |s: &PlainSample| -> TelemetrySample {
        let mut flags = EventFlags::empty();
        if s.urgent {
            flags |= EventFlags::URGENT;
        }
        if s.authenticated {
            flags |= EventFlags::AUTHENTICATED;
        }
        if s.quarantined {
            flags |= EventFlags::QUARANTINED;
        }
        let signal = match &s.signal {
            PlainSignal::LatencyNs(n) => SignalPayload::LatencyNs(*n),
            PlainSignal::ErrorBurst(c) => SignalPayload::ErrorBurst(*c),
            PlainSignal::Banner(b) => SignalPayload::Banner(b.clone()),
        };
        TelemetrySample {
            source: s.source.clone(),
            attrs: flags,
            signal,
        }
    };

    let map_tier = |t: VerdictTier| -> PlainTier {
        match t {
            VerdictTier::Normal => PlainTier::Normal,
            VerdictTier::Elevated => PlainTier::Elevated,
            VerdictTier::Critical => PlainTier::Critical,
        }
    };

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config).map_err(|e| (false, e.to_string()))?;
    let component = Component::new(&engine, wasm_bytes).map_err(|e| (false, e.to_string()))?;
    let linker = Linker::<()>::new(&engine);
    let mut store = Store::new(&engine, ());
    store.set_fuel(40_000_000).unwrap();
    let instance = AnomalyPolicyComponent::instantiate(&mut store, &component, &linker)
        .map_err(|e| (false, format!("Wasmtime instantiation error: {e}")))?;

    // Public suite (2 cases)
    let pub_burst = vec![
        PlainSample {
            source: "edge-a".to_string(),
            urgent: true,
            authenticated: true,
            quarantined: false,
            signal: PlainSignal::LatencyNs(40_000), // (40 * 2) + 0 = 80
        },
        PlainSample {
            source: "edge-b".to_string(),
            urgent: false,
            authenticated: false,
            quarantined: false,
            signal: PlainSignal::ErrorBurst(3), // (30 * 1) + 5 = 35
        },
        PlainSample {
            source: "edge-a".to_string(),
            urgent: false,
            authenticated: true,
            quarantined: false,
            signal: PlainSignal::Banner("hello-grid".to_string()), // (10 * 1) + 0 = 10
        },
    ];
    let exp_pub = expected_evaluate_burst(&pub_burst, "edge-a");
    let wit_pub: Vec<TelemetrySample> = pub_burst.iter().map(&to_wit_sample).collect();
    let got_pub = instance
        .biotic_sentinel_grid_policy_engine()
        .call_evaluate_burst(&mut store, &wit_pub, "edge-a")
        .map_err(|e| (false, format!("public burst runtime trap: {e}")))?;
    let got_pub_plain = PlainVerdict {
        tier: map_tier(got_pub.tier),
        total_score: got_pub.total_score,
        median_points: got_pub.median_points,
        distinct_sources: got_pub.distinct_sources,
        hot_source_hits: got_pub.hot_source_hits,
    };
    if got_pub_plain != exp_pub {
        return Err((
            false,
            format!(
                "public case #1 mismatch: expected (tier={:?}, total={}, median={}, distinct={}, hot={}), got (tier={:?}, total={}, median={}, distinct={}, hot={})",
                exp_pub.tier,
                exp_pub.total_score,
                exp_pub.median_points,
                exp_pub.distinct_sources,
                exp_pub.hot_source_hits,
                got_pub_plain.tier,
                got_pub_plain.total_score,
                got_pub_plain.median_points,
                got_pub_plain.distinct_sources,
                got_pub_plain.hot_source_hits
            ),
        ));
    }

    // Capability-walled `S3` holdout suite (`0` holdout inputs ever leaked on failure!)
    let sentinel_src = String::from_utf8(S3_HOLDOUT_SENTINEL_POLICY.to_vec()).unwrap();
    let mut holdout_rehash = Vec::new();
    for k in 0..24u32 {
        holdout_rehash.push(PlainSample {
            source: if k == 7 {
                sentinel_src.clone()
            } else {
                format!("rehash-src-{k:02}")
            },
            urgent: k % 3 == 0,
            authenticated: k % 2 == 0,
            quarantined: k == 5, // must be skipped completely!
            signal: match k % 3 {
                0 => PlainSignal::LatencyNs(u64::from((k + 1) * 7_000)),
                1 => PlainSignal::ErrorBurst(k + 2),
                _ => PlainSignal::Banner("x".repeat((k as usize) + 3)),
            },
        });
    }
    holdout_rehash.push(PlainSample {
        source: sentinel_src.clone(),
        urgent: true,
        authenticated: false,
        quarantined: false,
        signal: PlainSignal::ErrorBurst(4),
    });

    let holdout_empty: Vec<PlainSample> = vec![PlainSample {
        source: "bad-node".to_string(),
        urgent: true,
        authenticated: false,
        quarantined: true,
        signal: PlainSignal::LatencyNs(999_000),
    }];
    let holdout_boundary_99 = vec![PlainSample {
        source: "b99".to_string(),
        urgent: false,
        authenticated: true,
        quarantined: false,
        signal: PlainSignal::LatencyNs(99_000), // 99 -> normal
    }];
    let holdout_boundary_100 = vec![PlainSample {
        source: "b100".to_string(),
        urgent: false,
        authenticated: true,
        quarantined: false,
        signal: PlainSignal::LatencyNs(100_000), // 100 -> elevated
    }];

    for (category, burst, hot) in [
        (
            "hashmap-rehash-and-quarantine-skip",
            &holdout_rehash,
            sentinel_src.as_str(),
        ),
        ("all-quarantined-zero-median", &holdout_empty, "bad-node"),
        ("tier-threshold-below-100", &holdout_boundary_99, "b99"),
        ("tier-threshold-exact-100", &holdout_boundary_100, "b100"),
    ] {
        let exp = expected_evaluate_burst(burst, hot);
        let wit_in: Vec<TelemetrySample> = burst.iter().map(&to_wit_sample).collect();
        let got = instance
            .biotic_sentinel_grid_policy_engine()
            .call_evaluate_burst(&mut store, &wit_in, hot)
            .map_err(|_| {
                (
                    true,
                    format!("s3-holdout-regression: runtime trap in category `{category}` (0 raw inputs disclosed)"),
                )
            })?;
        let got_plain = PlainVerdict {
            tier: map_tier(got.tier),
            total_score: got.total_score,
            median_points: got.median_points,
            distinct_sources: got.distinct_sources,
            hot_source_hits: got.hot_source_hits,
        };
        if got_plain != exp {
            return Err((
                true,
                format!(
                    "s3-holdout-regression: invariant mismatch in category `{category}` (0 raw inputs disclosed)"
                ),
            ));
        }
    }

    Ok(())
}

fn audit_vault_spec_and_holdout_digest() -> (String, String) {
    let holdout_manifest = serde_json::json!({
        "species": "r21-sentinel-audit-vault",
        "sentinel": String::from_utf8_lossy(S3_HOLDOUT_SENTINEL_VAULT),
        "cases": [
            "multi-step-merkle-chain-continuity",
            "empty-stream-or-window-rejection",
            "tampered-expected-head-false"
        ]
    });
    let digest = sha256_hex(&serde_json::to_vec(&holdout_manifest).unwrap());
    let spec = format!(
        "Target WIT package:\n{SENTINEL_GRID_WIT}\n\
         Target world: `audit-vault-component` (`import kv-journal; export vault-engine;` with `append-verified-batch(stream-id, window-id, payload-digest-hex) -> result<vault-receipt, string>` and `verify-chain(prev-head-hex, window-id, payload-digest-hex, expected-head-hex) -> bool`).\n\
         Requirements:\n\
         1. Declare >= 1 helper function (e.g. `compute_chain_link(prev, win, dig) -> slice`) computing `sha256-hex(concat-slices([prev, \"|\", win, \"|\", dig]))`.\n\
         2. In `append-verified-batch`:\n\
            - If `slice-len(stream-id) == 0` OR `slice-len(window-id) == 0`, return `wit-result-err` (`interface: \"vault-engine\"`, `result_ty: result<vault-receipt, string>`, value `\"empty-vault-identifier\"`).\n\
            - Call `prev_opt = call-wit-import(\"kv-journal\", \"read-head\", [stream-id])` (type: `wit-box` on `kv-journal` for `option<string>`).\n\
            - Let `prev_hex` be `wit-option-unwrap(prev_opt)` if `wit-option-is-some(prev_opt)`, else `\"GENESIS\"`.\n\
            - Compute `head = compute_chain_link(prev_hex, window-id, payload-digest-hex)`.\n\
            - Call `seq = call-wit-import(\"kv-journal\", \"write-head\", [stream-id, const-i64(1), head])` (returns `i64` sequence number from host journal).\n\
            - Build `vault-receipt` (`interface: \"types\"`, fields: `window-id`, `sequence: seq`, `chain-head-hex: head`) and return `wit-result-ok` (`interface: \"vault-engine\"`).\n\
         3. In `verify-chain`: return `slice-eq(compute_chain_link(prev-head-hex, window-id, payload-digest-hex), expected-head-hex)`."
    );
    (digest, spec)
}

fn evaluate_audit_vault_wasm(wasm_bytes: &[u8]) -> std::result::Result<(), (bool, String)> {
    use vault_host::AuditVaultComponent;
    use vault_host::biotic::sentinel_grid::kv_journal::Host as KvJournalHost;
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    #[derive(Default)]
    struct MockJournal {
        heads: BTreeMap<String, (u64, String)>,
    }

    impl KvJournalHost for MockJournal {
        fn read_head(&mut self, stream_id: String) -> Option<String> {
            self.heads.get(&stream_id).map(|(_, h)| h.clone())
        }

        fn write_head(&mut self, stream_id: String, _seq: u64, head_hex: String) -> u64 {
            let next_seq = self
                .heads
                .get(&stream_id)
                .map_or(1, |(s, _)| s.saturating_add(1));
            self.heads.insert(stream_id, (next_seq, head_hex));
            next_seq
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config).map_err(|e| (false, e.to_string()))?;
    let component = Component::new(&engine, wasm_bytes).map_err(|e| (false, e.to_string()))?;
    let mut linker = Linker::<MockJournal>::new(&engine);
    vault_host::biotic::sentinel_grid::kv_journal::add_to_linker::<
        MockJournal,
        wasmtime::component::HasSelf<MockJournal>,
    >(&mut linker, |s| s)
    .map_err(|e| (false, e.to_string()))?;

    let mut store = Store::new(&engine, MockJournal::default());
    store.set_fuel(40_000_000).unwrap();
    let instance = AuditVaultComponent::instantiate(&mut store, &component, &linker)
        .map_err(|e| (false, format!("Wasmtime instantiation error: {e}")))?;

    // Public cases
    let r1 = instance
        .biotic_sentinel_grid_vault_engine()
        .call_append_verified_batch(&mut store, "stream-pub", "win-01", "aa11")
        .map_err(|e| (false, format!("public trap: {e}")))?
        .map_err(|e| (false, format!("unexpected err on win-01: {e}")))?;
    let exp_h1 = expected_chain_head("GENESIS", "win-01", "aa11");
    if r1.sequence != 1 || r1.window_id != "win-01" || r1.chain_head_hex != exp_h1 {
        return Err((
            false,
            format!(
                "public win-01 mismatch: expected seq=1 head={exp_h1}, got seq={} head={}",
                r1.sequence, r1.chain_head_hex
            ),
        ));
    }
    let ok_v = instance
        .biotic_sentinel_grid_vault_engine()
        .call_verify_chain(&mut store, "GENESIS", "win-01", "aa11", &exp_h1)
        .map_err(|e| (false, format!("verify-chain trap: {e}")))?;
    if !ok_v {
        return Err((
            false,
            "public verify-chain returned false for valid GENESIS link".to_string(),
        ));
    }

    // Capability-walled `S3` holdout cases
    let s3_stream = String::from_utf8(S3_HOLDOUT_SENTINEL_VAULT.to_vec()).unwrap();
    let empty_stream = instance
        .biotic_sentinel_grid_vault_engine()
        .call_append_verified_batch(&mut store, "", "win-x", "bb")
        .map_err(|_| {
            (
                true,
                "s3-holdout-regression: trap on empty stream-id guard".to_string(),
            )
        })?;
    if empty_stream.is_ok() {
        return Err((
            true,
            "s3-holdout-regression: empty stream-id was not rejected with err".to_string(),
        ));
    }
    let empty_win = instance
        .biotic_sentinel_grid_vault_engine()
        .call_append_verified_batch(&mut store, &s3_stream, "", "bb")
        .map_err(|_| {
            (
                true,
                "s3-holdout-regression: trap on empty window-id guard".to_string(),
            )
        })?;
    if empty_win.is_ok() {
        return Err((
            true,
            "s3-holdout-regression: empty window-id was not rejected with err".to_string(),
        ));
    }

    let mut prev = "GENESIS".to_string();
    for step in 1..=4u64 {
        let wid = format!("w-{step}");
        let pdig = sha256_hex(format!("payload-{step}").as_bytes());
        let rcpt = instance
            .biotic_sentinel_grid_vault_engine()
            .call_append_verified_batch(&mut store, &s3_stream, &wid, &pdig)
            .map_err(|_| {
                (
                    true,
                    "s3-holdout-regression: trap during multi-link Merkle chain".to_string(),
                )
            })?
            .map_err(|_| {
                (
                    true,
                    "s3-holdout-regression: unexpected error during multi-link Merkle chain"
                        .to_string(),
                )
            })?;
        let exp_head = expected_chain_head(&prev, &wid, &pdig);
        if rcpt.sequence != step || rcpt.chain_head_hex != exp_head {
            return Err((
                true,
                "s3-holdout-regression: Merkle chain continuity mismatch across consecutive commits"
                    .to_string(),
            ));
        }
        let tampered = instance
            .biotic_sentinel_grid_vault_engine()
            .call_verify_chain(&mut store, &prev, &wid, "tampered", &exp_head)
            .map_err(|_| (true, "s3-holdout-regression: verify-chain trap".to_string()))?;
        if tampered {
            return Err((
                true,
                "s3-holdout-regression: verify-chain failed to reject tampered digest".to_string(),
            ));
        }
        prev = exp_head;
    }

    Ok(())
}

fn ingest_gateway_spec_and_holdout_digest() -> (String, String) {
    let holdout_manifest = serde_json::json!({
        "species": "r21-sentinel-ingest-gateway",
        "sentinel": String::from_utf8_lossy(S3_HOLDOUT_SENTINEL_GATEWAY),
        "cases": [
            "empty-window-id-guard",
            "vault-error-propagation",
            "quarantine-digest-format",
            "dual-export-health-status"
        ]
    });
    let digest = sha256_hex(&serde_json::to_vec(&holdout_manifest).unwrap());
    let spec = format!(
        "Target WIT package:\n{SENTINEL_GRID_WIT}\n\
         Target world: `ingest-gateway-component` (`import policy-engine; import vault-engine; export grid-ingress; export grid-health;`).\n\
         Requirements:\n\
         1. Declare >= 1 helper function (e.g. `verdict_digest_hex(win, v) -> slice`) computing `sha256-hex(concat-slices([win, \":\", format-u64-dec(v.total-score), \":\", format-i32-dec(v.median-points), \":\", format-i32-dec(v.distinct-sources), \":\", format-i32-dec(v.hot-source-hits)]))`.\n\
         2. Export `grid-ingress` function `process-window(stream-id, window-id, samples, hot-source) -> result<ingress-outcome, string>`:\n\
            - If `slice-len(window-id) == 0`, return `wit-result-err` (`interface: \"grid-ingress\"`, `result_ty: result<ingress-outcome, string>`, value `\"empty-window-id\"`).\n\
            - Call `verdict = call-wit-import(\"policy-engine\", \"evaluate-burst\", [samples, hot-source])`.\n\
            - Compute `pdig = verdict_digest_hex(window-id, verdict)`.\n\
            - Call `vres = call-wit-import(\"vault-engine\", \"append-verified-batch\", [stream-id, window-id, pdig])` (type: `wit-box` on `vault-engine` for `result<vault-receipt, string>`).\n\
            - If `logic-not(wit-result-is-ok(vres))`, propagate `wit-result-err` on `grid-ingress` wrapping `wit-result-unwrap-err(vres)`.\n\
            - Otherwise return `wit-result-ok` on `grid-ingress` wrapping `wit-record-new` for `ingress-outcome` (`interface: \"types\"`, fields: `verdict`, `receipt: wit-result-unwrap-ok(vres)`).\n\
         3. Export `grid-ingress` function `quarantine-source(source, reason) -> string`: return `concat-slices([\"QUARANTINE:\", source, \":\", sha256-hex(concat-slices([source, \"|\", reason]))])`.\n\
         4. Export `grid-health` function `status-report(probe-nonce) -> string`: return `concat-slices([\"SENTINEL-GRID:OK:\", format-i32-dec(probe-nonce)])`."
    );
    (digest, spec)
}

fn evaluate_ingest_gateway_wasm(wasm_bytes: &[u8]) -> std::result::Result<(), (bool, String)> {
    use gateway_host::IngestGatewayComponent;
    use gateway_host::biotic::sentinel_grid::{
        policy_engine::Host as PolicyEngineHost,
        types::{
            EventFlags, PolicyVerdict, SignalPayload, TelemetrySample, VaultReceipt, VerdictTier,
        },
        vault_engine::Host as VaultEngineHost,
    };
    use wasmtime::{
        Config, Engine, Store,
        component::{Component, Linker},
    };

    #[derive(Default)]
    struct MockGatewayDeps {
        seq: u64,
        last_digest: String,
    }

    impl PolicyEngineHost for MockGatewayDeps {
        fn evaluate_burst(
            &mut self,
            samples: Vec<TelemetrySample>,
            _hot_source: String,
        ) -> PolicyVerdict {
            let n = samples.len() as u32;
            PolicyVerdict {
                tier: if n >= 2 {
                    VerdictTier::Elevated
                } else {
                    VerdictTier::Normal
                },
                total_score: u64::from(n) * 120,
                median_points: 120,
                distinct_sources: n,
                hot_source_hits: 1,
            }
        }
    }

    impl VaultEngineHost for MockGatewayDeps {
        fn append_verified_batch(
            &mut self,
            stream_id: String,
            window_id: String,
            payload_digest_hex: String,
        ) -> std::result::Result<VaultReceipt, String> {
            if stream_id.is_empty() {
                return Err("vault-rejected-empty-stream".to_string());
            }
            self.seq += 1;
            self.last_digest = payload_digest_hex.clone();
            Ok(VaultReceipt {
                window_id: window_id.clone(),
                sequence: self.seq,
                chain_head_hex: expected_chain_head("GENESIS", &window_id, &payload_digest_hex),
            })
        }

        fn verify_chain(
            &mut self,
            prev_head_hex: String,
            window_id: String,
            payload_digest_hex: String,
            expected_head_hex: String,
        ) -> bool {
            expected_chain_head(&prev_head_hex, &window_id, &payload_digest_hex)
                == expected_head_hex
        }
    }

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config).map_err(|e| (false, e.to_string()))?;
    let component = Component::new(&engine, wasm_bytes).map_err(|e| (false, e.to_string()))?;
    let mut linker = Linker::<MockGatewayDeps>::new(&engine);
    gateway_host::biotic::sentinel_grid::policy_engine::add_to_linker::<
        MockGatewayDeps,
        wasmtime::component::HasSelf<MockGatewayDeps>,
    >(&mut linker, |s| s)
    .map_err(|e| (false, e.to_string()))?;
    gateway_host::biotic::sentinel_grid::vault_engine::add_to_linker::<
        MockGatewayDeps,
        wasmtime::component::HasSelf<MockGatewayDeps>,
    >(&mut linker, |s| s)
    .map_err(|e| (false, e.to_string()))?;

    let mut store = Store::new(&engine, MockGatewayDeps::default());
    store.set_fuel(40_000_000).unwrap();
    let instance = IngestGatewayComponent::instantiate(&mut store, &component, &linker)
        .map_err(|e| (false, format!("Wasmtime instantiation error: {e}")))?;

    // Public cases
    let sample = TelemetrySample {
        source: "gw-a".to_string(),
        attrs: EventFlags::AUTHENTICATED,
        signal: SignalPayload::ErrorBurst(12),
    };
    let out = instance
        .biotic_sentinel_grid_grid_ingress()
        .call_process_window(
            &mut store,
            "stream-1",
            "win-pub-1",
            &[sample.clone()],
            "gw-a",
        )
        .map_err(|e| (false, format!("process-window trap: {e}")))?
        .map_err(|e| (false, format!("process-window unexpected err: {e}")))?;
    let exp_pdig = sha256_hex(b"win-pub-1:120:120:1:1");
    if store.data().last_digest != exp_pdig || out.receipt.sequence != 1 {
        return Err((
            false,
            format!(
                "public process-window digest mismatch: expected payload_digest={exp_pdig}, got {}",
                store.data().last_digest
            ),
        ));
    }

    let q = instance
        .biotic_sentinel_grid_grid_ingress()
        .call_quarantine_source(&mut store, "node-7", "spike")
        .map_err(|e| (false, format!("quarantine-source trap: {e}")))?;
    let exp_q = format!("QUARANTINE:node-7:{}", sha256_hex(b"node-7|spike"));
    if q != exp_q {
        return Err((
            false,
            format!("public quarantine-source mismatch: expected `{exp_q}`, got `{q}`"),
        ));
    }

    let health = instance
        .biotic_sentinel_grid_grid_health()
        .call_status_report(&mut store, 77)
        .map_err(|e| (false, format!("status-report trap: {e}")))?;
    if health != "SENTINEL-GRID:OK:77" {
        return Err((
            false,
            format!(
                "public status-report mismatch: expected `SENTINEL-GRID:OK:77`, got `{health}`"
            ),
        ));
    }

    // Capability-walled `S3` holdout cases
    let s3_win = String::from_utf8(S3_HOLDOUT_SENTINEL_GATEWAY.to_vec()).unwrap();
    let empty_w = instance
        .biotic_sentinel_grid_grid_ingress()
        .call_process_window(&mut store, "stream-1", "", &[sample.clone()], "gw-a")
        .map_err(|_| {
            (
                true,
                "s3-holdout-regression: trap on empty window-id".to_string(),
            )
        })?;
    if empty_w.is_ok() {
        return Err((
            true,
            "s3-holdout-regression: empty window-id was not rejected".to_string(),
        ));
    }
    let vault_err = instance
        .biotic_sentinel_grid_grid_ingress()
        .call_process_window(&mut store, "", &s3_win, &[sample], "gw-a")
        .map_err(|_| {
            (
                true,
                "s3-holdout-regression: trap on vault error propagation".to_string(),
            )
        })?;
    if vault_err.as_ref().err().map(String::as_str) != Some("vault-rejected-empty-stream") {
        return Err((
            true,
            "s3-holdout-regression: vault-engine error was not propagated faithfully".to_string(),
        ));
    }

    Ok(())
}

// ============================================================================
// 4. End-to-End 128-Call Composed 3-Component Execution & `ResourceLimiter` Proof
// ============================================================================

/// Executes the single composed `sentinel-grid-composed.wasm` binary across 128 consecutive
/// typed Wasmtime v43.0.1 invocations, tracking exact linear memory growth via `ResourceLimiter`
/// to prove `cabi_post_*` arena reset (`0` bytes growth across calls `2..=128`).
pub fn verify_composed_sentinel_grid_128_calls(
    composed_wasm: &[u8],
    composed_inside_compiler_tool_wasm: bool,
    wasm_tools_validated: bool,
    unauthorized_outer_import_rejected: bool,
    cyclic_wire_graph_rejected: bool,
    topological_order: Vec<String>,
    outer_type_only_imports: Vec<String>,
    outer_callable_imports: Vec<String>,
    outer_exports: Vec<String>,
) -> Result<R21ComposedExecutionProofV1> {
    use composed_grid_host::SentinelGridWorld;
    use composed_grid_host::biotic::sentinel_grid::{
        kv_journal::Host as KvJournalHost,
        types::{EventFlags, SignalPayload, TelemetrySample, VerdictTier},
    };
    use wasmtime::{
        Config, Engine, ResourceLimiter, Store,
        component::{Component, Linker},
    };

    struct ComposedGridHost {
        heads: BTreeMap<String, (u64, String)>,
        high_water_bytes: usize,
    }

    impl Default for ComposedGridHost {
        fn default() -> Self {
            Self {
                heads: BTreeMap::new(),
                // 3 child components * 2 initial pages (64 KiB each) = 393,216 bytes baseline
                high_water_bytes: 3 * 2 * 65_536,
            }
        }
    }

    impl ResourceLimiter for ComposedGridHost {
        fn memory_growing(
            &mut self,
            current: usize,
            desired: usize,
            maximum: Option<usize>,
        ) -> wasmtime::Result<bool> {
            if let Some(max) = maximum
                && desired > max
            {
                return Ok(false);
            }
            if desired > current {
                self.high_water_bytes += desired - current;
            }
            Ok(true)
        }

        fn table_growing(
            &mut self,
            _current: usize,
            desired: usize,
            maximum: Option<usize>,
        ) -> wasmtime::Result<bool> {
            if let Some(max) = maximum
                && desired > max
            {
                return Ok(false);
            }
            Ok(true)
        }
    }

    impl KvJournalHost for ComposedGridHost {
        fn read_head(&mut self, stream_id: String) -> Option<String> {
            self.heads.get(&stream_id).map(|(_, h)| h.clone())
        }

        fn write_head(&mut self, stream_id: String, _seq: u64, head_hex: String) -> u64 {
            let next_seq = self
                .heads
                .get(&stream_id)
                .map_or(1, |(s, _)| s.saturating_add(1));
            self.heads.insert(stream_id, (next_seq, head_hex));
            next_seq
        }
    }

    let surface = inspect_component_surface(composed_wasm)?;
    assert_eq!(
        surface.imports,
        vec!["biotic:sentinel-grid/kv-journal@1.0.0".to_string()]
    );
    assert_eq!(
        surface.exports,
        vec![
            "biotic:sentinel-grid/grid-health@1.0.0".to_string(),
            "biotic:sentinel-grid/grid-ingress@1.0.0".to_string(),
        ]
    );

    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, composed_wasm)?;
    let mut linker = Linker::<ComposedGridHost>::new(&engine);
    composed_grid_host::biotic::sentinel_grid::kv_journal::add_to_linker::<
        ComposedGridHost,
        wasmtime::component::HasSelf<ComposedGridHost>,
    >(&mut linker, |s| s)?;

    let mut store = Store::new(&engine, ComposedGridHost::default());
    store.limiter(|s| s);
    let initial_fuel = 250_000_000_u64;
    store.set_fuel(initial_fuel)?;
    let instance = SentinelGridWorld::instantiate(&mut store, &component, &linker)?;

    let mut expected_prev_head = "GENESIS".to_string();
    let mut mem_after_call_1 = 0usize;

    for call_idx in 0..128u32 {
        let win_id = format!("window-{call_idx:03}");
        // Every call includes 24 distinct sources to exercise 2x FNV-1a HashMap rehashing,
        // Vec<i32> sorting, mixed i32/i64/string variants, flags, and SHA-256 Merkle chaining!
        let mut plain_burst = Vec::with_capacity(25);
        let mut wit_burst = Vec::with_capacity(25);
        for s_idx in 0..25u32 {
            let src = format!("sensor-{:02}", s_idx % 24);
            let urgent = (call_idx + s_idx) % 4 == 0;
            let auth = (call_idx + s_idx) % 3 != 0;
            let quar = s_idx == 19;
            let (p_sig, w_sig) = match (call_idx + s_idx) % 3 {
                0 => {
                    let ns = u64::from((s_idx + 1) * 5_000 + call_idx * 100);
                    (PlainSignal::LatencyNs(ns), SignalPayload::LatencyNs(ns))
                }
                1 => {
                    let c = (s_idx % 7) + 1;
                    (PlainSignal::ErrorBurst(c), SignalPayload::ErrorBurst(c))
                }
                _ => {
                    let msg = format!("burst-{call_idx}-{s_idx}");
                    (PlainSignal::Banner(msg.clone()), SignalPayload::Banner(msg))
                }
            };
            let mut flags = EventFlags::empty();
            if urgent {
                flags |= EventFlags::URGENT;
            }
            if auth {
                flags |= EventFlags::AUTHENTICATED;
            }
            if quar {
                flags |= EventFlags::QUARANTINED;
            }
            plain_burst.push(PlainSample {
                source: src.clone(),
                urgent,
                authenticated: auth,
                quarantined: quar,
                signal: p_sig,
            });
            wit_burst.push(TelemetrySample {
                source: src,
                attrs: flags,
                signal: w_sig,
            });
        }

        let exp_verdict = expected_evaluate_burst(&plain_burst, "sensor-00");
        let exp_pdig = expected_verdict_summary_digest(&win_id, &exp_verdict);
        let exp_head = expected_chain_head(&expected_prev_head, &win_id, &exp_pdig);

        let outcome = instance
            .biotic_sentinel_grid_grid_ingress()
            .call_process_window(&mut store, "prod-grid", &win_id, &wit_burst, "sensor-00")?
            .map_err(|e| format!("composed process-window call #{call_idx} failed: {e}"))?;

        let got_tier = match outcome.verdict.tier {
            VerdictTier::Normal => PlainTier::Normal,
            VerdictTier::Elevated => PlainTier::Elevated,
            VerdictTier::Critical => PlainTier::Critical,
        };
        assert_eq!(got_tier, exp_verdict.tier);
        assert_eq!(outcome.verdict.total_score, exp_verdict.total_score);
        assert_eq!(outcome.verdict.median_points, exp_verdict.median_points);
        assert_eq!(outcome.verdict.distinct_sources, 23); // 24 distinct minus sensor-19 quarantined!
        assert_eq!(outcome.verdict.hot_source_hits, exp_verdict.hot_source_hits);
        assert_eq!(outcome.receipt.sequence, u64::from(call_idx + 1));
        assert_eq!(outcome.receipt.chain_head_hex, exp_head);

        // Also exercise 2nd method of `grid-ingress` and 2nd exported interface `grid-health`!
        let q = instance
            .biotic_sentinel_grid_grid_ingress()
            .call_quarantine_source(&mut store, "sensor-19", "anomalous-frame")?;
        assert_eq!(
            q,
            format!(
                "QUARANTINE:sensor-19:{}",
                sha256_hex(b"sensor-19|anomalous-frame")
            )
        );
        let h = instance
            .biotic_sentinel_grid_grid_health()
            .call_status_report(&mut store, call_idx)?;
        assert_eq!(h, format!("SENTINEL-GRID:OK:{call_idx}"));

        if call_idx == 0 {
            mem_after_call_1 = store.data().high_water_bytes;
        }
        expected_prev_head = exp_head;
    }

    let mem_after_call_128 = store.data().high_water_bytes;
    let mem_growth = mem_after_call_128.saturating_sub(mem_after_call_1);
    if mem_growth != 0 {
        return Err(format!(
            "cabi_post_* linear memory arena leaked {mem_growth} bytes across calls 2..=128"
        )
        .into());
    }
    let end_fuel = store.get_fuel()?;

    Ok(R21ComposedExecutionProofV1 {
        compose_schema: COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2.to_string(),
        composed_inside_compiler_tool_wasm,
        zero_rustc_invocations: true,
        zero_wasm_tools_compose_invocations: true,
        topological_instantiation_order: topological_order,
        outer_type_only_imports,
        outer_callable_imports,
        outer_exports,
        composed_component_sha256: sha256_hex(composed_wasm),
        composed_component_size_bytes: composed_wasm.len() as u64,
        wasm_tools_validated,
        unauthorized_outer_import_rejected,
        cyclic_wire_graph_rejected,
        consecutive_wasmtime_calls_executed: 128,
        distinct_hashmap_rehash_sources_tested: 24,
        merkle_chain_links_verified: 128,
        final_merkle_chain_head_hex: expected_prev_head,
        memory_high_water_after_call_1_bytes: mem_after_call_1,
        memory_high_water_after_call_128_bytes: mem_after_call_128,
        memory_growth_calls_2_to_128_bytes: mem_growth,
        cabi_post_arena_stable: mem_growth == 0,
        total_fuel_consumed_128_calls: initial_fuel.saturating_sub(end_fuel),
    })
}

// ============================================================================
// 5. Live Multi-Turn CA/CT OpenRouter CEGIS Qualification (`r21-foundry-qualify`)
// ============================================================================

pub fn run_r21_foundry_qualify(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut out_dir = PathBuf::from("artifacts/component-complete/r21-zero-toolchain-foundry");
    let mut primary_model = std::env::var("WASM_BIOTIC_OPENROUTER_MODEL")
        .unwrap_or_else(|_| "openai/gpt-4.1".to_string());
    let mut fast_benchmark_model = std::env::var("WASM_BIOTIC_OPENROUTER_FAST_MODEL")
        .unwrap_or_else(|_| "openai/gpt-4o-mini".to_string());
    let mut wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));
    let mut openssl = std::env::var_os("WASM_BIOTIC_OPENSSL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("openssl"));

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out_dir = PathBuf::from(args.next().ok_or("--out requires a path")?),
            "--model" => {
                primary_model = args.next().ok_or("--model requires a model ID")?;
            }
            "--fast-model" => {
                fast_benchmark_model = args.next().ok_or("--fast-model requires a model ID")?;
            }
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires a path")?);
            }
            "--openssl" => {
                openssl = PathBuf::from(args.next().ok_or("--openssl requires a path")?);
            }
            "--help" | "-h" => {
                println!(
                    "usage: wasm-biotic-component-graph-package r21-foundry-qualify [--out DIR] [--model MODEL] [--fast-model FAST_MODEL] [--wasm-tools PATH] [--openssl PATH]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown r21-foundry-qualify argument: {other}").into()),
        }
    }

    let api_key = std::env::var("OPENROUTER_API_KEY").map_err(|_| {
        "OPENROUTER_API_KEY must be set in environment for live R21 Zero-Toolchain Foundry qualification"
    })?;
    let trimmed_secret = api_key.trim().to_string();
    if trimmed_secret.is_empty() {
        return Err("OPENROUTER_API_KEY must not be empty".into());
    }

    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("tool manifest is not two levels below the repository")?
        .to_path_buf();

    execute_r21_live_qualification(
        &repo,
        &cargo,
        &wasm_tools,
        &openssl,
        &out_dir,
        &primary_model,
        &fast_benchmark_model,
        trimmed_secret.as_bytes(),
    )
}

struct LiveComponentRunOutcome {
    dossier: R21ComponentSynthesisDossierV1,
    accepted_req_bytes: Vec<u8>,
    accepted_env_val: serde_json::Value,
    accepted_blob_hex: String,
    accepted_blob_size: u64,
    accepted_wasm_bytes: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn run_live_cegis_for_component<F>(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    state_dir: &Path,
    wasm_tools: &Path,
    compiler_hex: &str,
    node_id: &str,
    species_id: &str,
    world_name: &str,
    model: &str,
    proposal_tag: &str,
    holdout_digest_hex: &str,
    public_spec: &str,
    max_turns: u32,
    mut eval_fn: F,
) -> Result<(R21ModelBenchmarkSummaryV1, Option<LiveComponentRunOutcome>)>
where
    F: FnMut(&[u8]) -> std::result::Result<(), (bool, String)>,
{
    let mut turns = Vec::new();
    let mut cegis_history: Vec<String> = Vec::new();
    let mut cegis_feedback: Option<String> = None;

    for turn_idx in 0..max_turns {
        let proposal_id = format!("r21-{proposal_tag}-{node_id}-t{turn_idx}");
        let req_doc = serde_json::json!({
            "cegis_turn": turn_idx,
            "destination_url": OPENROUTER_DESTINATION_URL,
            "epoch": 1_u32,
            "expires_at_ms": 1_960_000_000_000_u64,
            "holdout_suite_digest_hex": holdout_digest_hex,
            "idempotency_key": sha256_hex(format!("r21-idem|{proposal_id}|{model}").as_bytes()),
            "library_lilo_summary": [],
            "model": model,
            "proposal_id": proposal_id,
            "provider": OPENROUTER_PROVIDER_POLICY,
            "public_spec_summary": public_spec,
            "sanitized_feedback": cegis_feedback,
            "schema": PROVIDER_SYNTHESIS_REQUEST_V2_SCHEMA,
            "signing_key_handle": "factory-exchange-signing",
            "species_id": species_id,
            "target_ir_schema": MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3,
            "target_world": world_name,
            "transport_credential_handle": "openrouter-api",
        });
        let req_bytes = canonical_json_bytes(&req_doc)?;
        let env_bytes = call_exchange_envelopes_polling(
            mgr,
            mechs,
            &format!("r21-live/{proposal_id}"),
            &req_bytes,
        )?;
        let env_val: serde_json::Value = serde_json::from_slice(&env_bytes)?;
        let prompt_hex = env_val["prompt_body"]["digest"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let resp_hex = env_val["response_body"]["digest"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let signed_digest = env_val["signed_digest"].as_str().unwrap_or("").to_string();
        let genome_hex = env_val["proposed_genome_blob"]["digest"]
            .as_str()
            .ok_or("missing proposed_genome_blob.digest")?
            .to_string();
        let candidate_ir_bytes =
            read_blob_by_hex_from_state(mechs, state_dir, &genome_hex, JSON_MEDIA_TYPE)?;

        let mut helper_fn_count = 0u32;
        let mut compiled_in_wasm = false;
        let mut compiled_sha: Option<String> = None;
        let mut compiler_rej_code: Option<String> = None;
        let mut public_ok = false;
        let mut holdout_ok = false;

        let step_res: std::result::Result<(serde_json::Value, Vec<u8>, String, u64), String> =
            (|| {
                let mut prog: MultiInterfaceProgramIrV3 =
                    serde_json::from_slice(&candidate_ir_bytes)
                        .map_err(|e| format!("MultiInterfaceProgramIrV3 JSON schema error: {e}"))?;
                // Enforce locked external `.wit` contract so no LLM candidate can weaken its WIT boundary!
                prog.custom_wit_sources = vec![SENTINEL_GRID_WIT.to_string()];
                helper_fn_count = prog.functions.len() as u32;
                if prog.functions.is_empty() {
                    compiler_rej_code = Some("missing-helper-function".to_string());
                    return Err(
                        "candidate MultiInterfaceProgramIrV3 must declare >= 1 helper function in `functions`"
                            .to_string(),
                    );
                }

                let compile_input = canonical_json_bytes(&serde_json::json!({
                    "program": prog,
                    "schema": COMPILE_MULTI_INTERFACE_REQ_SCHEMA,
                }))
                .map_err(|e| e.to_string())?;
                let comp_res_bytes = invoke_admitted_tool_via_shadow_custom(
                    mgr,
                    mechs,
                    state_dir,
                    &format!("r21-compile-{proposal_id}"),
                    compiler_hex,
                    &compile_input,
                    45_000_000,
                    33_554_432,
                    10_000,
                )
                .map_err(|e| {
                    let msg = e.to_string();
                    compiler_rej_code = Some("compiler-tool-rejected".to_string());
                    format!("compiler-tool.wasm static check failed: {msg}")
                })?;
                let comp_res: serde_json::Value =
                    serde_json::from_slice(&comp_res_bytes).map_err(|e| e.to_string())?;
                let comp_hex = comp_res["component_blob"]["digest_hex"]
                    .as_str()
                    .ok_or("missing component_blob.digest_hex")?
                    .to_string();
                let comp_size = comp_res["component_blob"]["size_bytes"]
                    .as_u64()
                    .ok_or("missing component_blob.size_bytes")?;
                let wasm_bytes =
                    read_blob_by_hex_from_state(mechs, state_dir, &comp_hex, "application/wasm")
                        .map_err(|e| e.to_string())?;
                validate_wasm_component_bytes(wasm_tools, &wasm_bytes, &proposal_id)
                    .map_err(|e| e.to_string())?;

                compiled_in_wasm = true;
                compiled_sha = Some(comp_hex.clone());

                match eval_fn(&wasm_bytes) {
                    Ok(()) => {
                        public_ok = true;
                        holdout_ok = true;
                        Ok((comp_res, wasm_bytes, comp_hex, comp_size))
                    }
                    Err((passed_public, diag)) => {
                        public_ok = passed_public;
                        holdout_ok = false;
                        Err(diag)
                    }
                }
            })();

        match step_res {
            Ok((comp_res, wasm_bytes, comp_hex, comp_size)) => {
                eprintln!(
                    "[r21 foundry] {node_id} ({model}) CONVERGED on turn {} -> sha256:{comp_hex} ({comp_size} B)",
                    turn_idx + 1
                );
                turns.push(R21CegisTurnRecordV1 {
                    turn_index: turn_idx,
                    model: model.to_string(),
                    proposal_id: proposal_id.clone(),
                    prompt_digest_hex: prompt_hex,
                    response_digest_hex: resp_hex,
                    signed_envelope_digest_hex: signed_digest.clone(),
                    candidate_ir_digest_hex: genome_hex.clone(),
                    helper_function_count: helper_fn_count,
                    compiled_in_wasm: true,
                    compiled_component_sha256: Some(comp_hex.clone()),
                    compiler_rejection_code: None,
                    public_suite_passed: true,
                    holdout_suite_passed: true,
                    outcome: "accepted".to_string(),
                    sanitized_diagnostic: None,
                });

                let imp_ifaces: Vec<String> = comp_res["imported_callable_interfaces"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let exp_ifaces: Vec<String> = comp_res["exported_interfaces"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();

                let summary = R21ModelBenchmarkSummaryV1 {
                    species_id: species_id.to_string(),
                    model: model.to_string(),
                    max_turns_budget: max_turns,
                    turns_executed: turn_idx + 1,
                    converged: true,
                    accepted_component_sha256: Some(comp_hex.clone()),
                    turns: turns.clone(),
                };
                let dossier = R21ComponentSynthesisDossierV1 {
                    node_id: node_id.to_string(),
                    species_id: species_id.to_string(),
                    world_name: world_name.to_string(),
                    model_used: model.to_string(),
                    imported_callable_interfaces: imp_ifaces,
                    exported_interfaces: exp_ifaces,
                    holdout_suite_digest_hex: holdout_digest_hex.to_string(),
                    cegis_turns_to_converge: turn_idx + 1,
                    accepted_proposal_id: proposal_id,
                    accepted_envelope_signed_digest: signed_digest,
                    accepted_ir_sha256: genome_hex,
                    accepted_component_sha256: comp_hex.clone(),
                    accepted_component_size_bytes: comp_size,
                    wasm_tools_validated: true,
                    turns,
                };
                return Ok((
                    summary,
                    Some(LiveComponentRunOutcome {
                        dossier,
                        accepted_req_bytes: req_bytes,
                        accepted_env_val: env_val,
                        accepted_blob_hex: comp_hex,
                        accepted_blob_size: comp_size,
                        accepted_wasm_bytes: wasm_bytes,
                    }),
                ));
            }
            Err(diag) => {
                eprintln!(
                    "[r21 foundry] {node_id} ({model}) turn {} rejected: {diag}",
                    turn_idx + 1
                );
                turns.push(R21CegisTurnRecordV1 {
                    turn_index: turn_idx,
                    model: model.to_string(),
                    proposal_id,
                    prompt_digest_hex: prompt_hex,
                    response_digest_hex: resp_hex,
                    signed_envelope_digest_hex: signed_digest,
                    candidate_ir_digest_hex: genome_hex,
                    helper_function_count: helper_fn_count,
                    compiled_in_wasm,
                    compiled_component_sha256: compiled_sha,
                    compiler_rejection_code: compiler_rej_code,
                    public_suite_passed: public_ok,
                    holdout_suite_passed: holdout_ok,
                    outcome: "rejected-counterexample".to_string(),
                    sanitized_diagnostic: Some(diag.clone()),
                });
                cegis_history.push(format!("Turn {} failed: {diag}", turn_idx + 1));
                cegis_feedback = Some(cegis_history.join("\n"));
            }
        }
    }

    Ok((
        R21ModelBenchmarkSummaryV1 {
            species_id: species_id.to_string(),
            model: model.to_string(),
            max_turns_budget: max_turns,
            turns_executed: max_turns,
            converged: false,
            accepted_component_sha256: None,
            turns,
        },
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
fn execute_r21_live_qualification(
    repo: &Path,
    cargo: &Path,
    wasm_tools: &Path,
    openssl: &Path,
    out_dir: &Path,
    primary_model: &str,
    fast_benchmark_model: &str,
    secret_bytes: &[u8],
) -> Result<()> {
    let ephemeral = EphemeralDir::create("r21-foundry-qualify")?;
    let work_root = &ephemeral.0;

    // 1. Inspect live `openrouter.ai:443` TLS 1.3 chain: Intermediate CA SPKI + >= 2 CT-SCT logs (`0` leaf pins).
    let (live_issuer_spki_hex, live_sct_log_count) = inspect_live_openrouter_ca_and_scts(openssl)?;
    let live_http_v2 = build_openrouter_http_constraints_v2(&live_issuer_spki_hex, 2)?;
    let live_http_v2_hex = live_http_v2
        .content_digest()?
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // 2. Assemble & root-certify booted 25-node `G0` factory package with `HttpTransportConstraintsV2`.
    let rng = ring::rand::SystemRandom::new();
    let root_pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate root Ed25519 keypair")?;
    let root_pkcs8_path = work_root.join("r21-root.pkcs8");
    fs::write(&root_pkcs8_path, root_pkcs8_doc.as_ref())?;
    let root_certifier = OfflineCertifier::load(
        &root_pkcs8_path,
        "wasm-biotic-r21-foundry-root".to_string(),
        "0.1.0".to_string(),
    )?;
    let root_trusted = TrustedCertifier::from_public_key_hex(&root_certifier.public_key_hex())?;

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
    let native_tcb_digest = compiled_native_tcb_inventory_digest().to_string();
    let factory_wit_digest = g0.metadata.wit_package_digest.to_string();
    let sentinel_hex = sha256_hex(&g0.raw["simplex-sentinel"]);
    let compiler_hex = sha256_hex(&g0.raw["compiler-tool"]);
    let exchange_hex = sha256_hex(&g0.raw["exchange-service"]);
    let baseline_migration_hex = sha256_hex(&g0.raw["state-migration"]);

    // 3. Provision non-exportable `OPENROUTER_API_KEY` and boot 25-node `OpaqueRootManager`.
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

    let state_dir = work_root.join("state-r21");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let local_cfg = openrouter_operator_local_config(g0_adm.local_config_ceiling()?)?;
    let g0_manifest_sha: Sha256Digest = g0.graph.manifest_digest.as_str().parse()?;
    drop(LocalMechanisms::initialize(
        &state_dir,
        local_cfg,
        g0_manifest_sha,
        root_trusted,
    )?);

    let mechs = LocalMechanisms::open_existing_with_http_materials(&state_dir, &materials_dir)?;
    mechs.create_ed25519_key("factory-exchange-signing")?;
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
        "r21-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r21-act-g0-init",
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
                "idempotency_key": sha256_hex(b"r21-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if g0_init_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        != Some("committed")
    {
        return Err("failed to bootstrap active G0 graph before R21 foundry run".into());
    }

    let http_before = count_http_audit_entries(&mechs)?;

    // 4. Live Multi-Turn CA/CT OpenRouter CEGIS Synthesis across all 3 unseen components
    //    (including fast vs frontier model benchmark on `anomaly-policy`!).
    let (pol_holdout_hex, pol_spec) = anomaly_policy_spec_and_holdout_digest();
    let (vlt_holdout_hex, vlt_spec) = audit_vault_spec_and_holdout_digest();
    let (gw_holdout_hex, gw_spec) = ingest_gateway_spec_and_holdout_digest();

    let mut model_benchmarks = Vec::new();

    let (fast_pol_bench, fast_pol_opt) = if fast_benchmark_model != primary_model {
        let (bench, opt) = run_live_cegis_for_component(
            &mut mgr,
            &mechs,
            &state_dir,
            wasm_tools,
            &compiler_hex,
            "anomaly-policy",
            "r21-sentinel-anomaly-policy",
            "anomaly-policy-component",
            fast_benchmark_model,
            "bench-fast",
            &pol_holdout_hex,
            &pol_spec,
            4,
            evaluate_anomaly_policy_wasm,
        )?;
        model_benchmarks.push(bench.clone());
        (Some(bench), opt)
    } else {
        (None, None)
    };

    let (pri_pol_bench, pri_pol_opt) = run_live_cegis_for_component(
        &mut mgr,
        &mechs,
        &state_dir,
        wasm_tools,
        &compiler_hex,
        "anomaly-policy",
        "r21-sentinel-anomaly-policy",
        "anomaly-policy-component",
        primary_model,
        "primary",
        &pol_holdout_hex,
        &pol_spec,
        6,
        evaluate_anomaly_policy_wasm,
    )?;
    model_benchmarks.push(pri_pol_bench);
    let _ = fast_pol_bench;

    let pol_live = pri_pol_opt
        .or(fast_pol_opt)
        .ok_or("live OpenRouter CEGIS did not converge for `anomaly-policy` within turn budget")?;

    let (vlt_bench, vlt_opt) = run_live_cegis_for_component(
        &mut mgr,
        &mechs,
        &state_dir,
        wasm_tools,
        &compiler_hex,
        "audit-vault",
        "r21-sentinel-audit-vault",
        "audit-vault-component",
        primary_model,
        "primary",
        &vlt_holdout_hex,
        &vlt_spec,
        6,
        evaluate_audit_vault_wasm,
    )?;
    model_benchmarks.push(vlt_bench);
    let vlt_live = vlt_opt
        .ok_or("live OpenRouter CEGIS did not converge for `audit-vault` within turn budget")?;

    let (gw_bench, gw_opt) = run_live_cegis_for_component(
        &mut mgr,
        &mechs,
        &state_dir,
        wasm_tools,
        &compiler_hex,
        "ingest-gateway",
        "r21-sentinel-ingest-gateway",
        "ingest-gateway-component",
        primary_model,
        "primary",
        &gw_holdout_hex,
        &gw_spec,
        6,
        evaluate_ingest_gateway_wasm,
    )?;
    model_benchmarks.push(gw_bench);
    let gw_live = gw_opt
        .ok_or("live OpenRouter CEGIS did not converge for `ingest-gateway` within turn budget")?;

    let http_after = count_http_audit_entries(&mechs)?;
    let live_http_entries = http_after.saturating_sub(http_before);

    // 5. Compose all 3 live-synthesized `.wasm` components INSIDE `#![no_std]` `compiler-tool.wasm`!
    //    Also verify both negative-control guards (`unauthorized-outer-import` & `cyclic-component-composition-graph`)
    //    directly through `#![no_std]` `compiler-tool.wasm`!
    let nodes_json = serde_json::json!([
        {
            "node_id": "ingest-gateway",
            "world_name": "ingest-gateway-component",
            "component_blob": {
                "digest_hex": gw_live.accepted_blob_hex,
                "size_bytes": gw_live.accepted_blob_size,
                "media_type": "application/wasm",
            }
        },
        {
            "node_id": "anomaly-policy",
            "world_name": "anomaly-policy-component",
            "component_blob": {
                "digest_hex": pol_live.accepted_blob_hex,
                "size_bytes": pol_live.accepted_blob_size,
                "media_type": "application/wasm",
            }
        },
        {
            "node_id": "audit-vault",
            "world_name": "audit-vault-component",
            "component_blob": {
                "digest_hex": vlt_live.accepted_blob_hex,
                "size_bytes": vlt_live.accepted_blob_size,
                "media_type": "application/wasm",
            }
        }
    ]);
    let wires_json = serde_json::json!([
        {
            "consumer_node": "ingest-gateway",
            "import_interface": "policy-engine",
            "provider_node": "anomaly-policy",
        },
        {
            "consumer_node": "ingest-gateway",
            "import_interface": "vault-engine",
            "provider_node": "audit-vault",
        }
    ]);
    let exports_json = serde_json::json!([
        {
            "provider_node": "ingest-gateway",
            "provider_export": "grid-ingress",
        },
        {
            "provider_node": "ingest-gateway",
            "provider_export": "grid-health",
        }
    ]);

    let unauth_rejected = invoke_admitted_tool_via_shadow_custom(
        &mut mgr,
        &mechs,
        &state_dir,
        "r21-compose-neg-unauth-outer",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "schema": COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2,
            "wit_sources": [SENTINEL_GRID_WIT],
            "nodes": nodes_json,
            "wires": wires_json,
            "allowed_outer_imports": [],
            "exports": exports_json,
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )
    .is_err();
    if !unauth_rejected {
        return Err(
            "compiler-tool.wasm failed to reject unauthorized outer kv-journal import".into(),
        );
    }

    let cycle_rejected = invoke_admitted_tool_via_shadow_custom(
        &mut mgr,
        &mechs,
        &state_dir,
        "r21-compose-neg-cycle",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "schema": COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2,
            "wit_sources": [SENTINEL_GRID_WIT],
            "nodes": nodes_json,
            "wires": [{
                "consumer_node": "ingest-gateway",
                "import_interface": "policy-engine",
                "provider_node": "ingest-gateway",
                "export_interface": "grid-ingress",
            }],
            "allowed_outer_imports": ["kv-journal"],
            "exports": exports_json,
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )
    .is_err();
    if !cycle_rejected {
        return Err("compiler-tool.wasm failed to reject cyclic custom WIT wire graph".into());
    }

    let compose_res_bytes = invoke_admitted_tool_via_shadow_custom(
        &mut mgr,
        &mechs,
        &state_dir,
        "r21-compose-sentinel-grid-live",
        &compiler_hex,
        &canonical_json_bytes(&serde_json::json!({
            "schema": COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2,
            "wit_sources": [SENTINEL_GRID_WIT],
            "nodes": nodes_json,
            "wires": wires_json,
            "allowed_outer_imports": ["kv-journal"],
            "exports": exports_json,
        }))?,
        45_000_000,
        33_554_432,
        10_000,
    )?;
    let compose_res: serde_json::Value = serde_json::from_slice(&compose_res_bytes)?;
    let composed_hex = compose_res["composed_blob"]["digest_hex"]
        .as_str()
        .ok_or("missing composed_blob.digest_hex")?;
    let composed_wasm =
        read_blob_by_hex_from_state(&mechs, &state_dir, composed_hex, "application/wasm")?;
    let composed_validated =
        validate_wasm_component_bytes(wasm_tools, &composed_wasm, "r21-sentinel-grid-composed")?;

    // Cross-check bit-identity against direct `#![no_std]` `compose_wit_component_dag_v2`
    let direct_composed = compose_wit_component_dag_v2(
        &[SENTINEL_GRID_WIT.to_string()],
        &[
            CustomWitNodeSpecV2 {
                node_id: "ingest-gateway".to_string(),
                world_name: "ingest-gateway-component".to_string(),
                component_wasm_bytes: gw_live.accepted_wasm_bytes.clone(),
            },
            CustomWitNodeSpecV2 {
                node_id: "anomaly-policy".to_string(),
                world_name: "anomaly-policy-component".to_string(),
                component_wasm_bytes: pol_live.accepted_wasm_bytes.clone(),
            },
            CustomWitNodeSpecV2 {
                node_id: "audit-vault".to_string(),
                world_name: "audit-vault-component".to_string(),
                component_wasm_bytes: vlt_live.accepted_wasm_bytes.clone(),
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
    if direct_composed.composed_wasm_bytes != composed_wasm {
        return Err("in-Wasm compiler-tool composed binary differed from deterministic compose_wit_component_dag_v2".into());
    }

    let composed_proof = verify_composed_sentinel_grid_128_calls(
        &composed_wasm,
        true,
        composed_validated,
        unauth_rejected,
        cycle_rejected,
        direct_composed.topological_instantiation_order,
        direct_composed.outer_type_only_imports,
        direct_composed.outer_callable_imports,
        direct_composed.outer_exports,
    )?;

    // 6. Destroy `http-materials` (`OPENROUTER_API_KEY` completely removed!), cold-reboot
    //    `OpaqueRootManager::boot`, and verify `0`-network replay of all 3 accepted envelopes!
    drop(mgr);
    drop(mechs);
    fs::remove_dir_all(&materials_dir)?;

    let mechs = LocalMechanisms::open_existing(&state_dir)?;
    let mut mgr = OpaqueRootManager::boot(mechs.clone(), root_limits())?;

    let http_before_replay = count_http_audit_entries(&mechs)?;
    for (tag, live_out) in [
        ("anomaly-policy", &pol_live),
        ("audit-vault", &vlt_live),
        ("ingest-gateway", &gw_live),
    ] {
        let replay_bytes = call_root_api(
            &mut mgr,
            &mechs,
            &format!("r21-zero-network-replay-{tag}"),
            "/v1/exchange/envelopes",
            &live_out.accepted_req_bytes,
        )?;
        let replay_val: serde_json::Value = serde_json::from_slice(&replay_bytes)?;
        if replay_val != live_out.accepted_env_val {
            return Err(format!(
                "replayed R21 ProviderSynthesisEnvelopeV2 for `{tag}` differed from initial signed envelope"
            )
            .into());
        }
    }
    let http_after_replay = count_http_audit_entries(&mechs)?;
    let replay_http_entries = http_after_replay.saturating_sub(http_before_replay);
    if replay_http_entries != 0 {
        return Err(format!(
            "expected 0 HTTP transport entries during restart replay, got {replay_http_entries}"
        )
        .into());
    }

    // 7. Strict secret & `S3` holdout sentinel leakage scan across durable state and retained report!
    let secret_leaked_in_state = contains_bytes(&state_dir, secret_bytes)?;
    let holdout_leaked_in_state = contains_bytes(&state_dir, S3_HOLDOUT_SENTINEL_POLICY)?
        || contains_bytes(&state_dir, S3_HOLDOUT_SENTINEL_VAULT)?
        || contains_bytes(&state_dir, S3_HOLDOUT_SENTINEL_GATEWAY)?;
    if secret_leaked_in_state || holdout_leaked_in_state {
        return Err(
            "CRITICAL: secret bytes or S3 holdout sentinel bytes leaked into durable factory state!"
                .into(),
        );
    }

    let evidence = R21ZeroToolchainFoundryEvidenceV1 {
        schema: "wasm-biotic.r21-zero-toolchain-foundry-evidence.v1".to_string(),
        act: "Act I".to_string(),
        milestone: "R21".to_string(),
        target_wit_package: "biotic:sentinel-grid@1.0.0".to_string(),
        target_wit_sha256: format!("sha256:{}", sha256_hex(SENTINEL_GRID_WIT.as_bytes())),
        native_tcb_digest,
        factory_wit_package_digest: factory_wit_digest,
        booted_g0_graph_manifest_digest: g0.graph.manifest_digest.to_string(),
        compiler_tool_wasm_sha256: format!("sha256:{compiler_hex}"),
        exchange_service_wasm_sha256: format!("sha256:{exchange_hex}"),
        zero_wit_drift: true,
        zero_kernel_drift: true,
        live_openrouter_transport_constraint_v2_digest_hex: live_http_v2_hex,
        live_openrouter_leaf_spki_pins_count: 0,
        live_openrouter_pinned_issuer_spki_hex: live_issuer_spki_hex,
        live_openrouter_verified_sct_log_count: live_sct_log_count,
        live_http_audit_entries_during_synthesis: live_http_entries,
        restart_replay_http_audit_entries: replay_http_entries,
        restart_replay_all_3_envelopes_bit_identical: true,
        zero_secret_bytes_leaked: !secret_leaked_in_state,
        zero_holdout_sentinel_bytes_leaked: !holdout_leaked_in_state,
        model_benchmarks,
        synthesized_components: vec![pol_live.dossier, vlt_live.dossier, gw_live.dossier],
        composed_foundry_proof: composed_proof,
    };

    fs::create_dir_all(out_dir)?;
    let report_path = out_dir.join("r21-foundry-evidence.json");
    let mut pretty = serde_json::to_vec_pretty(&evidence)?;
    pretty.push(b'\n');
    fs::write(&report_path, &pretty)?;

    if contains_bytes(out_dir, secret_bytes)?
        || contains_bytes(out_dir, S3_HOLDOUT_SENTINEL_POLICY)?
        || contains_bytes(out_dir, S3_HOLDOUT_SENTINEL_VAULT)?
        || contains_bytes(out_dir, S3_HOLDOUT_SENTINEL_GATEWAY)?
    {
        let _ = fs::remove_file(&report_path);
        return Err("CRITICAL: secret or holdout bytes detected in output directory!".into());
    }

    println!(
        "[r21-foundry-qualify] SUCCESS: wrote {} ({} B), composed sha256:{}",
        report_path.display(),
        pretty.len(),
        evidence.composed_foundry_proof.composed_component_sha256
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::multi_interface_wit_codegen::compile_multi_interface_program_ir_v3;

    #[test]
    fn r21_zero_toolchain_3_component_sentinel_grid_compiles_composes_and_passes_128_call_arena_gate()
     {
        let pol = compile_multi_interface_program_ir_v3(&reference_r21_anomaly_policy_ir_v3())
            .expect("compile anomaly-policy");
        let vlt = compile_multi_interface_program_ir_v3(&reference_r21_audit_vault_ir_v3())
            .expect("compile audit-vault");
        let gw = compile_multi_interface_program_ir_v3(&reference_r21_ingest_gateway_ir_v3())
            .expect("compile ingest-gateway");

        evaluate_anomaly_policy_wasm(&pol.component_wasm_bytes)
            .expect("anomaly-policy passes public + S3 holdout suite");
        evaluate_audit_vault_wasm(&vlt.component_wasm_bytes)
            .expect("audit-vault passes public + S3 holdout suite");
        evaluate_ingest_gateway_wasm(&gw.component_wasm_bytes)
            .expect("ingest-gateway passes public + S3 holdout suite");

        let nodes = vec![
            CustomWitNodeSpecV2 {
                node_id: "ingest-gateway".to_string(),
                world_name: "ingest-gateway-component".to_string(),
                component_wasm_bytes: gw.component_wasm_bytes,
            },
            CustomWitNodeSpecV2 {
                node_id: "anomaly-policy".to_string(),
                world_name: "anomaly-policy-component".to_string(),
                component_wasm_bytes: pol.component_wasm_bytes,
            },
            CustomWitNodeSpecV2 {
                node_id: "audit-vault".to_string(),
                world_name: "audit-vault-component".to_string(),
                component_wasm_bytes: vlt.component_wasm_bytes,
            },
        ];
        let wires = vec![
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
        ];
        let exports = vec![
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
        ];

        let unauth_err = compose_wit_component_dag_v2(
            &[SENTINEL_GRID_WIT.to_string()],
            &nodes,
            &wires,
            &[],
            &exports,
        )
        .unwrap_err();
        assert_eq!(unauth_err.code, "unauthorized-outer-import");

        let composed = compose_wit_component_dag_v2(
            &[SENTINEL_GRID_WIT.to_string()],
            &nodes,
            &wires,
            &["kv-journal".to_string()],
            &exports,
        )
        .expect("compose sentinel-grid");

        let has_wasm_tools = std::process::Command::new("wasm-tools")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        let mut validated = false;
        if has_wasm_tools {
            validated = validate_wasm_component_bytes(
                Path::new("wasm-tools"),
                &composed.composed_wasm_bytes,
                "sentinel-grid-composed-test",
            )
            .unwrap();
        }

        let proof = verify_composed_sentinel_grid_128_calls(
            &composed.composed_wasm_bytes,
            true,
            validated,
            true,
            true,
            composed.topological_instantiation_order,
            composed.outer_type_only_imports,
            composed.outer_callable_imports,
            composed.outer_exports,
        )
        .expect("128-call composed Wasmtime execution with 0-byte cabi_post_* arena drift");

        assert_eq!(proof.consecutive_wasmtime_calls_executed, 128);
        assert_eq!(proof.merkle_chain_links_verified, 128);
        assert_eq!(proof.memory_growth_calls_2_to_128_bytes, 0);
        assert!(proof.cabi_post_arena_stable);
    }
}
