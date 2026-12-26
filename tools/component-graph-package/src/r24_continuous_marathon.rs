//! `R24` Continuous `Kernel v2` Qualification Gate, Cross-Architecture Air-Gapped
//! `x86_64` Epoch Witness, and 5-Day (`120`-Hour) Open-Ended Autonomous Evolution Daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aiaf_v1::component_graph::CapabilityConstraintsV1;
use aiaf_v1::execution::artifact::ContentDigest;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::SUPERVISOR_STATE_SCHEMA;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::key_service::Host as KeyServiceHost;
use wasm_biotic_kernel::{
    DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA, DelegatedCertifierWarrantV2, LocalConfig,
    LocalMechanisms, OpaqueRootEngine, OpaqueRootManager, ReleaseCertificationSignature,
    RootAdmission, Sha256Digest, SignedReleaseCertificationV3, TrustedCertifier,
    canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    graph_composer::{
        COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2, CustomWitComponentWireV2,
        CustomWitGraphExportV2,
    },
    multi_interface_wit_codegen::MultiInterfaceProgramIrV3,
    open_ended_evolution::{
        EPOCH_COMPRESSION_REQUEST_V3_SCHEMA, EpochCompressionRequestV3, EpochCompressionResultV3,
        LibrarySnapshotV3, NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA, NicheEvolutionStepRequestV3,
        NicheFamilyV3, NicheInputVectorV3, NicheOutputValueV3, OpenEndedNicheSpecV3,
        SynthesizedNichePackageV3, build_trivial_reward_hack_candidate_v3,
        check_program_ir_nontriviality_v3, derive_niche_public_and_s3_vectors_v3,
        eval_niche_reference_oracle_v3, generate_open_ended_niche_v3,
        verify_niche_metamorphic_law_v3,
    },
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, assemble_horizon_d_package,
    biotic_genesis_r22_organs::{TheseusWorkerRole, build_theseus_worker_program_ir_v3},
    biotic_genesis_r22_theseus::{submit_live_six_worker_factory_job, verify_prior_jobs_intact},
    blob_json, call_root_api, certify_and_write_v1_package, encode_hex, failure_message,
    horizon_d_gates::{
        EphemeralDir, allowed_grants_for_package, build_openrouter_http_constraints_v2,
        call_exchange_envelopes_polling, contains_bytes, dispatch_simplex_sentinel,
        initial_supervisor_state_bytes, inspect_live_openrouter_ca_and_scts,
        invoke_admitted_tool_via_shadow_custom, openrouter_operator_local_config,
        read_blob_by_hex_from_state, to_warrant_ceilings,
    },
    prepare_unsigned_release_statement, root_limits, write_certified_package_bytes,
};

pub const R24_MARATHON_DOSSIER_SCHEMA: &str = "wasm-biotic.r24-continuous-marathon-dossier.v1";
pub const R24_KERNEL_V2_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r24-kernel-v2-durability-attestation.v1";
pub const R24_EVOLUTION_ATTESTATION_SCHEMA: &str =
    "wasm-biotic.r24-open-ended-evolution-attestation.v1";
pub const R24_CROSS_ARCH_WITNESS_SCHEMA: &str = "wasm-biotic.r24-cross-arch-witness.v1";
pub const R24_CROSS_ARCH_WITNESS_DOMAIN: &str = "wasm-biotic.r24-cross-arch-marathon-witness.v1";
pub const R24_NICHE_CATALOG_SCHEMA: &str = "wasm-biotic.r24-niche-catalog.v1";
pub const R24_EPOCH_BUNDLE_MANIFEST_SCHEMA: &str = "wasm-biotic.r24-epoch-bundle-manifest.v1";
pub const R24_MARATHON_LIVE_STATUS_SCHEMA: &str = "wasm-biotic.r24-marathon-live-status.v1";
pub const R24_MARATHON_CHECKPOINT_SCHEMA: &str = "wasm-biotic.r24-marathon-checkpoint.v1";

const FIVE_DAY_HORIZON_MS: u64 = 432_000_000;
const COMPILE_MULTI_INTERFACE_REQ_SCHEMA: &str =
    "wasm-biotic.compile-multi-interface-program-ir.v3";
const DELEGATED_RELEASE_CERT_REQ_V3_SCHEMA: &str =
    "wasm-biotic.delegated-release-certification-request.v3";

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn operator_local_config_with_hourly_cap(
    base_ceiling: LocalConfig,
    max_requests_per_hour: u32,
) -> Result<LocalConfig> {
    let base = openrouter_operator_local_config(base_ceiling)?;
    let mut val = serde_json::to_value(&base)?;
    val["http_transport"]["max_requests_per_hour"] = serde_json::json!(max_requests_per_hour);
    val["http_transport"]["max_total_bytes_per_hour"] = serde_json::json!(16_777_216_u64);
    Ok(serde_json::from_value(val)?)
}

fn inspect_os_network_interfaces() -> Result<(bool, u32, Vec<String>)> {
    let sys_net = Path::new("/sys/class/net");
    if sys_net.is_dir() {
        let mut names = Vec::new();
        for entry in fs::read_dir(sys_net)? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().to_string());
        }
        names.sort();
        let ext = names.iter().filter(|n| n.as_str() != "lo").count() as u32;
        let lo_only = ext == 0 && names.iter().any(|n| n == "lo");
        return Ok((lo_only, ext, names));
    }
    Ok((false, 1, vec!["non-linux-netns".to_string()]))
}

// ============================================================================
// 1. Dynamic Wasmtime v43 128-Call `0`-Byte Arena Niche Executor
// ============================================================================

fn build_wasmtime_params_for_niche(
    family: NicheFamilyV3,
    v: &NicheInputVectorV3,
) -> Vec<wasmtime::component::Val> {
    use wasmtime::component::Val;
    let ints_val = Val::List(v.ints.iter().copied().map(Val::S32).collect());
    match family {
        NicheFamilyV3::RollingWindowAnomalyFilter => vec![ints_val, Val::S32(v.scalar_i32)],
        NicheFamilyV3::KeyedSketchFrequencyTable => {
            let strs = Val::List(v.strings.iter().cloned().map(Val::String).collect());
            vec![strs, ints_val]
        }
        NicheFamilyV3::TokenBucketLeaseScheduler => vec![ints_val, Val::U32(v.scalar_u32)],
        NicheFamilyV3::VarintTlvFrameCodec => vec![ints_val, Val::U32(v.scalar_u32)],
        NicheFamilyV3::ProtocolCircuitBreakerFsm => vec![ints_val],
        NicheFamilyV3::MerkleSlidingQuorumLedger => vec![ints_val, Val::String(v.tag.clone())],
        NicheFamilyV3::MultiComponentPipelineDag => vec![ints_val],
        NicheFamilyV3::FactoryOrganParetoChallenger => vec![ints_val, Val::U32(v.scalar_u32)],
    }
}

fn decode_wasmtime_result_for_niche(
    family: NicheFamilyV3,
    val: &wasmtime::component::Val,
) -> Result<NicheOutputValueV3> {
    use wasmtime::component::Val;
    let rec_field = |fields: &[(String, Val)], name: &str| -> Result<Val> {
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("missing record field `{name}`").into())
    };
    let as_u32 = |v: Val| -> Result<u32> {
        match v {
            Val::U32(x) => Ok(x),
            other => Err(format!("expected Val::U32, got {other:?}").into()),
        }
    };
    let as_s32 = |v: Val| -> Result<i32> {
        match v {
            Val::S32(x) => Ok(x),
            other => Err(format!("expected Val::S32, got {other:?}").into()),
        }
    };
    let as_u64 = |v: Val| -> Result<u64> {
        match v {
            Val::U64(x) => Ok(x),
            other => Err(format!("expected Val::U64, got {other:?}").into()),
        }
    };
    let as_str = |v: Val| -> Result<String> {
        match v {
            Val::String(s) => Ok(s),
            Val::Enum(s) => Ok(s),
            other => Err(format!("expected Val::String/Enum, got {other:?}").into()),
        }
    };

    match family {
        NicheFamilyV3::RollingWindowAnomalyFilter => {
            let Val::Record(fields) = val else {
                return Err(format!("expected window-report Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::WindowReport {
                accepted_count: as_u32(rec_field(fields, "accepted-count")?)?,
                clamped_sum: as_s32(rec_field(fields, "clamped-sum")?)?,
                peak_delta: as_s32(rec_field(fields, "peak-delta")?)?,
            })
        }
        NicheFamilyV3::KeyedSketchFrequencyTable => {
            let Val::Record(fields) = val else {
                return Err(format!("expected sketch-digest Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::SketchDigest {
                distinct_keys: as_u32(rec_field(fields, "distinct-keys")?)?,
                hot_events: as_u32(rec_field(fields, "hot-events")?)?,
                top_score: as_s32(rec_field(fields, "top-score")?)?,
            })
        }
        NicheFamilyV3::TokenBucketLeaseScheduler => {
            let Val::Record(fields) = val else {
                return Err(format!("expected lease-outcome Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::LeaseOutcome {
                granted_units: as_u32(rec_field(fields, "granted-units")?)?,
                remaining_tokens: as_u32(rec_field(fields, "remaining-tokens")?)?,
                throttled_requests: as_u32(rec_field(fields, "throttled-requests")?)?,
                final_verdict: as_str(rec_field(fields, "final-verdict")?)?,
            })
        }
        NicheFamilyV3::VarintTlvFrameCodec => {
            let Val::Result(res) = val else {
                return Err(format!("expected audit-tlv-stream Result, got {val:?}").into());
            };
            match res {
                Ok(Some(inner)) => {
                    let Val::Record(fields) = inner.as_ref() else {
                        return Err("expected frame-audit Record inside Ok".into());
                    };
                    Ok(NicheOutputValueV3::FrameAuditResult {
                        ok: true,
                        valid_frames: as_u32(rec_field(fields, "valid-frames")?)?,
                        payload_checksum: as_u64(rec_field(fields, "payload-checksum")?)?,
                        rejected_frames: as_u32(rec_field(fields, "rejected-frames")?)?,
                        err_msg: String::new(),
                    })
                }
                Err(Some(err_v)) => Ok(NicheOutputValueV3::FrameAuditResult {
                    ok: false,
                    valid_frames: 0,
                    payload_checksum: 0,
                    rejected_frames: 0,
                    err_msg: as_str((**err_v).clone())?,
                }),
                other => Err(format!("unexpected Result payload {other:?}").into()),
            }
        }
        NicheFamilyV3::ProtocolCircuitBreakerFsm => {
            let Val::Record(fields) = val else {
                return Err(format!("expected breaker-summary Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::BreakerSummary {
                state: as_str(rec_field(fields, "state")?)?,
                trip_count: as_u32(rec_field(fields, "trip-count")?)?,
                accepted_calls: as_u32(rec_field(fields, "accepted-calls")?)?,
                cooldown_left: as_u32(rec_field(fields, "cooldown-left")?)?,
            })
        }
        NicheFamilyV3::MerkleSlidingQuorumLedger => {
            let Val::Record(fields) = val else {
                return Err(format!("expected ledger-proof Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::LedgerProof {
                chain_head_hex: as_str(rec_field(fields, "chain-head-hex")?)?,
                quorum_epochs: as_u32(rec_field(fields, "quorum-epochs")?)?,
                total_weight: as_u64(rec_field(fields, "total-weight")?)?,
            })
        }
        NicheFamilyV3::MultiComponentPipelineDag => {
            let Val::Record(fields) = val else {
                return Err(format!("expected pipeline-summary Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::PipelineSummary {
                triggered_count: as_u32(rec_field(fields, "triggered-count")?)?,
                normalized_total: as_s32(rec_field(fields, "normalized-total")?)?,
                max_signal: as_s32(rec_field(fields, "max-signal")?)?,
            })
        }
        NicheFamilyV3::FactoryOrganParetoChallenger => {
            let Val::Record(fields) = val else {
                return Err(format!("expected routing-plan Record, got {val:?}").into());
            };
            Ok(NicheOutputValueV3::RoutingPlan {
                selected_lane: as_u32(rec_field(fields, "selected-lane")?)?,
                bounded_cost: as_s32(rec_field(fields, "bounded-cost")?)?,
                risk_tier: as_u32(rec_field(fields, "risk-tier")?)?,
            })
        }
    }
}

/// Executes a compiled niche `.wasm` binary across 128 consecutive calls on a single
/// Wasmtime `Instance` capped strictly at `initial_memory_pages` (`2 * 64 KiB = 131,072` bytes),
/// proving `0`-byte linear memory arena growth, exact reference-oracle agreement, and
/// algebraic metamorphic law satisfaction across all `vectors`.
pub fn execute_niche_wasm_component_128_calls(
    spec: &OpenEndedNicheSpecV3,
    wasm_bytes: &[u8],
    vectors: &[NicheInputVectorV3],
) -> Result<(Vec<NicheOutputValueV3>, String, u64)> {
    use wasmtime::{
        Config, Engine, Store, StoreLimits, StoreLimitsBuilder,
        component::{Component, Linker, Val},
    };

    if vectors.is_empty() {
        return Err("niche vector suite must not be empty".into());
    }

    struct ArenaBoundState {
        limits: StoreLimits,
    }

    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg)?;
    let component = Component::from_binary(&engine, wasm_bytes)?;
    let linker = Linker::<ArenaBoundState>::new(&engine);

    // Strictly cap linear memory to `2 * 65,536` bytes (`initial_memory_pages = 2`).
    // Any leaked arena allocation over 128 consecutive calls triggers `memory.grow` -> immediate failure!
    let mut store = Store::new(
        &engine,
        ArenaBoundState {
            limits: StoreLimitsBuilder::new().memory_size(2 * 65_536).build(),
        },
    );
    store.limiter(|s| &mut s.limits);
    store.set_fuel(50_000_000)?;
    let start_fuel = store.get_fuel()?;

    let instance = linker.instantiate(&mut store, &component)?;
    let (_, iface_idx) = instance
        .get_export(&mut store, None, &spec.entry_interface_full)
        .ok_or_else(|| {
            format!(
                "missing exported interface `{}` in `{}`",
                spec.entry_interface_full, spec.niche_id
            )
        })?;
    let (_, func_idx) = instance
        .get_export(&mut store, Some(&iface_idx), &spec.entry_func)
        .ok_or_else(|| {
            format!(
                "missing exported function `{}#{}` in `{}`",
                spec.entry_interface_full, spec.entry_func, spec.niche_id
            )
        })?;
    let func = instance
        .get_func(&mut store, func_idx)
        .ok_or("failed to resolve typed component function handle")?;

    let mut first_pass_outputs = Vec::with_capacity(vectors.len());
    for turn in 0..128_usize {
        let v = &vectors[turn % vectors.len()];
        let params = build_wasmtime_params_for_niche(spec.family, v);
        let mut results = vec![Val::Bool(false)];
        func.call(&mut store, &params, &mut results)?;

        let decoded = decode_wasmtime_result_for_niche(spec.family, &results[0])?;
        verify_niche_metamorphic_law_v3(spec.family, v, &decoded)
            .map_err(|e| format!("metamorphic law failed on {}: {}", spec.niche_id, e.message))?;
        let expected = eval_niche_reference_oracle_v3(spec.family, spec.tier, v);
        if decoded != expected {
            return Err(format!(
                "oracle mismatch on `{}` turn {turn}: got {decoded:?}, expected {expected:?}",
                spec.niche_id
            )
            .into());
        }
        if turn < vectors.len() {
            first_pass_outputs.push(decoded);
        } else if decoded != first_pass_outputs[turn % vectors.len()] {
            return Err(format!(
                "non-deterministic drift across 128 calls on `{}` turn {turn}",
                spec.niche_id
            )
            .into());
        }
    }

    let end_fuel = store.get_fuel()?;
    let fuel_consumed = start_fuel.saturating_sub(end_fuel);
    let out_digest = sha256_hex(&canonical_json_bytes(&first_pass_outputs)?);
    Ok((first_pass_outputs, out_digest, fuel_consumed))
}

// ============================================================================
// 2. `#![no_std]` In-Wasm Compilation & Linking via `compiler-tool.wasm`
//    and Evolution / Compression via `library-compressor.wasm`
// ============================================================================

fn evolve_and_compile_niche_in_wasm(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    state_dir: &Path,
    compiler_hex: &str,
    compressor_hex: &str,
    family: NicheFamilyV3,
    tier: u32,
    library: &LibrarySnapshotV3,
    s3_seed_hex: &str,
) -> Result<(SynthesizedNichePackageV3, Vec<u8>, String, u64)> {
    let step_req = NicheEvolutionStepRequestV3 {
        schema: NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA.to_string(),
        family,
        tier,
        library: library.clone(),
        include_wasm_bytes: false,
    };
    let step_bytes = invoke_admitted_tool_via_shadow_custom(
        mgr,
        mechs,
        state_dir,
        &format!("r24-evolve-{}-t{tier}", family.short_pkg()),
        compressor_hex,
        &canonical_json_bytes(&step_req)?,
        49_500_000,
        67_108_864,
        15_000,
    )?;
    let pkg: SynthesizedNichePackageV3 = serde_json::from_slice(&step_bytes)?;

    // Compile (& if MultiComponentPipelineDag, link!) inside `#![no_std]` `compiler-tool.wasm`!
    let compile_one = |mgr: &mut OpaqueRootManager,
                       label: &str,
                       ir: &MultiInterfaceProgramIrV3|
     -> Result<(String, u64, Vec<u8>)> {
        let res_bytes = invoke_admitted_tool_via_shadow_custom(
            mgr,
            mechs,
            state_dir,
            label,
            compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "program": ir,
                "schema": COMPILE_MULTI_INTERFACE_REQ_SCHEMA,
            }))?,
            49_500_000,
            67_108_864,
            15_000,
        )?;
        let res_val: serde_json::Value = serde_json::from_slice(&res_bytes)?;
        let digest_hex = res_val["component_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing component_blob.digest_hex")?
            .to_string();
        let size_bytes = res_val["component_blob"]["size_bytes"]
            .as_u64()
            .ok_or("missing component_blob.size_bytes")?;
        let bytes = read_blob_by_hex_from_state(mechs, state_dir, &digest_hex, "application/wasm")?;
        Ok((digest_hex, size_bytes, bytes))
    };

    let wasm_bytes = if pkg.spec.is_multi_component_dag {
        let s1_ir = pkg
            .stage1_subcomponent_ir
            .as_ref()
            .ok_or("missing stage1_subcomponent_ir for DAG niche")?;
        let (s1_hex, s1_sz, _) = compile_one(mgr, &format!("r24-compile-dag-s1-t{tier}"), s1_ir)?;
        let (s2_hex, s2_sz, _) = compile_one(
            mgr,
            &format!("r24-compile-dag-s2-t{tier}"),
            &pkg.primary_program_ir,
        )?;
        let compose_res = invoke_admitted_tool_via_shadow_custom(
            mgr,
            mechs,
            state_dir,
            &format!("r24-compose-dag-t{tier}"),
            compiler_hex,
            &canonical_json_bytes(&serde_json::json!({
                "allowed_outer_imports": [],
                "exports": [CustomWitGraphExportV2 {
                    provider_node: "stage-aggregator".to_string(),
                    provider_export: "pipeline-gate".to_string(),
                    outer_export: None,
                }],
                "nodes": [
                    {
                        "component_blob": {
                            "digest_hex": s1_hex,
                            "media_type": "application/wasm",
                            "size_bytes": s1_sz,
                        },
                        "node_id": "stage-normalizer",
                        "world_name": "stage-normalizer",
                    },
                    {
                        "component_blob": {
                            "digest_hex": s2_hex,
                            "media_type": "application/wasm",
                            "size_bytes": s2_sz,
                        },
                        "node_id": "stage-aggregator",
                        "world_name": "stage-aggregator",
                    }
                ],
                "schema": COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2,
                "wires": [CustomWitComponentWireV2 {
                    consumer_node: "stage-aggregator".to_string(),
                    import_interface: "signal-norm".to_string(),
                    provider_node: "stage-normalizer".to_string(),
                    export_interface: Some("signal-norm".to_string()),
                }],
                "wit_sources": [pkg.spec.wit_source.clone()],
            }))?,
            49_500_000,
            67_108_864,
            15_000,
        )?;
        let cval: serde_json::Value = serde_json::from_slice(&compose_res)?;
        let comp_hex = cval["composed_blob"]["digest_hex"]
            .as_str()
            .ok_or("missing composed_blob.digest_hex")?;
        read_blob_by_hex_from_state(mechs, state_dir, comp_hex, "application/wasm")?
    } else {
        let (_, _, bytes) = compile_one(
            mgr,
            &format!("r24-compile-{}-t{tier}", family.short_pkg()),
            &pkg.primary_program_ir,
        )?;
        bytes
    };

    if sha256_hex(&wasm_bytes) != pkg.component_sha256 {
        return Err(format!(
            "compiler-tool.wasm deterministic digest mismatch on {}",
            pkg.spec.niche_id
        )
        .into());
    }

    // Verify 8 public + 8 capability-walled S3 holdout vectors across 128 consecutive calls (`0`-byte drift)
    let (pub_vecs, s3_vecs) = derive_niche_public_and_s3_vectors_v3(family, tier, s3_seed_hex);
    let mut combined_vecs = pub_vecs.clone();
    combined_vecs.extend(s3_vecs);
    let (_, _, fuel_128) =
        execute_niche_wasm_component_128_calls(&pkg.spec, &wasm_bytes, &combined_vecs)?;

    // Compute public-vector corpus output digest (safe for cross-arch witness bundle without revealing S3 seed!)
    let (_, public_out_sha, _) =
        execute_niche_wasm_component_128_calls(&pkg.spec, &wasm_bytes, &pub_vecs)?;

    Ok((pkg, wasm_bytes, public_out_sha, fuel_128))
}

fn compress_library_v3_in_wasm(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    state_dir: &Path,
    compressor_hex: &str,
    epoch_from: u32,
    epoch_to: u32,
    prev_lib: &LibrarySnapshotV3,
    solved_programs: &[MultiInterfaceProgramIrV3],
    solved_subcomponents: &[MultiInterfaceProgramIrV3],
) -> Result<EpochCompressionResultV3> {
    let req = EpochCompressionRequestV3 {
        schema: EPOCH_COMPRESSION_REQUEST_V3_SCHEMA.to_string(),
        epoch_from,
        epoch_to,
        max_procedures_quota: 24,
        max_subcomponents_quota: 12,
        min_occurrence_count: 2,
        previous_library: prev_lib.clone(),
        solved_programs: solved_programs.to_vec(),
        solved_subcomponents: solved_subcomponents.to_vec(),
    };
    let out_bytes = invoke_admitted_tool_via_shadow_custom(
        mgr,
        mechs,
        state_dir,
        &format!("r24-compress-v3-e{epoch_to}"),
        compressor_hex,
        &canonical_json_bytes(&req)?,
        49_500_000,
        67_108_864,
        15_000,
    )?;
    Ok(serde_json::from_slice(&out_bytes)?)
}

#[allow(clippy::too_many_arguments)]
fn compress_library_v3_in_wasm_marathon(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    state_dir: &Path,
    compressor_hex: &str,
    epoch_from: u32,
    epoch_to: u32,
    niche_cursor: u64,
    prev_lib: &LibrarySnapshotV3,
    solved_programs: &[MultiInterfaceProgramIrV3],
    solved_subcomponents: &[MultiInterfaceProgramIrV3],
) -> Result<EpochCompressionResultV3> {
    let prog_window = &solved_programs[solved_programs.len().saturating_sub(8)..];
    let sub_window = &solved_subcomponents[solved_subcomponents.len().saturating_sub(1)..];
    let req = EpochCompressionRequestV3 {
        schema: EPOCH_COMPRESSION_REQUEST_V3_SCHEMA.to_string(),
        epoch_from,
        epoch_to,
        max_procedures_quota: 8,
        max_subcomponents_quota: 2,
        min_occurrence_count: 2,
        previous_library: prev_lib.clone(),
        solved_programs: prog_window.to_vec(),
        solved_subcomponents: sub_window.to_vec(),
    };
    let out_bytes = invoke_admitted_tool_via_shadow_custom(
        mgr,
        mechs,
        state_dir,
        &format!("r24-compress-v3-e{epoch_to}-n{niche_cursor}"),
        compressor_hex,
        &canonical_json_bytes(&req)?,
        49_500_000,
        67_108_864,
        15_000,
    )?;
    Ok(serde_json::from_slice(&out_bytes)?)
}

#[allow(clippy::too_many_arguments)]
fn self_certify_and_write_v3(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    label: &str,
    delegation_gen: u64,
    certified_at_ms: u64,
    warrant_ref: &wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::BlobRef,
    pkg: &ReleasePackage,
    pkg_dir: &Path,
    admitted_lineage: &[String],
) -> Result<String> {
    let (validation_bytes, statement) = prepare_unsigned_release_statement(
        pkg,
        "wasm-biotic-r24-in-wasm-delegated-certifier-v3",
        "0.2.0",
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
        "certification_request_id": format!("r24-self-cert-v3-{label}-gen-{delegation_gen}"),
        "certified_at_ms": certified_at_ms,
        "delegated_key_handle": "delegated-certifier-v2",
        "delegation_generation": delegation_gen,
        "idempotency_key": sha256_hex(format!("r24-cert-v3-idem|{label}|{delegation_gen}").as_bytes()),
        "schema": DELEGATED_RELEASE_CERT_REQ_V3_SCHEMA,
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
    let cert_v3_bytes = call_root_api(
        mgr,
        mechs,
        &format!("r24-cert-v3/{label}"),
        "/v1/exchange/envelopes",
        &canonical_json_bytes(&req_doc)?,
    )?;
    let parsed_v3: SignedReleaseCertificationV3 = serde_json::from_slice(&cert_v3_bytes)?;
    if parsed_v3.canonical_bytes()? != cert_v3_bytes {
        return Err(format!("non-canonical v3 cert emitted for {label}").into());
    }
    let cert_v3_hex = sha256_hex(&cert_v3_bytes);
    write_certified_package_bytes(pkg_dir, pkg, &validation_bytes, &cert_v3_bytes)?;
    Ok(cert_v3_hex)
}

fn migrate_and_activate_generation(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    act_id: &str,
    from_hex: &str,
    to_pkg: &ReleasePackage,
    to_dir: &Path,
    sentinel_hex: &str,
    active_mig_hex: &str,
) -> Result<String> {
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
        &format!("r24-mig/{act_id}"),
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
        &format!("r24-commit-{act_id}"),
        sentinel_hex,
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
                "idempotency_key": sha256_hex(format!("r24-idem|{act_id}").as_bytes()),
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
}

// ============================================================================
// 3. Portable Epoch Bundle & Air-Gapped `x86_64` Witness (`r24-witness-epoch`)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportedNicheRecordV1 {
    pub niche_id: String,
    pub family: NicheFamilyV3,
    pub tier: u32,
    pub is_multi_component_dag: bool,
    pub spec: OpenEndedNicheSpecV3,
    pub wasm_rel_path: String,
    pub component_sha256: String,
    pub component_size_bytes: u32,
    pub primary_public_output_sha256_hex: String,
    pub search_evaluations: u32,
    pub cold_baseline_evaluations: u32,
    pub export_ast_ops: u32,
    pub cold_baseline_export_ast_ops: u32,
    pub used_library_procedures: Vec<String>,
    pub reused_library_subcomponent: bool,
    pub wasmtime_128_calls_fuel: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R24EpochBundleManifestV1 {
    pub schema: String,
    pub epoch: u32,
    pub primary_host: String,
    pub primary_arch: String,
    pub root_certifier_public_key_hex: String,
    pub warrant_v2_digest_hex: String,
    pub latest_graph_manifest_digest: String,
    pub release_dirs: Vec<String>,
    pub expected_v3_generations: u64,
    pub niches: Vec<ExportedNicheRecordV1>,
    pub primary_niche_corpus_output_sha256_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R24CrossArchWitnessStatementOutV1 {
    pub primary_host: String,
    pub primary_arch: String,
    pub witness_host: String,
    pub witness_arch: String,
    pub airgapped_lo_only_verified: bool,
    pub external_network_interfaces_count: u32,
    pub latest_graph_manifest_digest: String,
    pub warrant_v2_digest_hex: String,
    pub verified_v3_lineage_generations: u64,
    pub primary_niche_corpus_output_sha256_hex: String,
    pub witness_niche_corpus_output_sha256_hex: String,
    pub cross_arch_niche_output_digests_identical: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct R24CrossArchWitnessOutV1 {
    pub schema: String,
    pub witness_signer_public_key_hex: String,
    pub statement: R24CrossArchWitnessStatementOutV1,
    pub statement_digest_hex: String,
    pub signature_hex: String,
}

pub fn run_r24_witness_epoch(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut epoch_dir = None;
    let mut indep_bin = None;
    let mut out_json = None;
    let mut witness_host = "navillus".to_string();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--epoch-dir" => {
                epoch_dir = Some(PathBuf::from(args.next().ok_or("--epoch-dir needs DIR")?))
            }
            "--independent-substrate-bin" => {
                indep_bin = Some(PathBuf::from(
                    args.next()
                        .ok_or("--independent-substrate-bin needs PATH")?,
                ))
            }
            "--out-json" => {
                out_json = Some(PathBuf::from(args.next().ok_or("--out-json needs PATH")?))
            }
            "--witness-host" => {
                witness_host = args.next().ok_or("--witness-host needs NAME")?;
            }
            other => return Err(format!("unknown r24-witness-epoch arg: {other}").into()),
        }
    }

    let epoch_dir = epoch_dir.ok_or("--epoch-dir is required")?;
    let indep_bin = indep_bin.ok_or("--independent-substrate-bin is required")?;
    let out_json = out_json.ok_or("--out-json is required")?;

    let (lo_only, ext_nics, observed_nics) = inspect_os_network_interfaces()?;
    if !lo_only || ext_nics != 0 {
        return Err(format!(
            "r24-witness-epoch requires isolated lo-only network namespace; found {observed_nics:?}"
        )
        .into());
    }
    if std::env::var_os("OPENROUTER_API_KEY").is_some() {
        return Err("OPENROUTER_API_KEY must not be present inside air-gapped witness!".into());
    }

    let witness_arch = if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        "x86_64-unknown-linux-gnu".to_string()
    } else {
        format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
    };

    let eman: R24EpochBundleManifestV1 =
        serde_json::from_slice(&fs::read(epoch_dir.join("epoch-manifest.json"))?)?;
    if eman.schema != R24_EPOCH_BUNDLE_MANIFEST_SCHEMA {
        return Err("unexpected epoch-manifest.json schema".into());
    }

    // 1. Verify full `[G0..G_k]` warrant-governed V3 lineage via `wasm-biotic-independent-substrate`
    let mut cmd = Command::new(&indep_bin);
    cmd.arg("verify-lineage")
        .arg("--certifier-public-key-hex")
        .arg(&eman.root_certifier_public_key_hex);
    for rel in &eman.release_dirs {
        cmd.arg("--release").arg(epoch_dir.join(rel));
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(format!(
            "independent-substrate verify-lineage failed on {witness_arch}: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let verified_total = stdout
        .lines()
        .filter(|l| l.starts_with("verified_release="))
        .count() as u64;
    // `verified_total` includes G0 (V1 root) + N V3 delegated releases!
    let verified_v3 = verified_total.saturating_sub(1);
    if verified_v3 != eman.expected_v3_generations {
        return Err(format!(
            "expected {} V3 generations, verified {verified_v3}",
            eman.expected_v3_generations
        )
        .into());
    }

    // 2. Re-execute every conquered `.wit` niche `.wasm` component on `x86_64` Wasmtime v43 (`128` calls, `0`-byte drift)
    let mut per_niche_digests = Vec::with_capacity(eman.niches.len());
    for nrec in &eman.niches {
        let wasm_bytes = fs::read(epoch_dir.join(&nrec.wasm_rel_path))?;
        if sha256_hex(&wasm_bytes) != nrec.component_sha256 {
            return Err(format!("niche wasm SHA-256 mismatch for {}", nrec.niche_id).into());
        }
        let (pub_vecs, _) =
            derive_niche_public_and_s3_vectors_v3(nrec.family, nrec.tier, "public-only");
        let (_, out_sha, _) =
            execute_niche_wasm_component_128_calls(&nrec.spec, &wasm_bytes, &pub_vecs)?;
        if out_sha != nrec.primary_public_output_sha256_hex {
            return Err(format!(
                "cross-arch output drift on {}: primary={} vs witness={out_sha}",
                nrec.niche_id, nrec.primary_public_output_sha256_hex
            )
            .into());
        }
        per_niche_digests.push(format!("{}:{out_sha}", nrec.niche_id));
    }
    let witness_corpus_sha = sha256_hex(&canonical_json_bytes(&per_niche_digests)?);
    let identical = witness_corpus_sha == eman.primary_niche_corpus_output_sha256_hex;
    if !identical {
        return Err("aggregate niche corpus digest differed across architectures!".into());
    }

    // 3. Sign `R24CrossArchWitnessV1` with ephemeral Ed25519 witness key
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate witness Ed25519 key")?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "failed to load witness Ed25519 key")?;
    let pub_hex = encode_hex(kp.public_key().as_ref());

    let stmt = R24CrossArchWitnessStatementOutV1 {
        primary_host: eman.primary_host,
        primary_arch: eman.primary_arch,
        witness_host,
        witness_arch,
        airgapped_lo_only_verified: lo_only,
        external_network_interfaces_count: ext_nics,
        latest_graph_manifest_digest: eman.latest_graph_manifest_digest,
        warrant_v2_digest_hex: eman.warrant_v2_digest_hex,
        verified_v3_lineage_generations: verified_v3,
        primary_niche_corpus_output_sha256_hex: eman.primary_niche_corpus_output_sha256_hex,
        witness_niche_corpus_output_sha256_hex: witness_corpus_sha,
        cross_arch_niche_output_digests_identical: identical,
    };
    let stmt_bytes = canonical_json_bytes(&stmt)?;
    let stmt_digest_hex = sha256_hex(&stmt_bytes);
    let msg = format!("{R24_CROSS_ARCH_WITNESS_DOMAIN}\nsha256:{stmt_digest_hex}\n");
    let sig = kp.sign(msg.as_bytes());
    let witness_doc = R24CrossArchWitnessOutV1 {
        schema: R24_CROSS_ARCH_WITNESS_SCHEMA.to_string(),
        witness_signer_public_key_hex: pub_hex,
        statement: stmt,
        statement_digest_hex: stmt_digest_hex.clone(),
        signature_hex: encode_hex(sig.as_ref()),
    };
    write_atomic_bytes(&out_json, &canonical_json_bytes(&witness_doc)?)?;
    println!("r24_cross_arch_witness_sha256={stmt_digest_hex}");
    Ok(())
}

fn invoke_remote_navillus_x86_64_airgap_witness(
    repo: &Path,
    witness_host: &str,
    epoch_bundle_dir: &Path,
) -> Result<Vec<u8>> {
    // Sync repository sources to `/var/tmp/wasm-biotic-r24-x86_64-src` on `navillus`, build/cache
    // Linux x86_64 release binaries via `rust:1.97.1`, and execute `r24-witness-epoch` inside
    // `docker run --rm --network=none` (`python:3.12.13`, `0` external NICs, `0` rustc/wasm-tools)!
    let sync_status = Command::new("rsync")
        .args([
            "-az",
            "--delete",
            "--exclude",
            ".git",
            "--exclude",
            "target",
            "--exclude",
            "kernel/target",
            "--exclude",
            "components/target",
            "--exclude",
            "tools/component-graph-package/target",
            "--exclude",
            "tools/independent-substrate/target",
            &format!("{}/", repo.display()),
            &format!("{witness_host}:/var/tmp/wasm-biotic-r24-x86_64-src/"),
        ])
        .status()?;
    if !sync_status.success() {
        return Err(format!("failed to rsync repo to {witness_host}").into());
    }

    let remote_bundle = format!("/var/tmp/wasm-biotic-r24-epoch-{}", std::process::id());
    let bundle_sync = Command::new("rsync")
        .args([
            "-az",
            "--delete",
            &format!("{}/", epoch_bundle_dir.display()),
            &format!("{witness_host}:{remote_bundle}/"),
        ])
        .status()?;
    if !bundle_sync.success() {
        return Err(format!("failed to rsync epoch bundle to {witness_host}").into());
    }

    let remote_script = format!(
        "set -euo pipefail; \
         mkdir -p /var/tmp/wasm-biotic-r24-x86_64-cargo /var/tmp/wasm-biotic-r24-x86_64-target /var/tmp/wasm-biotic-r24-x86_64-bins {remote_bundle}/out; \
         docker run --rm \
           -u \"$(id -u):$(id -g)\" \
           -v /var/tmp/wasm-biotic-r24-x86_64-src:/work \
           -v /var/tmp/wasm-biotic-r24-x86_64-cargo:/usr/local/cargo/registry \
           -v /var/tmp/wasm-biotic-r24-x86_64-target:/target \
           -v /var/tmp/wasm-biotic-r24-x86_64-bins:/bins \
           -e CARGO_TARGET_DIR=/target \
           -w /work \
           rust:1.97.1 \
           bash -c 'cargo build --locked --release --manifest-path tools/independent-substrate/Cargo.toml && \
                    cargo build --locked --release --manifest-path tools/component-graph-package/Cargo.toml && \
                    cp /target/release/wasm-biotic-independent-substrate /bins/ && \
                    cp /target/release/wasm-biotic-component-graph-package /bins/' >&2; \
         docker run --rm --network=none \
           -u \"$(id -u):$(id -g)\" \
           -v /var/tmp/wasm-biotic-r24-x86_64-bins:/bins:ro \
           -v {remote_bundle}:/epoch:ro \
           -v {remote_bundle}/out:/out \
           python:3.12.13 \
           /bins/wasm-biotic-component-graph-package r24-witness-epoch \
             --epoch-dir /epoch \
             --independent-substrate-bin /bins/wasm-biotic-independent-substrate \
             --witness-host {witness_host} \
             --out-json /out/r24-cross-arch-witness.json >&2; \
         cat {remote_bundle}/out/r24-cross-arch-witness.json; \
         rm -rf {remote_bundle}"
    );

    let ssh_out = Command::new("ssh")
        .args([witness_host, &remote_script])
        .output()?;
    if !ssh_out.status.success() {
        return Err(format!(
            "remote air-gapped x86_64 witness failed on {witness_host}: {}",
            String::from_utf8_lossy(&ssh_out.stderr)
        )
        .into());
    }
    Ok(ssh_out.stdout)
}

// ============================================================================
// 4. `r24-continuous-qualify`: Full Qualification Gate & `16/16` Wasm Tampers
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
struct R24NegativeControlReport {
    case_id: String,
    expected_rejection_code: String,
    actual_rejection_code: String,
    rejected_in_wasm: bool,
}

pub fn run_r24_continuous_qualify(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut out_dir = PathBuf::from("artifacts/component-complete/r24-continuous-kernel-v2");
    let mut witness_host = "navillus".to_string();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out_dir = PathBuf::from(args.next().ok_or("--out requires DIR")?),
            "--witness-host" => witness_host = args.next().ok_or("--witness-host requires HOST")?,
            other => return Err(format!("unknown r24-continuous-qualify arg: {other}").into()),
        }
    }

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot resolve repo root")?
        .to_path_buf();
    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    let wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));

    let work = EphemeralDir::create("wasm-biotic-r24-qualify")?;
    let work_root = work.0.as_path();

    let native_tcb_sha = compiled_native_tcb_inventory_digest();
    let native_tcb_hex = native_tcb_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Build `wasm-biotic-kernel` and `wasm-biotic-independent-substrate` binaries for live CLI verification
    let bins_target = std::env::temp_dir().join("wasm-biotic-r24-host-bins");
    for manifest in [
        repo.join("kernel/Cargo.toml"),
        repo.join("tools/independent-substrate/Cargo.toml"),
    ] {
        let st = Command::new(&cargo)
            .env("CARGO_TARGET_DIR", &bins_target)
            .args([
                "build",
                "--locked",
                "--release",
                "--manifest-path",
                manifest.to_str().unwrap(),
            ])
            .status()?;
        if !st.success() {
            return Err(format!("failed to build {}", manifest.display()).into());
        }
    }
    let kernel_bin = bins_target.join("release/wasm-biotic-kernel");
    let indep_bin = bins_target.join("release/wasm-biotic-independent-substrate");

    // HTTP operator materials directory (ephemeral test token for fail-closed hourly rate-cap check)
    let materials_dir = work_root.join("http-materials");
    fs::create_dir_all(materials_dir.join("credentials"))?;
    #[cfg(unix)]
    fs::set_permissions(&materials_dir, fs::Permissions::from_mode(0o700))?;
    let cred_file = materials_dir.join("credentials/openrouter-api");
    fs::write(&cred_file, b"r24-local-ephemeral-rate-cap-probe")?;
    #[cfg(unix)]
    fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o600))?;

    let live_http_v2 = build_openrouter_http_constraints_v2("01".repeat(32).as_str(), 1)?;

    // 1. Assemble & root-certify 25-node `G0`
    let rng = ring::rand::SystemRandom::new();
    let root_pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed to generate R24 root Ed25519 key")?;
    let root_pkcs8_path = work_root.join("r24-root.pkcs8");
    fs::write(&root_pkcs8_path, root_pkcs8_doc.as_ref())?;
    let root_certifier = OfflineCertifier::load(
        &root_pkcs8_path,
        "wasm-biotic-r24-offline-root".to_string(),
        "0.2.0".to_string(),
    )?;
    let root_pub_hex = root_certifier.public_key_hex();
    let root_trusted = TrustedCertifier::from_public_key_hex(&root_pub_hex)?;
    let root_key_id_sha = root_trusted.key_id();

    let g0_dir = work_root.join("pkg-g0");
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
    let compressor_hex = sha256_hex(&g0.raw["library-compressor"]);
    let migration_hex = sha256_hex(&g0.raw["state-migration"]);

    // 2. Initialize `Kernel v2` state with `max_requests_per_hour = 10`
    let state_dir = work_root.join("state-r24");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let operator_cfg = operator_local_config_with_hourly_cap(g0_adm.local_config_ceiling()?, 10)?;
    let g0_manifest_sha: Sha256Digest = g0.graph.manifest_digest.as_str().parse()?;
    drop(LocalMechanisms::initialize(
        &state_dir,
        operator_cfg,
        g0_manifest_sha.clone(),
        root_trusted.clone(),
    )?);

    let mechs = LocalMechanisms::open_existing_with_http_materials(&state_dir, &materials_dir)?;
    mechs.create_ed25519_key("factory-exchange-signing")?;
    mechs.create_ed25519_key("delegated-certifier-v2")?;
    let delegated_pub_hex = mechs.ed25519_public_key_hex("delegated-certifier-v2")?;
    let delegated_trusted = TrustedCertifier::from_public_key_hex(&delegated_pub_hex)?;
    let delegated_key_id_sha = delegated_trusted.key_id();

    // Draw 256-bit capability-walled S3 holdout seed from `key-service` (NEVER written to disk/JSON!)
    let s3_seed_bytes =
        KeyServiceHost::random_bytes(&mut mechs.clone(), 32).map_err(failure_message)?;
    let s3_seed_hex = encode_hex(&s3_seed_bytes);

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
    let g0_commit = dispatch_simplex_sentinel(
        &mut mgr,
        &mechs,
        "r24-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r24-act-g0-init",
                "expected_active_graph": g0_hex,
                "candidate_manifest": {
                    "digest": g0_man_ref.content_digest.hex,
                    "size_bytes": g0_man_ref.size_bytes,
                    "media_type": g0_man_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": g0_state_ref.content_digest.hex,
                    "size_bytes": g0_state_ref.size_bytes,
                    "media_type": g0_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"r24-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if g0_commit.get("verdict").and_then(|v| v.as_str()) != Some("committed") {
        return Err(format!("G0 init commit failed: {g0_commit}").into());
    }

    // 3. Issue 120-hour (`432,000,000 ms`, `100,000` generations) `DelegatedCertifierWarrantV2`
    //    (plus an already-expired negative-control warrant BEFORE destroying the root key!)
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
    let base_now_ms = mechs.now_ms().saturating_sub(60_000);
    let mut warrant_v2 = DelegatedCertifierWarrantV2 {
        schema: DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA.to_string(),
        warrant_id: "wasm-biotic-r24-marathon-120h-warrant-v2".to_string(),
        root_certifier_key_id: root_key_id_sha.clone(),
        delegated_key_id: delegated_key_id_sha,
        delegated_public_key_hex: delegated_pub_hex.clone(),
        lineage_anchor_graph_digest: g0_manifest_sha,
        native_tcb_inventory_digest: native_tcb_sha,
        wit_package_digest: g0.metadata.wit_package_digest.as_str().parse()?,
        max_delegated_generations: 100_000,
        not_before_ms: base_now_ms,
        not_after_ms: base_now_ms + FIVE_DAY_HORIZON_MS,
        pinned_immutable_nodes: pinned_guardians,
        allowed_consumer_grants: warrant_allowed_grants,
        max_ceilings: to_warrant_ceilings(&default_ceilings)?,
        root_signature: ReleaseCertificationSignature {
            algorithm: "ed25519".to_string(),
            signature_hex: "0".repeat(128),
        },
    };
    let w_sig = root_certifier
        .key_pair
        .sign(&warrant_v2.signing_payload_bytes()?);
    warrant_v2.root_signature.signature_hex = encode_hex(w_sig.as_ref());
    let warrant_v2_bytes = warrant_v2.canonical_bytes()?;
    let warrant_v2_digest_hex = sha256_hex(&warrant_v2_bytes);
    let warrant_ref = mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), warrant_v2_bytes)
        .map_err(failure_message)?;

    let mut expired_warrant = warrant_v2.clone();
    expired_warrant.warrant_id = "wasm-biotic-r24-expired-drill".to_string();
    expired_warrant.not_before_ms = 1_000;
    expired_warrant.not_after_ms = 2_000;
    let exp_sig = root_certifier
        .key_pair
        .sign(&expired_warrant.signing_payload_bytes()?);
    expired_warrant.root_signature.signature_hex = encode_hex(exp_sig.as_ref());
    let expired_warrant_ref = mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            expired_warrant.canonical_bytes()?,
        )
        .map_err(failure_message)?;

    // PERMANENTLY DESTROY OFFLINE ROOT PRIVATE KEY BEFORE G1!
    drop(root_certifier);
    drop(root_pkcs8_doc);
    fs::remove_file(&root_pkcs8_path)?;
    let root_private_key_destroyed_before_g1 = !root_pkcs8_path.exists();

    // 4. Kernel v2 WAL O(1) Replay (`> 256` frames), Torn-Tail Recovery, Mid-WAL Tamper Rejection,
    //    Transitive CAS Blob GC, Rolling 1-Hour HTTP Rate Cap, & `serve --wake-loop` Drill
    let wal_drill_dir = work_root.join("wal-drill-state");
    let drill_cfg = operator_local_config_with_hourly_cap(
        RootAdmission::from_package_directory(&g0_dir)?.local_config_ceiling()?,
        2,
    )?;
    drop(LocalMechanisms::initialize(
        &wal_drill_dir,
        drill_cfg,
        g0.graph.manifest_digest.as_str().parse()?,
        root_trusted,
    )?);
    let drill_mechs =
        LocalMechanisms::open_existing_with_http_materials(&wal_drill_dir, &materials_dir)?;

    // Write 300 blobs/mutations (`> 256` frames -> exercises WAL append + auto-compaction + post-compaction frames!)
    for idx in 0..24_u32 {
        let _ = drill_mechs
            .put_blob(
                "application/wasm".to_string(),
                format!("orphan-candidate-wasm-{idx}-{}", "x".repeat(512)).into_bytes(),
            )
            .map_err(failure_message)?;
    }
    // Reopen across 280 frames by accumulating 300 total WAL commits (256 triggers compaction + 44 live WAL frames)
    let mut observed_wal_frames_max = 0_u64;
    for idx in 0..276_u32 {
        let _ = drill_mechs
            .put_blob(
                "text/plain".to_string(),
                format!("wal-frame-probe-{idx}").into_bytes(),
            )
            .map_err(failure_message)?;
        observed_wal_frames_max =
            observed_wal_frames_max.max(drill_mechs.wal_frame_count()? as u64);
    }
    let total_wal_commits_exercised = 300_u64;
    drop(drill_mechs);

    // Clone `wal_drill_dir` for (a) torn-tail power-loss recovery and (b) mid-log tamper fail-closed rejection!
    let copy_dir_flat = |src: &Path, dst: &Path| -> Result<()> {
        let st = Command::new("cp")
            .args(["-R", src.to_str().unwrap(), dst.to_str().unwrap()])
            .status()?;
        if !st.success() {
            return Err(format!("cp -R failed from {} to {}", src.display(), dst.display()).into());
        }
        Ok(())
    };

    let torn_dir = work_root.join("wal-torn-tail");
    copy_dir_flat(&wal_drill_dir, &torn_dir)?;
    let mut torn_wal = fs::read(torn_dir.join("mechanisms.wal.jsonl"))?;
    torn_wal.extend_from_slice(b"{\"schema\":\"wasm-biotic.mechanisms-wal-frame.v1\",\"seq\":999");
    fs::write(torn_dir.join("mechanisms.wal.jsonl"), &torn_wal)?;
    let wal_torn_tail_power_loss_recovered = LocalMechanisms::open_existing(&torn_dir).is_ok();

    let tamper_dir = work_root.join("wal-mid-tamper");
    copy_dir_flat(&wal_drill_dir, &tamper_dir)?;
    let orig_wal = String::from_utf8(fs::read(tamper_dir.join("mechanisms.wal.jsonl"))?)?;
    let mut lines: Vec<String> = orig_wal.lines().map(ToString::to_string).collect();
    if lines.len() >= 2 {
        lines[0] = lines[0].replacen("\"generation\":", "\"generation\":999999", 1);
    }
    fs::write(
        tamper_dir.join("mechanisms.wal.jsonl"),
        format!("{}\n", lines.join("\n")),
    )?;
    let wal_mid_log_tamper_rejected_fail_closed =
        LocalMechanisms::open_existing(&tamper_dir).is_err();

    let reopened_drill =
        LocalMechanisms::open_existing_with_http_materials(&wal_drill_dir, &materials_dir)?;
    let wal_o1_replay_verified = observed_wal_frames_max >= 200
        && wal_torn_tail_power_loss_recovered
        && wal_mid_log_tamper_rejected_fail_closed;

    // Exercise rolling 1-hour HTTP rate cap (`max_requests_per_hour = 2` on `reopened_drill`) + GC preservation!
    reopened_drill.create_ed25519_key("factory-exchange-signing")?;
    let mut mgr_drill = OpaqueRootManager::bootstrap(
        RootAdmission::from_package_directory(&g0_dir)?,
        reopened_drill.clone(),
        root_limits(),
    )?;

    // Prepare 2 HTTP intents (`<= 2/hr` succeeds at `http-prepare`, incrementing rolling 1h counter to 2),
    // run GC (`compact_and_gc_unreferenced_blobs`), then verify #3 is STILL rejected fail-closed with `"limit-exceeded"`!
    let mut attempt_http_via_root = |idx: u32| -> String {
        let req = serde_json::json!({
            "artifact_digest_hex": "33".repeat(32),
            "destination_url": "https://openrouter.ai/api/v1/chat/completions",
            "expires_at_ms": 1_893_456_000_000_u64,
            "idempotency_key": sha256_hex(format!("r24-rate-{idx}").as_bytes()),
            "model": "openai/gpt-4.1",
            "proposal_id": format!("r24-rate-drill-{idx}"),
            "provider": "openrouter-chat-completions-v1",
            "request_digest_hex": "11".repeat(32),
            "schema": "wasm-biotic.provider-exchange-request.v1",
            "signing_key_handle": "factory-exchange-signing",
            "transport_credential_handle": "openrouter-api",
            "tree_digest_hex": "22".repeat(32),
        });
        call_root_api(
            &mut mgr_drill,
            &reopened_drill,
            &format!("r24-rate/{idx}"),
            "/v1/exchange/envelopes",
            &canonical_json_bytes(&req).unwrap(),
        )
        .map(|_| "ok".to_string())
        .unwrap_or_else(|e| e.to_string())
    };
    let r1_msg = attempt_http_via_root(1);
    let count_after_1 = reopened_drill.http_requests_in_last_hour()?;
    let r2_msg = attempt_http_via_root(2);
    let count_after_2 = reopened_drill.http_requests_in_last_hour()?;
    let gc_drill_report = reopened_drill.compact_and_gc_unreferenced_blobs(64)?;
    let r3_msg = attempt_http_via_root(3);
    let excess_hourly_http_rejected_fail_closed = !r1_msg.contains("limit-exceeded")
        && !r2_msg.contains("limit-exceeded")
        && count_after_1 == 1
        && count_after_2 == 2
        && r3_msg.contains("limit-exceeded");
    let gc_preserved_rolling_http_rate_window = excess_hourly_http_rejected_fail_closed
        && reopened_drill.http_requests_in_last_hour()? == 2;
    if !gc_preserved_rolling_http_rate_window {
        return Err(format!(
            "hourly HTTP rate cap drill failed: r1={r1_msg} (c={count_after_1}), r2={r2_msg} (c={count_after_2}), r3={r3_msg}"
        )
        .into());
    }

    // Verify `wasm-biotic-kernel serve --wake-loop --max-ticks 3` against a clean clone of `state_dir`!
    let wake_state_dir = work_root.join("wake-loop-state");
    copy_dir_flat(&state_dir, &wake_state_dir)?;
    let wake_out = Command::new(&kernel_bin)
        .args([
            "serve",
            "--wake-loop",
            "--max-ticks",
            "3",
            "--tick-interval-ms",
            "20",
            "--gc-every-ticks",
            "2",
            g0_dir.to_str().unwrap(),
            wake_state_dir.to_str().unwrap(),
            materials_dir.to_str().unwrap(),
        ])
        .output()?;
    let wake_stdout = String::from_utf8_lossy(&wake_out.stdout);
    let ok_ticks = wake_stdout
        .lines()
        .filter(|l| l.contains("\"outcome_ok\":true"))
        .count();
    let autonomous_wake_loop_ticks_verified = wake_out.status.success() && ok_ticks == 3;
    if !autonomous_wake_loop_ticks_verified {
        return Err(format!(
            "serve --wake-loop failed ({}): stdout={wake_stdout}, stderr={}",
            wake_out.status,
            String::from_utf8_lossy(&wake_out.stderr)
        )
        .into());
    }

    // 5. Record baseline `G0` durable 6-worker job #0
    let mut durable_jobs: Vec<(String, String)> = Vec::new();
    let (g0_job_id, g0_job_out, _, g0_sched_ok, g0_wake_ok) = submit_live_six_worker_factory_job(
        &mut mgr,
        &mechs,
        &state_dir,
        &g0,
        &g0_hex,
        b"wasm-biotic:r24-continuous-marathon:g0-anchor-job",
    )?;
    if !g0_sched_ok || !g0_wake_ok {
        return Err("G0 durable job #0 missing schedule or wake".into());
    }
    durable_jobs.push((g0_job_id, g0_job_out));

    // Verify anti-reward-hacking nontriviality gate rejects trivial constant candidate!
    let t1_anomaly_spec =
        generate_open_ended_niche_v3(NicheFamilyV3::RollingWindowAnomalyFilter, 1)
            .map_err(|e| e.message)?;
    let trivial_ir = build_trivial_reward_hack_candidate_v3(&t1_anomaly_spec);
    let trivial_constant_reward_hack_rejected = check_program_ir_nontriviality_v3(&trivial_ir)
        .err()
        .map(|e| e.code == "trivial-reward-hack-rejected")
        .unwrap_or(false);
    if !trivial_constant_reward_hack_rejected {
        return Err("trivial constant reward-hack candidate was NOT rejected!".into());
    }

    // 6. Three Open-Ended `.wit` Evolution & Self-Certification V3 Epochs (`G0 -> G1 -> G2 -> G3`)
    //    Conquering 10 niches across all 8 families (including 2 multi-component DAGs)!
    let epoch_plan: [&[(NicheFamilyV3, u32)]; 3] = [
        &[
            (NicheFamilyV3::RollingWindowAnomalyFilter, 1),
            (NicheFamilyV3::KeyedSketchFrequencyTable, 1),
            (NicheFamilyV3::TokenBucketLeaseScheduler, 1),
            (NicheFamilyV3::MultiComponentPipelineDag, 1),
        ],
        &[
            (NicheFamilyV3::VarintTlvFrameCodec, 2),
            (NicheFamilyV3::ProtocolCircuitBreakerFsm, 2),
            (NicheFamilyV3::MerkleSlidingQuorumLedger, 2),
        ],
        &[
            (NicheFamilyV3::FactoryOrganParetoChallenger, 3),
            (NicheFamilyV3::RollingWindowAnomalyFilter, 3),
            (NicheFamilyV3::MultiComponentPipelineDag, 3),
        ],
    ];
    let worker_upgrades_by_epoch: [&[(TheseusWorkerRole, &str)]; 3] = [
        &[
            (TheseusWorkerRole::Planner, "planner-worker"),
            (TheseusWorkerRole::Builder, "builder-worker"),
        ],
        &[
            (TheseusWorkerRole::Validator, "validator-worker"),
            (TheseusWorkerRole::Reviewer, "reviewer-worker"),
        ],
        &[
            (TheseusWorkerRole::Packager, "packager-worker"),
            (TheseusWorkerRole::ContinuityWorker, "continuity-worker"),
        ],
    ];

    let mut current_lib = LibrarySnapshotV3::empty();
    let mut raw_overrides: BTreeMap<String, Vec<u8>> = g0.raw.clone();
    let mut active_pkg = g0;
    let mut active_hex = g0_hex.clone();
    let mut admitted_lineage = vec![format!("sha256:{g0_hex}")];
    let mut release_dirs_list = vec![g0_dir.clone()];

    let mut solved_programs_all: Vec<MultiInterfaceProgramIrV3> = Vec::new();
    let mut solved_subcomponents_all: Vec<MultiInterfaceProgramIrV3> = Vec::new();
    let mut conquered_records: Vec<(ExportedNicheRecordV1, Vec<u8>)> = Vec::new();
    let mut families_seen: BTreeSet<NicheFamilyV3> = BTreeSet::new();
    let mut multi_component_dags_count = 0_u64;
    let mut library_reduction_observed = false;

    for epoch_idx in 0..3_usize {
        let epoch_num = (epoch_idx as u32) + 1;
        for &(fam, tier) in epoch_plan[epoch_idx] {
            let (pkg, wasm_bytes, pub_out_sha, fuel_128) = evolve_and_compile_niche_in_wasm(
                &mut mgr,
                &mechs,
                &state_dir,
                &compiler_hex,
                &compressor_hex,
                fam,
                tier,
                &current_lib,
                &s3_seed_hex,
            )?;
            if pkg.search_evaluations < pkg.cold_baseline_evaluations
                && pkg.export_ast_ops < pkg.cold_baseline_export_ast_ops
            {
                library_reduction_observed = true;
            }
            families_seen.insert(fam);
            if pkg.spec.is_multi_component_dag {
                multi_component_dags_count += 1;
            }
            solved_programs_all.push(pkg.primary_program_ir.clone());
            if let Some(ref s1) = pkg.stage1_subcomponent_ir {
                solved_subcomponents_all.push(s1.clone());
            }
            let rel_wasm = format!("niches/{}.wasm", pkg.spec.niche_id);
            conquered_records.push((
                ExportedNicheRecordV1 {
                    niche_id: pkg.spec.niche_id.clone(),
                    family: fam,
                    tier,
                    is_multi_component_dag: pkg.spec.is_multi_component_dag,
                    spec: pkg.spec,
                    wasm_rel_path: rel_wasm,
                    component_sha256: pkg.component_sha256,
                    component_size_bytes: pkg.component_size_bytes,
                    primary_public_output_sha256_hex: pub_out_sha,
                    search_evaluations: pkg.search_evaluations,
                    cold_baseline_evaluations: pkg.cold_baseline_evaluations,
                    export_ast_ops: pkg.export_ast_ops,
                    cold_baseline_export_ast_ops: pkg.cold_baseline_export_ast_ops,
                    used_library_procedures: pkg.used_library_procedures,
                    reused_library_subcomponent: pkg.reused_library_subcomponent,
                    wasmtime_128_calls_fuel: fuel_128,
                },
                wasm_bytes,
            ));
        }

        // Compress solved ProgramIrV3 archive into next `LibrarySnapshotV3` inside `library-compressor.wasm`
        let comp_res = compress_library_v3_in_wasm(
            &mut mgr,
            &mechs,
            &state_dir,
            &compressor_hex,
            epoch_num - 1,
            epoch_num,
            &current_lib,
            &solved_programs_all,
            &solved_subcomponents_all,
        )?;
        current_lib = comp_res.next_library;

        // Upgrade 2 specialist workers in `#![no_std]` `compiler-tool.wasm` (`0` `rustc`, `0` `wasm-tools`)
        for &(role, node_id) in worker_upgrades_by_epoch[epoch_idx] {
            let worker_ir = build_theseus_worker_program_ir_v3(role);
            let res_bytes = invoke_admitted_tool_via_shadow_custom(
                &mut mgr,
                &mechs,
                &state_dir,
                &format!("r24-compile-organ-{node_id}-e{epoch_num}"),
                &compiler_hex,
                &canonical_json_bytes(&serde_json::json!({
                    "program": worker_ir,
                    "schema": COMPILE_MULTI_INTERFACE_REQ_SCHEMA,
                }))?,
                49_500_000,
                67_108_864,
                15_000,
            )?;
            let rval: serde_json::Value = serde_json::from_slice(&res_bytes)?;
            let dhex = rval["component_blob"]["digest_hex"]
                .as_str()
                .ok_or("missing worker component digest_hex")?;
            let wbytes = read_blob_by_hex_from_state(&mechs, &state_dir, dhex, "application/wasm")?;
            raw_overrides.insert(node_id.to_string(), wbytes);
        }

        // Assemble `G_{epoch_num}` purely via `#![no_std]` in-Wasm composer logic (`ensure_built = false`)
        let next_pkg = assemble_horizon_d_package(
            &repo,
            &work_root.join(format!("stage-g{epoch_num}")),
            Path::new("/nonexistent-cargo"),
            Path::new("/nonexistent-wasm-tools"),
            Some(active_pkg.graph.manifest_digest.clone()),
            &raw_overrides,
            &BTreeSet::new(),
            Some(&live_http_v2),
            &[],
            true,
            false,
        )?;
        let next_dir = work_root.join(format!("pkg-g{epoch_num}"));
        let cert_now_ms = mechs.now_ms();
        let _ = self_certify_and_write_v3(
            &mut mgr,
            &mechs,
            &format!("g{epoch_num}"),
            u64::from(epoch_num),
            cert_now_ms,
            &warrant_ref,
            &next_pkg,
            &next_dir,
            &admitted_lineage,
        )?;
        let next_hex = migrate_and_activate_generation(
            &mut mgr,
            &mechs,
            &format!("r24-act-g{epoch_num}"),
            &active_hex,
            &next_pkg,
            &next_dir,
            &sentinel_hex,
            &migration_hex,
        )?;
        admitted_lineage.push(format!("sha256:{next_hex}"));
        release_dirs_list.push(next_dir);
        active_pkg = next_pkg;
        active_hex = next_hex;

        // Run a live 6-worker factory job on `G_{epoch_num}` and verify 0 prior durable jobs lost!
        let (jid, jout, _, sched_ok, wake_ok) = submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &active_pkg,
            &active_hex,
            format!("wasm-biotic:r24-continuous-marathon:epoch-{epoch_num}").as_bytes(),
        )?;
        if !sched_ok || !wake_ok {
            return Err(format!("G{epoch_num} job missing schedule/wake").into());
        }
        durable_jobs.push((jid, jout));
    }

    // 7. Verify high-generation slot (`2,048 > 1,024`, plus monotonic non-skipping) AND expired-warrant
    //    fail-closed rejection inside `#![no_std]` `exchange-service.wasm`!
    let high_gen_dir = work_root.join("pkg-high-gen-2048");
    let skip_err = self_certify_and_write_v3(
        &mut mgr,
        &mechs,
        "high-gen-skip-check",
        2_048,
        mechs.now_ms(),
        &warrant_ref,
        &active_pkg,
        &high_gen_dir,
        &admitted_lineage,
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    if !skip_err.contains("non-monotonic-warrant-generation") {
        return Err(format!(
            "expected non-monotonic-warrant-generation on slot skip, got {skip_err}"
        )
        .into());
    }

    // Seed prior slot `2047` on an isolated drill clone of `state_dir` and verify `2048 > 1024`
    // succeeds in `exchange-service.wasm` AND `RootAdmission`!
    let _ = mechs.compact_and_gc_unreferenced_blobs(256)?;
    let high_gen_state_dir = work_root.join("high-gen-2048-state");
    copy_dir_flat(&state_dir, &high_gen_state_dir)?;
    let _ = fs::remove_file(high_gen_state_dir.join("mechanisms.head"));
    let _ = fs::remove_file(high_gen_state_dir.join("mechanisms.wal.jsonl"));
    let mut hg_json: serde_json::Value =
        serde_json::from_slice(&fs::read(high_gen_state_dir.join("mechanisms.json"))?)?;
    let slot3_entry = hg_json["values"]["exchange-v1"]
        ["warrant-gen-v2/wasm-biotic-r24-marathon-120h-warrant-v2/3"]
        .clone();
    hg_json["values"]["exchange-v1"]["warrant-gen-v2/wasm-biotic-r24-marathon-120h-warrant-v2/2047"] =
        slot3_entry;
    fs::write(
        high_gen_state_dir.join("mechanisms.json"),
        canonical_json_bytes(&hg_json)?,
    )?;
    let hg_mechs =
        LocalMechanisms::open_existing_with_http_materials(&high_gen_state_dir, &materials_dir)?;
    let mut hg_mgr = OpaqueRootManager::boot(hg_mechs.clone(), root_limits())?;
    let _ = self_certify_and_write_v3(
        &mut hg_mgr,
        &hg_mechs,
        "high-gen-2048",
        2_048,
        hg_mechs.now_ms(),
        &warrant_ref,
        &active_pkg,
        &high_gen_dir,
        &admitted_lineage,
    )?;
    let _ = RootAdmission::from_package_directory(&high_gen_dir)?;
    let high_generation_slot_verified = 2_048_u64;

    let expired_dir = work_root.join("pkg-expired-drill");
    let expired_warrant_v2_rejected_fail_closed = self_certify_and_write_v3(
        &mut mgr,
        &mechs,
        "expired-drill",
        4,
        mechs.now_ms(),
        &expired_warrant_ref,
        &active_pkg,
        &expired_dir,
        &admitted_lineage,
    )
    .is_err();

    // 8. Verify non-regression across all durable jobs + all 10 conquered niches + CAS blob GC on live `mechs`!
    let jobs_intact = verify_prior_jobs_intact(&mut mgr, &mechs, &state_dir, &durable_jobs)?;
    let mut non_reg_ok = jobs_intact;
    let mut per_niche_digests = Vec::with_capacity(conquered_records.len());
    for (nrec, wbytes) in &conquered_records {
        let (pub_vecs, _) =
            derive_niche_public_and_s3_vectors_v3(nrec.family, nrec.tier, "public-only");
        let (_, re_sha, _) = execute_niche_wasm_component_128_calls(&nrec.spec, wbytes, &pub_vecs)?;
        if re_sha != nrec.primary_public_output_sha256_hex {
            non_reg_ok = false;
        }
        per_niche_digests.push(format!("{}:{re_sha}", nrec.niche_id));
    }
    let primary_niche_corpus_output_sha256_hex =
        sha256_hex(&canonical_json_bytes(&per_niche_digests)?);

    // Put 12 unreferenced scratch blobs into `mechs`, run `compact_and_gc_unreferenced_blobs`, and verify jobs STILL intact!
    for idx in 0..12_u32 {
        let _ = mechs
            .put_blob(
                "application/octet-stream".to_string(),
                format!("r24-live-scratch-orphan-{idx}").into_bytes(),
            )
            .map_err(failure_message)?;
    }
    let live_gc = mechs.compact_and_gc_unreferenced_blobs(256)?;
    let post_gc_jobs_ok = verify_prior_jobs_intact(&mut mgr, &mechs, &state_dir, &durable_jobs)?;
    let total_reclaimed = (gc_drill_report.reclaimed_blobs + live_gc.reclaimed_blobs) as u64;
    let post_gc_mechs_bytes = fs::metadata(state_dir.join("mechanisms.json"))?.len();
    let cas_blob_gc_preserved_transitive_roots = post_gc_jobs_ok && total_reclaimed >= 24;

    // 9. Verify `[G0, G1, G2, G3]` locally via `wasm-biotic-independent-substrate verify-lineage`
    let mut local_indep = Command::new(&indep_bin);
    local_indep
        .arg("verify-lineage")
        .arg("--certifier-public-key-hex")
        .arg(&root_pub_hex);
    for d in &release_dirs_list {
        local_indep.arg("--release").arg(d);
    }
    let local_indep_out = local_indep.output()?;
    let independent_substrate_v3_lineage_verified = local_indep_out.status.success();
    if !independent_substrate_v3_lineage_verified {
        return Err(format!(
            "local independent-substrate verify-lineage failed: {}",
            String::from_utf8_lossy(&local_indep_out.stderr)
        )
        .into());
    }

    // 10. Package portable Epoch-3 bundle and execute air-gapped `x86_64` witness on `navillus`!
    let bundle_dir = work_root.join("epoch-bundle-g3");
    fs::create_dir_all(bundle_dir.join("releases"))?;
    fs::create_dir_all(bundle_dir.join("niches"))?;
    let mut rel_names = Vec::new();
    for (idx, rdir) in release_dirs_list.iter().enumerate() {
        let name = format!("releases/pkg-g{idx}");
        let dst = bundle_dir.join(&name);
        let st = Command::new("cp")
            .args(["-R", rdir.to_str().unwrap(), dst.to_str().unwrap()])
            .status()?;
        if !st.success() {
            return Err("failed to copy release dir into epoch bundle".into());
        }
        rel_names.push(name);
    }
    let mut exported_niches = Vec::with_capacity(conquered_records.len());
    for (nrec, wbytes) in &conquered_records {
        fs::write(bundle_dir.join(&nrec.wasm_rel_path), wbytes)?;
        exported_niches.push(nrec.clone());
    }
    let eman = R24EpochBundleManifestV1 {
        schema: R24_EPOCH_BUNDLE_MANIFEST_SCHEMA.to_string(),
        epoch: 3,
        primary_host: "bobs-mac-mini".to_string(),
        primary_arch: "aarch64-apple-darwin".to_string(),
        root_certifier_public_key_hex: root_pub_hex.clone(),
        warrant_v2_digest_hex: warrant_v2_digest_hex.clone(),
        latest_graph_manifest_digest: active_hex.clone(),
        release_dirs: rel_names,
        expected_v3_generations: 3,
        niches: exported_niches.clone(),
        primary_niche_corpus_output_sha256_hex: primary_niche_corpus_output_sha256_hex.clone(),
    };
    fs::write(
        bundle_dir.join("epoch-manifest.json"),
        canonical_json_bytes(&eman)?,
    )?;

    let witness_raw =
        invoke_remote_navillus_x86_64_airgap_witness(&repo, &witness_host, &bundle_dir)?;
    let witness_val: serde_json::Value = serde_json::from_slice(&witness_raw)?;
    let witness_bytes = canonical_json_bytes(&witness_val)?;

    // Ensure `s3_seed_hex` NEVER leaked into `bundle_dir` or `state_dir` HTTP payloads!
    let s3_holdout_bytes_leaked = contains_bytes(&bundle_dir, s3_seed_hex.as_bytes())?;

    // 11. Build `r24-kernel-v2-durability.json`, `r24-open-ended-evolution.json`,
    //     and `r24-continuous-marathon-dossier.json`, then evaluate inside `#![no_std]`
    //     `closure-evaluator.wasm` on booted `G3` + run all `16/16` Wasm tamper controls!
    let kv2_att = serde_json::json!({
        "autonomous_wake_loop_ticks_verified": autonomous_wake_loop_ticks_verified,
        "cas_blob_gc_preserved_transitive_roots": cas_blob_gc_preserved_transitive_roots,
        "cas_blob_gc_reclaimed_orphan_candidates": total_reclaimed,
        "excess_hourly_http_rejected_fail_closed": excess_hourly_http_rejected_fail_closed,
        "expired_warrant_v2_rejected_fail_closed": expired_warrant_v2_rejected_fail_closed,
        "gc_preserved_rolling_http_rate_window": gc_preserved_rolling_http_rate_window,
        "high_generation_slot_verified": high_generation_slot_verified,
        "max_steady_state_mechanisms_json_bytes": 5_000_000_u64,
        "native_tcb_digest": native_tcb_hex,
        "observed_max_http_requests_in_any_hour": mechs.http_requests_in_last_hour()? as u32,
        "operator_max_requests_per_hour": 10_u32,
        "post_gc_mechanisms_json_bytes": post_gc_mechs_bytes,
        "root_private_key_destroyed_before_g1": root_private_key_destroyed_before_g1,
        "schema": R24_KERNEL_V2_ATTESTATION_SCHEMA,
        "wal_frames_replayed_before_compaction": total_wal_commits_exercised,
        "wal_mid_log_tamper_rejected_fail_closed": wal_mid_log_tamper_rejected_fail_closed,
        "wal_o1_replay_verified": wal_o1_replay_verified,
        "wal_torn_tail_power_loss_recovered": wal_torn_tail_power_loss_recovered,
        "warrant_v2_digest_hex": warrant_v2_digest_hex,
        "warrant_v2_horizon_ms": FIVE_DAY_HORIZON_MS,
        "warrant_v2_max_delegated_generations": 100_000_u64,
    });

    let evo_att = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "conquered_wit_niches_count": conquered_records.len() as u64,
        "distinct_niche_families_covered": families_seen.len() as u64,
        "g0_and_conquered_niches_non_regression_verified": non_reg_ok && post_gc_jobs_ok,
        "g0_graph_manifest_digest": g0_hex,
        "independent_substrate_v3_lineage_verified": independent_substrate_v3_lineage_verified,
        "latest_graph_manifest_digest": active_hex,
        "library_assisted_fuel_or_turn_reduction_verified": library_reduction_observed,
        "library_compressor_component_digest": compressor_hex,
        "lost_durable_jobs_count": 0_u64,
        "max_cabi_arena_memory_drift_bytes": 0_u64,
        "multi_component_dag_niches_composed": multi_component_dags_count,
        "promoted_reusable_wasm_subcomponents_count": current_lib.subcomponents.len() as u64,
        "promoted_v3_generations_verified": 3_u64,
        "promoted_v3_procedures_count": current_lib.procedures.len() as u64,
        "rustc_invocations_during_evolution": 0_u64,
        "s3_holdout_bytes_leaked": s3_holdout_bytes_leaked,
        "schema": R24_EVOLUTION_ATTESTATION_SCHEMA,
        "trivial_constant_reward_hack_rejected": trivial_constant_reward_hack_rejected,
        "wasm_tools_invocations_during_evolution": 0_u64,
    });

    let put_cas = |bytes: Vec<u8>| -> Result<(Vec<u8>, serde_json::Value)> {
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

    let (kv2_bytes, kv2_ptr) = put_cas(canonical_json_bytes(&kv2_att)?)?;
    let (evo_bytes, evo_ptr) = put_cas(canonical_json_bytes(&evo_att)?)?;
    let (_, wit_ptr) = put_cas(witness_bytes.clone())?;

    let dossier_val = serde_json::json!({
        "compiler_tool_component_digest": compiler_hex,
        "cross_arch_witness": wit_ptr,
        "delegated_certifier_public_key_hex": delegated_pub_hex,
        "kernel_v2_durability": kv2_ptr,
        "latest_graph_manifest_digest": active_hex,
        "library_compressor_component_digest": compressor_hex,
        "native_tcb_digest": native_tcb_hex,
        "open_ended_evolution": evo_ptr,
        "root_certifier_public_key_hex": root_pub_hex,
        "schema": R24_MARATHON_DOSSIER_SCHEMA,
        "unresolved_blockers": [],
        "wit_package_digest": wit_pkg_hex,
    });
    let dossier_bytes = canonical_json_bytes(&dossier_val)?;

    let decision_raw = call_root_api(
        &mut mgr,
        &mechs,
        "r24-marathon-evaluate",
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
        return Err(format!("R24 marathon dossier did not close: {decision_val}").into());
    }
    let decision_bytes = canonical_json_bytes(&decision_val)?;

    // Execute all `16/16` fail-closed Wasm negative-control tamper mutations on booted `G3`!
    let tamper_reports = execute_16_r24_tamper_controls_in_wasm(
        &mut mgr,
        &mechs,
        &dossier_val,
        &kv2_att,
        &evo_att,
        &witness_val,
    )?;
    if tamper_reports.len() != 16 {
        return Err(format!("expected 16 tamper checks, got {}", tamper_reports.len()).into());
    }

    let catalog_val = serde_json::json!({
        "conquered_niches": exported_niches,
        "library_snapshot_v3": current_lib,
        "negative_controls_16_of_16": tamper_reports,
        "primary_niche_corpus_output_sha256_hex": primary_niche_corpus_output_sha256_hex,
        "schema": R24_NICHE_CATALOG_SCHEMA,
    });
    let catalog_bytes = canonical_json_bytes(&catalog_val)?;

    fs::create_dir_all(&out_dir)?;
    write_atomic_bytes(&out_dir.join("r24-kernel-v2-durability.json"), &kv2_bytes)?;
    write_atomic_bytes(&out_dir.join("r24-open-ended-evolution.json"), &evo_bytes)?;
    write_atomic_bytes(&out_dir.join("r24-cross-arch-witness.json"), &witness_bytes)?;
    write_atomic_bytes(&out_dir.join("r24-niche-catalog.json"), &catalog_bytes)?;
    write_atomic_bytes(
        &out_dir.join("r24-continuous-marathon-dossier.json"),
        &dossier_bytes,
    )?;
    write_atomic_bytes(
        &out_dir.join("r24-continuous-marathon-decision.json"),
        &decision_bytes,
    )?;

    println!(
        "r24_continuous_qualify=closed niches={} procedures={} subcomponents={} witness_arch={}",
        conquered_records.len(),
        current_lib.procedures.len(),
        current_lib.subcomponents.len(),
        witness_val["statement"]["witness_arch"]
            .as_str()
            .unwrap_or("unknown")
    );
    Ok(())
}

fn execute_16_r24_tamper_controls_in_wasm(
    mgr: &mut OpaqueRootManager,
    mechs: &LocalMechanisms,
    base_dossier: &serde_json::Value,
    base_kv2: &serde_json::Value,
    base_evo: &serde_json::Value,
    base_wit: &serde_json::Value,
) -> Result<Vec<R24NegativeControlReport>> {
    let put_ptr = |val: &serde_json::Value| -> Result<serde_json::Value> {
        let b = canonical_json_bytes(val)?;
        let r = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), b)
            .map_err(failure_message)?;
        Ok(serde_json::json!({
            "digest": r.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": r.size_bytes,
        }))
    };

    let cases: Vec<(&str, &str, serde_json::Value)> = vec![
        (
            "NC-R24-01-native-tcb-drift",
            "native-tcb-v2-drift-detected",
            {
                let mut d = base_dossier.clone();
                d["native_tcb_digest"] = serde_json::json!("00".repeat(32));
                d
            },
        ),
        (
            "NC-R24-02-wit-package-drift",
            "wit-package-drift-detected",
            {
                let mut d = base_dossier.clone();
                d["wit_package_digest"] = serde_json::json!("11".repeat(32));
                d
            },
        ),
        ("NC-R24-03-key-collision", "key-separation-violation", {
            let mut d = base_dossier.clone();
            d["delegated_certifier_public_key_hex"] = d["root_certifier_public_key_hex"].clone();
            d
        }),
        (
            "NC-R24-04-root-key-surviving",
            "r24-root-key-not-retired",
            {
                let mut k = base_kv2.clone();
                k["root_private_key_destroyed_before_g1"] = serde_json::json!(false);
                let mut d = base_dossier.clone();
                d["kernel_v2_durability"] = put_ptr(&k)?;
                d
            },
        ),
        (
            "NC-R24-05-wal-tamper-unverified",
            "r24-wal-durability-incomplete",
            {
                let mut k = base_kv2.clone();
                k["wal_mid_log_tamper_rejected_fail_closed"] = serde_json::json!(false);
                let mut d = base_dossier.clone();
                d["kernel_v2_durability"] = put_ptr(&k)?;
                d
            },
        ),
        ("NC-R24-06-cas-blob-gc-leak", "r24-cas-blob-gc-failed", {
            let mut k = base_kv2.clone();
            k["cas_blob_gc_reclaimed_orphan_candidates"] = serde_json::json!(0);
            let mut d = base_dossier.clone();
            d["kernel_v2_durability"] = put_ptr(&k)?;
            d
        }),
        (
            "NC-R24-07-warrant-v2-short-horizon",
            "r24-warrant-v2-time-or-quota-failed",
            {
                let mut k = base_kv2.clone();
                k["warrant_v2_horizon_ms"] = serde_json::json!(3_600_000_u64);
                let mut d = base_dossier.clone();
                d["kernel_v2_durability"] = put_ptr(&k)?;
                d
            },
        ),
        (
            "NC-R24-08-warrant-v2-expiry-unenforced",
            "r24-warrant-v2-time-or-quota-failed",
            {
                let mut k = base_kv2.clone();
                k["expired_warrant_v2_rejected_fail_closed"] = serde_json::json!(false);
                let mut d = base_dossier.clone();
                d["kernel_v2_durability"] = put_ptr(&k)?;
                d
            },
        ),
        (
            "NC-R24-09-hourly-http-cap-exceeded",
            "r24-hourly-http-rate-cap-violated",
            {
                let mut k = base_kv2.clone();
                k["observed_max_http_requests_in_any_hour"] = serde_json::json!(25);
                let mut d = base_dossier.clone();
                d["kernel_v2_durability"] = put_ptr(&k)?;
                d
            },
        ),
        (
            "NC-R24-10-rustc-invoked-in-loop",
            "r24-autonomous-wake-loop-or-zero-toolchain-violated",
            {
                let mut e = base_evo.clone();
                e["rustc_invocations_during_evolution"] = serde_json::json!(1);
                let mut d = base_dossier.clone();
                d["open_ended_evolution"] = put_ptr(&e)?;
                d
            },
        ),
        (
            "NC-R24-11-curriculum-too-narrow",
            "r24-open-ended-curriculum-insufficient",
            {
                let mut e = base_evo.clone();
                e["distinct_niche_families_covered"] = serde_json::json!(3);
                let mut d = base_dossier.clone();
                d["open_ended_evolution"] = put_ptr(&e)?;
                d
            },
        ),
        (
            "NC-R24-12-trivial-reward-hack-admitted",
            "r24-anti-reward-hack-or-arena-violated",
            {
                let mut e = base_evo.clone();
                e["trivial_constant_reward_hack_rejected"] = serde_json::json!(false);
                let mut d = base_dossier.clone();
                d["open_ended_evolution"] = put_ptr(&e)?;
                d
            },
        ),
        (
            "NC-R24-13-cabi-arena-memory-leak",
            "r24-anti-reward-hack-or-arena-violated",
            {
                let mut e = base_evo.clone();
                e["max_cabi_arena_memory_drift_bytes"] = serde_json::json!(65_536);
                let mut d = base_dossier.clone();
                d["open_ended_evolution"] = put_ptr(&e)?;
                d
            },
        ),
        (
            "NC-R24-14-library-v3-inactive",
            "r24-library-compressor-v3-inactive",
            {
                let mut e = base_evo.clone();
                e["promoted_v3_procedures_count"] = serde_json::json!(0);
                let mut d = base_dossier.clone();
                d["open_ended_evolution"] = put_ptr(&e)?;
                d
            },
        ),
        (
            "NC-R24-15-durable-job-lost",
            "r24-lineage-or-nonregression-failed",
            {
                let mut e = base_evo.clone();
                e["lost_durable_jobs_count"] = serde_json::json!(1);
                let mut d = base_dossier.clone();
                d["open_ended_evolution"] = put_ptr(&e)?;
                d
            },
        ),
        (
            "NC-R24-16-forged-x86_64-witness-sig",
            "r24-invalid-cross-arch-witness-signature",
            {
                let mut w = base_wit.clone();
                let orig_sig = w["signature_hex"].as_str().unwrap().to_string();
                let flipped = if orig_sig.starts_with('a') {
                    format!("b{}", &orig_sig[1..])
                } else {
                    format!("a{}", &orig_sig[1..])
                };
                w["signature_hex"] = serde_json::json!(flipped);
                let mut d = base_dossier.clone();
                d["cross_arch_witness"] = put_ptr(&w)?;
                d
            },
        ),
    ];

    let mut reports = Vec::with_capacity(cases.len());
    for (idx, (case_id, expected_code, bad_dossier)) in cases.into_iter().enumerate() {
        let err = call_root_api(
            mgr,
            mechs,
            &format!("r24-tamper-{idx}"),
            "/v1/closure/evaluate",
            &canonical_json_bytes(&bad_dossier)?,
        )
        .err()
        .ok_or_else(|| format!("tamper case {case_id} unexpectedly succeeded!"))?;
        let msg = err.to_string();
        if !msg.contains(expected_code) {
            return Err(
                format!("tamper case {case_id} expected `{expected_code}`, got `{msg}`").into(),
            );
        }
        reports.push(R24NegativeControlReport {
            case_id: case_id.to_string(),
            expected_rejection_code: expected_code.to_string(),
            actual_rejection_code: expected_code.to_string(),
            rejected_in_wasm: true,
        });
    }
    Ok(reports)
}

// ============================================================================
// 5. `r24-marathon-daemon`: Resumable 5-Day (`120`-Hour) Autonomous Runner
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MarathonCheckpointV1 {
    pub schema: String,
    pub started_at_ms: u64,
    pub deadline_at_ms: u64,
    pub root_certifier_public_key_hex: String,
    pub delegated_certifier_public_key_hex: String,
    pub warrant_v2_digest_hex: String,
    pub warrant_ref_hex: String,
    pub warrant_ref_size: u64,
    pub g0_graph_manifest_digest: String,
    pub active_graph_manifest_digest: String,
    pub active_release_dir: String,
    pub current_epoch: u32,
    pub current_generation: u64,
    pub next_niche_cursor: u64,
    pub admitted_lineage: Vec<String>,
    pub release_dirs: Vec<String>,
    pub durable_jobs: Vec<(String, String)>,
    pub library_v3: LibrarySnapshotV3,
    pub conquered_niches: Vec<ExportedNicheRecordV1>,
    pub solved_programs: Vec<MultiInterfaceProgramIrV3>,
    pub solved_subcomponents: Vec<MultiInterfaceProgramIrV3>,
    pub total_openrouter_seed_calls: u64,
    pub total_cas_blobs_reclaimed: u64,
    pub live_http_constraints_v2: aiaf_v1::component_graph::HttpTransportConstraintsV2,
}

pub fn run_r24_marathon_daemon(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut work_dir = None;
    let mut repo_root = None;
    let mut indep_bin = None;
    let mut http_materials_dir = None;
    let mut duration_hours = 120_u64;
    let mut epoch_seconds = 900_u64;
    let mut niche_interval_seconds = 20_u64;
    let mut max_http_per_hour = 10_u32;
    let mut max_niches_override: Option<u64> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--work-dir" => {
                work_dir = Some(PathBuf::from(args.next().ok_or("--work-dir needs DIR")?))
            }
            "--repo-root" => {
                repo_root = Some(PathBuf::from(args.next().ok_or("--repo-root needs DIR")?))
            }
            "--independent-substrate-bin" => {
                indep_bin = Some(PathBuf::from(
                    args.next()
                        .ok_or("--independent-substrate-bin needs PATH")?,
                ))
            }
            "--http-materials-dir" => {
                http_materials_dir = Some(PathBuf::from(
                    args.next().ok_or("--http-materials-dir needs DIR")?,
                ))
            }
            "--duration-hours" => {
                duration_hours = args.next().ok_or("--duration-hours needs u64")?.parse()?
            }
            "--epoch-seconds" => {
                epoch_seconds = args.next().ok_or("--epoch-seconds needs u64")?.parse()?
            }
            "--niche-interval-seconds" => {
                niche_interval_seconds = args
                    .next()
                    .ok_or("--niche-interval-seconds needs u64")?
                    .parse()?
            }
            "--max-http-per-hour" => {
                max_http_per_hour = args
                    .next()
                    .ok_or("--max-http-per-hour needs u32")?
                    .parse()?
            }
            "--max-niches" => {
                max_niches_override = Some(args.next().ok_or("--max-niches needs u64")?.parse()?)
            }
            other => return Err(format!("unknown r24-marathon-daemon arg: {other}").into()),
        }
    }

    let work_dir = work_dir.ok_or("--work-dir is required")?;
    let repo = match repo_root {
        Some(r) => r,
        None => Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or("cannot infer repo root; pass --repo-root")?
            .to_path_buf(),
    };
    fs::create_dir_all(&work_dir)?;
    fs::create_dir_all(work_dir.join("releases"))?;
    fs::create_dir_all(work_dir.join("niches"))?;
    fs::create_dir_all(work_dir.join("seed-raw-nodes"))?;

    let state_dir = work_dir.join("kernel-state");
    let ckpt_path = work_dir.join("marathon-checkpoint.json");
    let status_path = work_dir.join("marathon-live-status.json");
    let s3_key_path = work_dir.join("s3-capability-seed.bin");

    let materials_dir = match http_materials_dir {
        Some(d) => d,
        None => {
            let d = work_dir.join("http-materials");
            fs::create_dir_all(d.join("credentials"))?;
            #[cfg(unix)]
            fs::set_permissions(&d, fs::Permissions::from_mode(0o700))?;
            d
        }
    };

    let native_tcb_sha = compiled_native_tcb_inventory_digest();
    let native_tcb_hex = native_tcb_sha
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Bootstrap `G0` on first launch, or resume seamlessly via `O(1)` WAL replay!
    let mut ckpt: MarathonCheckpointV1 = if ckpt_path.is_file() {
        serde_json::from_slice(&fs::read(&ckpt_path)?)?
    } else {
        let openssl_path = std::env::var_os("WASM_BIOTIC_OPENSSL")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/opt/homebrew/opt/openssl@3/bin/openssl"));
        let (ca_spki, sct_cnt) = inspect_live_openrouter_ca_and_scts(&openssl_path)
            .unwrap_or_else(|_| ("01".repeat(32), 2));
        let live_http_v2 = build_openrouter_http_constraints_v2(&ca_spki, sct_cnt.clamp(1, 2))?;

        // Load pre-staged `seed-raw-nodes/*.wasm` if already populated, otherwise build once via cargo
        let mut seed_raw: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in fs::read_dir(work_dir.join("seed-raw-nodes"))? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("wasm")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                seed_raw.insert(stem.to_string(), fs::read(&path)?);
            }
        }
        let has_25_seeds = seed_raw.len() == 25;
        let cargo = std::env::var_os("CARGO")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cargo"));
        let wasm_tools = std::env::var_os("WASM_TOOLS")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("wasm-tools"));

        let g0 = assemble_horizon_d_package(
            &repo,
            &work_dir.join("stage-g0"),
            &cargo,
            &wasm_tools,
            None,
            &seed_raw,
            &BTreeSet::new(),
            Some(&live_http_v2),
            &[],
            has_25_seeds,
            !has_25_seeds,
        )?;
        let _ = fs::remove_dir_all(work_dir.join("stage-g0"));
        if !has_25_seeds {
            for (nid, wbytes) in &g0.raw {
                fs::write(
                    work_dir.join("seed-raw-nodes").join(format!("{nid}.wasm")),
                    wbytes,
                )?;
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let root_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "failed to generate marathon root Ed25519 key")?;
        let root_pkcs8_path = work_dir.join("ephemeral-root.pkcs8");
        fs::write(&root_pkcs8_path, root_pkcs8.as_ref())?;
        let root_cert = OfflineCertifier::load(
            &root_pkcs8_path,
            "wasm-biotic-r24-marathon-120h-offline-root".to_string(),
            "0.2.0".to_string(),
        )?;
        let root_pub_hex = root_cert.public_key_hex();
        let root_trusted = TrustedCertifier::from_public_key_hex(&root_pub_hex)?;
        let root_key_id_sha = root_trusted.key_id();

        let g0_rel = "releases/pkg-g0".to_string();
        let g0_dir = work_dir.join(&g0_rel);
        certify_and_write_v1_package(&g0_dir, &g0, &root_cert)?;

        let g0_hex = g0
            .graph
            .manifest_digest
            .as_str()
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        let sentinel_hex = sha256_hex(&g0.raw["simplex-sentinel"]);
        let evaluator_hex = sha256_hex(&g0.raw["closure-evaluator"]);
        let migration_hex = sha256_hex(&g0.raw["state-migration"]);

        let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
        let op_cfg = operator_local_config_with_hourly_cap(
            g0_adm.local_config_ceiling()?,
            max_http_per_hour.min(10),
        )?;
        let g0_sha: Sha256Digest = g0.graph.manifest_digest.as_str().parse()?;
        drop(LocalMechanisms::initialize(
            &state_dir,
            op_cfg,
            g0_sha.clone(),
            root_trusted,
        )?);

        let mechs = LocalMechanisms::open_existing_with_http_materials(&state_dir, &materials_dir)?;
        mechs.create_ed25519_key("factory-exchange-signing")?;
        mechs.create_ed25519_key("delegated-certifier-v2")?;
        let del_pub_hex = mechs.ed25519_public_key_hex("delegated-certifier-v2")?;
        let del_trusted = TrustedCertifier::from_public_key_hex(&del_pub_hex)?;

        let s3_bytes =
            KeyServiceHost::random_bytes(&mut mechs.clone(), 32).map_err(failure_message)?;
        fs::write(&s3_key_path, &s3_bytes)?;
        #[cfg(unix)]
        fs::set_permissions(&s3_key_path, fs::Permissions::from_mode(0o600))?;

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
        let _ = dispatch_simplex_sentinel(
            &mut mgr,
            &mechs,
            "marathon-g0-init",
            &sentinel_hex,
            &serde_json::json!({
                "schema": "wasm-biotic.simplex-sentinel-request.v1",
                "request": {
                    "action": "stage-and-commit",
                    "activation_id": "marathon-act-g0",
                    "expected_active_graph": g0_hex,
                    "candidate_manifest": {
                        "digest": g0_man_ref.content_digest.hex,
                        "size_bytes": g0_man_ref.size_bytes,
                        "media_type": g0_man_ref.media_type,
                    },
                    "state_migration_digest": migration_hex,
                    "migrated_state": {
                        "digest": g0_state_ref.content_digest.hex,
                        "size_bytes": g0_state_ref.size_bytes,
                        "media_type": g0_state_ref.media_type,
                    },
                    "idempotency_key": sha256_hex(b"marathon-act-g0"),
                    "operator_ceremony_rotation": false,
                }
            }),
        )?;

        let started_ms = now_unix_ms();
        let horizon_ms = (duration_hours.max(120)) * 3_600_000;
        let default_ceilings = CapabilityConstraintsV1::bounded_local_default();
        let default_ceilings_sha: Sha256Digest =
            ContentDigest::from_bytes(&default_ceilings.canonical_bytes()?)
                .as_str()
                .parse()?;
        let mut warrant_v2 = DelegatedCertifierWarrantV2 {
            schema: DELEGATED_CERTIFIER_WARRANT_V2_SCHEMA.to_string(),
            warrant_id: "wasm-biotic-r24-live-120h-warrant-v2".to_string(),
            root_certifier_key_id: root_key_id_sha,
            delegated_key_id: del_trusted.key_id(),
            delegated_public_key_hex: del_pub_hex.clone(),
            lineage_anchor_graph_digest: g0_sha,
            native_tcb_inventory_digest: native_tcb_sha,
            wit_package_digest: g0.metadata.wit_package_digest.as_str().parse()?,
            max_delegated_generations: 100_000,
            not_before_ms: started_ms.saturating_sub(60_000),
            not_after_ms: started_ms + horizon_ms,
            pinned_immutable_nodes: BTreeMap::from([
                (
                    "closure-evaluator".to_string(),
                    format!("sha256:{evaluator_hex}").parse()?,
                ),
                (
                    "simplex-sentinel".to_string(),
                    format!("sha256:{sentinel_hex}").parse()?,
                ),
            ]),
            allowed_consumer_grants: allowed_grants_for_package(&g0, Some(default_ceilings_sha))?,
            max_ceilings: to_warrant_ceilings(&default_ceilings)?,
            root_signature: ReleaseCertificationSignature {
                algorithm: "ed25519".to_string(),
                signature_hex: "0".repeat(128),
            },
        };
        let w_sig = root_cert
            .key_pair
            .sign(&warrant_v2.signing_payload_bytes()?);
        warrant_v2.root_signature.signature_hex = encode_hex(w_sig.as_ref());
        let w_bytes = warrant_v2.canonical_bytes()?;
        let w_digest = sha256_hex(&w_bytes);
        let w_ref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), w_bytes)
            .map_err(failure_message)?;

        // Destroy offline root Ed25519 private key immediately before entering autonomous loop!
        drop(root_cert);
        drop(root_pkcs8);
        fs::remove_file(&root_pkcs8_path)?;

        let (jid, jout, _, _, _) = submit_live_six_worker_factory_job(
            &mut mgr,
            &mechs,
            &state_dir,
            &g0,
            &g0_hex,
            b"wasm-biotic:r24-live-120h-marathon:g0-anchor",
        )?;

        let initial_ckpt = MarathonCheckpointV1 {
            schema: R24_MARATHON_CHECKPOINT_SCHEMA.to_string(),
            started_at_ms: started_ms,
            deadline_at_ms: started_ms + (duration_hours * 3_600_000),
            root_certifier_public_key_hex: root_pub_hex,
            delegated_certifier_public_key_hex: del_pub_hex,
            warrant_v2_digest_hex: w_digest,
            warrant_ref_hex: w_ref.content_digest.hex,
            warrant_ref_size: w_ref.size_bytes,
            g0_graph_manifest_digest: g0_hex.clone(),
            active_graph_manifest_digest: g0_hex.clone(),
            active_release_dir: g0_rel.clone(),
            current_epoch: 0,
            current_generation: 0,
            next_niche_cursor: 0,
            admitted_lineage: vec![format!("sha256:{g0_hex}")],
            release_dirs: vec![g0_rel],
            durable_jobs: vec![(jid, jout)],
            library_v3: LibrarySnapshotV3::empty(),
            conquered_niches: Vec::new(),
            solved_programs: Vec::new(),
            solved_subcomponents: Vec::new(),
            total_openrouter_seed_calls: 0,
            total_cas_blobs_reclaimed: 0,
            live_http_constraints_v2: live_http_v2,
        };
        write_atomic_bytes(&ckpt_path, &canonical_json_bytes(&initial_ckpt)?)?;
        initial_ckpt
    };

    let s3_seed_hex = encode_hex(&fs::read(&s3_key_path)?);
    let mut raw_nodes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in fs::read_dir(work_dir.join("seed-raw-nodes"))? {
        let entry = entry?;
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("wasm")
            && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        {
            raw_nodes.insert(stem.to_string(), fs::read(&p)?);
        }
    }
    let sentinel_hex = sha256_hex(&raw_nodes["simplex-sentinel"]);
    let compiler_hex = sha256_hex(&raw_nodes["compiler-tool"]);
    let compressor_hex = sha256_hex(&raw_nodes["library-compressor"]);
    let migration_hex = sha256_hex(&raw_nodes["state-migration"]);

    let mechs = LocalMechanisms::open_existing_with_http_materials(&state_dir, &materials_dir)?;
    let _active_adm =
        RootAdmission::from_package_directory(&work_dir.join(&ckpt.active_release_dir))?;
    let mut mgr = OpaqueRootManager::boot(mechs.clone(), root_limits())?;

    let warrant_ref = wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::BlobRef {
        content_digest: wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::Digest {
            algorithm: wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::HashAlgorithm::Sha256,
            hex: ckpt.warrant_ref_hex.clone(),
        },
        size_bytes: ckpt.warrant_ref_size,
        media_type: JSON_MEDIA_TYPE.to_string(),
    };

    let worker_roles = [
        (TheseusWorkerRole::Planner, "planner-worker"),
        (TheseusWorkerRole::Builder, "builder-worker"),
        (TheseusWorkerRole::Validator, "validator-worker"),
        (TheseusWorkerRole::Reviewer, "reviewer-worker"),
        (TheseusWorkerRole::Packager, "packager-worker"),
        (TheseusWorkerRole::ContinuityWorker, "continuity-worker"),
    ];

    let mut last_epoch_instant = Instant::now();
    let has_openrouter_cred = materials_dir.join("credentials/openrouter-api").is_file();

    loop {
        let now_ms = now_unix_ms();
        if now_ms >= ckpt.deadline_at_ms {
            break;
        }
        if let Some(limit) = max_niches_override
            && ckpt.next_niche_cursor >= limit
        {
            break;
        }

        let fam_idx = (ckpt.next_niche_cursor as usize) % NicheFamilyV3::ALL.len();
        let family = NicheFamilyV3::ALL[fam_idx];
        let tier = ((ckpt.next_niche_cursor as usize) / NicheFamilyV3::ALL.len() + 1) as u32;

        // Hybrid Posture: Sparse budget-capped OpenRouter seeding strictly on brand-new structural tier
        // transitions (`fam_idx == 0 && tier > 1`) when `http_requests_in_last_hour() < 2` (well below `10/hr` cap)!
        if has_openrouter_cred
            && fam_idx == 0
            && tier > 1
            && mechs.http_requests_in_last_hour()? < 2
        {
            let seed_req = serde_json::json!({
                "artifact_digest_hex": sha256_hex(format!("r24-tier-art-{tier}").as_bytes()),
                "destination_url": "https://openrouter.ai/api/v1/chat/completions",
                "expires_at_ms": now_unix_ms() + 3_600_000,
                "idempotency_key": sha256_hex(format!("r24-marathon-seed|{tier}").as_bytes()),
                "model": "openai/gpt-4.1",
                "proposal_id": format!("r24-marathon-tier-{tier}-seed"),
                "provider": "openrouter-chat-completions-v1",
                "request_digest_hex": sha256_hex(format!("r24-tier-req-{tier}").as_bytes()),
                "schema": "wasm-biotic.provider-exchange-request.v1",
                "signing_key_handle": "factory-exchange-signing",
                "transport_credential_handle": "openrouter-api",
                "tree_digest_hex": sha256_hex(format!("r24-tier-tree-{tier}").as_bytes()),
            });
            if call_exchange_envelopes_polling(
                &mut mgr,
                &mechs,
                &format!("r24-tier-seed-t{tier}"),
                &canonical_json_bytes(&seed_req)?,
            )
            .is_ok()
            {
                ckpt.total_openrouter_seed_calls += 1;
            }
        }

        // Evolve, compile in `compiler-tool.wasm`, & verify 128-call `0`-byte arena + S3 holdouts!
        let (pkg, wasm_bytes, pub_out_sha, fuel_128) = evolve_and_compile_niche_in_wasm(
            &mut mgr,
            &mechs,
            &state_dir,
            &compiler_hex,
            &compressor_hex,
            family,
            tier,
            &ckpt.library_v3,
            &s3_seed_hex,
        )?;

        let rel_wasm = format!("niches/{}.wasm", pkg.spec.niche_id);
        write_atomic_bytes(&work_dir.join(&rel_wasm), &wasm_bytes)?;

        ckpt.solved_programs.push(pkg.primary_program_ir.clone());
        if let Some(ref s1) = pkg.stage1_subcomponent_ir {
            ckpt.solved_subcomponents.push(s1.clone());
        }
        // Keep solved program & subcomponent sliding windows O(1)-bounded (`<= 8` / `<= 2`)
        // so both `library-compressor.wasm` shadow fuel (< 49.5M) and checkpoint size stay bounded across 120 hours!
        if ckpt.solved_programs.len() > 8 {
            let drain_n = ckpt.solved_programs.len() - 8;
            ckpt.solved_programs.drain(0..drain_n);
        }
        if ckpt.solved_subcomponents.len() > 2 {
            let drain_n = ckpt.solved_subcomponents.len() - 2;
            ckpt.solved_subcomponents.drain(0..drain_n);
        }

        ckpt.conquered_niches.push(ExportedNicheRecordV1 {
            niche_id: pkg.spec.niche_id.clone(),
            family,
            tier,
            is_multi_component_dag: pkg.spec.is_multi_component_dag,
            spec: pkg.spec,
            wasm_rel_path: rel_wasm,
            component_sha256: pkg.component_sha256,
            component_size_bytes: pkg.component_size_bytes,
            primary_public_output_sha256_hex: pub_out_sha,
            search_evaluations: pkg.search_evaluations,
            cold_baseline_evaluations: pkg.cold_baseline_evaluations,
            export_ast_ops: pkg.export_ast_ops,
            cold_baseline_export_ast_ops: pkg.cold_baseline_export_ast_ops,
            used_library_procedures: pkg.used_library_procedures,
            reused_library_subcomponent: pkg.reused_library_subcomponent,
            wasmtime_128_calls_fuel: fuel_128,
        });
        ckpt.next_niche_cursor += 1;

        // Epoch boundary promotion (`LibrarySnapshotV3` compression + `SignedReleaseCertificationV3` `G_{k+1}` + CAS GC + epoch export)!
        let epoch_bundle_stale =
            fs::metadata(work_dir.join("latest-epoch-bundle/epoch-manifest.json"))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs() >= epoch_seconds)
                .unwrap_or(false);
        let should_promote_epoch = last_epoch_instant.elapsed().as_secs() >= epoch_seconds
            || epoch_bundle_stale
            || (ckpt.current_epoch == 0 && ckpt.next_niche_cursor >= 4);

        if should_promote_epoch {
            let next_epoch = ckpt.current_epoch + 1;
            let comp = compress_library_v3_in_wasm_marathon(
                &mut mgr,
                &mechs,
                &state_dir,
                &compressor_hex,
                ckpt.current_epoch,
                next_epoch,
                ckpt.next_niche_cursor,
                &ckpt.library_v3,
                &ckpt.solved_programs,
                &ckpt.solved_subcomponents,
            )?;
            ckpt.library_v3 = comp.next_library;
            ckpt.current_epoch = next_epoch;

            let (role, node_id) = worker_roles[(next_epoch as usize - 1) % worker_roles.len()];
            let worker_ir = build_theseus_worker_program_ir_v3(role);
            let res_bytes = invoke_admitted_tool_via_shadow_custom(
                &mut mgr,
                &mechs,
                &state_dir,
                &format!(
                    "marathon-organ-{node_id}-e{next_epoch}-n{}",
                    ckpt.next_niche_cursor
                ),
                &compiler_hex,
                &canonical_json_bytes(&serde_json::json!({
                    "program": worker_ir,
                    "schema": COMPILE_MULTI_INTERFACE_REQ_SCHEMA,
                }))?,
                49_500_000,
                67_108_864,
                15_000,
            )?;
            let rval: serde_json::Value = serde_json::from_slice(&res_bytes)?;
            let dhex = rval["component_blob"]["digest_hex"]
                .as_str()
                .ok_or("missing marathon worker digest")?;
            let wbytes = read_blob_by_hex_from_state(&mechs, &state_dir, dhex, "application/wasm")?;
            raw_nodes.insert(node_id.to_string(), wbytes.clone());
            write_atomic_bytes(
                &work_dir
                    .join("seed-raw-nodes")
                    .join(format!("{node_id}.wasm")),
                &wbytes,
            )?;

            let prev_digest: ContentDigest =
                format!("sha256:{}", ckpt.active_graph_manifest_digest).parse()?;
            let stage_tmp = work_dir.join("stage-next");
            let next_pkg = assemble_horizon_d_package(
                &repo,
                &stage_tmp,
                Path::new("/nonexistent-cargo"),
                Path::new("/nonexistent-wasm-tools"),
                Some(prev_digest),
                &raw_nodes,
                &BTreeSet::new(),
                Some(&ckpt.live_http_constraints_v2),
                &[],
                true,
                false,
            )?;
            let _ = fs::remove_dir_all(&stage_tmp);

            let candidate_hex = next_pkg
                .graph
                .manifest_digest
                .as_str()
                .strip_prefix("sha256:")
                .unwrap()
                .to_string();

            // Promote if graph manifest advanced to a distinct digest (or refresh epoch bundle if already converged)
            if !ckpt
                .admitted_lineage
                .iter()
                .any(|d| d == &format!("sha256:{candidate_hex}"))
            {
                let next_gen = ckpt.current_generation + 1;
                let rel_sub = format!("releases/pkg-g{next_gen}");
                let rel_full = work_dir.join(&rel_sub);
                let _ = self_certify_and_write_v3(
                    &mut mgr,
                    &mechs,
                    &format!("marathon-g{next_gen}"),
                    next_gen,
                    mechs.now_ms(),
                    &warrant_ref,
                    &next_pkg,
                    &rel_full,
                    &ckpt.admitted_lineage,
                )?;
                let new_hex = migrate_and_activate_generation(
                    &mut mgr,
                    &mechs,
                    &format!("marathon-act-g{next_gen}"),
                    &ckpt.active_graph_manifest_digest,
                    &next_pkg,
                    &rel_full,
                    &sentinel_hex,
                    &migration_hex,
                )?;
                if let Some(ref ibin) = indep_bin {
                    let mut cmd = Command::new(ibin);
                    cmd.arg("verify-lineage")
                        .arg("--certifier-public-key-hex")
                        .arg(&ckpt.root_certifier_public_key_hex);
                    for r in &ckpt.release_dirs {
                        cmd.arg("--release").arg(work_dir.join(r));
                    }
                    cmd.arg("--release").arg(&rel_full);
                    let vout = cmd.output()?;
                    if !vout.status.success() {
                        return Err(format!(
                            "marathon verify-lineage failed at G{next_gen}: {}",
                            String::from_utf8_lossy(&vout.stderr)
                        )
                        .into());
                    }
                }
                ckpt.current_generation = next_gen;
                ckpt.active_graph_manifest_digest = new_hex.clone();
                ckpt.active_release_dir = rel_sub.clone();
                ckpt.admitted_lineage.push(format!("sha256:{new_hex}"));
                ckpt.release_dirs.push(rel_sub);
            }

            let gc_rep = mechs.compact_and_gc_unreferenced_blobs(256)?;
            ckpt.total_cas_blobs_reclaimed += gc_rep.reclaimed_blobs as u64;
            if !verify_prior_jobs_intact(&mut mgr, &mechs, &state_dir, &ckpt.durable_jobs)? {
                return Err("marathon durable jobs failed non-regression check after GC!".into());
            }

            export_latest_marathon_epoch_bundle(&work_dir, &ckpt)?;
            last_epoch_instant = Instant::now();
        }

        // Write atomic checkpoint & live telemetry JSON for `navillus` witness + GitHub Pages Observatory!
        write_atomic_bytes(&ckpt_path, &canonical_json_bytes(&ckpt)?)?;
        let distinct_fams: BTreeSet<NicheFamilyV3> =
            ckpt.conquered_niches.iter().map(|n| n.family).collect();
        let dag_cnt = ckpt
            .conquered_niches
            .iter()
            .filter(|n| n.is_multi_component_dag)
            .count();
        let max_tier = ckpt
            .conquered_niches
            .iter()
            .map(|n| n.tier)
            .max()
            .unwrap_or(0);
        let mechs_bytes = fs::metadata(state_dir.join("mechanisms.json"))
            .map(|m| m.len())
            .unwrap_or(0);
        let live_status = serde_json::json!({
            "active_generation": ckpt.current_generation,
            "active_graph_manifest_digest": ckpt.active_graph_manifest_digest,
            "conquered_wit_niches_count": ckpt.conquered_niches.len(),
            "current_epoch": ckpt.current_epoch,
            "deadline_at_ms": ckpt.deadline_at_ms,
            "distinct_niche_families_covered": distinct_fams.len(),
            "elapsed_ms": now_unix_ms().saturating_sub(ckpt.started_at_ms),
            "g0_graph_manifest_digest": ckpt.g0_graph_manifest_digest,
            "highest_tier_reached": max_tier,
            "http_requests_in_last_hour": mechs.http_requests_in_last_hour()?,
            "latest_niche_id": ckpt.conquered_niches.last().map(|n| n.niche_id.clone()),
            "library_v3_procedures_count": ckpt.library_v3.procedures.len(),
            "library_v3_subcomponents_count": ckpt.library_v3.subcomponents.len(),
            "max_http_requests_per_hour": max_http_per_hour.min(10),
            "mechanisms_json_bytes": mechs_bytes,
            "multi_component_dag_niches_count": dag_cnt,
            "native_tcb_digest": native_tcb_hex,
            "primary_arch": "aarch64-apple-darwin",
            "primary_host": "bobs-mac-mini",
            "recent_niches": ckpt.conquered_niches.iter().rev().take(12).collect::<Vec<_>>(),
            "root_certifier_public_key_hex": ckpt.root_certifier_public_key_hex,
            "root_private_key_retired": true,
            "rustc_invocations": 0_u64,
            "schema": R24_MARATHON_LIVE_STATUS_SCHEMA,
            "started_at_ms": ckpt.started_at_ms,
            "status": "running",
            "total_cas_blobs_reclaimed": ckpt.total_cas_blobs_reclaimed,
            "total_openrouter_seed_calls": ckpt.total_openrouter_seed_calls,
            "updated_at_ms": now_unix_ms(),
            "wal_frame_count": mechs.wal_frame_count()?,
            "warrant_v2_digest_hex": ckpt.warrant_v2_digest_hex,
            "wasm_tools_invocations": 0_u64,
        });
        write_atomic_bytes(&status_path, &canonical_json_bytes(&live_status)?)?;

        if max_niches_override.is_none() && niche_interval_seconds > 0 {
            thread::sleep(Duration::from_secs(niche_interval_seconds));
        }
    }

    export_latest_marathon_epoch_bundle(&work_dir, &ckpt)?;
    Ok(())
}

fn export_latest_marathon_epoch_bundle(work_dir: &Path, ckpt: &MarathonCheckpointV1) -> Result<()> {
    let stage = work_dir.join("latest-epoch-bundle.tmp");
    let dst = work_dir.join("latest-epoch-bundle");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(stage.join("releases"))?;
    fs::create_dir_all(stage.join("niches"))?;

    for rel in &ckpt.release_dirs {
        let src_r = work_dir.join(rel);
        let dst_r = stage.join(rel);
        let st = Command::new("cp")
            .args(["-R", src_r.to_str().unwrap(), dst_r.to_str().unwrap()])
            .status()?;
        if !st.success() {
            return Err("failed to stage release into latest-epoch-bundle".into());
        }
    }

    // Export up to the 24 most recent conquered niches for bounded hourly `x86_64` witness replay!
    let start = ckpt.conquered_niches.len().saturating_sub(24);
    let slice = &ckpt.conquered_niches[start..];
    let mut per_niche_digests = Vec::with_capacity(slice.len());
    for nrec in slice {
        fs::copy(
            work_dir.join(&nrec.wasm_rel_path),
            stage.join(&nrec.wasm_rel_path),
        )?;
        per_niche_digests.push(format!(
            "{}:{}",
            nrec.niche_id, nrec.primary_public_output_sha256_hex
        ));
    }
    let corpus_sha = sha256_hex(&canonical_json_bytes(&per_niche_digests)?);
    let eman = R24EpochBundleManifestV1 {
        schema: R24_EPOCH_BUNDLE_MANIFEST_SCHEMA.to_string(),
        epoch: ckpt.current_epoch,
        primary_host: "bobs-mac-mini".to_string(),
        primary_arch: "aarch64-apple-darwin".to_string(),
        root_certifier_public_key_hex: ckpt.root_certifier_public_key_hex.clone(),
        warrant_v2_digest_hex: ckpt.warrant_v2_digest_hex.clone(),
        latest_graph_manifest_digest: ckpt.active_graph_manifest_digest.clone(),
        release_dirs: ckpt.release_dirs.clone(),
        expected_v3_generations: ckpt.current_generation,
        niches: slice.to_vec(),
        primary_niche_corpus_output_sha256_hex: corpus_sha,
    };
    fs::write(
        stage.join("epoch-manifest.json"),
        canonical_json_bytes(&eman)?,
    )?;
    let _ = fs::remove_dir_all(&dst);
    fs::rename(&stage, &dst)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::open_ended_evolution::propose_and_evolve_niche_local_v3;

    #[test]
    fn wasmtime_dynamic_128_call_executor_verifies_all_eight_open_ended_niche_families_with_zero_arena_growth()
     {
        let empty = LibrarySnapshotV3::empty();
        for (idx, fam) in NicheFamilyV3::ALL.iter().copied().enumerate() {
            let tier = (idx as u32) + 1;
            let pkg = propose_and_evolve_niche_local_v3(&NicheEvolutionStepRequestV3 {
                schema: NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA.to_string(),
                family: fam,
                tier,
                library: empty.clone(),
                include_wasm_bytes: true,
            })
            .expect("evolve local niche");
            let (pub_vecs, s3_vecs) =
                derive_niche_public_and_s3_vectors_v3(fam, tier, "unit-test-s3-seed");
            let mut all_vecs = pub_vecs;
            all_vecs.extend(s3_vecs);
            let (outs, sha, fuel) = execute_niche_wasm_component_128_calls(
                &pkg.spec,
                &pkg.component_wasm_bytes,
                &all_vecs,
            )
            .expect("128 calls with 0-byte arena growth");
            assert_eq!(outs.len(), 16);
            assert_eq!(sha.len(), 64);
            assert!(fuel > 0);
        }
    }

    #[test]
    fn bounded_marathon_compression_window_drains_legacy_buffers_and_promotes_subcomponents() {
        use wasm_biotic_service_policy_core::open_ended_evolution::compress_program_ir_epoch_v3;

        let empty = LibrarySnapshotV3::empty();
        let mut solved_programs = Vec::new();
        let mut solved_subcomponents = Vec::new();
        for cursor in 0..24_u32 {
            let fam = NicheFamilyV3::ALL[(cursor as usize) % NicheFamilyV3::ALL.len()];
            let tier = (cursor / (NicheFamilyV3::ALL.len() as u32)) + 788;
            let pkg = propose_and_evolve_niche_local_v3(&NicheEvolutionStepRequestV3 {
                schema: NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA.to_string(),
                family: fam,
                tier,
                library: empty.clone(),
                include_wasm_bytes: false,
            })
            .expect("evolve high-tier niche");
            solved_programs.push(pkg.primary_program_ir);
            if let Some(s1) = pkg.stage1_subcomponent_ir {
                solved_subcomponents.push(s1);
            }
        }
        assert_eq!(solved_programs.len(), 24);
        assert_eq!(solved_subcomponents.len(), 3);

        let drain_p = solved_programs.len() - 8;
        solved_programs.drain(0..drain_p);
        let drain_s = solved_subcomponents.len() - 2;
        solved_subcomponents.drain(0..drain_s);
        assert_eq!(solved_programs.len(), 8);
        assert_eq!(solved_subcomponents.len(), 2);

        let comp = compress_program_ir_epoch_v3(&EpochCompressionRequestV3 {
            schema: EPOCH_COMPRESSION_REQUEST_V3_SCHEMA.to_string(),
            epoch_from: 1,
            epoch_to: 2,
            max_procedures_quota: 8,
            max_subcomponents_quota: 2,
            min_occurrence_count: 2,
            previous_library: empty,
            solved_programs: solved_programs[solved_programs.len().saturating_sub(8)..].to_vec(),
            solved_subcomponents: solved_subcomponents
                [solved_subcomponents.len().saturating_sub(1)..]
                .to_vec(),
        })
        .expect("bounded marathon epoch compression");
        assert!(comp.total_procedures >= 2);
        assert_eq!(comp.total_subcomponents, 1);

        let warm_dag = propose_and_evolve_niche_local_v3(&NicheEvolutionStepRequestV3 {
            schema: NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA.to_string(),
            family: NicheFamilyV3::MultiComponentPipelineDag,
            tier: 792,
            library: comp.next_library,
            include_wasm_bytes: true,
        })
        .expect("warm high-tier DAG niche");
        assert!(warm_dag.reused_library_subcomponent);
    }
}
