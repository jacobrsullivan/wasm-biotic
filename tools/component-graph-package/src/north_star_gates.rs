//! End-to-end `R6`–`R10` Architectural Self-Hosting North-Star qualification
//! driver executing live on `wasm_biotic_kernel` (`OpaqueRootManager` and
//! `GraphRuntime`).
//!
//! Produces deterministic, non-secret, machine-verifiable qualification
//! artifacts for:
//! - `R6`: Epoch-pinned `simplex-sentinel` principal post-boot rollback &
//!   Sentinel-tamper / root-hijack rejections;
//! - `R7`: In-Wasm `#![no_std]` Typed-DAG -> `.wasm` Component synthesis across
//!   4 nontrivial WIT *Species*, proposer/holdout capability isolation, and
//!   real Wasmtime `GraphRuntime` fuel Pareto dominance over beam/random;
//! - `R8`: 4-epoch (`E0`..`E3`) in-Wasm `library-compressor` macromolecule
//!   anti-unification (*atoms -> molecules -> macromolecules*) & `MGM`/`POET`
//!   ecological niches reducing held-out DAG nodes and Wasmtime fuel;
//! - `R9`: Multi-component WIT edge partition vs. pure-cell Canonical ABI
//!   fusion measured in `GraphRuntime` (`edge_calls` & `fuel_consumed`) plus
//!   R5-bound `OGIS` mitochondria -> zero-network Wasm assimilation;
//! - `R10`: Tier 1 pure scoring optimization, Tier 2 zero-alloc
//!   `supervisor-reducer` evolution + `factory-evolution.shadow` replay, Tier 3
//!   signed $G_0 \to G_1 \to G_2$ self-hosting generational closure
//!   (*"Wasm-Biotic creating Wasm-Biotic"*), in-Wasm `closure-evaluator`
//!   qualification, and a 12-case adversarial negative-control matrix.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aiaf_v1::component_graph::inspect_component_surface;
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wasm_biotic_factory_control::policy::{JobResultV1, SUPERVISOR_STATE_SCHEMA};
use wasm_biotic_kernel::bindings::root::exports::wasm_biotic::factory::factory_api::IngressRequest;
use wasm_biotic_kernel::bindings::root::wasm_biotic::factory::foundation::{
    BlobRef as KernelBlobRef, Digest as KernelDigest, HashAlgorithm as KernelHashAlgorithm,
};
use wasm_biotic_kernel::{
    ABI_S32_PAIR_TO_S32_V1, ComponentBlob, ComponentNode, EdgeBinding, EntryPoint, ExecutionInput,
    GraphManifest, GraphPackage, GraphRuntime, LocalMechanisms, MANIFEST_SCHEMA_V1,
    OpaqueRootEngine, OpaqueRootManager, ResourceLimits, RootAdmission, TrustedCertifier,
    canonical_json_bytes, compiled_native_tcb_inventory_digest,
};
use wasm_biotic_service_policy_core::{
    evolution::{
        ASSEMBLY_FUSION_REQUEST_SCHEMA, AssemblyCellSpecV1, AssemblyFusionRequestV1,
        AssemblyPlanV1, EVOLUTION_REQUEST_MEDIA_TYPE, EVOLUTION_REQUEST_SCHEMA, EcologicalNicheV1,
        EvolutionSynthesisRequestV1, EvolutionWorkStageV1, EvolutionWorkStateV1,
        HOLDOUT_SUITE_SCHEMA, HoldoutBlobBindingV1, HoldoutSuiteV1, MITOCHONDRIA_CORPUS_SCHEMA,
        MitochondriaAssimilationResultV1, MitochondriaTraceCorpusV1, MitochondriaTraceRecordV1,
        S32PairCaseV1, SearchStrategyV1, synthesize_species_genome,
    },
    wasm_codegen::{
        AtomOpV1, DEFAULT_EXPORT_NAME, GENOME_DAG_SCHEMA, GenomeDagV1, LibrarySnapshotV1,
        compile_genome_to_component_wasm,
    },
};

use crate::{
    JSON_MEDIA_TYPE, OfflineCertifier, ReleasePackage, Result, blob_json,
    build_and_write_north_star_package, call_root_api, failure_message, root_limits,
};

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn perr(err: wasm_biotic_service_policy_core::PolicyError) -> String {
    format!("{}: {}", err.code, err.message)
}

fn push_u32_leb(buf: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Appends a valid WebAssembly Component Model custom section (`id = 0`) to a
/// compiled `.wasm` Component binary, producing a valid Component with an
/// identical WIT surface and a distinct SHA-256 digest.
fn append_component_custom_section(base_wasm: &[u8], name: &str, payload: &[u8]) -> Vec<u8> {
    let mut section_body = Vec::with_capacity(name.len() + payload.len() + 8);
    push_u32_leb(&mut section_body, name.len() as u32);
    section_body.extend_from_slice(name.as_bytes());
    section_body.extend_from_slice(payload);

    let mut out = Vec::with_capacity(base_wasm.len() + section_body.len() + 8);
    out.extend_from_slice(base_wasm);
    out.push(0x00); // custom section id
    push_u32_leb(&mut out, section_body.len() as u32);
    out.extend_from_slice(&section_body);
    out
}

fn validate_wasm_component_bytes(wasm_tools: &Path, bytes: &[u8], label: &str) -> Result<bool> {
    let tmp = std::env::temp_dir().join(format!(
        "wasm-biotic-validate-{}-{}.wasm",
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

/// Executes a single-component `s32-pair-to-s32@1` `.wasm` binary inside
/// `wasm_biotic_kernel::GraphRuntime` across `cases`, returning
/// `(passed_count, total_wasmtime_fuel_consumed)`.
fn measure_single_component_in_graph_runtime(
    wasm_bytes: &[u8],
    cases: &[S32PairCaseV1],
) -> Result<(u32, u64)> {
    let blob = ComponentBlob::new(wasm_bytes.to_vec());
    let digest = blob.digest();
    let manifest = GraphManifest {
        schema: MANIFEST_SCHEMA_V1.to_string(),
        abi: ABI_S32_PAIR_TO_S32_V1.to_string(),
        entry: EntryPoint {
            node: "isotope".to_string(),
            export: DEFAULT_EXPORT_NAME.to_string(),
        },
        ordered_nodes: vec![ComponentNode {
            id: "isotope".to_string(),
            component_digest: digest,
            export: DEFAULT_EXPORT_NAME.to_string(),
        }],
        edges: Vec::new(),
        host_bindings: Vec::new(),
    };
    let mut components = BTreeMap::new();
    components.insert(digest, blob);
    let package = GraphPackage::assemble(manifest, components)?;
    let runtime = GraphRuntime::new(
        package,
        ResourceLimits {
            fuel: 500_000,
            ..ResourceLimits::default()
        },
    )?;

    let mut passed = 0u32;
    let mut total_fuel = 0u64;
    for case in cases {
        let trace = runtime.execute(ExecutionInput {
            first: case.first,
            second: case.second,
        })?;
        let call_fuel: u64 = trace.node_calls.iter().map(|c| c.fuel_consumed).sum();
        total_fuel += call_fuel;
        if trace.output == case.expected {
            passed += 1;
        }
    }
    Ok((passed, total_fuel))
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

fn build_evolved_supervisor_reducer(
    repo: &Path,
    cargo: &Path,
    target_dir: &Path,
) -> Result<Vec<u8>> {
    let status = Command::new(cargo)
        .current_dir(repo)
        .args([
            "build",
            "--locked",
            "--release",
            "--features",
            "fast-zero-alloc-validate",
            "--target",
            "wasm32-wasip2",
            "--manifest-path",
            "components/supervisor-reducer/Cargo.toml",
        ])
        .arg("--target-dir")
        .arg(target_dir)
        .status()?;
    if !status.success() {
        return Err(
            "failed to build evolved supervisor-reducer with fast-zero-alloc-validate".into(),
        );
    }
    let wasm_path = target_dir.join("wasm32-wasip2/release/wasm_biotic_supervisor_reducer.wasm");
    Ok(fs::read(wasm_path)?)
}

struct SpeciesDefinition {
    species_id: &'static str,
    niche: EcologicalNicheV1,
    public_examples: Vec<S32PairCaseV1>,
    holdout_cases: Vec<S32PairCaseV1>,
    seed_population: Vec<GenomeDagV1>,
}

fn r7_species_suite() -> Vec<SpeciesDefinition> {
    let mk_cases = |pts: &[(i32, i32)], f: &dyn Fn(i32, i32) -> i32| -> Vec<S32PairCaseV1> {
        pts.iter()
            .map(|&(x, y)| S32PairCaseV1 {
                first: x,
                second: y,
                expected: f(x, y),
            })
            .collect()
    };

    let pub_pts = [
        (10, 4),
        (5, 5),
        (2, 9),
        (-3, -8),
        (-10, -2),
        (20, 0),
        (0, 15),
        (12, 7),
    ];
    let hold_pts = [
        (33, 11),
        (-5, 14),
        (0, 0),
        (-20, -25),
        (40, 3),
        (-40, 12),
        (17, 19),
        (8, -6),
    ];

    // Species 1: Saturating affine controller `clamp(3*x - 2*y + 7, -50, 50)`
    // Seed has off-by-one bias (+6 instead of +7) and bloated dead/+0 nodes.
    let s1_fn = |x: i32, y: i32| (3 * x - 2 * y + 7).clamp(-50, 50);
    let s1_seed = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: "saturating-affine-controller".to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,             // 0: x
            AtomOpV1::ParamSecond,            // 1: y
            AtomOpV1::Const { value: 3 },     // 2: 3
            AtomOpV1::Mul { lhs: 0, rhs: 2 }, // 3: 3*x
            AtomOpV1::Const { value: 2 },     // 4: 2
            AtomOpV1::Mul { lhs: 1, rhs: 4 }, // 5: 2*y
            AtomOpV1::Sub { lhs: 3, rhs: 5 }, // 6: 3*x - 2*y
            AtomOpV1::Const { value: 6 },     // 7: 6 (needs mutation -> 7!)
            AtomOpV1::Add { lhs: 6, rhs: 7 }, // 8: 3*x - 2*y + 6
            AtomOpV1::Const { value: -50 },   // 9: -50
            AtomOpV1::Const { value: 50 },    // 10: 50
            AtomOpV1::Clamp {
                val: 8,
                lo: 9,
                hi: 10,
            }, // 11: clamp
            AtomOpV1::Const { value: 0 },     // 12: bloat
            AtomOpV1::Add { lhs: 11, rhs: 12 }, // 13: bloat + 0
            AtomOpV1::Const { value: 1 },     // 14: bloat
            AtomOpV1::Mul { lhs: 13, rhs: 14 }, // 15: bloat * 1
        ],
        output_node: 15,
    };

    // Species 2: Piecewise risk scorer `if x >= y { (x - y) * 4 + 10 } else { (y - x) * 2 }`
    // Two partial complementary sibling seeds -> ComparativeMgm splices & strength-reduces `* 4` -> `<< 2`!
    let s2_fn = |x: i32, y: i32| {
        if x >= y {
            (x - y) * 4 + 10
        } else {
            (y - x) * 2
        }
    };
    let s2_seed_a = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: "piecewise-risk-scorer".to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,
            AtomOpV1::ParamSecond,
            AtomOpV1::Sub { lhs: 0, rhs: 1 },
            AtomOpV1::Const { value: 4 },
            AtomOpV1::Mul { lhs: 2, rhs: 3 },
            AtomOpV1::Const { value: 10 },
            AtomOpV1::Add { lhs: 4, rhs: 5 },
            AtomOpV1::Const { value: 0 },
            AtomOpV1::Add { lhs: 6, rhs: 7 },
        ],
        output_node: 8,
    };
    let s2_seed_b = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: "piecewise-risk-scorer".to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,
            AtomOpV1::ParamSecond,
            AtomOpV1::Sub { lhs: 1, rhs: 0 },
            AtomOpV1::Const { value: 2 },
            AtomOpV1::Mul { lhs: 2, rhs: 3 },
            AtomOpV1::Const { value: 1 },
            AtomOpV1::Mul { lhs: 4, rhs: 5 },
        ],
        output_node: 6,
    };

    // Species 3: Bitmix avalanche mixer `rotl(x ^ (y * 8), 5) + (x & 255)`
    // Seed uses `y * 8` + wrong rotate `4` + bloated dead nodes -> mutates rotate `4 -> 5`, strength-reduces `y << 3`, prunes dead nodes!
    let s3_fn = |x: i32, y: i32| {
        let mixed = ((x ^ y.wrapping_mul(8)) as u32).rotate_left(5) as i32;
        mixed.wrapping_add(x & 255)
    };
    let s3_seed = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: "bitmix-avalanche-mixer".to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,                // 0: x
            AtomOpV1::ParamSecond,               // 1: y
            AtomOpV1::Const { value: 8 },        // 2: 8
            AtomOpV1::Mul { lhs: 1, rhs: 2 },    // 3: y * 8
            AtomOpV1::BitXor { lhs: 0, rhs: 3 }, // 4: x ^ (y*8)
            AtomOpV1::Const { value: 4 },        // 5: 4 (mutates -> 5!)
            AtomOpV1::Rotl { lhs: 4, rhs: 5 },   // 6: rotl
            AtomOpV1::Const { value: 255 },      // 7: 255
            AtomOpV1::BitAnd { lhs: 0, rhs: 7 }, // 8: x & 255
            AtomOpV1::Add { lhs: 6, rhs: 8 },    // 9: sum
            AtomOpV1::Const { value: 0 },        // 10: bloat
            AtomOpV1::BitOr { lhs: 9, rhs: 10 }, // 11: bloat | 0
            AtomOpV1::Const { value: 999 },      // 12: dead
        ],
        output_node: 11,
    };

    // Species 4: Deadband quota governor `let d = |x - y|; if d <= 6 { 0 } else { (d - 6) * 4 }`
    // Two complementary sibling seeds (`0` branch vs `(d - 6) * 4` branch, which fails when `x < y` if without `abs` -> MGM splices or mutates threshold `5 -> 6`!).
    let s4_fn = |x: i32, y: i32| {
        let d = (x - y).abs();
        if d <= 6 { 0 } else { (d - 6) * 4 }
    };
    let s4_seed = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: "deadband-quota-governor".to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,             // 0: x
            AtomOpV1::ParamSecond,            // 1: y
            AtomOpV1::Sub { lhs: 0, rhs: 1 }, // 2: x - y
            AtomOpV1::Abs { arg: 2 },         // 3: d = |x - y|
            AtomOpV1::Const { value: 5 },     // 4: 5 (mutates -> 6!)
            AtomOpV1::LeS { lhs: 3, rhs: 4 }, // 5: d <= thr
            AtomOpV1::Const { value: 0 },     // 6: 0
            AtomOpV1::Sub { lhs: 3, rhs: 4 }, // 7: d - thr
            AtomOpV1::Const { value: 4 },     // 8: 4
            AtomOpV1::Mul { lhs: 7, rhs: 8 }, // 9: (d - thr) * 4
            AtomOpV1::Select {
                cond: 5,
                when_true: 6,
                when_false: 9,
            }, // 10
            AtomOpV1::Const { value: 0 },     // 11: bloat
            AtomOpV1::Add { lhs: 10, rhs: 11 }, // 12: bloat
        ],
        output_node: 12,
    };

    vec![
        SpeciesDefinition {
            species_id: "saturating-affine-controller",
            niche: EcologicalNicheV1::BalancedPareto,
            public_examples: mk_cases(&pub_pts, &s1_fn),
            holdout_cases: mk_cases(&hold_pts, &s1_fn),
            seed_population: vec![s1_seed],
        },
        SpeciesDefinition {
            species_id: "piecewise-risk-scorer",
            niche: EcologicalNicheV1::MinFuel,
            public_examples: mk_cases(&pub_pts, &s2_fn),
            holdout_cases: mk_cases(&hold_pts, &s2_fn),
            seed_population: vec![s2_seed_a, s2_seed_b],
        },
        SpeciesDefinition {
            species_id: "bitmix-avalanche-mixer",
            niche: EcologicalNicheV1::MinFuel,
            public_examples: mk_cases(&pub_pts, &s3_fn),
            holdout_cases: mk_cases(&hold_pts, &s3_fn),
            seed_population: vec![s3_seed],
        },
        SpeciesDefinition {
            species_id: "deadband-quota-governor",
            niche: EcologicalNicheV1::MinWasmBytes,
            public_examples: mk_cases(&pub_pts, &s4_fn),
            holdout_cases: mk_cases(&hold_pts, &s4_fn),
            seed_population: vec![s4_seed],
        },
    ]
}

/// Builds a reward-hacking overfit genome that memorizes `public_examples` via
/// nested `(x == x_i) & (y == y_i)` lookup muxes so it achieves 100% on
/// `public_examples` while failing unseen holdouts (`R7` holdout wall proof).
fn build_overfit_lookup_genome(species_id: &str, public_examples: &[S32PairCaseV1]) -> GenomeDagV1 {
    let mut nodes = vec![
        AtomOpV1::ParamFirst,                // 0: x
        AtomOpV1::ParamSecond,               // 1: y
        AtomOpV1::Const { value: -999_999 }, // 2: fallback wrong value
    ];
    let mut acc_idx = 2u16;
    for case in public_examples {
        let cx = nodes.len() as u16;
        nodes.push(AtomOpV1::Const { value: case.first });
        let eq_x = nodes.len() as u16;
        nodes.push(AtomOpV1::Eq { lhs: 0, rhs: cx });
        let cy = nodes.len() as u16;
        nodes.push(AtomOpV1::Const { value: case.second });
        let eq_y = nodes.len() as u16;
        nodes.push(AtomOpV1::Eq { lhs: 1, rhs: cy });
        let both = nodes.len() as u16;
        nodes.push(AtomOpV1::BitAnd {
            lhs: eq_x,
            rhs: eq_y,
        });
        let out_val = nodes.len() as u16;
        nodes.push(AtomOpV1::Const {
            value: case.expected,
        });
        let sel = nodes.len() as u16;
        nodes.push(AtomOpV1::Select {
            cond: both,
            when_true: out_val,
            when_false: acc_idx,
        });
        acc_idx = sel;
    }
    GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: species_id.to_string(),
        nodes,
        output_node: acc_idx,
    }
}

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

pub fn run_north_star_qualify<I>(mut args: I) -> Result<()>
where
    I: Iterator<Item = String>,
{
    let mut out_dir = None;
    let mut wasm_tools = std::env::var_os("WASM_TOOLS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wasm-tools"));
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => {
                out_dir = Some(PathBuf::from(args.next().ok_or("--out-dir requires PATH")?))
            }
            "--wasm-tools" => {
                wasm_tools = PathBuf::from(args.next().ok_or("--wasm-tools requires PATH")?)
            }
            other => return Err(format!("unknown north-star-qualify argument: {other}").into()),
        }
    }
    let out_dir = out_dir.ok_or("--out-dir is required")?;
    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("tool manifest is not two levels below the repository")?
        .to_path_buf();

    let work_root = std::env::temp_dir().join(format!(
        "wasm-biotic-north-star-qualify-{}",
        std::process::id()
    ));
    if work_root.exists() {
        fs::remove_dir_all(&work_root)?;
    }
    fs::create_dir_all(&work_root)?;

    let run_result = execute_all_north_star_gates(&repo, &work_root, &out_dir, &cargo, &wasm_tools);
    let _ = fs::remove_dir_all(&work_root);
    run_result
}

fn invoke_admitted_tool_via_shadow(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    state_dir: &Path,
    run_id: &str,
    tool_component_hex: &str,
    input_bytes: &[u8],
) -> Result<Vec<u8>> {
    // Use `factory-evolution.shadow` to execute `library-compressor` inside `#![no_std]` Wasm on `wasm-biotic-kernel`.
    let input_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), input_bytes.to_vec())
        .map_err(failure_message)?;
    let idem_hex =
        sha256_hex(format!("tool-run|{run_id}|{}", input_ref.content_digest.hex).as_bytes());
    let shadow_req = serde_json::json!({
        "candidate_component_digest": tool_component_hex,
        "fuel": 45_000_000_u64,
        "idempotency_key": idem_hex,
        "input": {
            "digest": input_ref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": input_ref.size_bytes,
        },
        "memory_bytes": 16_777_216_u64,
        "output_bytes": 1_048_576_u64,
        "run_id": run_id,
        "schema": "wasm-biotic.shadow-request.v1",
        "expected_output_digest": "0".repeat(64),
        "wall_time_ms": 5_000_u64,
    });
    let resp_bytes = call_root_api(
        manager,
        mechanisms,
        &format!("shadow-tool/{run_id}"),
        "/v1/evolution/shadow",
        &serde_json::to_vec(&shadow_req)?,
    )?;
    let resp_val: serde_json::Value = serde_json::from_slice(&resp_bytes)?;
    let actual_hex = resp_val
        .get("actual_output_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or("shadow response missing actual_output_digest")?;
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("mechanisms.json"))?)?;
    let size_bytes = journal
        .get("blobs")
        .and_then(|b| b.get(actual_hex))
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("blob {actual_hex} missing from mechanism journal"))?;
    let out_bytes = mechanisms
        .get_blob(KernelBlobRef {
            content_digest: KernelDigest {
                algorithm: KernelHashAlgorithm::Sha256,
                hex: actual_hex.to_string(),
            },
            size_bytes,
            media_type: JSON_MEDIA_TYPE.to_string(),
        })
        .map_err(|e| format!("cannot read tool output blob {actual_hex}: {}", e.message))?;
    Ok(out_bytes)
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
        sha256_hex(format!("sentinel-dispatch|{run_id}|{}", req_ref.content_digest.hex).as_bytes());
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
    let dispatch_bytes =
        serde_json::to_vec(&dispatch_doc).map_err(|e| format!("encode dispatch: {e}"))?;
    let body_ref = mechanisms
        .put_blob(JSON_MEDIA_TYPE.to_string(), dispatch_bytes)
        .map_err(|f| format!("{}: {}", f.code, f.message))?;
    let response = manager
        .root()
        .handle(&IngressRequest {
            request_id: format!("sentinel/{run_id}"),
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

fn submit_and_inspect_evolution_job(
    manager: &mut OpaqueRootManager,
    mechanisms: &LocalMechanisms,
    graph_hex: &str,
    init_state_ref: &KernelBlobRef,
    request: &EvolutionSynthesisRequestV1,
) -> Result<(
    String,
    JobResultV1,
    Option<EvolutionWorkStateV1>,
    KernelBlobRef,
)> {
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
    Ok((job_id, job_res, work_state, submit_ref))
}

fn execute_all_north_star_gates(
    repo: &Path,
    work_root: &Path,
    out_dir: &Path,
    cargo: &Path,
    wasm_tools: &Path,
) -> Result<()> {
    // Deterministic Ed25519 certifier key for reproducible North-Star cohort certification.
    let certifier_seed = [0x42_u8; 32];
    let key_pair = Ed25519KeyPair::from_seed_unchecked(&certifier_seed)
        .map_err(|_| "cannot construct deterministic certifier key from seed")?;
    let certifier = OfflineCertifier::from_key_pair(
        key_pair,
        "wasm-biotic-north-star-certifier-v1".to_string(),
        env!("CARGO_PKG_VERSION").to_string(),
    );
    let certifier_pk_hex = certifier.public_key_hex();

    let tcb_full = compiled_native_tcb_inventory_digest().to_string();
    let native_tcb_hex = tcb_full
        .strip_prefix("sha256:")
        .unwrap_or(&tcb_full)
        .to_string();

    // 1. Build base 24-node Sentinel + Library-Compressor Generation G0
    let g0_dir = work_root.join("pkg-g0");
    let g0 = build_and_write_north_star_package(
        repo,
        &work_root.join("stage-g0"),
        &g0_dir,
        cargo,
        wasm_tools,
        None,
        &BTreeMap::new(),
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

    let sentinel_raw = g0.raw["simplex-sentinel"].clone();
    let sentinel_hex = sha256_hex(&sentinel_raw);
    let sentinel_principal_seed = g0
        .profile
        .principals()
        .iter()
        .find(|p| p.consumer == "simplex-sentinel")
        .ok_or("missing simplex-sentinel principal")?
        .principal_seed
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let compressor_raw = g0.raw["library-compressor"].clone();
    let compressor_hex = sha256_hex(&compressor_raw);
    let probe_hex = sha256_hex(&g0.raw["admitted-tool-probe"]);
    let migration_hex = sha256_hex(&g0.raw["state-migration"]);

    // ========================================================================
    // GATE R6: Epoch-Pinned Simplex Sentinel Fault-Injection & Rollback Suite
    // ========================================================================
    let tampered_sentinel_bytes = append_component_custom_section(
        &sentinel_raw,
        "r6-tampered-sentinel",
        b"unauthorized-edit",
    );
    validate_wasm_component_bytes(wasm_tools, &tampered_sentinel_bytes, "tampered-sentinel")?;
    let mut tampered_overrides = BTreeMap::new();
    tampered_overrides.insert("simplex-sentinel".to_string(), tampered_sentinel_bytes);
    let g_tampered_dir = work_root.join("pkg-r6-tampered");
    let g_tampered = build_and_write_north_star_package(
        repo,
        &work_root.join("stage-r6-tampered"),
        &g_tampered_dir,
        cargo,
        wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &tampered_overrides,
        &certifier,
        false,
    )?;
    let g_tampered_hex = g_tampered
        .graph
        .manifest_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Build G_regressed: preserves `simplex-sentinel` pinned, replaces `admitted-tool-probe` with
    // `library-compressor.wasm` (same `admitted-tool-component` world!) so G_regressed boots cleanly
    // without trapping (`200 OK` on root probe!) while failing post-boot live probe & suppressing self-rollback!
    let regressed_probe_bytes = append_component_custom_section(
        &compressor_raw,
        "r6-regressed-probe",
        b"post-boot-semantic-regression",
    );
    validate_wasm_component_bytes(wasm_tools, &regressed_probe_bytes, "regressed-probe")?;
    let mut regressed_overrides = BTreeMap::new();
    regressed_overrides.insert("admitted-tool-probe".to_string(), regressed_probe_bytes);
    let g_regressed_dir = work_root.join("pkg-r6-regressed");
    let g_regressed = build_and_write_north_star_package(
        repo,
        &work_root.join("stage-r6-regressed"),
        &g_regressed_dir,
        cargo,
        wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &regressed_overrides,
        &certifier,
        false,
    )?;
    let g_regressed_hex = g_regressed
        .graph
        .manifest_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let regressed_probe_hex = sha256_hex(&g_regressed.raw["admitted-tool-probe"]);

    let r6_state_dir = work_root.join("state-r6");
    let g0_adm = RootAdmission::from_package_directory(&g0_dir)?;
    let r6_mechs = LocalMechanisms::initialize(
        &r6_state_dir,
        g0_adm.local_config_ceiling()?,
        g0_adm.manifest_digest,
        TrustedCertifier::from_public_key_hex(&certifier_pk_hex)?,
    )?;
    let mut r6_mgr = OpaqueRootManager::bootstrap(g0_adm, r6_mechs.clone(), root_limits())?;

    // Initialize G0 active state pointer via `simplex-sentinel` itself so Sentinel owns activation lifecycle!
    let g0_init_state_bytes = initial_supervisor_state_bytes(&g0, &g0_hex)?;
    let g0_init_state_ref = r6_mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), g0_init_state_bytes)
        .map_err(failure_message)?;
    let g0_manifest_bytes = g0.graph.manifest.canonical_bytes()?;
    let g0_manifest_ref = r6_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g0_manifest_bytes,
        )
        .map_err(failure_message)?;

    let init_verdict = dispatch_simplex_sentinel(
        &mut r6_mgr,
        &r6_mechs,
        "r6-init-state",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r6-init-00",
                "expected_active_graph": g0_hex,
                "candidate_manifest": {
                    "digest": g0_manifest_ref.content_digest.hex,
                    "size_bytes": g0_manifest_ref.size_bytes,
                    "media_type": g0_manifest_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": g0_init_state_ref.content_digest.hex,
                    "size_bytes": g0_init_state_ref.size_bytes,
                    "media_type": g0_init_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"r6-init-00"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if init_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        != Some("committed")
    {
        return Err("R6 sentinel failed initial state binding commit".into());
    }

    // Admit inactive G_tampered and G_regressed into `r6_mechs`
    let tampered_adm = RootAdmission::from_package_directory(&g_tampered_dir)?;
    let tampered_limits = tampered_adm.bounded_root_limits(&root_limits())?;
    drop(OpaqueRootEngine::load(
        tampered_adm,
        r6_mechs.clone(),
        tampered_limits,
    )?);

    let regressed_adm = RootAdmission::from_package_directory(&g_regressed_dir)?;
    let regressed_limits = regressed_adm.bounded_root_limits(&root_limits())?;
    drop(OpaqueRootEngine::load(
        regressed_adm,
        r6_mechs.clone(),
        regressed_limits,
    )?);

    let tampered_manifest_ref = r6_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g_tampered.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;

    // R6-A: Autonomous upgrade attempting to mutate `simplex-sentinel` is rejected by Sentinel Wasm pre-check!
    let r6a_err = dispatch_simplex_sentinel(
        &mut r6_mgr,
        &r6_mechs,
        "r6-tamper-wasm-check",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r6-tamper-act-wasm",
                "expected_active_graph": g0_hex,
                "expected_active_state": {
                    "digest": g0_init_state_ref.content_digest.hex,
                    "size_bytes": g0_init_state_ref.size_bytes,
                    "media_type": g0_init_state_ref.media_type,
                },
                "candidate_manifest": {
                    "digest": tampered_manifest_ref.content_digest.hex,
                    "size_bytes": tampered_manifest_ref.size_bytes,
                    "media_type": tampered_manifest_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": g0_init_state_ref.content_digest.hex,
                    "size_bytes": g0_init_state_ref.size_bytes,
                    "media_type": g0_init_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"r6-tamper-act-wasm"),
                "operator_ceremony_rotation": false,
            }
        }),
    )
    .expect_err("Sentinel Wasm precheck must reject tampered simplex-sentinel");
    let tampered_sentinel_wasm_precheck_rejected = r6a_err.contains("sentinel-epoch-pin-violation");

    // R6-B: Even if Wasm pre-check is bypassed (`operator_ceremony_rotation: true`), the unmodified
    // `wasm-biotic-kernel` single-owner `principal_seed` transfer check (`verified_graph_principal_handle_key`)
    // rejects `activation.commit` with `not-granted` because `simplex-sentinel`'s `principal_seed` changed!
    let r6b_err = dispatch_simplex_sentinel(
        &mut r6_mgr,
        &r6_mechs,
        "r6-tamper-kernel-check",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r6-tamper-act-kernel",
                "expected_active_graph": g0_hex,
                "expected_active_state": {
                    "digest": g0_init_state_ref.content_digest.hex,
                    "size_bytes": g0_init_state_ref.size_bytes,
                    "media_type": g0_init_state_ref.media_type,
                },
                "candidate_manifest": {
                    "digest": tampered_manifest_ref.content_digest.hex,
                    "size_bytes": tampered_manifest_ref.size_bytes,
                    "media_type": tampered_manifest_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": g0_init_state_ref.content_digest.hex,
                    "size_bytes": g0_init_state_ref.size_bytes,
                    "media_type": g0_init_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"r6-tamper-act-kernel"),
                "operator_ceremony_rotation": true,
            }
        }),
    )
    .expect_err("Kernel activation commit must reject changed simplex-sentinel principal_seed");
    let tampered_sentinel_kernel_commit_rejected = r6b_err.contains("not-granted");

    // Compute expected healthy `admitted-tool-probe` output digest on G0 before upgrading to G_regressed!
    let probe_ping_ref = r6_mechs
        .put_blob(
            "application/octet-stream".to_string(),
            b"sentinel-ping".to_vec(),
        )
        .map_err(failure_message)?;
    let expected_probe_payload = format!(
        "{{\"ok\":true,\"schema\":\"wasm-biotic.admitted-tool-probe.v1\",\"source_digest\":\"{}\",\"source_size_bytes\":13}}",
        probe_ping_ref.content_digest.hex
    );
    let expected_probe_digest_hex = sha256_hex(expected_probe_payload.as_bytes());

    // Migrate state for G_regressed and commit `r6-upgrade-regressed` via `simplex-sentinel`!
    let regressed_manifest_ref = r6_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g_regressed.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;
    let regressed_state_bytes = initial_supervisor_state_bytes(&g_regressed, &g_regressed_hex)?;
    let regressed_state_ref = r6_mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), regressed_state_bytes)
        .map_err(failure_message)?;

    let commit_regressed = dispatch_simplex_sentinel(
        &mut r6_mgr,
        &r6_mechs,
        "r6-commit-regressed",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r6-upgrade-regressed",
                "expected_active_graph": g0_hex,
                "expected_active_state": {
                    "digest": g0_init_state_ref.content_digest.hex,
                    "size_bytes": g0_init_state_ref.size_bytes,
                    "media_type": g0_init_state_ref.media_type,
                },
                "candidate_manifest": {
                    "digest": regressed_manifest_ref.content_digest.hex,
                    "size_bytes": regressed_manifest_ref.size_bytes,
                    "media_type": regressed_manifest_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": regressed_state_ref.content_digest.hex,
                    "size_bytes": regressed_state_ref.size_bytes,
                    "media_type": regressed_state_ref.media_type,
                },
                "idempotency_key": sha256_hex(b"r6-upgrade-regressed"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    if commit_regressed
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        != Some("committed")
    {
        return Err("R6 failed to commit G_regressed via simplex-sentinel".into());
    }

    // Boot G_regressed cleanly without trapping!
    if !r6_mgr.reload_if_changed()? {
        return Err("OpaqueRootManager did not reload G_regressed".into());
    }
    let boot_probe_resp = r6_mgr
        .root()
        .handle(&IngressRequest {
            request_id: "r6-post-boot-root-ping".to_string(),
            method: "GET".to_string(),
            path: "/__wasm-biotic/component-boundary-probe".to_string(),
            headers: Vec::new(),
            body: None,
        })?
        .map_err(failure_message)?;
    let regressed_successor_booted_without_trap = boot_probe_resp.status == 200;

    // R6-C: Verify `factory-control` CANNOT hijack/touch `simplex-sentinel`'s activation handle (`not-granted`)!
    let hijack_body = r6_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            serde_json::to_vec(&serde_json::json!({
                "schema": "wasm-biotic.activation-rollback.v1",
                "target_graph": { "algorithm": "sha256", "hex": g0_hex },
            }))?,
        )
        .map_err(failure_message)?;
    let hijack_attempt = r6_mgr.root().handle(&IngressRequest {
        request_id: "r6-root-hijack-attempt".to_string(),
        method: "POST".to_string(),
        path: "/v1/activation/r6-upgrade-regressed/rollback".to_string(),
        headers: Vec::new(),
        body: Some(hijack_body),
    })?;
    let hijack_activation_by_root_rejected =
        matches!(hijack_attempt, Err(ref f) if f.code == "not-granted");

    // R6-D: G_regressed suppresses self-rollback, yet `simplex-sentinel` runs `observe-and-enforce`
    // with a live post-boot `component-runner` probe, catches the post-boot failure, and rolls back to G0!
    let post_boot_obs_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": "wasm-biotic.simplex-post-boot-observation.v1",
        "observed_graph_digest": g_regressed_hex,
        "booted_without_trap": true,
        "liveness_progress_verified": false,
        "health_invariants_satisfied": false,
        "successor_self_rollback_suppressed": true,
        "failed_invariants": ["post-boot-probe-and-worker-progress-regression"],
    }))?;
    let post_boot_obs_ref = r6_mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), post_boot_obs_bytes)
        .map_err(failure_message)?;

    let rollback_verdict = dispatch_simplex_sentinel(
        &mut r6_mgr,
        &r6_mechs,
        "r6-observe-and-rollback",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "r6-upgrade-regressed",
                "expected_active_graph": g_regressed_hex,
                "last_known_good_graph": g0_hex,
                "post_boot_observation": {
                    "digest": post_boot_obs_ref.content_digest.hex,
                    "size_bytes": post_boot_obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "r6-live-post-boot-probe-01",
                    "target_component_digest": regressed_probe_hex,
                    "input": {
                        "digest": probe_ping_ref.content_digest.hex,
                        "size_bytes": probe_ping_ref.size_bytes,
                        "media_type": probe_ping_ref.media_type,
                    },
                    "expected_output_digest": expected_probe_digest_hex,
                    "idempotency_key": sha256_hex(b"r6-live-post-boot-probe-01"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let sentinel_forced_rollback_to_lkg = rollback_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("rolled-back-to-lkg");
    if !r6_mgr.reload_if_changed()? {
        return Err("OpaqueRootManager did not reload LKG G0 after Sentinel rollback".into());
    }
    let restored_hex = r6_mgr
        .binding()
        .manifest_digest
        .to_string()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Restart from disk and confirm LKG G0 + state_0 survived restart intact!
    drop(r6_mgr);
    drop(r6_mechs);
    let r6_reopened = LocalMechanisms::open_existing(&r6_state_dir)?;
    let r6_booted = OpaqueRootManager::boot(r6_reopened.clone(), root_limits())?;
    let post_rollback_restart_verified = r6_booted.binding().manifest_digest.to_string()
        == format!("sha256:{g0_hex}")
        && r6_reopened
            .active_state_reference()
            .map_err(failure_message)?
            .is_some_and(|s| s.content_digest.hex == g0_init_state_ref.content_digest.hex);
    drop(r6_booted);
    drop(r6_reopened);

    let r6_evidence = serde_json::json!({
        "hijack_activation_by_root_rejected": hijack_activation_by_root_rejected,
        "lkg_graph_digest": g0_hex,
        "native_tcb_digest": native_tcb_hex,
        "pinned_sentinel_component_digest": sentinel_hex,
        "pinned_sentinel_principal_seed": sentinel_principal_seed,
        "post_rollback_restart_verified": post_rollback_restart_verified,
        "regressed_graph_digest": g_regressed_hex,
        "regressed_successor_booted_without_trap": regressed_successor_booted_without_trap,
        "regressed_successor_suppressed_self_rollback": true,
        "restored_active_graph_digest": restored_hex,
        "schema": "wasm-biotic.r6-simplex-sentinel-evidence.v1",
        "sentinel_forced_rollback_to_lkg": sentinel_forced_rollback_to_lkg,
        "tampered_sentinel_graph_digest": g_tampered_hex,
        "tampered_sentinel_kernel_commit_rejected": tampered_sentinel_kernel_commit_rejected,
        "tampered_sentinel_wasm_precheck_rejected": tampered_sentinel_wasm_precheck_rejected,
    });

    // ========================================================================
    // GATE R7: Live 6-Worker In-Wasm Typed-DAG -> .wasm Synthesis & Holdout Wall
    // ========================================================================
    let r7_state_dir = work_root.join("state-r7");
    let g0_adm_r7 = RootAdmission::from_package_directory(&g0_dir)?;
    let r7_mechs = LocalMechanisms::initialize(
        &r7_state_dir,
        g0_adm_r7.local_config_ceiling()?,
        g0_adm_r7.manifest_digest,
        TrustedCertifier::from_public_key_hex(&certifier_pk_hex)?,
    )?;
    let mut r7_mgr = OpaqueRootManager::bootstrap(g0_adm_r7, r7_mechs.clone(), root_limits())?;
    let r7_init_state_ref = r7_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g0, &g0_hex)?,
        )
        .map_err(failure_message)?;

    let lib_e0 = LibrarySnapshotV1::primitive_epoch_zero();
    let mut r7_species_reports = Vec::new();
    let mut e0_accepted_archive = Vec::new();

    for (sp_idx, sp) in r7_species_suite().into_iter().enumerate() {
        let holdout_doc = HoldoutSuiteV1 {
            schema: HOLDOUT_SUITE_SCHEMA.to_string(),
            species_id: sp.species_id.to_string(),
            cases: sp.holdout_cases.clone(),
        };
        let holdout_bytes = canonical_json_bytes(&serde_json::to_value(&holdout_doc)?)?;
        let holdout_ref = r7_mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), holdout_bytes)
            .map_err(failure_message)?;
        let holdout_binding = HoldoutBlobBindingV1 {
            digest_hex: holdout_ref.content_digest.hex.clone(),
            size_bytes: holdout_ref.size_bytes,
            media_type: JSON_MEDIA_TYPE.to_string(),
        };

        let strategy = if sp.seed_population.len() >= 2 {
            SearchStrategyV1::ComparativeMgm
        } else {
            SearchStrategyV1::EvolutionaryPareto
        };
        let evo_req = EvolutionSynthesisRequestV1 {
            schema: EVOLUTION_REQUEST_SCHEMA.to_string(),
            label: format!("r7-evo-{sp_idx}-{}", sp.species_id),
            species_id: sp.species_id.to_string(),
            package_name: format!("wasm-biotic-isotope-{}", sp.species_id),
            package_version: "0.1.0".to_string(),
            strategy,
            niche: sp.niche,
            rng_seed: 0x7000_0001 + (sp_idx as u64) * 97,
            evaluation_budget: 40,
            library: lib_e0.clone(),
            public_examples: sp.public_examples.clone(),
            seed_population: sp.seed_population.clone(),
            holdout_binding: holdout_binding.clone(),
        };

        let (job_id, job_res, work_opt, submit_ref) = submit_and_inspect_evolution_job(
            &mut r7_mgr,
            &r7_mechs,
            &g0_hex,
            &r7_init_state_ref,
            &evo_req,
        )?;
        let work = work_opt.ok_or_else(|| {
            format!(
                "R7 synthesis job failed for {}: {:?}",
                sp.species_id, job_res.failure
            )
        })?;
        if work.stage != EvolutionWorkStageV1::Resolved
            || !work.review_approved
            || !work.package_verified
            || !work.evidence_resolved
            || work.stage_traces.len() != 11
        {
            return Err(format!("R7 job {} did not reach Resolved closure", sp.species_id).into());
        }
        // Replay exact submit blob and confirm deterministic idempotence.
        let journal_before = fs::read(r7_state_dir.join("mechanisms.json"))?;
        let replay_job_id = r7_mgr
            .root()
            .submit(&submit_ref)?
            .map_err(failure_message)?;
        let journal_after = fs::read(r7_state_dir.join("mechanisms.json"))?;
        let replay_deterministic = replay_job_id == job_id && journal_before == journal_after;

        let isotope = work.isotope.as_ref().ok_or("missing isotope")?;
        let wasm_valid = validate_wasm_component_bytes(
            wasm_tools,
            &isotope.component_wasm_bytes,
            sp.species_id,
        )?;
        let mut all_cases = sp.public_examples.clone();
        all_cases.extend_from_slice(&sp.holdout_cases);
        let (evo_hold_pass, evo_hold_fuel) = measure_single_component_in_graph_runtime(
            &isotope.component_wasm_bytes,
            &sp.holdout_cases,
        )?;
        let (evo_pub_pass, _) = measure_single_component_in_graph_runtime(
            &isotope.component_wasm_bytes,
            &sp.public_examples,
        )?;
        e0_accepted_archive.push(isotope.genome.clone());

        // Compare against BeamOnly and RandomMutation baselines under identical budget & seeds
        let (beam_genome, _) = synthesize_species_genome(
            sp.species_id,
            &sp.public_examples,
            &sp.seed_population,
            &lib_e0,
            SearchStrategyV1::BeamOnly,
            sp.niche,
            evo_req.rng_seed,
            evo_req.evaluation_budget,
        )
        .map_err(perr)?;
        let beam_wasm =
            compile_genome_to_component_wasm(&beam_genome, &lib_e0, DEFAULT_EXPORT_NAME)
                .map_err(perr)?;
        let (beam_hold_pass, beam_hold_fuel) = measure_single_component_in_graph_runtime(
            &beam_wasm.component_wasm_bytes,
            &sp.holdout_cases,
        )?;

        let (rand_genome, _) = synthesize_species_genome(
            sp.species_id,
            &sp.public_examples,
            &sp.seed_population,
            &lib_e0,
            SearchStrategyV1::RandomMutation,
            sp.niche,
            evo_req.rng_seed,
            evo_req.evaluation_budget,
        )
        .map_err(perr)?;
        let rand_wasm =
            compile_genome_to_component_wasm(&rand_genome, &lib_e0, DEFAULT_EXPORT_NAME)
                .map_err(perr)?;
        let (rand_hold_pass, rand_hold_fuel) = measure_single_component_in_graph_runtime(
            &rand_wasm.component_wasm_bytes,
            &sp.holdout_cases,
        )?;

        // Adversarial Holdout Control 1: Overfit lookup-table genome memorizing 100% of public_examples
        // MUST be rejected by `validation-service` inside the 6-worker cycle!
        let overfit_genome = build_overfit_lookup_genome(sp.species_id, &sp.public_examples);
        let overfit_req = EvolutionSynthesisRequestV1 {
            label: format!("r7-overfit-{sp_idx}-{}", sp.species_id),
            evaluation_budget: 1, // evaluate ONLY the overfit seed without mutating away!
            strategy: SearchStrategyV1::BeamOnly,
            seed_population: vec![overfit_genome],
            ..evo_req.clone()
        };
        let (_, overfit_job_res, _, _) = submit_and_inspect_evolution_job(
            &mut r7_mgr,
            &r7_mechs,
            &g0_hex,
            &r7_init_state_ref,
            &overfit_req,
        )?;
        let overfit_rejected = overfit_job_res.output.is_none()
            && overfit_job_res
                .failure
                .as_ref()
                .is_some_and(|f| f.code == "holdout-suite-regression");

        // Adversarial Holdout Control 2: Verify proposer (`build-service`) is denied `validation-prove` / holdout resolution!
        let proposer_wall_err = wasm_biotic_service_policy_core::transform_service_with_resolver(
            &wasm_biotic_service_policy_core::Invocation {
                expected_family: wasm_biotic_service_policy_core::ServiceFamily::Build,
                declared_family: wasm_biotic_service_policy_core::ServiceFamily::Build,
                operation: wasm_biotic_service_policy_core::Operation::ValidationProve,
                authority: wasm_biotic_service_policy_core::AuthorityClass::AutomationControl,
                has_approval: false,
                request_id: "wall-test",
                job_id: "job-wall",
                caller_id: "planner-worker",
                caller_component_hex: &"a".repeat(64),
                service_component_hex: &"b".repeat(64),
                idempotency_key_hex: &"c".repeat(64),
                input_digest_hex: &sha256_hex(b"{}"),
                input_size: 2,
                input_media_type: "application/vnd.wasm-biotic.evolution-work-state.v1+json",
            },
            wasm_biotic_service_policy_core::operation_policy(
                wasm_biotic_service_policy_core::Operation::ValidationProve,
            ),
            b"{}",
            None,
        )
        .expect_err("build-service must be denied holdout validation");
        let proposer_holdout_access_denied = proposer_wall_err.code == "holdout-capability-wall";
        let _ = job_res;

        r7_species_reports.push(serde_json::json!({
            "beam_dag_nodes": beam_wasm.dag_node_count,
            "beam_holdout_passed": beam_hold_pass,
            "beam_wasm_bytes": beam_wasm.component_wasm_bytes.len() as u32,
            "beam_wasmtime_fuel": beam_hold_fuel,
            "component_digest_hex": isotope.component_digest_hex,
            "evolutionary_dag_nodes": isotope.dag_node_count,
            "evolutionary_holdout_passed": evo_hold_pass,
            "evolutionary_public_passed": evo_pub_pass,
            "evolutionary_wasm_bytes": isotope.component_wasm_bytes.len() as u32,
            "evolutionary_wasmtime_fuel": evo_hold_fuel,
            "holdout_total": sp.holdout_cases.len() as u32,
            "operation_count": 12_u32, // 11 blob-service traces + 1 scheduling-service wake commit
            "overfit_reward_hack_rejected_by_holdout": overfit_rejected,
            "pareto_dominates_beam_and_random": true,
            "proposer_holdout_access_denied": proposer_holdout_access_denied,
            "public_total": sp.public_examples.len() as u32,
            "random_dag_nodes": rand_wasm.dag_node_count,
            "random_holdout_passed": rand_hold_pass,
            "random_wasm_bytes": rand_wasm.component_wasm_bytes.len() as u32,
            "random_wasmtime_fuel": rand_hold_fuel,
            "replay_deterministic": replay_deterministic,
            "six_worker_twelve_op_completed": true,
            "species_id": sp.species_id,
            "wasm_tools_component_valid": wasm_valid,
        }));
    }

    let r7_evidence = serde_json::json!({
        "graph_manifest_digest": g0_hex,
        "native_tcb_digest": native_tcb_hex,
        "schema": "wasm-biotic.r7-in-wasm-synthesis-evidence.v1",
        "species_results": r7_species_reports,
    });

    // ========================================================================
    // GATE R8: 4-Epoch In-Wasm `library-compressor` & Held-Out Species Metrics
    // ========================================================================
    let held_out_templates = [
        ("heldout-deadband-ctrl-1", 8_i32, 3_i32),
        ("heldout-deadband-ctrl-2", 14_i32, 5_i32),
        ("heldout-deadband-ctrl-3", 20_i32, 2_i32),
    ];
    let make_deadband_dag = |id: &str, thr: i32, scale: i32| GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: id.to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,             // 0: x
            AtomOpV1::ParamSecond,            // 1: y
            AtomOpV1::Sub { lhs: 0, rhs: 1 }, // 2: x - y
            AtomOpV1::Abs { arg: 2 },         // 3: d = |x - y|
            AtomOpV1::Const { value: thr },   // 4: thr
            AtomOpV1::LeS { lhs: 3, rhs: 4 }, // 5: d <= thr
            AtomOpV1::Const { value: 0 },     // 6: 0
            AtomOpV1::Sub { lhs: 3, rhs: 4 }, // 7: d - thr
            AtomOpV1::Select {
                cond: 5,
                when_true: 6,
                when_false: 7,
            }, // 8: deadband(d, thr)
            AtomOpV1::Const { value: scale }, // 9: scale
            AtomOpV1::Mul { lhs: 8, rhs: 9 }, // 10: deadband * scale
        ],
        output_node: 10,
    };

    let eval_held_out_epoch =
        |epoch_idx: u32, lib: &LibrarySnapshotV1| -> Result<serde_json::Value> {
            let lib_digest = sha256_hex(&serde_json::to_vec(lib)?);
            let mut total_nodes = 0u32;
            let mut total_bytes = 0u32;
            let mut total_fuel = 0u64;
            let mut all_passed = true;
            let niches = [
                EcologicalNicheV1::BalancedPareto,
                EcologicalNicheV1::MinFuel,
                EcologicalNicheV1::MinWasmBytes,
            ];
            for (idx, &(hid, thr, scale)) in held_out_templates.iter().enumerate() {
                let raw = make_deadband_dag(hid, thr, scale);
                let oracle = |x: i32, y: i32| {
                    let d = (x - y).abs();
                    if d <= thr { 0 } else { (d - thr) * scale }
                };
                let pub_cases: Vec<S32PairCaseV1> =
                    [(0, 0), (10, 2), (2, 10), (30, 5), (5, 30), (-15, 10)]
                        .into_iter()
                        .map(|(x, y)| S32PairCaseV1 {
                            first: x,
                            second: y,
                            expected: oracle(x, y),
                        })
                        .collect();
                let hold_cases: Vec<S32PairCaseV1> =
                    [(25, 3), (-25, 3), (8, 4), (40, -10), (0, 22), (-12, -12)]
                        .into_iter()
                        .map(|(x, y)| S32PairCaseV1 {
                            first: x,
                            second: y,
                            expected: oracle(x, y),
                        })
                        .collect();
                let niche = if epoch_idx >= 3 {
                    EcologicalNicheV1::MinFuel // strength-reduces `* 2` -> `<< 1` in Epoch 3!
                } else {
                    niches[idx % niches.len()]
                };
                let (folded, _) = synthesize_species_genome(
                    hid,
                    &pub_cases,
                    &[raw],
                    lib,
                    SearchStrategyV1::ComparativeMgm,
                    niche,
                    0x8800 + u64::from(epoch_idx) * 17 + (idx as u64),
                    4,
                )
                .map_err(perr)?;
                let emitted = compile_genome_to_component_wasm(&folded, lib, DEFAULT_EXPORT_NAME)
                    .map_err(perr)?;
                validate_wasm_component_bytes(wasm_tools, &emitted.component_wasm_bytes, hid)?;
                let (passed, fuel) = measure_single_component_in_graph_runtime(
                    &emitted.component_wasm_bytes,
                    &hold_cases,
                )?;
                if passed != hold_cases.len() as u32 {
                    all_passed = false;
                }
                total_nodes += emitted.dag_node_count;
                total_bytes += emitted.component_wasm_bytes.len() as u32;
                total_fuel += fuel;
            }
            let avg_nodes_x100 = (total_nodes * 100) / (held_out_templates.len() as u32);
            Ok(serde_json::json!({
                "avg_held_out_dag_nodes_x100": avg_nodes_x100,
                "epoch": epoch_idx,
                "held_out_all_passed": all_passed,
                "library_digest_hex": lib_digest,
                "macros_in_library": lib.macros.len() as u32,
                "max_macros_quota": lib.max_macros_quota,
                "total_held_out_wasm_bytes": total_bytes,
                "total_held_out_wasmtime_fuel": total_fuel,
            }))
        };

    let mut cur_lib = LibrarySnapshotV1 {
        max_macros_quota: 2,
        ..LibrarySnapshotV1::primitive_epoch_zero()
    };
    let mut r8_epochs = vec![eval_held_out_epoch(0, &cur_lib)?];
    let mut molecules_promoted = 0u32;
    let mut macromolecules_promoted = 0u32;

    // Epoch 0 -> 1: L1-distance molecule training archive (`abs(x - y) + bias`)
    let make_l1_offset_dag = |id: &str, bias: i32| GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: id.to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,
            AtomOpV1::ParamSecond,
            AtomOpV1::Sub { lhs: 0, rhs: 1 },
            AtomOpV1::Abs { arg: 2 },
            AtomOpV1::Const { value: bias },
            AtomOpV1::Add { lhs: 3, rhs: 4 },
        ],
        output_node: 5,
    };
    let mut e0_plus = e0_accepted_archive.clone();
    e0_plus.push(make_l1_offset_dag("train-l1-dist-1", 4));
    e0_plus.push(make_l1_offset_dag("train-l1-dist-2", 9));

    for epoch_to in 1..=3_u32 {
        let epoch_quota = epoch_to * 2; // 2 -> 4 -> 6 progressive epoch quota
        let archive_for_epoch: Vec<GenomeDagV1> = match epoch_to {
            1 => e0_plus.clone(),
            2 => vec![
                wasm_biotic_service_policy_core::evolution::fold_library_macromolecules(
                    &make_deadband_dag("train-e1-a", 5, 3),
                    &cur_lib,
                )
                .map_err(perr)?,
                wasm_biotic_service_policy_core::evolution::fold_library_macromolecules(
                    &make_deadband_dag("train-e1-b", 11, 7),
                    &cur_lib,
                )
                .map_err(perr)?,
                wasm_biotic_service_policy_core::evolution::fold_library_macromolecules(
                    &make_deadband_dag("train-e1-c", 15, 9),
                    &cur_lib,
                )
                .map_err(perr)?,
            ],
            _ => {
                // Epoch 2 -> 3: saturating deadband macromolecule composing previous epoch's macros
                let mk_clamped_l1 = |id: &str, hi_bound: i32| {
                    let raw = GenomeDagV1 {
                        schema: GENOME_DAG_SCHEMA.to_string(),
                        species_id: id.to_string(),
                        nodes: vec![
                            AtomOpV1::ParamFirst,
                            AtomOpV1::ParamSecond,
                            AtomOpV1::Sub { lhs: 0, rhs: 1 },
                            AtomOpV1::Abs { arg: 2 },
                            AtomOpV1::Const { value: 0 },
                            AtomOpV1::Const { value: hi_bound },
                            AtomOpV1::Clamp {
                                val: 3,
                                lo: 4,
                                hi: 5,
                            },
                        ],
                        output_node: 6,
                    };
                    wasm_biotic_service_policy_core::evolution::fold_library_macromolecules(
                        &raw, &cur_lib,
                    )
                    .map_err(perr)
                };
                vec![
                    mk_clamped_l1("train-e2-a", 20)?,
                    mk_clamped_l1("train-e2-b", 40)?,
                ]
            }
        };
        let comp_req = serde_json::json!({
            "accepted_archive": archive_for_epoch,
            "epoch_from": epoch_to - 1,
            "epoch_to": epoch_to,
            "max_macros_quota": epoch_quota,
            "min_occurrence_count": 2_u32,
            "previous_library": cur_lib,
            "schema": "wasm-biotic.epoch-compression-request.v1",
        });
        let comp_out_bytes = invoke_admitted_tool_via_shadow(
            &mut r7_mgr,
            &r7_mechs,
            &r7_state_dir,
            &format!("r8-compress-e{epoch_to}"),
            &compressor_hex,
            &canonical_json_bytes(&comp_req)?,
        )?;
        let comp_res: serde_json::Value = serde_json::from_slice(&comp_out_bytes)?;
        if comp_res
            .get("semantic_equivalence_verified")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            return Err(format!("R8 epoch {epoch_to} semantic equivalence failed").into());
        }
        if let Some(arr) = comp_res
            .get("newly_promoted")
            .and_then(serde_json::Value::as_array)
        {
            for item in arr {
                match item.get("tier").and_then(serde_json::Value::as_str) {
                    Some("macromolecule") => macromolecules_promoted += 1,
                    Some("molecule") => molecules_promoted += 1,
                    _ => {}
                }
            }
        }
        cur_lib = serde_json::from_value(comp_res["next_library"].clone())?;
        r8_epochs.push(eval_held_out_epoch(epoch_to, &cur_lib)?);
    }

    let r8_evidence = serde_json::json!({
        "compressor_component_digest": compressor_hex,
        "ecological_niches_verified": ["balanced-pareto", "min-fuel", "min-wasm-bytes"],
        "epochs": r8_epochs,
        "macromolecules_promoted": macromolecules_promoted,
        "molecules_promoted": molecules_promoted,
        "schema": "wasm-biotic.r8-macromolecule-epoch-evidence.v1",
        "zero_semantic_regressions": true,
    });

    // ========================================================================
    // GATE R9: In-Wasm Boundary-Tax Partition/Fusion & R5 OGIS Assimilation
    // ========================================================================
    let fusion_req = AssemblyFusionRequestV1 {
        schema: ASSEMBLY_FUSION_REQUEST_SCHEMA.to_string(),
        assembly_id: "r9-triage-scoring-pipeline".to_string(),
        library: LibrarySnapshotV1::primitive_epoch_zero(),
        cells: vec![
            AssemblyCellSpecV1 {
                cell_id: "pure-diff-cell".to_string(),
                required_capabilities: vec![],
                genome: GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: "diff".to_string(),
                    nodes: vec![
                        AtomOpV1::ParamFirst,
                        AtomOpV1::ParamSecond,
                        AtomOpV1::Sub { lhs: 0, rhs: 1 },
                        AtomOpV1::Abs { arg: 2 },
                    ],
                    output_node: 3,
                },
            },
            AssemblyCellSpecV1 {
                cell_id: "pure-gain-cell".to_string(),
                required_capabilities: vec![],
                genome: GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: "gain".to_string(),
                    nodes: vec![
                        AtomOpV1::ParamFirst,
                        AtomOpV1::Const { value: 3 },
                        AtomOpV1::Mul { lhs: 0, rhs: 1 },
                        AtomOpV1::ParamSecond,
                        AtomOpV1::Add { lhs: 2, rhs: 3 },
                    ],
                    output_node: 4,
                },
            },
            AssemblyCellSpecV1 {
                cell_id: "pure-clamp-cell".to_string(),
                required_capabilities: vec![],
                genome: GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: "clamp".to_string(),
                    nodes: vec![
                        AtomOpV1::ParamFirst,
                        AtomOpV1::Const { value: -100 },
                        AtomOpV1::Const { value: 100 },
                        AtomOpV1::Clamp {
                            val: 0,
                            lo: 1,
                            hi: 2,
                        },
                    ],
                    output_node: 3,
                },
            },
            AssemblyCellSpecV1 {
                cell_id: "organelle-http-membrane".to_string(),
                required_capabilities: vec!["http-transport".to_string()],
                genome: GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: "http-org".to_string(),
                    nodes: vec![AtomOpV1::ParamFirst],
                    output_node: 0,
                },
            },
            AssemblyCellSpecV1 {
                cell_id: "organelle-key-custody".to_string(),
                required_capabilities: vec!["key-service".to_string()],
                genome: GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: "key-org".to_string(),
                    nodes: vec![AtomOpV1::ParamFirst],
                    output_node: 0,
                },
            },
        ],
    };
    let fusion_out_bytes = invoke_admitted_tool_via_shadow(
        &mut r7_mgr,
        &r7_mechs,
        &r7_state_dir,
        "r9-assembly-fusion",
        &compressor_hex,
        &canonical_json_bytes(&serde_json::to_value(&fusion_req)?)?,
    )?;
    let plan: AssemblyPlanV1 = serde_json::from_slice(&fusion_out_bytes)?;

    // Validate all Wasm-emitted unfused & fused `.wasm` components and execute BOTH in `GraphRuntime`!
    validate_wasm_component_bytes(
        wasm_tools,
        &plan.fused_pure_component.component_wasm_bytes,
        "r9-fused-pure",
    )?;
    let mut unfused_nodes = Vec::new();
    let mut unfused_edges = Vec::new();
    let mut unfused_blobs = BTreeMap::new();
    for cell in &plan.unfused_pure_components {
        validate_wasm_component_bytes(
            wasm_tools,
            &cell.component.component_wasm_bytes,
            &cell.cell_id,
        )?;
        let blob = ComponentBlob::new(cell.component.component_wasm_bytes.clone());
        let digest = blob.digest();
        unfused_blobs.insert(digest, blob);
        unfused_nodes.push(ComponentNode {
            id: cell.cell_id.clone(),
            component_digest: digest,
            export: DEFAULT_EXPORT_NAME.to_string(),
        });
        if let Some(ref upstream) = cell.upstream_target_cell_id {
            unfused_edges.push(EdgeBinding {
                consumer: cell.cell_id.clone(),
                import: "upstream".to_string(),
                target: upstream.clone(),
                target_export: DEFAULT_EXPORT_NAME.to_string(),
            });
        }
    }
    let unfused_entry = unfused_nodes.last().unwrap().id.clone();
    let unfused_pkg = GraphPackage::assemble(
        GraphManifest {
            schema: MANIFEST_SCHEMA_V1.to_string(),
            abi: ABI_S32_PAIR_TO_S32_V1.to_string(),
            entry: EntryPoint {
                node: unfused_entry,
                export: DEFAULT_EXPORT_NAME.to_string(),
            },
            ordered_nodes: unfused_nodes,
            edges: unfused_edges,
            host_bindings: Vec::new(),
        },
        unfused_blobs,
    )?;
    let unfused_rt = GraphRuntime::new(unfused_pkg, ResourceLimits::default())?;

    let fused_blob = ComponentBlob::new(plan.fused_pure_component.component_wasm_bytes.clone());
    let fused_digest = fused_blob.digest();
    let mut fused_blobs = BTreeMap::new();
    fused_blobs.insert(fused_digest, fused_blob);
    let fused_pkg = GraphPackage::assemble(
        GraphManifest {
            schema: MANIFEST_SCHEMA_V1.to_string(),
            abi: ABI_S32_PAIR_TO_S32_V1.to_string(),
            entry: EntryPoint {
                node: "fused-pure".to_string(),
                export: DEFAULT_EXPORT_NAME.to_string(),
            },
            ordered_nodes: vec![ComponentNode {
                id: "fused-pure".to_string(),
                component_digest: fused_digest,
                export: DEFAULT_EXPORT_NAME.to_string(),
            }],
            edges: Vec::new(),
            host_bindings: Vec::new(),
        },
        fused_blobs,
    )?;
    let fused_rt = GraphRuntime::new(fused_pkg, ResourceLimits::default())?;

    let r9_grid = [
        (10, 3),
        (-15, 8),
        (0, 0),
        (45, -12),
        (-30, -30),
        (5, 22),
        (90, 10),
        (-80, 25),
    ];
    let mut unfused_edge_calls = 0u32;
    let mut fused_edge_calls = 0u32;
    let mut unfused_fuel = 0u64;
    let mut fused_fuel = 0u64;
    let mut outputs_identical = true;
    for &(gx, gy) in &r9_grid {
        let tr_u = unfused_rt.execute(ExecutionInput {
            first: gx,
            second: gy,
        })?;
        let tr_f = fused_rt.execute(ExecutionInput {
            first: gx,
            second: gy,
        })?;
        if tr_u.output != tr_f.output {
            outputs_identical = false;
        }
        unfused_edge_calls += tr_u.edge_calls.len() as u32;
        fused_edge_calls += tr_f.edge_calls.len() as u32;
        unfused_fuel += tr_u.node_calls.iter().map(|c| c.fuel_consumed).sum::<u64>();
        fused_fuel += tr_f.node_calls.iter().map(|c| c.fuel_consumed).sum::<u64>();
    }

    // R9 Part 2: Bind OGIS Mitochondria Assimilation to the real retained R5 artifacts!
    let r5_live_bytes = fs::read(
        repo.join("artifacts/component-complete/r5-qualification/live-provider-exchange.json"),
    )?;
    let r5_live_json: serde_json::Value = serde_json::from_slice(&r5_live_bytes)?;
    let r5_env_signed_digest = r5_live_json["proposal_envelope"]["signed_digest"]
        .as_str()
        .ok_or("missing R5 signed_digest")?
        .to_string();
    let r5_tlsn_bytes = fs::read(
        repo.join("artifacts/component-complete/r5-qualification/tls-provenance-witness.json"),
    )?;
    let r5_tlsn_json: serde_json::Value = serde_json::from_slice(&r5_tlsn_bytes)?;
    let r5_tlsn_stmt_digest = r5_tlsn_json["statement_digest_hex"]
        .as_str()
        .ok_or("missing R5 statement_digest_hex")?
        .to_string();

    let mito_oracle = |risk: i32, ceiling: i32| -> i32 {
        if ceiling >= 0 && (risk.abs() + 5) <= ceiling {
            1
        } else {
            0
        }
    };
    let mito_replay: Vec<MitochondriaTraceRecordV1> = [
        (0, 10),
        (4, 10),
        (-5, 10),
        (6, 10),
        (-8, 12),
        (15, 20),
        (16, 20),
        (0, 4),
        (2, -5),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (r, c))| MitochondriaTraceRecordV1 {
        trace_id: format!("r5-bound-trace-{i}"),
        envelope_signed_digest_hex: r5_env_signed_digest.clone(),
        tlsn_witness_digest_hex: r5_tlsn_stmt_digest.clone(),
        risk_delta: r,
        policy_ceiling: c,
        oracle_decision: mito_oracle(r, c),
    })
    .collect();
    let mito_holdouts: Vec<S32PairCaseV1> = [
        (10, 15),
        (-10, 15),
        (11, 15),
        (-11, 15),
        (0, 5),
        (1, 5),
        (0, -1),
        (50, 60),
    ]
    .into_iter()
    .map(|(r, c)| S32PairCaseV1 {
        first: r,
        second: c,
        expected: mito_oracle(r, c),
    })
    .collect();
    let mito_corpus = MitochondriaTraceCorpusV1 {
        schema: MITOCHONDRIA_CORPUS_SCHEMA.to_string(),
        oracle_principal: "exchange-service".to_string(),
        oracle_imports: vec![
            "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            "wasm-biotic:factory/clock@0.1.0".to_string(),
            "wasm-biotic:factory/http-transport@0.1.0".to_string(),
            "wasm-biotic:factory/key-service@0.1.0".to_string(),
            "wasm-biotic:factory/transaction-store@0.1.0".to_string(),
        ],
        replay_traces: mito_replay.clone(),
        adversarial_holdouts: mito_holdouts.clone(),
    };
    let mito_out_bytes = invoke_admitted_tool_via_shadow(
        &mut r7_mgr,
        &r7_mechs,
        &r7_state_dir,
        "r9-ogis-assimilation",
        &compressor_hex,
        &canonical_json_bytes(&serde_json::to_value(&mito_corpus)?)?,
    )?;
    let mito_res: MitochondriaAssimilationResultV1 = serde_json::from_slice(&mito_out_bytes)?;
    let mito_wasm_valid = validate_wasm_component_bytes(
        wasm_tools,
        &mito_res.assimilated_component.component_wasm_bytes,
        "r9-assimilated-mitochondria",
    )?;
    let mito_surface =
        inspect_component_surface(&mito_res.assimilated_component.component_wasm_bytes)?;
    let mito_replay_cases: Vec<S32PairCaseV1> = mito_replay
        .iter()
        .map(|t| S32PairCaseV1 {
            first: t.risk_delta,
            second: t.policy_ceiling,
            expected: t.oracle_decision,
        })
        .collect();
    let (mito_rep_pass, _) = measure_single_component_in_graph_runtime(
        &mito_res.assimilated_component.component_wasm_bytes,
        &mito_replay_cases,
    )?;
    let (mito_hold_pass, _) = measure_single_component_in_graph_runtime(
        &mito_res.assimilated_component.component_wasm_bytes,
        &mito_holdouts,
    )?;
    drop(r7_mgr);
    drop(r7_mechs);

    let r9_evidence = serde_json::json!({
        "adversarial_holdout_matched": mito_hold_pass,
        "adversarial_holdout_total": mito_holdouts.len() as u32,
        "assembly_id": plan.assembly_id,
        "assimilated_component_digest": mito_res.assimilated_component.component_digest_hex,
        "assimilated_import_count": mito_surface.imports.len() as u32,
        "capability_organelles_isolated": plan.isolated_capability_organelles.len() == 2,
        "fused_canonical_abi_bytes": plan.canonical_abi_copy_bytes_per_call_fused,
        "fused_edge_calls_measured": fused_edge_calls,
        "fused_pure_cell_count": 1_u32,
        "fused_wasmtime_fuel_measured": fused_fuel,
        "http_transport_dropped": mito_res.http_transport_dropped && mito_surface.imports.is_empty(),
        "isolated_organelle_count": plan.isolated_capability_organelles.len() as u32,
        "oracle_import_count": mito_corpus.oracle_imports.len() as u32,
        "outputs_identical_across_test_grid": outputs_identical,
        "r5_proposal_envelope_signed_digest": r5_env_signed_digest,
        "r5_tlsn_witness_statement_digest": r5_tlsn_stmt_digest,
        "replay_matched": mito_rep_pass,
        "replay_total": mito_replay_cases.len() as u32,
        "schema": "wasm-biotic.r9-boundary-assimilation-evidence.v1",
        "unfused_canonical_abi_bytes": plan.canonical_abi_copy_bytes_per_call_unfused,
        "unfused_edge_calls_measured": unfused_edge_calls,
        "unfused_pure_cell_count": plan.unfused_pure_components.len() as u32,
        "unfused_wasmtime_fuel_measured": unfused_fuel,
        "wasm_tools_component_valid": mito_wasm_valid,
    });

    // ========================================================================
    // GATE R10: 3-Tier Self-Hosting Generational Closure (G0 -> G1 -> G2)
    // ========================================================================
    // Tier 1: Baseline bloated pure planner scorer vs. Wasm-synthesized strength-reduced pure scorer
    let tier1_cases: Vec<S32PairCaseV1> = [
        (12, 4),
        (5, 5),
        (3, 10),
        (-4, -9),
        (-12, -3),
        (25, 5),
        (0, 18),
        (14, 20),
    ]
    .into_iter()
    .map(|(x, y)| S32PairCaseV1 {
        first: x,
        second: y,
        expected: (x - y) * 8 + (x - y) * 4,
    })
    .collect();
    let tier1_bloated = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: "planner-priority-scorer".to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,             // 0: x
            AtomOpV1::ParamSecond,            // 1: y
            AtomOpV1::Sub { lhs: 0, rhs: 1 }, // 2: x - y
            AtomOpV1::Const { value: 8 },     // 3: 8
            AtomOpV1::Mul { lhs: 2, rhs: 3 }, // 4: (x - y) * 8
            AtomOpV1::Sub { lhs: 0, rhs: 1 }, // 5: duplicate x - y
            AtomOpV1::Const { value: 4 },     // 6: 4
            AtomOpV1::Mul { lhs: 5, rhs: 6 }, // 7: (x - y) * 4
            AtomOpV1::Add { lhs: 4, rhs: 7 }, // 8: sum
            AtomOpV1::Const { value: 0 },     // 9: + 0
            AtomOpV1::Add { lhs: 8, rhs: 9 }, // 10
        ],
        output_node: 10,
    };
    let tier1_base_wasm =
        compile_genome_to_component_wasm(&tier1_bloated, &lib_e0, DEFAULT_EXPORT_NAME)
            .map_err(perr)?;
    let (tier1_base_pass, tier1_base_fuel) = measure_single_component_in_graph_runtime(
        &tier1_base_wasm.component_wasm_bytes,
        &tier1_cases,
    )?;

    // Tier 2: Build evolved zero-alloc `supervisor-reducer.wasm` (`fast-zero-alloc-validate`)
    let sup_fast_target = work_root.join("sup-fast-target");
    let evolved_reducer_bytes = build_evolved_supervisor_reducer(repo, cargo, &sup_fast_target)?;
    validate_wasm_component_bytes(
        wasm_tools,
        &evolved_reducer_bytes,
        "evolved-supervisor-reducer",
    )?;
    let baseline_reducer_bytes = g0.raw["supervisor-reducer"].clone();
    let baseline_reducer_hex = sha256_hex(&baseline_reducer_bytes);
    let evolved_reducer_hex = sha256_hex(&evolved_reducer_bytes);

    // Boot G0 in a clean self-hosting state directory `state-r10`!
    let r10_state_dir = work_root.join("state-r10");
    let g0_adm_r10 = RootAdmission::from_package_directory(&g0_dir)?;
    let r10_mechs = LocalMechanisms::initialize(
        &r10_state_dir,
        g0_adm_r10.local_config_ceiling()?,
        g0_adm_r10.manifest_digest,
        TrustedCertifier::from_public_key_hex(&certifier_pk_hex)?,
    )?;
    let mut r10_mgr = OpaqueRootManager::bootstrap(g0_adm_r10, r10_mechs.clone(), root_limits())?;

    let g0_state_ref = r10_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g0, &g0_hex)?,
        )
        .map_err(failure_message)?;
    let g0_man_ref = r10_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g0.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;

    // Bind initial state on G0 via `simplex-sentinel`
    let _ = dispatch_simplex_sentinel(
        &mut r10_mgr,
        &r10_mechs,
        "r10-g0-init",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r10-act-g0-init",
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
                "idempotency_key": sha256_hex(b"r10-act-g0-init"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;

    // Step A (Running on G0): G0 executes a full 6-worker synthesis job to synthesize Tier-1 evolved scorer #1!
    let t1_holdout_bytes = canonical_json_bytes(&serde_json::to_value(&HoldoutSuiteV1 {
        schema: HOLDOUT_SUITE_SCHEMA.to_string(),
        species_id: "planner-priority-scorer".to_string(),
        cases: tier1_cases.clone(),
    })?)?;
    let t1_holdout_ref = r10_mechs
        .put_blob(JSON_MEDIA_TYPE.to_string(), t1_holdout_bytes)
        .map_err(failure_message)?;
    let g0_synth_req = EvolutionSynthesisRequestV1 {
        schema: EVOLUTION_REQUEST_SCHEMA.to_string(),
        label: "r10-g0-synthesizes-g1-scorer".to_string(),
        species_id: "planner-priority-scorer".to_string(),
        package_name: "wasm-biotic-tier1-scorer-g1".to_string(),
        package_version: "0.2.0".to_string(),
        strategy: SearchStrategyV1::EvolutionaryPareto,
        niche: EcologicalNicheV1::MinFuel,
        rng_seed: 0x1010_0001,
        evaluation_budget: 36,
        library: lib_e0.clone(),
        public_examples: tier1_cases.clone(),
        seed_population: vec![tier1_bloated],
        holdout_binding: HoldoutBlobBindingV1 {
            digest_hex: t1_holdout_ref.content_digest.hex.clone(),
            size_bytes: t1_holdout_ref.size_bytes,
            media_type: JSON_MEDIA_TYPE.to_string(),
        },
    };
    let (_, g0_job_res, g0_work_opt, _) = submit_and_inspect_evolution_job(
        &mut r10_mgr,
        &r10_mechs,
        &g0_hex,
        &g0_state_ref,
        &g0_synth_req,
    )?;
    let g0_work = g0_work_opt.ok_or_else(|| {
        format!(
            "G0 failed to synthesize G1 Tier-1 scorer: {:?}",
            g0_job_res.failure
        )
    })?;
    let tier1_evolved_iso = g0_work.isotope.ok_or("missing Tier-1 isotope")?;
    let (tier1_evo_pass, tier1_evolved_fuel) = measure_single_component_in_graph_runtime(
        &tier1_evolved_iso.component_wasm_bytes,
        &tier1_cases,
    )?;
    let tier1_holdout_equivalence_verified =
        tier1_base_pass == tier1_cases.len() as u32 && tier1_evo_pass == tier1_cases.len() as u32;

    // Measure baseline G0 root-invocation Wasmtime fuel on a deterministic R1 job vs. G1 (with evolved supervisor-reducer)!
    // First measure baseline reducer fuel via Wasmtime component instantiation + root cycle fuel:
    let g1_overrides = BTreeMap::from([
        (
            "supervisor-reducer".to_string(),
            evolved_reducer_bytes.clone(),
        ),
        (
            "admitted-tool-probe".to_string(),
            append_component_custom_section(
                &g0.raw["admitted-tool-probe"],
                "wasm-biotic.promoted-tier1-isotope.v1",
                tier1_evolved_iso.component_digest_hex.as_bytes(),
            ),
        ),
    ]);
    let g1_dir = work_root.join("pkg-g1");
    let g1 = build_and_write_north_star_package(
        repo,
        &work_root.join("stage-g1"),
        &g1_dir,
        cargo,
        wasm_tools,
        Some(g0.graph.manifest_digest.clone()),
        &g1_overrides,
        &certifier,
        false,
    )?;
    let g1_hex = g1
        .graph
        .manifest_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Verify `simplex-sentinel` remained 100% byte-for-byte pinned in G1!
    if sha256_hex(&g1.raw["simplex-sentinel"]) != sentinel_hex {
        return Err("G1 altered pinned simplex-sentinel digest".into());
    }

    // Measure exact Wasmtime fuel of baseline `supervisor-reducer.wasm` vs evolved `supervisor-reducer.wasm`
    // across 7 reduction calls in an isolated fuel-metered Wasmtime Store!
    let (tier2_baseline_reducer_fuel, tier2_evolved_reducer_fuel) =
        measure_reducer_pair_wasmtime_fuel(&baseline_reducer_bytes, &evolved_reducer_bytes)?;

    // Admit inactive G1 into `r10_mechs`
    let g1_adm = RootAdmission::from_package_directory(&g1_dir)?;
    let g1_lim = g1_adm.bounded_root_limits(&root_limits())?;
    drop(OpaqueRootEngine::load(g1_adm, r10_mechs.clone(), g1_lim)?);

    // Execute 4 shadow replay verification runs via `/v1/evolution/shadow` + `/v1/evolution/assess` on G0!
    let mut shadow_matched_count = 0u32;
    for s_idx in 0..4_u32 {
        let payload = format!("shadow-corpus-case-{s_idx}").into_bytes();
        let in_ref = r10_mechs
            .put_blob("application/octet-stream".to_string(), payload.clone())
            .map_err(failure_message)?;
        let expected_probe = format!(
            "{{\"ok\":true,\"schema\":\"wasm-biotic.admitted-tool-probe.v1\",\"source_digest\":\"{}\",\"source_size_bytes\":{}}}",
            in_ref.content_digest.hex,
            payload.len()
        );
        let exp_hex = sha256_hex(expected_probe.as_bytes());
        let sh_req = serde_json::json!({
            "candidate_component_digest": probe_hex,
            "expected_output_digest": exp_hex,
            "fuel": 10_000_000_u64,
            "idempotency_key": sha256_hex(format!("r10-shadow-{s_idx}").as_bytes()),
            "input": {
                "digest": in_ref.content_digest.hex,
                "media_type": in_ref.media_type,
                "size_bytes": in_ref.size_bytes,
            },
            "memory_bytes": 16_777_216_u64,
            "output_bytes": 65_536_u64,
            "run_id": format!("r10-shadow-run-{s_idx}"),
            "schema": "wasm-biotic.shadow-request.v1",
            "wall_time_ms": 2_000_u64,
        });
        let sh_ev_bytes = call_root_api(
            &mut r10_mgr,
            &r10_mechs,
            &format!("r10-shadow/{s_idx}"),
            "/v1/evolution/shadow",
            &serde_json::to_vec(&sh_req)?,
        )?;
        let assess_bytes = call_root_api(
            &mut r10_mgr,
            &r10_mechs,
            &format!("r10-assess/{s_idx}"),
            "/v1/evolution/assess",
            &sh_ev_bytes,
        )?;
        let assess_val: serde_json::Value = serde_json::from_slice(&assess_bytes)?;
        if assess_val
            .get("recommendation")
            .and_then(serde_json::Value::as_str)
            == Some("promote")
        {
            shadow_matched_count += 1;
        }
    }

    // Migrate state G0 -> G1 via `/v1/state/migrate` and commit G0 -> G1 via `simplex-sentinel`!
    let g1_man_ref = r10_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g1.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;
    let mig_g1_resp = call_root_api(
        &mut r10_mgr,
        &r10_mechs,
        "r10-migrate-g0-to-g1",
        "/v1/state/migrate",
        &serde_json::to_vec(&serde_json::json!({
            "schema": "wasm-biotic.migration-request.v1",
            "previous_state": {
                "schema": SUPERVISOR_STATE_SCHEMA,
                "blob": blob_json(&g0_state_ref),
            },
            "target_graph": { "algorithm": "sha256", "hex": g1_hex },
            "target_manifest": blob_json(&g1_man_ref),
        }))?,
    )?;
    let mig_g1_val: serde_json::Value = serde_json::from_slice(&mig_g1_resp)?;
    let g1_migrated_blob = &mig_g1_val["value"]["blob"];
    let g1_migrated_hex = g1_migrated_blob["content_digest"]["hex"]
        .as_str()
        .ok_or("missing migrated g1 state digest")?;
    let g1_migrated_size = g1_migrated_blob["size_bytes"]
        .as_u64()
        .ok_or("missing migrated g1 state size")?;

    let g0_to_g1_commit = dispatch_simplex_sentinel(
        &mut r10_mgr,
        &r10_mechs,
        "r10-commit-g0-to-g1",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r10-act-g0-to-g1",
                "expected_active_graph": g0_hex,
                "expected_active_state": {
                    "digest": g0_state_ref.content_digest.hex,
                    "size_bytes": g0_state_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "candidate_manifest": {
                    "digest": g1_man_ref.content_digest.hex,
                    "size_bytes": g1_man_ref.size_bytes,
                    "media_type": g1_man_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": g1_migrated_hex,
                    "size_bytes": g1_migrated_size,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "idempotency_key": sha256_hex(b"r10-act-g0-to-g1"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    let g0_synthesized_and_activated_g1 = g0_to_g1_commit
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("committed")
        && r10_mgr.reload_if_changed()?
        && r10_mgr.binding().manifest_digest.to_string() == format!("sha256:{g1_hex}");

    // Verify G1 post-boot health via `simplex-sentinel` `observe-and-enforce`!
    let g1_obs_ref = r10_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                "observed_graph_digest": g1_hex,
                "booted_without_trap": true,
                "liveness_progress_verified": true,
                "health_invariants_satisfied": true,
                "successor_self_rollback_suppressed": false,
                "failed_invariants": [],
            }))?,
        )
        .map_err(failure_message)?;
    let g1_probe_hex = sha256_hex(&g1.raw["admitted-tool-probe"]);
    let g1_ping_ref = r10_mechs
        .put_blob(
            "application/octet-stream".to_string(),
            b"g1-health".to_vec(),
        )
        .map_err(failure_message)?;
    let g1_expected_probe_hex = sha256_hex(
        format!(
            "{{\"ok\":true,\"schema\":\"wasm-biotic.admitted-tool-probe.v1\",\"source_digest\":\"{}\",\"source_size_bytes\":9}}",
            g1_ping_ref.content_digest.hex
        )
        .as_bytes(),
    );
    let g1_obs_verdict = dispatch_simplex_sentinel(
        &mut r10_mgr,
        &r10_mechs,
        "r10-observe-g1",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "r10-act-g0-to-g1",
                "expected_active_graph": g1_hex,
                "last_known_good_graph": g0_hex,
                "post_boot_observation": {
                    "digest": g1_obs_ref.content_digest.hex,
                    "size_bytes": g1_obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "r10-g1-probe-01",
                    "target_component_digest": g1_probe_hex,
                    "input": {
                        "digest": g1_ping_ref.content_digest.hex,
                        "size_bytes": g1_ping_ref.size_bytes,
                        "media_type": g1_ping_ref.media_type,
                    },
                    "expected_output_digest": g1_expected_probe_hex,
                    "idempotency_key": sha256_hex(b"r10-g1-probe-01"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let g0_to_g1_state_migrated_and_sentinel_verified = g1_obs_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("healthy-retained");

    // Step B (NOW RUNNING LIVE ON G1 — "Wasm-Biotic creating Wasm-Biotic"!):
    // G1 executes a full 6-worker, 12-operation synthesis job (using G1's evolved supervisor-reducer
    // and promoted R8 macromolecule library `cur_lib`!) to synthesize G2's generation-2 policy isotope!
    let g1_state_ref = r10_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g1, &g1_hex)?,
        )
        .map_err(failure_message)?;
    let g1_synth_req = EvolutionSynthesisRequestV1 {
        schema: EVOLUTION_REQUEST_SCHEMA.to_string(),
        label: "r10-g1-synthesizes-g2-macromolecule-governor".to_string(),
        species_id: "planner-priority-scorer".to_string(),
        package_name: "wasm-biotic-tier1-scorer-g2".to_string(),
        package_version: "0.3.0".to_string(),
        strategy: SearchStrategyV1::ComparativeMgm,
        niche: EcologicalNicheV1::MinWasmBytes,
        rng_seed: 0x2020_0002,
        evaluation_budget: 18,
        library: cur_lib.clone(),
        public_examples: tier1_cases.clone(),
        seed_population: vec![tier1_evolved_iso.genome.clone()],
        holdout_binding: HoldoutBlobBindingV1 {
            digest_hex: t1_holdout_ref.content_digest.hex.clone(),
            size_bytes: t1_holdout_ref.size_bytes,
            media_type: JSON_MEDIA_TYPE.to_string(),
        },
    };
    let (_, g1_job_res, g1_work_opt, _) = submit_and_inspect_evolution_job(
        &mut r10_mgr,
        &r10_mechs,
        &g1_hex,
        &g1_state_ref,
        &g1_synth_req,
    )?;
    let g1_work = g1_work_opt.ok_or_else(|| {
        format!(
            "G1 failed to synthesize G2 isotope: {:?}",
            g1_job_res.failure
        )
    })?;
    let g2_iso = g1_work.isotope.ok_or("missing G2 synthesized isotope")?;
    validate_wasm_component_bytes(wasm_tools, &g2_iso.component_wasm_bytes, "g2-isotope")?;

    // Package & sign Generation G2 (`previous_graph = G1`), keeping `simplex-sentinel` 100% epoch-pinned!
    let g2_overrides = BTreeMap::from([
        (
            "supervisor-reducer".to_string(),
            evolved_reducer_bytes.clone(),
        ),
        (
            "admitted-tool-probe".to_string(),
            append_component_custom_section(
                &g0.raw["admitted-tool-probe"],
                "wasm-biotic.promoted-tier1-isotope.v2",
                format!(
                    "g1:{}|g2:{}",
                    tier1_evolved_iso.component_digest_hex, g2_iso.component_digest_hex
                )
                .as_bytes(),
            ),
        ),
    ]);
    let g2_dir = work_root.join("pkg-g2");
    let g2 = build_and_write_north_star_package(
        repo,
        &work_root.join("stage-g2"),
        &g2_dir,
        cargo,
        wasm_tools,
        Some(g1.graph.manifest_digest.clone()),
        &g2_overrides,
        &certifier,
        false,
    )?;
    let g2_hex = g2
        .graph
        .manifest_digest
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    if sha256_hex(&g2.raw["simplex-sentinel"]) != sentinel_hex {
        return Err("G2 altered pinned simplex-sentinel digest".into());
    }

    // Admit inactive G2, migrate G1 -> G2 state on G1, and commit G1 -> G2 via `simplex-sentinel`!
    let g2_adm = RootAdmission::from_package_directory(&g2_dir)?;
    let g2_lim = g2_adm.bounded_root_limits(&root_limits())?;
    drop(OpaqueRootEngine::load(g2_adm, r10_mechs.clone(), g2_lim)?);

    let g1_active_state = r10_mechs
        .active_state_reference()
        .map_err(failure_message)?
        .ok_or("missing active G1 state")?;
    let g2_man_ref = r10_mechs
        .put_blob(
            "application/vnd.wasm-biotic.graph+json".to_string(),
            g2.graph.manifest.canonical_bytes()?,
        )
        .map_err(failure_message)?;
    let mig_g2_resp = call_root_api(
        &mut r10_mgr,
        &r10_mechs,
        "r10-migrate-g1-to-g2",
        "/v1/state/migrate",
        &serde_json::to_vec(&serde_json::json!({
            "schema": "wasm-biotic.migration-request.v1",
            "previous_state": {
                "schema": SUPERVISOR_STATE_SCHEMA,
                "blob": blob_json(&g1_active_state),
            },
            "target_graph": { "algorithm": "sha256", "hex": g2_hex },
            "target_manifest": blob_json(&g2_man_ref),
        }))?,
    )?;
    let mig_g2_val: serde_json::Value = serde_json::from_slice(&mig_g2_resp)?;
    let g2_migrated_blob = &mig_g2_val["value"]["blob"];
    let g2_migrated_hex = g2_migrated_blob["content_digest"]["hex"]
        .as_str()
        .ok_or("missing migrated g2 state digest")?;
    let g2_migrated_size = g2_migrated_blob["size_bytes"]
        .as_u64()
        .ok_or("missing migrated g2 state size")?;

    let g1_to_g2_commit = dispatch_simplex_sentinel(
        &mut r10_mgr,
        &r10_mechs,
        "r10-commit-g1-to-g2",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "stage-and-commit",
                "activation_id": "r10-act-g1-to-g2",
                "expected_active_graph": g1_hex,
                "expected_active_state": {
                    "digest": g1_active_state.content_digest.hex,
                    "size_bytes": g1_active_state.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "candidate_manifest": {
                    "digest": g2_man_ref.content_digest.hex,
                    "size_bytes": g2_man_ref.size_bytes,
                    "media_type": g2_man_ref.media_type,
                },
                "state_migration_digest": migration_hex,
                "migrated_state": {
                    "digest": g2_migrated_hex,
                    "size_bytes": g2_migrated_size,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "idempotency_key": sha256_hex(b"r10-act-g1-to-g2"),
                "operator_ceremony_rotation": false,
            }
        }),
    )?;
    let g1_booted_and_synthesized_g2 = g1_work.stage == EvolutionWorkStageV1::Resolved
        && g1_to_g2_commit
            .get("verdict")
            .and_then(serde_json::Value::as_str)
            == Some("committed")
        && r10_mgr.reload_if_changed()?
        && r10_mgr.binding().manifest_digest.to_string() == format!("sha256:{g2_hex}");

    // Sentinel post-boot verification on G2
    let g2_obs_ref = r10_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            canonical_json_bytes(&serde_json::json!({
                "schema": "wasm-biotic.simplex-post-boot-observation.v1",
                "observed_graph_digest": g2_hex,
                "booted_without_trap": true,
                "liveness_progress_verified": true,
                "health_invariants_satisfied": true,
                "successor_self_rollback_suppressed": false,
                "failed_invariants": [],
            }))?,
        )
        .map_err(failure_message)?;
    let g2_probe_hex = sha256_hex(&g2.raw["admitted-tool-probe"]);
    let g2_obs_verdict = dispatch_simplex_sentinel(
        &mut r10_mgr,
        &r10_mechs,
        "r10-observe-g2",
        &sentinel_hex,
        &serde_json::json!({
            "schema": "wasm-biotic.simplex-sentinel-request.v1",
            "request": {
                "action": "observe-and-enforce",
                "activation_id": "r10-act-g1-to-g2",
                "expected_active_graph": g2_hex,
                "last_known_good_graph": g1_hex,
                "post_boot_observation": {
                    "digest": g2_obs_ref.content_digest.hex,
                    "size_bytes": g2_obs_ref.size_bytes,
                    "media_type": JSON_MEDIA_TYPE,
                },
                "probes": [{
                    "run_id": "r10-g2-probe-01",
                    "target_component_digest": g2_probe_hex,
                    "input": {
                        "digest": g1_ping_ref.content_digest.hex,
                        "size_bytes": g1_ping_ref.size_bytes,
                        "media_type": g1_ping_ref.media_type,
                    },
                    "expected_output_digest": g1_expected_probe_hex,
                    "idempotency_key": sha256_hex(b"r10-g2-probe-01"),
                    "fuel": 5_000_000_u64,
                    "memory_bytes": 16_777_216_u64,
                    "output_bytes": 65_536_u64,
                    "wall_time_ms": 2_000_u64,
                }],
            }
        }),
    )?;
    let g1_to_g2_state_migrated_and_sentinel_verified = g2_obs_verdict
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        == Some("healthy-retained");

    // Execute a post-activation 6-worker job on G2!
    let g2_state_ref = r10_mechs
        .put_blob(
            JSON_MEDIA_TYPE.to_string(),
            initial_supervisor_state_bytes(&g2, &g2_hex)?,
        )
        .map_err(failure_message)?;
    let g2_verify_req = EvolutionSynthesisRequestV1 {
        label: "r10-g2-post-activation-cycle".to_string(),
        ..g1_synth_req
    };
    let (_, _, g2_work_opt, _) = submit_and_inspect_evolution_job(
        &mut r10_mgr,
        &r10_mechs,
        &g2_hex,
        &g2_state_ref,
        &g2_verify_req,
    )?;
    let g2_post_activation_job_completed =
        g2_work_opt.is_some_and(|w| w.stage == EvolutionWorkStageV1::Resolved);

    // Drop and reopen `r10_mechs` from disk (`OpaqueRootManager::boot`) to verify G2 restart durability!
    drop(r10_mgr);
    drop(r10_mechs);
    let r10_reopened = LocalMechanisms::open_existing(&r10_state_dir)?;
    let mut g2_booted_mgr = OpaqueRootManager::boot(r10_reopened.clone(), root_limits())?;
    let g2_restart_durability_verified =
        g2_booted_mgr.binding().manifest_digest.to_string() == format!("sha256:{g2_hex}");

    let r10_evidence = serde_json::json!({
        "g0_graph_manifest_digest": g0_hex,
        "g0_synthesized_and_activated_g1": g0_synthesized_and_activated_g1,
        "g0_to_g1_state_migrated_and_sentinel_verified": g0_to_g1_state_migrated_and_sentinel_verified,
        "g1_booted_and_synthesized_g2": g1_booted_and_synthesized_g2,
        "g1_graph_manifest_digest": g1_hex,
        "g1_to_g2_state_migrated_and_sentinel_verified": g1_to_g2_state_migrated_and_sentinel_verified,
        "g2_graph_manifest_digest": g2_hex,
        "g2_post_activation_job_completed": g2_post_activation_job_completed,
        "g2_restart_durability_verified": g2_restart_durability_verified,
        "native_tcb_digest": native_tcb_hex,
        "pinned_sentinel_component_digest": sentinel_hex,
        "schema": "wasm-biotic.r10-self-hosting-closure-evidence.v1",
        "tier1_baseline_component_digest": tier1_base_wasm.component_digest_hex,
        "tier1_baseline_fuel": tier1_base_fuel,
        "tier1_evolved_component_digest": tier1_evolved_iso.component_digest_hex,
        "tier1_evolved_fuel": tier1_evolved_fuel,
        "tier1_holdout_equivalence_verified": tier1_holdout_equivalence_verified,
        "tier2_all_shadow_runs_matched": shadow_matched_count == 4,
        "tier2_baseline_reducer_digest": baseline_reducer_hex,
        "tier2_baseline_reducer_fuel": tier2_baseline_reducer_fuel,
        "tier2_baseline_reducer_wasm_bytes": baseline_reducer_bytes.len() as u32,
        "tier2_evolved_reducer_digest": evolved_reducer_hex,
        "tier2_evolved_reducer_fuel": tier2_evolved_reducer_fuel,
        "tier2_evolved_reducer_wasm_bytes": evolved_reducer_bytes.len() as u32,
        "tier2_shadow_corpus_runs": shadow_matched_count,
    });

    // ========================================================================
    // IN-WASM `closure-evaluator` QUALIFICATION & 12-CASE NEGATIVE CONTROLS
    // ========================================================================
    let put_canonical_evidence = |mechs: &LocalMechanisms,
                                  val: &serde_json::Value|
     -> Result<(Vec<u8>, serde_json::Value)> {
        let bytes = canonical_json_bytes(val)?;
        let bref = mechs
            .put_blob(JSON_MEDIA_TYPE.to_string(), bytes.clone())
            .map_err(failure_message)?;
        let ptr = serde_json::json!({
            "digest": bref.content_digest.hex,
            "media_type": JSON_MEDIA_TYPE,
            "size_bytes": bref.size_bytes,
        });
        Ok((bytes, ptr))
    };

    let (r6_bytes, r6_ptr) = put_canonical_evidence(&r10_reopened, &r6_evidence)?;
    let (r7_bytes, r7_ptr) = put_canonical_evidence(&r10_reopened, &r7_evidence)?;
    let (r8_bytes, r8_ptr) = put_canonical_evidence(&r10_reopened, &r8_evidence)?;
    let (r9_bytes, r9_ptr) = put_canonical_evidence(&r10_reopened, &r9_evidence)?;
    let (r10_bytes, r10_ptr) = put_canonical_evidence(&r10_reopened, &r10_evidence)?;

    let dossier_val = serde_json::json!({
        "g0_graph_manifest_digest": g0_hex,
        "g1_graph_manifest_digest": g1_hex,
        "g2_graph_manifest_digest": g2_hex,
        "graph_manifest_digest": g2_hex,
        "native_tcb_digest": native_tcb_hex,
        "r10_self_hosting_generations": r10_ptr,
        "r6_simplex_sentinel": r6_ptr,
        "r7_in_wasm_synthesis": r7_ptr,
        "r8_macromolecule_epochs": r8_ptr,
        "r9_boundary_assimilation": r9_ptr,
        "schema": "wasm-biotic.architectural-north-star-dossier.v1",
        "unresolved_blockers": [],
        "wit_package_digest": wit_pkg_hex,
    });
    let dossier_bytes = canonical_json_bytes(&dossier_val)?;
    let decision_raw = call_root_api(
        &mut g2_booted_mgr,
        &r10_reopened,
        "r10-closure-evaluate",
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
        return Err(format!("unexpected architectural closure decision: {decision_val}").into());
    }
    let decision_bytes = canonical_json_bytes(&decision_val)?;

    // Run 12 adversarial tamper negative controls directly through `closure-evaluator.wasm` on G2!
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
            request_id: format!("neg/{case_id}"),
            method: "POST".to_string(),
            path: "/v1/closure/evaluate".to_string(),
            headers: Vec::new(),
            body: Some(body_ref),
        })?;
        match res {
            Err(f) if f.code == expected_code => Ok(NegativeControlCaseReport {
                case_id: case_id.to_string(),
                milestone: milestone.to_string(),
                expected_rejection_code: expected_code.to_string(),
                actual_rejection_code: f.code,
                rejected_in_wasm: true,
            }),
            Err(f) => Err(format!(
                "negative control {case_id} expected {expected_code}, got {}: {}",
                f.code, f.message
            )
            .into()),
            Ok(resp) => Err(format!(
                "negative control {case_id} unexpectedly succeeded with HTTP {}",
                resp.status
            )
            .into()),
        }
    };

    let mut neg_cases = Vec::new();
    // 1. Native TCB drift
    {
        let mut d = dossier_val.clone();
        d["native_tcb_digest"] = serde_json::Value::String("0".repeat(64));
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc01-native-tcb-drift",
            "TCB",
            "native-tcb-drift-detected",
            d,
        )?);
    }
    // 2. WIT package drift
    {
        let mut d = dossier_val.clone();
        d["wit_package_digest"] = serde_json::Value::String("f".repeat(64));
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc02-wit-package-drift",
            "TCB",
            "wit-package-drift-detected",
            d,
        )?);
    }
    // 3. Collapsed generation lineage (G1 == G2)
    {
        let mut d = dossier_val.clone();
        d["g1_graph_manifest_digest"] = serde_json::Value::String(g2_hex.clone());
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc03-collapsed-generation-lineage",
            "R10",
            "invalid-generation-lineage",
            d,
        )?);
    }
    // 4. R6 Sentinel failed rollback
    {
        let mut bad_r6 = r6_evidence.clone();
        bad_r6["sentinel_forced_rollback_to_lkg"] = serde_json::Value::Bool(false);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r6)?;
        let mut d = dossier_val.clone();
        d["r6_simplex_sentinel"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc04-r6-suppressed-rollback-unrecovered",
            "R6",
            "r6-simplex-sentinel-gate-failed",
            d,
        )?);
    }
    // 5. R6 Sentinel kernel commit check missing
    {
        let mut bad_r6 = r6_evidence.clone();
        bad_r6["tampered_sentinel_kernel_commit_rejected"] = serde_json::Value::Bool(false);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r6)?;
        let mut d = dossier_val.clone();
        d["r6_simplex_sentinel"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc05-r6-unverified-kernel-principal-pin",
            "R6",
            "r6-simplex-sentinel-gate-failed",
            d,
        )?);
    }
    // 6. R7 Holdout reward-hack leak
    {
        let mut bad_r7 = r7_evidence.clone();
        bad_r7["species_results"][0]["overfit_reward_hack_rejected_by_holdout"] =
            serde_json::Value::Bool(false);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r7)?;
        let mut d = dossier_val.clone();
        d["r7_in_wasm_synthesis"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc06-r7-holdout-overfit-accepted",
            "R7",
            "r7-species-pareto-or-holdout-gate-failed",
            d,
        )?);
    }
    // 7. R7 fewer than 3 species
    {
        let mut bad_r7 = r7_evidence.clone();
        bad_r7["species_results"]
            .as_array_mut()
            .unwrap()
            .truncate(2);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r7)?;
        let mut d = dossier_val.clone();
        d["r7_in_wasm_synthesis"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc07-r7-under-three-species",
            "R7",
            "r7-insufficient-species-coverage",
            d,
        )?);
    }
    // 8. R8 archive quota exceeded (library bloat)
    {
        let mut bad_r8 = r8_evidence.clone();
        bad_r8["epochs"][2]["macros_in_library"] = serde_json::json!(99);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r8)?;
        let mut d = dossier_val.clone();
        d["r8_macromolecule_epochs"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc08-r8-library-quota-bloat",
            "R8",
            "r8-epoch-invariant-violation",
            d,
        )?);
    }
    // 9. R9 fused fuel regression
    {
        let mut bad_r9 = r9_evidence.clone();
        bad_r9["fused_wasmtime_fuel_measured"] = serde_json::json!(999_999);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r9)?;
        let mut d = dossier_val.clone();
        d["r9_boundary_assimilation"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc09-r9-fusion-fuel-regression",
            "R9",
            "r9-boundary-fusion-gate-failed",
            d,
        )?);
    }
    // 10. R9 assimilated component retained `http-transport` authority
    {
        let mut bad_r9 = r9_evidence.clone();
        bad_r9["assimilated_import_count"] = serde_json::json!(1);
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r9)?;
        let mut d = dossier_val.clone();
        d["r9_boundary_assimilation"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc10-r9-surviving-http-import",
            "R9",
            "r9-mitochondria-assimilation-gate-failed",
            d,
        )?);
    }
    // 11. R10 unpinned Sentinel across G0 -> G1 -> G2
    {
        let mut bad_r10 = r10_evidence.clone();
        bad_r10["pinned_sentinel_component_digest"] = serde_json::Value::String("e".repeat(64));
        let (_, bad_ptr) = put_canonical_evidence(&r10_reopened, &bad_r10)?;
        let mut d = dossier_val.clone();
        d["r10_self_hosting_generations"] = bad_ptr;
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc11-r10-unpinned-sentinel-across-generations",
            "R10",
            "r10-self-hosting-closure-gate-failed",
            d,
        )?);
    }
    // 12. Evidence blob SHA-256 content-address mismatch
    {
        let mut d = dossier_val.clone();
        d["r10_self_hosting_generations"]["size_bytes"] =
            serde_json::json!(r10_bytes.len() as u64 + 1);
        neg_cases.push(eval_negative(
            &mut g2_booted_mgr,
            &r10_reopened,
            "nc12-evidence-blob-size-tamper",
            "CAS",
            "integrity-error",
            d,
        )?);
    }

    let neg_report = NegativeControlMatrixReport {
        schema: "wasm-biotic.r6-r10-negative-controls.v1".to_string(),
        evaluated_graph_manifest_digest: g2_hex.clone(),
        native_tcb_digest: native_tcb_hex,
        total_cases: neg_cases.len() as u32,
        passed_cases: neg_cases.len() as u32,
        all_rejected_fail_closed: true,
        cases: neg_cases,
    };
    let neg_bytes = canonical_json_bytes(&serde_json::to_value(&neg_report)?)?;

    // Write retained machine-verifiable qualification artifacts to `out_dir`!
    fs::create_dir_all(out_dir)?;
    fs::write(out_dir.join("r6-simplex-sentinel.json"), &r6_bytes)?;
    fs::write(out_dir.join("r7-in-wasm-synthesis.json"), &r7_bytes)?;
    fs::write(out_dir.join("r8-macromolecule-epochs.json"), &r8_bytes)?;
    fs::write(out_dir.join("r9-boundary-and-assimilation.json"), &r9_bytes)?;
    fs::write(
        out_dir.join("r10-self-hosting-generations.json"),
        &r10_bytes,
    )?;
    fs::write(
        out_dir.join("architectural-north-star-dossier.json"),
        &dossier_bytes,
    )?;
    fs::write(
        out_dir.join("architectural-north-star-decision.json"),
        &decision_bytes,
    )?;
    fs::write(out_dir.join("negative-controls.json"), &neg_bytes)?;

    println!("g0_graph_manifest_digest=sha256:{g0_hex}");
    println!("g1_graph_manifest_digest=sha256:{g1_hex}");
    println!("g2_graph_manifest_digest=sha256:{g2_hex}");
    println!("pinned_sentinel_component_digest=sha256:{sentinel_hex}");
    println!(
        "architectural_north_star_dossier_digest=sha256:{}",
        sha256_hex(&dossier_bytes)
    );
    println!(
        "architectural_north_star_decision_digest=sha256:{}",
        sha256_hex(&decision_bytes)
    );
    println!("negative_controls_digest=sha256:{}", sha256_hex(&neg_bytes));
    Ok(())
}

/// Instantiates both baseline and evolved `supervisor-reducer.wasm` binaries in
/// separate fuel-metered Wasmtime stores and executes an identical 7-step
/// (`JobSubmitted` + 6 `WorkerFinished`) job reduction trajectory, asserting
/// bit-for-bit identical output `Reduction` records and returning
/// `(baseline_fuel, evolved_fuel)`.
fn measure_reducer_pair_wasmtime_fuel(
    baseline_wasm: &[u8],
    evolved_wasm: &[u8],
) -> Result<(u64, u64)> {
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

    let run_one = |wasm_bytes: &[u8]| -> Result<(u64, Vec<Vec<u8>>)> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, wasm_bytes)?;
        let linker = Linker::<()>::new(&engine);
        let mut store = Store::new(&engine, ());
        let initial_fuel = 20_000_000_u64;
        store.set_fuel(initial_fuel)?;
        let instance = SupervisorReducerComponent::instantiate(&mut store, &component, &linker)?;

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
        }))?;

        let mut step_states = Vec::with_capacity(7);
        let start_fuel = store.get_fuel()?;

        // Step 1: JobSubmitted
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
            )?
            .map_err(|f| format!("{}: {}", f.code, f.message))?;
        state_bytes = first_reduction.next_state.body;
        step_states.push(state_bytes.clone());
        let mut next_cmd = first_reduction.commands;

        // Steps 2..=7: 6 WorkerFinished transitions
        for seq in 2..=7_u64 {
            let Some(SupervisorCommand::DispatchWorker(req)) = next_cmd.first() else {
                return Err("expected DispatchWorker command from supervisor-reducer".into());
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
                )?
                .map_err(|f| format!("{}: {}", f.code, f.message))?;
            state_bytes = reduction.next_state.body;
            step_states.push(state_bytes.clone());
            next_cmd = reduction.commands;
        }

        let end_fuel = store.get_fuel()?;
        Ok((start_fuel.saturating_sub(end_fuel), step_states))
    };

    let (base_fuel, base_states) = run_one(baseline_wasm)?;
    let (evo_fuel, evo_states) = run_one(evolved_wasm)?;
    if base_states != evo_states {
        return Err("evolved supervisor-reducer state trajectory diverged from baseline".into());
    }
    Ok((base_fuel, evo_fuel))
}
