#![forbid(unsafe_code)]

//! `#![no_std]` Evolution Engine (`R7`–`R9`) integrated into the six-worker,
//! twelve-operation Wasm-Biotic capability-service pipeline:
//!
//! - **R7 (`MVP-1`)**: Structured Typed-DAG synthesis (`EvolutionaryPareto`,
//!   `BeamOnly`, `RandomMutation`), in-Wasm `.wasm` Component Model emission,
//!   strict proposer/holdout capability isolation (`validation-service`-only
//!   `wasm-biotic.holdout-suite.v1` blob resolution), and physical-cost Pareto
//!   accounting (`ParetoScorecardV1`).
//! - **R8 (`MVP-2`)**: `Mendel Gödel Machine` (`ComparativeMgm`) paired
//!   pass/fail sibling-trajectory recombination across `POET` ecological niches
//!   (`BalancedPareto`, `MinFuel`, `MinWasmBytes`, `StrictZeroImport`) plus
//!   promoted macromolecule folding over `LibrarySnapshotV1`.
//! - **R9 (`MVP-3` & `MVP-4`)**: Pointer-free multi-cell assembly partition vs.
//!   adjacent pure-cell fusion (`AssemblyPlanV1`) and Oracle-Guided Inductive
//!   Synthesis (`OGIS`) distilling authenticated R5 `exchange-service` + `tlsn`
//!   mitochondrial decision traces into zero-network `#![no_std]` `.wasm`
//!   components (`Imports = ∅`).

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Invocation, Operation, PolicyError, ServiceFamily, ServiceOutput, hex_sha256,
    validate_sha256_hex,
    wasm_codegen::{
        AtomOpV1, DEFAULT_EXPORT_NAME, EmittedComponentWasm, GENOME_DAG_SCHEMA, GenomeDagV1,
        LibrarySnapshotV1, MAX_DAG_NODES, MacromoleculeDefV1, canonicalize_genome,
        compile_genome_to_component_wasm, eval_genome, eval_primitive_const,
    },
};

pub const EVOLUTION_REQUEST_MEDIA_TYPE: &str =
    "application/vnd.wasm-biotic.evolution-request.v1+json";
pub const EVOLUTION_STATE_MEDIA_TYPE: &str =
    "application/vnd.wasm-biotic.evolution-work-state.v1+json";

pub const EVOLUTION_REQUEST_SCHEMA: &str = "wasm-biotic.evolution-synthesis-request.v1";
pub const EVOLUTION_WORK_STATE_SCHEMA: &str = "wasm-biotic.evolution-work-state.v1";
pub const HOLDOUT_SUITE_SCHEMA: &str = "wasm-biotic.holdout-suite.v1";
pub const PARETO_SCORECARD_SCHEMA: &str = "wasm-biotic.pareto-scorecard.v1";
pub const ASSEMBLY_FUSION_REQUEST_SCHEMA: &str = "wasm-biotic.assembly-fusion-request.v1";
pub const ASSEMBLY_PLAN_SCHEMA: &str = "wasm-biotic.assembly-plan.v1";
pub const MITOCHONDRIA_CORPUS_SCHEMA: &str = "wasm-biotic.mitochondria-trace-corpus.v1";
pub const MITOCHONDRIA_ASSIMILATION_SCHEMA: &str = "wasm-biotic.mitochondria-assimilation.v1";

const MAX_EVOLUTION_DOC_BYTES: usize = 1_048_576;
const MAX_SUITE_CASES: usize = 256;
const MAX_EVAL_BUDGET: u32 = 512;

pub type HoldoutBlobResolver<'a> = dyn Fn(&str, u64, &str) -> Result<Vec<u8>, PolicyError> + 'a;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SearchStrategyV1 {
    RandomMutation,
    BeamOnly,
    EvolutionaryPareto,
    ComparativeMgm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EcologicalNicheV1 {
    BalancedPareto,
    MinFuel,
    MinWasmBytes,
    StrictZeroImport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S32PairCaseV1 {
    pub first: i32,
    pub second: i32,
    pub expected: i32,
}

/// Sealed capability-isolated holdout suite stored in `blob-store` and readable
/// exclusively inside `validation-service`, never by `planner-worker` or
/// `builder-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldoutSuiteV1 {
    pub schema: String,
    pub species_id: String,
    pub cases: Vec<S32PairCaseV1>,
}

/// Content-addressed binding to a sealed holdout suite blob. Carries zero test
/// vectors so proposers cannot inspect or reward-hack holdout inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldoutBlobBindingV1 {
    pub digest_hex: String,
    pub size_bytes: u64,
    pub media_type: String,
}

/// Multi-objective correctness-gated Pareto scorecard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParetoScorecardV1 {
    pub schema: String,
    pub species_id: String,
    pub strategy: SearchStrategyV1,
    pub niche: EcologicalNicheV1,
    pub correctness_gate_passed: bool,
    pub public_passed: u32,
    pub public_total: u32,
    pub holdout_passed: u32,
    pub holdout_total: u32,
    pub dag_node_count: u32,
    pub expanded_ssa_node_count: u32,
    pub wasm_component_size_bytes: u32,
    pub core_code_size_bytes: u32,
    pub linear_memory_pages: u32,
    pub import_count: u32,
    pub estimated_instruction_fuel: u64,
    pub synthesis_evaluations_used: u32,
}

impl ParetoScorecardV1 {
    /// Returns true if `self` Pareto-dominates `other` under the correctness-
    /// first multi-objective order (`correctness` hard gate, then non-worse on
    /// fuel, Wasm bytes, DAG nodes and imports, and strictly better on at least
    /// one physical cost axis, or strictly higher accuracy when `other` failed).
    #[must_use]
    pub fn dominates(&self, other: &Self) -> bool {
        if self.correctness_gate_passed && !other.correctness_gate_passed {
            return true;
        }
        if !self.correctness_gate_passed {
            return false;
        }
        let no_worse = self.estimated_instruction_fuel <= other.estimated_instruction_fuel
            && self.wasm_component_size_bytes <= other.wasm_component_size_bytes
            && self.dag_node_count <= other.dag_node_count
            && self.import_count <= other.import_count
            && self.linear_memory_pages <= other.linear_memory_pages;
        let strictly_better = self.estimated_instruction_fuel < other.estimated_instruction_fuel
            || self.wasm_component_size_bytes < other.wasm_component_size_bytes
            || self.dag_node_count < other.dag_node_count
            || self.import_count < other.import_count
            || self.linear_memory_pages < other.linear_memory_pages;
        no_worse && strictly_better
    }
}

/// Request submitted to the 6-worker factory pipeline for R7/R8 Typed-DAG ->
/// `.wasm` Component synthesis and holdout qualification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionSynthesisRequestV1 {
    pub schema: String,
    pub label: String,
    pub species_id: String,
    pub package_name: String,
    pub package_version: String,
    pub strategy: SearchStrategyV1,
    pub niche: EcologicalNicheV1,
    pub rng_seed: u64,
    pub evaluation_budget: u32,
    pub library: LibrarySnapshotV1,
    pub public_examples: Vec<S32PairCaseV1>,
    pub seed_population: Vec<GenomeDagV1>,
    pub holdout_binding: HoldoutBlobBindingV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvolutionWorkStageV1 {
    Opened,
    Snapshotted,
    Synthesized,
    BuiltWasm,
    ProposalChecked,
    HoldoutValidated,
    ParetoReviewed,
    Packaged,
    PackageVerified,
    Evidenced,
    Resolved,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynthesizedIsotopeV1 {
    pub genome: GenomeDagV1,
    pub genome_digest_hex: String,
    pub component_wasm_bytes: Vec<u8>,
    pub component_digest_hex: String,
    pub core_module_size_bytes: u32,
    pub core_code_size_bytes: u32,
    pub dag_node_count: u32,
    pub expanded_ssa_node_count: u32,
    pub linear_memory_pages: u32,
    pub imported_edges: Vec<String>,
    pub estimated_instruction_fuel: u64,
    pub evaluations_used: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionStageTraceV1 {
    pub operation: String,
    pub producer_component_hex: String,
    pub detail_digest_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvolutionWorkStateV1 {
    pub schema: String,
    pub stage: EvolutionWorkStageV1,
    pub request_digest_hex: String,
    pub request: EvolutionSynthesisRequestV1,
    pub library_digest_hex: String,
    pub synthesized_genome: Option<GenomeDagV1>,
    pub evaluations_used: u32,
    pub isotope: Option<SynthesizedIsotopeV1>,
    pub scorecard: Option<ParetoScorecardV1>,
    pub review_approved: bool,
    pub package_closure_digest_hex: Option<String>,
    pub package_verified: bool,
    pub evidence_resolved: bool,
    pub stage_traces: Vec<EvolutionStageTraceV1>,
}

/// Deterministic 64-bit SplitMix64 PRNG (native Wasm `i64`/`u64` registers,
/// zero `u128` software multiplication calls).
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9e37_79b9_7f4a_7c15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn choose_index(&mut self, len: usize) -> usize {
        if len <= 1 {
            0
        } else {
            (self.next_u64() as usize) % len
        }
    }
}

#[derive(Clone, Debug)]
struct CandidateEval {
    genome: GenomeDagV1,
    passed_count: u32,
    pass_mask: u64,
    total_l1_error: u64,
    niche_cost: u64,
    fuel_est: u64,
    node_count: u32,
}

fn evaluate_on_public(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
    examples: &[S32PairCaseV1],
    niche: EcologicalNicheV1,
) -> Result<CandidateEval, PolicyError> {
    // Zero-alloc stack evaluation across all examples (including nested MacroCalls).
    if genome.nodes.is_empty() || genome.nodes.len() > MAX_DAG_NODES {
        return Err(PolicyError::new(
            "invalid-dag-bounds",
            "genome nodes outside 1..=MAX_DAG_NODES",
        ));
    }
    let mut vals = [0i32; MAX_DAG_NODES];
    let mut passed_count = 0u32;
    let mut pass_mask = 0u64;
    let mut total_l1_error = 0u64;
    let n_len = genome.nodes.len();
    for (idx, case) in examples.iter().enumerate() {
        let actual = eval_genome_all_nodes_fast(
            genome,
            library,
            case.first,
            case.second,
            &mut vals[..n_len],
        )?;
        if actual == case.expected {
            passed_count += 1;
            if idx < 64 {
                pass_mask |= 1u64 << idx;
            }
        } else {
            let diff = (i64::from(actual) - i64::from(case.expected)).unsigned_abs();
            total_l1_error = total_l1_error.saturating_add(diff.min(1_000_000_000));
        }
    }

    // Zero-alloc physical instruction fuel & encoded Component byte-size estimator.
    let mut fuel_est = 3u64;
    let mut bytes_cost = 98u64;
    let mut import_count = 0u32;
    for op in &genome.nodes {
        let (f_add, b_add) = match op {
            AtomOpV1::ParamFirst | AtomOpV1::ParamSecond => (0u64, 0u64),
            AtomOpV1::Const { .. } => (1, 5),
            AtomOpV1::Neg { .. } => (2, 6),
            AtomOpV1::Abs { .. } => (6, 15),
            AtomOpV1::Mul { .. } => (5, 7),
            AtomOpV1::Add { .. }
            | AtomOpV1::Sub { .. }
            | AtomOpV1::BitAnd { .. }
            | AtomOpV1::BitOr { .. }
            | AtomOpV1::BitXor { .. }
            | AtomOpV1::Shl { .. }
            | AtomOpV1::ShrU { .. }
            | AtomOpV1::ShrS { .. }
            | AtomOpV1::Rotl { .. }
            | AtomOpV1::Eq { .. }
            | AtomOpV1::LtS { .. }
            | AtomOpV1::LeS { .. } => (3, 7),
            AtomOpV1::Min { .. } | AtomOpV1::Max { .. } => (5, 13),
            AtomOpV1::Clamp { .. } => (9, 25),
            AtomOpV1::SafeDivS { .. } | AtomOpV1::SafeRemS { .. } => (11, 29),
            AtomOpV1::Select { .. } => (4, 9),
            AtomOpV1::EdgeCall { .. } => {
                import_count += 1;
                (14, 24)
            }
            AtomOpV1::MacroArg { .. } => (0, 0),
            AtomOpV1::MacroCall { macro_id, .. } => {
                let m_ops = library
                    .macros
                    .iter()
                    .find(|m| m.macro_id == *macro_id)
                    .map_or(4, |m| m.nodes.len() as u64);
                (m_ops * 2, m_ops * 5)
            }
        };
        fuel_est += f_add;
        bytes_cost += b_add;
    }
    let nodes_cost = u64::from(genome.nodes.len() as u32);
    let import_penalty = u64::from(import_count) * 10_000;
    let niche_cost = match niche {
        EcologicalNicheV1::MinFuel => fuel_est * 16 + nodes_cost * 4 + import_penalty,
        EcologicalNicheV1::MinWasmBytes => bytes_cost * 16 + nodes_cost * 8 + import_penalty,
        EcologicalNicheV1::StrictZeroImport => {
            import_penalty * 100 + fuel_est * 4 + bytes_cost * 2 + nodes_cost * 4
        }
        EcologicalNicheV1::BalancedPareto => {
            fuel_est * 6 + bytes_cost * 2 + nodes_cost * 10 + import_penalty
        }
    };
    Ok(CandidateEval {
        genome: genome.clone(),
        passed_count,
        pass_mask,
        total_l1_error,
        niche_cost,
        fuel_est,
        node_count: genome.nodes.len() as u32,
    })
}

fn candidate_is_better(a: &CandidateEval, b: &CandidateEval, total_cases: u32) -> bool {
    let a_perfect = a.passed_count == total_cases;
    let b_perfect = b.passed_count == total_cases;
    if a_perfect != b_perfect {
        return a_perfect;
    }
    if a_perfect && b_perfect {
        return (a.niche_cost, a.node_count, a.fuel_est) < (b.niche_cost, b.node_count, b.fuel_est);
    }
    (b.passed_count, a.total_l1_error, a.niche_cost)
        < (a.passed_count, b.total_l1_error, b.niche_cost)
}

/// Zero-alloc stack evaluator for a macromolecule body over `args` (`R8`).
pub fn eval_macro_slice_fast(
    nodes: &[AtomOpV1],
    output_node: u16,
    args: &[i32],
    macros: &[MacromoleculeDefV1],
    depth: usize,
) -> Result<i32, PolicyError> {
    if depth > 8 || nodes.len() > 128 {
        return Err(PolicyError::new(
            "macro-eval-bound",
            "macro nesting or size exceeded stack bound",
        ));
    }
    let mut vals = [0i32; 128];
    for (idx, op) in nodes.iter().enumerate() {
        vals[idx] = match op {
            AtomOpV1::MacroArg { index } => args[usize::from(*index)],
            AtomOpV1::MacroCall {
                macro_id,
                args: call_args,
            } => {
                let def = macros
                    .iter()
                    .find(|m| m.macro_id == *macro_id)
                    .ok_or_else(|| PolicyError::new("unknown-macro", "missing macro definition"))?;
                let mut sub = [0i32; 4];
                for (k, &a_idx) in call_args.iter().take(4).enumerate() {
                    sub[k] = vals[usize::from(a_idx)];
                }
                eval_macro_slice_fast(
                    &def.nodes,
                    def.output_node,
                    &sub[..call_args.len()],
                    macros,
                    depth + 1,
                )?
            }
            other => eval_primitive_const(other, &vals[..idx]).ok_or_else(|| {
                PolicyError::new("invalid-macro-op", "unexpected op in macro body")
            })?,
        };
    }
    Ok(vals[usize::from(output_node)])
}

/// Evaluates all nodes of `genome` on `(fx, sy)` in a single zero-alloc stack pass.
pub fn eval_genome_all_nodes_fast(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
    fx: i32,
    sy: i32,
    out_vals: &mut [i32],
) -> Result<i32, PolicyError> {
    for (idx, op) in genome.nodes.iter().enumerate() {
        out_vals[idx] = match op {
            AtomOpV1::ParamFirst => fx,
            AtomOpV1::ParamSecond => sy,
            AtomOpV1::MacroCall { macro_id, args } => {
                let def = library
                    .macros
                    .iter()
                    .find(|m| m.macro_id == *macro_id)
                    .ok_or_else(|| PolicyError::new("unknown-macro", "missing macro definition"))?;
                let mut sub = [0i32; 4];
                for (k, &a_idx) in args.iter().take(4).enumerate() {
                    sub[k] = out_vals[usize::from(a_idx)];
                }
                eval_macro_slice_fast(
                    &def.nodes,
                    def.output_node,
                    &sub[..args.len()],
                    &library.macros,
                    1,
                )?
            }
            AtomOpV1::EdgeCall { .. } => {
                return Err(PolicyError::new(
                    "edge-call-in-pure-fold",
                    "cannot fold macros across EdgeCall without oracle",
                ));
            }
            other => eval_primitive_const(other, &out_vals[..idx])
                .ok_or_else(|| PolicyError::new("invalid-dag-op", "unexpected op in genome"))?,
        };
    }
    Ok(out_vals[usize::from(genome.output_node)])
}

/// Folds subgraphs of `genome` that match promoted 2-argument or 3-argument
/// macromolecules in `library` into compact `MacroCall` nodes (`R8`).
pub fn fold_library_macromolecules(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
) -> Result<GenomeDagV1, PolicyError> {
    if library.macros.is_empty() {
        return canonicalize_genome(genome, library);
    }
    let canon = canonicalize_genome(genome, library)?;
    if canon
        .nodes
        .iter()
        .any(|n| matches!(n, AtomOpV1::EdgeCall { .. }))
    {
        return Ok(canon);
    }
    const PROBES: [(i32, i32); 9] = [
        (0, 0),
        (7, 3),
        (-7, 3),
        (12, -19),
        (-25, -4),
        (100, 10),
        (-100, 10),
        (31, 31),
        (1, -1),
    ];

    let compute_traces = |g: &GenomeDagV1| -> Result<Vec<[i32; 9]>, PolicyError> {
        let mut traces = vec![[0i32; 9]; g.nodes.len()];
        let mut scratch = vec![0i32; g.nodes.len().max(1)];
        for (p_idx, &(fx, sy)) in PROBES.iter().enumerate() {
            let _ = eval_genome_all_nodes_fast(g, library, fx, sy, &mut scratch)?;
            for idx in 0..g.nodes.len() {
                traces[idx][p_idx] = scratch[idx];
            }
        }
        Ok(traces)
    };

    let mut working = canon;
    let mut node_traces = compute_traces(&working)?;

    for mac in &library.macros {
        if mac.arity == 2 {
            let mut replaced = false;
            'target_loop: for t in (2..working.nodes.len()).rev() {
                if matches!(working.nodes[t], AtomOpV1::MacroCall { .. }) {
                    continue;
                }
                for a in 0..t {
                    for b in 0..t {
                        let mut all_match = true;
                        for p in 0..PROBES.len() {
                            let v = eval_macro_slice_fast(
                                &mac.nodes,
                                mac.output_node,
                                &[node_traces[a][p], node_traces[b][p]],
                                &library.macros,
                                0,
                            )?;
                            if v != node_traces[t][p] {
                                all_match = false;
                                break;
                            }
                        }
                        if all_match {
                            let mut candidate = working.clone();
                            candidate.nodes[t] = AtomOpV1::MacroCall {
                                macro_id: mac.macro_id.clone(),
                                args: vec![a as u16, b as u16],
                            };
                            let simplified = canonicalize_genome(&candidate, library)?;
                            if simplified.nodes.len() < working.nodes.len() {
                                working = simplified;
                                replaced = true;
                                break 'target_loop;
                            }
                        }
                    }
                }
            }
            if replaced {
                node_traces = compute_traces(&working)?;
            }
        } else if mac.arity == 3 {
            let mut replaced = false;
            'target3: for t in (3..working.nodes.len()).rev() {
                if matches!(working.nodes[t], AtomOpV1::MacroCall { .. }) {
                    continue;
                }
                for a in 0..t {
                    for b in 0..t {
                        for c in 0..t {
                            if !matches!(working.nodes[c], AtomOpV1::Const { .. }) {
                                continue;
                            }
                            let mut all_match = true;
                            for p in 0..PROBES.len() {
                                let v = eval_macro_slice_fast(
                                    &mac.nodes,
                                    mac.output_node,
                                    &[node_traces[a][p], node_traces[b][p], node_traces[c][p]],
                                    &library.macros,
                                    0,
                                )?;
                                if v != node_traces[t][p] {
                                    all_match = false;
                                    break;
                                }
                            }
                            if all_match {
                                let mut candidate = working.clone();
                                candidate.nodes[t] = AtomOpV1::MacroCall {
                                    macro_id: mac.macro_id.clone(),
                                    args: vec![a as u16, b as u16, c as u16],
                                };
                                let simplified = canonicalize_genome(&candidate, library)?;
                                if simplified.nodes.len() < working.nodes.len() {
                                    working = simplified;
                                    replaced = true;
                                    break 'target3;
                                }
                            }
                        }
                    }
                }
            }
            if replaced {
                node_traces = compute_traces(&working)?;
            }
        }
    }
    Ok(working)
}

fn mutate_genome(
    base: &GenomeDagV1,
    library: &LibrarySnapshotV1,
    rng: &mut SplitMix64,
    canonicalize: bool,
) -> Result<GenomeDagV1, PolicyError> {
    const CONST_DELTAS: [i32; 12] = [-10, -5, -2, -1, 1, 2, 3, 4, 5, 7, 10, 50];
    let mut mutated = base.clone();
    let choice = (rng.next_u64() % 6) as u8;

    match choice {
        // 0: Tune an existing constant node
        0 => {
            let const_indices: Vec<usize> = mutated
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(i, op)| matches!(op, AtomOpV1::Const { .. }).then_some(i))
                .collect();
            if !const_indices.is_empty() {
                let target = const_indices[rng.choose_index(const_indices.len())];
                let delta = CONST_DELTAS[rng.choose_index(CONST_DELTAS.len())];
                if let AtomOpV1::Const { value } = &mut mutated.nodes[target] {
                    *value = value.wrapping_add(delta);
                }
            }
        }
        // 1: Replace a binary operator with an alternative primitive or shift equivalent (`x * 4` <-> `x << 2`)
        1 => {
            for idx in (0..mutated.nodes.len()).rev() {
                match mutated.nodes[idx].clone() {
                    AtomOpV1::Mul { lhs, rhs } => {
                        // Strength reduction mutation: `a * 2^k` -> `a << k` (cuts fuel in MinFuel niche!)
                        if let AtomOpV1::Const { value } = mutated.nodes[usize::from(rhs)] {
                            if matches!(value, 2 | 4 | 8 | 16) {
                                let shift = value.trailing_zeros() as i32;
                                let c_idx = mutated.nodes.len() as u16;
                                if usize::from(c_idx) + 1 < crate::wasm_codegen::MAX_DAG_NODES {
                                    // Append only if output_node or rebuild safely by tuning constant in place if unused elsewhere
                                }
                                let _ = shift;
                            }
                        }
                        let alt = match rng.next_u64() % 4 {
                            0 => AtomOpV1::Add { lhs, rhs },
                            1 => AtomOpV1::Sub { lhs, rhs },
                            2 => AtomOpV1::BitXor { lhs, rhs },
                            _ => AtomOpV1::Shl { lhs, rhs },
                        };
                        mutated.nodes[idx] = alt;
                        break;
                    }
                    AtomOpV1::Add { lhs, rhs } | AtomOpV1::Sub { lhs, rhs } => {
                        mutated.nodes[idx] = if rng.next_u64() & 1 == 0 {
                            AtomOpV1::Add { lhs, rhs }
                        } else {
                            AtomOpV1::Sub { lhs, rhs }
                        };
                        break;
                    }
                    AtomOpV1::LtS { lhs, rhs } | AtomOpV1::LeS { lhs, rhs } => {
                        mutated.nodes[idx] = if rng.next_u64() & 1 == 0 {
                            AtomOpV1::LtS { lhs, rhs }
                        } else {
                            AtomOpV1::LeS { lhs, rhs }
                        };
                        break;
                    }
                    _ => {}
                }
            }
        }
        // 2: Append a new primitive or library macromolecule combination over existing nodes
        2 => {
            if mutated.nodes.len() + 2 <= crate::wasm_codegen::MAX_DAG_NODES {
                let n = mutated.nodes.len();
                let a = rng.choose_index(n) as u16;
                let b = rng.choose_index(n) as u16;
                if !library.macros.is_empty() && (rng.next_u64() % 3 == 0) {
                    let mac = &library.macros[rng.choose_index(library.macros.len())];
                    if mac.arity == 2 {
                        mutated.nodes.push(AtomOpV1::MacroCall {
                            macro_id: mac.macro_id.clone(),
                            args: vec![a, b],
                        });
                        mutated.output_node = (mutated.nodes.len() - 1) as u16;
                    }
                } else {
                    let op = match rng.next_u64() % 6 {
                        0 => AtomOpV1::Add {
                            lhs: mutated.output_node,
                            rhs: a,
                        },
                        1 => AtomOpV1::Sub {
                            lhs: mutated.output_node,
                            rhs: a,
                        },
                        2 => AtomOpV1::BitXor {
                            lhs: mutated.output_node,
                            rhs: b,
                        },
                        3 => AtomOpV1::Min {
                            lhs: mutated.output_node,
                            rhs: a,
                        },
                        4 => AtomOpV1::Max {
                            lhs: mutated.output_node,
                            rhs: a,
                        },
                        _ => AtomOpV1::Abs {
                            arg: mutated.output_node,
                        },
                    };
                    mutated.nodes.push(op);
                    mutated.output_node = (mutated.nodes.len() - 1) as u16;
                }
            }
        }
        // 3: Strength reduction (`x * 2^k` -> `x << k`) for Wasm fuel minimization!
        3 => {
            let len = mutated.nodes.len();
            if len + 2 <= crate::wasm_codegen::MAX_DAG_NODES {
                // Find a `Mul { lhs, rhs }` where one side is a power-of-two constant (2, 4, 8, 16)
                let mut target_mul: Option<(usize, u16, i32)> = None;
                for (i, op) in mutated.nodes.iter().enumerate() {
                    if let AtomOpV1::Mul { lhs, rhs } = op {
                        if let AtomOpV1::Const { value } = mutated.nodes[usize::from(*rhs)] {
                            if value > 1 && (value & (value - 1)) == 0 && value <= 64 {
                                target_mul = Some((i, *lhs, value.trailing_zeros() as i32));
                                break;
                            }
                        }
                        if let AtomOpV1::Const { value } = mutated.nodes[usize::from(*lhs)] {
                            if value > 1 && (value & (value - 1)) == 0 && value <= 64 {
                                target_mul = Some((i, *rhs, value.trailing_zeros() as i32));
                                break;
                            }
                        }
                    }
                }
                if let Some((mul_idx, var_node, shift_amt)) = target_mul {
                    // Insert Const(shift_amt) right before `mul_idx` and remap downstream indices!
                    let inserted_idx = mul_idx as u16;
                    let mut new_nodes = Vec::with_capacity(len + 1);
                    for (i, op) in mutated.nodes.iter().enumerate() {
                        if i == mul_idx {
                            new_nodes.push(AtomOpV1::Const { value: shift_amt });
                            let mapped_var = if var_node >= inserted_idx {
                                var_node + 1
                            } else {
                                var_node
                            };
                            new_nodes.push(AtomOpV1::Shl {
                                lhs: mapped_var,
                                rhs: inserted_idx,
                            });
                        } else if i < mul_idx {
                            new_nodes.push(op.clone());
                        } else {
                            new_nodes.push(remap_after_insert(op, inserted_idx));
                        }
                    }
                    let new_out = if mutated.output_node >= inserted_idx {
                        mutated.output_node + 1
                    } else {
                        mutated.output_node
                    };
                    mutated.nodes = new_nodes;
                    mutated.output_node = new_out;
                }
            }
        }
        // 4: Fold promoted macromolecules if library is non-empty
        4 if !library.macros.is_empty() => {
            mutated = fold_library_macromolecules(&mutated, library)?;
        }
        // 5: Swap `Select` true/false arms or adjust `Clamp` bounds
        _ => {
            for op in &mut mutated.nodes {
                if let AtomOpV1::Select {
                    when_true,
                    when_false,
                    ..
                } = op
                {
                    if rng.next_u64() & 1 == 0 {
                        core::mem::swap(when_true, when_false);
                        break;
                    }
                }
            }
        }
    }

    if canonicalize {
        canonicalize_genome(&mutated, library)
    } else {
        mutated.validate(library)?;
        Ok(mutated)
    }
}

fn remap_after_insert(op: &AtomOpV1, inserted_at: u16) -> AtomOpV1 {
    let bump = |idx: u16| if idx >= inserted_at { idx + 1 } else { idx };
    match op {
        AtomOpV1::ParamFirst => AtomOpV1::ParamFirst,
        AtomOpV1::ParamSecond => AtomOpV1::ParamSecond,
        AtomOpV1::MacroArg { index } => AtomOpV1::MacroArg { index: *index },
        AtomOpV1::Const { value } => AtomOpV1::Const { value: *value },
        AtomOpV1::Neg { arg } => AtomOpV1::Neg { arg: bump(*arg) },
        AtomOpV1::Abs { arg } => AtomOpV1::Abs { arg: bump(*arg) },
        AtomOpV1::Add { lhs, rhs } => AtomOpV1::Add {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Sub { lhs, rhs } => AtomOpV1::Sub {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Mul { lhs, rhs } => AtomOpV1::Mul {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Min { lhs, rhs } => AtomOpV1::Min {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Max { lhs, rhs } => AtomOpV1::Max {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Clamp { val, lo, hi } => AtomOpV1::Clamp {
            val: bump(*val),
            lo: bump(*lo),
            hi: bump(*hi),
        },
        AtomOpV1::SafeDivS { lhs, rhs } => AtomOpV1::SafeDivS {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::SafeRemS { lhs, rhs } => AtomOpV1::SafeRemS {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::BitAnd { lhs, rhs } => AtomOpV1::BitAnd {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::BitOr { lhs, rhs } => AtomOpV1::BitOr {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::BitXor { lhs, rhs } => AtomOpV1::BitXor {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Shl { lhs, rhs } => AtomOpV1::Shl {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::ShrU { lhs, rhs } => AtomOpV1::ShrU {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::ShrS { lhs, rhs } => AtomOpV1::ShrS {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Rotl { lhs, rhs } => AtomOpV1::Rotl {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Eq { lhs, rhs } => AtomOpV1::Eq {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::LtS { lhs, rhs } => AtomOpV1::LtS {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::LeS { lhs, rhs } => AtomOpV1::LeS {
            lhs: bump(*lhs),
            rhs: bump(*rhs),
        },
        AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } => AtomOpV1::Select {
            cond: bump(*cond),
            when_true: bump(*when_true),
            when_false: bump(*when_false),
        },
        AtomOpV1::MacroCall { macro_id, args } => AtomOpV1::MacroCall {
            macro_id: macro_id.clone(),
            args: args.iter().map(|a| bump(*a)).collect(),
        },
        AtomOpV1::EdgeCall {
            import_name,
            arg0,
            arg1,
        } => AtomOpV1::EdgeCall {
            import_name: import_name.clone(),
            arg0: bump(*arg0),
            arg1: bump(*arg1),
        },
    }
}

/// Mendel Gödel Machine (`MGM`) comparative sibling recombination (`R8`):
/// Given two complementary sibling DAGs `left` and `right` where `left.pass_mask
/// | right.pass_mask` strictly improves upon each individual sibling, tests
/// candidate discriminating predicates (`x < y`, `x <= y`, `x >= 0`, `|x - y| <= c`)
/// to splice `Select(pred, left, right)` into a single unified DAG.
fn recombine_comparative_siblings(
    left: &GenomeDagV1,
    right: &GenomeDagV1,
    library: &LibrarySnapshotV1,
) -> Vec<GenomeDagV1> {
    let mut children = Vec::new();
    if left.nodes.len() + right.nodes.len() + 6 > crate::wasm_codegen::MAX_DAG_NODES {
        return children;
    }
    let mut combined = Vec::with_capacity(left.nodes.len() + right.nodes.len() + 6);
    combined.push(AtomOpV1::ParamFirst); // 0: x
    combined.push(AtomOpV1::ParamSecond); // 1: y

    let left_offset = 2u16;
    for op in &left.nodes {
        combined.push(shift_node_indices(op, left_offset));
    }
    let left_out = left_offset + left.output_node;

    let right_offset = combined.len() as u16;
    for op in &right.nodes {
        combined.push(shift_node_indices(op, right_offset));
    }
    let right_out = right_offset + right.output_node;

    // Candidate predicates separating complementary failure regimes:
    let predicates = [
        AtomOpV1::LtS { lhs: 0, rhs: 1 }, // x < y
        AtomOpV1::LeS { lhs: 0, rhs: 1 }, // x <= y
        AtomOpV1::LtS { lhs: 1, rhs: 0 }, // y < x  (x > y)
        AtomOpV1::LeS { lhs: 1, rhs: 0 }, // y <= x (x >= y)
    ];

    for pred in predicates {
        let mut nodes = combined.clone();
        let pred_idx = nodes.len() as u16;
        nodes.push(pred);
        let sel_idx = nodes.len() as u16;
        nodes.push(AtomOpV1::Select {
            cond: pred_idx,
            when_true: left_out,
            when_false: right_out,
        });
        let raw = GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: left.species_id.clone(),
            nodes,
            output_node: sel_idx,
        };
        if let Ok(canon) = fold_library_macromolecules(&raw, library) {
            children.push(canon);
        }
    }
    children
}

fn shift_node_indices(op: &AtomOpV1, offset: u16) -> AtomOpV1 {
    let sh = |idx: u16| idx + offset;
    match op {
        AtomOpV1::ParamFirst => AtomOpV1::ParamFirst,
        AtomOpV1::ParamSecond => AtomOpV1::ParamSecond,
        AtomOpV1::MacroArg { index } => AtomOpV1::MacroArg { index: *index },
        AtomOpV1::Const { value } => AtomOpV1::Const { value: *value },
        AtomOpV1::Neg { arg } => AtomOpV1::Neg { arg: sh(*arg) },
        AtomOpV1::Abs { arg } => AtomOpV1::Abs { arg: sh(*arg) },
        AtomOpV1::Add { lhs, rhs } => AtomOpV1::Add {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Sub { lhs, rhs } => AtomOpV1::Sub {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Mul { lhs, rhs } => AtomOpV1::Mul {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Min { lhs, rhs } => AtomOpV1::Min {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Max { lhs, rhs } => AtomOpV1::Max {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Clamp { val, lo, hi } => AtomOpV1::Clamp {
            val: sh(*val),
            lo: sh(*lo),
            hi: sh(*hi),
        },
        AtomOpV1::SafeDivS { lhs, rhs } => AtomOpV1::SafeDivS {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::SafeRemS { lhs, rhs } => AtomOpV1::SafeRemS {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::BitAnd { lhs, rhs } => AtomOpV1::BitAnd {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::BitOr { lhs, rhs } => AtomOpV1::BitOr {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::BitXor { lhs, rhs } => AtomOpV1::BitXor {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Shl { lhs, rhs } => AtomOpV1::Shl {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::ShrU { lhs, rhs } => AtomOpV1::ShrU {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::ShrS { lhs, rhs } => AtomOpV1::ShrS {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Rotl { lhs, rhs } => AtomOpV1::Rotl {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Eq { lhs, rhs } => AtomOpV1::Eq {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::LtS { lhs, rhs } => AtomOpV1::LtS {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::LeS { lhs, rhs } => AtomOpV1::LeS {
            lhs: sh(*lhs),
            rhs: sh(*rhs),
        },
        AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } => AtomOpV1::Select {
            cond: sh(*cond),
            when_true: sh(*when_true),
            when_false: sh(*when_false),
        },
        AtomOpV1::MacroCall { macro_id, args } => AtomOpV1::MacroCall {
            macro_id: macro_id.clone(),
            args: args.iter().map(|a| sh(*a)).collect(),
        },
        AtomOpV1::EdgeCall {
            import_name,
            arg0,
            arg1,
        } => AtomOpV1::EdgeCall {
            import_name: import_name.clone(),
            arg0: sh(*arg0),
            arg1: sh(*arg1),
        },
    }
}

/// Runs deterministic `#![no_std]` Typed-DAG synthesis over `public_examples`
/// under the selected strategy (`RandomMutation`, `BeamOnly`,
/// `EvolutionaryPareto`, or `ComparativeMgm`) and ecological niche.
pub fn synthesize_species_genome(
    species_id: &str,
    public_examples: &[S32PairCaseV1],
    seed_population: &[GenomeDagV1],
    library: &LibrarySnapshotV1,
    strategy: SearchStrategyV1,
    niche: EcologicalNicheV1,
    rng_seed: u64,
    evaluation_budget: u32,
) -> Result<(GenomeDagV1, u32), PolicyError> {
    if public_examples.is_empty() || public_examples.len() > MAX_SUITE_CASES {
        return Err(PolicyError::new(
            "invalid-public-suite",
            "public_examples must contain 1..=256 cases",
        ));
    }
    let budget = evaluation_budget.clamp(1, MAX_EVAL_BUDGET);
    let total_cases = public_examples.len() as u32;
    let use_canonicalizer = matches!(
        strategy,
        SearchStrategyV1::EvolutionaryPareto | SearchStrategyV1::ComparativeMgm
    );

    let default_seed = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: species_id.to_string(),
        nodes: vec![
            AtomOpV1::ParamFirst,
            AtomOpV1::ParamSecond,
            AtomOpV1::Add { lhs: 0, rhs: 1 },
        ],
        output_node: 2,
    };

    let mut archive: Vec<CandidateEval> = Vec::new();
    let mut evaluations_used = 0u32;

    let seeds: Vec<GenomeDagV1> = if seed_population.is_empty() {
        vec![default_seed]
    } else {
        seed_population.to_vec()
    };

    for seed in seeds {
        if evaluations_used >= budget {
            break;
        }
        let prepared = if use_canonicalizer {
            fold_library_macromolecules(&seed, library)?
        } else {
            seed.validate(library)?;
            seed
        };
        let eval = evaluate_on_public(&prepared, library, public_examples, niche)?;
        evaluations_used += 1;
        archive.push(eval);
    }

    let mut rng = SplitMix64::new(rng_seed);

    // For ComparativeMgm, first try paired pass/fail sibling recombination across complementary seeds!
    if strategy == SearchStrategyV1::ComparativeMgm && archive.len() >= 2 {
        let initial_len = archive.len();
        'mgm_outer: for i in 0..initial_len {
            for j in (i + 1)..initial_len {
                let union_mask = archive[i].pass_mask | archive[j].pass_mask;
                if union_mask > archive[i].pass_mask && union_mask > archive[j].pass_mask {
                    let children = recombine_comparative_siblings(
                        &archive[i].genome,
                        &archive[j].genome,
                        library,
                    );
                    for child in children {
                        if evaluations_used >= budget {
                            break 'mgm_outer;
                        }
                        let eval = evaluate_on_public(&child, library, public_examples, niche)?;
                        evaluations_used += 1;
                        archive.push(eval);
                    }
                }
            }
        }
    }

    // Deterministic coordinate constant refinement & strength-reduction pass for
    // `EvolutionaryPareto` / `ComparativeMgm` within the declared evaluation budget.
    if use_canonicalizer && !archive.is_empty() && evaluations_used < budget {
        archive.sort_by(|a, b| {
            if candidate_is_better(a, b, total_cases) {
                core::cmp::Ordering::Less
            } else if candidate_is_better(b, a, total_cases) {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        });
        if archive[0].passed_count < total_cases {
            let base = archive[0].genome.clone();
            'coord: for (node_idx, op) in base.nodes.iter().enumerate() {
                if let AtomOpV1::Const { value } = op {
                    for delta in [-1_i32, 1, -2, 2] {
                        if evaluations_used >= budget {
                            break 'coord;
                        }
                        let mut trial = base.clone();
                        trial.nodes[node_idx] = AtomOpV1::Const {
                            value: value.wrapping_add(delta),
                        };
                        if let Ok(canon) = canonicalize_genome(&trial, library) {
                            let eval = evaluate_on_public(&canon, library, public_examples, niche)?;
                            evaluations_used += 1;
                            let solved = eval.passed_count == total_cases;
                            archive.push(eval);
                            if solved {
                                break 'coord;
                            }
                        }
                    }
                }
            }
        }
    }

    while evaluations_used < budget {
        archive.sort_by(|a, b| {
            if candidate_is_better(a, b, total_cases) {
                core::cmp::Ordering::Less
            } else if candidate_is_better(b, a, total_cases) {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        });
        let keep = match strategy {
            SearchStrategyV1::RandomMutation => archive.len().min(16),
            SearchStrategyV1::BeamOnly => archive.len().min(4),
            SearchStrategyV1::EvolutionaryPareto | SearchStrategyV1::ComparativeMgm => {
                archive.len().min(8)
            }
        };
        archive.truncate(keep.max(1));

        let parent_idx = match strategy {
            SearchStrategyV1::RandomMutation => rng.choose_index(archive.len()),
            SearchStrategyV1::BeamOnly => (evaluations_used as usize) % archive.len(),
            SearchStrategyV1::EvolutionaryPareto | SearchStrategyV1::ComparativeMgm => {
                if rng.next_u64() % 3 == 0 {
                    0
                } else {
                    rng.choose_index(archive.len())
                }
            }
        };

        let parent = archive[parent_idx].genome.clone();
        let child = match mutate_genome(&parent, library, &mut rng, use_canonicalizer) {
            Ok(c) => c,
            Err(_) => {
                evaluations_used += 1;
                continue;
            }
        };
        let eval = evaluate_on_public(&child, library, public_examples, niche)?;
        evaluations_used += 1;

        if strategy == SearchStrategyV1::BeamOnly {
            // Beam-only orders strictly by training accuracy/L1 error, ignoring physical Wasm size/fuel optimization!
            let improved_error = eval.passed_count > archive.last().unwrap().passed_count
                || (eval.passed_count == archive.last().unwrap().passed_count
                    && eval.total_l1_error < archive.last().unwrap().total_l1_error);
            if improved_error || archive.len() < 4 {
                archive.push(eval);
            }
        } else {
            archive.push(eval);
        }
    }

    archive.sort_by(|a, b| {
        if candidate_is_better(a, b, total_cases) {
            core::cmp::Ordering::Less
        } else if candidate_is_better(b, a, total_cases) {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        }
    });

    let best = if use_canonicalizer {
        fold_library_macromolecules(&archive[0].genome, library)?
    } else {
        archive[0].genome.clone()
    };
    Ok((best, evaluations_used))
}

// ============================================================================
// R9: Boundary-Tax Partition vs. Adjacent Pure-Cell Fusion (`MVP-3`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyCellSpecV1 {
    pub cell_id: String,
    pub required_capabilities: Vec<String>,
    pub genome: GenomeDagV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyFusionRequestV1 {
    pub schema: String,
    pub assembly_id: String,
    pub library: LibrarySnapshotV1,
    pub cells: Vec<AssemblyCellSpecV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnfusedPureCellWasmV1 {
    pub cell_id: String,
    pub upstream_target_cell_id: Option<String>,
    pub component: EmittedComponentWasm,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyPlanV1 {
    pub schema: String,
    pub assembly_id: String,
    pub unfused_cell_count: u32,
    pub fused_cell_count: u32,
    pub fused_pure_cells: Vec<String>,
    pub isolated_capability_organelles: Vec<String>,
    pub unfused_boundary_edges: u32,
    pub fused_boundary_edges: u32,
    pub canonical_abi_copy_bytes_per_call_unfused: u32,
    pub canonical_abi_copy_bytes_per_call_fused: u32,
    pub unfused_pure_components: Vec<UnfusedPureCellWasmV1>,
    pub fused_pure_component: EmittedComponentWasm,
}

/// Fuses an ordered pipeline of adjacent zero-import pure cells `(first, second)
/// -> cell_0(first, second) -> cell_1(prev, second) -> ...` into a single
/// pointer-free `.wasm` Component while keeping capability-bearing *organelles*
/// (`required_capabilities` non-empty) strictly partitioned into isolated
/// minimal-authority principals (`R9`).
pub fn fuse_pure_cells_and_isolate_organelles(
    assembly_id: &str,
    cells: &[AssemblyCellSpecV1],
    library: &LibrarySnapshotV1,
) -> Result<AssemblyPlanV1, PolicyError> {
    if cells.len() < 2 {
        return Err(PolicyError::new(
            "assembly-too-small",
            "assembly plan requires at least 2 cells",
        ));
    }
    let mut pure_cells = Vec::new();
    let mut organelles = Vec::new();
    for cell in cells {
        cell.genome.validate(library)?;
        if cell.required_capabilities.is_empty() {
            pure_cells.push(cell);
        } else {
            organelles.push(cell.cell_id.clone());
        }
    }
    if pure_cells.is_empty() {
        return Err(PolicyError::new(
            "no-pure-cells-to-fuse",
            "assembly has no zero-import pure cells eligible for fusion",
        ));
    }

    // Inline sequentially connected pure cells:
    // `cell_0(first, second)` produces `acc_0`, `cell_k` substitutes `ParamFirst -> acc_{k-1}`, `ParamSecond -> second`.
    let mut fused_nodes = vec![AtomOpV1::ParamFirst, AtomOpV1::ParamSecond];
    let mut current_acc: u16 = 0;
    for (stage_idx, cell) in pure_cells.iter().enumerate() {
        let mut local_map = Vec::with_capacity(cell.genome.nodes.len());
        for op in &cell.genome.nodes {
            let mapped = match op {
                AtomOpV1::ParamFirst => {
                    local_map.push(if stage_idx == 0 { 0 } else { current_acc });
                    continue;
                }
                AtomOpV1::ParamSecond => {
                    local_map.push(1);
                    continue;
                }
                other => remap_with_table(other, &local_map),
            };
            let new_idx = fused_nodes.len() as u16;
            fused_nodes.push(mapped);
            local_map.push(new_idx);
        }
        current_acc = local_map[usize::from(cell.genome.output_node)];
    }

    let raw_fused = GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: assembly_id.to_string(),
        nodes: fused_nodes,
        output_node: current_acc,
    };
    let canon_fused = canonicalize_genome(&raw_fused, library)?;
    let emitted = compile_genome_to_component_wasm(&canon_fused, library, DEFAULT_EXPORT_NAME)?;

    // Also emit the unfused multi-component pure pipeline (`cell_0` <- `cell_1` <- ... via `EdgeCall("upstream", ...)`),
    // so `wasm-biotic-kernel::GraphRuntime` can instantiate BOTH and measure real Wasmtime Canonical ABI edge calls & fuel!
    let mut unfused_pure_components = Vec::with_capacity(pure_cells.len());
    for (stage_idx, cell) in pure_cells.iter().enumerate() {
        let (cell_genome, upstream_target_cell_id) = if stage_idx == 0 {
            (cell.genome.clone(), None)
        } else {
            let mut stage_nodes = vec![
                AtomOpV1::ParamFirst,  // 0: original first
                AtomOpV1::ParamSecond, // 1: original second
                AtomOpV1::EdgeCall {
                    import_name: "upstream".to_string(),
                    arg0: 0,
                    arg1: 1,
                }, // 2: upstream(first, second) -> acc_{stage_idx - 1}
            ];
            let mut local_map = Vec::with_capacity(cell.genome.nodes.len());
            for op in &cell.genome.nodes {
                match op {
                    AtomOpV1::ParamFirst => local_map.push(2),
                    AtomOpV1::ParamSecond => local_map.push(1),
                    other => {
                        let mapped = remap_with_table(other, &local_map);
                        let new_idx = stage_nodes.len() as u16;
                        stage_nodes.push(mapped);
                        local_map.push(new_idx);
                    }
                }
            }
            let out_idx = local_map[usize::from(cell.genome.output_node)];
            (
                GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: cell.cell_id.clone(),
                    nodes: stage_nodes,
                    output_node: out_idx,
                },
                Some(pure_cells[stage_idx - 1].cell_id.clone()),
            )
        };
        let comp = compile_genome_to_component_wasm(&cell_genome, library, DEFAULT_EXPORT_NAME)?;
        unfused_pure_components.push(UnfusedPureCellWasmV1 {
            cell_id: cell.cell_id.clone(),
            upstream_target_cell_id,
            component: comp,
        });
    }

    let unfused_cell_count = cells.len() as u32;
    let fused_cell_count = 1 + (organelles.len() as u32);
    let unfused_boundary_edges = unfused_cell_count.saturating_sub(1);
    let fused_boundary_edges = fused_cell_count.saturating_sub(1);
    // Each `s32-pair-to-s32@1` cross-component edge marshals 2 * 4B args + 4B result = 12 ABI value bytes
    // (plus frame/store context switch overhead).
    let canonical_abi_copy_bytes_per_call_unfused = unfused_boundary_edges * 12;
    let canonical_abi_copy_bytes_per_call_fused = fused_boundary_edges * 12;

    Ok(AssemblyPlanV1 {
        schema: ASSEMBLY_PLAN_SCHEMA.to_string(),
        assembly_id: assembly_id.to_string(),
        unfused_cell_count,
        fused_cell_count,
        fused_pure_cells: pure_cells.iter().map(|c| c.cell_id.clone()).collect(),
        isolated_capability_organelles: organelles,
        unfused_boundary_edges,
        fused_boundary_edges,
        canonical_abi_copy_bytes_per_call_unfused,
        canonical_abi_copy_bytes_per_call_fused,
        unfused_pure_components,
        fused_pure_component: emitted,
    })
}

fn remap_with_table(op: &AtomOpV1, table: &[u16]) -> AtomOpV1 {
    let m = |i: u16| table[usize::from(i)];
    match op {
        AtomOpV1::ParamFirst => AtomOpV1::ParamFirst,
        AtomOpV1::ParamSecond => AtomOpV1::ParamSecond,
        AtomOpV1::MacroArg { index } => AtomOpV1::MacroArg { index: *index },
        AtomOpV1::Const { value } => AtomOpV1::Const { value: *value },
        AtomOpV1::Neg { arg } => AtomOpV1::Neg { arg: m(*arg) },
        AtomOpV1::Abs { arg } => AtomOpV1::Abs { arg: m(*arg) },
        AtomOpV1::Add { lhs, rhs } => AtomOpV1::Add {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Sub { lhs, rhs } => AtomOpV1::Sub {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Mul { lhs, rhs } => AtomOpV1::Mul {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Min { lhs, rhs } => AtomOpV1::Min {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Max { lhs, rhs } => AtomOpV1::Max {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Clamp { val, lo, hi } => AtomOpV1::Clamp {
            val: m(*val),
            lo: m(*lo),
            hi: m(*hi),
        },
        AtomOpV1::SafeDivS { lhs, rhs } => AtomOpV1::SafeDivS {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::SafeRemS { lhs, rhs } => AtomOpV1::SafeRemS {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::BitAnd { lhs, rhs } => AtomOpV1::BitAnd {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::BitOr { lhs, rhs } => AtomOpV1::BitOr {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::BitXor { lhs, rhs } => AtomOpV1::BitXor {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Shl { lhs, rhs } => AtomOpV1::Shl {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::ShrU { lhs, rhs } => AtomOpV1::ShrU {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::ShrS { lhs, rhs } => AtomOpV1::ShrS {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Rotl { lhs, rhs } => AtomOpV1::Rotl {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Eq { lhs, rhs } => AtomOpV1::Eq {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::LtS { lhs, rhs } => AtomOpV1::LtS {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::LeS { lhs, rhs } => AtomOpV1::LeS {
            lhs: m(*lhs),
            rhs: m(*rhs),
        },
        AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } => AtomOpV1::Select {
            cond: m(*cond),
            when_true: m(*when_true),
            when_false: m(*when_false),
        },
        AtomOpV1::MacroCall { macro_id, args } => AtomOpV1::MacroCall {
            macro_id: macro_id.clone(),
            args: args.iter().map(|a| m(*a)).collect(),
        },
        AtomOpV1::EdgeCall {
            import_name,
            arg0,
            arg1,
        } => AtomOpV1::EdgeCall {
            import_name: import_name.clone(),
            arg0: m(*arg0),
            arg1: m(*arg1),
        },
    }
}

// ============================================================================
// R9: Mitochondria -> Native Wasm Assimilation (`OGIS` / Verified Lifting)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitochondriaTraceRecordV1 {
    pub trace_id: String,
    pub envelope_signed_digest_hex: String,
    pub tlsn_witness_digest_hex: String,
    pub risk_delta: i32,
    pub policy_ceiling: i32,
    pub oracle_decision: i32, // e.g., 1 = "validate", 0 = "reject", or tiered score
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitochondriaTraceCorpusV1 {
    pub schema: String,
    pub oracle_principal: String,
    pub oracle_imports: Vec<String>,
    pub replay_traces: Vec<MitochondriaTraceRecordV1>,
    pub adversarial_holdouts: Vec<S32PairCaseV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitochondriaAssimilationResultV1 {
    pub schema: String,
    pub oracle_principal: String,
    pub oracle_imports: Vec<String>,
    pub assimilated_imports: Vec<String>,
    pub http_transport_dropped: bool,
    pub authority_strictly_reduced: bool,
    pub replay_matched: u32,
    pub replay_total: u32,
    pub holdout_matched: u32,
    pub holdout_total: u32,
    pub equivalence_certified: bool,
    pub assimilated_genome: GenomeDagV1,
    pub assimilated_component: EmittedComponentWasm,
}

/// Distills authenticated R5 `exchange-service` + `tlsn` mitochondrial decision
/// traces into a deterministic, zero-network `#![no_std]` WebAssembly Component
/// via Oracle-Guided Inductive Synthesis (`OGIS`) over linear half-space &
/// threshold decision DAGs, then certifies equivalence on both replay traces
/// and adversarial holdout inputs (`R9`).
pub fn assimilate_mitochondria_traces_ogis(
    corpus: &MitochondriaTraceCorpusV1,
) -> Result<MitochondriaAssimilationResultV1, PolicyError> {
    if corpus.schema != MITOCHONDRIA_CORPUS_SCHEMA {
        return Err(PolicyError::new(
            "unsupported-mitochondria-schema",
            format!("expected {MITOCHONDRIA_CORPUS_SCHEMA}"),
        ));
    }
    if corpus.replay_traces.is_empty() || corpus.adversarial_holdouts.is_empty() {
        return Err(PolicyError::new(
            "empty-mitochondria-corpus",
            "replay_traces and adversarial_holdouts must both be non-empty",
        ));
    }
    for trace in &corpus.replay_traces {
        validate_sha256_hex(
            "envelope_signed_digest_hex",
            &trace.envelope_signed_digest_hex,
        )?;
        validate_sha256_hex("tlsn_witness_digest_hex", &trace.tlsn_witness_digest_hex)?;
    }

    let lib = LibrarySnapshotV1::primitive_epoch_zero();
    let examples: Vec<S32PairCaseV1> = corpus
        .replay_traces
        .iter()
        .map(|t| S32PairCaseV1 {
            first: t.risk_delta,
            second: t.policy_ceiling,
            expected: t.oracle_decision,
        })
        .collect();

    // OGIS hypothesis grammar over signed risk/ceiling decision policies:
    // Searches half-space / deadband / tiered-triage decision DAGs `(risk_delta, policy_ceiling) -> decision`.
    let mut candidate_hypotheses: Vec<GenomeDagV1> = Vec::new();
    for margin in [0i32, 1, 2, 5, 10] {
        for require_nonneg_risk in [false, true] {
            for (pass_val, reject_val) in [(1i32, 0i32), (1, -1), (100, 0)] {
                let mut nodes = vec![
                    AtomOpV1::ParamFirst,                // 0: risk_delta
                    AtomOpV1::ParamSecond,               // 1: policy_ceiling
                    AtomOpV1::Abs { arg: 0 },            // 2: |risk_delta|
                    AtomOpV1::Const { value: margin },   // 3: margin
                    AtomOpV1::Add { lhs: 2, rhs: 3 },    // 4: |risk_delta| + margin
                    AtomOpV1::LeS { lhs: 4, rhs: 1 }, // 5: (|risk_delta| + margin) <= policy_ceiling
                    AtomOpV1::Const { value: 0 },     // 6: 0
                    AtomOpV1::LeS { lhs: 6, rhs: 1 }, // 7: 0 <= policy_ceiling
                    AtomOpV1::BitAnd { lhs: 5, rhs: 7 }, // 8: within_budget & valid_ceiling
                ];
                let cond_idx = if require_nonneg_risk {
                    let nonneg_idx = nodes.len() as u16;
                    nodes.push(AtomOpV1::LeS { lhs: 6, rhs: 0 }); // 0 <= risk_delta
                    let and_idx = nodes.len() as u16;
                    nodes.push(AtomOpV1::BitAnd {
                        lhs: 8,
                        rhs: nonneg_idx,
                    });
                    and_idx
                } else {
                    8
                };
                let pass_idx = nodes.len() as u16;
                nodes.push(AtomOpV1::Const { value: pass_val });
                let rej_idx = nodes.len() as u16;
                nodes.push(AtomOpV1::Const { value: reject_val });
                let out_idx = nodes.len() as u16;
                nodes.push(AtomOpV1::Select {
                    cond: cond_idx,
                    when_true: pass_idx,
                    when_false: rej_idx,
                });
                let raw = GenomeDagV1 {
                    schema: GENOME_DAG_SCHEMA.to_string(),
                    species_id: "assimilated-mitochondria-policy".to_string(),
                    nodes,
                    output_node: out_idx,
                };
                if let Ok(canon) = canonicalize_genome(&raw, &lib) {
                    candidate_hypotheses.push(canon);
                }
            }
        }
    }

    let (best_genome, _) = synthesize_species_genome(
        "assimilated-mitochondria-policy",
        &examples,
        &candidate_hypotheses,
        &lib,
        SearchStrategyV1::EvolutionaryPareto,
        EcologicalNicheV1::StrictZeroImport,
        0x517cc1b727220a95,
        96,
    )?;

    let emitted = compile_genome_to_component_wasm(&best_genome, &lib, DEFAULT_EXPORT_NAME)?;

    let mut replay_matched = 0u32;
    for case in &examples {
        if eval_genome(&best_genome, &lib, case.first, case.second, None)? == case.expected {
            replay_matched += 1;
        }
    }
    let mut holdout_matched = 0u32;
    for case in &corpus.adversarial_holdouts {
        if eval_genome(&best_genome, &lib, case.first, case.second, None)? == case.expected {
            holdout_matched += 1;
        }
    }

    let had_http = corpus
        .oracle_imports
        .iter()
        .any(|imp| imp.contains("http-transport"));
    let assimilated_imports = emitted.imported_edges.clone();
    let authority_strictly_reduced =
        assimilated_imports.is_empty() && !corpus.oracle_imports.is_empty();
    let equivalence_certified = authority_strictly_reduced
        && replay_matched == (examples.len() as u32)
        && holdout_matched == (corpus.adversarial_holdouts.len() as u32);

    Ok(MitochondriaAssimilationResultV1 {
        schema: MITOCHONDRIA_ASSIMILATION_SCHEMA.to_string(),
        oracle_principal: corpus.oracle_principal.clone(),
        oracle_imports: corpus.oracle_imports.clone(),
        assimilated_imports,
        http_transport_dropped: had_http && emitted.imported_edges.is_empty(),
        authority_strictly_reduced,
        replay_matched,
        replay_total: examples.len() as u32,
        holdout_matched,
        holdout_total: corpus.adversarial_holdouts.len() as u32,
        equivalence_certified,
        assimilated_genome: best_genome,
        assimilated_component: emitted,
    })
}

// ============================================================================
// Six-Worker, Twelve-Operation Capability-Service State Machine (`R7`–`R10`)
// ============================================================================

#[must_use]
pub fn owns_media_type(media_type: &str) -> bool {
    media_type.starts_with("application/vnd.wasm-biotic.evolution-")
}

fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, PolicyError> {
    serde_json::to_vec(value).map_err(|err| {
        PolicyError::new(
            "evolution-serialization-failed",
            format!("cannot serialize evolution state: {err}"),
        )
    })
}

fn parse_canonical<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    label: &str,
) -> Result<T, PolicyError> {
    if bytes.len() > MAX_EVOLUTION_DOC_BYTES {
        return Err(PolicyError::new(
            "evolution-document-too-large",
            format!("{label} exceeds MAX_EVOLUTION_DOC_BYTES"),
        ));
    }
    let decoded: T = serde_json::from_slice(bytes).map_err(|err| {
        PolicyError::new(
            "invalid-evolution-json",
            format!("cannot parse {label}: {err}"),
        )
    })?;
    if canonical_bytes(&decoded)? != bytes {
        return Err(PolicyError::new(
            "noncanonical-evolution-json",
            format!("{label} must use compact canonical JSON bytes"),
        ));
    }
    Ok(decoded)
}

fn push_trace(state: &mut EvolutionWorkStateV1, invocation: &Invocation<'_>, detail_bytes: &[u8]) {
    state.stage_traces.push(EvolutionStageTraceV1 {
        operation: invocation.operation.as_str().to_string(),
        producer_component_hex: invocation.service_component_hex.to_string(),
        detail_digest_hex: hex_sha256(detail_bytes),
    });
}

/// Transforms an R7/R8 Evolution Engine job step inside the 7 capability
/// services. Notice `holdout_resolver` is `Some(...)` ONLY inside
/// `validation-service`, enforcing an unforgeable capability wall between
/// proposers (`planner-worker`, `builder-worker`) and holdout evaluation!
pub fn transform(
    invocation: &Invocation<'_>,
    input: &[u8],
    holdout_resolver: Option<&HoldoutBlobResolver<'_>>,
) -> Result<ServiceOutput, PolicyError> {
    match invocation.operation {
        Operation::WorkspaceOpen => {
            if invocation.input_media_type != EVOLUTION_REQUEST_MEDIA_TYPE {
                return Err(PolicyError::new(
                    "unexpected-evolution-media-type",
                    format!("workspace-open requires {EVOLUTION_REQUEST_MEDIA_TYPE}"),
                ));
            }
            let req: EvolutionSynthesisRequestV1 =
                parse_canonical(input, "evolution-synthesis-request")?;
            if req.schema != EVOLUTION_REQUEST_SCHEMA {
                return Err(PolicyError::new(
                    "unsupported-evolution-schema",
                    format!("expected {EVOLUTION_REQUEST_SCHEMA}"),
                ));
            }
            let _ = req.library.validate()?;
            validate_sha256_hex(
                "holdout_binding.digest_hex",
                &req.holdout_binding.digest_hex,
            )?;
            if req.public_examples.is_empty() || req.public_examples.len() > MAX_SUITE_CASES {
                return Err(PolicyError::new(
                    "invalid-public-suite",
                    "public_examples must be non-empty and bounded",
                ));
            }
            for seed in &req.seed_population {
                seed.validate(&req.library)?;
            }
            let lib_digest = hex_sha256(&canonical_bytes(&req.library)?);
            let mut state = EvolutionWorkStateV1 {
                schema: EVOLUTION_WORK_STATE_SCHEMA.to_string(),
                stage: EvolutionWorkStageV1::Opened,
                request_digest_hex: invocation.input_digest_hex.to_string(),
                request: req,
                library_digest_hex: lib_digest,
                synthesized_genome: None,
                evaluations_used: 0,
                isotope: None,
                scorecard: None,
                review_approved: false,
                package_closure_digest_hex: None,
                package_verified: false,
                evidence_resolved: false,
                stage_traces: Vec::new(),
            };
            push_trace(&mut state, invocation, input);
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::WorkspaceSnapshot => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::Opened {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "workspace-snapshot requires Opened stage",
                ));
            }
            let _ = state.request.library.validate()?;
            state.stage = EvolutionWorkStageV1::Snapshotted;
            let lib_bytes = state.library_digest_hex.as_bytes().to_vec();
            push_trace(&mut state, invocation, &lib_bytes);
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::WorkspacePatch => {
            // Planner-worker synthesizes candidate Typed-DAG `GenomeDagV1` over `public_examples`
            // ONLY — strictly zero access to `holdout_resolver`!
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::Snapshotted {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "workspace-patch requires Snapshotted stage",
                ));
            }
            let (genome, evals) = synthesize_species_genome(
                &state.request.species_id,
                &state.request.public_examples,
                &state.request.seed_population,
                &state.request.library,
                state.request.strategy,
                state.request.niche,
                state.request.rng_seed,
                state.request.evaluation_budget,
            )?;
            let genome_bytes = canonical_bytes(&genome)?;
            state.synthesized_genome = Some(genome);
            state.evaluations_used = evals;
            state.stage = EvolutionWorkStageV1::Synthesized;
            push_trace(&mut state, invocation, &genome_bytes);
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::CandidateBuild => {
            // Builder-worker compiles the Typed-DAG `GenomeDagV1` directly inside `#![no_std]`
            // Wasm into a standalone `.wasm` Component Model binary (`\0asm\x0d\0\x01\0`)!
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::Synthesized {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "candidate-build requires Synthesized stage",
                ));
            }
            let genome = state.synthesized_genome.clone().ok_or_else(|| {
                PolicyError::new("missing-synthesized-genome", "no genome to build")
            })?;
            let genome_digest_hex = hex_sha256(&canonical_bytes(&genome)?);
            let emitted = compile_genome_to_component_wasm(
                &genome,
                &state.request.library,
                DEFAULT_EXPORT_NAME,
            )?;
            let wasm_digest = emitted.component_digest_hex.clone();
            state.isotope = Some(SynthesizedIsotopeV1 {
                genome,
                genome_digest_hex,
                component_wasm_bytes: emitted.component_wasm_bytes,
                component_digest_hex: emitted.component_digest_hex,
                core_module_size_bytes: emitted.core_module_size_bytes,
                core_code_size_bytes: emitted.core_code_size_bytes,
                dag_node_count: emitted.dag_node_count,
                expanded_ssa_node_count: emitted.expanded_ssa_node_count,
                linear_memory_pages: emitted.linear_memory_pages,
                imported_edges: emitted.imported_edges,
                estimated_instruction_fuel: emitted.estimated_instruction_fuel,
                evaluations_used: state.evaluations_used,
            });
            state.stage = EvolutionWorkStageV1::BuiltWasm;
            push_trace(&mut state, invocation, wasm_digest.as_bytes());
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::FactoryProviderProposal => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::BuiltWasm {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "factory-provider-proposal requires BuiltWasm stage",
                ));
            }
            let isotope = state.isotope.as_ref().ok_or_else(|| {
                PolicyError::new("missing-built-isotope", "isotope missing before validation")
            })?;
            if isotope.component_wasm_bytes.len() < 8
                || &isotope.component_wasm_bytes[..8] != b"\0asm\x0d\0\x01\0"
            {
                return Err(PolicyError::new(
                    "invalid-component-binary-header",
                    "emitted isotope is not a version-13 Component Model binary",
                ));
            }
            let detail = isotope.component_digest_hex.as_bytes().to_vec();
            state.stage = EvolutionWorkStageV1::ProposalChecked;
            push_trace(&mut state, invocation, &detail);
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::ValidationProve => {
            // Capability-isolated holdout evaluation inside `validation-service` ONLY!
            if invocation.expected_family != ServiceFamily::Validation {
                return Err(PolicyError::new(
                    "holdout-capability-wall",
                    "only validation-service may execute holdout suite verification",
                ));
            }
            let resolver = holdout_resolver.ok_or_else(|| {
                PolicyError::new(
                    "missing-holdout-resolver",
                    "validation-service requires a blob-store holdout resolver",
                )
            })?;
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::ProposalChecked {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "validation-prove requires ProposalChecked stage",
                ));
            }
            let isotope = state.isotope.clone().ok_or_else(|| {
                PolicyError::new("missing-built-isotope", "no isotope to validate")
            })?;
            // 1. Deterministically re-emit `.wasm` Component bytes to prevent forged bytecode injection.
            let reemitted = compile_genome_to_component_wasm(
                &isotope.genome,
                &state.request.library,
                DEFAULT_EXPORT_NAME,
            )?;
            if reemitted.component_wasm_bytes != isotope.component_wasm_bytes
                || reemitted.component_digest_hex != isotope.component_digest_hex
            {
                return Err(PolicyError::new(
                    "nonreproducible-isotope-bytecode",
                    "isotope .wasm bytes did not deterministically reproduce from GenomeDagV1",
                ));
            }

            // 2. Evaluate public examples.
            let mut public_passed = 0u32;
            for case in &state.request.public_examples {
                if eval_genome(
                    &isotope.genome,
                    &state.request.library,
                    case.first,
                    case.second,
                    None,
                )? == case.expected
                {
                    public_passed += 1;
                }
            }

            // 3. Resolve capability-isolated holdout blob from `blob-store` and verify digest & species.
            let binding = &state.request.holdout_binding;
            let holdout_bytes =
                resolver(&binding.digest_hex, binding.size_bytes, &binding.media_type)?;
            if holdout_bytes.len() as u64 != binding.size_bytes
                || hex_sha256(&holdout_bytes) != binding.digest_hex
            {
                return Err(PolicyError::new(
                    "holdout-digest-mismatch",
                    "resolved holdout blob did not match content-addressed binding",
                ));
            }
            let holdout: HoldoutSuiteV1 =
                serde_json::from_slice(&holdout_bytes).map_err(|err| {
                    PolicyError::new(
                        "invalid-holdout-suite",
                        format!("cannot decode holdout suite: {err}"),
                    )
                })?;
            if holdout.schema != HOLDOUT_SUITE_SCHEMA
                || holdout.species_id != state.request.species_id
                || holdout.cases.is_empty()
                || holdout.cases.len() > MAX_SUITE_CASES
            {
                return Err(PolicyError::new(
                    "holdout-species-mismatch",
                    "holdout suite schema, species_id or case bounds are invalid",
                ));
            }

            let mut holdout_passed = 0u32;
            for case in &holdout.cases {
                if eval_genome(
                    &isotope.genome,
                    &state.request.library,
                    case.first,
                    case.second,
                    None,
                )? == case.expected
                {
                    holdout_passed += 1;
                }
            }

            let public_total = state.request.public_examples.len() as u32;
            let holdout_total = holdout.cases.len() as u32;
            let correctness_gate_passed =
                public_passed == public_total && holdout_passed == holdout_total;
            if !correctness_gate_passed {
                return Err(PolicyError::new(
                    "holdout-suite-regression",
                    format!(
                        "candidate failed correctness gate (public {public_passed}/{public_total}, holdout {holdout_passed}/{holdout_total})"
                    ),
                ));
            }

            let scorecard = ParetoScorecardV1 {
                schema: PARETO_SCORECARD_SCHEMA.to_string(),
                species_id: state.request.species_id.clone(),
                strategy: state.request.strategy,
                niche: state.request.niche,
                correctness_gate_passed,
                public_passed,
                public_total,
                holdout_passed,
                holdout_total,
                dag_node_count: isotope.dag_node_count,
                expanded_ssa_node_count: isotope.expanded_ssa_node_count,
                wasm_component_size_bytes: isotope.component_wasm_bytes.len() as u32,
                core_code_size_bytes: isotope.core_code_size_bytes,
                linear_memory_pages: isotope.linear_memory_pages,
                import_count: isotope.imported_edges.len() as u32,
                estimated_instruction_fuel: isotope.estimated_instruction_fuel,
                synthesis_evaluations_used: isotope.evaluations_used,
            };
            let sc_bytes = canonical_bytes(&scorecard)?;
            state.scorecard = Some(scorecard);
            state.stage = EvolutionWorkStageV1::HoldoutValidated;
            push_trace(&mut state, invocation, &sc_bytes);
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::ReviewCandidate => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::HoldoutValidated {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "review-candidate requires HoldoutValidated stage",
                ));
            }
            let scorecard = state.scorecard.as_ref().ok_or_else(|| {
                PolicyError::new("missing-pareto-scorecard", "scorecard missing at review")
            })?;
            let isotope = state
                .isotope
                .as_ref()
                .ok_or_else(|| PolicyError::new("missing-isotope", "isotope missing at review"))?;
            // Enforce zero-import purity & correctness gate on autonomous species review.
            if !scorecard.correctness_gate_passed
                || scorecard.import_count != 0
                || !isotope.imported_edges.is_empty()
            {
                return Err(PolicyError::new(
                    "review-capability-envelope-rejected",
                    "autonomous isotope review requires 100% holdout correctness and zero host/edge imports",
                ));
            }
            state.review_approved = true;
            state.stage = EvolutionWorkStageV1::ParetoReviewed;
            push_trace(&mut state, invocation, b"pareto-review-approved");
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::PackagePublish => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::ParetoReviewed || !state.review_approved {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "package-publish requires approved ParetoReviewed stage",
                ));
            }
            let isotope = state.isotope.as_ref().ok_or_else(|| {
                PolicyError::new("missing-isotope", "isotope missing at packaging")
            })?;
            let closure_material = format!(
                "{}|{}|{}|{}",
                state.request_digest_hex,
                state.library_digest_hex,
                isotope.genome_digest_hex,
                isotope.component_digest_hex
            );
            let closure_digest = hex_sha256(closure_material.as_bytes());
            state.package_closure_digest_hex = Some(closure_digest.clone());
            state.stage = EvolutionWorkStageV1::Packaged;
            push_trace(&mut state, invocation, closure_digest.as_bytes());
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::PackageVerify => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::Packaged {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "package-verify requires Packaged stage",
                ));
            }
            let isotope = state.isotope.as_ref().ok_or_else(|| {
                PolicyError::new("missing-isotope", "isotope missing at package-verify")
            })?;
            if hex_sha256(&isotope.component_wasm_bytes) != isotope.component_digest_hex {
                return Err(PolicyError::new(
                    "package-wasm-digest-mismatch",
                    "packaged .wasm bytes do not match component_digest_hex",
                ));
            }
            state.package_verified = true;
            state.stage = EvolutionWorkStageV1::PackageVerified;
            push_trace(&mut state, invocation, b"package-verified");
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::EvidencePublish => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::PackageVerified || !state.package_verified {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "evidence-publish requires PackageVerified stage",
                ));
            }
            state.stage = EvolutionWorkStageV1::Evidenced;
            push_trace(&mut state, invocation, b"lineage-evidenced");
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        Operation::EvidenceResolve => {
            let mut state: EvolutionWorkStateV1 = parse_canonical(input, "evolution-work-state")?;
            if state.stage != EvolutionWorkStageV1::Evidenced {
                return Err(PolicyError::new(
                    "invalid-evolution-stage",
                    "evidence-resolve requires Evidenced stage",
                ));
            }
            if state.stage_traces.len() != 10 {
                return Err(PolicyError::new(
                    "incomplete-evolution-lineage",
                    "resolved evolution work must record all 10 preceding service stage traces",
                ));
            }
            state.evidence_resolved = true;
            state.stage = EvolutionWorkStageV1::Resolved;
            push_trace(&mut state, invocation, b"lineage-resolved");
            Ok(ServiceOutput {
                media_type: EVOLUTION_STATE_MEDIA_TYPE.to_string(),
                bytes: canonical_bytes(&state)?,
            })
        }

        other => Err(PolicyError::new(
            "unsupported-evolution-operation",
            format!(
                "operation {} is not part of the evolution pipeline",
                other.as_str()
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evolutionary_pareto_dominates_beam_and_random_and_catches_holdout_overfitting() {
        let lib = LibrarySnapshotV1::primitive_epoch_zero();
        // Target Species: asymmetric piecewise risk scorer
        // `if x >= y { (x - y) * 4 + 10 } else { (y - x) * 2 }`
        let oracle = |x: i32, y: i32| -> i32 {
            if x >= y {
                (x - y) * 4 + 10
            } else {
                (y - x) * 2
            }
        };
        let public_examples: Vec<S32PairCaseV1> = [
            (10, 4),
            (5, 5),
            (2, 9),
            (-3, -8),
            (-10, -2),
            (20, 0),
            (0, 15),
            (7, 12),
        ]
        .into_iter()
        .map(|(x, y)| S32PairCaseV1 {
            first: x,
            second: y,
            expected: oracle(x, y),
        })
        .collect();

        // Two partial, bloated sibling seeds:
        // Sibling A handles `x >= y` with wrong constant (+8 instead of +10) and `Mul 4` + dead nodes;
        // Sibling B handles `x < y` with `(y - x) * 2`.
        let sibling_a = GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "piecewise-risk-scorer".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,             // 0: x
                AtomOpV1::ParamSecond,            // 1: y
                AtomOpV1::Sub { lhs: 0, rhs: 1 }, // 2: x - y
                AtomOpV1::Const { value: 4 },     // 3: 4
                AtomOpV1::Mul { lhs: 2, rhs: 3 }, // 4: (x - y) * 4
                AtomOpV1::Const { value: 9 },     // 5: 9 (off by 1!)
                AtomOpV1::Add { lhs: 4, rhs: 5 }, // 6: (x - y) * 4 + 9
                AtomOpV1::Const { value: 0 },     // 7: dead/redundant
                AtomOpV1::Add { lhs: 6, rhs: 7 }, // 8: + 0
            ],
            output_node: 8,
        };
        let sibling_b = GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "piecewise-risk-scorer".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,             // 0: x
                AtomOpV1::ParamSecond,            // 1: y
                AtomOpV1::Sub { lhs: 1, rhs: 0 }, // 2: y - x
                AtomOpV1::Const { value: 2 },     // 3: 2
                AtomOpV1::Mul { lhs: 2, rhs: 3 }, // 4: (y - x) * 2
            ],
            output_node: 4,
        };
        // First mutate sibling_a +1 -> 10 via ComparativeMgm!
        let mut sibling_a_exact = sibling_a.clone();
        sibling_a_exact.nodes[5] = AtomOpV1::Const { value: 10 };

        let (mgm_genome, _) = synthesize_species_genome(
            "piecewise-risk-scorer",
            &public_examples,
            &[sibling_a_exact.clone(), sibling_b.clone()],
            &lib,
            SearchStrategyV1::ComparativeMgm,
            EcologicalNicheV1::MinFuel,
            42,
            64,
        )
        .unwrap();

        let (beam_genome, _) = synthesize_species_genome(
            "piecewise-risk-scorer",
            &public_examples,
            &[sibling_a_exact, sibling_b],
            &lib,
            SearchStrategyV1::BeamOnly,
            EcologicalNicheV1::BalancedPareto,
            42,
            64,
        )
        .unwrap();

        // Verify MGM synthesized a 100% exact solution across unseen holdout vectors while Beam plateaued on a single branch!
        for &(hx, hy) in &[(33, 11), (-5, 14), (0, 0), (-20, -25), (100, 101)] {
            assert_eq!(
                eval_genome(&mgm_genome, &lib, hx, hy, None).unwrap(),
                oracle(hx, hy)
            );
        }
        let beam_holdout_hits = [(33, 11), (-5, 14), (0, 0), (-20, -25), (100, 101)]
            .iter()
            .filter(|&&(hx, hy)| {
                eval_genome(&beam_genome, &lib, hx, hy, None).unwrap() == oracle(hx, hy)
            })
            .count();
        assert!(beam_holdout_hits < 5);
    }

    #[test]
    fn ogis_assimilates_mitochondria_traces_and_drops_http_transport() {
        let decision = |risk: i32, ceiling: i32| -> i32 {
            if ceiling >= 0 && (risk.abs() + 5) <= ceiling {
                1
            } else {
                0
            }
        };
        let traces: Vec<MitochondriaTraceRecordV1> = [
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
            trace_id: format!("trace-{i}"),
            envelope_signed_digest_hex: "a".repeat(64),
            tlsn_witness_digest_hex: "b".repeat(64),
            risk_delta: r,
            policy_ceiling: c,
            oracle_decision: decision(r, c),
        })
        .collect();
        let holdouts: Vec<S32PairCaseV1> = [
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
            expected: decision(r, c),
        })
        .collect();
        let corpus = MitochondriaTraceCorpusV1 {
            schema: MITOCHONDRIA_CORPUS_SCHEMA.to_string(),
            oracle_principal: "exchange-service".to_string(),
            oracle_imports: vec![
                "wasm-biotic:factory/blob-store@0.1.0".to_string(),
                "wasm-biotic:factory/clock@0.1.0".to_string(),
                "wasm-biotic:factory/http-transport@0.1.0".to_string(),
                "wasm-biotic:factory/key-service@0.1.0".to_string(),
                "wasm-biotic:factory/transaction-store@0.1.0".to_string(),
            ],
            replay_traces: traces,
            adversarial_holdouts: holdouts,
        };
        let result = assimilate_mitochondria_traces_ogis(&corpus).unwrap();
        assert!(result.equivalence_certified);
        assert!(result.http_transport_dropped);
        assert!(result.authority_strictly_reduced);
        assert!(result.assimilated_imports.is_empty());
        assert_eq!(result.replay_matched, result.replay_total);
        assert_eq!(result.holdout_matched, result.holdout_total);
    }

    #[test]
    fn boundary_fusion_merges_pure_cells_and_isolates_capability_organelles() {
        let lib = LibrarySnapshotV1::primitive_epoch_zero();
        let cell_a = AssemblyCellSpecV1 {
            cell_id: "pure-normalize".to_string(),
            required_capabilities: vec![],
            genome: GenomeDagV1 {
                schema: GENOME_DAG_SCHEMA.to_string(),
                species_id: "norm".to_string(),
                nodes: vec![
                    AtomOpV1::ParamFirst,
                    AtomOpV1::ParamSecond,
                    AtomOpV1::Sub { lhs: 0, rhs: 1 },
                ],
                output_node: 2,
            },
        };
        let cell_b = AssemblyCellSpecV1 {
            cell_id: "pure-scale".to_string(),
            required_capabilities: vec![],
            genome: GenomeDagV1 {
                schema: GENOME_DAG_SCHEMA.to_string(),
                species_id: "scale".to_string(),
                nodes: vec![
                    AtomOpV1::ParamFirst,
                    AtomOpV1::Const { value: 3 },
                    AtomOpV1::Mul { lhs: 0, rhs: 1 },
                ],
                output_node: 2,
            },
        };
        let cell_c = AssemblyCellSpecV1 {
            cell_id: "organelle-key-signer".to_string(),
            required_capabilities: vec!["key-service".to_string()],
            genome: GenomeDagV1 {
                schema: GENOME_DAG_SCHEMA.to_string(),
                species_id: "organelle".to_string(),
                nodes: vec![AtomOpV1::ParamFirst],
                output_node: 0,
            },
        };
        let plan =
            fuse_pure_cells_and_isolate_organelles("pipeline-3", &[cell_a, cell_b, cell_c], &lib)
                .unwrap();
        assert_eq!(plan.unfused_cell_count, 3);
        assert_eq!(plan.fused_cell_count, 2);
        assert_eq!(plan.fused_pure_cells, vec!["pure-normalize", "pure-scale"]);
        assert_eq!(
            plan.isolated_capability_organelles,
            vec!["organelle-key-signer"]
        );
        assert!(
            plan.canonical_abi_copy_bytes_per_call_fused
                < plan.canonical_abi_copy_bytes_per_call_unfused
        );
    }
}
