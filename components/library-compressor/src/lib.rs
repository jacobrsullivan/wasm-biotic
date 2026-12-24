#![cfg_attr(all(target_arch = "wasm32", not(test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! R8 Epoch-Bounded Macromolecule Library Compressor (`library-compressor`).
//!
//! Executes as a digest-admitted `#![no_std]` WebAssembly Component targeting
//! `world admitted-tool-component` (`import blob-store; export component-task;`).
//! At discrete ecosystem epoch boundaries, it mines accepted Typed-DAG lineage
//! archives via canonical anti-unification (`egg` / `Stitch` / `babble`),
//! verifies semantic equivalence across probe lattices, assigns `LILO`-style
//! typed signatures and symbolic summaries, enforces strict archive quotas to
//! prevent bloat, and emits the next epoch's `LibrarySnapshotV1`
//! (*atoms -> molecules -> macromolecules*).

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use wasm_biotic_service_policy_core::{
    PolicyError,
    cegis_sieve::{
        EPOCH_COMPRESSION_REQUEST_V2_SCHEMA, EpochCompressionRequestV2, compress_epoch_archive_v2,
    },
    evolution::{
        ASSEMBLY_FUSION_REQUEST_SCHEMA, AssemblyFusionRequestV1, MITOCHONDRIA_CORPUS_SCHEMA,
        MitochondriaTraceCorpusV1, assimilate_mitochondria_traces_ogis, eval_genome_all_nodes_fast,
        eval_macro_slice_fast, fold_library_macromolecules, fuse_pure_cells_and_isolate_organelles,
    },
    hex_sha256,
    open_ended_evolution::{
        EPOCH_COMPRESSION_REQUEST_V3_SCHEMA, EpochCompressionRequestV3,
        NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA, NicheEvolutionStepRequestV3,
        compress_program_ir_epoch_v3, propose_and_evolve_niche_local_v3,
    },
    wasm_codegen::{
        AtomOpV1, GenomeDagV1, LIBRARY_SNAPSHOT_SCHEMA, LibrarySnapshotV1, MacromoleculeDefV1,
        canonicalize_genome,
    },
};

pub const EPOCH_COMPRESSION_REQUEST_SCHEMA: &str = "wasm-biotic.epoch-compression-request.v1";
pub const EPOCH_COMPRESSION_RESULT_SCHEMA: &str = "wasm-biotic.epoch-compression-result.v1";
pub const JSON_MEDIA_TYPE: &str = "application/json";

const PROBE_LATTICE_2D: [(i32, i32); 12] = [
    (0, 0),
    (5, 2),
    (2, 5),
    (-7, 4),
    (4, -7),
    (-9, -3),
    (25, 10),
    (10, 25),
    (60, 20),
    (-60, 20),
    (13, 13),
    (1, -1),
];

const PROBE_CONSTS_3RD: [i32; 3] = [5, 15, 50];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochCompressionRequestV1 {
    pub schema: String,
    pub epoch_from: u32,
    pub epoch_to: u32,
    pub max_macros_quota: u32,
    pub min_occurrence_count: u32,
    pub previous_library: LibrarySnapshotV1,
    pub accepted_archive: Vec<GenomeDagV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotedMotifReportV1 {
    pub macro_id: String,
    pub tier: String,
    pub arity: u8,
    pub occurrence_count: u32,
    pub internal_op_count: u32,
    pub mdl_utility_score: u32,
    pub lilo_signature: String,
    pub lilo_doc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochCompressionResultV1 {
    pub schema: String,
    pub epoch_from: u32,
    pub epoch_to: u32,
    pub next_library: LibrarySnapshotV1,
    pub next_library_digest_hex: String,
    pub newly_promoted: Vec<PromotedMotifReportV1>,
    pub deduplicated_equivalent_motifs: u32,
    pub archive_total_nodes_before: u32,
    pub archive_total_nodes_after: u32,
    pub semantic_equivalence_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ExtractedMotifKey {
    arity: u8,
    nodes: Vec<AtomOpV1>,
    output_node: u16,
}

struct CandidateMotifStats {
    key: ExtractedMotifKey,
    composes_macro: bool,
    internal_ops: u32,
    distinct_genomes: BTreeSet<usize>,
}

fn direct_children(op: &AtomOpV1) -> Vec<u16> {
    match op {
        AtomOpV1::ParamFirst
        | AtomOpV1::ParamSecond
        | AtomOpV1::MacroArg { .. }
        | AtomOpV1::Const { .. } => Vec::new(),
        AtomOpV1::Neg { arg } | AtomOpV1::Abs { arg } => vec![*arg],
        AtomOpV1::Add { lhs, rhs }
        | AtomOpV1::Sub { lhs, rhs }
        | AtomOpV1::Mul { lhs, rhs }
        | AtomOpV1::Min { lhs, rhs }
        | AtomOpV1::Max { lhs, rhs }
        | AtomOpV1::SafeDivS { lhs, rhs }
        | AtomOpV1::SafeRemS { lhs, rhs }
        | AtomOpV1::BitAnd { lhs, rhs }
        | AtomOpV1::BitOr { lhs, rhs }
        | AtomOpV1::BitXor { lhs, rhs }
        | AtomOpV1::Shl { lhs, rhs }
        | AtomOpV1::ShrU { lhs, rhs }
        | AtomOpV1::ShrS { lhs, rhs }
        | AtomOpV1::Rotl { lhs, rhs }
        | AtomOpV1::Eq { lhs, rhs }
        | AtomOpV1::LtS { lhs, rhs }
        | AtomOpV1::LeS { lhs, rhs } => vec![*lhs, *rhs],
        AtomOpV1::Clamp { val, lo, hi } => vec![*val, *lo, *hi],
        AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } => vec![*cond, *when_true, *when_false],
        AtomOpV1::MacroCall { args, .. } => args.clone(),
        AtomOpV1::EdgeCall { arg0, arg1, .. } => vec![*arg0, *arg1],
    }
}

fn remap_motif_op(op: &AtomOpV1, map: &BTreeMap<u16, u16>) -> AtomOpV1 {
    let m = |i: u16| map[&i];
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

/// Extracts an alpha-normalized 2-arg or 3-arg rooted subgraph motif at `root`
/// up to depth `max_depth`, treating nodes at the frontier (including
/// `ParamFirst`, `ParamSecond`, or constant threshold leaves when parameterized)
/// as `MacroArg { index: 0..k }`.
fn extract_rooted_motif(
    genome: &GenomeDagV1,
    root: usize,
    max_depth: usize,
    parameterize_consts: bool,
) -> Option<(ExtractedMotifKey, bool, u32)> {
    let root_op = &genome.nodes[root];
    if matches!(
        root_op,
        AtomOpV1::ParamFirst
            | AtomOpV1::ParamSecond
            | AtomOpV1::Const { .. }
            | AtomOpV1::MacroArg { .. }
            | AtomOpV1::EdgeCall { .. }
    ) {
        return None;
    }

    // Collect connected internal nodes within `max_depth` hops from `root` and frontier leaves.
    let mut internal_set = BTreeSet::<u16>::new();
    let mut frontier_order = Vec::<u16>::new();

    fn visit(
        nodes: &[AtomOpV1],
        idx: u16,
        depth_left: usize,
        parameterize_consts: bool,
        internal_set: &mut BTreeSet<u16>,
        frontier_order: &mut Vec<u16>,
    ) -> bool {
        let op = &nodes[usize::from(idx)];
        if matches!(op, AtomOpV1::EdgeCall { .. }) {
            return false;
        }
        let is_leaf_param = matches!(op, AtomOpV1::ParamFirst | AtomOpV1::ParamSecond)
            || (parameterize_consts && matches!(op, AtomOpV1::Const { .. }));
        if is_leaf_param || depth_left == 0 {
            if matches!(op, AtomOpV1::Const { value: 0 }) && !is_leaf_param {
                internal_set.insert(idx);
                return true;
            }
            if matches!(op, AtomOpV1::Const { value: 0 }) && parameterize_consts {
                // Keep literal `0` inside deadband / sign checks rather than consuming an argument slot!
                internal_set.insert(idx);
                return true;
            }
            if !frontier_order.contains(&idx) {
                frontier_order.push(idx);
            }
            return true;
        }
        internal_set.insert(idx);
        for child in direct_children(op) {
            if !visit(
                nodes,
                child,
                depth_left - 1,
                parameterize_consts,
                internal_set,
                frontier_order,
            ) {
                return false;
            }
        }
        true
    }

    if !visit(
        &genome.nodes,
        root as u16,
        max_depth,
        parameterize_consts,
        &mut internal_set,
        &mut frontier_order,
    ) {
        return None;
    }

    // Remove any frontier node that also ended up in `internal_set` via a shorter path; keep pure leaves as args.
    frontier_order.retain(|f| !internal_set.contains(f));
    let arity = frontier_order.len();
    if !(2..=3).contains(&arity) {
        return None;
    }

    let internal_op_count = internal_set
        .iter()
        .filter(|&&i| !matches!(genome.nodes[usize::from(i)], AtomOpV1::Const { .. }))
        .count() as u32;
    if !(2..=8).contains(&internal_op_count) {
        return None;
    }

    let mut index_map = BTreeMap::<u16, u16>::new();
    let mut motif_nodes = Vec::<AtomOpV1>::new();
    for (arg_pos, &orig_idx) in frontier_order.iter().enumerate() {
        let new_idx = motif_nodes.len() as u16;
        motif_nodes.push(AtomOpV1::MacroArg {
            index: arg_pos as u8,
        });
        index_map.insert(orig_idx, new_idx);
    }

    let mut composes_macro = false;
    for &orig_idx in &internal_set {
        let orig_op = &genome.nodes[usize::from(orig_idx)];
        if matches!(orig_op, AtomOpV1::MacroCall { .. }) {
            composes_macro = true;
        }
        for child in direct_children(orig_op) {
            if !index_map.contains_key(&child) {
                return None;
            }
        }
        let remapped = remap_motif_op(orig_op, &index_map);
        let new_idx = motif_nodes.len() as u16;
        motif_nodes.push(remapped);
        index_map.insert(orig_idx, new_idx);
    }

    let out_node = *index_map.get(&(root as u16))?;
    Some((
        ExtractedMotifKey {
            arity: arity as u8,
            nodes: motif_nodes,
            output_node: out_node,
        },
        composes_macro,
        internal_op_count,
    ))
}

fn eval_motif_fingerprint(
    arity: u8,
    nodes: &[AtomOpV1],
    output_node: u16,
    library: &LibrarySnapshotV1,
) -> Result<Vec<i32>, PolicyError> {
    let mut sig = Vec::with_capacity(36);
    if arity == 2 {
        for &(x, y) in &PROBE_LATTICE_2D {
            sig.push(eval_macro_slice_fast(
                nodes,
                output_node,
                &[x, y],
                &library.macros,
                0,
            )?);
        }
    } else {
        for &c in &PROBE_CONSTS_3RD {
            for &(x, y) in &PROBE_LATTICE_2D {
                sig.push(eval_macro_slice_fast(
                    nodes,
                    output_node,
                    &[x, y, c],
                    &library.macros,
                    0,
                )?);
            }
        }
    }
    Ok(sig)
}

/// E-graph peephole equivalence reduction on a promoted motif (`egg` / `babble`):
/// Rewrites `Select(LeS(d, thr), Const(0), Sub(d, thr))` -> `Max(Sub(d, thr), Const(0))`
/// and prunes dead nodes, adopting the rewrite only if its 12/36-point semantic
/// fingerprint matches `expected_fp` identically.
fn peephole_optimize_motif(
    key: &ExtractedMotifKey,
    library: &LibrarySnapshotV1,
    expected_fp: &[i32],
) -> ExtractedMotifKey {
    let mut nodes = key.nodes.clone();
    let mut changed = false;
    for idx in 0..nodes.len() {
        if let AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } = nodes[idx]
        {
            let is_zero = matches!(nodes[usize::from(when_true)], AtomOpV1::Const { value: 0 });
            if is_zero {
                if let (AtomOpV1::LeS { lhs: d1, rhs: t1 }, AtomOpV1::Sub { lhs: d2, rhs: t2 }) =
                    (&nodes[usize::from(cond)], &nodes[usize::from(when_false)])
                {
                    if d1 == d2 && t1 == t2 {
                        nodes[idx] = AtomOpV1::Max {
                            lhs: when_false,
                            rhs: when_true,
                        };
                        changed = true;
                    }
                }
            }
        }
    }
    if !changed {
        return key.clone();
    }
    // Dead-node elimination inside the rewritten motif body
    let mut live = vec![false; nodes.len()];
    live[usize::from(key.output_node)] = true;
    for idx in (0..nodes.len()).rev() {
        if live[idx] {
            for c in direct_children(&nodes[idx]) {
                live[usize::from(c)] = true;
            }
        }
    }
    for (idx, op) in nodes.iter().enumerate() {
        if matches!(op, AtomOpV1::MacroArg { .. }) {
            live[idx] = true;
        }
    }
    let mut remap = BTreeMap::<u16, u16>::new();
    let mut compact = Vec::with_capacity(nodes.len());
    for (idx, op) in nodes.iter().enumerate() {
        if live[idx] {
            let mapped = remap_motif_op(op, &remap);
            let new_idx = compact.len() as u16;
            compact.push(mapped);
            remap.insert(idx as u16, new_idx);
        }
    }
    let new_out = remap[&key.output_node];
    if let Ok(fp) = eval_motif_fingerprint(key.arity, &compact, new_out, library) {
        if fp == expected_fp {
            return ExtractedMotifKey {
                arity: key.arity,
                nodes: compact,
                output_node: new_out,
            };
        }
    }
    key.clone()
}

/// Renders a symbolic `LILO`-style expression summary and deterministic named
/// abstraction identifier for a promoted *Molecule* or *Macromolecule*.
fn synthesize_lilo_summary(
    epoch_to: u32,
    tier: &str,
    key: &ExtractedMotifKey,
) -> (String, String, String) {
    let mut exprs = Vec::<String>::with_capacity(key.nodes.len());
    for op in &key.nodes {
        let s = match op {
            AtomOpV1::MacroArg { index } => format!("a{index}"),
            AtomOpV1::Const { value } => format!("{value}"),
            AtomOpV1::Neg { arg } => format!("(-{})", exprs[usize::from(*arg)]),
            AtomOpV1::Abs { arg } => format!("abs({})", exprs[usize::from(*arg)]),
            AtomOpV1::Add { lhs, rhs } => {
                format!(
                    "({} + {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Sub { lhs, rhs } => {
                format!(
                    "({} - {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Mul { lhs, rhs } => {
                format!(
                    "({} * {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Min { lhs, rhs } => {
                format!(
                    "min({}, {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Max { lhs, rhs } => {
                format!(
                    "max({}, {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Clamp { val, lo, hi } => format!(
                "clamp({}, {}, {})",
                exprs[usize::from(*val)],
                exprs[usize::from(*lo)],
                exprs[usize::from(*hi)]
            ),
            AtomOpV1::SafeDivS { lhs, rhs } => format!(
                "sdiv({}, {})",
                exprs[usize::from(*lhs)],
                exprs[usize::from(*rhs)]
            ),
            AtomOpV1::SafeRemS { lhs, rhs } => format!(
                "srem({}, {})",
                exprs[usize::from(*lhs)],
                exprs[usize::from(*rhs)]
            ),
            AtomOpV1::BitAnd { lhs, rhs } => {
                format!(
                    "({} & {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::BitOr { lhs, rhs } => {
                format!(
                    "({} | {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::BitXor { lhs, rhs } => {
                format!(
                    "({} ^ {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Shl { lhs, rhs } => {
                format!(
                    "({} << {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::ShrU { lhs, rhs } => {
                format!(
                    "({} >>> {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::ShrS { lhs, rhs } => {
                format!(
                    "({} >> {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Rotl { lhs, rhs } => {
                format!(
                    "rotl({}, {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Eq { lhs, rhs } => {
                format!(
                    "({} == {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::LtS { lhs, rhs } => {
                format!(
                    "({} < {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::LeS { lhs, rhs } => {
                format!(
                    "({} <= {})",
                    exprs[usize::from(*lhs)],
                    exprs[usize::from(*rhs)]
                )
            }
            AtomOpV1::Select {
                cond,
                when_true,
                when_false,
            } => format!(
                "select({}, {}, {})",
                exprs[usize::from(*cond)],
                exprs[usize::from(*when_true)],
                exprs[usize::from(*when_false)]
            ),
            AtomOpV1::MacroCall { macro_id, args } => {
                let rendered_args = args
                    .iter()
                    .map(|a| exprs[usize::from(*a)].as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{macro_id}({rendered_args})")
            }
            AtomOpV1::ParamFirst | AtomOpV1::ParamSecond | AtomOpV1::EdgeCall { .. } => {
                "param".to_string()
            }
        };
        exprs.push(s);
    }
    let root_expr = &exprs[usize::from(key.output_node)];
    let short_hash = &hex_sha256(root_expr.as_bytes())[..8];
    let prefix = if tier == "macromolecule" {
        "mac"
    } else {
        "mol"
    };
    let semantic_stem = if root_expr == "abs((a0 - a1))" || root_expr == "abs((a1 - a0))" {
        "abs_diff"
    } else if root_expr.starts_with("clamp(a0, (-a1), a1)") {
        "sym_clamp"
    } else if root_expr.contains("select(") && root_expr.contains("<= a") {
        "deadband_gate"
    } else {
        "motif"
    };
    let macro_id = format!("{prefix}_e{epoch_to}_{semantic_stem}_{short_hash}");
    let params = (0..key.arity)
        .map(|i| format!("a{i}: s32"))
        .collect::<Vec<_>>()
        .join(", ");
    let lilo_signature = format!("fn {macro_id}({params}) -> s32");
    let lilo_doc = format!(
        "Epoch-{epoch_to} {tier} abstraction synthesized via canonical anti-unification: {root_expr}"
    );
    (macro_id, lilo_signature, lilo_doc)
}

/// Executes deterministic epoch-bounded macromolecule compression (`R8`).
pub fn compress_epoch_archive(
    request: &EpochCompressionRequestV1,
) -> Result<EpochCompressionResultV1, PolicyError> {
    if request.schema != EPOCH_COMPRESSION_REQUEST_SCHEMA {
        return Err(PolicyError::new(
            "unsupported-compression-schema",
            format!("expected {EPOCH_COMPRESSION_REQUEST_SCHEMA}"),
        ));
    }
    if request.epoch_to <= request.epoch_from {
        return Err(PolicyError::new(
            "invalid-epoch-transition",
            "epoch_to must be strictly greater than epoch_from",
        ));
    }
    if request.max_macros_quota == 0 || request.max_macros_quota > 64 {
        return Err(PolicyError::new(
            "invalid-library-quota",
            "max_macros_quota must be in 1..=64",
        ));
    }
    let _ = request.previous_library.validate()?;
    if request.previous_library.macros.len() > request.max_macros_quota as usize {
        return Err(PolicyError::new(
            "previous-library-exceeds-quota",
            "previous_library already exceeds max_macros_quota",
        ));
    }
    if request.accepted_archive.is_empty() {
        return Err(PolicyError::new(
            "empty-accepted-archive",
            "accepted_archive must contain at least one accepted genome",
        ));
    }

    let min_occ = request.min_occurrence_count.max(2) as usize;
    let mut canonical_archive = Vec::with_capacity(request.accepted_archive.len());
    let mut archive_total_nodes_before = 0u32;
    for g in &request.accepted_archive {
        let folded = fold_library_macromolecules(g, &request.previous_library)?;
        archive_total_nodes_before += folded.nodes.len() as u32;
        canonical_archive.push(folded);
    }

    // Mine candidate motifs across all depths 2..=4 and parameterize_consts in {false, true}.
    let mut stats_map = BTreeMap::<ExtractedMotifKey, CandidateMotifStats>::new();
    for (g_idx, genome) in canonical_archive.iter().enumerate() {
        for root in 0..genome.nodes.len() {
            for max_depth in [2usize, 3, 4] {
                for param_consts in [false, true] {
                    if let Some((key, composes_macro, internal_ops)) =
                        extract_rooted_motif(genome, root, max_depth, param_consts)
                    {
                        let entry =
                            stats_map
                                .entry(key.clone())
                                .or_insert_with(|| CandidateMotifStats {
                                    key,
                                    composes_macro,
                                    internal_ops,
                                    distinct_genomes: BTreeSet::new(),
                                });
                        entry.distinct_genomes.insert(g_idx);
                    }
                }
            }
        }
    }

    // Filter to motifs meeting `min_occurrence_count` and rank by MDL utility `(occ - 1) * (ops - 1)`.
    let mut ranked: Vec<(u32, CandidateMotifStats)> = stats_map
        .into_values()
        .filter_map(|st| {
            let occ = st.distinct_genomes.len();
            if occ < min_occ {
                return None;
            }
            let utility = ((occ - 1) as u32).saturating_mul(st.internal_ops.saturating_sub(1));
            (utility > 0).then_some((utility, st))
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.composes_macro.cmp(&a.1.composes_macro))
            .then_with(|| b.1.internal_ops.cmp(&a.1.internal_ops))
            .then_with(|| a.1.key.arity.cmp(&b.1.key.arity))
    });

    // Track semantic fingerprints of all existing macros in `previous_library` to prevent duplicate promotion!
    let mut known_fingerprints = BTreeSet::<(u8, Vec<i32>)>::new();
    for existing in &request.previous_library.macros {
        let fp = eval_motif_fingerprint(
            existing.arity,
            &existing.nodes,
            existing.output_node,
            &request.previous_library,
        )?;
        known_fingerprints.insert((existing.arity, fp));
    }

    let mut next_library = LibrarySnapshotV1 {
        schema: LIBRARY_SNAPSHOT_SCHEMA.to_string(),
        epoch: request.epoch_to,
        max_macros_quota: request.max_macros_quota,
        macros: request.previous_library.macros.clone(),
    };
    let mut newly_promoted = Vec::new();
    let mut deduplicated_equivalent_motifs = 0u32;

    for (utility, st) in ranked {
        if next_library.macros.len() >= request.max_macros_quota as usize {
            break;
        }
        let fp = eval_motif_fingerprint(
            st.key.arity,
            &st.key.nodes,
            st.key.output_node,
            &next_library,
        )?;
        if !known_fingerprints.insert((st.key.arity, fp.clone())) {
            deduplicated_equivalent_motifs += 1;
            continue;
        }
        let tier = if st.composes_macro {
            "macromolecule"
        } else {
            "molecule"
        };
        let optimized_key = peephole_optimize_motif(&st.key, &next_library, &fp);
        let (macro_id, lilo_signature, lilo_doc) =
            synthesize_lilo_summary(request.epoch_to, tier, &optimized_key);
        let def = MacromoleculeDefV1 {
            macro_id: macro_id.clone(),
            tier: tier.to_string(),
            arity: optimized_key.arity,
            lilo_signature: lilo_signature.clone(),
            lilo_doc: lilo_doc.clone(),
            nodes: optimized_key.nodes,
            output_node: optimized_key.output_node,
        };
        next_library.macros.push(def);
        let _ = next_library.validate()?;
        newly_promoted.push(PromotedMotifReportV1 {
            macro_id,
            tier: tier.to_string(),
            arity: st.key.arity,
            occurrence_count: st.distinct_genomes.len() as u32,
            internal_op_count: st.internal_ops,
            mdl_utility_score: utility,
            lilo_signature,
            lilo_doc,
        });
    }

    // Rewrite `canonical_archive` against `next_library` and verify 100% semantic equivalence!
    let mut archive_total_nodes_after = 0u32;
    let mut scratch_orig = [0i32; 256];
    let mut scratch_comp = [0i32; 256];
    for orig in &canonical_archive {
        let compressed = fold_library_macromolecules(orig, &next_library)?;
        let canon_compressed = canonicalize_genome(&compressed, &next_library)?;
        archive_total_nodes_after += canon_compressed.nodes.len() as u32;
        for &(px, py) in &PROBE_LATTICE_2D {
            let expected = eval_genome_all_nodes_fast(
                orig,
                &request.previous_library,
                px,
                py,
                &mut scratch_orig[..orig.nodes.len()],
            )?;
            let actual = eval_genome_all_nodes_fast(
                &canon_compressed,
                &next_library,
                px,
                py,
                &mut scratch_comp[..canon_compressed.nodes.len()],
            )?;
            if actual != expected {
                return Err(PolicyError {
                    code: "compression-semantic-divergence",
                    message: format!(
                        "compressed genome {} diverged on ({px}, {py}): {actual} != {expected}",
                        orig.species_id
                    ),
                });
            }
        }
    }

    let next_lib_bytes = serde_json::to_vec(&next_library).map_err(|err| PolicyError {
        code: "library-encode-failed",
        message: format!("cannot encode next_library: {err}"),
    })?;
    let next_library_digest_hex = hex_sha256(&next_lib_bytes);

    Ok(EpochCompressionResultV1 {
        schema: EPOCH_COMPRESSION_RESULT_SCHEMA.to_string(),
        epoch_from: request.epoch_from,
        epoch_to: request.epoch_to,
        next_library,
        next_library_digest_hex,
        newly_promoted,
        deduplicated_equivalent_motifs,
        archive_total_nodes_before,
        archive_total_nodes_after,
        semantic_equivalence_verified: true,
    })
}

/// Unified `#![no_std]` entry point for `library-compressor` handling:
/// - `R8` epoch macromolecule compression (`wasm-biotic.epoch-compression-request.v1`),
/// - `R9` boundary-tax assembly partition/fusion (`wasm-biotic.assembly-fusion-request.v1`), and
/// - `R9` `OGIS` mitochondria -> zero-network Wasm assimilation (`wasm-biotic.mitochondria-trace-corpus.v1`).
pub fn execute_tool_payload(bytes: &[u8]) -> Result<Vec<u8>, PolicyError> {
    #[derive(Deserialize)]
    struct SchemaPeek {
        schema: String,
    }
    let peek: SchemaPeek = serde_json::from_slice(bytes).map_err(|err| {
        PolicyError::new(
            "invalid-tool-json",
            format!("cannot decode tool request JSON: {err}"),
        )
    })?;
    match peek.schema.as_str() {
        EPOCH_COMPRESSION_REQUEST_SCHEMA => {
            let req: EpochCompressionRequestV1 = serde_json::from_slice(bytes).map_err(|err| {
                PolicyError::new(
                    "invalid-compression-request",
                    format!("cannot decode epoch compression request: {err}"),
                )
            })?;
            let result = compress_epoch_archive(&req)?;
            serde_json::to_vec(&result).map_err(|err| {
                PolicyError::new(
                    "compression-encode-failed",
                    format!("cannot encode compression result: {err}"),
                )
            })
        }
        ASSEMBLY_FUSION_REQUEST_SCHEMA => {
            let req: AssemblyFusionRequestV1 = serde_json::from_slice(bytes).map_err(|err| {
                PolicyError::new(
                    "invalid-assembly-fusion-request",
                    format!("cannot decode assembly fusion request: {err}"),
                )
            })?;
            let plan =
                fuse_pure_cells_and_isolate_organelles(&req.assembly_id, &req.cells, &req.library)?;
            serde_json::to_vec(&plan).map_err(|err| {
                PolicyError::new(
                    "assembly-encode-failed",
                    format!("cannot encode assembly plan: {err}"),
                )
            })
        }
        MITOCHONDRIA_CORPUS_SCHEMA => {
            let corpus: MitochondriaTraceCorpusV1 =
                serde_json::from_slice(bytes).map_err(|err| {
                    PolicyError::new(
                        "invalid-mitochondria-corpus",
                        format!("cannot decode mitochondria corpus: {err}"),
                    )
                })?;
            let result = assimilate_mitochondria_traces_ogis(&corpus)?;
            serde_json::to_vec(&result).map_err(|err| {
                PolicyError::new(
                    "assimilation-encode-failed",
                    format!("cannot encode mitochondria assimilation result: {err}"),
                )
            })
        }
        EPOCH_COMPRESSION_REQUEST_V2_SCHEMA => {
            let req: EpochCompressionRequestV2 = serde_json::from_slice(bytes).map_err(|err| {
                PolicyError::new(
                    "invalid-compression-v2-request",
                    format!("cannot decode epoch compression v2 request: {err}"),
                )
            })?;
            let result = compress_epoch_archive_v2(&req)?;
            serde_json::to_vec(&result).map_err(|err| {
                PolicyError::new(
                    "compression-v2-encode-failed",
                    format!("cannot encode compression v2 result: {err}"),
                )
            })
        }
        EPOCH_COMPRESSION_REQUEST_V3_SCHEMA => {
            let req: EpochCompressionRequestV3 = serde_json::from_slice(bytes).map_err(|err| {
                PolicyError::new(
                    "invalid-compression-v3-request",
                    format!("cannot decode epoch compression v3 request: {err}"),
                )
            })?;
            let result = compress_program_ir_epoch_v3(&req)?;
            serde_json::to_vec(&result).map_err(|err| {
                PolicyError::new(
                    "compression-v3-encode-failed",
                    format!("cannot encode compression v3 result: {err}"),
                )
            })
        }
        NICHE_EVOLUTION_STEP_REQUEST_V3_SCHEMA => {
            let req: NicheEvolutionStepRequestV3 =
                serde_json::from_slice(bytes).map_err(|err| {
                    PolicyError::new(
                        "invalid-niche-evolution-v3-request",
                        format!("cannot decode niche evolution v3 request: {err}"),
                    )
                })?;
            let result = propose_and_evolve_niche_local_v3(&req)?;
            serde_json::to_vec(&result).map_err(|err| {
                PolicyError::new(
                    "niche-evolution-v3-encode-failed",
                    format!("cannot encode niche evolution v3 result: {err}"),
                )
            })
        }
        other => Err(PolicyError::new(
            "unsupported-library-compressor-schema",
            format!("unsupported schema {other}"),
        )),
    }
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    wit_bindgen::generate!({
        path: "../../wit/wasm-biotic",
        world: "admitted-tool-component"
    });

    use exports::wasm_biotic::factory::component_task::Guest;
    use wasm_biotic::factory::foundation::{BlobRef, Failure};

    struct LibraryCompressorComponent;

    impl Guest for LibraryCompressorComponent {
        fn run(input: BlobRef) -> Result<BlobRef, Failure> {
            let bytes = wasm_biotic::factory::blob_store::get(&input)?;
            if bytes.len() as u64 != input.size_bytes
                || hex_sha256(&bytes) != input.content_digest.hex
            {
                return Err(Failure {
                    code: "blob-identity-mismatch".to_string(),
                    message: "input blob bytes did not match content address".to_string(),
                    retryable: false,
                    evidence: None,
                });
            }
            let out_bytes = execute_tool_payload(&bytes).map_err(|err| Failure {
                code: err.code.to_string(),
                message: err.message,
                retryable: false,
                evidence: None,
            })?;
            wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &out_bytes)
        }
    }

    export!(LibraryCompressorComponent);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::wasm_codegen::GENOME_DAG_SCHEMA;

    fn deadband_genome(species: &str, threshold: i32, scale: i32) -> GenomeDagV1 {
        // `let d = abs(x - y); let shrink = select(d <= thr, 0, d - thr); shrink * scale`
        GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: species.to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,                 // 0: x
                AtomOpV1::ParamSecond,                // 1: y
                AtomOpV1::Sub { lhs: 0, rhs: 1 },     // 2: x - y
                AtomOpV1::Abs { arg: 2 },             // 3: d = |x - y|
                AtomOpV1::Const { value: threshold }, // 4: thr
                AtomOpV1::LeS { lhs: 3, rhs: 4 },     // 5: d <= thr
                AtomOpV1::Const { value: 0 },         // 6: 0
                AtomOpV1::Sub { lhs: 3, rhs: 4 },     // 7: d - thr
                AtomOpV1::Select {
                    cond: 5,
                    when_true: 6,
                    when_false: 7,
                }, // 8: deadband(d, thr)
                AtomOpV1::Const { value: scale },     // 9: scale
                AtomOpV1::Mul { lhs: 8, rhs: 9 },     // 10: deadband * scale
            ],
            output_node: 10,
        }
    }

    #[test]
    fn multi_epoch_compression_promotes_molecules_then_macromolecules_and_shrinks_held_out_dags() {
        let lib0 = LibrarySnapshotV1::primitive_epoch_zero();
        // Epoch 0 -> Epoch 1: archive shares `abs(x - y)` across 3 distinct species -> promotes `abs_diff` Molecule!
        let e0_archive = vec![
            GenomeDagV1 {
                schema: GENOME_DAG_SCHEMA.to_string(),
                species_id: "l1-distance".to_string(),
                nodes: vec![
                    AtomOpV1::ParamFirst,
                    AtomOpV1::ParamSecond,
                    AtomOpV1::Sub { lhs: 0, rhs: 1 },
                    AtomOpV1::Abs { arg: 2 },
                ],
                output_node: 3,
            },
            deadband_genome("deadband-a", 5, 2),
            deadband_genome("deadband-b", 10, 3),
        ];

        let r1 = compress_epoch_archive(&EpochCompressionRequestV1 {
            schema: EPOCH_COMPRESSION_REQUEST_SCHEMA.to_string(),
            epoch_from: 0,
            epoch_to: 1,
            max_macros_quota: 2,
            min_occurrence_count: 2,
            previous_library: lib0.clone(),
            accepted_archive: e0_archive,
        })
        .unwrap();
        assert!(r1.semantic_equivalence_verified);
        assert!(!r1.newly_promoted.is_empty());
        assert!(r1.archive_total_nodes_after < r1.archive_total_nodes_before);
        assert!(r1.newly_promoted.iter().any(|m| m.tier == "molecule"));

        // Epoch 1 -> Epoch 2: fold new species with `r1.next_library` so they contain `MacroCall(mol_e1_...)`,
        // then compress again to promote a higher-order *Macromolecule* (`tier == "macromolecule"`)!
        let e1_archive = vec![
            fold_library_macromolecules(&deadband_genome("deadband-c", 4, 5), &r1.next_library)
                .unwrap(),
            fold_library_macromolecules(&deadband_genome("deadband-d", 8, 7), &r1.next_library)
                .unwrap(),
            fold_library_macromolecules(&deadband_genome("deadband-e", 12, 9), &r1.next_library)
                .unwrap(),
        ];
        let r2 = compress_epoch_archive(&EpochCompressionRequestV1 {
            schema: EPOCH_COMPRESSION_REQUEST_SCHEMA.to_string(),
            epoch_from: 1,
            epoch_to: 2,
            max_macros_quota: 4,
            min_occurrence_count: 2,
            previous_library: r1.next_library.clone(),
            accepted_archive: e1_archive,
        })
        .unwrap();
        assert!(r2.semantic_equivalence_verified);
        assert!(r2.archive_total_nodes_after <= r2.archive_total_nodes_before);

        // Held-out target species: measure DAG node count across Epoch 0 vs Epoch 1 vs Epoch 2!
        let held_out_raw = deadband_genome("held-out-controller", 15, 4);
        let nodes_e0 = canonicalize_genome(&held_out_raw, &lib0)
            .unwrap()
            .nodes
            .len();
        let nodes_e1 = fold_library_macromolecules(&held_out_raw, &r1.next_library)
            .unwrap()
            .nodes
            .len();
        let nodes_e2 = fold_library_macromolecules(&held_out_raw, &r2.next_library)
            .unwrap()
            .nodes
            .len();
        assert!(
            nodes_e2 <= nodes_e1 && nodes_e1 < nodes_e0,
            "expected monotonic node reduction on held-out species: e0={nodes_e0}, e1={nodes_e1}, e2={nodes_e2}"
        );
    }

    #[test]
    fn r15_execute_tool_payload_dispatches_epoch_compression_v2() {
        use wasm_biotic_service_policy_core::canonical_codegen::{
            LibrarySnapshotV2, reference_pure_zero_import_router_ir,
            reference_utf8_json_validator_ir,
        };
        use wasm_biotic_service_policy_core::cegis_sieve::EpochCompressionResultV2;

        let req = EpochCompressionRequestV2 {
            schema: EPOCH_COMPRESSION_REQUEST_V2_SCHEMA.to_string(),
            epoch_from: 0,
            epoch_to: 1,
            max_macros_quota: 4,
            previous_library: LibrarySnapshotV2::empty_epoch_zero(),
            accepted_archive: vec![
                reference_utf8_json_validator_ir(),
                reference_pure_zero_import_router_ir(),
            ],
        };
        let out_bytes = execute_tool_payload(&serde_json::to_vec(&req).unwrap()).unwrap();
        let res: EpochCompressionResultV2 = serde_json::from_slice(&out_bytes).unwrap();
        assert!(res.semantic_equivalence_verified);
        assert!(res.archive_nodes_after < res.archive_nodes_before);
        assert!(!res.lilo_prompt_summaries.is_empty());
    }
}
