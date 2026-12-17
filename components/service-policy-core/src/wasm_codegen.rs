#![forbid(unsafe_code)]

//! Pure `#![no_std]` Typed-DAG IR, algebraic canonicalizer, exact Wasm32
//! interpreter, and standalone WebAssembly Component Model (`.wasm`) binary
//! emitter (`\0asm\x0d\0\x01\0`).
//!
//! Used inside `build-service`, `packaging-service`, `validation-service` and
//! `library-compressor` so candidate WebAssembly Components are synthesized,
//! simplified, compiled and evaluated directly inside `#![no_std]` Wasm
//! without invoking host `cargo`, `rustc` or shell processes.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{PolicyError, hex_sha256};

pub const GENOME_DAG_SCHEMA: &str = "wasm-biotic.genome-dag.v1";
pub const LIBRARY_SNAPSHOT_SCHEMA: &str = "wasm-biotic.library-snapshot.v1";
pub const DEFAULT_EXPORT_NAME: &str = "invoke";

pub const MAX_DAG_NODES: usize = 128;
pub const MAX_EXPANDED_NODES: usize = 512;
pub const MAX_MACRO_ARITY: usize = 8;
pub const MAX_MACRO_DEPTH: usize = 8;
pub const MAX_LIBRARY_MACROS: usize = 64;
pub const MAX_EDGE_IMPORTS: usize = 16;

/// Finite, total (trap-free) Wasm32 `i32` atom vocabulary plus macromolecule
/// and inter-component WIT edge invocations.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AtomOpV1 {
    ParamFirst,
    ParamSecond,
    MacroArg {
        index: u8,
    },
    Const {
        value: i32,
    },
    Add {
        lhs: u16,
        rhs: u16,
    },
    Sub {
        lhs: u16,
        rhs: u16,
    },
    Mul {
        lhs: u16,
        rhs: u16,
    },
    Neg {
        arg: u16,
    },
    Abs {
        arg: u16,
    },
    Min {
        lhs: u16,
        rhs: u16,
    },
    Max {
        lhs: u16,
        rhs: u16,
    },
    Clamp {
        val: u16,
        lo: u16,
        hi: u16,
    },
    SafeDivS {
        lhs: u16,
        rhs: u16,
    },
    SafeRemS {
        lhs: u16,
        rhs: u16,
    },
    BitAnd {
        lhs: u16,
        rhs: u16,
    },
    BitOr {
        lhs: u16,
        rhs: u16,
    },
    BitXor {
        lhs: u16,
        rhs: u16,
    },
    Shl {
        lhs: u16,
        rhs: u16,
    },
    ShrU {
        lhs: u16,
        rhs: u16,
    },
    ShrS {
        lhs: u16,
        rhs: u16,
    },
    Rotl {
        lhs: u16,
        rhs: u16,
    },
    Eq {
        lhs: u16,
        rhs: u16,
    },
    LtS {
        lhs: u16,
        rhs: u16,
    },
    LeS {
        lhs: u16,
        rhs: u16,
    },
    Select {
        cond: u16,
        when_true: u16,
        when_false: u16,
    },
    MacroCall {
        macro_id: String,
        args: Vec<u16>,
    },
    EdgeCall {
        import_name: String,
        arg0: u16,
        arg1: u16,
    },
}

/// Structured, acyclic Typed-DAG genotype over `AtomOpV1` and a versioned
/// `LibrarySnapshotV1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenomeDagV1 {
    pub schema: String,
    pub species_id: String,
    pub nodes: Vec<AtomOpV1>,
    pub output_node: u16,
}

/// Reusable composite subgraph (*Molecule* or *Macromolecule*) promoted into a
/// finite epoch library snapshot (`R8`) with `LILO`-style signature metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacromoleculeDefV1 {
    pub macro_id: String,
    pub tier: String,
    pub arity: u8,
    pub lilo_signature: String,
    pub lilo_doc: String,
    pub nodes: Vec<AtomOpV1>,
    pub output_node: u16,
}

/// Finite, quota-bounded library snapshot of primitive atoms and promoted
/// composite macromolecules active during one ecosystem epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarySnapshotV1 {
    pub schema: String,
    pub epoch: u32,
    pub max_macros_quota: u32,
    pub macros: Vec<MacromoleculeDefV1>,
}

impl LibrarySnapshotV1 {
    #[must_use]
    pub fn primitive_epoch_zero() -> Self {
        Self {
            schema: LIBRARY_SNAPSHOT_SCHEMA.to_string(),
            epoch: 0,
            max_macros_quota: 16,
            macros: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<BTreeMap<&str, &MacromoleculeDefV1>, PolicyError> {
        if self.schema != LIBRARY_SNAPSHOT_SCHEMA {
            return Err(PolicyError::new(
                "unsupported-library-schema",
                format!("expected {LIBRARY_SNAPSHOT_SCHEMA}"),
            ));
        }
        if self.max_macros_quota as usize > MAX_LIBRARY_MACROS
            || self.macros.len() > self.max_macros_quota as usize
        {
            return Err(PolicyError::new(
                "library-quota-exceeded",
                "library snapshot exceeds configured macromolecule quota",
            ));
        }
        let mut index = BTreeMap::new();
        for mac in &self.macros {
            validate_identifier(&mac.macro_id, "macro_id")?;
            if mac.arity == 0 || mac.arity as usize > MAX_MACRO_ARITY {
                return Err(PolicyError::new(
                    "invalid-macro-arity",
                    format!(
                        "macro {} arity must be in 1..={MAX_MACRO_ARITY}",
                        mac.macro_id
                    ),
                ));
            }
            if mac.lilo_signature.trim().is_empty() || mac.lilo_doc.trim().is_empty() {
                return Err(PolicyError::new(
                    "missing-lilo-metadata",
                    format!("macro {} lacks LILO signature or doc", mac.macro_id),
                ));
            }
            if index.insert(mac.macro_id.as_str(), mac).is_some() {
                return Err(PolicyError::new(
                    "duplicate-macro-id",
                    format!("duplicate macro_id {}", mac.macro_id),
                ));
            }
            validate_node_list(&mac.nodes, mac.output_node, Some(mac.arity), &index, false)?;
        }
        Ok(index)
    }
}

/// Output of `#![no_std]` Typed-DAG -> WebAssembly Component Model emission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmittedComponentWasm {
    pub component_wasm_bytes: Vec<u8>,
    pub component_digest_hex: String,
    pub core_module_size_bytes: u32,
    pub core_code_size_bytes: u32,
    pub dag_node_count: u32,
    pub expanded_ssa_node_count: u32,
    pub linear_memory_pages: u32,
    pub imported_edges: Vec<String>,
    pub estimated_instruction_fuel: u64,
}

fn validate_identifier(value: &str, field: &str) -> Result<(), PolicyError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(PolicyError::new(
            "invalid-dag-identifier",
            format!("{field} must be 1..=64 ASCII identifier characters"),
        ));
    }
    Ok(())
}

fn child_indices(op: &AtomOpV1) -> Vec<u16> {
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

fn remap_op_children<F>(op: &AtomOpV1, mut map_idx: F) -> AtomOpV1
where
    F: FnMut(u16) -> u16,
{
    match op {
        AtomOpV1::ParamFirst => AtomOpV1::ParamFirst,
        AtomOpV1::ParamSecond => AtomOpV1::ParamSecond,
        AtomOpV1::MacroArg { index } => AtomOpV1::MacroArg { index: *index },
        AtomOpV1::Const { value } => AtomOpV1::Const { value: *value },
        AtomOpV1::Neg { arg } => AtomOpV1::Neg { arg: map_idx(*arg) },
        AtomOpV1::Abs { arg } => AtomOpV1::Abs { arg: map_idx(*arg) },
        AtomOpV1::Add { lhs, rhs } => AtomOpV1::Add {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Sub { lhs, rhs } => AtomOpV1::Sub {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Mul { lhs, rhs } => AtomOpV1::Mul {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Min { lhs, rhs } => AtomOpV1::Min {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Max { lhs, rhs } => AtomOpV1::Max {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Clamp { val, lo, hi } => AtomOpV1::Clamp {
            val: map_idx(*val),
            lo: map_idx(*lo),
            hi: map_idx(*hi),
        },
        AtomOpV1::SafeDivS { lhs, rhs } => AtomOpV1::SafeDivS {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::SafeRemS { lhs, rhs } => AtomOpV1::SafeRemS {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::BitAnd { lhs, rhs } => AtomOpV1::BitAnd {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::BitOr { lhs, rhs } => AtomOpV1::BitOr {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::BitXor { lhs, rhs } => AtomOpV1::BitXor {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Shl { lhs, rhs } => AtomOpV1::Shl {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::ShrU { lhs, rhs } => AtomOpV1::ShrU {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::ShrS { lhs, rhs } => AtomOpV1::ShrS {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Rotl { lhs, rhs } => AtomOpV1::Rotl {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Eq { lhs, rhs } => AtomOpV1::Eq {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::LtS { lhs, rhs } => AtomOpV1::LtS {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::LeS { lhs, rhs } => AtomOpV1::LeS {
            lhs: map_idx(*lhs),
            rhs: map_idx(*rhs),
        },
        AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } => AtomOpV1::Select {
            cond: map_idx(*cond),
            when_true: map_idx(*when_true),
            when_false: map_idx(*when_false),
        },
        AtomOpV1::MacroCall { macro_id, args } => AtomOpV1::MacroCall {
            macro_id: macro_id.clone(),
            args: args.iter().map(|a| map_idx(*a)).collect(),
        },
        AtomOpV1::EdgeCall {
            import_name,
            arg0,
            arg1,
        } => AtomOpV1::EdgeCall {
            import_name: import_name.clone(),
            arg0: map_idx(*arg0),
            arg1: map_idx(*arg1),
        },
    }
}

fn validate_node_list(
    nodes: &[AtomOpV1],
    output_node: u16,
    macro_arity: Option<u8>,
    known_macros: &BTreeMap<&str, &MacromoleculeDefV1>,
    allow_edges: bool,
) -> Result<(), PolicyError> {
    if nodes.is_empty() || nodes.len() > MAX_DAG_NODES {
        return Err(PolicyError::new(
            "invalid-dag-size",
            format!("DAG node count must be in 1..={MAX_DAG_NODES}"),
        ));
    }
    if usize::from(output_node) >= nodes.len() {
        return Err(PolicyError::new(
            "invalid-dag-output",
            "output_node index exceeds DAG node count",
        ));
    }
    let mut edge_imports = BTreeSet::new();
    for (idx, op) in nodes.iter().enumerate() {
        for child in child_indices(op) {
            if usize::from(child) >= idx {
                return Err(PolicyError::new(
                    "non-topological-dag-edge",
                    format!(
                        "node {idx} references non-preceding node {child} (cycle or forward ref)"
                    ),
                ));
            }
        }
        match op {
            AtomOpV1::ParamFirst | AtomOpV1::ParamSecond if macro_arity.is_some() => {
                return Err(PolicyError::new(
                    "invalid-macro-param",
                    "macromolecule body must reference MacroArg rather than top-level Param",
                ));
            }
            AtomOpV1::MacroArg { index } => match macro_arity {
                None => {
                    return Err(PolicyError::new(
                        "unexpected-macro-arg",
                        "top-level GenomeDagV1 cannot contain MacroArg",
                    ));
                }
                Some(arity) if *index >= arity => {
                    return Err(PolicyError::new(
                        "macro-arg-out-of-range",
                        format!("MacroArg index {index} exceeds macro arity {arity}"),
                    ));
                }
                Some(_) => {}
            },
            AtomOpV1::MacroCall { macro_id, args } => {
                let Some(def) = known_macros.get(macro_id.as_str()) else {
                    return Err(PolicyError::new(
                        "unknown-macromolecule",
                        format!("unknown macromolecule {macro_id}"),
                    ));
                };
                if args.len() != usize::from(def.arity) {
                    return Err(PolicyError::new(
                        "macro-arity-mismatch",
                        format!(
                            "macromolecule {macro_id} expects {} args, got {}",
                            def.arity,
                            args.len()
                        ),
                    ));
                }
            }
            AtomOpV1::EdgeCall { import_name, .. } => {
                if !allow_edges {
                    return Err(PolicyError::new(
                        "edge-call-forbidden-in-macro",
                        "macromolecule definitions must be pure zero-import subgraphs",
                    ));
                }
                validate_identifier(import_name, "edge.import_name")?;
                edge_imports.insert(import_name.as_str());
                if edge_imports.len() > MAX_EDGE_IMPORTS {
                    return Err(PolicyError::new(
                        "too-many-edge-imports",
                        "DAG exceeds maximum distinct WIT edge imports",
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl GenomeDagV1 {
    pub fn validate(&self, library: &LibrarySnapshotV1) -> Result<(), PolicyError> {
        if self.schema != GENOME_DAG_SCHEMA {
            return Err(PolicyError::new(
                "unsupported-genome-schema",
                format!("expected {GENOME_DAG_SCHEMA}"),
            ));
        }
        validate_identifier(&self.species_id, "species_id")?;
        let macros = library.validate()?;
        validate_node_list(&self.nodes, self.output_node, None, &macros, true)
    }
}

/// Evaluates a primitive binary or unary operation under exact Wasm32 `i32`
/// two's-complement semantics.
#[must_use]
pub fn eval_primitive_const(op: &AtomOpV1, vals: &[i32]) -> Option<i32> {
    let v = |idx: u16| vals[usize::from(idx)];
    Some(match op {
        AtomOpV1::Const { value } => *value,
        AtomOpV1::Neg { arg } => 0i32.wrapping_sub(v(*arg)),
        AtomOpV1::Abs { arg } => {
            let x = v(*arg);
            if x >= 0 { x } else { 0i32.wrapping_sub(x) }
        }
        AtomOpV1::Add { lhs, rhs } => v(*lhs).wrapping_add(v(*rhs)),
        AtomOpV1::Sub { lhs, rhs } => v(*lhs).wrapping_sub(v(*rhs)),
        AtomOpV1::Mul { lhs, rhs } => v(*lhs).wrapping_mul(v(*rhs)),
        AtomOpV1::Min { lhs, rhs } => v(*lhs).min(v(*rhs)),
        AtomOpV1::Max { lhs, rhs } => v(*lhs).max(v(*rhs)),
        AtomOpV1::Clamp { val, lo, hi } => {
            let x = v(*val);
            let l = v(*lo);
            let h = v(*hi);
            x.max(l).min(h)
        }
        AtomOpV1::SafeDivS { lhs, rhs } => {
            let a = v(*lhs);
            let b = v(*rhs);
            if b == 0 || (a == i32::MIN && b == -1) {
                0
            } else {
                a / b
            }
        }
        AtomOpV1::SafeRemS { lhs, rhs } => {
            let a = v(*lhs);
            let b = v(*rhs);
            if b == 0 || (a == i32::MIN && b == -1) {
                0
            } else {
                a % b
            }
        }
        AtomOpV1::BitAnd { lhs, rhs } => v(*lhs) & v(*rhs),
        AtomOpV1::BitOr { lhs, rhs } => v(*lhs) | v(*rhs),
        AtomOpV1::BitXor { lhs, rhs } => v(*lhs) ^ v(*rhs),
        AtomOpV1::Shl { lhs, rhs } => v(*lhs).wrapping_shl(v(*rhs) as u32),
        AtomOpV1::ShrU { lhs, rhs } => ((v(*lhs) as u32).wrapping_shr(v(*rhs) as u32)) as i32,
        AtomOpV1::ShrS { lhs, rhs } => v(*lhs).wrapping_shr(v(*rhs) as u32),
        AtomOpV1::Rotl { lhs, rhs } => (v(*lhs) as u32).rotate_left((v(*rhs) as u32) & 31) as i32,
        AtomOpV1::Eq { lhs, rhs } => i32::from(v(*lhs) == v(*rhs)),
        AtomOpV1::LtS { lhs, rhs } => i32::from(v(*lhs) < v(*rhs)),
        AtomOpV1::LeS { lhs, rhs } => i32::from(v(*lhs) <= v(*rhs)),
        AtomOpV1::Select {
            cond,
            when_true,
            when_false,
        } => {
            if v(*cond) != 0 {
                v(*when_true)
            } else {
                v(*when_false)
            }
        }
        AtomOpV1::ParamFirst
        | AtomOpV1::ParamSecond
        | AtomOpV1::MacroArg { .. }
        | AtomOpV1::MacroCall { .. }
        | AtomOpV1::EdgeCall { .. } => return None,
    })
}

/// Algebraic canonicalizer: folds constants, simplifies neutral identities,
/// deduplicates common subexpressions (CSE), and eliminates dead nodes.
pub fn canonicalize_genome(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
) -> Result<GenomeDagV1, PolicyError> {
    genome.validate(library)?;

    let mut simplified_nodes: Vec<AtomOpV1> = Vec::with_capacity(genome.nodes.len());
    let mut known_consts: Vec<Option<i32>> = Vec::with_capacity(genome.nodes.len());
    let mut cse_table: BTreeMap<AtomOpV1, u16> = BTreeMap::new();
    let mut old_to_new: Vec<u16> = Vec::with_capacity(genome.nodes.len());

    let intern = |op: AtomOpV1,
                  const_val: Option<i32>,
                  nodes: &mut Vec<AtomOpV1>,
                  consts: &mut Vec<Option<i32>>,
                  table: &mut BTreeMap<AtomOpV1, u16>|
     -> u16 {
        if !matches!(op, AtomOpV1::EdgeCall { .. }) {
            if let Some(&existing) = table.get(&op) {
                return existing;
            }
        }
        let idx = nodes.len() as u16;
        if !matches!(op, AtomOpV1::EdgeCall { .. }) {
            table.insert(op.clone(), idx);
        }
        nodes.push(op);
        consts.push(const_val);
        idx
    };

    for raw_op in &genome.nodes {
        let mut op = remap_op_children(raw_op, |c| old_to_new[usize::from(c)]);
        // Commutative operand ordering for canonical CSE.
        match &mut op {
            AtomOpV1::Add { lhs, rhs }
            | AtomOpV1::Mul { lhs, rhs }
            | AtomOpV1::Min { lhs, rhs }
            | AtomOpV1::Max { lhs, rhs }
            | AtomOpV1::BitAnd { lhs, rhs }
            | AtomOpV1::BitOr { lhs, rhs }
            | AtomOpV1::BitXor { lhs, rhs }
            | AtomOpV1::Eq { lhs, rhs } => {
                if *lhs > *rhs {
                    core::mem::swap(lhs, rhs);
                }
            }
            _ => {}
        }

        // Algebraic neutral/annihilator rules.
        let alias_target: Option<u16> = match &op {
            AtomOpV1::Add { lhs, rhs } if known_consts[usize::from(*lhs)] == Some(0) => Some(*rhs),
            AtomOpV1::Add { lhs, rhs } if known_consts[usize::from(*rhs)] == Some(0) => Some(*lhs),
            AtomOpV1::Sub { lhs, rhs } if known_consts[usize::from(*rhs)] == Some(0) => Some(*lhs),
            AtomOpV1::Mul { lhs, rhs } if known_consts[usize::from(*lhs)] == Some(1) => Some(*rhs),
            AtomOpV1::Mul { lhs, rhs } if known_consts[usize::from(*rhs)] == Some(1) => Some(*lhs),
            AtomOpV1::Min { lhs, rhs } | AtomOpV1::Max { lhs, rhs } if lhs == rhs => Some(*lhs),
            AtomOpV1::BitOr { lhs, rhs } | AtomOpV1::BitXor { lhs, rhs }
                if known_consts[usize::from(*lhs)] == Some(0) =>
            {
                Some(*rhs)
            }
            AtomOpV1::BitOr { lhs, rhs } | AtomOpV1::BitXor { lhs, rhs }
                if known_consts[usize::from(*rhs)] == Some(0) =>
            {
                Some(*lhs)
            }
            AtomOpV1::Select {
                when_true,
                when_false,
                ..
            } if when_true == when_false => Some(*when_true),
            AtomOpV1::Select {
                cond,
                when_true,
                when_false,
            } if known_consts[usize::from(*cond)].is_some() => {
                if known_consts[usize::from(*cond)] != Some(0) {
                    Some(*when_true)
                } else {
                    Some(*when_false)
                }
            }
            _ => None,
        };

        if let Some(existing_idx) = alias_target {
            old_to_new.push(existing_idx);
            continue;
        }

        // Constant folding when all children have known constant values.
        let children = child_indices(&op);
        let all_const = !matches!(
            op,
            AtomOpV1::ParamFirst
                | AtomOpV1::ParamSecond
                | AtomOpV1::MacroArg { .. }
                | AtomOpV1::MacroCall { .. }
                | AtomOpV1::EdgeCall { .. }
        ) && children
            .iter()
            .all(|c| known_consts[usize::from(*c)].is_some());

        if all_const {
            let dense_vals: Vec<i32> = known_consts.iter().map(|c| c.unwrap_or(0)).collect();
            if let Some(folded) = eval_primitive_const(&op, &dense_vals) {
                let new_idx = intern(
                    AtomOpV1::Const { value: folded },
                    Some(folded),
                    &mut simplified_nodes,
                    &mut known_consts,
                    &mut cse_table,
                );
                old_to_new.push(new_idx);
                continue;
            }
        }

        let new_idx = intern(
            op,
            None,
            &mut simplified_nodes,
            &mut known_consts,
            &mut cse_table,
        );
        old_to_new.push(new_idx);
    }

    let mapped_output = old_to_new[usize::from(genome.output_node)];

    // Dead-node elimination backward from `mapped_output` (preserving `EdgeCall` nodes if reachable).
    let mut live = vec![false; simplified_nodes.len()];
    live[usize::from(mapped_output)] = true;
    for idx in (0..=usize::from(mapped_output)).rev() {
        if live[idx] {
            for child in child_indices(&simplified_nodes[idx]) {
                live[usize::from(child)] = true;
            }
        }
    }

    let mut compact_nodes = Vec::new();
    let mut compact_map = vec![0u16; simplified_nodes.len()];
    for (idx, op) in simplified_nodes.iter().enumerate() {
        if live[idx] {
            let remapped = remap_op_children(op, |c| compact_map[usize::from(c)]);
            compact_map[idx] = compact_nodes.len() as u16;
            compact_nodes.push(remapped);
        }
    }

    Ok(GenomeDagV1 {
        schema: GENOME_DAG_SCHEMA.to_string(),
        species_id: genome.species_id.clone(),
        nodes: compact_nodes,
        output_node: compact_map[usize::from(mapped_output)],
    })
}

/// Expands all `MacroCall` nodes from `library` into a flat, CSE-deduplicated
/// primitive+edge DAG ready for direct Core Wasm SSA codegen or evaluation.
pub fn expand_macros(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
) -> Result<(Vec<AtomOpV1>, u16), PolicyError> {
    genome.validate(library)?;
    let macros = library.validate()?;
    let mut out_nodes: Vec<AtomOpV1> = Vec::new();
    let mut cse: BTreeMap<AtomOpV1, u16> = BTreeMap::new();

    fn emit_op(
        op: AtomOpV1,
        out_nodes: &mut Vec<AtomOpV1>,
        cse: &mut BTreeMap<AtomOpV1, u16>,
    ) -> Result<u16, PolicyError> {
        if !matches!(op, AtomOpV1::EdgeCall { .. }) {
            if let Some(&idx) = cse.get(&op) {
                return Ok(idx);
            }
        }
        if out_nodes.len() >= MAX_EXPANDED_NODES {
            return Err(PolicyError::new(
                "expanded-dag-too-large",
                "expanded macromolecule DAG exceeded MAX_EXPANDED_NODES",
            ));
        }
        let idx = out_nodes.len() as u16;
        if !matches!(op, AtomOpV1::EdgeCall { .. }) {
            cse.insert(op.clone(), idx);
        }
        out_nodes.push(op);
        Ok(idx)
    }

    fn expand_list(
        nodes: &[AtomOpV1],
        output_node: u16,
        bound_args: Option<&[u16]>,
        macros: &BTreeMap<&str, &MacromoleculeDefV1>,
        depth: usize,
        out_nodes: &mut Vec<AtomOpV1>,
        cse: &mut BTreeMap<AtomOpV1, u16>,
    ) -> Result<u16, PolicyError> {
        if depth > MAX_MACRO_DEPTH {
            return Err(PolicyError::new(
                "macro-recursion-depth-exceeded",
                "macromolecule nesting exceeded MAX_MACRO_DEPTH",
            ));
        }
        let mut local_map = Vec::with_capacity(nodes.len());
        for op in nodes {
            let mapped = remap_op_children(op, |c| local_map[usize::from(c)]);
            let produced = match mapped {
                AtomOpV1::MacroArg { index } => {
                    let args = bound_args.ok_or_else(|| {
                        PolicyError::new("unexpected-macro-arg", "unbound MacroArg")
                    })?;
                    args[usize::from(index)]
                }
                AtomOpV1::MacroCall { macro_id, args } => {
                    let def = macros.get(macro_id.as_str()).ok_or_else(|| {
                        PolicyError::new(
                            "unknown-macromolecule",
                            format!("unknown macro {macro_id}"),
                        )
                    })?;
                    expand_list(
                        &def.nodes,
                        def.output_node,
                        Some(&args),
                        macros,
                        depth + 1,
                        out_nodes,
                        cse,
                    )?
                }
                other => emit_op(other, out_nodes, cse)?,
            };
            local_map.push(produced);
        }
        Ok(local_map[usize::from(output_node)])
    }

    let final_idx = expand_list(
        &genome.nodes,
        genome.output_node,
        None,
        &macros,
        0,
        &mut out_nodes,
        &mut cse,
    )?;
    Ok((out_nodes, final_idx))
}

/// Evaluates `genome` in `#![no_std]` Rust with exact Wasm32 `i32` semantics.
pub fn eval_genome(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
    first: i32,
    second: i32,
    edge_oracle: Option<&dyn Fn(&str, i32, i32) -> Result<i32, PolicyError>>,
) -> Result<i32, PolicyError> {
    let (expanded, out_idx) = expand_macros(genome, library)?;
    let mut vals = Vec::with_capacity(expanded.len());
    for op in &expanded {
        let val = match op {
            AtomOpV1::ParamFirst => first,
            AtomOpV1::ParamSecond => second,
            AtomOpV1::EdgeCall {
                import_name,
                arg0,
                arg1,
            } => {
                let oracle = edge_oracle.ok_or_else(|| {
                    PolicyError::new(
                        "missing-edge-oracle",
                        format!("cannot evaluate EdgeCall {import_name} without an edge oracle"),
                    )
                })?;
                oracle(
                    import_name,
                    vals[usize::from(*arg0)],
                    vals[usize::from(*arg1)],
                )?
            }
            other => eval_primitive_const(other, &vals).ok_or_else(|| {
                PolicyError::new("unexpanded-dag-op", "unexpected unexpanded op during eval")
            })?,
        };
        vals.push(val);
    }
    Ok(vals[usize::from(out_idx)])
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

fn push_i32_leb(buf: &mut Vec<u8>, mut value: i32) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if done {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn push_name(buf: &mut Vec<u8>, name: &str) {
    push_u32_leb(buf, name.len() as u32);
    buf.extend_from_slice(name.as_bytes());
}

fn push_section(buf: &mut Vec<u8>, section_id: u8, payload: &[u8]) {
    buf.push(section_id);
    push_u32_leb(buf, payload.len() as u32);
    buf.extend_from_slice(payload);
}

fn emit_local_get(code: &mut Vec<u8>, local_idx: u32) {
    code.push(0x20); // local.get
    push_u32_leb(code, local_idx);
}

fn emit_local_set(code: &mut Vec<u8>, local_idx: u32) {
    code.push(0x21); // local.set
    push_u32_leb(code, local_idx);
}

fn emit_i32_const(code: &mut Vec<u8>, value: i32) {
    code.push(0x41); // i32.const
    push_i32_leb(code, value);
}

/// Deterministically compiles a `GenomeDagV1` directly into a standalone
/// WebAssembly Component Model (`.wasm`) binary (`\0asm\x0d\0\x01\0`)
/// conforming to `s32-pair-to-s32@1` (`(param "first" s32) (param "second" s32)
/// (result s32)`).
pub fn compile_genome_to_component_wasm(
    genome: &GenomeDagV1,
    library: &LibrarySnapshotV1,
    export_name: &str,
) -> Result<EmittedComponentWasm, PolicyError> {
    validate_identifier(export_name, "export_name")?;
    let (expanded, out_idx) = expand_macros(genome, library)?;

    // Collect deterministic unique ordered WIT edge imports (empty for pure zero-import isotopes).
    let mut imported_edges = Vec::<String>::new();
    let mut edge_to_idx = BTreeMap::<String, u32>::new();
    for op in &expanded {
        if let AtomOpV1::EdgeCall { import_name, .. } = op {
            if !edge_to_idx.contains_key(import_name) {
                let idx = imported_edges.len() as u32;
                imported_edges.push(import_name.clone());
                edge_to_idx.insert(import_name.clone(), idx);
            }
        }
    }
    let num_imports = imported_edges.len() as u32;

    // Locals layout in Core Wasm function:
    //   local 0: param `first` (i32)
    //   local 1: param `second` (i32)
    //   locals 2..(2 + expanded.len() - 1): SSA slot for each expanded DAG node
    let slot_of = |node_idx: u16| -> u32 { 2 + u32::from(node_idx) };

    let mut body_insns = Vec::with_capacity(expanded.len() * 10 + 16);
    let mut instruction_fuel_est: u64 = 4; // function entry/return overhead

    for (idx, op) in expanded.iter().enumerate() {
        let target_slot = 2 + (idx as u32);
        match op {
            AtomOpV1::ParamFirst => {
                emit_local_get(&mut body_insns, 0);
                instruction_fuel_est += 2;
            }
            AtomOpV1::ParamSecond => {
                emit_local_get(&mut body_insns, 1);
                instruction_fuel_est += 2;
            }
            AtomOpV1::Const { value } => {
                emit_i32_const(&mut body_insns, *value);
                instruction_fuel_est += 2;
            }
            AtomOpV1::Neg { arg } => {
                emit_i32_const(&mut body_insns, 0);
                emit_local_get(&mut body_insns, slot_of(*arg));
                body_insns.push(0x6b); // i32.sub
                instruction_fuel_est += 4;
            }
            AtomOpV1::Abs { arg } => {
                let s = slot_of(*arg);
                // select(x, 0 - x, x >= 0)
                emit_local_get(&mut body_insns, s);
                emit_i32_const(&mut body_insns, 0);
                emit_local_get(&mut body_insns, s);
                body_insns.push(0x6b); // i32.sub -> -x
                emit_local_get(&mut body_insns, s);
                emit_i32_const(&mut body_insns, 0);
                body_insns.push(0x4e); // i32.ge_s
                body_insns.push(0x1b); // select
                instruction_fuel_est += 9;
            }
            AtomOpV1::Add { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x6a); // i32.add
                instruction_fuel_est += 4;
            }
            AtomOpV1::Sub { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x6b); // i32.sub
                instruction_fuel_est += 4;
            }
            AtomOpV1::Mul { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x6c); // i32.mul
                instruction_fuel_est += 5;
            }
            AtomOpV1::Min { lhs, rhs } => {
                let a = slot_of(*lhs);
                let b = slot_of(*rhs);
                emit_local_get(&mut body_insns, a);
                emit_local_get(&mut body_insns, b);
                emit_local_get(&mut body_insns, a);
                emit_local_get(&mut body_insns, b);
                body_insns.push(0x48); // i32.lt_s
                body_insns.push(0x1b); // select
                instruction_fuel_est += 7;
            }
            AtomOpV1::Max { lhs, rhs } => {
                let a = slot_of(*lhs);
                let b = slot_of(*rhs);
                emit_local_get(&mut body_insns, a);
                emit_local_get(&mut body_insns, b);
                emit_local_get(&mut body_insns, a);
                emit_local_get(&mut body_insns, b);
                body_insns.push(0x4a); // i32.gt_s
                body_insns.push(0x1b); // select
                instruction_fuel_est += 7;
            }
            AtomOpV1::Clamp { val, lo, hi } => {
                // max(val, lo) into target_slot temporarily, then min(target_slot, hi)
                let v = slot_of(*val);
                let l = slot_of(*lo);
                let h = slot_of(*hi);
                emit_local_get(&mut body_insns, v);
                emit_local_get(&mut body_insns, l);
                emit_local_get(&mut body_insns, v);
                emit_local_get(&mut body_insns, l);
                body_insns.push(0x4a); // i32.gt_s
                body_insns.push(0x1b); // select -> max(val, lo)
                emit_local_set(&mut body_insns, target_slot);
                emit_local_get(&mut body_insns, target_slot);
                emit_local_get(&mut body_insns, h);
                emit_local_get(&mut body_insns, target_slot);
                emit_local_get(&mut body_insns, h);
                body_insns.push(0x48); // i32.lt_s
                body_insns.push(0x1b); // select -> min(max(val, lo), hi)
                instruction_fuel_est += 14;
            }
            AtomOpV1::SafeDivS { lhs, rhs } | AtomOpV1::SafeRemS { lhs, rhs } => {
                // Total trap-free signed div/rem:
                // if (rhs == 0) | ((lhs == i32::MIN) & (rhs == -1)) { 0 } else { lhs op rhs }
                let a = slot_of(*lhs);
                let b = slot_of(*rhs);
                emit_local_get(&mut body_insns, b);
                body_insns.push(0x45); // i32.eqz
                emit_local_get(&mut body_insns, a);
                emit_i32_const(&mut body_insns, i32::MIN);
                body_insns.push(0x46); // i32.eq
                emit_local_get(&mut body_insns, b);
                emit_i32_const(&mut body_insns, -1);
                body_insns.push(0x46); // i32.eq
                body_insns.push(0x71); // i32.and
                body_insns.push(0x72); // i32.or
                body_insns.push(0x04); // if (result i32)
                body_insns.push(0x7f);
                emit_i32_const(&mut body_insns, 0);
                body_insns.push(0x05); // else
                emit_local_get(&mut body_insns, a);
                emit_local_get(&mut body_insns, b);
                body_insns.push(if matches!(op, AtomOpV1::SafeDivS { .. }) {
                    0x6d // i32.div_s
                } else {
                    0x6f // i32.rem_s
                });
                body_insns.push(0x0b); // end
                instruction_fuel_est += 16;
            }
            AtomOpV1::BitAnd { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x71); // i32.and
                instruction_fuel_est += 4;
            }
            AtomOpV1::BitOr { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x72); // i32.or
                instruction_fuel_est += 4;
            }
            AtomOpV1::BitXor { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x73); // i32.xor
                instruction_fuel_est += 4;
            }
            AtomOpV1::Shl { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x74); // i32.shl
                instruction_fuel_est += 4;
            }
            AtomOpV1::ShrS { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x75); // i32.shr_s
                instruction_fuel_est += 4;
            }
            AtomOpV1::ShrU { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x76); // i32.shr_u
                instruction_fuel_est += 4;
            }
            AtomOpV1::Rotl { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x77); // i32.rotl
                instruction_fuel_est += 4;
            }
            AtomOpV1::Eq { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x46); // i32.eq
                instruction_fuel_est += 4;
            }
            AtomOpV1::LtS { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x48); // i32.lt_s
                instruction_fuel_est += 4;
            }
            AtomOpV1::LeS { lhs, rhs } => {
                emit_local_get(&mut body_insns, slot_of(*lhs));
                emit_local_get(&mut body_insns, slot_of(*rhs));
                body_insns.push(0x4c); // i32.le_s
                instruction_fuel_est += 4;
            }
            AtomOpV1::Select {
                cond,
                when_true,
                when_false,
            } => {
                emit_local_get(&mut body_insns, slot_of(*when_true));
                emit_local_get(&mut body_insns, slot_of(*when_false));
                emit_local_get(&mut body_insns, slot_of(*cond));
                body_insns.push(0x1b); // select
                instruction_fuel_est += 5;
            }
            AtomOpV1::EdgeCall {
                import_name,
                arg0,
                arg1,
            } => {
                let fn_idx = edge_to_idx[import_name];
                emit_local_get(&mut body_insns, slot_of(*arg0));
                emit_local_get(&mut body_insns, slot_of(*arg1));
                body_insns.push(0x10); // call
                push_u32_leb(&mut body_insns, fn_idx);
                instruction_fuel_est += 18;
            }
            AtomOpV1::MacroArg { .. } | AtomOpV1::MacroCall { .. } => {
                return Err(PolicyError::new(
                    "unexpanded-macro-in-codegen",
                    "internal error: MacroCall survived expand_macros",
                ));
            }
        }
        emit_local_set(&mut body_insns, target_slot);
    }

    // Push final output SSA local onto stack and end function (`0x0b`).
    emit_local_get(&mut body_insns, slot_of(out_idx));
    body_insns.push(0x0b);

    // Build Core Wasm Module (`\0asm\x01\0\0\0`).
    let mut core_module = Vec::with_capacity(body_insns.len() + 64);
    core_module.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    // Core Type section (id 1): 1 func type `(param i32 i32) (result i32)`
    let core_type_sec = [0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f];
    push_section(&mut core_module, 0x01, &core_type_sec);

    // Optional Core Import section (id 2): `(import "" "<edge>" (func (type 0)))`
    if num_imports > 0 {
        let mut import_sec = Vec::new();
        push_u32_leb(&mut import_sec, num_imports);
        for edge_name in &imported_edges {
            push_name(&mut import_sec, ""); // module ""
            push_name(&mut import_sec, edge_name);
            import_sec.push(0x00); // kind: func
            push_u32_leb(&mut import_sec, 0); // type index 0
        }
        push_section(&mut core_module, 0x02, &import_sec);
    }

    // Core Function section (id 3): 1 defined function with type index 0
    push_section(&mut core_module, 0x03, &[0x01, 0x00]);

    // Core Export section (id 7): export `<export_name>` -> func `num_imports`
    let mut core_export_sec = Vec::new();
    push_u32_leb(&mut core_export_sec, 1);
    push_name(&mut core_export_sec, export_name);
    core_export_sec.push(0x00); // kind: func
    push_u32_leb(&mut core_export_sec, num_imports);
    push_section(&mut core_module, 0x07, &core_export_sec);

    // Core Code section (id 10): 1 function body with `expanded.len()` i32 locals
    let mut func_body = Vec::with_capacity(body_insns.len() + 8);
    push_u32_leb(&mut func_body, 1); // 1 local declaration group
    push_u32_leb(&mut func_body, expanded.len() as u32);
    func_body.push(0x7f); // valtype i32
    func_body.extend_from_slice(&body_insns);

    let core_code_size_bytes = func_body.len() as u32;
    let mut code_sec = Vec::with_capacity(func_body.len() + 6);
    push_u32_leb(&mut code_sec, 1); // 1 function body
    push_u32_leb(&mut code_sec, func_body.len() as u32);
    code_sec.extend_from_slice(&func_body);
    push_section(&mut core_module, 0x0a, &code_sec);

    let core_module_size_bytes = core_module.len() as u32;

    // Wrap inside WebAssembly Component Model binary (`\0asm\x0d\0\x01\0`).
    let mut component = Vec::with_capacity(core_module.len() + 128);
    component.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

    // Component Type Section (0x07): type 0 = `(func (param "first" s32) (param "second" s32) (result s32))`
    let mut comp_type_sec = Vec::new();
    push_u32_leb(&mut comp_type_sec, 1); // 1 type
    comp_type_sec.push(0x40); // component func type
    push_u32_leb(&mut comp_type_sec, 2); // 2 params
    push_name(&mut comp_type_sec, "first");
    comp_type_sec.push(0x7a); // s32
    push_name(&mut comp_type_sec, "second");
    comp_type_sec.push(0x7a); // s32
    comp_type_sec.push(0x00); // single unnamed result
    comp_type_sec.push(0x7a); // s32
    push_section(&mut component, 0x07, &comp_type_sec);

    if num_imports > 0 {
        // Component Import Section (0x0a): import each edge as `(func (type 0))` -> comp func 0..K-1
        let mut comp_imp_sec = Vec::new();
        push_u32_leb(&mut comp_imp_sec, num_imports);
        for edge_name in &imported_edges {
            comp_imp_sec.push(0x00); // ComponentExternName::Kebab
            push_name(&mut comp_imp_sec, edge_name);
            comp_imp_sec.push(0x01); // ComponentTypeRef::Func
            push_u32_leb(&mut comp_imp_sec, 0); // type index 0
        }
        push_section(&mut component, 0x0a, &comp_imp_sec);

        // Canonical Function Section (0x08): `canon lower` each imported comp func -> core func 0..K-1
        let mut canon_lower_sec = Vec::new();
        push_u32_leb(&mut canon_lower_sec, num_imports);
        for idx in 0..num_imports {
            canon_lower_sec.push(0x01); // Canon::Lower
            canon_lower_sec.push(0x00); // kind: func
            push_u32_leb(&mut canon_lower_sec, idx); // comp func index
            push_u32_leb(&mut canon_lower_sec, 0); // 0 canon options
        }
        push_section(&mut component, 0x08, &canon_lower_sec);
    }

    // Core Module Section (0x01): embed `core_module` inline as core module 0
    push_section(&mut component, 0x01, &core_module);

    // Core Instance Section (0x02)
    let target_core_instance_idx: u32;
    let mut core_inst_sec = Vec::new();
    if num_imports == 0 {
        push_u32_leb(&mut core_inst_sec, 1); // 1 core instance
        core_inst_sec.push(0x00); // Instantiate
        push_u32_leb(&mut core_inst_sec, 0); // module 0
        push_u32_leb(&mut core_inst_sec, 0); // 0 args
        target_core_instance_idx = 0;
    } else {
        push_u32_leb(&mut core_inst_sec, 2); // 2 core instances
        // core instance 0: FromExports of lowered core funcs 0..K-1
        core_inst_sec.push(0x01); // FromExports
        push_u32_leb(&mut core_inst_sec, num_imports);
        for (idx, edge_name) in imported_edges.iter().enumerate() {
            push_name(&mut core_inst_sec, edge_name);
            core_inst_sec.push(0x00); // ExportKind::Func
            push_u32_leb(&mut core_inst_sec, idx as u32);
        }
        // core instance 1: Instantiate module 0 with ("" -> instance 0)
        core_inst_sec.push(0x00); // Instantiate
        push_u32_leb(&mut core_inst_sec, 0); // module 0
        push_u32_leb(&mut core_inst_sec, 1); // 1 arg
        push_name(&mut core_inst_sec, ""); // arg name ""
        core_inst_sec.push(0x12); // InstantiationArgKind::Instance
        push_u32_leb(&mut core_inst_sec, 0); // core instance 0
        target_core_instance_idx = 1;
    }
    push_section(&mut component, 0x02, &core_inst_sec);

    // Component Alias Section (0x06): alias core instance export `<export_name>` -> core func `num_imports`
    let mut alias_sec = Vec::new();
    push_u32_leb(&mut alias_sec, 1);
    alias_sec.push(0x00); // Core sort
    alias_sec.push(0x00); // Core func
    alias_sec.push(0x01); // AliasTarget::CoreInstanceExport
    push_u32_leb(&mut alias_sec, target_core_instance_idx);
    push_name(&mut alias_sec, export_name);
    push_section(&mut component, 0x06, &alias_sec);

    // Canonical Function Section (0x08): `canon lift` core func `num_imports` with type 0 -> comp func `num_imports`
    let mut canon_lift_sec = Vec::new();
    push_u32_leb(&mut canon_lift_sec, 1);
    canon_lift_sec.push(0x00); // Canon::Lift
    canon_lift_sec.push(0x00); // core func sort
    push_u32_leb(&mut canon_lift_sec, num_imports); // core func index
    push_u32_leb(&mut canon_lift_sec, 0); // 0 options
    push_u32_leb(&mut canon_lift_sec, 0); // type index 0
    push_section(&mut component, 0x08, &canon_lift_sec);

    // Component Export Section (0x0b): export `<export_name>` -> comp func `num_imports`
    let mut comp_exp_sec = Vec::new();
    push_u32_leb(&mut comp_exp_sec, 1);
    comp_exp_sec.push(0x00); // ComponentExternName::Kebab
    push_name(&mut comp_exp_sec, export_name);
    comp_exp_sec.push(0x01); // ComponentExternalKind::Func
    push_u32_leb(&mut comp_exp_sec, num_imports);
    comp_exp_sec.push(0x00); // ty: None
    push_section(&mut component, 0x0b, &comp_exp_sec);

    let component_digest_hex = hex_sha256(&component);

    Ok(EmittedComponentWasm {
        component_wasm_bytes: component,
        component_digest_hex,
        core_module_size_bytes,
        core_code_size_bytes,
        dag_node_count: genome.nodes.len() as u32,
        expanded_ssa_node_count: expanded.len() as u32,
        linear_memory_pages: 0,
        imported_edges,
        estimated_instruction_fuel: instruction_fuel_est,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizer_eliminates_dead_nodes_and_folds_identities() {
        let lib = LibrarySnapshotV1::primitive_epoch_zero();
        // Raw DAG: x + 0 + (2 * 3) with a dead node (y * 99)
        let raw = GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "test-species".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,             // 0: x
                AtomOpV1::ParamSecond,            // 1: y (dead)
                AtomOpV1::Const { value: 0 },     // 2: 0
                AtomOpV1::Add { lhs: 0, rhs: 2 }, // 3: x + 0 -> x
                AtomOpV1::Const { value: 2 },     // 4: 2
                AtomOpV1::Const { value: 3 },     // 5: 3
                AtomOpV1::Mul { lhs: 4, rhs: 5 }, // 6: 6
                AtomOpV1::Const { value: 99 },    // 7: dead
                AtomOpV1::Mul { lhs: 1, rhs: 7 }, // 8: dead
                AtomOpV1::Add { lhs: 3, rhs: 6 }, // 9: x + 6
            ],
            output_node: 9,
        };
        let canon = canonicalize_genome(&raw, &lib).unwrap();
        assert_eq!(canon.nodes.len(), 3); // ParamFirst, Const(6), Add
        assert_eq!(eval_genome(&canon, &lib, 11, -500, None).unwrap(), 17);
    }

    #[test]
    fn emits_valid_component_header_and_expands_macromolecules_deterministically() {
        let lib = LibrarySnapshotV1 {
            schema: LIBRARY_SNAPSHOT_SCHEMA.to_string(),
            epoch: 1,
            max_macros_quota: 8,
            macros: vec![MacromoleculeDefV1 {
                macro_id: "abs_diff".to_string(),
                tier: "molecule".to_string(),
                arity: 2,
                lilo_signature: "fn abs_diff(a: s32, b: s32) -> s32".to_string(),
                lilo_doc: "Absolute signed difference |a - b|".to_string(),
                nodes: vec![
                    AtomOpV1::MacroArg { index: 0 },
                    AtomOpV1::MacroArg { index: 1 },
                    AtomOpV1::Sub { lhs: 0, rhs: 1 },
                    AtomOpV1::Abs { arg: 2 },
                ],
                output_node: 3,
            }],
        };
        let genome = GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "huber-test".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,
                AtomOpV1::ParamSecond,
                AtomOpV1::MacroCall {
                    macro_id: "abs_diff".to_string(),
                    args: vec![0, 1],
                },
            ],
            output_node: 2,
        };
        assert_eq!(eval_genome(&genome, &lib, -10, 25, None).unwrap(), 35);
        let emitted = compile_genome_to_component_wasm(&genome, &lib, "invoke").unwrap();
        assert_eq!(&emitted.component_wasm_bytes[..8], b"\0asm\x0d\0\x01\0");
        assert_eq!(emitted.dag_node_count, 3);
        assert_eq!(emitted.expanded_ssa_node_count, 4);
        assert_eq!(emitted.linear_memory_pages, 0);
        assert!(emitted.imported_edges.is_empty());
    }

    #[test]
    fn total_division_and_remainder_never_trap_on_zero_or_min_overflow() {
        let lib = LibrarySnapshotV1::primitive_epoch_zero();
        let div_genome = GenomeDagV1 {
            schema: GENOME_DAG_SCHEMA.to_string(),
            species_id: "safe-div".to_string(),
            nodes: vec![
                AtomOpV1::ParamFirst,
                AtomOpV1::ParamSecond,
                AtomOpV1::SafeDivS { lhs: 0, rhs: 1 },
            ],
            output_node: 2,
        };
        assert_eq!(eval_genome(&div_genome, &lib, 42, 0, None).unwrap(), 0);
        assert_eq!(
            eval_genome(&div_genome, &lib, i32::MIN, -1, None).unwrap(),
            0
        );
        assert_eq!(eval_genome(&div_genome, &lib, -42, 6, None).unwrap(), -7);
    }
}
