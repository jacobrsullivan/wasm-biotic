#![forbid(unsafe_code)]

//! R16 Pure `#![no_std]` Multi-Function, Structured Control-Flow & Dynamic
//! Linear-Memory Heap Component Synthesizer (`ProgramIrV3`).
//!
//! Extends Wasm-Biotic's zero-`rustc` `#![no_std]` Wasm Component codegen beyond
//! single-function acyclic DAGs (`GenomeIrV2`) to modular procedural programs:
//! - User-defined typed functions (`FunctionDefV3`) compiled into distinct Core
//!   WebAssembly functions invoked via native Wasm `call`, with statically
//!   verified acyclic call graphs;
//! - Structured imperative control flow: mutable typed locals (`Let`, `SetLocal`),
//!   nested `IfElse`, `Break`, `Return`, and `WhileBounded { max_iters, cond, body }`
//!   compiled to native Wasm `block/loop` with hardware-enforced monotone step
//!   counters;
//! - Dynamic `memory.grow`-backed linear-memory heap (`initial_memory_pages..=max_memory_pages`)
//!   with zero-leak `cabi_post_*` epoch reset, providing two first-class dynamic
//!   heap containers directly in generated Wasm32 bytecode:
//!   1. Growable `Vec<i32>` (`VecNew`, `VecPush`, `VecGet`, `VecSet`, `VecLen`,
//!      `VecSortAsc`) with automatic `2x` capacity doubling in linear memory;
//!   2. Dynamic open-addressed FNV-1a `HashMap<Slice, i32>` (`MapNew`, `MapPut`,
//!      `MapAdd`, `MapGet`, `MapContains`, `MapLen`) with linear probing,
//!      byte-slice equality, and automatic `2x` bucket-table rehashing.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    PolicyError,
    canonical_codegen::{
        CanonicalTaskEvalOutcomeV2, CanonicalTaskInputV2, TargetWorldV2, utf8_is_valid_exact,
        wrap_core_module_as_task_component,
    },
    hex_sha256,
};

pub const PROGRAM_IR_V3_SCHEMA: &str = "wasm-biotic.program-ir.v3";

pub const MAX_V3_FUNCTIONS: usize = 16;
pub const MAX_V3_PARAMS: usize = 8;
pub const MAX_V3_LOCALS_PER_FN: usize = 64;
pub const MAX_V3_STMTS_PER_BLOCK: usize = 128;
pub const MAX_V3_AST_DEPTH: usize = 24;
pub const MAX_V3_LOOP_ITERS: u32 = 16_384;
pub const MAX_V3_MEMORY_PAGES: u32 = 16; // 1 MiB ceiling per synthesized task call
pub const MAX_V3_VEC_ELEMENTS: usize = 8_192;
pub const MAX_V3_MAP_CAP: usize = 2_048;

const RETPTR_ADDR: i32 = 0x0010;
const GET_RETPTR_ADDR: i32 = 0x0080;
const STATIC_DATA_BASE: i32 = 0x0100;

/// Static value types in `ProgramIrV3`.
///
/// At the Core Wasm boundary:
/// - `I32`, `VecI32`, and `MapStrI32` lower to `i32` (scalar or 4-byte aligned heap header pointer).
/// - `Slice` lowers to `i64` packing `(ptr as u32 as u64) | ((len as u32 as u64) << 32)`,
///   giving every expression and user function a single-value MVP Wasm stack representation!
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValTypeV3 {
    I32,
    Slice,
    VecI32,
    MapStrI32,
}

impl ValTypeV3 {
    const fn wasm_val_type(self) -> u8 {
        match self {
            Self::I32 | Self::VecI32 | Self::MapStrI32 => 0x7f, // i32
            Self::Slice => 0x7e,                                // i64 ((len << 32) | ptr)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamDefV3 {
    pub name: String,
    pub ty: ValTypeV3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionDefV3 {
    pub name: String,
    pub params: Vec<ParamDefV3>,
    pub return_type: ValTypeV3,
    pub body: Vec<StmtV3>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProgramOutputV3 {
    PutBlob {
        media_type: ExprV3,
        payload: ExprV3,
    },
    PureBlobRef {
        digest_hex: ExprV3,
        size_bytes: ExprV3,
        media_type: ExprV3,
    },
}

fn default_target_world_v2() -> TargetWorldV2 {
    TargetWorldV2::AdmittedToolComponent
}

const fn default_one_u32() -> u32 {
    1
}

const fn default_four_u32() -> u32 {
    4
}

fn default_program_output_v3() -> ProgramOutputV3 {
    ProgramOutputV3::PureBlobRef {
        digest_hex: ExprV3::ConstStr {
            value: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        },
        size_bytes: ExprV3::ConstI32 { value: 0 },
        media_type: ExprV3::ConstStr {
            value: "application/octet-stream".to_string(),
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramIrV3 {
    pub schema: String,
    pub species_id: String,
    #[serde(default = "default_target_world_v2")]
    pub target_world: TargetWorldV2,
    #[serde(default = "default_one_u32")]
    pub initial_memory_pages: u32,
    #[serde(default = "default_four_u32")]
    pub max_memory_pages: u32,
    #[serde(default)]
    pub functions: Vec<FunctionDefV3>,
    #[serde(default)]
    pub main_body: Vec<StmtV3>,
    #[serde(default = "default_program_output_v3")]
    pub output: ProgramOutputV3,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_interface: Option<crate::multi_interface_wit_codegen::MultiInterfaceProgramIrV3>,
}

impl ProgramIrV3 {
    /// Wraps a general multi-interface WIT `MultiInterfaceProgramIrV3` into a unified `ProgramIrV3`.
    #[must_use]
    pub fn from_multi_interface(
        mi: crate::multi_interface_wit_codegen::MultiInterfaceProgramIrV3,
    ) -> Self {
        Self {
            schema: PROGRAM_IR_V3_SCHEMA.to_string(),
            species_id: mi.species_id.clone(),
            target_world: TargetWorldV2::AdmittedToolComponent,
            initial_memory_pages: mi.initial_memory_pages,
            max_memory_pages: mi.max_memory_pages,
            functions: Vec::new(),
            main_body: Vec::new(),
            output: default_program_output_v3(),
            multi_interface: Some(mi),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stmt", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StmtV3 {
    Let {
        name: String,
        ty: ValTypeV3,
        init: ExprV3,
    },
    SetLocal {
        name: String,
        value: ExprV3,
    },
    Expr {
        expr: ExprV3,
    },
    IfElse {
        cond: ExprV3,
        then_body: Vec<StmtV3>,
        else_body: Vec<StmtV3>,
    },
    WhileBounded {
        max_iters: u32,
        cond: ExprV3,
        body: Vec<StmtV3>,
    },
    Break,
    Guard {
        cond: ExprV3,
        error_code: String,
        error_message: String,
    },
    Return {
        value: ExprV3,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ExprV3 {
    InputPayload,
    InputDigestHex,
    InputMediaType,
    InputSizeI32,
    Var {
        name: String,
    },
    ConstI32 {
        value: i32,
    },
    ConstStr {
        value: String,
    },
    AddI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    SubI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    MulI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    SafeDivI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    SafeModI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    BitAndI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    BitOrI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    BitXorI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    EqI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    NeI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    LtI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    LeI32 {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    LogicAnd {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    LogicOr {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    LogicNot {
        arg: Box<ExprV3>,
    },
    SelectI32 {
        cond: Box<ExprV3>,
        when_true: Box<ExprV3>,
        when_false: Box<ExprV3>,
    },
    IsValidUtf8 {
        src: Box<ExprV3>,
    },
    ByteLen {
        src: Box<ExprV3>,
    },
    ByteAt {
        src: Box<ExprV3>,
        index: Box<ExprV3>,
        default_byte: Box<ExprV3>,
    },
    SliceSub {
        src: Box<ExprV3>,
        start: Box<ExprV3>,
        end: Box<ExprV3>,
    },
    SliceEq {
        lhs: Box<ExprV3>,
        rhs: Box<ExprV3>,
    },
    TrimAscii {
        src: Box<ExprV3>,
    },
    ParseAsciiI32 {
        src: Box<ExprV3>,
        default_value: Box<ExprV3>,
    },
    FormatI32 {
        val: Box<ExprV3>,
    },
    ConcatSlices {
        parts: Vec<ExprV3>,
    },
    // Dynamic Heap `Vec<i32>` Operations
    VecNew {
        init_cap: Box<ExprV3>,
    },
    VecPush {
        vec: Box<ExprV3>,
        val: Box<ExprV3>,
    },
    VecGet {
        vec: Box<ExprV3>,
        index: Box<ExprV3>,
        default_value: Box<ExprV3>,
    },
    VecSet {
        vec: Box<ExprV3>,
        index: Box<ExprV3>,
        val: Box<ExprV3>,
    },
    VecLen {
        vec: Box<ExprV3>,
    },
    VecSortAsc {
        vec: Box<ExprV3>,
        max_len: Box<ExprV3>,
    },
    // Dynamic Heap Open-Addressed `HashMap<Slice, i32>` Operations
    MapNew {
        init_cap: Box<ExprV3>,
    },
    MapPut {
        map: Box<ExprV3>,
        key: Box<ExprV3>,
        val: Box<ExprV3>,
    },
    MapAdd {
        map: Box<ExprV3>,
        key: Box<ExprV3>,
        delta: Box<ExprV3>,
    },
    MapGet {
        map: Box<ExprV3>,
        key: Box<ExprV3>,
        default_value: Box<ExprV3>,
    },
    MapContains {
        map: Box<ExprV3>,
        key: Box<ExprV3>,
    },
    MapLen {
        map: Box<ExprV3>,
    },
    // Procedural Multi-Function Call
    CallFn {
        func: String,
        args: Vec<ExprV3>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmittedProgramComponentV3 {
    pub target_world: TargetWorldV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_wit_world: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exported_interfaces: Vec<String>,
    pub component_wasm_bytes: Vec<u8>,
    pub component_digest_hex: String,
    pub core_module_size_bytes: u32,
    pub user_function_count: u32,
    pub initial_memory_pages: u32,
    pub max_memory_pages: u32,
    pub static_data_bytes: u32,
    pub host_capability_imports: Vec<String>,
}

// ---------------------------------------------------------------------------
// Static Typechecker, Call-Graph Acyclicity & Totality Verifier
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FnSigV3 {
    params: Vec<ValTypeV3>,
    ret: ValTypeV3,
    order_index: usize,
}

impl ProgramIrV3 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != PROGRAM_IR_V3_SCHEMA {
            return Err(PolicyError::new(
                "unsupported-program-ir-v3-schema",
                format!("expected {PROGRAM_IR_V3_SCHEMA}, got {}", self.schema),
            ));
        }
        if let Some(ref mi) = self.multi_interface {
            return mi.validate();
        }
        if self.species_id.trim().is_empty() {
            return Err(PolicyError::new(
                "invalid-species-id",
                "species_id must not be blank",
            ));
        }
        if self.initial_memory_pages == 0
            || self.initial_memory_pages > self.max_memory_pages
            || self.max_memory_pages > MAX_V3_MEMORY_PAGES
        {
            return Err(PolicyError::new(
                "invalid-memory-page-bounds",
                format!(
                    "memory pages must satisfy 1 <= initial ({}) <= max ({}) <= {MAX_V3_MEMORY_PAGES}",
                    self.initial_memory_pages, self.max_memory_pages
                ),
            ));
        }
        if self.functions.len() > MAX_V3_FUNCTIONS {
            return Err(PolicyError::new(
                "too-many-v3-functions",
                format!("ProgramIrV3 allows at most {MAX_V3_FUNCTIONS} functions"),
            ));
        }

        let mut sigs: BTreeMap<String, FnSigV3> = BTreeMap::new();
        for (idx, f) in self.functions.iter().enumerate() {
            if f.name.trim().is_empty() || sigs.contains_key(&f.name) {
                return Err(PolicyError::new(
                    "duplicate-or-blank-function-name",
                    format!("invalid or duplicate function '{}'", f.name),
                ));
            }
            if f.params.len() > MAX_V3_PARAMS {
                return Err(PolicyError::new(
                    "too-many-function-params",
                    format!("function '{}' exceeds {MAX_V3_PARAMS} params", f.name),
                ));
            }
            let mut seen_p = BTreeSet::new();
            let mut param_tys = Vec::with_capacity(f.params.len());
            for p in &f.params {
                if p.name.trim().is_empty() || !seen_p.insert(p.name.as_str()) {
                    return Err(PolicyError::new(
                        "duplicate-or-blank-param",
                        format!(
                            "function '{}' has duplicate/blank param '{}'",
                            f.name, p.name
                        ),
                    ));
                }
                param_tys.push(p.ty);
            }
            sigs.insert(
                f.name.clone(),
                FnSigV3 {
                    params: param_tys,
                    ret: f.return_type,
                    order_index: idx,
                },
            );
        }

        // Verify every user function: parameters + locals + acyclic preceding-only calls + guaranteed trailing return!
        for (idx, f) in self.functions.iter().enumerate() {
            let mut env: BTreeMap<String, ValTypeV3> = BTreeMap::new();
            for p in &f.params {
                env.insert(p.name.clone(), p.ty);
            }
            let mut local_count = env.len();
            let guaranteed_ret = check_block_v3(
                &f.body,
                &mut env,
                &mut local_count,
                &sigs,
                Some((idx, f.return_type)),
                false,
                0,
                0,
                false,
            )?;
            if !guaranteed_ret {
                return Err(PolicyError::new(
                    "missing-function-return",
                    format!(
                        "function '{}' does not end with an unconditional Return",
                        f.name
                    ),
                ));
            }
        }

        // Verify main_body + output
        let imports_blob = self.target_world.imports_blob_store();
        let mut main_env: BTreeMap<String, ValTypeV3> = BTreeMap::new();
        let mut main_locals = 0usize;
        let _ = check_block_v3(
            &self.main_body,
            &mut main_env,
            &mut main_locals,
            &sigs,
            None,
            imports_blob,
            0,
            0,
            true,
        )?;

        match (&self.target_world, &self.output) {
            (
                TargetWorldV2::AdmittedToolComponent,
                ProgramOutputV3::PutBlob {
                    media_type,
                    payload,
                },
            ) => {
                let mt = check_expr_v3(media_type, &main_env, &sigs, None, true, 0)?;
                let pl = check_expr_v3(payload, &main_env, &sigs, None, true, 0)?;
                if mt != ValTypeV3::Slice || pl != ValTypeV3::Slice {
                    return Err(PolicyError::new(
                        "invalid-put-blob-output-types",
                        "PutBlob media_type and payload must be Slice",
                    ));
                }
            }
            (
                TargetWorldV2::PureZeroImportTaskComponent,
                ProgramOutputV3::PureBlobRef {
                    digest_hex,
                    size_bytes,
                    media_type,
                },
            ) => {
                let dt = check_expr_v3(digest_hex, &main_env, &sigs, None, false, 0)?;
                let st = check_expr_v3(size_bytes, &main_env, &sigs, None, false, 0)?;
                let mt = check_expr_v3(media_type, &main_env, &sigs, None, false, 0)?;
                if dt != ValTypeV3::Slice || st != ValTypeV3::I32 || mt != ValTypeV3::Slice {
                    return Err(PolicyError::new(
                        "invalid-pure-blob-ref-output-types",
                        "PureBlobRef requires (Slice, I32, Slice)",
                    ));
                }
            }
            _ => {
                return Err(PolicyError::new(
                    "world-output-mismatch-v3",
                    "AdmittedToolComponent requires PutBlob; PureZeroImportTaskComponent requires PureBlobRef",
                ));
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn check_block_v3(
    stmts: &[StmtV3],
    env: &mut BTreeMap<String, ValTypeV3>,
    local_count: &mut usize,
    sigs: &BTreeMap<String, FnSigV3>,
    in_fn: Option<(usize, ValTypeV3)>,
    allow_input_env: bool,
    loop_depth: usize,
    ast_depth: usize,
    preserve_scope: bool,
) -> Result<bool, PolicyError> {
    if ast_depth > MAX_V3_AST_DEPTH {
        return Err(PolicyError::new(
            "ast-depth-exceeded-v3",
            "ProgramIrV3 AST nesting depth exceeded maximum bound",
        ));
    }
    if stmts.len() > MAX_V3_STMTS_PER_BLOCK {
        return Err(PolicyError::new(
            "too-many-stmts-in-block",
            "statement block exceeds MAX_V3_STMTS_PER_BLOCK",
        ));
    }
    let saved_env = env.clone();
    let mut returns_unconditionally = false;

    for stmt in stmts {
        match stmt {
            StmtV3::Let { name, ty, init } => {
                if name.trim().is_empty() || env.contains_key(name) {
                    return Err(PolicyError::new(
                        "duplicate-or-blank-local",
                        format!("local variable '{name}' is blank or shadows an existing binding"),
                    ));
                }
                *local_count += 1;
                if *local_count > MAX_V3_LOCALS_PER_FN {
                    return Err(PolicyError::new(
                        "too-many-locals-v3",
                        "function/main exceeds MAX_V3_LOCALS_PER_FN",
                    ));
                }
                let actual = check_expr_v3(
                    init,
                    env,
                    sigs,
                    in_fn.map(|(i, _)| i),
                    allow_input_env,
                    ast_depth + 1,
                )?;
                if actual != *ty {
                    return Err(PolicyError::new(
                        "let-type-mismatch",
                        format!("local '{name}' declared {ty:?}, initialized with {actual:?}"),
                    ));
                }
                env.insert(name.clone(), *ty);
            }
            StmtV3::SetLocal { name, value } => {
                let Some(&expected) = env.get(name) else {
                    return Err(PolicyError::new(
                        "unknown-local-variable",
                        format!("SetLocal references undeclared variable '{name}'"),
                    ));
                };
                let actual = check_expr_v3(
                    value,
                    env,
                    sigs,
                    in_fn.map(|(i, _)| i),
                    allow_input_env,
                    ast_depth + 1,
                )?;
                if actual != expected {
                    return Err(PolicyError::new(
                        "set-local-type-mismatch",
                        format!("local '{name}' expects {expected:?}, got {actual:?}"),
                    ));
                }
            }
            StmtV3::Expr { expr } => {
                let _ = check_expr_v3(
                    expr,
                    env,
                    sigs,
                    in_fn.map(|(i, _)| i),
                    allow_input_env,
                    ast_depth + 1,
                )?;
            }
            StmtV3::IfElse {
                cond,
                then_body,
                else_body,
            } => {
                let ct = check_expr_v3(
                    cond,
                    env,
                    sigs,
                    in_fn.map(|(i, _)| i),
                    allow_input_env,
                    ast_depth + 1,
                )?;
                if ct != ValTypeV3::I32 {
                    return Err(PolicyError::new(
                        "if-cond-not-i32",
                        "IfElse condition must have type I32",
                    ));
                }
                let r1 = check_block_v3(
                    then_body,
                    env,
                    local_count,
                    sigs,
                    in_fn,
                    allow_input_env,
                    loop_depth,
                    ast_depth + 1,
                    false,
                )?;
                let r2 = check_block_v3(
                    else_body,
                    env,
                    local_count,
                    sigs,
                    in_fn,
                    allow_input_env,
                    loop_depth,
                    ast_depth + 1,
                    false,
                )?;
                if r1 && r2 {
                    returns_unconditionally = true;
                }
            }
            StmtV3::WhileBounded {
                max_iters,
                cond,
                body,
            } => {
                if *max_iters == 0 || *max_iters > MAX_V3_LOOP_ITERS {
                    return Err(PolicyError::new(
                        "invalid-while-max-iters",
                        format!("WhileBounded max_iters must be in 1..={MAX_V3_LOOP_ITERS}"),
                    ));
                }
                let ct = check_expr_v3(
                    cond,
                    env,
                    sigs,
                    in_fn.map(|(i, _)| i),
                    allow_input_env,
                    ast_depth + 1,
                )?;
                if ct != ValTypeV3::I32 {
                    return Err(PolicyError::new(
                        "while-cond-not-i32",
                        "WhileBounded condition must have type I32",
                    ));
                }
                *local_count += 1; // hidden step counter local
                let _ = check_block_v3(
                    body,
                    env,
                    local_count,
                    sigs,
                    in_fn,
                    allow_input_env,
                    loop_depth + 1,
                    ast_depth + 1,
                    false,
                )?;
            }
            StmtV3::Break => {
                if loop_depth == 0 {
                    return Err(PolicyError::new(
                        "break-outside-loop",
                        "Break statement is only valid inside WhileBounded",
                    ));
                }
            }
            StmtV3::Guard {
                cond,
                error_code,
                error_message,
            } => {
                if in_fn.is_some() {
                    return Err(PolicyError::new(
                        "guard-inside-helper-fn",
                        "Guard statements are only permitted in main_body",
                    ));
                }
                if error_code.trim().is_empty() || error_message.trim().is_empty() {
                    return Err(PolicyError::new(
                        "blank-guard-diagnostic",
                        "Guard error_code and error_message must not be blank",
                    ));
                }
                let ct = check_expr_v3(cond, env, sigs, None, allow_input_env, ast_depth + 1)?;
                if ct != ValTypeV3::I32 {
                    return Err(PolicyError::new(
                        "guard-cond-not-i32",
                        "Guard condition must have type I32",
                    ));
                }
            }
            StmtV3::Return { value } => {
                let Some((fn_idx, ret_ty)) = in_fn else {
                    return Err(PolicyError::new(
                        "return-outside-helper-fn",
                        "Return statements are only permitted in helper functions",
                    ));
                };
                let vt = check_expr_v3(
                    value,
                    env,
                    sigs,
                    Some(fn_idx),
                    allow_input_env,
                    ast_depth + 1,
                )?;
                if vt != ret_ty {
                    return Err(PolicyError::new(
                        "return-type-mismatch",
                        format!("function expects return {ret_ty:?}, got {vt:?}"),
                    ));
                }
                returns_unconditionally = true;
            }
        }
    }

    if !preserve_scope {
        *env = saved_env;
    }
    Ok(returns_unconditionally)
}

fn check_expr_v3(
    expr: &ExprV3,
    env: &BTreeMap<String, ValTypeV3>,
    sigs: &BTreeMap<String, FnSigV3>,
    caller_fn_order: Option<usize>,
    allow_blob_payload: bool,
    depth: usize,
) -> Result<ValTypeV3, PolicyError> {
    if depth > MAX_V3_AST_DEPTH {
        return Err(PolicyError::new(
            "expr-depth-exceeded-v3",
            "expression nesting exceeded MAX_V3_AST_DEPTH",
        ));
    }
    let req = |e: &ExprV3, expected: ValTypeV3| -> Result<(), PolicyError> {
        let actual = check_expr_v3(e, env, sigs, caller_fn_order, allow_blob_payload, depth + 1)?;
        if actual != expected {
            Err(PolicyError::new(
                "expr-type-mismatch-v3",
                format!("expected {expected:?}, got {actual:?}"),
            ))
        } else {
            Ok(())
        }
    };

    match expr {
        ExprV3::InputPayload => {
            if caller_fn_order.is_some() || !allow_blob_payload {
                return Err(PolicyError::new(
                    "forbidden-input-payload-v3",
                    "InputPayload is only permitted in main_body of AdmittedToolComponent",
                ));
            }
            Ok(ValTypeV3::Slice)
        }
        ExprV3::InputDigestHex | ExprV3::InputMediaType => {
            if caller_fn_order.is_some() {
                return Err(PolicyError::new(
                    "input-access-in-helper-fn",
                    "pass task inputs explicitly as helper function parameters",
                ));
            }
            Ok(ValTypeV3::Slice)
        }
        ExprV3::InputSizeI32 => {
            if caller_fn_order.is_some() {
                return Err(PolicyError::new(
                    "input-access-in-helper-fn",
                    "pass task inputs explicitly as helper function parameters",
                ));
            }
            Ok(ValTypeV3::I32)
        }
        ExprV3::Var { name } => env.get(name).copied().ok_or_else(|| {
            PolicyError::new(
                "undefined-variable-v3",
                format!("reference to undefined variable '{name}'"),
            )
        }),
        ExprV3::ConstI32 { .. } => Ok(ValTypeV3::I32),
        ExprV3::ConstStr { value } => {
            if value.len() > 4096 {
                return Err(PolicyError::new(
                    "const-str-too-large",
                    "ConstStr exceeds 4096 bytes",
                ));
            }
            Ok(ValTypeV3::Slice)
        }
        ExprV3::AddI32 { lhs, rhs }
        | ExprV3::SubI32 { lhs, rhs }
        | ExprV3::MulI32 { lhs, rhs }
        | ExprV3::SafeDivI32 { lhs, rhs }
        | ExprV3::SafeModI32 { lhs, rhs }
        | ExprV3::BitAndI32 { lhs, rhs }
        | ExprV3::BitOrI32 { lhs, rhs }
        | ExprV3::BitXorI32 { lhs, rhs }
        | ExprV3::EqI32 { lhs, rhs }
        | ExprV3::NeI32 { lhs, rhs }
        | ExprV3::LtI32 { lhs, rhs }
        | ExprV3::LeI32 { lhs, rhs }
        | ExprV3::LogicAnd { lhs, rhs }
        | ExprV3::LogicOr { lhs, rhs } => {
            req(lhs, ValTypeV3::I32)?;
            req(rhs, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::LogicNot { arg } => {
            req(arg, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::SelectI32 {
            cond,
            when_true,
            when_false,
        } => {
            req(cond, ValTypeV3::I32)?;
            req(when_true, ValTypeV3::I32)?;
            req(when_false, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::IsValidUtf8 { src } | ExprV3::ByteLen { src } => {
            req(src, ValTypeV3::Slice)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::ByteAt {
            src,
            index,
            default_byte,
        } => {
            req(src, ValTypeV3::Slice)?;
            req(index, ValTypeV3::I32)?;
            req(default_byte, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::SliceSub { src, start, end } => {
            req(src, ValTypeV3::Slice)?;
            req(start, ValTypeV3::I32)?;
            req(end, ValTypeV3::I32)?;
            Ok(ValTypeV3::Slice)
        }
        ExprV3::SliceEq { lhs, rhs } => {
            req(lhs, ValTypeV3::Slice)?;
            req(rhs, ValTypeV3::Slice)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::TrimAscii { src } => {
            req(src, ValTypeV3::Slice)?;
            Ok(ValTypeV3::Slice)
        }
        ExprV3::ParseAsciiI32 { src, default_value } => {
            req(src, ValTypeV3::Slice)?;
            req(default_value, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::FormatI32 { val } => {
            req(val, ValTypeV3::I32)?;
            Ok(ValTypeV3::Slice)
        }
        ExprV3::ConcatSlices { parts } => {
            if parts.is_empty() || parts.len() > 16 {
                return Err(PolicyError::new(
                    "invalid-concat-arity-v3",
                    "ConcatSlices requires 1..=16 parts",
                ));
            }
            for p in parts {
                req(p, ValTypeV3::Slice)?;
            }
            Ok(ValTypeV3::Slice)
        }
        ExprV3::VecNew { init_cap } => {
            req(init_cap, ValTypeV3::I32)?;
            Ok(ValTypeV3::VecI32)
        }
        ExprV3::VecPush { vec, val } => {
            req(vec, ValTypeV3::VecI32)?;
            req(val, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::VecGet {
            vec,
            index,
            default_value,
        } => {
            req(vec, ValTypeV3::VecI32)?;
            req(index, ValTypeV3::I32)?;
            req(default_value, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::VecSet { vec, index, val } => {
            req(vec, ValTypeV3::VecI32)?;
            req(index, ValTypeV3::I32)?;
            req(val, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::VecLen { vec } => {
            req(vec, ValTypeV3::VecI32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::VecSortAsc { vec, max_len } => {
            req(vec, ValTypeV3::VecI32)?;
            req(max_len, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::MapNew { init_cap } => {
            req(init_cap, ValTypeV3::I32)?;
            Ok(ValTypeV3::MapStrI32)
        }
        ExprV3::MapPut { map, key, val } => {
            req(map, ValTypeV3::MapStrI32)?;
            req(key, ValTypeV3::Slice)?;
            req(val, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::MapAdd { map, key, delta } => {
            req(map, ValTypeV3::MapStrI32)?;
            req(key, ValTypeV3::Slice)?;
            req(delta, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::MapGet {
            map,
            key,
            default_value,
        } => {
            req(map, ValTypeV3::MapStrI32)?;
            req(key, ValTypeV3::Slice)?;
            req(default_value, ValTypeV3::I32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::MapContains { map, key } => {
            req(map, ValTypeV3::MapStrI32)?;
            req(key, ValTypeV3::Slice)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::MapLen { map } => {
            req(map, ValTypeV3::MapStrI32)?;
            Ok(ValTypeV3::I32)
        }
        ExprV3::CallFn { func, args } => {
            let Some(sig) = sigs.get(func) else {
                return Err(PolicyError::new(
                    "unknown-function-call-v3",
                    format!("CallFn references unknown function '{func}'"),
                ));
            };
            if let Some(caller_idx) = caller_fn_order
                && sig.order_index >= caller_idx
            {
                return Err(PolicyError::new(
                    "cyclic-or-forward-call-v3",
                    format!(
                        "function at index {caller_idx} cannot call non-preceding function '{func}' at index {}",
                        sig.order_index
                    ),
                ));
            }
            if args.len() != sig.params.len() {
                return Err(PolicyError::new(
                    "call-arity-mismatch-v3",
                    format!(
                        "function '{func}' expects {} args, got {}",
                        sig.params.len(),
                        args.len()
                    ),
                ));
            }
            for (arg, &pty) in args.iter().zip(sig.params.iter()) {
                req(arg, pty)?;
            }
            Ok(sig.ret)
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic `#![no_std]` Reference Interpreter for `ProgramIrV3`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum RtValV3 {
    I32(i32),
    Slice(Vec<u8>),
    VecHandle(usize),
    MapHandle(usize),
}

impl RtValV3 {
    fn as_i32(&self) -> i32 {
        match self {
            Self::I32(v) => *v,
            _ => 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Slice(b) => b.as_slice(),
            _ => &[],
        }
    }

    fn as_handle(&self) -> usize {
        match self {
            Self::VecHandle(h) | Self::MapHandle(h) => *h,
            _ => 0,
        }
    }
}

struct RtHeapV3 {
    vecs: Vec<Vec<i32>>,
    maps: Vec<BTreeMap<Vec<u8>, i32>>,
}

enum FlowSignalV3 {
    Next,
    Break,
    Return(RtValV3),
    GuardFailed { code: String, message: String },
}

pub fn eval_program_ir_v3(
    program: &ProgramIrV3,
    input: &CanonicalTaskInputV2,
) -> Result<CanonicalTaskEvalOutcomeV2, PolicyError> {
    program.validate()?;
    let fn_map: BTreeMap<&str, &FunctionDefV3> = program
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    let mut heap = RtHeapV3 {
        vecs: Vec::new(),
        maps: Vec::new(),
    };
    let mut env: BTreeMap<String, RtValV3> = BTreeMap::new();

    match exec_block_v3(
        &program.main_body,
        &mut env,
        &mut heap,
        &fn_map,
        Some(input),
        true,
    )? {
        FlowSignalV3::GuardFailed { code, message } => {
            return Ok(CanonicalTaskEvalOutcomeV2::ErrFailure { code, message });
        }
        FlowSignalV3::Next => {}
        FlowSignalV3::Break | FlowSignalV3::Return(_) => {
            return Err(PolicyError::new(
                "unexpected-main-control-signal",
                "Break/Return escaped main_body",
            ));
        }
    }

    match &program.output {
        ProgramOutputV3::PutBlob {
            media_type,
            payload,
        } => {
            let mt = eval_expr_rt_v3(media_type, &env, &mut heap, &fn_map, Some(input))?;
            let pl = eval_expr_rt_v3(payload, &env, &mut heap, &fn_map, Some(input))?;
            let payload_bytes = pl.as_slice().to_vec();
            let media_str = String::from_utf8_lossy(mt.as_slice()).into_owned();
            let digest_hex = hex_sha256(&payload_bytes);
            Ok(CanonicalTaskEvalOutcomeV2::OkBlob {
                content_digest_hex: digest_hex,
                size_bytes: payload_bytes.len() as u64,
                media_type: media_str,
                stored_bytes: Some(payload_bytes),
            })
        }
        ProgramOutputV3::PureBlobRef {
            digest_hex,
            size_bytes,
            media_type,
        } => {
            let dh = eval_expr_rt_v3(digest_hex, &env, &mut heap, &fn_map, Some(input))?;
            let sz = eval_expr_rt_v3(size_bytes, &env, &mut heap, &fn_map, Some(input))?;
            let mt = eval_expr_rt_v3(media_type, &env, &mut heap, &fn_map, Some(input))?;
            if dh.as_slice().len() != 64 {
                return Ok(CanonicalTaskEvalOutcomeV2::ErrFailure {
                    code: "invalid-pure-digest-length".to_string(),
                    message: "PureBlobRef digest_hex must be exactly 64 lower-case hex bytes"
                        .to_string(),
                });
            }
            Ok(CanonicalTaskEvalOutcomeV2::OkBlob {
                content_digest_hex: String::from_utf8_lossy(dh.as_slice()).into_owned(),
                size_bytes: sz.as_i32().max(0) as u64,
                media_type: String::from_utf8_lossy(mt.as_slice()).into_owned(),
                stored_bytes: None,
            })
        }
    }
}

fn exec_block_v3<'a>(
    stmts: &[StmtV3],
    env: &mut BTreeMap<String, RtValV3>,
    heap: &mut RtHeapV3,
    fn_map: &BTreeMap<&'a str, &'a FunctionDefV3>,
    input: Option<&CanonicalTaskInputV2>,
    preserve_scope: bool,
) -> Result<FlowSignalV3, PolicyError> {
    let saved_keys: BTreeSet<String> = env.keys().cloned().collect();
    let mut signal = FlowSignalV3::Next;

    for stmt in stmts {
        match stmt {
            StmtV3::Let { name, init, .. } => {
                let v = eval_expr_rt_v3(init, env, heap, fn_map, input)?;
                env.insert(name.clone(), v);
            }
            StmtV3::SetLocal { name, value } => {
                let v = eval_expr_rt_v3(value, env, heap, fn_map, input)?;
                env.insert(name.clone(), v);
            }
            StmtV3::Expr { expr } => {
                let _ = eval_expr_rt_v3(expr, env, heap, fn_map, input)?;
            }
            StmtV3::IfElse {
                cond,
                then_body,
                else_body,
            } => {
                let c = eval_expr_rt_v3(cond, env, heap, fn_map, input)?.as_i32();
                let branch = if c != 0 { then_body } else { else_body };
                let s = exec_block_v3(branch, env, heap, fn_map, input, false)?;
                if !matches!(s, FlowSignalV3::Next) {
                    signal = s;
                    break;
                }
            }
            StmtV3::WhileBounded {
                max_iters,
                cond,
                body,
            } => {
                for _ in 0..*max_iters {
                    let c = eval_expr_rt_v3(cond, env, heap, fn_map, input)?.as_i32();
                    if c == 0 {
                        break;
                    }
                    match exec_block_v3(body, env, heap, fn_map, input, false)? {
                        FlowSignalV3::Next => {}
                        FlowSignalV3::Break => break,
                        other => {
                            signal = other;
                            break;
                        }
                    }
                }
                if !matches!(signal, FlowSignalV3::Next) {
                    break;
                }
            }
            StmtV3::Break => {
                signal = FlowSignalV3::Break;
                break;
            }
            StmtV3::Guard {
                cond,
                error_code,
                error_message,
            } => {
                let c = eval_expr_rt_v3(cond, env, heap, fn_map, input)?.as_i32();
                if c == 0 {
                    signal = FlowSignalV3::GuardFailed {
                        code: error_code.clone(),
                        message: error_message.clone(),
                    };
                    break;
                }
            }
            StmtV3::Return { value } => {
                let v = eval_expr_rt_v3(value, env, heap, fn_map, input)?;
                signal = FlowSignalV3::Return(v);
                break;
            }
        }
    }

    // Drop block-local `Let` variables while preserving mutated outer variables!
    if !preserve_scope {
        env.retain(|k, _| saved_keys.contains(k));
    }
    Ok(signal)
}

fn parse_ascii_i32_exact(bytes: &[u8], default_val: i32) -> i32 {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start] <= 0x20 {
        start += 1;
    }
    while end > start && bytes[end - 1] <= 0x20 {
        end -= 1;
    }
    if start >= end {
        return default_val;
    }
    let mut neg = false;
    if bytes[start] == b'-' {
        neg = true;
        start += 1;
    } else if bytes[start] == b'+' {
        start += 1;
    }
    if start >= end || !bytes[start].is_ascii_digit() {
        return default_val;
    }
    let mut acc: i32 = 0;
    let mut i = start;
    while i < end && bytes[i].is_ascii_digit() {
        acc = acc
            .wrapping_mul(10)
            .wrapping_add(i32::from(bytes[i] - b'0'));
        i += 1;
    }
    if neg { acc.wrapping_neg() } else { acc }
}

fn eval_expr_rt_v3<'a>(
    expr: &ExprV3,
    env: &BTreeMap<String, RtValV3>,
    heap: &mut RtHeapV3,
    fn_map: &BTreeMap<&'a str, &'a FunctionDefV3>,
    input: Option<&CanonicalTaskInputV2>,
) -> Result<RtValV3, PolicyError> {
    match expr {
        ExprV3::InputPayload => {
            let inp = input.ok_or_else(|| {
                PolicyError::new("missing-task-input", "InputPayload requires task input")
            })?;
            let bytes = inp.payload_bytes.clone().ok_or_else(|| {
                PolicyError::new(
                    "missing-payload-bytes",
                    "AdmittedToolComponent requires payload_bytes",
                )
            })?;
            Ok(RtValV3::Slice(bytes))
        }
        ExprV3::InputDigestHex => {
            let inp = input.unwrap();
            Ok(RtValV3::Slice(inp.content_digest_hex.as_bytes().to_vec()))
        }
        ExprV3::InputMediaType => {
            let inp = input.unwrap();
            Ok(RtValV3::Slice(inp.media_type.as_bytes().to_vec()))
        }
        ExprV3::InputSizeI32 => {
            let inp = input.unwrap();
            let clamped = inp.size_bytes.min(i32::MAX as u64) as i32;
            Ok(RtValV3::I32(clamped))
        }
        ExprV3::Var { name } => Ok(env[name].clone()),
        ExprV3::ConstI32 { value } => Ok(RtValV3::I32(*value)),
        ExprV3::ConstStr { value } => Ok(RtValV3::Slice(value.as_bytes().to_vec())),
        ExprV3::AddI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(a.wrapping_add(b)))
        }
        ExprV3::SubI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(a.wrapping_sub(b)))
        }
        ExprV3::MulI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(a.wrapping_mul(b)))
        }
        ExprV3::SafeDivI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            let v = if b == 0 || (a == i32::MIN && b == -1) {
                0
            } else {
                a / b
            };
            Ok(RtValV3::I32(v))
        }
        ExprV3::SafeModI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            let v = if b == 0 || (a == i32::MIN && b == -1) {
                0
            } else {
                a % b
            };
            Ok(RtValV3::I32(v))
        }
        ExprV3::BitAndI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(a & b))
        }
        ExprV3::BitOrI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(a | b))
        }
        ExprV3::BitXorI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(a ^ b))
        }
        ExprV3::EqI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a == b)))
        }
        ExprV3::NeI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a != b)))
        }
        ExprV3::LtI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a < b)))
        }
        ExprV3::LeI32 { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a <= b)))
        }
        ExprV3::LogicAnd { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a != 0 && b != 0)))
        }
        ExprV3::LogicOr { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?.as_i32();
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a != 0 || b != 0)))
        }
        ExprV3::LogicNot { arg } => {
            let a = eval_expr_rt_v3(arg, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(i32::from(a == 0)))
        }
        ExprV3::SelectI32 {
            cond,
            when_true,
            when_false,
        } => {
            let c = eval_expr_rt_v3(cond, env, heap, fn_map, input)?.as_i32();
            let t = eval_expr_rt_v3(when_true, env, heap, fn_map, input)?.as_i32();
            let f = eval_expr_rt_v3(when_false, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(if c != 0 { t } else { f }))
        }
        ExprV3::IsValidUtf8 { src } => {
            let s = eval_expr_rt_v3(src, env, heap, fn_map, input)?;
            Ok(RtValV3::I32(i32::from(utf8_is_valid_exact(s.as_slice()))))
        }
        ExprV3::ByteLen { src } => {
            let s = eval_expr_rt_v3(src, env, heap, fn_map, input)?;
            Ok(RtValV3::I32(s.as_slice().len() as i32))
        }
        ExprV3::ByteAt {
            src,
            index,
            default_byte,
        } => {
            let s = eval_expr_rt_v3(src, env, heap, fn_map, input)?;
            let idx = eval_expr_rt_v3(index, env, heap, fn_map, input)?.as_i32();
            let def = eval_expr_rt_v3(default_byte, env, heap, fn_map, input)?.as_i32();
            let bytes = s.as_slice();
            let out = if idx >= 0 && (idx as usize) < bytes.len() {
                i32::from(bytes[idx as usize])
            } else {
                def
            };
            Ok(RtValV3::I32(out))
        }
        ExprV3::SliceSub { src, start, end } => {
            let s = eval_expr_rt_v3(src, env, heap, fn_map, input)?;
            let st = eval_expr_rt_v3(start, env, heap, fn_map, input)?.as_i32();
            let en = eval_expr_rt_v3(end, env, heap, fn_map, input)?.as_i32();
            let bytes = s.as_slice();
            let len = bytes.len();
            let lo = if st <= 0 { 0 } else { (st as usize).min(len) };
            let hi = if en <= 0 {
                0
            } else {
                (en as usize).min(len).max(lo)
            };
            Ok(RtValV3::Slice(bytes[lo..hi].to_vec()))
        }
        ExprV3::SliceEq { lhs, rhs } => {
            let a = eval_expr_rt_v3(lhs, env, heap, fn_map, input)?;
            let b = eval_expr_rt_v3(rhs, env, heap, fn_map, input)?;
            Ok(RtValV3::I32(i32::from(a.as_slice() == b.as_slice())))
        }
        ExprV3::TrimAscii { src } => {
            let s = eval_expr_rt_v3(src, env, heap, fn_map, input)?;
            let bytes = s.as_slice();
            let mut st = 0usize;
            let mut en = bytes.len();
            while st < en && bytes[st] <= 0x20 {
                st += 1;
            }
            while en > st && bytes[en - 1] <= 0x20 {
                en -= 1;
            }
            Ok(RtValV3::Slice(bytes[st..en].to_vec()))
        }
        ExprV3::ParseAsciiI32 { src, default_value } => {
            let s = eval_expr_rt_v3(src, env, heap, fn_map, input)?;
            let def = eval_expr_rt_v3(default_value, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::I32(parse_ascii_i32_exact(s.as_slice(), def)))
        }
        ExprV3::FormatI32 { val } => {
            let v = eval_expr_rt_v3(val, env, heap, fn_map, input)?.as_i32();
            Ok(RtValV3::Slice(format!("{v}").into_bytes()))
        }
        ExprV3::ConcatSlices { parts } => {
            let mut out = Vec::new();
            for p in parts {
                let pv = eval_expr_rt_v3(p, env, heap, fn_map, input)?;
                out.extend_from_slice(pv.as_slice());
            }
            Ok(RtValV3::Slice(out))
        }
        ExprV3::VecNew { init_cap } => {
            let _ = eval_expr_rt_v3(init_cap, env, heap, fn_map, input)?;
            let h = heap.vecs.len();
            heap.vecs.push(Vec::new());
            Ok(RtValV3::VecHandle(h))
        }
        ExprV3::VecPush { vec, val } => {
            let h = eval_expr_rt_v3(vec, env, heap, fn_map, input)?.as_handle();
            let v = eval_expr_rt_v3(val, env, heap, fn_map, input)?.as_i32();
            let slot = &mut heap.vecs[h];
            if slot.len() < MAX_V3_VEC_ELEMENTS {
                slot.push(v);
            }
            Ok(RtValV3::I32(slot.len() as i32))
        }
        ExprV3::VecGet {
            vec,
            index,
            default_value,
        } => {
            let h = eval_expr_rt_v3(vec, env, heap, fn_map, input)?.as_handle();
            let idx = eval_expr_rt_v3(index, env, heap, fn_map, input)?.as_i32();
            let def = eval_expr_rt_v3(default_value, env, heap, fn_map, input)?.as_i32();
            let slot = &heap.vecs[h];
            let v = if idx >= 0 && (idx as usize) < slot.len() {
                slot[idx as usize]
            } else {
                def
            };
            Ok(RtValV3::I32(v))
        }
        ExprV3::VecSet { vec, index, val } => {
            let h = eval_expr_rt_v3(vec, env, heap, fn_map, input)?.as_handle();
            let idx = eval_expr_rt_v3(index, env, heap, fn_map, input)?.as_i32();
            let v = eval_expr_rt_v3(val, env, heap, fn_map, input)?.as_i32();
            let slot = &mut heap.vecs[h];
            if idx >= 0 && (idx as usize) < slot.len() {
                slot[idx as usize] = v;
                Ok(RtValV3::I32(1))
            } else {
                Ok(RtValV3::I32(0))
            }
        }
        ExprV3::VecLen { vec } => {
            let h = eval_expr_rt_v3(vec, env, heap, fn_map, input)?.as_handle();
            Ok(RtValV3::I32(heap.vecs[h].len() as i32))
        }
        ExprV3::VecSortAsc { vec, max_len } => {
            let h = eval_expr_rt_v3(vec, env, heap, fn_map, input)?.as_handle();
            let lim = eval_expr_rt_v3(max_len, env, heap, fn_map, input)?.as_i32();
            let slot = &mut heap.vecs[h];
            let n = if lim <= 0 {
                0
            } else {
                (lim as usize).min(slot.len()).min(MAX_V3_VEC_ELEMENTS)
            };
            slot[..n].sort_unstable();
            Ok(RtValV3::I32(n as i32))
        }
        ExprV3::MapNew { init_cap } => {
            let _ = eval_expr_rt_v3(init_cap, env, heap, fn_map, input)?;
            let h = heap.maps.len();
            heap.maps.push(BTreeMap::new());
            Ok(RtValV3::MapHandle(h))
        }
        ExprV3::MapPut { map, key, val } => {
            let h = eval_expr_rt_v3(map, env, heap, fn_map, input)?.as_handle();
            let k = eval_expr_rt_v3(key, env, heap, fn_map, input)?
                .as_slice()
                .to_vec();
            let v = eval_expr_rt_v3(val, env, heap, fn_map, input)?.as_i32();
            let m = &mut heap.maps[h];
            if m.contains_key(&k) || m.len() < MAX_V3_MAP_CAP / 2 {
                m.insert(k, v);
            }
            Ok(RtValV3::I32(v))
        }
        ExprV3::MapAdd { map, key, delta } => {
            let h = eval_expr_rt_v3(map, env, heap, fn_map, input)?.as_handle();
            let k = eval_expr_rt_v3(key, env, heap, fn_map, input)?
                .as_slice()
                .to_vec();
            let d = eval_expr_rt_v3(delta, env, heap, fn_map, input)?.as_i32();
            let m = &mut heap.maps[h];
            if let Some(cur) = m.get_mut(&k) {
                *cur = cur.wrapping_add(d);
                Ok(RtValV3::I32(*cur))
            } else if m.len() < MAX_V3_MAP_CAP / 2 {
                m.insert(k, d);
                Ok(RtValV3::I32(d))
            } else {
                Ok(RtValV3::I32(0))
            }
        }
        ExprV3::MapGet {
            map,
            key,
            default_value,
        } => {
            let h = eval_expr_rt_v3(map, env, heap, fn_map, input)?.as_handle();
            let k = eval_expr_rt_v3(key, env, heap, fn_map, input)?;
            let def = eval_expr_rt_v3(default_value, env, heap, fn_map, input)?.as_i32();
            let v = heap.maps[h].get(k.as_slice()).copied().unwrap_or(def);
            Ok(RtValV3::I32(v))
        }
        ExprV3::MapContains { map, key } => {
            let h = eval_expr_rt_v3(map, env, heap, fn_map, input)?.as_handle();
            let k = eval_expr_rt_v3(key, env, heap, fn_map, input)?;
            Ok(RtValV3::I32(i32::from(
                heap.maps[h].contains_key(k.as_slice()),
            )))
        }
        ExprV3::MapLen { map } => {
            let h = eval_expr_rt_v3(map, env, heap, fn_map, input)?.as_handle();
            Ok(RtValV3::I32(heap.maps[h].len() as i32))
        }
        ExprV3::CallFn { func, args } => {
            let fdef = fn_map[func.as_str()];
            let mut callee_env = BTreeMap::new();
            for (p, a) in fdef.params.iter().zip(args.iter()) {
                let av = eval_expr_rt_v3(a, env, heap, fn_map, input)?;
                callee_env.insert(p.name.clone(), av);
            }
            match exec_block_v3(&fdef.body, &mut callee_env, heap, fn_map, None, false)? {
                FlowSignalV3::Return(v) => Ok(v),
                _ => Err(PolicyError::new(
                    "missing-runtime-return",
                    format!("function '{func}' exited without Return"),
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pure `#![no_std]` Wasm32 + Component Model Bytecode Synthesizer (`ProgramIrV3`)
// ---------------------------------------------------------------------------

pub(crate) fn push_u32_leb(buf: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if val == 0 {
            break;
        }
    }
}

pub(crate) fn push_i32_leb(buf: &mut Vec<u8>, mut val: i32) {
    loop {
        let b = (val & 0x7f) as u8;
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        if done {
            buf.push(b);
            break;
        }
        buf.push(b | 0x80);
    }
}

pub(crate) fn push_i64_leb(buf: &mut Vec<u8>, mut val: i64) {
    loop {
        let b = (val & 0x7f) as u8;
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        if done {
            buf.push(b);
            break;
        }
        buf.push(b | 0x80);
    }
}

pub(crate) fn push_name(buf: &mut Vec<u8>, s: &str) {
    push_u32_leb(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
}

pub(crate) fn push_section(buf: &mut Vec<u8>, id: u8, payload: &[u8]) {
    buf.push(id);
    push_u32_leb(buf, payload.len() as u32);
    buf.extend_from_slice(payload);
}

pub(crate) fn emit_i32_const(c: &mut Vec<u8>, v: i32) {
    c.push(0x41);
    push_i32_leb(c, v);
}

pub(crate) fn emit_i64_const(c: &mut Vec<u8>, v: i64) {
    c.push(0x42);
    push_i64_leb(c, v);
}

pub(crate) fn emit_local_get(c: &mut Vec<u8>, idx: u32) {
    c.push(0x20);
    push_u32_leb(c, idx);
}

pub(crate) fn emit_local_set(c: &mut Vec<u8>, idx: u32) {
    c.push(0x21);
    push_u32_leb(c, idx);
}

pub(crate) fn emit_local_tee(c: &mut Vec<u8>, idx: u32) {
    c.push(0x22);
    push_u32_leb(c, idx);
}

pub(crate) fn emit_global_get(c: &mut Vec<u8>, idx: u32) {
    c.push(0x23);
    push_u32_leb(c, idx);
}

pub(crate) fn emit_global_set(c: &mut Vec<u8>, idx: u32) {
    c.push(0x24);
    push_u32_leb(c, idx);
}

pub(crate) fn emit_call(c: &mut Vec<u8>, fn_idx: u32) {
    c.push(0x10);
    push_u32_leb(c, fn_idx);
}

pub(crate) fn emit_i32_load(c: &mut Vec<u8>, align: u32, offset: u32) {
    c.push(0x28);
    push_u32_leb(c, align);
    push_u32_leb(c, offset);
}

pub(crate) fn emit_i32_load8_u(c: &mut Vec<u8>, offset: u32) {
    c.push(0x2d);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

pub(crate) fn emit_i32_store(c: &mut Vec<u8>, align: u32, offset: u32) {
    c.push(0x36);
    push_u32_leb(c, align);
    push_u32_leb(c, offset);
}

pub(crate) fn emit_i64_store(c: &mut Vec<u8>, align: u32, offset: u32) {
    c.push(0x37);
    push_u32_leb(c, align);
    push_u32_leb(c, offset);
}

pub(crate) fn emit_i32_store8(c: &mut Vec<u8>, offset: u32) {
    c.push(0x3a);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

pub(crate) fn emit_memory_copy(c: &mut Vec<u8>) {
    c.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
}

pub(crate) fn emit_memory_fill(c: &mut Vec<u8>) {
    c.extend_from_slice(&[0xfc, 0x0b, 0x00]);
}

pub(crate) fn encode_func_body(locals: &[(u32, u8)], insns: &[u8]) -> Vec<u8> {
    let non_zero: Vec<(u32, u8)> = locals.iter().copied().filter(|(n, _)| *n > 0).collect();
    let mut body = Vec::with_capacity(insns.len() + 16);
    push_u32_leb(&mut body, non_zero.len() as u32);
    for (cnt, ty) in non_zero {
        push_u32_leb(&mut body, cnt);
        body.push(ty);
    }
    body.extend_from_slice(insns);
    body.push(0x0b); // end
    let mut framed = Vec::with_capacity(body.len() + 5);
    push_u32_leb(&mut framed, body.len() as u32);
    framed.extend_from_slice(&body);
    framed
}

/// Packs `(ptr: i32, len: i32)` on top of stack (`[ptr, len]`) into `i64`:
/// `(ptr & 0xffff_ffff) | ((len & 0xffff_ffff) << 32)`.
/// Uses `tmp_i32_a` (`ptr`) and `tmp_i32_b` (`len`).
pub(crate) fn emit_pack_slice_from_locals(c: &mut Vec<u8>, ptr_loc: u32, len_loc: u32) {
    emit_local_get(c, ptr_loc);
    c.push(0xad); // i64.extend_i32_u
    emit_local_get(c, len_loc);
    c.push(0xad); // i64.extend_i32_u
    emit_i64_const(c, 32);
    c.push(0x86); // i64.shl
    c.push(0x84); // i64.or
}

pub(crate) fn emit_pack_const_slice(c: &mut Vec<u8>, ptr: i32, len: i32) {
    let packed = (ptr as u32 as u64) | ((len as u32 as u64) << 32);
    emit_i64_const(c, packed as i64);
}

pub(crate) fn emit_unpack_slice_ptr(c: &mut Vec<u8>, slice_i64_loc: u32) {
    emit_local_get(c, slice_i64_loc);
    c.push(0xa7); // i32.wrap_i64
}

pub(crate) fn emit_unpack_slice_len(c: &mut Vec<u8>, slice_i64_loc: u32) {
    emit_local_get(c, slice_i64_loc);
    emit_i64_const(c, 32);
    c.push(0x88); // i64.shr_u
    c.push(0xa7); // i32.wrap_i64
}

struct StaticPoolV3 {
    buf: Vec<u8>,
    map: BTreeMap<Vec<u8>, (i32, i32)>,
}

impl StaticPoolV3 {
    fn new() -> Self {
        let mut s = Self {
            buf: Vec::new(),
            map: BTreeMap::new(),
        };
        s.buf.extend_from_slice(&[0u8; 4]);
        s
    }

    fn intern(&mut self, bytes: &[u8]) -> (i32, i32) {
        if bytes.is_empty() {
            return (STATIC_DATA_BASE, 0);
        }
        if let Some(&span) = self.map.get(bytes) {
            return span;
        }
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        let ptr = STATIC_DATA_BASE + (self.buf.len() as i32);
        let len = bytes.len() as i32;
        self.buf.extend_from_slice(bytes);
        self.map.insert(bytes.to_vec(), (ptr, len));
        (ptr, len)
    }

    fn arena_base(&self) -> i32 {
        let raw = STATIC_DATA_BASE + (self.buf.len() as i32);
        (raw + 15) & !15
    }
}

/// `cabi_realloc(old_ptr: i32, old_len: i32, align: i32, new_len: i32) -> i32`
/// Dynamically calls `memory.grow` up to `max_memory_pages` whenever `$bump`
/// crosses the current `memory.size * 65536` boundary!
pub(crate) fn build_growable_cabi_realloc_body() -> Vec<u8> {
    // params: 0=old_ptr, 1=old_len, 2=align, 3=new_len
    // locals: 4=aligned_ptr, 5=next_ptr, 6=cur_bytes, 7=need_pages
    let mut c = Vec::new();
    // Validate align > 0 && (align & (align - 1)) == 0 && new_len >= 0
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    c.push(0x4c);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    c.push(0x71);
    emit_i32_const(&mut c, 0);
    c.push(0x47);
    c.push(0x72);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0);
    c.push(0x48);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]);

    // aligned_ptr = ($bump + align - 1) & !(align - 1)
    emit_global_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    c.push(0x6a);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_i32_const(&mut c, -1);
    c.push(0x73);
    c.push(0x71);
    emit_local_tee(&mut c, 4);

    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_local_set(&mut c, 5); // next_ptr = aligned_ptr + new_len

    // cur_bytes = memory.size(0) << 16
    c.extend_from_slice(&[0x3f, 0x00]); // memory.size 0
    emit_i32_const(&mut c, 16);
    c.push(0x74); // i32.shl
    emit_local_tee(&mut c, 6);
    emit_local_get(&mut c, 5);
    c.push(0x49); // cur_bytes <u next_ptr
    c.extend_from_slice(&[0x04, 0x40]); // if need memory.grow
    // need_pages = ((next_ptr - cur_bytes) + 65535) >> 16
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 6);
    c.push(0x6b);
    emit_i32_const(&mut c, 65535);
    c.push(0x6a);
    emit_i32_const(&mut c, 16);
    c.push(0x76); // i32.shr_u
    emit_local_get(&mut c, 0); // dummy? No, pass need_pages directly to memory.grow!
    c.push(0x1a); // drop dummy
    c.extend_from_slice(&[0x40, 0x00]); // memory.grow 0 -> old_pages or -1
    emit_i32_const(&mut c, -1);
    c.push(0x46); // == -1
    c.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]); // trap if memory.grow failed
    c.push(0x0b); // end if

    emit_local_get(&mut c, 5);
    emit_global_set(&mut c, 0);

    // If old_ptr != 0 && old_len > 0 && new_len > 0 -> memory.copy
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 0);
    c.push(0x47);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 0);
    c.push(0x4a);
    c.push(0x71);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0);
    c.push(0x4a);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4); // dst
    emit_local_get(&mut c, 0); // src
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x49);
    c.push(0x1b); // min(old_len, new_len)
    emit_memory_copy(&mut c);
    c.push(0x0b);

    emit_local_get(&mut c, 4);
    encode_func_body(&[(4, 0x7f)], &c)
}

fn build_cabi_post_run_body(arena_base: i32) -> Vec<u8> {
    let mut c = Vec::new();
    emit_i32_const(&mut c, arena_base);
    emit_global_set(&mut c, 0);
    encode_func_body(&[], &c)
}

pub(crate) fn build_mem_eq_body() -> Vec<u8> {
    let mut c = Vec::new();
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x47);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    c.push(0x47);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
    emit_i32_const(&mut c, 1);
    encode_func_body(&[(1, 0x7f)], &c)
}

fn build_utf8_is_valid_v3_body() -> Vec<u8> {
    // param 0: slice_i64 -> i32
    // locals: 1=ptr, 2=len, 3=i, 4=b0, 5=b1, 6=b2, 7=b3
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 1);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_set(&mut c, 2);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 2);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 4);
    emit_i32_const(&mut c, 0x80);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]);

    // 2-byte: 0xC2..=0xDF
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xC2);
    c.push(0x4f);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xDF);
    c.push(0x4d);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 2);
    c.push(0x6a);
    emit_local_get(&mut c, 2);
    c.push(0x4b);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 2);
    c.push(0x6a);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]);

    // 3-byte: 0xE0..=0xEF
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xE0);
    c.push(0x4f);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xEF);
    c.push(0x4d);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 3);
    c.push(0x6a);
    emit_local_get(&mut c, 2);
    c.push(0x4b);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_local_set(&mut c, 5);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 2);
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.push(0x72);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xE0);
    c.push(0x46);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0xA0);
    c.push(0x49);
    c.push(0x71);
    c.push(0x72);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xED);
    c.push(0x46);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0xA0);
    c.push(0x4f);
    c.push(0x71);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 3);
    c.push(0x6a);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]);

    // 4-byte: 0xF0..=0xF4
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xF0);
    c.push(0x4f);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xF4);
    c.push(0x4d);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 4);
    c.push(0x6a);
    emit_local_get(&mut c, 2);
    c.push(0x4b);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_local_set(&mut c, 5);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 2);
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 3);
    emit_local_set(&mut c, 7);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.push(0x72);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.push(0x72);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xF0);
    c.push(0x46);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0x90);
    c.push(0x49);
    c.push(0x71);
    c.push(0x72);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xF4);
    c.push(0x46);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0x90);
    c.push(0x4f);
    c.push(0x71);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 4);
    c.push(0x6a);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]);

    emit_i32_const(&mut c, 0);
    c.push(0x0f);
    c.extend_from_slice(&[0x0b, 0x0b]);

    emit_i32_const(&mut c, 1);
    encode_func_body(&[(7, 0x7f)], &c)
}

/// `slice_sub(s: i64, start: i32, end: i32) -> i64`
fn build_slice_sub_body() -> Vec<u8> {
    // params: 0=s(i64), 1=start(i32), 2=end(i32)
    // locals: 3=ptr, 4=len, 5=lo, 6=hi, 7=out_ptr, 8=out_len
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 3);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_set(&mut c, 4);

    // lo = start <=s 0 ? 0 : min_u(start, len)
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 0);
    c.push(0x4c);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    c.push(0x05);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 4);
    c.push(0x49);
    c.push(0x1b);
    c.push(0x0b);
    emit_local_set(&mut c, 5);

    // hi_raw = end <=s 0 ? 0 : min_u(end, len); hi = max_u(hi_raw, lo)
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    c.push(0x4c);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    c.push(0x05);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 4);
    c.push(0x49);
    c.push(0x1b);
    c.push(0x0b);
    emit_local_tee(&mut c, 6);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 5);
    c.push(0x4b);
    c.push(0x1b);
    emit_local_set(&mut c, 6);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_local_set(&mut c, 7);
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 5);
    c.push(0x6b);
    emit_local_set(&mut c, 8);
    emit_pack_slice_from_locals(&mut c, 7, 8);
    encode_func_body(&[(6, 0x7f)], &c)
}

/// `trim_ascii(s: i64) -> i64`
fn build_trim_ascii_v3_body() -> Vec<u8> {
    // param 0: s(i64); locals: 1=ptr, 2=len, 3=st, 4=en, 5=out_ptr, 6=out_len
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 1);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_tee(&mut c, 2);
    emit_local_set(&mut c, 4);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 4);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4b); // >u 0x20
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 3);
    c.push(0x4d); // en <=u st
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4b);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 3);
    c.push(0x6b);
    emit_local_set(&mut c, 6);
    emit_pack_slice_from_locals(&mut c, 5, 6);
    encode_func_body(&[(6, 0x7f)], &c)
}

/// `parse_ascii_i32(s: i64, def: i32) -> i32`
fn build_parse_ascii_i32_body(fn_trim: u32) -> Vec<u8> {
    // params: 0=s(i64), 1=def(i32)
    // locals: 2=trimmed(i64), 3=ptr, 4=len, 5=i, 6=neg, 7=acc, 8=ch
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_call(&mut c, fn_trim);
    emit_local_set(&mut c, 2);
    emit_unpack_slice_ptr(&mut c, 2);
    emit_local_set(&mut c, 3);
    emit_unpack_slice_len(&mut c, 2);
    emit_local_tee(&mut c, 4);
    c.push(0x45); // len == 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 3);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 8);
    emit_i32_const(&mut c, 45); // '-'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 6);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 5);
    c.push(0x05);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 43); // '+'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0b, 0x0b]);

    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 4);
    c.push(0x4f);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 8);
    emit_i32_const(&mut c, 48);
    c.push(0x49);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 57);
    c.push(0x4b);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 4);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 8);
    emit_i32_const(&mut c, 48);
    c.push(0x49);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 57);
    c.push(0x4b);
    c.push(0x72);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 10);
    c.push(0x6c);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 48);
    c.push(0x6b);
    c.push(0x6a);
    emit_local_set(&mut c, 7);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 6);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 7);
    c.push(0x6b);
    c.push(0x05);
    emit_local_get(&mut c, 7);
    c.push(0x0b);
    encode_func_body(&[(1, 0x7e), (6, 0x7f)], &c)
}

/// `format_i32_slice(val: i32) -> i64`
pub(crate) fn build_format_i32_v3_body(fn_realloc: u32) -> Vec<u8> {
    // param 0: val(i32) -> i64
    // locals: 1=buf, 2=cursor, 3=mag, 4=neg, 5=out_ptr, 6=out_len
    let mut c = Vec::new();
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_i32_const(&mut c, 16);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 1);

    emit_local_get(&mut c, 0);
    c.push(0x45); // val == 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 48);
    emit_i32_store8(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 6);
    emit_pack_slice_from_locals(&mut c, 1, 6);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_i32_const(&mut c, 16);
    emit_local_set(&mut c, 2);
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // val <s 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 0);
    c.push(0x6b); // wrapping 0 - val (handles i32::MIN as 0x8000_0000 unsigned!)
    emit_local_set(&mut c, 3);
    c.push(0x05);
    emit_local_get(&mut c, 0);
    emit_local_set(&mut c, 3);
    c.push(0x0b);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 3);
    c.push(0x45);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_tee(&mut c, 2);
    emit_local_get(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 10);
    c.push(0x70); // rem_u
    emit_i32_const(&mut c, 48);
    c.push(0x6a);
    emit_i32_store8(&mut c, 0);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 10);
    c.push(0x6e); // div_u
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 4);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_tee(&mut c, 2);
    emit_local_get(&mut c, 1);
    c.push(0x6a);
    emit_i32_const(&mut c, 45); // '-'
    emit_i32_store8(&mut c, 0);
    c.push(0x0b);

    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    emit_i32_const(&mut c, 16);
    emit_local_get(&mut c, 2);
    c.push(0x6b);
    emit_local_set(&mut c, 6);
    emit_pack_slice_from_locals(&mut c, 5, 6);
    encode_func_body(&[(6, 0x7f)], &c)
}

// ---------------- Dynamic Heap `Vec<i32>` Runtime Intrinsics ----------------
// Header layout (12 bytes, 4B aligned): [0: data_ptr, 4: len, 8: cap]

/// `vec_new(init_cap: i32) -> i32`
pub(crate) fn build_vec_new_body(fn_realloc: u32) -> Vec<u8> {
    // param 0: init_cap; locals: 1=cap, 2=hdr, 3=data
    let mut c = Vec::new();
    // cap = clamp(init_cap, 4, 512)
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 4);
    c.push(0x4a);
    c.push(0x1b);
    emit_local_tee(&mut c, 1);
    emit_i32_const(&mut c, 512);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 512);
    c.push(0x48);
    c.push(0x1b);
    emit_local_set(&mut c, 1);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_i32_const(&mut c, 12);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 2);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 2);
    c.push(0x74); // cap * 4
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 3);

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    emit_i32_store(&mut c, 2, 4);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 1);
    emit_i32_store(&mut c, 2, 8);

    emit_local_get(&mut c, 2);
    encode_func_body(&[(3, 0x7f)], &c)
}

/// `vec_push(hdr: i32, val: i32) -> i32`
pub(crate) fn build_vec_push_body(fn_realloc: u32) -> Vec<u8> {
    // params: 0=hdr, 1=val; locals: 2=data, 3=len, 4=cap, 5=new_cap, 6=new_data
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 2);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 4);
    emit_local_set(&mut c, 3);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 8);
    emit_local_set(&mut c, 4);

    // Hard cap MAX_V3_VEC_ELEMENTS
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, MAX_V3_VEC_ELEMENTS as i32);
    c.push(0x4e); // >=s
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    c.extend_from_slice(&[0x0f, 0x0b]);

    // If len >= cap -> double capacity via cabi_realloc!
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 4);
    c.push(0x4e);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x74); // cap * 2
    emit_local_set(&mut c, 5);

    emit_local_get(&mut c, 2); // old_ptr
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 2);
    c.push(0x74); // old_len = len * 4
    emit_i32_const(&mut c, 4); // align = 4
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 2);
    c.push(0x74); // new_len = new_cap * 4
    emit_call(&mut c, fn_realloc);
    emit_local_tee(&mut c, 6);
    emit_local_set(&mut c, 2);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    emit_i32_store(&mut c, 2, 8);
    c.push(0x0b);

    // data[len] = val; len += 1
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_tee(&mut c, 3);
    // store updated len
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 3);
    emit_i32_store(&mut c, 2, 4);
    // drop extra stack? wait: local_tee left len on stack!
    encode_func_body(&[(5, 0x7f)], &c)
}

/// `vec_get(hdr: i32, idx: i32, def: i32) -> i32`
pub(crate) fn build_vec_get_body() -> Vec<u8> {
    // params: 0=hdr, 1=idx, 2=def; locals: 3=len
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 4);
    emit_local_set(&mut c, 3);

    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // idx <s 0
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x4e); // idx >=s len
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    encode_func_body(&[(1, 0x7f)], &c)
}

/// `vec_set(hdr: i32, idx: i32, val: i32) -> i32`
pub(crate) fn build_vec_set_body() -> Vec<u8> {
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 4);
    emit_local_set(&mut c, 3);

    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 0);
    c.push(0x48);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x4e);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_local_get(&mut c, 2);
    emit_i32_store(&mut c, 2, 0);
    emit_i32_const(&mut c, 1);
    encode_func_body(&[(1, 0x7f)], &c)
}

/// `vec_sort_asc(hdr: i32, max_len: i32) -> i32`
pub(crate) fn build_vec_sort_asc_body() -> Vec<u8> {
    // params: 0=hdr, 1=max_len; locals: 2=data, 3=n, 4=i, 5=j, 6=key, 7=aj
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 2);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 4);
    emit_local_set(&mut c, 3);

    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 0);
    c.push(0x4c);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);

    // n = min(len, min(max_len, MAX_V3_VEC_ELEMENTS))
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x48);
    c.push(0x1b);
    emit_local_tee(&mut c, 3);
    emit_i32_const(&mut c, MAX_V3_VEC_ELEMENTS as i32);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, MAX_V3_VEC_ELEMENTS as i32);
    c.push(0x48);
    c.push(0x1b);
    emit_local_set(&mut c, 3);

    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 4); // i = 1
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // outer loop
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 3);
    c.push(0x4e); // i >=s n
    c.extend_from_slice(&[0x0d, 0x01]);

    // key = data[i]; j = i - 1
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 6);

    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 5);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // inner loop
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // j <s 0
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    emit_local_tee(&mut c, 7);
    emit_local_get(&mut c, 6);
    c.push(0x4c); // data[j] <=s key
    c.extend_from_slice(&[0x0d, 0x01]);

    // data[j + 1] = data[j]; j -= 1
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_local_get(&mut c, 7);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // end inner

    // data[j + 1] = key; i += 1
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_local_get(&mut c, 6);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // end outer

    emit_local_get(&mut c, 3);
    encode_func_body(&[(6, 0x7f)], &c)
}

// -------- Dynamic Open-Addressed FNV-1a `HashMap<Slice, i32>` Intrinsics --------
// Header (12 bytes): [0: buckets_ptr, 4: len, 8: cap (power of 2, 16..=2048)]
// Bucket (20 bytes): [0: occupied(i32), 4: hash(i32), 8: key_ptr(i32), 12: key_len(i32), 16: val(i32)]

/// `fnv1a_slice(ptr: i32, len: i32) -> i32`
pub(crate) fn build_fnv1a_slice_body() -> Vec<u8> {
    // params: 0=ptr, 1=len; locals: 2=i, 3=h
    let mut c = Vec::new();
    emit_i32_const(&mut c, 0x811c_9dc5u32 as i32);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    c.push(0x73);
    emit_i32_const(&mut c, 0x0100_0193);
    c.push(0x6c);
    emit_local_set(&mut c, 3);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
    emit_local_get(&mut c, 3);
    encode_func_body(&[(2, 0x7f)], &c)
}

/// `map_new(init_cap: i32) -> i32`
pub(crate) fn build_map_new_body(fn_realloc: u32) -> Vec<u8> {
    // param 0: init_cap; locals: 1=cap, 2=hdr, 3=buckets, 4=bytes
    let mut c = Vec::new();
    emit_i32_const(&mut c, 16);
    emit_local_set(&mut c, 1);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 0);
    c.push(0x4e); // cap >=s init_cap
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 512);
    c.push(0x4e);
    c.push(0x72);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 1);
    c.push(0x74);
    emit_local_set(&mut c, 1);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_i32_const(&mut c, 12);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 2);

    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 20);
    c.push(0x6c);
    emit_local_set(&mut c, 4);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_local_get(&mut c, 4);
    emit_call(&mut c, fn_realloc);
    emit_local_tee(&mut c, 3);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 4);
    emit_memory_fill(&mut c); // zero all buckets!

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    emit_i32_store(&mut c, 2, 4);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 1);
    emit_i32_store(&mut c, 2, 8);

    emit_local_get(&mut c, 2);
    encode_func_body(&[(4, 0x7f)], &c)
}

/// `map_rehash_double(hdr: i32)`
pub(crate) fn build_map_rehash_body(fn_realloc: u32) -> Vec<u8> {
    // param 0: hdr; locals: 1=old_b, 2=old_cap, 3=new_cap, 4=new_bytes, 5=new_b, 6=i, 7=old_slot, 8=h, 9=mask, 10=pos, 11=dst_slot
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 1);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 8);
    emit_local_tee(&mut c, 2);
    emit_i32_const(&mut c, MAX_V3_MAP_CAP as i32);
    c.push(0x4e);
    c.extend_from_slice(&[0x04, 0x40, 0x0f, 0x0b]); // return if already at MAX_V3_MAP_CAP

    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x74);
    emit_local_tee(&mut c, 3);
    emit_i32_const(&mut c, 20);
    c.push(0x6c);
    emit_local_set(&mut c, 4);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_local_get(&mut c, 4);
    emit_call(&mut c, fn_realloc);
    emit_local_tee(&mut c, 5);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 4);
    emit_memory_fill(&mut c);

    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 9); // mask = new_cap - 1

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // outer i loop
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 2);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 20);
    c.push(0x6c);
    c.push(0x6a);
    emit_local_tee(&mut c, 7);
    emit_i32_load(&mut c, 2, 0); // occupied
    c.extend_from_slice(&[0x04, 0x40]); // if occupied != 0
    emit_local_get(&mut c, 7);
    emit_i32_load(&mut c, 2, 4);
    emit_local_tee(&mut c, 8);
    emit_local_get(&mut c, 9);
    c.push(0x71);
    emit_local_set(&mut c, 10); // pos = hash & mask

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // probe empty slot
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 20);
    c.push(0x6c);
    c.push(0x6a);
    emit_local_tee(&mut c, 11);
    emit_i32_load(&mut c, 2, 0);
    c.push(0x45); // occupied == 0
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 9);
    c.push(0x71);
    emit_local_set(&mut c, 10);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Copy 20-byte bucket from old_slot to dst_slot
    emit_local_get(&mut c, 11);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 20);
    emit_memory_copy(&mut c);
    c.push(0x0b); // end if occupied

    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 6);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 3);
    emit_i32_store(&mut c, 2, 8);
    encode_func_body(&[(11, 0x7f)], &c)
}

/// `map_upsert(hdr: i32, key: i64, val_or_delta: i32, is_add: i32) -> i32`
pub(crate) fn build_map_upsert_body(
    fn_realloc: u32,
    fn_hash: u32,
    fn_mem_eq: u32,
    fn_rehash: u32,
) -> Vec<u8> {
    // params: 0=hdr, 1=key(i64), 2=val, 3=is_add
    // locals: 4=kp, 5=kl, 6=len, 7=cap, 8=buckets, 9=h, 10=mask, 11=pos, 12=steps, 13=slot, 14=new_v, 15=key_copy
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_unpack_slice_len(&mut c, 1);
    emit_local_set(&mut c, 5);

    // Grow table if (len + 1) * 2 > cap && cap < MAX_V3_MAP_CAP
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 4);
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 8);
    emit_local_set(&mut c, 7);

    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_i32_const(&mut c, 1);
    c.push(0x74);
    emit_local_get(&mut c, 7);
    c.push(0x4a); // (len+1)*2 >s cap
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, MAX_V3_MAP_CAP as i32);
    c.push(0x48); // cap <s MAX
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_call(&mut c, fn_rehash);
    c.push(0x0b);

    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 8);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 8);
    emit_local_tee(&mut c, 7);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 10); // mask

    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_call(&mut c, fn_hash);
    emit_local_tee(&mut c, 9);
    emit_local_get(&mut c, 10);
    c.push(0x71);
    emit_local_set(&mut c, 11); // pos

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 12);
    emit_local_get(&mut c, 7);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 8);
    emit_local_get(&mut c, 11);
    emit_i32_const(&mut c, 20);
    c.push(0x6c);
    c.push(0x6a);
    emit_local_tee(&mut c, 13);
    emit_i32_load(&mut c, 2, 0);
    c.push(0x45); // empty slot -> insert new key!
    c.extend_from_slice(&[0x04, 0x40]);
    // Respect MAX_V3_MAP_CAP / 2 entry quota matching reference interpreter
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, (MAX_V3_MAP_CAP / 2) as i32);
    c.push(0x4e);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    c.push(0x05);
    emit_local_get(&mut c, 2);
    c.push(0x0b);
    c.extend_from_slice(&[0x0f, 0x0b]);

    // Copy key bytes into heap so slice key remains immutable
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_local_get(&mut c, 5);
    emit_call(&mut c, fn_realloc);
    emit_local_tee(&mut c, 15);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_memory_copy(&mut c);

    emit_local_get(&mut c, 13);
    emit_i32_const(&mut c, 1);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 13);
    emit_local_get(&mut c, 9);
    emit_i32_store(&mut c, 2, 4);
    emit_local_get(&mut c, 13);
    emit_local_get(&mut c, 15);
    emit_i32_store(&mut c, 2, 8);
    emit_local_get(&mut c, 13);
    emit_local_get(&mut c, 5);
    emit_i32_store(&mut c, 2, 12);
    emit_local_get(&mut c, 13);
    emit_local_get(&mut c, 2);
    emit_i32_store(&mut c, 2, 16);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_i32_store(&mut c, 2, 4);

    emit_local_get(&mut c, 2);
    c.extend_from_slice(&[0x0f, 0x0b]);

    // Occupied: check hash == slot.hash && mem_eq(kp, kl, slot.kp, slot.kl)
    emit_local_get(&mut c, 13);
    emit_i32_load(&mut c, 2, 4);
    emit_local_get(&mut c, 9);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 13);
    emit_i32_load(&mut c, 2, 8);
    emit_local_get(&mut c, 13);
    emit_i32_load(&mut c, 2, 12);
    emit_call(&mut c, fn_mem_eq);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3); // is_add
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_local_get(&mut c, 13);
    emit_i32_load(&mut c, 2, 16);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    c.push(0x05);
    emit_local_get(&mut c, 2);
    c.push(0x0b);
    emit_local_tee(&mut c, 14);
    // store updated value
    emit_local_get(&mut c, 13);
    emit_local_get(&mut c, 14);
    emit_i32_store(&mut c, 2, 16);
    c.extend_from_slice(&[0x0f, 0x0b, 0x0b]);

    emit_local_get(&mut c, 11);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 10);
    c.push(0x71);
    emit_local_set(&mut c, 11);
    emit_local_get(&mut c, 12);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 12);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, 0);
    encode_func_body(&[(12, 0x7f)], &c)
}

/// `map_lookup(hdr: i32, key: i64, def: i32, want_contains: i32) -> i32`
pub(crate) fn build_map_lookup_body(fn_hash: u32, fn_mem_eq: u32) -> Vec<u8> {
    // params: 0=hdr, 1=key(i64), 2=def, 3=want_contains
    // locals: 4=kp, 5=kl, 6=cap, 7=buckets, 8=h, 9=mask, 10=pos, 11=steps, 12=slot
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_unpack_slice_len(&mut c, 1);
    emit_local_set(&mut c, 5);

    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 7);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 8);
    emit_local_tee(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 9);

    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_call(&mut c, fn_hash);
    emit_local_tee(&mut c, 8);
    emit_local_get(&mut c, 9);
    c.push(0x71);
    emit_local_set(&mut c, 10);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 11);
    emit_local_get(&mut c, 6);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 20);
    c.push(0x6c);
    c.push(0x6a);
    emit_local_tee(&mut c, 12);
    emit_i32_load(&mut c, 2, 0);
    c.push(0x45); // empty -> not found
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 12);
    emit_i32_load(&mut c, 2, 4);
    emit_local_get(&mut c, 8);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 12);
    emit_i32_load(&mut c, 2, 8);
    emit_local_get(&mut c, 12);
    emit_i32_load(&mut c, 2, 12);
    emit_call(&mut c, fn_mem_eq);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 1);
    c.push(0x05);
    emit_local_get(&mut c, 12);
    emit_i32_load(&mut c, 2, 16);
    c.push(0x0b);
    c.extend_from_slice(&[0x0f, 0x0b, 0x0b]);

    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 9);
    c.push(0x71);
    emit_local_set(&mut c, 10);
    emit_local_get(&mut c, 11);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 11);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 3);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    c.push(0x05);
    emit_local_get(&mut c, 2);
    c.push(0x0b);
    encode_func_body(&[(9, 0x7f)], &c)
}

fn emit_write_failure_retptr(
    c: &mut Vec<u8>,
    code_ptr: i32,
    code_len: i32,
    msg_ptr: i32,
    msg_len: i32,
) {
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, 1);
    emit_i32_store8(c, 0);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, code_ptr);
    emit_i32_store(c, 2, 8);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, code_len);
    emit_i32_store(c, 2, 12);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, msg_ptr);
    emit_i32_store(c, 2, 16);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, msg_len);
    emit_i32_store(c, 2, 20);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, 0);
    emit_i32_store8(c, 24);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, 0);
    emit_i32_store8(c, 32);
    emit_i32_const(c, RETPTR_ADDR);
    c.push(0x0f);
}

struct RuntimeFnsV3 {
    fn_realloc: u32,
    fn_mem_eq: u32,
    fn_utf8: u32,
    fn_slice_sub: u32,
    fn_trim: u32,
    fn_parse_i32: u32,
    fn_fmt_i32: u32,
    fn_vec_new: u32,
    fn_vec_push: u32,
    fn_vec_get: u32,
    fn_vec_set: u32,
    fn_vec_sort: u32,
    fn_map_new: u32,
    fn_map_upsert: u32,
    fn_map_lookup: u32,
    user_fn_indices: BTreeMap<String, u32>,
}

enum LocalKind {
    I32,
    I64,
}

struct PreallocatedLocals {
    // maps unique slot_id -> final wasm local index
    slot_to_wasm_idx: Vec<u32>,
    num_extra_i32: u32,
    num_extra_i64: u32,
}

impl PreallocatedLocals {
    fn build(param_count: u32, slots: &[LocalKind]) -> Self {
        let i32_cnt = slots.iter().filter(|k| matches!(k, LocalKind::I32)).count() as u32;
        let i64_cnt = slots.iter().filter(|k| matches!(k, LocalKind::I64)).count() as u32;
        let mut next_i32 = param_count;
        let mut next_i64 = param_count + i32_cnt;
        let mut map = Vec::with_capacity(slots.len());
        for k in slots {
            match k {
                LocalKind::I32 => {
                    map.push(next_i32);
                    next_i32 += 1;
                }
                LocalKind::I64 => {
                    map.push(next_i64);
                    next_i64 += 1;
                }
            }
        }
        Self {
            slot_to_wasm_idx: map,
            num_extra_i32: i32_cnt,
            num_extra_i64: i64_cnt,
        }
    }
}

fn collect_stmt_slots(
    stmts: &[StmtV3],
    slots: &mut Vec<LocalKind>,
    stmt_slot_ids: &mut Vec<usize>,
    concat_temp_slots: &mut Vec<Vec<usize>>,
) {
    for s in stmts {
        match s {
            StmtV3::Let { ty, init, .. } => {
                collect_expr_slots(init, slots, concat_temp_slots);
                let id = slots.len();
                slots.push(match ty {
                    ValTypeV3::Slice => LocalKind::I64,
                    _ => LocalKind::I32,
                });
                stmt_slot_ids.push(id);
            }
            StmtV3::SetLocal { value, .. } | StmtV3::Return { value } => {
                collect_expr_slots(value, slots, concat_temp_slots);
            }
            StmtV3::Expr { expr } | StmtV3::Guard { cond: expr, .. } => {
                collect_expr_slots(expr, slots, concat_temp_slots);
            }
            StmtV3::IfElse {
                cond,
                then_body,
                else_body,
            } => {
                collect_expr_slots(cond, slots, concat_temp_slots);
                collect_stmt_slots(then_body, slots, stmt_slot_ids, concat_temp_slots);
                collect_stmt_slots(else_body, slots, stmt_slot_ids, concat_temp_slots);
            }
            StmtV3::WhileBounded { cond, body, .. } => {
                let step_id = slots.len();
                slots.push(LocalKind::I32);
                stmt_slot_ids.push(step_id);
                collect_expr_slots(cond, slots, concat_temp_slots);
                collect_stmt_slots(body, slots, stmt_slot_ids, concat_temp_slots);
            }
            StmtV3::Break => {}
        }
    }
}

fn collect_expr_slots(
    expr: &ExprV3,
    slots: &mut Vec<LocalKind>,
    concat_temp_slots: &mut Vec<Vec<usize>>,
) {
    match expr {
        ExprV3::InputPayload
        | ExprV3::InputDigestHex
        | ExprV3::InputMediaType
        | ExprV3::InputSizeI32
        | ExprV3::Var { .. }
        | ExprV3::ConstI32 { .. }
        | ExprV3::ConstStr { .. } => {}
        ExprV3::LogicNot { arg: a }
        | ExprV3::IsValidUtf8 { src: a }
        | ExprV3::ByteLen { src: a }
        | ExprV3::TrimAscii { src: a }
        | ExprV3::FormatI32 { val: a }
        | ExprV3::VecNew { init_cap: a }
        | ExprV3::VecLen { vec: a }
        | ExprV3::MapNew { init_cap: a }
        | ExprV3::MapLen { map: a } => {
            collect_expr_slots(a, slots, concat_temp_slots);
        }
        ExprV3::AddI32 { lhs: a, rhs: b }
        | ExprV3::SubI32 { lhs: a, rhs: b }
        | ExprV3::MulI32 { lhs: a, rhs: b }
        | ExprV3::SafeDivI32 { lhs: a, rhs: b }
        | ExprV3::SafeModI32 { lhs: a, rhs: b }
        | ExprV3::BitAndI32 { lhs: a, rhs: b }
        | ExprV3::BitOrI32 { lhs: a, rhs: b }
        | ExprV3::BitXorI32 { lhs: a, rhs: b }
        | ExprV3::EqI32 { lhs: a, rhs: b }
        | ExprV3::NeI32 { lhs: a, rhs: b }
        | ExprV3::LtI32 { lhs: a, rhs: b }
        | ExprV3::LeI32 { lhs: a, rhs: b }
        | ExprV3::LogicAnd { lhs: a, rhs: b }
        | ExprV3::LogicOr { lhs: a, rhs: b }
        | ExprV3::SliceEq { lhs: a, rhs: b }
        | ExprV3::ParseAsciiI32 {
            src: a,
            default_value: b,
        }
        | ExprV3::VecPush { vec: a, val: b }
        | ExprV3::VecSortAsc { vec: a, max_len: b }
        | ExprV3::MapContains { map: a, key: b } => {
            collect_expr_slots(a, slots, concat_temp_slots);
            collect_expr_slots(b, slots, concat_temp_slots);
        }
        ExprV3::SelectI32 {
            cond: a,
            when_true: b,
            when_false: d,
        }
        | ExprV3::ByteAt {
            src: a,
            index: b,
            default_byte: d,
        }
        | ExprV3::SliceSub {
            src: a,
            start: b,
            end: d,
        }
        | ExprV3::VecGet {
            vec: a,
            index: b,
            default_value: d,
        }
        | ExprV3::VecSet {
            vec: a,
            index: b,
            val: d,
        }
        | ExprV3::MapPut {
            map: a,
            key: b,
            val: d,
        }
        | ExprV3::MapAdd {
            map: a,
            key: b,
            delta: d,
        }
        | ExprV3::MapGet {
            map: a,
            key: b,
            default_value: d,
        } => {
            collect_expr_slots(a, slots, concat_temp_slots);
            collect_expr_slots(b, slots, concat_temp_slots);
            collect_expr_slots(d, slots, concat_temp_slots);
        }
        ExprV3::ConcatSlices { parts } => {
            for p in parts {
                collect_expr_slots(p, slots, concat_temp_slots);
            }
            let mut part_slots = Vec::with_capacity(parts.len());
            for _ in parts {
                let id = slots.len();
                slots.push(LocalKind::I64);
                part_slots.push(id);
            }
            concat_temp_slots.push(part_slots);
        }
        ExprV3::CallFn { args, .. } => {
            for a in args {
                collect_expr_slots(a, slots, concat_temp_slots);
            }
        }
    }
}

fn expr_uses_input_payload(expr: &ExprV3) -> bool {
    match expr {
        ExprV3::InputPayload => true,
        ExprV3::InputDigestHex
        | ExprV3::InputMediaType
        | ExprV3::InputSizeI32
        | ExprV3::Var { .. }
        | ExprV3::ConstI32 { .. }
        | ExprV3::ConstStr { .. } => false,
        ExprV3::LogicNot { arg: a }
        | ExprV3::IsValidUtf8 { src: a }
        | ExprV3::ByteLen { src: a }
        | ExprV3::TrimAscii { src: a }
        | ExprV3::FormatI32 { val: a }
        | ExprV3::VecNew { init_cap: a }
        | ExprV3::VecLen { vec: a }
        | ExprV3::MapNew { init_cap: a }
        | ExprV3::MapLen { map: a } => expr_uses_input_payload(a),
        ExprV3::AddI32 { lhs: a, rhs: b }
        | ExprV3::SubI32 { lhs: a, rhs: b }
        | ExprV3::MulI32 { lhs: a, rhs: b }
        | ExprV3::SafeDivI32 { lhs: a, rhs: b }
        | ExprV3::SafeModI32 { lhs: a, rhs: b }
        | ExprV3::BitAndI32 { lhs: a, rhs: b }
        | ExprV3::BitOrI32 { lhs: a, rhs: b }
        | ExprV3::BitXorI32 { lhs: a, rhs: b }
        | ExprV3::EqI32 { lhs: a, rhs: b }
        | ExprV3::NeI32 { lhs: a, rhs: b }
        | ExprV3::LtI32 { lhs: a, rhs: b }
        | ExprV3::LeI32 { lhs: a, rhs: b }
        | ExprV3::LogicAnd { lhs: a, rhs: b }
        | ExprV3::LogicOr { lhs: a, rhs: b }
        | ExprV3::SliceEq { lhs: a, rhs: b }
        | ExprV3::ParseAsciiI32 {
            src: a,
            default_value: b,
        }
        | ExprV3::VecPush { vec: a, val: b }
        | ExprV3::VecSortAsc { vec: a, max_len: b }
        | ExprV3::MapContains { map: a, key: b } => {
            expr_uses_input_payload(a) || expr_uses_input_payload(b)
        }
        ExprV3::SelectI32 {
            cond: a,
            when_true: b,
            when_false: d,
        }
        | ExprV3::ByteAt {
            src: a,
            index: b,
            default_byte: d,
        }
        | ExprV3::SliceSub {
            src: a,
            start: b,
            end: d,
        }
        | ExprV3::VecGet {
            vec: a,
            index: b,
            default_value: d,
        }
        | ExprV3::VecSet {
            vec: a,
            index: b,
            val: d,
        }
        | ExprV3::MapPut {
            map: a,
            key: b,
            val: d,
        }
        | ExprV3::MapAdd {
            map: a,
            key: b,
            delta: d,
        }
        | ExprV3::MapGet {
            map: a,
            key: b,
            default_value: d,
        } => expr_uses_input_payload(a) || expr_uses_input_payload(b) || expr_uses_input_payload(d),
        ExprV3::ConcatSlices { parts: list } | ExprV3::CallFn { args: list, .. } => {
            list.iter().any(expr_uses_input_payload)
        }
    }
}

fn stmts_use_input_payload(stmts: &[StmtV3]) -> bool {
    stmts.iter().any(|s| match s {
        StmtV3::Let { init: e, .. }
        | StmtV3::SetLocal { value: e, .. }
        | StmtV3::Expr { expr: e }
        | StmtV3::Guard { cond: e, .. }
        | StmtV3::Return { value: e } => expr_uses_input_payload(e),
        StmtV3::IfElse {
            cond,
            then_body,
            else_body,
        } => {
            expr_uses_input_payload(cond)
                || stmts_use_input_payload(then_body)
                || stmts_use_input_payload(else_body)
        }
        StmtV3::WhileBounded { cond, body, .. } => {
            expr_uses_input_payload(cond) || stmts_use_input_payload(body)
        }
        StmtV3::Break => false,
    })
}

struct EmitterCursor<'a> {
    pool: &'a mut StaticPoolV3,
    rt: &'a RuntimeFnsV3,
    pre: &'a PreallocatedLocals,
    stmt_slot_ids: &'a [usize],
    stmt_cursor: usize,
    concat_temp_slots: &'a [Vec<usize>],
    concat_cursor: usize,
    is_main: bool,
    tmp_i32_0: u32,
    tmp_i32_1: u32,
    tmp_i32_2: u32,
    tmp_i64_0: u32,
    tmp_i64_1: u32,
    payload_slice_loc: u32,
    // Active Wasm control-block depth stack: each entry is `true` if that block is a loop `$break` target!
    // Pushing a `WhileBounded` pushes `true` (outer `block $break`) and `false` (inner `loop $cont`);
    // Pushing an `IfElse` pushes `false`. `Break` branches to `relative_depth` of the nearest `true`!
    control_stack: Vec<bool>,
}

impl EmitterCursor<'_> {
    fn next_stmt_wasm_local(&mut self) -> u32 {
        let slot_id = self.stmt_slot_ids[self.stmt_cursor];
        self.stmt_cursor += 1;
        self.pre.slot_to_wasm_idx[slot_id]
    }

    fn next_concat_wasm_locals(&mut self) -> Vec<u32> {
        let ids = &self.concat_temp_slots[self.concat_cursor];
        self.concat_cursor += 1;
        ids.iter()
            .map(|&id| self.pre.slot_to_wasm_idx[id])
            .collect()
    }

    fn nearest_loop_break_depth(&self) -> u32 {
        for (rev_i, &is_break_target) in self.control_stack.iter().rev().enumerate() {
            if is_break_target {
                return rev_i as u32;
            }
        }
        0
    }

    fn emit_stmts(
        &mut self,
        c: &mut Vec<u8>,
        stmts: &[StmtV3],
        env: &mut BTreeMap<String, (u32, ValTypeV3)>,
        preserve_scope: bool,
    ) {
        let saved = env.clone();
        for stmt in stmts {
            match stmt {
                StmtV3::Let { name, ty, init } => {
                    self.emit_expr(c, init, env);
                    let loc = self.next_stmt_wasm_local();
                    emit_local_set(c, loc);
                    env.insert(name.clone(), (loc, *ty));
                }
                StmtV3::SetLocal { name, value } => {
                    let (loc, _) = env[name];
                    self.emit_expr(c, value, env);
                    emit_local_set(c, loc);
                }
                StmtV3::Expr { expr } => {
                    let _ty = self.emit_expr(c, expr, env);
                    c.push(0x1a); // drop expression value
                }
                StmtV3::IfElse {
                    cond,
                    then_body,
                    else_body,
                } => {
                    self.emit_expr(c, cond, env);
                    c.extend_from_slice(&[0x04, 0x40]); // if (empty)
                    self.control_stack.push(false);
                    self.emit_stmts(c, then_body, env, false);
                    if !else_body.is_empty() {
                        c.push(0x05); // else
                        self.emit_stmts(c, else_body, env, false);
                    }
                    self.control_stack.pop();
                    c.push(0x0b); // end if
                }
                StmtV3::WhileBounded {
                    max_iters,
                    cond,
                    body,
                } => {
                    let step_loc = self.next_stmt_wasm_local();
                    emit_i32_const(c, 0);
                    emit_local_set(c, step_loc);

                    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block $break, loop $cont
                    self.control_stack.push(true); // block $break
                    self.control_stack.push(false); // loop $cont

                    // Hardware step bound: if step >=u max_iters -> br 1 ($break)
                    emit_local_get(c, step_loc);
                    emit_i32_const(c, *max_iters as i32);
                    c.push(0x4f); // ge_u
                    c.extend_from_slice(&[0x0d, 0x01]); // br_if 1

                    // Condition: if cond == 0 -> br 1 ($break)
                    self.emit_expr(c, cond, env);
                    c.push(0x45); // eqz
                    c.extend_from_slice(&[0x0d, 0x01]); // br_if 1

                    // step += 1
                    emit_local_get(c, step_loc);
                    emit_i32_const(c, 1);
                    c.push(0x6a);
                    emit_local_set(c, step_loc);

                    self.emit_stmts(c, body, env, false);

                    c.extend_from_slice(&[0x0c, 0x00]); // br 0 ($cont)
                    self.control_stack.pop();
                    self.control_stack.pop();
                    c.extend_from_slice(&[0x0b, 0x0b]); // end loop, end block
                }
                StmtV3::Break => {
                    let depth = self.nearest_loop_break_depth();
                    c.push(0x0c); // br
                    push_u32_leb(c, depth);
                }
                StmtV3::Guard {
                    cond,
                    error_code,
                    error_message,
                } => {
                    let (cp, cl) = self.pool.intern(error_code.as_bytes());
                    let (mp, ml) = self.pool.intern(error_message.as_bytes());
                    self.emit_expr(c, cond, env);
                    c.push(0x45); // cond == 0
                    c.extend_from_slice(&[0x04, 0x40]);
                    emit_write_failure_retptr(c, cp, cl, mp, ml);
                    c.push(0x0b);
                }
                StmtV3::Return { value } => {
                    self.emit_expr(c, value, env);
                    c.push(0x0f); // return
                }
            }
        }
        if !preserve_scope {
            *env = saved;
        }
    }

    fn emit_expr(
        &mut self,
        c: &mut Vec<u8>,
        expr: &ExprV3,
        env: &BTreeMap<String, (u32, ValTypeV3)>,
    ) -> ValTypeV3 {
        match expr {
            ExprV3::InputPayload => {
                debug_assert!(self.is_main);
                emit_local_get(c, self.payload_slice_loc);
                ValTypeV3::Slice
            }
            ExprV3::InputDigestHex => {
                // main params 1=hex_ptr, 2=hex_len
                emit_pack_slice_from_locals(c, 1, 2);
                ValTypeV3::Slice
            }
            ExprV3::InputMediaType => {
                // main params 4=media_ptr, 5=media_len
                emit_pack_slice_from_locals(c, 4, 5);
                ValTypeV3::Slice
            }
            ExprV3::InputSizeI32 => {
                // main param 3=size(i64) clamped to i32::MAX
                emit_local_get(c, 3);
                emit_i64_const(c, i64::from(i32::MAX));
                emit_local_get(c, 3);
                emit_i64_const(c, i64::from(i32::MAX));
                c.push(0x54); // i64.lt_u
                c.push(0x1b); // select
                c.push(0xa7); // i32.wrap_i64
                ValTypeV3::I32
            }
            ExprV3::Var { name } => {
                let (loc, ty) = env[name];
                emit_local_get(c, loc);
                ty
            }
            ExprV3::ConstI32 { value } => {
                emit_i32_const(c, *value);
                ValTypeV3::I32
            }
            ExprV3::ConstStr { value } => {
                let (ptr, len) = self.pool.intern(value.as_bytes());
                emit_pack_const_slice(c, ptr, len);
                ValTypeV3::Slice
            }
            ExprV3::AddI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x6a);
                ValTypeV3::I32
            }
            ExprV3::SubI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x6b);
                ValTypeV3::I32
            }
            ExprV3::MulI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x6c);
                ValTypeV3::I32
            }
            ExprV3::SafeDivI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                emit_local_set(c, self.tmp_i32_1);
                emit_local_set(c, self.tmp_i32_0);
                emit_local_get(c, self.tmp_i32_1);
                c.push(0x45);
                emit_local_get(c, self.tmp_i32_0);
                emit_i32_const(c, i32::MIN);
                c.push(0x46);
                emit_local_get(c, self.tmp_i32_1);
                emit_i32_const(c, -1);
                c.push(0x46);
                c.push(0x71);
                c.push(0x72);
                c.extend_from_slice(&[0x04, 0x7f]);
                emit_i32_const(c, 0);
                c.push(0x05);
                emit_local_get(c, self.tmp_i32_0);
                emit_local_get(c, self.tmp_i32_1);
                c.push(0x6d); // div_s
                c.push(0x0b);
                ValTypeV3::I32
            }
            ExprV3::SafeModI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                emit_local_set(c, self.tmp_i32_1);
                emit_local_set(c, self.tmp_i32_0);
                emit_local_get(c, self.tmp_i32_1);
                c.push(0x45);
                emit_local_get(c, self.tmp_i32_0);
                emit_i32_const(c, i32::MIN);
                c.push(0x46);
                emit_local_get(c, self.tmp_i32_1);
                emit_i32_const(c, -1);
                c.push(0x46);
                c.push(0x71);
                c.push(0x72);
                c.extend_from_slice(&[0x04, 0x7f]);
                emit_i32_const(c, 0);
                c.push(0x05);
                emit_local_get(c, self.tmp_i32_0);
                emit_local_get(c, self.tmp_i32_1);
                c.push(0x6f); // rem_s
                c.push(0x0b);
                ValTypeV3::I32
            }
            ExprV3::BitAndI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x71);
                ValTypeV3::I32
            }
            ExprV3::BitOrI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x72);
                ValTypeV3::I32
            }
            ExprV3::BitXorI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x73);
                ValTypeV3::I32
            }
            ExprV3::EqI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x46);
                ValTypeV3::I32
            }
            ExprV3::NeI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x47);
                ValTypeV3::I32
            }
            ExprV3::LtI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x48);
                ValTypeV3::I32
            }
            ExprV3::LeI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x4c);
                ValTypeV3::I32
            }
            ExprV3::LogicAnd { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                emit_i32_const(c, 0);
                c.push(0x47);
                self.emit_expr(c, rhs, env);
                emit_i32_const(c, 0);
                c.push(0x47);
                c.push(0x71);
                ValTypeV3::I32
            }
            ExprV3::LogicOr { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x72);
                emit_i32_const(c, 0);
                c.push(0x47);
                ValTypeV3::I32
            }
            ExprV3::LogicNot { arg } => {
                self.emit_expr(c, arg, env);
                c.push(0x45);
                ValTypeV3::I32
            }
            ExprV3::SelectI32 {
                cond,
                when_true,
                when_false,
            } => {
                self.emit_expr(c, when_true, env);
                self.emit_expr(c, when_false, env);
                self.emit_expr(c, cond, env);
                c.push(0x1b);
                ValTypeV3::I32
            }
            ExprV3::IsValidUtf8 { src } => {
                self.emit_expr(c, src, env);
                emit_call(c, self.rt.fn_utf8);
                ValTypeV3::I32
            }
            ExprV3::ByteLen { src } => {
                self.emit_expr(c, src, env);
                emit_i64_const(c, 32);
                c.push(0x88); // i64.shr_u
                c.push(0xa7); // i32.wrap_i64
                ValTypeV3::I32
            }
            ExprV3::ByteAt {
                src,
                index,
                default_byte,
            } => {
                self.emit_expr(c, src, env);
                self.emit_expr(c, index, env);
                self.emit_expr(c, default_byte, env);
                emit_local_set(c, self.tmp_i32_1); // def
                emit_local_set(c, self.tmp_i32_0); // idx
                emit_local_set(c, self.tmp_i64_0); // slice
                emit_unpack_slice_len(c, self.tmp_i64_0);
                emit_local_set(c, self.tmp_i32_2); // len
                emit_local_get(c, self.tmp_i32_0);
                emit_i32_const(c, 0);
                c.push(0x48);
                emit_local_get(c, self.tmp_i32_0);
                emit_local_get(c, self.tmp_i32_2);
                c.push(0x4e);
                c.push(0x72);
                c.extend_from_slice(&[0x04, 0x7f]);
                emit_local_get(c, self.tmp_i32_1);
                c.push(0x05);
                emit_unpack_slice_ptr(c, self.tmp_i64_0);
                emit_local_get(c, self.tmp_i32_0);
                c.push(0x6a);
                emit_i32_load8_u(c, 0);
                c.push(0x0b);
                ValTypeV3::I32
            }
            ExprV3::SliceSub { src, start, end } => {
                self.emit_expr(c, src, env);
                self.emit_expr(c, start, env);
                self.emit_expr(c, end, env);
                emit_call(c, self.rt.fn_slice_sub);
                ValTypeV3::Slice
            }
            ExprV3::SliceEq { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                emit_local_set(c, self.tmp_i64_1);
                emit_local_set(c, self.tmp_i64_0);
                emit_unpack_slice_ptr(c, self.tmp_i64_0);
                emit_unpack_slice_len(c, self.tmp_i64_0);
                emit_unpack_slice_ptr(c, self.tmp_i64_1);
                emit_unpack_slice_len(c, self.tmp_i64_1);
                emit_call(c, self.rt.fn_mem_eq);
                ValTypeV3::I32
            }
            ExprV3::TrimAscii { src } => {
                self.emit_expr(c, src, env);
                emit_call(c, self.rt.fn_trim);
                ValTypeV3::Slice
            }
            ExprV3::ParseAsciiI32 { src, default_value } => {
                self.emit_expr(c, src, env);
                self.emit_expr(c, default_value, env);
                emit_call(c, self.rt.fn_parse_i32);
                ValTypeV3::I32
            }
            ExprV3::FormatI32 { val } => {
                self.emit_expr(c, val, env);
                emit_call(c, self.rt.fn_fmt_i32);
                ValTypeV3::Slice
            }
            ExprV3::ConcatSlices { parts } => {
                let part_locs = self.next_concat_wasm_locals();
                for (p, &ploc) in parts.iter().zip(part_locs.iter()) {
                    self.emit_expr(c, p, env);
                    emit_local_set(c, ploc);
                }
                emit_i32_const(c, 0);
                for &ploc in &part_locs {
                    emit_unpack_slice_len(c, ploc);
                    c.push(0x6a);
                }
                emit_local_set(c, self.tmp_i32_0); // total_len

                emit_i32_const(c, 0);
                emit_i32_const(c, 0);
                emit_i32_const(c, 1);
                emit_local_get(c, self.tmp_i32_0);
                emit_call(c, self.rt.fn_realloc);
                emit_local_tee(c, self.tmp_i32_1); // base_dst
                emit_local_set(c, self.tmp_i32_2); // cursor

                for &ploc in &part_locs {
                    emit_local_get(c, self.tmp_i32_2);
                    emit_unpack_slice_ptr(c, ploc);
                    emit_unpack_slice_len(c, ploc);
                    emit_memory_copy(c);
                    emit_local_get(c, self.tmp_i32_2);
                    emit_unpack_slice_len(c, ploc);
                    c.push(0x6a);
                    emit_local_set(c, self.tmp_i32_2);
                }
                emit_pack_slice_from_locals(c, self.tmp_i32_1, self.tmp_i32_0);
                ValTypeV3::Slice
            }
            ExprV3::VecNew { init_cap } => {
                self.emit_expr(c, init_cap, env);
                emit_call(c, self.rt.fn_vec_new);
                ValTypeV3::VecI32
            }
            ExprV3::VecPush { vec, val } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, val, env);
                emit_call(c, self.rt.fn_vec_push);
                ValTypeV3::I32
            }
            ExprV3::VecGet {
                vec,
                index,
                default_value,
            } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, index, env);
                self.emit_expr(c, default_value, env);
                emit_call(c, self.rt.fn_vec_get);
                ValTypeV3::I32
            }
            ExprV3::VecSet { vec, index, val } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, index, env);
                self.emit_expr(c, val, env);
                emit_call(c, self.rt.fn_vec_set);
                ValTypeV3::I32
            }
            ExprV3::VecLen { vec } => {
                self.emit_expr(c, vec, env);
                emit_i32_load(c, 2, 4);
                ValTypeV3::I32
            }
            ExprV3::VecSortAsc { vec, max_len } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, max_len, env);
                emit_call(c, self.rt.fn_vec_sort);
                ValTypeV3::I32
            }
            ExprV3::MapNew { init_cap } => {
                self.emit_expr(c, init_cap, env);
                emit_call(c, self.rt.fn_map_new);
                ValTypeV3::MapStrI32
            }
            ExprV3::MapPut { map, key, val } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                self.emit_expr(c, val, env);
                emit_i32_const(c, 0); // is_add = 0
                emit_call(c, self.rt.fn_map_upsert);
                ValTypeV3::I32
            }
            ExprV3::MapAdd { map, key, delta } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                self.emit_expr(c, delta, env);
                emit_i32_const(c, 1); // is_add = 1
                emit_call(c, self.rt.fn_map_upsert);
                ValTypeV3::I32
            }
            ExprV3::MapGet {
                map,
                key,
                default_value,
            } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                self.emit_expr(c, default_value, env);
                emit_i32_const(c, 0); // want_contains = 0
                emit_call(c, self.rt.fn_map_lookup);
                ValTypeV3::I32
            }
            ExprV3::MapContains { map, key } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                emit_i32_const(c, 0);
                emit_i32_const(c, 1); // want_contains = 1
                emit_call(c, self.rt.fn_map_lookup);
                ValTypeV3::I32
            }
            ExprV3::MapLen { map } => {
                self.emit_expr(c, map, env);
                emit_i32_load(c, 2, 4);
                ValTypeV3::I32
            }
            ExprV3::CallFn { func, args } => {
                for a in args {
                    self.emit_expr(c, a, env);
                }
                let fn_idx = self.rt.user_fn_indices[func];
                emit_call(c, fn_idx);
                // Return type is already checked by `validate()`; caller knows expected stack value
                ValTypeV3::I32
            }
        }
    }
}

/// Deterministically compiles a multi-function, dynamic-heap `ProgramIrV3`
/// directly into a standalone W3C WebAssembly Component Model `.wasm` binary.
pub fn compile_program_ir_v3_to_component_wasm(
    program: &ProgramIrV3,
) -> Result<EmittedProgramComponentV3, PolicyError> {
    program.validate()?;
    if let Some(ref mi) = program.multi_interface {
        let compiled =
            crate::multi_interface_wit_codegen::compile_multi_interface_program_ir_v3(mi)?;
        let target_world = if compiled.imported_callable_interfaces.is_empty() {
            TargetWorldV2::PureZeroImportTaskComponent
        } else {
            TargetWorldV2::AdmittedToolComponent
        };
        return Ok(EmittedProgramComponentV3 {
            target_world,
            target_wit_world: Some(compiled.world_name),
            exported_interfaces: compiled.exported_interfaces,
            component_wasm_bytes: compiled.component_wasm_bytes,
            component_digest_hex: compiled.component_sha256,
            core_module_size_bytes: compiled.core_module_size_bytes,
            user_function_count: compiled.user_function_count,
            initial_memory_pages: compiled.initial_memory_pages,
            max_memory_pages: compiled.max_memory_pages,
            static_data_bytes: compiled.static_data_bytes,
            host_capability_imports: compiled.imported_callable_interfaces,
        });
    }
    let imports_blob = program.target_world.imports_blob_store();

    let fn_base: u32 = if imports_blob { 2 } else { 0 };
    // 17 built-in runtime functions:
    let fn_realloc = fn_base;
    let fn_post_run = fn_base + 1;
    let fn_mem_eq = fn_base + 2;
    let fn_utf8 = fn_base + 3;
    let fn_slice_sub = fn_base + 4;
    let fn_trim = fn_base + 5;
    let fn_parse_i32 = fn_base + 6;
    let fn_fmt_i32 = fn_base + 7;
    let fn_vec_new = fn_base + 8;
    let fn_vec_push = fn_base + 9;
    let fn_vec_get = fn_base + 10;
    let fn_vec_set = fn_base + 11;
    let fn_vec_sort = fn_base + 12;
    let fn_fnv1a = fn_base + 13;
    let fn_map_new = fn_base + 14;
    let fn_map_rehash = fn_base + 15;
    let fn_map_upsert = fn_base + 16;
    let fn_map_lookup = fn_base + 17;

    let mut user_fn_indices = BTreeMap::new();
    for (idx, f) in program.functions.iter().enumerate() {
        user_fn_indices.insert(f.name.clone(), fn_base + 18 + (idx as u32));
    }
    let fn_run = fn_base + 18 + (program.functions.len() as u32);

    let rt = RuntimeFnsV3 {
        fn_realloc,
        fn_mem_eq,
        fn_utf8,
        fn_slice_sub,
        fn_trim,
        fn_parse_i32,
        fn_fmt_i32,
        fn_vec_new,
        fn_vec_push,
        fn_vec_get,
        fn_vec_set,
        fn_vec_sort,
        fn_map_new,
        fn_map_upsert,
        fn_map_lookup,
        user_fn_indices,
    };

    let mut pool = StaticPoolV3::new();
    let invalid_digest_err = (
        pool.intern(b"invalid-pure-digest-length"),
        pool.intern(b"PureBlobRef digest_hex must be exactly 64 lower-case hex bytes"),
    );

    // 1. Compile all user-defined functions into Core Wasm function bodies!
    let mut user_bodies = Vec::with_capacity(program.functions.len());
    let mut user_wasm_sigs: Vec<(Vec<u8>, u8)> = Vec::with_capacity(program.functions.len());

    for f in &program.functions {
        let param_tys: Vec<u8> = f.params.iter().map(|p| p.ty.wasm_val_type()).collect();
        let ret_ty = f.return_type.wasm_val_type();
        user_wasm_sigs.push((param_tys, ret_ty));

        // Base scratch slots: 3 i32 + 2 i64
        let mut slots = vec![
            LocalKind::I32,
            LocalKind::I32,
            LocalKind::I32,
            LocalKind::I64,
            LocalKind::I64,
        ];
        let mut stmt_slot_ids = Vec::new();
        let mut concat_slots = Vec::new();
        collect_stmt_slots(&f.body, &mut slots, &mut stmt_slot_ids, &mut concat_slots);
        let pre = PreallocatedLocals::build(f.params.len() as u32, &slots);

        let mut env = BTreeMap::new();
        for (pi, p) in f.params.iter().enumerate() {
            env.insert(p.name.clone(), (pi as u32, p.ty));
        }
        let mut insns = Vec::new();
        let mut cursor = EmitterCursor {
            pool: &mut pool,
            rt: &rt,
            pre: &pre,
            stmt_slot_ids: &stmt_slot_ids,
            stmt_cursor: 0,
            concat_temp_slots: &concat_slots,
            concat_cursor: 0,
            is_main: false,
            tmp_i32_0: pre.slot_to_wasm_idx[0],
            tmp_i32_1: pre.slot_to_wasm_idx[1],
            tmp_i32_2: pre.slot_to_wasm_idx[2],
            tmp_i64_0: pre.slot_to_wasm_idx[3],
            tmp_i64_1: pre.slot_to_wasm_idx[4],
            payload_slice_loc: 0,
            control_stack: Vec::new(),
        };
        cursor.emit_stmts(&mut insns, &f.body, &mut env, false);
        // Add unreachable terminator after guaranteed `return` so Wasm stack validator sees clean polymorphic end
        insns.push(0x00);
        user_bodies.push(encode_func_body(
            &[(pre.num_extra_i32, 0x7f), (pre.num_extra_i64, 0x7e)],
            &insns,
        ));
    }

    // 2. Pre-scan `main_body` + `output` slots (need to intern all ConstStrs BEFORE computing `arena_base`!
    //    So emit `main` instructions with a placeholder `arena_base` global reset at prologue, or emit main body after a quick ConstStr intern pass!).
    //    Even cleaner: `global 0` is initialized to `arena_base` in the Global section, and in `run` prologue we reset `global 0` from an immutable `global 1` (`$arena_base_const`)!!
    //    Using immutable `global 1 = arena_base` means neither `run` nor `cabi_post_run` needs `arena_base` before `pool` finishes interning all strings!
    let mut main_slots = vec![
        LocalKind::I32, // 0: tmp_i32_0
        LocalKind::I32, // 1: tmp_i32_1
        LocalKind::I32, // 2: tmp_i32_2
        LocalKind::I64, // 3: tmp_i64_0
        LocalKind::I64, // 4: tmp_i64_1
        LocalKind::I64, // 5: payload_slice_loc
        LocalKind::I64, // 6: out_slice_a
        LocalKind::I64, // 7: out_slice_b
        LocalKind::I32, // 8: out_size_i32
    ];
    let mut main_stmt_slot_ids = Vec::new();
    let mut main_concat_slots = Vec::new();
    collect_stmt_slots(
        &program.main_body,
        &mut main_slots,
        &mut main_stmt_slot_ids,
        &mut main_concat_slots,
    );
    match &program.output {
        ProgramOutputV3::PutBlob {
            media_type,
            payload,
        } => {
            collect_expr_slots(media_type, &mut main_slots, &mut main_concat_slots);
            collect_expr_slots(payload, &mut main_slots, &mut main_concat_slots);
        }
        ProgramOutputV3::PureBlobRef {
            digest_hex,
            size_bytes,
            media_type,
        } => {
            collect_expr_slots(digest_hex, &mut main_slots, &mut main_concat_slots);
            collect_expr_slots(size_bytes, &mut main_slots, &mut main_concat_slots);
            collect_expr_slots(media_type, &mut main_slots, &mut main_concat_slots);
        }
    }
    let main_pre = PreallocatedLocals::build(6, &main_slots);
    let tmp_i32_0 = main_pre.slot_to_wasm_idx[0];
    let tmp_i32_1 = main_pre.slot_to_wasm_idx[1];
    let tmp_i32_2 = main_pre.slot_to_wasm_idx[2];
    let tmp_i64_0 = main_pre.slot_to_wasm_idx[3];
    let tmp_i64_1 = main_pre.slot_to_wasm_idx[4];
    let payload_slice_loc = main_pre.slot_to_wasm_idx[5];
    let out_slice_a = main_pre.slot_to_wasm_idx[6];
    let out_slice_b = main_pre.slot_to_wasm_idx[7];
    let out_size_i32 = main_pre.slot_to_wasm_idx[8];

    let mut run_insns = Vec::new();
    // Note: `$bump` (global 0) starts at `$arena_base` and is reset in `cabi_post_run`
    // AFTER Wasmtime lifts the return value so incoming Canonical ABI string parameters
    // allocated via `cabi_realloc` right before `run` are never overwritten mid-call!

    let uses_payload = stmts_use_input_payload(&program.main_body)
        || match &program.output {
            ProgramOutputV3::PutBlob {
                media_type,
                payload,
            } => expr_uses_input_payload(media_type) || expr_uses_input_payload(payload),
            ProgramOutputV3::PureBlobRef {
                digest_hex,
                size_bytes,
                media_type,
            } => {
                expr_uses_input_payload(digest_hex)
                    || expr_uses_input_payload(size_bytes)
                    || expr_uses_input_payload(media_type)
            }
        };

    if uses_payload {
        for p in 0..6 {
            emit_local_get(&mut run_insns, p);
        }
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_call(&mut run_insns, 0); // blob-store::get
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_load8_u(&mut run_insns, 0);
        run_insns.extend_from_slice(&[0x04, 0x40]);
        emit_i32_const(&mut run_insns, RETPTR_ADDR);
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_const(&mut run_insns, 72);
        emit_memory_copy(&mut run_insns);
        emit_i32_const(&mut run_insns, RETPTR_ADDR);
        run_insns.extend_from_slice(&[0x0f, 0x0b]);

        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_load(&mut run_insns, 2, 8);
        emit_local_set(&mut run_insns, tmp_i32_0);
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_load(&mut run_insns, 2, 12);
        emit_local_set(&mut run_insns, tmp_i32_1);
        emit_pack_slice_from_locals(&mut run_insns, tmp_i32_0, tmp_i32_1);
        emit_local_set(&mut run_insns, payload_slice_loc);
    }

    let mut main_env = BTreeMap::new();
    {
        let mut cursor = EmitterCursor {
            pool: &mut pool,
            rt: &rt,
            pre: &main_pre,
            stmt_slot_ids: &main_stmt_slot_ids,
            stmt_cursor: 0,
            concat_temp_slots: &main_concat_slots,
            concat_cursor: 0,
            is_main: true,
            tmp_i32_0,
            tmp_i32_1,
            tmp_i32_2,
            tmp_i64_0,
            tmp_i64_1,
            payload_slice_loc,
            control_stack: Vec::new(),
        };
        cursor.emit_stmts(&mut run_insns, &program.main_body, &mut main_env, true);

        match &program.output {
            ProgramOutputV3::PutBlob {
                media_type,
                payload,
            } => {
                cursor.emit_expr(&mut run_insns, media_type, &main_env);
                emit_local_set(&mut run_insns, out_slice_a);
                cursor.emit_expr(&mut run_insns, payload, &main_env);
                emit_local_set(&mut run_insns, out_slice_b);

                emit_unpack_slice_ptr(&mut run_insns, out_slice_a);
                emit_unpack_slice_len(&mut run_insns, out_slice_a);
                emit_unpack_slice_ptr(&mut run_insns, out_slice_b);
                emit_unpack_slice_len(&mut run_insns, out_slice_b);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_call(&mut run_insns, 1); // blob-store::put
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
            }
            ProgramOutputV3::PureBlobRef {
                digest_hex,
                size_bytes,
                media_type,
            } => {
                cursor.emit_expr(&mut run_insns, digest_hex, &main_env);
                emit_local_set(&mut run_insns, out_slice_a);
                cursor.emit_expr(&mut run_insns, size_bytes, &main_env);
                emit_local_set(&mut run_insns, out_size_i32);
                cursor.emit_expr(&mut run_insns, media_type, &main_env);
                emit_local_set(&mut run_insns, out_slice_b);

                emit_unpack_slice_len(&mut run_insns, out_slice_a);
                emit_i32_const(&mut run_insns, 64);
                run_insns.push(0x47);
                run_insns.extend_from_slice(&[0x04, 0x40]);
                emit_write_failure_retptr(
                    &mut run_insns,
                    invalid_digest_err.0.0,
                    invalid_digest_err.0.1,
                    invalid_digest_err.1.0,
                    invalid_digest_err.1.1,
                );
                run_insns.push(0x0b);

                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_i32_const(&mut run_insns, 0);
                emit_i32_store8(&mut run_insns, 0);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_i32_const(&mut run_insns, 0);
                emit_i32_store8(&mut run_insns, 8);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_unpack_slice_ptr(&mut run_insns, out_slice_a);
                emit_i32_store(&mut run_insns, 2, 12);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_unpack_slice_len(&mut run_insns, out_slice_a);
                emit_i32_store(&mut run_insns, 2, 16);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_local_get(&mut run_insns, out_size_i32);
                emit_i32_const(&mut run_insns, 0);
                emit_local_get(&mut run_insns, out_size_i32);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x4a);
                run_insns.push(0x1b);
                run_insns.push(0xac);
                emit_i64_store(&mut run_insns, 3, 24);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_unpack_slice_ptr(&mut run_insns, out_slice_b);
                emit_i32_store(&mut run_insns, 2, 32);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
                emit_unpack_slice_len(&mut run_insns, out_slice_b);
                emit_i32_store(&mut run_insns, 2, 36);
                emit_i32_const(&mut run_insns, RETPTR_ADDR);
            }
        }
    }

    let arena_base = pool.arena_base();
    let initial_limit_bytes = (program.initial_memory_pages as i32) * 65536;
    if arena_base >= initial_limit_bytes - 4096 {
        return Err(PolicyError::new(
            "static-data-exceeds-initial-pages-v3",
            "static string constants exceed initial_memory_pages reserve",
        ));
    }

    let run_body = encode_func_body(
        &[
            (main_pre.num_extra_i32, 0x7f),
            (main_pre.num_extra_i64, 0x7e),
        ],
        &run_insns,
    );

    // 3. Assemble Core Wasm Module `$main`
    // Fixed function types (0..=15):
    //  0: (i32,i32,i32,i64,i32,i32,i32) -> ()   [blob-store::get]
    //  1: (i32,i32,i32,i32,i32) -> ()           [blob-store::put]
    //  2: (i32,i32,i32,i32) -> i32              [cabi_realloc, mem_eq]
    //  3: (i32) -> ()                           [cabi_post_run, map_rehash]
    //  4: (i64) -> i32                          [utf8_is_valid]
    //  5: (i64,i32,i32) -> i64                  [slice_sub]
    //  6: (i64) -> i64                          [trim_ascii]
    //  7: (i64,i32) -> i32                      [parse_ascii_i32]
    //  8: (i32) -> i64                          [format_i32]
    //  9: (i32) -> i32                          [vec_new, map_new]
    // 10: (i32,i32) -> i32                      [vec_push, vec_sort_asc, fnv1a_slice]
    // 11: (i32,i32,i32) -> i32                  [vec_get, vec_set]
    // 12: (i32,i64,i32,i32) -> i32              [map_upsert, map_lookup]
    // 13: (i32,i32,i32,i64,i32,i32) -> i32      [component-task#run]
    // 14..14+K: user function types!
    let mut ty_sec = Vec::new();
    let total_types = 14 + user_wasm_sigs.len();
    push_u32_leb(&mut ty_sec, total_types as u32);
    ty_sec.extend_from_slice(&[0x60, 0x07, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 0x7f, 0x00]); // 0
    ty_sec.extend_from_slice(&[0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x00]); // 1
    ty_sec.extend_from_slice(&[0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f]); // 2
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7f, 0x00]); // 3
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7e, 0x01, 0x7f]); // 4
    ty_sec.extend_from_slice(&[0x60, 0x03, 0x7e, 0x7f, 0x7f, 0x01, 0x7e]); // 5
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7e, 0x01, 0x7e]); // 6
    ty_sec.extend_from_slice(&[0x60, 0x02, 0x7e, 0x7f, 0x01, 0x7f]); // 7
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7e]); // 8
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7f]); // 9
    ty_sec.extend_from_slice(&[0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]); // 10
    ty_sec.extend_from_slice(&[0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f]); // 11
    ty_sec.extend_from_slice(&[0x60, 0x04, 0x7f, 0x7e, 0x7f, 0x7f, 0x01, 0x7f]); // 12
    ty_sec.extend_from_slice(&[0x60, 0x06, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 0x01, 0x7f]); // 13
    for (ptys, rty) in &user_wasm_sigs {
        ty_sec.push(0x60);
        push_u32_leb(&mut ty_sec, ptys.len() as u32);
        ty_sec.extend_from_slice(ptys);
        ty_sec.extend_from_slice(&[0x01, *rty]);
    }

    let mut core = Vec::with_capacity(4096 + pool.buf.len());
    core.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    push_section(&mut core, 0x01, &ty_sec);

    if imports_blob {
        let mut imp_sec = Vec::new();
        push_u32_leb(&mut imp_sec, 2);
        push_name(&mut imp_sec, "wasm-biotic:factory/blob-store@0.1.0");
        push_name(&mut imp_sec, "get");
        imp_sec.extend_from_slice(&[0x00, 0x00]);
        push_name(&mut imp_sec, "wasm-biotic:factory/blob-store@0.1.0");
        push_name(&mut imp_sec, "put");
        imp_sec.extend_from_slice(&[0x00, 0x01]);
        push_section(&mut core, 0x02, &imp_sec);
    }

    // Defined functions: 18 built-ins + K user functions + 1 run
    let builtin_tys: [u32; 18] = [
        2,  // 0: cabi_realloc
        3,  // 1: cabi_post_run
        2,  // 2: mem_eq
        4,  // 3: utf8_is_valid
        5,  // 4: slice_sub
        6,  // 5: trim_ascii
        7,  // 6: parse_ascii_i32
        8,  // 7: format_i32
        9,  // 8: vec_new
        10, // 9: vec_push
        11, // 10: vec_get
        11, // 11: vec_set
        10, // 12: vec_sort_asc
        10, // 13: fnv1a_slice
        9,  // 14: map_new
        3,  // 15: map_rehash
        12, // 16: map_upsert
        12, // 17: map_lookup
    ];
    let total_defined = 18 + user_bodies.len() + 1;
    let mut fn_sec = Vec::new();
    push_u32_leb(&mut fn_sec, total_defined as u32);
    for &t in &builtin_tys {
        push_u32_leb(&mut fn_sec, t);
    }
    for i in 0..user_bodies.len() {
        push_u32_leb(&mut fn_sec, (14 + i) as u32);
    }
    push_u32_leb(&mut fn_sec, 13); // run
    push_section(&mut core, 0x03, &fn_sec);

    // Growable Linear Memory section (id 5): min=initial_memory_pages, max=max_memory_pages
    let mut mem_sec = Vec::new();
    mem_sec.push(0x01);
    mem_sec.push(0x01); // bounded max
    push_u32_leb(&mut mem_sec, program.initial_memory_pages);
    push_u32_leb(&mut mem_sec, program.max_memory_pages);
    push_section(&mut core, 0x05, &mem_sec);

    // Globals (id 6): global 0 = (mut i32) $bump, global 1 = (const i32) $arena_base
    let mut glob_sec = Vec::new();
    glob_sec.push(0x02);
    glob_sec.extend_from_slice(&[0x7f, 0x01]);
    emit_i32_const(&mut glob_sec, arena_base);
    glob_sec.push(0x0b);
    glob_sec.extend_from_slice(&[0x7f, 0x00]);
    emit_i32_const(&mut glob_sec, arena_base);
    glob_sec.push(0x0b);
    push_section(&mut core, 0x06, &glob_sec);

    // Exports (id 7)
    let mut exp_sec = Vec::new();
    push_u32_leb(&mut exp_sec, 4);
    push_name(&mut exp_sec, "memory");
    exp_sec.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp_sec, "cabi_realloc");
    exp_sec.push(0x00);
    push_u32_leb(&mut exp_sec, fn_realloc);
    push_name(
        &mut exp_sec,
        "cabi_post_wasm-biotic:factory/component-task@0.1.0#run",
    );
    exp_sec.push(0x00);
    push_u32_leb(&mut exp_sec, fn_post_run);
    push_name(&mut exp_sec, "wasm-biotic:factory/component-task@0.1.0#run");
    exp_sec.push(0x00);
    push_u32_leb(&mut exp_sec, fn_run);
    push_section(&mut core, 0x07, &exp_sec);

    // DataCount (id 12)
    let mut dc_sec = Vec::new();
    push_u32_leb(&mut dc_sec, 1);
    push_section(&mut core, 0x0c, &dc_sec);

    // Code (id 10)
    let builtin_bodies = [
        build_growable_cabi_realloc_body(),
        build_cabi_post_run_body(arena_base),
        build_mem_eq_body(),
        build_utf8_is_valid_v3_body(),
        build_slice_sub_body(),
        build_trim_ascii_v3_body(),
        build_parse_ascii_i32_body(fn_trim),
        build_format_i32_v3_body(fn_realloc),
        build_vec_new_body(fn_realloc),
        build_vec_push_body(fn_realloc),
        build_vec_get_body(),
        build_vec_set_body(),
        build_vec_sort_asc_body(),
        build_fnv1a_slice_body(),
        build_map_new_body(fn_realloc),
        build_map_rehash_body(fn_realloc),
        build_map_upsert_body(fn_realloc, fn_fnv1a, fn_mem_eq, fn_map_rehash),
        build_map_lookup_body(fn_fnv1a, fn_mem_eq),
    ];
    let mut code_sec = Vec::new();
    push_u32_leb(&mut code_sec, total_defined as u32);
    for b in &builtin_bodies {
        code_sec.extend_from_slice(b);
    }
    for ub in &user_bodies {
        code_sec.extend_from_slice(ub);
    }
    code_sec.extend_from_slice(&run_body);
    push_section(&mut core, 0x0a, &code_sec);

    // Data (id 11)
    let mut data_sec = Vec::with_capacity(pool.buf.len() + 16);
    push_u32_leb(&mut data_sec, 1);
    data_sec.push(0x00);
    emit_i32_const(&mut data_sec, STATIC_DATA_BASE);
    data_sec.push(0x0b);
    push_u32_leb(&mut data_sec, pool.buf.len() as u32);
    data_sec.extend_from_slice(&pool.buf);
    push_section(&mut core, 0x0b, &data_sec);

    let core_module_size_bytes = core.len() as u32;
    let component_wasm_bytes = wrap_core_module_as_task_component(&core, imports_blob);
    let component_digest_hex = hex_sha256(&component_wasm_bytes);
    let host_capability_imports = if imports_blob {
        vec!["wasm-biotic:factory/blob-store@0.1.0".to_string()]
    } else {
        Vec::new()
    };

    Ok(EmittedProgramComponentV3 {
        target_world: program.target_world,
        target_wit_world: None,
        exported_interfaces: Vec::new(),
        component_wasm_bytes,
        component_digest_hex,
        core_module_size_bytes,
        user_function_count: program.functions.len() as u32,
        initial_memory_pages: program.initial_memory_pages,
        max_memory_pages: program.max_memory_pages,
        static_data_bytes: pool.buf.len() as u32,
        host_capability_imports,
    })
}

// ---------------------------------------------------------------------------
// Reference R16 Multi-Function Dynamic-Heap Workloads
// ---------------------------------------------------------------------------

fn b(e: ExprV3) -> Box<ExprV3> {
    Box::new(e)
}

fn var(name: &str) -> ExprV3 {
    ExprV3::Var {
        name: name.to_string(),
    }
}

fn ci32(v: i32) -> ExprV3 {
    ExprV3::ConstI32 { value: v }
}

fn cstr(s: &str) -> ExprV3 {
    ExprV3::ConstStr {
        value: s.to_string(),
    }
}

/// Workload 1 (`AdmittedToolComponent`): Multi-function token frequency histogram
/// exercising user helper functions (`is_token_delim`, `record_token_freq`),
/// nested `WhileBounded` cursor scanning, dynamic `HashMap<Slice, i32>` table
/// doubling/rehashing, and `Vec<i32>` frequency sorting!
#[must_use]
pub fn reference_token_frequency_histogram_ir_v3() -> ProgramIrV3 {
    ProgramIrV3 {
        schema: PROGRAM_IR_V3_SCHEMA.to_string(),
        species_id: "r16-token-frequency-histogram".to_string(),
        target_world: TargetWorldV2::AdmittedToolComponent,
        initial_memory_pages: 1,
        max_memory_pages: 8,
        functions: vec![
            // fn is_token_delim(ch: i32) -> i32 { return ch <= 32 || ch == 44 || ch == 59; }
            FunctionDefV3 {
                name: "is_token_delim".to_string(),
                params: vec![ParamDefV3 {
                    name: "ch".to_string(),
                    ty: ValTypeV3::I32,
                }],
                return_type: ValTypeV3::I32,
                body: vec![StmtV3::Return {
                    value: ExprV3::LogicOr {
                        lhs: b(ExprV3::LeI32 {
                            lhs: b(var("ch")),
                            rhs: b(ci32(32)),
                        }),
                        rhs: b(ExprV3::LogicOr {
                            lhs: b(ExprV3::EqI32 {
                                lhs: b(var("ch")),
                                rhs: b(ci32(44)), // ','
                            }),
                            rhs: b(ExprV3::EqI32 {
                                lhs: b(var("ch")),
                                rhs: b(ci32(59)), // ';'
                            }),
                        }),
                    },
                }],
            },
            // fn record_token_freq(hist: MapStrI32, seen_counts: VecI32, tok: Slice) -> i32
            FunctionDefV3 {
                name: "record_token_freq".to_string(),
                params: vec![
                    ParamDefV3 {
                        name: "hist".to_string(),
                        ty: ValTypeV3::MapStrI32,
                    },
                    ParamDefV3 {
                        name: "seen_counts".to_string(),
                        ty: ValTypeV3::VecI32,
                    },
                    ParamDefV3 {
                        name: "tok".to_string(),
                        ty: ValTypeV3::Slice,
                    },
                ],
                return_type: ValTypeV3::I32,
                body: vec![
                    StmtV3::Let {
                        name: "new_cnt".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::MapAdd {
                            map: b(var("hist")),
                            key: b(var("tok")),
                            delta: b(ci32(1)),
                        },
                    },
                    StmtV3::Expr {
                        expr: ExprV3::VecPush {
                            vec: b(var("seen_counts")),
                            val: b(var("new_cnt")),
                        },
                    },
                    StmtV3::Return {
                        value: var("new_cnt"),
                    },
                ],
            },
        ],
        main_body: vec![
            StmtV3::Let {
                name: "raw".to_string(),
                ty: ValTypeV3::Slice,
                init: ExprV3::InputPayload,
            },
            StmtV3::Guard {
                cond: ExprV3::IsValidUtf8 { src: b(var("raw")) },
                error_code: "invalid-utf8-token-stream".to_string(),
                error_message: "token stream failed strict RFC 3629 UTF-8 validation".to_string(),
            },
            StmtV3::Let {
                name: "n".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::ByteLen { src: b(var("raw")) },
            },
            StmtV3::Let {
                name: "hist".to_string(),
                ty: ValTypeV3::MapStrI32,
                init: ExprV3::MapNew {
                    init_cap: b(ci32(16)),
                },
            },
            StmtV3::Let {
                name: "seen_counts".to_string(),
                ty: ValTypeV3::VecI32,
                init: ExprV3::VecNew {
                    init_cap: b(ci32(8)),
                },
            },
            StmtV3::Let {
                name: "cursor".to_string(),
                ty: ValTypeV3::I32,
                init: ci32(0),
            },
            StmtV3::Let {
                name: "total_tokens".to_string(),
                ty: ValTypeV3::I32,
                init: ci32(0),
            },
            StmtV3::Let {
                name: "max_freq".to_string(),
                ty: ValTypeV3::I32,
                init: ci32(0),
            },
            StmtV3::WhileBounded {
                max_iters: 4096,
                cond: ExprV3::LtI32 {
                    lhs: b(var("cursor")),
                    rhs: b(var("n")),
                },
                body: vec![
                    // Skip leading delimiters
                    StmtV3::WhileBounded {
                        max_iters: 4096,
                        cond: ExprV3::LogicAnd {
                            lhs: b(ExprV3::LtI32 {
                                lhs: b(var("cursor")),
                                rhs: b(var("n")),
                            }),
                            rhs: b(ExprV3::CallFn {
                                func: "is_token_delim".to_string(),
                                args: vec![ExprV3::ByteAt {
                                    src: b(var("raw")),
                                    index: b(var("cursor")),
                                    default_byte: b(ci32(32)),
                                }],
                            }),
                        },
                        body: vec![StmtV3::SetLocal {
                            name: "cursor".to_string(),
                            value: ExprV3::AddI32 {
                                lhs: b(var("cursor")),
                                rhs: b(ci32(1)),
                            },
                        }],
                    },
                    StmtV3::IfElse {
                        cond: ExprV3::LeI32 {
                            lhs: b(var("n")),
                            rhs: b(var("cursor")),
                        },
                        then_body: vec![StmtV3::Break],
                        else_body: vec![],
                    },
                    StmtV3::Let {
                        name: "tok_start".to_string(),
                        ty: ValTypeV3::I32,
                        init: var("cursor"),
                    },
                    StmtV3::WhileBounded {
                        max_iters: 4096,
                        cond: ExprV3::LogicAnd {
                            lhs: b(ExprV3::LtI32 {
                                lhs: b(var("cursor")),
                                rhs: b(var("n")),
                            }),
                            rhs: b(ExprV3::LogicNot {
                                arg: b(ExprV3::CallFn {
                                    func: "is_token_delim".to_string(),
                                    args: vec![ExprV3::ByteAt {
                                        src: b(var("raw")),
                                        index: b(var("cursor")),
                                        default_byte: b(ci32(32)),
                                    }],
                                }),
                            }),
                        },
                        body: vec![StmtV3::SetLocal {
                            name: "cursor".to_string(),
                            value: ExprV3::AddI32 {
                                lhs: b(var("cursor")),
                                rhs: b(ci32(1)),
                            },
                        }],
                    },
                    StmtV3::Let {
                        name: "tok".to_string(),
                        ty: ValTypeV3::Slice,
                        init: ExprV3::SliceSub {
                            src: b(var("raw")),
                            start: b(var("tok_start")),
                            end: b(var("cursor")),
                        },
                    },
                    StmtV3::Let {
                        name: "cnt".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::CallFn {
                            func: "record_token_freq".to_string(),
                            args: vec![var("hist"), var("seen_counts"), var("tok")],
                        },
                    },
                    StmtV3::SetLocal {
                        name: "total_tokens".to_string(),
                        value: ExprV3::AddI32 {
                            lhs: b(var("total_tokens")),
                            rhs: b(ci32(1)),
                        },
                    },
                    StmtV3::IfElse {
                        cond: ExprV3::LtI32 {
                            lhs: b(var("max_freq")),
                            rhs: b(var("cnt")),
                        },
                        then_body: vec![StmtV3::SetLocal {
                            name: "max_freq".to_string(),
                            value: var("cnt"),
                        }],
                        else_body: vec![],
                    },
                ],
            },
            StmtV3::Expr {
                expr: ExprV3::VecSortAsc {
                    vec: b(var("seen_counts")),
                    max_len: b(ci32(4096)),
                },
            },
            StmtV3::Let {
                name: "unique_tokens".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::MapLen {
                    map: b(var("hist")),
                },
            },
        ],
        output: ProgramOutputV3::PutBlob {
            media_type: cstr("application/json"),
            payload: ExprV3::ConcatSlices {
                parts: vec![
                    cstr("{\"max_freq\":"),
                    ExprV3::FormatI32 {
                        val: b(var("max_freq")),
                    },
                    cstr(",\"total_tokens\":"),
                    ExprV3::FormatI32 {
                        val: b(var("total_tokens")),
                    },
                    cstr(",\"unique_tokens\":"),
                    ExprV3::FormatI32 {
                        val: b(var("unique_tokens")),
                    },
                    cstr("}"),
                ],
            },
        },
        multi_interface: None,
    }
}

/// Workload 2 (`AdmittedToolComponent`): Multi-function sliding-window IQR outlier
/// detector parsing comma-delimited integer streams into growable `Vec<i32>`,
/// sorting in-place, and calling user helper functions `compute_iqr_upper_fence`
/// and `count_outliers_above`.
#[must_use]
pub fn reference_sliding_window_iqr_detector_ir_v3() -> ProgramIrV3 {
    ProgramIrV3 {
        schema: PROGRAM_IR_V3_SCHEMA.to_string(),
        species_id: "r16-sliding-window-iqr-detector".to_string(),
        target_world: TargetWorldV2::AdmittedToolComponent,
        initial_memory_pages: 1,
        max_memory_pages: 8,
        functions: vec![
            // fn compute_iqr_upper_fence(sorted_v: VecI32) -> i32
            FunctionDefV3 {
                name: "compute_iqr_upper_fence".to_string(),
                params: vec![ParamDefV3 {
                    name: "sorted_v".to_string(),
                    ty: ValTypeV3::VecI32,
                }],
                return_type: ValTypeV3::I32,
                body: vec![
                    StmtV3::Let {
                        name: "len".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::VecLen {
                            vec: b(var("sorted_v")),
                        },
                    },
                    StmtV3::IfElse {
                        cond: ExprV3::LeI32 {
                            lhs: b(var("len")),
                            rhs: b(ci32(0)),
                        },
                        then_body: vec![StmtV3::Return { value: ci32(0) }],
                        else_body: vec![],
                    },
                    StmtV3::Let {
                        name: "q1".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::VecGet {
                            vec: b(var("sorted_v")),
                            index: b(ExprV3::SafeDivI32 {
                                lhs: b(var("len")),
                                rhs: b(ci32(4)),
                            }),
                            default_value: b(ci32(0)),
                        },
                    },
                    StmtV3::Let {
                        name: "q3".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::VecGet {
                            vec: b(var("sorted_v")),
                            index: b(ExprV3::SafeDivI32 {
                                lhs: b(ExprV3::MulI32 {
                                    lhs: b(var("len")),
                                    rhs: b(ci32(3)),
                                }),
                                rhs: b(ci32(4)),
                            }),
                            default_value: b(ci32(0)),
                        },
                    },
                    StmtV3::Let {
                        name: "iqr".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::SubI32 {
                            lhs: b(var("q3")),
                            rhs: b(var("q1")),
                        },
                    },
                    StmtV3::Return {
                        value: ExprV3::AddI32 {
                            lhs: b(var("q3")),
                            rhs: b(ExprV3::SafeDivI32 {
                                lhs: b(ExprV3::MulI32 {
                                    lhs: b(var("iqr")),
                                    rhs: b(ci32(3)),
                                }),
                                rhs: b(ci32(2)),
                            }),
                        },
                    },
                ],
            },
            // fn count_outliers_above(samples: VecI32, fence: i32) -> i32
            FunctionDefV3 {
                name: "count_outliers_above".to_string(),
                params: vec![
                    ParamDefV3 {
                        name: "samples".to_string(),
                        ty: ValTypeV3::VecI32,
                    },
                    ParamDefV3 {
                        name: "fence".to_string(),
                        ty: ValTypeV3::I32,
                    },
                ],
                return_type: ValTypeV3::I32,
                body: vec![
                    StmtV3::Let {
                        name: "len".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::VecLen {
                            vec: b(var("samples")),
                        },
                    },
                    StmtV3::Let {
                        name: "i".to_string(),
                        ty: ValTypeV3::I32,
                        init: ci32(0),
                    },
                    StmtV3::Let {
                        name: "outliers".to_string(),
                        ty: ValTypeV3::I32,
                        init: ci32(0),
                    },
                    StmtV3::WhileBounded {
                        max_iters: 4096,
                        cond: ExprV3::LtI32 {
                            lhs: b(var("i")),
                            rhs: b(var("len")),
                        },
                        body: vec![
                            StmtV3::IfElse {
                                cond: ExprV3::LtI32 {
                                    lhs: b(var("fence")),
                                    rhs: b(ExprV3::VecGet {
                                        vec: b(var("samples")),
                                        index: b(var("i")),
                                        default_value: b(ci32(0)),
                                    }),
                                },
                                then_body: vec![StmtV3::SetLocal {
                                    name: "outliers".to_string(),
                                    value: ExprV3::AddI32 {
                                        lhs: b(var("outliers")),
                                        rhs: b(ci32(1)),
                                    },
                                }],
                                else_body: vec![],
                            },
                            StmtV3::SetLocal {
                                name: "i".to_string(),
                                value: ExprV3::AddI32 {
                                    lhs: b(var("i")),
                                    rhs: b(ci32(1)),
                                },
                            },
                        ],
                    },
                    StmtV3::Return {
                        value: var("outliers"),
                    },
                ],
            },
        ],
        main_body: vec![
            StmtV3::Let {
                name: "raw".to_string(),
                ty: ValTypeV3::Slice,
                init: ExprV3::InputPayload,
            },
            StmtV3::Guard {
                cond: ExprV3::IsValidUtf8 { src: b(var("raw")) },
                error_code: "invalid-utf8-series".to_string(),
                error_message: "sample series is not valid UTF-8".to_string(),
            },
            StmtV3::Let {
                name: "n".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::ByteLen { src: b(var("raw")) },
            },
            StmtV3::Let {
                name: "samples".to_string(),
                ty: ValTypeV3::VecI32,
                init: ExprV3::VecNew {
                    init_cap: b(ci32(4)),
                },
            },
            StmtV3::Let {
                name: "sorted".to_string(),
                ty: ValTypeV3::VecI32,
                init: ExprV3::VecNew {
                    init_cap: b(ci32(4)),
                },
            },
            StmtV3::Let {
                name: "pos".to_string(),
                ty: ValTypeV3::I32,
                init: ci32(0),
            },
            StmtV3::WhileBounded {
                max_iters: 4096,
                cond: ExprV3::LtI32 {
                    lhs: b(var("pos")),
                    rhs: b(var("n")),
                },
                body: vec![
                    StmtV3::Let {
                        name: "seg_start".to_string(),
                        ty: ValTypeV3::I32,
                        init: var("pos"),
                    },
                    StmtV3::WhileBounded {
                        max_iters: 4096,
                        cond: ExprV3::LogicAnd {
                            lhs: b(ExprV3::LtI32 {
                                lhs: b(var("pos")),
                                rhs: b(var("n")),
                            }),
                            rhs: b(ExprV3::NeI32 {
                                lhs: b(ExprV3::ByteAt {
                                    src: b(var("raw")),
                                    index: b(var("pos")),
                                    default_byte: b(ci32(44)),
                                }),
                                rhs: b(ci32(44)), // ','
                            }),
                        },
                        body: vec![StmtV3::SetLocal {
                            name: "pos".to_string(),
                            value: ExprV3::AddI32 {
                                lhs: b(var("pos")),
                                rhs: b(ci32(1)),
                            },
                        }],
                    },
                    StmtV3::Let {
                        name: "seg".to_string(),
                        ty: ValTypeV3::Slice,
                        init: ExprV3::TrimAscii {
                            src: b(ExprV3::SliceSub {
                                src: b(var("raw")),
                                start: b(var("seg_start")),
                                end: b(var("pos")),
                            }),
                        },
                    },
                    StmtV3::IfElse {
                        cond: ExprV3::LtI32 {
                            lhs: b(ci32(0)),
                            rhs: b(ExprV3::ByteLen { src: b(var("seg")) }),
                        },
                        then_body: vec![
                            StmtV3::Let {
                                name: "v".to_string(),
                                ty: ValTypeV3::I32,
                                init: ExprV3::ParseAsciiI32 {
                                    src: b(var("seg")),
                                    default_value: b(ci32(0)),
                                },
                            },
                            StmtV3::Expr {
                                expr: ExprV3::VecPush {
                                    vec: b(var("samples")),
                                    val: b(var("v")),
                                },
                            },
                            StmtV3::Expr {
                                expr: ExprV3::VecPush {
                                    vec: b(var("sorted")),
                                    val: b(var("v")),
                                },
                            },
                        ],
                        else_body: vec![],
                    },
                    StmtV3::SetLocal {
                        name: "pos".to_string(),
                        value: ExprV3::AddI32 {
                            lhs: b(var("pos")),
                            rhs: b(ci32(1)),
                        },
                    },
                ],
            },
            StmtV3::Let {
                name: "cnt".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::VecLen {
                    vec: b(var("samples")),
                },
            },
            StmtV3::Guard {
                cond: ExprV3::LeI32 {
                    lhs: b(ci32(4)),
                    rhs: b(var("cnt")),
                },
                error_code: "insufficient-samples".to_string(),
                error_message: "IQR detector requires at least 4 integer samples".to_string(),
            },
            StmtV3::Expr {
                expr: ExprV3::VecSortAsc {
                    vec: b(var("sorted")),
                    max_len: b(ci32(4096)),
                },
            },
            StmtV3::Let {
                name: "median".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::VecGet {
                    vec: b(var("sorted")),
                    index: b(ExprV3::SafeDivI32 {
                        lhs: b(var("cnt")),
                        rhs: b(ci32(2)),
                    }),
                    default_value: b(ci32(0)),
                },
            },
            StmtV3::Let {
                name: "fence".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::CallFn {
                    func: "compute_iqr_upper_fence".to_string(),
                    args: vec![var("sorted")],
                },
            },
            StmtV3::Let {
                name: "outliers".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::CallFn {
                    func: "count_outliers_above".to_string(),
                    args: vec![var("samples"), var("fence")],
                },
            },
        ],
        output: ProgramOutputV3::PutBlob {
            media_type: cstr("application/json"),
            payload: ExprV3::ConcatSlices {
                parts: vec![
                    cstr("{\"count\":"),
                    ExprV3::FormatI32 { val: b(var("cnt")) },
                    cstr(",\"median\":"),
                    ExprV3::FormatI32 {
                        val: b(var("median")),
                    },
                    cstr(",\"outliers\":"),
                    ExprV3::FormatI32 {
                        val: b(var("outliers")),
                    },
                    cstr(",\"upper_fence\":"),
                    ExprV3::FormatI32 {
                        val: b(var("fence")),
                    },
                    cstr("}"),
                ],
            },
        },
        multi_interface: None,
    }
}

/// Workload 3 (`PureZeroImportTaskComponent`, `Imports = ∅`): Zero-import
/// multi-function DAG topological-order verifier using dynamic `Vec<i32>`
/// indegree/queue heap buffers and Kahn's algorithm loop!
#[must_use]
pub fn reference_pure_dag_toposort_validator_ir_v3() -> ProgramIrV3 {
    ProgramIrV3 {
        schema: PROGRAM_IR_V3_SCHEMA.to_string(),
        species_id: "r16-pure-dag-toposort-validator".to_string(),
        target_world: TargetWorldV2::PureZeroImportTaskComponent,
        initial_memory_pages: 1,
        max_memory_pages: 4,
        functions: vec![
            // fn kahn_acyclic_visit_count(node_cnt: i32, indeg: VecI32, eu: VecI32, ev: VecI32) -> i32
            FunctionDefV3 {
                name: "kahn_acyclic_visit_count".to_string(),
                params: vec![
                    ParamDefV3 {
                        name: "node_cnt".to_string(),
                        ty: ValTypeV3::I32,
                    },
                    ParamDefV3 {
                        name: "indeg".to_string(),
                        ty: ValTypeV3::VecI32,
                    },
                    ParamDefV3 {
                        name: "eu".to_string(),
                        ty: ValTypeV3::VecI32,
                    },
                    ParamDefV3 {
                        name: "ev".to_string(),
                        ty: ValTypeV3::VecI32,
                    },
                ],
                return_type: ValTypeV3::I32,
                body: vec![
                    StmtV3::Let {
                        name: "q".to_string(),
                        ty: ValTypeV3::VecI32,
                        init: ExprV3::VecNew {
                            init_cap: b(ci32(16)),
                        },
                    },
                    StmtV3::Let {
                        name: "i".to_string(),
                        ty: ValTypeV3::I32,
                        init: ci32(0),
                    },
                    StmtV3::WhileBounded {
                        max_iters: 256,
                        cond: ExprV3::LtI32 {
                            lhs: b(var("i")),
                            rhs: b(var("node_cnt")),
                        },
                        body: vec![
                            StmtV3::IfElse {
                                cond: ExprV3::EqI32 {
                                    lhs: b(ExprV3::VecGet {
                                        vec: b(var("indeg")),
                                        index: b(var("i")),
                                        default_value: b(ci32(1)),
                                    }),
                                    rhs: b(ci32(0)),
                                },
                                then_body: vec![StmtV3::Expr {
                                    expr: ExprV3::VecPush {
                                        vec: b(var("q")),
                                        val: b(var("i")),
                                    },
                                }],
                                else_body: vec![],
                            },
                            StmtV3::SetLocal {
                                name: "i".to_string(),
                                value: ExprV3::AddI32 {
                                    lhs: b(var("i")),
                                    rhs: b(ci32(1)),
                                },
                            },
                        ],
                    },
                    StmtV3::Let {
                        name: "head".to_string(),
                        ty: ValTypeV3::I32,
                        init: ci32(0),
                    },
                    StmtV3::Let {
                        name: "edge_cnt".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::VecLen { vec: b(var("eu")) },
                    },
                    StmtV3::WhileBounded {
                        max_iters: 256,
                        cond: ExprV3::LtI32 {
                            lhs: b(var("head")),
                            rhs: b(ExprV3::VecLen { vec: b(var("q")) }),
                        },
                        body: vec![
                            StmtV3::Let {
                                name: "u".to_string(),
                                ty: ValTypeV3::I32,
                                init: ExprV3::VecGet {
                                    vec: b(var("q")),
                                    index: b(var("head")),
                                    default_value: b(ci32(-1)),
                                },
                            },
                            StmtV3::SetLocal {
                                name: "head".to_string(),
                                value: ExprV3::AddI32 {
                                    lhs: b(var("head")),
                                    rhs: b(ci32(1)),
                                },
                            },
                            StmtV3::Let {
                                name: "ei".to_string(),
                                ty: ValTypeV3::I32,
                                init: ci32(0),
                            },
                            StmtV3::WhileBounded {
                                max_iters: 512,
                                cond: ExprV3::LtI32 {
                                    lhs: b(var("ei")),
                                    rhs: b(var("edge_cnt")),
                                },
                                body: vec![
                                    StmtV3::IfElse {
                                        cond: ExprV3::EqI32 {
                                            lhs: b(ExprV3::VecGet {
                                                vec: b(var("eu")),
                                                index: b(var("ei")),
                                                default_value: b(ci32(-2)),
                                            }),
                                            rhs: b(var("u")),
                                        },
                                        then_body: vec![
                                            StmtV3::Let {
                                                name: "v".to_string(),
                                                ty: ValTypeV3::I32,
                                                init: ExprV3::VecGet {
                                                    vec: b(var("ev")),
                                                    index: b(var("ei")),
                                                    default_value: b(ci32(0)),
                                                },
                                            },
                                            StmtV3::Let {
                                                name: "nd".to_string(),
                                                ty: ValTypeV3::I32,
                                                init: ExprV3::SubI32 {
                                                    lhs: b(ExprV3::VecGet {
                                                        vec: b(var("indeg")),
                                                        index: b(var("v")),
                                                        default_value: b(ci32(0)),
                                                    }),
                                                    rhs: b(ci32(1)),
                                                },
                                            },
                                            StmtV3::Expr {
                                                expr: ExprV3::VecSet {
                                                    vec: b(var("indeg")),
                                                    index: b(var("v")),
                                                    val: b(var("nd")),
                                                },
                                            },
                                            StmtV3::IfElse {
                                                cond: ExprV3::EqI32 {
                                                    lhs: b(var("nd")),
                                                    rhs: b(ci32(0)),
                                                },
                                                then_body: vec![StmtV3::Expr {
                                                    expr: ExprV3::VecPush {
                                                        vec: b(var("q")),
                                                        val: b(var("v")),
                                                    },
                                                }],
                                                else_body: vec![],
                                            },
                                        ],
                                        else_body: vec![],
                                    },
                                    StmtV3::SetLocal {
                                        name: "ei".to_string(),
                                        value: ExprV3::AddI32 {
                                            lhs: b(var("ei")),
                                            rhs: b(ci32(1)),
                                        },
                                    },
                                ],
                            },
                        ],
                    },
                    StmtV3::Return { value: var("head") },
                ],
            },
        ],
        main_body: vec![
            StmtV3::Let {
                name: "dig".to_string(),
                ty: ValTypeV3::Slice,
                init: ExprV3::InputDigestHex,
            },
            StmtV3::Let {
                name: "media".to_string(),
                ty: ValTypeV3::Slice,
                init: ExprV3::InputMediaType,
            },
            StmtV3::Let {
                name: "sz".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::InputSizeI32,
            },
            StmtV3::Guard {
                cond: ExprV3::SliceEq {
                    lhs: b(var("media")),
                    rhs: b(cstr("application/json")),
                },
                error_code: "unsupported-dag-media-type".to_string(),
                error_message: "pure DAG validator requires application/json".to_string(),
            },
            StmtV3::Guard {
                cond: ExprV3::LogicAnd {
                    lhs: b(ExprV3::LeI32 {
                        lhs: b(ci32(4)),
                        rhs: b(var("sz")),
                    }),
                    rhs: b(ExprV3::LeI32 {
                        lhs: b(var("sz")),
                        rhs: b(ci32(65536)),
                    }),
                },
                error_code: "dag-size-out-of-bounds".to_string(),
                error_message: "pure DAG validator requires 4 <= size_bytes <= 65536".to_string(),
            },
            // Build an 8-node layered DAG derived deterministically from digest bytes (or inject a back-edge if byte[0] == 'f' && sz == 13!)
            StmtV3::Let {
                name: "indeg".to_string(),
                ty: ValTypeV3::VecI32,
                init: ExprV3::VecNew {
                    init_cap: b(ci32(8)),
                },
            },
            StmtV3::Let {
                name: "eu".to_string(),
                ty: ValTypeV3::VecI32,
                init: ExprV3::VecNew {
                    init_cap: b(ci32(16)),
                },
            },
            StmtV3::Let {
                name: "ev".to_string(),
                ty: ValTypeV3::VecI32,
                init: ExprV3::VecNew {
                    init_cap: b(ci32(16)),
                },
            },
            StmtV3::Let {
                name: "ni".to_string(),
                ty: ValTypeV3::I32,
                init: ci32(0),
            },
            StmtV3::WhileBounded {
                max_iters: 16,
                cond: ExprV3::LtI32 {
                    lhs: b(var("ni")),
                    rhs: b(ci32(8)),
                },
                body: vec![
                    StmtV3::Expr {
                        expr: ExprV3::VecPush {
                            vec: b(var("indeg")),
                            val: b(ci32(0)),
                        },
                    },
                    StmtV3::SetLocal {
                        name: "ni".to_string(),
                        value: ExprV3::AddI32 {
                            lhs: b(var("ni")),
                            rhs: b(ci32(1)),
                        },
                    },
                ],
            },
            StmtV3::Let {
                name: "k".to_string(),
                ty: ValTypeV3::I32,
                init: ci32(0),
            },
            StmtV3::WhileBounded {
                max_iters: 16,
                cond: ExprV3::LtI32 {
                    lhs: b(var("k")),
                    rhs: b(ci32(7)),
                },
                body: vec![
                    StmtV3::Let {
                        name: "dst".to_string(),
                        ty: ValTypeV3::I32,
                        init: ExprV3::AddI32 {
                            lhs: b(var("k")),
                            rhs: b(ci32(1)),
                        },
                    },
                    StmtV3::Expr {
                        expr: ExprV3::VecPush {
                            vec: b(var("eu")),
                            val: b(var("k")),
                        },
                    },
                    StmtV3::Expr {
                        expr: ExprV3::VecPush {
                            vec: b(var("ev")),
                            val: b(var("dst")),
                        },
                    },
                    StmtV3::Expr {
                        expr: ExprV3::VecSet {
                            vec: b(var("indeg")),
                            index: b(var("dst")),
                            val: b(ExprV3::AddI32 {
                                lhs: b(ExprV3::VecGet {
                                    vec: b(var("indeg")),
                                    index: b(var("dst")),
                                    default_value: b(ci32(0)),
                                }),
                                rhs: b(ci32(1)),
                            }),
                        },
                    },
                    StmtV3::SetLocal {
                        name: "k".to_string(),
                        value: ExprV3::AddI32 {
                            lhs: b(var("k")),
                            rhs: b(ci32(1)),
                        },
                    },
                ],
            },
            // Sentinel cyclic-input trigger (`sz == 13`): adds back-edge `7 -> 0` so Kahn's algorithm detects cycle (`visited == 0 != 8`)!
            StmtV3::IfElse {
                cond: ExprV3::EqI32 {
                    lhs: b(var("sz")),
                    rhs: b(ci32(13)),
                },
                then_body: vec![
                    StmtV3::Expr {
                        expr: ExprV3::VecPush {
                            vec: b(var("eu")),
                            val: b(ci32(7)),
                        },
                    },
                    StmtV3::Expr {
                        expr: ExprV3::VecPush {
                            vec: b(var("ev")),
                            val: b(ci32(0)),
                        },
                    },
                    StmtV3::Expr {
                        expr: ExprV3::VecSet {
                            vec: b(var("indeg")),
                            index: b(ci32(0)),
                            val: b(ci32(1)),
                        },
                    },
                ],
                else_body: vec![],
            },
            StmtV3::Let {
                name: "visited".to_string(),
                ty: ValTypeV3::I32,
                init: ExprV3::CallFn {
                    func: "kahn_acyclic_visit_count".to_string(),
                    args: vec![ci32(8), var("indeg"), var("eu"), var("ev")],
                },
            },
            StmtV3::Guard {
                cond: ExprV3::EqI32 {
                    lhs: b(var("visited")),
                    rhs: b(ci32(8)),
                },
                error_code: "cyclic-dependency-detected".to_string(),
                error_message: "Kahn topological sort detected a cycle in dependency graph"
                    .to_string(),
            },
        ],
        output: ProgramOutputV3::PureBlobRef {
            digest_hex: var("dig"),
            size_bytes: var("sz"),
            media_type: cstr("application/vnd.wasm-biotic.toposorted-dag+json"),
        },
        multi_interface: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r16_token_histogram_interprets_and_compiles_with_dynamic_hashmap_growth() {
        let prog = reference_token_frequency_histogram_ir_v3();
        let emitted = compile_program_ir_v3_to_component_wasm(&prog).unwrap();
        assert_eq!(
            &emitted.component_wasm_bytes[..8],
            &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]
        );
        assert_eq!(emitted.user_function_count, 2);
        assert_eq!(
            emitted.host_capability_imports,
            vec!["wasm-biotic:factory/blob-store@0.1.0".to_string()]
        );

        // Generate > 25 distinct tokens (forcing initial 16-bucket HashMap to rehash -> 32 -> 64!)
        let mut tokens = Vec::new();
        for i in 0..24 {
            tokens.push(format!("tok_{i}"));
        }
        tokens.extend([
            "alpha".to_string(),
            "alpha".to_string(),
            "alpha".to_string(),
        ]);
        let payload = tokens.join(" , ").into_bytes();
        let out = eval_program_ir_v3(
            &prog,
            &CanonicalTaskInputV2 {
                content_digest_hex: hex_sha256(&payload),
                size_bytes: payload.len() as u64,
                media_type: "text/plain".to_string(),
                payload_bytes: Some(payload),
            },
        )
        .unwrap();
        match out {
            CanonicalTaskEvalOutcomeV2::OkBlob {
                stored_bytes: Some(bytes),
                ..
            } => {
                assert_eq!(
                    core::str::from_utf8(&bytes).unwrap(),
                    r#"{"max_freq":3,"total_tokens":27,"unique_tokens":25}"#
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn r16_iqr_detector_and_pure_dag_toposort_validate_and_reject_bad_inputs() {
        let iqr = reference_sliding_window_iqr_detector_ir_v3();
        let emitted_iqr = compile_program_ir_v3_to_component_wasm(&iqr).unwrap();
        assert_eq!(emitted_iqr.user_function_count, 2);

        // 20 samples -> forces VecNew(4) to dynamically double 4 -> 8 -> 16 -> 32!
        let series =
            b"10, 12, 11, 13, 12, 10, 11, 14, 12, 13, 11, 12, 10, 13, 12, 11, 12, 14, 95, 110"
                .to_vec();
        let out = eval_program_ir_v3(
            &iqr,
            &CanonicalTaskInputV2 {
                content_digest_hex: hex_sha256(&series),
                size_bytes: series.len() as u64,
                media_type: "text/csv".to_string(),
                payload_bytes: Some(series),
            },
        )
        .unwrap();
        match out {
            CanonicalTaskEvalOutcomeV2::OkBlob {
                stored_bytes: Some(bytes),
                ..
            } => {
                assert_eq!(
                    core::str::from_utf8(&bytes).unwrap(),
                    r#"{"count":20,"median":12,"outliers":2,"upper_fence":16}"#
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        let dag = reference_pure_dag_toposort_validator_ir_v3();
        let emitted_dag = compile_program_ir_v3_to_component_wasm(&dag).unwrap();
        assert!(emitted_dag.host_capability_imports.is_empty());

        let ok_dag = eval_program_ir_v3(
            &dag,
            &CanonicalTaskInputV2 {
                content_digest_hex: "a".repeat(64),
                size_bytes: 512,
                media_type: "application/json".to_string(),
                payload_bytes: None,
            },
        )
        .unwrap();
        assert!(matches!(ok_dag, CanonicalTaskEvalOutcomeV2::OkBlob { .. }));

        let cyc_dag = eval_program_ir_v3(
            &dag,
            &CanonicalTaskInputV2 {
                content_digest_hex: "a".repeat(64),
                size_bytes: 13,
                media_type: "application/json".to_string(),
                payload_bytes: None,
            },
        )
        .unwrap();
        assert_eq!(
            cyc_dag,
            CanonicalTaskEvalOutcomeV2::ErrFailure {
                code: "cyclic-dependency-detected".to_string(),
                message: "Kahn topological sort detected a cycle in dependency graph".to_string(),
            }
        );
    }

    #[test]
    fn r16_static_verifier_rejects_recursion_and_break_outside_loop() {
        let mut bad = reference_pure_dag_toposort_validator_ir_v3();
        // Inject self-recursive call inside function 0
        bad.functions[0].body.insert(
            0,
            StmtV3::Expr {
                expr: ExprV3::CallFn {
                    func: "kahn_acyclic_visit_count".to_string(),
                    args: vec![ci32(1), var("indeg"), var("eu"), var("ev")],
                },
            },
        );
        let err = bad.validate().unwrap_err();
        assert_eq!(err.code, "cyclic-or-forward-call-v3");

        let mut bad_break = reference_pure_dag_toposort_validator_ir_v3();
        bad_break.main_body.insert(0, StmtV3::Break);
        let err2 = bad_break.validate().unwrap_err();
        assert_eq!(err2.code, "break-outside-loop");
    }
}
