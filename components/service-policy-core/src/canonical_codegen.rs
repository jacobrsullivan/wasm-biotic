#![forbid(unsafe_code)]

//! R11 Pure `#![no_std]` Canonical ABI Linear-Memory, `cabi_realloc`, and
//! Structured WIT Type Code Generator (`GenomeIrV2` & `LibrarySnapshotV2`).
//!
//! Synthesizes standalone WebAssembly Component Model (`.wasm`, `\0asm\x0d\0\x01\0`)
//! binaries directly inside `#![no_std]` Wasm without `rustc`, `cargo`, or
//! `wasm-tools`:
//! - Region-bounded linear `memory` (`4` pages = `256 KiB`), aligned arena
//!   `cabi_realloc`, and `cabi_post_*` zero-leak arena reset;
//! - Strict RFC 3629 UTF-8 validation, trap-free clamped byte slicing, bounded
//!   byte folds (`Fnv1a32`, `AsciiDigitSum`, `JsonBraceBalance`,
//!   `PrintableAsciiAll`), linear-memory JSON field extraction, integer decimal
//!   formatting, and arena slice concatenation;
//! - Full Component Model Canonical ABI type, import, alias, `canon lift` /
//!   `canon lower`, shim component, and export sections targeting:
//!   1. `TargetWorldV2::AdmittedToolComponent` (`wasm-biotic:factory/admitted-tool-component@0.1.0`), and
//!   2. `TargetWorldV2::PureZeroImportTaskComponent` (`wasm-biotic:factory/component-task@0.1.0` with `0` host capability imports).

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{PolicyError, hex_sha256};

pub const GENOME_IR_V2_SCHEMA: &str = "wasm-biotic.genome-ir.v2";
pub const LIBRARY_SNAPSHOT_V2_SCHEMA: &str = "wasm-biotic.library-snapshot.v2";

pub const MAX_IR_V2_NODES: usize = 128;
pub const MAX_IR_V2_EXPANDED_NODES: usize = 512;
pub const MAX_IR_V2_GUARDS: usize = 16;
pub const MAX_IR_V2_CONCAT_PARTS: usize = 12;
pub const MAX_IR_V2_CONST_BYTES: usize = 4096;
pub const MAX_FOLD_STEPS: u16 = 4096;
pub const MAX_MACRO_V2_ARITY: usize = 8;
pub const MAX_MACRO_V2_DEPTH: usize = 8;
pub const MAX_LIBRARY_V2_MACROS: usize = 64;

const LINEAR_MEMORY_PAGES: u32 = 4; // 256 KiB deterministic arena
const LINEAR_MEMORY_LIMIT_BYTES: i32 = (LINEAR_MEMORY_PAGES as i32) * 65536;
const RETPTR_ADDR: i32 = 0x0010; // 72-byte `result<blob-ref, failure>` slot (16B aligned)
const GET_RETPTR_ADDR: i32 = 0x0080; // 72-byte `result<list<u8>, failure>` slot
const SCRATCH_OUT_LEN_ADDR: i32 = 0x00D0; // 4-byte out-len slot for helpers
const STATIC_DATA_BASE: i32 = 0x0100;

/// Target WIT world for synthesized Canonical ABI Component Model binaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetWorldV2 {
    /// `world admitted-tool-component` (`import foundation; import blob-store; export component-task;`).
    AdmittedToolComponent,
    /// Zero-capability task world (`import foundation` types only, `0` host capability imports, `export component-task;`).
    PureZeroImportTaskComponent,
}

impl TargetWorldV2 {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdmittedToolComponent => "wasm-biotic:factory/admitted-tool-component@0.1.0",
            Self::PureZeroImportTaskComponent => {
                "wasm-biotic:factory/pure-zero-import-task-component@0.1.0"
            }
        }
    }

    #[must_use]
    pub const fn imports_blob_store(self) -> bool {
        matches!(self, Self::AdmittedToolComponent)
    }
}

/// Static sort of each SSA node in `GenomeIrV2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IrTypeV2 {
    /// 32-bit signed scalar / boolean (`0` or `1`).
    I32,
    /// Bounds-checked `(ptr: i32, len: i32)` byte slice in linear memory.
    Slice,
}

/// Statically bounded byte-fold modes guaranteed to terminate in `<= max_steps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ByteFoldModeV2 {
    /// 32-bit FNV-1a content checksum (`(acc ^ byte) * 16777619`).
    Fnv1a32,
    /// Sum of ASCII decimal digits `'0'..='9'`.
    AsciiDigitSum,
    /// Balanced JSON `{`/`[` vs `}`/`]` depth check (`0` if balanced, `-1` on underflow, `> 0` if unclosed).
    JsonBraceBalance,
    /// `1` if all scanned bytes are printable ASCII (`0x20..=0x7e` or `\t`/`\n`/`\r`), else `0`.
    PrintableAsciiAll,
}

impl ByteFoldModeV2 {
    const fn code(self) -> i32 {
        match self {
            Self::Fnv1a32 => 0,
            Self::AsciiDigitSum => 1,
            Self::JsonBraceBalance => 2,
            Self::PrintableAsciiAll => 3,
        }
    }
}

/// Total, memory-safe Canonical ABI linear-memory operations.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IrOpV2 {
    /// Bytes resolved from `blob-store::get(input)` (permitted only in `AdmittedToolComponent`).
    InputPayload,
    /// 64-byte hex string from `input.content_digest.hex`.
    InputDigestHex,
    /// Media-type string from `input.media_type`.
    InputMediaType,
    /// Clamped 32-bit byte size from `input.size_bytes`.
    InputSizeI32,
    /// Bound `I32` parameter inside a `MacromoleculeDefV2`.
    MacroArgI32 {
        index: u8,
    },
    /// Bound `Slice` parameter inside a `MacromoleculeDefV2`.
    MacroArgSlice {
        index: u8,
    },
    ConstI32 {
        value: i32,
    },
    ConstStr {
        value: String,
    },
    ConstBytes {
        bytes: Vec<u8>,
    },
    ByteLen {
        src: u16,
    },
    IsValidUtf8 {
        src: u16,
    },
    TrimAscii {
        src: u16,
    },
    SliceBounded {
        src: u16,
        offset: u16,
        max_len: u16,
    },
    SliceEq {
        lhs: u16,
        rhs: u16,
    },
    ContainsSubslice {
        haystack: u16,
        needle: u16,
    },
    CountByteBounded {
        src: u16,
        target: u8,
        max_steps: u16,
    },
    FoldBytesBounded {
        src: u16,
        init: i32,
        max_steps: u16,
        mode: ByteFoldModeV2,
    },
    JsonGetStr {
        src: u16,
        key: String,
    },
    JsonGetI32 {
        src: u16,
        key: String,
        default_value: i32,
    },
    FormatI32 {
        val: u16,
    },
    ConcatSlices {
        parts: Vec<u16>,
    },
    AddI32 {
        lhs: u16,
        rhs: u16,
    },
    SubI32 {
        lhs: u16,
        rhs: u16,
    },
    MulI32 {
        lhs: u16,
        rhs: u16,
    },
    SafeDivI32 {
        lhs: u16,
        rhs: u16,
    },
    ClampI32 {
        val: u16,
        lo: u16,
        hi: u16,
    },
    BitAndI32 {
        lhs: u16,
        rhs: u16,
    },
    BitOrI32 {
        lhs: u16,
        rhs: u16,
    },
    BitXorI32 {
        lhs: u16,
        rhs: u16,
    },
    EqI32 {
        lhs: u16,
        rhs: u16,
    },
    LtI32 {
        lhs: u16,
        rhs: u16,
    },
    LeI32 {
        lhs: u16,
        rhs: u16,
    },
    LogicAnd {
        lhs: u16,
        rhs: u16,
    },
    LogicOr {
        lhs: u16,
        rhs: u16,
    },
    LogicNot {
        arg: u16,
    },
    SelectI32 {
        cond: u16,
        when_true: u16,
        when_false: u16,
    },
    SelectSlice {
        cond: u16,
        when_true: u16,
        when_false: u16,
    },
    MacroCallV2 {
        macro_id: String,
        args: Vec<u16>,
    },
}

/// Fail-closed pre-return guard emitting Canonical ABI `Err(Failure)` when `cond_node == 0`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCheckV2 {
    pub cond_node: u16,
    pub error_code: String,
    pub error_message: String,
}

/// Terminal Canonical ABI return behavior once all `guards` succeed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum OutputActionV2 {
    /// Writes `payload_node` to `blob-store::put(media_type_node, payload_node)` and returns `Ok(BlobRef)`.
    PutBlob {
        media_type_node: u16,
        payload_node: u16,
    },
    /// Returns a synthesized `Ok(BlobRef)` directly from linear memory with zero host calls (`Imports = ∅`).
    PureBlobRef {
        digest_hex_node: u16,
        size_node: u16,
        media_type_node: u16,
    },
}

/// Structured Canonical ABI linear-memory genotype (`R11`–`R15`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenomeIrV2 {
    pub schema: String,
    pub species_id: String,
    pub target_world: TargetWorldV2,
    pub nodes: Vec<IrOpV2>,
    pub guards: Vec<GuardCheckV2>,
    pub output: OutputActionV2,
}

/// Typed multi-sort macromolecule definition promoted into `LibrarySnapshotV2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacromoleculeDefV2 {
    pub macro_id: String,
    pub tier: String,
    pub param_types: Vec<IrTypeV2>,
    pub return_type: IrTypeV2,
    pub lilo_signature: String,
    pub lilo_doc: String,
    pub nodes: Vec<IrOpV2>,
    pub output_node: u16,
}

/// Epoch-bounded library of typed Canonical ABI macromolecules (`R15`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarySnapshotV2 {
    pub schema: String,
    pub epoch: u32,
    pub max_macros_quota: u32,
    pub macros: Vec<MacromoleculeDefV2>,
}

impl LibrarySnapshotV2 {
    #[must_use]
    pub fn empty_epoch_zero() -> Self {
        Self {
            schema: LIBRARY_SNAPSHOT_V2_SCHEMA.to_string(),
            epoch: 0,
            max_macros_quota: 16,
            macros: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<BTreeMap<&str, &MacromoleculeDefV2>, PolicyError> {
        if self.schema != LIBRARY_SNAPSHOT_V2_SCHEMA {
            return Err(PolicyError::new(
                "unsupported-library-v2-schema",
                format!("expected {LIBRARY_SNAPSHOT_V2_SCHEMA}, got {}", self.schema),
            ));
        }
        if self.max_macros_quota as usize > MAX_LIBRARY_V2_MACROS
            || self.macros.len() > self.max_macros_quota as usize
        {
            return Err(PolicyError::new(
                "library-v2-quota-exceeded",
                "LibrarySnapshotV2 exceeds macromolecule quota",
            ));
        }
        let mut index: BTreeMap<&str, &MacromoleculeDefV2> = BTreeMap::new();
        for mac in &self.macros {
            validate_ident(&mac.macro_id, "macro_id")?;
            if mac.param_types.is_empty() || mac.param_types.len() > MAX_MACRO_V2_ARITY {
                return Err(PolicyError::new(
                    "invalid-macro-v2-arity",
                    format!(
                        "macro {} arity must be in 1..={MAX_MACRO_V2_ARITY}",
                        mac.macro_id
                    ),
                ));
            }
            if mac.lilo_signature.trim().is_empty() || mac.lilo_doc.trim().is_empty() {
                return Err(PolicyError::new(
                    "missing-lilo-v2-metadata",
                    format!("macro {} missing LILO signature or doc", mac.macro_id),
                ));
            }
            if index.contains_key(mac.macro_id.as_str()) {
                return Err(PolicyError::new(
                    "duplicate-macro-v2-id",
                    format!("duplicate macro {}", mac.macro_id),
                ));
            }
            let types = typecheck_nodes(
                &mac.nodes,
                Some(&mac.param_types),
                TargetWorldV2::AdmittedToolComponent,
                &index,
            )?;
            let out_idx = usize::from(mac.output_node);
            if out_idx >= types.len() || types[out_idx] != mac.return_type {
                return Err(PolicyError::new(
                    "macro-v2-return-type-mismatch",
                    format!(
                        "macro {} output_node does not match return_type",
                        mac.macro_id
                    ),
                ));
            }
            index.insert(mac.macro_id.as_str(), mac);
        }
        Ok(index)
    }
}

/// Abstract input passed to `eval_genome_ir_v2` for fast `#![no_std]` equivalence and holdout testing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalTaskInputV2 {
    pub content_digest_hex: String,
    pub size_bytes: u64,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_bytes: Option<Vec<u8>>,
}

/// Abstract output produced by `eval_genome_ir_v2`, bit-identical to Canonical ABI `result<blob-ref, failure>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CanonicalTaskEvalOutcomeV2 {
    OkBlob {
        content_digest_hex: String,
        size_bytes: u64,
        media_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stored_bytes: Option<Vec<u8>>,
    },
    ErrFailure {
        code: String,
        message: String,
    },
}

/// Emitted standalone WebAssembly Component Model binary metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmittedCanonicalComponentV2 {
    pub target_world: TargetWorldV2,
    pub component_wasm_bytes: Vec<u8>,
    pub component_digest_hex: String,
    pub core_module_size_bytes: u32,
    pub ir_node_count: u32,
    pub expanded_node_count: u32,
    pub linear_memory_pages: u32,
    pub static_data_bytes: u32,
    pub host_capability_imports: Vec<String>,
    pub estimated_instruction_fuel: u64,
}

fn validate_ident(value: &str, field: &str) -> Result<(), PolicyError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PolicyError::new(
            "invalid-ir-v2-identifier",
            format!("{field} must be 1..=64 ASCII [a-zA-Z0-9_-] characters"),
        ));
    }
    Ok(())
}

fn validate_nonempty_ascii(value: &str, field: &str, max_len: usize) -> Result<(), PolicyError> {
    if value.is_empty() || value.len() > max_len {
        return Err(PolicyError::new(
            "invalid-ir-v2-string",
            format!("{field} length must be in 1..={max_len}"),
        ));
    }
    Ok(())
}

fn typecheck_nodes(
    nodes: &[IrOpV2],
    macro_params: Option<&[IrTypeV2]>,
    world: TargetWorldV2,
    macros: &BTreeMap<&str, &MacromoleculeDefV2>,
) -> Result<Vec<IrTypeV2>, PolicyError> {
    if nodes.is_empty() || nodes.len() > MAX_IR_V2_EXPANDED_NODES {
        return Err(PolicyError::new(
            "invalid-ir-v2-node-count",
            format!(
                "node count {} outside 1..={MAX_IR_V2_EXPANDED_NODES}",
                nodes.len()
            ),
        ));
    }
    let mut types: Vec<IrTypeV2> = Vec::with_capacity(nodes.len());
    let req_type =
        |idx: u16, cur: usize, expected: IrTypeV2, types: &[IrTypeV2]| -> Result<(), PolicyError> {
            let i = usize::from(idx);
            if i >= cur {
                return Err(PolicyError::new(
                    "non-topological-ir-v2-edge",
                    format!("node {cur} references non-preceding node {i}"),
                ));
            }
            if types[i] != expected {
                return Err(PolicyError::new(
                    "ir-v2-type-mismatch",
                    format!(
                        "node {cur} expected {expected:?} at {i}, found {:?}",
                        types[i]
                    ),
                ));
            }
            Ok(())
        };

    for (cur, op) in nodes.iter().enumerate() {
        let ty = match op {
            IrOpV2::InputPayload => {
                if macro_params.is_some() {
                    return Err(PolicyError::new(
                        "macro-forbids-ambient-input",
                        "macromolecule body cannot reference InputPayload directly",
                    ));
                }
                if !world.imports_blob_store() {
                    return Err(PolicyError::new(
                        "pure-world-forbids-blob-get",
                        "PureZeroImportTaskComponent cannot read blob-store InputPayload",
                    ));
                }
                IrTypeV2::Slice
            }
            IrOpV2::InputDigestHex | IrOpV2::InputMediaType => {
                if macro_params.is_some() {
                    return Err(PolicyError::new(
                        "macro-forbids-ambient-input",
                        "macromolecule body cannot reference ambient input fields",
                    ));
                }
                IrTypeV2::Slice
            }
            IrOpV2::InputSizeI32 => {
                if macro_params.is_some() {
                    return Err(PolicyError::new(
                        "macro-forbids-ambient-input",
                        "macromolecule body cannot reference ambient input fields",
                    ));
                }
                IrTypeV2::I32
            }
            IrOpV2::MacroArgI32 { index } => {
                let params = macro_params.ok_or_else(|| {
                    PolicyError::new("unexpected-macro-arg", "MacroArgI32 outside macromolecule")
                })?;
                let p = params.get(usize::from(*index)).ok_or_else(|| {
                    PolicyError::new("macro-arg-out-of-range", "MacroArgI32 index out of range")
                })?;
                if *p != IrTypeV2::I32 {
                    return Err(PolicyError::new(
                        "ir-v2-type-mismatch",
                        "MacroArgI32 bound to non-I32 parameter",
                    ));
                }
                IrTypeV2::I32
            }
            IrOpV2::MacroArgSlice { index } => {
                let params = macro_params.ok_or_else(|| {
                    PolicyError::new(
                        "unexpected-macro-arg",
                        "MacroArgSlice outside macromolecule",
                    )
                })?;
                let p = params.get(usize::from(*index)).ok_or_else(|| {
                    PolicyError::new("macro-arg-out-of-range", "MacroArgSlice index out of range")
                })?;
                if *p != IrTypeV2::Slice {
                    return Err(PolicyError::new(
                        "ir-v2-type-mismatch",
                        "MacroArgSlice bound to non-Slice parameter",
                    ));
                }
                IrTypeV2::Slice
            }
            IrOpV2::ConstI32 { .. } => IrTypeV2::I32,
            IrOpV2::ConstStr { value } => {
                if value.len() > MAX_IR_V2_CONST_BYTES {
                    return Err(PolicyError::new(
                        "const-bytes-too-large",
                        "ConstStr exceeds MAX_IR_V2_CONST_BYTES",
                    ));
                }
                IrTypeV2::Slice
            }
            IrOpV2::ConstBytes { bytes } => {
                if bytes.len() > MAX_IR_V2_CONST_BYTES {
                    return Err(PolicyError::new(
                        "const-bytes-too-large",
                        "ConstBytes exceeds MAX_IR_V2_CONST_BYTES",
                    ));
                }
                IrTypeV2::Slice
            }
            IrOpV2::ByteLen { src } | IrOpV2::IsValidUtf8 { src } => {
                req_type(*src, cur, IrTypeV2::Slice, &types)?;
                IrTypeV2::I32
            }
            IrOpV2::TrimAscii { src } => {
                req_type(*src, cur, IrTypeV2::Slice, &types)?;
                IrTypeV2::Slice
            }
            IrOpV2::SliceBounded {
                src,
                offset,
                max_len,
            } => {
                req_type(*src, cur, IrTypeV2::Slice, &types)?;
                req_type(*offset, cur, IrTypeV2::I32, &types)?;
                req_type(*max_len, cur, IrTypeV2::I32, &types)?;
                IrTypeV2::Slice
            }
            IrOpV2::SliceEq { lhs, rhs }
            | IrOpV2::ContainsSubslice {
                haystack: lhs,
                needle: rhs,
            } => {
                req_type(*lhs, cur, IrTypeV2::Slice, &types)?;
                req_type(*rhs, cur, IrTypeV2::Slice, &types)?;
                IrTypeV2::I32
            }
            IrOpV2::CountByteBounded { src, max_steps, .. }
            | IrOpV2::FoldBytesBounded { src, max_steps, .. } => {
                req_type(*src, cur, IrTypeV2::Slice, &types)?;
                if *max_steps == 0 || *max_steps > MAX_FOLD_STEPS {
                    return Err(PolicyError::new(
                        "invalid-fold-step-bound",
                        format!("max_steps {} must be in 1..={MAX_FOLD_STEPS}", max_steps),
                    ));
                }
                IrTypeV2::I32
            }
            IrOpV2::JsonGetStr { src, key } => {
                req_type(*src, cur, IrTypeV2::Slice, &types)?;
                validate_ident(key, "json_key")?;
                IrTypeV2::Slice
            }
            IrOpV2::JsonGetI32 { src, key, .. } => {
                req_type(*src, cur, IrTypeV2::Slice, &types)?;
                validate_ident(key, "json_key")?;
                IrTypeV2::I32
            }
            IrOpV2::FormatI32 { val } => {
                req_type(*val, cur, IrTypeV2::I32, &types)?;
                IrTypeV2::Slice
            }
            IrOpV2::ConcatSlices { parts } => {
                if parts.is_empty() || parts.len() > MAX_IR_V2_CONCAT_PARTS {
                    return Err(PolicyError::new(
                        "invalid-concat-arity",
                        format!("ConcatSlices parts must be in 1..={MAX_IR_V2_CONCAT_PARTS}"),
                    ));
                }
                for p in parts {
                    req_type(*p, cur, IrTypeV2::Slice, &types)?;
                }
                IrTypeV2::Slice
            }
            IrOpV2::AddI32 { lhs, rhs }
            | IrOpV2::SubI32 { lhs, rhs }
            | IrOpV2::MulI32 { lhs, rhs }
            | IrOpV2::SafeDivI32 { lhs, rhs }
            | IrOpV2::BitAndI32 { lhs, rhs }
            | IrOpV2::BitOrI32 { lhs, rhs }
            | IrOpV2::BitXorI32 { lhs, rhs }
            | IrOpV2::EqI32 { lhs, rhs }
            | IrOpV2::LtI32 { lhs, rhs }
            | IrOpV2::LeI32 { lhs, rhs }
            | IrOpV2::LogicAnd { lhs, rhs }
            | IrOpV2::LogicOr { lhs, rhs } => {
                req_type(*lhs, cur, IrTypeV2::I32, &types)?;
                req_type(*rhs, cur, IrTypeV2::I32, &types)?;
                IrTypeV2::I32
            }
            IrOpV2::ClampI32 { val, lo, hi } => {
                req_type(*val, cur, IrTypeV2::I32, &types)?;
                req_type(*lo, cur, IrTypeV2::I32, &types)?;
                req_type(*hi, cur, IrTypeV2::I32, &types)?;
                IrTypeV2::I32
            }
            IrOpV2::LogicNot { arg } => {
                req_type(*arg, cur, IrTypeV2::I32, &types)?;
                IrTypeV2::I32
            }
            IrOpV2::SelectI32 {
                cond,
                when_true,
                when_false,
            } => {
                req_type(*cond, cur, IrTypeV2::I32, &types)?;
                req_type(*when_true, cur, IrTypeV2::I32, &types)?;
                req_type(*when_false, cur, IrTypeV2::I32, &types)?;
                IrTypeV2::I32
            }
            IrOpV2::SelectSlice {
                cond,
                when_true,
                when_false,
            } => {
                req_type(*cond, cur, IrTypeV2::I32, &types)?;
                req_type(*when_true, cur, IrTypeV2::Slice, &types)?;
                req_type(*when_false, cur, IrTypeV2::Slice, &types)?;
                IrTypeV2::Slice
            }
            IrOpV2::MacroCallV2 { macro_id, args } => {
                let def = macros.get(macro_id.as_str()).ok_or_else(|| {
                    PolicyError::new(
                        "unknown-macro-v2",
                        format!("unknown macromolecule {macro_id}"),
                    )
                })?;
                if args.len() != def.param_types.len() {
                    return Err(PolicyError::new(
                        "macro-v2-arity-mismatch",
                        format!(
                            "macro {macro_id} expects {} args, got {}",
                            def.param_types.len(),
                            args.len()
                        ),
                    ));
                }
                for (arg_node, expected_ty) in args.iter().zip(def.param_types.iter()) {
                    req_type(*arg_node, cur, *expected_ty, &types)?;
                }
                def.return_type
            }
        };
        types.push(ty);
    }
    Ok(types)
}

impl GenomeIrV2 {
    pub fn validate(&self, library: &LibrarySnapshotV2) -> Result<Vec<IrTypeV2>, PolicyError> {
        if self.schema != GENOME_IR_V2_SCHEMA {
            return Err(PolicyError::new(
                "unsupported-genome-ir-v2-schema",
                format!("expected {GENOME_IR_V2_SCHEMA}, got {}", self.schema),
            ));
        }
        validate_ident(&self.species_id, "species_id")?;
        if self.nodes.len() > MAX_IR_V2_NODES {
            return Err(PolicyError::new(
                "genome-ir-v2-too-large",
                format!(
                    "GenomeIrV2 node count {} exceeds {MAX_IR_V2_NODES}",
                    self.nodes.len()
                ),
            ));
        }
        if self.guards.len() > MAX_IR_V2_GUARDS {
            return Err(PolicyError::new(
                "too-many-ir-v2-guards",
                "GenomeIrV2 exceeds MAX_IR_V2_GUARDS",
            ));
        }
        let macros = library.validate()?;
        let types = typecheck_nodes(&self.nodes, None, self.target_world, &macros)?;
        for guard in &self.guards {
            let idx = usize::from(guard.cond_node);
            if idx >= types.len() || types[idx] != IrTypeV2::I32 {
                return Err(PolicyError::new(
                    "invalid-guard-cond-node",
                    "guard cond_node must reference an I32 node",
                ));
            }
            validate_ident(&guard.error_code, "guard.error_code")?;
            validate_nonempty_ascii(&guard.error_message, "guard.error_message", 256)?;
        }
        match (&self.target_world, &self.output) {
            (
                TargetWorldV2::AdmittedToolComponent,
                OutputActionV2::PutBlob {
                    media_type_node,
                    payload_node,
                },
            ) => {
                if types.get(usize::from(*media_type_node)) != Some(&IrTypeV2::Slice)
                    || types.get(usize::from(*payload_node)) != Some(&IrTypeV2::Slice)
                {
                    return Err(PolicyError::new(
                        "invalid-output-action-nodes",
                        "PutBlob media_type_node and payload_node must be Slice nodes",
                    ));
                }
            }
            (
                TargetWorldV2::PureZeroImportTaskComponent,
                OutputActionV2::PureBlobRef {
                    digest_hex_node,
                    size_node,
                    media_type_node,
                },
            ) => {
                if types.get(usize::from(*digest_hex_node)) != Some(&IrTypeV2::Slice)
                    || types.get(usize::from(*size_node)) != Some(&IrTypeV2::I32)
                    || types.get(usize::from(*media_type_node)) != Some(&IrTypeV2::Slice)
                {
                    return Err(PolicyError::new(
                        "invalid-output-action-nodes",
                        "PureBlobRef requires (Slice, I32, Slice) nodes",
                    ));
                }
            }
            _ => {
                return Err(PolicyError::new(
                    "world-output-action-mismatch",
                    "output action kind does not match target_world capability surface",
                ));
            }
        }
        Ok(types)
    }
}

fn remap_op_v2(op: &IrOpV2, mut f: impl FnMut(u16) -> u16) -> IrOpV2 {
    match op {
        IrOpV2::InputPayload
        | IrOpV2::InputDigestHex
        | IrOpV2::InputMediaType
        | IrOpV2::InputSizeI32
        | IrOpV2::MacroArgI32 { .. }
        | IrOpV2::MacroArgSlice { .. }
        | IrOpV2::ConstI32 { .. }
        | IrOpV2::ConstStr { .. }
        | IrOpV2::ConstBytes { .. } => op.clone(),
        IrOpV2::ByteLen { src } => IrOpV2::ByteLen { src: f(*src) },
        IrOpV2::IsValidUtf8 { src } => IrOpV2::IsValidUtf8 { src: f(*src) },
        IrOpV2::TrimAscii { src } => IrOpV2::TrimAscii { src: f(*src) },
        IrOpV2::SliceBounded {
            src,
            offset,
            max_len,
        } => IrOpV2::SliceBounded {
            src: f(*src),
            offset: f(*offset),
            max_len: f(*max_len),
        },
        IrOpV2::SliceEq { lhs, rhs } => IrOpV2::SliceEq {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::ContainsSubslice { haystack, needle } => IrOpV2::ContainsSubslice {
            haystack: f(*haystack),
            needle: f(*needle),
        },
        IrOpV2::CountByteBounded {
            src,
            target,
            max_steps,
        } => IrOpV2::CountByteBounded {
            src: f(*src),
            target: *target,
            max_steps: *max_steps,
        },
        IrOpV2::FoldBytesBounded {
            src,
            init,
            max_steps,
            mode,
        } => IrOpV2::FoldBytesBounded {
            src: f(*src),
            init: *init,
            max_steps: *max_steps,
            mode: *mode,
        },
        IrOpV2::JsonGetStr { src, key } => IrOpV2::JsonGetStr {
            src: f(*src),
            key: key.clone(),
        },
        IrOpV2::JsonGetI32 {
            src,
            key,
            default_value,
        } => IrOpV2::JsonGetI32 {
            src: f(*src),
            key: key.clone(),
            default_value: *default_value,
        },
        IrOpV2::FormatI32 { val } => IrOpV2::FormatI32 { val: f(*val) },
        IrOpV2::ConcatSlices { parts } => IrOpV2::ConcatSlices {
            parts: parts.iter().map(|p| f(*p)).collect(),
        },
        IrOpV2::AddI32 { lhs, rhs } => IrOpV2::AddI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::SubI32 { lhs, rhs } => IrOpV2::SubI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::MulI32 { lhs, rhs } => IrOpV2::MulI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::SafeDivI32 { lhs, rhs } => IrOpV2::SafeDivI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::ClampI32 { val, lo, hi } => IrOpV2::ClampI32 {
            val: f(*val),
            lo: f(*lo),
            hi: f(*hi),
        },
        IrOpV2::BitAndI32 { lhs, rhs } => IrOpV2::BitAndI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::BitOrI32 { lhs, rhs } => IrOpV2::BitOrI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::BitXorI32 { lhs, rhs } => IrOpV2::BitXorI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::EqI32 { lhs, rhs } => IrOpV2::EqI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::LtI32 { lhs, rhs } => IrOpV2::LtI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::LeI32 { lhs, rhs } => IrOpV2::LeI32 {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::LogicAnd { lhs, rhs } => IrOpV2::LogicAnd {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::LogicOr { lhs, rhs } => IrOpV2::LogicOr {
            lhs: f(*lhs),
            rhs: f(*rhs),
        },
        IrOpV2::LogicNot { arg } => IrOpV2::LogicNot { arg: f(*arg) },
        IrOpV2::SelectI32 {
            cond,
            when_true,
            when_false,
        } => IrOpV2::SelectI32 {
            cond: f(*cond),
            when_true: f(*when_true),
            when_false: f(*when_false),
        },
        IrOpV2::SelectSlice {
            cond,
            when_true,
            when_false,
        } => IrOpV2::SelectSlice {
            cond: f(*cond),
            when_true: f(*when_true),
            when_false: f(*when_false),
        },
        IrOpV2::MacroCallV2 { macro_id, args } => IrOpV2::MacroCallV2 {
            macro_id: macro_id.clone(),
            args: args.iter().map(|a| f(*a)).collect(),
        },
    }
}

/// Expands all `MacroCallV2` invocations with CSE deduplication into a flat SSA sequence.
pub fn expand_genome_ir_v2(
    genome: &GenomeIrV2,
    library: &LibrarySnapshotV2,
) -> Result<
    (
        Vec<IrOpV2>,
        Vec<IrTypeV2>,
        Vec<GuardCheckV2>,
        OutputActionV2,
    ),
    PolicyError,
> {
    genome.validate(library)?;
    let macros = library.validate()?;
    let mut out_nodes: Vec<IrOpV2> = Vec::new();
    let mut cse: BTreeMap<IrOpV2, u16> = BTreeMap::new();

    fn emit_flat(
        op: IrOpV2,
        out_nodes: &mut Vec<IrOpV2>,
        cse: &mut BTreeMap<IrOpV2, u16>,
    ) -> Result<u16, PolicyError> {
        if let Some(&existing) = cse.get(&op) {
            return Ok(existing);
        }
        if out_nodes.len() >= MAX_IR_V2_EXPANDED_NODES {
            return Err(PolicyError::new(
                "expanded-ir-v2-too-large",
                "expanded GenomeIrV2 exceeded MAX_IR_V2_EXPANDED_NODES",
            ));
        }
        let idx = out_nodes.len() as u16;
        cse.insert(op.clone(), idx);
        out_nodes.push(op);
        Ok(idx)
    }

    fn expand_block(
        nodes: &[IrOpV2],
        bound_args: Option<&[u16]>,
        macros: &BTreeMap<&str, &MacromoleculeDefV2>,
        depth: usize,
        out_nodes: &mut Vec<IrOpV2>,
        cse: &mut BTreeMap<IrOpV2, u16>,
    ) -> Result<Vec<u16>, PolicyError> {
        if depth > MAX_MACRO_V2_DEPTH {
            return Err(PolicyError::new(
                "macro-v2-depth-exceeded",
                "MacromoleculeDefV2 nesting exceeded MAX_MACRO_V2_DEPTH",
            ));
        }
        let mut local_map = Vec::with_capacity(nodes.len());
        for op in nodes {
            let mapped = remap_op_v2(op, |c| local_map[usize::from(c)]);
            let slot = match mapped {
                IrOpV2::MacroArgI32 { index } | IrOpV2::MacroArgSlice { index } => {
                    let args = bound_args.ok_or_else(|| {
                        PolicyError::new("unexpected-macro-arg", "unbound MacroArg")
                    })?;
                    args[usize::from(index)]
                }
                IrOpV2::MacroCallV2 { macro_id, args } => {
                    let def = macros.get(macro_id.as_str()).ok_or_else(|| {
                        PolicyError::new("unknown-macro-v2", format!("unknown macro {macro_id}"))
                    })?;
                    let sub_map =
                        expand_block(&def.nodes, Some(&args), macros, depth + 1, out_nodes, cse)?;
                    sub_map[usize::from(def.output_node)]
                }
                other => emit_flat(other, out_nodes, cse)?,
            };
            local_map.push(slot);
        }
        Ok(local_map)
    }

    let root_map = expand_block(&genome.nodes, None, &macros, 0, &mut out_nodes, &mut cse)?;
    let empty_macros = BTreeMap::new();
    let out_types = typecheck_nodes(&out_nodes, None, genome.target_world, &empty_macros)?;
    let mapped_guards = genome
        .guards
        .iter()
        .map(|g| GuardCheckV2 {
            cond_node: root_map[usize::from(g.cond_node)],
            error_code: g.error_code.clone(),
            error_message: g.error_message.clone(),
        })
        .collect();
    let mapped_output = match &genome.output {
        OutputActionV2::PutBlob {
            media_type_node,
            payload_node,
        } => OutputActionV2::PutBlob {
            media_type_node: root_map[usize::from(*media_type_node)],
            payload_node: root_map[usize::from(*payload_node)],
        },
        OutputActionV2::PureBlobRef {
            digest_hex_node,
            size_node,
            media_type_node,
        } => OutputActionV2::PureBlobRef {
            digest_hex_node: root_map[usize::from(*digest_hex_node)],
            size_node: root_map[usize::from(*size_node)],
            media_type_node: root_map[usize::from(*media_type_node)],
        },
    };
    Ok((out_nodes, out_types, mapped_guards, mapped_output))
}

// ---------------------------------------------------------------------------
// Exact Bit-Identical `#![no_std]` Interpreter (`eval_genome_ir_v2`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum RuntimeValV2 {
    I32(i32),
    Slice(Vec<u8>),
}

impl RuntimeValV2 {
    fn as_i32(&self) -> i32 {
        match self {
            Self::I32(v) => *v,
            Self::Slice(_) => 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Slice(b) => b.as_slice(),
            Self::I32(_) => &[],
        }
    }
}

pub fn utf8_is_valid_exact(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    let len = bytes.len();
    while i < len {
        let b0 = bytes[i];
        if b0 < 0x80 {
            i += 1;
        } else if (0xC2..=0xDF).contains(&b0) {
            if i + 2 > len || (bytes[i + 1] & 0xC0) != 0x80 {
                return false;
            }
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            if i + 3 > len {
                return false;
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
                return false;
            }
            if (b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0) {
                return false;
            }
            i += 3;
        } else if (0xF0..=0xF4).contains(&b0) {
            if i + 4 > len {
                return false;
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
                return false;
            }
            if (b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 >= 0x90) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    true
}

fn trim_ascii_exact(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start] <= 0x20 {
        start += 1;
    }
    while end > start && bytes[end - 1] <= 0x20 {
        end -= 1;
    }
    &bytes[start..end]
}

fn slice_bounded_exact(bytes: &[u8], offset: i32, max_len: i32) -> &[u8] {
    let len = bytes.len();
    let off = if offset <= 0 {
        0usize
    } else {
        (offset as usize).min(len)
    };
    let rem = len - off;
    let take = if max_len <= 0 {
        0usize
    } else {
        (max_len as usize).min(rem)
    };
    &bytes[off..off + take]
}

fn contains_subslice_exact(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn fold_bytes_bounded_exact(bytes: &[u8], init: i32, max_steps: u16, mode: ByteFoldModeV2) -> i32 {
    let limit = bytes.len().min(usize::from(max_steps));
    match mode {
        ByteFoldModeV2::Fnv1a32 => {
            let mut acc = if init == 0 {
                0x811c_9dc5u32 as i32
            } else {
                init
            };
            for &b in &bytes[..limit] {
                acc = (acc ^ i32::from(b)).wrapping_mul(0x0100_0193);
            }
            acc
        }
        ByteFoldModeV2::AsciiDigitSum => {
            let mut acc = init;
            for &b in &bytes[..limit] {
                if b.is_ascii_digit() {
                    acc = acc.wrapping_add(i32::from(b - b'0'));
                }
            }
            acc
        }
        ByteFoldModeV2::JsonBraceBalance => {
            let mut depth: i32 = 0;
            let mut in_str = false;
            let mut esc = false;
            for &b in &bytes[..limit] {
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if b == b'{' || b == b'[' {
                    depth = depth.wrapping_add(1);
                } else if b == b'}' || b == b']' {
                    depth = depth.wrapping_sub(1);
                    if depth < 0 {
                        return -1;
                    }
                }
            }
            if in_str { -1 } else { depth }
        }
        ByteFoldModeV2::PrintableAsciiAll => {
            for &b in &bytes[..limit] {
                let ok = (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t';
                if !ok {
                    return 0;
                }
            }
            1
        }
    }
}

/// Linear-memory-identical JSON flat key lookup: matches `"<key>"` followed by optional ASCII
/// spaces and `:`, returning the unescaped/raw slice inside `"..."` for `json_get_str_exact`.
pub fn json_get_str_exact<'a>(src: &'a [u8], key: &str) -> &'a [u8] {
    let kb = key.as_bytes();
    let n = src.len();
    let mut i = 0usize;
    while i + kb.len() + 3 <= n {
        if src[i] == b'"' && &src[i + 1..i + 1 + kb.len()] == kb && src[i + 1 + kb.len()] == b'"' {
            let mut p = i + 2 + kb.len();
            while p < n && src[p] <= 0x20 {
                p += 1;
            }
            if p < n && src[p] == b':' {
                p += 1;
                while p < n && src[p] <= 0x20 {
                    p += 1;
                }
                if p < n && src[p] == b'"' {
                    p += 1;
                    let start = p;
                    while p < n && src[p] != b'"' {
                        if src[p] == b'\\' && p + 1 < n {
                            p += 2;
                        } else {
                            p += 1;
                        }
                    }
                    if p < n && src[p] == b'"' {
                        return &src[start..p];
                    }
                }
            }
        }
        i += 1;
    }
    &[]
}

/// Linear-memory-identical JSON flat integer lookup: matches `"<key>" : [-]?[0-9]+`.
pub fn json_get_i32_exact(src: &[u8], key: &str, default_value: i32) -> i32 {
    let kb = key.as_bytes();
    let n = src.len();
    let mut i = 0usize;
    while i + kb.len() + 3 <= n {
        if src[i] == b'"' && &src[i + 1..i + 1 + kb.len()] == kb && src[i + 1 + kb.len()] == b'"' {
            let mut p = i + 2 + kb.len();
            while p < n && src[p] <= 0x20 {
                p += 1;
            }
            if p < n && src[p] == b':' {
                p += 1;
                while p < n && src[p] <= 0x20 {
                    p += 1;
                }
                let mut neg = false;
                if p < n && src[p] == b'-' {
                    neg = true;
                    p += 1;
                }
                if p < n && src[p].is_ascii_digit() {
                    let mut acc: i32 = 0;
                    while p < n && src[p].is_ascii_digit() {
                        acc = acc.wrapping_mul(10).wrapping_add(i32::from(src[p] - b'0'));
                        p += 1;
                    }
                    return if neg { 0i32.wrapping_sub(acc) } else { acc };
                }
            }
        }
        i += 1;
    }
    default_value
}

fn format_i32_exact(value: i32) -> Vec<u8> {
    format!("{value}").into_bytes()
}

/// Evaluates `genome` in `#![no_std]` Rust with exact Wasm32 Canonical ABI semantics.
pub fn eval_genome_ir_v2(
    genome: &GenomeIrV2,
    library: &LibrarySnapshotV2,
    input: &CanonicalTaskInputV2,
) -> Result<CanonicalTaskEvalOutcomeV2, PolicyError> {
    let (expanded, _types, guards, output) = expand_genome_ir_v2(genome, library)?;
    let clamped_size = input.size_bytes.min(i32::MAX as u64) as i32;
    let mut vals: Vec<RuntimeValV2> = Vec::with_capacity(expanded.len());

    for op in &expanded {
        let v = match op {
            IrOpV2::InputPayload => {
                let bytes = input.payload_bytes.as_ref().ok_or_else(|| {
                    PolicyError::new(
                        "missing-input-payload",
                        "AdmittedTool requires payload_bytes",
                    )
                })?;
                RuntimeValV2::Slice(bytes.clone())
            }
            IrOpV2::InputDigestHex => {
                RuntimeValV2::Slice(input.content_digest_hex.as_bytes().to_vec())
            }
            IrOpV2::InputMediaType => RuntimeValV2::Slice(input.media_type.as_bytes().to_vec()),
            IrOpV2::InputSizeI32 => RuntimeValV2::I32(clamped_size),
            IrOpV2::ConstI32 { value } => RuntimeValV2::I32(*value),
            IrOpV2::ConstStr { value } => RuntimeValV2::Slice(value.as_bytes().to_vec()),
            IrOpV2::ConstBytes { bytes } => RuntimeValV2::Slice(bytes.clone()),
            IrOpV2::ByteLen { src } => {
                RuntimeValV2::I32(vals[usize::from(*src)].as_slice().len() as i32)
            }
            IrOpV2::IsValidUtf8 { src } => RuntimeValV2::I32(i32::from(utf8_is_valid_exact(
                vals[usize::from(*src)].as_slice(),
            ))),
            IrOpV2::TrimAscii { src } => {
                RuntimeValV2::Slice(trim_ascii_exact(vals[usize::from(*src)].as_slice()).to_vec())
            }
            IrOpV2::SliceBounded {
                src,
                offset,
                max_len,
            } => {
                let s = vals[usize::from(*src)].as_slice();
                let off = vals[usize::from(*offset)].as_i32();
                let ml = vals[usize::from(*max_len)].as_i32();
                RuntimeValV2::Slice(slice_bounded_exact(s, off, ml).to_vec())
            }
            IrOpV2::SliceEq { lhs, rhs } => RuntimeValV2::I32(i32::from(
                vals[usize::from(*lhs)].as_slice() == vals[usize::from(*rhs)].as_slice(),
            )),
            IrOpV2::ContainsSubslice { haystack, needle } => {
                RuntimeValV2::I32(i32::from(contains_subslice_exact(
                    vals[usize::from(*haystack)].as_slice(),
                    vals[usize::from(*needle)].as_slice(),
                )))
            }
            IrOpV2::CountByteBounded {
                src,
                target,
                max_steps,
            } => {
                let s = vals[usize::from(*src)].as_slice();
                let limit = s.len().min(usize::from(*max_steps));
                let cnt = s[..limit].iter().filter(|&&b| b == *target).count() as i32;
                RuntimeValV2::I32(cnt)
            }
            IrOpV2::FoldBytesBounded {
                src,
                init,
                max_steps,
                mode,
            } => RuntimeValV2::I32(fold_bytes_bounded_exact(
                vals[usize::from(*src)].as_slice(),
                *init,
                *max_steps,
                *mode,
            )),
            IrOpV2::JsonGetStr { src, key } => {
                let s = vals[usize::from(*src)].as_slice();
                RuntimeValV2::Slice(json_get_str_exact(s, key).to_vec())
            }
            IrOpV2::JsonGetI32 {
                src,
                key,
                default_value,
            } => {
                let s = vals[usize::from(*src)].as_slice();
                RuntimeValV2::I32(json_get_i32_exact(s, key, *default_value))
            }
            IrOpV2::FormatI32 { val } => {
                RuntimeValV2::Slice(format_i32_exact(vals[usize::from(*val)].as_i32()))
            }
            IrOpV2::ConcatSlices { parts } => {
                let total: usize = parts
                    .iter()
                    .map(|p| vals[usize::from(*p)].as_slice().len())
                    .sum();
                let mut buf = Vec::with_capacity(total);
                for p in parts {
                    buf.extend_from_slice(vals[usize::from(*p)].as_slice());
                }
                RuntimeValV2::Slice(buf)
            }
            IrOpV2::AddI32 { lhs, rhs } => RuntimeValV2::I32(
                vals[usize::from(*lhs)]
                    .as_i32()
                    .wrapping_add(vals[usize::from(*rhs)].as_i32()),
            ),
            IrOpV2::SubI32 { lhs, rhs } => RuntimeValV2::I32(
                vals[usize::from(*lhs)]
                    .as_i32()
                    .wrapping_sub(vals[usize::from(*rhs)].as_i32()),
            ),
            IrOpV2::MulI32 { lhs, rhs } => RuntimeValV2::I32(
                vals[usize::from(*lhs)]
                    .as_i32()
                    .wrapping_mul(vals[usize::from(*rhs)].as_i32()),
            ),
            IrOpV2::SafeDivI32 { lhs, rhs } => {
                let a = vals[usize::from(*lhs)].as_i32();
                let b = vals[usize::from(*rhs)].as_i32();
                let r = if b == 0 || (a == i32::MIN && b == -1) {
                    0
                } else {
                    a / b
                };
                RuntimeValV2::I32(r)
            }
            IrOpV2::ClampI32 { val, lo, hi } => {
                let v = vals[usize::from(*val)].as_i32();
                let l = vals[usize::from(*lo)].as_i32();
                let h = vals[usize::from(*hi)].as_i32();
                RuntimeValV2::I32(v.max(l).min(h))
            }
            IrOpV2::BitAndI32 { lhs, rhs } => RuntimeValV2::I32(
                vals[usize::from(*lhs)].as_i32() & vals[usize::from(*rhs)].as_i32(),
            ),
            IrOpV2::BitOrI32 { lhs, rhs } => RuntimeValV2::I32(
                vals[usize::from(*lhs)].as_i32() | vals[usize::from(*rhs)].as_i32(),
            ),
            IrOpV2::BitXorI32 { lhs, rhs } => RuntimeValV2::I32(
                vals[usize::from(*lhs)].as_i32() ^ vals[usize::from(*rhs)].as_i32(),
            ),
            IrOpV2::EqI32 { lhs, rhs } => RuntimeValV2::I32(i32::from(
                vals[usize::from(*lhs)].as_i32() == vals[usize::from(*rhs)].as_i32(),
            )),
            IrOpV2::LtI32 { lhs, rhs } => RuntimeValV2::I32(i32::from(
                vals[usize::from(*lhs)].as_i32() < vals[usize::from(*rhs)].as_i32(),
            )),
            IrOpV2::LeI32 { lhs, rhs } => RuntimeValV2::I32(i32::from(
                vals[usize::from(*lhs)].as_i32() <= vals[usize::from(*rhs)].as_i32(),
            )),
            IrOpV2::LogicAnd { lhs, rhs } => RuntimeValV2::I32(i32::from(
                vals[usize::from(*lhs)].as_i32() != 0 && vals[usize::from(*rhs)].as_i32() != 0,
            )),
            IrOpV2::LogicOr { lhs, rhs } => RuntimeValV2::I32(i32::from(
                vals[usize::from(*lhs)].as_i32() != 0 || vals[usize::from(*rhs)].as_i32() != 0,
            )),
            IrOpV2::LogicNot { arg } => {
                RuntimeValV2::I32(i32::from(vals[usize::from(*arg)].as_i32() == 0))
            }
            IrOpV2::SelectI32 {
                cond,
                when_true,
                when_false,
            } => {
                let c = vals[usize::from(*cond)].as_i32();
                let chosen = if c != 0 {
                    vals[usize::from(*when_true)].as_i32()
                } else {
                    vals[usize::from(*when_false)].as_i32()
                };
                RuntimeValV2::I32(chosen)
            }
            IrOpV2::SelectSlice {
                cond,
                when_true,
                when_false,
            } => {
                let c = vals[usize::from(*cond)].as_i32();
                let chosen = if c != 0 {
                    vals[usize::from(*when_true)].as_slice()
                } else {
                    vals[usize::from(*when_false)].as_slice()
                };
                RuntimeValV2::Slice(chosen.to_vec())
            }
            IrOpV2::MacroArgI32 { .. }
            | IrOpV2::MacroArgSlice { .. }
            | IrOpV2::MacroCallV2 { .. } => {
                return Err(PolicyError::new(
                    "unexpanded-macro-v2",
                    "internal error: macro op survived expand_genome_ir_v2",
                ));
            }
        };
        vals.push(v);
    }

    for g in &guards {
        if vals[usize::from(g.cond_node)].as_i32() == 0 {
            return Ok(CanonicalTaskEvalOutcomeV2::ErrFailure {
                code: g.error_code.clone(),
                message: g.error_message.clone(),
            });
        }
    }

    match output {
        OutputActionV2::PutBlob {
            media_type_node,
            payload_node,
        } => {
            let media_bytes = vals[usize::from(media_type_node)].as_slice();
            let media_type = core::str::from_utf8(media_bytes)
                .map_err(|_| {
                    PolicyError::new("invalid-output-media-type", "media_type is not valid UTF-8")
                })?
                .to_string();
            let payload = vals[usize::from(payload_node)].as_slice().to_vec();
            let digest_hex = hex_sha256(&payload);
            Ok(CanonicalTaskEvalOutcomeV2::OkBlob {
                content_digest_hex: digest_hex,
                size_bytes: payload.len() as u64,
                media_type,
                stored_bytes: Some(payload),
            })
        }
        OutputActionV2::PureBlobRef {
            digest_hex_node,
            size_node,
            media_type_node,
        } => {
            let hex_bytes = vals[usize::from(digest_hex_node)].as_slice();
            let media_bytes = vals[usize::from(media_type_node)].as_slice();
            let hex_str = core::str::from_utf8(hex_bytes)
                .map_err(|_| PolicyError::new("invalid-digest-utf8", "digest_hex not UTF-8"))?
                .to_string();
            let media_str = core::str::from_utf8(media_bytes)
                .map_err(|_| PolicyError::new("invalid-media-utf8", "media_type not UTF-8"))?
                .to_string();
            let sz = vals[usize::from(size_node)].as_i32().max(0) as u64;
            Ok(CanonicalTaskEvalOutcomeV2::OkBlob {
                content_digest_hex: hex_str,
                size_bytes: sz,
                media_type: media_str,
                stored_bytes: None,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Low-Level `#![no_std]` Core Wasm & Component Model Binary Encoders
// ---------------------------------------------------------------------------

pub(crate) fn push_u32_leb(buf: &mut Vec<u8>, mut value: u32) {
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

pub(crate) fn push_i32_leb(buf: &mut Vec<u8>, mut value: i32) {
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

pub(crate) fn push_i64_leb(buf: &mut Vec<u8>, mut value: i64) {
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

pub(crate) fn push_name(buf: &mut Vec<u8>, s: &str) {
    push_u32_leb(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
}

pub(crate) fn push_component_extern_name(buf: &mut Vec<u8>, s: &str) {
    buf.push(0x00); // kebab/interface extern name discriminant
    push_name(buf, s);
}

pub(crate) fn push_section(buf: &mut Vec<u8>, id: u8, payload: &[u8]) {
    buf.push(id);
    push_u32_leb(buf, payload.len() as u32);
    buf.extend_from_slice(payload);
}

fn emit_local_get(c: &mut Vec<u8>, idx: u32) {
    c.push(0x20);
    push_u32_leb(c, idx);
}

fn emit_local_set(c: &mut Vec<u8>, idx: u32) {
    c.push(0x21);
    push_u32_leb(c, idx);
}

fn emit_local_tee(c: &mut Vec<u8>, idx: u32) {
    c.push(0x22);
    push_u32_leb(c, idx);
}

fn emit_global_get(c: &mut Vec<u8>, idx: u32) {
    c.push(0x23);
    push_u32_leb(c, idx);
}

fn emit_global_set(c: &mut Vec<u8>, idx: u32) {
    c.push(0x24);
    push_u32_leb(c, idx);
}

fn emit_i32_const(c: &mut Vec<u8>, val: i32) {
    c.push(0x41);
    push_i32_leb(c, val);
}

fn emit_i64_const(c: &mut Vec<u8>, val: i64) {
    c.push(0x42);
    push_i64_leb(c, val);
}

fn emit_call(c: &mut Vec<u8>, fn_idx: u32) {
    c.push(0x10);
    push_u32_leb(c, fn_idx);
}

fn emit_i32_load(c: &mut Vec<u8>, align_pow2: u32, offset: u32) {
    c.push(0x28);
    push_u32_leb(c, align_pow2);
    push_u32_leb(c, offset);
}

fn emit_i32_load8_u(c: &mut Vec<u8>, offset: u32) {
    c.push(0x2d);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

fn emit_i32_store(c: &mut Vec<u8>, align_pow2: u32, offset: u32) {
    c.push(0x36);
    push_u32_leb(c, align_pow2);
    push_u32_leb(c, offset);
}

fn emit_i64_store(c: &mut Vec<u8>, align_pow2: u32, offset: u32) {
    c.push(0x37);
    push_u32_leb(c, align_pow2);
    push_u32_leb(c, offset);
}

fn emit_i32_store8(c: &mut Vec<u8>, offset: u32) {
    c.push(0x3a);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

fn emit_memory_copy(c: &mut Vec<u8>) {
    c.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
}

fn encode_func_body(locals: &[(u32, u8)], insns: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(insns.len() + 16);
    push_u32_leb(&mut body, locals.len() as u32);
    for &(cnt, val_ty) in locals {
        push_u32_leb(&mut body, cnt);
        body.push(val_ty);
    }
    body.extend_from_slice(insns);
    body.push(0x0b); // end
    let mut framed = Vec::with_capacity(body.len() + 5);
    push_u32_leb(&mut framed, body.len() as u32);
    framed.extend_from_slice(&body);
    framed
}

struct StaticDataPool {
    buf: Vec<u8>,
    dedup: BTreeMap<Vec<u8>, (i32, i32)>,
}

impl StaticDataPool {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            dedup: BTreeMap::new(),
        }
    }

    fn intern(&mut self, bytes: &[u8]) -> (i32, i32) {
        if bytes.is_empty() {
            return (STATIC_DATA_BASE, 0);
        }
        if let Some(&entry) = self.dedup.get(bytes) {
            return entry;
        }
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        let ptr = STATIC_DATA_BASE + (self.buf.len() as i32);
        let len = bytes.len() as i32;
        self.buf.extend_from_slice(bytes);
        self.dedup.insert(bytes.to_vec(), (ptr, len));
        (ptr, len)
    }

    fn arena_base(&self) -> i32 {
        let raw_end = STATIC_DATA_BASE + (self.buf.len() as i32);
        (raw_end + 15) & !15
    }
}

// Synthesized Core Wasm runtime helper builders (100% procedural bytecode, zero unsafe)

/// `cabi_realloc(old_ptr: i32, old_len: i32, align: i32, new_len: i32) -> i32`
fn build_cabi_realloc_body() -> Vec<u8> {
    // params: 0=old_ptr, 1=old_len, 2=align, 3=new_len
    // locals: 4=aligned_ptr (i32), 5=next_ptr (i32), 6=copy_len (i32)
    let mut c = Vec::new();
    // Guard: align > 0 && (align & (align - 1)) == 0 && new_len >= 0
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    c.push(0x4c); // i32.le_s
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b); // sub
    c.push(0x71); // and
    emit_i32_const(&mut c, 0);
    c.push(0x47); // ne
    c.push(0x72); // or
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // lt_s
    c.push(0x72); // or
    c.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]); // if -> unreachable -> end

    // aligned_ptr = ($bump + (align - 1)) & !(align - 1)
    emit_global_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b); // align - 1
    c.push(0x6a); // $bump + align - 1
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_i32_const(&mut c, -1);
    c.push(0x73); // xor -> !(align - 1)
    c.push(0x71); // and
    emit_local_tee(&mut c, 4);

    // Check new_len > LINEAR_MEMORY_LIMIT_BYTES - aligned_ptr -> unreachable
    emit_i32_const(&mut c, LINEAR_MEMORY_LIMIT_BYTES);
    emit_local_get(&mut c, 4);
    c.push(0x6b); // limit - aligned_ptr
    emit_local_get(&mut c, 3);
    c.push(0x48); // (limit - aligned_ptr) <s new_len
    c.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]); // if -> unreachable -> end

    // next_ptr = aligned_ptr + new_len; $bump = next_ptr
    emit_local_get(&mut c, 3);
    c.push(0x6a); // aligned_ptr (still on stack) + new_len
    emit_local_tee(&mut c, 5);
    emit_global_set(&mut c, 0);

    // If old_ptr != 0 && old_len > 0 && new_len > 0 -> memory.copy(aligned_ptr, old_ptr, min(old_len, new_len))
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 0);
    c.push(0x47); // ne
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 0);
    c.push(0x4a); // gt_s
    c.push(0x71); // and
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0);
    c.push(0x4a); // gt_s
    c.push(0x71); // and
    c.extend_from_slice(&[0x04, 0x40]); // if
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x49); // lt_u
    c.push(0x1b); // select -> copy_len
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 4); // dst
    emit_local_get(&mut c, 0); // src
    emit_local_get(&mut c, 6); // len
    emit_memory_copy(&mut c);
    c.push(0x0b); // end if

    emit_local_get(&mut c, 4);
    encode_func_body(&[(3, 0x7f)], &c)
}

/// `cabi_post_run(_retptr: i32)` — resets `$bump` to `arena_base` in 2 instructions.
fn build_cabi_post_run_body(arena_base: i32) -> Vec<u8> {
    let mut c = Vec::new();
    emit_i32_const(&mut c, arena_base);
    emit_global_set(&mut c, 0);
    encode_func_body(&[], &c)
}

/// `mem_eq(p1: i32, l1: i32, p2: i32, l2: i32) -> i32`
fn build_mem_eq_body() -> Vec<u8> {
    // locals: 4=i (i32)
    let mut c = Vec::new();
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x47); // l1 != l2
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]); // return 0; end

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block @exit, loop @cont
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x4f); // i >=u l1
    c.extend_from_slice(&[0x0d, 0x01]); // br_if 1 (@exit)

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    c.push(0x47); // ne
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]); // return 0; end

    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0 (@cont); end loop; end block

    emit_i32_const(&mut c, 1);
    encode_func_body(&[(1, 0x7f)], &c)
}

/// `contains_subslice(hp: i32, hl: i32, np: i32, nl: i32) -> i32`
fn build_contains_subslice_body(mem_eq_fn_idx: u32) -> Vec<u8> {
    // locals: 4=i (i32), 5=limit (i32)
    let mut c = Vec::new();
    emit_local_get(&mut c, 3);
    c.push(0x45); // nl == 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 1);
    c.push(0x4b); // nl >u hl
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x6b);
    emit_local_set(&mut c, 5); // limit = hl - nl

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    c.push(0x4b); // i >u limit
    c.extend_from_slice(&[0x0d, 0x01]); // br_if 1

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a); // hp + i
    emit_local_get(&mut c, 3); // nl
    emit_local_get(&mut c, 2); // np
    emit_local_get(&mut c, 3); // nl
    emit_call(&mut c, mem_eq_fn_idx);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, 0);
    encode_func_body(&[(2, 0x7f)], &c)
}

/// Strict RFC 3629 `utf8_is_valid(ptr: i32, len: i32) -> i32`
fn build_utf8_is_valid_body() -> Vec<u8> {
    // params: 0=ptr, 1=len; locals: 2=i, 3=b0, 4=b1, 5=b2, 6=b3
    let mut c = Vec::new();
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block @done, loop @next
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 1);
    c.push(0x4f); // i >=u len
    c.extend_from_slice(&[0x0d, 0x01]); // br_if 1 (@done)

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 3);
    emit_i32_const(&mut c, 0x80);
    c.push(0x49); // b0 <u 0x80
    c.extend_from_slice(&[0x04, 0x40]); // if 1-byte ASCII
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]); // br 1 (@next); end if

    // 2-byte: 0xC2 <= b0 <= 0xDF
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xC2);
    c.push(0x4f); // >=u
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xDF);
    c.push(0x4d); // <=u
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 2);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    c.push(0x4b); // i + 2 >u len
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47); // (b1 & 0xC0) != 0x80
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 2);
    c.push(0x6a);
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]); // br 1 (@next); end if

    // 3-byte: 0xE0 <= b0 <= 0xEF
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xE0);
    c.push(0x4f);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xEF);
    c.push(0x4d);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 3);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    c.push(0x4b);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 2);
    emit_local_set(&mut c, 5);
    // check continuations + overlong/surrogate
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.push(0x72);
    // (b0 == 0xE0 && b1 < 0xA0)
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xE0);
    c.push(0x46);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xA0);
    c.push(0x49);
    c.push(0x71);
    c.push(0x72);
    // (b0 == 0xED && b1 >= 0xA0)
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xED);
    c.push(0x46);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xA0);
    c.push(0x4f);
    c.push(0x71);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 3);
    c.push(0x6a);
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]);

    // 4-byte: 0xF0 <= b0 <= 0xF4
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xF0);
    c.push(0x4f);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xF4);
    c.push(0x4d);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 4);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    c.push(0x4b);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 2);
    emit_local_set(&mut c, 5);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 3);
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.push(0x72);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 0xC0);
    c.push(0x71);
    emit_i32_const(&mut c, 0x80);
    c.push(0x47);
    c.push(0x72);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xF0);
    c.push(0x46);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0x90);
    c.push(0x49);
    c.push(0x71);
    c.push(0x72);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 0xF4);
    c.push(0x46);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 0x90);
    c.push(0x4f);
    c.push(0x71);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 4);
    c.push(0x6a);
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x01, 0x0b]);

    // Any other leading byte is invalid UTF-8
    emit_i32_const(&mut c, 0);
    c.push(0x0f);
    c.extend_from_slice(&[0x0b, 0x0b]); // end loop, end block

    emit_i32_const(&mut c, 1);
    encode_func_body(&[(5, 0x7f)], &c)
}

/// `fold_bytes(ptr: i32, len: i32, init: i32, max_steps: i32, mode: i32) -> i32`
fn build_fold_bytes_body() -> Vec<u8> {
    // params: 0=ptr, 1=len, 2=init, 3=max_steps, 4=mode
    // locals: 5=limit, 6=i, 7=acc, 8=b, 9=in_str, 10=esc
    let mut c = Vec::new();
    // limit = min_u(len, max_steps)
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x49); // lt_u
    c.push(0x1b);
    emit_local_set(&mut c, 5);

    // acc initialization by mode
    emit_local_get(&mut c, 4);
    c.push(0x45); // mode == 0 (Fnv1a32)
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0x811c_9dc5u32 as i32);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 2);
    c.push(0x45);
    c.push(0x1b);
    c.push(0x05); // else
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 3);
    c.push(0x46); // mode == 3 (PrintableAsciiAll)
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 1);
    c.push(0x05);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 2);
    c.push(0x46); // mode == 2 (JsonBraceBalance)
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    c.push(0x05);
    emit_local_get(&mut c, 2);
    c.extend_from_slice(&[0x0b, 0x0b, 0x0b]);
    emit_local_set(&mut c, 7);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 5);
    c.push(0x4f); // i >=u limit
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 6);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_set(&mut c, 8);

    // mode 0: Fnv1a32
    emit_local_get(&mut c, 4);
    c.push(0x45);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 8);
    c.push(0x73); // xor
    emit_i32_const(&mut c, 0x0100_0193);
    c.push(0x6c); // mul
    emit_local_set(&mut c, 7);
    c.push(0x0b);

    // mode 1: AsciiDigitSum
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 48);
    c.push(0x4f);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 57);
    c.push(0x4d);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 48);
    c.push(0x6b);
    c.push(0x6a);
    emit_local_set(&mut c, 7);
    c.extend_from_slice(&[0x0b, 0x0b]);

    // mode 2: JsonBraceBalance
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 2);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 9); // in_str
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 10); // esc
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, 10);
    c.push(0x05); // else not esc
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 92); // '\\'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 10);
    c.push(0x05);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 34); // '"'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, 9);
    c.extend_from_slice(&[0x0b, 0x0b, 0x0b]);
    c.push(0x05); // else not in_str
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 9);
    c.push(0x05);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 123); // '{'
    c.push(0x46);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 91); // '['
    c.push(0x46);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 7);
    c.push(0x05);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 125); // '}'
    c.push(0x46);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 93); // ']'
    c.push(0x46);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_tee(&mut c, 7);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // <s 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, -1);
    c.extend_from_slice(&[0x0f, 0x0b]);
    c.extend_from_slice(&[0x0b, 0x0b, 0x0b, 0x0b, 0x0b]);

    // mode 3: PrintableAsciiAll
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 3);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4f);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 0x7e);
    c.push(0x4d);
    c.push(0x71);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 10);
    c.push(0x46);
    c.push(0x72);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 13);
    c.push(0x46);
    c.push(0x72);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 9);
    c.push(0x46);
    c.push(0x72);
    c.push(0x45); // eqz -> not printable
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b, 0x0b]);

    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 6);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0, end loop, end block

    // If mode == 2 && in_str != 0 -> return -1
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 2);
    c.push(0x46);
    emit_local_get(&mut c, 9);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, -1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 7);
    encode_func_body(&[(6, 0x7f)], &c)
}

/// `json_find_colon_after_key(sp: i32, sl: i32, kp: i32, kl: i32, mem_eq_fn) -> i32`
/// Returns byte index immediately after `:` + whitespace, or `-1` if key absent.
fn build_json_find_value_pos_body(mem_eq_fn_idx: u32) -> Vec<u8> {
    // params: 0=sp, 1=sl, 2=kp, 3=kl; locals: 4=i, 5=p
    let mut c = Vec::new();
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_const(&mut c, 3);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    c.push(0x4b); // i + kl + 3 >u sl
    c.extend_from_slice(&[0x0d, 0x01]);

    // check src[i] == '"' && src[i + 1 + kl] == '"' && mem_eq(sp+i+1, kl, kp, kl)
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_call(&mut c, mem_eq_fn_idx);
    c.extend_from_slice(&[0x04, 0x40]);
    // p = i + 2 + kl; skip whitespace <= 0x20
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 2);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4b); // >u 0x20
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    // if p < sl && src[p] == ':' -> p += 1, skip whitespace, return p
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 1);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 58); // ':'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4b);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
    emit_local_get(&mut c, 5);
    c.push(0x0f); // return p
    c.extend_from_slice(&[0x0b, 0x0b, 0x0b, 0x0b]);

    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, -1);
    encode_func_body(&[(2, 0x7f)], &c)
}

/// `json_get_str(sp: i32, sl: i32, kp: i32, kl: i32) -> i32` (returns ptr, writes len to `SCRATCH_OUT_LEN_ADDR`)
fn build_json_get_str_body(find_val_fn_idx: u32) -> Vec<u8> {
    // locals: 4=p, 5=start, 6=ch
    let mut c = Vec::new();
    emit_i32_const(&mut c, SCRATCH_OUT_LEN_ADDR);
    emit_i32_const(&mut c, 0);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_call(&mut c, find_val_fn_idx);
    emit_local_tee(&mut c, 4);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // p <s 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, STATIC_DATA_BASE);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 34); // '"'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_tee(&mut c, 5);
    emit_local_set(&mut c, 4);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 6);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.extend_from_slice(&[0x0d, 0x01]); // break on closing '"'

    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 92); // '\\'
    c.push(0x46);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    c.push(0x49);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 2);
    c.push(0x05);
    emit_i32_const(&mut c, 1);
    c.push(0x0b);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, SCRATCH_OUT_LEN_ADDR);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    c.push(0x6b);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    c.extend_from_slice(&[0x0f, 0x0b, 0x0b, 0x0b]);

    emit_i32_const(&mut c, STATIC_DATA_BASE);
    encode_func_body(&[(3, 0x7f)], &c)
}

/// `json_get_i32(sp: i32, sl: i32, kp: i32, kl: i32, def_val: i32) -> i32`
fn build_json_get_i32_body(find_val_fn_idx: u32) -> Vec<u8> {
    // locals: 5=p, 6=neg, 7=acc, 8=ch
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_call(&mut c, find_val_fn_idx);
    emit_local_tee(&mut c, 5);
    emit_i32_const(&mut c, 0);
    c.push(0x48);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    c.extend_from_slice(&[0x0f, 0x0b]);

    // optional '-'
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 1);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 45); // '-'
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0b, 0x0b]);

    // must have at least 1 digit
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 0);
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
    emit_local_get(&mut c, 4);
    c.extend_from_slice(&[0x0f, 0x0b]);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 1);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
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

    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 7);
    c.push(0x6b);
    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 6);
    c.push(0x1b); // select(-acc, acc, neg)
    encode_func_body(&[(4, 0x7f)], &c)
}

/// `format_i32(val: i32) -> i32` (allocates 16B via `cabi_realloc`, writes ASCII digits, stores len at `SCRATCH_OUT_LEN_ADDR`)
fn build_format_i32_body(realloc_fn_idx: u32) -> Vec<u8> {
    // params: 0=val; locals: 1=buf, 2=mag (u32), 3=end_pos, 4=cur_pos, 5=neg
    let mut c = Vec::new();
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_i32_const(&mut c, 16);
    emit_call(&mut c, realloc_fn_idx);
    emit_local_set(&mut c, 1);

    emit_local_get(&mut c, 0);
    c.push(0x45); // val == 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 1);
    emit_i32_const(&mut c, 48); // '0'
    emit_i32_store8(&mut c, 0);
    emit_i32_const(&mut c, SCRATCH_OUT_LEN_ADDR);
    emit_i32_const(&mut c, 1);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 0);
    c.push(0x48); // val <s 0
    emit_local_tee(&mut c, 5);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 0);
    c.push(0x6b); // wrapping 0 - val (handles i32::MIN as 2147483648u32!)
    c.push(0x05);
    emit_local_get(&mut c, 0);
    c.push(0x0b);
    emit_local_set(&mut c, 2);

    emit_i32_const(&mut c, 16);
    emit_local_tee(&mut c, 3);
    emit_local_set(&mut c, 4);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block, loop
    emit_local_get(&mut c, 2);
    c.push(0x45);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_tee(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 10);
    c.push(0x70); // i32.rem_u
    emit_i32_const(&mut c, 48);
    c.push(0x6a);
    emit_i32_store8(&mut c, 0);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 10);
    c.push(0x6e); // i32.div_u
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 5);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_tee(&mut c, 4);
    emit_local_get(&mut c, 1);
    c.push(0x6a);
    emit_i32_const(&mut c, 45); // '-'
    emit_i32_store8(&mut c, 0);
    c.push(0x0b);

    emit_i32_const(&mut c, SCRATCH_OUT_LEN_ADDR);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 4);
    c.push(0x6b);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    encode_func_body(&[(5, 0x7f)], &c)
}

/// `trim_ascii(ptr: i32, len: i32) -> i32` (returns trimmed ptr, writes trimmed len to `SCRATCH_OUT_LEN_ADDR`)
fn build_trim_ascii_body() -> Vec<u8> {
    // locals: 2=start, 3=end
    let mut c = Vec::new();
    emit_local_get(&mut c, 1);
    emit_local_set(&mut c, 3);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4b);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 2);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 2);
    c.push(0x4d); // end <=u start
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 0x20);
    c.push(0x4b);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_set(&mut c, 3);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, SCRATCH_OUT_LEN_ADDR);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 2);
    c.push(0x6b);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    encode_func_body(&[(2, 0x7f)], &c)
}

/// `count_byte(ptr: i32, len: i32, target: i32, max_steps: i32) -> i32`
fn build_count_byte_body() -> Vec<u8> {
    // locals: 4=limit, 5=i, 6=cnt
    let mut c = Vec::new();
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 3);
    c.push(0x49);
    c.push(0x1b);
    emit_local_set(&mut c, 4);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 4);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_get(&mut c, 2);
    c.push(0x46);
    emit_local_get(&mut c, 6);
    c.push(0x6a);
    emit_local_set(&mut c, 6);
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 5);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 6);
    encode_func_body(&[(3, 0x7f)], &c)
}

fn emit_write_failure_retptr(
    c: &mut Vec<u8>,
    code_ptr: i32,
    code_len: i32,
    msg_ptr: i32,
    msg_len: i32,
) {
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, 1); // Err discriminant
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
    emit_i32_const(c, 0); // retryable = false
    emit_i32_store8(c, 24);
    emit_i32_const(c, RETPTR_ADDR);
    emit_i32_const(c, 0); // evidence = None
    emit_i32_store8(c, 32);
    emit_i32_const(c, RETPTR_ADDR);
    c.push(0x0f); // return RETPTR_ADDR
}

/// Deterministically compiles a `GenomeIrV2` directly into a standalone
/// WebAssembly Component Model (`.wasm`, `\0asm\x0d\0\x01\0`) binary.
pub fn compile_genome_ir_v2_to_component_wasm(
    genome: &GenomeIrV2,
    library: &LibrarySnapshotV2,
) -> Result<EmittedCanonicalComponentV2, PolicyError> {
    let (expanded, types, guards, output) = expand_genome_ir_v2(genome, library)?;
    let imports_blob = genome.target_world.imports_blob_store();

    // 1. Intern all static string/byte constants into the linear-memory data pool.
    let mut pool = StaticDataPool::new();
    let mut node_const_spans: BTreeMap<usize, (i32, i32)> = BTreeMap::new();
    for (idx, op) in expanded.iter().enumerate() {
        match op {
            IrOpV2::ConstStr { value } => {
                node_const_spans.insert(idx, pool.intern(value.as_bytes()));
            }
            IrOpV2::ConstBytes { bytes } => {
                node_const_spans.insert(idx, pool.intern(bytes));
            }
            IrOpV2::JsonGetStr { key, .. } | IrOpV2::JsonGetI32 { key, .. } => {
                node_const_spans.insert(idx, pool.intern(key.as_bytes()));
            }
            _ => {}
        }
    }
    let mut guard_spans = Vec::with_capacity(guards.len());
    for g in &guards {
        let cs = pool.intern(g.error_code.as_bytes());
        let ms = pool.intern(g.error_message.as_bytes());
        guard_spans.push((g.cond_node, cs, ms));
    }
    let invalid_digest_err = (
        pool.intern(b"invalid-pure-digest-length"),
        pool.intern(b"PureBlobRef digest_hex must be exactly 64 lower-case hex bytes"),
    );
    let arena_base = pool.arena_base();
    if arena_base >= LINEAR_MEMORY_LIMIT_BYTES - 32768 {
        return Err(PolicyError::new(
            "static-data-exceeds-arena-budget",
            "static constants leave insufficient linear-memory arena space",
        ));
    }

    // 2. Function indices inside Core Wasm Module `$main`:
    // If `imports_blob`:
    //   0 = import blob-store::get (type 0)
    //   1 = import blob-store::put (type 1)
    //   base = 2
    // Else:
    //   base = 0
    let fn_base: u32 = if imports_blob { 2 } else { 0 };
    let fn_realloc = fn_base;
    let fn_post_run = fn_base + 1;
    let fn_mem_eq = fn_base + 2;
    let fn_contains = fn_base + 3;
    let fn_utf8 = fn_base + 4;
    let fn_fold = fn_base + 5;
    let fn_json_pos = fn_base + 6;
    let fn_json_str = fn_base + 7;
    let fn_json_i32 = fn_base + 8;
    let fn_fmt_i32 = fn_base + 9;
    let fn_trim = fn_base + 10;
    let fn_count_byte = fn_base + 11;
    let fn_run = fn_base + 12;

    // 3. Allocate locals for `wasm-biotic:factory/component-task@0.1.0#run`:
    // Params (0..5): 0=alg(i32), 1=hex_ptr(i32), 2=hex_len(i32), 3=size(i64), 4=media_ptr(i32), 5=media_len(i32)
    // Scratch locals:
    //   6 = payload_ptr (i32)
    //   7 = payload_len (i32)
    //   8 = tmp0 (i32)
    //   9 = tmp1 (i32)
    //  10 = tmp2 (i32)
    // SSA node locals starting at local 11:
    //   - IrTypeV2::I32   -> 1 i32 local (`slot_a[idx]`)
    //   - IrTypeV2::Slice -> 2 i32 locals (`slot_a[idx] = ptr`, `slot_b[idx] = len`)
    let mut next_local: u32 = 11;
    let mut slot_a = Vec::with_capacity(expanded.len());
    let mut slot_b = Vec::with_capacity(expanded.len());
    for ty in &types {
        match ty {
            IrTypeV2::I32 => {
                slot_a.push(next_local);
                slot_b.push(0);
                next_local += 1;
            }
            IrTypeV2::Slice => {
                slot_a.push(next_local);
                slot_b.push(next_local + 1);
                next_local += 2;
            }
        }
    }
    let total_extra_i32_locals = next_local - 6;

    let mut run_insns = Vec::with_capacity(expanded.len() * 24 + 128);
    let mut fuel_est: u64 = 12;

    // Reset `$bump` at entry as belt-and-suspenders alongside `cabi_post_run`.
    emit_i32_const(&mut run_insns, arena_base);
    emit_global_set(&mut run_insns, 0);

    // If any node uses `InputPayload`, fetch `blob-store::get` once at function entry.
    let uses_payload = expanded.iter().any(|op| matches!(op, IrOpV2::InputPayload));
    if uses_payload {
        emit_local_get(&mut run_insns, 0);
        emit_local_get(&mut run_insns, 1);
        emit_local_get(&mut run_insns, 2);
        emit_local_get(&mut run_insns, 3);
        emit_local_get(&mut run_insns, 4);
        emit_local_get(&mut run_insns, 5);
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_call(&mut run_insns, 0); // blob-store::get

        // If discriminant != 0 -> propagate 72-byte Err(failure) directly to RETPTR_ADDR and return!
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_load8_u(&mut run_insns, 0);
        run_insns.extend_from_slice(&[0x04, 0x40]); // if Err
        emit_i32_const(&mut run_insns, RETPTR_ADDR);
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_const(&mut run_insns, 72);
        emit_memory_copy(&mut run_insns);
        emit_i32_const(&mut run_insns, RETPTR_ADDR);
        run_insns.extend_from_slice(&[0x0f, 0x0b]); // return RETPTR_ADDR; end if

        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_load(&mut run_insns, 2, 8);
        emit_local_set(&mut run_insns, 6); // payload_ptr
        emit_i32_const(&mut run_insns, GET_RETPTR_ADDR);
        emit_i32_load(&mut run_insns, 2, 12);
        emit_local_set(&mut run_insns, 7); // payload_len
        fuel_est += 35;
    }

    // Lower every SSA node in topological order.
    for (idx, op) in expanded.iter().enumerate() {
        let sa = slot_a[idx];
        let sb = slot_b[idx];
        match op {
            IrOpV2::InputPayload => {
                emit_local_get(&mut run_insns, 6);
                emit_local_set(&mut run_insns, sa);
                emit_local_get(&mut run_insns, 7);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 4;
            }
            IrOpV2::InputDigestHex => {
                emit_local_get(&mut run_insns, 1);
                emit_local_set(&mut run_insns, sa);
                emit_local_get(&mut run_insns, 2);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 4;
            }
            IrOpV2::InputMediaType => {
                emit_local_get(&mut run_insns, 4);
                emit_local_set(&mut run_insns, sa);
                emit_local_get(&mut run_insns, 5);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 4;
            }
            IrOpV2::InputSizeI32 => {
                // min_u(size_bytes, i32::MAX as u64) wrapped to i32
                emit_local_get(&mut run_insns, 3);
                emit_i64_const(&mut run_insns, i64::from(i32::MAX));
                emit_local_get(&mut run_insns, 3);
                emit_i64_const(&mut run_insns, i64::from(i32::MAX));
                run_insns.push(0x54); // i64.lt_u
                run_insns.push(0x1b); // select
                run_insns.push(0xa7); // i32.wrap_i64
                emit_local_set(&mut run_insns, sa);
                fuel_est += 8;
            }
            IrOpV2::ConstI32 { value } => {
                emit_i32_const(&mut run_insns, *value);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 2;
            }
            IrOpV2::ConstStr { .. } | IrOpV2::ConstBytes { .. } => {
                let (ptr, len) = node_const_spans[&idx];
                emit_i32_const(&mut run_insns, ptr);
                emit_local_set(&mut run_insns, sa);
                emit_i32_const(&mut run_insns, len);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 4;
            }
            IrOpV2::ByteLen { src } => {
                emit_local_get(&mut run_insns, slot_b[usize::from(*src)]);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 2;
            }
            IrOpV2::IsValidUtf8 { src } => {
                let s = usize::from(*src);
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_call(&mut run_insns, fn_utf8);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 24;
            }
            IrOpV2::TrimAscii { src } => {
                let s = usize::from(*src);
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_call(&mut run_insns, fn_trim);
                emit_local_set(&mut run_insns, sa);
                emit_i32_const(&mut run_insns, SCRATCH_OUT_LEN_ADDR);
                emit_i32_load(&mut run_insns, 2, 0);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 16;
            }
            IrOpV2::SliceBounded {
                src,
                offset,
                max_len,
            } => {
                let s = usize::from(*src);
                let off_s = slot_a[usize::from(*offset)];
                let ml_s = slot_a[usize::from(*max_len)];
                // tmp0 = clamp(offset, 0, src_len)
                emit_local_get(&mut run_insns, off_s);
                emit_i32_const(&mut run_insns, 0);
                emit_local_get(&mut run_insns, off_s);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x4a); // gt_s
                run_insns.push(0x1b);
                emit_local_tee(&mut run_insns, 8);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_local_get(&mut run_insns, 8);
                emit_local_get(&mut run_insns, slot_b[s]);
                run_insns.push(0x48); // lt_s
                run_insns.push(0x1b);
                emit_local_set(&mut run_insns, 8); // tmp0 = off
                // tmp1 = rem = src_len - off
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_local_get(&mut run_insns, 8);
                run_insns.push(0x6b);
                emit_local_set(&mut run_insns, 9);
                // tmp2 = clamp(max_len, 0, rem)
                emit_local_get(&mut run_insns, ml_s);
                emit_i32_const(&mut run_insns, 0);
                emit_local_get(&mut run_insns, ml_s);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x4a);
                run_insns.push(0x1b);
                emit_local_tee(&mut run_insns, 10);
                emit_local_get(&mut run_insns, 9);
                emit_local_get(&mut run_insns, 10);
                emit_local_get(&mut run_insns, 9);
                run_insns.push(0x48);
                run_insns.push(0x1b);
                emit_local_set(&mut run_insns, sb);
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, 8);
                run_insns.push(0x6a);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 22;
            }
            IrOpV2::SliceEq { lhs, rhs } => {
                let l = usize::from(*lhs);
                let r = usize::from(*rhs);
                emit_local_get(&mut run_insns, slot_a[l]);
                emit_local_get(&mut run_insns, slot_b[l]);
                emit_local_get(&mut run_insns, slot_a[r]);
                emit_local_get(&mut run_insns, slot_b[r]);
                emit_call(&mut run_insns, fn_mem_eq);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 18;
            }
            IrOpV2::ContainsSubslice { haystack, needle } => {
                let h = usize::from(*haystack);
                let n = usize::from(*needle);
                emit_local_get(&mut run_insns, slot_a[h]);
                emit_local_get(&mut run_insns, slot_b[h]);
                emit_local_get(&mut run_insns, slot_a[n]);
                emit_local_get(&mut run_insns, slot_b[n]);
                emit_call(&mut run_insns, fn_contains);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 28;
            }
            IrOpV2::CountByteBounded {
                src,
                target,
                max_steps,
            } => {
                let s = usize::from(*src);
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_i32_const(&mut run_insns, i32::from(*target));
                emit_i32_const(&mut run_insns, i32::from(*max_steps));
                emit_call(&mut run_insns, fn_count_byte);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 24;
            }
            IrOpV2::FoldBytesBounded {
                src,
                init,
                max_steps,
                mode,
            } => {
                let s = usize::from(*src);
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_i32_const(&mut run_insns, *init);
                emit_i32_const(&mut run_insns, i32::from(*max_steps));
                emit_i32_const(&mut run_insns, mode.code());
                emit_call(&mut run_insns, fn_fold);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 32;
            }
            IrOpV2::JsonGetStr { src, .. } => {
                let s = usize::from(*src);
                let (kp, kl) = node_const_spans[&idx];
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_i32_const(&mut run_insns, kp);
                emit_i32_const(&mut run_insns, kl);
                emit_call(&mut run_insns, fn_json_str);
                emit_local_set(&mut run_insns, sa);
                emit_i32_const(&mut run_insns, SCRATCH_OUT_LEN_ADDR);
                emit_i32_load(&mut run_insns, 2, 0);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 30;
            }
            IrOpV2::JsonGetI32 {
                src, default_value, ..
            } => {
                let s = usize::from(*src);
                let (kp, kl) = node_const_spans[&idx];
                emit_local_get(&mut run_insns, slot_a[s]);
                emit_local_get(&mut run_insns, slot_b[s]);
                emit_i32_const(&mut run_insns, kp);
                emit_i32_const(&mut run_insns, kl);
                emit_i32_const(&mut run_insns, *default_value);
                emit_call(&mut run_insns, fn_json_i32);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 30;
            }
            IrOpV2::FormatI32 { val } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*val)]);
                emit_call(&mut run_insns, fn_fmt_i32);
                emit_local_set(&mut run_insns, sa);
                emit_i32_const(&mut run_insns, SCRATCH_OUT_LEN_ADDR);
                emit_i32_load(&mut run_insns, 2, 0);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 20;
            }
            IrOpV2::ConcatSlices { parts } => {
                // Compute total length in tmp0 (local 8)
                emit_i32_const(&mut run_insns, 0);
                for p in parts {
                    emit_local_get(&mut run_insns, slot_b[usize::from(*p)]);
                    run_insns.push(0x6a); // add
                }
                emit_local_tee(&mut run_insns, 8);
                emit_local_set(&mut run_insns, sb);
                // Allocate via cabi_realloc(0, 0, 1, total_len) -> sa
                emit_i32_const(&mut run_insns, 0);
                emit_i32_const(&mut run_insns, 0);
                emit_i32_const(&mut run_insns, 1);
                emit_local_get(&mut run_insns, 8);
                emit_call(&mut run_insns, fn_realloc);
                emit_local_tee(&mut run_insns, sa);
                emit_local_set(&mut run_insns, 9); // cursor = dst
                for p in parts {
                    let pi = usize::from(*p);
                    emit_local_get(&mut run_insns, 9);
                    emit_local_get(&mut run_insns, slot_a[pi]);
                    emit_local_get(&mut run_insns, slot_b[pi]);
                    emit_memory_copy(&mut run_insns);
                    emit_local_get(&mut run_insns, 9);
                    emit_local_get(&mut run_insns, slot_b[pi]);
                    run_insns.push(0x6a);
                    emit_local_set(&mut run_insns, 9);
                }
                fuel_est += 14 + (parts.len() as u64) * 6;
            }
            IrOpV2::AddI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x6a);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::SubI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x6b);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::MulI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x6c);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 5;
            }
            IrOpV2::SafeDivI32 { lhs, rhs } => {
                let a = slot_a[usize::from(*lhs)];
                let b = slot_a[usize::from(*rhs)];
                emit_local_get(&mut run_insns, b);
                run_insns.push(0x45);
                emit_local_get(&mut run_insns, a);
                emit_i32_const(&mut run_insns, i32::MIN);
                run_insns.push(0x46);
                emit_local_get(&mut run_insns, b);
                emit_i32_const(&mut run_insns, -1);
                run_insns.push(0x46);
                run_insns.push(0x71);
                run_insns.push(0x72);
                run_insns.extend_from_slice(&[0x04, 0x7f]);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x05);
                emit_local_get(&mut run_insns, a);
                emit_local_get(&mut run_insns, b);
                run_insns.push(0x6d);
                run_insns.push(0x0b);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 14;
            }
            IrOpV2::ClampI32 { val, lo, hi } => {
                let v = slot_a[usize::from(*val)];
                let l = slot_a[usize::from(*lo)];
                let h = slot_a[usize::from(*hi)];
                emit_local_get(&mut run_insns, v);
                emit_local_get(&mut run_insns, l);
                emit_local_get(&mut run_insns, v);
                emit_local_get(&mut run_insns, l);
                run_insns.push(0x4a);
                run_insns.push(0x1b);
                emit_local_tee(&mut run_insns, 8);
                emit_local_get(&mut run_insns, h);
                emit_local_get(&mut run_insns, 8);
                emit_local_get(&mut run_insns, h);
                run_insns.push(0x48);
                run_insns.push(0x1b);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 12;
            }
            IrOpV2::BitAndI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x71);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::BitOrI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x72);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::BitXorI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x73);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::EqI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x46);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::LtI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x48);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::LeI32 { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x4c);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 4;
            }
            IrOpV2::LogicAnd { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x47);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x47);
                run_insns.push(0x71);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 7;
            }
            IrOpV2::LogicOr { lhs, rhs } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*lhs)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*rhs)]);
                run_insns.push(0x72);
                emit_i32_const(&mut run_insns, 0);
                run_insns.push(0x47);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 6;
            }
            IrOpV2::LogicNot { arg } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*arg)]);
                run_insns.push(0x45);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 3;
            }
            IrOpV2::SelectI32 {
                cond,
                when_true,
                when_false,
            } => {
                emit_local_get(&mut run_insns, slot_a[usize::from(*when_true)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*when_false)]);
                emit_local_get(&mut run_insns, slot_a[usize::from(*cond)]);
                run_insns.push(0x1b);
                emit_local_set(&mut run_insns, sa);
                fuel_est += 5;
            }
            IrOpV2::SelectSlice {
                cond,
                when_true,
                when_false,
            } => {
                let c = slot_a[usize::from(*cond)];
                let t = usize::from(*when_true);
                let f = usize::from(*when_false);
                emit_local_get(&mut run_insns, slot_a[t]);
                emit_local_get(&mut run_insns, slot_a[f]);
                emit_local_get(&mut run_insns, c);
                run_insns.push(0x1b);
                emit_local_set(&mut run_insns, sa);
                emit_local_get(&mut run_insns, slot_b[t]);
                emit_local_get(&mut run_insns, slot_b[f]);
                emit_local_get(&mut run_insns, c);
                run_insns.push(0x1b);
                emit_local_set(&mut run_insns, sb);
                fuel_est += 10;
            }
            IrOpV2::MacroArgI32 { .. }
            | IrOpV2::MacroArgSlice { .. }
            | IrOpV2::MacroCallV2 { .. } => {
                return Err(PolicyError::new(
                    "unexpanded-macro-v2-codegen",
                    "internal error: macro op survived expansion",
                ));
            }
        }
    }

    // Emit fail-closed pre-return guards.
    for &(cond_node, (cp, cl), (mp, ml)) in &guard_spans {
        emit_local_get(&mut run_insns, slot_a[usize::from(cond_node)]);
        run_insns.push(0x45); // cond == 0
        run_insns.extend_from_slice(&[0x04, 0x40]);
        emit_write_failure_retptr(&mut run_insns, cp, cl, mp, ml);
        run_insns.push(0x0b);
        fuel_est += 6;
    }

    // Emit terminal Canonical ABI return action.
    match output {
        OutputActionV2::PutBlob {
            media_type_node,
            payload_node,
        } => {
            let m = usize::from(media_type_node);
            let p = usize::from(payload_node);
            emit_local_get(&mut run_insns, slot_a[m]);
            emit_local_get(&mut run_insns, slot_b[m]);
            emit_local_get(&mut run_insns, slot_a[p]);
            emit_local_get(&mut run_insns, slot_b[p]);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_call(&mut run_insns, 1); // blob-store::put writes result<blob-ref, failure> directly to RETPTR_ADDR
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            fuel_est += 20;
        }
        OutputActionV2::PureBlobRef {
            digest_hex_node,
            size_node,
            media_type_node,
        } => {
            let d = usize::from(digest_hex_node);
            let s = usize::from(size_node);
            let m = usize::from(media_type_node);
            // Enforce 64-char hex length guard in pure mode
            emit_local_get(&mut run_insns, slot_b[d]);
            emit_i32_const(&mut run_insns, 64);
            run_insns.push(0x47); // len != 64
            run_insns.extend_from_slice(&[0x04, 0x40]);
            emit_write_failure_retptr(
                &mut run_insns,
                invalid_digest_err.0.0,
                invalid_digest_err.0.1,
                invalid_digest_err.1.0,
                invalid_digest_err.1.1,
            );
            run_insns.push(0x0b);

            // Write Ok(BlobRef) into RETPTR_ADDR (72-byte result<blob-ref, failure>)
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_i32_const(&mut run_insns, 0); // Ok
            emit_i32_store8(&mut run_insns, 0);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_i32_const(&mut run_insns, 0); // HashAlgorithm::Sha256
            emit_i32_store8(&mut run_insns, 8);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_local_get(&mut run_insns, slot_a[d]);
            emit_i32_store(&mut run_insns, 2, 12);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_local_get(&mut run_insns, slot_b[d]);
            emit_i32_store(&mut run_insns, 2, 16);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            // max(size_node, 0) extended to i64
            emit_local_get(&mut run_insns, slot_a[s]);
            emit_i32_const(&mut run_insns, 0);
            emit_local_get(&mut run_insns, slot_a[s]);
            emit_i32_const(&mut run_insns, 0);
            run_insns.push(0x4a);
            run_insns.push(0x1b);
            run_insns.push(0xac); // i64.extend_i32_s
            emit_i64_store(&mut run_insns, 3, 24);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_local_get(&mut run_insns, slot_a[m]);
            emit_i32_store(&mut run_insns, 2, 32);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            emit_local_get(&mut run_insns, slot_b[m]);
            emit_i32_store(&mut run_insns, 2, 36);
            emit_i32_const(&mut run_insns, RETPTR_ADDR);
            fuel_est += 18;
        }
    }

    let run_body = encode_func_body(&[(total_extra_i32_locals, 0x7f)], &run_insns);

    // 4. Assemble Core WebAssembly Module `$main` (`\0asm\x01\0\0\0`).
    let core_module = assemble_core_main_module(
        imports_blob,
        arena_base,
        &pool.buf,
        &[
            build_cabi_realloc_body(),
            build_cabi_post_run_body(arena_base),
            build_mem_eq_body(),
            build_contains_subslice_body(fn_mem_eq),
            build_utf8_is_valid_body(),
            build_fold_bytes_body(),
            build_json_find_value_pos_body(fn_mem_eq),
            build_json_get_str_body(fn_json_pos),
            build_json_get_i32_body(fn_json_pos),
            build_format_i32_body(fn_realloc),
            build_trim_ascii_body(),
            build_count_byte_body(),
            run_body,
        ],
        (fn_realloc, fn_post_run, fn_run),
    );
    let core_module_size_bytes = core_module.len() as u32;

    // 5. Wrap `$main` in a standalone WebAssembly Component Model binary (`\0asm\x0d\0\x01\0`).
    let component_wasm_bytes = wrap_core_module_as_task_component(&core_module, imports_blob);
    let component_digest_hex = hex_sha256(&component_wasm_bytes);
    let host_capability_imports = if imports_blob {
        vec!["wasm-biotic:factory/blob-store@0.1.0".to_string()]
    } else {
        Vec::new()
    };

    Ok(EmittedCanonicalComponentV2 {
        target_world: genome.target_world,
        component_wasm_bytes,
        component_digest_hex,
        core_module_size_bytes,
        ir_node_count: genome.nodes.len() as u32,
        expanded_node_count: expanded.len() as u32,
        linear_memory_pages: LINEAR_MEMORY_PAGES,
        static_data_bytes: pool.buf.len() as u32,
        host_capability_imports,
        estimated_instruction_fuel: fuel_est,
    })
}

fn assemble_core_main_module(
    imports_blob: bool,
    arena_base: i32,
    static_data: &[u8],
    defined_bodies: &[Vec<u8>; 13],
    (fn_realloc, fn_post_run, fn_run): (u32, u32, u32),
) -> Vec<u8> {
    let mut m = Vec::with_capacity(2048 + static_data.len());
    m.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    // Core Type section (id 1):
    //  0: (i32,i32,i32,i64,i32,i32,i32) -> ()   [blob-store::get]
    //  1: (i32,i32,i32,i32,i32) -> ()           [blob-store::put]
    //  2: (i32,i32,i32,i32) -> i32              [cabi_realloc, mem_eq, contains, json_pos, json_str, count_byte]
    //  3: (i32) -> ()                           [cabi_post_run]
    //  4: (i32,i32) -> i32                      [utf8_is_valid, trim_ascii]
    //  5: (i32,i32,i32,i32,i32) -> i32          [fold_bytes, json_get_i32]
    //  6: (i32) -> i32                          [format_i32]
    //  7: (i32,i32,i32,i64,i32,i32) -> i32      [component-task#run]
    let mut ty_sec = Vec::new();
    push_u32_leb(&mut ty_sec, 8);
    ty_sec.extend_from_slice(&[0x60, 0x07, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 0x7f, 0x00]);
    ty_sec.extend_from_slice(&[0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x00]);
    ty_sec.extend_from_slice(&[0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f]);
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7f, 0x00]);
    ty_sec.extend_from_slice(&[0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
    ty_sec.extend_from_slice(&[0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f]);
    ty_sec.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7f]);
    ty_sec.extend_from_slice(&[0x60, 0x06, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 0x01, 0x7f]);
    push_section(&mut m, 0x01, &ty_sec);

    // Optional Core Import section (id 2):
    if imports_blob {
        let mut imp_sec = Vec::new();
        push_u32_leb(&mut imp_sec, 2);
        push_name(&mut imp_sec, "wasm-biotic:factory/blob-store@0.1.0");
        push_name(&mut imp_sec, "get");
        imp_sec.extend_from_slice(&[0x00, 0x00]); // func type 0
        push_name(&mut imp_sec, "wasm-biotic:factory/blob-store@0.1.0");
        push_name(&mut imp_sec, "put");
        imp_sec.extend_from_slice(&[0x00, 0x01]); // func type 1
        push_section(&mut m, 0x02, &imp_sec);
    }

    // Core Function section (id 3): 13 defined functions
    let fn_types: [u8; 13] = [
        2, // cabi_realloc
        3, // cabi_post_run
        2, // mem_eq
        2, // contains_subslice
        4, // utf8_is_valid
        5, // fold_bytes
        2, // json_find_value_pos
        2, // json_get_str
        5, // json_get_i32
        6, // format_i32
        4, // trim_ascii
        2, // count_byte
        7, // component-task#run
    ];
    let mut fn_sec = Vec::with_capacity(14);
    push_u32_leb(&mut fn_sec, fn_types.len() as u32);
    fn_sec.extend_from_slice(&fn_types);
    push_section(&mut m, 0x03, &fn_sec);

    // Core Memory section (id 5): min=LINEAR_MEMORY_PAGES, max=LINEAR_MEMORY_PAGES
    let mut mem_sec = Vec::new();
    mem_sec.push(0x01);
    mem_sec.push(0x01); // has max
    push_u32_leb(&mut mem_sec, LINEAR_MEMORY_PAGES);
    push_u32_leb(&mut mem_sec, LINEAR_MEMORY_PAGES);
    push_section(&mut m, 0x05, &mem_sec);

    // Core Global section (id 6): global 0 = (mut i32) arena_base
    let mut glob_sec = Vec::new();
    glob_sec.push(0x01);
    glob_sec.extend_from_slice(&[0x7f, 0x01]); // i32, mutable
    emit_i32_const(&mut glob_sec, arena_base);
    glob_sec.push(0x0b);
    push_section(&mut m, 0x06, &glob_sec);

    // Core Export section (id 7): memory, cabi_realloc, cabi_post_...#run, ...#run
    let mut exp_sec = Vec::new();
    push_u32_leb(&mut exp_sec, 4);
    push_name(&mut exp_sec, "memory");
    exp_sec.extend_from_slice(&[0x02, 0x00]); // memory 0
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
    push_section(&mut m, 0x07, &exp_sec);

    // Core DataCount section (id 12) — required by WebAssembly bulk-memory (`memory.copy`) validation!
    let data_seg_count: u32 = if static_data.is_empty() { 0 } else { 1 };
    let mut dc_sec = Vec::new();
    push_u32_leb(&mut dc_sec, data_seg_count);
    push_section(&mut m, 0x0c, &dc_sec);

    // Core Code section (id 10)
    let mut code_sec = Vec::new();
    push_u32_leb(&mut code_sec, defined_bodies.len() as u32);
    for b in defined_bodies {
        code_sec.extend_from_slice(b);
    }
    push_section(&mut m, 0x0a, &code_sec);

    // Core Data section (id 11)
    if !static_data.is_empty() {
        let mut data_sec = Vec::with_capacity(static_data.len() + 16);
        push_u32_leb(&mut data_sec, 1);
        data_sec.push(0x00); // active segment, memory 0
        emit_i32_const(&mut data_sec, STATIC_DATA_BASE);
        data_sec.push(0x0b);
        push_u32_leb(&mut data_sec, static_data.len() as u32);
        data_sec.extend_from_slice(static_data);
        push_section(&mut m, 0x0b, &data_sec);
    }

    m
}

/// Encodes the `wasm-biotic:factory/foundation@0.1.0` nominal subset (`hash-algorithm`,
/// `digest`, `blob-ref`, `failure`) as a Component `InstanceType` payload.
fn encode_foundation_task_instance_type() -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0x42); // instance type
    push_u32_leb(&mut body, 9); // 9 declarations
    // 0: enum ("sha256")
    body.extend_from_slice(&[0x01, 0x6d, 0x01]);
    push_name(&mut body, "sha256");
    // 1: export "hash-algorithm" (type (eq 0))
    body.push(0x04);
    push_component_extern_name(&mut body, "hash-algorithm");
    body.extend_from_slice(&[0x03, 0x00, 0x00]);
    // 2: record { algorithm: 1, hex: string }
    body.extend_from_slice(&[0x01, 0x72, 0x02]);
    push_name(&mut body, "algorithm");
    body.push(0x01);
    push_name(&mut body, "hex");
    body.push(0x73);
    // 3: export "digest" (type (eq 2))
    body.push(0x04);
    push_component_extern_name(&mut body, "digest");
    body.extend_from_slice(&[0x03, 0x00, 0x02]);
    // 4: record { content-digest: 3, size-bytes: u64, media-type: string }
    body.extend_from_slice(&[0x01, 0x72, 0x03]);
    push_name(&mut body, "content-digest");
    body.push(0x03);
    push_name(&mut body, "size-bytes");
    body.push(0x77);
    push_name(&mut body, "media-type");
    body.push(0x73);
    // 5: export "blob-ref" (type (eq 4))
    body.push(0x04);
    push_component_extern_name(&mut body, "blob-ref");
    body.extend_from_slice(&[0x03, 0x00, 0x04]);
    // 6: option 5
    body.extend_from_slice(&[0x01, 0x6b, 0x05]);
    // 7: record { code: string, message: string, retryable: bool, evidence: 6 }
    body.extend_from_slice(&[0x01, 0x72, 0x04]);
    push_name(&mut body, "code");
    body.push(0x73);
    push_name(&mut body, "message");
    body.push(0x73);
    push_name(&mut body, "retryable");
    body.push(0x7f);
    push_name(&mut body, "evidence");
    body.push(0x06);
    // 8: export "failure" (type (eq 7))
    body.push(0x04);
    push_component_extern_name(&mut body, "failure");
    body.extend_from_slice(&[0x03, 0x00, 0x07]);
    body
}

/// Encodes `wasm-biotic:factory/blob-store@0.1.0` (`put` and `get`) as a Component `InstanceType`.
fn encode_blob_store_instance_type(outer_blob_ref_ty: u32, outer_failure_ty: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0x42);
    push_u32_leb(&mut body, 11);
    // 0: alias outer 1 outer_blob_ref_ty
    body.extend_from_slice(&[0x02, 0x03, 0x02, 0x01]);
    push_u32_leb(&mut body, outer_blob_ref_ty);
    // 1: export "blob-ref" (type (eq 0))
    body.push(0x04);
    push_component_extern_name(&mut body, "blob-ref");
    body.extend_from_slice(&[0x03, 0x00, 0x00]);
    // 2: alias outer 1 outer_failure_ty
    body.extend_from_slice(&[0x02, 0x03, 0x02, 0x01]);
    push_u32_leb(&mut body, outer_failure_ty);
    // 3: export "failure" (type (eq 2))
    body.push(0x04);
    push_component_extern_name(&mut body, "failure");
    body.extend_from_slice(&[0x03, 0x00, 0x02]);
    // 4: list<u8>
    body.extend_from_slice(&[0x01, 0x70, 0x7d]);
    // 5: result<1, error 3>
    body.extend_from_slice(&[0x01, 0x6a, 0x01, 0x01, 0x01, 0x03]);
    // 6: func (param "media-type" string) (param "content" 4) -> 5
    body.extend_from_slice(&[0x01, 0x40, 0x02]);
    push_name(&mut body, "media-type");
    body.push(0x73);
    push_name(&mut body, "content");
    body.push(0x04);
    body.extend_from_slice(&[0x00, 0x05]);
    // export "put" (func (type 6))
    body.push(0x04);
    push_component_extern_name(&mut body, "put");
    body.extend_from_slice(&[0x01, 0x06]);
    // 7: result<4, error 3>
    body.extend_from_slice(&[0x01, 0x6a, 0x01, 0x04, 0x01, 0x03]);
    // 8: func (param "reference" 1) -> 7
    body.extend_from_slice(&[0x01, 0x40, 0x01]);
    push_name(&mut body, "reference");
    body.push(0x01);
    body.extend_from_slice(&[0x00, 0x07]);
    // export "get" (func (type 8))
    body.push(0x04);
    push_component_extern_name(&mut body, "get");
    body.extend_from_slice(&[0x01, 0x08]);
    body
}

/// Procedurally encodes the nested `component-task@0.1.0` export-shim component.
fn encode_component_task_export_shim() -> Vec<u8> {
    let mut c = Vec::with_capacity(420);
    c.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

    // Type 0: enum ("sha256"); Import type 1: "import-type-hash-algorithm" (eq 0)
    let mut t0 = Vec::new();
    t0.extend_from_slice(&[0x01, 0x6d, 0x01]);
    push_name(&mut t0, "sha256");
    push_section(&mut c, 0x07, &t0);
    let mut i0 = Vec::new();
    i0.push(0x01);
    push_component_extern_name(&mut i0, "import-type-hash-algorithm");
    i0.extend_from_slice(&[0x03, 0x00, 0x00]);
    push_section(&mut c, 0x0a, &i0);

    // Type 2: record digest; Import type 3: "import-type-digest" (eq 2)
    let mut t2 = Vec::new();
    t2.extend_from_slice(&[0x01, 0x72, 0x02]);
    push_name(&mut t2, "algorithm");
    t2.push(0x01);
    push_name(&mut t2, "hex");
    t2.push(0x73);
    push_section(&mut c, 0x07, &t2);
    let mut i2 = Vec::new();
    i2.push(0x01);
    push_component_extern_name(&mut i2, "import-type-digest");
    i2.extend_from_slice(&[0x03, 0x00, 0x02]);
    push_section(&mut c, 0x0a, &i2);

    // Type 4: record blob-ref; Import type 5: "import-type-blob-ref" (eq 4)
    let mut t4 = Vec::new();
    t4.extend_from_slice(&[0x01, 0x72, 0x03]);
    push_name(&mut t4, "content-digest");
    t4.push(0x03);
    push_name(&mut t4, "size-bytes");
    t4.push(0x77);
    push_name(&mut t4, "media-type");
    t4.push(0x73);
    push_section(&mut c, 0x07, &t4);
    let mut i4 = Vec::new();
    i4.push(0x01);
    push_component_extern_name(&mut i4, "import-type-blob-ref");
    i4.extend_from_slice(&[0x03, 0x00, 0x04]);
    push_section(&mut c, 0x0a, &i4);

    // Type 6: option 5; Type 7: record failure; Import types 8, 9, 10
    let mut t6 = Vec::new();
    t6.extend_from_slice(&[0x02, 0x6b, 0x05, 0x72, 0x04]);
    push_name(&mut t6, "code");
    t6.push(0x73);
    push_name(&mut t6, "message");
    t6.push(0x73);
    push_name(&mut t6, "retryable");
    t6.push(0x7f);
    push_name(&mut t6, "evidence");
    t6.push(0x06);
    push_section(&mut c, 0x07, &t6);

    let mut i8 = Vec::new();
    i8.push(0x03);
    push_component_extern_name(&mut i8, "import-type-failure");
    i8.extend_from_slice(&[0x03, 0x00, 0x07]);
    push_component_extern_name(&mut i8, "import-type-blob-ref0");
    i8.extend_from_slice(&[0x03, 0x00, 0x05]);
    push_component_extern_name(&mut i8, "import-type-failure0");
    i8.extend_from_slice(&[0x03, 0x00, 0x08]);
    push_section(&mut c, 0x0a, &i8);

    // Type 11: result<9, error 10>; Type 12: func (param "input" 9) -> 11
    let mut t11 = Vec::new();
    t11.extend_from_slice(&[0x02, 0x6a, 0x01, 0x09, 0x01, 0x0a, 0x40, 0x01]);
    push_name(&mut t11, "input");
    t11.extend_from_slice(&[0x09, 0x00, 0x0b]);
    push_section(&mut c, 0x07, &t11);

    // Import func 0: "import-func-run" (func (type 12))
    let mut ifn = Vec::new();
    ifn.push(0x01);
    push_component_extern_name(&mut ifn, "import-func-run");
    ifn.extend_from_slice(&[0x01, 0x0c]);
    push_section(&mut c, 0x0a, &ifn);

    // Export types 13 ("blob-ref" = type 5) & 14 ("failure" = type 8)
    let mut et = Vec::new();
    et.push(0x02);
    push_component_extern_name(&mut et, "blob-ref");
    et.extend_from_slice(&[0x03, 0x05, 0x00]);
    push_component_extern_name(&mut et, "failure");
    et.extend_from_slice(&[0x03, 0x08, 0x00]);
    push_section(&mut c, 0x0b, &et);

    // Type 15: result<13, error 14>; Type 16: func (param "input" 13) -> 15
    let mut t15 = Vec::new();
    t15.extend_from_slice(&[0x02, 0x6a, 0x01, 0x0d, 0x01, 0x0e, 0x40, 0x01]);
    push_name(&mut t15, "input");
    t15.extend_from_slice(&[0x0d, 0x00, 0x0f]);
    push_section(&mut c, 0x07, &t15);

    // Export func 1: "run" (func 0) ascribed (func (type 16))
    let mut efn = Vec::new();
    efn.push(0x01);
    push_component_extern_name(&mut efn, "run");
    efn.extend_from_slice(&[0x01, 0x00, 0x01, 0x01, 0x10]);
    push_section(&mut c, 0x0b, &efn);

    c
}

/// Procedurally encodes the 2-entry indirect-import shim Core Module for `blob-store`.
fn build_blob_store_shim_core_module() -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    // Types: 0=(i32,i32,i32,i64,i32,i32,i32)->(), 1=(i32,i32,i32,i32,i32)->()
    let mut ts = Vec::new();
    ts.push(0x02);
    ts.extend_from_slice(&[0x60, 0x07, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 0x7f, 0x00]);
    ts.extend_from_slice(&[0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x00]);
    push_section(&mut m, 0x01, &ts);
    // Functions: func 0 -> type 0, func 1 -> type 1
    push_section(&mut m, 0x03, &[0x02, 0x00, 0x01]);
    // Table: 1 funcref table min=2 max=2
    push_section(&mut m, 0x04, &[0x01, 0x70, 0x01, 0x02, 0x02]);
    // Exports: "0" (func 0), "1" (func 1), "$imports" (table 0)
    let mut es = Vec::new();
    es.push(0x03);
    push_name(&mut es, "0");
    es.extend_from_slice(&[0x00, 0x00]);
    push_name(&mut es, "1");
    es.extend_from_slice(&[0x00, 0x01]);
    push_name(&mut es, "$imports");
    es.extend_from_slice(&[0x01, 0x00]);
    push_section(&mut m, 0x07, &es);
    // Code: trampoline 0 -> call_indirect(type 0, idx 0); trampoline 1 -> call_indirect(type 1, idx 1)
    let f0 = encode_func_body(
        &[],
        &[
            0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x04, 0x20, 0x05, 0x20, 0x06,
            0x41, 0x00, 0x11, 0x00, 0x00,
        ],
    );
    let f1 = encode_func_body(
        &[],
        &[
            0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x20, 0x04, 0x41, 0x01, 0x11, 0x01,
            0x00,
        ],
    );
    let mut cs = Vec::new();
    cs.push(0x02);
    cs.extend_from_slice(&f0);
    cs.extend_from_slice(&f1);
    push_section(&mut m, 0x0a, &cs);
    m
}

/// Procedurally encodes the active-element fixup Core Module for `blob-store`.
fn build_blob_store_fixup_core_module() -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    let mut ts = Vec::new();
    ts.push(0x02);
    ts.extend_from_slice(&[0x60, 0x07, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 0x7f, 0x00]);
    ts.extend_from_slice(&[0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x00]);
    push_section(&mut m, 0x01, &ts);
    let mut imps = Vec::new();
    imps.push(0x03);
    push_name(&mut imps, "");
    push_name(&mut imps, "0");
    imps.extend_from_slice(&[0x00, 0x00]);
    push_name(&mut imps, "");
    push_name(&mut imps, "1");
    imps.extend_from_slice(&[0x00, 0x01]);
    push_name(&mut imps, "");
    push_name(&mut imps, "$imports");
    imps.extend_from_slice(&[0x01, 0x70, 0x01, 0x02, 0x02]);
    push_section(&mut m, 0x02, &imps);
    // Active elem segment at offset 0: [func 0, func 1]
    push_section(
        &mut m,
        0x09,
        &[0x01, 0x00, 0x41, 0x00, 0x0b, 0x02, 0x00, 0x01],
    );
    m
}

pub(crate) fn wrap_core_module_as_task_component(core_main: &[u8], imports_blob: bool) -> Vec<u8> {
    let mut comp = Vec::with_capacity(core_main.len() + 1200);
    comp.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

    // Type 0: foundation instance type
    let mut sec = Vec::new();
    sec.push(0x01);
    sec.extend_from_slice(&encode_foundation_task_instance_type());
    push_section(&mut comp, 0x07, &sec);

    // Import instance 0: "wasm-biotic:factory/foundation@0.1.0" (type 0)
    let mut imp0 = Vec::new();
    imp0.push(0x01);
    push_component_extern_name(&mut imp0, "wasm-biotic:factory/foundation@0.1.0");
    imp0.extend_from_slice(&[0x05, 0x00]);
    push_section(&mut comp, 0x0a, &imp0);

    if imports_blob {
        // Alias type 1 = foundation.blob-ref, type 2 = foundation.failure
        let mut al0 = Vec::new();
        al0.push(0x02);
        al0.extend_from_slice(&[0x03, 0x00, 0x00]);
        push_name(&mut al0, "blob-ref");
        al0.extend_from_slice(&[0x03, 0x00, 0x00]);
        push_name(&mut al0, "failure");
        push_section(&mut comp, 0x06, &al0);

        // Type 3: blob-store instance type
        let mut bs_ty = Vec::new();
        bs_ty.push(0x01);
        bs_ty.extend_from_slice(&encode_blob_store_instance_type(1, 2));
        push_section(&mut comp, 0x07, &bs_ty);

        // Import instance 1: "wasm-biotic:factory/blob-store@0.1.0" (type 3)
        let mut imp1 = Vec::new();
        imp1.push(0x01);
        push_component_extern_name(&mut imp1, "wasm-biotic:factory/blob-store@0.1.0");
        imp1.extend_from_slice(&[0x05, 0x03]);
        push_section(&mut comp, 0x0a, &imp1);

        // Core modules: 0=$main, 1=$shim, 2=$fixup
        push_section(&mut comp, 0x01, core_main);
        push_section(&mut comp, 0x01, &build_blob_store_shim_core_module());
        push_section(&mut comp, 0x01, &build_blob_store_fixup_core_module());

        // Core instance 0 = instantiate core module 1 ($shim)
        push_section(&mut comp, 0x02, &[0x01, 0x00, 0x01, 0x00]);

        // Alias type 4 = foundation.blob-ref, type 5 = foundation.failure,
        // core func 0 = shim."0", core func 1 = shim."1"
        let mut al1 = Vec::new();
        al1.push(0x04);
        al1.extend_from_slice(&[0x03, 0x00, 0x00]);
        push_name(&mut al1, "blob-ref");
        al1.extend_from_slice(&[0x03, 0x00, 0x00]);
        push_name(&mut al1, "failure");
        al1.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        push_name(&mut al1, "0");
        al1.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        push_name(&mut al1, "1");
        push_section(&mut comp, 0x06, &al1);

        // Core instance 1 = synthetic { "get": core func 0, "put": core func 1 }
        // Core instance 2 = instantiate core module 0 ($main) with "wasm-biotic:factory/blob-store@0.1.0" = core instance 1
        let mut ci = Vec::new();
        ci.push(0x02);
        ci.extend_from_slice(&[0x01, 0x02]);
        push_name(&mut ci, "get");
        ci.extend_from_slice(&[0x00, 0x00]);
        push_name(&mut ci, "put");
        ci.extend_from_slice(&[0x00, 0x01]);
        ci.extend_from_slice(&[0x00, 0x00, 0x01]);
        push_name(&mut ci, "wasm-biotic:factory/blob-store@0.1.0");
        ci.extend_from_slice(&[0x12, 0x01]);
        push_section(&mut comp, 0x02, &ci);

        // Alias core memory 0 = main."memory", core table 0 = shim."$imports",
        // comp func 0 = blob-store."get", core func 2 = main."cabi_realloc"
        let mut al2 = Vec::new();
        al2.push(0x04);
        al2.extend_from_slice(&[0x00, 0x02, 0x01, 0x02]);
        push_name(&mut al2, "memory");
        al2.extend_from_slice(&[0x00, 0x01, 0x01, 0x00]);
        push_name(&mut al2, "$imports");
        al2.extend_from_slice(&[0x01, 0x00, 0x01]);
        push_name(&mut al2, "get");
        al2.extend_from_slice(&[0x00, 0x00, 0x01, 0x02]);
        push_name(&mut al2, "cabi_realloc");
        push_section(&mut comp, 0x06, &al2);

        // Canon lower comp func 0 ("get") -> core func 3 (memory 0, realloc 2, utf8)
        push_section(
            &mut comp,
            0x08,
            &[0x01, 0x01, 0x00, 0x00, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00],
        );

        // Alias comp func 1 = blob-store."put"
        let mut al3 = Vec::new();
        al3.push(0x01);
        al3.extend_from_slice(&[0x01, 0x00, 0x01]);
        push_name(&mut al3, "put");
        push_section(&mut comp, 0x06, &al3);

        // Canon lower comp func 1 ("put") -> core func 4 (memory 0, realloc 2, utf8)
        push_section(
            &mut comp,
            0x08,
            &[0x01, 0x01, 0x00, 0x01, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00],
        );

        // Core instance 3 = fixup args; Core instance 4 = instantiate core module 2 ($fixup)
        let mut ci_fix = Vec::new();
        ci_fix.push(0x02);
        ci_fix.extend_from_slice(&[0x01, 0x03]);
        push_name(&mut ci_fix, "$imports");
        ci_fix.extend_from_slice(&[0x01, 0x00]);
        push_name(&mut ci_fix, "0");
        ci_fix.extend_from_slice(&[0x00, 0x03]);
        push_name(&mut ci_fix, "1");
        ci_fix.extend_from_slice(&[0x00, 0x04]);
        ci_fix.extend_from_slice(&[0x00, 0x02, 0x01]);
        push_name(&mut ci_fix, "");
        ci_fix.extend_from_slice(&[0x12, 0x03]);
        push_section(&mut comp, 0x02, &ci_fix);

        // Type 6 = result<4, error 5>; Type 7 = func (param "input" 4) -> 6
        let mut t67 = Vec::new();
        t67.extend_from_slice(&[0x02, 0x6a, 0x01, 0x04, 0x01, 0x05, 0x40, 0x01]);
        push_name(&mut t67, "input");
        t67.extend_from_slice(&[0x04, 0x00, 0x06]);
        push_section(&mut comp, 0x07, &t67);

        // Alias core func 5 = main."...#run", core func 6 = main."cabi_post_...#run"
        let mut al4 = Vec::new();
        al4.push(0x02);
        al4.extend_from_slice(&[0x00, 0x00, 0x01, 0x02]);
        push_name(&mut al4, "wasm-biotic:factory/component-task@0.1.0#run");
        al4.extend_from_slice(&[0x00, 0x00, 0x01, 0x02]);
        push_name(
            &mut al4,
            "cabi_post_wasm-biotic:factory/component-task@0.1.0#run",
        );
        push_section(&mut comp, 0x06, &al4);

        // Canon lift core func 5 as comp func 2 (type 7) with memory 0, realloc 2, utf8, post-return 6
        push_section(
            &mut comp,
            0x08,
            &[
                0x01, 0x00, 0x00, 0x05, 0x04, 0x03, 0x00, 0x04, 0x02, 0x00, 0x05, 0x06, 0x07,
            ],
        );

        // Alias types 8=hash-algorithm, 9=digest, 10=blob-ref, 11=failure from foundation (instance 0)
        let mut al5 = Vec::new();
        al5.push(0x04);
        for field in ["hash-algorithm", "digest", "blob-ref", "failure"] {
            al5.extend_from_slice(&[0x03, 0x00, 0x00]);
            push_name(&mut al5, field);
        }
        push_section(&mut comp, 0x06, &al5);

        // Nested shim component 0
        push_section(&mut comp, 0x04, &encode_component_task_export_shim());

        // Instantiate shim component 0 -> comp instance 2
        let mut inst = Vec::new();
        inst.extend_from_slice(&[0x01, 0x00, 0x00, 0x07]);
        push_name(&mut inst, "import-func-run");
        inst.extend_from_slice(&[0x01, 0x02]);
        for (name, ty_idx) in [
            ("import-type-hash-algorithm", 8u8),
            ("import-type-digest", 9),
            ("import-type-blob-ref", 10),
            ("import-type-failure", 11),
            ("import-type-blob-ref0", 4),
            ("import-type-failure0", 5),
        ] {
            push_name(&mut inst, name);
            inst.extend_from_slice(&[0x03, ty_idx]);
        }
        push_section(&mut comp, 0x05, &inst);

        // Export comp instance 2 as "wasm-biotic:factory/component-task@0.1.0"
        let mut exp = Vec::new();
        exp.push(0x01);
        push_component_extern_name(&mut exp, "wasm-biotic:factory/component-task@0.1.0");
        exp.extend_from_slice(&[0x05, 0x02, 0x00]);
        push_section(&mut comp, 0x0b, &exp);
    } else {
        // PureZeroImportTaskComponent (`0` host capability imports!):
        // Core module 0 = $main (zero imports!)
        push_section(&mut comp, 0x01, core_main);
        // Core instance 0 = instantiate core module 0 with 0 args
        push_section(&mut comp, 0x02, &[0x01, 0x00, 0x00, 0x00]);

        // Alias types 1=hash-algorithm, 2=digest, 3=blob-ref, 4=failure from foundation (instance 0)
        // plus core memory 0 = main."memory", core func 0 = main."cabi_realloc",
        // core func 1 = main."...#run", core func 2 = main."cabi_post_...#run"
        let mut al = Vec::new();
        al.push(0x08);
        for field in ["hash-algorithm", "digest", "blob-ref", "failure"] {
            al.extend_from_slice(&[0x03, 0x00, 0x00]);
            push_name(&mut al, field);
        }
        al.extend_from_slice(&[0x00, 0x02, 0x01, 0x00]);
        push_name(&mut al, "memory");
        al.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        push_name(&mut al, "cabi_realloc");
        al.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        push_name(&mut al, "wasm-biotic:factory/component-task@0.1.0#run");
        al.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        push_name(
            &mut al,
            "cabi_post_wasm-biotic:factory/component-task@0.1.0#run",
        );
        push_section(&mut comp, 0x06, &al);

        // Type 5 = result<3, error 4>; Type 6 = func (param "input" 3) -> 5
        let mut t56 = Vec::new();
        t56.extend_from_slice(&[0x02, 0x6a, 0x01, 0x03, 0x01, 0x04, 0x40, 0x01]);
        push_name(&mut t56, "input");
        t56.extend_from_slice(&[0x03, 0x00, 0x05]);
        push_section(&mut comp, 0x07, &t56);

        // Canon lift core func 1 as comp func 0 (type 6) with memory 0, realloc 0, utf8, post-return 2
        push_section(
            &mut comp,
            0x08,
            &[
                0x01, 0x00, 0x00, 0x01, 0x04, 0x03, 0x00, 0x04, 0x00, 0x00, 0x05, 0x02, 0x06,
            ],
        );

        // Nested shim component 0
        push_section(&mut comp, 0x04, &encode_component_task_export_shim());

        // Instantiate shim component 0 -> comp instance 1
        let mut inst = Vec::new();
        inst.extend_from_slice(&[0x01, 0x00, 0x00, 0x07]);
        push_name(&mut inst, "import-func-run");
        inst.extend_from_slice(&[0x01, 0x00]);
        for (name, ty_idx) in [
            ("import-type-hash-algorithm", 1u8),
            ("import-type-digest", 2),
            ("import-type-blob-ref", 3),
            ("import-type-failure", 4),
            ("import-type-blob-ref0", 3),
            ("import-type-failure0", 4),
        ] {
            push_name(&mut inst, name);
            inst.extend_from_slice(&[0x03, ty_idx]);
        }
        push_section(&mut comp, 0x05, &inst);

        // Export comp instance 1 as "wasm-biotic:factory/component-task@0.1.0"
        let mut exp = Vec::new();
        exp.push(0x01);
        push_component_extern_name(&mut exp, "wasm-biotic:factory/component-task@0.1.0");
        exp.extend_from_slice(&[0x05, 0x01, 0x00]);
        push_section(&mut comp, 0x0b, &exp);
    }

    comp
}

// ---------------------------------------------------------------------------
// Reference Horizon C Canonical ABI Target Species (`R11` & `R14`–`R15`)
// ---------------------------------------------------------------------------

/// Constructs the canonical `r11-utf8-json-schema-validator` `GenomeIrV2` (`AdmittedToolComponent`).
#[must_use]
pub fn reference_utf8_json_validator_ir() -> GenomeIrV2 {
    GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "r11-utf8-json-schema-validator".to_string(),
        target_world: TargetWorldV2::AdmittedToolComponent,
        nodes: vec![
            IrOpV2::InputPayload,           // 0
            IrOpV2::IsValidUtf8 { src: 0 }, // 1
            IrOpV2::FoldBytesBounded {
                src: 0,
                init: 0,
                max_steps: 2048,
                mode: ByteFoldModeV2::JsonBraceBalance,
            }, // 2
            IrOpV2::ConstI32 { value: 0 },  // 3
            IrOpV2::EqI32 { lhs: 2, rhs: 3 }, // 4: balanced braces == 0
            IrOpV2::JsonGetStr {
                src: 0,
                key: "schema".to_string(),
            }, // 5
            IrOpV2::ByteLen { src: 5 },     // 6
            IrOpV2::LtI32 { lhs: 3, rhs: 6 }, // 7: schema non-empty
            IrOpV2::JsonGetI32 {
                src: 0,
                key: "priority".to_string(),
                default_value: 50,
            }, // 8
            IrOpV2::ConstI32 { value: 100 }, // 9
            IrOpV2::ClampI32 {
                val: 8,
                lo: 3,
                hi: 9,
            }, // 10
            IrOpV2::FormatI32 { val: 10 },  // 11
            IrOpV2::ByteLen { src: 0 },     // 12
            IrOpV2::FormatI32 { val: 12 },  // 13
            IrOpV2::ConstStr {
                value: "{\"normalized_priority\":".to_string(),
            }, // 14
            IrOpV2::ConstStr {
                value: ",\"ok\":true,\"schema\":\"".to_string(),
            }, // 15
            IrOpV2::ConstStr {
                value: "\",\"utf8_bytes\":".to_string(),
            }, // 16
            IrOpV2::ConstStr {
                value: "}".to_string(),
            }, // 17
            IrOpV2::ConcatSlices {
                parts: vec![14, 11, 15, 5, 16, 13, 17],
            }, // 18
            IrOpV2::ConstStr {
                value: "application/json".to_string(),
            }, // 19
        ],
        guards: vec![
            GuardCheckV2 {
                cond_node: 1,
                error_code: "invalid-utf8-payload".to_string(),
                error_message: "input payload failed strict RFC 3629 UTF-8 validation".to_string(),
            },
            GuardCheckV2 {
                cond_node: 4,
                error_code: "unbalanced-json-delimiters".to_string(),
                error_message: "input payload has unbalanced JSON braces or quotes".to_string(),
            },
            GuardCheckV2 {
                cond_node: 7,
                error_code: "missing-json-schema-field".to_string(),
                error_message: "input JSON document lacks a non-empty schema field".to_string(),
            },
        ],
        output: OutputActionV2::PutBlob {
            media_type_node: 19,
            payload_node: 18,
        },
    }
}

/// Constructs the canonical `r11-telemetry-triage-classifier` `GenomeIrV2` (`AdmittedToolComponent`).
#[must_use]
pub fn reference_telemetry_triage_ir() -> GenomeIrV2 {
    GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "r11-telemetry-triage-classifier".to_string(),
        target_world: TargetWorldV2::AdmittedToolComponent,
        nodes: vec![
            IrOpV2::InputPayload,           // 0
            IrOpV2::IsValidUtf8 { src: 0 }, // 1
            IrOpV2::TrimAscii { src: 0 },   // 2
            IrOpV2::ConstStr {
                value: "CRITICAL".to_string(),
            }, // 3
            IrOpV2::ContainsSubslice {
                haystack: 2,
                needle: 3,
            }, // 4
            IrOpV2::JsonGetI32 {
                src: 2,
                key: "errors".to_string(),
                default_value: 0,
            }, // 5
            IrOpV2::ConstI32 { value: 5 },  // 6
            IrOpV2::LeI32 { lhs: 6, rhs: 5 }, // 7: errors >= 5
            IrOpV2::LogicOr { lhs: 4, rhs: 7 }, // 8: is_critical
            IrOpV2::ConstI32 { value: 1 },  // 9
            IrOpV2::LeI32 { lhs: 9, rhs: 5 }, // 10: errors >= 1
            IrOpV2::ConstStr {
                value: "critical".to_string(),
            }, // 11
            IrOpV2::ConstStr {
                value: "elevated".to_string(),
            }, // 12
            IrOpV2::ConstStr {
                value: "nominal".to_string(),
            }, // 13
            IrOpV2::SelectSlice {
                cond: 10,
                when_true: 12,
                when_false: 13,
            }, // 14
            IrOpV2::SelectSlice {
                cond: 8,
                when_true: 11,
                when_false: 14,
            }, // 15: severity
            IrOpV2::CountByteBounded {
                src: 2,
                target: b'\n',
                max_steps: 2048,
            }, // 16
            IrOpV2::AddI32 { lhs: 16, rhs: 9 }, // 17: line_count = newlines + 1
            IrOpV2::FormatI32 { val: 17 },  // 18
            IrOpV2::ConstStr {
                value: "{\"lines\":".to_string(),
            }, // 19
            IrOpV2::ConstStr {
                value: ",\"severity\":\"".to_string(),
            }, // 20
            IrOpV2::ConstStr {
                value: "\"}".to_string(),
            }, // 21
            IrOpV2::ConcatSlices {
                parts: vec![19, 18, 20, 15, 21],
            }, // 22
            IrOpV2::ConstStr {
                value: "application/json".to_string(),
            }, // 23
        ],
        guards: vec![GuardCheckV2 {
            cond_node: 1,
            error_code: "invalid-utf8-telemetry".to_string(),
            error_message: "telemetry payload is not valid UTF-8".to_string(),
        }],
        output: OutputActionV2::PutBlob {
            media_type_node: 23,
            payload_node: 22,
        },
    }
}

/// Constructs the canonical `r11-pure-zero-import-router` `GenomeIrV2` (`PureZeroImportTaskComponent`, `Imports = ∅`).
#[must_use]
pub fn reference_pure_zero_import_router_ir() -> GenomeIrV2 {
    GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: "r11-pure-zero-import-router".to_string(),
        target_world: TargetWorldV2::PureZeroImportTaskComponent,
        nodes: vec![
            IrOpV2::InputDigestHex,              // 0
            IrOpV2::InputMediaType,              // 1
            IrOpV2::InputSizeI32,                // 2
            IrOpV2::ConstI32 { value: 1 },       // 3
            IrOpV2::ConstI32 { value: 65536 },   // 4
            IrOpV2::LeI32 { lhs: 3, rhs: 2 },    // 5: size >= 1
            IrOpV2::LeI32 { lhs: 2, rhs: 4 },    // 6: size <= 65536
            IrOpV2::LogicAnd { lhs: 5, rhs: 6 }, // 7: size in 1..=65536
            IrOpV2::ConstStr {
                value: "json".to_string(),
            }, // 8
            IrOpV2::ContainsSubslice {
                haystack: 1,
                needle: 8,
            }, // 9: media_type contains "json"
            IrOpV2::ConstI32 { value: 4096 },    // 10
            IrOpV2::LtI32 { lhs: 2, rhs: 10 },   // 11: size < 4096 -> fast lane
            IrOpV2::ConstStr {
                value: "application/vnd.wasm-biotic.route-fast+json".to_string(),
            }, // 12
            IrOpV2::ConstStr {
                value: "application/vnd.wasm-biotic.route-batch+json".to_string(),
            }, // 13
            IrOpV2::SelectSlice {
                cond: 11,
                when_true: 12,
                when_false: 13,
            }, // 14
        ],
        guards: vec![
            GuardCheckV2 {
                cond_node: 7,
                error_code: "envelope-size-out-of-bounds".to_string(),
                error_message: "input blob size must be within 1..=65536 bytes".to_string(),
            },
            GuardCheckV2 {
                cond_node: 9,
                error_code: "unsupported-envelope-media-type".to_string(),
                error_message: "pure router requires a JSON-family media_type".to_string(),
            },
        ],
        output: OutputActionV2::PureBlobRef {
            digest_hex_node: 0,
            size_node: 2,
            media_type_node: 14,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r11_utf8_json_validator_interprets_and_compiles_cleanly() {
        let ir = reference_utf8_json_validator_ir();
        let lib = LibrarySnapshotV2::empty_epoch_zero();
        let emitted = compile_genome_ir_v2_to_component_wasm(&ir, &lib).unwrap();
        assert_eq!(
            &emitted.component_wasm_bytes[..8],
            &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]
        );
        assert_eq!(
            emitted.host_capability_imports,
            vec!["wasm-biotic:factory/blob-store@0.1.0".to_string()]
        );

        let valid_payload = br#"{"schema":"wasm-biotic.job.v1","priority":145}"#.to_vec();
        let out = eval_genome_ir_v2(
            &ir,
            &lib,
            &CanonicalTaskInputV2 {
                content_digest_hex: hex_sha256(&valid_payload),
                size_bytes: valid_payload.len() as u64,
                media_type: "application/json".to_string(),
                payload_bytes: Some(valid_payload),
            },
        )
        .unwrap();
        match out {
            CanonicalTaskEvalOutcomeV2::OkBlob {
                stored_bytes: Some(bytes),
                media_type,
                ..
            } => {
                assert_eq!(media_type, "application/json");
                assert_eq!(
                    core::str::from_utf8(&bytes).unwrap(),
                    r#"{"normalized_priority":100,"ok":true,"schema":"wasm-biotic.job.v1","utf8_bytes":46}"#
                );
            }
            other => panic!("expected OkBlob, got {other:?}"),
        }

        // Malformed UTF-8 fails closed without trapping
        let bad_utf8 = vec![0x7b, 0xff, 0xfe, 0x7d];
        let rejected = eval_genome_ir_v2(
            &ir,
            &lib,
            &CanonicalTaskInputV2 {
                content_digest_hex: hex_sha256(&bad_utf8),
                size_bytes: 4,
                media_type: "application/json".to_string(),
                payload_bytes: Some(bad_utf8),
            },
        )
        .unwrap();
        assert_eq!(
            rejected,
            CanonicalTaskEvalOutcomeV2::ErrFailure {
                code: "invalid-utf8-payload".to_string(),
                message: "input payload failed strict RFC 3629 UTF-8 validation".to_string(),
            }
        );
    }

    #[test]
    fn r11_pure_zero_import_router_forbids_blob_get_and_emits_zero_host_imports() {
        let ir = reference_pure_zero_import_router_ir();
        let lib = LibrarySnapshotV2::empty_epoch_zero();
        let emitted = compile_genome_ir_v2_to_component_wasm(&ir, &lib).unwrap();
        assert!(emitted.host_capability_imports.is_empty());

        let digest = "a".repeat(64);
        let fast = eval_genome_ir_v2(
            &ir,
            &lib,
            &CanonicalTaskInputV2 {
                content_digest_hex: digest.clone(),
                size_bytes: 512,
                media_type: "application/json".to_string(),
                payload_bytes: None,
            },
        )
        .unwrap();
        assert_eq!(
            fast,
            CanonicalTaskEvalOutcomeV2::OkBlob {
                content_digest_hex: digest.clone(),
                size_bytes: 512,
                media_type: "application/vnd.wasm-biotic.route-fast+json".to_string(),
                stored_bytes: None,
            }
        );

        let mut illegal = ir;
        illegal.nodes.insert(0, IrOpV2::InputPayload);
        let err = illegal.validate(&lib).unwrap_err();
        assert_eq!(err.code, "pure-world-forbids-blob-get");
    }

    #[test]
    fn r11_macromolecule_v2_expansion_preserves_exact_semantics() {
        let lib = LibrarySnapshotV2 {
            schema: LIBRARY_SNAPSHOT_V2_SCHEMA.to_string(),
            epoch: 1,
            max_macros_quota: 8,
            macros: vec![MacromoleculeDefV2 {
                macro_id: "clamp_and_format_pct".to_string(),
                tier: "molecule".to_string(),
                param_types: vec![IrTypeV2::I32],
                return_type: IrTypeV2::Slice,
                lilo_signature: "fn(val: i32) -> slice".to_string(),
                lilo_doc: "Clamps an integer score into [0, 100] and formats it as decimal ASCII."
                    .to_string(),
                nodes: vec![
                    IrOpV2::MacroArgI32 { index: 0 },
                    IrOpV2::ConstI32 { value: 0 },
                    IrOpV2::ConstI32 { value: 100 },
                    IrOpV2::ClampI32 {
                        val: 0,
                        lo: 1,
                        hi: 2,
                    },
                    IrOpV2::FormatI32 { val: 3 },
                ],
                output_node: 4,
            }],
        };
        let mut ir = reference_utf8_json_validator_ir();
        // Replace ClampI32 + FormatI32 with MacroCallV2
        ir.nodes = vec![
            IrOpV2::InputPayload,           // 0
            IrOpV2::IsValidUtf8 { src: 0 }, // 1
            IrOpV2::JsonGetI32 {
                src: 0,
                key: "priority".to_string(),
                default_value: 50,
            }, // 2
            IrOpV2::MacroCallV2 {
                macro_id: "clamp_and_format_pct".to_string(),
                args: vec![2],
            }, // 3
            IrOpV2::ConstStr {
                value: "application/json".to_string(),
            }, // 4
        ];
        ir.guards = vec![GuardCheckV2 {
            cond_node: 1,
            error_code: "invalid-utf8".to_string(),
            error_message: "bad utf8".to_string(),
        }];
        ir.output = OutputActionV2::PutBlob {
            media_type_node: 4,
            payload_node: 3,
        };

        let emitted = compile_genome_ir_v2_to_component_wasm(&ir, &lib).unwrap();
        assert!(emitted.expanded_node_count > emitted.ir_node_count);
    }

    #[test]
    fn r11_emitted_components_pass_wasm_tools_component_model_validation() {
        let Ok(ver) = std::process::Command::new("wasm-tools")
            .arg("--version")
            .output()
        else {
            return;
        };
        if !ver.status.success() {
            return;
        }
        let lib = LibrarySnapshotV2::empty_epoch_zero();
        for (label, ir) in [
            ("validator", reference_utf8_json_validator_ir()),
            ("triage", reference_telemetry_triage_ir()),
            ("pure-router", reference_pure_zero_import_router_ir()),
        ] {
            let emitted = compile_genome_ir_v2_to_component_wasm(&ir, &lib).unwrap();
            let tmp = std::env::temp_dir().join(format!(
                "wasm-biotic-r11-{label}-{}.wasm",
                std::process::id()
            ));
            std::fs::write(&tmp, &emitted.component_wasm_bytes).unwrap();
            let out = std::process::Command::new("wasm-tools")
                .args(["validate", "--features", "component-model"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "wasm-tools validate failed for {label}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
