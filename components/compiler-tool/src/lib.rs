#![cfg_attr(all(target_arch = "wasm32", not(test)), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! R11–R13 First-Class `#![no_std]` In-Wasm Compiler & Component Graph Composer (`compiler-tool`).
//!
//! Executes as a digest-admitted `#![no_std]` WebAssembly Component targeting
//! `world admitted-tool-component` (`import blob-store; export component-task;`)
//! with zero network, key, or activation capabilities.

extern crate alloc;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};
use wasm_biotic_service_policy_core::{
    PolicyError,
    canonical_codegen::{
        GenomeIrV2, GuardCheckV2, IrOpV2, LibrarySnapshotV2, OutputActionV2, TargetWorldV2,
        compile_genome_ir_v2_to_component_wasm,
    },
    graph_composer::{
        COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2, COMPOSE_CUSTOM_WIT_GRAPH_RESULT_SCHEMA_V2,
        COMPOSE_GRAPH_REQUEST_SCHEMA_V1, COMPOSE_GRAPH_RESULT_SCHEMA_V1, ComposerBindingProviderV1,
        ComposerImportBindingV1, CustomWitComponentWireV2, CustomWitGraphExportV2,
        CustomWitNodeSpecV2, HostCapabilityV1, compose_authority_component_no_std,
        compose_wit_component_dag_v2, derive_host_import_alias_v1, derive_principal_seed_v1,
        rewrite_component_host_imports_no_std,
    },
    multi_interface_wit_codegen::{
        MultiInterfaceProgramIrV3, compile_multi_interface_program_ir_v3,
    },
    stateful_wit_codegen::{StateMachineIrV1, synthesize_stateful_wit_component_wasm},
    structured_program_codegen::{ProgramIrV3, compile_program_ir_v3_to_component_wasm},
};

pub const COMPILE_GENOME_IR_V2_REQUEST_SCHEMA: &str = "wasm-biotic.compile-genome-ir.v2";
pub const COMPILE_GENOME_IR_V2_RESULT_SCHEMA: &str = "wasm-biotic.compile-genome-ir-result.v2";
pub const COMPILE_PROGRAM_IR_V3_REQUEST_SCHEMA: &str = "wasm-biotic.compile-program-ir.v3";
pub const COMPILE_PROGRAM_IR_V3_RESULT_SCHEMA: &str = "wasm-biotic.compile-program-ir-result.v3";
pub const COMPILE_MULTI_INTERFACE_PROGRAM_IR_V3_REQUEST_SCHEMA: &str =
    "wasm-biotic.compile-multi-interface-program-ir.v3";
pub const COMPILE_MULTI_INTERFACE_PROGRAM_IR_V3_RESULT_SCHEMA: &str =
    "wasm-biotic.compile-multi-interface-program-ir-result.v3";
pub const COMPILE_STATE_MACHINE_REQUEST_SCHEMA: &str = "wasm-biotic.compile-state-machine-ir.v1";
pub const COMPILE_STATE_MACHINE_RESULT_SCHEMA: &str = "wasm-biotic.compile-state-machine-result.v1";

pub const JSON_MEDIA_TYPE: &str = "application/json";
pub const WASM_COMPONENT_MEDIA_TYPE: &str = "application/wasm";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobDescriptorV1 {
    pub digest_hex: String,
    pub size_bytes: u64,
    pub media_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileGenomeIrRequestV2 {
    pub schema: String,
    pub enable_peephole_optimizer: bool,
    pub library: LibrarySnapshotV2,
    pub genome: GenomeIrV2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileGenomeIrResultV2 {
    pub schema: String,
    pub target_world: TargetWorldV2,
    pub peephole_optimized: bool,
    pub nodes_before_opt: u32,
    pub nodes_after_opt: u32,
    pub expanded_node_count: u32,
    pub linear_memory_pages: u32,
    pub static_data_bytes: u32,
    pub estimated_instruction_fuel: u64,
    pub host_capability_imports: Vec<String>,
    pub component_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileProgramIrRequestV3 {
    pub schema: String,
    pub program: ProgramIrV3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileProgramIrResultV3 {
    pub schema: String,
    pub target_world: TargetWorldV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_wit_world: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exported_interfaces: Vec<String>,
    pub user_function_count: u32,
    pub initial_memory_pages: u32,
    pub max_memory_pages: u32,
    pub static_data_bytes: u32,
    pub core_module_size_bytes: u32,
    pub host_capability_imports: Vec<String>,
    pub component_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileMultiInterfaceProgramRequestV3 {
    pub schema: String,
    pub program: MultiInterfaceProgramIrV3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileMultiInterfaceProgramResultV3 {
    pub schema: String,
    pub species_id: String,
    pub world_name: String,
    pub type_only_import_interfaces: Vec<String>,
    pub imported_callable_interfaces: Vec<String>,
    pub exported_interfaces: Vec<String>,
    pub exported_function_count: u32,
    pub user_function_count: u32,
    pub initial_memory_pages: u32,
    pub max_memory_pages: u32,
    pub static_data_bytes: u32,
    pub core_module_size_bytes: u32,
    pub core_module_sha256: String,
    pub component_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileStateMachineRequestV1 {
    pub schema: String,
    pub shell_blob: BlobDescriptorV1,
    pub state_machine: StateMachineIrV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileStateMachineResultV1 {
    pub schema: String,
    pub target_world: String,
    pub shell_size_bytes: u32,
    pub emitted_size_bytes: u32,
    pub replaced_hook_count: u32,
    pub synthesized_bytecode_bytes: u32,
    pub stripped_custom_sections: u32,
    pub component_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawGraphNodeInputV1 {
    pub node_id: String,
    pub raw_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeGraphInWasmRequestV1 {
    pub schema: String,
    pub nodes: Vec<RawGraphNodeInputV1>,
    pub bindings: Vec<ComposerImportBindingV1>,
    pub authorities_to_compose: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedPrincipalSummaryV1 {
    pub consumer: String,
    pub raw_digest_hex: String,
    pub principal_seed: String,
    pub scoped_blob: BlobDescriptorV1,
    pub host_aliases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposedAuthoritySummaryV1 {
    pub authority_node: String,
    pub executable_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeGraphInWasmResultV1 {
    pub schema: String,
    pub total_unique_host_aliases: u32,
    pub principals: Vec<ScopedPrincipalSummaryV1>,
    pub composed_authorities: Vec<ComposedAuthoritySummaryV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomWitGraphNodeInputV2 {
    pub node_id: String,
    pub world_name: String,
    pub component_blob: BlobDescriptorV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeCustomWitGraphRequestV2 {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wit_sources: Vec<String>,
    pub nodes: Vec<CustomWitGraphNodeInputV2>,
    pub wires: Vec<CustomWitComponentWireV2>,
    pub allowed_outer_imports: Vec<String>,
    pub exports: Vec<CustomWitGraphExportV2>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeCustomWitGraphResultV2 {
    pub schema: String,
    pub node_count: u32,
    pub wire_count: u32,
    pub topological_instantiation_order: Vec<String>,
    pub outer_type_only_imports: Vec<String>,
    pub outer_callable_imports: Vec<String>,
    pub outer_exports: Vec<String>,
    pub composed_blob: BlobDescriptorV1,
}

#[derive(Deserialize)]
struct SchemaPeek {
    schema: String,
}

// ---------------------------------------------------------------------------
// R13 Multi-Pass `#![no_std]` Peephole Optimizer (`compiler_v0 -> compiler_v1`)
// ---------------------------------------------------------------------------

/// Optimizes `GenomeIrV2` via:
/// 1. Adjacent `ConstStr` literal coalescing inside `ConcatSlices`;
/// 2. Scalar constant folding (`AddI32`, `SubI32`, `MulI32`, `ClampI32`, `SelectI32`, `SelectSlice`);
/// 3. Backward liveness dead-node elimination (DCE).
pub fn optimize_genome_ir_v2_peephole(genome: &GenomeIrV2) -> GenomeIrV2 {
    let mut nodes = genome.nodes.clone();

    // Pass 1 & 2: Forward constant propagation & adjacent ConstStr coalescing in ConcatSlices.
    let mut i = 0usize;
    while i < nodes.len() {
        let replacement = match &nodes[i] {
            IrOpV2::AddI32 { lhs, rhs } => {
                match (&nodes[usize::from(*lhs)], &nodes[usize::from(*rhs)]) {
                    (IrOpV2::ConstI32 { value: a }, IrOpV2::ConstI32 { value: b }) => {
                        Some(IrOpV2::ConstI32 {
                            value: a.wrapping_add(*b),
                        })
                    }
                    _ => None,
                }
            }
            IrOpV2::SubI32 { lhs, rhs } => {
                match (&nodes[usize::from(*lhs)], &nodes[usize::from(*rhs)]) {
                    (IrOpV2::ConstI32 { value: a }, IrOpV2::ConstI32 { value: b }) => {
                        Some(IrOpV2::ConstI32 {
                            value: a.wrapping_sub(*b),
                        })
                    }
                    _ => None,
                }
            }
            IrOpV2::MulI32 { lhs, rhs } => {
                match (&nodes[usize::from(*lhs)], &nodes[usize::from(*rhs)]) {
                    (IrOpV2::ConstI32 { value: a }, IrOpV2::ConstI32 { value: b }) => {
                        Some(IrOpV2::ConstI32 {
                            value: a.wrapping_mul(*b),
                        })
                    }
                    _ => None,
                }
            }
            IrOpV2::ClampI32 { val, lo, hi } => match (
                &nodes[usize::from(*val)],
                &nodes[usize::from(*lo)],
                &nodes[usize::from(*hi)],
            ) {
                (
                    IrOpV2::ConstI32 { value: v },
                    IrOpV2::ConstI32 { value: l },
                    IrOpV2::ConstI32 { value: h },
                ) => Some(IrOpV2::ConstI32 {
                    value: (*v).max(*l).min(*h),
                }),
                _ => None,
            },
            IrOpV2::SelectI32 {
                cond,
                when_true,
                when_false,
            } => {
                if let IrOpV2::ConstI32 { value: c } = &nodes[usize::from(*cond)] {
                    let chosen = if *c != 0 { *when_true } else { *when_false };
                    Some(nodes[usize::from(chosen)].clone())
                } else {
                    None
                }
            }
            IrOpV2::SelectSlice {
                cond,
                when_true,
                when_false,
            } => {
                if let IrOpV2::ConstI32 { value: c } = &nodes[usize::from(*cond)] {
                    let chosen = if *c != 0 { *when_true } else { *when_false };
                    Some(nodes[usize::from(chosen)].clone())
                } else {
                    None
                }
            }
            IrOpV2::ConcatSlices { parts } => {
                // Coalesce adjacent `ConstStr` parts into newly appended `ConstStr` nodes before `i`!
                let mut has_adjacent_consts = false;
                for w in parts.windows(2) {
                    if matches!(nodes[usize::from(w[0])], IrOpV2::ConstStr { .. })
                        && matches!(nodes[usize::from(w[1])], IrOpV2::ConstStr { .. })
                    {
                        has_adjacent_consts = true;
                        break;
                    }
                }
                if has_adjacent_consts {
                    None // handled below by inserting coalesced ConstStr nodes
                } else if parts.len() == 1 {
                    Some(nodes[usize::from(parts[0])].clone())
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(rep) = replacement {
            nodes[i] = rep;
        }
        i += 1;
    }

    // Coalesce adjacent `ConstStr` operands inside `ConcatSlices` by building a clean node vector.
    let mut coalesced_nodes: Vec<IrOpV2> = Vec::with_capacity(nodes.len());
    let mut idx_map: Vec<u16> = Vec::with_capacity(nodes.len());
    for op in &nodes {
        let mapped = remap_ir_op(op, |old| idx_map[usize::from(old)]);
        let final_op = if let IrOpV2::ConcatSlices { parts } = mapped {
            let mut new_parts: Vec<u16> = Vec::with_capacity(parts.len());
            let mut pending_lit: Option<String> = None;
            for p in parts {
                if let IrOpV2::ConstStr { value } = &coalesced_nodes[usize::from(p)] {
                    match &mut pending_lit {
                        Some(acc) => acc.push_str(value),
                        None => pending_lit = Some(value.clone()),
                    }
                } else {
                    if let Some(lit) = pending_lit.take() {
                        let lit_idx = coalesced_nodes.len() as u16;
                        coalesced_nodes.push(IrOpV2::ConstStr { value: lit });
                        new_parts.push(lit_idx);
                    }
                    new_parts.push(p);
                }
            }
            if let Some(lit) = pending_lit.take() {
                let lit_idx = coalesced_nodes.len() as u16;
                coalesced_nodes.push(IrOpV2::ConstStr { value: lit });
                new_parts.push(lit_idx);
            }
            if new_parts.len() == 1 {
                coalesced_nodes[usize::from(new_parts[0])].clone()
            } else {
                IrOpV2::ConcatSlices { parts: new_parts }
            }
        } else {
            mapped
        };
        let new_idx = coalesced_nodes.len() as u16;
        coalesced_nodes.push(final_op);
        idx_map.push(new_idx);
    }

    let mapped_guards: Vec<GuardCheckV2> = genome
        .guards
        .iter()
        .map(|g| GuardCheckV2 {
            cond_node: idx_map[usize::from(g.cond_node)],
            error_code: g.error_code.clone(),
            error_message: g.error_message.clone(),
        })
        .collect();
    let mapped_output = match &genome.output {
        OutputActionV2::PutBlob {
            media_type_node,
            payload_node,
        } => OutputActionV2::PutBlob {
            media_type_node: idx_map[usize::from(*media_type_node)],
            payload_node: idx_map[usize::from(*payload_node)],
        },
        OutputActionV2::PureBlobRef {
            digest_hex_node,
            size_node,
            media_type_node,
        } => OutputActionV2::PureBlobRef {
            digest_hex_node: idx_map[usize::from(*digest_hex_node)],
            size_node: idx_map[usize::from(*size_node)],
            media_type_node: idx_map[usize::from(*media_type_node)],
        },
    };

    // Pass 3: Backward Liveness Dead-Node Elimination (DCE).
    let mut live = vec![false; coalesced_nodes.len()];
    for g in &mapped_guards {
        live[usize::from(g.cond_node)] = true;
    }
    match &mapped_output {
        OutputActionV2::PutBlob {
            media_type_node,
            payload_node,
        } => {
            live[usize::from(*media_type_node)] = true;
            live[usize::from(*payload_node)] = true;
        }
        OutputActionV2::PureBlobRef {
            digest_hex_node,
            size_node,
            media_type_node,
        } => {
            live[usize::from(*digest_hex_node)] = true;
            live[usize::from(*size_node)] = true;
            live[usize::from(*media_type_node)] = true;
        }
    }
    for idx in (0..coalesced_nodes.len()).rev() {
        if !live[idx] {
            continue;
        }
        for child in op_children(&coalesced_nodes[idx]) {
            live[usize::from(child)] = true;
        }
    }

    let mut dce_nodes = Vec::new();
    let mut dce_map = vec![0u16; coalesced_nodes.len()];
    for (old_idx, op) in coalesced_nodes.into_iter().enumerate() {
        if live[old_idx] {
            let new_idx = dce_nodes.len() as u16;
            dce_map[old_idx] = new_idx;
            dce_nodes.push(remap_ir_op(&op, |c| dce_map[usize::from(c)]));
        }
    }

    GenomeIrV2 {
        schema: genome.schema.clone(),
        species_id: genome.species_id.clone(),
        target_world: genome.target_world,
        nodes: dce_nodes,
        guards: mapped_guards
            .into_iter()
            .map(|g| GuardCheckV2 {
                cond_node: dce_map[usize::from(g.cond_node)],
                ..g
            })
            .collect(),
        output: match mapped_output {
            OutputActionV2::PutBlob {
                media_type_node,
                payload_node,
            } => OutputActionV2::PutBlob {
                media_type_node: dce_map[usize::from(media_type_node)],
                payload_node: dce_map[usize::from(payload_node)],
            },
            OutputActionV2::PureBlobRef {
                digest_hex_node,
                size_node,
                media_type_node,
            } => OutputActionV2::PureBlobRef {
                digest_hex_node: dce_map[usize::from(digest_hex_node)],
                size_node: dce_map[usize::from(size_node)],
                media_type_node: dce_map[usize::from(media_type_node)],
            },
        },
    }
}

fn op_children(op: &IrOpV2) -> Vec<u16> {
    match op {
        IrOpV2::InputPayload
        | IrOpV2::InputDigestHex
        | IrOpV2::InputMediaType
        | IrOpV2::InputSizeI32
        | IrOpV2::MacroArgI32 { .. }
        | IrOpV2::MacroArgSlice { .. }
        | IrOpV2::ConstI32 { .. }
        | IrOpV2::ConstStr { .. }
        | IrOpV2::ConstBytes { .. } => Vec::new(),
        IrOpV2::ByteLen { src }
        | IrOpV2::IsValidUtf8 { src }
        | IrOpV2::TrimAscii { src }
        | IrOpV2::CountByteBounded { src, .. }
        | IrOpV2::FoldBytesBounded { src, .. }
        | IrOpV2::JsonGetStr { src, .. }
        | IrOpV2::JsonGetI32 { src, .. }
        | IrOpV2::FormatI32 { val: src }
        | IrOpV2::LogicNot { arg: src } => vec![*src],
        IrOpV2::SliceBounded {
            src,
            offset,
            max_len,
        } => vec![*src, *offset, *max_len],
        IrOpV2::SliceEq { lhs, rhs }
        | IrOpV2::ContainsSubslice {
            haystack: lhs,
            needle: rhs,
        }
        | IrOpV2::AddI32 { lhs, rhs }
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
        | IrOpV2::LogicOr { lhs, rhs } => vec![*lhs, *rhs],
        IrOpV2::ClampI32 { val, lo, hi }
        | IrOpV2::SelectI32 {
            cond: val,
            when_true: lo,
            when_false: hi,
        }
        | IrOpV2::SelectSlice {
            cond: val,
            when_true: lo,
            when_false: hi,
        } => vec![*val, *lo, *hi],
        IrOpV2::ConcatSlices { parts } | IrOpV2::MacroCallV2 { args: parts, .. } => parts.clone(),
    }
}

fn remap_ir_op(op: &IrOpV2, mut f: impl FnMut(u16) -> u16) -> IrOpV2 {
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

/// Executes one `compiler-tool` request over generic `get_blob` and `put_blob` callbacks.
pub fn execute_compiler_tool_request<G, P>(
    request_bytes: &[u8],
    mut get_blob: G,
    mut put_blob: P,
) -> Result<Vec<u8>, PolicyError>
where
    G: FnMut(&BlobDescriptorV1) -> Result<Vec<u8>, PolicyError>,
    P: FnMut(&str, &[u8]) -> Result<BlobDescriptorV1, PolicyError>,
{
    let peek: SchemaPeek = serde_json::from_slice(request_bytes).map_err(|e| {
        PolicyError::new(
            "invalid-compiler-request-json",
            format!("compiler-tool input is not valid JSON: {e}"),
        )
    })?;

    match peek.schema.as_str() {
        COMPILE_GENOME_IR_V2_REQUEST_SCHEMA => {
            let req: CompileGenomeIrRequestV2 =
                serde_json::from_slice(request_bytes).map_err(|e| {
                    PolicyError::new(
                        "invalid-compile-genome-ir-v2-request",
                        format!("invalid CompileGenomeIrRequestV2: {e}"),
                    )
                })?;
            let nodes_before = req.genome.nodes.len() as u32;
            req.genome.validate(&req.library)?;
            let effective_genome = if req.enable_peephole_optimizer {
                optimize_genome_ir_v2_peephole(&req.genome)
            } else {
                req.genome.clone()
            };
            let emitted = compile_genome_ir_v2_to_component_wasm(&effective_genome, &req.library)?;
            let stored = put_blob(WASM_COMPONENT_MEDIA_TYPE, &emitted.component_wasm_bytes)?;
            let result = CompileGenomeIrResultV2 {
                schema: COMPILE_GENOME_IR_V2_RESULT_SCHEMA.to_string(),
                target_world: emitted.target_world,
                peephole_optimized: req.enable_peephole_optimizer,
                nodes_before_opt: nodes_before,
                nodes_after_opt: emitted.ir_node_count,
                expanded_node_count: emitted.expanded_node_count,
                linear_memory_pages: emitted.linear_memory_pages,
                static_data_bytes: emitted.static_data_bytes,
                estimated_instruction_fuel: emitted.estimated_instruction_fuel,
                host_capability_imports: emitted.host_capability_imports,
                component_blob: stored,
            };
            serde_json::to_vec(&result)
                .map_err(|e| PolicyError::new("compiler-result-encode-failed", format!("{e}")))
        }
        COMPILE_PROGRAM_IR_V3_REQUEST_SCHEMA => {
            let req: CompileProgramIrRequestV3 =
                serde_json::from_slice(request_bytes).map_err(|e| {
                    PolicyError::new(
                        "invalid-compile-program-ir-v3-request",
                        format!("invalid CompileProgramIrRequestV3: {e}"),
                    )
                })?;
            let emitted = compile_program_ir_v3_to_component_wasm(&req.program)?;
            let stored = put_blob(WASM_COMPONENT_MEDIA_TYPE, &emitted.component_wasm_bytes)?;
            let result = CompileProgramIrResultV3 {
                schema: COMPILE_PROGRAM_IR_V3_RESULT_SCHEMA.to_string(),
                target_world: emitted.target_world,
                target_wit_world: emitted.target_wit_world,
                exported_interfaces: emitted.exported_interfaces,
                user_function_count: emitted.user_function_count,
                initial_memory_pages: emitted.initial_memory_pages,
                max_memory_pages: emitted.max_memory_pages,
                static_data_bytes: emitted.static_data_bytes,
                core_module_size_bytes: emitted.core_module_size_bytes,
                host_capability_imports: emitted.host_capability_imports,
                component_blob: stored,
            };
            serde_json::to_vec(&result)
                .map_err(|e| PolicyError::new("compiler-result-encode-failed", format!("{e}")))
        }
        COMPILE_MULTI_INTERFACE_PROGRAM_IR_V3_REQUEST_SCHEMA => {
            let req: CompileMultiInterfaceProgramRequestV3 = serde_json::from_slice(request_bytes)
                .map_err(|e| {
                    PolicyError::new(
                        "invalid-compile-multi-interface-program-ir-v3-request",
                        format!("invalid CompileMultiInterfaceProgramRequestV3: {e}"),
                    )
                })?;
            let emitted = compile_multi_interface_program_ir_v3(&req.program)?;
            let stored = put_blob(WASM_COMPONENT_MEDIA_TYPE, &emitted.component_wasm_bytes)?;
            let result = CompileMultiInterfaceProgramResultV3 {
                schema: COMPILE_MULTI_INTERFACE_PROGRAM_IR_V3_RESULT_SCHEMA.to_string(),
                species_id: emitted.species_id,
                world_name: emitted.world_name,
                type_only_import_interfaces: emitted.type_only_import_interfaces,
                imported_callable_interfaces: emitted.imported_callable_interfaces,
                exported_interfaces: emitted.exported_interfaces,
                exported_function_count: emitted.exported_function_count,
                user_function_count: emitted.user_function_count,
                initial_memory_pages: emitted.initial_memory_pages,
                max_memory_pages: emitted.max_memory_pages,
                static_data_bytes: emitted.static_data_bytes,
                core_module_size_bytes: emitted.core_module_size_bytes,
                core_module_sha256: emitted.core_module_sha256,
                component_blob: stored,
            };
            serde_json::to_vec(&result)
                .map_err(|e| PolicyError::new("compiler-result-encode-failed", format!("{e}")))
        }
        COMPILE_STATE_MACHINE_REQUEST_SCHEMA => {
            let req: CompileStateMachineRequestV1 =
                serde_json::from_slice(request_bytes).map_err(|e| {
                    PolicyError::new(
                        "invalid-compile-state-machine-request",
                        format!("invalid CompileStateMachineRequestV1: {e}"),
                    )
                })?;
            let shell_bytes = get_blob(&req.shell_blob)?;
            let emitted = synthesize_stateful_wit_component_wasm(&req.state_machine, &shell_bytes)?;
            let stored = put_blob(WASM_COMPONENT_MEDIA_TYPE, &emitted.component_wasm_bytes)?;
            let result = CompileStateMachineResultV1 {
                schema: COMPILE_STATE_MACHINE_RESULT_SCHEMA.to_string(),
                target_world: emitted.target_world,
                shell_size_bytes: emitted.shell_size_bytes,
                emitted_size_bytes: emitted.emitted_size_bytes,
                replaced_hook_count: emitted.replaced_hook_count,
                synthesized_bytecode_bytes: emitted.synthesized_bytecode_bytes,
                stripped_custom_sections: emitted.stripped_custom_sections,
                component_blob: stored,
            };
            serde_json::to_vec(&result)
                .map_err(|e| PolicyError::new("compiler-result-encode-failed", format!("{e}")))
        }
        COMPOSE_GRAPH_REQUEST_SCHEMA_V1 => {
            let req: ComposeGraphInWasmRequestV1 =
                serde_json::from_slice(request_bytes).map_err(|e| {
                    PolicyError::new(
                        "invalid-compose-graph-request",
                        format!("invalid ComposeGraphInWasmRequestV1: {e}"),
                    )
                })?;

            let mut scoped_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            let mut host_alias_caps: BTreeMap<String, HostCapabilityV1> = BTreeMap::new();
            let mut principals: Vec<ScopedPrincipalSummaryV1> = Vec::with_capacity(req.nodes.len());

            let mut sorted_nodes = req.nodes;
            sorted_nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));

            for node in &sorted_nodes {
                let raw_bytes = get_blob(&node.raw_blob)?;
                let raw_prefixed = format!("sha256:{}", node.raw_blob.digest_hex);
                let principal_seed = derive_principal_seed_v1(&node.node_id, &raw_prefixed);

                let mut alias_map: BTreeMap<String, String> = BTreeMap::new();
                let mut host_aliases: Vec<String> = Vec::new();
                for b in req.bindings.iter().filter(|b| b.consumer == node.node_id) {
                    if let ComposerBindingProviderV1::Host { capability } = b.provider {
                        let alias =
                            derive_host_import_alias_v1(&node.node_id, &raw_prefixed, capability);
                        if alias_map
                            .insert(b.import_interface.clone(), alias.clone())
                            .is_some()
                        {
                            return Err(PolicyError::new(
                                "duplicate-host-binding",
                                format!("duplicate host import on {}", node.node_id),
                            ));
                        }
                        if host_alias_caps.insert(alias.clone(), capability).is_some() {
                            return Err(PolicyError::new(
                                "non-unique-host-alias",
                                format!("collision on alias {alias}"),
                            ));
                        }
                        host_aliases.push(alias);
                    }
                }
                host_aliases.sort();
                let scoped_bytes = rewrite_component_host_imports_no_std(&raw_bytes, &alias_map)?;
                let scoped_blob = put_blob(WASM_COMPONENT_MEDIA_TYPE, &scoped_bytes)?;
                scoped_map.insert(node.node_id.clone(), scoped_bytes);
                principals.push(ScopedPrincipalSummaryV1 {
                    consumer: node.node_id.clone(),
                    raw_digest_hex: node.raw_blob.digest_hex.clone(),
                    principal_seed,
                    scoped_blob,
                    host_aliases,
                });
            }

            let mut auths = req.authorities_to_compose;
            auths.sort();
            auths.dedup();
            let mut composed_authorities = Vec::with_capacity(auths.len());
            for auth_id in auths {
                let composed_bytes = compose_authority_component_no_std(
                    &auth_id,
                    &scoped_map,
                    &req.bindings,
                    &host_alias_caps,
                )?;
                let executable_blob = put_blob(WASM_COMPONENT_MEDIA_TYPE, &composed_bytes)?;
                composed_authorities.push(ComposedAuthoritySummaryV1 {
                    authority_node: auth_id,
                    executable_blob,
                });
            }

            let result = ComposeGraphInWasmResultV1 {
                schema: COMPOSE_GRAPH_RESULT_SCHEMA_V1.to_string(),
                total_unique_host_aliases: host_alias_caps.len() as u32,
                principals,
                composed_authorities,
            };
            serde_json::to_vec(&result)
                .map_err(|e| PolicyError::new("composer-result-encode-failed", format!("{e}")))
        }
        COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2 => {
            let req: ComposeCustomWitGraphRequestV2 = serde_json::from_slice(request_bytes)
                .map_err(|e| {
                    PolicyError::new(
                        "invalid-compose-custom-wit-graph-v2-request",
                        format!("invalid ComposeCustomWitGraphRequestV2: {e}"),
                    )
                })?;
            let mut specs = Vec::with_capacity(req.nodes.len());
            for node in &req.nodes {
                let wasm_bytes = get_blob(&node.component_blob)?;
                specs.push(CustomWitNodeSpecV2 {
                    node_id: node.node_id.clone(),
                    world_name: node.world_name.clone(),
                    component_wasm_bytes: wasm_bytes,
                });
            }
            let composed = compose_wit_component_dag_v2(
                &req.wit_sources,
                &specs,
                &req.wires,
                &req.allowed_outer_imports,
                &req.exports,
            )?;
            let stored = put_blob(WASM_COMPONENT_MEDIA_TYPE, &composed.composed_wasm_bytes)?;
            let result = ComposeCustomWitGraphResultV2 {
                schema: COMPOSE_CUSTOM_WIT_GRAPH_RESULT_SCHEMA_V2.to_string(),
                node_count: req.nodes.len() as u32,
                wire_count: req.wires.len() as u32,
                topological_instantiation_order: composed.topological_instantiation_order,
                outer_type_only_imports: composed.outer_type_only_imports,
                outer_callable_imports: composed.outer_callable_imports,
                outer_exports: composed.outer_exports,
                composed_blob: stored,
            };
            serde_json::to_vec(&result)
                .map_err(|e| PolicyError::new("composer-v2-result-encode-failed", format!("{e}")))
        }
        other => Err(PolicyError::new(
            "unsupported-compiler-tool-schema",
            format!("compiler-tool does not accept schema {other}"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Wasm32 `#![no_std]` Component Model Entry Point (`admitted-tool-component`)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    wit_bindgen::generate!({
        path: "../../wit/wasm-biotic",
        world: "admitted-tool-component"
    });

    use exports::wasm_biotic::factory::component_task::Guest;
    use wasm_biotic::factory::foundation::{BlobRef, Digest, Failure, HashAlgorithm};

    struct CompilerToolComponent;

    fn policy_err_to_failure(e: PolicyError) -> Failure {
        Failure {
            code: e.code.to_string(),
            message: e.message,
            retryable: false,
            evidence: None,
        }
    }

    impl Guest for CompilerToolComponent {
        fn run(input: BlobRef) -> Result<BlobRef, Failure> {
            let req_bytes = wasm_biotic::factory::blob_store::get(&input)?;
            let out_bytes = execute_compiler_tool_request(
                &req_bytes,
                |desc| {
                    let bref = BlobRef {
                        content_digest: Digest {
                            algorithm: HashAlgorithm::Sha256,
                            hex: desc.digest_hex.clone(),
                        },
                        size_bytes: desc.size_bytes,
                        media_type: desc.media_type.clone(),
                    };
                    wasm_biotic::factory::blob_store::get(&bref).map_err(|f| {
                        if f.code == "integrity-error" {
                            PolicyError::new("integrity-error", f.message)
                        } else {
                            PolicyError::new(
                                "compiler-blob-get-failed",
                                format!("{}: {}", f.code, f.message),
                            )
                        }
                    })
                },
                |media, bytes| {
                    let stored =
                        wasm_biotic::factory::blob_store::put(media, bytes).map_err(|f| {
                            PolicyError::new(
                                "compiler-blob-put-failed",
                                format!("{}: {}", f.code, f.message),
                            )
                        })?;
                    Ok(BlobDescriptorV1 {
                        digest_hex: stored.content_digest.hex,
                        size_bytes: stored.size_bytes,
                        media_type: stored.media_type,
                    })
                },
            )
            .map_err(policy_err_to_failure)?;
            wasm_biotic::factory::blob_store::put(JSON_MEDIA_TYPE, &out_bytes)
        }
    }

    export!(CompilerToolComponent);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_biotic_service_policy_core::{
        canonical_codegen::{
            CanonicalTaskInputV2, eval_genome_ir_v2, reference_utf8_json_validator_ir,
        },
        hex_sha256,
    };

    #[test]
    fn r13_peephole_optimizer_coalesces_adjacent_const_strings_and_reduces_fuel() {
        let mut unopt = reference_utf8_json_validator_ir();
        // Inject redundant adjacent ConstStr & constant arithmetic nodes (`50 + 50`)
        let prefix_a = unopt.nodes.len() as u16;
        unopt.nodes.push(IrOpV2::ConstStr {
            value: "{\"status\":".to_string(),
        });
        let prefix_b = unopt.nodes.len() as u16;
        unopt.nodes.push(IrOpV2::ConstStr {
            value: "\"ok\",\"body\":".to_string(),
        });
        let suffix = unopt.nodes.len() as u16;
        unopt.nodes.push(IrOpV2::ConstStr {
            value: "}".to_string(),
        });
        let dead_const = unopt.nodes.len() as u16;
        unopt.nodes.push(IrOpV2::ConstI32 { value: 999 });
        let _ = dead_const;
        let wrapped = unopt.nodes.len() as u16;
        unopt.nodes.push(IrOpV2::ConcatSlices {
            parts: vec![prefix_a, prefix_b, 18, suffix],
        });
        unopt.output = OutputActionV2::PutBlob {
            media_type_node: 19,
            payload_node: wrapped,
        };

        let opt = optimize_genome_ir_v2_peephole(&unopt);
        assert!(opt.nodes.len() < unopt.nodes.len());

        let lib = LibrarySnapshotV2::empty_epoch_zero();
        let sample = br#"{"schema":"wasm-biotic.job.v1","priority":77}"#.to_vec();
        let inp = CanonicalTaskInputV2 {
            content_digest_hex: hex_sha256(&sample),
            size_bytes: sample.len() as u64,
            media_type: "application/json".to_string(),
            payload_bytes: Some(sample),
        };
        assert_eq!(
            eval_genome_ir_v2(&unopt, &lib, &inp).unwrap(),
            eval_genome_ir_v2(&opt, &lib, &inp).unwrap()
        );

        let c_unopt = compile_genome_ir_v2_to_component_wasm(&unopt, &lib).unwrap();
        let c_opt = compile_genome_ir_v2_to_component_wasm(&opt, &lib).unwrap();
        assert!(c_opt.estimated_instruction_fuel < c_unopt.estimated_instruction_fuel);
    }

    #[test]
    fn r13_in_wasm_composer_composes_full_factory_graph_and_validates() {
        let pkg = std::path::Path::new(
            "/tmp/wasm-biotic-r5-cohort/packages/sha256-0406542ba3da0ea33891acb31bafaba110c07d67757fdb6a437ab48acc3d1c3d",
        );
        if !pkg.exists() {
            return;
        }
        let manifest_val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(pkg.join("manifest.json")).unwrap()).unwrap();
        let profile_val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(pkg.join("substrate-profile.json")).unwrap())
                .unwrap();

        let store: core::cell::RefCell<BTreeMap<String, Vec<u8>>> =
            core::cell::RefCell::new(BTreeMap::new());
        let mut nodes = Vec::new();
        for n in manifest_val["nodes"].as_array().unwrap() {
            let id = n["id"].as_str().unwrap().to_string();
            let digest_pref = n["component_digest"].as_str().unwrap();
            let hex = digest_pref.strip_prefix("sha256:").unwrap().to_string();
            let path = pkg.join("components").join(format!("sha256-{hex}.wasm"));
            let bytes = std::fs::read(&path).unwrap();
            store.borrow_mut().insert(hex.clone(), bytes.clone());
            nodes.push(RawGraphNodeInputV1 {
                node_id: id,
                raw_blob: BlobDescriptorV1 {
                    digest_hex: hex,
                    size_bytes: bytes.len() as u64,
                    media_type: WASM_COMPONENT_MEDIA_TYPE.to_string(),
                },
            });
        }

        let mut bindings = Vec::new();
        for b in manifest_val["bindings"].as_array().unwrap() {
            let consumer = b["consumer"].as_str().unwrap().to_string();
            let import_interface = b["import"].as_str().unwrap().to_string();
            let prov = &b["provider"];
            let provider = if prov["kind"].as_str() == Some("component") {
                ComposerBindingProviderV1::Component {
                    provider_node: prov["node"].as_str().unwrap().to_string(),
                    export_interface: prov["export"].as_str().unwrap().to_string(),
                }
            } else {
                let cap: HostCapabilityV1 =
                    serde_json::from_value(prov["capability"].clone()).unwrap();
                ComposerBindingProviderV1::Host { capability: cap }
            };
            bindings.push(ComposerImportBindingV1 {
                consumer,
                import_interface,
                provider,
            });
        }

        let req = ComposeGraphInWasmRequestV1 {
            schema: COMPOSE_GRAPH_REQUEST_SCHEMA_V1.to_string(),
            nodes,
            bindings,
            authorities_to_compose: vec![
                "factory-control".to_string(),
                "planner-worker".to_string(),
                "builder-worker".to_string(),
                "validator-worker".to_string(),
                "reviewer-worker".to_string(),
                "packager-worker".to_string(),
                "continuity-worker".to_string(),
                "admitted-tool-probe".to_string(),
            ],
        };
        let req_bytes = serde_json::to_vec(&req).unwrap();
        let res_bytes = execute_compiler_tool_request(
            &req_bytes,
            |desc| Ok(store.borrow()[&desc.digest_hex].clone()),
            |media, bytes| {
                let hex = hex_sha256(bytes);
                store.borrow_mut().insert(hex.clone(), bytes.to_vec());
                Ok(BlobDescriptorV1 {
                    digest_hex: hex,
                    size_bytes: bytes.len() as u64,
                    media_type: media.to_string(),
                })
            },
        )
        .unwrap();

        let res: ComposeGraphInWasmResultV1 = serde_json::from_slice(&res_bytes).unwrap();
        assert_eq!(res.total_unique_host_aliases, 34);

        // Verify exact principal_seed & host_aliases bit-parity against signed R5 substrate-profile.json!
        for expected_p in profile_val["principals"].as_array().unwrap() {
            let consumer = expected_p["consumer"].as_str().unwrap();
            let got_p = res
                .principals
                .iter()
                .find(|p| p.consumer == consumer)
                .unwrap();
            assert_eq!(
                got_p.principal_seed,
                expected_p["principal_seed"].as_str().unwrap(),
                "principal_seed mismatch for {consumer}"
            );
            let mut exp_aliases: Vec<String> = expected_p["host_imports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| h["alias"].as_str().unwrap().to_string())
                .collect();
            exp_aliases.sort();
            assert_eq!(
                got_p.host_aliases, exp_aliases,
                "aliases mismatch for {consumer}"
            );
        }

        // Validate every single in-Wasm-composed authority binary with `wasm-tools validate --features component-model`!
        let borrowed = store.borrow();
        for auth in &res.composed_authorities {
            let bytes = &borrowed[&auth.executable_blob.digest_hex];
            let tmp = std::env::temp_dir().join(format!(
                "wasm-biotic-r13-composed-{}-{}.wasm",
                auth.authority_node,
                std::process::id()
            ));
            std::fs::write(&tmp, bytes).unwrap();
            let out = std::process::Command::new("wasm-tools")
                .args(["validate", "--features", "component-model"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "wasm-tools validate failed for composed authority {}: {}",
                auth.authority_node,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn r16_compiler_tool_compiles_all_three_multi_function_heap_programs_and_validates() {
        use wasm_biotic_service_policy_core::structured_program_codegen::{
            reference_pure_dag_toposort_validator_ir_v3,
            reference_sliding_window_iqr_detector_ir_v3, reference_token_frequency_histogram_ir_v3,
        };

        let store: core::cell::RefCell<BTreeMap<String, Vec<u8>>> =
            core::cell::RefCell::new(BTreeMap::new());
        let programs = [
            reference_token_frequency_histogram_ir_v3(),
            reference_sliding_window_iqr_detector_ir_v3(),
            reference_pure_dag_toposort_validator_ir_v3(),
        ];
        let has_wasm_tools = std::process::Command::new("wasm-tools")
            .arg("--version")
            .output()
            .is_ok_and(|ver| ver.status.success());
        for prog in programs {
            let expected_fns = prog.functions.len() as u32;
            let req = CompileProgramIrRequestV3 {
                schema: COMPILE_PROGRAM_IR_V3_REQUEST_SCHEMA.to_string(),
                program: prog.clone(),
            };
            let req_bytes = serde_json::to_vec(&req).unwrap();
            let res_bytes = execute_compiler_tool_request(
                &req_bytes,
                |desc| Ok(store.borrow()[&desc.digest_hex].clone()),
                |media, bytes| {
                    let hex = hex_sha256(bytes);
                    store.borrow_mut().insert(hex.clone(), bytes.to_vec());
                    Ok(BlobDescriptorV1 {
                        digest_hex: hex,
                        size_bytes: bytes.len() as u64,
                        media_type: media.to_string(),
                    })
                },
            )
            .unwrap();
            let res: CompileProgramIrResultV3 = serde_json::from_slice(&res_bytes).unwrap();
            assert_eq!(res.user_function_count, expected_fns);
            let bytes = store.borrow()[&res.component_blob.digest_hex].clone();
            assert!(
                bytes.starts_with(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]),
                "emitted {} must carry W3C Component Model magic+version header",
                prog.species_id
            );
            if has_wasm_tools {
                let tmp = std::env::temp_dir().join(format!(
                    "wasm-biotic-r16-{}-{}.wasm",
                    prog.species_id,
                    std::process::id()
                ));
                std::fs::write(&tmp, &bytes).unwrap();
                let out = std::process::Command::new("wasm-tools")
                    .args(["validate", "--features", "component-model"])
                    .arg(&tmp)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&tmp);
                assert!(
                    out.status.success(),
                    "wasm-tools validate failed for {}: {}",
                    prog.species_id,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn r20_compiler_tool_compiles_general_multi_interface_wit_components_via_both_schemas() {
        use wasm_biotic_service_policy_core::multi_interface_wit_codegen::{
            reference_custom_analytics_multi_interface_ir_v3,
            reference_multi_interface_exchange_service_ir_v3,
            reference_multi_interface_planner_worker_ir_v3,
            reference_multi_interface_scheduling_service_ir_v3,
        };

        let store: core::cell::RefCell<BTreeMap<String, Vec<u8>>> =
            core::cell::RefCell::new(BTreeMap::new());
        let has_wasm_tools = std::process::Command::new("wasm-tools")
            .arg("--version")
            .output()
            .is_ok_and(|ver| ver.status.success());

        let programs = [
            reference_multi_interface_scheduling_service_ir_v3(),
            reference_multi_interface_planner_worker_ir_v3(),
            reference_multi_interface_exchange_service_ir_v3(),
            reference_custom_analytics_multi_interface_ir_v3(),
        ];

        for mi_prog in programs {
            // 1. Compile via dedicated `CompileMultiInterfaceProgramRequestV3`
            let mi_req = CompileMultiInterfaceProgramRequestV3 {
                schema: COMPILE_MULTI_INTERFACE_PROGRAM_IR_V3_REQUEST_SCHEMA.to_string(),
                program: mi_prog.clone(),
            };
            let mi_res_bytes = execute_compiler_tool_request(
                &serde_json::to_vec(&mi_req).unwrap(),
                |desc| Ok(store.borrow()[&desc.digest_hex].clone()),
                |media, bytes| {
                    let hex = hex_sha256(bytes);
                    store.borrow_mut().insert(hex.clone(), bytes.to_vec());
                    Ok(BlobDescriptorV1 {
                        digest_hex: hex,
                        size_bytes: bytes.len() as u64,
                        media_type: media.to_string(),
                    })
                },
            )
            .unwrap();
            let mi_res: CompileMultiInterfaceProgramResultV3 =
                serde_json::from_slice(&mi_res_bytes).unwrap();
            assert_eq!(mi_res.world_name, mi_prog.world_name);
            assert!(!mi_res.exported_interfaces.is_empty());

            // 2. Compile via widened `CompileProgramIrRequestV3` (`ProgramIrV3::from_multi_interface`)
            let v3_req = CompileProgramIrRequestV3 {
                schema: COMPILE_PROGRAM_IR_V3_REQUEST_SCHEMA.to_string(),
                program: ProgramIrV3::from_multi_interface(mi_prog.clone()),
            };
            let v3_res_bytes = execute_compiler_tool_request(
                &serde_json::to_vec(&v3_req).unwrap(),
                |desc| Ok(store.borrow()[&desc.digest_hex].clone()),
                |media, bytes| {
                    let hex = hex_sha256(bytes);
                    store.borrow_mut().insert(hex.clone(), bytes.to_vec());
                    Ok(BlobDescriptorV1 {
                        digest_hex: hex,
                        size_bytes: bytes.len() as u64,
                        media_type: media.to_string(),
                    })
                },
            )
            .unwrap();
            let v3_res: CompileProgramIrResultV3 = serde_json::from_slice(&v3_res_bytes).unwrap();
            assert_eq!(v3_res.component_blob, mi_res.component_blob);
            assert_eq!(
                v3_res.target_wit_world.as_deref(),
                Some(mi_prog.world_name.as_str())
            );
            assert_eq!(v3_res.exported_interfaces, mi_res.exported_interfaces);

            let bytes = store.borrow()[&mi_res.component_blob.digest_hex].clone();
            assert!(bytes.starts_with(b"\0asm\x0d\0\x01\0"));
            if has_wasm_tools {
                let tmp = std::env::temp_dir().join(format!(
                    "wasm-biotic-r20-ct-{}-{}.wasm",
                    mi_prog.species_id,
                    std::process::id()
                ));
                std::fs::write(&tmp, &bytes).unwrap();
                let out = std::process::Command::new("wasm-tools")
                    .args(["validate", "--features", "component-model"])
                    .arg(&tmp)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&tmp);
                assert!(
                    out.status.success(),
                    "wasm-tools validate failed for {}: {}",
                    mi_prog.species_id,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn r21_compiler_tool_composes_custom_wit_multi_component_dag_over_blob_store() {
        use std::cell::RefCell;
        use wasm_biotic_service_policy_core::{
            hex_sha256,
            multi_interface_wit_codegen::{
                MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3, MiExportFuncImplV3, MiExprV3,
                MultiInterfaceProgramIrV3,
            },
        };

        let wit_src = r#"
package demo:chain@1.0.0;
interface leaf-api {
    compute: func(x: u32) -> u32;
}
interface root-api {
    run-chain: func(x: u32) -> u32;
}
world leaf-comp {
    export leaf-api;
}
world root-comp {
    import leaf-api;
    export root-api;
}
"#;

        let store: RefCell<BTreeMap<String, Vec<u8>>> = RefCell::new(BTreeMap::new());
        let compile_prog = |prog: MultiInterfaceProgramIrV3| -> BlobDescriptorV1 {
            let req = CompileMultiInterfaceProgramRequestV3 {
                schema: COMPILE_MULTI_INTERFACE_PROGRAM_IR_V3_REQUEST_SCHEMA.to_string(),
                program: prog,
            };
            let res_bytes = execute_compiler_tool_request(
                &serde_json::to_vec(&req).unwrap(),
                |desc| Ok(store.borrow()[&desc.digest_hex].clone()),
                |media, bytes| {
                    let hex = hex_sha256(bytes);
                    store.borrow_mut().insert(hex.clone(), bytes.to_vec());
                    Ok(BlobDescriptorV1 {
                        digest_hex: hex,
                        size_bytes: bytes.len() as u64,
                        media_type: media.to_string(),
                    })
                },
            )
            .unwrap();
            let res: CompileMultiInterfaceProgramResultV3 =
                serde_json::from_slice(&res_bytes).unwrap();
            res.component_blob
        };

        let leaf_blob = compile_prog(MultiInterfaceProgramIrV3 {
            schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
            species_id: "demo-leaf".to_string(),
            world_name: "leaf-comp".to_string(),
            custom_wit_sources: vec![wit_src.to_string()],
            initial_memory_pages: 1,
            max_memory_pages: 4,
            functions: Vec::new(),
            exports: vec![MiExportFuncImplV3 {
                interface: "leaf-api".to_string(),
                func: "compute".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::AddI32 {
                    lhs: Box::new(MiExprV3::Var {
                        name: "x".to_string(),
                    }),
                    rhs: Box::new(MiExprV3::ConstI32 { value: 7 }),
                }),
            }],
        });

        let root_blob = compile_prog(MultiInterfaceProgramIrV3 {
            schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
            species_id: "demo-root".to_string(),
            world_name: "root-comp".to_string(),
            custom_wit_sources: vec![wit_src.to_string()],
            initial_memory_pages: 1,
            max_memory_pages: 4,
            functions: Vec::new(),
            exports: vec![MiExportFuncImplV3 {
                interface: "root-api".to_string(),
                func: "run-chain".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::CallWitImport {
                    interface: "leaf-api".to_string(),
                    func: "compute".to_string(),
                    args: vec![MiExprV3::Var {
                        name: "x".to_string(),
                    }],
                }),
            }],
        });

        let compose_req = ComposeCustomWitGraphRequestV2 {
            schema: COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2.to_string(),
            wit_sources: vec![wit_src.to_string()],
            nodes: vec![
                CustomWitGraphNodeInputV2 {
                    node_id: "root".to_string(),
                    world_name: "root-comp".to_string(),
                    component_blob: root_blob,
                },
                CustomWitGraphNodeInputV2 {
                    node_id: "leaf".to_string(),
                    world_name: "leaf-comp".to_string(),
                    component_blob: leaf_blob,
                },
            ],
            wires: vec![CustomWitComponentWireV2 {
                consumer_node: "root".to_string(),
                import_interface: "leaf-api".to_string(),
                provider_node: "leaf".to_string(),
                export_interface: None,
            }],
            allowed_outer_imports: Vec::new(),
            exports: vec![CustomWitGraphExportV2 {
                provider_node: "root".to_string(),
                provider_export: "root-api".to_string(),
                outer_export: None,
            }],
        };

        let comp_res_bytes = execute_compiler_tool_request(
            &serde_json::to_vec(&compose_req).unwrap(),
            |desc| Ok(store.borrow()[&desc.digest_hex].clone()),
            |media, bytes| {
                let hex = hex_sha256(bytes);
                store.borrow_mut().insert(hex.clone(), bytes.to_vec());
                Ok(BlobDescriptorV1 {
                    digest_hex: hex,
                    size_bytes: bytes.len() as u64,
                    media_type: media.to_string(),
                })
            },
        )
        .unwrap();
        let comp_res: ComposeCustomWitGraphResultV2 =
            serde_json::from_slice(&comp_res_bytes).unwrap();
        assert_eq!(comp_res.node_count, 2);
        assert_eq!(comp_res.wire_count, 1);
        assert_eq!(
            comp_res.topological_instantiation_order,
            vec!["leaf".to_string(), "root".to_string()]
        );
        assert!(comp_res.outer_callable_imports.is_empty());
        assert_eq!(
            comp_res.outer_exports,
            vec!["demo:chain/root-api@1.0.0".to_string()]
        );

        let composed_bytes = store.borrow()[&comp_res.composed_blob.digest_hex].clone();
        assert!(composed_bytes.starts_with(b"\0asm\x0d\0\x01\0"));
        let has_wasm_tools = std::process::Command::new("wasm-tools")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if has_wasm_tools {
            let tmp = std::env::temp_dir().join(format!(
                "wasm-biotic-r21-ct-composed-{}.wasm",
                std::process::id()
            ));
            std::fs::write(&tmp, &composed_bytes).unwrap();
            let out = std::process::Command::new("wasm-tools")
                .args(["validate", "--features", "component-model"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "wasm-tools validate failed on composed binary: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
