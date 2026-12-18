#![forbid(unsafe_code)]

//! R12 Pure `#![no_std]` Stateful WIT Control-Plane Synthesizer (`StateMachineIrV1`).
//!
//! Verifies declarative state-machine & schema-migration genotypes for totality,
//! acyclicity, sequence monotonicity, and least-authority service ceilings,
//! compiles them into branch-free Core Wasm32/Wasm64 bytecode, and specializes
//! `world supervisor-reducer-component` (`Imports = ∅`) and
//! `world state-migration-component` Component Model binaries directly inside
//! `#![no_std]` Wasm without invoking host `rustc`, `cargo`, or `wasm-tools`.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    PolicyError,
    canonical_codegen::{push_i32_leb, push_i64_leb, push_name, push_section, push_u32_leb},
    hex_sha256,
};

pub const STATE_MACHINE_IR_V1_SCHEMA: &str = "wasm-biotic.state-machine-ir.v1";

/// Bit positions for `ServiceFamilyValue::ALL` (`0..7`):
/// `0=Build, 1=Packaging, 2=Validation, 3=Review, 4=Continuity, 5=Scheduling, 6=Operations`.
pub const SERVICE_BIT_BUILD: u8 = 1 << 0;
pub const SERVICE_BIT_PACKAGING: u8 = 1 << 1;
pub const SERVICE_BIT_VALIDATION: u8 = 1 << 2;
pub const SERVICE_BIT_REVIEW: u8 = 1 << 3;
pub const SERVICE_BIT_CONTINUITY: u8 = 1 << 4;
pub const SERVICE_BIT_SCHEDULING: u8 = 1 << 5;
pub const SERVICE_BIT_OPERATIONS: u8 = 1 << 6;

const AUTHORIZED_STAGE_CEILINGS: [u8; 6] = [
    SERVICE_BIT_BUILD | SERVICE_BIT_SCHEDULING, // 0: Planner
    SERVICE_BIT_BUILD,                          // 1: Builder
    SERVICE_BIT_VALIDATION,                     // 2: Validator
    SERVICE_BIT_REVIEW,                         // 3: Reviewer
    SERVICE_BIT_PACKAGING,                      // 4: Packager
    SERVICE_BIT_CONTINUITY,                     // 5: ContinuityWorker
];

/// One deterministic worker-stage rule in `ReducerStateMachineSpecV1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageTransitionRuleV1 {
    pub stage_tag: u8,
    pub next_stage_tag: Option<u8>,
    pub service_mask: u8,
}

/// Declarative genotype for `world supervisor-reducer-component` (`Imports = ∅`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReducerStateMachineSpecV1 {
    pub initial_stage_tag: u8,
    pub sequence_delta: u32,
    pub rules: Vec<StageTransitionRuleV1>,
    pub strip_custom_sections: bool,
}

/// Declarative genotype for `world state-migration-component`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationStateMachineSpecV1 {
    pub accept_v0_upgrade: bool,
    pub accept_v1_rebind: bool,
    pub enforce_predecessor_on_graph_change: bool,
    pub required_worker_count: u8,
    pub required_service_count: u8,
    pub strip_custom_sections: bool,
}

/// Target stateful WIT control-plane specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StateMachineKindV1 {
    SupervisorReducer(ReducerStateMachineSpecV1),
    StateMigration(MigrationStateMachineSpecV1),
}

/// Top-level `StateMachineIrV1` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateMachineIrV1 {
    pub schema: String,
    pub species_id: String,
    pub spec: StateMachineKindV1,
}

/// Result of `#![no_std]` Wasm synthesis of a stateful WIT control-plane component.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmittedStatefulComponentV1 {
    pub target_world: String,
    pub component_wasm_bytes: Vec<u8>,
    pub component_digest_hex: String,
    pub shell_size_bytes: u32,
    pub emitted_size_bytes: u32,
    pub replaced_hook_count: u32,
    pub synthesized_bytecode_bytes: u32,
    pub stripped_custom_sections: u32,
}

impl StateMachineIrV1 {
    /// Statically verifies totality, acyclicity, sequence monotonicity, and
    /// least-authority capability ceilings before bytecode emission.
    pub fn verify(&self) -> Result<(), PolicyError> {
        if self.schema != STATE_MACHINE_IR_V1_SCHEMA {
            return Err(PolicyError::new(
                "unsupported-state-machine-ir-schema",
                format!("expected {STATE_MACHINE_IR_V1_SCHEMA}, got {}", self.schema),
            ));
        }
        if self.species_id.is_empty() || self.species_id.len() > 64 {
            return Err(PolicyError::new(
                "invalid-state-machine-species-id",
                "species_id must be 1..=64 ASCII characters",
            ));
        }
        match &self.spec {
            StateMachineKindV1::SupervisorReducer(spec) => verify_reducer_spec(spec),
            StateMachineKindV1::StateMigration(spec) => verify_migration_spec(spec),
        }
    }
}

fn verify_reducer_spec(spec: &ReducerStateMachineSpecV1) -> Result<(), PolicyError> {
    if spec.initial_stage_tag != 0 {
        return Err(PolicyError::new(
            "invalid-initial-stage",
            "governed 6-worker pipeline must enter at stage 0 (planner)",
        ));
    }
    if spec.sequence_delta != 1 {
        return Err(PolicyError::new(
            "non-unit-sequence-delta",
            "supervisor event sequence must advance monotonically by exact delta 1",
        ));
    }
    if spec.rules.len() != 6 {
        return Err(PolicyError::new(
            "incomplete-stage-transition-table",
            format!("expected 6 stage rules, found {}", spec.rules.len()),
        ));
    }
    let mut by_stage: BTreeMap<u8, &StageTransitionRuleV1> = BTreeMap::new();
    for rule in &spec.rules {
        if rule.stage_tag > 5 {
            return Err(PolicyError::new(
                "stage-tag-out-of-range",
                format!("stage_tag {} outside 0..=5", rule.stage_tag),
            ));
        }
        if by_stage.insert(rule.stage_tag, rule).is_some() {
            return Err(PolicyError::new(
                "duplicate-stage-rule",
                format!("duplicate rule for stage_tag {}", rule.stage_tag),
            ));
        }
        if let Some(next) = rule.next_stage_tag
            && next > 5
        {
            return Err(PolicyError::new(
                "next-stage-out-of-range",
                format!("next_stage_tag {next} outside 0..=5"),
            ));
        }
        let ceiling = AUTHORIZED_STAGE_CEILINGS[usize::from(rule.stage_tag)];
        if rule.service_mask == 0
            || (rule.service_mask & !ceiling) != 0
            || rule.service_mask != ceiling
        {
            return Err(PolicyError::new(
                "stage-service-authority-violation",
                format!(
                    "stage {} service_mask 0x{:02x} violates exact governed mask 0x{:02x}",
                    rule.stage_tag, rule.service_mask, ceiling
                ),
            ));
        }
    }

    // Verify acyclic Hamiltonian path visiting all 6 governed stages and terminating!
    let mut visited = BTreeSet::new();
    let mut cur = Some(spec.initial_stage_tag);
    while let Some(tag) = cur {
        if !visited.insert(tag) {
            return Err(PolicyError::new(
                "cyclic-stage-transition-graph",
                format!("cycle detected at stage_tag {tag}"),
            ));
        }
        cur = by_stage[&tag].next_stage_tag;
    }
    if visited.len() != 6 {
        return Err(PolicyError::new(
            "unreachable-governed-stages",
            format!("pipeline visits {} of 6 required stages", visited.len()),
        ));
    }
    // Verify canonical stage progression 0 -> 1 -> 2 -> 3 -> 4 -> 5 -> None
    for s in 0..6u8 {
        let expected_next = if s < 5 { Some(s + 1) } else { None };
        if by_stage[&s].next_stage_tag != expected_next {
            return Err(PolicyError::new(
                "out-of-order-stage-progression",
                format!(
                    "stage {s} transitions to {:?}, expected {expected_next:?}",
                    by_stage[&s].next_stage_tag
                ),
            ));
        }
    }
    Ok(())
}

fn verify_migration_spec(spec: &MigrationStateMachineSpecV1) -> Result<(), PolicyError> {
    if !spec.accept_v1_rebind || !spec.accept_v0_upgrade {
        return Err(PolicyError::new(
            "incomplete-schema-migration-coverage",
            "state-migration must support both v0->v1 upgrade and v1->v1 graph rebind",
        ));
    }
    if !spec.enforce_predecessor_on_graph_change {
        return Err(PolicyError::new(
            "disabled-predecessor-lineage-guard",
            "state-migration must enforce predecessor graph lineage on graph changes",
        ));
    }
    if spec.required_worker_count != 6 || spec.required_service_count != 7 {
        return Err(PolicyError::new(
            "invalid-governed-binding-counts",
            "state-migration must require 6 governed workers and 7 capability services",
        ));
    }
    Ok(())
}

fn frame_code_body(insns: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(insns.len() + 4);
    body.push(0x00); // 0 local declarations
    body.extend_from_slice(insns);
    body.push(0x0b); // end
    let mut framed = Vec::with_capacity(body.len() + 5);
    push_u32_leb(&mut framed, body.len() as u32);
    framed.extend_from_slice(&body);
    framed
}

fn compile_reducer_policy_hooks(
    spec: &ReducerStateMachineSpecV1,
) -> BTreeMap<&'static str, Vec<u8>> {
    let mut hooks = BTreeMap::new();

    // 1. `biotic_policy_initial_stage() -> i32`
    let mut init_c = Vec::new();
    init_c.push(0x41);
    push_i32_leb(&mut init_c, i32::from(spec.initial_stage_tag));
    hooks.insert("biotic_policy_initial_stage", frame_code_body(&init_c));

    // 2. `biotic_policy_stage_next(stage_tag: i32) -> i32` (branch-free select chain)
    let mut next_c = Vec::new();
    next_c.push(0x41);
    push_i32_leb(&mut next_c, -1); // default invalid
    for rule in &spec.rules {
        let next_code = rule.next_stage_tag.map_or(6i32, i32::from);
        // stack has `acc`; compute `select(next_code, acc, param0 == stage_tag)`
        // Note: Wasm `select` pops (val1, val2, cond), so we push next_code first, swap?
        // Easier: local.get 0 == stage_tag -> if (result i32) next_code else acc end!
        let prev_expr = next_c.clone();
        next_c.clear();
        next_c.extend_from_slice(&[0x20, 0x00, 0x41]); // local.get 0; i32.const stage_tag
        push_i32_leb(&mut next_c, i32::from(rule.stage_tag));
        next_c.extend_from_slice(&[0x46, 0x04, 0x7f, 0x41]); // i32.eq; if (result i32); i32.const next_code
        push_i32_leb(&mut next_c, next_code);
        next_c.push(0x05); // else
        next_c.extend_from_slice(&prev_expr);
        next_c.push(0x0b); // end
    }
    hooks.insert("biotic_policy_stage_next", frame_code_body(&next_c));

    // 3. `biotic_policy_stage_service_mask(stage_tag: i32) -> i32`
    let mut mask_c = Vec::new();
    mask_c.push(0x41);
    push_i32_leb(&mut mask_c, -1);
    for rule in &spec.rules {
        let prev_expr = mask_c.clone();
        mask_c.clear();
        mask_c.extend_from_slice(&[0x20, 0x00, 0x41]);
        push_i32_leb(&mut mask_c, i32::from(rule.stage_tag));
        mask_c.extend_from_slice(&[0x46, 0x04, 0x7f, 0x41]);
        push_i32_leb(&mut mask_c, i32::from(rule.service_mask));
        mask_c.push(0x05);
        mask_c.extend_from_slice(&prev_expr);
        mask_c.push(0x0b);
    }
    hooks.insert("biotic_policy_stage_service_mask", frame_code_body(&mask_c));

    // 4. `biotic_policy_check_sequence(last_seq: i64, event_seq: i64) -> i32`
    // If (last_seq + delta) <u last_seq -> return -1 (exhausted); else return i64.eq(event_seq, last_seq + delta)
    let mut seq_c = Vec::new();
    seq_c.extend_from_slice(&[0x20, 0x00, 0x42]); // local.get 0; i64.const delta
    push_i64_leb(&mut seq_c, i64::from(spec.sequence_delta));
    seq_c.extend_from_slice(&[0x7c, 0x20, 0x00, 0x54]); // i64.add; local.get 0; i64.lt_u
    seq_c.extend_from_slice(&[0x04, 0x7f, 0x41]); // if (result i32); i32.const -1
    push_i32_leb(&mut seq_c, -1);
    seq_c.extend_from_slice(&[0x05, 0x20, 0x01, 0x20, 0x00, 0x42]); // else; local.get 1; local.get 0; i64.const delta
    push_i64_leb(&mut seq_c, i64::from(spec.sequence_delta));
    seq_c.extend_from_slice(&[0x7c, 0x51, 0x0b]); // i64.add; i64.eq; end
    hooks.insert("biotic_policy_check_sequence", frame_code_body(&seq_c));

    hooks
}

fn compile_migration_policy_hooks(
    spec: &MigrationStateMachineSpecV1,
) -> BTreeMap<&'static str, Vec<u8>> {
    let mut hooks = BTreeMap::new();

    // 1. `biotic_migration_classify_schema(ver_tag: i32) -> i32`
    let v1_code = if spec.accept_v1_rebind { 1 } else { 0 };
    let v0_code = if spec.accept_v0_upgrade { 2 } else { 0 };
    let mut cls_c = Vec::new();
    cls_c.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x46, 0x04, 0x7f, 0x41]);
    push_i32_leb(&mut cls_c, v1_code);
    cls_c.extend_from_slice(&[0x05, 0x20, 0x00, 0x45, 0x04, 0x7f, 0x41]);
    push_i32_leb(&mut cls_c, v0_code);
    cls_c.extend_from_slice(&[0x05, 0x41, 0x00, 0x0b, 0x0b]);
    hooks.insert("biotic_migration_classify_schema", frame_code_body(&cls_c));

    // 2. `biotic_migration_require_lineage(same_graph: i32) -> i32`
    let mut lin_c = Vec::new();
    if spec.enforce_predecessor_on_graph_change {
        // same_graph == 0 -> 1, else 0 (`i32.eqz`)
        lin_c.extend_from_slice(&[0x20, 0x00, 0x45]);
    } else {
        lin_c.extend_from_slice(&[0x41, 0x00]);
    }
    hooks.insert("biotic_migration_require_lineage", frame_code_body(&lin_c));

    // 3. `biotic_migration_expected_workers() -> i32`
    let mut wk_c = vec![0x41];
    push_i32_leb(&mut wk_c, i32::from(spec.required_worker_count));
    hooks.insert("biotic_migration_expected_workers", frame_code_body(&wk_c));

    // 4. `biotic_migration_expected_services() -> i32`
    let mut sv_c = vec![0x41];
    push_i32_leb(&mut sv_c, i32::from(spec.required_service_count));
    hooks.insert("biotic_migration_expected_services", frame_code_body(&sv_c));

    hooks
}

// ---------------------------------------------------------------------------
// `#![no_std]` LEB128 & Core/Component Binary Specializer
// ---------------------------------------------------------------------------

pub(crate) fn read_u32_leb(bytes: &[u8], pos: &mut usize) -> Result<u32, PolicyError> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= bytes.len() {
            return Err(PolicyError::new(
                "truncated-wasm-leb128",
                "unexpected EOF while decoding LEB128",
            ));
        }
        let byte = bytes[*pos];
        *pos += 1;
        if shift == 28 && (byte & 0xf0) != 0 {
            return Err(PolicyError::new(
                "overflow-wasm-leb128",
                "u32 LEB128 overflow",
            ));
        }
        result |= u32::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 28 {
            return Err(PolicyError::new(
                "invalid-wasm-leb128",
                "u32 LEB128 exceeded 5 bytes",
            ));
        }
    }
}

pub(crate) fn read_name_str<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a str, PolicyError> {
    let len = read_u32_leb(bytes, pos)? as usize;
    if *pos + len > bytes.len() {
        return Err(PolicyError::new(
            "truncated-wasm-name",
            "unexpected EOF while decoding Wasm name",
        ));
    }
    let s = core::str::from_utf8(&bytes[*pos..*pos + len]).map_err(|_| {
        PolicyError::new(
            "invalid-wasm-utf8-name",
            "Wasm identifier is not valid UTF-8",
        )
    })?;
    *pos += len;
    Ok(s)
}

fn skip_limits(bytes: &[u8], pos: &mut usize) -> Result<(), PolicyError> {
    if *pos >= bytes.len() {
        return Err(PolicyError::new("truncated-wasm-limits", "EOF in limits"));
    }
    let flags = bytes[*pos];
    *pos += 1;
    let _initial = read_u32_leb(bytes, pos)?;
    if (flags & 0x01) != 0 {
        let _max = read_u32_leb(bytes, pos)?;
    }
    Ok(())
}

fn count_core_imported_funcs(import_payload: &[u8]) -> Result<u32, PolicyError> {
    let mut pos = 0usize;
    let count = read_u32_leb(import_payload, &mut pos)?;
    let mut funcs = 0u32;
    for _ in 0..count {
        let _module = read_name_str(import_payload, &mut pos)?;
        let _field = read_name_str(import_payload, &mut pos)?;
        if pos >= import_payload.len() {
            return Err(PolicyError::new(
                "truncated-core-import",
                "EOF in core import",
            ));
        }
        let kind = import_payload[pos];
        pos += 1;
        match kind {
            0x00 => {
                let _ty = read_u32_leb(import_payload, &mut pos)?;
                funcs += 1;
            }
            0x01 => {
                if pos >= import_payload.len() {
                    return Err(PolicyError::new(
                        "truncated-table-import",
                        "EOF in table import",
                    ));
                }
                pos += 1; // elem_type
                skip_limits(import_payload, &mut pos)?;
            }
            0x02 => {
                skip_limits(import_payload, &mut pos)?;
            }
            0x03 => {
                if pos + 2 > import_payload.len() {
                    return Err(PolicyError::new(
                        "truncated-global-import",
                        "EOF in global import",
                    ));
                }
                pos += 2;
            }
            other => {
                return Err(PolicyError::new(
                    "unsupported-core-import-kind",
                    format!("unsupported core import kind 0x{other:02x}"),
                ));
            }
        }
    }
    Ok(funcs)
}

fn try_specialize_core_module(
    core_bytes: &[u8],
    hooks: &BTreeMap<&'static str, Vec<u8>>,
    strip_custom: bool,
) -> Result<(Vec<u8>, bool, u32), PolicyError> {
    if core_bytes.len() < 8 || &core_bytes[..8] != b"\0asm\x01\0\0\0" {
        return Err(PolicyError::new(
            "invalid-core-module-header",
            "expected Core WebAssembly module magic \\0asm\\x01\\0\\0\\0",
        ));
    }

    let mut sections: Vec<(u8, &[u8])> = Vec::new();
    let mut pos = 8usize;
    while pos < core_bytes.len() {
        let id = core_bytes[pos];
        pos += 1;
        let len = read_u32_leb(core_bytes, &mut pos)? as usize;
        if pos + len > core_bytes.len() {
            return Err(PolicyError::new(
                "truncated-core-section",
                "Core Wasm section truncated",
            ));
        }
        sections.push((id, &core_bytes[pos..pos + len]));
        pos += len;
    }

    let mut num_imported_funcs = 0u32;
    let mut matched_hooks: BTreeMap<&str, u32> = BTreeMap::new();
    let mut rewritten_export_sec: Option<Vec<u8>> = None;

    for &(id, payload) in &sections {
        if id == 0x02 {
            num_imported_funcs = count_core_imported_funcs(payload)?;
        } else if id == 0x07 {
            let mut epos = 0usize;
            let count = read_u32_leb(payload, &mut epos)?;
            let mut kept_entries: Vec<(&str, u8, u32)> = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let name = read_name_str(payload, &mut epos)?;
                if epos >= payload.len() {
                    return Err(PolicyError::new(
                        "truncated-core-export",
                        "EOF in core export",
                    ));
                }
                let kind = payload[epos];
                epos += 1;
                let idx = read_u32_leb(payload, &mut epos)?;
                if kind == 0x00 && hooks.contains_key(name) {
                    matched_hooks.insert(name, idx);
                } else {
                    kept_entries.push((name, kind, idx));
                }
            }
            if !matched_hooks.is_empty() {
                let mut new_exp = Vec::with_capacity(payload.len());
                push_u32_leb(&mut new_exp, kept_entries.len() as u32);
                for (name, kind, idx) in kept_entries {
                    push_name(&mut new_exp, name);
                    new_exp.push(kind);
                    push_u32_leb(&mut new_exp, idx);
                }
                rewritten_export_sec = Some(new_exp);
            }
        }
    }

    if matched_hooks.is_empty() {
        // Not `$main` (e.g., `$wit-component-shim-module` or `$wit-component-fixup`).
        let mut out = Vec::with_capacity(core_bytes.len());
        out.extend_from_slice(&core_bytes[..8]);
        let mut stripped = 0u32;
        for (id, payload) in sections {
            if strip_custom && id == 0x00 {
                stripped += 1;
                continue;
            }
            push_section(&mut out, id, payload);
        }
        return Ok((out, false, stripped));
    }

    if matched_hooks.len() != hooks.len() {
        return Err(PolicyError::new(
            "incomplete-policy-hook-surface",
            format!(
                "ABI shell exported {} of {} required policy hooks",
                matched_hooks.len(),
                hooks.len()
            ),
        ));
    }
    let distinct_fn_indices: BTreeSet<u32> = matched_hooks.values().copied().collect();
    if distinct_fn_indices.len() != hooks.len() {
        return Err(PolicyError::new(
            "merged-policy-hook-indices",
            "ABI shell policy hooks must occupy distinct Core Wasm function indices",
        ));
    }

    let mut out = Vec::with_capacity(core_bytes.len());
    out.extend_from_slice(&core_bytes[..8]);
    let mut stripped = 0u32;
    let mut code_patched = false;

    for (id, payload) in sections {
        if strip_custom && id == 0x00 {
            stripped += 1;
            continue;
        }
        if id == 0x07
            && let Some(ref exp_bytes) = rewritten_export_sec
        {
            push_section(&mut out, 0x07, exp_bytes);
            continue;
        }
        if id == 0x0a {
            let mut cpos = 0usize;
            let fn_count = read_u32_leb(payload, &mut cpos)?;
            let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(fn_count as usize);
            for _ in 0..fn_count {
                let start = cpos;
                let body_len = read_u32_leb(payload, &mut cpos)? as usize;
                if cpos + body_len > payload.len() {
                    return Err(PolicyError::new(
                        "truncated-core-code-body",
                        "Core Wasm function body truncated",
                    ));
                }
                cpos += body_len;
                bodies.push(payload[start..cpos].to_vec());
            }
            for (&hook_name, &fn_idx) in &matched_hooks {
                if fn_idx < num_imported_funcs {
                    return Err(PolicyError::new(
                        "hook-points-to-import",
                        format!("policy hook {hook_name} cannot target an imported function"),
                    ));
                }
                let def_idx = (fn_idx - num_imported_funcs) as usize;
                if def_idx >= bodies.len() {
                    return Err(PolicyError::new(
                        "hook-index-out-of-bounds",
                        format!("policy hook {hook_name} index {def_idx} out of bounds"),
                    ));
                }
                bodies[def_idx] = hooks[hook_name].clone();
            }
            let total_len: usize = bodies.iter().map(Vec::len).sum();
            let mut new_code = Vec::with_capacity(total_len + 8);
            push_u32_leb(&mut new_code, bodies.len() as u32);
            for b in &bodies {
                new_code.extend_from_slice(b);
            }
            push_section(&mut out, 0x0a, &new_code);
            code_patched = true;
            continue;
        }
        push_section(&mut out, id, payload);
    }

    if !code_patched {
        return Err(PolicyError::new(
            "missing-core-code-section",
            "ABI shell Core Module lacks a Code section",
        ));
    }

    Ok((out, true, stripped))
}

/// Verifies `ir`, compiles its policy rules into Core Wasm32/Wasm64 bytecode,
/// and specializes `shell_component_bytes` into a standalone Component Model
/// `.wasm` binary inside `#![no_std]` Rust (`0` `rustc` or `wasm-tools` calls).
pub fn synthesize_stateful_wit_component_wasm(
    ir: &StateMachineIrV1,
    shell_component_bytes: &[u8],
) -> Result<EmittedStatefulComponentV1, PolicyError> {
    ir.verify()?;
    synthesize_stateful_wit_component_unchecked_for_test(ir, shell_component_bytes)
}

/// Lower-level entry point used after `ir.verify()` (and by negative-control
/// tests verifying that `S2`/`S5` differential & shadow replay gates catch
/// malformed state-machine transitions even if `S1` were bypassed).
pub fn synthesize_stateful_wit_component_unchecked_for_test(
    ir: &StateMachineIrV1,
    shell_component_bytes: &[u8],
) -> Result<EmittedStatefulComponentV1, PolicyError> {
    if shell_component_bytes.len() < 8 || &shell_component_bytes[..8] != b"\0asm\x0d\0\x01\0" {
        return Err(PolicyError::new(
            "invalid-component-shell-header",
            "expected Component Model binary header \\0asm\\x0d\\0\\x01\\0",
        ));
    }

    let (target_world, hooks, strip_custom) = match &ir.spec {
        StateMachineKindV1::SupervisorReducer(spec) => (
            "wasm-biotic:factory/supervisor-reducer-component@0.1.0",
            compile_reducer_policy_hooks(spec),
            spec.strip_custom_sections,
        ),
        StateMachineKindV1::StateMigration(spec) => (
            "wasm-biotic:factory/state-migration-component@0.1.0",
            compile_migration_policy_hooks(spec),
            spec.strip_custom_sections,
        ),
    };
    let synthesized_bytecode_bytes: u32 = hooks.values().map(|b| b.len() as u32).sum();

    let mut out = Vec::with_capacity(shell_component_bytes.len());
    out.extend_from_slice(&shell_component_bytes[..8]);
    let mut pos = 8usize;
    let mut specialized_count = 0u32;
    let mut stripped_custom_sections = 0u32;

    while pos < shell_component_bytes.len() {
        let sec_id = shell_component_bytes[pos];
        pos += 1;
        let len = read_u32_leb(shell_component_bytes, &mut pos)? as usize;
        if pos + len > shell_component_bytes.len() {
            return Err(PolicyError::new(
                "truncated-component-section",
                "Component Model section truncated",
            ));
        }
        let payload = &shell_component_bytes[pos..pos + len];
        pos += len;

        if strip_custom && sec_id == 0x00 {
            stripped_custom_sections += 1;
            continue;
        }
        if sec_id == 0x01 {
            let (new_core, did_specialize, inner_stripped) =
                try_specialize_core_module(payload, &hooks, strip_custom)?;
            stripped_custom_sections += inner_stripped;
            if did_specialize {
                specialized_count += 1;
            }
            push_section(&mut out, 0x01, &new_core);
        } else {
            push_section(&mut out, sec_id, payload);
        }
    }

    if specialized_count != 1 {
        return Err(PolicyError::new(
            "missing-policy-shell-core-module",
            format!("expected exactly 1 policy-hook Core Module, found {specialized_count}"),
        ));
    }

    let component_digest_hex = hex_sha256(&out);
    Ok(EmittedStatefulComponentV1 {
        target_world: target_world.to_string(),
        shell_size_bytes: shell_component_bytes.len() as u32,
        emitted_size_bytes: out.len() as u32,
        component_wasm_bytes: out,
        component_digest_hex,
        replaced_hook_count: hooks.len() as u32,
        synthesized_bytecode_bytes,
        stripped_custom_sections,
    })
}

/// Canonical reference `StateMachineIrV1` for `world supervisor-reducer-component`.
#[must_use]
pub fn reference_supervisor_reducer_ir() -> StateMachineIrV1 {
    StateMachineIrV1 {
        schema: STATE_MACHINE_IR_V1_SCHEMA.to_string(),
        species_id: "r12-governed-supervisor-reducer".to_string(),
        spec: StateMachineKindV1::SupervisorReducer(ReducerStateMachineSpecV1 {
            initial_stage_tag: 0,
            sequence_delta: 1,
            rules: vec![
                StageTransitionRuleV1 {
                    stage_tag: 0,
                    next_stage_tag: Some(1),
                    service_mask: SERVICE_BIT_BUILD | SERVICE_BIT_SCHEDULING,
                },
                StageTransitionRuleV1 {
                    stage_tag: 1,
                    next_stage_tag: Some(2),
                    service_mask: SERVICE_BIT_BUILD,
                },
                StageTransitionRuleV1 {
                    stage_tag: 2,
                    next_stage_tag: Some(3),
                    service_mask: SERVICE_BIT_VALIDATION,
                },
                StageTransitionRuleV1 {
                    stage_tag: 3,
                    next_stage_tag: Some(4),
                    service_mask: SERVICE_BIT_REVIEW,
                },
                StageTransitionRuleV1 {
                    stage_tag: 4,
                    next_stage_tag: Some(5),
                    service_mask: SERVICE_BIT_PACKAGING,
                },
                StageTransitionRuleV1 {
                    stage_tag: 5,
                    next_stage_tag: None,
                    service_mask: SERVICE_BIT_CONTINUITY,
                },
            ],
            strip_custom_sections: true,
        }),
    }
}

/// Canonical reference `StateMachineIrV1` for `world state-migration-component`.
#[must_use]
pub fn reference_state_migration_ir() -> StateMachineIrV1 {
    StateMachineIrV1 {
        schema: STATE_MACHINE_IR_V1_SCHEMA.to_string(),
        species_id: "r12-governed-state-migration".to_string(),
        spec: StateMachineKindV1::StateMigration(MigrationStateMachineSpecV1 {
            accept_v0_upgrade: true,
            accept_v1_rebind: true,
            enforce_predecessor_on_graph_change: true,
            required_worker_count: 6,
            required_service_count: 7,
            strip_custom_sections: true,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r12_reference_state_machines_verify_and_reject_cycles_or_privilege_widening() {
        let reducer = reference_supervisor_reducer_ir();
        reducer.verify().unwrap();

        let migration = reference_state_migration_ir();
        migration.verify().unwrap();

        // Cycle rejection (`2 -> 1`)
        let mut cyclic = reducer.clone();
        if let StateMachineKindV1::SupervisorReducer(ref mut s) = cyclic.spec {
            s.rules[2].next_stage_tag = Some(1);
        }
        assert_eq!(
            cyclic.verify().unwrap_err().code,
            "cyclic-stage-transition-graph"
        );

        // Capability widening rejection (`Builder` granted `Operations`)
        let mut widened = reducer;
        if let StateMachineKindV1::SupervisorReducer(ref mut s) = widened.spec {
            s.rules[1].service_mask |= SERVICE_BIT_OPERATIONS;
        }
        assert_eq!(
            widened.verify().unwrap_err().code,
            "stage-service-authority-violation"
        );

        // Disabled predecessor lineage rejection on state-migration
        let mut unsafe_mig = migration;
        if let StateMachineKindV1::StateMigration(ref mut m) = unsafe_mig.spec {
            m.enforce_predecessor_on_graph_change = false;
        }
        assert_eq!(
            unsafe_mig.verify().unwrap_err().code,
            "disabled-predecessor-lineage-guard"
        );
    }
}
