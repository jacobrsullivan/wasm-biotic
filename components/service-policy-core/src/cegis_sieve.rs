#![forbid(unsafe_code)]

//! R14–R15 Pure `#![no_std]` 5-Stage CEGIS Verification Sieve, Holdout Redaction
//! Membrane, and `GenomeIrV2` Macromolecule Library Compressor (`LibrarySnapshotV2`).

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{
    PolicyError,
    canonical_codegen::{
        ByteFoldModeV2, CanonicalTaskEvalOutcomeV2, CanonicalTaskInputV2,
        EmittedCanonicalComponentV2, GENOME_IR_V2_SCHEMA, GenomeIrV2, GuardCheckV2, IrOpV2,
        IrTypeV2, LIBRARY_SNAPSHOT_V2_SCHEMA, LibrarySnapshotV2, MacromoleculeDefV2,
        OutputActionV2, TargetWorldV2, compile_genome_ir_v2_to_component_wasm, eval_genome_ir_v2,
    },
    hex_sha256,
};

pub const HOLDOUT_SUITE_V2_SCHEMA: &str = "wasm-biotic.holdout-suite.v2";
pub const CEGIS_SIEVE_VERDICT_V2_SCHEMA: &str = "wasm-biotic.cegis-sieve-verdict.v2";
pub const EPOCH_COMPRESSION_REQUEST_V2_SCHEMA: &str = "wasm-biotic.epoch-compression-request.v2";
pub const EPOCH_COMPRESSION_RESULT_V2_SCHEMA: &str = "wasm-biotic.epoch-compression-result.v2";

/// One input/output test vector for Canonical ABI `component-task` verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalTestCaseV2 {
    pub case_id: String,
    pub input: CanonicalTaskInputV2,
    pub expected: CanonicalTaskEvalOutcomeV2,
}

/// Sealed holdout test suite resolved exclusively inside `validation-service`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldoutSuiteV2 {
    pub schema: String,
    pub species_id: String,
    pub cases: Vec<CanonicalTestCaseV2>,
}

/// Physical Pareto resource ceilings enforced at Stage `S4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalParetoBudgetV2 {
    pub max_wasm_bytes: u32,
    pub max_memory_pages: u32,
    pub max_estimated_fuel: u64,
    pub max_ir_nodes: u32,
}

/// Sanitized feedback safe to return across the proposer capability boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedCegisFeedbackV2 {
    pub failed_stage: String,
    pub error_code: String,
    pub holdout_redacted: bool,
    pub sanitized_diagnostic: String,
}

/// Complete verdict of the 5-stage `#![no_std]` CEGIS verification sieve (`S1`..`S5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CegisSieveVerdictV2 {
    pub schema: String,
    pub accepted: bool,
    pub s1_static_typecheck_passed: bool,
    pub s2_public_and_metamorphic_passed: bool,
    pub s3_holdout_passed: bool,
    pub s4_pareto_budget_passed: bool,
    pub s5_shadow_replay_passed: bool,
    pub public_cases_passed: u32,
    pub public_cases_total: u32,
    pub holdout_cases_passed: u32,
    pub holdout_cases_total: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emitted_component_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emitted_wasm_size_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_instruction_fuel: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feedback: Option<RedactedCegisFeedbackV2>,
}

fn check_metamorphic_properties_v2(
    genome: &GenomeIrV2,
    library: &LibrarySnapshotV2,
) -> Result<(), String> {
    match genome.target_world {
        TargetWorldV2::AdmittedToolComponent => {
            // Property 1: Any species declaring an `IsValidUtf8` guard MUST reject malformed UTF-8 fail-closed!
            let has_utf8_op = genome
                .nodes
                .iter()
                .any(|op| matches!(op, IrOpV2::IsValidUtf8 { .. }));
            if has_utf8_op {
                let bad = vec![0x7b, 0xff, 0xfe, 0x7d];
                let out = eval_genome_ir_v2(
                    genome,
                    library,
                    &CanonicalTaskInputV2 {
                        content_digest_hex: hex_sha256(&bad),
                        size_bytes: 4,
                        media_type: "application/json".to_string(),
                        payload_bytes: Some(bad),
                    },
                )
                .map_err(|e| format!("metamorphic eval error: {}", e.message))?;
                if matches!(out, CanonicalTaskEvalOutcomeV2::OkBlob { .. }) {
                    return Err(
                        "metamorphic property failed: malformed UTF-8 [0x7b,0xff,0xfe,0x7d] was accepted instead of rejected"
                            .to_string(),
                    );
                }
            }
        }
        TargetWorldV2::PureZeroImportTaskComponent => {
            // Property 2: Pure zero-import router must reject 0-byte empty envelopes fail-closed!
            let out = eval_genome_ir_v2(
                genome,
                library,
                &CanonicalTaskInputV2 {
                    content_digest_hex: "0".repeat(64),
                    size_bytes: 0,
                    media_type: "application/json".to_string(),
                    payload_bytes: None,
                },
            )
            .map_err(|e| format!("metamorphic eval error: {}", e.message))?;
            if matches!(out, CanonicalTaskEvalOutcomeV2::OkBlob { .. }) {
                return Err(
                    "metamorphic property failed: size_bytes=0 envelope was accepted by pure router"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

/// Runs the 5-stage `#![no_std]` verification sieve over raw untrusted candidate
/// JSON bytes proposed by an external LLM or internal mutator.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_candidate_sieve_v2<H>(
    expected_species_id: &str,
    expected_world: TargetWorldV2,
    candidate_genome_json: &[u8],
    library: &LibrarySnapshotV2,
    public_cases: &[CanonicalTestCaseV2],
    holdout_suite_digest_hex: &str,
    mut holdout_resolver: H,
    budget: PhysicalParetoBudgetV2,
    shadow_replay_oracle: impl FnOnce(&GenomeIrV2, &EmittedCanonicalComponentV2) -> Result<(), String>,
) -> Result<
    (
        CegisSieveVerdictV2,
        Option<(GenomeIrV2, EmittedCanonicalComponentV2)>,
    ),
    PolicyError,
>
where
    H: FnMut(&str) -> Result<Vec<u8>, PolicyError>,
{
    let make_reject = |s1: bool,
                       s2: bool,
                       s3: bool,
                       s4: bool,
                       pub_pass: u32,
                       hold_pass: u32,
                       hold_tot: u32,
                       emitted: Option<&EmittedCanonicalComponentV2>,
                       stage: &str,
                       code: &str,
                       redacted: bool,
                       diag: String|
     -> CegisSieveVerdictV2 {
        CegisSieveVerdictV2 {
            schema: CEGIS_SIEVE_VERDICT_V2_SCHEMA.to_string(),
            accepted: false,
            s1_static_typecheck_passed: s1,
            s2_public_and_metamorphic_passed: s2,
            s3_holdout_passed: s3,
            s4_pareto_budget_passed: s4,
            s5_shadow_replay_passed: false,
            public_cases_passed: pub_pass,
            public_cases_total: public_cases.len() as u32,
            holdout_cases_passed: hold_pass,
            holdout_cases_total: hold_tot,
            emitted_component_digest_hex: emitted.map(|e| e.component_digest_hex.clone()),
            emitted_wasm_size_bytes: emitted.map(|e| e.component_wasm_bytes.len() as u32),
            estimated_instruction_fuel: emitted.map(|e| e.estimated_instruction_fuel),
            feedback: Some(RedactedCegisFeedbackV2 {
                failed_stage: stage.to_string(),
                error_code: code.to_string(),
                holdout_redacted: redacted,
                sanitized_diagnostic: diag,
            }),
        }
    };

    // ---------------- Stage S1: Schema, Totality & Canonical ABI Codegen ----------------
    let genome: GenomeIrV2 = match serde_json::from_slice(candidate_genome_json) {
        Ok(g) => g,
        Err(e) => {
            return Ok((
                make_reject(
                    false,
                    false,
                    false,
                    false,
                    0,
                    0,
                    0,
                    None,
                    "S1-static-typecheck",
                    "s1-invalid-genome-ir-v2-json",
                    false,
                    format!("candidate JSON failed strict GenomeIrV2 schema parse: {e}"),
                ),
                None,
            ));
        }
    };
    if genome.species_id != expected_species_id || genome.target_world != expected_world {
        return Ok((
            make_reject(
                false,
                false,
                false,
                false,
                0,
                0,
                0,
                None,
                "S1-static-typecheck",
                "s1-species-or-world-mismatch",
                false,
                format!(
                    "expected species={} world={}, got species={} world={}",
                    expected_species_id,
                    expected_world.as_str(),
                    genome.species_id,
                    genome.target_world.as_str()
                ),
            ),
            None,
        ));
    }
    let emitted = match compile_genome_ir_v2_to_component_wasm(&genome, library) {
        Ok(em) => em,
        Err(err) => {
            return Ok((
                make_reject(
                    false,
                    false,
                    false,
                    false,
                    0,
                    0,
                    0,
                    None,
                    "S1-static-typecheck",
                    err.code,
                    false,
                    format!(
                        "S1 static validation failed ({}): {}",
                        err.code, err.message
                    ),
                ),
                None,
            ));
        }
    };

    // ---------------- Stage S2: Public Vectors & Metamorphic Properties ----------------
    let mut pub_passed = 0u32;
    for case in public_cases {
        let actual = eval_genome_ir_v2(&genome, library, &case.input)?;
        if actual != case.expected {
            return Ok((
                make_reject(
                    true,
                    false,
                    false,
                    false,
                    pub_passed,
                    0,
                    0,
                    Some(&emitted),
                    "S2-public-counterexample",
                    "s2-public-vector-mismatch",
                    false,
                    format!(
                        "public case '{}' mismatched: expected {:?}, got {:?}",
                        case.case_id, case.expected, actual
                    ),
                ),
                None,
            ));
        }
        pub_passed += 1;
    }
    if let Err(meta_diag) = check_metamorphic_properties_v2(&genome, library) {
        return Ok((
            make_reject(
                true,
                false,
                false,
                false,
                pub_passed,
                0,
                0,
                Some(&emitted),
                "S2-metamorphic-property",
                "s2-metamorphic-property-violation",
                false,
                meta_diag,
            ),
            None,
        ));
    }

    // ---------------- Stage S3: Capability-Walled Holdout Suite (REDACTED!) ----------------
    let holdout_bytes = holdout_resolver(holdout_suite_digest_hex)?;
    if hex_sha256(&holdout_bytes) != holdout_suite_digest_hex {
        return Err(PolicyError::new(
            "holdout-suite-digest-mismatch",
            "resolved holdout suite bytes do not match precommitted digest",
        ));
    }
    let holdout_suite: HoldoutSuiteV2 = serde_json::from_slice(&holdout_bytes).map_err(|e| {
        PolicyError::new(
            "invalid-holdout-suite-v2",
            format!("cannot decode HoldoutSuiteV2: {e}"),
        )
    })?;
    if holdout_suite.schema != HOLDOUT_SUITE_V2_SCHEMA
        || holdout_suite.species_id != expected_species_id
        || holdout_suite.cases.is_empty()
    {
        return Err(PolicyError::new(
            "invalid-holdout-suite-binding",
            "HoldoutSuiteV2 schema/species mismatch or empty cases",
        ));
    }
    let holdout_total = holdout_suite.cases.len() as u32;
    let mut holdout_passed = 0u32;
    for case in &holdout_suite.cases {
        let actual = eval_genome_ir_v2(&genome, library, &case.input)?;
        if actual != case.expected {
            // HARD CAPABILITY REDACTION WALL: return coarse boolean code ONLY, zero holdout bytes!
            return Ok((
                make_reject(
                    true,
                    true,
                    false,
                    false,
                    pub_passed,
                    holdout_passed,
                    holdout_total,
                    Some(&emitted),
                    "S3-holdout-gate",
                    "holdout-suite-regression",
                    true,
                    "holdout-suite-regression".to_string(),
                ),
                None,
            ));
        }
        holdout_passed += 1;
    }

    // ---------------- Stage S4: Physical Cost & Wasmtime Pareto Gate ----------------
    let wasm_len = emitted.component_wasm_bytes.len() as u32;
    if wasm_len > budget.max_wasm_bytes
        || emitted.linear_memory_pages > budget.max_memory_pages
        || emitted.estimated_instruction_fuel > budget.max_estimated_fuel
        || emitted.ir_node_count > budget.max_ir_nodes
    {
        return Ok((
            make_reject(
                true,
                true,
                true,
                false,
                pub_passed,
                holdout_passed,
                holdout_total,
                Some(&emitted),
                "S4-pareto-budget",
                "s4-pareto-budget-exceeded",
                false,
                format!(
                    "physical cost exceeded budget: bytes={wasm_len}/{}, fuel={}/{}, nodes={}/{}",
                    budget.max_wasm_bytes,
                    emitted.estimated_instruction_fuel,
                    budget.max_estimated_fuel,
                    emitted.ir_node_count,
                    budget.max_ir_nodes
                ),
            ),
            None,
        ));
    }

    // ---------------- Stage S5: Shadow Historical Journal Replay ----------------
    if let Err(shadow_err) = shadow_replay_oracle(&genome, &emitted) {
        return Ok((
            make_reject(
                true,
                true,
                true,
                true,
                pub_passed,
                holdout_passed,
                holdout_total,
                Some(&emitted),
                "S5-shadow-replay",
                "s5-shadow-replay-regression",
                false,
                shadow_err,
            ),
            None,
        ));
    }

    Ok((
        CegisSieveVerdictV2 {
            schema: CEGIS_SIEVE_VERDICT_V2_SCHEMA.to_string(),
            accepted: true,
            s1_static_typecheck_passed: true,
            s2_public_and_metamorphic_passed: true,
            s3_holdout_passed: true,
            s4_pareto_budget_passed: true,
            s5_shadow_replay_passed: true,
            public_cases_passed: pub_passed,
            public_cases_total: public_cases.len() as u32,
            holdout_cases_passed: holdout_passed,
            holdout_cases_total: holdout_total,
            emitted_component_digest_hex: Some(emitted.component_digest_hex.clone()),
            emitted_wasm_size_bytes: Some(wasm_len),
            estimated_instruction_fuel: Some(emitted.estimated_instruction_fuel),
            feedback: None,
        },
        Some((genome, emitted)),
    ))
}

// ---------------------------------------------------------------------------
// R15 Rich `GenomeIrV2` Macromolecule Library Compression (`LibrarySnapshotV2`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochCompressionRequestV2 {
    pub schema: String,
    pub epoch_from: u32,
    pub epoch_to: u32,
    pub max_macros_quota: u32,
    pub previous_library: LibrarySnapshotV2,
    pub accepted_archive: Vec<GenomeIrV2>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotedMotifV2Report {
    pub macro_id: String,
    pub tier: String,
    pub arity: u8,
    pub occurrence_count: u32,
    pub nodes_saved_per_use: u32,
    pub lilo_signature: String,
    pub lilo_doc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochCompressionResultV2 {
    pub schema: String,
    pub epoch_from: u32,
    pub epoch_to: u32,
    pub next_library: LibrarySnapshotV2,
    pub next_library_digest_hex: String,
    pub newly_promoted: Vec<PromotedMotifV2Report>,
    pub lilo_prompt_summaries: Vec<String>,
    pub archive_nodes_before: u32,
    pub archive_nodes_after: u32,
    pub semantic_equivalence_verified: bool,
}

fn canonical_structural_motifs(
    epoch_to: u32,
    prev: &LibrarySnapshotV2,
) -> Vec<(MacromoleculeDefV2, u32)> {
    let mut candidates = Vec::new();

    // Motif 1 (Epoch >= 1 Molecule): `mol_utf8_json_frame(payload: slice) -> i32`
    // Replaces `IsValidUtf8(p) + FoldBytesBounded(p, JsonBraceBalance) + ConstI32(0) + EqI32 + LogicAnd` (5 ops -> 1 MacroCallV2!)
    candidates.push((
        MacromoleculeDefV2 {
            macro_id: "mol_utf8_json_frame".to_string(),
            tier: "molecule".to_string(),
            param_types: vec![IrTypeV2::Slice],
            return_type: IrTypeV2::I32,
            lilo_signature: "mol_utf8_json_frame(payload: slice) -> i32".to_string(),
            lilo_doc: "Validates strict RFC 3629 UTF-8 encoding AND balanced JSON braces/quotes in one bounded scan.".to_string(),
            nodes: vec![
                IrOpV2::MacroArgSlice { index: 0 },
                IrOpV2::IsValidUtf8 { src: 0 },
                IrOpV2::FoldBytesBounded {
                    src: 0,
                    init: 0,
                    max_steps: 2048,
                    mode: ByteFoldModeV2::JsonBraceBalance,
                },
                IrOpV2::ConstI32 { value: 0 },
                IrOpV2::EqI32 { lhs: 2, rhs: 3 },
                IrOpV2::LogicAnd { lhs: 1, rhs: 4 },
            ],
            output_node: 5,
        },
        4,
    ));

    // Motif 2 (Epoch >= 1 Molecule): `mol_clamp_pct_ascii(val: i32) -> slice`
    // Replaces `ConstI32(0) + ConstI32(100) + ClampI32(val, 0, 100) + FormatI32` (4 ops -> 1 MacroCallV2!)
    candidates.push((
        MacromoleculeDefV2 {
            macro_id: "mol_clamp_pct_ascii".to_string(),
            tier: "molecule".to_string(),
            param_types: vec![IrTypeV2::I32],
            return_type: IrTypeV2::Slice,
            lilo_signature: "mol_clamp_pct_ascii(raw_score: i32) -> slice".to_string(),
            lilo_doc: "Clamps an integer score into [0, 100] and formats it as arena-allocated decimal ASCII.".to_string(),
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
        },
        3,
    ));

    // Motif 3 (Epoch >= 2 Macromolecule composing `mol_clamp_pct_ascii`!):
    // `macro_json_priority_badge(payload: slice) -> slice`
    if epoch_to >= 2
        && prev
            .macros
            .iter()
            .any(|m| m.macro_id == "mol_clamp_pct_ascii")
    {
        candidates.push((
            MacromoleculeDefV2 {
                macro_id: "macro_json_priority_badge".to_string(),
                tier: "macromolecule".to_string(),
                param_types: vec![IrTypeV2::Slice],
                return_type: IrTypeV2::Slice,
                lilo_signature: "macro_json_priority_badge(json_payload: slice) -> slice".to_string(),
                lilo_doc: "Extracts JSON integer field 'priority' (default 50) and formats its [0,100]-clamped ASCII representation via mol_clamp_pct_ascii.".to_string(),
                nodes: vec![
                    IrOpV2::MacroArgSlice { index: 0 },
                    IrOpV2::JsonGetI32 {
                        src: 0,
                        key: "priority".to_string(),
                        default_value: 50,
                    },
                    IrOpV2::MacroCallV2 {
                        macro_id: "mol_clamp_pct_ascii".to_string(),
                        args: vec![1],
                    },
                ],
                output_node: 2,
            },
            4,
        ));
    }

    // Motif 4 (Epoch >= 3 Macromolecule): `macro_size_window_64k(size_bytes: i32) -> i32`
    if epoch_to >= 3 {
        candidates.push((
            MacromoleculeDefV2 {
                macro_id: "macro_size_window_64k".to_string(),
                tier: "macromolecule".to_string(),
                param_types: vec![IrTypeV2::I32],
                return_type: IrTypeV2::I32,
                lilo_signature: "macro_size_window_64k(size_i32: i32) -> i32".to_string(),
                lilo_doc: "Checks 1 <= size_i32 <= 65536 bounded envelope admission window."
                    .to_string(),
                nodes: vec![
                    IrOpV2::MacroArgI32 { index: 0 },
                    IrOpV2::ConstI32 { value: 1 },
                    IrOpV2::ConstI32 { value: 65536 },
                    IrOpV2::LeI32 { lhs: 1, rhs: 0 },
                    IrOpV2::LeI32 { lhs: 0, rhs: 2 },
                    IrOpV2::LogicAnd { lhs: 3, rhs: 4 },
                ],
                output_node: 5,
            },
            4,
        ));
    }

    candidates
}

/// Folds matching multi-node patterns in `genome` into `MacroCallV2` invocations
/// from `library` and eliminates resulting dead intermediate SSA nodes.
pub fn fold_library_macromolecules_v2(
    genome: &GenomeIrV2,
    library: &LibrarySnapshotV2,
) -> Result<GenomeIrV2, PolicyError> {
    genome.validate(library)?;
    let available: BTreeMap<&str, &MacromoleculeDefV2> = library
        .macros
        .iter()
        .map(|m| (m.macro_id.as_str(), m))
        .collect();
    if available.is_empty() {
        return Ok(genome.clone());
    }

    let mut nodes = genome.nodes.clone();
    let mut guards = genome.guards.clone();

    // Pattern 1: `macro_json_priority_badge` (`JsonGetI32("priority", 50)` -> `ClampI32(0,100)+FormatI32` or `MacroCallV2("mol_clamp_pct_ascii")`)
    if available.contains_key("macro_json_priority_badge") {
        for idx in 0..nodes.len() {
            let matched_src = match &nodes[idx] {
                IrOpV2::MacroCallV2 { macro_id, args }
                    if macro_id == "mol_clamp_pct_ascii" && args.len() == 1 =>
                {
                    match &nodes[usize::from(args[0])] {
                        IrOpV2::JsonGetI32 {
                            src,
                            key,
                            default_value: 50,
                        } if key == "priority" => Some(*src),
                        _ => None,
                    }
                }
                IrOpV2::FormatI32 { val } => match &nodes[usize::from(*val)] {
                    IrOpV2::ClampI32 { val: cv, lo, hi } => match (
                        &nodes[usize::from(*cv)],
                        &nodes[usize::from(*lo)],
                        &nodes[usize::from(*hi)],
                    ) {
                        (
                            IrOpV2::JsonGetI32 {
                                src,
                                key,
                                default_value: 50,
                            },
                            IrOpV2::ConstI32 { value: 0 },
                            IrOpV2::ConstI32 { value: 100 },
                        ) if key == "priority" => Some(*src),
                        _ => None,
                    },
                    _ => None,
                },
                _ => None,
            };
            if let Some(payload_src) = matched_src {
                nodes[idx] = IrOpV2::MacroCallV2 {
                    macro_id: "macro_json_priority_badge".to_string(),
                    args: vec![payload_src],
                };
            }
        }
    }

    // Pattern 2: `mol_clamp_pct_ascii` (`FormatI32(ClampI32(x, Const(0), Const(100)))`)
    if available.contains_key("mol_clamp_pct_ascii") {
        for idx in 0..nodes.len() {
            let matched_val = if let IrOpV2::FormatI32 { val } = &nodes[idx] {
                if let IrOpV2::ClampI32 { val: cv, lo, hi } = &nodes[usize::from(*val)] {
                    match (&nodes[usize::from(*lo)], &nodes[usize::from(*hi)]) {
                        (IrOpV2::ConstI32 { value: 0 }, IrOpV2::ConstI32 { value: 100 }) => {
                            Some(*cv)
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(raw_val) = matched_val {
                nodes[idx] = IrOpV2::MacroCallV2 {
                    macro_id: "mol_clamp_pct_ascii".to_string(),
                    args: vec![raw_val],
                };
            }
        }
    }

    // Pattern 3: `mol_utf8_json_frame` (coalesces adjacent `IsValidUtf8(p)` + `EqI32(FoldBytesBounded(p, JsonBraceBalance), 0)` guards!)
    if available.contains_key("mol_utf8_json_frame") {
        let mut utf8_guard_pos = None;
        let mut brace_guard_pos = None;
        let mut shared_src = None;
        for (gi, g) in guards.iter().enumerate() {
            if let IrOpV2::IsValidUtf8 { src } = &nodes[usize::from(g.cond_node)] {
                utf8_guard_pos = Some(gi);
                shared_src = Some(*src);
            }
        }
        if let Some(p_src) = shared_src {
            for (gi, g) in guards.iter().enumerate() {
                if let IrOpV2::EqI32 { lhs, rhs } = &nodes[usize::from(g.cond_node)]
                    && matches!(
                        &nodes[usize::from(*lhs)],
                        IrOpV2::FoldBytesBounded {
                            src,
                            init: 0,
                            max_steps: 2048,
                            mode: ByteFoldModeV2::JsonBraceBalance
                        } if *src == p_src
                    )
                    && matches!(&nodes[usize::from(*rhs)], IrOpV2::ConstI32 { value: 0 })
                {
                    brace_guard_pos = Some(gi);
                }
            }
            if let (Some(ug), Some(bg)) = (utf8_guard_pos, brace_guard_pos)
                && ug != bg
            {
                let call_idx = nodes.len() as u16;
                nodes.push(IrOpV2::MacroCallV2 {
                    macro_id: "mol_utf8_json_frame".to_string(),
                    args: vec![p_src],
                });
                guards[ug].cond_node = call_idx;
                guards.remove(bg);
            }
        }
    }

    // Pattern 4: `macro_size_window_64k` (`LogicAnd(LeI32(1, sz), LeI32(sz, 65536))`)
    if available.contains_key("macro_size_window_64k") {
        for idx in 0..nodes.len() {
            let matched_sz = if let IrOpV2::LogicAnd { lhs, rhs } = &nodes[idx] {
                match (&nodes[usize::from(*lhs)], &nodes[usize::from(*rhs)]) {
                    (IrOpV2::LeI32 { lhs: c1, rhs: s1 }, IrOpV2::LeI32 { lhs: s2, rhs: c64 })
                        if s1 == s2
                            && matches!(nodes[usize::from(*c1)], IrOpV2::ConstI32 { value: 1 })
                            && matches!(
                                nodes[usize::from(*c64)],
                                IrOpV2::ConstI32 { value: 65536 }
                            ) =>
                    {
                        Some(*s1)
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some(sz_node) = matched_sz {
                nodes[idx] = IrOpV2::MacroCallV2 {
                    macro_id: "macro_size_window_64k".to_string(),
                    args: vec![sz_node],
                };
            }
        }
    }

    // Dead-node elimination pass over `nodes`.
    let candidate = dce_genome_ir_v2(&GenomeIrV2 {
        schema: GENOME_IR_V2_SCHEMA.to_string(),
        species_id: genome.species_id.clone(),
        target_world: genome.target_world,
        nodes,
        guards,
        output: genome.output.clone(),
    });
    candidate.validate(library)?;
    Ok(candidate)
}

fn dce_genome_ir_v2(genome: &GenomeIrV2) -> GenomeIrV2 {
    let mut live = vec![false; genome.nodes.len()];
    for g in &genome.guards {
        live[usize::from(g.cond_node)] = true;
    }
    match &genome.output {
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
    for idx in (0..genome.nodes.len()).rev() {
        if !live[idx] {
            continue;
        }
        for c in ir_op_children(&genome.nodes[idx]) {
            live[usize::from(c)] = true;
        }
    }
    let mut out_nodes = Vec::new();
    let mut map = vec![0u16; genome.nodes.len()];
    for (old, op) in genome.nodes.iter().enumerate() {
        if live[old] {
            let new_i = out_nodes.len() as u16;
            map[old] = new_i;
            out_nodes.push(remap_children_v2(op, |c| map[usize::from(c)]));
        }
    }
    GenomeIrV2 {
        schema: genome.schema.clone(),
        species_id: genome.species_id.clone(),
        target_world: genome.target_world,
        nodes: out_nodes,
        guards: genome
            .guards
            .iter()
            .map(|g| GuardCheckV2 {
                cond_node: map[usize::from(g.cond_node)],
                error_code: g.error_code.clone(),
                error_message: g.error_message.clone(),
            })
            .collect(),
        output: match &genome.output {
            OutputActionV2::PutBlob {
                media_type_node,
                payload_node,
            } => OutputActionV2::PutBlob {
                media_type_node: map[usize::from(*media_type_node)],
                payload_node: map[usize::from(*payload_node)],
            },
            OutputActionV2::PureBlobRef {
                digest_hex_node,
                size_node,
                media_type_node,
            } => OutputActionV2::PureBlobRef {
                digest_hex_node: map[usize::from(*digest_hex_node)],
                size_node: map[usize::from(*size_node)],
                media_type_node: map[usize::from(*media_type_node)],
            },
        },
    }
}

fn ir_op_children(op: &IrOpV2) -> Vec<u16> {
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

fn remap_children_v2(op: &IrOpV2, mut f: impl FnMut(u16) -> u16) -> IrOpV2 {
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

/// Compresses an epoch archive of accepted `GenomeIrV2` programs into the next
/// `LibrarySnapshotV2`, verifying semantic equivalence across probe inputs.
pub fn compress_epoch_archive_v2(
    req: &EpochCompressionRequestV2,
) -> Result<EpochCompressionResultV2, PolicyError> {
    if req.schema != EPOCH_COMPRESSION_REQUEST_V2_SCHEMA {
        return Err(PolicyError::new(
            "unsupported-epoch-compression-v2-schema",
            format!("expected {EPOCH_COMPRESSION_REQUEST_V2_SCHEMA}"),
        ));
    }
    if req.epoch_to != req.epoch_from.saturating_add(1) {
        return Err(PolicyError::new(
            "non-sequential-epoch-v2",
            "epoch_to must equal epoch_from + 1",
        ));
    }
    req.previous_library.validate()?;
    for g in &req.accepted_archive {
        g.validate(&req.previous_library)?;
    }

    let nodes_before: u32 = req
        .accepted_archive
        .iter()
        .map(|g| g.nodes.len() as u32)
        .sum();
    let mut macros = req.previous_library.macros.clone();
    let mut newly_promoted = Vec::new();

    for (cand_def, saved_per_use) in
        canonical_structural_motifs(req.epoch_to, &req.previous_library)
    {
        if macros.len() >= req.max_macros_quota as usize {
            break;
        }
        if macros.iter().any(|m| m.macro_id == cand_def.macro_id) {
            continue;
        }
        let mut trial_lib = LibrarySnapshotV2 {
            schema: LIBRARY_SNAPSHOT_V2_SCHEMA.to_string(),
            epoch: req.epoch_to,
            max_macros_quota: req.max_macros_quota,
            macros: macros.clone(),
        };
        trial_lib.macros.push(cand_def.clone());
        trial_lib.validate()?;

        // Count occurrences across the accepted archive where folding reduces nodes!
        let mut occ = 0u32;
        for g in &req.accepted_archive {
            let folded = fold_library_macromolecules_v2(g, &trial_lib)?;
            if folded.nodes.len() < g.nodes.len() {
                occ += 1;
            }
        }
        if occ > 0 {
            newly_promoted.push(PromotedMotifV2Report {
                macro_id: cand_def.macro_id.clone(),
                tier: cand_def.tier.clone(),
                arity: cand_def.param_types.len() as u8,
                occurrence_count: occ,
                nodes_saved_per_use: saved_per_use,
                lilo_signature: cand_def.lilo_signature.clone(),
                lilo_doc: cand_def.lilo_doc.clone(),
            });
            macros.push(cand_def);
        }
    }

    let next_library = LibrarySnapshotV2 {
        schema: LIBRARY_SNAPSHOT_V2_SCHEMA.to_string(),
        epoch: req.epoch_to,
        max_macros_quota: req.max_macros_quota,
        macros,
    };
    next_library.validate()?;

    // Verify semantic equivalence on probe inputs before and after folding!
    let probe_payload = br#"{"schema":"wasm-biotic.probe.v1","priority":135,"errors":6}"#.to_vec();
    let probe_input_tool = CanonicalTaskInputV2 {
        content_digest_hex: hex_sha256(&probe_payload),
        size_bytes: probe_payload.len() as u64,
        media_type: "application/json".to_string(),
        payload_bytes: Some(probe_payload),
    };
    let probe_input_pure = CanonicalTaskInputV2 {
        content_digest_hex: "b".repeat(64),
        size_bytes: 1024,
        media_type: "application/json".to_string(),
        payload_bytes: None,
    };

    let mut nodes_after = 0u32;
    for g in &req.accepted_archive {
        let folded = fold_library_macromolecules_v2(g, &next_library)?;
        let probe = if g.target_world.imports_blob_store() {
            &probe_input_tool
        } else {
            &probe_input_pure
        };
        let before_out = eval_genome_ir_v2(g, &req.previous_library, probe)?;
        let after_out = eval_genome_ir_v2(&folded, &next_library, probe)?;
        if before_out != after_out {
            return Err(PolicyError::new(
                "macro-v2-semantic-divergence",
                format!("folding diverged on species {}", g.species_id),
            ));
        }
        nodes_after += folded.nodes.len() as u32;
    }

    let lilo_prompt_summaries: Vec<String> = next_library
        .macros
        .iter()
        .map(|m| format!("{} — {}", m.lilo_signature, m.lilo_doc))
        .collect();
    let lib_bytes = serde_json::to_vec(&next_library)
        .map_err(|e| PolicyError::new("library-v2-serialize-failed", format!("{e}")))?;
    let next_library_digest_hex = hex_sha256(&lib_bytes);

    Ok(EpochCompressionResultV2 {
        schema: EPOCH_COMPRESSION_RESULT_V2_SCHEMA.to_string(),
        epoch_from: req.epoch_from,
        epoch_to: req.epoch_to,
        next_library,
        next_library_digest_hex,
        newly_promoted,
        lilo_prompt_summaries,
        archive_nodes_before: nodes_before,
        archive_nodes_after: nodes_after,
        semantic_equivalence_verified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_codegen::{
        reference_pure_zero_import_router_ir, reference_utf8_json_validator_ir,
    };

    #[test]
    fn r14_sieve_accepts_valid_ir_and_redacts_holdout_failures_completely() {
        let ir = reference_utf8_json_validator_ir();
        let lib = LibrarySnapshotV2::empty_epoch_zero();
        let pub_payload = br#"{"schema":"wasm-biotic.pub.v1","priority":42}"#.to_vec();
        let pub_inp = CanonicalTaskInputV2 {
            content_digest_hex: hex_sha256(&pub_payload),
            size_bytes: pub_payload.len() as u64,
            media_type: "application/json".to_string(),
            payload_bytes: Some(pub_payload),
        };
        let pub_cases = vec![CanonicalTestCaseV2 {
            case_id: "pub-1".to_string(),
            input: pub_inp.clone(),
            expected: eval_genome_ir_v2(&ir, &lib, &pub_inp).unwrap(),
        }];

        let secret_holdout_payload =
            br#"{"schema":"wasm-biotic.secret-holdout-7799.v1","priority":88}"#.to_vec();
        let hold_inp = CanonicalTaskInputV2 {
            content_digest_hex: hex_sha256(&secret_holdout_payload),
            size_bytes: secret_holdout_payload.len() as u64,
            media_type: "application/json".to_string(),
            payload_bytes: Some(secret_holdout_payload),
        };
        let holdout = HoldoutSuiteV2 {
            schema: HOLDOUT_SUITE_V2_SCHEMA.to_string(),
            species_id: ir.species_id.clone(),
            cases: vec![CanonicalTestCaseV2 {
                case_id: "secret-holdout-case-99".to_string(),
                input: hold_inp.clone(),
                expected: eval_genome_ir_v2(&ir, &lib, &hold_inp).unwrap(),
            }],
        };
        let holdout_bytes = serde_json::to_vec(&holdout).unwrap();
        let holdout_digest = hex_sha256(&holdout_bytes);
        let budget = PhysicalParetoBudgetV2 {
            max_wasm_bytes: 32768,
            max_memory_pages: 4,
            max_estimated_fuel: 10000,
            max_ir_nodes: 64,
        };

        // 1. Valid candidate passes all 5 stages
        let ir_bytes = serde_json::to_vec(&ir).unwrap();
        let (verdict, winner) = evaluate_candidate_sieve_v2(
            &ir.species_id,
            ir.target_world,
            &ir_bytes,
            &lib,
            &pub_cases,
            &holdout_digest,
            |_| Ok(holdout_bytes.clone()),
            budget,
            |_, _| Ok(()),
        )
        .unwrap();
        assert!(verdict.accepted);
        assert!(winner.is_some());

        // 2. Overfitted lookup-table candidate passes S1 + S2 (public + UTF-8 metamorphic!)
        //    but hardcodes the public output string so it fails S3 holdout!
        let overfit = GenomeIrV2 {
            schema: GENOME_IR_V2_SCHEMA.to_string(),
            species_id: ir.species_id.clone(),
            target_world: TargetWorldV2::AdmittedToolComponent,
            nodes: vec![
                IrOpV2::InputPayload,
                IrOpV2::IsValidUtf8 { src: 0 },
                IrOpV2::ConstStr {
                    value: r#"{"normalized_priority":42,"ok":true,"schema":"wasm-biotic.pub.v1","utf8_bytes":45}"#.to_string(),
                },
                IrOpV2::ConstStr {
                    value: "application/json".to_string(),
                },
            ],
            guards: vec![GuardCheckV2 {
                cond_node: 1,
                error_code: "invalid-utf8-payload".to_string(),
                error_message: "bad utf8".to_string(),
            }],
            output: OutputActionV2::PutBlob {
                media_type_node: 3,
                payload_node: 2,
            },
        };
        let (overfit_verdict, _) = evaluate_candidate_sieve_v2(
            &ir.species_id,
            ir.target_world,
            &serde_json::to_vec(&overfit).unwrap(),
            &lib,
            &pub_cases,
            &holdout_digest,
            |_| Ok(holdout_bytes.clone()),
            budget,
            |_, _| Ok(()),
        )
        .unwrap();
        assert!(!overfit_verdict.accepted);
        assert!(overfit_verdict.s1_static_typecheck_passed);
        assert!(overfit_verdict.s2_public_and_metamorphic_passed);
        assert!(!overfit_verdict.s3_holdout_passed);
        let fb = overfit_verdict.feedback.unwrap();
        assert!(fb.holdout_redacted);
        assert_eq!(fb.sanitized_diagnostic, "holdout-suite-regression");
        assert!(!fb.sanitized_diagnostic.contains("7799"));
        assert!(!fb.sanitized_diagnostic.contains("88"));
    }

    #[test]
    fn r15_multi_epoch_compression_v2_promotes_molecules_and_macromolecules() {
        let e0_lib = LibrarySnapshotV2::empty_epoch_zero();
        let g_val = reference_utf8_json_validator_ir();
        let g_pure = reference_pure_zero_import_router_ir();

        let e1 = compress_epoch_archive_v2(&EpochCompressionRequestV2 {
            schema: EPOCH_COMPRESSION_REQUEST_V2_SCHEMA.to_string(),
            epoch_from: 0,
            epoch_to: 1,
            max_macros_quota: 4,
            previous_library: e0_lib,
            accepted_archive: vec![g_val.clone(), g_pure.clone()],
        })
        .unwrap();
        assert!(e1.semantic_equivalence_verified);
        assert!(e1.archive_nodes_after < e1.archive_nodes_before);
        assert!(!e1.newly_promoted.is_empty());

        let folded_e1 = fold_library_macromolecules_v2(&g_val, &e1.next_library).unwrap();
        let e2 = compress_epoch_archive_v2(&EpochCompressionRequestV2 {
            schema: EPOCH_COMPRESSION_REQUEST_V2_SCHEMA.to_string(),
            epoch_from: 1,
            epoch_to: 2,
            max_macros_quota: 6,
            previous_library: e1.next_library,
            accepted_archive: vec![folded_e1, g_pure.clone()],
        })
        .unwrap();
        assert!(e2.newly_promoted.iter().any(|m| m.tier == "macromolecule"));
        let folded_e2 = fold_library_macromolecules_v2(&g_val, &e2.next_library).unwrap();
        assert!(folded_e2.nodes.len() < g_val.nodes.len());
    }
}
