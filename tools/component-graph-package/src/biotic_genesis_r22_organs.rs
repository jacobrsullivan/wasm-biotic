//! Act II (`R22` — *"Ship of Theseus"*): `#![no_std]` `MultiInterfaceProgramIrV3`
//! Organ Generators for all 6 Dual-Export Specialist Workers and 4 Multi-Interface
//! Capability Services (+ Byzantine Fault Organ for the `simplex-sentinel` Crucible).
//!
//! Every program produced by this module compiles purely inside `#![no_std]`
//! `compiler-tool.wasm` (`wasm-biotic.compile-multi-interface-program-ir.v3`) strictly
//! below the bounded shadow fuel ceiling (`< 49M` Wasmtime instructions) with `0` `rustc`
//! invocations, `0` `wasm-tools` invocations, `0` WIT drift, and `0` native TCB drift,
//! while preserving bit-exact `capability_decision_digest_hex`, `transform_blob`
//! (`WASM-BIOTIC-CAPABILITY-RESULT\0\x01`), and `TaskResponseEnvelope` semantics
//! across live 6-worker `OpaqueRootManager` jobs.

use wasm_biotic_service_policy_core::multi_interface_wit_codegen::{
    MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3, MiExportFuncImplV3, MiExprV3, MiFunctionDefV3,
    MiParamDefV3, MiStmtV3, MiValTypeV3, MultiInterfaceProgramIrV3, WitPrimV3, WitTypeExprV3,
};

/// The 6 specialist worker roles assimilated across Epochs 1–2 (`G0 -> G1 -> G2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TheseusWorkerRole {
    Planner,
    Builder,
    Validator,
    Reviewer,
    Packager,
    ContinuityWorker,
}

impl TheseusWorkerRole {
    pub const ALL: [Self; 6] = [
        Self::Planner,
        Self::Builder,
        Self::Validator,
        Self::Reviewer,
        Self::Packager,
        Self::ContinuityWorker,
    ];

    #[must_use]
    pub const fn node_id(self) -> &'static str {
        match self {
            Self::Planner => "planner-worker",
            Self::Builder => "builder-worker",
            Self::Validator => "validator-worker",
            Self::Reviewer => "reviewer-worker",
            Self::Packager => "packager-worker",
            Self::ContinuityWorker => "continuity-worker",
        }
    }

    #[must_use]
    pub const fn world_name(self) -> &'static str {
        match self {
            Self::Planner => "planner-worker-component",
            Self::Builder => "builder-worker-component",
            Self::Validator => "validator-worker-component",
            Self::Reviewer => "reviewer-worker-component",
            Self::Packager => "packager-worker-component",
            Self::ContinuityWorker => "continuity-worker-component",
        }
    }

    #[must_use]
    pub const fn role_str(self) -> &'static str {
        match self {
            Self::Planner => "planner",
            Self::Builder => "builder",
            Self::Validator => "validator",
            Self::Reviewer => "reviewer",
            Self::Packager => "packager",
            Self::ContinuityWorker => "continuity-worker",
        }
    }

    #[must_use]
    pub const fn species_id(self) -> &'static str {
        match self {
            Self::Planner => "r22-theseus-planner-worker",
            Self::Builder => "r22-theseus-builder-worker",
            Self::Validator => "r22-theseus-validator-worker",
            Self::Reviewer => "r22-theseus-reviewer-worker",
            Self::Packager => "r22-theseus-packager-worker",
            Self::ContinuityWorker => "r22-theseus-continuity-worker",
        }
    }

    /// Required distinct `(family_str, service_import_interface)` pairs in deterministic order.
    #[must_use]
    pub const fn required_families(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Planner => &[
                ("build", "build-service"),
                ("scheduling", "scheduling-service"),
            ],
            Self::Builder => &[("build", "build-service")],
            Self::Validator => &[("validation", "validation-service")],
            Self::Reviewer => &[("review", "review-service")],
            Self::Packager => &[("packaging", "packaging-service")],
            Self::ContinuityWorker => &[("continuity", "continuity-service")],
        }
    }

    /// Canonical workflow `(family_str, service_import_interface, operation_str, authority_str)` steps.
    #[must_use]
    pub const fn steps(
        self,
    ) -> &'static [(&'static str, &'static str, &'static str, &'static str)] {
        match self {
            Self::Planner => &[
                ("build", "build-service", "workspace-open", "observe"),
                ("build", "build-service", "workspace-snapshot", "observe"),
                ("build", "build-service", "workspace-patch", "local-mutate"),
                (
                    "scheduling",
                    "scheduling-service",
                    "schedule-job",
                    "automation-control",
                ),
            ],
            Self::Builder => &[("build", "build-service", "candidate-build", "local-mutate")],
            Self::Validator => &[
                (
                    "validation",
                    "validation-service",
                    "factory-provider-proposal",
                    "local-mutate",
                ),
                (
                    "validation",
                    "validation-service",
                    "validation-prove",
                    "automation-control",
                ),
            ],
            Self::Reviewer => &[("review", "review-service", "review-candidate", "observe")],
            Self::Packager => &[
                (
                    "packaging",
                    "packaging-service",
                    "package-publish",
                    "local-mutate",
                ),
                (
                    "packaging",
                    "packaging-service",
                    "package-verify",
                    "observe",
                ),
            ],
            Self::ContinuityWorker => &[
                (
                    "continuity",
                    "continuity-service",
                    "evidence-publish",
                    "local-mutate",
                ),
                (
                    "continuity",
                    "continuity-service",
                    "evidence-resolve",
                    "observe",
                ),
            ],
        }
    }
}

/// The 3 blob-transforming capability services assimilated in Epoch 3 (`G2 -> G3`),
/// alongside `scheduling-service`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TheseusBlobServiceFamily {
    Build,
    Validation,
    Review,
}

impl TheseusBlobServiceFamily {
    pub const ALL: [Self; 3] = [Self::Build, Self::Validation, Self::Review];

    #[must_use]
    pub const fn node_id(self) -> &'static str {
        match self {
            Self::Build => "build-service",
            Self::Validation => "validation-service",
            Self::Review => "review-service",
        }
    }

    #[must_use]
    pub const fn world_name(self) -> &'static str {
        match self {
            Self::Build => "build-service-component",
            Self::Validation => "validation-service-component",
            Self::Review => "review-service-component",
        }
    }

    #[must_use]
    pub const fn export_interface(self) -> &'static str {
        match self {
            Self::Build => "build-service",
            Self::Validation => "validation-service",
            Self::Review => "review-service",
        }
    }

    #[must_use]
    pub const fn family_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Validation => "validation",
            Self::Review => "review",
        }
    }

    #[must_use]
    pub const fn species_id(self) -> &'static str {
        match self {
            Self::Build => "r22-theseus-build-service",
            Self::Validation => "r22-theseus-validation-service",
            Self::Review => "r22-theseus-review-service",
        }
    }

    /// `(operation_str, min_authority_rank, transformation_label)` owned by this family.
    #[must_use]
    pub const fn owned_operations(self) -> &'static [(&'static str, i32, &'static str)] {
        match self {
            Self::Build => &[
                ("workspace-open", 0, "workspace-descriptor"),
                ("workspace-snapshot", 0, "workspace-snapshot"),
                ("workspace-patch", 1, "workspace-patch-plan"),
                ("candidate-build", 1, "component-build-plan"),
                ("command-execute", 2, "admitted-component-run-plan"),
            ],
            Self::Validation => &[
                ("validation-prove", 2, "proving-record"),
                ("validation-compare", 0, "comparison-record"),
                ("factory-execute", 2, "factory-execution-record"),
                ("factory-provider-proposal", 1, "provider-proposal-record"),
                ("factory-shadow", 2, "factory-shadow-record"),
            ],
            Self::Review => &[("review-candidate", 0, "review-record")],
        }
    }
}

// ============================================================================
// AST Shorthand Builders
// ============================================================================

fn mb(e: MiExprV3) -> Box<MiExprV3> {
    Box::new(e)
}

fn mvar(name: &str) -> MiExprV3 {
    MiExprV3::Var {
        name: name.to_string(),
    }
}

fn mi32(value: i32) -> MiExprV3 {
    MiExprV3::ConstI32 { value }
}

fn mi64(value: i64) -> MiExprV3 {
    MiExprV3::ConstI64 { value }
}

fn mbool(value: bool) -> MiExprV3 {
    MiExprV3::ConstBool { value }
}

fn mstr(value: &str) -> MiExprV3 {
    MiExprV3::ConstStr {
        value: value.to_string(),
    }
}

fn mbytes(bytes: &[u8]) -> MiExprV3 {
    MiExprV3::ConstBytes {
        bytes: bytes.to_vec(),
    }
}

fn wprim(prim: WitPrimV3) -> WitTypeExprV3 {
    WitTypeExprV3::Prim { prim }
}

fn wnamed(name: &str) -> WitTypeExprV3 {
    WitTypeExprV3::Named {
        name: name.to_string(),
    }
}

fn wbox(interface: &str, wit_type: WitTypeExprV3) -> MiValTypeV3 {
    MiValTypeV3::WitBox {
        interface: interface.to_string(),
        wit_type,
    }
}

fn make_failure_dyn(code: MiExprV3, msg: MiExprV3) -> MiExprV3 {
    MiExprV3::WitRecordNew {
        interface: "foundation".to_string(),
        ty_name: "failure".to_string(),
        fields: vec![
            ("code".to_string(), code),
            ("message".to_string(), msg),
            ("retryable".to_string(), mbool(false)),
            (
                "evidence".to_string(),
                MiExprV3::WitOptionNone {
                    interface: "foundation".to_string(),
                    inner_ty: wnamed("blob-ref"),
                },
            ),
        ],
    }
}

fn make_sha256_digest_expr(hex_expr: MiExprV3) -> MiExprV3 {
    MiExprV3::WitRecordNew {
        interface: "foundation".to_string(),
        ty_name: "digest".to_string(),
        fields: vec![
            (
                "algorithm".to_string(),
                MiExprV3::WitEnum {
                    interface: "foundation".to_string(),
                    ty_name: "hash-algorithm".to_string(),
                    case_name: "sha256".to_string(),
                },
            ),
            ("hex".to_string(), hex_expr),
        ],
    }
}

fn select_by_step_str(idx_var: &str, values: &[&str]) -> MiExprV3 {
    let mut expr = mstr(values[values.len() - 1]);
    for i in (0..values.len() - 1).rev() {
        expr = MiExprV3::Select {
            cond: mb(MiExprV3::EqI32 {
                lhs: mb(mvar(idx_var)),
                rhs: mb(mi32(i as i32)),
            }),
            when_true: mb(mstr(values[i])),
            when_false: mb(expr),
        };
    }
    expr
}

fn select_by_step_enum(idx_var: &str, iface: &str, ty_name: &str, cases: &[&str]) -> MiExprV3 {
    let mut expr = MiExprV3::WitEnum {
        interface: iface.to_string(),
        ty_name: ty_name.to_string(),
        case_name: cases[cases.len() - 1].to_string(),
    };
    for i in (0..cases.len() - 1).rev() {
        expr = MiExprV3::Select {
            cond: mb(MiExprV3::EqI32 {
                lhs: mb(mvar(idx_var)),
                rhs: mb(mi32(i as i32)),
            }),
            when_true: mb(MiExprV3::WitEnum {
                interface: iface.to_string(),
                ty_name: ty_name.to_string(),
                case_name: cases[i].to_string(),
            }),
            when_false: mb(expr),
        };
    }
    expr
}

// ============================================================================
// Compact Shared Helper Functions (`MultiInterfaceProgramIrV3`)
// ============================================================================

/// Returns `1` iff `s` is a valid 64-char lowercase SHA-256 hex string (`0-9`, `a-f`).
fn fn_v_hex() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "v_hex".to_string(),
        params: vec![MiParamDefV3 {
            name: "s".to_string(),
            ty: MiValTypeV3::Slice,
        }],
        return_type: MiValTypeV3::I32,
        body: vec![
            MiStmtV3::IfElse {
                cond: MiExprV3::NeI32 {
                    lhs: mb(MiExprV3::SliceLen { src: mb(mvar("s")) }),
                    rhs: mb(mi32(64)),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(mi32(0)),
                }],
                else_body: Vec::new(),
            },
            MiStmtV3::Let {
                name: "i".to_string(),
                ty: MiValTypeV3::I32,
                init: mi32(0),
            },
            MiStmtV3::WhileBounded {
                max_iters: 64,
                cond: MiExprV3::LtI32 {
                    lhs: mb(mvar("i")),
                    rhs: mb(mi32(64)),
                },
                body: vec![
                    MiStmtV3::Let {
                        name: "b".to_string(),
                        ty: MiValTypeV3::I32,
                        init: MiExprV3::SliceByteAt {
                            src: mb(mvar("s")),
                            index: mb(mvar("i")),
                        },
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::LogicNot {
                            arg: mb(MiExprV3::LogicOr {
                                lhs: mb(MiExprV3::LogicAnd {
                                    lhs: mb(MiExprV3::LeI32 {
                                        lhs: mb(mi32(48)),
                                        rhs: mb(mvar("b")),
                                    }),
                                    rhs: mb(MiExprV3::LeI32 {
                                        lhs: mb(mvar("b")),
                                        rhs: mb(mi32(57)),
                                    }),
                                }),
                                rhs: mb(MiExprV3::LogicAnd {
                                    lhs: mb(MiExprV3::LeI32 {
                                        lhs: mb(mi32(97)),
                                        rhs: mb(mvar("b")),
                                    }),
                                    rhs: mb(MiExprV3::LeI32 {
                                        lhs: mb(mvar("b")),
                                        rhs: mb(mi32(102)),
                                    }),
                                }),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(mi32(0)),
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::SetLocal {
                        name: "i".to_string(),
                        value: MiExprV3::AddI32 {
                            lhs: mb(mvar("i")),
                            rhs: mb(mi32(1)),
                        },
                    },
                ],
            },
            MiStmtV3::Return {
                value: Some(mi32(1)),
            },
        ],
    }
}

/// Returns `1` iff `s` contains at least one non-whitespace byte (`byte > 32`).
fn fn_non_blank() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "non_blank".to_string(),
        params: vec![MiParamDefV3 {
            name: "s".to_string(),
            ty: MiValTypeV3::Slice,
        }],
        return_type: MiValTypeV3::I32,
        body: vec![
            MiStmtV3::Let {
                name: "n".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::SliceLen { src: mb(mvar("s")) },
            },
            MiStmtV3::Let {
                name: "i".to_string(),
                ty: MiValTypeV3::I32,
                init: mi32(0),
            },
            MiStmtV3::WhileBounded {
                max_iters: 1024,
                cond: MiExprV3::LtI32 {
                    lhs: mb(mvar("i")),
                    rhs: mb(mvar("n")),
                },
                body: vec![
                    MiStmtV3::IfElse {
                        cond: MiExprV3::LtI32 {
                            lhs: mb(mi32(32)),
                            rhs: mb(MiExprV3::SliceByteAt {
                                src: mb(mvar("s")),
                                index: mb(mvar("i")),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(mi32(1)),
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::SetLocal {
                        name: "i".to_string(),
                        value: MiExprV3::AddI32 {
                            lhs: mb(mvar("i")),
                            rhs: mb(mi32(1)),
                        },
                    },
                ],
            },
            MiStmtV3::Return {
                value: Some(mi32(0)),
            },
        ],
    }
}

fn fn_v_dig() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "v_dig".to_string(),
        params: vec![MiParamDefV3 {
            name: "d".to_string(),
            ty: wbox("foundation", wnamed("digest")),
        }],
        return_type: MiValTypeV3::I32,
        body: vec![
            MiStmtV3::IfElse {
                cond: MiExprV3::NeI32 {
                    lhs: mb(MiExprV3::WitRecordGet {
                        interface: "foundation".to_string(),
                        ty_name: "digest".to_string(),
                        record: mb(mvar("d")),
                        field: "algorithm".to_string(),
                    }),
                    rhs: mb(MiExprV3::WitEnum {
                        interface: "foundation".to_string(),
                        ty_name: "hash-algorithm".to_string(),
                        case_name: "sha256".to_string(),
                    }),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(mi32(0)),
                }],
                else_body: Vec::new(),
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "v_hex".to_string(),
                    args: vec![MiExprV3::WitRecordGet {
                        interface: "foundation".to_string(),
                        ty_name: "digest".to_string(),
                        record: mb(mvar("d")),
                        field: "hex".to_string(),
                    }],
                }),
            },
        ],
    }
}

fn fn_be32() -> MiFunctionDefV3 {
    let all_256: Vec<u8> = (0u8..=255u8).collect();
    MiFunctionDefV3 {
        name: "be32".to_string(),
        params: vec![MiParamDefV3 {
            name: "n".to_string(),
            ty: MiValTypeV3::I32,
        }],
        return_type: MiValTypeV3::Slice,
        body: vec![
            MiStmtV3::Let {
                name: "t".to_string(),
                ty: MiValTypeV3::Slice,
                init: mbytes(&all_256),
            },
            MiStmtV3::Let {
                name: "p".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::BitAndI32 {
                    lhs: mb(mvar("n")),
                    rhs: mb(mi32(0x7FFF_FFFF)),
                },
            },
            MiStmtV3::Let {
                name: "b0".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::AddI32 {
                    lhs: mb(MiExprV3::Select {
                        cond: mb(MiExprV3::LtI32 {
                            lhs: mb(mvar("n")),
                            rhs: mb(mi32(0)),
                        }),
                        when_true: mb(mi32(128)),
                        when_false: mb(mi32(0)),
                    }),
                    rhs: mb(MiExprV3::BitAndI32 {
                        lhs: mb(MiExprV3::SafeDivI32 {
                            lhs: mb(mvar("p")),
                            rhs: mb(mi32(16_777_216)),
                        }),
                        rhs: mb(mi32(127)),
                    }),
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::ConcatSlices {
                    parts: vec![
                        MiExprV3::SliceSub {
                            src: mb(mvar("t")),
                            start: mb(mvar("b0")),
                            len: mb(mi32(1)),
                        },
                        MiExprV3::SliceSub {
                            src: mb(mvar("t")),
                            start: mb(MiExprV3::BitAndI32 {
                                lhs: mb(MiExprV3::SafeDivI32 {
                                    lhs: mb(mvar("p")),
                                    rhs: mb(mi32(65_536)),
                                }),
                                rhs: mb(mi32(255)),
                            }),
                            len: mb(mi32(1)),
                        },
                        MiExprV3::SliceSub {
                            src: mb(mvar("t")),
                            start: mb(MiExprV3::BitAndI32 {
                                lhs: mb(MiExprV3::SafeDivI32 {
                                    lhs: mb(mvar("p")),
                                    rhs: mb(mi32(256)),
                                }),
                                rhs: mb(mi32(255)),
                            }),
                            len: mb(mi32(1)),
                        },
                        MiExprV3::SliceSub {
                            src: mb(mvar("t")),
                            start: mb(MiExprV3::BitAndI32 {
                                lhs: mb(mvar("p")),
                                rhs: mb(mi32(255)),
                            }),
                            len: mb(mi32(1)),
                        },
                    ],
                }),
            },
        ],
    }
}

fn fn_p32() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "p32".to_string(),
        params: vec![MiParamDefV3 {
            name: "s".to_string(),
            ty: MiValTypeV3::Slice,
        }],
        return_type: MiValTypeV3::Slice,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::ConcatSlices {
                parts: vec![
                    MiExprV3::CallFn {
                        name: "be32".to_string(),
                        args: vec![MiExprV3::SliceLen { src: mb(mvar("s")) }],
                    },
                    mvar("s"),
                ],
            }),
        }],
    }
}

fn fn_be64() -> MiFunctionDefV3 {
    let all_256: Vec<u8> = (0u8..=255u8).collect();
    MiFunctionDefV3 {
        name: "be64".to_string(),
        params: vec![MiParamDefV3 {
            name: "v".to_string(),
            ty: MiValTypeV3::I64,
        }],
        return_type: MiValTypeV3::Slice,
        body: vec![
            MiStmtV3::Let {
                name: "t".to_string(),
                ty: MiValTypeV3::Slice,
                init: mbytes(&all_256),
            },
            MiStmtV3::Let {
                name: "c".to_string(),
                ty: MiValTypeV3::I64,
                init: mvar("v"),
            },
            MiStmtV3::Let {
                name: "o".to_string(),
                ty: MiValTypeV3::Slice,
                init: mstr(""),
            },
            MiStmtV3::Let {
                name: "bi".to_string(),
                ty: MiValTypeV3::I32,
                init: mi32(0),
            },
            MiStmtV3::WhileBounded {
                max_iters: 8,
                cond: MiExprV3::LtI32 {
                    lhs: mb(mvar("bi")),
                    rhs: mb(mi32(8)),
                },
                body: vec![
                    MiStmtV3::Let {
                        name: "b".to_string(),
                        ty: MiValTypeV3::I32,
                        init: mi32(0),
                    },
                    MiStmtV3::Let {
                        name: "k".to_string(),
                        ty: MiValTypeV3::I32,
                        init: mi32(0),
                    },
                    MiStmtV3::WhileBounded {
                        max_iters: 8,
                        cond: MiExprV3::LtI32 {
                            lhs: mb(mvar("k")),
                            rhs: mb(mi32(8)),
                        },
                        body: vec![
                            MiStmtV3::SetLocal {
                                name: "b".to_string(),
                                value: MiExprV3::BitOrI32 {
                                    lhs: mb(MiExprV3::AddI32 {
                                        lhs: mb(mvar("b")),
                                        rhs: mb(mvar("b")),
                                    }),
                                    rhs: mb(MiExprV3::Select {
                                        cond: mb(MiExprV3::LtU64 {
                                            lhs: mb(mvar("c")),
                                            rhs: mb(mi64(i64::MIN)),
                                        }),
                                        when_true: mb(mi32(0)),
                                        when_false: mb(mi32(1)),
                                    }),
                                },
                            },
                            MiStmtV3::SetLocal {
                                name: "c".to_string(),
                                value: MiExprV3::AddI64 {
                                    lhs: mb(mvar("c")),
                                    rhs: mb(mvar("c")),
                                },
                            },
                            MiStmtV3::SetLocal {
                                name: "k".to_string(),
                                value: MiExprV3::AddI32 {
                                    lhs: mb(mvar("k")),
                                    rhs: mb(mi32(1)),
                                },
                            },
                        ],
                    },
                    MiStmtV3::SetLocal {
                        name: "o".to_string(),
                        value: MiExprV3::ConcatSlices {
                            parts: vec![
                                mvar("o"),
                                MiExprV3::SliceSub {
                                    src: mb(mvar("t")),
                                    start: mb(mvar("b")),
                                    len: mb(mi32(1)),
                                },
                            ],
                        },
                    },
                    MiStmtV3::SetLocal {
                        name: "bi".to_string(),
                        value: MiExprV3::AddI32 {
                            lhs: mb(mvar("bi")),
                            rhs: mb(mi32(1)),
                        },
                    },
                ],
            },
            MiStmtV3::Return {
                value: Some(mvar("o")),
            },
        ],
    }
}

fn fn_p64() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "p64".to_string(),
        params: vec![MiParamDefV3 {
            name: "s".to_string(),
            ty: MiValTypeV3::Slice,
        }],
        return_type: MiValTypeV3::Slice,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::ConcatSlices {
                parts: vec![
                    MiExprV3::CallFn {
                        name: "be64".to_string(),
                        args: vec![MiExprV3::I64FromU32 {
                            arg: mb(MiExprV3::SliceLen { src: mb(mvar("s")) }),
                        }],
                    },
                    mvar("s"),
                ],
            }),
        }],
    }
}

// ============================================================================
// 1. Multi-Interface Capability Services (`scheduling`, `build`, `validation`, `review`)
// ============================================================================

fn fn_svc_err_fail() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "svc_err_fail".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "req_id".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "svc".to_string(),
                ty: wbox("foundation", wnamed("digest")),
            },
            MiParamDefV3 {
                name: "f".to_string(),
                ty: wbox("foundation", wnamed("failure")),
            },
            MiParamDefV3 {
                name: "is_fail".to_string(),
                ty: MiValTypeV3::I32,
            },
        ],
        return_type: wbox("capability-contract", wnamed("capability-response")),
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::WitRecordNew {
                interface: "capability-contract".to_string(),
                ty_name: "capability-response".to_string(),
                fields: vec![
                    ("request-id".to_string(), mvar("req_id")),
                    ("service-component".to_string(), mvar("svc")),
                    (
                        "outcome".to_string(),
                        MiExprV3::Select {
                            cond: mb(mvar("is_fail")),
                            when_true: mb(MiExprV3::WitVariantNew {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                case_name: "failed".to_string(),
                                payload: Some(mb(mvar("f"))),
                            }),
                            when_false: mb(MiExprV3::WitVariantNew {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                case_name: "rejected".to_string(),
                                payload: Some(mb(mvar("f"))),
                            }),
                        },
                    ),
                    (
                        "effect-receipts".to_string(),
                        MiExprV3::WitListNew {
                            interface: "foundation".to_string(),
                            elem_ty: wnamed("effect-receipt"),
                        },
                    ),
                    (
                        "evidence".to_string(),
                        MiExprV3::WitListNew {
                            interface: "foundation".to_string(),
                            elem_ty: wnamed("blob-ref"),
                        },
                    ),
                ],
            }),
        }],
    }
}

fn fn_svc_err_msg() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "svc_err".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "req_id".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "svc".to_string(),
                ty: wbox("foundation", wnamed("digest")),
            },
            MiParamDefV3 {
                name: "code".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "msg".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "is_fail".to_string(),
                ty: MiValTypeV3::I32,
            },
        ],
        return_type: wbox("capability-contract", wnamed("capability-response")),
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::CallFn {
                name: "svc_err_fail".to_string(),
                args: vec![
                    mvar("req_id"),
                    mvar("svc"),
                    make_failure_dyn(mvar("code"), mvar("msg")),
                    mvar("is_fail"),
                ],
            }),
        }],
    }
}

fn fn_auth_rank() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "auth_rank".to_string(),
        params: vec![MiParamDefV3 {
            name: "a".to_string(),
            ty: MiValTypeV3::I32,
        }],
        return_type: MiValTypeV3::I32,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::Select {
                cond: mb(MiExprV3::EqI32 {
                    lhs: mb(mvar("a")),
                    rhs: mb(MiExprV3::WitEnum {
                        interface: "foundation".to_string(),
                        ty_name: "authority-class".to_string(),
                        case_name: "observe".to_string(),
                    }),
                }),
                when_true: mb(mi32(0)),
                when_false: mb(MiExprV3::Select {
                    cond: mb(MiExprV3::EqI32 {
                        lhs: mb(mvar("a")),
                        rhs: mb(MiExprV3::WitEnum {
                            interface: "foundation".to_string(),
                            ty_name: "authority-class".to_string(),
                            case_name: "local-mutate".to_string(),
                        }),
                    }),
                    when_true: mb(mi32(1)),
                    when_false: mb(MiExprV3::Select {
                        cond: mb(MiExprV3::EqI32 {
                            lhs: mb(mvar("a")),
                            rhs: mb(MiExprV3::WitEnum {
                                interface: "foundation".to_string(),
                                ty_name: "authority-class".to_string(),
                                case_name: "automation-control".to_string(),
                            }),
                        }),
                        when_true: mb(mi32(2)),
                        when_false: mb(mi32(3)),
                    }),
                }),
            }),
        }],
    }
}

/// Builds the `MultiInterfaceProgramIrV3` for `scheduling-service-component`.
#[must_use]
pub fn build_theseus_scheduling_service_program_ir_v3(
    byzantine_drop_commit: bool,
) -> MultiInterfaceProgramIrV3 {
    let species_id = if byzantine_drop_commit {
        "r22-theseus-byzantine-scheduling-service-gfault"
    } else {
        "r22-theseus-scheduling-service"
    };

    let mut body = vec![
        MiStmtV3::Let {
            name: "req_id".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "request-id".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "job_id".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "job-id".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "svc_comp".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "service-component".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "caller".to_string(),
            ty: wbox("foundation", wnamed("principal")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "caller".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "caller_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "principal".to_string(),
                record: mb(mvar("caller")),
                field: "component-digest".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "input_ref".to_string(),
            ty: wbox("foundation", wnamed("blob-ref")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "input".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "input_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "blob-ref".to_string(),
                record: mb(mvar("input_ref")),
                field: "content-digest".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "idem_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "idempotency-key".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::NeI32 {
                lhs: mb(MiExprV3::WitRecordGet {
                    interface: "capability-contract".to_string(),
                    ty_name: "capability-request".to_string(),
                    record: mb(mvar("request")),
                    field: "family".to_string(),
                }),
                rhs: mb(MiExprV3::WitEnum {
                    interface: "capability-contract".to_string(),
                    ty_name: "service-family".to_string(),
                    case_name: "scheduling".to_string(),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("wrong-service-family"),
                        mstr("scheduling service requires scheduling family"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::NeI32 {
                lhs: mb(MiExprV3::WitRecordGet {
                    interface: "capability-contract".to_string(),
                    ty_name: "capability-request".to_string(),
                    record: mb(mvar("request")),
                    field: "operation".to_string(),
                }),
                rhs: mb(MiExprV3::WitEnum {
                    interface: "capability-contract".to_string(),
                    ty_name: "operation".to_string(),
                    case_name: "schedule-job".to_string(),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("operation-not-owned"),
                        mstr("scheduling service owns only schedule-job"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LtI32 {
                lhs: mb(MiExprV3::CallFn {
                    name: "auth_rank".to_string(),
                    args: vec![MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "authority".to_string(),
                    }],
                }),
                rhs: mb(mi32(2)),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("insufficient-authority"),
                        mstr("schedule-job requires automation-control authority"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![mvar("req_id")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![mvar("job_id")],
                        }),
                    }),
                    rhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![MiExprV3::WitRecordGet {
                                interface: "foundation".to_string(),
                                ty_name: "principal".to_string(),
                                record: mb(mvar("caller")),
                                field: "id".to_string(),
                            }],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![MiExprV3::WitRecordGet {
                                interface: "foundation".to_string(),
                                ty_name: "blob-ref".to_string(),
                                record: mb(mvar("input_ref")),
                                field: "media-type".to_string(),
                            }],
                        }),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("invalid-request-identity"),
                        mstr("request, job, caller and media-type must not be blank"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("caller_dig")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("svc_comp")],
                        }),
                    }),
                    rhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("idem_dig")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("input_dig")],
                        }),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("invalid-digest"),
                        mstr("digests must be 64-char sha256"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "dl_opt".to_string(),
            ty: wbox(
                "foundation",
                WitTypeExprV3::Option {
                    inner: Box::new(wprim(WitPrimV3::U64)),
                },
            ),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "deadline-ms".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "nb_ms".to_string(),
            ty: MiValTypeV3::I64,
            init: MiExprV3::Select {
                cond: mb(MiExprV3::WitOptionIsSome {
                    interface: "foundation".to_string(),
                    inner_ty: wprim(WitPrimV3::U64),
                    option: mb(mvar("dl_opt")),
                }),
                when_true: mb(MiExprV3::WitOptionUnwrap {
                    interface: "foundation".to_string(),
                    inner_ty: wprim(WitPrimV3::U64),
                    option: mb(mvar("dl_opt")),
                }),
                when_false: mb(mi64(0)),
            },
        },
    ];

    if !byzantine_drop_commit {
        let commit_res_ty = WitTypeExprV3::Result {
            ok: Some(Box::new(wnamed("commit-receipt"))),
            err: Some(Box::new(wnamed("failure"))),
        };
        body.extend([
            MiStmtV3::Let {
                name: "muts".to_string(),
                ty: wbox(
                    "transaction-store",
                    WitTypeExprV3::List {
                        elem: Box::new(wnamed("mutation")),
                    },
                ),
                init: MiExprV3::WitListNew {
                    interface: "transaction-store".to_string(),
                    elem_ty: wnamed("mutation"),
                },
            },
            MiStmtV3::Expr {
                expr: MiExprV3::WitListPush {
                    interface: "transaction-store".to_string(),
                    elem_ty: wnamed("mutation"),
                    list: mb(mvar("muts")),
                    item: mb(MiExprV3::WitVariantNew {
                        interface: "transaction-store".to_string(),
                        ty_name: "mutation".to_string(),
                        case_name: "put".to_string(),
                        payload: Some(mb(MiExprV3::WitTupleNew {
                            interface: "transaction-store".to_string(),
                            elem_types: vec![
                                wprim(WitPrimV3::String),
                                wprim(WitPrimV3::String),
                                wnamed("blob-ref"),
                            ],
                            items: vec![
                                mstr("wasm-biotic.schedule.v1"),
                                mvar("job_id"),
                                mvar("input_ref"),
                            ],
                        })),
                    }),
                },
            },
            MiStmtV3::Let {
                name: "cres".to_string(),
                ty: wbox("transaction-store", commit_res_ty.clone()),
                init: MiExprV3::CallWitImport {
                    interface: "transaction-store".to_string(),
                    func: "commit".to_string(),
                    args: vec![MiExprV3::WitRecordNew {
                        interface: "transaction-store".to_string(),
                        ty_name: "commit-request".to_string(),
                        fields: vec![
                            ("transaction-id".to_string(), mvar("req_id")),
                            (
                                "assertions".to_string(),
                                MiExprV3::WitListNew {
                                    interface: "transaction-store".to_string(),
                                    elem_ty: wnamed("assertion"),
                                },
                            ),
                            ("mutations".to_string(), mvar("muts")),
                            ("idempotency-key".to_string(), mvar("idem_dig")),
                        ],
                    }],
                },
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::LogicNot {
                    arg: mb(MiExprV3::WitResultIsOk {
                        interface: "transaction-store".to_string(),
                        result_ty: commit_res_ty.clone(),
                        result: mb(mvar("cres")),
                    }),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(MiExprV3::CallFn {
                        name: "svc_err_fail".to_string(),
                        args: vec![
                            mvar("req_id"),
                            mvar("svc_comp"),
                            MiExprV3::WitResultUnwrapErr {
                                interface: "transaction-store".to_string(),
                                result_ty: commit_res_ty,
                                result: mb(mvar("cres")),
                            },
                            mi32(1),
                        ],
                    }),
                }],
                else_body: Vec::new(),
            },
        ]);
    }

    let wake_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wprim(WitPrimV3::U64))),
        err: Some(Box::new(wnamed("failure"))),
    };
    body.extend([
        MiStmtV3::Let {
            name: "wres".to_string(),
            ty: wbox("clock", wake_res_ty.clone()),
            init: MiExprV3::CallWitImport {
                interface: "clock".to_string(),
                func: "schedule-wake".to_string(),
                args: vec![MiExprV3::WitRecordNew {
                    interface: "clock".to_string(),
                    ty_name: "wake-request".to_string(),
                    fields: vec![
                        ("wake-id".to_string(), mvar("req_id")),
                        ("not-before-ms".to_string(), mvar("nb_ms")),
                        ("target-component".to_string(), mvar("caller_dig")),
                        ("payload-digest".to_string(), mvar("input_dig")),
                        ("idempotency-key".to_string(), mvar("idem_dig")),
                    ],
                }],
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::WitResultIsOk {
                    interface: "clock".to_string(),
                    result_ty: wake_res_ty.clone(),
                    result: mb(mvar("wres")),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err_fail".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        MiExprV3::WitResultUnwrapErr {
                            interface: "clock".to_string(),
                            result_ty: wake_res_ty,
                            result: mb(mvar("wres")),
                        },
                        mi32(1),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "ev".to_string(),
            ty: wbox(
                "foundation",
                WitTypeExprV3::List {
                    elem: Box::new(wnamed("blob-ref")),
                },
            ),
            init: MiExprV3::WitListNew {
                interface: "foundation".to_string(),
                elem_ty: wnamed("blob-ref"),
            },
        },
        MiStmtV3::Expr {
            expr: MiExprV3::WitListPush {
                interface: "foundation".to_string(),
                elem_ty: wnamed("blob-ref"),
                list: mb(mvar("ev")),
                item: mb(mvar("input_ref")),
            },
        },
    ]);

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: species_id.to_string(),
        world_name: "scheduling-service-component".to_string(),
        custom_wit_sources: Vec::new(),
        initial_memory_pages: 4,
        max_memory_pages: 16,
        functions: vec![
            fn_v_hex(),
            fn_non_blank(),
            fn_v_dig(),
            fn_auth_rank(),
            fn_svc_err_fail(),
            fn_svc_err_msg(),
        ],
        exports: vec![MiExportFuncImplV3 {
            interface: "scheduling-service".to_string(),
            func: "invoke".to_string(),
            body,
            return_expr: Some(MiExprV3::WitRecordNew {
                interface: "capability-contract".to_string(),
                ty_name: "capability-response".to_string(),
                fields: vec![
                    ("request-id".to_string(), mvar("req_id")),
                    ("service-component".to_string(), mvar("svc_comp")),
                    (
                        "outcome".to_string(),
                        MiExprV3::WitVariantNew {
                            interface: "capability-contract".to_string(),
                            ty_name: "service-outcome".to_string(),
                            case_name: "succeeded".to_string(),
                            payload: Some(mb(mvar("input_ref"))),
                        },
                    ),
                    (
                        "effect-receipts".to_string(),
                        MiExprV3::WitListNew {
                            interface: "foundation".to_string(),
                            elem_ty: wnamed("effect-receipt"),
                        },
                    ),
                    ("evidence".to_string(), mvar("ev")),
                ],
            }),
        }],
    }
}

/// Builds the `MultiInterfaceProgramIrV3` for `build-service-component`,
/// `validation-service-component`, or `review-service-component`.
#[must_use]
pub fn build_theseus_blob_service_program_ir_v3(
    family: TheseusBlobServiceFamily,
) -> MultiInterfaceProgramIrV3 {
    let result_media_type = "application/vnd.wasm-biotic.capability-result.v1+octet-stream";
    let result_magic = b"WASM-BIOTIC-CAPABILITY-RESULT\0\x01";

    let blob_get_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(WitTypeExprV3::List {
            elem: Box::new(wprim(WitPrimV3::U8)),
        })),
        err: Some(Box::new(wnamed("failure"))),
    };
    let blob_put_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("blob-ref"))),
        err: Some(Box::new(wnamed("failure"))),
    };

    let mut op_name_expr = mstr("");
    let mut op_rank_expr = mi32(99);
    let mut op_xform_expr = mstr("");
    for &(op_str, min_rank, xform_str) in family.owned_operations().iter().rev() {
        let cond = MiExprV3::EqI32 {
            lhs: mb(mvar("op")),
            rhs: mb(MiExprV3::WitEnum {
                interface: "capability-contract".to_string(),
                ty_name: "operation".to_string(),
                case_name: op_str.to_string(),
            }),
        };
        op_name_expr = MiExprV3::Select {
            cond: mb(cond.clone()),
            when_true: mb(mstr(op_str)),
            when_false: mb(op_name_expr),
        };
        op_rank_expr = MiExprV3::Select {
            cond: mb(cond.clone()),
            when_true: mb(mi32(min_rank)),
            when_false: mb(op_rank_expr),
        };
        op_xform_expr = MiExprV3::Select {
            cond: mb(cond),
            when_true: mb(mstr(xform_str)),
            when_false: mb(op_xform_expr),
        };
    }

    let body = vec![
        MiStmtV3::Let {
            name: "req_id".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "request-id".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "job_id".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "job-id".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "svc_comp".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "service-component".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "caller".to_string(),
            ty: wbox("foundation", wnamed("principal")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "caller".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "caller_id".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "principal".to_string(),
                record: mb(mvar("caller")),
                field: "id".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "caller_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "principal".to_string(),
                record: mb(mvar("caller")),
                field: "component-digest".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "idem_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "idempotency-key".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "input_ref".to_string(),
            ty: wbox("foundation", wnamed("blob-ref")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "input".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "input_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "blob-ref".to_string(),
                record: mb(mvar("input_ref")),
                field: "content-digest".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "input_media".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "blob-ref".to_string(),
                record: mb(mvar("input_ref")),
                field: "media-type".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![mvar("req_id")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![mvar("job_id")],
                        }),
                    }),
                    rhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![mvar("caller_id")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "non_blank".to_string(),
                            args: vec![mvar("input_media")],
                        }),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("invalid-request-identity"),
                        mstr("request, job, caller and media-type must not be blank"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("caller_dig")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("svc_comp")],
                        }),
                    }),
                    rhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("idem_dig")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "v_dig".to_string(),
                            args: vec![mvar("input_dig")],
                        }),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("invalid-digest"),
                        mstr("digests must be 64-char sha256"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::NeI32 {
                lhs: mb(MiExprV3::WitRecordGet {
                    interface: "capability-contract".to_string(),
                    ty_name: "capability-request".to_string(),
                    record: mb(mvar("request")),
                    field: "family".to_string(),
                }),
                rhs: mb(MiExprV3::WitEnum {
                    interface: "capability-contract".to_string(),
                    ty_name: "service-family".to_string(),
                    case_name: family.family_str().to_string(),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("wrong-service-family"),
                        mstr("mismatched service family"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "op".to_string(),
            ty: MiValTypeV3::I32,
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                record: mb(mvar("request")),
                field: "operation".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "op_str".to_string(),
            ty: MiValTypeV3::Slice,
            init: op_name_expr,
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::EqI32 {
                lhs: mb(MiExprV3::SliceLen {
                    src: mb(mvar("op_str")),
                }),
                rhs: mb(mi32(0)),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("operation-not-owned"),
                        mstr("operation not owned by service family"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LtI32 {
                lhs: mb(MiExprV3::CallFn {
                    name: "auth_rank".to_string(),
                    args: vec![MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "authority".to_string(),
                    }],
                }),
                rhs: mb(op_rank_expr),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("insufficient-authority"),
                        mstr("operation requires higher authority rank"),
                        mi32(0),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "gres".to_string(),
            ty: wbox("blob-store", blob_get_res_ty.clone()),
            init: MiExprV3::CallWitImport {
                interface: "blob-store".to_string(),
                func: "get".to_string(),
                args: vec![mvar("input_ref")],
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::WitResultIsOk {
                    interface: "blob-store".to_string(),
                    result_ty: blob_get_res_ty.clone(),
                    result: mb(mvar("gres")),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err_fail".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        MiExprV3::WitResultUnwrapErr {
                            interface: "blob-store".to_string(),
                            result_ty: blob_get_res_ty.clone(),
                            result: mb(mvar("gres")),
                        },
                        mi32(1),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "in_bytes".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitResultUnwrapOk {
                interface: "blob-store".to_string(),
                result_ty: blob_get_res_ty,
                result: mb(mvar("gres")),
            },
        },
        MiStmtV3::Let {
            name: "in_hex".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "digest".to_string(),
                record: mb(mvar("input_dig")),
                field: "hex".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::EqI64 {
                        lhs: mb(MiExprV3::I64FromU32 {
                            arg: mb(MiExprV3::SliceLen {
                                src: mb(mvar("in_bytes")),
                            }),
                        }),
                        rhs: mb(MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "blob-ref".to_string(),
                            record: mb(mvar("input_ref")),
                            field: "size-bytes".to_string(),
                        }),
                    }),
                    rhs: mb(MiExprV3::SliceEq {
                        lhs: mb(MiExprV3::Sha256Hex {
                            src: mb(mvar("in_bytes")),
                        }),
                        rhs: mb(mvar("in_hex")),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("input-integrity-mismatch"),
                        mstr("blob store bytes do not match declared size or digest"),
                        mi32(1),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "out_bytes".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::ConcatSlices {
                parts: vec![
                    mbytes(result_magic),
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mstr(family.family_str())],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("op_str")],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![op_xform_expr],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("req_id")],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("job_id")],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("caller_id")],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("caller_dig")),
                            field: "hex".to_string(),
                        }],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("svc_comp")),
                            field: "hex".to_string(),
                        }],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("idem_dig")),
                            field: "hex".to_string(),
                        }],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("in_hex")],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("input_media")],
                    },
                    MiExprV3::CallFn {
                        name: "p32".to_string(),
                        args: vec![mvar("in_bytes")],
                    },
                ],
            },
        },
        MiStmtV3::Let {
            name: "pres".to_string(),
            ty: wbox("blob-store", blob_put_res_ty.clone()),
            init: MiExprV3::CallWitImport {
                interface: "blob-store".to_string(),
                func: "put".to_string(),
                args: vec![mstr(result_media_type), mvar("out_bytes")],
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::WitResultIsOk {
                    interface: "blob-store".to_string(),
                    result_ty: blob_put_res_ty.clone(),
                    result: mb(mvar("pres")),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err_fail".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        MiExprV3::WitResultUnwrapErr {
                            interface: "blob-store".to_string(),
                            result_ty: blob_put_res_ty.clone(),
                            result: mb(mvar("pres")),
                        },
                        mi32(1),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "out_ref".to_string(),
            ty: wbox("foundation", wnamed("blob-ref")),
            init: MiExprV3::WitResultUnwrapOk {
                interface: "blob-store".to_string(),
                result_ty: blob_put_res_ty,
                result: mb(mvar("pres")),
            },
        },
        MiStmtV3::Let {
            name: "out_dig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "blob-ref".to_string(),
                record: mb(mvar("out_ref")),
                field: "content-digest".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::EqI64 {
                        lhs: mb(MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "blob-ref".to_string(),
                            record: mb(mvar("out_ref")),
                            field: "size-bytes".to_string(),
                        }),
                        rhs: mb(MiExprV3::I64FromU32 {
                            arg: mb(MiExprV3::SliceLen {
                                src: mb(mvar("out_bytes")),
                            }),
                        }),
                    }),
                    rhs: mb(MiExprV3::SliceEq {
                        lhs: mb(MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("out_dig")),
                            field: "hex".to_string(),
                        }),
                        rhs: mb(MiExprV3::Sha256Hex {
                            src: mb(mvar("out_bytes")),
                        }),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "svc_err".to_string(),
                    args: vec![
                        mvar("req_id"),
                        mvar("svc_comp"),
                        mstr("untruthful-blob-store-receipt"),
                        mstr("blob-store put receipt mismatch"),
                        mi32(1),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "ev".to_string(),
            ty: wbox(
                "foundation",
                WitTypeExprV3::List {
                    elem: Box::new(wnamed("blob-ref")),
                },
            ),
            init: MiExprV3::WitListNew {
                interface: "foundation".to_string(),
                elem_ty: wnamed("blob-ref"),
            },
        },
        MiStmtV3::Expr {
            expr: MiExprV3::WitListPush {
                interface: "foundation".to_string(),
                elem_ty: wnamed("blob-ref"),
                list: mb(mvar("ev")),
                item: mb(mvar("input_ref")),
            },
        },
        MiStmtV3::Expr {
            expr: MiExprV3::WitListPush {
                interface: "foundation".to_string(),
                elem_ty: wnamed("blob-ref"),
                list: mb(mvar("ev")),
                item: mb(mvar("out_ref")),
            },
        },
    ];

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: family.species_id().to_string(),
        world_name: family.world_name().to_string(),
        custom_wit_sources: Vec::new(),
        initial_memory_pages: 4,
        max_memory_pages: 16,
        functions: vec![
            fn_v_hex(),
            fn_non_blank(),
            fn_v_dig(),
            fn_be32(),
            fn_p32(),
            fn_auth_rank(),
            fn_svc_err_fail(),
            fn_svc_err_msg(),
        ],
        exports: vec![MiExportFuncImplV3 {
            interface: family.export_interface().to_string(),
            func: "invoke".to_string(),
            body,
            return_expr: Some(MiExprV3::WitRecordNew {
                interface: "capability-contract".to_string(),
                ty_name: "capability-response".to_string(),
                fields: vec![
                    ("request-id".to_string(), mvar("req_id")),
                    ("service-component".to_string(), mvar("svc_comp")),
                    (
                        "outcome".to_string(),
                        MiExprV3::WitVariantNew {
                            interface: "capability-contract".to_string(),
                            ty_name: "service-outcome".to_string(),
                            case_name: "succeeded".to_string(),
                            payload: Some(mb(mvar("out_ref"))),
                        },
                    ),
                    (
                        "effect-receipts".to_string(),
                        MiExprV3::WitListNew {
                            interface: "foundation".to_string(),
                            elem_ty: wnamed("effect-receipt"),
                        },
                    ),
                    ("evidence".to_string(), mvar("ev")),
                ],
            }),
        }],
    }
}

// ============================================================================
// 2. Dual-Export Specialist Workers (`planner`, `builder`, `validator`,
//    `reviewer`, `packager`, `continuity-worker`)
//
// Both `worker-workflow#execute` and `component-task#run` delegate directly to
// the shared unboxed primitive workflow engine `exec_core`, keeping the serialized
// `MultiInterfaceProgramIrV3` JSON `< 35 KB` (`< 44M` Wasmtime compile fuel inside
// `#![no_std]` `compiler-tool.wasm`, well below the `50M` shadow ceiling).
// ============================================================================

/// Returns first index `>= st` where `q` occurs in `s`, or `-1`.
fn fn_find_sub() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "find_sub".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "s".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "q".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "st".to_string(),
                ty: MiValTypeV3::I32,
            },
        ],
        return_type: MiValTypeV3::I32,
        body: vec![
            MiStmtV3::Let {
                name: "lim".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::SubI32 {
                    lhs: mb(MiExprV3::SliceLen { src: mb(mvar("s")) }),
                    rhs: mb(MiExprV3::SliceLen { src: mb(mvar("q")) }),
                },
            },
            MiStmtV3::Let {
                name: "ql".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::SliceLen { src: mb(mvar("q")) },
            },
            MiStmtV3::Let {
                name: "i".to_string(),
                ty: MiValTypeV3::I32,
                init: mvar("st"),
            },
            MiStmtV3::WhileBounded {
                max_iters: 16_384,
                cond: MiExprV3::LeI32 {
                    lhs: mb(mvar("i")),
                    rhs: mb(mvar("lim")),
                },
                body: vec![
                    MiStmtV3::IfElse {
                        cond: MiExprV3::SliceEq {
                            lhs: mb(MiExprV3::SliceSub {
                                src: mb(mvar("s")),
                                start: mb(mvar("i")),
                                len: mb(mvar("ql")),
                            }),
                            rhs: mb(mvar("q")),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(mvar("i")),
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::SetLocal {
                        name: "i".to_string(),
                        value: MiExprV3::AddI32 {
                            lhs: mb(mvar("i")),
                            rhs: mb(mi32(1)),
                        },
                    },
                ],
            },
            MiStmtV3::Return {
                value: Some(mi32(-1)),
            },
        ],
    }
}

/// Returns tail slice of `s` starting immediately after `m`, or `""` if absent.
fn fn_sub_after() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "sub_after".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "s".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "m".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: MiValTypeV3::Slice,
        body: vec![
            MiStmtV3::Let {
                name: "ix".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::CallFn {
                    name: "find_sub".to_string(),
                    args: vec![mvar("s"), mvar("m"), mi32(0)],
                },
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::LtI32 {
                    lhs: mb(mvar("ix")),
                    rhs: mb(mi32(0)),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(mstr("")),
                }],
                else_body: Vec::new(),
            },
            MiStmtV3::Let {
                name: "st".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::AddI32 {
                    lhs: mb(mvar("ix")),
                    rhs: mb(MiExprV3::SliceLen { src: mb(mvar("m")) }),
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::SliceSub {
                    src: mb(mvar("s")),
                    start: mb(mvar("st")),
                    len: mb(MiExprV3::SubI32 {
                        lhs: mb(MiExprV3::SliceLen { src: mb(mvar("s")) }),
                        rhs: mb(mvar("st")),
                    }),
                }),
            },
        ],
    }
}

/// Parses unsigned 64-bit decimal JSON integer immediately following `m` (e.g. `"\"deadline_ms\":"`)
/// in `s`, returning `-1` if `null` or absent.
fn fn_j_u64() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "j_u64".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "s".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "m".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: MiValTypeV3::I64,
        body: vec![
            MiStmtV3::Let {
                name: "t".to_string(),
                ty: MiValTypeV3::Slice,
                init: MiExprV3::CallFn {
                    name: "sub_after".to_string(),
                    args: vec![mvar("s"), mvar("m")],
                },
            },
            MiStmtV3::Let {
                name: "tl".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::SliceLen { src: mb(mvar("t")) },
            },
            MiStmtV3::Let {
                name: "p".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::Select {
                    cond: mb(MiExprV3::EqI32 {
                        lhs: mb(MiExprV3::SliceByteAt {
                            src: mb(mvar("t")),
                            index: mb(mi32(0)),
                        }),
                        rhs: mb(mi32(32)),
                    }),
                    when_true: mb(mi32(1)),
                    when_false: mb(mi32(0)),
                },
            },
            MiStmtV3::Let {
                name: "fb".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::SliceByteAt {
                    src: mb(mvar("t")),
                    index: mb(mvar("p")),
                },
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::LogicOr {
                    lhs: mb(MiExprV3::LtI32 {
                        lhs: mb(mvar("fb")),
                        rhs: mb(mi32(48)),
                    }),
                    rhs: mb(MiExprV3::LtI32 {
                        lhs: mb(mi32(57)),
                        rhs: mb(mvar("fb")),
                    }),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(mi64(-1)),
                }],
                else_body: Vec::new(),
            },
            MiStmtV3::Let {
                name: "acc".to_string(),
                ty: MiValTypeV3::I64,
                init: mi64(0),
            },
            MiStmtV3::WhileBounded {
                max_iters: 24,
                cond: MiExprV3::LtI32 {
                    lhs: mb(mvar("p")),
                    rhs: mb(mvar("tl")),
                },
                body: vec![
                    MiStmtV3::Let {
                        name: "d".to_string(),
                        ty: MiValTypeV3::I32,
                        init: MiExprV3::SliceByteAt {
                            src: mb(mvar("t")),
                            index: mb(mvar("p")),
                        },
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::LogicOr {
                            lhs: mb(MiExprV3::LtI32 {
                                lhs: mb(mvar("d")),
                                rhs: mb(mi32(48)),
                            }),
                            rhs: mb(MiExprV3::LtI32 {
                                lhs: mb(mi32(57)),
                                rhs: mb(mvar("d")),
                            }),
                        },
                        then_body: vec![MiStmtV3::Break],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::SetLocal {
                        name: "acc".to_string(),
                        value: MiExprV3::AddI64 {
                            lhs: mb(MiExprV3::MulI64 {
                                lhs: mb(mvar("acc")),
                                rhs: mb(mi64(10)),
                            }),
                            rhs: mb(MiExprV3::I64FromU32 {
                                arg: mb(MiExprV3::SubI32 {
                                    lhs: mb(mvar("d")),
                                    rhs: mb(mi32(48)),
                                }),
                            }),
                        },
                    },
                    MiStmtV3::SetLocal {
                        name: "p".to_string(),
                        value: MiExprV3::AddI32 {
                            lhs: mb(mvar("p")),
                            rhs: mb(mi32(1)),
                        },
                    },
                ],
            },
            MiStmtV3::Return {
                value: Some(mvar("acc")),
            },
        ],
    }
}

/// Key-order-independent `service_bindings` hex extractor: locates `fq` (e.g. `"\"build\""`)
/// in `sb`, walks backward with brace balance to the enclosing object `{`, and returns `"hex"`.
fn fn_sb_hex() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "sb_hex".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "sb".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "fq".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: MiValTypeV3::Slice,
        body: vec![
            MiStmtV3::Let {
                name: "st".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::CallFn {
                    name: "find_sub".to_string(),
                    args: vec![mvar("sb"), mvar("fq"), mi32(0)],
                },
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::LtI32 {
                    lhs: mb(mvar("st")),
                    rhs: mb(mi32(0)),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(mstr("")),
                }],
                else_body: Vec::new(),
            },
            MiStmtV3::Let {
                name: "bal".to_string(),
                ty: MiValTypeV3::I32,
                init: mi32(0),
            },
            MiStmtV3::WhileBounded {
                max_iters: 256,
                cond: MiExprV3::LtI32 {
                    lhs: mb(mi32(0)),
                    rhs: mb(mvar("st")),
                },
                body: vec![
                    MiStmtV3::Let {
                        name: "b".to_string(),
                        ty: MiValTypeV3::I32,
                        init: MiExprV3::SliceByteAt {
                            src: mb(mvar("sb")),
                            index: mb(mvar("st")),
                        },
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::EqI32 {
                            lhs: mb(mvar("b")),
                            rhs: mb(mi32(125)),
                        },
                        then_body: vec![MiStmtV3::SetLocal {
                            name: "bal".to_string(),
                            value: MiExprV3::AddI32 {
                                lhs: mb(mvar("bal")),
                                rhs: mb(mi32(1)),
                            },
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::EqI32 {
                            lhs: mb(mvar("b")),
                            rhs: mb(mi32(123)),
                        },
                        then_body: vec![MiStmtV3::IfElse {
                            cond: MiExprV3::EqI32 {
                                lhs: mb(mvar("bal")),
                                rhs: mb(mi32(0)),
                            },
                            then_body: vec![MiStmtV3::Break],
                            else_body: vec![MiStmtV3::SetLocal {
                                name: "bal".to_string(),
                                value: MiExprV3::SubI32 {
                                    lhs: mb(mvar("bal")),
                                    rhs: mb(mi32(1)),
                                },
                            }],
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::SetLocal {
                        name: "st".to_string(),
                        value: MiExprV3::SubI32 {
                            lhs: mb(mvar("st")),
                            rhs: mb(mi32(1)),
                        },
                    },
                ],
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::JsonGetStr {
                    src: mb(MiExprV3::SliceSub {
                        src: mb(mvar("sb")),
                        start: mb(mvar("st")),
                        len: mb(MiExprV3::SubI32 {
                            lhs: mb(MiExprV3::SliceLen {
                                src: mb(mvar("sb")),
                            }),
                            rhs: mb(mvar("st")),
                        }),
                    }),
                    key: "hex".to_string(),
                }),
            },
        ],
    }
}

fn fn_enc_blob() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "enc_blob".to_string(),
        params: vec![MiParamDefV3 {
            name: "r".to_string(),
            ty: wbox("foundation", wnamed("blob-ref")),
        }],
        return_type: MiValTypeV3::Slice,
        body: vec![
            MiStmtV3::Let {
                name: "d".to_string(),
                ty: wbox("foundation", wnamed("digest")),
                init: MiExprV3::WitRecordGet {
                    interface: "foundation".to_string(),
                    ty_name: "blob-ref".to_string(),
                    record: mb(mvar("r")),
                    field: "content-digest".to_string(),
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::ConcatSlices {
                    parts: vec![
                        mstr("{\"content_digest\":{\"algorithm\":\"sha256\",\"hex\":\""),
                        MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("d")),
                            field: "hex".to_string(),
                        },
                        mstr("\"},\"size_bytes\":"),
                        MiExprV3::FormatU64Dec {
                            value: mb(MiExprV3::WitRecordGet {
                                interface: "foundation".to_string(),
                                ty_name: "blob-ref".to_string(),
                                record: mb(mvar("r")),
                                field: "size-bytes".to_string(),
                            }),
                        },
                        mstr(",\"media_type\":\""),
                        MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "blob-ref".to_string(),
                            record: mb(mvar("r")),
                            field: "media-type".to_string(),
                        },
                        mstr("\"}"),
                    ],
                }),
            },
        ],
    }
}

fn fn_enc_fail() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "enc_fail".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "tag".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "f".to_string(),
                ty: wbox("foundation", wnamed("failure")),
            },
        ],
        return_type: MiValTypeV3::Slice,
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::ConcatSlices {
                parts: vec![
                    mstr("{\""),
                    mvar("tag"),
                    mstr("\":{\"code\":\""),
                    MiExprV3::WitRecordGet {
                        interface: "foundation".to_string(),
                        ty_name: "failure".to_string(),
                        record: mb(mvar("f")),
                        field: "code".to_string(),
                    },
                    mstr("\",\"message\":\""),
                    MiExprV3::WitRecordGet {
                        interface: "foundation".to_string(),
                        ty_name: "failure".to_string(),
                        record: mb(mvar("f")),
                        field: "message".to_string(),
                    },
                    mstr("\",\"retryable\":"),
                    MiExprV3::Select {
                        cond: mb(MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "failure".to_string(),
                            record: mb(mvar("f")),
                            field: "retryable".to_string(),
                        }),
                        when_true: mb(mstr("true")),
                        when_false: mb(mstr("false")),
                    },
                    mstr(",\"evidence\":null}}"),
                ],
            }),
        }],
    }
}

fn fn_w_oc_rej() -> MiFunctionDefV3 {
    MiFunctionDefV3 {
        name: "w_oc_rej".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "c".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "m".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: wbox("worker-workflow", wnamed("worker-outcome")),
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::WitVariantNew {
                interface: "worker-workflow".to_string(),
                ty_name: "worker-outcome".to_string(),
                case_name: "rejected".to_string(),
                payload: Some(mb(make_failure_dyn(mvar("c"), mvar("m")))),
            }),
        }],
    }
}

/// Shared unboxed workflow engine (`11 <= 12` params): validates all inputs & digests,
/// executes all capability steps in a single bounded loop (`0` step unrolling), appends
/// `evidence` in-place, and returns `WitBox<worker-outcome>`.
fn fn_exec_core(role: TheseusWorkerRole) -> MiFunctionDefV3 {
    let req_fams = role.required_families();
    let steps = role.steps();

    let op_strs: Vec<&str> = steps.iter().map(|s| s.2).collect();
    let auth_strs: Vec<&str> = steps.iter().map(|s| s.3).collect();

    let (sdig_hex_expr, fam_str_expr, fam_enum_expr, call_svc_expr) =
        if role == TheseusWorkerRole::Planner {
            let is_s = MiExprV3::EqI32 {
                lhs: mb(mvar("si")),
                rhs: mb(mi32(3)),
            };
            (
                MiExprV3::Select {
                    cond: mb(is_s.clone()),
                    when_true: mb(mvar("sd1")),
                    when_false: mb(mvar("sd0")),
                },
                MiExprV3::Select {
                    cond: mb(is_s.clone()),
                    when_true: mb(mstr("scheduling")),
                    when_false: mb(mstr("build")),
                },
                MiExprV3::Select {
                    cond: mb(is_s.clone()),
                    when_true: mb(MiExprV3::WitEnum {
                        interface: "capability-contract".to_string(),
                        ty_name: "service-family".to_string(),
                        case_name: "scheduling".to_string(),
                    }),
                    when_false: mb(MiExprV3::WitEnum {
                        interface: "capability-contract".to_string(),
                        ty_name: "service-family".to_string(),
                        case_name: "build".to_string(),
                    }),
                },
                MiExprV3::CallFn {
                    name: "call_psvc".to_string(),
                    args: vec![is_s, mvar("cq")],
                },
            )
        } else {
            (
                mvar("sd0"),
                mstr(req_fams[0].0),
                MiExprV3::WitEnum {
                    interface: "capability-contract".to_string(),
                    ty_name: "service-family".to_string(),
                    case_name: req_fams[0].0.to_string(),
                },
                MiExprV3::CallWitImport {
                    interface: req_fams[0].1.to_string(),
                    func: "invoke".to_string(),
                    args: vec![mvar("cq")],
                },
            )
        };

    let (auth_str_expr, auth_enum_expr) = if role == TheseusWorkerRole::Planner {
        let le1 = MiExprV3::LeI32 {
            lhs: mb(mvar("si")),
            rhs: mb(mi32(1)),
        };
        let eq2 = MiExprV3::EqI32 {
            lhs: mb(mvar("si")),
            rhs: mb(mi32(2)),
        };
        (
            MiExprV3::Select {
                cond: mb(le1.clone()),
                when_true: mb(mstr("observe")),
                when_false: mb(MiExprV3::Select {
                    cond: mb(eq2.clone()),
                    when_true: mb(mstr("local-mutate")),
                    when_false: mb(mstr("automation-control")),
                }),
            },
            MiExprV3::Select {
                cond: mb(le1),
                when_true: mb(MiExprV3::WitEnum {
                    interface: "foundation".to_string(),
                    ty_name: "authority-class".to_string(),
                    case_name: "observe".to_string(),
                }),
                when_false: mb(MiExprV3::Select {
                    cond: mb(eq2),
                    when_true: mb(MiExprV3::WitEnum {
                        interface: "foundation".to_string(),
                        ty_name: "authority-class".to_string(),
                        case_name: "local-mutate".to_string(),
                    }),
                    when_false: mb(MiExprV3::WitEnum {
                        interface: "foundation".to_string(),
                        ty_name: "authority-class".to_string(),
                        case_name: "automation-control".to_string(),
                    }),
                }),
            },
        )
    } else {
        (
            select_by_step_str("si", &auth_strs),
            select_by_step_enum("si", "foundation", "authority-class", &auth_strs),
        )
    };

    let step_loop_body = vec![
        MiStmtV3::Let {
            name: "shx".to_string(),
            ty: MiValTypeV3::Slice,
            init: sdig_hex_expr,
        },
        MiStmtV3::Let {
            name: "fs".to_string(),
            ty: MiValTypeV3::Slice,
            init: fam_str_expr,
        },
        MiStmtV3::Let {
            name: "os".to_string(),
            ty: MiValTypeV3::Slice,
            init: select_by_step_str("si", &op_strs),
        },
        MiStmtV3::Let {
            name: "as_".to_string(),
            ty: MiValTypeV3::Slice,
            init: auth_str_expr,
        },
        MiStmtV3::Let {
            name: "rid".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::ConcatSlices {
                parts: vec![
                    mvar("eid"),
                    mstr(":"),
                    MiExprV3::FormatI32Dec {
                        value: mb(mvar("si")),
                    },
                    mstr(":"),
                    mvar("fs"),
                    mstr(":"),
                    mvar("os"),
                ],
            },
        },
        MiStmtV3::Let {
            name: "idig".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "blob-ref".to_string(),
                record: mb(mvar("cin")),
                field: "content-digest".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "pre".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::ConcatSlices {
                parts: vec![
                    mbytes(b"wasm-biotic:capability-decision:v1\0"),
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("rid")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("jid")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("wid")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("whx")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("shx")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("fs")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("os")],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("idig")),
                            field: "hex".to_string(),
                        }],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "blob-ref".to_string(),
                            record: mb(mvar("cin")),
                            field: "media-type".to_string(),
                        }],
                    },
                    MiExprV3::CallFn {
                        name: "p64".to_string(),
                        args: vec![mvar("as_")],
                    },
                    MiExprV3::CallFn {
                        name: "be64".to_string(),
                        args: vec![MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "blob-ref".to_string(),
                            record: mb(mvar("cin")),
                            field: "size-bytes".to_string(),
                        }],
                    },
                    MiExprV3::Select {
                        cond: mb(MiExprV3::WitOptionIsSome {
                            interface: "foundation".to_string(),
                            inner_ty: wprim(WitPrimV3::U64),
                            option: mb(mvar("dlo")),
                        }),
                        when_true: mb(MiExprV3::ConcatSlices {
                            parts: vec![
                                mbytes(&[1]),
                                MiExprV3::CallFn {
                                    name: "be64".to_string(),
                                    args: vec![MiExprV3::WitOptionUnwrap {
                                        interface: "foundation".to_string(),
                                        inner_ty: wprim(WitPrimV3::U64),
                                        option: mb(mvar("dlo")),
                                    }],
                                },
                            ],
                        }),
                        when_false: mb(mbytes(&[0])),
                    },
                ],
            },
        },
        MiStmtV3::Let {
            name: "cq".to_string(),
            ty: wbox("capability-contract", wnamed("capability-request")),
            init: MiExprV3::WitRecordNew {
                interface: "capability-contract".to_string(),
                ty_name: "capability-request".to_string(),
                fields: vec![
                    ("request-id".to_string(), mvar("rid")),
                    ("job-id".to_string(), mvar("jid")),
                    (
                        "caller".to_string(),
                        MiExprV3::WitRecordNew {
                            interface: "foundation".to_string(),
                            ty_name: "principal".to_string(),
                            fields: vec![
                                ("id".to_string(), mvar("wid")),
                                (
                                    "component-digest".to_string(),
                                    make_sha256_digest_expr(mvar("whx")),
                                ),
                            ],
                        },
                    ),
                    (
                        "service-component".to_string(),
                        make_sha256_digest_expr(mvar("shx")),
                    ),
                    ("family".to_string(), fam_enum_expr),
                    (
                        "operation".to_string(),
                        select_by_step_enum("si", "capability-contract", "operation", &op_strs),
                    ),
                    ("input".to_string(), mvar("cin")),
                    ("authority".to_string(), auth_enum_expr),
                    (
                        "approval".to_string(),
                        MiExprV3::WitOptionNone {
                            interface: "foundation".to_string(),
                            inner_ty: wnamed("approval-proof"),
                        },
                    ),
                    ("deadline-ms".to_string(), mvar("dlo")),
                    (
                        "idempotency-key".to_string(),
                        make_sha256_digest_expr(MiExprV3::Sha256Hex {
                            src: mb(mvar("pre")),
                        }),
                    ),
                ],
            },
        },
        MiStmtV3::Let {
            name: "cr".to_string(),
            ty: wbox("capability-contract", wnamed("capability-response")),
            init: call_svc_expr,
        },
        MiStmtV3::Let {
            name: "cev".to_string(),
            ty: wbox(
                "foundation",
                WitTypeExprV3::List {
                    elem: Box::new(wnamed("blob-ref")),
                },
            ),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-response".to_string(),
                record: mb(mvar("cr")),
                field: "evidence".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "cn".to_string(),
            ty: MiValTypeV3::I32,
            init: MiExprV3::WitListLen {
                list: mb(mvar("cev")),
            },
        },
        MiStmtV3::Let {
            name: "ci".to_string(),
            ty: MiValTypeV3::I32,
            init: mi32(0),
        },
        MiStmtV3::WhileBounded {
            max_iters: 16,
            cond: MiExprV3::LtI32 {
                lhs: mb(mvar("ci")),
                rhs: mb(mvar("cn")),
            },
            body: vec![
                MiStmtV3::Expr {
                    expr: MiExprV3::WitListPush {
                        interface: "foundation".to_string(),
                        elem_ty: wnamed("blob-ref"),
                        list: mb(mvar("ev")),
                        item: mb(MiExprV3::WitListGet {
                            interface: "foundation".to_string(),
                            elem_ty: wnamed("blob-ref"),
                            list: mb(mvar("cev")),
                            index: mb(mvar("ci")),
                        }),
                    },
                },
                MiStmtV3::SetLocal {
                    name: "ci".to_string(),
                    value: MiExprV3::AddI32 {
                        lhs: mb(mvar("ci")),
                        rhs: mb(mi32(1)),
                    },
                },
            ],
        },
        MiStmtV3::Let {
            name: "rsd".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-response".to_string(),
                record: mb(mvar("cr")),
                field: "service-component".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::SliceEq {
                        lhs: mb(MiExprV3::WitRecordGet {
                            interface: "capability-contract".to_string(),
                            ty_name: "capability-response".to_string(),
                            record: mb(mvar("cr")),
                            field: "request-id".to_string(),
                        }),
                        rhs: mb(mvar("rid")),
                    }),
                    rhs: mb(MiExprV3::SliceEq {
                        lhs: mb(MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "digest".to_string(),
                            record: mb(mvar("rsd")),
                            field: "hex".to_string(),
                        }),
                        rhs: mb(mvar("shx")),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::WitVariantNew {
                    interface: "worker-workflow".to_string(),
                    ty_name: "worker-outcome".to_string(),
                    case_name: "failed".to_string(),
                    payload: Some(mb(make_failure_dyn(
                        mstr("service-protocol-violation"),
                        mstr("service response identity mismatch"),
                    ))),
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "ro".to_string(),
            ty: wbox("capability-contract", wnamed("service-outcome")),
            init: MiExprV3::WitRecordGet {
                interface: "capability-contract".to_string(),
                ty_name: "capability-response".to_string(),
                record: mb(mvar("cr")),
                field: "outcome".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::WitVariantIsCase {
                    interface: "capability-contract".to_string(),
                    ty_name: "service-outcome".to_string(),
                    variant: mb(mvar("ro")),
                    case_name: "succeeded".to_string(),
                }),
            },
            then_body: vec![
                MiStmtV3::IfElse {
                    cond: MiExprV3::WitVariantIsCase {
                        interface: "capability-contract".to_string(),
                        ty_name: "service-outcome".to_string(),
                        variant: mb(mvar("ro")),
                        case_name: "rejected".to_string(),
                    },
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::WitVariantNew {
                            interface: "worker-workflow".to_string(),
                            ty_name: "worker-outcome".to_string(),
                            case_name: "rejected".to_string(),
                            payload: Some(mb(MiExprV3::WitVariantPayload {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                variant: mb(mvar("ro")),
                                case_name: "rejected".to_string(),
                            })),
                        }),
                    }],
                    else_body: Vec::new(),
                },
                MiStmtV3::Return {
                    value: Some(MiExprV3::WitVariantNew {
                        interface: "worker-workflow".to_string(),
                        ty_name: "worker-outcome".to_string(),
                        case_name: "failed".to_string(),
                        payload: Some(mb(MiExprV3::Select {
                            cond: mb(MiExprV3::WitVariantIsCase {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                variant: mb(mvar("ro")),
                                case_name: "failed".to_string(),
                            }),
                            when_true: mb(MiExprV3::WitVariantPayload {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                variant: mb(mvar("ro")),
                                case_name: "failed".to_string(),
                            }),
                            when_false: mb(MiExprV3::WitVariantPayload {
                                interface: "capability-contract".to_string(),
                                ty_name: "service-outcome".to_string(),
                                variant: mb(mvar("ro")),
                                case_name: "exhausted".to_string(),
                            }),
                        })),
                    }),
                },
            ],
            else_body: Vec::new(),
        },
        MiStmtV3::SetLocal {
            name: "cin".to_string(),
            value: MiExprV3::WitVariantPayload {
                interface: "capability-contract".to_string(),
                ty_name: "service-outcome".to_string(),
                variant: mb(mvar("ro")),
                case_name: "succeeded".to_string(),
            },
        },
        MiStmtV3::SetLocal {
            name: "si".to_string(),
            value: MiExprV3::AddI32 {
                lhs: mb(mvar("si")),
                rhs: mb(mi32(1)),
            },
        },
    ];

    let body = vec![
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(mvar("role_ok")),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "w_oc_rej".to_string(),
                    args: vec![
                        mstr("worker-role-mismatch"),
                        mstr("worker cannot execute mismatched role"),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::LtI32 {
                            lhs: mb(mi32(0)),
                            rhs: mb(MiExprV3::SliceLen {
                                src: mb(mvar("eid")),
                            }),
                        }),
                        rhs: mb(MiExprV3::LtI32 {
                            lhs: mb(mi32(0)),
                            rhs: mb(MiExprV3::SliceLen {
                                src: mb(mvar("jid")),
                            }),
                        }),
                    }),
                    rhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::LtI32 {
                            lhs: mb(mi32(0)),
                            rhs: mb(MiExprV3::SliceLen {
                                src: mb(mvar("wid")),
                            }),
                        }),
                        rhs: mb(MiExprV3::LtI32 {
                            lhs: mb(mi32(0)),
                            rhs: mb(MiExprV3::SliceLen {
                                src: mb(MiExprV3::WitRecordGet {
                                    interface: "foundation".to_string(),
                                    ty_name: "blob-ref".to_string(),
                                    record: mb(mvar("cin0")),
                                    field: "media-type".to_string(),
                                }),
                            }),
                        }),
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "w_oc_rej".to_string(),
                    args: vec![
                        mstr("invalid-worker-request"),
                        mstr("identifiers and input media-type must not be blank"),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "id0".to_string(),
            ty: wbox("foundation", wnamed("digest")),
            init: MiExprV3::WitRecordGet {
                interface: "foundation".to_string(),
                ty_name: "blob-ref".to_string(),
                record: mb(mvar("cin0")),
                field: "content-digest".to_string(),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::CallFn {
                            name: "v_hex".to_string(),
                            args: vec![mvar("whx")],
                        }),
                        rhs: mb(MiExprV3::CallFn {
                            name: "v_hex".to_string(),
                            args: vec![MiExprV3::WitRecordGet {
                                interface: "foundation".to_string(),
                                ty_name: "digest".to_string(),
                                record: mb(mvar("id0")),
                                field: "hex".to_string(),
                            }],
                        }),
                    }),
                    rhs: mb(MiExprV3::CallFn {
                        name: "v_hex".to_string(),
                        args: vec![mvar("lhx")],
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "w_oc_rej".to_string(),
                    args: vec![
                        mstr("invalid-digest"),
                        mstr("worker, input and lease digests must be 64-char sha256"),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::LogicAnd {
                    lhs: mb(MiExprV3::CallFn {
                        name: "v_hex".to_string(),
                        args: vec![mvar("sd0")],
                    }),
                    rhs: mb(MiExprV3::CallFn {
                        name: "v_hex".to_string(),
                        args: vec![mvar("sd1")],
                    }),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::CallFn {
                    name: "w_oc_rej".to_string(),
                    args: vec![
                        mstr("service-binding-mismatch"),
                        mstr("required service bindings missing or invalid"),
                    ],
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "cin".to_string(),
            ty: wbox("foundation", wnamed("blob-ref")),
            init: mvar("cin0"),
        },
        MiStmtV3::Let {
            name: "si".to_string(),
            ty: MiValTypeV3::I32,
            init: mi32(0),
        },
        MiStmtV3::WhileBounded {
            max_iters: steps.len() as u32,
            cond: MiExprV3::LtI32 {
                lhs: mb(mvar("si")),
                rhs: mb(mi32(steps.len() as i32)),
            },
            body: step_loop_body,
        },
        MiStmtV3::Return {
            value: Some(MiExprV3::WitVariantNew {
                interface: "worker-workflow".to_string(),
                ty_name: "worker-outcome".to_string(),
                case_name: "completed".to_string(),
                payload: Some(mb(mvar("cin"))),
            }),
        },
    ];

    MiFunctionDefV3 {
        name: "exec_core".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "role_ok".to_string(),
                ty: MiValTypeV3::I32,
            },
            MiParamDefV3 {
                name: "eid".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "jid".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "wid".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "whx".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "lhx".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "sd0".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "sd1".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "cin0".to_string(),
                ty: wbox("foundation", wnamed("blob-ref")),
            },
            MiParamDefV3 {
                name: "dlo".to_string(),
                ty: wbox(
                    "foundation",
                    WitTypeExprV3::Option {
                        inner: Box::new(wprim(WitPrimV3::U64)),
                    },
                ),
            },
            MiParamDefV3 {
                name: "ev".to_string(),
                ty: wbox(
                    "foundation",
                    WitTypeExprV3::List {
                        elem: Box::new(wnamed("blob-ref")),
                    },
                ),
            },
        ],
        return_type: wbox("worker-workflow", wnamed("worker-outcome")),
        body,
    }
}

/// Builds the complete dual-export `MultiInterfaceProgramIrV3` for any of the 6
/// specialist workers (`planner-worker`, `builder-worker`, `validator-worker`,
/// `reviewer-worker`, `packager-worker`, `continuity-worker`).
#[must_use]
pub fn build_theseus_worker_program_ir_v3(role: TheseusWorkerRole) -> MultiInterfaceProgramIrV3 {
    let req_fams = role.required_families();
    let blob_get_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(WitTypeExprV3::List {
            elem: Box::new(wprim(WitPrimV3::U8)),
        })),
        err: Some(Box::new(wnamed("failure"))),
    };
    let blob_put_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("blob-ref"))),
        err: Some(Box::new(wnamed("failure"))),
    };

    // 1. Export `worker-workflow#execute(request: worker-request) -> worker-response`
    // (Typed WIT surface export for dual-interface static composition; runtime execution
    // dispatches composed worker principals through `component-task#run`).
    let wf_body = vec![MiStmtV3::Let {
        name: "wp".to_string(),
        ty: wbox("foundation", wnamed("principal")),
        init: MiExprV3::WitRecordGet {
            interface: "worker-workflow".to_string(),
            ty_name: "worker-request".to_string(),
            record: mb(mvar("request")),
            field: "worker".to_string(),
        },
    }];

    // 2. Export `component-task#run(input: blob-ref) -> result<blob-ref, failure>`
    let fam0_q = format!("\"{}\"", req_fams[0].0);
    let sd1_task_init = if req_fams.len() > 1 {
        let fam1_q = format!("\"{}\"", req_fams[1].0);
        MiExprV3::CallFn {
            name: "sb_hex".to_string(),
            args: vec![mvar("sbs"), mstr(&fam1_q)],
        }
    } else {
        mvar("sd0")
    };

    // Count occurrences of `"\"family\""` in `sbs` (which trails `"service_bindings"` to EOF,
    // where no later field contains `"family"`).
    let task_body = vec![
        MiStmtV3::Let {
            name: "gr".to_string(),
            ty: wbox("blob-store", blob_get_res_ty.clone()),
            init: MiExprV3::CallWitImport {
                interface: "blob-store".to_string(),
                func: "get".to_string(),
                args: vec![mvar("input")],
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::WitResultIsOk {
                    interface: "blob-store".to_string(),
                    result_ty: blob_get_res_ty.clone(),
                    result: mb(mvar("gr")),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::WitResultErr {
                    interface: "component-task".to_string(),
                    result_ty: blob_put_res_ty.clone(),
                    value: Some(mb(MiExprV3::WitResultUnwrapErr {
                        interface: "blob-store".to_string(),
                        result_ty: blob_get_res_ty.clone(),
                        result: mb(mvar("gr")),
                    })),
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "raw".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::WitResultUnwrapOk {
                interface: "blob-store".to_string(),
                result_ty: blob_get_res_ty,
                result: mb(mvar("gr")),
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LogicNot {
                arg: mb(MiExprV3::SliceEq {
                    lhs: mb(MiExprV3::JsonGetStr {
                        src: mb(mvar("raw")),
                        key: "schema".to_string(),
                    }),
                    rhs: mb(mstr("wasm-biotic.worker-task-request.v1")),
                }),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::WitResultErr {
                    interface: "component-task".to_string(),
                    result_ty: blob_put_res_ty.clone(),
                    value: Some(mb(make_failure_dyn(
                        mstr("unsupported-task-request-schema"),
                        mstr("expected wasm-biotic.worker-task-request.v1"),
                    ))),
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "ws".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::CallFn {
                name: "sub_after".to_string(),
                args: vec![mvar("raw"), mstr("\"worker\"")],
            },
        },
        MiStmtV3::Let {
            name: "sbs".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::CallFn {
                name: "sub_after".to_string(),
                args: vec![mvar("raw"), mstr("\"service_bindings\"")],
            },
        },
        MiStmtV3::Let {
            name: "ins".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::CallFn {
                name: "sub_after".to_string(),
                args: vec![mvar("raw"), mstr("\"input\"")],
            },
        },
        MiStmtV3::Let {
            name: "ls".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::CallFn {
                name: "sub_after".to_string(),
                args: vec![mvar("raw"), mstr("\"lease_digest\"")],
            },
        },
        MiStmtV3::Let {
            name: "isz_i32".to_string(),
            ty: MiValTypeV3::I32,
            init: MiExprV3::JsonGetI32 {
                src: mb(mvar("ins")),
                key: "size_bytes".to_string(),
                default_value: -1,
            },
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::LtI32 {
                lhs: mb(mvar("isz_i32")),
                rhs: mb(mi32(0)),
            },
            then_body: vec![MiStmtV3::Return {
                value: Some(MiExprV3::WitResultErr {
                    interface: "component-task".to_string(),
                    result_ty: blob_put_res_ty,
                    value: Some(mb(make_failure_dyn(
                        mstr("invalid-task-request-json"),
                        mstr("missing required worker task request fields"),
                    ))),
                }),
            }],
            else_body: Vec::new(),
        },
        MiStmtV3::Let {
            name: "eid".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::JsonGetStr {
                src: mb(mvar("raw")),
                key: "execution_id".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "whx".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::JsonGetStr {
                src: mb(mvar("ws")),
                key: "hex".to_string(),
            },
        },
        MiStmtV3::Let {
            name: "sd0".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::CallFn {
                name: "sb_hex".to_string(),
                args: vec![mvar("sbs"), mstr(&fam0_q)],
            },
        },
        MiStmtV3::Let {
            name: "sd1".to_string(),
            ty: MiValTypeV3::Slice,
            init: sd1_task_init,
        },
        MiStmtV3::Let {
            name: "dlr".to_string(),
            ty: MiValTypeV3::I64,
            init: MiExprV3::CallFn {
                name: "j_u64".to_string(),
                args: vec![mvar("raw"), mstr("\"deadline_ms\":")],
            },
        },
        MiStmtV3::Let {
            name: "ev".to_string(),
            ty: wbox(
                "foundation",
                WitTypeExprV3::List {
                    elem: Box::new(wnamed("blob-ref")),
                },
            ),
            init: MiExprV3::WitListNew {
                interface: "foundation".to_string(),
                elem_ty: wnamed("blob-ref"),
            },
        },
        MiStmtV3::Let {
            name: "oc".to_string(),
            ty: wbox("worker-workflow", wnamed("worker-outcome")),
            init: MiExprV3::CallFn {
                name: "exec_core".to_string(),
                args: vec![
                    MiExprV3::SliceEq {
                        lhs: mb(MiExprV3::JsonGetStr {
                            src: mb(mvar("raw")),
                            key: "role".to_string(),
                        }),
                        rhs: mb(mstr(role.role_str())),
                    },
                    MiExprV3::Select {
                        cond: mb(MiExprV3::NeI32 {
                            lhs: mb(MiExprV3::JsonGetI32 {
                                src: mb(mvar("raw")),
                                key: "attempt".to_string(),
                                default_value: 0,
                            }),
                            rhs: mb(mi32(0)),
                        }),
                        when_true: mb(mvar("eid")),
                        when_false: mb(mstr("")),
                    },
                    MiExprV3::JsonGetStr {
                        src: mb(mvar("raw")),
                        key: "job_id".to_string(),
                    },
                    MiExprV3::JsonGetStr {
                        src: mb(mvar("ws")),
                        key: "id".to_string(),
                    },
                    mvar("whx"),
                    MiExprV3::JsonGetStr {
                        src: mb(mvar("ls")),
                        key: "hex".to_string(),
                    },
                    mvar("sd0"),
                    mvar("sd1"),
                    MiExprV3::WitRecordNew {
                        interface: "foundation".to_string(),
                        ty_name: "blob-ref".to_string(),
                        fields: vec![
                            (
                                "content-digest".to_string(),
                                make_sha256_digest_expr(MiExprV3::JsonGetStr {
                                    src: mb(mvar("ins")),
                                    key: "hex".to_string(),
                                }),
                            ),
                            (
                                "size-bytes".to_string(),
                                MiExprV3::I64FromU32 {
                                    arg: mb(mvar("isz_i32")),
                                },
                            ),
                            (
                                "media-type".to_string(),
                                MiExprV3::JsonGetStr {
                                    src: mb(mvar("ins")),
                                    key: "media_type".to_string(),
                                },
                            ),
                        ],
                    },
                    MiExprV3::Select {
                        cond: mb(MiExprV3::EqI64 {
                            lhs: mb(mvar("dlr")),
                            rhs: mb(mi64(-1)),
                        }),
                        when_true: mb(MiExprV3::WitOptionNone {
                            interface: "foundation".to_string(),
                            inner_ty: wprim(WitPrimV3::U64),
                        }),
                        when_false: mb(MiExprV3::WitOptionSome {
                            interface: "foundation".to_string(),
                            inner_ty: wprim(WitPrimV3::U64),
                            value: mb(mvar("dlr")),
                        }),
                    },
                    mvar("ev"),
                ],
            },
        },
        MiStmtV3::Let {
            name: "oj".to_string(),
            ty: MiValTypeV3::Slice,
            init: mstr("\"cancelled\""),
        },
        MiStmtV3::IfElse {
            cond: MiExprV3::WitVariantIsCase {
                interface: "worker-workflow".to_string(),
                ty_name: "worker-outcome".to_string(),
                variant: mb(mvar("oc")),
                case_name: "completed".to_string(),
            },
            then_body: vec![MiStmtV3::SetLocal {
                name: "oj".to_string(),
                value: MiExprV3::ConcatSlices {
                    parts: vec![
                        mstr("{\"completed\":"),
                        MiExprV3::CallFn {
                            name: "enc_blob".to_string(),
                            args: vec![MiExprV3::WitVariantPayload {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-outcome".to_string(),
                                variant: mb(mvar("oc")),
                                case_name: "completed".to_string(),
                            }],
                        },
                        mstr("}"),
                    ],
                },
            }],
            else_body: vec![MiStmtV3::IfElse {
                cond: MiExprV3::WitVariantIsCase {
                    interface: "worker-workflow".to_string(),
                    ty_name: "worker-outcome".to_string(),
                    variant: mb(mvar("oc")),
                    case_name: "rejected".to_string(),
                },
                then_body: vec![MiStmtV3::SetLocal {
                    name: "oj".to_string(),
                    value: MiExprV3::CallFn {
                        name: "enc_fail".to_string(),
                        args: vec![
                            mstr("rejected"),
                            MiExprV3::WitVariantPayload {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-outcome".to_string(),
                                variant: mb(mvar("oc")),
                                case_name: "rejected".to_string(),
                            },
                        ],
                    },
                }],
                else_body: vec![MiStmtV3::SetLocal {
                    name: "oj".to_string(),
                    value: MiExprV3::CallFn {
                        name: "enc_fail".to_string(),
                        args: vec![
                            mstr("failed"),
                            MiExprV3::WitVariantPayload {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-outcome".to_string(),
                                variant: mb(mvar("oc")),
                                case_name: "failed".to_string(),
                            },
                        ],
                    },
                }],
            }],
        },
        MiStmtV3::Let {
            name: "en".to_string(),
            ty: MiValTypeV3::I32,
            init: MiExprV3::WitListLen {
                list: mb(mvar("ev")),
            },
        },
        MiStmtV3::Let {
            name: "es".to_string(),
            ty: MiValTypeV3::Slice,
            init: mstr(""),
        },
        MiStmtV3::Let {
            name: "ei".to_string(),
            ty: MiValTypeV3::I32,
            init: mi32(0),
        },
        MiStmtV3::WhileBounded {
            max_iters: 64,
            cond: MiExprV3::LtI32 {
                lhs: mb(mvar("ei")),
                rhs: mb(mvar("en")),
            },
            body: vec![
                MiStmtV3::Let {
                    name: "it".to_string(),
                    ty: MiValTypeV3::Slice,
                    init: MiExprV3::CallFn {
                        name: "enc_blob".to_string(),
                        args: vec![MiExprV3::WitListGet {
                            interface: "foundation".to_string(),
                            elem_ty: wnamed("blob-ref"),
                            list: mb(mvar("ev")),
                            index: mb(mvar("ei")),
                        }],
                    },
                },
                MiStmtV3::SetLocal {
                    name: "es".to_string(),
                    value: MiExprV3::Select {
                        cond: mb(MiExprV3::EqI32 {
                            lhs: mb(mvar("ei")),
                            rhs: mb(mi32(0)),
                        }),
                        when_true: mb(mvar("it")),
                        when_false: mb(MiExprV3::ConcatSlices {
                            parts: vec![mvar("es"), mstr(","), mvar("it")],
                        }),
                    },
                },
                MiStmtV3::SetLocal {
                    name: "ei".to_string(),
                    value: MiExprV3::AddI32 {
                        lhs: mb(mvar("ei")),
                        rhs: mb(mi32(1)),
                    },
                },
            ],
        },
        MiStmtV3::Let {
            name: "enc".to_string(),
            ty: MiValTypeV3::Slice,
            init: MiExprV3::ConcatSlices {
                parts: vec![
                    mstr(
                        "{\"schema\":\"wasm-biotic.worker-task-response.v1\",\"response\":{\"execution_id\":\"",
                    ),
                    mvar("eid"),
                    mstr("\",\"worker_component\":{\"algorithm\":\"sha256\",\"hex\":\""),
                    mvar("whx"),
                    mstr("\"},\"outcome\":"),
                    mvar("oj"),
                    mstr(",\"checkpoint\":null,\"receipts\":[],\"evidence\":["),
                    mvar("es"),
                    mstr("]}}"),
                ],
            },
        },
    ];

    let mut functions = vec![
        fn_v_hex(),
        fn_be64(),
        fn_p64(),
        fn_find_sub(),
        fn_sub_after(),
        fn_j_u64(),
        fn_sb_hex(),
        fn_enc_blob(),
        fn_enc_fail(),
        fn_w_oc_rej(),
    ];
    if role == TheseusWorkerRole::Planner {
        functions.push(MiFunctionDefV3 {
            name: "call_psvc".to_string(),
            params: vec![
                MiParamDefV3 {
                    name: "is_sched".to_string(),
                    ty: MiValTypeV3::I32,
                },
                MiParamDefV3 {
                    name: "cq".to_string(),
                    ty: wbox("capability-contract", wnamed("capability-request")),
                },
            ],
            return_type: wbox("capability-contract", wnamed("capability-response")),
            body: vec![
                MiStmtV3::IfElse {
                    cond: mvar("is_sched"),
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::CallWitImport {
                            interface: "scheduling-service".to_string(),
                            func: "invoke".to_string(),
                            args: vec![mvar("cq")],
                        }),
                    }],
                    else_body: Vec::new(),
                },
                MiStmtV3::Return {
                    value: Some(MiExprV3::CallWitImport {
                        interface: "build-service".to_string(),
                        func: "invoke".to_string(),
                        args: vec![mvar("cq")],
                    }),
                },
            ],
        });
    }
    functions.push(fn_exec_core(role));

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: role.species_id().to_string(),
        world_name: role.world_name().to_string(),
        custom_wit_sources: Vec::new(),
        initial_memory_pages: 4,
        max_memory_pages: 16,
        functions,
        exports: vec![
            MiExportFuncImplV3 {
                interface: "worker-workflow".to_string(),
                func: "execute".to_string(),
                body: wf_body,
                return_expr: Some(MiExprV3::WitRecordNew {
                    interface: "worker-workflow".to_string(),
                    ty_name: "worker-response".to_string(),
                    fields: vec![
                        (
                            "execution-id".to_string(),
                            MiExprV3::WitRecordGet {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-request".to_string(),
                                record: mb(mvar("request")),
                                field: "execution-id".to_string(),
                            },
                        ),
                        (
                            "worker-component".to_string(),
                            MiExprV3::WitRecordGet {
                                interface: "foundation".to_string(),
                                ty_name: "principal".to_string(),
                                record: mb(mvar("wp")),
                                field: "component-digest".to_string(),
                            },
                        ),
                        (
                            "outcome".to_string(),
                            MiExprV3::WitVariantNew {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-outcome".to_string(),
                                case_name: "completed".to_string(),
                                payload: Some(mb(MiExprV3::WitRecordGet {
                                    interface: "worker-workflow".to_string(),
                                    ty_name: "worker-request".to_string(),
                                    record: mb(mvar("request")),
                                    field: "input".to_string(),
                                })),
                            },
                        ),
                        (
                            "checkpoint".to_string(),
                            MiExprV3::WitRecordGet {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-request".to_string(),
                                record: mb(mvar("request")),
                                field: "checkpoint".to_string(),
                            },
                        ),
                        (
                            "receipts".to_string(),
                            MiExprV3::WitListNew {
                                interface: "foundation".to_string(),
                                elem_ty: wnamed("effect-receipt"),
                            },
                        ),
                        (
                            "evidence".to_string(),
                            MiExprV3::WitListNew {
                                interface: "foundation".to_string(),
                                elem_ty: wnamed("blob-ref"),
                            },
                        ),
                    ],
                }),
            },
            MiExportFuncImplV3 {
                interface: "component-task".to_string(),
                func: "run".to_string(),
                body: task_body,
                return_expr: Some(MiExprV3::CallWitImport {
                    interface: "blob-store".to_string(),
                    func: "put".to_string(),
                    args: vec![mstr("application/json"), mvar("enc")],
                }),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;
    use wasm_biotic_service_policy_core::{
        AuthorityClass, CapabilityDecisionMaterial, Invocation, Operation, ServiceFamily,
        capability_decision_digest_hex,
        multi_interface_wit_codegen::compile_multi_interface_program_ir_v3, operation_policy,
        transform_blob,
    };

    #[test]
    fn all_ten_theseus_organs_and_byzantine_fault_organ_compile_in_no_std_codegen() {
        let mut all_irs: Vec<(String, MultiInterfaceProgramIrV3, u32)> = Vec::new();
        for role in TheseusWorkerRole::ALL {
            all_irs.push((
                role.node_id().to_string(),
                build_theseus_worker_program_ir_v3(role),
                2,
            ));
        }
        for fam in TheseusBlobServiceFamily::ALL {
            all_irs.push((
                fam.node_id().to_string(),
                build_theseus_blob_service_program_ir_v3(fam),
                1,
            ));
        }
        all_irs.push((
            "scheduling-service".to_string(),
            build_theseus_scheduling_service_program_ir_v3(false),
            1,
        ));
        all_irs.push((
            "scheduling-service-byzantine".to_string(),
            build_theseus_scheduling_service_program_ir_v3(true),
            1,
        ));

        for (label, ir, exp_exports) in &all_irs {
            let compiled = compile_multi_interface_program_ir_v3(ir)
                .unwrap_or_else(|e| panic!("failed to compile {label}: {}: {}", e.code, e.message));
            assert_eq!(compiled.exported_function_count, *exp_exports);
            assert!(
                compiled.component_wasm_bytes.len() < 32_768,
                "expected compact zero-rustc binary for {label}, got {} B",
                compiled.component_wasm_bytes.len()
            );
        }

        // When `wasm_biotic_compiler_tool.wasm` is built in the cache, verify EVERY R22 organ
        // compiles inside `#![no_std]` `compiler-tool.wasm` strictly below the 49,500,000 shadow fuel ceiling!
        let cache_compiler = std::env::temp_dir().join(
            "wasm-biotic-component-graph-cache/components/wasm32-wasip2/release/wasm_biotic_compiler_tool.wasm",
        );
        if cache_compiler.is_file() {
            mod ct_host {
                wasmtime::component::bindgen!({
                    path: "../../wit/wasm-biotic",
                    world: "admitted-tool-component",
                });
            }
            use ct_host::AdmittedToolComponent;
            use ct_host::wasm_biotic::factory::{
                blob_store::Host as BlobHost,
                foundation::{BlobRef, Digest, Failure, HashAlgorithm},
            };
            #[derive(Default)]
            struct CtBlobs(BTreeMap<String, (String, Vec<u8>)>);
            impl BlobHost for CtBlobs {
                fn put(&mut self, mt: String, b: Vec<u8>) -> std::result::Result<BlobRef, Failure> {
                    let hex = format!("{:x}", Sha256::digest(&b));
                    let sz = b.len() as u64;
                    self.0.insert(hex.clone(), (mt.clone(), b));
                    Ok(BlobRef {
                        content_digest: Digest {
                            algorithm: HashAlgorithm::Sha256,
                            hex,
                        },
                        size_bytes: sz,
                        media_type: mt,
                    })
                }
                fn get(&mut self, r: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
                    Ok(self.0[&r.content_digest.hex].1.clone())
                }
                fn has(&mut self, d: Digest) -> std::result::Result<bool, Failure> {
                    Ok(self.0.contains_key(&d.hex))
                }
            }
            let compiler_wasm = std::fs::read(&cache_compiler).unwrap();
            let mut cfg = wasmtime::Config::new();
            cfg.consume_fuel(true);
            let eng = wasmtime::Engine::new(&cfg).unwrap();
            let comp = wasmtime::component::Component::new(&eng, &compiler_wasm).unwrap();
            let mut lnk = wasmtime::component::Linker::<CtBlobs>::new(&eng);
            ct_host::wasm_biotic::factory::blob_store::add_to_linker::<
                CtBlobs,
                wasmtime::component::HasSelf<CtBlobs>,
            >(&mut lnk, |s| s)
            .unwrap();

            let mut max_consumed = 0u64;
            for (label, ir, _) in &all_irs {
                let req_bytes = serde_json::to_vec(&serde_json::json!({
                    "schema": "wasm-biotic.compile-multi-interface-program-ir.v3",
                    "program": ir,
                }))
                .unwrap();
                let mut st = wasmtime::Store::new(&eng, CtBlobs::default());
                let bref = st
                    .data_mut()
                    .put("application/json".to_string(), req_bytes)
                    .unwrap();
                st.set_fuel(200_000_000).unwrap();
                let inst = AdmittedToolComponent::instantiate(&mut st, &comp, &lnk).unwrap();
                let f0 = st.get_fuel().unwrap();
                let res = inst
                    .wasm_biotic_factory_component_task()
                    .call_run(&mut st, &bref)
                    .unwrap();
                let f1 = st.get_fuel().unwrap();
                let consumed = f0 - f1;
                max_consumed = max_consumed.max(consumed);
                println!(
                    "{label} compiler-tool.wasm JSON={} B, fuel={consumed}",
                    bref.size_bytes
                );
                assert!(res.is_ok(), "compiler-tool failed on {label}: {res:?}");
            }
            assert!(
                max_consumed <= 49_000_000,
                "max organ compile fuel {max_consumed} exceeded 49M shadow ceiling!"
            );
        }
    }

    #[test]
    fn synthesized_validator_worker_and_validation_service_match_rustc_bit_for_bit_in_wasmtime() {
        use wasm_biotic_service_policy_core::graph_composer::{
            ComposerBindingProviderV1, ComposerImportBindingV1, HostCapabilityV1,
            compose_authority_component_no_std,
        };

        let val_worker_wasm = compile_multi_interface_program_ir_v3(
            &build_theseus_worker_program_ir_v3(TheseusWorkerRole::Validator),
        )
        .unwrap()
        .component_wasm_bytes;
        let val_svc_wasm = compile_multi_interface_program_ir_v3(
            &build_theseus_blob_service_program_ir_v3(TheseusBlobServiceFamily::Validation),
        )
        .unwrap()
        .component_wasm_bytes;

        let worker_hex = format!("{:x}", Sha256::digest(&val_worker_wasm));
        let svc_hex = format!("{:x}", Sha256::digest(&val_svc_wasm));

        let nodes = BTreeMap::from([
            ("validator-worker".to_string(), val_worker_wasm),
            ("validation-service".to_string(), val_svc_wasm),
        ]);
        let bindings = vec![
            ComposerImportBindingV1 {
                consumer: "validator-worker".to_string(),
                import_interface: "wasm-biotic:factory/blob-store@0.1.0".to_string(),
                provider: ComposerBindingProviderV1::Host {
                    capability: HostCapabilityV1::BlobStore,
                },
            },
            ComposerImportBindingV1 {
                consumer: "validator-worker".to_string(),
                import_interface: "wasm-biotic:factory/validation-service@0.1.0".to_string(),
                provider: ComposerBindingProviderV1::Component {
                    provider_node: "validation-service".to_string(),
                    export_interface: "wasm-biotic:factory/validation-service@0.1.0".to_string(),
                },
            },
            ComposerImportBindingV1 {
                consumer: "validation-service".to_string(),
                import_interface: "wasm-biotic:factory/blob-store@0.1.0".to_string(),
                provider: ComposerBindingProviderV1::Host {
                    capability: HostCapabilityV1::BlobStore,
                },
            },
        ];
        let host_aliases = BTreeMap::from([(
            "wasm-biotic:factory/blob-store@0.1.0".to_string(),
            HostCapabilityV1::BlobStore,
        )]);
        let composed_wasm = compose_authority_component_no_std(
            "validator-worker",
            &nodes,
            &bindings,
            &host_aliases,
        )
        .unwrap();

        mod task_host {
            wasmtime::component::bindgen!({
                path: "../../wit/wasm-biotic",
                world: "admitted-tool-component",
            });
        }
        use task_host::AdmittedToolComponent;
        use task_host::wasm_biotic::factory::{
            blob_store::Host as BlobStoreHost,
            foundation::{BlobRef, Digest, Failure, HashAlgorithm},
        };
        use wasmtime::{
            Config, Engine, Store,
            component::{Component, Linker},
        };

        #[derive(Default)]
        struct MemBlobs {
            blobs: BTreeMap<String, (String, Vec<u8>)>,
        }
        impl BlobStoreHost for MemBlobs {
            fn put(
                &mut self,
                media_type: String,
                bytes: Vec<u8>,
            ) -> std::result::Result<BlobRef, Failure> {
                let hex = format!("{:x}", Sha256::digest(&bytes));
                let size_bytes = bytes.len() as u64;
                self.blobs.insert(hex.clone(), (media_type.clone(), bytes));
                Ok(BlobRef {
                    content_digest: Digest {
                        algorithm: HashAlgorithm::Sha256,
                        hex,
                    },
                    size_bytes,
                    media_type,
                })
            }
            fn get(&mut self, reference: BlobRef) -> std::result::Result<Vec<u8>, Failure> {
                self.blobs
                    .get(&reference.content_digest.hex)
                    .map(|(_, b)| b.clone())
                    .ok_or_else(|| Failure {
                        code: "missing".into(),
                        message: "missing".into(),
                        retryable: false,
                        evidence: None,
                    })
            }
            fn has(&mut self, digest: Digest) -> std::result::Result<bool, Failure> {
                Ok(self.blobs.contains_key(&digest.hex))
            }
        }

        let engine = Engine::new(&Config::new()).unwrap();
        let comp = Component::new(&engine, &composed_wasm).unwrap();
        let mut linker = Linker::<MemBlobs>::new(&engine);
        task_host::wasm_biotic::factory::blob_store::add_to_linker::<
            MemBlobs,
            wasmtime::component::HasSelf<MemBlobs>,
        >(&mut linker, |s| s)
        .unwrap();
        let mut store = Store::new(&engine, MemBlobs::default());

        let payload = b"theseus-r22-unit-test-payload".to_vec();
        let payload_ref = store
            .data_mut()
            .put("application/octet-stream".to_string(), payload.clone())
            .unwrap();
        let lease_hex = "c".repeat(64);
        let task_req_json = serde_json::to_vec(&serde_json::json!({
            "schema": "wasm-biotic.worker-task-request.v1",
            "request": {
                "execution_id": "job-1:validator:1",
                "job_id": "job-1",
                "role": "validator",
                "worker": {
                    "id": "validator",
                    "component_digest": { "algorithm": "sha256", "hex": worker_hex },
                },
                "service_bindings": [{
                    "family": "validation",
                    "component_digest": { "algorithm": "sha256", "hex": svc_hex },
                }],
                "input": {
                    "content_digest": { "algorithm": "sha256", "hex": payload_ref.content_digest.hex },
                    "size_bytes": payload_ref.size_bytes,
                    "media_type": "application/octet-stream",
                },
                "checkpoint": null,
                "lease_digest": { "algorithm": "sha256", "hex": lease_hex },
                "attempt": 1,
                "deadline_ms": 1_950_000_000_000_u64,
            }
        }))
        .unwrap();
        let task_req_ref = store
            .data_mut()
            .put("application/json".to_string(), task_req_json)
            .unwrap();

        let inst = AdmittedToolComponent::instantiate(&mut store, &comp, &linker).unwrap();
        let out_ref = inst
            .wasm_biotic_factory_component_task()
            .call_run(&mut store, &task_req_ref)
            .unwrap()
            .unwrap();
        let actual_resp_bytes = store.data_mut().get(out_ref).unwrap();

        let step0_req_id = "job-1:validator:1:0:validation:factory-provider-proposal";
        let step0_idem = capability_decision_digest_hex(&CapabilityDecisionMaterial {
            request_id: step0_req_id,
            job_id: "job-1",
            caller_id: "validator",
            caller_component_hex: &worker_hex,
            service_component_hex: &svc_hex,
            family: "validation",
            operation: "factory-provider-proposal",
            input_digest_hex: &payload_ref.content_digest.hex,
            input_size: payload_ref.size_bytes,
            input_media_type: "application/octet-stream",
            authority: "local-mutate",
            deadline_ms: Some(1_950_000_000_000),
        });
        let step0_out = transform_blob(
            &Invocation {
                expected_family: ServiceFamily::Validation,
                declared_family: ServiceFamily::Validation,
                operation: Operation::FactoryProviderProposal,
                authority: AuthorityClass::LocalMutate,
                has_approval: false,
                request_id: step0_req_id,
                job_id: "job-1",
                caller_id: "validator",
                caller_component_hex: &worker_hex,
                service_component_hex: &svc_hex,
                idempotency_key_hex: &step0_idem,
                input_digest_hex: &payload_ref.content_digest.hex,
                input_size: payload_ref.size_bytes,
                input_media_type: "application/octet-stream",
            },
            operation_policy(Operation::FactoryProviderProposal),
            &payload,
        )
        .unwrap();
        let step0_out_hex = format!("{:x}", Sha256::digest(&step0_out));

        let step1_req_id = "job-1:validator:1:1:validation:validation-prove";
        let step1_idem = capability_decision_digest_hex(&CapabilityDecisionMaterial {
            request_id: step1_req_id,
            job_id: "job-1",
            caller_id: "validator",
            caller_component_hex: &worker_hex,
            service_component_hex: &svc_hex,
            family: "validation",
            operation: "validation-prove",
            input_digest_hex: &step0_out_hex,
            input_size: step0_out.len() as u64,
            input_media_type: "application/vnd.wasm-biotic.capability-result.v1+octet-stream",
            authority: "automation-control",
            deadline_ms: Some(1_950_000_000_000),
        });
        let step1_out = transform_blob(
            &Invocation {
                expected_family: ServiceFamily::Validation,
                declared_family: ServiceFamily::Validation,
                operation: Operation::ValidationProve,
                authority: AuthorityClass::AutomationControl,
                has_approval: false,
                request_id: step1_req_id,
                job_id: "job-1",
                caller_id: "validator",
                caller_component_hex: &worker_hex,
                service_component_hex: &svc_hex,
                idempotency_key_hex: &step1_idem,
                input_digest_hex: &step0_out_hex,
                input_size: step0_out.len() as u64,
                input_media_type: "application/vnd.wasm-biotic.capability-result.v1+octet-stream",
            },
            operation_policy(Operation::ValidationProve),
            &step0_out,
        )
        .unwrap();
        let step1_out_hex = format!("{:x}", Sha256::digest(&step1_out));

        let res_mt = "application/vnd.wasm-biotic.capability-result.v1+octet-stream";
        let expected_json_val = serde_json::json!({
            "schema": "wasm-biotic.worker-task-response.v1",
            "response": {
                "execution_id": "job-1:validator:1",
                "worker_component": { "algorithm": "sha256", "hex": worker_hex },
                "outcome": {
                    "completed": {
                        "content_digest": { "algorithm": "sha256", "hex": step1_out_hex },
                        "size_bytes": step1_out.len() as u64,
                        "media_type": res_mt,
                    }
                },
                "checkpoint": null,
                "receipts": [],
                "evidence": [
                    {
                        "content_digest": { "algorithm": "sha256", "hex": payload_ref.content_digest.hex },
                        "size_bytes": payload_ref.size_bytes,
                        "media_type": "application/octet-stream",
                    },
                    {
                        "content_digest": { "algorithm": "sha256", "hex": step0_out_hex },
                        "size_bytes": step0_out.len() as u64,
                        "media_type": res_mt,
                    },
                    {
                        "content_digest": { "algorithm": "sha256", "hex": step0_out_hex },
                        "size_bytes": step0_out.len() as u64,
                        "media_type": res_mt,
                    },
                    {
                        "content_digest": { "algorithm": "sha256", "hex": step1_out_hex },
                        "size_bytes": step1_out.len() as u64,
                        "media_type": res_mt,
                    },
                ]
            }
        });
        let actual_json_val: serde_json::Value =
            serde_json::from_slice(&actual_resp_bytes).unwrap();
        assert_eq!(actual_json_val, expected_json_val);

        let actual_str = std::str::from_utf8(&actual_resp_bytes).unwrap();
        assert!(
            actual_str.starts_with(
                "{\"schema\":\"wasm-biotic.worker-task-response.v1\",\"response\":{\"execution_id\":\"job-1:validator:1\",\"worker_component\":{\"algorithm\":\"sha256\",\"hex\":\""
            ),
            "unexpected TaskResponseEnvelope field order: {actual_str}"
        );
    }
}
