#![forbid(unsafe_code)]

//! R13 Pure `#![no_std]` Component Model Import-Alias Rewriter & Multi-Component
//! Graph Composer (`graph_composer`).
//!
//! Executes inside `compiler-tool` and `packaging-service` (`#![no_std]` Wasm)
//! without invoking host `wasm-tools compose`, `wasm-encoder`, or `rustc`:
//! 1. Derives exact `R2` `PrincipalSeedMaterialV1` and `HostImportAliasMaterialV1`
//!    per-consumer cryptographic import aliases (`wasm-biotic:factory/host-<hex>@0.1.0`);
//! 2. Rewrites top-level (`depth == 0`) Component Import Sections (`id = 0x0a`)
//!    deterministically while preserving inner nested components untouched;
//! 3. Composes arbitrary multi-component `wasm-biotic:factory@0.1.0` static
//!    authority closures (`factory-control` -> `factory-root.wasm`, plus the 6
//!    governed worker authorities) directly into valid Component Model binaries
//!    (`\0asm\x0d\0\x01\0`).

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
    canonical_codegen::{
        push_component_extern_name, push_i64_leb, push_name, push_section, push_u32_leb,
    },
    hex_sha256,
    multi_interface_wit_codegen::{
        FACTORY_WIT_SOURCES, WitPackageBundleV3, canonical_defining_type,
        encode_imported_interface_instance_type, parse_wit_sources_v3, resolve_wit_world_v3,
    },
    stateful_wit_codegen::{read_name_str, read_u32_leb},
};

pub const PRINCIPAL_SEED_SCHEMA_V1: &str = "wasm-biotic.principal-seed.v1";
pub const HOST_IMPORT_ALIAS_MATERIAL_SCHEMA_V1: &str = "wasm-biotic.host-import-alias-material.v1";
pub const COMPOSE_GRAPH_REQUEST_SCHEMA_V1: &str = "wasm-biotic.compose-graph-in-wasm.v1";
pub const COMPOSE_GRAPH_RESULT_SCHEMA_V1: &str = "wasm-biotic.compose-graph-in-wasm-result.v1";
pub const COMPOSE_CUSTOM_WIT_GRAPH_REQUEST_SCHEMA_V2: &str =
    "wasm-biotic.compose-custom-wit-graph.v2";
pub const COMPOSE_CUSTOM_WIT_GRAPH_RESULT_SCHEMA_V2: &str =
    "wasm-biotic.compose-custom-wit-graph-result.v2";

const WIT_FOUNDATION: &str = "wasm-biotic:factory/foundation@0.1.0";
const WIT_CAPABILITY_CONTRACT: &str = "wasm-biotic:factory/capability-contract@0.1.0";
const WIT_WORKER_WORKFLOW: &str = "wasm-biotic:factory/worker-workflow@0.1.0";

/// Closed 8-interface substrate capability enum matching `wasm-biotic-kernel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostCapabilityV1 {
    BlobStore,
    TransactionStore,
    Clock,
    ComponentRunner,
    HttpTransport,
    KeyService,
    Activation,
    AuditLog,
}

impl HostCapabilityV1 {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::BlobStore => "blob-store",
            Self::TransactionStore => "transaction-store",
            Self::Clock => "clock",
            Self::ComponentRunner => "component-runner",
            Self::HttpTransport => "http-transport",
            Self::KeyService => "key-service",
            Self::Activation => "activation",
            Self::AuditLog => "audit-log",
        }
    }

    #[must_use]
    pub const fn interface_name(self) -> &'static str {
        match self {
            Self::BlobStore => "wasm-biotic:factory/blob-store@0.1.0",
            Self::TransactionStore => "wasm-biotic:factory/transaction-store@0.1.0",
            Self::Clock => "wasm-biotic:factory/clock@0.1.0",
            Self::ComponentRunner => "wasm-biotic:factory/component-runner@0.1.0",
            Self::HttpTransport => "wasm-biotic:factory/http-transport@0.1.0",
            Self::KeyService => "wasm-biotic:factory/key-service@0.1.0",
            Self::Activation => "wasm-biotic:factory/activation@0.1.0",
            Self::AuditLog => "wasm-biotic:factory/audit-log@0.1.0",
        }
    }
}

/// Computes the exact canonical SHA-256 `principal_seed` (`sha256:<hex>`) for `(consumer, raw_digest)`.
#[must_use]
pub fn derive_principal_seed_v1(consumer: &str, raw_component_digest_prefixed: &str) -> String {
    // Keys in lexicographical order: authority_component_digest, consumer, schema
    let canonical = format!(
        "{{\"authority_component_digest\":{},\"consumer\":{},\"schema\":\"{PRINCIPAL_SEED_SCHEMA_V1}\"}}",
        json_quote_ascii(raw_component_digest_prefixed),
        json_quote_ascii(consumer),
    );
    format!("sha256:{}", hex_sha256(canonical.as_bytes()))
}

/// Computes the exact per-consumer Component Model host-import alias (`wasm-biotic:factory/host-<hex>@0.1.0`).
#[must_use]
pub fn derive_host_import_alias_v1(
    consumer: &str,
    raw_component_digest_prefixed: &str,
    capability: HostCapabilityV1,
) -> String {
    // Keys in lexicographical order: authority_component_digest, capability, consumer, schema, source_import
    let canonical = format!(
        "{{\"authority_component_digest\":{},\"capability\":{},\"consumer\":{},\"schema\":\"{HOST_IMPORT_ALIAS_MATERIAL_SCHEMA_V1}\",\"source_import\":{}}}",
        json_quote_ascii(raw_component_digest_prefixed),
        json_quote_ascii(capability.wire_name()),
        json_quote_ascii(consumer),
        json_quote_ascii(capability.interface_name()),
    );
    let hex = hex_sha256(canonical.as_bytes());
    format!("wasm-biotic:factory/host-{hex}@0.1.0")
}

fn json_quote_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// `#![no_std]` Top-Level Component Import/Export Inspector & Alias Rewriter
// ---------------------------------------------------------------------------

fn read_component_extern_name<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> Result<(u8, &'a str), PolicyError> {
    if *pos >= bytes.len() {
        return Err(PolicyError::new(
            "truncated-component-extern-name",
            "EOF reading ComponentExternalName discriminant",
        ));
    }
    let kind = bytes[*pos];
    *pos += 1;
    if kind > 0x01 {
        return Err(PolicyError::new(
            "invalid-component-extern-name-kind",
            format!("unsupported ComponentExternalName kind 0x{kind:02x}"),
        ));
    }
    let name = read_name_str(bytes, pos)?;
    Ok((kind, name))
}

fn read_component_type_ref<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], PolicyError> {
    let start = *pos;
    if *pos >= bytes.len() {
        return Err(PolicyError::new(
            "truncated-component-type-ref",
            "EOF reading ComponentTypeRef",
        ));
    }
    let tag = bytes[*pos];
    *pos += 1;
    match tag {
        0x00 | 0x01 | 0x04 | 0x05 => {
            // Module, Func, Component, Instance -> u32_leb index
            let _idx = read_u32_leb(bytes, pos)?;
        }
        0x02 => {
            // Value(ComponentValType): either single negative byte 0x73..0x7f or s33_leb type index
            if *pos >= bytes.len() {
                return Err(PolicyError::new("truncated-val-type", "EOF in val type"));
            }
            while *pos < bytes.len() {
                let b = bytes[*pos];
                *pos += 1;
                if (b & 0x80) == 0 {
                    break;
                }
            }
        }
        0x03 => {
            // Type(TypeBounds): 0x00 Eq(u32_leb) | 0x01 SubResource
            if *pos >= bytes.len() {
                return Err(PolicyError::new(
                    "truncated-type-bounds",
                    "EOF in type bounds",
                ));
            }
            let bkind = bytes[*pos];
            *pos += 1;
            if bkind == 0x00 {
                let _eq_idx = read_u32_leb(bytes, pos)?;
            } else if bkind != 0x01 {
                return Err(PolicyError::new(
                    "invalid-type-bounds",
                    format!("unknown TypeBounds tag 0x{bkind:02x}"),
                ));
            }
        }
        other => {
            return Err(PolicyError::new(
                "invalid-component-type-ref",
                format!("unknown ComponentTypeRef tag 0x{other:02x}"),
            ));
        }
    }
    Ok(&bytes[start..*pos])
}

/// Top-level import and export names extracted from a Component Model `.wasm` binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentTopSurface {
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

/// Inspects top-level (`depth == 0`) Component imports (`0x0a`) and exports (`0x0b`).
pub fn inspect_component_imports_exports_no_std(
    bytes: &[u8],
) -> Result<ComponentTopSurface, PolicyError> {
    if bytes.len() < 8 || &bytes[..8] != b"\0asm\x0d\0\x01\0" {
        return Err(PolicyError::new(
            "invalid-component-magic",
            "expected Component Model magic \\0asm\\x0d\\0\\x01\\0",
        ));
    }
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut pos = 8usize;
    while pos < bytes.len() {
        let sec_id = bytes[pos];
        pos += 1;
        let len = read_u32_leb(bytes, &mut pos)? as usize;
        if pos + len > bytes.len() {
            return Err(PolicyError::new(
                "truncated-component-section",
                "Component section exceeds binary length",
            ));
        }
        let payload = &bytes[pos..pos + len];
        pos += len;

        if sec_id == 0x0a {
            let mut ipos = 0usize;
            let count = read_u32_leb(payload, &mut ipos)?;
            for _ in 0..count {
                let (_kind, name) = read_component_extern_name(payload, &mut ipos)?;
                let _ty_ref = read_component_type_ref(payload, &mut ipos)?;
                imports.push(name.to_string());
            }
        } else if sec_id == 0x0b {
            let mut epos = 0usize;
            let count = read_u32_leb(payload, &mut epos)?;
            for _ in 0..count {
                let (_kind, name) = read_component_extern_name(payload, &mut epos)?;
                if epos >= payload.len() {
                    return Err(PolicyError::new(
                        "truncated-component-export",
                        "EOF in export",
                    ));
                }
                let _sort = payload[epos];
                epos += 1;
                let _idx = read_u32_leb(payload, &mut epos)?;
                if epos >= payload.len() {
                    return Err(PolicyError::new(
                        "truncated-component-export",
                        "EOF in export ty",
                    ));
                }
                let has_ty = payload[epos];
                epos += 1;
                if has_ty == 0x01 {
                    let _ty_ref = read_component_type_ref(payload, &mut epos)?;
                }
                exports.push(name.to_string());
            }
        }
    }
    Ok(ComponentTopSurface { imports, exports })
}

/// Rewrites top-level (`depth == 0`) Component imports according to `aliases`,
/// leaving nested components and all non-import sections byte-for-byte intact.
pub fn rewrite_component_host_imports_no_std(
    bytes: &[u8],
    aliases: &BTreeMap<String, String>,
) -> Result<Vec<u8>, PolicyError> {
    if bytes.len() < 8 || &bytes[..8] != b"\0asm\x0d\0\x01\0" {
        return Err(PolicyError::new(
            "invalid-component-magic",
            "expected Component Model magic \\0asm\\x0d\\0\\x01\\0",
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() + aliases.len() * 64);
    out.extend_from_slice(&bytes[..8]);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut pos = 8usize;

    while pos < bytes.len() {
        let sec_id = bytes[pos];
        pos += 1;
        let len = read_u32_leb(bytes, &mut pos)? as usize;
        if pos + len > bytes.len() {
            return Err(PolicyError::new(
                "truncated-component-section",
                "Component section exceeds binary length",
            ));
        }
        let payload = &bytes[pos..pos + len];
        pos += len;

        if sec_id == 0x0a {
            let mut ipos = 0usize;
            let count = read_u32_leb(payload, &mut ipos)?;
            let mut new_imp = Vec::with_capacity(payload.len() + 128);
            push_u32_leb(&mut new_imp, count);
            for _ in 0..count {
                let (name_kind, source_name) = read_component_extern_name(payload, &mut ipos)?;
                let ty_bytes = read_component_type_ref(payload, &mut ipos)?;
                let target_name = if let Some(alias) = aliases.get(source_name) {
                    seen.insert(source_name.to_string());
                    alias.as_str()
                } else {
                    source_name
                };
                new_imp.push(name_kind);
                push_name(&mut new_imp, target_name);
                new_imp.extend_from_slice(ty_bytes);
            }
            push_section(&mut out, 0x0a, &new_imp);
        } else {
            push_section(&mut out, sec_id, payload);
        }
    }

    let expected: BTreeSet<String> = aliases.keys().cloned().collect();
    if seen != expected {
        return Err(PolicyError::new(
            "component-import-alias-mismatch",
            format!("component import scoping saw {seen:?}, expected {expected:?}"),
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// `#![no_std]` Multi-Component Authority Composer (`wasm-biotic:factory@0.1.0`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ValTy {
    Bool,
    U8,
    U16,
    U32,
    U64,
    Str,
    Idx(u32),
}

impl ValTy {
    fn encode(self, buf: &mut Vec<u8>) {
        match self {
            Self::Bool => buf.push(0x7f),
            Self::U8 => buf.push(0x7d),
            Self::U16 => buf.push(0x7b),
            Self::U32 => buf.push(0x79),
            Self::U64 => buf.push(0x77),
            Self::Str => buf.push(0x73),
            Self::Idx(i) => push_i64_leb(buf, i64::from(i)),
        }
    }
}

struct InstTypeEncoder {
    decls: Vec<u8>,
    decl_count: u32,
    next_ty_idx: u32,
}

impl InstTypeEncoder {
    fn new() -> Self {
        Self {
            decls: Vec::new(),
            decl_count: 0,
            next_ty_idx: 0,
        }
    }

    fn alias_outer_type(&mut self, outer_ty_idx: u32) -> u32 {
        self.decls.extend_from_slice(&[0x02, 0x03, 0x02, 0x01]);
        push_u32_leb(&mut self.decls, outer_ty_idx);
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn export_eq_type(&mut self, name: &str, target_local_ty: u32) -> u32 {
        self.decls.push(0x04);
        push_component_extern_name(&mut self.decls, name);
        self.decls.extend_from_slice(&[0x03, 0x00]);
        push_u32_leb(&mut self.decls, target_local_ty);
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn import_and_export_outer_type(&mut self, name: &str, outer_ty_idx: u32) -> u32 {
        let aliased = self.alias_outer_type(outer_ty_idx);
        self.export_eq_type(name, aliased)
    }

    fn enum_ty(&mut self, cases: &[&str]) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x6d]);
        push_u32_leb(&mut self.decls, cases.len() as u32);
        for c in cases {
            push_name(&mut self.decls, c);
        }
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn list_ty(&mut self, elem: ValTy) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x70]);
        elem.encode(&mut self.decls);
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn option_ty(&mut self, inner: ValTy) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x6b]);
        inner.encode(&mut self.decls);
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn tuple_ty(&mut self, elems: &[ValTy]) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x6f]);
        push_u32_leb(&mut self.decls, elems.len() as u32);
        for e in elems {
            e.encode(&mut self.decls);
        }
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn result_ty(&mut self, ok: Option<ValTy>, err: Option<ValTy>) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x6a]);
        match ok {
            Some(v) => {
                self.decls.push(0x01);
                v.encode(&mut self.decls);
            }
            None => self.decls.push(0x00),
        }
        match err {
            Some(e) => {
                self.decls.push(0x01);
                e.encode(&mut self.decls);
            }
            None => self.decls.push(0x00),
        }
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn record_ty(&mut self, fields: &[(&str, ValTy)]) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x72]);
        push_u32_leb(&mut self.decls, fields.len() as u32);
        for &(fname, fty) in fields {
            push_name(&mut self.decls, fname);
            fty.encode(&mut self.decls);
        }
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn variant_ty(&mut self, cases: &[(&str, Option<ValTy>)]) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x71]);
        push_u32_leb(&mut self.decls, cases.len() as u32);
        for &(cname, cty) in cases {
            push_name(&mut self.decls, cname);
            match cty {
                Some(v) => {
                    self.decls.push(0x01);
                    v.encode(&mut self.decls);
                }
                None => self.decls.push(0x00),
            }
            self.decls.push(0x00); // refines: None
        }
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn func_ty(&mut self, params: &[(&str, ValTy)], result: Option<ValTy>) -> u32 {
        self.decls.extend_from_slice(&[0x01, 0x40]);
        push_u32_leb(&mut self.decls, params.len() as u32);
        for &(pname, pty) in params {
            push_name(&mut self.decls, pname);
            pty.encode(&mut self.decls);
        }
        match result {
            Some(r) => {
                self.decls.push(0x00); // single unnamed result
                r.encode(&mut self.decls);
            }
            None => {
                self.decls.extend_from_slice(&[0x01, 0x00]); // 0 named results
            }
        }
        self.decl_count += 1;
        let idx = self.next_ty_idx;
        self.next_ty_idx += 1;
        idx
    }

    fn export_func(&mut self, name: &str, fn_ty_idx: u32) {
        self.decls.push(0x04);
        push_component_extern_name(&mut self.decls, name);
        self.decls.push(0x01);
        push_u32_leb(&mut self.decls, fn_ty_idx);
        self.decl_count += 1;
    }

    fn finish(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.decls.len() + 6);
        out.push(0x42);
        push_u32_leb(&mut out, self.decl_count);
        out.extend_from_slice(&self.decls);
        out
    }
}

struct OuterFoundationTypes {
    digest: u32,
    blob_ref: u32,
    principal: u32,
    authority_class: u32,
    approval_proof: u32,
    capability_grant: u32,
    resource_limits: u32,
    failure: u32,
    effect_receipt: u32,
    terminal_outcome: u32,
}

fn encode_full_foundation_instance_type() -> Vec<u8> {
    let mut b = InstTypeEncoder::new();
    let ha0 = b.enum_ty(&["sha256"]);
    let ha = b.export_eq_type("hash-algorithm", ha0);
    let dg0 = b.record_ty(&[("algorithm", ValTy::Idx(ha)), ("hex", ValTy::Str)]);
    let dg = b.export_eq_type("digest", dg0);
    let br0 = b.record_ty(&[
        ("content-digest", ValTy::Idx(dg)),
        ("size-bytes", ValTy::U64),
        ("media-type", ValTy::Str),
    ]);
    let br = b.export_eq_type("blob-ref", br0);
    let u8_list = b.list_ty(ValTy::U8);
    let doc0 = b.record_ty(&[
        ("schema", ValTy::Str),
        ("media-type", ValTy::Str),
        ("body", ValTy::Idx(u8_list)),
    ]);
    let _doc = b.export_eq_type("document", doc0);
    let pr0 = b.record_ty(&[("id", ValTy::Str), ("component-digest", ValTy::Idx(dg))]);
    let _pr = b.export_eq_type("principal", pr0);
    let ac0 = b.enum_ty(&[
        "observe",
        "local-mutate",
        "automation-control",
        "promotion-control",
    ]);
    let _ac = b.export_eq_type("authority-class", ac0);
    let apc0 = b.enum_ty(&["automatic", "operator-required", "forbidden"]);
    let _apc = b.export_eq_type("approval-class", apc0);
    let app0 = b.record_ty(&[
        ("approval-id", ValTy::Str),
        ("decision-digest", ValTy::Idx(dg)),
        ("approver", ValTy::Str),
        ("recorded-at-ms", ValTy::U64),
        ("signature", ValTy::Idx(u8_list)),
    ]);
    let _app = b.export_eq_type("approval-proof", app0);
    let opt_br = b.option_ty(ValTy::Idx(br));
    let cg0 = b.record_ty(&[
        ("capability", ValTy::Str),
        ("scope", ValTy::Str),
        ("constraints", ValTy::Idx(opt_br)),
    ]);
    let _cg = b.export_eq_type("capability-grant", cg0);
    let rl0 = b.record_ty(&[
        ("fuel", ValTy::U64),
        ("memory-bytes", ValTy::U64),
        ("output-bytes", ValTy::U64),
        ("wall-time-ms", ValTy::U64),
    ]);
    let _rl = b.export_eq_type("resource-limits", rl0);
    let fl0 = b.record_ty(&[
        ("code", ValTy::Str),
        ("message", ValTy::Str),
        ("retryable", ValTy::Bool),
        ("evidence", ValTy::Idx(opt_br)),
    ]);
    let fl = b.export_eq_type("failure", fl0);
    let er0 = b.record_ty(&[
        ("receipt-id", ValTy::Str),
        ("request-digest", ValTy::Idx(dg)),
        ("executor-digest", ValTy::Idx(dg)),
        ("started-at-ms", ValTy::U64),
        ("finished-at-ms", ValTy::U64),
        ("outcome-digest", ValTy::Idx(dg)),
        ("audit-sequence", ValTy::U64),
    ]);
    let _er = b.export_eq_type("effect-receipt", er0);
    let to0 = b.variant_ty(&[
        ("succeeded", Some(ValTy::Idx(br))),
        ("rejected", Some(ValTy::Idx(fl))),
        ("failed", Some(ValTy::Idx(fl))),
        ("cancelled", None),
        ("exhausted", Some(ValTy::Idx(fl))),
    ]);
    let _to = b.export_eq_type("terminal-outcome", to0);
    b.finish()
}

fn encode_capability_contract_instance_type(f: &OuterFoundationTypes) -> Vec<u8> {
    let mut b = InstTypeEncoder::new();
    let pr = b.import_and_export_outer_type("principal", f.principal);
    let dg = b.import_and_export_outer_type("digest", f.digest);
    let sf0 = b.enum_ty(&[
        "build",
        "packaging",
        "validation",
        "review",
        "continuity",
        "scheduling",
        "operations",
    ]);
    let sf = b.export_eq_type("service-family", sf0);
    let op0 = b.enum_ty(&[
        "workspace-open",
        "workspace-snapshot",
        "workspace-patch",
        "candidate-build",
        "command-execute",
        "package-publish",
        "package-verify",
        "validation-prove",
        "validation-compare",
        "review-candidate",
        "evidence-publish",
        "evidence-resolve",
        "schedule-job",
        "deployment-initialize",
        "deployment-activate",
        "deployment-observe",
        "deployment-rollback",
        "operations-inspect",
        "factory-execute",
        "factory-provider-proposal",
        "factory-shadow",
        "factory-initialize",
        "factory-state-migrate",
        "factory-activate",
        "factory-observe",
        "factory-rollback",
        "factory-inspect",
    ]);
    let op = b.export_eq_type("operation", op0);
    let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
    let ac = b.import_and_export_outer_type("authority-class", f.authority_class);
    let app = b.import_and_export_outer_type("approval-proof", f.approval_proof);
    let opt_app = b.option_ty(ValTy::Idx(app));
    let opt_u64 = b.option_ty(ValTy::U64);
    let req0 = b.record_ty(&[
        ("request-id", ValTy::Str),
        ("job-id", ValTy::Str),
        ("caller", ValTy::Idx(pr)),
        ("service-component", ValTy::Idx(dg)),
        ("family", ValTy::Idx(sf)),
        ("operation", ValTy::Idx(op)),
        ("input", ValTy::Idx(br)),
        ("authority", ValTy::Idx(ac)),
        ("approval", ValTy::Idx(opt_app)),
        ("deadline-ms", ValTy::Idx(opt_u64)),
        ("idempotency-key", ValTy::Idx(dg)),
    ]);
    let _req = b.export_eq_type("capability-request", req0);
    let fl = b.import_and_export_outer_type("failure", f.failure);
    let so0 = b.variant_ty(&[
        ("succeeded", Some(ValTy::Idx(br))),
        ("rejected", Some(ValTy::Idx(fl))),
        ("failed", Some(ValTy::Idx(fl))),
        ("cancelled", None),
        ("exhausted", Some(ValTy::Idx(fl))),
    ]);
    let so = b.export_eq_type("service-outcome", so0);
    let er = b.import_and_export_outer_type("effect-receipt", f.effect_receipt);
    let er_list = b.list_ty(ValTy::Idx(er));
    let br_list = b.list_ty(ValTy::Idx(br));
    let resp0 = b.record_ty(&[
        ("request-id", ValTy::Str),
        ("service-component", ValTy::Idx(dg)),
        ("outcome", ValTy::Idx(so)),
        ("effect-receipts", ValTy::Idx(er_list)),
        ("evidence", ValTy::Idx(br_list)),
    ]);
    let _resp = b.export_eq_type("capability-response", resp0);
    let sb0 = b.record_ty(&[
        ("family", ValTy::Idx(sf)),
        ("component-digest", ValTy::Idx(dg)),
    ]);
    let _sb = b.export_eq_type("service-binding", sb0);
    b.finish()
}

fn encode_worker_workflow_type_instance(
    f: &OuterFoundationTypes,
    outer_service_binding: u32,
) -> Vec<u8> {
    let mut b = InstTypeEncoder::new();
    let dg = b.import_and_export_outer_type("digest", f.digest);
    let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
    let fl = b.import_and_export_outer_type("failure", f.failure);
    let wo0 = b.variant_ty(&[
        ("completed", Some(ValTy::Idx(br))),
        ("blocked", Some(ValTy::Idx(br))),
        ("rejected", Some(ValTy::Idx(fl))),
        ("failed", Some(ValTy::Idx(fl))),
        ("cancelled", None),
    ]);
    let wo = b.export_eq_type("worker-outcome", wo0);
    let er = b.import_and_export_outer_type("effect-receipt", f.effect_receipt);
    let opt_br = b.option_ty(ValTy::Idx(br));
    let er_list = b.list_ty(ValTy::Idx(er));
    let br_list = b.list_ty(ValTy::Idx(br));
    let wresp0 = b.record_ty(&[
        ("execution-id", ValTy::Str),
        ("worker-component", ValTy::Idx(dg)),
        ("outcome", ValTy::Idx(wo)),
        ("checkpoint", ValTy::Idx(opt_br)),
        ("receipts", ValTy::Idx(er_list)),
        ("evidence", ValTy::Idx(br_list)),
    ]);
    let _wresp = b.export_eq_type("worker-response", wresp0);
    let wr0 = b.enum_ty(&[
        "planner",
        "builder",
        "validator",
        "reviewer",
        "packager",
        "continuity-worker",
    ]);
    let wr = b.export_eq_type("worker-role", wr0);
    let pr = b.import_and_export_outer_type("principal", f.principal);
    let sb = b.import_and_export_outer_type("service-binding", outer_service_binding);
    let sb_list = b.list_ty(ValTy::Idx(sb));
    let opt_u64 = b.option_ty(ValTy::U64);
    let wreq0 = b.record_ty(&[
        ("execution-id", ValTy::Str),
        ("job-id", ValTy::Str),
        ("role", ValTy::Idx(wr)),
        ("worker", ValTy::Idx(pr)),
        ("service-bindings", ValTy::Idx(sb_list)),
        ("input", ValTy::Idx(br)),
        ("checkpoint", ValTy::Idx(opt_br)),
        ("lease-digest", ValTy::Idx(dg)),
        ("attempt", ValTy::U32),
        ("deadline-ms", ValTy::Idx(opt_u64)),
    ]);
    let _wreq = b.export_eq_type("worker-request", wreq0);
    b.finish()
}

fn encode_substrate_capability_instance_type(
    cap: HostCapabilityV1,
    f: &OuterFoundationTypes,
) -> Vec<u8> {
    let mut b = InstTypeEncoder::new();
    match cap {
        HostCapabilityV1::BlobStore => {
            let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let u8l = b.list_ty(ValTy::U8);
            let r_put = b.result_ty(Some(ValTy::Idx(br)), Some(ValTy::Idx(fl)));
            let fn_put = b.func_ty(
                &[("media-type", ValTy::Str), ("content", ValTy::Idx(u8l))],
                Some(ValTy::Idx(r_put)),
            );
            b.export_func("put", fn_put);
            let r_get = b.result_ty(Some(ValTy::Idx(u8l)), Some(ValTy::Idx(fl)));
            let fn_get = b.func_ty(&[("reference", ValTy::Idx(br))], Some(ValTy::Idx(r_get)));
            b.export_func("get", fn_get);
            let r_has = b.result_ty(Some(ValTy::Bool), Some(ValTy::Idx(fl)));
            let fn_has = b.func_ty(
                &[("content-digest", ValTy::Idx(dg))],
                Some(ValTy::Idx(r_has)),
            );
            b.export_func("has", fn_has);
        }
        HostCapabilityV1::TransactionStore => {
            let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let vv0 = b.record_ty(&[("version", ValTy::U64), ("value", ValTy::Idx(br))]);
            let vv = b.export_eq_type("versioned-value", vv0);
            let opt_u64 = b.option_ty(ValTy::U64);
            let as0 = b.record_ty(&[
                ("namespace", ValTy::Str),
                ("key", ValTy::Str),
                ("expected-version", ValTy::Idx(opt_u64)),
            ]);
            let as_ty = b.export_eq_type("assertion", as0);
            let t_put = b.tuple_ty(&[ValTy::Str, ValTy::Str, ValTy::Idx(br)]);
            let t_del = b.tuple_ty(&[ValTy::Str, ValTy::Str]);
            let mut0 = b.variant_ty(&[
                ("put", Some(ValTy::Idx(t_put))),
                ("delete", Some(ValTy::Idx(t_del))),
            ]);
            let mut_ty = b.export_eq_type("mutation", mut0);
            let as_list = b.list_ty(ValTy::Idx(as_ty));
            let mut_list = b.list_ty(ValTy::Idx(mut_ty));
            let creq0 = b.record_ty(&[
                ("transaction-id", ValTy::Str),
                ("assertions", ValTy::Idx(as_list)),
                ("mutations", ValTy::Idx(mut_list)),
                ("idempotency-key", ValTy::Idx(dg)),
            ]);
            let creq = b.export_eq_type("commit-request", creq0);
            let crec0 = b.record_ty(&[
                ("transaction-id", ValTy::Str),
                ("commit-version", ValTy::U64),
                ("committed-value-digest", ValTy::Idx(dg)),
            ]);
            let crec = b.export_eq_type("commit-receipt", crec0);
            let opt_vv = b.option_ty(ValTy::Idx(vv));
            let r_read = b.result_ty(Some(ValTy::Idx(opt_vv)), Some(ValTy::Idx(fl)));
            let fn_read = b.func_ty(
                &[("namespace", ValTy::Str), ("key", ValTy::Str)],
                Some(ValTy::Idx(r_read)),
            );
            b.export_func("read", fn_read);
            let r_commit = b.result_ty(Some(ValTy::Idx(crec)), Some(ValTy::Idx(fl)));
            let fn_commit = b.func_ty(&[("request", ValTy::Idx(creq))], Some(ValTy::Idx(r_commit)));
            b.export_func("commit", fn_commit);
        }
        HostCapabilityV1::Clock => {
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let wr0 = b.record_ty(&[
                ("wake-id", ValTy::Str),
                ("not-before-ms", ValTy::U64),
                ("target-component", ValTy::Idx(dg)),
                ("payload-digest", ValTy::Idx(dg)),
                ("idempotency-key", ValTy::Idx(dg)),
            ]);
            let wr = b.export_eq_type("wake-request", wr0);
            let fw0 = b.record_ty(&[
                ("wake-id", ValTy::Str),
                ("fired-at-ms", ValTy::U64),
                ("payload-digest", ValTy::Idx(dg)),
            ]);
            let fw = b.export_eq_type("fired-wake", fw0);
            let fn_now = b.func_ty(&[], Some(ValTy::U64));
            b.export_func("now-ms", fn_now);
            let r_sched = b.result_ty(Some(ValTy::U64), Some(ValTy::Idx(fl)));
            let fn_sched = b.func_ty(&[("request", ValTy::Idx(wr))], Some(ValTy::Idx(r_sched)));
            b.export_func("schedule-wake", fn_sched);
            let opt_fw = b.option_ty(ValTy::Idx(fw));
            let r_poll = b.result_ty(Some(ValTy::Idx(opt_fw)), Some(ValTy::Idx(fl)));
            let fn_poll = b.func_ty(&[("wake-id", ValTy::Str)], Some(ValTy::Idx(r_poll)));
            b.export_func("poll-wake", fn_poll);
            let r_cancel = b.result_ty(Some(ValTy::Bool), Some(ValTy::Idx(fl)));
            let fn_cancel = b.func_ty(&[("wake-id", ValTy::Str)], Some(ValTy::Idx(r_cancel)));
            b.export_func("cancel-wake", fn_cancel);
        }
        HostCapabilityV1::ComponentRunner => {
            let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
            let cg = b.import_and_export_outer_type("capability-grant", f.capability_grant);
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let er = b.import_and_export_outer_type("effect-receipt", f.effect_receipt);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let rl = b.import_and_export_outer_type("resource-limits", f.resource_limits);
            let to = b.import_and_export_outer_type("terminal-outcome", f.terminal_outcome);
            let cg_list = b.list_ty(ValTy::Idx(cg));
            let rreq0 = b.record_ty(&[
                ("run-id", ValTy::Str),
                ("component-digest", ValTy::Idx(dg)),
                ("input", ValTy::Idx(br)),
                ("grants", ValTy::Idx(cg_list)),
                ("limits", ValTy::Idx(rl)),
                ("idempotency-key", ValTy::Idx(dg)),
            ]);
            let rreq = b.export_eq_type("run-request", rreq0);
            let rcomp0 = b.record_ty(&[
                ("run-id", ValTy::Str),
                ("outcome", ValTy::Idx(to)),
                ("receipt", ValTy::Idx(er)),
            ]);
            let rcomp = b.export_eq_type("run-completion", rcomp0);
            let r_start = b.result_ty(Some(ValTy::Str), Some(ValTy::Idx(fl)));
            let fn_start = b.func_ty(&[("request", ValTy::Idx(rreq))], Some(ValTy::Idx(r_start)));
            b.export_func("start", fn_start);
            let opt_rc = b.option_ty(ValTy::Idx(rcomp));
            let r_poll = b.result_ty(Some(ValTy::Idx(opt_rc)), Some(ValTy::Idx(fl)));
            let fn_poll = b.func_ty(&[("operation-id", ValTy::Str)], Some(ValTy::Idx(r_poll)));
            b.export_func("poll", fn_poll);
            let r_cancel = b.result_ty(Some(ValTy::Bool), Some(ValTy::Idx(fl)));
            let fn_cancel = b.func_ty(&[("operation-id", ValTy::Str)], Some(ValTy::Idx(r_cancel)));
            b.export_func("cancel", fn_cancel);
        }
        HostCapabilityV1::HttpTransport => {
            let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let er = b.import_and_export_outer_type("effect-receipt", f.effect_receipt);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let m0 = b.enum_ty(&["get", "head", "post", "put", "patch", "delete"]);
            let m = b.export_eq_type("method", m0);
            let u8l = b.list_ty(ValTy::U8);
            let hd0 = b.record_ty(&[("name", ValTy::Str), ("value", ValTy::Idx(u8l))]);
            let hd = b.export_eq_type("header", hd0);
            let hdl = b.list_ty(ValTy::Idx(hd));
            let opt_br = b.option_ty(ValTy::Idx(br));
            let opt_str = b.option_ty(ValTy::Str);
            let req0 = b.record_ty(&[
                ("request-id", ValTy::Str),
                ("method", ValTy::Idx(m)),
                ("url", ValTy::Str),
                ("headers", ValTy::Idx(hdl)),
                ("body", ValTy::Idx(opt_br)),
                ("timeout-ms", ValTy::U64),
                ("idempotency-key", ValTy::Idx(dg)),
                ("credential-handle", ValTy::Idx(opt_str)),
            ]);
            let req = b.export_eq_type("request", req0);
            let resp0 = b.record_ty(&[
                ("status", ValTy::U16),
                ("headers", ValTy::Idx(hdl)),
                ("body", ValTy::Idx(opt_br)),
                ("receipt", ValTy::Idx(er)),
            ]);
            let resp = b.export_eq_type("response", resp0);
            let r_start = b.result_ty(Some(ValTy::Str), Some(ValTy::Idx(fl)));
            let fn_start = b.func_ty(&[("request", ValTy::Idx(req))], Some(ValTy::Idx(r_start)));
            b.export_func("start", fn_start);
            let opt_resp = b.option_ty(ValTy::Idx(resp));
            let r_poll = b.result_ty(Some(ValTy::Idx(opt_resp)), Some(ValTy::Idx(fl)));
            let fn_poll = b.func_ty(&[("operation-id", ValTy::Str)], Some(ValTy::Idx(r_poll)));
            b.export_func("poll", fn_poll);
            let r_cancel = b.result_ty(Some(ValTy::Bool), Some(ValTy::Idx(fl)));
            let fn_cancel = b.func_ty(&[("operation-id", ValTy::Str)], Some(ValTy::Idx(r_cancel)));
            b.export_func("cancel", fn_cancel);
        }
        HostCapabilityV1::KeyService => {
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let sa0 = b.enum_ty(&["ed25519", "ecdsa-p256-sha256"]);
            let sa = b.export_eq_type("signature-algorithm", sa0);
            let u8l = b.list_ty(ValTy::U8);
            let sig0 = b.record_ty(&[
                ("key-id", ValTy::Str),
                ("algorithm", ValTy::Idx(sa)),
                ("bytes", ValTy::Idx(u8l)),
            ]);
            let sig = b.export_eq_type("signature", sig0);
            let r_sign = b.result_ty(Some(ValTy::Idx(sig)), Some(ValTy::Idx(fl)));
            let fn_sign = b.func_ty(
                &[("key-handle", ValTy::Str), ("payload", ValTy::Idx(dg))],
                Some(ValTy::Idx(r_sign)),
            );
            b.export_func("sign-digest", fn_sign);
            let r_ver = b.result_ty(Some(ValTy::Bool), Some(ValTy::Idx(fl)));
            let fn_ver = b.func_ty(
                &[
                    ("key-id", ValTy::Str),
                    ("payload", ValTy::Idx(dg)),
                    ("signature", ValTy::Idx(sig)),
                ],
                Some(ValTy::Idx(r_ver)),
            );
            b.export_func("verify-digest", fn_ver);
            let r_rand = b.result_ty(Some(ValTy::Idx(u8l)), Some(ValTy::Idx(fl)));
            let fn_rand = b.func_ty(&[("length", ValTy::U32)], Some(ValTy::Idx(r_rand)));
            b.export_func("random-bytes", fn_rand);
        }
        HostCapabilityV1::Activation => {
            let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let er = b.import_and_export_outer_type("effect-receipt", f.effect_receipt);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let ast0 = b.enum_ty(&["staged", "active", "rolled-back", "failed"]);
            let ast = b.export_eq_type("activation-state", ast0);
            let opt_dg = b.option_ty(ValTy::Idx(dg));
            let opt_br = b.option_ty(ValTy::Idx(br));
            let areq0 = b.record_ty(&[
                ("activation-id", ValTy::Str),
                ("graph-manifest", ValTy::Idx(br)),
                ("expected-active-graph", ValTy::Idx(opt_dg)),
                ("expected-active-state", ValTy::Idx(opt_br)),
                ("state-migration", ValTy::Idx(opt_dg)),
                ("migrated-state", ValTy::Idx(opt_br)),
                ("idempotency-key", ValTy::Idx(dg)),
            ]);
            let areq = b.export_eq_type("activation-request", areq0);
            let opt_er = b.option_ty(ValTy::Idx(er));
            let astat0 = b.record_ty(&[
                ("activation-id", ValTy::Str),
                ("state", ValTy::Idx(ast)),
                ("active-graph", ValTy::Idx(opt_dg)),
                ("active-state", ValTy::Idx(opt_br)),
                ("receipt", ValTy::Idx(opt_er)),
            ]);
            let astat = b.export_eq_type("activation-status", astat0);
            let r_opt_br = b.result_ty(Some(ValTy::Idx(opt_br)), Some(ValTy::Idx(fl)));
            let fn_am = b.func_ty(&[], Some(ValTy::Idx(r_opt_br)));
            b.export_func("active-manifest", fn_am);
            let fn_as = b.func_ty(&[], Some(ValTy::Idx(r_opt_br)));
            b.export_func("active-state", fn_as);
            let r_stat = b.result_ty(Some(ValTy::Idx(astat)), Some(ValTy::Idx(fl)));
            let fn_stage = b.func_ty(&[("request", ValTy::Idx(areq))], Some(ValTy::Idx(r_stat)));
            b.export_func("stage", fn_stage);
            let fn_commit = b.func_ty(&[("activation-id", ValTy::Str)], Some(ValTy::Idx(r_stat)));
            b.export_func("commit", fn_commit);
            let fn_status = b.func_ty(&[("activation-id", ValTy::Str)], Some(ValTy::Idx(r_stat)));
            b.export_func("status", fn_status);
            let fn_rb = b.func_ty(
                &[
                    ("activation-id", ValTy::Str),
                    ("target-graph", ValTy::Idx(dg)),
                ],
                Some(ValTy::Idx(r_stat)),
            );
            b.export_func("rollback", fn_rb);
        }
        HostCapabilityV1::AuditLog => {
            let br = b.import_and_export_outer_type("blob-ref", f.blob_ref);
            let dg = b.import_and_export_outer_type("digest", f.digest);
            let fl = b.import_and_export_outer_type("failure", f.failure);
            let pr = b.import_and_export_outer_type("principal", f.principal);
            let opt_dg = b.option_ty(ValTy::Idx(dg));
            let ae0 = b.record_ty(&[
                ("event-id", ValTy::Str),
                ("actor", ValTy::Idx(pr)),
                ("event-type", ValTy::Str),
                ("payload", ValTy::Idx(br)),
                ("previous-entry", ValTy::Idx(opt_dg)),
                ("occurred-at-ms", ValTy::U64),
                ("idempotency-key", ValTy::Idx(dg)),
            ]);
            let ae = b.export_eq_type("audit-entry", ae0);
            let ar0 = b.record_ty(&[("sequence", ValTy::U64), ("entry-digest", ValTy::Idx(dg))]);
            let ar = b.export_eq_type("audit-receipt", ar0);
            let r_app = b.result_ty(Some(ValTy::Idx(ar)), Some(ValTy::Idx(fl)));
            let fn_app = b.func_ty(&[("entry", ValTy::Idx(ae))], Some(ValTy::Idx(r_app)));
            b.export_func("append", fn_app);
            let opt_ae = b.option_ty(ValTy::Idx(ae));
            let r_res = b.result_ty(Some(ValTy::Idx(opt_ae)), Some(ValTy::Idx(fl)));
            let fn_res = b.func_ty(&[("sequence", ValTy::U64)], Some(ValTy::Idx(r_res)));
            b.export_func("resolve", fn_res);
        }
    }
    b.finish()
}

/// Component-to-component or host capability edge in an in-Wasm composition graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ComposerBindingProviderV1 {
    Component {
        provider_node: String,
        export_interface: String,
    },
    Host {
        capability: HostCapabilityV1,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposerImportBindingV1 {
    pub consumer: String,
    pub import_interface: String,
    pub provider: ComposerBindingProviderV1,
}

/// Composes a static authority (`authority_node`, e.g. `"factory-control"` or
/// `"planner-worker"`) and its transitive component dependencies from
/// `scoped_components` + `host_alias_capabilities` into a standalone Component
/// Model `.wasm` binary (`\0asm\x0d\0\x01\0`) inside `#![no_std]` Rust.
pub fn compose_authority_component_no_std(
    authority_node: &str,
    scoped_components: &BTreeMap<String, Vec<u8>>,
    bindings: &[ComposerImportBindingV1],
    host_alias_capabilities: &BTreeMap<String, HostCapabilityV1>,
) -> Result<Vec<u8>, PolicyError> {
    // 1. Compute transitive static component closure and deterministic topological order.
    let mut closure = BTreeSet::new();
    let mut stack = vec![authority_node.to_string()];
    while let Some(cur) = stack.pop() {
        if !scoped_components.contains_key(&cur) {
            return Err(PolicyError::new(
                "missing-scoped-component",
                format!("scoped component bytes absent for node {cur}"),
            ));
        }
        if !closure.insert(cur.clone()) {
            continue;
        }
        for b in bindings.iter().filter(|b| b.consumer == cur) {
            if let ComposerBindingProviderV1::Component { provider_node, .. } = &b.provider {
                stack.push(provider_node.clone());
            }
        }
    }

    // Identity fast-path for leaf authorities with zero component dependencies.
    if closure.len() == 1 {
        return Ok(scoped_components[authority_node].clone());
    }

    // Kahn topological sort over `closure` (providers before consumers).
    let mut topo: Vec<String> = Vec::with_capacity(closure.len());
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut visiting: BTreeSet<String> = BTreeSet::new();

    fn visit_dfs(
        node: &str,
        bindings: &[ComposerImportBindingV1],
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        topo: &mut Vec<String>,
    ) -> Result<(), PolicyError> {
        if visited.contains(node) {
            return Ok(());
        }
        if !visiting.insert(node.to_string()) {
            return Err(PolicyError::new(
                "cyclic-component-composition-graph",
                format!("cycle detected at component node {node}"),
            ));
        }
        for b in bindings.iter().filter(|b| b.consumer == node) {
            if let ComposerBindingProviderV1::Component { provider_node, .. } = &b.provider {
                visit_dfs(provider_node, bindings, visited, visiting, topo)?;
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        topo.push(node.to_string());
        Ok(())
    }

    for node in &closure {
        visit_dfs(node, bindings, &mut visited, &mut visiting, &mut topo)?;
    }

    // 2. Inspect every child's actual top-level imports & exports.
    let mut child_surfaces: BTreeMap<String, ComponentTopSurface> = BTreeMap::new();
    let mut needs_cap_contract = false;
    let mut needs_worker_workflow = false;
    let mut ordered_host_aliases: Vec<(String, HostCapabilityV1)> = Vec::new();
    let mut seen_host_aliases: BTreeSet<String> = BTreeSet::new();

    for node_id in &topo {
        let surf = inspect_component_imports_exports_no_std(&scoped_components[node_id])?;
        for imp in &surf.imports {
            if imp == WIT_CAPABILITY_CONTRACT {
                needs_cap_contract = true;
            } else if imp == WIT_WORKER_WORKFLOW {
                needs_worker_workflow = true;
            } else if let Some(&cap) = host_alias_capabilities.get(imp)
                && seen_host_aliases.insert(imp.clone())
            {
                ordered_host_aliases.push((imp.clone(), cap));
            }
        }
        child_surfaces.insert(node_id.clone(), surf);
    }
    if needs_worker_workflow {
        needs_cap_contract = true;
    }

    // 3. Emit outer Component Model binary (`\0asm\x0d\0\x01\0`).
    let total_child_bytes: usize = topo.iter().map(|n| scoped_components[n].len()).sum();
    let mut out = Vec::with_capacity(total_child_bytes + 8192);
    out.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

    let mut next_comp_ty_idx: u32 = 0;
    let mut next_comp_inst_idx: u32 = 0;
    let mut shared_instances: BTreeMap<String, u32> = BTreeMap::new();

    // 3a. Emit & import `wasm-biotic:factory/foundation@0.1.0` (type 0, instance 0)
    let mut sec = vec![0x01];
    sec.extend_from_slice(&encode_full_foundation_instance_type());
    push_section(&mut out, 0x07, &sec);
    let foundation_ty_idx = next_comp_ty_idx;
    next_comp_ty_idx += 1;

    let mut imp = vec![0x01];
    push_component_extern_name(&mut imp, WIT_FOUNDATION);
    imp.push(0x05);
    push_u32_leb(&mut imp, foundation_ty_idx);
    push_section(&mut out, 0x0a, &imp);
    let foundation_inst_idx = next_comp_inst_idx;
    next_comp_inst_idx += 1;
    shared_instances.insert(WIT_FOUNDATION.to_string(), foundation_inst_idx);

    // Alias the 10 shared foundation types into outer type index space.
    let foundation_export_names = [
        "digest",
        "blob-ref",
        "principal",
        "authority-class",
        "approval-proof",
        "capability-grant",
        "resource-limits",
        "failure",
        "effect-receipt",
        "terminal-outcome",
    ];
    let mut al_f = Vec::new();
    push_u32_leb(&mut al_f, foundation_export_names.len() as u32);
    let f_base = next_comp_ty_idx;
    for name in foundation_export_names {
        al_f.extend_from_slice(&[0x03, 0x00]);
        push_u32_leb(&mut al_f, foundation_inst_idx);
        push_name(&mut al_f, name);
        next_comp_ty_idx += 1;
    }
    push_section(&mut out, 0x06, &al_f);
    let f_types = OuterFoundationTypes {
        digest: f_base,
        blob_ref: f_base + 1,
        principal: f_base + 2,
        authority_class: f_base + 3,
        approval_proof: f_base + 4,
        capability_grant: f_base + 5,
        resource_limits: f_base + 6,
        failure: f_base + 7,
        effect_receipt: f_base + 8,
        terminal_outcome: f_base + 9,
    };

    // 3b. Optional `capability-contract` & `worker-workflow` type-only instance imports.
    if needs_cap_contract {
        let mut cc_sec = vec![0x01];
        cc_sec.extend_from_slice(&encode_capability_contract_instance_type(&f_types));
        push_section(&mut out, 0x07, &cc_sec);
        let cc_ty_idx = next_comp_ty_idx;
        next_comp_ty_idx += 1;

        let mut cc_imp = vec![0x01];
        push_component_extern_name(&mut cc_imp, WIT_CAPABILITY_CONTRACT);
        cc_imp.push(0x05);
        push_u32_leb(&mut cc_imp, cc_ty_idx);
        push_section(&mut out, 0x0a, &cc_imp);
        let cc_inst_idx = next_comp_inst_idx;
        next_comp_inst_idx += 1;
        shared_instances.insert(WIT_CAPABILITY_CONTRACT.to_string(), cc_inst_idx);

        if needs_worker_workflow {
            let mut al_sb = vec![0x01, 0x03, 0x00];
            push_u32_leb(&mut al_sb, cc_inst_idx);
            push_name(&mut al_sb, "service-binding");
            push_section(&mut out, 0x06, &al_sb);
            let sb_ty_idx = next_comp_ty_idx;
            next_comp_ty_idx += 1;

            let mut ww_sec = vec![0x01];
            ww_sec.extend_from_slice(&encode_worker_workflow_type_instance(&f_types, sb_ty_idx));
            push_section(&mut out, 0x07, &ww_sec);
            let ww_ty_idx = next_comp_ty_idx;
            next_comp_ty_idx += 1;

            let mut ww_imp = vec![0x01];
            push_component_extern_name(&mut ww_imp, WIT_WORKER_WORKFLOW);
            ww_imp.push(0x05);
            push_u32_leb(&mut ww_imp, ww_ty_idx);
            push_section(&mut out, 0x0a, &ww_imp);
            let ww_inst_idx = next_comp_inst_idx;
            next_comp_inst_idx += 1;
            shared_instances.insert(WIT_WORKER_WORKFLOW.to_string(), ww_inst_idx);
        }
    }

    // 3c. Emit & import all required per-consumer host aliases across the static closure.
    let mut cap_type_cache: BTreeMap<HostCapabilityV1, u32> = BTreeMap::new();
    let mut host_alias_instances: BTreeMap<String, u32> = BTreeMap::new();
    for (alias_name, cap) in &ordered_host_aliases {
        let cap_ty_idx = if let Some(&cached) = cap_type_cache.get(cap) {
            cached
        } else {
            let mut cap_sec = vec![0x01];
            cap_sec.extend_from_slice(&encode_substrate_capability_instance_type(*cap, &f_types));
            push_section(&mut out, 0x07, &cap_sec);
            let idx = next_comp_ty_idx;
            next_comp_ty_idx += 1;
            cap_type_cache.insert(*cap, idx);
            idx
        };
        let mut h_imp = vec![0x01];
        push_component_extern_name(&mut h_imp, alias_name);
        h_imp.push(0x05);
        push_u32_leb(&mut h_imp, cap_ty_idx);
        push_section(&mut out, 0x0a, &h_imp);
        let inst_idx = next_comp_inst_idx;
        next_comp_inst_idx += 1;
        host_alias_instances.insert(alias_name.clone(), inst_idx);
    }

    // 3d. Embed each scoped child component as `Section 4: Component`.
    let mut child_comp_indices: BTreeMap<String, u32> = BTreeMap::new();
    for (c_idx, node_id) in topo.iter().enumerate() {
        push_section(&mut out, 0x04, &scoped_components[node_id]);
        child_comp_indices.insert(node_id.clone(), c_idx as u32);
    }

    // 3e. Instantiate children in topological order and alias exported interfaces.
    let mut node_inst_indices: BTreeMap<String, u32> = BTreeMap::new();
    let mut exported_iface_cache: BTreeMap<(String, String), u32> = BTreeMap::new();

    for node_id in &topo {
        let surf = &child_surfaces[node_id];
        let mut inst_args: Vec<(String, u32)> = Vec::with_capacity(surf.imports.len());

        for imp_name in &surf.imports {
            if let Some(&sh_idx) = shared_instances.get(imp_name) {
                inst_args.push((imp_name.clone(), sh_idx));
            } else if let Some(&h_idx) = host_alias_instances.get(imp_name) {
                inst_args.push((imp_name.clone(), h_idx));
            } else {
                // Must resolve to a Component binding for `(node_id, imp_name)`.
                let b = bindings
                    .iter()
                    .find(|b| b.consumer == *node_id && b.import_interface == *imp_name)
                    .ok_or_else(|| {
                        PolicyError::new(
                            "unresolved-component-import",
                            format!("node {node_id} import {imp_name} has no provider binding"),
                        )
                    })?;
                let ComposerBindingProviderV1::Component {
                    provider_node,
                    export_interface,
                } = &b.provider
                else {
                    return Err(PolicyError::new(
                        "unexpected-unaliased-host-import",
                        format!("node {node_id} retained unaliased host import {imp_name}"),
                    ));
                };
                let key = (provider_node.clone(), export_interface.clone());
                let provider_iface_inst = if let Some(&cached) = exported_iface_cache.get(&key) {
                    cached
                } else {
                    let prov_inst = *node_inst_indices.get(provider_node).ok_or_else(|| {
                        PolicyError::new(
                            "provider-not-yet-instantiated",
                            format!("provider {provider_node} missing before consumer {node_id}"),
                        )
                    })?;
                    let mut al_exp = vec![0x01, 0x05, 0x00]; // 1 alias, Instance sort (0x05), InstanceExport (0x00)
                    push_u32_leb(&mut al_exp, prov_inst);
                    push_name(&mut al_exp, export_interface);
                    push_section(&mut out, 0x06, &al_exp);
                    let aliased_idx = next_comp_inst_idx;
                    next_comp_inst_idx += 1;
                    exported_iface_cache.insert(key, aliased_idx);
                    aliased_idx
                };
                inst_args.push((imp_name.clone(), provider_iface_inst));
            }
        }

        // Emit `Section 5: ComponentInstance::Instantiate`
        let mut inst_sec = Vec::new();
        inst_sec.push(0x01); // 1 instance
        inst_sec.push(0x00); // Instantiate
        push_u32_leb(&mut inst_sec, child_comp_indices[node_id]);
        push_u32_leb(&mut inst_sec, inst_args.len() as u32);
        for (arg_name, arg_inst_idx) in inst_args {
            push_name(&mut inst_sec, &arg_name);
            inst_sec.push(0x05); // ComponentExternalKind::Instance
            push_u32_leb(&mut inst_sec, arg_inst_idx);
        }
        push_section(&mut out, 0x05, &inst_sec);
        let this_inst = next_comp_inst_idx;
        next_comp_inst_idx += 1;
        node_inst_indices.insert(node_id.clone(), this_inst);
    }

    // 3f. Re-export all top-level WIT interfaces exported by `authority_node`.
    let auth_inst = node_inst_indices[authority_node];
    let auth_exports = &child_surfaces[authority_node].exports;
    for exp_name in auth_exports {
        let mut al_e = vec![0x01, 0x05, 0x00];
        push_u32_leb(&mut al_e, auth_inst);
        push_name(&mut al_e, exp_name);
        push_section(&mut out, 0x06, &al_e);
        let exp_inst_idx = next_comp_inst_idx;
        next_comp_inst_idx += 1;

        let mut exp_sec = vec![0x01];
        push_component_extern_name(&mut exp_sec, exp_name);
        exp_sec.push(0x05); // Instance
        push_u32_leb(&mut exp_sec, exp_inst_idx);
        exp_sec.push(0x00); // no type ascription
        push_section(&mut out, 0x0b, &exp_sec);
        next_comp_inst_idx += 1; // Component export of an instance also allocates an instance index!
    }

    Ok(out)
}

// ===========================================================================
// 4. R21 General `#![no_std]` Custom-`.wit` Multi-Component DAG Composer (`v2`)
// ===========================================================================

/// Directed inter-component interface wire inside a general custom-`.wit` DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomWitComponentWireV2 {
    pub consumer_node: String,
    /// Short or fully qualified WIT interface imported by `consumer_node`.
    pub import_interface: String,
    pub provider_node: String,
    /// Optional short or fully qualified WIT interface exported by `provider_node`;
    /// defaults to `import_interface` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_interface: Option<String>,
}

/// Outer exported interface binding from an internal DAG node to the composed boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomWitGraphExportV2 {
    pub provider_node: String,
    /// Short or fully qualified WIT interface exported by `provider_node`.
    pub provider_export: String,
    /// Optional outer export name; defaults to the resolved `provider_export` full interface ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_export: Option<String>,
}

/// In-memory node descriptor for `compose_wit_component_dag_v2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomWitNodeSpecV2 {
    pub node_id: String,
    pub world_name: String,
    pub component_wasm_bytes: Vec<u8>,
}

/// Verified output of `#![no_std]` general custom-`.wit` multi-component DAG composition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposedCustomWitGraphV2 {
    pub topological_instantiation_order: Vec<String>,
    pub outer_type_only_imports: Vec<String>,
    pub outer_callable_imports: Vec<String>,
    pub outer_exports: Vec<String>,
    pub composed_wasm_bytes: Vec<u8>,
    pub composed_sha256: String,
}

fn resolve_bundle_iface_name(
    bundle: &WitPackageBundleV3,
    raw: &str,
) -> Result<String, PolicyError> {
    if bundle.interfaces.contains_key(raw) {
        return Ok(raw.to_string());
    }
    let mut matches: Vec<&String> = bundle
        .interfaces
        .values()
        .filter(|i| i.short_name == raw)
        .map(|i| &i.full_name)
        .collect();
    match matches.len() {
        1 => Ok(matches.remove(0).clone()),
        0 => Err(PolicyError::new(
            "unknown-custom-wit-interface",
            format!("WIT interface `{raw}` not found in package bundle"),
        )),
        _ => Err(PolicyError::new(
            "ambiguous-custom-wit-interface",
            format!("short WIT interface `{raw}` matches multiple packages; specify full ID"),
        )),
    }
}

/// Links `N` Component Model `.wasm` binaries across arbitrary custom `.wit` import/export
/// edges into a single valid W3C Component Model binary (`\0asm\x0d\0\x01\0`) inside `#![no_std]`
/// WebAssembly (`0` `wasm-tools compose`, `0` `rustc`).
pub fn compose_wit_component_dag_v2(
    wit_sources: &[String],
    nodes: &[CustomWitNodeSpecV2],
    wires: &[CustomWitComponentWireV2],
    allowed_outer_imports: &[String],
    exports: &[CustomWitGraphExportV2],
) -> Result<ComposedCustomWitGraphV2, PolicyError> {
    if nodes.is_empty() {
        return Err(PolicyError::new(
            "empty-custom-wit-graph",
            "custom WIT composition requires at least 1 component node",
        ));
    }
    if exports.is_empty() {
        return Err(PolicyError::new(
            "empty-custom-wit-exports",
            "custom WIT composition requires at least 1 outer exported interface",
        ));
    }

    let bundle = if wit_sources.is_empty() {
        parse_wit_sources_v3(&FACTORY_WIT_SOURCES)?
    } else {
        let refs: Vec<&str> = wit_sources.iter().map(String::as_str).collect();
        parse_wit_sources_v3(&refs)?
    };

    // 1. Index nodes and verify each child `.wasm` binary matches its declared WIT world surface.
    let mut node_map: BTreeMap<String, &CustomWitNodeSpecV2> = BTreeMap::new();
    let mut node_surfaces: BTreeMap<String, ComponentTopSurface> = BTreeMap::new();
    let mut node_type_only_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut node_callable_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for node in nodes {
        if node.node_id.trim().is_empty() {
            return Err(PolicyError::new(
                "blank-graph-node-id",
                "component node_id must not be blank",
            ));
        }
        if node_map.insert(node.node_id.clone(), node).is_some() {
            return Err(PolicyError::new(
                "duplicate-graph-node-id",
                format!("duplicate component node_id `{}`", node.node_id),
            ));
        }
        let model = resolve_wit_world_v3(&bundle, &node.world_name)?;
        let surface = inspect_component_imports_exports_no_std(&node.component_wasm_bytes)?;

        let type_only: BTreeSet<String> = model.type_only_imports.iter().cloned().collect();
        let callable: BTreeSet<String> = model.callable_imports.iter().cloned().collect();
        let expected_imports: BTreeSet<String> = type_only.union(&callable).cloned().collect();
        let actual_imports: BTreeSet<String> = surface.imports.iter().cloned().collect();
        let expected_exports: BTreeSet<String> = model.exports.iter().cloned().collect();
        let actual_exports: BTreeSet<String> = surface.exports.iter().cloned().collect();

        if actual_imports != expected_imports || actual_exports != expected_exports {
            return Err(PolicyError::new(
                "node-binary-world-surface-mismatch",
                format!(
                    "node `{}` (world `{}`) binary surface mismatch: imports {:?} vs {:?}, exports {:?} vs {:?}",
                    node.node_id,
                    node.world_name,
                    actual_imports,
                    expected_imports,
                    actual_exports,
                    expected_exports
                ),
            ));
        }

        node_surfaces.insert(node.node_id.clone(), surface);
        node_type_only_set.insert(node.node_id.clone(), type_only);
        node_callable_set.insert(node.node_id.clone(), callable);
    }

    // 2. Resolve `allowed_outer_imports` and validate all inter-component wires.
    let mut allowed_outer_set = BTreeSet::new();
    for raw_allow in allowed_outer_imports {
        allowed_outer_set.insert(resolve_bundle_iface_name(&bundle, raw_allow)?);
    }

    let mut wire_map: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    let mut deps_by_consumer: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for id in node_map.keys() {
        deps_by_consumer.insert(id.clone(), BTreeSet::new());
    }

    for wire in wires {
        if !node_map.contains_key(&wire.consumer_node) {
            return Err(PolicyError::new(
                "unknown-wire-node",
                format!("wire consumer_node `{}` does not exist", wire.consumer_node),
            ));
        }
        if !node_map.contains_key(&wire.provider_node) {
            return Err(PolicyError::new(
                "unknown-wire-node",
                format!("wire provider_node `{}` does not exist", wire.provider_node),
            ));
        }
        if wire.consumer_node == wire.provider_node {
            return Err(PolicyError::new(
                "cyclic-component-composition-graph",
                format!("self-dependency wire on node `{}`", wire.consumer_node),
            ));
        }
        let imp_full = resolve_bundle_iface_name(&bundle, &wire.import_interface)?;
        let exp_raw = wire
            .export_interface
            .as_deref()
            .unwrap_or(&wire.import_interface);
        let exp_full = resolve_bundle_iface_name(&bundle, exp_raw)?;
        if imp_full != exp_full {
            return Err(PolicyError::new(
                "incompatible-wire-interface",
                format!(
                    "wire `{}`:`{imp_full}` <- `{}`:`{exp_full}` connects incompatible WIT interfaces",
                    wire.consumer_node, wire.provider_node
                ),
            ));
        }
        if !node_surfaces[&wire.consumer_node]
            .imports
            .iter()
            .any(|i| i == &imp_full)
        {
            return Err(PolicyError::new(
                "wire-consumer-missing-import",
                format!(
                    "consumer `{}` does not import `{imp_full}`",
                    wire.consumer_node
                ),
            ));
        }
        if !node_surfaces[&wire.provider_node]
            .exports
            .iter()
            .any(|e| e == &exp_full)
        {
            return Err(PolicyError::new(
                "wire-provider-missing-export",
                format!(
                    "provider `{}` does not export `{exp_full}`",
                    wire.provider_node
                ),
            ));
        }
        if wire_map
            .insert(
                (wire.consumer_node.clone(), imp_full.clone()),
                (wire.provider_node.clone(), exp_full),
            )
            .is_some()
        {
            return Err(PolicyError::new(
                "duplicate-wire-binding",
                format!(
                    "duplicate wire binding for `{}` import `{imp_full}`",
                    wire.consumer_node
                ),
            ));
        }
        deps_by_consumer
            .get_mut(&wire.consumer_node)
            .unwrap()
            .insert(wire.provider_node.clone());
    }

    // 3. Deterministic topological sort & cycle detection (`providers` strictly before `consumers`).
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut topo_nodes = Vec::with_capacity(node_map.len());

    fn visit_node_topo(
        node_id: &str,
        deps_by_consumer: &BTreeMap<String, BTreeSet<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        topo: &mut Vec<String>,
    ) -> Result<(), PolicyError> {
        if visited.contains(node_id) {
            return Ok(());
        }
        if !visiting.insert(node_id.to_string()) {
            return Err(PolicyError::new(
                "cyclic-component-composition-graph",
                format!("cycle detected in component composition DAG involving `{node_id}`"),
            ));
        }
        for prov in &deps_by_consumer[node_id] {
            visit_node_topo(prov, deps_by_consumer, visiting, visited, topo)?;
        }
        visiting.remove(node_id);
        visited.insert(node_id.to_string());
        topo.push(node_id.to_string());
        Ok(())
    }

    for node_id in node_map.keys() {
        visit_node_topo(
            node_id,
            &deps_by_consumer,
            &mut visiting,
            &mut visited,
            &mut topo_nodes,
        )?;
    }

    // 4. Classify unwired imports into outer type-only vs outer callable imports (enforcing allowlist).
    let mut outer_callable_set = BTreeSet::new();
    let mut outer_type_only_candidates = BTreeSet::new();

    for node_id in &topo_nodes {
        let surf = &node_surfaces[node_id];
        let callable_set = &node_callable_set[node_id];
        let type_only_set = &node_type_only_set[node_id];
        for imp_if in &surf.imports {
            if wire_map.contains_key(&(node_id.clone(), imp_if.clone())) {
                continue;
            }
            if callable_set.contains(imp_if) {
                if !allowed_outer_set.contains(imp_if) {
                    return Err(PolicyError::new(
                        "unauthorized-outer-import",
                        format!(
                            "node `{node_id}` requires unwired callable outer import `{imp_if}` not permitted by allowed_outer_imports"
                        ),
                    ));
                }
                outer_callable_set.insert(imp_if.clone());
            } else if type_only_set.contains(imp_if) {
                outer_type_only_candidates.insert(imp_if.clone());
            }
        }
    }

    let mut ordered_outer_imports: Vec<(String, bool)> = Vec::new();
    let mut visited_outer_if = BTreeSet::new();

    fn visit_outer_iface_topo(
        iface_name: &str,
        bundle: &WitPackageBundleV3,
        callable_set: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<(String, bool)>,
    ) {
        if !visited.insert(iface_name.to_string()) {
            return;
        }
        let iface = &bundle.interfaces[iface_name];
        for u in &iface.uses {
            visit_outer_iface_topo(&u.from_interface, bundle, callable_set, visited, out);
        }
        out.push((iface_name.to_string(), callable_set.contains(iface_name)));
    }

    for if_name in outer_type_only_candidates.union(&outer_callable_set) {
        visit_outer_iface_topo(
            if_name,
            &bundle,
            &outer_callable_set,
            &mut visited_outer_if,
            &mut ordered_outer_imports,
        );
    }

    let outer_type_only_imports: Vec<String> = ordered_outer_imports
        .iter()
        .filter(|(_, is_call)| !*is_call)
        .map(|(n, _)| n.clone())
        .collect();
    let outer_callable_imports: Vec<String> = ordered_outer_imports
        .iter()
        .filter(|(_, is_call)| *is_call)
        .map(|(n, _)| n.clone())
        .collect();

    // 5. Validate requested outer exports.
    let mut resolved_exports: Vec<(String, String, String)> = Vec::with_capacity(exports.len());
    let mut seen_outer_export_names = BTreeSet::new();
    for exp in exports {
        if !node_map.contains_key(&exp.provider_node) {
            return Err(PolicyError::new(
                "unknown-export-provider-node",
                format!(
                    "export provider_node `{}` does not exist",
                    exp.provider_node
                ),
            ));
        }
        let prov_exp_full = resolve_bundle_iface_name(&bundle, &exp.provider_export)?;
        if !node_surfaces[&exp.provider_node]
            .exports
            .iter()
            .any(|e| e == &prov_exp_full)
        {
            return Err(PolicyError::new(
                "missing-provider-export-interface",
                format!(
                    "export provider_node `{}` does not export `{prov_exp_full}`",
                    exp.provider_node
                ),
            ));
        }
        let outer_name = match &exp.outer_export {
            Some(raw_outer) => {
                resolve_bundle_iface_name(&bundle, raw_outer).unwrap_or_else(|_| raw_outer.clone())
            }
            None => prov_exp_full.clone(),
        };
        if !seen_outer_export_names.insert(outer_name.clone()) {
            return Err(PolicyError::new(
                "duplicate-outer-export",
                format!("duplicate outer export `{outer_name}`"),
            ));
        }
        resolved_exports.push((exp.provider_node.clone(), prov_exp_full, outer_name));
    }

    // 6. Emit outer W3C Component Model binary (`\0asm\x0d\0\x01\0`).
    let total_child_bytes: usize = nodes.iter().map(|n| n.component_wasm_bytes.len()).sum();
    let mut out = Vec::with_capacity(total_child_bytes + 2048);
    out.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

    let mut next_comp_type: u32 = 0;
    let mut next_comp_inst: u32 = 0;
    let mut next_nested_comp: u32 = 0;

    let mut outer_nominal_types: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut outer_import_inst_indices: BTreeMap<String, u32> = BTreeMap::new();

    for (iface_name, include_funcs) in &ordered_outer_imports {
        let inst_ty_bytes = encode_imported_interface_instance_type(
            &bundle,
            iface_name,
            *include_funcs,
            &outer_nominal_types,
        );
        let mut sec_ty = vec![0x01];
        sec_ty.extend_from_slice(&inst_ty_bytes);
        push_section(&mut out, 0x07, &sec_ty);
        let inst_ty_idx = next_comp_type;
        next_comp_type += 1;

        let mut sec_imp = vec![0x01];
        push_component_extern_name(&mut sec_imp, iface_name);
        sec_imp.push(0x05);
        push_u32_leb(&mut sec_imp, inst_ty_idx);
        push_section(&mut out, 0x0a, &sec_imp);
        let inst_idx = next_comp_inst;
        next_comp_inst += 1;
        outer_import_inst_indices.insert(iface_name.clone(), inst_idx);

        let iface = &bundle.interfaces[iface_name];
        let exported_ty_names: Vec<&str> = iface
            .uses
            .iter()
            .map(|u| u.local_name.as_str())
            .chain(iface.types.iter().map(|t| t.name.as_str()))
            .collect();
        if !exported_ty_names.is_empty() {
            let mut al = Vec::new();
            push_u32_leb(&mut al, exported_ty_names.len() as u32);
            for tname in exported_ty_names {
                al.extend_from_slice(&[0x03, 0x00]);
                push_u32_leb(&mut al, inst_idx);
                push_name(&mut al, tname);
                let aliased_idx = next_comp_type;
                next_comp_type += 1;
                let canon = canonical_defining_type(&bundle, iface_name.clone(), tname.to_string());
                outer_nominal_types.entry(canon).or_insert(aliased_idx);
                outer_nominal_types.insert((iface_name.clone(), tname.to_string()), aliased_idx);
            }
            push_section(&mut out, 0x06, &al);
        }
    }

    let mut child_comp_indices: BTreeMap<String, u32> = BTreeMap::new();
    for node_id in &topo_nodes {
        push_section(&mut out, 0x04, &node_map[node_id].component_wasm_bytes);
        child_comp_indices.insert(node_id.clone(), next_nested_comp);
        next_nested_comp += 1;
    }

    let mut node_inst_indices: BTreeMap<String, u32> = BTreeMap::new();
    let mut exported_iface_cache: BTreeMap<(String, String), u32> = BTreeMap::new();

    for node_id in &topo_nodes {
        let imports = &node_surfaces[node_id].imports;
        let mut inst_args: Vec<(String, u32)> = Vec::with_capacity(imports.len());
        for imp_name in imports {
            if let Some((prov_node, prov_exp)) = wire_map.get(&(node_id.clone(), imp_name.clone()))
            {
                let cache_key = (prov_node.clone(), prov_exp.clone());
                let arg_inst = if let Some(&cached) = exported_iface_cache.get(&cache_key) {
                    cached
                } else {
                    let prov_inst = node_inst_indices[prov_node];
                    let mut al_exp = vec![0x01, 0x05, 0x00];
                    push_u32_leb(&mut al_exp, prov_inst);
                    push_name(&mut al_exp, prov_exp);
                    push_section(&mut out, 0x06, &al_exp);
                    let aliased = next_comp_inst;
                    next_comp_inst += 1;
                    exported_iface_cache.insert(cache_key, aliased);
                    aliased
                };
                inst_args.push((imp_name.clone(), arg_inst));
            } else {
                let outer_inst = outer_import_inst_indices[imp_name];
                inst_args.push((imp_name.clone(), outer_inst));
            }
        }

        let mut inst_sec = vec![0x01, 0x00];
        push_u32_leb(&mut inst_sec, child_comp_indices[node_id]);
        push_u32_leb(&mut inst_sec, inst_args.len() as u32);
        for (arg_name, arg_inst_idx) in inst_args {
            push_name(&mut inst_sec, &arg_name);
            inst_sec.push(0x05);
            push_u32_leb(&mut inst_sec, arg_inst_idx);
        }
        push_section(&mut out, 0x05, &inst_sec);
        let this_inst = next_comp_inst;
        next_comp_inst += 1;
        node_inst_indices.insert(node_id.clone(), this_inst);
    }

    let mut outer_exports = Vec::with_capacity(resolved_exports.len());
    for (prov_node, prov_exp_full, outer_name) in resolved_exports {
        let prov_inst = node_inst_indices[&prov_node];
        let mut al_e = vec![0x01, 0x05, 0x00];
        push_u32_leb(&mut al_e, prov_inst);
        push_name(&mut al_e, &prov_exp_full);
        push_section(&mut out, 0x06, &al_e);
        let exp_inst_idx = next_comp_inst;
        next_comp_inst += 1;

        let mut exp_sec = vec![0x01];
        push_component_extern_name(&mut exp_sec, &outer_name);
        exp_sec.push(0x05);
        push_u32_leb(&mut exp_sec, exp_inst_idx);
        exp_sec.push(0x00);
        push_section(&mut out, 0x0b, &exp_sec);
        next_comp_inst += 1;
        outer_exports.push(outer_name);
    }

    let composed_sha256 = hex_sha256(&out);
    Ok(ComposedCustomWitGraphV2 {
        topological_instantiation_order: topo_nodes,
        outer_type_only_imports,
        outer_callable_imports,
        outer_exports,
        composed_wasm_bytes: out,
        composed_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_codegen::{
        LibrarySnapshotV2, compile_genome_ir_v2_to_component_wasm, reference_utf8_json_validator_ir,
    };

    #[test]
    fn r13_alias_derivation_and_top_level_import_rewriting_roundtrip() {
        let ir = reference_utf8_json_validator_ir();
        let emitted =
            compile_genome_ir_v2_to_component_wasm(&ir, &LibrarySnapshotV2::empty_epoch_zero())
                .unwrap();
        let raw_digest = format!("sha256:{}", emitted.component_digest_hex);
        let seed = derive_principal_seed_v1("compiler-tool", &raw_digest);
        assert!(seed.starts_with("sha256:") && seed.len() == 71);

        let alias =
            derive_host_import_alias_v1("compiler-tool", &raw_digest, HostCapabilityV1::BlobStore);
        assert!(alias.starts_with("wasm-biotic:factory/host-"));

        let mut map = BTreeMap::new();
        map.insert(
            HostCapabilityV1::BlobStore.interface_name().to_string(),
            alias.clone(),
        );
        let scoped = rewrite_component_host_imports_no_std(&emitted.component_wasm_bytes, &map)
            .expect("rewrite host import");
        let surf = inspect_component_imports_exports_no_std(&scoped).unwrap();
        assert_eq!(surf.imports, vec![WIT_FOUNDATION.to_string(), alias]);
        assert_eq!(
            surf.exports,
            vec!["wasm-biotic:factory/component-task@0.1.0".to_string()]
        );
    }

    #[test]
    fn r21_compose_wit_component_dag_v2_links_custom_3_component_dag_and_enforces_guards() {
        use crate::multi_interface_wit_codegen::{
            MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3, MiExportFuncImplV3, MiExprV3, MiStmtV3,
            MiValTypeV3, MultiInterfaceProgramIrV3, compile_multi_interface_program_ir_v3,
        };

        let custom_wit = r#"
package demo:mesh@1.0.0;

interface shared-types {
    record packet {
        source: string,
        value: u32,
    }
    record receipt {
        total: u64,
        digest: string,
    }
}

interface host-kv {
    put-entry: func(key: string, val: string) -> u32;
}

interface scorer {
    use shared-types.{packet};
    score-packet: func(pkt: packet) -> u64;
}

interface ledger {
    use shared-types.{receipt};
    commit-total: func(tag: string, total: u64) -> receipt;
}

interface gateway {
    use shared-types.{packet, receipt};
    handle: func(pkt: packet) -> receipt;
}

world scorer-world {
    export scorer;
}

world ledger-world {
    import host-kv;
    export ledger;
}

world gateway-world {
    import scorer;
    import ledger;
    export gateway;
}
"#;

        let scorer_ir = MultiInterfaceProgramIrV3 {
            schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
            species_id: "test-scorer".to_string(),
            world_name: "scorer-world".to_string(),
            custom_wit_sources: vec![custom_wit.to_string()],
            initial_memory_pages: 1,
            max_memory_pages: 4,
            functions: Vec::new(),
            exports: vec![MiExportFuncImplV3 {
                interface: "scorer".to_string(),
                func: "score-packet".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::I64FromU32 {
                    arg: alloc::boxed::Box::new(MiExprV3::WitRecordGet {
                        interface: "shared-types".to_string(),
                        ty_name: "packet".to_string(),
                        record: alloc::boxed::Box::new(MiExprV3::Var {
                            name: "pkt".to_string(),
                        }),
                        field: "value".to_string(),
                    }),
                }),
            }],
        };
        let ledger_ir = MultiInterfaceProgramIrV3 {
            schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
            species_id: "test-ledger".to_string(),
            world_name: "ledger-world".to_string(),
            custom_wit_sources: vec![custom_wit.to_string()],
            initial_memory_pages: 1,
            max_memory_pages: 4,
            functions: Vec::new(),
            exports: vec![MiExportFuncImplV3 {
                interface: "ledger".to_string(),
                func: "commit-total".to_string(),
                body: vec![
                    MiStmtV3::Let {
                        name: "d".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::Sha256Hex {
                            src: alloc::boxed::Box::new(MiExprV3::Var {
                                name: "tag".to_string(),
                            }),
                        },
                    },
                    MiStmtV3::Expr {
                        expr: MiExprV3::CallWitImport {
                            interface: "host-kv".to_string(),
                            func: "put-entry".to_string(),
                            args: vec![
                                MiExprV3::Var {
                                    name: "tag".to_string(),
                                },
                                MiExprV3::Var {
                                    name: "d".to_string(),
                                },
                            ],
                        },
                    },
                ],
                return_expr: Some(MiExprV3::WitRecordNew {
                    interface: "shared-types".to_string(),
                    ty_name: "receipt".to_string(),
                    fields: vec![
                        (
                            "total".to_string(),
                            MiExprV3::Var {
                                name: "total".to_string(),
                            },
                        ),
                        (
                            "digest".to_string(),
                            MiExprV3::Var {
                                name: "d".to_string(),
                            },
                        ),
                    ],
                }),
            }],
        };
        let gateway_ir = MultiInterfaceProgramIrV3 {
            schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
            species_id: "test-gateway".to_string(),
            world_name: "gateway-world".to_string(),
            custom_wit_sources: vec![custom_wit.to_string()],
            initial_memory_pages: 1,
            max_memory_pages: 4,
            functions: Vec::new(),
            exports: vec![MiExportFuncImplV3 {
                interface: "gateway".to_string(),
                func: "handle".to_string(),
                body: vec![
                    MiStmtV3::Let {
                        name: "sc".to_string(),
                        ty: MiValTypeV3::I64,
                        init: MiExprV3::CallWitImport {
                            interface: "scorer".to_string(),
                            func: "score-packet".to_string(),
                            args: vec![MiExprV3::Var {
                                name: "pkt".to_string(),
                            }],
                        },
                    },
                    MiStmtV3::Let {
                        name: "src".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::WitRecordGet {
                            interface: "shared-types".to_string(),
                            ty_name: "packet".to_string(),
                            record: alloc::boxed::Box::new(MiExprV3::Var {
                                name: "pkt".to_string(),
                            }),
                            field: "source".to_string(),
                        },
                    },
                ],
                return_expr: Some(MiExprV3::CallWitImport {
                    interface: "ledger".to_string(),
                    func: "commit-total".to_string(),
                    args: vec![
                        MiExprV3::Var {
                            name: "src".to_string(),
                        },
                        MiExprV3::Var {
                            name: "sc".to_string(),
                        },
                    ],
                }),
            }],
        };

        let scorer_c = compile_multi_interface_program_ir_v3(&scorer_ir).unwrap();
        let ledger_c = compile_multi_interface_program_ir_v3(&ledger_ir).unwrap();
        let gateway_c = compile_multi_interface_program_ir_v3(&gateway_ir).unwrap();

        let nodes = vec![
            CustomWitNodeSpecV2 {
                node_id: "gateway".to_string(),
                world_name: "gateway-world".to_string(),
                component_wasm_bytes: gateway_c.component_wasm_bytes,
            },
            CustomWitNodeSpecV2 {
                node_id: "scorer".to_string(),
                world_name: "scorer-world".to_string(),
                component_wasm_bytes: scorer_c.component_wasm_bytes,
            },
            CustomWitNodeSpecV2 {
                node_id: "ledger".to_string(),
                world_name: "ledger-world".to_string(),
                component_wasm_bytes: ledger_c.component_wasm_bytes,
            },
        ];
        let wires = vec![
            CustomWitComponentWireV2 {
                consumer_node: "gateway".to_string(),
                import_interface: "scorer".to_string(),
                provider_node: "scorer".to_string(),
                export_interface: None,
            },
            CustomWitComponentWireV2 {
                consumer_node: "gateway".to_string(),
                import_interface: "ledger".to_string(),
                provider_node: "ledger".to_string(),
                export_interface: None,
            },
        ];
        let exports = vec![CustomWitGraphExportV2 {
            provider_node: "gateway".to_string(),
            provider_export: "gateway".to_string(),
            outer_export: None,
        }];

        // Negative control 1: Omitting `host-kv` from `allowed_outer_imports` fails closed!
        let err_unauth =
            compose_wit_component_dag_v2(&[custom_wit.to_string()], &nodes, &wires, &[], &exports)
                .unwrap_err();
        assert_eq!(err_unauth.code, "unauthorized-outer-import");

        // Negative control 2: Cycle detection fails closed!
        let cyclic_wires = vec![CustomWitComponentWireV2 {
            consumer_node: "gateway".to_string(),
            import_interface: "scorer".to_string(),
            provider_node: "gateway".to_string(),
            export_interface: Some("gateway".to_string()),
        }];
        let err_cycle = compose_wit_component_dag_v2(
            &[custom_wit.to_string()],
            &nodes,
            &cyclic_wires,
            &["host-kv".to_string()],
            &exports,
        )
        .unwrap_err();
        assert_eq!(err_cycle.code, "cyclic-component-composition-graph");

        // Negative control 3: Incompatible wire interface fails closed!
        let bad_wires = vec![CustomWitComponentWireV2 {
            consumer_node: "gateway".to_string(),
            import_interface: "scorer".to_string(),
            provider_node: "ledger".to_string(),
            export_interface: Some("ledger".to_string()),
        }];
        let err_incompat = compose_wit_component_dag_v2(
            &[custom_wit.to_string()],
            &nodes,
            &bad_wires,
            &["host-kv".to_string()],
            &exports,
        )
        .unwrap_err();
        assert_eq!(err_incompat.code, "incompatible-wire-interface");

        // Positive composition: providers (`ledger`, `scorer`) automatically ordered before `gateway`!
        let composed = compose_wit_component_dag_v2(
            &[custom_wit.to_string()],
            &nodes,
            &wires,
            &["host-kv".to_string()],
            &exports,
        )
        .expect("compose 3-component custom WIT DAG");
        assert_eq!(
            composed.topological_instantiation_order,
            vec![
                "ledger".to_string(),
                "scorer".to_string(),
                "gateway".to_string()
            ]
        );
        assert_eq!(
            composed.outer_type_only_imports,
            vec!["demo:mesh/shared-types@1.0.0".to_string()]
        );
        assert_eq!(
            composed.outer_callable_imports,
            vec!["demo:mesh/host-kv@1.0.0".to_string()]
        );
        assert_eq!(
            composed.outer_exports,
            vec!["demo:mesh/gateway@1.0.0".to_string()]
        );

        let has_wasm_tools = std::process::Command::new("wasm-tools")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if has_wasm_tools {
            use std::io::Write as _;
            let mut child = std::process::Command::new("wasm-tools")
                .args(["validate", "--features", "component-model", "-"])
                .stdin(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&composed.composed_wasm_bytes)
                .unwrap();
            let res = child.wait_with_output().unwrap();
            assert!(
                res.status.success(),
                "wasm-tools validate failed on composed 3-component DAG:\n{}",
                String::from_utf8_lossy(&res.stderr)
            );
        }
    }
}
