#![forbid(unsafe_code)]

//! General `#![no_std]`, zero-`rustc`, zero-`wasm-tools` Multi-Interface WIT
//! Component Model Compiler (`ProgramIrV3` Multi-Interface Extension).
//!
//! Compiles arbitrary multi-interface WIT worlds (0..=N imported interfaces,
//! 1..=K exported interfaces, 1..=M functions per interface, transitive `use`
//! shared type interfaces, recursive `record`/`variant`/`enum`/`flags`/`option`/
//! `result`/`tuple`/`list<T>`/`u64`/`string` types, and both `<= 16` flat-register
//! and `> 16` indirect-pointer W3C Canonical ABI signatures) directly into valid
//! W3C Component Model `.wasm` binaries inside `#![no_std]` WebAssembly.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

use crate::{PolicyError, hex_sha256};

pub const MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3: &str = "wasm-biotic.multi-interface-program-ir.v3";

pub const MAX_FLAT_PARAMS: usize = 16;
pub const MAX_FLAT_RESULTS: usize = 1;

/// Built-in canonical `wasm-biotic:factory@0.1.0` WIT package sources (`0` WIT drift).
pub const FACTORY_WIT_SOURCES: [&str; 6] = [
    include_str!("../../../wit/wasm-biotic/foundation.wit"),
    include_str!("../../../wit/wasm-biotic/substrate.wit"),
    include_str!("../../../wit/wasm-biotic/services.wit"),
    include_str!("../../../wit/wasm-biotic/workers.wit"),
    include_str!("../../../wit/wasm-biotic/control-plane.wit"),
    include_str!("../../../wit/wasm-biotic/worlds.wit"),
];

// ============================================================================
// 1. WIT IDL AST, Lexer & Recursive-Descent Parser (`#![no_std]`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WitPrimV3 {
    Bool,
    U8,
    S8,
    U16,
    S16,
    U32,
    S32,
    U64,
    S64,
    Char,
    String,
}

impl WitPrimV3 {
    pub const fn component_valtype_byte(self) -> u8 {
        match self {
            Self::Bool => 0x7f,
            Self::S8 => 0x7e,
            Self::U8 => 0x7d,
            Self::S16 => 0x7c,
            Self::U16 => 0x7b,
            Self::S32 => 0x7a,
            Self::U32 => 0x79,
            Self::S64 => 0x78,
            Self::U64 => 0x77,
            Self::Char => 0x74,
            Self::String => 0x73,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WitTypeExprV3 {
    Prim {
        prim: WitPrimV3,
    },
    Named {
        name: String,
    },
    List {
        elem: Box<WitTypeExprV3>,
    },
    Option {
        inner: Box<WitTypeExprV3>,
    },
    Result {
        ok: Option<Box<WitTypeExprV3>>,
        err: Option<Box<WitTypeExprV3>>,
    },
    Tuple {
        items: Vec<WitTypeExprV3>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "def", rename_all = "kebab-case")]
pub enum WitTypeDefKindV3 {
    Alias {
        target: WitTypeExprV3,
    },
    Enum {
        cases: Vec<String>,
    },
    Flags {
        flags: Vec<String>,
    },
    Record {
        fields: Vec<(String, WitTypeExprV3)>,
    },
    Variant {
        cases: Vec<(String, Option<WitTypeExprV3>)>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitUseItemV3 {
    pub from_interface: String,
    pub original_name: String,
    pub local_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitTypeDeclV3 {
    pub name: String,
    pub kind: WitTypeDefKindV3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitFuncDeclV3 {
    pub name: String,
    pub params: Vec<(String, WitTypeExprV3)>,
    pub result: Option<WitTypeExprV3>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitInterfaceAstV3 {
    /// Fully qualified interface ID, e.g. `"wasm-biotic:factory/blob-store@0.1.0"`.
    pub full_name: String,
    pub short_name: String,
    pub uses: Vec<WitUseItemV3>,
    pub types: Vec<WitTypeDeclV3>,
    pub funcs: Vec<WitFuncDeclV3>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitWorldAstV3 {
    pub package_prefix: String,
    pub package_version: Option<String>,
    pub name: String,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitPackageBundleV3 {
    pub interfaces: BTreeMap<String, WitInterfaceAstV3>,
    pub worlds: BTreeMap<String, WitWorldAstV3>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WitTok {
    Ident(String),
    Punct(char),
    Arrow, // ->
}

fn lex_wit(src: &str) -> Result<Vec<WitTok>, PolicyError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err(PolicyError::new(
                    "wit-lex-unclosed-comment",
                    "unclosed block comment in WIT source",
                ));
            }
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            out.push(WitTok::Arrow);
            i += 2;
            continue;
        }
        if matches!(
            b,
            b':' | b';'
                | b','
                | b'.'
                | b'{'
                | b'}'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'='
                | b'/'
                | b'@'
        ) {
            out.push(WitTok::Punct(b as char));
            i += 1;
            continue;
        }
        if b == b'%' || b.is_ascii_alphabetic() || b == b'_' || b.is_ascii_digit() {
            let start = if b == b'%' {
                i += 1;
                i
            } else {
                i
            };
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
            {
                i += 1;
            }
            let ident = core::str::from_utf8(&bytes[start..i])
                .map_err(|_| PolicyError::new("wit-lex-utf8", "invalid UTF-8 in WIT identifier"))?;
            if ident.is_empty() {
                return Err(PolicyError::new(
                    "wit-lex-empty-ident",
                    "empty escaped identifier in WIT source",
                ));
            }
            out.push(WitTok::Ident(ident.to_string()));
            continue;
        }
        return Err(PolicyError::new(
            "wit-lex-invalid-char",
            format!("unexpected byte 0x{b:02x} in WIT source"),
        ));
    }
    Ok(out)
}

struct WitParser {
    toks: Vec<WitTok>,
    pos: usize,
}

impl WitParser {
    fn new(toks: Vec<WitTok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> Option<&WitTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Result<WitTok, PolicyError> {
        let t = self.toks.get(self.pos).cloned().ok_or_else(|| {
            PolicyError::new("wit-parse-eof", "unexpected end of WIT token stream")
        })?;
        self.pos += 1;
        Ok(t)
    }

    fn expect_ident(&mut self) -> Result<String, PolicyError> {
        match self.next()? {
            WitTok::Ident(s) => Ok(s),
            other => Err(PolicyError::new(
                "wit-parse-ident",
                format!("expected WIT identifier, found {other:?}"),
            )),
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), PolicyError> {
        let got = self.expect_ident()?;
        if got != kw {
            return Err(PolicyError::new(
                "wit-parse-kw",
                format!("expected WIT keyword `{kw}`, found `{got}`"),
            ));
        }
        Ok(())
    }

    fn expect_punct(&mut self, ch: char) -> Result<(), PolicyError> {
        match self.next()? {
            WitTok::Punct(c) if c == ch => Ok(()),
            other => Err(PolicyError::new(
                "wit-parse-punct",
                format!("expected `{ch}`, found {other:?}"),
            )),
        }
    }

    fn eat_punct(&mut self, ch: char) -> bool {
        if matches!(self.peek(), Some(WitTok::Punct(c)) if *c == ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_semver(&mut self) -> Result<String, PolicyError> {
        let mut ver = String::new();
        let first = self.expect_ident()?;
        ver.push_str(&first);
        while self.eat_punct('.') {
            ver.push('.');
            let seg = self.expect_ident()?;
            ver.push_str(&seg);
        }
        Ok(ver)
    }

    /// Parses either a short interface name (`blob-store`) or a full external
    /// interface path (`wasm-biotic:factory/blob-store@0.1.0`) and normalizes it
    /// against `(pkg_prefix, pkg_version)`.
    fn parse_interface_ref(
        &mut self,
        pkg_prefix: &str,
        pkg_version: Option<&str>,
    ) -> Result<String, PolicyError> {
        let first = self.expect_ident()?;
        if self.eat_punct(':') {
            let pkg = self.expect_ident()?;
            self.expect_punct('/')?;
            let iface = self.expect_ident()?;
            if self.eat_punct('@') {
                let ver = self.parse_semver()?;
                Ok(format!("{first}:{pkg}/{iface}@{ver}"))
            } else {
                Ok(format!("{first}:{pkg}/{iface}"))
            }
        } else {
            Ok(qualify_interface_name(pkg_prefix, pkg_version, &first))
        }
    }

    fn parse_type_expr(&mut self) -> Result<WitTypeExprV3, PolicyError> {
        let head = self.expect_ident()?;
        match head.as_str() {
            "bool" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::Bool,
            }),
            "u8" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::U8,
            }),
            "s8" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::S8,
            }),
            "u16" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::U16,
            }),
            "s16" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::S16,
            }),
            "u32" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::U32,
            }),
            "s32" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::S32,
            }),
            "u64" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::U64,
            }),
            "s64" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::S64,
            }),
            "char" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::Char,
            }),
            "string" => Ok(WitTypeExprV3::Prim {
                prim: WitPrimV3::String,
            }),
            "list" => {
                self.expect_punct('<')?;
                let elem = self.parse_type_expr()?;
                self.expect_punct('>')?;
                Ok(WitTypeExprV3::List {
                    elem: Box::new(elem),
                })
            }
            "option" => {
                self.expect_punct('<')?;
                let inner = self.parse_type_expr()?;
                self.expect_punct('>')?;
                Ok(WitTypeExprV3::Option {
                    inner: Box::new(inner),
                })
            }
            "tuple" => {
                self.expect_punct('<')?;
                let mut items = Vec::new();
                while !self.eat_punct('>') {
                    items.push(self.parse_type_expr()?);
                    let _ = self.eat_punct(',');
                }
                Ok(WitTypeExprV3::Tuple { items })
            }
            "result" => {
                if !self.eat_punct('<') {
                    return Ok(WitTypeExprV3::Result {
                        ok: None,
                        err: None,
                    });
                }
                let ok = if matches!(self.peek(), Some(WitTok::Ident(s)) if s == "_") {
                    let _ = self.next()?;
                    None
                } else {
                    Some(Box::new(self.parse_type_expr()?))
                };
                let err = if self.eat_punct(',') {
                    if matches!(self.peek(), Some(WitTok::Ident(s)) if s == "_") {
                        let _ = self.next()?;
                        None
                    } else {
                        Some(Box::new(self.parse_type_expr()?))
                    }
                } else {
                    None
                };
                self.expect_punct('>')?;
                Ok(WitTypeExprV3::Result { ok, err })
            }
            other => Ok(WitTypeExprV3::Named {
                name: other.to_string(),
            }),
        }
    }
}

pub fn qualify_interface_name(pkg_prefix: &str, pkg_version: Option<&str>, short: &str) -> String {
    if short.contains(':') && short.contains('/') {
        return short.to_string();
    }
    match pkg_version {
        Some(ver) => format!("{pkg_prefix}/{short}@{ver}"),
        None => format!("{pkg_prefix}/{short}"),
    }
}

/// Parses one or more `.wit` documents into a unified `WitPackageBundleV3`.
pub fn parse_wit_sources_v3(sources: &[&str]) -> Result<WitPackageBundleV3, PolicyError> {
    let mut interfaces = BTreeMap::new();
    let mut worlds = BTreeMap::new();

    for &src in sources {
        let toks = lex_wit(src)?;
        if toks.is_empty() {
            continue;
        }
        let mut p = WitParser::new(toks);
        p.expect_kw("package")?;
        let ns = p.expect_ident()?;
        p.expect_punct(':')?;
        let pkg = p.expect_ident()?;
        let pkg_prefix = format!("{ns}:{pkg}");
        let pkg_version = if p.eat_punct('@') {
            Some(p.parse_semver()?)
        } else {
            None
        };
        p.expect_punct(';')?;

        while p.peek().is_some() {
            let item_kw = p.expect_ident()?;
            match item_kw.as_str() {
                "interface" => {
                    let short_name = p.expect_ident()?;
                    let full_name =
                        qualify_interface_name(&pkg_prefix, pkg_version.as_deref(), &short_name);
                    p.expect_punct('{')?;
                    let mut uses = Vec::new();
                    let mut types = Vec::new();
                    let mut funcs = Vec::new();
                    while !p.eat_punct('}') {
                        let head = p.expect_ident()?;
                        match head.as_str() {
                            "use" => {
                                let from_iface =
                                    p.parse_interface_ref(&pkg_prefix, pkg_version.as_deref())?;
                                p.expect_punct('.')?;
                                p.expect_punct('{')?;
                                while !p.eat_punct('}') {
                                    let orig = p.expect_ident()?;
                                    let local = if matches!(p.peek(), Some(WitTok::Ident(s)) if s == "as")
                                    {
                                        let _ = p.next()?;
                                        p.expect_ident()?
                                    } else {
                                        orig.clone()
                                    };
                                    uses.push(WitUseItemV3 {
                                        from_interface: from_iface.clone(),
                                        original_name: orig,
                                        local_name: local,
                                    });
                                    let _ = p.eat_punct(',');
                                }
                                p.expect_punct(';')?;
                            }
                            "type" => {
                                let name = p.expect_ident()?;
                                p.expect_punct('=')?;
                                let target = p.parse_type_expr()?;
                                p.expect_punct(';')?;
                                types.push(WitTypeDeclV3 {
                                    name,
                                    kind: WitTypeDefKindV3::Alias { target },
                                });
                            }
                            "enum" => {
                                let name = p.expect_ident()?;
                                p.expect_punct('{')?;
                                let mut cases = Vec::new();
                                while !p.eat_punct('}') {
                                    cases.push(p.expect_ident()?);
                                    let _ = p.eat_punct(',');
                                }
                                types.push(WitTypeDeclV3 {
                                    name,
                                    kind: WitTypeDefKindV3::Enum { cases },
                                });
                            }
                            "flags" => {
                                let name = p.expect_ident()?;
                                p.expect_punct('{')?;
                                let mut flags = Vec::new();
                                while !p.eat_punct('}') {
                                    flags.push(p.expect_ident()?);
                                    let _ = p.eat_punct(',');
                                }
                                types.push(WitTypeDeclV3 {
                                    name,
                                    kind: WitTypeDefKindV3::Flags { flags },
                                });
                            }
                            "record" => {
                                let name = p.expect_ident()?;
                                p.expect_punct('{')?;
                                let mut fields = Vec::new();
                                while !p.eat_punct('}') {
                                    let fname = p.expect_ident()?;
                                    p.expect_punct(':')?;
                                    let fty = p.parse_type_expr()?;
                                    fields.push((fname, fty));
                                    let _ = p.eat_punct(',');
                                }
                                types.push(WitTypeDeclV3 {
                                    name,
                                    kind: WitTypeDefKindV3::Record { fields },
                                });
                            }
                            "variant" => {
                                let name = p.expect_ident()?;
                                p.expect_punct('{')?;
                                let mut cases = Vec::new();
                                while !p.eat_punct('}') {
                                    let cname = p.expect_ident()?;
                                    let payload = if p.eat_punct('(') {
                                        let ty = p.parse_type_expr()?;
                                        p.expect_punct(')')?;
                                        Some(ty)
                                    } else {
                                        None
                                    };
                                    cases.push((cname, payload));
                                    let _ = p.eat_punct(',');
                                }
                                types.push(WitTypeDeclV3 {
                                    name,
                                    kind: WitTypeDefKindV3::Variant { cases },
                                });
                            }
                            fn_name => {
                                p.expect_punct(':')?;
                                p.expect_kw("func")?;
                                p.expect_punct('(')?;
                                let mut params = Vec::new();
                                while !p.eat_punct(')') {
                                    let pname = p.expect_ident()?;
                                    p.expect_punct(':')?;
                                    let pty = p.parse_type_expr()?;
                                    params.push((pname, pty));
                                    let _ = p.eat_punct(',');
                                }
                                let result = if matches!(p.peek(), Some(WitTok::Arrow)) {
                                    let _ = p.next()?;
                                    Some(p.parse_type_expr()?)
                                } else {
                                    None
                                };
                                p.expect_punct(';')?;
                                funcs.push(WitFuncDeclV3 {
                                    name: fn_name.to_string(),
                                    params,
                                    result,
                                });
                            }
                        }
                    }
                    if interfaces
                        .insert(
                            full_name.clone(),
                            WitInterfaceAstV3 {
                                full_name,
                                short_name,
                                uses,
                                types,
                                funcs,
                            },
                        )
                        .is_some()
                    {
                        return Err(PolicyError::new(
                            "wit-duplicate-interface",
                            "duplicate WIT interface definition",
                        ));
                    }
                }
                "world" => {
                    let name = p.expect_ident()?;
                    p.expect_punct('{')?;
                    let mut imports = Vec::new();
                    let mut exports = Vec::new();
                    while !p.eat_punct('}') {
                        let dir = p.expect_ident()?;
                        let iref = p.parse_interface_ref(&pkg_prefix, pkg_version.as_deref())?;
                        p.expect_punct(';')?;
                        match dir.as_str() {
                            "import" => imports.push(iref),
                            "export" => exports.push(iref),
                            other => {
                                return Err(PolicyError::new(
                                    "wit-world-item",
                                    format!("unsupported world directive `{other}`"),
                                ));
                            }
                        }
                    }
                    worlds.insert(
                        name.clone(),
                        WitWorldAstV3 {
                            package_prefix: pkg_prefix.clone(),
                            package_version: pkg_version.clone(),
                            name,
                            imports,
                            exports,
                        },
                    );
                }
                other => {
                    return Err(PolicyError::new(
                        "wit-top-item",
                        format!("unsupported top-level WIT item `{other}`"),
                    ));
                }
            }
        }
    }

    Ok(WitPackageBundleV3 { interfaces, worlds })
}

// ============================================================================
// 2. Resolved Structural Canonical ABI Type System & Layout Engine
// ============================================================================

/// Fully resolved structural WIT type with zero unresolved identifiers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ResolvedWitTypeV3 {
    Prim(WitPrimV3),
    Enum {
        cases: Vec<String>,
    },
    Flags {
        flags: Vec<String>,
    },
    Record {
        fields: Vec<(String, ResolvedWitTypeV3)>,
    },
    Variant {
        cases: Vec<(String, Option<ResolvedWitTypeV3>)>,
    },
    List(Box<ResolvedWitTypeV3>),
    Option(Box<ResolvedWitTypeV3>),
    Result {
        ok: Option<Box<ResolvedWitTypeV3>>,
        err: Option<Box<ResolvedWitTypeV3>>,
    },
    Tuple(Vec<ResolvedWitTypeV3>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlatValType {
    I32,
    I64,
}

impl FlatValType {
    pub const fn wasm_byte(self) -> u8 {
        match self {
            Self::I32 => 0x7f,
            Self::I64 => 0x7e,
        }
    }

    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::I32, Self::I32) => Self::I32,
            _ => Self::I64,
        }
    }
}

pub const fn align_up_u32(offset: u32, align: u32) -> u32 {
    debug_assert!(align.is_power_of_two());
    (offset + (align - 1)) & !(align - 1)
}

pub const fn discriminant_size_align(num_cases: usize) -> (u32, u32) {
    if num_cases <= 256 {
        (1, 1)
    } else if num_cases <= 65_536 {
        (2, 2)
    } else {
        (4, 4)
    }
}

impl ResolvedWitTypeV3 {
    /// Exact W3C Canonical ABI alignment in linear memory.
    pub fn abi_align(&self) -> u32 {
        match self {
            Self::Prim(p) => match p {
                WitPrimV3::Bool | WitPrimV3::U8 | WitPrimV3::S8 => 1,
                WitPrimV3::U16 | WitPrimV3::S16 => 2,
                WitPrimV3::U32 | WitPrimV3::S32 | WitPrimV3::Char | WitPrimV3::String => 4,
                WitPrimV3::U64 | WitPrimV3::S64 => 8,
            },
            Self::Enum { cases } => discriminant_size_align(cases.len()).1,
            Self::Flags { flags } => {
                if flags.is_empty() {
                    1
                } else if flags.len() <= 8 {
                    1
                } else if flags.len() <= 16 {
                    2
                } else {
                    4
                }
            }
            Self::List(_) => 4,
            Self::Record { fields } => fields.iter().map(|(_, t)| t.abi_align()).max().unwrap_or(1),
            Self::Tuple(items) => items.iter().map(Self::abi_align).max().unwrap_or(1),
            Self::Option(inner) => 1u32.max(inner.abi_align()),
            Self::Result { ok, err } => {
                let a_ok = ok.as_deref().map_or(1, Self::abi_align);
                let a_err = err.as_deref().map_or(1, Self::abi_align);
                1u32.max(a_ok).max(a_err)
            }
            Self::Variant { cases } => {
                let (_, da) = discriminant_size_align(cases.len());
                let pa = cases
                    .iter()
                    .filter_map(|(_, payload)| payload.as_ref().map(Self::abi_align))
                    .max()
                    .unwrap_or(1);
                da.max(pa)
            }
        }
    }

    /// Exact W3C Canonical ABI byte size (stride) in linear memory.
    pub fn abi_size(&self) -> u32 {
        match self {
            Self::Prim(p) => match p {
                WitPrimV3::Bool | WitPrimV3::U8 | WitPrimV3::S8 => 1,
                WitPrimV3::U16 | WitPrimV3::S16 => 2,
                WitPrimV3::U32 | WitPrimV3::S32 | WitPrimV3::Char => 4,
                WitPrimV3::U64 | WitPrimV3::S64 | WitPrimV3::String => 8,
            },
            Self::Enum { cases } => discriminant_size_align(cases.len()).0,
            Self::Flags { flags } => {
                if flags.is_empty() {
                    0
                } else if flags.len() <= 8 {
                    1
                } else if flags.len() <= 16 {
                    2
                } else {
                    4 * ((flags.len() as u32 + 31) / 32)
                }
            }
            Self::List(_) => 8,
            Self::Record { fields } => {
                let mut offset = 0u32;
                let mut max_align = 1u32;
                for (_, fty) in fields {
                    let a = fty.abi_align();
                    max_align = max_align.max(a);
                    offset = align_up_u32(offset, a) + fty.abi_size();
                }
                align_up_u32(offset, max_align)
            }
            Self::Tuple(items) => {
                let mut offset = 0u32;
                let mut max_align = 1u32;
                for ity in items {
                    let a = ity.abi_align();
                    max_align = max_align.max(a);
                    offset = align_up_u32(offset, a) + ity.abi_size();
                }
                align_up_u32(offset, max_align)
            }
            Self::Option(inner) => {
                let pa = inner.abi_align();
                let ps = inner.abi_size();
                let align = 1u32.max(pa);
                let payload_offset = align_up_u32(1, pa);
                align_up_u32(payload_offset + ps, align)
            }
            Self::Result { ok, err } => {
                let a_ok = ok.as_deref().map_or(1, Self::abi_align);
                let a_err = err.as_deref().map_or(1, Self::abi_align);
                let s_ok = ok.as_deref().map_or(0, Self::abi_size);
                let s_err = err.as_deref().map_or(0, Self::abi_size);
                let pa = a_ok.max(a_err);
                let ps = s_ok.max(s_err);
                let align = 1u32.max(pa);
                let payload_offset = align_up_u32(1, pa);
                align_up_u32(payload_offset + ps, align)
            }
            Self::Variant { cases } => {
                let (ds, da) = discriminant_size_align(cases.len());
                let pa = cases
                    .iter()
                    .filter_map(|(_, payload)| payload.as_ref().map(Self::abi_align))
                    .max()
                    .unwrap_or(1);
                let ps = cases
                    .iter()
                    .filter_map(|(_, payload)| payload.as_ref().map(Self::abi_size))
                    .max()
                    .unwrap_or(0);
                let align = da.max(pa);
                let payload_offset = align_up_u32(ds, pa);
                align_up_u32(payload_offset + ps, align)
            }
        }
    }

    /// Exact byte offset of `field_name` inside a `Record`.
    pub fn record_field_offset(&self, field_name: &str) -> Option<(u32, &ResolvedWitTypeV3)> {
        let Self::Record { fields } = self else {
            return None;
        };
        let mut offset = 0u32;
        for (fname, fty) in fields {
            offset = align_up_u32(offset, fty.abi_align());
            if fname == field_name {
                return Some((offset, fty));
            }
            offset += fty.abi_size();
        }
        None
    }

    /// Exact byte offset of element `idx` inside a `Tuple`.
    pub fn tuple_item_offset(&self, idx: usize) -> Option<(u32, &ResolvedWitTypeV3)> {
        let Self::Tuple(items) = self else {
            return None;
        };
        let mut offset = 0u32;
        for (i, ity) in items.iter().enumerate() {
            offset = align_up_u32(offset, ity.abi_align());
            if i == idx {
                return Some((offset, ity));
            }
            offset += ity.abi_size();
        }
        None
    }

    /// Returns `(discriminant_size, payload_offset)` for `Variant`, `Option`, or `Result`.
    pub fn variant_payload_offset(&self) -> (u32, u32) {
        match self {
            Self::Option(inner) => (1, align_up_u32(1, inner.abi_align())),
            Self::Result { ok, err } => {
                let pa = ok
                    .as_deref()
                    .map_or(1, Self::abi_align)
                    .max(err.as_deref().map_or(1, Self::abi_align));
                (1, align_up_u32(1, pa))
            }
            Self::Variant { cases } => {
                let (ds, _) = discriminant_size_align(cases.len());
                let pa = cases
                    .iter()
                    .filter_map(|(_, p)| p.as_ref().map(Self::abi_align))
                    .max()
                    .unwrap_or(1);
                (ds, align_up_u32(ds, pa))
            }
            _ => (0, 0),
        }
    }

    /// Exact W3C Canonical ABI flat value vector (before `MAX_FLAT_*` truncation).
    pub fn abi_flatten(&self) -> Vec<FlatValType> {
        match self {
            Self::Prim(p) => match p {
                WitPrimV3::Bool
                | WitPrimV3::U8
                | WitPrimV3::S8
                | WitPrimV3::U16
                | WitPrimV3::S16
                | WitPrimV3::U32
                | WitPrimV3::S32
                | WitPrimV3::Char => vec![FlatValType::I32],
                WitPrimV3::U64 | WitPrimV3::S64 => vec![FlatValType::I64],
                WitPrimV3::String => vec![FlatValType::I32, FlatValType::I32],
            },
            Self::Enum { .. } => vec![FlatValType::I32],
            Self::Flags { flags } => {
                if flags.is_empty() {
                    Vec::new()
                } else {
                    let words = (flags.len() + 31) / 32;
                    vec![FlatValType::I32; words]
                }
            }
            Self::List(_) => vec![FlatValType::I32, FlatValType::I32],
            Self::Record { fields } => {
                let mut out = Vec::new();
                for (_, fty) in fields {
                    out.extend(fty.abi_flatten());
                }
                out
            }
            Self::Tuple(items) => {
                let mut out = Vec::new();
                for ity in items {
                    out.extend(ity.abi_flatten());
                }
                out
            }
            Self::Option(inner) => {
                let mut out = vec![FlatValType::I32];
                out.extend(inner.abi_flatten());
                out
            }
            Self::Result { ok, err } => {
                let f_ok = ok.as_deref().map_or_else(Vec::new, Self::abi_flatten);
                let f_err = err.as_deref().map_or_else(Vec::new, Self::abi_flatten);
                join_variant_payload_flats(&[f_ok, f_err])
            }
            Self::Variant { cases } => {
                let payloads: Vec<Vec<FlatValType>> = cases
                    .iter()
                    .map(|(_, p)| p.as_ref().map_or_else(Vec::new, Self::abi_flatten))
                    .collect();
                join_variant_payload_flats(&payloads)
            }
        }
    }

    /// True if lowering/lifting this type transitively allocates strings or lists (`cabi_realloc`).
    pub fn contains_heap_pointer(&self) -> bool {
        match self {
            Self::Prim(WitPrimV3::String) | Self::List(_) => true,
            Self::Prim(_) | Self::Enum { .. } | Self::Flags { .. } => false,
            Self::Record { fields } => fields.iter().any(|(_, t)| t.contains_heap_pointer()),
            Self::Tuple(items) => items.iter().any(Self::contains_heap_pointer),
            Self::Option(inner) => inner.contains_heap_pointer(),
            Self::Result { ok, err } => {
                ok.as_deref().is_some_and(Self::contains_heap_pointer)
                    || err.as_deref().is_some_and(Self::contains_heap_pointer)
            }
            Self::Variant { cases } => cases
                .iter()
                .any(|(_, p)| p.as_ref().is_some_and(Self::contains_heap_pointer)),
        }
    }
}

fn join_variant_payload_flats(case_flats: &[Vec<FlatValType>]) -> Vec<FlatValType> {
    let max_len = case_flats.iter().map(Vec::len).max().unwrap_or(0);
    let mut joined = Vec::with_capacity(1 + max_len);
    joined.push(FlatValType::I32); // discriminant
    for slot in 0..max_len {
        let mut acc: Option<FlatValType> = None;
        for cf in case_flats {
            if let Some(&ft) = cf.get(slot) {
                acc = Some(match acc {
                    None => ft,
                    Some(prev) => prev.join(ft),
                });
            }
        }
        joined.push(acc.unwrap_or(FlatValType::I32));
    }
    joined
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedFuncAbiV3 {
    pub param_types: Vec<(String, ResolvedWitTypeV3)>,
    pub result_type: Option<ResolvedWitTypeV3>,
    pub flat_params: Vec<FlatValType>,
    pub flat_results: Vec<FlatValType>,
    pub indirect_params: bool,
    pub indirect_results: bool,
    pub core_export_params: Vec<FlatValType>,
    pub core_export_results: Vec<FlatValType>,
    pub core_import_params: Vec<FlatValType>,
    pub core_import_results: Vec<FlatValType>,
    pub needs_realloc_or_utf8_on_lift: bool,
    pub needs_realloc_or_utf8_on_lower: bool,
}

impl ResolvedFuncAbiV3 {
    pub fn compute(
        param_types: Vec<(String, ResolvedWitTypeV3)>,
        result_type: Option<ResolvedWitTypeV3>,
    ) -> Self {
        let mut flat_params = Vec::new();
        for (_, pt) in &param_types {
            flat_params.extend(pt.abi_flatten());
        }
        let flat_results = result_type
            .as_ref()
            .map_or_else(Vec::new, ResolvedWitTypeV3::abi_flatten);
        let indirect_params = flat_params.len() > MAX_FLAT_PARAMS;
        let indirect_results = flat_results.len() > MAX_FLAT_RESULTS;

        let core_export_params = if indirect_params {
            vec![FlatValType::I32]
        } else {
            flat_params.clone()
        };
        let core_export_results = if indirect_results {
            vec![FlatValType::I32]
        } else {
            flat_results.clone()
        };

        let mut core_import_params = if indirect_params {
            vec![FlatValType::I32]
        } else {
            flat_params.clone()
        };
        if indirect_results {
            core_import_params.push(FlatValType::I32);
        }
        let core_import_results = if indirect_results {
            Vec::new()
        } else {
            flat_results.clone()
        };

        let params_have_ptrs = param_types.iter().any(|(_, t)| t.contains_heap_pointer());
        let result_has_ptrs = result_type
            .as_ref()
            .is_some_and(ResolvedWitTypeV3::contains_heap_pointer);

        Self {
            param_types,
            result_type,
            flat_params,
            flat_results,
            indirect_params,
            indirect_results,
            core_export_params,
            core_export_results,
            core_import_params,
            core_import_results,
            needs_realloc_or_utf8_on_lift: indirect_params || params_have_ptrs || result_has_ptrs,
            needs_realloc_or_utf8_on_lower: params_have_ptrs || result_has_ptrs,
        }
    }

    pub fn params_as_tuple_type(&self) -> ResolvedWitTypeV3 {
        ResolvedWitTypeV3::Tuple(self.param_types.iter().map(|(_, ty)| ty.clone()).collect())
    }
}

/// Resolves every type and function signature across a `WitPackageBundleV3` world,
/// computing the topological closure of all transitively `use`d type interfaces.
#[derive(Clone, Debug)]
pub struct ResolvedWorldModelV3 {
    pub world_name: String,
    /// Type-only interfaces imported solely to satisfy `use` declarations (in topological order).
    pub type_only_imports: Vec<String>,
    /// Callable/explicitly imported interfaces of the world (in topological/declaration order).
    pub callable_imports: Vec<String>,
    /// Exported interfaces of the world (in topological/declaration order).
    pub exports: Vec<String>,
    /// Fully resolved structural types `(interface_full_name, type_local_name) -> ResolvedWitTypeV3`.
    pub resolved_types: BTreeMap<(String, String), ResolvedWitTypeV3>,
    /// Fully resolved function ABIs `(interface_full_name, func_name) -> ResolvedFuncAbiV3`.
    pub resolved_funcs: BTreeMap<(String, String), ResolvedFuncAbiV3>,
}

pub fn resolve_wit_world_v3(
    bundle: &WitPackageBundleV3,
    world_name: &str,
) -> Result<ResolvedWorldModelV3, PolicyError> {
    let world = bundle.worlds.get(world_name).ok_or_else(|| {
        PolicyError::new(
            "wit-unknown-world",
            format!("WIT world `{world_name}` not found in package bundle"),
        )
    })?;
    if world.exports.is_empty() {
        return Err(PolicyError::new(
            "wit-empty-world-exports",
            format!("WIT world `{world_name}` must export at least one interface"),
        ));
    }

    // Collect transitive closure of `use`d interfaces in topological order.
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut topo_all = Vec::new();

    fn dfs_iface(
        iface_name: &str,
        bundle: &WitPackageBundleV3,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        topo: &mut Vec<String>,
    ) -> Result<(), PolicyError> {
        if visited.contains(iface_name) {
            return Ok(());
        }
        if !visiting.insert(iface_name.to_string()) {
            return Err(PolicyError::new(
                "wit-cyclic-interface-use",
                format!("cyclic `use` dependency involving interface `{iface_name}`"),
            ));
        }
        let iface = bundle.interfaces.get(iface_name).ok_or_else(|| {
            PolicyError::new(
                "wit-unknown-interface",
                format!("referenced WIT interface `{iface_name}` not found"),
            )
        })?;
        for u in &iface.uses {
            dfs_iface(&u.from_interface, bundle, visiting, visited, topo)?;
        }
        visiting.remove(iface_name);
        visited.insert(iface_name.to_string());
        topo.push(iface_name.to_string());
        Ok(())
    }

    for imp in &world.imports {
        dfs_iface(imp, bundle, &mut visiting, &mut visited, &mut topo_all)?;
    }
    for exp in &world.exports {
        dfs_iface(exp, bundle, &mut visiting, &mut visited, &mut topo_all)?;
    }

    let import_set: BTreeSet<&str> = world.imports.iter().map(String::as_str).collect();
    let export_set: BTreeSet<&str> = world.exports.iter().map(String::as_str).collect();

    // Any transitively `use`d interface that is neither an explicit callable world import
    // nor an export is imported as a pure type-provider instance (`0` functions exported in
    // its Component `InstanceType`), as is any explicit world import with `0` functions.
    let mut type_only_imports = Vec::new();
    let mut callable_imports = Vec::new();
    for name in &topo_all {
        let iface = &bundle.interfaces[name];
        if export_set.contains(name.as_str()) {
            continue;
        }
        if import_set.contains(name.as_str()) && !iface.funcs.is_empty() {
            callable_imports.push(name.clone());
        } else {
            type_only_imports.push(name.clone());
        }
    }
    let mut exports = Vec::new();
    for name in &topo_all {
        if export_set.contains(name.as_str()) {
            exports.push(name.clone());
        }
    }

    // Resolve all types in topological interface order.
    let mut resolved_types: BTreeMap<(String, String), ResolvedWitTypeV3> = BTreeMap::new();
    for iface_name in &topo_all {
        let iface = &bundle.interfaces[iface_name];
        for u in &iface.uses {
            let src_ty = resolved_types
                .get(&(u.from_interface.clone(), u.original_name.clone()))
                .cloned()
                .ok_or_else(|| {
                    PolicyError::new(
                        "wit-unresolved-use-type",
                        format!(
                            "interface `{iface_name}` uses `{}` from `{}`, which does not exist",
                            u.original_name, u.from_interface
                        ),
                    )
                })?;
            resolved_types.insert((iface_name.clone(), u.local_name.clone()), src_ty);
        }
        for td in &iface.types {
            let rty = resolve_type_def(&td.kind, iface_name, &resolved_types)?;
            resolved_types.insert((iface_name.clone(), td.name.clone()), rty);
        }
    }

    let mut resolved_funcs = BTreeMap::new();
    for iface_name in &topo_all {
        let iface = &bundle.interfaces[iface_name];
        for fd in &iface.funcs {
            let mut ptypes = Vec::with_capacity(fd.params.len());
            for (pname, pexpr) in &fd.params {
                let rty = resolve_type_expr(pexpr, iface_name, &resolved_types)?;
                ptypes.push((pname.clone(), rty));
            }
            let rres = match &fd.result {
                Some(rexpr) => Some(resolve_type_expr(rexpr, iface_name, &resolved_types)?),
                None => None,
            };
            resolved_funcs.insert(
                (iface_name.clone(), fd.name.clone()),
                ResolvedFuncAbiV3::compute(ptypes, rres),
            );
        }
    }

    Ok(ResolvedWorldModelV3 {
        world_name: world_name.to_string(),
        type_only_imports,
        callable_imports,
        exports,
        resolved_types,
        resolved_funcs,
    })
}

fn resolve_type_expr(
    expr: &WitTypeExprV3,
    iface_name: &str,
    env: &BTreeMap<(String, String), ResolvedWitTypeV3>,
) -> Result<ResolvedWitTypeV3, PolicyError> {
    match expr {
        WitTypeExprV3::Prim { prim } => Ok(ResolvedWitTypeV3::Prim(*prim)),
        WitTypeExprV3::Named { name } => env
            .get(&(iface_name.to_string(), name.clone()))
            .cloned()
            .ok_or_else(|| {
                PolicyError::new(
                    "wit-unknown-type",
                    format!("unknown WIT type `{name}` in interface `{iface_name}`"),
                )
            }),
        WitTypeExprV3::List { elem } => Ok(ResolvedWitTypeV3::List(Box::new(resolve_type_expr(
            elem, iface_name, env,
        )?))),
        WitTypeExprV3::Option { inner } => Ok(ResolvedWitTypeV3::Option(Box::new(
            resolve_type_expr(inner, iface_name, env)?,
        ))),
        WitTypeExprV3::Result { ok, err } => {
            let rok = match ok {
                Some(t) => Some(Box::new(resolve_type_expr(t, iface_name, env)?)),
                None => None,
            };
            let rerr = match err {
                Some(t) => Some(Box::new(resolve_type_expr(t, iface_name, env)?)),
                None => None,
            };
            Ok(ResolvedWitTypeV3::Result { ok: rok, err: rerr })
        }
        WitTypeExprV3::Tuple { items } => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(resolve_type_expr(it, iface_name, env)?);
            }
            Ok(ResolvedWitTypeV3::Tuple(out))
        }
    }
}

fn resolve_type_def(
    def: &WitTypeDefKindV3,
    iface_name: &str,
    env: &BTreeMap<(String, String), ResolvedWitTypeV3>,
) -> Result<ResolvedWitTypeV3, PolicyError> {
    match def {
        WitTypeDefKindV3::Alias { target } => resolve_type_expr(target, iface_name, env),
        WitTypeDefKindV3::Enum { cases } => {
            if cases.is_empty() {
                return Err(PolicyError::new(
                    "wit-empty-enum",
                    "WIT enum cannot be empty",
                ));
            }
            Ok(ResolvedWitTypeV3::Enum {
                cases: cases.clone(),
            })
        }
        WitTypeDefKindV3::Flags { flags } => Ok(ResolvedWitTypeV3::Flags {
            flags: flags.clone(),
        }),
        WitTypeDefKindV3::Record { fields } => {
            let mut rfields = Vec::with_capacity(fields.len());
            for (fname, fexpr) in fields {
                rfields.push((fname.clone(), resolve_type_expr(fexpr, iface_name, env)?));
            }
            Ok(ResolvedWitTypeV3::Record { fields: rfields })
        }
        WitTypeDefKindV3::Variant { cases } => {
            if cases.is_empty() {
                return Err(PolicyError::new(
                    "wit-empty-variant",
                    "WIT variant cannot be empty",
                ));
            }
            let mut rcases = Vec::with_capacity(cases.len());
            for (cname, cexpr) in cases {
                let rpayload = match cexpr {
                    Some(t) => Some(resolve_type_expr(t, iface_name, env)?),
                    None => None,
                };
                rcases.push((cname.clone(), rpayload));
            }
            Ok(ResolvedWitTypeV3::Variant { cases: rcases })
        }
    }
}

// ============================================================================
// 3. Multi-Interface ProgramIrV3 AST & Static Type Checker
// ============================================================================

pub const MAX_MI_FUNCTIONS: usize = 32;
pub const MAX_MI_PARAMS: usize = 12;
pub const MAX_MI_LOCALS_PER_FN: usize = 96;
pub const MAX_MI_STMTS_PER_BLOCK: usize = 192;
pub const MAX_MI_AST_DEPTH: usize = 28;
pub const MAX_MI_LOOP_ITERS: u32 = 16_384;
pub const MAX_MI_MEMORY_PAGES: u32 = 32;
pub const MAX_MI_VEC_ELEMENTS: usize = 8_192;
pub const MAX_MI_MAP_CAP: usize = 2_048;

const MI_STATIC_DATA_BASE: i32 = 0x0100;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum MiValTypeV3 {
    I32,
    I64,
    Slice,
    VecI32,
    MapStrI32,
    WitBox {
        interface: String,
        wit_type: WitTypeExprV3,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CheckedMiType {
    I32,
    I64,
    Slice,
    VecI32,
    MapStrI32,
    WitBox(ResolvedWitTypeV3),
}

impl CheckedMiType {
    const fn wasm_val_type(&self) -> u8 {
        match self {
            Self::I32 | Self::VecI32 | Self::MapStrI32 | Self::WitBox(_) => 0x7f, // i32
            Self::I64 | Self::Slice => 0x7e,                                      // i64
        }
    }

    fn from_resolved_wit(rty: &ResolvedWitTypeV3) -> Self {
        match rty {
            ResolvedWitTypeV3::Prim(p) => match p {
                WitPrimV3::Bool
                | WitPrimV3::U8
                | WitPrimV3::S8
                | WitPrimV3::U16
                | WitPrimV3::S16
                | WitPrimV3::U32
                | WitPrimV3::S32
                | WitPrimV3::Char => Self::I32,
                WitPrimV3::U64 | WitPrimV3::S64 => Self::I64,
                WitPrimV3::String => Self::Slice,
            },
            ResolvedWitTypeV3::Enum { .. } => Self::I32,
            ResolvedWitTypeV3::Flags { flags } if flags.len() <= 32 => Self::I32,
            ResolvedWitTypeV3::List(elem)
                if matches!(elem.as_ref(), ResolvedWitTypeV3::Prim(WitPrimV3::U8)) =>
            {
                Self::Slice
            }
            other => Self::WitBox(other.clone()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiParamDefV3 {
    pub name: String,
    pub ty: MiValTypeV3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiFunctionDefV3 {
    pub name: String,
    pub params: Vec<MiParamDefV3>,
    pub return_type: MiValTypeV3,
    pub body: Vec<MiStmtV3>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiExportFuncImplV3 {
    /// Fully qualified or short exported interface name (e.g. `"worker-workflow"` or
    /// `"wasm-biotic:factory/worker-workflow@0.1.0"`).
    pub interface: String,
    pub func: String,
    pub body: Vec<MiStmtV3>,
    pub return_expr: Option<MiExprV3>,
}

/// Optional custom `.wit` sources; if empty, defaults to `FACTORY_WIT_SOURCES`
/// (`wasm-biotic:factory@0.1.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiInterfaceProgramIrV3 {
    pub schema: String,
    pub species_id: String,
    /// Target WIT world name (e.g. `"planner-worker-component"`, `"scheduling-service-component"`,
    /// `"exchange-service-component"`, or any world in `custom_wit_sources`).
    pub world_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_wit_sources: Vec<String>,
    pub initial_memory_pages: u32,
    pub max_memory_pages: u32,
    #[serde(default)]
    pub functions: Vec<MiFunctionDefV3>,
    pub exports: Vec<MiExportFuncImplV3>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stmt", rename_all = "kebab-case", deny_unknown_fields)]
pub enum MiStmtV3 {
    Let {
        name: String,
        ty: MiValTypeV3,
        init: MiExprV3,
    },
    SetLocal {
        name: String,
        value: MiExprV3,
    },
    Expr {
        expr: MiExprV3,
    },
    IfElse {
        cond: MiExprV3,
        then_body: Vec<MiStmtV3>,
        else_body: Vec<MiStmtV3>,
    },
    WhileBounded {
        max_iters: u32,
        cond: MiExprV3,
        body: Vec<MiStmtV3>,
    },
    Break,
    Return {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<MiExprV3>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum MiExprV3 {
    Var {
        name: String,
    },
    ConstI32 {
        value: i32,
    },
    ConstI64 {
        value: i64,
    },
    ConstBool {
        value: bool,
    },
    ConstStr {
        value: String,
    },
    ConstBytes {
        bytes: Vec<u8>,
    },
    AddI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    SubI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    MulI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    SafeDivI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    SafeModI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    BitAndI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    BitOrI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    BitXorI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    EqI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    NeI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    LtI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    LeI32 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    AddI64 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    SubI64 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    MulI64 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    EqI64 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    LtU64 {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    I64FromU32 {
        arg: Box<MiExprV3>,
    },
    I32WrapI64 {
        arg: Box<MiExprV3>,
    },
    LogicAnd {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    LogicOr {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    LogicNot {
        arg: Box<MiExprV3>,
    },
    Select {
        cond: Box<MiExprV3>,
        when_true: Box<MiExprV3>,
        when_false: Box<MiExprV3>,
    },
    // Byte / String / JSON / SHA-256 operations
    SliceLen {
        src: Box<MiExprV3>,
    },
    SliceByteAt {
        src: Box<MiExprV3>,
        index: Box<MiExprV3>,
    },
    SliceEq {
        lhs: Box<MiExprV3>,
        rhs: Box<MiExprV3>,
    },
    SliceContains {
        haystack: Box<MiExprV3>,
        needle: Box<MiExprV3>,
    },
    SliceSub {
        src: Box<MiExprV3>,
        start: Box<MiExprV3>,
        len: Box<MiExprV3>,
    },
    ConcatSlices {
        parts: Vec<MiExprV3>,
    },
    FormatI32Dec {
        value: Box<MiExprV3>,
    },
    FormatU64Dec {
        value: Box<MiExprV3>,
    },
    Sha256Hex {
        src: Box<MiExprV3>,
    },
    JsonGetStr {
        src: Box<MiExprV3>,
        key: String,
    },
    JsonGetI32 {
        src: Box<MiExprV3>,
        key: String,
        default_value: i32,
    },
    // Dynamic heap containers (`memory.grow`-backed)
    VecNew,
    VecPush {
        vec: Box<MiExprV3>,
        value: Box<MiExprV3>,
    },
    VecGet {
        vec: Box<MiExprV3>,
        index: Box<MiExprV3>,
    },
    VecSet {
        vec: Box<MiExprV3>,
        index: Box<MiExprV3>,
        value: Box<MiExprV3>,
    },
    VecLen {
        vec: Box<MiExprV3>,
    },
    VecSortAsc {
        vec: Box<MiExprV3>,
    },
    MapNew,
    MapPut {
        map: Box<MiExprV3>,
        key: Box<MiExprV3>,
        value: Box<MiExprV3>,
    },
    MapAdd {
        map: Box<MiExprV3>,
        key: Box<MiExprV3>,
        delta: Box<MiExprV3>,
    },
    MapGet {
        map: Box<MiExprV3>,
        key: Box<MiExprV3>,
        default_value: Box<MiExprV3>,
    },
    MapContains {
        map: Box<MiExprV3>,
        key: Box<MiExprV3>,
    },
    MapLen {
        map: Box<MiExprV3>,
    },
    // Procedural calls & Multi-Interface WIT Calls
    CallFn {
        name: String,
        args: Vec<MiExprV3>,
    },
    CallWitImport {
        interface: String,
        func: String,
        args: Vec<MiExprV3>,
    },
    // Typed WIT Algebraic Data Type Constructors & Projectors
    WitEnum {
        interface: String,
        ty_name: String,
        case_name: String,
    },
    WitFlags {
        interface: String,
        ty_name: String,
        active_flags: Vec<String>,
    },
    WitRecordNew {
        interface: String,
        ty_name: String,
        fields: Vec<(String, MiExprV3)>,
    },
    WitRecordGet {
        interface: String,
        ty_name: String,
        record: Box<MiExprV3>,
        field: String,
    },
    WitTupleNew {
        interface: String,
        elem_types: Vec<WitTypeExprV3>,
        items: Vec<MiExprV3>,
    },
    WitTupleGet {
        interface: String,
        elem_types: Vec<WitTypeExprV3>,
        tuple: Box<MiExprV3>,
        index: u32,
    },
    WitOptionNone {
        interface: String,
        inner_ty: WitTypeExprV3,
    },
    WitOptionSome {
        interface: String,
        inner_ty: WitTypeExprV3,
        value: Box<MiExprV3>,
    },
    WitOptionIsSome {
        interface: String,
        inner_ty: WitTypeExprV3,
        option: Box<MiExprV3>,
    },
    WitOptionUnwrap {
        interface: String,
        inner_ty: WitTypeExprV3,
        option: Box<MiExprV3>,
    },
    WitResultOk {
        interface: String,
        result_ty: WitTypeExprV3,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<Box<MiExprV3>>,
    },
    WitResultErr {
        interface: String,
        result_ty: WitTypeExprV3,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<Box<MiExprV3>>,
    },
    WitResultIsOk {
        interface: String,
        result_ty: WitTypeExprV3,
        result: Box<MiExprV3>,
    },
    WitResultUnwrapOk {
        interface: String,
        result_ty: WitTypeExprV3,
        result: Box<MiExprV3>,
    },
    WitResultUnwrapErr {
        interface: String,
        result_ty: WitTypeExprV3,
        result: Box<MiExprV3>,
    },
    WitVariantNew {
        interface: String,
        ty_name: String,
        case_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<Box<MiExprV3>>,
    },
    WitVariantIsCase {
        interface: String,
        ty_name: String,
        variant: Box<MiExprV3>,
        case_name: String,
    },
    WitVariantPayload {
        interface: String,
        ty_name: String,
        variant: Box<MiExprV3>,
        case_name: String,
    },
    WitListNew {
        interface: String,
        elem_ty: WitTypeExprV3,
    },
    WitListPush {
        interface: String,
        elem_ty: WitTypeExprV3,
        list: Box<MiExprV3>,
        item: Box<MiExprV3>,
    },
    WitListLen {
        list: Box<MiExprV3>,
    },
    WitListGet {
        interface: String,
        elem_ty: WitTypeExprV3,
        list: Box<MiExprV3>,
        index: Box<MiExprV3>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledMultiInterfaceComponentV3 {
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
    pub component_sha256: String,
    pub component_wasm_bytes: Vec<u8>,
}

fn normalize_iface_in_bundle(
    bundle: &WitPackageBundleV3,
    world: &WitWorldAstV3,
    raw: &str,
) -> Result<String, PolicyError> {
    if bundle.interfaces.contains_key(raw) {
        return Ok(raw.to_string());
    }
    let qualified =
        qualify_interface_name(&world.package_prefix, world.package_version.as_deref(), raw);
    if bundle.interfaces.contains_key(&qualified) {
        return Ok(qualified);
    }
    Err(PolicyError::new(
        "wit-unknown-interface-ref",
        format!("WIT interface `{raw}` (or `{qualified}`) not found in package bundle"),
    ))
}

fn resolve_mi_valtype(
    ty: &MiValTypeV3,
    bundle: &WitPackageBundleV3,
    world_ast: &WitWorldAstV3,
    model: &ResolvedWorldModelV3,
) -> Result<CheckedMiType, PolicyError> {
    match ty {
        MiValTypeV3::I32 => Ok(CheckedMiType::I32),
        MiValTypeV3::I64 => Ok(CheckedMiType::I64),
        MiValTypeV3::Slice => Ok(CheckedMiType::Slice),
        MiValTypeV3::VecI32 => Ok(CheckedMiType::VecI32),
        MiValTypeV3::MapStrI32 => Ok(CheckedMiType::MapStrI32),
        MiValTypeV3::WitBox {
            interface,
            wit_type,
        } => {
            let full_if = normalize_iface_in_bundle(bundle, world_ast, interface)?;
            let rty = resolve_type_expr(wit_type, &full_if, &model.resolved_types)?;
            Ok(CheckedMiType::from_resolved_wit(&rty))
        }
    }
}

#[derive(Clone)]
struct CheckedMiFnSig {
    params: Vec<CheckedMiType>,
    ret: CheckedMiType,
    order_index: usize,
}

fn parse_program_bundle_and_model(
    prog: &MultiInterfaceProgramIrV3,
) -> Result<(WitPackageBundleV3, WitWorldAstV3, ResolvedWorldModelV3), PolicyError> {
    let bundle = if prog.custom_wit_sources.is_empty() {
        parse_wit_sources_v3(&FACTORY_WIT_SOURCES)?
    } else {
        let refs: Vec<&str> = prog.custom_wit_sources.iter().map(String::as_str).collect();
        parse_wit_sources_v3(&refs)?
    };
    let model = resolve_wit_world_v3(&bundle, &prog.world_name)?;
    let world_ast = bundle.worlds[&prog.world_name].clone();
    Ok((bundle, world_ast, model))
}

impl MultiInterfaceProgramIrV3 {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3 {
            return Err(PolicyError::new(
                "unsupported-multi-interface-ir-schema",
                format!(
                    "expected {MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3}, got {}",
                    self.schema
                ),
            ));
        }
        if self.species_id.trim().is_empty() {
            return Err(PolicyError::new(
                "invalid-species-id",
                "species_id must not be blank",
            ));
        }
        if self.initial_memory_pages == 0
            || self.initial_memory_pages > self.max_memory_pages
            || self.max_memory_pages > MAX_MI_MEMORY_PAGES
        {
            return Err(PolicyError::new(
                "invalid-memory-page-bounds",
                format!(
                    "memory pages must satisfy 1 <= initial ({}) <= max ({}) <= {MAX_MI_MEMORY_PAGES}",
                    self.initial_memory_pages, self.max_memory_pages
                ),
            ));
        }
        if self.functions.len() > MAX_MI_FUNCTIONS {
            return Err(PolicyError::new(
                "too-many-mi-functions",
                format!("MultiInterfaceProgramIrV3 allows at most {MAX_MI_FUNCTIONS} functions"),
            ));
        }

        let (bundle, world_ast, model) = parse_program_bundle_and_model(self)?;

        let mut fn_sigs: BTreeMap<String, CheckedMiFnSig> = BTreeMap::new();
        for (idx, f) in self.functions.iter().enumerate() {
            if f.name.trim().is_empty() || fn_sigs.contains_key(&f.name) {
                return Err(PolicyError::new(
                    "duplicate-or-blank-function-name",
                    format!("invalid or duplicate function `{}`", f.name),
                ));
            }
            if f.params.len() > MAX_MI_PARAMS {
                return Err(PolicyError::new(
                    "too-many-function-params",
                    format!("function `{}` exceeds {MAX_MI_PARAMS} params", f.name),
                ));
            }
            let mut seen_p = BTreeSet::new();
            let mut ptys = Vec::with_capacity(f.params.len());
            for p in &f.params {
                if p.name.trim().is_empty() || !seen_p.insert(p.name.as_str()) {
                    return Err(PolicyError::new(
                        "duplicate-or-blank-param",
                        format!(
                            "function `{}` has duplicate/blank param `{}`",
                            f.name, p.name
                        ),
                    ));
                }
                ptys.push(resolve_mi_valtype(&p.ty, &bundle, &world_ast, &model)?);
            }
            let rty = resolve_mi_valtype(&f.return_type, &bundle, &world_ast, &model)?;
            fn_sigs.insert(
                f.name.clone(),
                CheckedMiFnSig {
                    params: ptys,
                    ret: rty,
                    order_index: idx,
                },
            );
        }

        for (idx, f) in self.functions.iter().enumerate() {
            let sig = &fn_sigs[&f.name];
            let mut env = BTreeMap::new();
            for (p, pty) in f.params.iter().zip(sig.params.iter()) {
                env.insert(p.name.clone(), pty.clone());
            }
            let mut local_count = f.params.len();
            let ctx = MiTypeCheckCtx {
                bundle: &bundle,
                world_ast: &world_ast,
                model: &model,
                fn_sigs: &fn_sigs,
                caller_order: Some(idx),
            };
            let definitely_returns = check_mi_block(
                &f.body,
                &mut env,
                &mut local_count,
                Some(Some(&sig.ret)),
                false,
                true,
                0,
                &ctx,
            )?;
            if !definitely_returns {
                return Err(PolicyError::new(
                    "missing-function-return-v3",
                    format!(
                        "function `{}` is not guaranteed to return on all paths",
                        f.name
                    ),
                ));
            }
        }

        let mut required_exports = BTreeSet::new();
        for exp_if in &model.exports {
            for fd in &bundle.interfaces[exp_if].funcs {
                required_exports.insert((exp_if.clone(), fd.name.clone()));
            }
        }

        let mut seen_exports = BTreeSet::new();
        for exp_impl in &self.exports {
            let full_if = normalize_iface_in_bundle(&bundle, &world_ast, &exp_impl.interface)?;
            let key = (full_if.clone(), exp_impl.func.clone());
            if !required_exports.contains(&key) {
                return Err(PolicyError::new(
                    "unknown-export-impl-v3",
                    format!(
                        "world `{}` does not export `{}#{}`",
                        self.world_name, full_if, exp_impl.func
                    ),
                ));
            }
            if !seen_exports.insert(key.clone()) {
                return Err(PolicyError::new(
                    "duplicate-export-impl-v3",
                    format!(
                        "duplicate implementation of `{}#{}`",
                        full_if, exp_impl.func
                    ),
                ));
            }
            let abi = &model.resolved_funcs[&key];
            let expected_ret = abi
                .result_type
                .as_ref()
                .map(CheckedMiType::from_resolved_wit);
            let mut env = BTreeMap::new();
            for (pname, pty) in &abi.param_types {
                env.insert(pname.clone(), CheckedMiType::from_resolved_wit(pty));
            }
            let mut local_count = abi.param_types.len();
            let ctx = MiTypeCheckCtx {
                bundle: &bundle,
                world_ast: &world_ast,
                model: &model,
                fn_sigs: &fn_sigs,
                caller_order: None,
            };
            let definitely_returns = check_mi_block(
                &exp_impl.body,
                &mut env,
                &mut local_count,
                Some(expected_ret.as_ref()),
                false,
                false,
                0,
                &ctx,
            )?;
            match (&expected_ret, &exp_impl.return_expr) {
                (Some(exp_ty), Some(re)) => {
                    let got = check_mi_expr(re, &env, 0, &ctx)?;
                    if &got != exp_ty {
                        return Err(PolicyError::new(
                            "export-return-type-mismatch",
                            format!(
                                "export `{}#{}` return_expr type mismatch",
                                full_if, exp_impl.func
                            ),
                        ));
                    }
                }
                (Some(_), None) if !definitely_returns => {
                    return Err(PolicyError::new(
                        "missing-export-return-v3",
                        format!(
                            "export `{}#{}` has a return value but neither returns on all paths nor supplies `return_expr`",
                            full_if, exp_impl.func
                        ),
                    ));
                }
                (Some(_), None) => {}
                (None, Some(_)) => {
                    return Err(PolicyError::new(
                        "unexpected-void-export-return-expr",
                        format!(
                            "void export `{}#{}` must not supply `return_expr`",
                            full_if, exp_impl.func
                        ),
                    ));
                }
                (None, None) => {}
            }
        }

        if seen_exports.len() != required_exports.len() {
            for req in &required_exports {
                if !seen_exports.contains(req) {
                    return Err(PolicyError::new(
                        "missing-world-export-impl-v3",
                        format!(
                            "world `{}` is missing required export implementation `{}#{}`",
                            self.world_name, req.0, req.1
                        ),
                    ));
                }
            }
        }

        Ok(())
    }
}

struct MiTypeCheckCtx<'a> {
    bundle: &'a WitPackageBundleV3,
    world_ast: &'a WitWorldAstV3,
    model: &'a ResolvedWorldModelV3,
    fn_sigs: &'a BTreeMap<String, CheckedMiFnSig>,
    caller_order: Option<usize>,
}

fn check_mi_block(
    stmts: &[MiStmtV3],
    env: &mut BTreeMap<String, CheckedMiType>,
    local_count: &mut usize,
    expected_return: Option<Option<&CheckedMiType>>,
    in_loop: bool,
    restore_env: bool,
    depth: usize,
    ctx: &MiTypeCheckCtx<'_>,
) -> Result<bool, PolicyError> {
    if depth > MAX_MI_AST_DEPTH {
        return Err(PolicyError::new(
            "mi-ast-depth-exceeded",
            "MultiInterfaceProgramIrV3 AST nesting depth exceeded maximum bound",
        ));
    }
    if stmts.len() > MAX_MI_STMTS_PER_BLOCK {
        return Err(PolicyError::new(
            "too-many-stmts-in-block",
            format!("block exceeds {MAX_MI_STMTS_PER_BLOCK} statements"),
        ));
    }

    let snapshot = env.clone();
    let mut definitely_returns = false;

    for s in stmts {
        match s {
            MiStmtV3::Let { name, ty, init } => {
                if name.trim().is_empty() || env.contains_key(name) {
                    return Err(PolicyError::new(
                        "duplicate-or-blank-local",
                        format!("local `{name}` is blank or shadows an existing binding"),
                    ));
                }
                *local_count += 1;
                if *local_count > MAX_MI_LOCALS_PER_FN {
                    return Err(PolicyError::new(
                        "too-many-locals-in-function",
                        format!("function exceeds {MAX_MI_LOCALS_PER_FN} local bindings"),
                    ));
                }
                let expected = resolve_mi_valtype(ty, ctx.bundle, ctx.world_ast, ctx.model)?;
                let actual = check_mi_expr(init, env, depth + 1, ctx)?;
                if actual != expected {
                    return Err(PolicyError::new(
                        "let-type-mismatch",
                        format!("local `{name}` type mismatch"),
                    ));
                }
                env.insert(name.clone(), expected);
            }
            MiStmtV3::SetLocal { name, value } => {
                let expected = env.get(name).cloned().ok_or_else(|| {
                    PolicyError::new(
                        "undefined-local-set",
                        format!("SetLocal references undefined variable `{name}`"),
                    )
                })?;
                let actual = check_mi_expr(value, env, depth + 1, ctx)?;
                if actual != expected {
                    return Err(PolicyError::new(
                        "set-local-type-mismatch",
                        format!("SetLocal `{name}` type mismatch"),
                    ));
                }
            }
            MiStmtV3::Expr { expr } => {
                let _ = check_mi_expr(expr, env, depth + 1, ctx)?;
            }
            MiStmtV3::IfElse {
                cond,
                then_body,
                else_body,
            } => {
                expect_mi_ty(
                    &check_mi_expr(cond, env, depth + 1, ctx)?,
                    &CheckedMiType::I32,
                    "if-cond",
                )?;
                let r_then = check_mi_block(
                    then_body,
                    env,
                    local_count,
                    expected_return,
                    in_loop,
                    true,
                    depth + 1,
                    ctx,
                )?;
                let r_else = check_mi_block(
                    else_body,
                    env,
                    local_count,
                    expected_return,
                    in_loop,
                    true,
                    depth + 1,
                    ctx,
                )?;
                if r_then && r_else {
                    definitely_returns = true;
                }
            }
            MiStmtV3::WhileBounded {
                max_iters,
                cond,
                body,
            } => {
                if *max_iters == 0 || *max_iters > MAX_MI_LOOP_ITERS {
                    return Err(PolicyError::new(
                        "invalid-while-max-iters",
                        format!("WhileBounded max_iters must be in 1..={MAX_MI_LOOP_ITERS}"),
                    ));
                }
                expect_mi_ty(
                    &check_mi_expr(cond, env, depth + 1, ctx)?,
                    &CheckedMiType::I32,
                    "while-cond",
                )?;
                let _ = check_mi_block(
                    body,
                    env,
                    local_count,
                    expected_return,
                    true,
                    true,
                    depth + 1,
                    ctx,
                )?;
            }
            MiStmtV3::Break => {
                if !in_loop {
                    return Err(PolicyError::new(
                        "break-outside-loop",
                        "`Break` is only valid inside `WhileBounded`",
                    ));
                }
            }
            MiStmtV3::Return { value } => {
                let exp_opt = expected_return.ok_or_else(|| {
                    PolicyError::new("return-not-allowed", "`Return` is not valid in this block")
                })?;
                match (exp_opt, value) {
                    (Some(exp_ty), Some(v)) => {
                        let got = check_mi_expr(v, env, depth + 1, ctx)?;
                        if &got != exp_ty {
                            return Err(PolicyError::new(
                                "return-type-mismatch",
                                "Return statement value does not match function return type",
                            ));
                        }
                    }
                    (None, None) => {}
                    _ => {
                        return Err(PolicyError::new(
                            "return-arity-mismatch",
                            "Return value presence does not match function void/non-void signature",
                        ));
                    }
                }
                definitely_returns = true;
            }
        }
    }

    if restore_env {
        *env = snapshot;
    }
    Ok(definitely_returns)
}

fn expect_mi_ty(
    got: &CheckedMiType,
    want: &CheckedMiType,
    where_ctx: &str,
) -> Result<(), PolicyError> {
    if got != want {
        return Err(PolicyError::new(
            "mi-type-mismatch",
            format!("type mismatch in `{where_ctx}`"),
        ));
    }
    Ok(())
}

fn resolve_named_wit_type_in_ctx(
    interface: &str,
    ty_name: &str,
    ctx: &MiTypeCheckCtx<'_>,
) -> Result<(String, ResolvedWitTypeV3), PolicyError> {
    let full_if = normalize_iface_in_bundle(ctx.bundle, ctx.world_ast, interface)?;
    let rty = ctx
        .model
        .resolved_types
        .get(&(full_if.clone(), ty_name.to_string()))
        .cloned()
        .ok_or_else(|| {
            PolicyError::new(
                "wit-unknown-named-type",
                format!("WIT type `{ty_name}` not found in interface `{full_if}`"),
            )
        })?;
    Ok((full_if, rty))
}

fn resolve_expr_wit_type_in_ctx(
    interface: &str,
    ty_expr: &WitTypeExprV3,
    ctx: &MiTypeCheckCtx<'_>,
) -> Result<ResolvedWitTypeV3, PolicyError> {
    let full_if = normalize_iface_in_bundle(ctx.bundle, ctx.world_ast, interface)?;
    resolve_type_expr(ty_expr, &full_if, &ctx.model.resolved_types)
}

fn check_mi_expr(
    expr: &MiExprV3,
    env: &BTreeMap<String, CheckedMiType>,
    depth: usize,
    ctx: &MiTypeCheckCtx<'_>,
) -> Result<CheckedMiType, PolicyError> {
    if depth > MAX_MI_AST_DEPTH {
        return Err(PolicyError::new(
            "mi-ast-depth-exceeded",
            "expression nesting depth exceeded maximum bound",
        ));
    }
    let d = depth + 1;
    match expr {
        MiExprV3::Var { name } => env.get(name).cloned().ok_or_else(|| {
            PolicyError::new("undefined-variable", format!("undefined variable `{name}`"))
        }),
        MiExprV3::ConstI32 { .. } | MiExprV3::ConstBool { .. } => Ok(CheckedMiType::I32),
        MiExprV3::ConstI64 { .. } => Ok(CheckedMiType::I64),
        MiExprV3::ConstStr { .. } | MiExprV3::ConstBytes { .. } => Ok(CheckedMiType::Slice),
        MiExprV3::AddI32 { lhs, rhs }
        | MiExprV3::SubI32 { lhs, rhs }
        | MiExprV3::MulI32 { lhs, rhs }
        | MiExprV3::SafeDivI32 { lhs, rhs }
        | MiExprV3::SafeModI32 { lhs, rhs }
        | MiExprV3::BitAndI32 { lhs, rhs }
        | MiExprV3::BitOrI32 { lhs, rhs }
        | MiExprV3::BitXorI32 { lhs, rhs }
        | MiExprV3::EqI32 { lhs, rhs }
        | MiExprV3::NeI32 { lhs, rhs }
        | MiExprV3::LtI32 { lhs, rhs }
        | MiExprV3::LeI32 { lhs, rhs }
        | MiExprV3::LogicAnd { lhs, rhs }
        | MiExprV3::LogicOr { lhs, rhs } => {
            expect_mi_ty(
                &check_mi_expr(lhs, env, d, ctx)?,
                &CheckedMiType::I32,
                "binop-i32-lhs",
            )?;
            expect_mi_ty(
                &check_mi_expr(rhs, env, d, ctx)?,
                &CheckedMiType::I32,
                "binop-i32-rhs",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::AddI64 { lhs, rhs }
        | MiExprV3::SubI64 { lhs, rhs }
        | MiExprV3::MulI64 { lhs, rhs } => {
            expect_mi_ty(
                &check_mi_expr(lhs, env, d, ctx)?,
                &CheckedMiType::I64,
                "binop-i64-lhs",
            )?;
            expect_mi_ty(
                &check_mi_expr(rhs, env, d, ctx)?,
                &CheckedMiType::I64,
                "binop-i64-rhs",
            )?;
            Ok(CheckedMiType::I64)
        }
        MiExprV3::EqI64 { lhs, rhs } | MiExprV3::LtU64 { lhs, rhs } => {
            expect_mi_ty(
                &check_mi_expr(lhs, env, d, ctx)?,
                &CheckedMiType::I64,
                "cmp-i64-lhs",
            )?;
            expect_mi_ty(
                &check_mi_expr(rhs, env, d, ctx)?,
                &CheckedMiType::I64,
                "cmp-i64-rhs",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::I64FromU32 { arg } => {
            expect_mi_ty(
                &check_mi_expr(arg, env, d, ctx)?,
                &CheckedMiType::I32,
                "i64-from-u32",
            )?;
            Ok(CheckedMiType::I64)
        }
        MiExprV3::I32WrapI64 { arg } => {
            expect_mi_ty(
                &check_mi_expr(arg, env, d, ctx)?,
                &CheckedMiType::I64,
                "i32-wrap-i64",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::LogicNot { arg } => {
            expect_mi_ty(
                &check_mi_expr(arg, env, d, ctx)?,
                &CheckedMiType::I32,
                "logic-not",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::Select {
            cond,
            when_true,
            when_false,
        } => {
            expect_mi_ty(
                &check_mi_expr(cond, env, d, ctx)?,
                &CheckedMiType::I32,
                "select-cond",
            )?;
            let t_ty = check_mi_expr(when_true, env, d, ctx)?;
            let f_ty = check_mi_expr(when_false, env, d, ctx)?;
            expect_mi_ty(&f_ty, &t_ty, "select-branches")?;
            Ok(t_ty)
        }
        MiExprV3::SliceLen { src } => {
            expect_mi_ty(
                &check_mi_expr(src, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-len",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::SliceByteAt { src, index } => {
            expect_mi_ty(
                &check_mi_expr(src, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-byte-at",
            )?;
            expect_mi_ty(
                &check_mi_expr(index, env, d, ctx)?,
                &CheckedMiType::I32,
                "slice-byte-at-idx",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::SliceEq { lhs, rhs } => {
            expect_mi_ty(
                &check_mi_expr(lhs, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-eq-l",
            )?;
            expect_mi_ty(
                &check_mi_expr(rhs, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-eq-r",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::SliceContains { haystack, needle } => {
            expect_mi_ty(
                &check_mi_expr(haystack, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-contains-h",
            )?;
            expect_mi_ty(
                &check_mi_expr(needle, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-contains-n",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::SliceSub { src, start, len } => {
            expect_mi_ty(
                &check_mi_expr(src, env, d, ctx)?,
                &CheckedMiType::Slice,
                "slice-sub",
            )?;
            expect_mi_ty(
                &check_mi_expr(start, env, d, ctx)?,
                &CheckedMiType::I32,
                "slice-sub-s",
            )?;
            expect_mi_ty(
                &check_mi_expr(len, env, d, ctx)?,
                &CheckedMiType::I32,
                "slice-sub-l",
            )?;
            Ok(CheckedMiType::Slice)
        }
        MiExprV3::ConcatSlices { parts } => {
            if parts.is_empty() || parts.len() > 32 {
                return Err(PolicyError::new(
                    "invalid-concat-parts",
                    "ConcatSlices requires 1..=32 slice parts",
                ));
            }
            for p in parts {
                expect_mi_ty(
                    &check_mi_expr(p, env, d, ctx)?,
                    &CheckedMiType::Slice,
                    "concat-part",
                )?;
            }
            Ok(CheckedMiType::Slice)
        }
        MiExprV3::FormatI32Dec { value } => {
            expect_mi_ty(
                &check_mi_expr(value, env, d, ctx)?,
                &CheckedMiType::I32,
                "fmt-i32",
            )?;
            Ok(CheckedMiType::Slice)
        }
        MiExprV3::FormatU64Dec { value } => {
            expect_mi_ty(
                &check_mi_expr(value, env, d, ctx)?,
                &CheckedMiType::I64,
                "fmt-u64",
            )?;
            Ok(CheckedMiType::Slice)
        }
        MiExprV3::Sha256Hex { src } => {
            expect_mi_ty(
                &check_mi_expr(src, env, d, ctx)?,
                &CheckedMiType::Slice,
                "sha256-hex",
            )?;
            Ok(CheckedMiType::Slice)
        }
        MiExprV3::JsonGetStr { src, key } => {
            if key.is_empty() {
                return Err(PolicyError::new(
                    "blank-json-key",
                    "JsonGetStr key cannot be empty",
                ));
            }
            expect_mi_ty(
                &check_mi_expr(src, env, d, ctx)?,
                &CheckedMiType::Slice,
                "json-get-str",
            )?;
            Ok(CheckedMiType::Slice)
        }
        MiExprV3::JsonGetI32 { src, key, .. } => {
            if key.is_empty() {
                return Err(PolicyError::new(
                    "blank-json-key",
                    "JsonGetI32 key cannot be empty",
                ));
            }
            expect_mi_ty(
                &check_mi_expr(src, env, d, ctx)?,
                &CheckedMiType::Slice,
                "json-get-i32",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::VecNew => Ok(CheckedMiType::VecI32),
        MiExprV3::VecPush { vec, value } => {
            expect_mi_ty(
                &check_mi_expr(vec, env, d, ctx)?,
                &CheckedMiType::VecI32,
                "vec-push",
            )?;
            expect_mi_ty(
                &check_mi_expr(value, env, d, ctx)?,
                &CheckedMiType::I32,
                "vec-push-v",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::VecGet { vec, index } => {
            expect_mi_ty(
                &check_mi_expr(vec, env, d, ctx)?,
                &CheckedMiType::VecI32,
                "vec-get",
            )?;
            expect_mi_ty(
                &check_mi_expr(index, env, d, ctx)?,
                &CheckedMiType::I32,
                "vec-get-i",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::VecSet { vec, index, value } => {
            expect_mi_ty(
                &check_mi_expr(vec, env, d, ctx)?,
                &CheckedMiType::VecI32,
                "vec-set",
            )?;
            expect_mi_ty(
                &check_mi_expr(index, env, d, ctx)?,
                &CheckedMiType::I32,
                "vec-set-i",
            )?;
            expect_mi_ty(
                &check_mi_expr(value, env, d, ctx)?,
                &CheckedMiType::I32,
                "vec-set-v",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::VecLen { vec } | MiExprV3::VecSortAsc { vec } => {
            expect_mi_ty(
                &check_mi_expr(vec, env, d, ctx)?,
                &CheckedMiType::VecI32,
                "vec-op",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::MapNew => Ok(CheckedMiType::MapStrI32),
        MiExprV3::MapPut { map, key, value }
        | MiExprV3::MapAdd {
            map,
            key,
            delta: value,
        }
        | MiExprV3::MapGet {
            map,
            key,
            default_value: value,
        } => {
            expect_mi_ty(
                &check_mi_expr(map, env, d, ctx)?,
                &CheckedMiType::MapStrI32,
                "map-op",
            )?;
            expect_mi_ty(
                &check_mi_expr(key, env, d, ctx)?,
                &CheckedMiType::Slice,
                "map-key",
            )?;
            expect_mi_ty(
                &check_mi_expr(value, env, d, ctx)?,
                &CheckedMiType::I32,
                "map-val",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::MapContains { map, key } => {
            expect_mi_ty(
                &check_mi_expr(map, env, d, ctx)?,
                &CheckedMiType::MapStrI32,
                "map-contains",
            )?;
            expect_mi_ty(
                &check_mi_expr(key, env, d, ctx)?,
                &CheckedMiType::Slice,
                "map-key",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::MapLen { map } => {
            expect_mi_ty(
                &check_mi_expr(map, env, d, ctx)?,
                &CheckedMiType::MapStrI32,
                "map-len",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::CallFn { name, args } => {
            let sig = ctx.fn_sigs.get(name).ok_or_else(|| {
                PolicyError::new(
                    "unknown-user-function",
                    format!("CallFn references unknown function `{name}`"),
                )
            })?;
            if let Some(caller_ord) = ctx.caller_order
                && sig.order_index >= caller_ord
            {
                return Err(PolicyError::new(
                    "cyclic-or-forward-call-v3",
                    format!("function call to `{name}` violates acyclic topological call order"),
                ));
            }
            if args.len() != sig.params.len() {
                return Err(PolicyError::new(
                    "call-fn-arity-mismatch",
                    format!(
                        "function `{name}` expects {} args, got {}",
                        sig.params.len(),
                        args.len()
                    ),
                ));
            }
            for (a, exp) in args.iter().zip(sig.params.iter()) {
                expect_mi_ty(&check_mi_expr(a, env, d, ctx)?, exp, "call-fn-arg")?;
            }
            Ok(sig.ret.clone())
        }
        MiExprV3::CallWitImport {
            interface,
            func,
            args,
        } => {
            let full_if = normalize_iface_in_bundle(ctx.bundle, ctx.world_ast, interface)?;
            if !ctx.model.callable_imports.contains(&full_if) {
                return Err(PolicyError::new(
                    "unimported-wit-interface-call",
                    format!(
                        "world `{}` does not import callable interface `{full_if}`",
                        ctx.model.world_name
                    ),
                ));
            }
            let abi = ctx
                .model
                .resolved_funcs
                .get(&(full_if.clone(), func.clone()))
                .ok_or_else(|| {
                    PolicyError::new(
                        "unknown-wit-import-func",
                        format!("imported interface `{full_if}` has no function `{func}`"),
                    )
                })?;
            if args.len() != abi.param_types.len() {
                return Err(PolicyError::new(
                    "wit-import-arity-mismatch",
                    format!(
                        "`{full_if}#{func}` expects {} args, got {}",
                        abi.param_types.len(),
                        args.len()
                    ),
                ));
            }
            for (a, (_, pty)) in args.iter().zip(abi.param_types.iter()) {
                let got = check_mi_expr(a, env, d, ctx)?;
                let want = CheckedMiType::from_resolved_wit(pty);
                expect_mi_ty(&got, &want, "wit-import-arg")?;
            }
            Ok(abi
                .result_type
                .as_ref()
                .map_or(CheckedMiType::I32, CheckedMiType::from_resolved_wit))
        }
        MiExprV3::WitEnum {
            interface,
            ty_name,
            case_name,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let ResolvedWitTypeV3::Enum { cases } = rty else {
                return Err(PolicyError::new(
                    "wit-not-enum",
                    format!("`{ty_name}` is not a WIT enum"),
                ));
            };
            if !cases.iter().any(|c| c == case_name) {
                return Err(PolicyError::new(
                    "wit-unknown-enum-case",
                    format!("enum `{ty_name}` has no case `{case_name}`"),
                ));
            }
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitFlags {
            interface,
            ty_name,
            active_flags,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let ResolvedWitTypeV3::Flags { flags } = rty else {
                return Err(PolicyError::new(
                    "wit-not-flags",
                    format!("`{ty_name}` is not a WIT flags type"),
                ));
            };
            if flags.len() > 32 {
                return Err(PolicyError::new(
                    "wit-flags-exceed-u32",
                    "WitFlags supports up to 32 flags",
                ));
            }
            for af in active_flags {
                if !flags.iter().any(|f| f == af) {
                    return Err(PolicyError::new(
                        "wit-unknown-flag",
                        format!("flags `{ty_name}` has no flag `{af}`"),
                    ));
                }
            }
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitRecordNew {
            interface,
            ty_name,
            fields,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let ResolvedWitTypeV3::Record {
                fields: ref rfields,
            } = rty
            else {
                return Err(PolicyError::new(
                    "wit-not-record",
                    format!("`{ty_name}` is not a WIT record"),
                ));
            };
            if fields.len() != rfields.len() {
                return Err(PolicyError::new(
                    "wit-record-field-count-mismatch",
                    format!(
                        "record `{ty_name}` has {} fields, got {}",
                        rfields.len(),
                        fields.len()
                    ),
                ));
            }
            let mut provided = BTreeMap::new();
            for (fname, fexpr) in fields {
                if provided.insert(fname.as_str(), fexpr).is_some() {
                    return Err(PolicyError::new(
                        "wit-duplicate-record-field",
                        format!("duplicate field `{fname}` in `{ty_name}`"),
                    ));
                }
            }
            for (rf_name, rf_ty) in rfields {
                let fexpr = provided.get(rf_name.as_str()).ok_or_else(|| {
                    PolicyError::new(
                        "wit-missing-record-field",
                        format!("record `{ty_name}` missing field `{rf_name}`"),
                    )
                })?;
                let got = check_mi_expr(fexpr, env, d, ctx)?;
                expect_mi_ty(
                    &got,
                    &CheckedMiType::from_resolved_wit(rf_ty),
                    "wit-record-field",
                )?;
            }
            Ok(CheckedMiType::WitBox(rty))
        }
        MiExprV3::WitRecordGet {
            interface,
            ty_name,
            record,
            field,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let rec_got = check_mi_expr(record, env, d, ctx)?;
            expect_mi_ty(
                &rec_got,
                &CheckedMiType::WitBox(rty.clone()),
                "wit-record-get",
            )?;
            let (_, fty) = rty.record_field_offset(field).ok_or_else(|| {
                PolicyError::new(
                    "wit-unknown-record-field",
                    format!("record `{ty_name}` has no field `{field}`"),
                )
            })?;
            Ok(CheckedMiType::from_resolved_wit(fty))
        }
        MiExprV3::WitTupleNew {
            interface,
            elem_types,
            items,
        } => {
            if elem_types.len() != items.len() {
                return Err(PolicyError::new(
                    "wit-tuple-arity-mismatch",
                    "WitTupleNew elem_types and items lengths must match",
                ));
            }
            let mut ritems = Vec::with_capacity(elem_types.len());
            for (te, ie) in elem_types.iter().zip(items.iter()) {
                let rty = resolve_expr_wit_type_in_ctx(interface, te, ctx)?;
                let got = check_mi_expr(ie, env, d, ctx)?;
                expect_mi_ty(
                    &got,
                    &CheckedMiType::from_resolved_wit(&rty),
                    "wit-tuple-item",
                )?;
                ritems.push(rty);
            }
            Ok(CheckedMiType::WitBox(ResolvedWitTypeV3::Tuple(ritems)))
        }
        MiExprV3::WitTupleGet {
            interface,
            elem_types,
            tuple,
            index,
        } => {
            let mut ritems = Vec::with_capacity(elem_types.len());
            for te in elem_types {
                ritems.push(resolve_expr_wit_type_in_ctx(interface, te, ctx)?);
            }
            let idx = *index as usize;
            if idx >= ritems.len() {
                return Err(PolicyError::new(
                    "wit-tuple-index-oob",
                    "WitTupleGet index out of bounds",
                ));
            }
            let item_ty = ritems[idx].clone();
            let tup_ty = ResolvedWitTypeV3::Tuple(ritems);
            expect_mi_ty(
                &check_mi_expr(tuple, env, d, ctx)?,
                &CheckedMiType::WitBox(tup_ty),
                "wit-tuple-get",
            )?;
            Ok(CheckedMiType::from_resolved_wit(&item_ty))
        }
        MiExprV3::WitOptionNone {
            interface,
            inner_ty,
        } => {
            let rinner = resolve_expr_wit_type_in_ctx(interface, inner_ty, ctx)?;
            Ok(CheckedMiType::WitBox(ResolvedWitTypeV3::Option(Box::new(
                rinner,
            ))))
        }
        MiExprV3::WitOptionSome {
            interface,
            inner_ty,
            value,
        } => {
            let rinner = resolve_expr_wit_type_in_ctx(interface, inner_ty, ctx)?;
            let got = check_mi_expr(value, env, d, ctx)?;
            expect_mi_ty(
                &got,
                &CheckedMiType::from_resolved_wit(&rinner),
                "wit-option-some",
            )?;
            Ok(CheckedMiType::WitBox(ResolvedWitTypeV3::Option(Box::new(
                rinner,
            ))))
        }
        MiExprV3::WitOptionIsSome {
            interface,
            inner_ty,
            option,
        } => {
            let rinner = resolve_expr_wit_type_in_ctx(interface, inner_ty, ctx)?;
            let opt_ty = ResolvedWitTypeV3::Option(Box::new(rinner));
            expect_mi_ty(
                &check_mi_expr(option, env, d, ctx)?,
                &CheckedMiType::WitBox(opt_ty),
                "wit-option-is-some",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitOptionUnwrap {
            interface,
            inner_ty,
            option,
        } => {
            let rinner = resolve_expr_wit_type_in_ctx(interface, inner_ty, ctx)?;
            let opt_ty = ResolvedWitTypeV3::Option(Box::new(rinner.clone()));
            expect_mi_ty(
                &check_mi_expr(option, env, d, ctx)?,
                &CheckedMiType::WitBox(opt_ty),
                "wit-option-unwrap",
            )?;
            Ok(CheckedMiType::from_resolved_wit(&rinner))
        }
        MiExprV3::WitResultOk {
            interface,
            result_ty,
            value,
        }
        | MiExprV3::WitResultErr {
            interface,
            result_ty,
            value,
        } => {
            let is_ok = matches!(expr, MiExprV3::WitResultOk { .. });
            let rres = resolve_expr_wit_type_in_ctx(interface, result_ty, ctx)?;
            let ResolvedWitTypeV3::Result { ref ok, ref err } = rres else {
                return Err(PolicyError::new(
                    "wit-not-result",
                    "result_ty must resolve to a WIT result<T, E>",
                ));
            };
            let branch = if is_ok { ok.as_deref() } else { err.as_deref() };
            match (branch, value) {
                (Some(bty), Some(v)) => {
                    let got = check_mi_expr(v, env, d, ctx)?;
                    expect_mi_ty(
                        &got,
                        &CheckedMiType::from_resolved_wit(bty),
                        "wit-result-payload",
                    )?;
                }
                (None, None) => {}
                _ => {
                    return Err(PolicyError::new(
                        "wit-result-payload-arity",
                        "WIT result constructor payload mismatch",
                    ));
                }
            }
            Ok(CheckedMiType::WitBox(rres))
        }
        MiExprV3::WitResultIsOk {
            interface,
            result_ty,
            result,
        } => {
            let rres = resolve_expr_wit_type_in_ctx(interface, result_ty, ctx)?;
            if !matches!(rres, ResolvedWitTypeV3::Result { .. }) {
                return Err(PolicyError::new("wit-not-result", "expected WIT result"));
            }
            expect_mi_ty(
                &check_mi_expr(result, env, d, ctx)?,
                &CheckedMiType::WitBox(rres),
                "wit-result-is-ok",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitResultUnwrapOk {
            interface,
            result_ty,
            result,
        }
        | MiExprV3::WitResultUnwrapErr {
            interface,
            result_ty,
            result,
        } => {
            let is_ok = matches!(expr, MiExprV3::WitResultUnwrapOk { .. });
            let rres = resolve_expr_wit_type_in_ctx(interface, result_ty, ctx)?;
            let ResolvedWitTypeV3::Result { ref ok, ref err } = rres else {
                return Err(PolicyError::new("wit-not-result", "expected WIT result"));
            };
            let branch_ty = if is_ok {
                ok.as_deref()
                    .map_or(CheckedMiType::I32, CheckedMiType::from_resolved_wit)
            } else {
                err.as_deref()
                    .map_or(CheckedMiType::I32, CheckedMiType::from_resolved_wit)
            };
            expect_mi_ty(
                &check_mi_expr(result, env, d, ctx)?,
                &CheckedMiType::WitBox(rres),
                "wit-result-unwrap",
            )?;
            Ok(branch_ty)
        }
        MiExprV3::WitVariantNew {
            interface,
            ty_name,
            case_name,
            payload,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let ResolvedWitTypeV3::Variant { ref cases } = rty else {
                return Err(PolicyError::new(
                    "wit-not-variant",
                    format!("`{ty_name}` is not a WIT variant"),
                ));
            };
            let (_, cpayload) = cases
                .iter()
                .find(|(cn, _)| cn == case_name)
                .ok_or_else(|| {
                    PolicyError::new(
                        "wit-unknown-variant-case",
                        format!("variant `{ty_name}` has no case `{case_name}`"),
                    )
                })?;
            match (cpayload.as_ref(), payload.as_ref()) {
                (Some(pty), Some(pexpr)) => {
                    let got = check_mi_expr(pexpr, env, d, ctx)?;
                    expect_mi_ty(
                        &got,
                        &CheckedMiType::from_resolved_wit(pty),
                        "wit-variant-payload",
                    )?;
                }
                (None, None) => {}
                _ => {
                    return Err(PolicyError::new(
                        "wit-variant-payload-arity",
                        format!("variant `{ty_name}::{case_name}` payload mismatch"),
                    ));
                }
            }
            Ok(CheckedMiType::WitBox(rty))
        }
        MiExprV3::WitVariantIsCase {
            interface,
            ty_name,
            variant,
            case_name,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let ResolvedWitTypeV3::Variant { ref cases } = rty else {
                return Err(PolicyError::new("wit-not-variant", "expected WIT variant"));
            };
            if !cases.iter().any(|(cn, _)| cn == case_name) {
                return Err(PolicyError::new(
                    "wit-unknown-variant-case",
                    format!("variant `{ty_name}` has no case `{case_name}`"),
                ));
            }
            expect_mi_ty(
                &check_mi_expr(variant, env, d, ctx)?,
                &CheckedMiType::WitBox(rty),
                "wit-variant-is-case",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitVariantPayload {
            interface,
            ty_name,
            variant,
            case_name,
        } => {
            let (_, rty) = resolve_named_wit_type_in_ctx(interface, ty_name, ctx)?;
            let ResolvedWitTypeV3::Variant { ref cases } = rty else {
                return Err(PolicyError::new("wit-not-variant", "expected WIT variant"));
            };
            let (_, cpayload) = cases
                .iter()
                .find(|(cn, _)| cn == case_name)
                .ok_or_else(|| {
                    PolicyError::new(
                        "wit-unknown-variant-case",
                        format!("variant `{ty_name}` has no case `{case_name}`"),
                    )
                })?;
            let pty = cpayload.as_ref().ok_or_else(|| {
                PolicyError::new(
                    "wit-unit-variant-case-has-no-payload",
                    format!("variant case `{ty_name}::{case_name}` has no payload"),
                )
            })?;
            let out_ty = CheckedMiType::from_resolved_wit(pty);
            expect_mi_ty(
                &check_mi_expr(variant, env, d, ctx)?,
                &CheckedMiType::WitBox(rty),
                "wit-variant-payload-get",
            )?;
            Ok(out_ty)
        }
        MiExprV3::WitListNew { interface, elem_ty } => {
            let relem = resolve_expr_wit_type_in_ctx(interface, elem_ty, ctx)?;
            if matches!(relem, ResolvedWitTypeV3::Prim(WitPrimV3::U8)) {
                return Err(PolicyError::new(
                    "use-slice-for-list-u8",
                    "list<u8> is represented as `Slice`; use ConstBytes/ConcatSlices instead of WitListNew",
                ));
            }
            Ok(CheckedMiType::WitBox(ResolvedWitTypeV3::List(Box::new(
                relem,
            ))))
        }
        MiExprV3::WitListPush {
            interface,
            elem_ty,
            list,
            item,
        } => {
            let relem = resolve_expr_wit_type_in_ctx(interface, elem_ty, ctx)?;
            let item_got = check_mi_expr(item, env, d, ctx)?;
            expect_mi_ty(
                &item_got,
                &CheckedMiType::from_resolved_wit(&relem),
                "wit-list-push-item",
            )?;
            let list_ty = ResolvedWitTypeV3::List(Box::new(relem));
            expect_mi_ty(
                &check_mi_expr(list, env, d, ctx)?,
                &CheckedMiType::WitBox(list_ty),
                "wit-list-push",
            )?;
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitListLen { list } => {
            let lgot = check_mi_expr(list, env, d, ctx)?;
            if !matches!(lgot, CheckedMiType::WitBox(ResolvedWitTypeV3::List(_))) {
                return Err(PolicyError::new(
                    "wit-not-list",
                    "WitListLen expects a WIT list",
                ));
            }
            Ok(CheckedMiType::I32)
        }
        MiExprV3::WitListGet {
            interface,
            elem_ty,
            list,
            index,
        } => {
            let relem = resolve_expr_wit_type_in_ctx(interface, elem_ty, ctx)?;
            let out_ty = CheckedMiType::from_resolved_wit(&relem);
            let list_ty = ResolvedWitTypeV3::List(Box::new(relem));
            expect_mi_ty(
                &check_mi_expr(list, env, d, ctx)?,
                &CheckedMiType::WitBox(list_ty),
                "wit-list-get",
            )?;
            expect_mi_ty(
                &check_mi_expr(index, env, d, ctx)?,
                &CheckedMiType::I32,
                "wit-list-get-idx",
            )?;
            Ok(out_ty)
        }
    }
}

// ============================================================================
// 4. Core WebAssembly `$main` Bytecode Compiler (`#![no_std]`)
// ============================================================================

use crate::structured_program_codegen::{
    build_fnv1a_slice_body, build_format_i32_v3_body, build_growable_cabi_realloc_body,
    build_map_lookup_body, build_map_new_body, build_map_rehash_body, build_map_upsert_body,
    build_mem_eq_body, build_vec_get_body, build_vec_new_body, build_vec_push_body,
    build_vec_set_body, build_vec_sort_asc_body, emit_call, emit_global_set, emit_i32_const,
    emit_i32_load, emit_i32_load8_u, emit_i32_store, emit_i32_store8, emit_i64_const,
    emit_i64_store, emit_local_get, emit_local_set, emit_local_tee, emit_memory_copy,
    emit_memory_fill, emit_pack_const_slice, emit_pack_slice_from_locals, emit_unpack_slice_len,
    emit_unpack_slice_ptr, encode_func_body, push_name, push_section, push_u32_leb,
};

const SHA256_K_CONSTS: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn emit_i64_load(c: &mut Vec<u8>, align: u32, offset: u32) {
    c.push(0x29);
    push_u32_leb(c, align);
    push_u32_leb(c, offset);
}

fn emit_i32_load8_s(c: &mut Vec<u8>, offset: u32) {
    c.push(0x2c);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

fn emit_i32_load16_s(c: &mut Vec<u8>, offset: u32) {
    c.push(0x2e);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

fn emit_i32_load16_u(c: &mut Vec<u8>, offset: u32) {
    c.push(0x2f);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

fn emit_i32_store16(c: &mut Vec<u8>, offset: u32) {
    c.push(0x3b);
    push_u32_leb(c, 0);
    push_u32_leb(c, offset);
}

struct MiStaticPool {
    buf: Vec<u8>,
    map: BTreeMap<Vec<u8>, (i32, i32)>,
}

impl MiStaticPool {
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
            return (MI_STATIC_DATA_BASE, 0);
        }
        if let Some(&span) = self.map.get(bytes) {
            return span;
        }
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        let ptr = MI_STATIC_DATA_BASE + (self.buf.len() as i32);
        let len = bytes.len() as i32;
        self.buf.extend_from_slice(bytes);
        self.map.insert(bytes.to_vec(), (ptr, len));
        (ptr, len)
    }

    fn arena_base(&self) -> i32 {
        let raw = MI_STATIC_DATA_BASE + (self.buf.len() as i32);
        (raw + 15) & !15
    }
}

struct LocalAlloc {
    num_params: u32,
    extra: Vec<u8>,
}

impl LocalAlloc {
    fn new(param_wasm_types: &[u8]) -> Self {
        Self {
            num_params: param_wasm_types.len() as u32,
            extra: Vec::new(),
        }
    }

    fn alloc(&mut self, wasm_ty: u8) -> u32 {
        let idx = self.num_params + (self.extra.len() as u32);
        self.extra.push(wasm_ty);
        idx
    }

    fn alloc_i32(&mut self) -> u32 {
        self.alloc(0x7f)
    }

    fn alloc_i64(&mut self) -> u32 {
        self.alloc(0x7e)
    }

    fn finish_body(&self, insns: &[u8]) -> Vec<u8> {
        let mut groups: Vec<(u32, u8)> = Vec::new();
        for &ty in &self.extra {
            if let Some(last) = groups.last_mut()
                && last.1 == ty
            {
                last.0 += 1;
            } else {
                groups.push((1, ty));
            }
        }
        encode_func_body(&groups, insns)
    }
}

/// `contains_slice_v3(haystack: i64, needle: i64) -> i32`
fn build_contains_slice_v3_body(fn_mem_eq: u32) -> Vec<u8> {
    // params: 0=h(i64), 1=n(i64); locals: 2=hp, 3=hl, 4=np, 5=nl, 6=i, 7=lim
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 2);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_set(&mut c, 3);
    emit_unpack_slice_ptr(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_unpack_slice_len(&mut c, 1);
    emit_local_tee(&mut c, 5);
    c.push(0x45); // nl == 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 3);
    c.push(0x4b); // nl >u hl
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 5);
    c.push(0x6b);
    emit_local_set(&mut c, 7); // lim = hl - nl

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 7);
    c.push(0x4b); // i >u lim
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 6);
    c.push(0x6a);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_call(&mut c, fn_mem_eq);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 6);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, 0);
    encode_func_body(&[(6, 0x7f)], &c)
}

/// `slice_sub_len_v3(src: i64, start: i32, req_len: i32) -> i64`
fn build_slice_sub_len_v3_body() -> Vec<u8> {
    // params: 0=src(i64), 1=start(i32), 2=req_len(i32)
    // locals: 3=ptr, 4=len, 5=st, 6=rem, 7=out_len, 8=out_ptr
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 3);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_set(&mut c, 4);

    // st = clamp(start, 0, len)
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
    emit_local_tee(&mut c, 5);

    // rem = len - st
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    c.push(0x6b);
    emit_local_set(&mut c, 6);
    c.push(0x1a); // drop tee

    // out_len = clamp(req_len, 0, rem)
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    c.push(0x4c);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 0);
    c.push(0x05);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 6);
    c.push(0x49);
    c.push(0x1b);
    c.push(0x0b);
    emit_local_set(&mut c, 7);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 5);
    c.push(0x6a);
    emit_local_set(&mut c, 8);
    emit_pack_slice_from_locals(&mut c, 8, 7);
    encode_func_body(&[(6, 0x7f)], &c)
}

/// `format_u64_v3(val: i64) -> i64`
fn build_format_u64_v3_body(fn_realloc: u32) -> Vec<u8> {
    // param 0: val(i64); locals: 1=rem(i64), 2=buf(i32), 3=cur(i32), 4=out_ptr(i32), 5=out_len(i32)
    let mut c = Vec::new();
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_i32_const(&mut c, 24);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 2);

    emit_local_get(&mut c, 0);
    c.push(0x50); // i64.eqz
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 48);
    emit_i32_store8(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 5);
    emit_pack_slice_from_locals(&mut c, 2, 5);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 0);
    emit_local_set(&mut c, 1);
    emit_i32_const(&mut c, 24);
    emit_local_set(&mut c, 3);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 1);
    c.push(0x50); // rem == 0
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 3);
    emit_i32_const(&mut c, 1);
    c.push(0x6b);
    emit_local_tee(&mut c, 3);
    emit_local_get(&mut c, 2);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    emit_i64_const(&mut c, 10);
    c.push(0x82); // i64.rem_u
    c.push(0xa7); // i32.wrap_i64
    emit_i32_const(&mut c, 48);
    c.push(0x6a);
    emit_i32_store8(&mut c, 0);
    emit_local_get(&mut c, 1);
    emit_i64_const(&mut c, 10);
    c.push(0x80); // i64.div_u
    emit_local_set(&mut c, 1);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    emit_i32_const(&mut c, 24);
    emit_local_get(&mut c, 3);
    c.push(0x6b);
    emit_local_set(&mut c, 5);
    emit_pack_slice_from_locals(&mut c, 4, 5);
    encode_func_body(&[(1, 0x7e), (4, 0x7f)], &c)
}

/// FIPS 180-4 64-round `sha256_hex_v3(src: i64) -> i64` returning 64 lower-case hex bytes.
fn build_sha256_hex_v3_body(fn_realloc: u32, k_table_addr: i32, hex_chars_addr: i32) -> Vec<u8> {
    // param 0: src(i64)
    let mut la = LocalAlloc::new(&[0x7e]);
    let src_ptr = la.alloc_i32();
    let src_len = la.alloc_i32();
    let padded_len = la.alloc_i32();
    let msg_buf = la.alloc_i32();
    let w_buf = la.alloc_i32();
    let out_hex = la.alloc_i32();
    let bit_len = la.alloc_i64();
    let idx = la.alloc_i32();
    let chunk_off = la.alloc_i32();
    let t = la.alloc_i32();
    let p = la.alloc_i32();
    let s0 = la.alloc_i32();
    let s1 = la.alloc_i32();
    let w_val = la.alloc_i32();
    let h0 = la.alloc_i32();
    let h1 = la.alloc_i32();
    let h2 = la.alloc_i32();
    let h3 = la.alloc_i32();
    let h4 = la.alloc_i32();
    let h5 = la.alloc_i32();
    let h6 = la.alloc_i32();
    let h7 = la.alloc_i32();
    let a = la.alloc_i32();
    let b = la.alloc_i32();
    let cc = la.alloc_i32();
    let d = la.alloc_i32();
    let e = la.alloc_i32();
    let f = la.alloc_i32();
    let g = la.alloc_i32();
    let h = la.alloc_i32();
    let temp1 = la.alloc_i32();
    let temp2 = la.alloc_i32();
    let nib = la.alloc_i32();
    let out_len_64 = la.alloc_i32();

    let mut c = Vec::with_capacity(900);
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, src_ptr);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_tee(&mut c, src_len);
    // padded_len = (src_len + 72) & !63
    emit_i32_const(&mut c, 72);
    c.push(0x6a);
    emit_i32_const(&mut c, -64);
    c.push(0x71);
    emit_local_set(&mut c, padded_len);

    // msg_buf = cabi_realloc(0, 0, 4, padded_len); memory.fill(msg_buf, 0, padded_len)
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_local_get(&mut c, padded_len);
    emit_call(&mut c, fn_realloc);
    emit_local_tee(&mut c, msg_buf);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, padded_len);
    emit_memory_fill(&mut c);

    // w_buf = cabi_realloc(0, 0, 4, 256)
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_i32_const(&mut c, 256);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, w_buf);

    // out_hex = cabi_realloc(0, 0, 1, 64)
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_i32_const(&mut c, 64);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, out_hex);

    // Copy src bytes & append 0x80
    emit_local_get(&mut c, src_len);
    emit_i32_const(&mut c, 0);
    c.push(0x4a);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, msg_buf);
    emit_local_get(&mut c, src_ptr);
    emit_local_get(&mut c, src_len);
    emit_memory_copy(&mut c);
    c.push(0x0b);

    emit_local_get(&mut c, msg_buf);
    emit_local_get(&mut c, src_len);
    c.push(0x6a);
    emit_i32_const(&mut c, 0x80);
    emit_i32_store8(&mut c, 0);

    // Write 64-bit big-endian bit length at msg_buf + padded_len - 8
    emit_local_get(&mut c, src_len);
    c.push(0xad); // i64.extend_i32_u
    emit_i64_const(&mut c, 3);
    c.push(0x86); // << 3
    emit_local_set(&mut c, bit_len);

    emit_local_get(&mut c, msg_buf);
    emit_local_get(&mut c, padded_len);
    c.push(0x6a);
    emit_i32_const(&mut c, 8);
    c.push(0x6b);
    emit_local_set(&mut c, p);
    for byte_i in 0..8u32 {
        emit_local_get(&mut c, p);
        emit_local_get(&mut c, bit_len);
        emit_i64_const(&mut c, i64::from(56 - byte_i * 8));
        c.push(0x88); // i64.shr_u
        c.push(0xa7); // i32.wrap_i64
        emit_i32_store8(&mut c, byte_i);
    }

    for (h_loc, iv) in [
        (h0, 0x6a09_e667u32),
        (h1, 0xbb67_ae85),
        (h2, 0x3c6e_f372),
        (h3, 0xa54f_f53a),
        (h4, 0x510e_527f),
        (h5, 0x9b05_688c),
        (h6, 0x1f83_d9ab),
        (h7, 0x5be0_cd19),
    ] {
        emit_i32_const(&mut c, iv as i32);
        emit_local_set(&mut c, h_loc);
    }

    // Outer chunk loop: chunk_off = 0; while chunk_off <u padded_len
    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, chunk_off);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, chunk_off);
    emit_local_get(&mut c, padded_len);
    c.push(0x4f); // >=u
    c.extend_from_slice(&[0x0d, 0x01]);

    // t = 0..16: big-endian load into w_buf[t]
    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, t);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 16);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, msg_buf);
    emit_local_get(&mut c, chunk_off);
    c.push(0x6a);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_local_set(&mut c, p);

    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);

    emit_local_get(&mut c, p);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 24);
    c.push(0x74);
    emit_local_get(&mut c, p);
    emit_i32_load8_u(&mut c, 1);
    emit_i32_const(&mut c, 16);
    c.push(0x74);
    c.push(0x72);
    emit_local_get(&mut c, p);
    emit_i32_load8_u(&mut c, 2);
    emit_i32_const(&mut c, 8);
    c.push(0x74);
    c.push(0x72);
    emit_local_get(&mut c, p);
    emit_i32_load8_u(&mut c, 3);
    c.push(0x72);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, t);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    // t = 16..64 message schedule expansion
    emit_i32_const(&mut c, 16);
    emit_local_set(&mut c, t);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 64);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    // w15 = w[t - 15]
    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 15);
    c.push(0x6b);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    emit_local_tee(&mut c, w_val);
    emit_i32_const(&mut c, 7);
    c.push(0x78); // rotr 7
    emit_local_get(&mut c, w_val);
    emit_i32_const(&mut c, 18);
    c.push(0x78); // rotr 18
    c.push(0x73); // xor
    emit_local_get(&mut c, w_val);
    emit_i32_const(&mut c, 3);
    c.push(0x76); // shr_u 3
    c.push(0x73);
    emit_local_set(&mut c, s0);

    // w2 = w[t - 2]
    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 2);
    c.push(0x6b);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    emit_local_tee(&mut c, w_val);
    emit_i32_const(&mut c, 17);
    c.push(0x78);
    emit_local_get(&mut c, w_val);
    emit_i32_const(&mut c, 19);
    c.push(0x78);
    c.push(0x73);
    emit_local_get(&mut c, w_val);
    emit_i32_const(&mut c, 10);
    c.push(0x76);
    c.push(0x73);
    emit_local_set(&mut c, s1);

    // w[t] = w[t-16] + s0 + w[t-7] + s1
    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);

    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 16);
    c.push(0x6b);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    emit_local_get(&mut c, s0);
    c.push(0x6a);
    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 7);
    c.push(0x6b);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    c.push(0x6a);
    emit_local_get(&mut c, s1);
    c.push(0x6a);
    emit_i32_store(&mut c, 2, 0);

    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, t);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    for (dst, src) in [
        (a, h0),
        (b, h1),
        (cc, h2),
        (d, h3),
        (e, h4),
        (f, h5),
        (g, h6),
        (h, h7),
    ] {
        emit_local_get(&mut c, src);
        emit_local_set(&mut c, dst);
    }

    // 64 compression rounds
    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, t);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 64);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    // S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)
    emit_local_get(&mut c, e);
    emit_i32_const(&mut c, 6);
    c.push(0x78);
    emit_local_get(&mut c, e);
    emit_i32_const(&mut c, 11);
    c.push(0x78);
    c.push(0x73);
    emit_local_get(&mut c, e);
    emit_i32_const(&mut c, 25);
    c.push(0x78);
    c.push(0x73);
    // + ch: (e & f) ^ ((!e) & g)
    emit_local_get(&mut c, e);
    emit_local_get(&mut c, f);
    c.push(0x71);
    emit_local_get(&mut c, e);
    emit_i32_const(&mut c, -1);
    c.push(0x73);
    emit_local_get(&mut c, g);
    c.push(0x71);
    c.push(0x73);
    c.push(0x6a);
    // + h + K[t] + W[t]
    emit_local_get(&mut c, h);
    c.push(0x6a);
    emit_i32_const(&mut c, k_table_addr);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    c.push(0x6a);
    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    c.push(0x6a);
    emit_local_set(&mut c, temp1);

    // S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)
    emit_local_get(&mut c, a);
    emit_i32_const(&mut c, 2);
    c.push(0x78);
    emit_local_get(&mut c, a);
    emit_i32_const(&mut c, 13);
    c.push(0x78);
    c.push(0x73);
    emit_local_get(&mut c, a);
    emit_i32_const(&mut c, 22);
    c.push(0x78);
    c.push(0x73);
    // + maj: (a & b) ^ (a & c) ^ (b & c)
    emit_local_get(&mut c, a);
    emit_local_get(&mut c, b);
    c.push(0x71);
    emit_local_get(&mut c, a);
    emit_local_get(&mut c, cc);
    c.push(0x71);
    c.push(0x73);
    emit_local_get(&mut c, b);
    emit_local_get(&mut c, cc);
    c.push(0x71);
    c.push(0x73);
    c.push(0x6a);
    emit_local_set(&mut c, temp2);

    emit_local_get(&mut c, g);
    emit_local_set(&mut c, h);
    emit_local_get(&mut c, f);
    emit_local_set(&mut c, g);
    emit_local_get(&mut c, e);
    emit_local_set(&mut c, f);
    emit_local_get(&mut c, d);
    emit_local_get(&mut c, temp1);
    c.push(0x6a);
    emit_local_set(&mut c, e);
    emit_local_get(&mut c, cc);
    emit_local_set(&mut c, d);
    emit_local_get(&mut c, b);
    emit_local_set(&mut c, cc);
    emit_local_get(&mut c, a);
    emit_local_set(&mut c, b);
    emit_local_get(&mut c, temp1);
    emit_local_get(&mut c, temp2);
    c.push(0x6a);
    emit_local_set(&mut c, a);

    emit_local_get(&mut c, t);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, t);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    for (hl, wl) in [
        (h0, a),
        (h1, b),
        (h2, cc),
        (h3, d),
        (h4, e),
        (h5, f),
        (h6, g),
        (h7, h),
    ] {
        emit_local_get(&mut c, hl);
        emit_local_get(&mut c, wl);
        c.push(0x6a);
        emit_local_set(&mut c, hl);
    }

    emit_local_get(&mut c, chunk_off);
    emit_i32_const(&mut c, 64);
    c.push(0x6a);
    emit_local_set(&mut c, chunk_off);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Store h0..h7 into w_buf[0..32] and hex-encode 64 chars into out_hex
    for (wi, hl) in [h0, h1, h2, h3, h4, h5, h6, h7].into_iter().enumerate() {
        emit_local_get(&mut c, w_buf);
        emit_local_get(&mut c, hl);
        emit_i32_store(&mut c, 2, (wi * 4) as u32);
    }

    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, idx);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, idx);
    emit_i32_const(&mut c, 8);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, w_buf);
    emit_local_get(&mut c, idx);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6a);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, w_val);

    emit_i32_const(&mut c, 0);
    emit_local_set(&mut c, nib);
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, nib);
    emit_i32_const(&mut c, 8);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);

    emit_local_get(&mut c, out_hex);
    emit_local_get(&mut c, idx);
    emit_i32_const(&mut c, 3);
    c.push(0x74); // idx * 8
    c.push(0x6a);
    emit_local_get(&mut c, nib);
    c.push(0x6a);

    emit_i32_const(&mut c, hex_chars_addr);
    emit_local_get(&mut c, w_val);
    emit_i32_const(&mut c, 28);
    emit_local_get(&mut c, nib);
    emit_i32_const(&mut c, 2);
    c.push(0x74);
    c.push(0x6b);
    c.push(0x76); // shr_u (28 - nib*4)
    emit_i32_const(&mut c, 0x0f);
    c.push(0x71);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_store8(&mut c, 0);

    emit_local_get(&mut c, nib);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, nib);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, idx);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, idx);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, 64);
    emit_local_set(&mut c, out_len_64);
    emit_pack_slice_from_locals(&mut c, out_hex, out_len_64);
    la.finish_body(&c)
}

/// `find_json_key_val_pos(sp: i32, sl: i32, kp: i32, kl: i32) -> i32`
fn build_json_find_key_body(fn_mem_eq: u32) -> Vec<u8> {
    // locals: 4=i, 5=p, 6=ch
    let mut c = Vec::new();
    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_const(&mut c, 2);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    c.push(0x4b); // i + kl + 2 >u sl
    c.extend_from_slice(&[0x0d, 0x01]);

    // Check s[i] == '"' && s[i + 1 + kl] == '"' && mem_eq(sp + i + 1, kl, kp, kl)
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 1);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    c.push(0x6a);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_call(&mut c, fn_mem_eq);
    c.extend_from_slice(&[0x04, 0x40]);
    // Skip whitespace after closing quote, require ':'
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 3);
    c.push(0x6a);
    emit_i32_const(&mut c, 2);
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
    c.push(0x0f);
    c.extend_from_slice(&[0x0b, 0x0b, 0x0b, 0x0b, 0x0b]);

    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 4);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, -1);
    encode_func_body(&[(3, 0x7f)], &c)
}

/// `json_get_str_v3(src: i64, key: i64) -> i64`
fn build_json_get_str_v3_body(fn_find: u32) -> Vec<u8> {
    // params: 0=src(i64), 1=key(i64); locals: 2=sp, 3=sl, 4=kp, 5=kl, 6=p, 7=st, 8=ch, 9=op, 10=ol
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 2);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_set(&mut c, 3);
    emit_unpack_slice_ptr(&mut c, 1);
    emit_local_set(&mut c, 4);
    emit_unpack_slice_len(&mut c, 1);
    emit_local_set(&mut c, 5);

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_call(&mut c, fn_find);
    emit_local_tee(&mut c, 6);
    emit_i32_const(&mut c, 0);
    c.push(0x48);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_pack_const_slice(&mut c, MI_STATIC_DATA_BASE, 0);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 3);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 6);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_tee(&mut c, 7);
    emit_local_set(&mut c, 6);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 3);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 6);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 8);
    emit_i32_const(&mut c, 34);
    c.push(0x46);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 8);
    emit_i32_const(&mut c, 92);
    c.push(0x46);
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_get(&mut c, 3);
    c.push(0x49);
    c.push(0x71);
    c.extend_from_slice(&[0x04, 0x7f]);
    emit_i32_const(&mut c, 2);
    c.push(0x05);
    emit_i32_const(&mut c, 1);
    c.push(0x0b);
    emit_local_get(&mut c, 6);
    c.push(0x6a);
    emit_local_set(&mut c, 6);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 3);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 7);
    c.push(0x6a);
    emit_local_set(&mut c, 9);
    emit_local_get(&mut c, 6);
    emit_local_get(&mut c, 7);
    c.push(0x6b);
    emit_local_set(&mut c, 10);
    emit_pack_slice_from_locals(&mut c, 9, 10);
    c.extend_from_slice(&[0x0f, 0x0b, 0x0b, 0x0b]);

    emit_pack_const_slice(&mut c, MI_STATIC_DATA_BASE, 0);
    encode_func_body(&[(9, 0x7f)], &c)
}

/// `json_get_i32_v3(src: i64, key: i64, def: i32) -> i32`
fn build_json_get_i32_v3_body(fn_find: u32) -> Vec<u8> {
    // params: 0=src(i64), 1=key(i64), 2=def(i32); locals: 3=sp, 4=sl, 5=kp, 6=kl, 7=p, 8=neg, 9=acc, 10=ch
    let mut c = Vec::new();
    emit_unpack_slice_ptr(&mut c, 0);
    emit_local_set(&mut c, 3);
    emit_unpack_slice_len(&mut c, 0);
    emit_local_set(&mut c, 4);
    emit_unpack_slice_ptr(&mut c, 1);
    emit_local_set(&mut c, 5);
    emit_unpack_slice_len(&mut c, 1);
    emit_local_set(&mut c, 6);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 6);
    emit_call(&mut c, fn_find);
    emit_local_tee(&mut c, 7);
    emit_i32_const(&mut c, 0);
    c.push(0x48);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 4);
    c.push(0x49);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 7);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_i32_const(&mut c, 45);
    c.push(0x46);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_i32_const(&mut c, 1);
    emit_local_set(&mut c, 8);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 7);
    c.extend_from_slice(&[0x0b, 0x0b]);

    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 4);
    c.push(0x4f);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    c.extend_from_slice(&[0x0f, 0x0b]);

    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 7);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 10);
    emit_i32_const(&mut c, 48);
    c.push(0x49);
    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 57);
    c.push(0x4b);
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 2);
    c.extend_from_slice(&[0x0f, 0x0b]);

    c.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 4);
    c.push(0x4f);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 3);
    emit_local_get(&mut c, 7);
    c.push(0x6a);
    emit_i32_load8_u(&mut c, 0);
    emit_local_tee(&mut c, 10);
    emit_i32_const(&mut c, 48);
    c.push(0x49);
    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 57);
    c.push(0x4b);
    c.push(0x72);
    c.extend_from_slice(&[0x0d, 0x01]);
    emit_local_get(&mut c, 9);
    emit_i32_const(&mut c, 10);
    c.push(0x6c);
    emit_local_get(&mut c, 10);
    emit_i32_const(&mut c, 48);
    c.push(0x6b);
    c.push(0x6a);
    emit_local_set(&mut c, 9);
    emit_local_get(&mut c, 7);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_set(&mut c, 7);
    c.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 9);
    c.push(0x6b);
    emit_local_get(&mut c, 9);
    emit_local_get(&mut c, 8);
    c.push(0x1b);
    encode_func_body(&[(8, 0x7f)], &c)
}

/// `wit_list_new(elem_size: i32, elem_align: i32) -> hdr_ptr: i32`
/// Header layout: 12 bytes `[0: data_ptr, 4: len (0), 8: cap (4)]` — first 8 bytes match Canonical ABI `list<T>`!
fn build_wit_list_new_body(fn_realloc: u32) -> Vec<u8> {
    // params: 0=elem_size, 1=elem_align; locals: 2=hdr, 3=data, 4=esz
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 1);
    emit_local_get(&mut c, 0);
    emit_i32_const(&mut c, 1);
    c.push(0x4a);
    c.push(0x1b);
    emit_local_set(&mut c, 4);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 4);
    emit_i32_const(&mut c, 12);
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 2);

    emit_i32_const(&mut c, 0);
    emit_i32_const(&mut c, 0);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 4);
    emit_i32_const(&mut c, 2);
    c.push(0x74); // 4 * esz
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 3);

    emit_local_get(&mut c, 2);
    emit_local_get(&mut c, 3);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    emit_i32_store(&mut c, 2, 4);
    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 4);
    emit_i32_store(&mut c, 2, 8);

    emit_local_get(&mut c, 2);
    encode_func_body(&[(3, 0x7f)], &c)
}

/// `wit_list_push(hdr: i32, item_ptr: i32, elem_size: i32, elem_align: i32) -> new_len: i32`
fn build_wit_list_push_body(fn_realloc: u32) -> Vec<u8> {
    // params: 0=hdr, 1=item_ptr, 2=elem_size, 3=elem_align
    // locals: 4=data, 5=len, 6=cap, 7=new_cap
    let mut c = Vec::new();
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 0);
    emit_local_set(&mut c, 4);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 4);
    emit_local_set(&mut c, 5);
    emit_local_get(&mut c, 0);
    emit_i32_load(&mut c, 2, 8);
    emit_local_set(&mut c, 6);

    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, MAX_MI_VEC_ELEMENTS as i32);
    c.push(0x4e);
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 5);
    c.extend_from_slice(&[0x0f, 0x0b]);

    // Note: an incoming lifted `list<T>` only has 8 bytes `[data_ptr, len]` (`cap` may be garbage or 0
    // if not allocated via `wit_list_new`), so if `cap < len` or `len >= cap`, reallocate to `max(len * 2, 4)`!
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 6);
    c.push(0x4e); // len >=s cap
    emit_local_get(&mut c, 6);
    emit_i32_const(&mut c, MAX_MI_VEC_ELEMENTS as i32 * 2);
    c.push(0x4a); // or cap > MAX*2 (incoming lifted 8B header!)
    c.push(0x72);
    c.extend_from_slice(&[0x04, 0x40]);

    // Make sure header itself is a 12-byte writable header if cap looked invalid?
    // Wait: `WitListNew` always allocates 12 bytes with `cap = 4`. If `len >= cap`:
    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_i32_const(&mut c, 1);
    c.push(0x74); // (len + 1) * 2
    emit_local_set(&mut c, 7);

    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 2);
    c.push(0x6c); // old_bytes = len * elem_size
    emit_local_get(&mut c, 3); // align
    emit_local_get(&mut c, 7);
    emit_local_get(&mut c, 2);
    c.push(0x6c); // new_bytes = new_cap * elem_size
    emit_call(&mut c, fn_realloc);
    emit_local_set(&mut c, 4);

    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 4);
    emit_i32_store(&mut c, 2, 0);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 7);
    emit_i32_store(&mut c, 2, 8);
    c.push(0x0b);

    emit_local_get(&mut c, 2);
    emit_i32_const(&mut c, 0);
    c.push(0x4a); // elem_size > 0
    c.extend_from_slice(&[0x04, 0x40]);
    emit_local_get(&mut c, 4);
    emit_local_get(&mut c, 5);
    emit_local_get(&mut c, 2);
    c.push(0x6c);
    c.push(0x6a);
    emit_local_get(&mut c, 1);
    emit_local_get(&mut c, 2);
    emit_memory_copy(&mut c);
    c.push(0x0b);

    emit_local_get(&mut c, 5);
    emit_i32_const(&mut c, 1);
    c.push(0x6a);
    emit_local_tee(&mut c, 5);
    emit_local_get(&mut c, 0);
    emit_local_get(&mut c, 5);
    emit_i32_store(&mut c, 2, 4);
    encode_func_body(&[(4, 0x7f)], &c)
}

fn build_cabi_post_export_body(export_results: &[FlatValType], arena_base: i32) -> Vec<u8> {
    let _ = export_results;
    let mut c = Vec::new();
    emit_i32_const(&mut c, arena_base);
    emit_global_set(&mut c, 0);
    encode_func_body(&[], &c)
}

// ---- Recursive Canonical ABI Memory <-> CheckedMiType & Flat Register Helpers ----

fn emit_alloc_aligned_box(c: &mut Vec<u8>, fn_realloc: u32, align: u32, size: u32) {
    emit_i32_const(c, 0);
    emit_i32_const(c, 0);
    emit_i32_const(c, align.max(1) as i32);
    emit_i32_const(c, size.max(1) as i32);
    emit_call(c, fn_realloc);
}

fn emit_store_discriminant(
    c: &mut Vec<u8>,
    base_ptr_loc: u32,
    offset: u32,
    disc_size: u32,
    val_loc: u32,
) {
    emit_local_get(c, base_ptr_loc);
    emit_local_get(c, val_loc);
    match disc_size {
        1 => emit_i32_store8(c, offset),
        2 => emit_i32_store16(c, offset),
        _ => emit_i32_store(c, 2, offset),
    }
}

fn emit_load_discriminant(c: &mut Vec<u8>, base_ptr_loc: u32, offset: u32, disc_size: u32) {
    emit_local_get(c, base_ptr_loc);
    match disc_size {
        1 => emit_i32_load8_u(c, offset),
        2 => emit_i32_load16_u(c, offset),
        _ => emit_i32_load(c, 2, offset),
    }
}

fn emit_store_checked_value_to_mem(
    c: &mut Vec<u8>,
    rty: &ResolvedWitTypeV3,
    base_ptr_loc: u32,
    offset: u32,
    val_loc: u32,
) {
    match rty {
        ResolvedWitTypeV3::Prim(p) => match p {
            WitPrimV3::Bool => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, val_loc);
                emit_i32_const(c, 1);
                c.push(0x71);
                emit_i32_store8(c, offset);
            }
            WitPrimV3::U8 | WitPrimV3::S8 => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, val_loc);
                emit_i32_store8(c, offset);
            }
            WitPrimV3::U16 | WitPrimV3::S16 => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, val_loc);
                emit_i32_store16(c, offset);
            }
            WitPrimV3::U32 | WitPrimV3::S32 | WitPrimV3::Char => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, val_loc);
                emit_i32_store(c, 2, offset);
            }
            WitPrimV3::U64 | WitPrimV3::S64 => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, val_loc);
                emit_i64_store(c, 3, offset);
            }
            WitPrimV3::String => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, val_loc);
                emit_i64_store(c, 2, offset);
            }
        },
        ResolvedWitTypeV3::Enum { cases } => {
            let (ds, _) = discriminant_size_align(cases.len());
            emit_store_discriminant(c, base_ptr_loc, offset, ds, val_loc);
        }
        ResolvedWitTypeV3::Flags { flags } if flags.len() <= 32 => {
            if flags.is_empty() {
            } else if flags.len() <= 8 {
                emit_store_discriminant(c, base_ptr_loc, offset, 1, val_loc);
            } else if flags.len() <= 16 {
                emit_store_discriminant(c, base_ptr_loc, offset, 2, val_loc);
            } else {
                emit_store_discriminant(c, base_ptr_loc, offset, 4, val_loc);
            }
        }
        ResolvedWitTypeV3::List(elem)
            if matches!(elem.as_ref(), ResolvedWitTypeV3::Prim(WitPrimV3::U8)) =>
        {
            emit_local_get(c, base_ptr_loc);
            emit_local_get(c, val_loc);
            emit_i64_store(c, 2, offset);
        }
        other => {
            let sz = other.abi_size();
            if sz > 0 {
                emit_local_get(c, base_ptr_loc);
                if offset > 0 {
                    emit_i32_const(c, offset as i32);
                    c.push(0x6a);
                }
                emit_local_get(c, val_loc);
                emit_i32_const(c, sz as i32);
                emit_memory_copy(c);
            }
        }
    }
}

fn emit_load_checked_value_from_mem(
    c: &mut Vec<u8>,
    la: &mut LocalAlloc,
    fn_realloc: u32,
    rty: &ResolvedWitTypeV3,
    base_ptr_loc: u32,
    offset: u32,
) {
    match rty {
        ResolvedWitTypeV3::Prim(p) => match p {
            WitPrimV3::Bool => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load8_u(c, offset);
                emit_i32_const(c, 0);
                c.push(0x47); // != 0
            }
            WitPrimV3::U8 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load8_u(c, offset);
            }
            WitPrimV3::S8 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load8_s(c, offset);
            }
            WitPrimV3::U16 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load16_u(c, offset);
            }
            WitPrimV3::S16 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load16_s(c, offset);
            }
            WitPrimV3::U32 | WitPrimV3::S32 | WitPrimV3::Char => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load(c, 2, offset);
            }
            WitPrimV3::U64 | WitPrimV3::S64 => {
                emit_local_get(c, base_ptr_loc);
                emit_i64_load(c, 3, offset);
            }
            WitPrimV3::String => {
                emit_local_get(c, base_ptr_loc);
                emit_i64_load(c, 2, offset);
            }
        },
        ResolvedWitTypeV3::Enum { cases } => {
            let (ds, _) = discriminant_size_align(cases.len());
            emit_load_discriminant(c, base_ptr_loc, offset, ds);
        }
        ResolvedWitTypeV3::Flags { flags } if flags.len() <= 32 => {
            if flags.is_empty() {
                emit_i32_const(c, 0);
            } else if flags.len() <= 8 {
                emit_load_discriminant(c, base_ptr_loc, offset, 1);
            } else if flags.len() <= 16 {
                emit_load_discriminant(c, base_ptr_loc, offset, 2);
            } else {
                emit_load_discriminant(c, base_ptr_loc, offset, 4);
            }
        }
        ResolvedWitTypeV3::List(elem)
            if matches!(elem.as_ref(), ResolvedWitTypeV3::Prim(WitPrimV3::U8)) =>
        {
            emit_local_get(c, base_ptr_loc);
            emit_i64_load(c, 2, offset);
        }
        ResolvedWitTypeV3::List(_) => {
            // Allocate a 12-byte list header `[data_ptr, len, cap=len]` so `WitListPush`
            // ALSO works safely on incoming lifted `list<T>` values!
            let box_loc = la.alloc_i32();
            emit_alloc_aligned_box(c, fn_realloc, 4, 12);
            emit_local_set(c, box_loc);
            emit_local_get(c, box_loc);
            emit_local_get(c, base_ptr_loc);
            emit_i64_load(c, 2, offset);
            emit_i64_store(c, 2, 0);
            emit_local_get(c, box_loc);
            emit_local_get(c, box_loc);
            emit_i32_load(c, 2, 4);
            emit_i32_store(c, 2, 8); // cap = len
            emit_local_get(c, box_loc);
        }
        other => {
            let sz = other.abi_size();
            let al = other.abi_align();
            let box_loc = la.alloc_i32();
            emit_alloc_aligned_box(c, fn_realloc, al, sz);
            emit_local_set(c, box_loc);
            if sz > 0 {
                emit_local_get(c, box_loc);
                emit_local_get(c, base_ptr_loc);
                if offset > 0 {
                    emit_i32_const(c, offset as i32);
                    c.push(0x6a);
                }
                emit_i32_const(c, sz as i32);
                emit_memory_copy(c);
            }
            emit_local_get(c, box_loc);
        }
    }
}

fn emit_get_flat_coerced_to_i32(c: &mut Vec<u8>, slot_loc: u32, slot_ty: FlatValType) {
    emit_local_get(c, slot_loc);
    if slot_ty == FlatValType::I64 {
        c.push(0xa7); // i32.wrap_i64
    }
}

fn emit_set_flat_from_i32_on_stack(c: &mut Vec<u8>, slot_loc: u32, slot_ty: FlatValType) {
    if slot_ty == FlatValType::I64 {
        c.push(0xad); // i64.extend_i32_u
    }
    emit_local_set(c, slot_loc);
}

/// Recursively stores flat register locals `slots` (`(local_idx, FlatValType)`) into
/// Canonical ABI linear memory at `base_ptr_loc + offset`.
fn emit_store_flats_to_mem(
    c: &mut Vec<u8>,
    rty: &ResolvedWitTypeV3,
    slots: &[(u32, FlatValType)],
    base_ptr_loc: u32,
    offset: u32,
) {
    match rty {
        ResolvedWitTypeV3::Prim(p) => match p {
            WitPrimV3::Bool => {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_const(c, 1);
                c.push(0x71);
                emit_i32_store8(c, offset);
            }
            WitPrimV3::U8 | WitPrimV3::S8 => {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_store8(c, offset);
            }
            WitPrimV3::U16 | WitPrimV3::S16 => {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_store16(c, offset);
            }
            WitPrimV3::U32 | WitPrimV3::S32 | WitPrimV3::Char => {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_store(c, 2, offset);
            }
            WitPrimV3::U64 | WitPrimV3::S64 => {
                emit_local_get(c, base_ptr_loc);
                emit_local_get(c, slots[0].0);
                emit_i64_store(c, 3, offset);
            }
            WitPrimV3::String => {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_store(c, 2, offset);
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[1].0, slots[1].1);
                emit_i32_store(c, 2, offset + 4);
            }
        },
        ResolvedWitTypeV3::Enum { cases } => {
            let (ds, _) = discriminant_size_align(cases.len());
            emit_local_get(c, base_ptr_loc);
            emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
            match ds {
                1 => emit_i32_store8(c, offset),
                2 => emit_i32_store16(c, offset),
                _ => emit_i32_store(c, 2, offset),
            }
        }
        ResolvedWitTypeV3::Flags { flags } => {
            if flags.is_empty() {
            } else if flags.len() <= 8 {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_store8(c, offset);
            } else if flags.len() <= 16 {
                emit_local_get(c, base_ptr_loc);
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                emit_i32_store16(c, offset);
            } else {
                for (w, &(sl, sty)) in slots.iter().enumerate() {
                    emit_local_get(c, base_ptr_loc);
                    emit_get_flat_coerced_to_i32(c, sl, sty);
                    emit_i32_store(c, 2, offset + (w as u32) * 4);
                }
            }
        }
        ResolvedWitTypeV3::List(_) => {
            emit_local_get(c, base_ptr_loc);
            emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
            emit_i32_store(c, 2, offset);
            emit_local_get(c, base_ptr_loc);
            emit_get_flat_coerced_to_i32(c, slots[1].0, slots[1].1);
            emit_i32_store(c, 2, offset + 4);
        }
        ResolvedWitTypeV3::Record { fields } => {
            let mut cur_off = 0u32;
            let mut flat_idx = 0usize;
            for (_, fty) in fields {
                cur_off = align_up_u32(cur_off, fty.abi_align());
                let n = fty.abi_flatten().len();
                emit_store_flats_to_mem(
                    c,
                    fty,
                    &slots[flat_idx..flat_idx + n],
                    base_ptr_loc,
                    offset + cur_off,
                );
                cur_off += fty.abi_size();
                flat_idx += n;
            }
        }
        ResolvedWitTypeV3::Tuple(items) => {
            let mut cur_off = 0u32;
            let mut flat_idx = 0usize;
            for ity in items {
                cur_off = align_up_u32(cur_off, ity.abi_align());
                let n = ity.abi_flatten().len();
                emit_store_flats_to_mem(
                    c,
                    ity,
                    &slots[flat_idx..flat_idx + n],
                    base_ptr_loc,
                    offset + cur_off,
                );
                cur_off += ity.abi_size();
                flat_idx += n;
            }
        }
        ResolvedWitTypeV3::Option(inner) => {
            let (ds, poff) = rty.variant_payload_offset();
            emit_local_get(c, base_ptr_loc);
            emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
            if ds == 1 {
                emit_i32_store8(c, offset);
            } else {
                emit_i32_store(c, 2, offset);
            }
            let n = inner.abi_flatten().len();
            if n > 0 {
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                c.extend_from_slice(&[0x04, 0x40]); // if disc != 0
                emit_store_flats_to_mem(c, inner, &slots[1..1 + n], base_ptr_loc, offset + poff);
                c.push(0x0b);
            }
        }
        ResolvedWitTypeV3::Result { ok, err } => {
            let (_, poff) = rty.variant_payload_offset();
            emit_local_get(c, base_ptr_loc);
            emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
            emit_i32_store8(c, offset);
            for (disc_val, branch) in [(0i32, ok.as_deref()), (1i32, err.as_deref())] {
                if let Some(bty) = branch {
                    let n = bty.abi_flatten().len();
                    if n > 0 {
                        emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                        emit_i32_const(c, disc_val);
                        c.push(0x46);
                        c.extend_from_slice(&[0x04, 0x40]);
                        emit_store_flats_to_mem(
                            c,
                            bty,
                            &slots[1..1 + n],
                            base_ptr_loc,
                            offset + poff,
                        );
                        c.push(0x0b);
                    }
                }
            }
        }
        ResolvedWitTypeV3::Variant { cases } => {
            let (ds, poff) = rty.variant_payload_offset();
            emit_local_get(c, base_ptr_loc);
            emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
            match ds {
                1 => emit_i32_store8(c, offset),
                2 => emit_i32_store16(c, offset),
                _ => emit_i32_store(c, 2, offset),
            }
            for (cidx, (_, cpayload)) in cases.iter().enumerate() {
                if let Some(pty) = cpayload {
                    let n = pty.abi_flatten().len();
                    if n > 0 {
                        emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                        emit_i32_const(c, cidx as i32);
                        c.push(0x46);
                        c.extend_from_slice(&[0x04, 0x40]);
                        emit_store_flats_to_mem(
                            c,
                            pty,
                            &slots[1..1 + n],
                            base_ptr_loc,
                            offset + poff,
                        );
                        c.push(0x0b);
                    }
                }
            }
        }
    }
}

/// Recursively loads Canonical ABI linear memory at `base_ptr_loc + offset` into
/// flat register locals `slots` (`(local_idx, FlatValType)`).
fn emit_load_mem_to_flats(
    c: &mut Vec<u8>,
    rty: &ResolvedWitTypeV3,
    slots: &[(u32, FlatValType)],
    base_ptr_loc: u32,
    offset: u32,
) {
    match rty {
        ResolvedWitTypeV3::Prim(p) => match p {
            WitPrimV3::Bool | WitPrimV3::U8 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load8_u(c, offset);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            }
            WitPrimV3::S8 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load8_s(c, offset);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            }
            WitPrimV3::U16 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load16_u(c, offset);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            }
            WitPrimV3::S16 => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load16_s(c, offset);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            }
            WitPrimV3::U32 | WitPrimV3::S32 | WitPrimV3::Char => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load(c, 2, offset);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            }
            WitPrimV3::U64 | WitPrimV3::S64 => {
                emit_local_get(c, base_ptr_loc);
                emit_i64_load(c, 3, offset);
                emit_local_set(c, slots[0].0);
            }
            WitPrimV3::String => {
                emit_local_get(c, base_ptr_loc);
                emit_i32_load(c, 2, offset);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
                emit_local_get(c, base_ptr_loc);
                emit_i32_load(c, 2, offset + 4);
                emit_set_flat_from_i32_on_stack(c, slots[1].0, slots[1].1);
            }
        },
        ResolvedWitTypeV3::Enum { cases } => {
            let (ds, _) = discriminant_size_align(cases.len());
            emit_load_discriminant(c, base_ptr_loc, offset, ds);
            emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
        }
        ResolvedWitTypeV3::Flags { flags } => {
            if flags.is_empty() {
            } else if flags.len() <= 8 {
                emit_load_discriminant(c, base_ptr_loc, offset, 1);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            } else if flags.len() <= 16 {
                emit_load_discriminant(c, base_ptr_loc, offset, 2);
                emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            } else {
                for (w, &(sl, sty)) in slots.iter().enumerate() {
                    emit_local_get(c, base_ptr_loc);
                    emit_i32_load(c, 2, offset + (w as u32) * 4);
                    emit_set_flat_from_i32_on_stack(c, sl, sty);
                }
            }
        }
        ResolvedWitTypeV3::List(_) => {
            emit_local_get(c, base_ptr_loc);
            emit_i32_load(c, 2, offset);
            emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            emit_local_get(c, base_ptr_loc);
            emit_i32_load(c, 2, offset + 4);
            emit_set_flat_from_i32_on_stack(c, slots[1].0, slots[1].1);
        }
        ResolvedWitTypeV3::Record { fields } => {
            let mut cur_off = 0u32;
            let mut flat_idx = 0usize;
            for (_, fty) in fields {
                cur_off = align_up_u32(cur_off, fty.abi_align());
                let n = fty.abi_flatten().len();
                emit_load_mem_to_flats(
                    c,
                    fty,
                    &slots[flat_idx..flat_idx + n],
                    base_ptr_loc,
                    offset + cur_off,
                );
                cur_off += fty.abi_size();
                flat_idx += n;
            }
        }
        ResolvedWitTypeV3::Tuple(items) => {
            let mut cur_off = 0u32;
            let mut flat_idx = 0usize;
            for ity in items {
                cur_off = align_up_u32(cur_off, ity.abi_align());
                let n = ity.abi_flatten().len();
                emit_load_mem_to_flats(
                    c,
                    ity,
                    &slots[flat_idx..flat_idx + n],
                    base_ptr_loc,
                    offset + cur_off,
                );
                cur_off += ity.abi_size();
                flat_idx += n;
            }
        }
        ResolvedWitTypeV3::Option(inner) => {
            for &(sl, sty) in &slots[1..] {
                match sty {
                    FlatValType::I32 => emit_i32_const(c, 0),
                    FlatValType::I64 => emit_i64_const(c, 0),
                }
                emit_local_set(c, sl);
            }
            let (ds, poff) = rty.variant_payload_offset();
            emit_load_discriminant(c, base_ptr_loc, offset, ds);
            emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            let n = inner.abi_flatten().len();
            if n > 0 {
                emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                c.extend_from_slice(&[0x04, 0x40]);
                emit_load_mem_to_flats(c, inner, &slots[1..1 + n], base_ptr_loc, offset + poff);
                c.push(0x0b);
            }
        }
        ResolvedWitTypeV3::Result { ok, err } => {
            for &(sl, sty) in &slots[1..] {
                match sty {
                    FlatValType::I32 => emit_i32_const(c, 0),
                    FlatValType::I64 => emit_i64_const(c, 0),
                }
                emit_local_set(c, sl);
            }
            let (_, poff) = rty.variant_payload_offset();
            emit_load_discriminant(c, base_ptr_loc, offset, 1);
            emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            for (disc_val, branch) in [(0i32, ok.as_deref()), (1i32, err.as_deref())] {
                if let Some(bty) = branch {
                    let n = bty.abi_flatten().len();
                    if n > 0 {
                        emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                        emit_i32_const(c, disc_val);
                        c.push(0x46);
                        c.extend_from_slice(&[0x04, 0x40]);
                        emit_load_mem_to_flats(
                            c,
                            bty,
                            &slots[1..1 + n],
                            base_ptr_loc,
                            offset + poff,
                        );
                        c.push(0x0b);
                    }
                }
            }
        }
        ResolvedWitTypeV3::Variant { cases } => {
            for &(sl, sty) in &slots[1..] {
                match sty {
                    FlatValType::I32 => emit_i32_const(c, 0),
                    FlatValType::I64 => emit_i64_const(c, 0),
                }
                emit_local_set(c, sl);
            }
            let (ds, poff) = rty.variant_payload_offset();
            emit_load_discriminant(c, base_ptr_loc, offset, ds);
            emit_set_flat_from_i32_on_stack(c, slots[0].0, slots[0].1);
            for (cidx, (_, cpayload)) in cases.iter().enumerate() {
                if let Some(pty) = cpayload {
                    let n = pty.abi_flatten().len();
                    if n > 0 {
                        emit_get_flat_coerced_to_i32(c, slots[0].0, slots[0].1);
                        emit_i32_const(c, cidx as i32);
                        c.push(0x46);
                        c.extend_from_slice(&[0x04, 0x40]);
                        emit_load_mem_to_flats(
                            c,
                            pty,
                            &slots[1..1 + n],
                            base_ptr_loc,
                            offset + poff,
                        );
                        c.push(0x0b);
                    }
                }
            }
        }
    }
}

struct MiRuntimeFns {
    fn_realloc: u32,
    fn_mem_eq: u32,
    fn_contains: u32,
    fn_slice_sub: u32,
    fn_fmt_i32: u32,
    fn_fmt_u64: u32,
    fn_sha256_hex: u32,
    fn_json_str: u32,
    fn_json_i32: u32,
    fn_vec_new: u32,
    fn_vec_push: u32,
    fn_vec_get: u32,
    fn_vec_set: u32,
    fn_vec_sort: u32,
    fn_map_new: u32,
    fn_map_upsert: u32,
    fn_map_lookup: u32,
    fn_wit_list_new: u32,
    fn_wit_list_push: u32,
    import_fn_indices: BTreeMap<(String, String), u32>,
    user_fn_indices: BTreeMap<String, (u32, CheckedMiType)>,
}

enum MiReturnTarget {
    UserFn,
    ExportVoid,
    ExportDirect {
        res_ty: ResolvedWitTypeV3,
        flat_ty: FlatValType,
    },
    ExportIndirect {
        res_ty: ResolvedWitTypeV3,
    },
}

struct MiFnCodegen<'a> {
    bundle: &'a WitPackageBundleV3,
    world_ast: &'a WitWorldAstV3,
    model: &'a ResolvedWorldModelV3,
    rt: &'a MiRuntimeFns,
    pool: &'a mut MiStaticPool,
    la: LocalAlloc,
    ret_target: MiReturnTarget,
    loop_break_depths: Vec<u32>,
    ctrl_depth: u32,
}

impl<'a> MiFnCodegen<'a> {
    fn emit_return_value(
        &mut self,
        c: &mut Vec<u8>,
        val_expr: Option<&MiExprV3>,
        env: &BTreeMap<String, (u32, CheckedMiType)>,
    ) {
        match &self.ret_target {
            MiReturnTarget::UserFn => {
                let expr = val_expr.expect("typechecked non-void return");
                let _ = self.emit_expr(c, expr, env);
                c.push(0x0f);
            }
            MiReturnTarget::ExportVoid => {
                c.push(0x0f);
            }
            MiReturnTarget::ExportDirect { res_ty, flat_ty } => {
                let res_ty = res_ty.clone();
                let flat_ty = *flat_ty;
                let expr = val_expr.expect("typechecked direct export return");
                let cty = self.emit_expr(c, expr, env);
                let vloc = self.la.alloc(cty.wasm_val_type());
                emit_local_set(c, vloc);
                let scratch = self.la.alloc_i32();
                emit_alloc_aligned_box(
                    c,
                    self.rt.fn_realloc,
                    res_ty.abi_align(),
                    res_ty.abi_size(),
                );
                emit_local_set(c, scratch);
                emit_store_checked_value_to_mem(c, &res_ty, scratch, 0, vloc);
                let flat_loc = self.la.alloc(flat_ty.wasm_byte());
                emit_load_mem_to_flats(c, &res_ty, &[(flat_loc, flat_ty)], scratch, 0);
                emit_local_get(c, flat_loc);
                c.push(0x0f);
            }
            MiReturnTarget::ExportIndirect { res_ty } => {
                let res_ty = res_ty.clone();
                let expr = val_expr.expect("typechecked indirect export return");
                let cty = self.emit_expr(c, expr, env);
                let vloc = self.la.alloc(cty.wasm_val_type());
                emit_local_set(c, vloc);
                let ret_ptr = self.la.alloc_i32();
                emit_alloc_aligned_box(
                    c,
                    self.rt.fn_realloc,
                    res_ty.abi_align(),
                    res_ty.abi_size(),
                );
                emit_local_set(c, ret_ptr);
                emit_store_checked_value_to_mem(c, &res_ty, ret_ptr, 0, vloc);
                emit_local_get(c, ret_ptr);
                c.push(0x0f);
            }
        }
    }

    fn emit_block(
        &mut self,
        c: &mut Vec<u8>,
        stmts: &[MiStmtV3],
        env: &mut BTreeMap<String, (u32, CheckedMiType)>,
        restore_env: bool,
    ) {
        let snap = env.clone();
        for s in stmts {
            match s {
                MiStmtV3::Let { name, ty, init } => {
                    let cty = resolve_mi_valtype(ty, self.bundle, self.world_ast, self.model)
                        .expect("typechecked");
                    let _ = self.emit_expr(c, init, env);
                    let loc = self.la.alloc(cty.wasm_val_type());
                    emit_local_set(c, loc);
                    env.insert(name.clone(), (loc, cty));
                }
                MiStmtV3::SetLocal { name, value } => {
                    let (loc, _) = env[name].clone();
                    let _ = self.emit_expr(c, value, env);
                    emit_local_set(c, loc);
                }
                MiStmtV3::Expr { expr } => {
                    let _ = self.emit_expr(c, expr, env);
                    c.push(0x1a); // drop
                }
                MiStmtV3::IfElse {
                    cond,
                    then_body,
                    else_body,
                } => {
                    let _ = self.emit_expr(c, cond, env);
                    c.extend_from_slice(&[0x04, 0x40]);
                    self.ctrl_depth += 1;
                    self.emit_block(c, then_body, env, true);
                    if !else_body.is_empty() {
                        c.push(0x05);
                        self.emit_block(c, else_body, env, true);
                    }
                    c.push(0x0b);
                    self.ctrl_depth -= 1;
                }
                MiStmtV3::WhileBounded {
                    max_iters,
                    cond,
                    body,
                } => {
                    let step_loc = self.la.alloc_i32();
                    emit_i32_const(c, 0);
                    emit_local_set(c, step_loc);

                    c.extend_from_slice(&[0x02, 0x40]); // block @break
                    self.ctrl_depth += 1;
                    let break_depth = self.ctrl_depth;
                    self.loop_break_depths.push(break_depth);

                    c.extend_from_slice(&[0x03, 0x40]); // loop @cont
                    self.ctrl_depth += 1;

                    emit_local_get(c, step_loc);
                    emit_i32_const(c, *max_iters as i32);
                    c.push(0x4f); // >=u max_iters -> break
                    c.extend_from_slice(&[0x0d, 0x01]);

                    let _ = self.emit_expr(c, cond, env);
                    c.push(0x45); // cond == 0 -> break
                    c.extend_from_slice(&[0x0d, 0x01]);

                    emit_local_get(c, step_loc);
                    emit_i32_const(c, 1);
                    c.push(0x6a);
                    emit_local_set(c, step_loc);

                    self.emit_block(c, body, env, true);

                    c.extend_from_slice(&[0x0c, 0x00]); // br 0 (@cont)
                    c.push(0x0b); // end loop
                    self.ctrl_depth -= 1;
                    c.push(0x0b); // end block
                    self.ctrl_depth -= 1;
                    self.loop_break_depths.pop();
                }
                MiStmtV3::Break => {
                    let target = *self.loop_break_depths.last().expect("typechecked in_loop");
                    let rel = self.ctrl_depth - target;
                    c.push(0x0c);
                    push_u32_leb(c, rel);
                }
                MiStmtV3::Return { value } => {
                    self.emit_return_value(c, value.as_ref(), env);
                }
            }
        }
        if restore_env {
            *env = snap;
        }
    }

    fn resolve_named_ty(&self, interface: &str, ty_name: &str) -> ResolvedWitTypeV3 {
        let full_if =
            normalize_iface_in_bundle(self.bundle, self.world_ast, interface).expect("typechecked");
        self.model.resolved_types[&(full_if, ty_name.to_string())].clone()
    }

    fn resolve_expr_ty(&self, interface: &str, ty_expr: &WitTypeExprV3) -> ResolvedWitTypeV3 {
        let full_if =
            normalize_iface_in_bundle(self.bundle, self.world_ast, interface).expect("typechecked");
        resolve_type_expr(ty_expr, &full_if, &self.model.resolved_types).expect("typechecked")
    }

    fn emit_expr(
        &mut self,
        c: &mut Vec<u8>,
        expr: &MiExprV3,
        env: &BTreeMap<String, (u32, CheckedMiType)>,
    ) -> CheckedMiType {
        match expr {
            MiExprV3::Var { name } => {
                let (loc, cty) = env[name].clone();
                emit_local_get(c, loc);
                cty
            }
            MiExprV3::ConstI32 { value } => {
                emit_i32_const(c, *value);
                CheckedMiType::I32
            }
            MiExprV3::ConstI64 { value } => {
                emit_i64_const(c, *value);
                CheckedMiType::I64
            }
            MiExprV3::ConstBool { value } => {
                emit_i32_const(c, i32::from(*value));
                CheckedMiType::I32
            }
            MiExprV3::ConstStr { value } => {
                let (ptr, len) = self.pool.intern(value.as_bytes());
                emit_pack_const_slice(c, ptr, len);
                CheckedMiType::Slice
            }
            MiExprV3::ConstBytes { bytes } => {
                let (ptr, len) = self.pool.intern(bytes);
                emit_pack_const_slice(c, ptr, len);
                CheckedMiType::Slice
            }
            MiExprV3::AddI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x6a);
                CheckedMiType::I32
            }
            MiExprV3::SubI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x6b);
                CheckedMiType::I32
            }
            MiExprV3::MulI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x6c);
                CheckedMiType::I32
            }
            MiExprV3::SafeDivI32 { lhs, rhs } | MiExprV3::SafeModI32 { lhs, rhs } => {
                let is_div = matches!(expr, MiExprV3::SafeDivI32 { .. });
                let l_loc = self.la.alloc_i32();
                let r_loc = self.la.alloc_i32();
                self.emit_expr(c, lhs, env);
                emit_local_set(c, l_loc);
                self.emit_expr(c, rhs, env);
                emit_local_tee(c, r_loc);
                c.push(0x45); // r == 0
                emit_local_get(c, l_loc);
                emit_i32_const(c, i32::MIN);
                c.push(0x46);
                emit_local_get(c, r_loc);
                emit_i32_const(c, -1);
                c.push(0x46);
                c.push(0x71);
                c.push(0x72);
                c.extend_from_slice(&[0x04, 0x7f]);
                self.ctrl_depth += 1;
                emit_i32_const(c, 0);
                c.push(0x05);
                emit_local_get(c, l_loc);
                emit_local_get(c, r_loc);
                c.push(if is_div { 0x6d } else { 0x6f }); // div_s / rem_s
                c.push(0x0b);
                self.ctrl_depth -= 1;
                CheckedMiType::I32
            }
            MiExprV3::BitAndI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x71);
                CheckedMiType::I32
            }
            MiExprV3::BitOrI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x72);
                CheckedMiType::I32
            }
            MiExprV3::BitXorI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x73);
                CheckedMiType::I32
            }
            MiExprV3::EqI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x46);
                CheckedMiType::I32
            }
            MiExprV3::NeI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x47);
                CheckedMiType::I32
            }
            MiExprV3::LtI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x48);
                CheckedMiType::I32
            }
            MiExprV3::LeI32 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x4c);
                CheckedMiType::I32
            }
            MiExprV3::AddI64 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x7c);
                CheckedMiType::I64
            }
            MiExprV3::SubI64 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x7d);
                CheckedMiType::I64
            }
            MiExprV3::MulI64 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x7e);
                CheckedMiType::I64
            }
            MiExprV3::EqI64 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x51);
                CheckedMiType::I32
            }
            MiExprV3::LtU64 { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                self.emit_expr(c, rhs, env);
                c.push(0x54);
                CheckedMiType::I32
            }
            MiExprV3::I64FromU32 { arg } => {
                self.emit_expr(c, arg, env);
                c.push(0xad);
                CheckedMiType::I64
            }
            MiExprV3::I32WrapI64 { arg } => {
                self.emit_expr(c, arg, env);
                c.push(0xa7);
                CheckedMiType::I32
            }
            MiExprV3::LogicAnd { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                emit_i32_const(c, 0);
                c.push(0x47);
                self.emit_expr(c, rhs, env);
                emit_i32_const(c, 0);
                c.push(0x47);
                c.push(0x71);
                CheckedMiType::I32
            }
            MiExprV3::LogicOr { lhs, rhs } => {
                self.emit_expr(c, lhs, env);
                emit_i32_const(c, 0);
                c.push(0x47);
                self.emit_expr(c, rhs, env);
                emit_i32_const(c, 0);
                c.push(0x47);
                c.push(0x72);
                CheckedMiType::I32
            }
            MiExprV3::LogicNot { arg } => {
                self.emit_expr(c, arg, env);
                c.push(0x45);
                CheckedMiType::I32
            }
            MiExprV3::Select {
                cond,
                when_true,
                when_false,
            } => {
                let cty = self.emit_expr(c, when_true, env);
                let _ = self.emit_expr(c, when_false, env);
                let _ = self.emit_expr(c, cond, env);
                c.push(0x1b);
                cty
            }
            MiExprV3::SliceLen { src } => {
                self.emit_expr(c, src, env);
                emit_i64_const(c, 32);
                c.push(0x88);
                c.push(0xa7);
                CheckedMiType::I32
            }
            MiExprV3::SliceByteAt { src, index } => {
                let sl = self.la.alloc_i64();
                let idx = self.la.alloc_i32();
                let len = self.la.alloc_i32();
                self.emit_expr(c, src, env);
                emit_local_set(c, sl);
                self.emit_expr(c, index, env);
                emit_local_set(c, idx);
                emit_unpack_slice_len(c, sl);
                emit_local_set(c, len);
                emit_local_get(c, idx);
                emit_i32_const(c, 0);
                c.push(0x48);
                emit_local_get(c, idx);
                emit_local_get(c, len);
                c.push(0x4e);
                c.push(0x72);
                c.extend_from_slice(&[0x04, 0x7f]);
                self.ctrl_depth += 1;
                emit_i32_const(c, -1);
                c.push(0x05);
                emit_unpack_slice_ptr(c, sl);
                emit_local_get(c, idx);
                c.push(0x6a);
                emit_i32_load8_u(c, 0);
                c.push(0x0b);
                self.ctrl_depth -= 1;
                CheckedMiType::I32
            }
            MiExprV3::SliceEq { lhs, rhs } => {
                let l = self.la.alloc_i64();
                let r = self.la.alloc_i64();
                self.emit_expr(c, lhs, env);
                emit_local_set(c, l);
                self.emit_expr(c, rhs, env);
                emit_local_set(c, r);
                emit_unpack_slice_ptr(c, l);
                emit_unpack_slice_len(c, l);
                emit_unpack_slice_ptr(c, r);
                emit_unpack_slice_len(c, r);
                emit_call(c, self.rt.fn_mem_eq);
                CheckedMiType::I32
            }
            MiExprV3::SliceContains { haystack, needle } => {
                self.emit_expr(c, haystack, env);
                self.emit_expr(c, needle, env);
                emit_call(c, self.rt.fn_contains);
                CheckedMiType::I32
            }
            MiExprV3::SliceSub { src, start, len } => {
                self.emit_expr(c, src, env);
                self.emit_expr(c, start, env);
                self.emit_expr(c, len, env);
                emit_call(c, self.rt.fn_slice_sub);
                CheckedMiType::Slice
            }
            MiExprV3::ConcatSlices { parts } => {
                let mut part_locs = Vec::with_capacity(parts.len());
                let total_len = self.la.alloc_i32();
                emit_i32_const(c, 0);
                emit_local_set(c, total_len);
                for p in parts {
                    let pl = self.la.alloc_i64();
                    self.emit_expr(c, p, env);
                    emit_local_set(c, pl);
                    emit_local_get(c, total_len);
                    emit_unpack_slice_len(c, pl);
                    c.push(0x6a);
                    emit_local_set(c, total_len);
                    part_locs.push(pl);
                }
                let out_ptr = self.la.alloc_i32();
                let cursor = self.la.alloc_i32();
                emit_i32_const(c, 0);
                emit_i32_const(c, 0);
                emit_i32_const(c, 1);
                emit_local_get(c, total_len);
                emit_call(c, self.rt.fn_realloc);
                emit_local_tee(c, out_ptr);
                emit_local_set(c, cursor);
                for pl in part_locs {
                    let plen = self.la.alloc_i32();
                    emit_unpack_slice_len(c, pl);
                    emit_local_tee(c, plen);
                    emit_i32_const(c, 0);
                    c.push(0x4a);
                    c.extend_from_slice(&[0x04, 0x40]);
                    self.ctrl_depth += 1;
                    emit_local_get(c, cursor);
                    emit_unpack_slice_ptr(c, pl);
                    emit_local_get(c, plen);
                    emit_memory_copy(c);
                    emit_local_get(c, cursor);
                    emit_local_get(c, plen);
                    c.push(0x6a);
                    emit_local_set(c, cursor);
                    c.push(0x0b);
                    self.ctrl_depth -= 1;
                }
                emit_pack_slice_from_locals(c, out_ptr, total_len);
                CheckedMiType::Slice
            }
            MiExprV3::FormatI32Dec { value } => {
                self.emit_expr(c, value, env);
                emit_call(c, self.rt.fn_fmt_i32);
                CheckedMiType::Slice
            }
            MiExprV3::FormatU64Dec { value } => {
                self.emit_expr(c, value, env);
                emit_call(c, self.rt.fn_fmt_u64);
                CheckedMiType::Slice
            }
            MiExprV3::Sha256Hex { src } => {
                self.emit_expr(c, src, env);
                emit_call(c, self.rt.fn_sha256_hex);
                CheckedMiType::Slice
            }
            MiExprV3::JsonGetStr { src, key } => {
                let (kp, kl) = self.pool.intern(key.as_bytes());
                self.emit_expr(c, src, env);
                emit_pack_const_slice(c, kp, kl);
                emit_call(c, self.rt.fn_json_str);
                CheckedMiType::Slice
            }
            MiExprV3::JsonGetI32 {
                src,
                key,
                default_value,
            } => {
                let (kp, kl) = self.pool.intern(key.as_bytes());
                self.emit_expr(c, src, env);
                emit_pack_const_slice(c, kp, kl);
                emit_i32_const(c, *default_value);
                emit_call(c, self.rt.fn_json_i32);
                CheckedMiType::I32
            }
            MiExprV3::VecNew => {
                emit_i32_const(c, 8);
                emit_call(c, self.rt.fn_vec_new);
                CheckedMiType::VecI32
            }
            MiExprV3::VecPush { vec, value } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, value, env);
                emit_call(c, self.rt.fn_vec_push);
                CheckedMiType::I32
            }
            MiExprV3::VecGet { vec, index } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, index, env);
                emit_i32_const(c, 0);
                emit_call(c, self.rt.fn_vec_get);
                CheckedMiType::I32
            }
            MiExprV3::VecSet { vec, index, value } => {
                self.emit_expr(c, vec, env);
                self.emit_expr(c, index, env);
                self.emit_expr(c, value, env);
                emit_call(c, self.rt.fn_vec_set);
                CheckedMiType::I32
            }
            MiExprV3::VecLen { vec } => {
                self.emit_expr(c, vec, env);
                emit_i32_load(c, 2, 4);
                CheckedMiType::I32
            }
            MiExprV3::VecSortAsc { vec } => {
                self.emit_expr(c, vec, env);
                emit_i32_const(c, MAX_MI_VEC_ELEMENTS as i32);
                emit_call(c, self.rt.fn_vec_sort);
                CheckedMiType::I32
            }
            MiExprV3::MapNew => {
                emit_i32_const(c, 16);
                emit_call(c, self.rt.fn_map_new);
                CheckedMiType::MapStrI32
            }
            MiExprV3::MapPut { map, key, value } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                self.emit_expr(c, value, env);
                emit_i32_const(c, 0);
                emit_call(c, self.rt.fn_map_upsert);
                CheckedMiType::I32
            }
            MiExprV3::MapAdd { map, key, delta } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                self.emit_expr(c, delta, env);
                emit_i32_const(c, 1);
                emit_call(c, self.rt.fn_map_upsert);
                CheckedMiType::I32
            }
            MiExprV3::MapGet {
                map,
                key,
                default_value,
            } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                self.emit_expr(c, default_value, env);
                emit_i32_const(c, 0);
                emit_call(c, self.rt.fn_map_lookup);
                CheckedMiType::I32
            }
            MiExprV3::MapContains { map, key } => {
                self.emit_expr(c, map, env);
                self.emit_expr(c, key, env);
                emit_i32_const(c, 0);
                emit_i32_const(c, 1);
                emit_call(c, self.rt.fn_map_lookup);
                CheckedMiType::I32
            }
            MiExprV3::MapLen { map } => {
                self.emit_expr(c, map, env);
                emit_i32_load(c, 2, 4);
                CheckedMiType::I32
            }
            MiExprV3::CallFn { name, args } => {
                for a in args {
                    self.emit_expr(c, a, env);
                }
                let (fn_idx, ret_ty) = self.rt.user_fn_indices[name].clone();
                emit_call(c, fn_idx);
                ret_ty
            }
            MiExprV3::CallWitImport {
                interface,
                func,
                args,
            } => {
                let full_if =
                    normalize_iface_in_bundle(self.bundle, self.world_ast, interface).unwrap();
                let abi = &self.model.resolved_funcs[&(full_if.clone(), func.clone())];
                let imp_fn_idx = self.rt.import_fn_indices[&(full_if, func.clone())];

                let mut arg_locs = Vec::with_capacity(args.len());
                for a in args {
                    let cty = self.emit_expr(c, a, env);
                    let al = self.la.alloc(cty.wasm_val_type());
                    emit_local_set(c, al);
                    arg_locs.push(al);
                }

                let params_tuple = abi.params_as_tuple_type();
                let arg_buf = self.la.alloc_i32();
                if params_tuple.abi_size() > 0 || abi.indirect_params {
                    emit_alloc_aligned_box(
                        c,
                        self.rt.fn_realloc,
                        params_tuple.abi_align(),
                        params_tuple.abi_size(),
                    );
                    emit_local_set(c, arg_buf);
                    for (i, &al) in arg_locs.iter().enumerate() {
                        let (off, pty) = params_tuple.tuple_item_offset(i).unwrap();
                        emit_store_checked_value_to_mem(c, pty, arg_buf, off, al);
                    }
                }

                if abi.indirect_params {
                    emit_local_get(c, arg_buf);
                } else if !abi.flat_params.is_empty() {
                    let mut flat_slots = Vec::with_capacity(abi.flat_params.len());
                    for &fty in &abi.flat_params {
                        flat_slots.push((self.la.alloc(fty.wasm_byte()), fty));
                    }
                    emit_load_mem_to_flats(c, &params_tuple, &flat_slots, arg_buf, 0);
                    for &(floc, _) in &flat_slots {
                        emit_local_get(c, floc);
                    }
                }

                if abi.indirect_results {
                    let res_ty = abi.result_type.as_ref().unwrap();
                    let ret_buf = self.la.alloc_i32();
                    emit_alloc_aligned_box(
                        c,
                        self.rt.fn_realloc,
                        res_ty.abi_align(),
                        res_ty.abi_size(),
                    );
                    emit_local_tee(c, ret_buf);
                    emit_call(c, imp_fn_idx);
                    emit_load_checked_value_from_mem(
                        c,
                        &mut self.la,
                        self.rt.fn_realloc,
                        res_ty,
                        ret_buf,
                        0,
                    );
                    CheckedMiType::from_resolved_wit(res_ty)
                } else {
                    emit_call(c, imp_fn_idx);
                    match (&abi.result_type, abi.flat_results.first().copied()) {
                        (Some(res_ty), Some(fty)) => {
                            let floc = self.la.alloc(fty.wasm_byte());
                            emit_local_set(c, floc);
                            let ret_buf = self.la.alloc_i32();
                            emit_alloc_aligned_box(
                                c,
                                self.rt.fn_realloc,
                                res_ty.abi_align(),
                                res_ty.abi_size(),
                            );
                            emit_local_set(c, ret_buf);
                            emit_store_flats_to_mem(c, res_ty, &[(floc, fty)], ret_buf, 0);
                            emit_load_checked_value_from_mem(
                                c,
                                &mut self.la,
                                self.rt.fn_realloc,
                                res_ty,
                                ret_buf,
                                0,
                            );
                            CheckedMiType::from_resolved_wit(res_ty)
                        }
                        _ => {
                            emit_i32_const(c, 0);
                            CheckedMiType::I32
                        }
                    }
                }
            }
            MiExprV3::WitEnum {
                interface,
                ty_name,
                case_name,
            } => {
                let ResolvedWitTypeV3::Enum { cases } = self.resolve_named_ty(interface, ty_name)
                else {
                    unreachable!()
                };
                let disc = cases.iter().position(|x| x == case_name).unwrap() as i32;
                emit_i32_const(c, disc);
                CheckedMiType::I32
            }
            MiExprV3::WitFlags {
                interface,
                ty_name,
                active_flags,
            } => {
                let ResolvedWitTypeV3::Flags { flags } = self.resolve_named_ty(interface, ty_name)
                else {
                    unreachable!()
                };
                let mut mask = 0u32;
                for af in active_flags {
                    let bit = flags.iter().position(|x| x == af).unwrap();
                    mask |= 1u32 << bit;
                }
                emit_i32_const(c, mask as i32);
                CheckedMiType::I32
            }
            MiExprV3::WitRecordNew {
                interface,
                ty_name,
                fields,
            } => {
                let rec_ty = self.resolve_named_ty(interface, ty_name);
                let mut eval_map = BTreeMap::new();
                for (fname, fexpr) in fields {
                    let cty = self.emit_expr(c, fexpr, env);
                    let floc = self.la.alloc(cty.wasm_val_type());
                    emit_local_set(c, floc);
                    eval_map.insert(fname.as_str(), floc);
                }
                let box_loc = self.la.alloc_i32();
                emit_alloc_aligned_box(
                    c,
                    self.rt.fn_realloc,
                    rec_ty.abi_align(),
                    rec_ty.abi_size(),
                );
                emit_local_set(c, box_loc);
                let ResolvedWitTypeV3::Record {
                    fields: ref rfields,
                } = rec_ty
                else {
                    unreachable!()
                };
                let mut off = 0u32;
                for (rf_name, rf_ty) in rfields {
                    off = align_up_u32(off, rf_ty.abi_align());
                    let floc = eval_map[rf_name.as_str()];
                    emit_store_checked_value_to_mem(c, rf_ty, box_loc, off, floc);
                    off += rf_ty.abi_size();
                }
                emit_local_get(c, box_loc);
                CheckedMiType::WitBox(rec_ty)
            }
            MiExprV3::WitRecordGet {
                interface,
                ty_name,
                record,
                field,
            } => {
                let rec_ty = self.resolve_named_ty(interface, ty_name);
                let _ = self.emit_expr(c, record, env);
                let rloc = self.la.alloc_i32();
                emit_local_set(c, rloc);
                let (off, fty) = rec_ty.record_field_offset(field).unwrap();
                let out_ty = CheckedMiType::from_resolved_wit(fty);
                emit_load_checked_value_from_mem(
                    c,
                    &mut self.la,
                    self.rt.fn_realloc,
                    fty,
                    rloc,
                    off,
                );
                out_ty
            }
            MiExprV3::WitTupleNew {
                interface,
                elem_types,
                items,
            } => {
                let ritems: Vec<ResolvedWitTypeV3> = elem_types
                    .iter()
                    .map(|t| self.resolve_expr_ty(interface, t))
                    .collect();
                let mut ilocs = Vec::with_capacity(items.len());
                for it in items {
                    let cty = self.emit_expr(c, it, env);
                    let il = self.la.alloc(cty.wasm_val_type());
                    emit_local_set(c, il);
                    ilocs.push(il);
                }
                let tup_ty = ResolvedWitTypeV3::Tuple(ritems);
                let box_loc = self.la.alloc_i32();
                emit_alloc_aligned_box(
                    c,
                    self.rt.fn_realloc,
                    tup_ty.abi_align(),
                    tup_ty.abi_size(),
                );
                emit_local_set(c, box_loc);
                for (i, &il) in ilocs.iter().enumerate() {
                    let (off, ity) = tup_ty.tuple_item_offset(i).unwrap();
                    emit_store_checked_value_to_mem(c, ity, box_loc, off, il);
                }
                emit_local_get(c, box_loc);
                CheckedMiType::WitBox(tup_ty)
            }
            MiExprV3::WitTupleGet {
                interface,
                elem_types,
                tuple,
                index,
            } => {
                let ritems: Vec<ResolvedWitTypeV3> = elem_types
                    .iter()
                    .map(|t| self.resolve_expr_ty(interface, t))
                    .collect();
                let tup_ty = ResolvedWitTypeV3::Tuple(ritems);
                let _ = self.emit_expr(c, tuple, env);
                let tloc = self.la.alloc_i32();
                emit_local_set(c, tloc);
                let (off, ity) = tup_ty.tuple_item_offset(*index as usize).unwrap();
                let out_ty = CheckedMiType::from_resolved_wit(ity);
                emit_load_checked_value_from_mem(
                    c,
                    &mut self.la,
                    self.rt.fn_realloc,
                    ity,
                    tloc,
                    off,
                );
                out_ty
            }
            MiExprV3::WitOptionNone {
                interface,
                inner_ty,
            } => {
                let rinner = self.resolve_expr_ty(interface, inner_ty);
                let opt_ty = ResolvedWitTypeV3::Option(Box::new(rinner));
                let box_loc = self.la.alloc_i32();
                emit_alloc_aligned_box(
                    c,
                    self.rt.fn_realloc,
                    opt_ty.abi_align(),
                    opt_ty.abi_size(),
                );
                emit_local_tee(c, box_loc);
                emit_i32_const(c, 0);
                emit_i32_const(c, opt_ty.abi_size() as i32);
                emit_memory_fill(c);
                emit_local_get(c, box_loc);
                CheckedMiType::WitBox(opt_ty)
            }
            MiExprV3::WitOptionSome {
                interface,
                inner_ty,
                value,
            } => {
                let rinner = self.resolve_expr_ty(interface, inner_ty);
                let cty = self.emit_expr(c, value, env);
                let vloc = self.la.alloc(cty.wasm_val_type());
                emit_local_set(c, vloc);
                let opt_ty = ResolvedWitTypeV3::Option(Box::new(rinner.clone()));
                let (_, poff) = opt_ty.variant_payload_offset();
                let box_loc = self.la.alloc_i32();
                emit_alloc_aligned_box(
                    c,
                    self.rt.fn_realloc,
                    opt_ty.abi_align(),
                    opt_ty.abi_size(),
                );
                emit_local_set(c, box_loc);
                emit_local_get(c, box_loc);
                emit_i32_const(c, 1);
                emit_i32_store8(c, 0);
                emit_store_checked_value_to_mem(c, &rinner, box_loc, poff, vloc);
                emit_local_get(c, box_loc);
                CheckedMiType::WitBox(opt_ty)
            }
            MiExprV3::WitOptionIsSome { option, .. } => {
                self.emit_expr(c, option, env);
                emit_i32_load8_u(c, 0);
                emit_i32_const(c, 0);
                c.push(0x47);
                CheckedMiType::I32
            }
            MiExprV3::WitOptionUnwrap {
                interface,
                inner_ty,
                option,
            } => {
                let rinner = self.resolve_expr_ty(interface, inner_ty);
                let opt_ty = ResolvedWitTypeV3::Option(Box::new(rinner.clone()));
                let (_, poff) = opt_ty.variant_payload_offset();
                self.emit_expr(c, option, env);
                let oloc = self.la.alloc_i32();
                emit_local_set(c, oloc);
                emit_load_checked_value_from_mem(
                    c,
                    &mut self.la,
                    self.rt.fn_realloc,
                    &rinner,
                    oloc,
                    poff,
                );
                CheckedMiType::from_resolved_wit(&rinner)
            }
            MiExprV3::WitResultOk {
                interface,
                result_ty,
                value,
            }
            | MiExprV3::WitResultErr {
                interface,
                result_ty,
                value,
            } => {
                let is_ok = matches!(expr, MiExprV3::WitResultOk { .. });
                let rres = self.resolve_expr_ty(interface, result_ty);
                let (_, poff) = rres.variant_payload_offset();
                let ResolvedWitTypeV3::Result { ref ok, ref err } = rres else {
                    unreachable!()
                };
                let bty = if is_ok { ok.as_deref() } else { err.as_deref() };
                let vloc = value.as_ref().map(|ve| {
                    let cty = self.emit_expr(c, ve, env);
                    let vl = self.la.alloc(cty.wasm_val_type());
                    emit_local_set(c, vl);
                    vl
                });
                let box_loc = self.la.alloc_i32();
                emit_alloc_aligned_box(c, self.rt.fn_realloc, rres.abi_align(), rres.abi_size());
                emit_local_tee(c, box_loc);
                emit_i32_const(c, 0);
                emit_i32_const(c, rres.abi_size() as i32);
                emit_memory_fill(c);
                emit_local_get(c, box_loc);
                emit_i32_const(c, if is_ok { 0 } else { 1 });
                emit_i32_store8(c, 0);
                if let (Some(bt), Some(vl)) = (bty, vloc) {
                    emit_store_checked_value_to_mem(c, bt, box_loc, poff, vl);
                }
                emit_local_get(c, box_loc);
                CheckedMiType::WitBox(rres)
            }
            MiExprV3::WitResultIsOk { result, .. } => {
                self.emit_expr(c, result, env);
                emit_i32_load8_u(c, 0);
                c.push(0x45); // disc == 0
                CheckedMiType::I32
            }
            MiExprV3::WitResultUnwrapOk {
                interface,
                result_ty,
                result,
            }
            | MiExprV3::WitResultUnwrapErr {
                interface,
                result_ty,
                result,
            } => {
                let is_ok = matches!(expr, MiExprV3::WitResultUnwrapOk { .. });
                let rres = self.resolve_expr_ty(interface, result_ty);
                let (_, poff) = rres.variant_payload_offset();
                let ResolvedWitTypeV3::Result { ref ok, ref err } = rres else {
                    unreachable!()
                };
                let bty = if is_ok { ok.as_deref() } else { err.as_deref() };
                self.emit_expr(c, result, env);
                let rloc = self.la.alloc_i32();
                emit_local_set(c, rloc);
                if let Some(bt) = bty {
                    emit_load_checked_value_from_mem(
                        c,
                        &mut self.la,
                        self.rt.fn_realloc,
                        bt,
                        rloc,
                        poff,
                    );
                    CheckedMiType::from_resolved_wit(bt)
                } else {
                    emit_i32_const(c, 0);
                    CheckedMiType::I32
                }
            }
            MiExprV3::WitVariantNew {
                interface,
                ty_name,
                case_name,
                payload,
            } => {
                let vty = self.resolve_named_ty(interface, ty_name);
                let (ds, poff) = vty.variant_payload_offset();
                let ResolvedWitTypeV3::Variant { ref cases } = vty else {
                    unreachable!()
                };
                let (cidx, (_, cpayload)) = cases
                    .iter()
                    .enumerate()
                    .find(|(_, (cn, _))| cn == case_name)
                    .unwrap();
                let ploc = payload.as_ref().map(|pe| {
                    let cty = self.emit_expr(c, pe, env);
                    let pl = self.la.alloc(cty.wasm_val_type());
                    emit_local_set(c, pl);
                    pl
                });
                let box_loc = self.la.alloc_i32();
                emit_alloc_aligned_box(c, self.rt.fn_realloc, vty.abi_align(), vty.abi_size());
                emit_local_tee(c, box_loc);
                emit_i32_const(c, 0);
                emit_i32_const(c, vty.abi_size() as i32);
                emit_memory_fill(c);
                let dloc = self.la.alloc_i32();
                emit_i32_const(c, cidx as i32);
                emit_local_set(c, dloc);
                emit_store_discriminant(c, box_loc, 0, ds, dloc);
                if let (Some(pty), Some(pl)) = (cpayload.as_ref(), ploc) {
                    emit_store_checked_value_to_mem(c, pty, box_loc, poff, pl);
                }
                emit_local_get(c, box_loc);
                CheckedMiType::WitBox(vty)
            }
            MiExprV3::WitVariantIsCase {
                interface,
                ty_name,
                variant,
                case_name,
            } => {
                let vty = self.resolve_named_ty(interface, ty_name);
                let (ds, _) = vty.variant_payload_offset();
                let ResolvedWitTypeV3::Variant { ref cases } = vty else {
                    unreachable!()
                };
                let cidx = cases.iter().position(|(cn, _)| cn == case_name).unwrap();
                self.emit_expr(c, variant, env);
                let vloc = self.la.alloc_i32();
                emit_local_set(c, vloc);
                emit_load_discriminant(c, vloc, 0, ds);
                emit_i32_const(c, cidx as i32);
                c.push(0x46);
                CheckedMiType::I32
            }
            MiExprV3::WitVariantPayload {
                interface,
                ty_name,
                variant,
                case_name,
            } => {
                let vty = self.resolve_named_ty(interface, ty_name);
                let (_, poff) = vty.variant_payload_offset();
                let ResolvedWitTypeV3::Variant { ref cases } = vty else {
                    unreachable!()
                };
                let (_, cpayload) = cases.iter().find(|(cn, _)| cn == case_name).unwrap();
                let pty = cpayload.as_ref().unwrap();
                self.emit_expr(c, variant, env);
                let vloc = self.la.alloc_i32();
                emit_local_set(c, vloc);
                emit_load_checked_value_from_mem(
                    c,
                    &mut self.la,
                    self.rt.fn_realloc,
                    pty,
                    vloc,
                    poff,
                );
                CheckedMiType::from_resolved_wit(pty)
            }
            MiExprV3::WitListNew { interface, elem_ty } => {
                let relem = self.resolve_expr_ty(interface, elem_ty);
                emit_i32_const(c, relem.abi_size() as i32);
                emit_i32_const(c, relem.abi_align() as i32);
                emit_call(c, self.rt.fn_wit_list_new);
                CheckedMiType::WitBox(ResolvedWitTypeV3::List(Box::new(relem)))
            }
            MiExprV3::WitListPush {
                interface,
                elem_ty,
                list,
                item,
            } => {
                let relem = self.resolve_expr_ty(interface, elem_ty);
                self.emit_expr(c, list, env);
                let lloc = self.la.alloc_i32();
                emit_local_set(c, lloc);
                let icty = self.emit_expr(c, item, env);
                let iloc = self.la.alloc(icty.wasm_val_type());
                emit_local_set(c, iloc);
                let item_box = self.la.alloc_i32();
                emit_alloc_aligned_box(c, self.rt.fn_realloc, relem.abi_align(), relem.abi_size());
                emit_local_set(c, item_box);
                emit_store_checked_value_to_mem(c, &relem, item_box, 0, iloc);
                emit_local_get(c, lloc);
                emit_local_get(c, item_box);
                emit_i32_const(c, relem.abi_size() as i32);
                emit_i32_const(c, relem.abi_align() as i32);
                emit_call(c, self.rt.fn_wit_list_push);
                CheckedMiType::I32
            }
            MiExprV3::WitListLen { list } => {
                self.emit_expr(c, list, env);
                emit_i32_load(c, 2, 4);
                CheckedMiType::I32
            }
            MiExprV3::WitListGet {
                interface,
                elem_ty,
                list,
                index,
            } => {
                let relem = self.resolve_expr_ty(interface, elem_ty);
                self.emit_expr(c, list, env);
                let lloc = self.la.alloc_i32();
                emit_local_set(c, lloc);
                self.emit_expr(c, index, env);
                let idx_loc = self.la.alloc_i32();
                emit_local_set(c, idx_loc);
                let elem_ptr = self.la.alloc_i32();
                emit_local_get(c, lloc);
                emit_i32_load(c, 2, 0); // data_ptr
                emit_local_get(c, idx_loc);
                emit_i32_const(c, relem.abi_size() as i32);
                c.push(0x6c);
                c.push(0x6a);
                emit_local_set(c, elem_ptr);
                emit_load_checked_value_from_mem(
                    c,
                    &mut self.la,
                    self.rt.fn_realloc,
                    &relem,
                    elem_ptr,
                    0,
                );
                CheckedMiType::from_resolved_wit(&relem)
            }
        }
    }
}

fn intern_core_sig(sigs: &mut Vec<(Vec<u8>, Vec<u8>)>, params: Vec<u8>, results: Vec<u8>) -> u32 {
    if let Some(pos) = sigs.iter().position(|(p, r)| p == &params && r == &results) {
        return pos as u32;
    }
    let idx = sigs.len() as u32;
    sigs.push((params, results));
    idx
}

fn flat_vec_to_core_bytes(v: &[FlatValType]) -> Vec<u8> {
    v.iter().map(|f| f.wasm_byte()).collect()
}

fn compile_multi_interface_core_module(
    prog: &MultiInterfaceProgramIrV3,
    bundle: &WitPackageBundleV3,
    world_ast: &WitWorldAstV3,
    model: &ResolvedWorldModelV3,
) -> Result<(Vec<u8>, u32), PolicyError> {
    let mut pool = MiStaticPool::new();
    let mut k_bytes = Vec::with_capacity(256);
    for kw in SHA256_K_CONSTS {
        k_bytes.extend_from_slice(&kw.to_le_bytes());
    }
    let (k_table_addr, _) = pool.intern(&k_bytes);
    let (hex_chars_addr, _) = pool.intern(b"0123456789abcdef");

    // 1. Collect all imported functions across `model.callable_imports` in declaration order.
    let mut core_sigs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut core_imports: Vec<(String, String, u32)> = Vec::new();
    let mut import_fn_indices: BTreeMap<(String, String), u32> = BTreeMap::new();

    for imp_if in &model.callable_imports {
        let iface = &bundle.interfaces[imp_if];
        for fd in &iface.funcs {
            let abi = &model.resolved_funcs[&(imp_if.clone(), fd.name.clone())];
            let sig_idx = intern_core_sig(
                &mut core_sigs,
                flat_vec_to_core_bytes(&abi.core_import_params),
                flat_vec_to_core_bytes(&abi.core_import_results),
            );
            let fn_idx = core_imports.len() as u32;
            core_imports.push((imp_if.clone(), fd.name.clone(), sig_idx));
            import_fn_indices.insert((imp_if.clone(), fd.name.clone()), fn_idx);
        }
    }

    let fn_base = core_imports.len() as u32;
    let fn_realloc = fn_base;
    let fn_mem_eq = fn_base + 1;
    let fn_contains = fn_base + 2;
    let fn_slice_sub = fn_base + 3;
    let fn_fmt_i32 = fn_base + 4;
    let fn_fmt_u64 = fn_base + 5;
    let fn_sha256_hex = fn_base + 6;
    let fn_json_find = fn_base + 7;
    let fn_json_str = fn_base + 8;
    let fn_json_i32 = fn_base + 9;
    let fn_vec_new = fn_base + 10;
    let fn_vec_push = fn_base + 11;
    let fn_vec_get = fn_base + 12;
    let fn_vec_set = fn_base + 13;
    let fn_vec_sort = fn_base + 14;
    let fn_fnv1a = fn_base + 15;
    let fn_map_new = fn_base + 16;
    let fn_map_rehash = fn_base + 17;
    let fn_map_upsert = fn_base + 18;
    let fn_map_lookup = fn_base + 19;
    let fn_wit_list_new = fn_base + 20;
    let fn_wit_list_push = fn_base + 21;

    let mut defined_sig_indices: Vec<u32> = Vec::new();
    for (p, r) in [
        (vec![0x7f, 0x7f, 0x7f, 0x7f], vec![0x7f]), // 0: cabi_realloc
        (vec![0x7f, 0x7f, 0x7f, 0x7f], vec![0x7f]), // 1: mem_eq
        (vec![0x7e, 0x7e], vec![0x7f]),             // 2: contains_slice
        (vec![0x7e, 0x7f, 0x7f], vec![0x7e]),       // 3: slice_sub_len
        (vec![0x7f], vec![0x7e]),                   // 4: format_i32
        (vec![0x7e], vec![0x7e]),                   // 5: format_u64
        (vec![0x7e], vec![0x7e]),                   // 6: sha256_hex
        (vec![0x7f, 0x7f, 0x7f, 0x7f], vec![0x7f]), // 7: json_find
        (vec![0x7e, 0x7e], vec![0x7e]),             // 8: json_get_str
        (vec![0x7e, 0x7e, 0x7f], vec![0x7f]),       // 9: json_get_i32
        (vec![0x7f], vec![0x7f]),                   // 10: vec_new
        (vec![0x7f, 0x7f], vec![0x7f]),             // 11: vec_push
        (vec![0x7f, 0x7f, 0x7f], vec![0x7f]),       // 12: vec_get
        (vec![0x7f, 0x7f, 0x7f], vec![0x7f]),       // 13: vec_set
        (vec![0x7f, 0x7f], vec![0x7f]),             // 14: vec_sort
        (vec![0x7f, 0x7f], vec![0x7f]),             // 15: fnv1a
        (vec![0x7f], vec![0x7f]),                   // 16: map_new
        (vec![0x7f], Vec::new()),                   // 17: map_rehash
        (vec![0x7f, 0x7e, 0x7f, 0x7f], vec![0x7f]), // 18: map_upsert
        (vec![0x7f, 0x7e, 0x7f, 0x7f], vec![0x7f]), // 19: map_lookup
        (vec![0x7f, 0x7f], vec![0x7f]),             // 20: wit_list_new
        (vec![0x7f, 0x7f, 0x7f, 0x7f], vec![0x7f]), // 21: wit_list_push
    ] {
        defined_sig_indices.push(intern_core_sig(&mut core_sigs, p, r));
    }

    let mut user_fn_indices: BTreeMap<String, (u32, CheckedMiType)> = BTreeMap::new();
    let mut user_resolved_sigs: Vec<(Vec<CheckedMiType>, CheckedMiType)> =
        Vec::with_capacity(prog.functions.len());

    for (idx, f) in prog.functions.iter().enumerate() {
        let mut ptys = Vec::with_capacity(f.params.len());
        let mut pwasm = Vec::with_capacity(f.params.len());
        for p in &f.params {
            let cty = resolve_mi_valtype(&p.ty, bundle, world_ast, model)?;
            pwasm.push(cty.wasm_val_type());
            ptys.push(cty);
        }
        let rty = resolve_mi_valtype(&f.return_type, bundle, world_ast, model)?;
        let sig_idx = intern_core_sig(&mut core_sigs, pwasm, vec![rty.wasm_val_type()]);
        defined_sig_indices.push(sig_idx);
        let fn_idx = fn_base + 22 + (idx as u32);
        user_fn_indices.insert(f.name.clone(), (fn_idx, rty.clone()));
        user_resolved_sigs.push((ptys, rty));
    }

    let rt = MiRuntimeFns {
        fn_realloc,
        fn_mem_eq,
        fn_contains,
        fn_slice_sub,
        fn_fmt_i32,
        fn_fmt_u64,
        fn_sha256_hex,
        fn_json_str,
        fn_json_i32,
        fn_vec_new,
        fn_vec_push,
        fn_vec_get,
        fn_vec_set,
        fn_vec_sort,
        fn_map_new,
        fn_map_upsert,
        fn_map_lookup,
        fn_wit_list_new,
        fn_wit_list_push,
        import_fn_indices,
        user_fn_indices,
    };

    // Compile user functions (note: compile user + export bodies BEFORE building cabi_post bodies
    // so `pool.arena_base()` includes all interned string/byte/JSON constants!).
    let mut user_bodies: Vec<Vec<u8>> = Vec::with_capacity(prog.functions.len());
    for (f, (ptys, _)) in prog.functions.iter().zip(user_resolved_sigs.iter()) {
        let pwasm: Vec<u8> = ptys.iter().map(CheckedMiType::wasm_val_type).collect();
        let mut cg = MiFnCodegen {
            bundle,
            world_ast,
            model,
            rt: &rt,
            pool: &mut pool,
            la: LocalAlloc::new(&pwasm),
            ret_target: MiReturnTarget::UserFn,
            loop_break_depths: Vec::new(),
            ctrl_depth: 0,
        };
        let mut env = BTreeMap::new();
        for (i, (p, pty)) in f.params.iter().zip(ptys.iter()).enumerate() {
            env.insert(p.name.clone(), (i as u32, pty.clone()));
        }
        let mut insns = Vec::new();
        cg.emit_block(&mut insns, &f.body, &mut env, true);
        insns.push(0x00); // unreachable after guaranteed return
        user_bodies.push(cg.la.finish_body(&insns));
    }

    // Index export implementations by normalized `(iface_full_name, func_name)`.
    let mut export_impl_map: BTreeMap<(String, String), &MiExportFuncImplV3> = BTreeMap::new();
    for exp_impl in &prog.exports {
        let full_if = normalize_iface_in_bundle(bundle, world_ast, &exp_impl.interface)?;
        export_impl_map.insert((full_if, exp_impl.func.clone()), exp_impl);
    }

    let mut export_entries: Vec<(String, u32, Vec<u8>, String, u32, Vec<FlatValType>)> = Vec::new();
    let mut next_fn_idx = fn_base + 22 + (prog.functions.len() as u32);

    for exp_if in &model.exports {
        let iface = &bundle.interfaces[exp_if];
        for fd in &iface.funcs {
            let key = (exp_if.clone(), fd.name.clone());
            let exp_impl = export_impl_map[&key];
            let abi = &model.resolved_funcs[&key];
            let core_params = flat_vec_to_core_bytes(&abi.core_export_params);
            let core_results = flat_vec_to_core_bytes(&abi.core_export_results);

            let exp_sig_idx =
                intern_core_sig(&mut core_sigs, core_params.clone(), core_results.clone());
            defined_sig_indices.push(exp_sig_idx);
            let exp_fn_idx = next_fn_idx;
            next_fn_idx += 1;

            let post_sig_idx = intern_core_sig(&mut core_sigs, core_results, Vec::new());
            defined_sig_indices.push(post_sig_idx);
            let post_fn_idx = next_fn_idx;
            next_fn_idx += 1;

            let ret_target = match (&abi.result_type, abi.indirect_results) {
                (None, _) => MiReturnTarget::ExportVoid,
                (Some(rty), true) => MiReturnTarget::ExportIndirect {
                    res_ty: rty.clone(),
                },
                (Some(rty), false) => match abi.flat_results.first().copied() {
                    Some(fty) => MiReturnTarget::ExportDirect {
                        res_ty: rty.clone(),
                        flat_ty: fty,
                    },
                    None => MiReturnTarget::ExportVoid,
                },
            };

            let mut cg = MiFnCodegen {
                bundle,
                world_ast,
                model,
                rt: &rt,
                pool: &mut pool,
                la: LocalAlloc::new(&core_params),
                ret_target,
                loop_break_depths: Vec::new(),
                ctrl_depth: 0,
            };

            let mut insns = Vec::new();
            let mut env = BTreeMap::new();
            let params_tuple = abi.params_as_tuple_type();

            if abi.indirect_params {
                // Param 0 is `arg_ptr: i32` pointing directly to `params_tuple` in linear memory!
                for (i, (pname, pty)) in abi.param_types.iter().enumerate() {
                    let (off, _) = params_tuple.tuple_item_offset(i).unwrap();
                    emit_load_checked_value_from_mem(
                        &mut insns,
                        &mut cg.la,
                        rt.fn_realloc,
                        pty,
                        0,
                        off,
                    );
                    let cty = CheckedMiType::from_resolved_wit(pty);
                    let ploc = cg.la.alloc(cty.wasm_val_type());
                    emit_local_set(&mut insns, ploc);
                    env.insert(pname.clone(), (ploc, cty));
                }
            } else if !abi.param_types.is_empty() {
                let frame_ptr = cg.la.alloc_i32();
                emit_alloc_aligned_box(
                    &mut insns,
                    rt.fn_realloc,
                    params_tuple.abi_align(),
                    params_tuple.abi_size(),
                );
                emit_local_set(&mut insns, frame_ptr);
                let flat_slots: Vec<(u32, FlatValType)> = abi
                    .flat_params
                    .iter()
                    .enumerate()
                    .map(|(idx, &fty)| (idx as u32, fty))
                    .collect();
                emit_store_flats_to_mem(&mut insns, &params_tuple, &flat_slots, frame_ptr, 0);
                for (i, (pname, pty)) in abi.param_types.iter().enumerate() {
                    let (off, _) = params_tuple.tuple_item_offset(i).unwrap();
                    emit_load_checked_value_from_mem(
                        &mut insns,
                        &mut cg.la,
                        rt.fn_realloc,
                        pty,
                        frame_ptr,
                        off,
                    );
                    let cty = CheckedMiType::from_resolved_wit(pty);
                    let ploc = cg.la.alloc(cty.wasm_val_type());
                    emit_local_set(&mut insns, ploc);
                    env.insert(pname.clone(), (ploc, cty));
                }
            }

            cg.emit_block(&mut insns, &exp_impl.body, &mut env, false);
            if let Some(ref re) = exp_impl.return_expr {
                cg.emit_return_value(&mut insns, Some(re), &env);
            } else if abi.result_type.is_some() {
                insns.push(0x00); // unreachable after guaranteed return
            }

            let exp_body = cg.la.finish_body(&insns);
            let exp_name = format!("{exp_if}#{}", fd.name);
            let post_name = format!("cabi_post_{exp_name}");
            export_entries.push((
                exp_name,
                exp_fn_idx,
                exp_body,
                post_name,
                post_fn_idx,
                abi.core_export_results.clone(),
            ));
        }
    }

    let arena_base = pool.arena_base();
    let initial_bytes = (prog.initial_memory_pages * 65_536) as i32;
    if arena_base >= initial_bytes - 4096 {
        return Err(PolicyError::new(
            "static-data-exceeds-initial-memory",
            "static constants exceed initial_memory_pages arena budget",
        ));
    }

    // Assemble Core WebAssembly Module (`\0asm\x01\0\0\0`)
    let mut core = Vec::with_capacity(6144 + pool.buf.len());
    core.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    // Section 0x01: Type
    let mut ty_sec = Vec::new();
    push_u32_leb(&mut ty_sec, core_sigs.len() as u32);
    for (ptys, rtys) in &core_sigs {
        ty_sec.push(0x60);
        push_u32_leb(&mut ty_sec, ptys.len() as u32);
        ty_sec.extend_from_slice(ptys);
        push_u32_leb(&mut ty_sec, rtys.len() as u32);
        ty_sec.extend_from_slice(rtys);
    }
    push_section(&mut core, 0x01, &ty_sec);

    // Section 0x02: Import (if any callable imports exist)
    if !core_imports.is_empty() {
        let mut imp_sec = Vec::new();
        push_u32_leb(&mut imp_sec, core_imports.len() as u32);
        for (mod_name, field_name, sig_idx) in &core_imports {
            push_name(&mut imp_sec, mod_name);
            push_name(&mut imp_sec, field_name);
            imp_sec.push(0x00);
            push_u32_leb(&mut imp_sec, *sig_idx);
        }
        push_section(&mut core, 0x02, &imp_sec);
    }

    // Section 0x03: Function
    let mut fn_sec = Vec::new();
    push_u32_leb(&mut fn_sec, defined_sig_indices.len() as u32);
    for &sig_idx in &defined_sig_indices {
        push_u32_leb(&mut fn_sec, sig_idx);
    }
    push_section(&mut core, 0x03, &fn_sec);

    // Section 0x05: Memory (initial..=max)
    let mut mem_sec = vec![0x01, 0x01];
    push_u32_leb(&mut mem_sec, prog.initial_memory_pages);
    push_u32_leb(&mut mem_sec, prog.max_memory_pages);
    push_section(&mut core, 0x05, &mem_sec);

    // Section 0x06: Global 0 = mut i32 $bump = arena_base
    let mut glob_sec = vec![0x01, 0x7f, 0x01];
    emit_i32_const(&mut glob_sec, arena_base);
    glob_sec.push(0x0b);
    push_section(&mut core, 0x06, &glob_sec);

    // Section 0x07: Export ("memory", "cabi_realloc", and all "<iface>#<func>" + "cabi_post_...")
    let mut exp_sec = Vec::new();
    push_u32_leb(&mut exp_sec, (2 + export_entries.len() * 2) as u32);
    push_name(&mut exp_sec, "memory");
    exp_sec.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp_sec, "cabi_realloc");
    exp_sec.push(0x00);
    push_u32_leb(&mut exp_sec, fn_realloc);
    for (exp_name, exp_idx, _, post_name, post_idx, _) in &export_entries {
        push_name(&mut exp_sec, exp_name);
        exp_sec.push(0x00);
        push_u32_leb(&mut exp_sec, *exp_idx);
        push_name(&mut exp_sec, post_name);
        exp_sec.push(0x00);
        push_u32_leb(&mut exp_sec, *post_idx);
    }
    push_section(&mut core, 0x07, &exp_sec);

    // Section 0x0a: Code
    let mut code_sec = Vec::new();
    push_u32_leb(&mut code_sec, defined_sig_indices.len() as u32);
    code_sec.extend_from_slice(&build_growable_cabi_realloc_body());
    code_sec.extend_from_slice(&build_mem_eq_body());
    code_sec.extend_from_slice(&build_contains_slice_v3_body(fn_mem_eq));
    code_sec.extend_from_slice(&build_slice_sub_len_v3_body());
    code_sec.extend_from_slice(&build_format_i32_v3_body(fn_realloc));
    code_sec.extend_from_slice(&build_format_u64_v3_body(fn_realloc));
    code_sec.extend_from_slice(&build_sha256_hex_v3_body(
        fn_realloc,
        k_table_addr,
        hex_chars_addr,
    ));
    code_sec.extend_from_slice(&build_json_find_key_body(fn_mem_eq));
    code_sec.extend_from_slice(&build_json_get_str_v3_body(fn_json_find));
    code_sec.extend_from_slice(&build_json_get_i32_v3_body(fn_json_find));
    code_sec.extend_from_slice(&build_vec_new_body(fn_realloc));
    code_sec.extend_from_slice(&build_vec_push_body(fn_realloc));
    code_sec.extend_from_slice(&build_vec_get_body());
    code_sec.extend_from_slice(&build_vec_set_body());
    code_sec.extend_from_slice(&build_vec_sort_asc_body());
    code_sec.extend_from_slice(&build_fnv1a_slice_body());
    code_sec.extend_from_slice(&build_map_new_body(fn_realloc));
    code_sec.extend_from_slice(&build_map_rehash_body(fn_realloc));
    code_sec.extend_from_slice(&build_map_upsert_body(
        fn_realloc,
        fn_fnv1a,
        fn_mem_eq,
        fn_map_rehash,
    ));
    code_sec.extend_from_slice(&build_map_lookup_body(fn_fnv1a, fn_mem_eq));
    code_sec.extend_from_slice(&build_wit_list_new_body(fn_realloc));
    code_sec.extend_from_slice(&build_wit_list_push_body(fn_realloc));
    for ub in &user_bodies {
        code_sec.extend_from_slice(ub);
    }
    for (_, _, exp_body, _, _, res_flats) in &export_entries {
        code_sec.extend_from_slice(exp_body);
        code_sec.extend_from_slice(&build_cabi_post_export_body(res_flats, arena_base));
    }
    push_section(&mut core, 0x0a, &code_sec);

    // Section 0x0b: Data
    let mut data_sec = vec![0x01, 0x00];
    emit_i32_const(&mut data_sec, MI_STATIC_DATA_BASE);
    data_sec.push(0x0b);
    push_u32_leb(&mut data_sec, pool.buf.len() as u32);
    data_sec.extend_from_slice(&pool.buf);
    push_section(&mut core, 0x0b, &data_sec);

    Ok((core, pool.buf.len() as u32))
}

// ============================================================================
// 5. General W3C Component Model Binary Assembler (`\0asm\x0d\0\x01\0`)
// ============================================================================

use crate::canonical_codegen::{push_component_extern_name, push_i64_leb};

#[derive(Clone, Copy)]
enum CompValTypeRef {
    Prim(u8),
    TypeIdx(u32),
}

impl CompValTypeRef {
    fn push_into(self, buf: &mut Vec<u8>) {
        match self {
            Self::Prim(b) => buf.push(b),
            Self::TypeIdx(idx) => push_i64_leb(buf, i64::from(idx)),
        }
    }
}

const fn prim_to_comp_valtype_byte(p: WitPrimV3) -> u8 {
    match p {
        WitPrimV3::Bool => 0x7f,
        WitPrimV3::S8 => 0x7e,
        WitPrimV3::U8 => 0x7d,
        WitPrimV3::S16 => 0x7c,
        WitPrimV3::U16 => 0x7b,
        WitPrimV3::S32 => 0x7a,
        WitPrimV3::U32 => 0x79,
        WitPrimV3::S64 => 0x78,
        WitPrimV3::U64 => 0x77,
        WitPrimV3::Char => 0x74,
        WitPrimV3::String => 0x73,
    }
}

fn encode_comp_val_type<F>(
    expr: &WitTypeExprV3,
    named_types: &BTreeMap<String, u32>,
    emit_def_type: &mut F,
) -> CompValTypeRef
where
    F: FnMut(Vec<u8>) -> u32,
{
    match expr {
        WitTypeExprV3::Prim { prim } => CompValTypeRef::Prim(prim_to_comp_valtype_byte(*prim)),
        WitTypeExprV3::Named { name } => CompValTypeRef::TypeIdx(named_types[name]),
        WitTypeExprV3::List { elem } => {
            let ev = encode_comp_val_type(elem, named_types, emit_def_type);
            let mut d = vec![0x70];
            ev.push_into(&mut d);
            CompValTypeRef::TypeIdx(emit_def_type(d))
        }
        WitTypeExprV3::Option { inner } => {
            let iv = encode_comp_val_type(inner, named_types, emit_def_type);
            let mut d = vec![0x6b];
            iv.push_into(&mut d);
            CompValTypeRef::TypeIdx(emit_def_type(d))
        }
        WitTypeExprV3::Result { ok, err } => {
            let ok_v = ok
                .as_deref()
                .map(|t| encode_comp_val_type(t, named_types, emit_def_type));
            let err_v = err
                .as_deref()
                .map(|t| encode_comp_val_type(t, named_types, emit_def_type));
            let mut d = vec![0x6a];
            match ok_v {
                Some(v) => {
                    d.push(0x01);
                    v.push_into(&mut d);
                }
                None => d.push(0x00),
            }
            match err_v {
                Some(v) => {
                    d.push(0x01);
                    v.push_into(&mut d);
                }
                None => d.push(0x00),
            }
            CompValTypeRef::TypeIdx(emit_def_type(d))
        }
        WitTypeExprV3::Tuple { items } => {
            let ivs: Vec<CompValTypeRef> = items
                .iter()
                .map(|it| encode_comp_val_type(it, named_types, emit_def_type))
                .collect();
            let mut d = vec![0x6f];
            push_u32_leb(&mut d, ivs.len() as u32);
            for iv in ivs {
                iv.push_into(&mut d);
            }
            CompValTypeRef::TypeIdx(emit_def_type(d))
        }
    }
}

fn encode_comp_type_def_kind<F>(
    kind: &WitTypeDefKindV3,
    named_types: &BTreeMap<String, u32>,
    emit_def_type: &mut F,
) -> u32
where
    F: FnMut(Vec<u8>) -> u32,
{
    match kind {
        WitTypeDefKindV3::Alias { target } => match target {
            WitTypeExprV3::Prim { .. } | WitTypeExprV3::Named { .. } => {
                let v = encode_comp_val_type(target, named_types, emit_def_type);
                let mut d = Vec::new();
                v.push_into(&mut d);
                emit_def_type(d)
            }
            _ => match encode_comp_val_type(target, named_types, emit_def_type) {
                CompValTypeRef::TypeIdx(idx) => idx,
                CompValTypeRef::Prim(_) => unreachable!(),
            },
        },
        WitTypeDefKindV3::Enum { cases } => {
            let mut d = vec![0x6d];
            push_u32_leb(&mut d, cases.len() as u32);
            for c in cases {
                push_name(&mut d, c);
            }
            emit_def_type(d)
        }
        WitTypeDefKindV3::Flags { flags } => {
            let mut d = vec![0x6e];
            push_u32_leb(&mut d, flags.len() as u32);
            for f in flags {
                push_name(&mut d, f);
            }
            emit_def_type(d)
        }
        WitTypeDefKindV3::Record { fields } => {
            let fvals: Vec<(&str, CompValTypeRef)> = fields
                .iter()
                .map(|(fnm, fex)| {
                    (
                        fnm.as_str(),
                        encode_comp_val_type(fex, named_types, emit_def_type),
                    )
                })
                .collect();
            let mut d = vec![0x72];
            push_u32_leb(&mut d, fvals.len() as u32);
            for (fnm, fv) in fvals {
                push_name(&mut d, fnm);
                fv.push_into(&mut d);
            }
            emit_def_type(d)
        }
        WitTypeDefKindV3::Variant { cases } => {
            let cvals: Vec<(&str, Option<CompValTypeRef>)> = cases
                .iter()
                .map(|(cnm, cex)| {
                    (
                        cnm.as_str(),
                        cex.as_ref()
                            .map(|t| encode_comp_val_type(t, named_types, emit_def_type)),
                    )
                })
                .collect();
            let mut d = vec![0x71];
            push_u32_leb(&mut d, cvals.len() as u32);
            for (cnm, cv) in cvals {
                push_name(&mut d, cnm);
                match cv {
                    Some(v) => {
                        d.push(0x01);
                        v.push_into(&mut d);
                    }
                    None => d.push(0x00),
                }
                d.push(0x00); // refines: None
            }
            emit_def_type(d)
        }
    }
}

fn encode_comp_func_type<F>(
    fd: &WitFuncDeclV3,
    named_types: &BTreeMap<String, u32>,
    emit_def_type: &mut F,
) -> u32
where
    F: FnMut(Vec<u8>) -> u32,
{
    let pvals: Vec<(&str, CompValTypeRef)> = fd
        .params
        .iter()
        .map(|(pnm, pex)| {
            (
                pnm.as_str(),
                encode_comp_val_type(pex, named_types, emit_def_type),
            )
        })
        .collect();
    let rval = fd
        .result
        .as_ref()
        .map(|rex| encode_comp_val_type(rex, named_types, emit_def_type));

    let mut d = vec![0x40];
    push_u32_leb(&mut d, pvals.len() as u32);
    for (pnm, pv) in pvals {
        push_name(&mut d, pnm);
        pv.push_into(&mut d);
    }
    match rval {
        Some(rv) => {
            d.push(0x00);
            rv.push_into(&mut d);
        }
        None => {
            d.extend_from_slice(&[0x01, 0x00]);
        }
    }
    emit_def_type(d)
}

pub(crate) fn canonical_defining_type(
    bundle: &WitPackageBundleV3,
    mut iface_name: String,
    mut ty_name: String,
) -> (String, String) {
    loop {
        let iface = &bundle.interfaces[&iface_name];
        if let Some(u) = iface.uses.iter().find(|u| u.local_name == ty_name) {
            iface_name = u.from_interface.clone();
            ty_name = u.original_name.clone();
        } else {
            return (iface_name, ty_name);
        }
    }
}

fn collect_named_refs_in_type_expr(expr: &WitTypeExprV3, out: &mut Vec<String>) {
    match expr {
        WitTypeExprV3::Prim { .. } => {}
        WitTypeExprV3::Named { name } => out.push(name.clone()),
        WitTypeExprV3::List { elem } | WitTypeExprV3::Option { inner: elem } => {
            collect_named_refs_in_type_expr(elem, out);
        }
        WitTypeExprV3::Result { ok, err } => {
            if let Some(t) = ok {
                collect_named_refs_in_type_expr(t, out);
            }
            if let Some(t) = err {
                collect_named_refs_in_type_expr(t, out);
            }
        }
        WitTypeExprV3::Tuple { items } => {
            for it in items {
                collect_named_refs_in_type_expr(it, out);
            }
        }
    }
}

fn collect_named_refs_in_typedef(kind: &WitTypeDefKindV3) -> Vec<String> {
    let mut out = Vec::new();
    match kind {
        WitTypeDefKindV3::Alias { target } => collect_named_refs_in_type_expr(target, &mut out),
        WitTypeDefKindV3::Enum { .. } | WitTypeDefKindV3::Flags { .. } => {}
        WitTypeDefKindV3::Record { fields } => {
            for (_, fex) in fields {
                collect_named_refs_in_type_expr(fex, &mut out);
            }
        }
        WitTypeDefKindV3::Variant { cases } => {
            for (_, cex) in cases {
                if let Some(t) = cex {
                    collect_named_refs_in_type_expr(t, &mut out);
                }
            }
        }
    }
    out
}

fn collect_external_type_deps_topo(
    bundle: &WitPackageBundleV3,
    exp_iface_name: &str,
) -> Vec<(String, String)> {
    fn visit_def(
        bundle: &WitPackageBundleV3,
        def_if: &str,
        def_name: &str,
        visited: &mut BTreeSet<(String, String)>,
        topo: &mut Vec<(String, String)>,
    ) {
        let key = (def_if.to_string(), def_name.to_string());
        if !visited.insert(key.clone()) {
            return;
        }
        let iface = &bundle.interfaces[def_if];
        if let Some(td) = iface.types.iter().find(|t| t.name == def_name) {
            for ref_name in collect_named_refs_in_typedef(&td.kind) {
                let (cif, cname) = canonical_defining_type(bundle, def_if.to_string(), ref_name);
                visit_def(bundle, &cif, &cname, visited, topo);
            }
        }
        topo.push(key);
    }

    let mut visited = BTreeSet::new();
    let mut topo = Vec::new();
    let exp_iface = &bundle.interfaces[exp_iface_name];
    for u in &exp_iface.uses {
        let (cif, cname) =
            canonical_defining_type(bundle, u.from_interface.clone(), u.original_name.clone());
        if cif != exp_iface_name {
            visit_def(bundle, &cif, &cname, &mut visited, &mut topo);
        }
    }
    topo
}

pub(crate) fn encode_imported_interface_instance_type(
    bundle: &WitPackageBundleV3,
    iface_name: &str,
    include_funcs: bool,
    outer_nominal_types: &BTreeMap<(String, String), u32>,
) -> Vec<u8> {
    let iface = &bundle.interfaces[iface_name];
    let mut decls: Vec<Vec<u8>> = Vec::new();
    let mut inst_next_type: u32 = 0;
    let mut local_named: BTreeMap<String, u32> = BTreeMap::new();

    for u in &iface.uses {
        let canon =
            canonical_defining_type(bundle, u.from_interface.clone(), u.original_name.clone());
        let outer_ty = outer_nominal_types[&canon];
        // alias outer 1 outer_ty
        let mut al = vec![0x02, 0x03, 0x02, 0x01];
        push_u32_leb(&mut al, outer_ty);
        decls.push(al);
        let alias_idx = inst_next_type;
        inst_next_type += 1;

        // export u.local_name (type (eq alias_idx))
        let mut ex = vec![0x04];
        push_component_extern_name(&mut ex, &u.local_name);
        ex.extend_from_slice(&[0x03, 0x00]);
        push_u32_leb(&mut ex, alias_idx);
        decls.push(ex);
        let exp_idx = inst_next_type;
        inst_next_type += 1;
        local_named.insert(u.local_name.clone(), exp_idx);
    }

    for td in &iface.types {
        let def_idx = encode_comp_type_def_kind(&td.kind, &local_named, &mut |def_bytes| {
            let mut d = vec![0x01];
            d.extend_from_slice(&def_bytes);
            decls.push(d);
            let idx = inst_next_type;
            inst_next_type += 1;
            idx
        });
        let mut ex = vec![0x04];
        push_component_extern_name(&mut ex, &td.name);
        ex.extend_from_slice(&[0x03, 0x00]);
        push_u32_leb(&mut ex, def_idx);
        decls.push(ex);
        let exp_idx = inst_next_type;
        inst_next_type += 1;
        local_named.insert(td.name.clone(), exp_idx);
    }

    if include_funcs {
        for fd in &iface.funcs {
            let fn_ty_idx = encode_comp_func_type(fd, &local_named, &mut |def_bytes| {
                let mut d = vec![0x01];
                d.extend_from_slice(&def_bytes);
                decls.push(d);
                let idx = inst_next_type;
                inst_next_type += 1;
                idx
            });
            let mut ex = vec![0x04];
            push_component_extern_name(&mut ex, &fd.name);
            ex.push(0x01); // func
            push_u32_leb(&mut ex, fn_ty_idx);
            decls.push(ex);
        }
    }

    let mut body = vec![0x42]; // InstanceType
    push_u32_leb(&mut body, decls.len() as u32);
    for d in decls {
        body.extend_from_slice(&d);
    }
    body
}

fn build_parametric_shim_core_module(
    shim_sigs: &[(Vec<u8>, Vec<u8>)],
    fn_sig_indices: &[u32],
) -> Vec<u8> {
    let n = fn_sig_indices.len() as u32;
    let mut m = Vec::new();
    m.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    let mut ts = Vec::new();
    push_u32_leb(&mut ts, shim_sigs.len() as u32);
    for (p, r) in shim_sigs {
        ts.push(0x60);
        push_u32_leb(&mut ts, p.len() as u32);
        ts.extend_from_slice(p);
        push_u32_leb(&mut ts, r.len() as u32);
        ts.extend_from_slice(r);
    }
    push_section(&mut m, 0x01, &ts);

    let mut fs = Vec::new();
    push_u32_leb(&mut fs, n);
    for &si in fn_sig_indices {
        push_u32_leb(&mut fs, si);
    }
    push_section(&mut m, 0x03, &fs);

    let mut tbl = vec![0x01, 0x70, 0x01];
    push_u32_leb(&mut tbl, n);
    push_u32_leb(&mut tbl, n);
    push_section(&mut m, 0x04, &tbl);

    let mut es = Vec::new();
    push_u32_leb(&mut es, n + 1);
    for k in 0..n {
        push_name(&mut es, &format!("{k}"));
        es.push(0x00);
        push_u32_leb(&mut es, k);
    }
    push_name(&mut es, "$imports");
    es.extend_from_slice(&[0x01, 0x00]);
    push_section(&mut m, 0x07, &es);

    let mut cs = Vec::new();
    push_u32_leb(&mut cs, n);
    for (k, &si) in fn_sig_indices.iter().enumerate() {
        let (ref ptys, _) = shim_sigs[si as usize];
        let mut insns = Vec::with_capacity(ptys.len() * 2 + 8);
        for p in 0..ptys.len() {
            emit_local_get(&mut insns, p as u32);
        }
        emit_i32_const(&mut insns, k as i32);
        insns.push(0x11); // call_indirect
        push_u32_leb(&mut insns, si);
        insns.push(0x00); // table 0
        cs.extend_from_slice(&encode_func_body(&[], &insns));
    }
    push_section(&mut m, 0x0a, &cs);

    m
}

fn build_parametric_fixup_core_module(
    shim_sigs: &[(Vec<u8>, Vec<u8>)],
    fn_sig_indices: &[u32],
) -> Vec<u8> {
    let n = fn_sig_indices.len() as u32;
    let mut m = Vec::new();
    m.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    let mut ts = Vec::new();
    push_u32_leb(&mut ts, shim_sigs.len() as u32);
    for (p, r) in shim_sigs {
        ts.push(0x60);
        push_u32_leb(&mut ts, p.len() as u32);
        ts.extend_from_slice(p);
        push_u32_leb(&mut ts, r.len() as u32);
        ts.extend_from_slice(r);
    }
    push_section(&mut m, 0x01, &ts);

    let mut imps = Vec::new();
    push_u32_leb(&mut imps, n + 1);
    for (k, &si) in fn_sig_indices.iter().enumerate() {
        push_name(&mut imps, "");
        push_name(&mut imps, &format!("{k}"));
        imps.push(0x00);
        push_u32_leb(&mut imps, si);
    }
    push_name(&mut imps, "");
    push_name(&mut imps, "$imports");
    imps.extend_from_slice(&[0x01, 0x70, 0x01]);
    push_u32_leb(&mut imps, n);
    push_u32_leb(&mut imps, n);
    push_section(&mut m, 0x02, &imps);

    let mut elem = vec![0x01, 0x00, 0x41, 0x00, 0x0b];
    push_u32_leb(&mut elem, n);
    for k in 0..n {
        push_u32_leb(&mut elem, k);
    }
    push_section(&mut m, 0x09, &elem);

    m
}

enum ShimInstArg {
    Func(u32),
    Type(u32),
}

fn wrap_core_module_as_multi_interface_component(
    core_main: &[u8],
    bundle: &WitPackageBundleV3,
    model: &ResolvedWorldModelV3,
) -> Vec<u8> {
    let mut comp = Vec::with_capacity(core_main.len() + 3072);
    comp.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);

    let mut next_comp_type: u32 = 0;
    let mut next_comp_inst: u32 = 0;
    let mut next_comp_func: u32 = 0;
    let mut next_nested_comp: u32 = 0;
    let mut next_core_inst: u32 = 0;
    let mut next_core_func: u32 = 0;

    let mut outer_nominal_types: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut imported_inst_indices: BTreeMap<String, u32> = BTreeMap::new();

    // 1. Import all `type_only_imports` and `callable_imports` in topological order
    //    and alias every exported nominal type into `outer_nominal_types`.
    let all_imports: Vec<(&String, bool)> = model
        .type_only_imports
        .iter()
        .map(|n| (n, false))
        .chain(model.callable_imports.iter().map(|n| (n, true)))
        .collect();

    // Note: `type_only_imports` and `callable_imports` can interleave in topological `use` order
    // (e.g. if a type_only_import `use`s a type defined in an earlier callable_import).
    // Sort `all_imports` according to `resolve_wit_world_v3` dependency validity by doing a quick
    // topological pass over `all_imports`!
    let import_mode_map: BTreeMap<&str, bool> =
        all_imports.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    let mut ordered_imports: Vec<(String, bool)> = Vec::with_capacity(all_imports.len());
    let mut visited_imp = BTreeSet::new();
    fn visit_imp_topo<'a>(
        name: &'a str,
        bundle: &'a WitPackageBundleV3,
        mode_map: &BTreeMap<&str, bool>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<(String, bool)>,
    ) {
        if !mode_map.contains_key(name) || !visited.insert(name.to_string()) {
            return;
        }
        for u in &bundle.interfaces[name].uses {
            visit_imp_topo(&u.from_interface, bundle, mode_map, visited, out);
        }
        out.push((name.to_string(), mode_map[name]));
    }
    for (name, _) in &all_imports {
        visit_imp_topo(
            name,
            bundle,
            &import_mode_map,
            &mut visited_imp,
            &mut ordered_imports,
        );
    }

    for (iface_name, include_funcs) in &ordered_imports {
        let inst_ty_bytes = encode_imported_interface_instance_type(
            bundle,
            iface_name,
            *include_funcs,
            &outer_nominal_types,
        );
        let mut sec_ty = vec![0x01];
        sec_ty.extend_from_slice(&inst_ty_bytes);
        push_section(&mut comp, 0x07, &sec_ty);
        let inst_ty_idx = next_comp_type;
        next_comp_type += 1;

        let mut sec_imp = vec![0x01];
        push_component_extern_name(&mut sec_imp, iface_name);
        sec_imp.push(0x05); // ComponentTypeRef::Instance
        push_u32_leb(&mut sec_imp, inst_ty_idx);
        push_section(&mut comp, 0x0a, &sec_imp);
        let inst_idx = next_comp_inst;
        next_comp_inst += 1;
        imported_inst_indices.insert(iface_name.clone(), inst_idx);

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
                al.extend_from_slice(&[0x03, 0x00]); // sort=type, target=export
                push_u32_leb(&mut al, inst_idx);
                push_name(&mut al, tname);
                let aliased_idx = next_comp_type;
                next_comp_type += 1;
                let canon = canonical_defining_type(bundle, iface_name.clone(), tname.to_string());
                outer_nominal_types.entry(canon).or_insert(aliased_idx);
                outer_nominal_types.insert((iface_name.clone(), tname.to_string()), aliased_idx);
            }
            push_section(&mut comp, 0x06, &al);
        }
    }

    // 2. Collect flat imported callable functions across `model.callable_imports`.
    let mut flat_calls: Vec<(String, String, u32)> = Vec::new();
    let mut shim_sigs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for imp_if in &model.callable_imports {
        let iface = &bundle.interfaces[imp_if];
        for fd in &iface.funcs {
            let abi = &model.resolved_funcs[&(imp_if.clone(), fd.name.clone())];
            let si = intern_core_sig(
                &mut shim_sigs,
                flat_vec_to_core_bytes(&abi.core_import_params),
                flat_vec_to_core_bytes(&abi.core_import_results),
            );
            flat_calls.push((imp_if.clone(), fd.name.clone(), si));
        }
    }

    let main_core_inst_idx: u32;
    let core_realloc_fn_idx: u32;

    if flat_calls.is_empty() {
        // Zero callable imports: instantiate `$main` (core module 0) directly with 0 args!
        push_section(&mut comp, 0x01, core_main);
        push_section(&mut comp, 0x02, &[0x01, 0x00, 0x00, 0x00]);
        main_core_inst_idx = next_core_inst;

        let mut al = Vec::new();
        push_u32_leb(&mut al, 2);
        // core memory 0 = main."memory"
        al.extend_from_slice(&[0x00, 0x02, 0x01]);
        push_u32_leb(&mut al, main_core_inst_idx);
        push_name(&mut al, "memory");
        // core func 0 = main."cabi_realloc"
        al.extend_from_slice(&[0x00, 0x00, 0x01]);
        push_u32_leb(&mut al, main_core_inst_idx);
        push_name(&mut al, "cabi_realloc");
        push_section(&mut comp, 0x06, &al);
        core_realloc_fn_idx = next_core_func;
        next_core_func += 1;
    } else {
        // Core modules: 0=$main, 1=$shim, 2=$fixup
        let fn_sig_indices: Vec<u32> = flat_calls.iter().map(|(_, _, si)| *si).collect();
        push_section(&mut comp, 0x01, core_main);
        push_section(
            &mut comp,
            0x01,
            &build_parametric_shim_core_module(&shim_sigs, &fn_sig_indices),
        );
        push_section(
            &mut comp,
            0x01,
            &build_parametric_fixup_core_module(&shim_sigs, &fn_sig_indices),
        );

        // Instantiate `$shim` (core module 1) -> shim_core_inst
        push_section(&mut comp, 0x02, &[0x01, 0x00, 0x01, 0x00]);
        let shim_core_inst = next_core_inst;
        next_core_inst += 1;

        // Alias trampoline functions "0".."N-1" from `shim_core_inst`
        let mut al_tramp = Vec::new();
        push_u32_leb(&mut al_tramp, flat_calls.len() as u32);
        let mut tramp_fn_indices = Vec::with_capacity(flat_calls.len());
        for k in 0..flat_calls.len() {
            al_tramp.extend_from_slice(&[0x00, 0x00, 0x01]);
            push_u32_leb(&mut al_tramp, shim_core_inst);
            push_name(&mut al_tramp, &format!("{k}"));
            tramp_fn_indices.push(next_core_func);
            next_core_func += 1;
        }
        push_section(&mut comp, 0x06, &al_tramp);

        // Build one synthetic core instance per imported callable WIT interface, then instantiate `$main`!
        let mut ci_sec = Vec::new();
        push_u32_leb(&mut ci_sec, (model.callable_imports.len() + 1) as u32);
        let mut call_cursor = 0usize;
        let mut imp_synth_core_insts: Vec<(&str, u32)> =
            Vec::with_capacity(model.callable_imports.len());

        for imp_if in &model.callable_imports {
            let iface = &bundle.interfaces[imp_if];
            ci_sec.push(0x01); // synthetic core instance FromExports
            push_u32_leb(&mut ci_sec, iface.funcs.len() as u32);
            for fd in &iface.funcs {
                push_name(&mut ci_sec, &fd.name);
                ci_sec.push(0x00); // core func
                push_u32_leb(&mut ci_sec, tramp_fn_indices[call_cursor]);
                call_cursor += 1;
            }
            let synth_idx = next_core_inst;
            next_core_inst += 1;
            imp_synth_core_insts.push((imp_if.as_str(), synth_idx));
        }

        // Instantiate core module 0 (`$main`) with all synthetic import core instances
        ci_sec.extend_from_slice(&[0x00, 0x00]); // Instantiate module 0
        push_u32_leb(&mut ci_sec, imp_synth_core_insts.len() as u32);
        for (imp_if_name, synth_idx) in &imp_synth_core_insts {
            push_name(&mut ci_sec, imp_if_name);
            ci_sec.push(0x12); // CoreInstantiateArg::Instance
            push_u32_leb(&mut ci_sec, *synth_idx);
        }
        push_section(&mut comp, 0x02, &ci_sec);
        main_core_inst_idx = next_core_inst;
        next_core_inst += 1;

        // Alias `memory` (core memory 0), `$imports` (core table 0), and `cabi_realloc` from `$main` / `$shim`
        let mut al_mem = Vec::new();
        push_u32_leb(&mut al_mem, 3);
        al_mem.extend_from_slice(&[0x00, 0x02, 0x01]);
        push_u32_leb(&mut al_mem, main_core_inst_idx);
        push_name(&mut al_mem, "memory");
        al_mem.extend_from_slice(&[0x00, 0x01, 0x01]);
        push_u32_leb(&mut al_mem, shim_core_inst);
        push_name(&mut al_mem, "$imports");
        al_mem.extend_from_slice(&[0x00, 0x00, 0x01]);
        push_u32_leb(&mut al_mem, main_core_inst_idx);
        push_name(&mut al_mem, "cabi_realloc");
        push_section(&mut comp, 0x06, &al_mem);
        core_realloc_fn_idx = next_core_func;
        next_core_func += 1;

        // Alias each imported Component function and `canon lower` it into a lowered core function!
        let mut lowered_core_fns = Vec::with_capacity(flat_calls.len());
        for (imp_if, fn_name, _) in &flat_calls {
            let comp_inst = imported_inst_indices[imp_if];
            let mut al_cf = vec![0x01, 0x01, 0x00]; // 1 alias, sort=func, target=export
            push_u32_leb(&mut al_cf, comp_inst);
            push_name(&mut al_cf, fn_name);
            push_section(&mut comp, 0x06, &al_cf);
            let comp_fn_idx = next_comp_func;
            next_comp_func += 1;

            let mut cl = vec![0x01, 0x01, 0x00]; // 1 canon, lower, func
            push_u32_leb(&mut cl, comp_fn_idx);
            push_u32_leb(&mut cl, 3); // 3 options: memory 0, realloc, utf8
            cl.extend_from_slice(&[0x03, 0x00, 0x04]);
            push_u32_leb(&mut cl, core_realloc_fn_idx);
            cl.push(0x00); // string-encoding=utf8
            push_section(&mut comp, 0x08, &cl);
            lowered_core_fns.push(next_core_func);
            next_core_func += 1;
        }

        // Instantiate `$fixup` (core module 2) to populate `$imports` funcref table!
        let mut ci_fix = Vec::new();
        push_u32_leb(&mut ci_fix, 2);
        ci_fix.push(0x01); // synthetic fixup-args instance
        push_u32_leb(&mut ci_fix, (1 + lowered_core_fns.len()) as u32);
        push_name(&mut ci_fix, "$imports");
        ci_fix.extend_from_slice(&[0x01, 0x00]); // table 0
        for (k, &lfn) in lowered_core_fns.iter().enumerate() {
            push_name(&mut ci_fix, &format!("{k}"));
            ci_fix.push(0x00);
            push_u32_leb(&mut ci_fix, lfn);
        }
        let fix_args_inst = next_core_inst;

        ci_fix.extend_from_slice(&[0x00, 0x02, 0x01]); // instantiate core module 2 with 1 arg ""
        push_name(&mut ci_fix, "");
        ci_fix.push(0x12);
        push_u32_leb(&mut ci_fix, fix_args_inst);
        push_section(&mut comp, 0x02, &ci_fix);
    }

    // 3. Lift & export every interface in `model.exports` via parametric nested export-shim components!
    for exp_if_name in &model.exports {
        let exp_iface = &bundle.interfaces[exp_if_name];
        let ext_deps = collect_external_type_deps_topo(bundle, exp_if_name);

        let mut shim = Vec::with_capacity(512);
        shim.extend_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]);
        let mut shim_next_type: u32 = 0;
        let mut shim_ext_map: BTreeMap<(String, String), u32> = BTreeMap::new();
        let mut shim_inst_args: Vec<(String, ShimInstArg)> = Vec::new();

        // 3a. Import external nominal types needed by `exp_iface`'s `use` declarations.
        for (k, (def_if, def_name)) in ext_deps.iter().enumerate() {
            let def_iface = &bundle.interfaces[def_if];
            let td = def_iface
                .types
                .iter()
                .find(|t| &t.name == def_name)
                .expect("defining type exists");
            let mut ref_named_map = BTreeMap::new();
            for rname in collect_named_refs_in_typedef(&td.kind) {
                let canon = canonical_defining_type(bundle, def_if.clone(), rname.clone());
                ref_named_map.insert(rname, shim_ext_map[&canon]);
            }
            let struct_idx =
                encode_comp_type_def_kind(&td.kind, &ref_named_map, &mut |def_bytes| {
                    let mut st = vec![0x01];
                    st.extend_from_slice(&def_bytes);
                    push_section(&mut shim, 0x07, &st);
                    let idx = shim_next_type;
                    shim_next_type += 1;
                    idx
                });
            let imp_name = format!("import-type-ext-{k}");
            let mut si = vec![0x01];
            push_component_extern_name(&mut si, &imp_name);
            si.extend_from_slice(&[0x03, 0x00]); // type (eq struct_idx)
            push_u32_leb(&mut si, struct_idx);
            push_section(&mut shim, 0x0a, &si);
            let imp_ty_idx = shim_next_type;
            shim_next_type += 1;

            shim_ext_map.insert((def_if.clone(), def_name.clone()), imp_ty_idx);
            let outer_ty = outer_nominal_types[&(def_if.clone(), def_name.clone())];
            shim_inst_args.push((imp_name, ShimInstArg::Type(outer_ty)));
        }

        // 3b. Populate pre-export `pre_named_map` (in shim) & `outer_exp_named_map` (in outer component).
        let mut pre_named_map: BTreeMap<String, u32> = BTreeMap::new();
        let mut outer_exp_named_map: BTreeMap<String, u32> = BTreeMap::new();
        for u in &exp_iface.uses {
            let canon =
                canonical_defining_type(bundle, u.from_interface.clone(), u.original_name.clone());
            pre_named_map.insert(u.local_name.clone(), shim_ext_map[&canon]);
            outer_exp_named_map.insert(u.local_name.clone(), outer_nominal_types[&canon]);
        }

        for (l_idx, td) in exp_iface.types.iter().enumerate() {
            let outer_td_idx =
                encode_comp_type_def_kind(&td.kind, &outer_exp_named_map, &mut |def_bytes| {
                    let mut st = vec![0x01];
                    st.extend_from_slice(&def_bytes);
                    push_section(&mut comp, 0x07, &st);
                    let idx = next_comp_type;
                    next_comp_type += 1;
                    idx
                });
            outer_exp_named_map.insert(td.name.clone(), outer_td_idx);

            let shim_struct_idx =
                encode_comp_type_def_kind(&td.kind, &pre_named_map, &mut |def_bytes| {
                    let mut st = vec![0x01];
                    st.extend_from_slice(&def_bytes);
                    push_section(&mut shim, 0x07, &st);
                    let idx = shim_next_type;
                    shim_next_type += 1;
                    idx
                });
            let imp_name = format!("import-type-loc-{l_idx}");
            let mut si = vec![0x01];
            push_component_extern_name(&mut si, &imp_name);
            si.extend_from_slice(&[0x03, 0x00]);
            push_u32_leb(&mut si, shim_struct_idx);
            push_section(&mut shim, 0x0a, &si);
            let shim_loc_imp_idx = shim_next_type;
            shim_next_type += 1;

            pre_named_map.insert(td.name.clone(), shim_loc_imp_idx);
            shim_inst_args.push((imp_name, ShimInstArg::Type(outer_td_idx)));
        }

        // 3c. Lift every exported function in the outer component and import it into the shim.
        for fd in &exp_iface.funcs {
            let outer_fn_ty_idx =
                encode_comp_func_type(fd, &outer_exp_named_map, &mut |def_bytes| {
                    let mut st = vec![0x01];
                    st.extend_from_slice(&def_bytes);
                    push_section(&mut comp, 0x07, &st);
                    let idx = next_comp_type;
                    next_comp_type += 1;
                    idx
                });

            let core_exp_name = format!("{exp_if_name}#{}", fd.name);
            let core_post_name = format!("cabi_post_{core_exp_name}");
            let mut al_fn = Vec::new();
            push_u32_leb(&mut al_fn, 2);
            al_fn.extend_from_slice(&[0x00, 0x00, 0x01]);
            push_u32_leb(&mut al_fn, main_core_inst_idx);
            push_name(&mut al_fn, &core_exp_name);
            let core_fn_idx = next_core_func;
            next_core_func += 1;

            al_fn.extend_from_slice(&[0x00, 0x00, 0x01]);
            push_u32_leb(&mut al_fn, main_core_inst_idx);
            push_name(&mut al_fn, &core_post_name);
            let core_post_idx = next_core_func;
            next_core_func += 1;
            push_section(&mut comp, 0x06, &al_fn);

            // Canon lift `core_fn_idx` -> `lifted_comp_fn_idx`
            let mut cl = vec![0x01, 0x00, 0x00]; // 1 canon, lift, func
            push_u32_leb(&mut cl, core_fn_idx);
            push_u32_leb(&mut cl, 4); // 4 opts: memory 0, realloc, utf8, post-return
            cl.extend_from_slice(&[0x03, 0x00, 0x04]);
            push_u32_leb(&mut cl, core_realloc_fn_idx);
            cl.push(0x00); // utf8
            cl.push(0x05); // post-return
            push_u32_leb(&mut cl, core_post_idx);
            push_u32_leb(&mut cl, outer_fn_ty_idx);
            push_section(&mut comp, 0x08, &cl);
            let lifted_comp_fn_idx = next_comp_func;
            next_comp_func += 1;

            let shim_pre_fn_ty = encode_comp_func_type(fd, &pre_named_map, &mut |def_bytes| {
                let mut st = vec![0x01];
                st.extend_from_slice(&def_bytes);
                push_section(&mut shim, 0x07, &st);
                let idx = shim_next_type;
                shim_next_type += 1;
                idx
            });
            let imp_fn_name = format!("import-func-{}", fd.name);
            let mut sif = vec![0x01];
            push_component_extern_name(&mut sif, &imp_fn_name);
            sif.push(0x01); // ComponentTypeRef::Func
            push_u32_leb(&mut sif, shim_pre_fn_ty);
            push_section(&mut shim, 0x0a, &sif);
            shim_inst_args.push((imp_fn_name, ShimInstArg::Func(lifted_comp_fn_idx)));
        }

        // 3d. Export all `use`d types and fresh local nominal types from the shim component.
        let mut post_named_map: BTreeMap<String, u32> = BTreeMap::new();
        for u in &exp_iface.uses {
            let src_ty = pre_named_map[&u.local_name];
            let mut et = vec![0x01];
            push_component_extern_name(&mut et, &u.local_name);
            et.push(0x03); // sort=type
            push_u32_leb(&mut et, src_ty);
            et.push(0x00); // no ascription
            push_section(&mut shim, 0x0b, &et);
            let post_idx = shim_next_type;
            shim_next_type += 1;
            post_named_map.insert(u.local_name.clone(), post_idx);
        }
        for td in &exp_iface.types {
            let fresh_def_idx =
                encode_comp_type_def_kind(&td.kind, &post_named_map, &mut |def_bytes| {
                    let mut st = vec![0x01];
                    st.extend_from_slice(&def_bytes);
                    push_section(&mut shim, 0x07, &st);
                    let idx = shim_next_type;
                    shim_next_type += 1;
                    idx
                });
            let mut et = vec![0x01];
            push_component_extern_name(&mut et, &td.name);
            et.push(0x03);
            push_u32_leb(&mut et, fresh_def_idx);
            et.push(0x00);
            push_section(&mut shim, 0x0b, &et);
            let post_idx = shim_next_type;
            shim_next_type += 1;
            post_named_map.insert(td.name.clone(), post_idx);
        }

        // 3e. Export all functions from the shim component ascribed to their post-export types!
        for (f_idx, fd) in exp_iface.funcs.iter().enumerate() {
            let post_fn_ty = encode_comp_func_type(fd, &post_named_map, &mut |def_bytes| {
                let mut st = vec![0x01];
                st.extend_from_slice(&def_bytes);
                push_section(&mut shim, 0x07, &st);
                let idx = shim_next_type;
                shim_next_type += 1;
                idx
            });
            let mut efn = vec![0x01];
            push_component_extern_name(&mut efn, &fd.name);
            efn.push(0x01); // sort=func
            push_u32_leb(&mut efn, f_idx as u32);
            efn.extend_from_slice(&[0x01, 0x01]); // Some(ComponentTypeRef::Func(post_fn_ty))
            push_u32_leb(&mut efn, post_fn_ty);
            push_section(&mut shim, 0x0b, &efn);
        }

        // 3f. Embed nested shim component (`0x04`), instantiate (`0x05`), and export (`0x0b`).
        push_section(&mut comp, 0x04, &shim);
        let nested_idx = next_nested_comp;
        next_nested_comp += 1;

        let mut inst_sec = vec![0x01, 0x00]; // 1 instance, Instantiate
        push_u32_leb(&mut inst_sec, nested_idx);
        push_u32_leb(&mut inst_sec, shim_inst_args.len() as u32);
        for (aname, aval) in &shim_inst_args {
            push_name(&mut inst_sec, aname);
            match aval {
                ShimInstArg::Func(fidx) => {
                    inst_sec.push(0x01);
                    push_u32_leb(&mut inst_sec, *fidx);
                }
                ShimInstArg::Type(tidx) => {
                    inst_sec.push(0x03);
                    push_u32_leb(&mut inst_sec, *tidx);
                }
            }
        }
        push_section(&mut comp, 0x05, &inst_sec);
        let shim_inst_idx = next_comp_inst;
        next_comp_inst += 1;

        let mut exp_sec = vec![0x01];
        push_component_extern_name(&mut exp_sec, exp_if_name);
        exp_sec.push(0x05); // sort=instance
        push_u32_leb(&mut exp_sec, shim_inst_idx);
        exp_sec.push(0x00);
        push_section(&mut comp, 0x0b, &exp_sec);
        let exported_inst_idx = next_comp_inst;
        next_comp_inst += 1;

        // Alias any local nominal types defined by `exp_iface` into `outer_nominal_types`
        // in case a subsequent exported interface in `model.exports` `use`s them.
        if !exp_iface.types.is_empty() {
            let mut al_exp = Vec::new();
            push_u32_leb(&mut al_exp, exp_iface.types.len() as u32);
            for td in &exp_iface.types {
                al_exp.extend_from_slice(&[0x03, 0x00]);
                push_u32_leb(&mut al_exp, exported_inst_idx);
                push_name(&mut al_exp, &td.name);
                let aliased_idx = next_comp_type;
                next_comp_type += 1;
                outer_nominal_types.insert((exp_if_name.clone(), td.name.clone()), aliased_idx);
            }
            push_section(&mut comp, 0x06, &al_exp);
        }
    }

    comp
}

/// Deterministically compiles an arbitrary multi-interface WIT `MultiInterfaceProgramIrV3`
/// into a standalone W3C WebAssembly Component Model (`.wasm`) binary (`0` `rustc`, `0` `wasm-tools`).
pub fn compile_multi_interface_program_ir_v3(
    prog: &MultiInterfaceProgramIrV3,
) -> Result<CompiledMultiInterfaceComponentV3, PolicyError> {
    prog.validate()?;
    let (bundle, world_ast, model) = parse_program_bundle_and_model(prog)?;
    let (core_bytes, static_data_bytes) =
        compile_multi_interface_core_module(prog, &bundle, &world_ast, &model)?;
    let core_module_sha256 = hex_sha256(&core_bytes);
    let core_module_size_bytes = core_bytes.len() as u32;
    let component_wasm_bytes =
        wrap_core_module_as_multi_interface_component(&core_bytes, &bundle, &model);
    let component_sha256 = hex_sha256(&component_wasm_bytes);

    let exported_function_count = model
        .exports
        .iter()
        .map(|e| bundle.interfaces[e].funcs.len() as u32)
        .sum();

    Ok(CompiledMultiInterfaceComponentV3 {
        species_id: prog.species_id.clone(),
        world_name: prog.world_name.clone(),
        type_only_import_interfaces: model.type_only_imports,
        imported_callable_interfaces: model.callable_imports,
        exported_interfaces: model.exports,
        exported_function_count,
        user_function_count: prog.functions.len() as u32,
        initial_memory_pages: prog.initial_memory_pages,
        max_memory_pages: prog.max_memory_pages,
        static_data_bytes,
        core_module_size_bytes,
        core_module_sha256,
        component_sha256,
        component_wasm_bytes,
    })
}

// ============================================================================
// 6. Reference General Multi-Interface WIT Programs (`R20`)
// ============================================================================

fn mb(e: MiExprV3) -> Box<MiExprV3> {
    Box::new(e)
}

fn mvar(name: &str) -> MiExprV3 {
    MiExprV3::Var {
        name: name.to_string(),
    }
}

fn mstr(s: &str) -> MiExprV3 {
    MiExprV3::ConstStr {
        value: s.to_string(),
    }
}

fn mi32(v: i32) -> MiExprV3 {
    MiExprV3::ConstI32 { value: v }
}

fn mi64(v: i64) -> MiExprV3 {
    MiExprV3::ConstI64 { value: v }
}

fn wnamed(name: &str) -> WitTypeExprV3 {
    WitTypeExprV3::Named {
        name: name.to_string(),
    }
}

fn wprim(prim: WitPrimV3) -> WitTypeExprV3 {
    WitTypeExprV3::Prim { prim }
}

fn make_failure_expr(code: &str, msg: &str) -> MiExprV3 {
    MiExprV3::WitRecordNew {
        interface: "foundation".to_string(),
        ty_name: "failure".to_string(),
        fields: vec![
            ("code".to_string(), mstr(code)),
            ("message".to_string(), mstr(msg)),
            (
                "retryable".to_string(),
                MiExprV3::ConstBool { value: false },
            ),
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

/// Reference Program 1 (`world: "scheduling-service-component"`):
/// - **2 imported callable interfaces**: `transaction-store` + `clock`
/// - **2 transitive type-only imports**: `foundation` + `capability-contract`
/// - **1 exported interface**: `scheduling-service` (`invoke: func(request: capability-request) -> capability-response`,
///   exercising **28 flat parameters** via `> 16` indirect pointer Canonical ABI!)
/// - Production-compatible durable scheduling semantics: validates family (`scheduling`),
///   operation (`schedule-job`), authority (`automation-control` | `promotion-control`),
///   and 64-byte SHA-256 hex digests; commits durable schedule record to `transaction-store`;
///   schedules wake on `clock`; and returns `CapabilityResponse` (`Succeeded` or `Rejected`/`Failed`).
#[must_use]
pub fn reference_multi_interface_scheduling_service_ir_v3() -> MultiInterfaceProgramIrV3 {
    let rej_resp_helper = MiFunctionDefV3 {
        name: "make_rejected_capability_response".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "req_id".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "svc_comp".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "foundation".to_string(),
                    wit_type: wnamed("digest"),
                },
            },
            MiParamDefV3 {
                name: "fail".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "foundation".to_string(),
                    wit_type: wnamed("failure"),
                },
            },
            MiParamDefV3 {
                name: "is_failed".to_string(),
                ty: MiValTypeV3::I32,
            },
        ],
        return_type: MiValTypeV3::WitBox {
            interface: "capability-contract".to_string(),
            wit_type: wnamed("capability-response"),
        },
        body: vec![
            MiStmtV3::Let {
                name: "outcome".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "capability-contract".to_string(),
                    wit_type: wnamed("service-outcome"),
                },
                init: MiExprV3::Select {
                    cond: mb(mvar("is_failed")),
                    when_true: mb(MiExprV3::WitVariantNew {
                        interface: "capability-contract".to_string(),
                        ty_name: "service-outcome".to_string(),
                        case_name: "failed".to_string(),
                        payload: Some(mb(mvar("fail"))),
                    }),
                    when_false: mb(MiExprV3::WitVariantNew {
                        interface: "capability-contract".to_string(),
                        ty_name: "service-outcome".to_string(),
                        case_name: "rejected".to_string(),
                        payload: Some(mb(mvar("fail"))),
                    }),
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::WitRecordNew {
                    interface: "capability-contract".to_string(),
                    ty_name: "capability-response".to_string(),
                    fields: vec![
                        ("request-id".to_string(), mvar("req_id")),
                        ("service-component".to_string(), mvar("svc_comp")),
                        ("outcome".to_string(), mvar("outcome")),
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
            },
        ],
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r20-multi-interface-scheduling-service".to_string(),
        world_name: "scheduling-service-component".to_string(),
        custom_wit_sources: Vec::new(),
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![rej_resp_helper],
        exports: vec![MiExportFuncImplV3 {
            interface: "scheduling-service".to_string(),
            func: "invoke".to_string(),
            body: vec![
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
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: wnamed("digest"),
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "service-component".to_string(),
                    },
                },
                MiStmtV3::Let {
                    name: "fam".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "family".to_string(),
                    },
                },
                MiStmtV3::IfElse {
                    cond: MiExprV3::NeI32 {
                        lhs: mb(mvar("fam")),
                        rhs: mb(MiExprV3::WitEnum {
                            interface: "capability-contract".to_string(),
                            ty_name: "service-family".to_string(),
                            case_name: "scheduling".to_string(),
                        }),
                    },
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::CallFn {
                            name: "make_rejected_capability_response".to_string(),
                            args: vec![
                                mvar("req_id"),
                                mvar("svc_comp"),
                                make_failure_expr(
                                    "wrong-service-family",
                                    "scheduling service requires scheduling family",
                                ),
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
                MiStmtV3::IfElse {
                    cond: MiExprV3::NeI32 {
                        lhs: mb(mvar("op")),
                        rhs: mb(MiExprV3::WitEnum {
                            interface: "capability-contract".to_string(),
                            ty_name: "operation".to_string(),
                            case_name: "schedule-job".to_string(),
                        }),
                    },
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::CallFn {
                            name: "make_rejected_capability_response".to_string(),
                            args: vec![
                                mvar("req_id"),
                                mvar("svc_comp"),
                                make_failure_expr(
                                    "operation-not-owned",
                                    "scheduling service owns only schedule-job",
                                ),
                                mi32(0),
                            ],
                        }),
                    }],
                    else_body: Vec::new(),
                },
                MiStmtV3::Let {
                    name: "auth".to_string(),
                    ty: MiValTypeV3::I32,
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "authority".to_string(),
                    },
                },
                MiStmtV3::IfElse {
                    cond: MiExprV3::LogicAnd {
                        lhs: mb(MiExprV3::NeI32 {
                            lhs: mb(mvar("auth")),
                            rhs: mb(MiExprV3::WitEnum {
                                interface: "foundation".to_string(),
                                ty_name: "authority-class".to_string(),
                                case_name: "automation-control".to_string(),
                            }),
                        }),
                        rhs: mb(MiExprV3::NeI32 {
                            lhs: mb(mvar("auth")),
                            rhs: mb(MiExprV3::WitEnum {
                                interface: "foundation".to_string(),
                                ty_name: "authority-class".to_string(),
                                case_name: "promotion-control".to_string(),
                            }),
                        }),
                    },
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::CallFn {
                            name: "make_rejected_capability_response".to_string(),
                            args: vec![
                                mvar("req_id"),
                                mvar("svc_comp"),
                                make_failure_expr(
                                    "insufficient-authority",
                                    "schedule-job requires automation-control authority",
                                ),
                                mi32(0),
                            ],
                        }),
                    }],
                    else_body: Vec::new(),
                },
                MiStmtV3::Let {
                    name: "caller".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: wnamed("principal"),
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "caller".to_string(),
                    },
                },
                MiStmtV3::Let {
                    name: "caller_dig".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: wnamed("digest"),
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "foundation".to_string(),
                        ty_name: "principal".to_string(),
                        record: mb(mvar("caller")),
                        field: "component-digest".to_string(),
                    },
                },
                MiStmtV3::Let {
                    name: "input_ref".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: wnamed("blob-ref"),
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "input".to_string(),
                    },
                },
                MiStmtV3::Let {
                    name: "input_dig".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: wnamed("digest"),
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "foundation".to_string(),
                        ty_name: "blob-ref".to_string(),
                        record: mb(mvar("input_ref")),
                        field: "content-digest".to_string(),
                    },
                },
                MiStmtV3::Let {
                    name: "idem_dig".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: wnamed("digest"),
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "idempotency-key".to_string(),
                    },
                },
                // Query `clock.now-ms() -> u64` and compute `not_before_ms` from `deadline-ms`
                MiStmtV3::Let {
                    name: "observed_now".to_string(),
                    ty: MiValTypeV3::I64,
                    init: MiExprV3::CallWitImport {
                        interface: "clock".to_string(),
                        func: "now-ms".to_string(),
                        args: Vec::new(),
                    },
                },
                MiStmtV3::Let {
                    name: "deadline_opt".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: WitTypeExprV3::Option {
                            inner: Box::new(wprim(WitPrimV3::U64)),
                        },
                    },
                    init: MiExprV3::WitRecordGet {
                        interface: "capability-contract".to_string(),
                        ty_name: "capability-request".to_string(),
                        record: mb(mvar("request")),
                        field: "deadline-ms".to_string(),
                    },
                },
                MiStmtV3::Let {
                    name: "not_before_ms".to_string(),
                    ty: MiValTypeV3::I64,
                    init: MiExprV3::Select {
                        cond: mb(MiExprV3::WitOptionIsSome {
                            interface: "foundation".to_string(),
                            inner_ty: wprim(WitPrimV3::U64),
                            option: mb(mvar("deadline_opt")),
                        }),
                        when_true: mb(MiExprV3::WitOptionUnwrap {
                            interface: "foundation".to_string(),
                            inner_ty: wprim(WitPrimV3::U64),
                            option: mb(mvar("deadline_opt")),
                        }),
                        when_false: mb(MiExprV3::MulI64 {
                            lhs: mb(mvar("observed_now")),
                            rhs: mb(mi64(0)),
                        }),
                    },
                },
                // Build `transaction-store.commit-request` and call `transaction-store.commit`
                MiStmtV3::Let {
                    name: "muts".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "transaction-store".to_string(),
                        wit_type: WitTypeExprV3::List {
                            elem: Box::new(wnamed("mutation")),
                        },
                    },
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
                    name: "commit_res".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "transaction-store".to_string(),
                        wit_type: WitTypeExprV3::Result {
                            ok: Some(Box::new(wnamed("commit-receipt"))),
                            err: Some(Box::new(wnamed("failure"))),
                        },
                    },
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
                            result_ty: WitTypeExprV3::Result {
                                ok: Some(Box::new(wnamed("commit-receipt"))),
                                err: Some(Box::new(wnamed("failure"))),
                            },
                            result: mb(mvar("commit_res")),
                        }),
                    },
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::CallFn {
                            name: "make_rejected_capability_response".to_string(),
                            args: vec![
                                mvar("req_id"),
                                mvar("svc_comp"),
                                MiExprV3::WitResultUnwrapErr {
                                    interface: "transaction-store".to_string(),
                                    result_ty: WitTypeExprV3::Result {
                                        ok: Some(Box::new(wnamed("commit-receipt"))),
                                        err: Some(Box::new(wnamed("failure"))),
                                    },
                                    result: mb(mvar("commit_res")),
                                },
                                mi32(1),
                            ],
                        }),
                    }],
                    else_body: Vec::new(),
                },
                // Schedule wake via `clock.schedule-wake`
                MiStmtV3::Let {
                    name: "wake_res".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "clock".to_string(),
                        wit_type: WitTypeExprV3::Result {
                            ok: Some(Box::new(wprim(WitPrimV3::U64))),
                            err: Some(Box::new(wnamed("failure"))),
                        },
                    },
                    init: MiExprV3::CallWitImport {
                        interface: "clock".to_string(),
                        func: "schedule-wake".to_string(),
                        args: vec![MiExprV3::WitRecordNew {
                            interface: "clock".to_string(),
                            ty_name: "wake-request".to_string(),
                            fields: vec![
                                ("wake-id".to_string(), mvar("req_id")),
                                ("not-before-ms".to_string(), mvar("not_before_ms")),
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
                            result_ty: WitTypeExprV3::Result {
                                ok: Some(Box::new(wprim(WitPrimV3::U64))),
                                err: Some(Box::new(wnamed("failure"))),
                            },
                            result: mb(mvar("wake_res")),
                        }),
                    },
                    then_body: vec![MiStmtV3::Return {
                        value: Some(MiExprV3::CallFn {
                            name: "make_rejected_capability_response".to_string(),
                            args: vec![
                                mvar("req_id"),
                                mvar("svc_comp"),
                                MiExprV3::WitResultUnwrapErr {
                                    interface: "clock".to_string(),
                                    result_ty: WitTypeExprV3::Result {
                                        ok: Some(Box::new(wprim(WitPrimV3::U64))),
                                        err: Some(Box::new(wnamed("failure"))),
                                    },
                                    result: mb(mvar("wake_res")),
                                },
                                mi32(1),
                            ],
                        }),
                    }],
                    else_body: Vec::new(),
                },
                MiStmtV3::Let {
                    name: "ev_list".to_string(),
                    ty: MiValTypeV3::WitBox {
                        interface: "foundation".to_string(),
                        wit_type: WitTypeExprV3::List {
                            elem: Box::new(wnamed("blob-ref")),
                        },
                    },
                    init: MiExprV3::WitListNew {
                        interface: "foundation".to_string(),
                        elem_ty: wnamed("blob-ref"),
                    },
                },
                MiStmtV3::Expr {
                    expr: MiExprV3::WitListPush {
                        interface: "foundation".to_string(),
                        elem_ty: wnamed("blob-ref"),
                        list: mb(mvar("ev_list")),
                        item: mb(mvar("input_ref")),
                    },
                },
            ],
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
                    ("evidence".to_string(), mvar("ev_list")),
                ],
            }),
        }],
    }
}

/// Reference Program 2 (`world: "planner-worker-component"`):
/// - **3 imported callable interfaces**: `build-service`, `scheduling-service`, `blob-store`
/// - **2 exported interfaces** in one component:
///   1. `worker-workflow` (`execute: func(request: worker-request) -> worker-response`,
///      exporting 4 local nominal types + 6 `use`d types, `> 16` indirect pointer ABI)
///   2. `component-task` (`run: func(input: blob-ref) -> result<blob-ref, failure>`,
///      `<= 16` direct register ABI)
#[must_use]
pub fn reference_multi_interface_planner_worker_ir_v3() -> MultiInterfaceProgramIrV3 {
    let sha_digest_helper = MiFunctionDefV3 {
        name: "sha256_digest_of_slice".to_string(),
        params: vec![MiParamDefV3 {
            name: "payload".to_string(),
            ty: MiValTypeV3::Slice,
        }],
        return_type: MiValTypeV3::WitBox {
            interface: "foundation".to_string(),
            wit_type: wnamed("digest"),
        },
        body: vec![MiStmtV3::Return {
            value: Some(MiExprV3::WitRecordNew {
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
                    (
                        "hex".to_string(),
                        MiExprV3::Sha256Hex {
                            src: mb(mvar("payload")),
                        },
                    ),
                ],
            }),
        }],
    };

    let blob_put_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("blob-ref"))),
        err: Some(Box::new(wnamed("failure"))),
    };
    let blob_get_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(WitTypeExprV3::List {
            elem: Box::new(wprim(WitPrimV3::U8)),
        })),
        err: Some(Box::new(wnamed("failure"))),
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r20-multi-interface-planner-worker".to_string(),
        world_name: "planner-worker-component".to_string(),
        custom_wit_sources: Vec::new(),
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![sha_digest_helper],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "worker-workflow".to_string(),
                func: "execute".to_string(),
                body: vec![
                    MiStmtV3::Let {
                        name: "exec_id".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::WitRecordGet {
                            interface: "worker-workflow".to_string(),
                            ty_name: "worker-request".to_string(),
                            record: mb(mvar("request")),
                            field: "execution-id".to_string(),
                        },
                    },
                    MiStmtV3::Let {
                        name: "job_id".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::WitRecordGet {
                            interface: "worker-workflow".to_string(),
                            ty_name: "worker-request".to_string(),
                            record: mb(mvar("request")),
                            field: "job-id".to_string(),
                        },
                    },
                    MiStmtV3::Let {
                        name: "worker_p".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "foundation".to_string(),
                            wit_type: wnamed("principal"),
                        },
                        init: MiExprV3::WitRecordGet {
                            interface: "worker-workflow".to_string(),
                            ty_name: "worker-request".to_string(),
                            record: mb(mvar("request")),
                            field: "worker".to_string(),
                        },
                    },
                    MiStmtV3::Let {
                        name: "worker_dig".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "foundation".to_string(),
                            wit_type: wnamed("digest"),
                        },
                        init: MiExprV3::WitRecordGet {
                            interface: "foundation".to_string(),
                            ty_name: "principal".to_string(),
                            record: mb(mvar("worker_p")),
                            field: "component-digest".to_string(),
                        },
                    },
                    MiStmtV3::Let {
                        name: "role".to_string(),
                        ty: MiValTypeV3::I32,
                        init: MiExprV3::WitRecordGet {
                            interface: "worker-workflow".to_string(),
                            ty_name: "worker-request".to_string(),
                            record: mb(mvar("request")),
                            field: "role".to_string(),
                        },
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::NeI32 {
                            lhs: mb(mvar("role")),
                            rhs: mb(MiExprV3::WitEnum {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-role".to_string(),
                                case_name: "planner".to_string(),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(MiExprV3::WitRecordNew {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-response".to_string(),
                                fields: vec![
                                    ("execution-id".to_string(), mvar("exec_id")),
                                    ("worker-component".to_string(), mvar("worker_dig")),
                                    (
                                        "outcome".to_string(),
                                        MiExprV3::WitVariantNew {
                                            interface: "worker-workflow".to_string(),
                                            ty_name: "worker-outcome".to_string(),
                                            case_name: "rejected".to_string(),
                                            payload: Some(mb(make_failure_expr(
                                                "wrong-worker-role",
                                                "planner worker only executes planner role",
                                            ))),
                                        },
                                    ),
                                    (
                                        "checkpoint".to_string(),
                                        MiExprV3::WitOptionNone {
                                            interface: "foundation".to_string(),
                                            inner_ty: wnamed("blob-ref"),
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
                        }],
                        else_body: Vec::new(),
                    },
                    MiStmtV3::Let {
                        name: "in_ref".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "foundation".to_string(),
                            wit_type: wnamed("blob-ref"),
                        },
                        init: MiExprV3::WitRecordGet {
                            interface: "worker-workflow".to_string(),
                            ty_name: "worker-request".to_string(),
                            record: mb(mvar("request")),
                            field: "input".to_string(),
                        },
                    },
                    // Invoke `build-service.invoke` AND `scheduling-service.invoke` AND `blob-store.put`!
                    MiStmtV3::Let {
                        name: "build_resp".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "capability-contract".to_string(),
                            wit_type: wnamed("capability-response"),
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "build-service".to_string(),
                            func: "invoke".to_string(),
                            args: vec![MiExprV3::WitRecordNew {
                                interface: "capability-contract".to_string(),
                                ty_name: "capability-request".to_string(),
                                fields: vec![
                                    (
                                        "request-id".to_string(),
                                        MiExprV3::ConcatSlices {
                                            parts: vec![mvar("exec_id"), mstr("/build")],
                                        },
                                    ),
                                    ("job-id".to_string(), mvar("job_id")),
                                    ("caller".to_string(), mvar("worker_p")),
                                    ("service-component".to_string(), mvar("worker_dig")),
                                    (
                                        "family".to_string(),
                                        MiExprV3::WitEnum {
                                            interface: "capability-contract".to_string(),
                                            ty_name: "service-family".to_string(),
                                            case_name: "build".to_string(),
                                        },
                                    ),
                                    (
                                        "operation".to_string(),
                                        MiExprV3::WitEnum {
                                            interface: "capability-contract".to_string(),
                                            ty_name: "operation".to_string(),
                                            case_name: "workspace-open".to_string(),
                                        },
                                    ),
                                    ("input".to_string(), mvar("in_ref")),
                                    (
                                        "authority".to_string(),
                                        MiExprV3::WitEnum {
                                            interface: "foundation".to_string(),
                                            ty_name: "authority-class".to_string(),
                                            case_name: "local-mutate".to_string(),
                                        },
                                    ),
                                    (
                                        "approval".to_string(),
                                        MiExprV3::WitOptionNone {
                                            interface: "foundation".to_string(),
                                            inner_ty: wnamed("approval-proof"),
                                        },
                                    ),
                                    (
                                        "deadline-ms".to_string(),
                                        MiExprV3::WitOptionNone {
                                            interface: "foundation".to_string(),
                                            inner_ty: wprim(WitPrimV3::U64),
                                        },
                                    ),
                                    (
                                        "idempotency-key".to_string(),
                                        MiExprV3::CallFn {
                                            name: "sha256_digest_of_slice".to_string(),
                                            args: vec![mvar("exec_id")],
                                        },
                                    ),
                                ],
                            }],
                        },
                    },
                    MiStmtV3::Let {
                        name: "sched_resp".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "capability-contract".to_string(),
                            wit_type: wnamed("capability-response"),
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "scheduling-service".to_string(),
                            func: "invoke".to_string(),
                            args: vec![MiExprV3::WitRecordNew {
                                interface: "capability-contract".to_string(),
                                ty_name: "capability-request".to_string(),
                                fields: vec![
                                    (
                                        "request-id".to_string(),
                                        MiExprV3::ConcatSlices {
                                            parts: vec![mvar("exec_id"), mstr("/schedule")],
                                        },
                                    ),
                                    ("job-id".to_string(), mvar("job_id")),
                                    ("caller".to_string(), mvar("worker_p")),
                                    ("service-component".to_string(), mvar("worker_dig")),
                                    (
                                        "family".to_string(),
                                        MiExprV3::WitEnum {
                                            interface: "capability-contract".to_string(),
                                            ty_name: "service-family".to_string(),
                                            case_name: "scheduling".to_string(),
                                        },
                                    ),
                                    (
                                        "operation".to_string(),
                                        MiExprV3::WitEnum {
                                            interface: "capability-contract".to_string(),
                                            ty_name: "operation".to_string(),
                                            case_name: "schedule-job".to_string(),
                                        },
                                    ),
                                    ("input".to_string(), mvar("in_ref")),
                                    (
                                        "authority".to_string(),
                                        MiExprV3::WitEnum {
                                            interface: "foundation".to_string(),
                                            ty_name: "authority-class".to_string(),
                                            case_name: "automation-control".to_string(),
                                        },
                                    ),
                                    (
                                        "approval".to_string(),
                                        MiExprV3::WitOptionNone {
                                            interface: "foundation".to_string(),
                                            inner_ty: wnamed("approval-proof"),
                                        },
                                    ),
                                    (
                                        "deadline-ms".to_string(),
                                        MiExprV3::WitOptionSome {
                                            interface: "foundation".to_string(),
                                            inner_ty: wprim(WitPrimV3::U64),
                                            value: mb(mi64(500)),
                                        },
                                    ),
                                    (
                                        "idempotency-key".to_string(),
                                        MiExprV3::CallFn {
                                            name: "sha256_digest_of_slice".to_string(),
                                            args: vec![mvar("job_id")],
                                        },
                                    ),
                                ],
                            }],
                        },
                    },
                    MiStmtV3::Let {
                        name: "plan_json".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::ConcatSlices {
                            parts: vec![
                                mstr(
                                    "{\"schema\":\"wasm-biotic.synthesized-plan.v1\",\"execution_id\":\"",
                                ),
                                mvar("exec_id"),
                                mstr("\",\"job_id\":\""),
                                mvar("job_id"),
                                mstr("\",\"build_req\":\""),
                                MiExprV3::WitRecordGet {
                                    interface: "capability-contract".to_string(),
                                    ty_name: "capability-response".to_string(),
                                    record: mb(mvar("build_resp")),
                                    field: "request-id".to_string(),
                                },
                                mstr("\",\"sched_req\":\""),
                                MiExprV3::WitRecordGet {
                                    interface: "capability-contract".to_string(),
                                    ty_name: "capability-response".to_string(),
                                    record: mb(mvar("sched_resp")),
                                    field: "request-id".to_string(),
                                },
                                mstr("\"}"),
                            ],
                        },
                    },
                    MiStmtV3::Let {
                        name: "put_res".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "blob-store".to_string(),
                            wit_type: blob_put_res_ty.clone(),
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "blob-store".to_string(),
                            func: "put".to_string(),
                            args: vec![mstr("application/json"), mvar("plan_json")],
                        },
                    },
                    MiStmtV3::Let {
                        name: "out_blob".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "foundation".to_string(),
                            wit_type: wnamed("blob-ref"),
                        },
                        init: MiExprV3::WitResultUnwrapOk {
                            interface: "blob-store".to_string(),
                            result_ty: blob_put_res_ty.clone(),
                            result: mb(mvar("put_res")),
                        },
                    },
                ],
                return_expr: Some(MiExprV3::WitRecordNew {
                    interface: "worker-workflow".to_string(),
                    ty_name: "worker-response".to_string(),
                    fields: vec![
                        ("execution-id".to_string(), mvar("exec_id")),
                        ("worker-component".to_string(), mvar("worker_dig")),
                        (
                            "outcome".to_string(),
                            MiExprV3::WitVariantNew {
                                interface: "worker-workflow".to_string(),
                                ty_name: "worker-outcome".to_string(),
                                case_name: "completed".to_string(),
                                payload: Some(mb(mvar("out_blob"))),
                            },
                        ),
                        (
                            "checkpoint".to_string(),
                            MiExprV3::WitOptionSome {
                                interface: "foundation".to_string(),
                                inner_ty: wnamed("blob-ref"),
                                value: mb(mvar("out_blob")),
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
                body: vec![
                    MiStmtV3::Let {
                        name: "get_res".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "blob-store".to_string(),
                            wit_type: blob_get_res_ty.clone(),
                        },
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
                                result: mb(mvar("get_res")),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(MiExprV3::WitResultErr {
                                interface: "component-task".to_string(),
                                result_ty: blob_put_res_ty.clone(),
                                value: Some(mb(MiExprV3::WitResultUnwrapErr {
                                    interface: "blob-store".to_string(),
                                    result_ty: blob_get_res_ty.clone(),
                                    result: mb(mvar("get_res")),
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
                            result: mb(mvar("get_res")),
                        },
                    },
                    MiStmtV3::Let {
                        name: "summary".to_string(),
                        ty: MiValTypeV3::Slice,
                        init: MiExprV3::ConcatSlices {
                            parts: vec![
                                mstr("{\"planner_task_sha256\":\""),
                                MiExprV3::Sha256Hex {
                                    src: mb(mvar("raw")),
                                },
                                mstr("\",\"bytes\":"),
                                MiExprV3::FormatI32Dec {
                                    value: mb(MiExprV3::SliceLen {
                                        src: mb(mvar("raw")),
                                    }),
                                },
                                mstr("}"),
                            ],
                        },
                    },
                ],
                return_expr: Some(MiExprV3::CallWitImport {
                    interface: "blob-store".to_string(),
                    func: "put".to_string(),
                    args: vec![mstr("application/json"), mvar("summary")],
                }),
            },
        ],
    }
}

/// Reference Program 3 (`world: "exchange-service-component"`):
/// - **5 imported callable interfaces**: `blob-store`, `transaction-store`, `clock`, `http-transport`, `key-service`
/// - **1 multi-method exported interface**: `exchange-service` with **4 exported functions**
///   (`create-envelope`, `receive-envelope`, `revoke-authority`, `inspect-transfer`),
///   exercising `key-service.sign-digest`, `clock.now-ms`, `blob-store.get`/`put`, and `Sha256Hex`.
#[must_use]
pub fn reference_multi_interface_exchange_service_ir_v3() -> MultiInterfaceProgramIrV3 {
    let blob_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("blob-ref"))),
        err: Some(Box::new(wnamed("failure"))),
    };
    let sign_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("signature"))),
        err: Some(Box::new(wnamed("failure"))),
    };

    let stamp_helper = MiFunctionDefV3 {
        name: "persist_signed_exchange_doc".to_string(),
        params: vec![
            MiParamDefV3 {
                name: "kind".to_string(),
                ty: MiValTypeV3::Slice,
            },
            MiParamDefV3 {
                name: "subject_hex".to_string(),
                ty: MiValTypeV3::Slice,
            },
        ],
        return_type: MiValTypeV3::WitBox {
            interface: "exchange-service".to_string(),
            wit_type: blob_res_ty.clone(),
        },
        body: vec![
            MiStmtV3::Let {
                name: "now".to_string(),
                ty: MiValTypeV3::I64,
                init: MiExprV3::CallWitImport {
                    interface: "clock".to_string(),
                    func: "now-ms".to_string(),
                    args: Vec::new(),
                },
            },
            MiStmtV3::Let {
                name: "dig".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "foundation".to_string(),
                    wit_type: wnamed("digest"),
                },
                init: MiExprV3::WitRecordNew {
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
                        ("hex".to_string(), mvar("subject_hex")),
                    ],
                },
            },
            MiStmtV3::Let {
                name: "sig_res".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "key-service".to_string(),
                    wit_type: sign_res_ty.clone(),
                },
                init: MiExprV3::CallWitImport {
                    interface: "key-service".to_string(),
                    func: "sign-digest".to_string(),
                    args: vec![mstr("exchange-signing-key"), mvar("dig")],
                },
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::LogicNot {
                    arg: mb(MiExprV3::WitResultIsOk {
                        interface: "key-service".to_string(),
                        result_ty: sign_res_ty.clone(),
                        result: mb(mvar("sig_res")),
                    }),
                },
                then_body: vec![MiStmtV3::Return {
                    value: Some(MiExprV3::WitResultErr {
                        interface: "exchange-service".to_string(),
                        result_ty: blob_res_ty.clone(),
                        value: Some(mb(MiExprV3::WitResultUnwrapErr {
                            interface: "key-service".to_string(),
                            result_ty: sign_res_ty.clone(),
                            result: mb(mvar("sig_res")),
                        })),
                    }),
                }],
                else_body: Vec::new(),
            },
            MiStmtV3::Let {
                name: "sig_rec".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "key-service".to_string(),
                    wit_type: wnamed("signature"),
                },
                init: MiExprV3::WitResultUnwrapOk {
                    interface: "key-service".to_string(),
                    result_ty: sign_res_ty,
                    result: mb(mvar("sig_res")),
                },
            },
            MiStmtV3::Let {
                name: "doc".to_string(),
                ty: MiValTypeV3::Slice,
                init: MiExprV3::ConcatSlices {
                    parts: vec![
                        mstr("{\"kind\":\""),
                        mvar("kind"),
                        mstr("\",\"subject_hex\":\""),
                        mvar("subject_hex"),
                        mstr("\",\"key_id\":\""),
                        MiExprV3::WitRecordGet {
                            interface: "key-service".to_string(),
                            ty_name: "signature".to_string(),
                            record: mb(mvar("sig_rec")),
                            field: "key-id".to_string(),
                        },
                        mstr("\",\"ts_ms\":"),
                        MiExprV3::FormatU64Dec {
                            value: mb(mvar("now")),
                        },
                        mstr("}"),
                    ],
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::CallWitImport {
                    interface: "blob-store".to_string(),
                    func: "put".to_string(),
                    args: vec![mstr("application/json"), mvar("doc")],
                }),
            },
        ],
    };

    let extract_hex = |param_var: &str| MiExprV3::WitRecordGet {
        interface: "foundation".to_string(),
        ty_name: "digest".to_string(),
        record: mb(MiExprV3::WitRecordGet {
            interface: "foundation".to_string(),
            ty_name: "blob-ref".to_string(),
            record: mb(mvar(param_var)),
            field: "content-digest".to_string(),
        }),
        field: "hex".to_string(),
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r20-multi-interface-exchange-service".to_string(),
        world_name: "exchange-service-component".to_string(),
        custom_wit_sources: Vec::new(),
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![stamp_helper],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "exchange-service".to_string(),
                func: "create-envelope".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::CallFn {
                    name: "persist_signed_exchange_doc".to_string(),
                    args: vec![mstr("create-envelope"), extract_hex("transfer-request")],
                }),
            },
            MiExportFuncImplV3 {
                interface: "exchange-service".to_string(),
                func: "receive-envelope".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::CallFn {
                    name: "persist_signed_exchange_doc".to_string(),
                    args: vec![mstr("receive-envelope"), extract_hex("envelope")],
                }),
            },
            MiExportFuncImplV3 {
                interface: "exchange-service".to_string(),
                func: "revoke-authority".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::CallFn {
                    name: "persist_signed_exchange_doc".to_string(),
                    args: vec![mstr("revoke-authority"), extract_hex("revocation-request")],
                }),
            },
            MiExportFuncImplV3 {
                interface: "exchange-service".to_string(),
                func: "inspect-transfer".to_string(),
                body: vec![MiStmtV3::Let {
                    name: "id_sha".to_string(),
                    ty: MiValTypeV3::Slice,
                    init: MiExprV3::Sha256Hex {
                        src: mb(mvar("transfer-id")),
                    },
                }],
                return_expr: Some(MiExprV3::CallFn {
                    name: "persist_signed_exchange_doc".to_string(),
                    args: vec![mstr("inspect-transfer"), mvar("id_sha")],
                }),
            },
        ],
    }
}

/// Reference Program 4 (Custom Non-Factory WIT Package `acme:analytics@1.0.0`):
/// Proves `ProgramIrV3` / `compiler-tool` compiles **arbitrary external multi-interface WIT worlds**
/// outside `wasm-biotic:factory@0.1.0`, including `flags`, `enum`, `variant` with mixed `I32`/`I64`
/// flat-slot joining (`join(I32, I64) = I64`), `record`, `list<T>`, `result`, **2 imported interfaces**,
/// and **2 exported interfaces** (one nominal ADT interface + one pure scalar 0-type interface).
pub const CUSTOM_ACME_ANALYTICS_WIT: &str = r#"
package acme:analytics@1.0.0;

interface types {
    flags sample-flags {
        urgent,
        authenticated,
        compressed,
    }

    enum severity {
        info,
        warn,
        critical,
    }

    variant metric-value {
        counter(u32),
        latency-ns(u64),
        label(string),
    }

    record telemetry-event {
        source: string,
        sev: severity,
        attrs: sample-flags,
        metric: metric-value,
    }

    record batch-summary {
        accepted-count: u32,
        total-score: u64,
        digest-hex: string,
    }
}

interface kv-store {
    lookup-weight: func(source: string) -> u32;
}

interface telemetry-sink {
    use types.{batch-summary};
    emit-summary: func(summary: batch-summary) -> result<u64, string>;
}

interface stream-engine {
    use types.{telemetry-event, batch-summary};
    ingest-batch: func(events: list<telemetry-event>) -> result<batch-summary, string>;
    classify-event: func(ev: telemetry-event) -> u64;
}

interface health-probe {
    ping: func(nonce: u32) -> u64;
}

world analytics-processor {
    import kv-store;
    import telemetry-sink;
    export stream-engine;
    export health-probe;
}
"#;

#[must_use]
pub fn reference_custom_analytics_multi_interface_ir_v3() -> MultiInterfaceProgramIrV3 {
    let score_fn = MiFunctionDefV3 {
        name: "score_single_event".to_string(),
        params: vec![MiParamDefV3 {
            name: "ev".to_string(),
            ty: MiValTypeV3::WitBox {
                interface: "types".to_string(),
                wit_type: wnamed("telemetry-event"),
            },
        }],
        return_type: MiValTypeV3::I64,
        body: vec![
            MiStmtV3::Let {
                name: "src".to_string(),
                ty: MiValTypeV3::Slice,
                init: MiExprV3::WitRecordGet {
                    interface: "types".to_string(),
                    ty_name: "telemetry-event".to_string(),
                    record: mb(mvar("ev")),
                    field: "source".to_string(),
                },
            },
            MiStmtV3::Let {
                name: "w".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::CallWitImport {
                    interface: "kv-store".to_string(),
                    func: "lookup-weight".to_string(),
                    args: vec![mvar("src")],
                },
            },
            MiStmtV3::Let {
                name: "m".to_string(),
                ty: MiValTypeV3::WitBox {
                    interface: "types".to_string(),
                    wit_type: wnamed("metric-value"),
                },
                init: MiExprV3::WitRecordGet {
                    interface: "types".to_string(),
                    ty_name: "telemetry-event".to_string(),
                    record: mb(mvar("ev")),
                    field: "metric".to_string(),
                },
            },
            MiStmtV3::Let {
                name: "base".to_string(),
                ty: MiValTypeV3::I64,
                init: mi64(0),
            },
            MiStmtV3::IfElse {
                cond: MiExprV3::WitVariantIsCase {
                    interface: "types".to_string(),
                    ty_name: "metric-value".to_string(),
                    variant: mb(mvar("m")),
                    case_name: "latency-ns".to_string(),
                },
                then_body: vec![MiStmtV3::SetLocal {
                    name: "base".to_string(),
                    value: MiExprV3::WitVariantPayload {
                        interface: "types".to_string(),
                        ty_name: "metric-value".to_string(),
                        variant: mb(mvar("m")),
                        case_name: "latency-ns".to_string(),
                    },
                }],
                else_body: vec![MiStmtV3::IfElse {
                    cond: MiExprV3::WitVariantIsCase {
                        interface: "types".to_string(),
                        ty_name: "metric-value".to_string(),
                        variant: mb(mvar("m")),
                        case_name: "counter".to_string(),
                    },
                    then_body: vec![MiStmtV3::SetLocal {
                        name: "base".to_string(),
                        value: MiExprV3::I64FromU32 {
                            arg: mb(MiExprV3::WitVariantPayload {
                                interface: "types".to_string(),
                                ty_name: "metric-value".to_string(),
                                variant: mb(mvar("m")),
                                case_name: "counter".to_string(),
                            }),
                        },
                    }],
                    else_body: vec![MiStmtV3::SetLocal {
                        name: "base".to_string(),
                        value: MiExprV3::I64FromU32 {
                            arg: mb(MiExprV3::SliceLen {
                                src: mb(MiExprV3::WitVariantPayload {
                                    interface: "types".to_string(),
                                    ty_name: "metric-value".to_string(),
                                    variant: mb(mvar("m")),
                                    case_name: "label".to_string(),
                                }),
                            }),
                        },
                    }],
                }],
            },
            MiStmtV3::Let {
                name: "attrs".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::WitRecordGet {
                    interface: "types".to_string(),
                    ty_name: "telemetry-event".to_string(),
                    record: mb(mvar("ev")),
                    field: "attrs".to_string(),
                },
            },
            MiStmtV3::Let {
                name: "urgent_mask".to_string(),
                ty: MiValTypeV3::I32,
                init: MiExprV3::WitFlags {
                    interface: "types".to_string(),
                    ty_name: "sample-flags".to_string(),
                    active_flags: vec!["urgent".to_string()],
                },
            },
            MiStmtV3::Let {
                name: "mult".to_string(),
                ty: MiValTypeV3::I64,
                init: MiExprV3::Select {
                    cond: mb(MiExprV3::BitAndI32 {
                        lhs: mb(mvar("attrs")),
                        rhs: mb(mvar("urgent_mask")),
                    }),
                    when_true: mb(mi64(2)),
                    when_false: mb(mi64(1)),
                },
            },
            MiStmtV3::Return {
                value: Some(MiExprV3::MulI64 {
                    lhs: mb(MiExprV3::AddI64 {
                        lhs: mb(mvar("base")),
                        rhs: mb(MiExprV3::I64FromU32 { arg: mb(mvar("w")) }),
                    }),
                    rhs: mb(mvar("mult")),
                }),
            },
        ],
    };

    let sink_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wprim(WitPrimV3::U64))),
        err: Some(Box::new(wprim(WitPrimV3::String))),
    };
    let ingest_res_ty = WitTypeExprV3::Result {
        ok: Some(Box::new(wnamed("batch-summary"))),
        err: Some(Box::new(wprim(WitPrimV3::String))),
    };

    MultiInterfaceProgramIrV3 {
        schema: MULTI_INTERFACE_WIT_PROGRAM_SCHEMA_V3.to_string(),
        species_id: "r20-custom-acme-analytics-processor".to_string(),
        world_name: "analytics-processor".to_string(),
        custom_wit_sources: vec![CUSTOM_ACME_ANALYTICS_WIT.to_string()],
        initial_memory_pages: 2,
        max_memory_pages: 8,
        functions: vec![score_fn],
        exports: vec![
            MiExportFuncImplV3 {
                interface: "stream-engine".to_string(),
                func: "ingest-batch".to_string(),
                body: vec![
                    MiStmtV3::Let {
                        name: "n".to_string(),
                        ty: MiValTypeV3::I32,
                        init: MiExprV3::WitListLen {
                            list: mb(mvar("events")),
                        },
                    },
                    MiStmtV3::Let {
                        name: "i".to_string(),
                        ty: MiValTypeV3::I32,
                        init: mi32(0),
                    },
                    MiStmtV3::Let {
                        name: "acc".to_string(),
                        ty: MiValTypeV3::I64,
                        init: mi64(0),
                    },
                    MiStmtV3::WhileBounded {
                        max_iters: 1024,
                        cond: MiExprV3::LtI32 {
                            lhs: mb(mvar("i")),
                            rhs: mb(mvar("n")),
                        },
                        body: vec![
                            MiStmtV3::Let {
                                name: "item".to_string(),
                                ty: MiValTypeV3::WitBox {
                                    interface: "types".to_string(),
                                    wit_type: wnamed("telemetry-event"),
                                },
                                init: MiExprV3::WitListGet {
                                    interface: "types".to_string(),
                                    elem_ty: wnamed("telemetry-event"),
                                    list: mb(mvar("events")),
                                    index: mb(mvar("i")),
                                },
                            },
                            MiStmtV3::SetLocal {
                                name: "acc".to_string(),
                                value: MiExprV3::AddI64 {
                                    lhs: mb(mvar("acc")),
                                    rhs: mb(MiExprV3::CallFn {
                                        name: "score_single_event".to_string(),
                                        args: vec![mvar("item")],
                                    }),
                                },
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
                    MiStmtV3::Let {
                        name: "summary".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "types".to_string(),
                            wit_type: wnamed("batch-summary"),
                        },
                        init: MiExprV3::WitRecordNew {
                            interface: "types".to_string(),
                            ty_name: "batch-summary".to_string(),
                            fields: vec![
                                ("accepted-count".to_string(), mvar("n")),
                                ("total-score".to_string(), mvar("acc")),
                                (
                                    "digest-hex".to_string(),
                                    MiExprV3::Sha256Hex {
                                        src: mb(MiExprV3::FormatU64Dec {
                                            value: mb(mvar("acc")),
                                        }),
                                    },
                                ),
                            ],
                        },
                    },
                    MiStmtV3::Let {
                        name: "sink_res".to_string(),
                        ty: MiValTypeV3::WitBox {
                            interface: "telemetry-sink".to_string(),
                            wit_type: sink_res_ty.clone(),
                        },
                        init: MiExprV3::CallWitImport {
                            interface: "telemetry-sink".to_string(),
                            func: "emit-summary".to_string(),
                            args: vec![mvar("summary")],
                        },
                    },
                    MiStmtV3::IfElse {
                        cond: MiExprV3::LogicNot {
                            arg: mb(MiExprV3::WitResultIsOk {
                                interface: "telemetry-sink".to_string(),
                                result_ty: sink_res_ty.clone(),
                                result: mb(mvar("sink_res")),
                            }),
                        },
                        then_body: vec![MiStmtV3::Return {
                            value: Some(MiExprV3::WitResultErr {
                                interface: "stream-engine".to_string(),
                                result_ty: ingest_res_ty.clone(),
                                value: Some(mb(MiExprV3::WitResultUnwrapErr {
                                    interface: "telemetry-sink".to_string(),
                                    result_ty: sink_res_ty,
                                    result: mb(mvar("sink_res")),
                                })),
                            }),
                        }],
                        else_body: Vec::new(),
                    },
                ],
                return_expr: Some(MiExprV3::WitResultOk {
                    interface: "stream-engine".to_string(),
                    result_ty: ingest_res_ty,
                    value: Some(mb(mvar("summary"))),
                }),
            },
            MiExportFuncImplV3 {
                interface: "stream-engine".to_string(),
                func: "classify-event".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::CallFn {
                    name: "score_single_event".to_string(),
                    args: vec![mvar("ev")],
                }),
            },
            MiExportFuncImplV3 {
                interface: "health-probe".to_string(),
                func: "ping".to_string(),
                body: Vec::new(),
                return_expr: Some(MiExprV3::AddI64 {
                    lhs: mb(MiExprV3::I64FromU32 {
                        arg: mb(mvar("nonce")),
                    }),
                    rhs: mb(mi64(1_000_000)),
                }),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structured_program_codegen::{ProgramIrV3, compile_program_ir_v3_to_component_wasm};

    fn maybe_wasm_tools_validate_component(bytes: &[u8], label: &str) {
        assert_eq!(
            &bytes[..8],
            b"\0asm\x0d\0\x01\0",
            "{label}: invalid W3C Component Model header"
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
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn wasm-tools");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(bytes)
                .expect("write wasm bytes");
            let out = child.wait_with_output().expect("wait wasm-tools");
            assert!(
                out.status.success(),
                "{label}: wasm-tools validate failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn parses_all_24_factory_wit_worlds_and_computes_canonical_abi_layouts() {
        let bundle = parse_wit_sources_v3(&FACTORY_WIT_SOURCES).expect("parse factory WIT");
        assert_eq!(bundle.worlds.len(), 24);
        for world_name in bundle.worlds.keys() {
            let model = resolve_wit_world_v3(&bundle, world_name).expect("resolve world");
            assert!(
                !model.exports.is_empty(),
                "{world_name} must export >= 1 interface"
            );
        }
        let sched = resolve_wit_world_v3(&bundle, "scheduling-service-component").unwrap();
        let invoke_abi = &sched.resolved_funcs[&(
            "wasm-biotic:factory/scheduling-service@0.1.0".to_string(),
            "invoke".to_string(),
        )];
        assert!(
            invoke_abi.indirect_params,
            "capability-request has 37 flat params (> 16) -> indirect_params must be true"
        );
        assert_eq!(invoke_abi.flat_params.len(), 37);
        assert!(invoke_abi.indirect_results);
    }

    #[test]
    fn compiles_all_four_reference_multi_interface_wit_components_and_validates_binaries() {
        for (label, ir) in [
            (
                "scheduling-service-component",
                reference_multi_interface_scheduling_service_ir_v3(),
            ),
            (
                "planner-worker-component",
                reference_multi_interface_planner_worker_ir_v3(),
            ),
            (
                "exchange-service-component",
                reference_multi_interface_exchange_service_ir_v3(),
            ),
            (
                "acme-analytics-processor",
                reference_custom_analytics_multi_interface_ir_v3(),
            ),
        ] {
            let compiled = compile_multi_interface_program_ir_v3(&ir).expect(label);
            maybe_wasm_tools_validate_component(&compiled.component_wasm_bytes, label);

            // Also verify unified `ProgramIrV3::from_multi_interface` produces the exact bit-identical binary!
            let wrapped = ProgramIrV3::from_multi_interface(ir);
            let via_v3 = compile_program_ir_v3_to_component_wasm(&wrapped).expect(label);
            assert_eq!(via_v3.component_digest_hex, compiled.component_sha256);
            assert_eq!(via_v3.component_wasm_bytes, compiled.component_wasm_bytes);
            assert_eq!(
                via_v3.target_wit_world.as_deref(),
                Some(compiled.world_name.as_str())
            );
        }
    }

    #[test]
    fn rejects_missing_world_export_or_unimported_interface_call() {
        let mut incomplete = reference_multi_interface_planner_worker_ir_v3();
        incomplete.exports.pop(); // drop `component-task.run`
        let err = incomplete.validate().unwrap_err();
        assert_eq!(err.code, "missing-world-export-impl-v3");

        let mut unimported = reference_multi_interface_scheduling_service_ir_v3();
        unimported.exports[0].body.insert(
            0,
            MiStmtV3::Expr {
                expr: MiExprV3::CallWitImport {
                    interface: "key-service".to_string(),
                    func: "random-bytes".to_string(),
                    args: vec![mi32(16)],
                },
            },
        );
        let err2 = unimported.validate().unwrap_err();
        assert_eq!(err2.code, "unimported-wit-interface-call");
    }
}
