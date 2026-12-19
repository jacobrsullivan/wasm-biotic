# Normative Specification — Horizon D (`R16`–`R19`): Multi-Function Dynamic-Heap Synthesis, CA/CT Egress Confinement & Capability-Attenuated Delegated Self-Certification

- **Contract version:** `0.1.0`
- **WIT package:** `wasm-biotic:factory@0.1.0` (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633` — **unmodified**)
- **Decision record:** [`decisions/CD-0006-r16-r19-horizon-d-v1.md`](decisions/CD-0006-r16-r19-horizon-d-v1.md)
- **Companion schemas:**
  - [`http-transport-constraints-v2.schema.json`](http-transport-constraints-v2.schema.json)
  - [`delegated-certifier-warrant-v1.schema.json`](delegated-certifier-warrant-v1.schema.json)

`MUST`, `MUST NOT`, `SHOULD`, and `MAY` are normative terms.

---

## 1. Scope & Epistemic Boundary (Principle 5)

Horizon D (`R16` through `R19`) resolves three structural limits of Horizon C (`R11`–`R15`):

1. **Multi-Function Imperative & Dynamic-Heap In-Wasm Synthesis (`R16`):** Extends `#![no_std]` zero-`rustc` Component Model codegen from single-function flat DAGs (`GenomeIrV2`) to modular multi-function programs (`ProgramIrV3`) with typed mutable locals, structured `if/else` and step-bounded `while` loops, and `memory.grow`-backed dynamic linear-memory heap containers (`Vec<i32>` and open-addressed FNV-1a `HashMap<Slice, i32>`).
2. **Rotation-Resilient CA-Chain & RFC 6962 CT-SCT Egress Confinement (`R17`):** Introduces `wasm-biotic.http-transport-constraints.v2`, allowing signed per-principal TLS 1.3 transport constraints to pin Intermediate/Root CA SPKI digests (`issuer_spki_sha256`) paired with embedded X.509v3 RFC 6962 `SignedCertificateTimestampList` (`OID 1.3.6.1.4.1.11129.2.4.2`) verification so CDN-fronted TLS leaf rotations succeed without constraint re-signing while rogue CAs and unlogged certificates fail closed.
3. **Capability-Attenuated Delegated Self-Certification (`R18` & `R19`):** Introduces `wasm-biotic.delegated-certifier-warrant.v1` and `wasm-biotic.release-certification.v2`, allowing an offline root `TrustedCertifier` ($K_{\text{root}}$) to delegate bounded generational signing authority to a non-exportable native `key-service` key ($K_{\text{epoch}}$) operated by `#![no_std]` Wasm while the kernel and independent substrate enforce strict non-escalation (`Grants(G') ⊆ WarrantCeiling`), pinned immutable watchdog/evaluator nodes (`simplex-sentinel`, `closure-evaluator`), lineage continuity, and finite generation quotas.

In strict adherence to Principle 5:
- Modifying `kernel/src/{certification.rs, http_transport.rs, local.rs, root_runtime.rs, lib.rs}` MUST preserve policy neutrality (zero factory role/service/workflow domain vocabulary, zero new external crate dependencies, zero WASI/process/shell escapes) and MUST deterministically regenerate [`../../kernel/native-tcb.json`](../../kernel/native-tcb.json) via `python3 kernel/tools/native_tcb_inventory.py --write`.
- All `v1` schemas (`http-transport-constraints.v1`, `release-certification.v1`) and retained `R0`–`R15` artifacts MUST remain 100% backward-compatible and unmodified.
- Horizon D closure is evaluated inside `#![no_std]` `closure-evaluator.wasm` on its own schema (`wasm-biotic.horizon-d-decision.v1`) with `external_qualification_claimed: false`, keeping Horizon B (`R5` external operational closure) `not_yet` until external human `R5-C4`/`R5-C5` counter-signatures occur.

---

## 2. Gate `R16`: Multi-Function Dynamic-Heap `ProgramIrV3` Synthesis

1. `ProgramIrV3` (`wasm-biotic.program-ir.v3`) MUST support:
   - Acyclic multi-function definitions (`FunctionDefV3`) compiled into distinct Core Wasm functions invoked via Wasm `call`;
   - Typed mutable local variables, structured `IfElse`, `Break`, `Return`, and `WhileBounded { max_iters, cond, body }` loops whose emitted Wasm bytecode enforces `iter < max_iters` in hardware;
   - A bounds-checked dynamic linear-memory heap allocator (`memory.size` / `memory.grow` up to `max_memory_pages`, reset on `cabi_post_*`) backing dynamic `Vec<i32>` (capacity-doubling reallocation + bounded in-place sort) and open-addressed FNV-1a `HashMap<Slice, i32>` (dynamic table growth/rehashing + byte-slice equality);
   - Direct `#![no_std]` emission of W3C Component Model `.wasm` binaries targeting both `wasm-biotic:factory/admitted-tool-component@0.1.0` (`1` `blob-store` import) and `wasm-biotic:factory/pure-zero-import-task-component@0.1.0` (`0` imports).
2. Compilation MUST execute inside `#![no_std]` `compiler-tool.wasm` with `0` `rustc` or `wasm-tools` invocations, and every emitted `.wasm` MUST pass `wasm-tools validate --features component-model` and match the `#![no_std]` reference interpreter bit-for-bit in Wasmtime across at least 3 distinct multi-function heap workloads.

---

## 3. Gate `R17`: Rotation-Resilient CA-Chain & CT-SCT Transport (`v2`)

1. `wasm-biotic.http-transport-constraints.v2` MUST preserve all `v1` origin, CIDR, DNS anti-rebinding, method, header, body, timeout, concurrency, redirect-denial, credential non-reflection, and single-dispatch `OutcomeUnknown` invariants.
2. Each `HttpOriginV2` TLS policy (`HttpTlsConstraintsV2`) MUST specify `minimum_version: "tls-1.3"`, exact `server_name == host`, at least one non-empty pin set among `leaf_spki_sha256` and `issuer_spki_sha256`, and optional `certificate_transparency` (`require_embedded_scts`, `min_distinct_logs >= 1`, optional `trusted_log_ids_sha256`).
3. When `issuer_spki_sha256` is non-empty, both `wasm-biotic-kernel` and `wasm-biotic-independent-substrate` MUST verify via WebPKI that the server certificate chains cryptographically to a trusted root AND that at least one authenticated intermediate or trust-anchor certificate in the chain has an SPKI SHA-256 digest in `issuer_spki_sha256`.
4. When `certificate_transparency.require_embedded_scts` is `true`, the TLS verifier MUST parse the leaf X.509v3 extension `1.3.6.1.4.1.11129.2.4.2` (`SignedCertificateTimestampList`), validate RFC 6962 `v1` SCT framing and non-future timestamps, enforce `distinct_log_ids >= min_distinct_logs`, and enforce membership in `trusted_log_ids_sha256` whenever non-empty.

---

## 4. Gate `R18` & `R19`: Capability-Attenuated Delegated Self-Certification & Autonomous `G0 → G3` Closure

1. `DelegatedCertifierWarrantV1` (`wasm-biotic.delegated-certifier-warrant.v1`) is signed offline once by the operator-pinned `TrustedCertifier` ($K_{\text{root}}$) and binds:
   - `delegated_public_key_hex` / `delegated_key_id` ($K_{\text{epoch}}$, held non-exportably in native `key-service`),
   - `native_tcb_inventory_digest` and `wit_package_digest`,
   - `lineage_anchor_graph_digest` and `max_delegated_generations` (`>= 1`),
   - `pinned_immutable_nodes` (MUST include `simplex-sentinel` and `closure-evaluator`),
   - `max_ceilings` (`CapabilityConstraintsV1`) and `allowed_consumer_grants` (map of `consumer -> Vec<AllowedGrantV1>` fixing upper-bound `(capability, scope, constraints)` triples).
2. `SignedReleaseCertificationV2` (`wasm-biotic.release-certification.v2`) carries `warrant`, `delegation_generation`, `statement` (`ReleaseCertificationStatement`), and `delegated_signature`.
3. Both `wasm-biotic-kernel` and `wasm-biotic-independent-substrate` MUST verify on package load/admission:
   - $K_{\text{root}}$'s Ed25519 signature over `warrant`;
   - $K_{\text{epoch}}$'s Ed25519 signature over `(warrant_digest, delegation_generation, statement)`;
   - `1 <= delegation_generation <= warrant.max_delegated_generations`;
   - `manifest.previous_graph` is `Some(prev)` where `prev == warrant.lineage_anchor_graph_digest` or `prev` is already admitted in the mechanism store;
   - Every `(node_id, pinned_digest)` in `warrant.pinned_immutable_nodes` appears unchanged in `manifest.nodes` and `statement.raw_artifacts`;
   - Every node's `(capability, scope, constraints)` grants in `manifest.nodes` and `SubstrateProfile` are a subset (`⊆`) of `warrant.allowed_consumer_grants[node_id]`, and `profile.ceilings` does not exceed `warrant.max_ceilings`.
4. In `R19`, after $K_{\text{root}}$ signs `G0` (`v1`) and one `DelegatedCertifierWarrantV1`, $K_{\text{root}}$'s private key MUST be dropped; generations `G1`, `G2`, `G_fault` (rolled back to `G2` by pinned `simplex-sentinel`), and `G3` MUST be synthesized (`R16` + live `R17` CA/CT OpenRouter), composed (`R13`), and certified (`R18` `SignedReleaseCertificationV2` via `#![no_std]` `exchange-service.wasm` + `key-service`) wholly inside Wasm, admitted by both `wasm-biotic-kernel` and `independent-substrate`, and qualified by `closure-evaluator.wasm` on booted `G3` (`status: "closed"`, `18/18` negative controls).
