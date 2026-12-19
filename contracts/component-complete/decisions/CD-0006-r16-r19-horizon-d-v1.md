# CD-0006: Horizon D (`R16`–`R19`) Multi-Function Dynamic-Heap Synthesis, CA/CT Transport `v2` & Capability-Attenuated Delegated Self-Certification

- **Status:** Accepted (`2026-12-19`)
- **Normative contract:** [`../R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md`](../R16_R19_HORIZON_D_SYNTHESIS_EGRESS_DELEGATION.md)
- **Builds upon:** [`CD-0002`](CD-0002-bounded-http-transport-v1.md), [`CD-0004`](CD-0004-r6-r10-self-hosting-north-star-v1.md), [`CD-0005`](CD-0005-r11-r15-horizon-c-live-synthesis-v1.md)

## Context

Following Horizon C (`R11`–`R15`), three technical boundaries remained:
1. In-Wasm zero-`rustc` codegen (`GenomeIrV2`) was single-function and lacked general structured loops and dynamic linear-memory heap containers (`Vec` / `HashMap`).
2. `HttpTransportConstraintsV1` pinned only leaf SPKI digests (`peer_spki_sha256`), requiring constraint re-signing across routine CDN leaf-certificate rotations.
3. Package admission (`SignedReleaseCertification` `v1`) required an online/external root `TrustedCertifier` signature on every self-hosted generation because delegating an unattenuated certifier key to Wasm would allow capability escalation.

## Decision

1. **`ProgramIrV3` (`R16`):** Add `#![no_std]` multi-function procedural codegen with structured `IfElse` / hardware-step-bounded `WhileBounded` control flow and a `memory.grow`-backed dynamic linear-memory heap supporting growable `Vec<i32>` and open-addressed FNV-1a `HashMap<Slice, i32>` inside `components/service-policy-core` and `components/compiler-tool`, keeping `wit/wasm-biotic/*.wit` untouched.
2. **`HttpTransportConstraintsV2` (`R17`):** Add opt-in `v2` TLS confinement in `kernel/src/http_transport.rs`, `src/component_graph.rs`, and `tools/independent-substrate`, supporting `issuer_spki_sha256` (Intermediate/Root CA SPKI pinning) + X.509v3 RFC 6962 Embedded `SignedCertificateTimestampList` (`OID 1.3.6.1.4.1.11129.2.4.2`) verification with zero new crate dependencies and 100% `v1` backward compatibility.
3. **`DelegatedCertifierWarrantV1` & `SignedReleaseCertificationV2` (`R18`/`R19`):** Allow root `TrustedCertifier` ($K_{\text{root}}$) to sign a bounded epoch warrant to a non-exportable `key-service` key ($K_{\text{epoch}}$) operated by `#![no_std]` `exchange-service.wasm`, while `wasm-biotic-kernel` and `independent-substrate` enforce pinned-node invariance (`simplex-sentinel`, `closure-evaluator`), per-consumer capability subset monotonicity (`Grants(G') ⊆ WarrantCeiling`), admitted `previous_graph` lineage, and `max_delegated_generations`. Regenerate `kernel/native-tcb.json` deterministically via `kernel/tools/native_tcb_inventory.py --write`.

## Consequences

- `wit/wasm-biotic/*.wit` remains byte-for-byte frozen (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`).
- `kernel/Cargo.toml` and `kernel/Cargo.lock` add zero external dependencies and preserve all `native_boundary.rs` negative attestations.
- Self-hosted generations `G1..G3` can be synthesized, composed, and certified autonomously inside `#![no_std]` Wasm after $K_{\text{root}}$ is retired offline, without permitting capability escalation or watchdog tampering.
