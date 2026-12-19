# Horizon D (`R16`–`R19`) Retained Qualification Artifacts

Non-secret, content-addressed, canonical-JSON qualification evidence for **Horizon D: Multi-Function Dynamic-Heap Synthesis, Rotation-Resilient CA-Chain + RFC 6962 CT-SCT Egress & Capability-Attenuated Delegated Self-Certification (`R16`–`R19`)**, evaluated inside `#![no_std]` `closure-evaluator.wasm` on booted self-certified Generation `G3` (`status: "closed"`, `external_qualification_claimed: false`) and cross-verified across `G0 → G1 → G2 → G3` by `wasm-biotic-independent-substrate`.

## Frozen Architectural & Epistemic Pins

- **WIT Contract (`wit/wasm-biotic/*.wit`)**: `sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633` (`0` diff lines across all 8 host primitives and 21 semantic component worlds).
- **8-Interface Native TCB Inventory (`kernel/native-tcb.json`)**: `sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`.
- **Generational Lineage**:
  - `G0` (`v1` root-certified anchor): `sha256:d13743820a503c638f69b26dfa7f676ea41074bb16eb34fbd36b0eb47e1a3f3f`
  - `G1` (`v2` self-certified gen `1`, live-OpenRouter-synthesized `ProgramIrV3` tool): `sha256:4da9b17737edd48f2c8478b51dc06c5861d9ad4696bb5cd23846f89b40905be0`
  - `G2` (`v2` self-certified gen `2`, multi-function dynamic-HashMap `ProgramIrV3` + `#![no_std]` in-Wasm graph composition): `sha256:406c3a4f1d6da6becee4512e4878151410bd24787b97d99290f474047efb1f47`
  - `G_fault` (`v2` self-certified gen `3`, regressed probe automatically rolled back to `G2` by warrant-pinned `simplex-sentinel`): `sha256:1636baeea9dc5377c5e5f8164843e123e95277f9ad863a2bfa9805c96dc8de18`
  - `G3` (`v2` self-certified gen `4`, zero-import `ProgramIrV3` assimilation + strictly attenuated `SubstrateProfileV2` dropping `http-transport`): `sha256:fc8cc6ef2e71e8e31e0311244e00019b08cfc6184233f592edb1c996703259fa`
- **Capability-Attenuated Warrant (`DelegatedCertifierWarrantV1`)**: `sha256:93b08c82c0d7a3034857d364312334f25c1c9fbd87aace35ee0a9cb78a701d9f` (pinning `simplex-sentinel` `sha256:90c98f04cd6c080629b5924eeb1e03b2d2bec8ecd1a6a32b542b55985c544eee` and `closure-evaluator` `sha256:0f7fd202c6b0e18f26d26418a0099c78a1924eb4ff30256c21cb7a62083f9ded`).

## Retained Evidence Files

| File | Schema | Purpose |
| --- | --- | --- |
| `r16-program-ir-v3-synthesis.json` | `wasm-biotic.r16-program-ir-v3-synthesis-evidence.v1` | Zero-`rustc` `#![no_std]` in-Wasm `compiler-tool.wasm` synthesis of 3 multi-function dynamic-heap `ProgramIrV3` workloads (`r16-token-frequency-histogram` with `2x`-rehashing FNV-1a `HashMap<Slice, i32>`, `r16-sliding-window-iqr-detector` with `2x`-growing `Vec<i32>` + `VecSortAsc`, and zero-import `r16-pure-dag-toposort-validator`), static recursion/loop rejection, bit-identical interpreter vs. Wasmtime parity, and 64-call `cabi_post_*` arena reset. |
| `r17-ca-chain-ct-sct-egress.json` | `wasm-biotic.r17-ca-chain-ct-sct-egress-evidence.v1` | Local TLS 1.3 leaf-key rotation (`Leaf_A → Leaf_B`) under one unchanged `HttpTransportConstraintsV2` (`0` leaf SPKI pins, Intermediate CA SPKI pin + 2 distinct CT logs) plus rogue-CA/certificate-stuffing & bad-SCT rejections, and live TLS 1.3 OpenRouter multi-turn `ProgramIrV3` CEGIS synthesis (`0` leaf SPKI pins, Intermediate CA SPKI pin `908769e8...`, `2` embedded RFC 6962 CT logs, `0` replay HTTP dispatches, `0` secret bytes leaked). |
| `r18-delegated-certification.json` | `wasm-biotic.r18-delegated-certification-evidence.v1` | Disjoint offline root ($K_{\text{root}}$ retired before `G1`) and non-exportable `key-service` delegated key ($K_{\text{epoch}}$) custody, `0`-network in-Wasm `SignedReleaseCertificationV2` signing inside `exchange-service.wasm` across monotonic generations `1..=4`, and all 7 escalation/attenuation negative controls rejected fail-closed. |
| `r19-horizon-d-closure.json` | `wasm-biotic.r19-horizon-d-closure-evidence.v1` | End-to-end `G0 → G1 → G2 → (G_fault → G2) → G3` autonomous self-certified evolution, strict capability attenuation to zero-network `SubstrateProfileV2` on `G3`, post-activation 6-worker factory job + restart durability, and independent-substrate `verify-lineage` acceptance across `G0`–`G3`. |
| `horizon-d-dossier.json` | `wasm-biotic.horizon-d-dossier.v1` | Content-addressed Horizon D closure dossier (`sha256:0e139a4ed28bcbf0a05f5b3dd58ad716fc451e871d52fa07711a7752fd3f0c65`). |
| `horizon-d-decision.json` | `wasm-biotic.horizon-d-decision.v1` | In-Wasm `closure-evaluator.wasm` decision (`status: "closed"`, `external_qualification_claimed: false`, `sha256:d9fa78a66b1c5303e0ea4ff535a74905acfcf79c9da09de639505cab0f829c15`). |
| `negative-controls.json` | `wasm-biotic.r16-r19-negative-controls.v1` | 18/18 fail-closed negative-control matrix executed directly against `#![no_std]` `closure-evaluator.wasm` on booted self-certified `G3`. |

## Verification Commands

```bash
# Offline deterministic verification of all retained Horizon D artifacts and TCB/WIT pins:
python3 tools/test_r16_r19_horizon_d.py

# Live regeneration (requires OpenSSL 3, wasm-tools, and OPENROUTER_API_KEY in env):
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  horizon-d-qualify --out artifacts/component-complete/horizon-d-r16-r19
```
