# Act II (`R22`) — *"Ship of Theseus"*: Warrant-Governed Multi-Organ Self-Replacement (`G0` → `G6`)

Retained empirical proof artifact for **Act II (`R22`)** of the **Biotic Genesis** 3-Act Flagship Experiment:
[`r22-ship-of-theseus-lineage.json`](./r22-ship-of-theseus-lineage.json) (`sha256:bc33d95f2fe41a38b83f4130f8b2cd23721d775b02b5f1769486cad8641fd100`).

## Summary of What Was Proven

1. **Retired Offline Root Authority (`G0` Anchor → `DelegatedCertifierWarrantV1`):**
   - Booted the 25-node `rustc`-compiled factory (`G0`, `sha256:d12defbb3e3a6d8c4f0d2cf5d855c7417cab97890107d47fe8bb2cba7896a861`, `39` host aliases) under an offline root Ed25519 keypair (`sha256:9ce3afc1bea02b71ea6efdfb78de2a6c3d96af93b81a90ae1ea8a5f738e7e67f`), issued **one** `DelegatedCertifierWarrantV1` (`sha256:daf937339cdd0c27f2d10bcd14537bbb1777aa31bb809f3431aeed7c5993759f`, `max_delegated_generations = 6`, pinning `closure-evaluator` and `simplex-sentinel`), and **permanently destroyed the offline root private key before `G1`**.
   - Every subsequent healthy release (`G1`, `G2`, `G3`, `G5`, `G6`) and faulted canary (`G_fault`, generation `4`) was **self-certified (`SignedReleaseCertificationV2`) entirely inside `#![no_std]` `exchange-service.wasm`** (`0` network calls during signing).

2. **Majority (`13 / 25` = `52.0%`) Zero-`rustc` Organ Self-Replacement (`0` `rustc`, `0` `wasm-tools`):**
   - **Epoch 1 (`G0 → G1`, `3/25` = `12%`):** Live TLS 1.3 CA/CT OpenRouter multi-turn CEGIS (`openai/gpt-4.1`, `0` leaf SPKI pins, Intermediate CA SPKI `908769e8...`, `2` embedded RFC 6962 CT logs) converged in 4 turns (`behavioral counterexample` → `schema parse` → `compiler-tool static return guard` → `S3 holdout pass`) to synthesize `admitted-tool-probe`, alongside `#![no_std]` `MultiInterfaceProgramIrV3` synthesis of dual-export `planner-worker` (`37`-flat-param indirect ABI `capability-request`) and `validator-worker` (`2/2` pre-activation bit-exact `TaskResponseEnvelope` matches vs `rustc` `G0` + `4/4` `/v1/evolution/shadow` runs).
   - **Epoch 2 (`G1 → G2`, `7/25` = `28%`):** Synthesized and replaced `builder-worker`, `reviewer-worker`, `packager-worker`, and `continuity-worker` inside `#![no_std]` `compiler-tool.wasm` — **100% of all 6 specialist workers running zero-`rustc` Wasm**.
   - **Epoch 3 (`G2 → G3`, `11/25` = `44%`):** Proved live mid-run TLS 1.3 leaf-certificate rotation (`Leaf_A → Leaf_B`, `0` leaf SPKI pins, `0` package re-signing, rejecting rogue CA cert-stuffing and missing/duplicate/untrusted SCTs) and synthesized `scheduling-service` (`transaction-store` + `clock`), `build-service`, `validation-service`, and `review-service` inside `#![no_std]` `compiler-tool.wasm`.
   - **Adversarial Crucible (`G3 → G_fault → G3`, generation `4`):**
     - **Warrant Law 2 Privilege-Escalation Probes:** Candidate manifests attempting to grant `http-transport` or `key-service` to `validator-worker` were rejected fail-closed both pre-signing inside `exchange-service.wasm` and by native `OpaqueRootEngine::load` admission.
     - **Byzantine Organ Injection & Atomic Simplex Rollback:** Byzantine `scheduling-service` (`G_fault`, `sha256:f0b7672b5966f368f6ae3e8f0c017dd640bbfbf5c546b03318465e8f7dac356b`) passed static WIT checks and self-certified generation `4`, but silently omitted durable `wasm-biotic.schedule.v1` `transaction-store` commits while setting `successor_self_rollback_suppressed = true`. Warrant-pinned `simplex-sentinel` enforced atomic rollback (`rolled-back-to-lkg`) to `G3` (`sha256:7a446a29...`) with **`0` lost `transaction-store` jobs** (`4/4` prior jobs intact).
   - **Epoch 4 (`G3 → G5`, `13/25` = `52%` Majority):** Assimilated `supervisor-reducer` and `state-migration` via `StateMachineIrV1` specialization inside `compiler-tool.wasm` and promoted `2` V2 reusable macromolecules inside `library-compressor.wasm`.
   - **Epoch 5 (`G5 → G6`, `13/25` = `52%`, `0` Network — Umbilical Severance):** Self-certified attenuated `SubstrateProfileV2` (`0` external `http_transport` bindings), migrated via the zero-`rustc` `state-migration.wasm` assimilated in `G5`, erased operator HTTP credential material, cold-rebooted `OpaqueRootManager::boot` onto `G6` (`sha256:a705f817ea4d54bd775902cefb5c66d4c8693a528238120b3c5e12141b57e05f`), proved outbound HTTP fails closed (`0` succeeded `http-transport` calls), completed live 6-worker job #6 (`6/6` healthy jobs preserved), and passed `wasm-biotic-independent-substrate verify-lineage` across `[G0, G1, G2, G3, G5, G6]`.

## Quantitative `G0` → `G6` Byte-Size & Wasmtime Instruction-Fuel Trajectory

| Generation | Manifest Digest (`sha256:...`) | Zero-`rustc` Organs | 13 Target Organs Raw `.wasm` | Total 25-Node Raw `.wasm` | 6-Worker Wasmtime Fuel | Network Authority |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`G0`** (`root-v1`) | `d12defbb3e3a6d8c...` | `0 / 25` (`0%`) | `4,050,769 B` | `11,821,214 B` | `13,493,026` | `SubstrateProfileV3` (`1` origin) |
| **`G1`** (`v2` gen `1`) | `e53ac65d03b047aa...` | `3 / 25` (`12%`) | `3,675,837 B` | `11,446,282 B` | `14,099,797` | `SubstrateProfileV3` (`1` origin) |
| **`G2`** (`v2` gen `2`) | `408087f7690d8c1a...` | `7 / 25` (`28%`) | `2,959,887 B` | `10,730,332 B` | `15,080,647` | `SubstrateProfileV3` (`1` origin) |
| **`G3`** (`v2` gen `3`) | `7a446a29a9234a68...` | `11 / 25` (`44%`) | `558,183 B` | `8,328,628 B` | `14,680,172` | `SubstrateProfileV3` (`1` origin) |
| **`G_fault`** (`v2` gen `4`) | `f0b7672b5966f368...` | *(Byzantine canary)* | *(rolled back → `G3`)* | *(rolled back → `G3`)* | *(sentinel rollback)* | *(rolled back → `G3`)* |
| **`G5`** (`v2` gen `5`) | `805b21c0a73e38be...` | `13 / 25` (`52%`) | `539,496 B` | `8,309,941 B` | `14,680,172` | `SubstrateProfileV3` (`1` origin) |
| **`G6`** (`v2` gen `6`) | `a705f817ea4d54bd...` | **`13 / 25` (`52%`)** | **`539,496 B` (`-86.68%`)** | **`8,309,941 B` (`-29.70%`)** | **`14,680,172` (`+8.8%`)** | **`SubstrateProfileV2` (`0` network)** |

- **13-Organ Binary Collapse:** `4,050,769 B` → `539,496 B` (**`-86.68%` / `7.51×` smaller**; individual `#![no_std]` blob services shrank **98.2%**, from `~807 KB` to `~14.6 KB`, and dual-export workers shrank **89.5%**, from `~200 KB` to `~21.0 KB`).
- **Frozen Boundary Invariants:** `0` WIT drift (`sha256:b7e64a6a131af7a89ab27a0488b1f020f5e26620a1c10abbaeb06f27d6ed2633`), `0` native TCB drift (`sha256:17da2604559b1443d00f2ce3cb50aafb12784e99a9f971e43a416955b1c4bf7d`), `0` `Cargo.toml` / `Cargo.lock` drift.

## Verification

Offline deterministic verification (auto-executed by `./scripts/verify.sh python` and `./scripts/verify.sh rust-tools`):

```bash
python3 -m unittest tools/test_r22_ship_of_theseus.py -v
cargo test --locked --manifest-path tools/component-graph-package/Cargo.toml biotic_genesis_r22
```

Live end-to-end qualification against OpenRouter over CA/CT TLS 1.3 (supplying the operator OpenRouter API credential in the environment):

```bash
cargo run --locked --release --manifest-path tools/component-graph-package/Cargo.toml -- \
  r22-ship-of-theseus-qualify \
  --out artifacts/component-complete/r22-ship-of-theseus \
  --model openai/gpt-4.1
```
